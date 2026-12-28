/*
 * Regression tests for Hunt-14 P5C services/etw/wevtapi/powrprof/wmi/wbemdisp/msi/cab/version fixes:
 *   H14L-8  : cabinet.cpp FCI re-entrant FCIDestroy deferral guard
 *   H14L-9  : msi_db.cpp MsiViewModify(INSERT/ASSIGN/REPLACE/MERGE) on _Streams & _Storages
 *   H14L-10 : msi_package.cpp run_dll tt::AppCall inside tt_seh_guard (suspendable CA)
 *   H14L-12 : etw.cpp ProcessTrace in_process UnwindUndo + tt_code_callable on ETW callbacks
 *   H14L-16 : powrprof.cpp / power_events.cpp tt_code_callable on power callbacks
 *   H14L-22 : services.cpp change_config2 unprobed strings & uncapped level-6 MULTI_SZ
 *   H14L-28 : cab.cpp / cabinet.cpp ACP vs UTF-8/Latin-1 CAB member names (FDICopy, Extract, DeleteExtractedFiles)
 *   H14L-29 : msi_db.cpp _StringPool 16-bit refcount saturation at 65536 refs
 *   H14L-44 : wbemdisp.cpp SWbemObjectSet & SWbemObject clone/spawn preserve IWbemServices*
 *   H14L-45 : wbemdisp.cpp ctx_from_disp QI HRESULT check & guarded foreign ctx->Release()
 *   H14L-46 : wevtapi.cpp write_variant_string zero-initializes Count (no uninit guest memcpy)
 *   H14L-52 : etw.cpp EnumerateTraceGuids & powrprof.cpp PowerGetActiveScheme
 *   H14L-53 : version.cpp unprobed guest pointers in GetFileVersionInfo*, VerFindFile*, VerInstallFile*
 *   H14L-57 : wbemdisp.cpp SWbemObject::Invoke & SWbemServices::Invoke missing DISPIDs + dynamic methods
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

/* ================================================================== H14L-10 exported MSI CA */
struct CaSuspCtx {
    HANDLE hThread;
    volatile LONG done;
    volatile LONG suspended;
};

static DWORD WINAPI ca_suspender_proc(void *arg)
{
    struct CaSuspCtx *c = (struct CaSuspCtx *)arg;
    DWORD r = SuspendThread(c->hThread);
    if (r != (DWORD)-1) {
        if (InterlockedCompareExchange(&c->done, 0, 0) == 0)
            InterlockedExchange(&c->suspended, 1);
        ResumeThread(c->hThread);
    }
    return 0;
}

__declspec(dllexport) UINT WINAPI H14LTestCustomAction(DWORD hInstall)
{
    (void)hInstall;
    struct CaSuspCtx ctx;
    ctx.hThread = NULL;
    ctx.done = 0;
    ctx.suspended = 0;
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                         GetCurrentProcess(), &ctx.hThread,
                         THREAD_SUSPEND_RESUME, FALSE, 0))
        return 1603;
    HANDLE th = CreateThread(NULL, 0, ca_suspender_proc, &ctx, 0, NULL);
    if (!th) { CloseHandle(ctx.hThread); return 1603; }
    DWORD t0 = GetTickCount();
    while (InterlockedCompareExchange(&ctx.suspended, 0, 0) == 0 &&
           (GetTickCount() - t0) < 300) {
        /* busy spin so SuspendThread must preempt us while inside run_dll */
        YieldProcessor();
    }
    InterlockedExchange(&ctx.done, 1);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    CloseHandle(ctx.hThread);
    return ctx.suspended ? ERROR_SUCCESS : 1602 /* ERROR_INSTALL_USEREXIT */;
}

/* ================================================================== H14L-8 FCI re-entrant FCIDestroy */
typedef struct { int erfOper; int erfType; BOOL fError; } MY_ERF;
typedef struct {
    ULONG cb;
    ULONG cbFolderThresh;
    UINT  cbReserveCFHeader;
    UINT  cbReserveCFFolder;
    UINT  cbReserveCFData;
    int   iCab;
    int   iDisk;
    int   fFailOnIncompressible;
    USHORT setID;
    char  szDisk[256];
    char  szCab[256];
    char  szCabPath[256];
} MY_CCAB;

typedef void *(__cdecl *fci_alloc_t)(ULONG);
typedef void  (__cdecl *fci_free_t)(void *);
typedef INT_PTR (__cdecl *fci_open_t)(char *, int, int, int *, void *);
typedef UINT  (__cdecl *fci_read_t)(INT_PTR, void *, UINT, int *, void *);
typedef UINT  (__cdecl *fci_write_t)(INT_PTR, void *, UINT, int *, void *);
typedef int   (__cdecl *fci_close_t)(INT_PTR, int *, void *);
typedef LONG  (__cdecl *fci_seek_t)(INT_PTR, LONG, int, int *, void *);
typedef int   (__cdecl *fci_delete_t)(char *, int *, void *);
typedef BOOL  (__cdecl *fci_get_temp_t)(char *, int, void *);
typedef int   (__cdecl *fci_file_placed_t)(MY_CCAB *, char *, LONG, BOOL, void *);
typedef BOOL  (__cdecl *fci_get_next_cab_t)(MY_CCAB *, ULONG, void *);
typedef LONG  (__cdecl *fci_status_t)(UINT, ULONG, ULONG, void *);
typedef INT_PTR (__cdecl *fci_get_open_info_t)(char *, USHORT *, USHORT *, USHORT *, int *, void *);

typedef void *(__cdecl *pFCICreate_t)(MY_ERF *, fci_file_placed_t, fci_alloc_t, fci_free_t,
    fci_open_t, fci_read_t, fci_write_t, fci_close_t, fci_seek_t, fci_delete_t,
    fci_get_temp_t, MY_CCAB *, void *);
typedef BOOL (__cdecl *pFCIAddFile_t)(void *, char *, char *, BOOL, fci_get_next_cab_t,
    fci_status_t, fci_get_open_info_t, USHORT);
typedef BOOL (__cdecl *pFCIDestroy_t)(void *);

static pFCIDestroy_t g_pFCIDestroy;
static void *g_fci_handle;
static int g_fci_in_cb;
static int g_fci_free_while_in_cb;
static int g_fci_free_count;
static int g_fci_read_pos;

static void *__cdecl fci_cb_alloc(ULONG cb) { return malloc(cb); }
static void __cdecl fci_cb_free(void *p) {
    if (p == g_fci_handle) {
        g_fci_free_count++;
        if (g_fci_in_cb) g_fci_free_while_in_cb++;
    }
    free(p);
}
static INT_PTR __cdecl fci_cb_open(char *n, int of, int pm, int *err, void *pv) {
    (void)n; (void)of; (void)pm; (void)err; (void)pv; return 100;
}
static UINT __cdecl fci_cb_read(INT_PTR hf, void *buf, UINT cb, int *err, void *pv) {
    (void)hf; (void)err; (void)pv;
    const char *msg = "hello cabinet fci reentrancy test data";
    UINT len = (UINT)strlen(msg);
    if ((UINT)g_fci_read_pos >= len) return 0;
    UINT n = len - (UINT)g_fci_read_pos;
    if (n > cb) n = cb;
    memcpy(buf, msg + g_fci_read_pos, n);
    g_fci_read_pos += (int)n;
    /* Re-entrantly destroy FCI handle mid-FCIAddFile */
    if (g_fci_handle && g_pFCIDestroy) {
        g_fci_in_cb = 1;
        BOOL d1 = g_pFCIDestroy(g_fci_handle);
        BOOL d2 = g_pFCIDestroy(g_fci_handle);
        g_fci_in_cb = 0;
        CHECK(d1 == TRUE, "re-entrant FCIDestroy returned FALSE");
        CHECK(d2 == FALSE, "duplicate FCIDestroy returned TRUE");
    }
    return n;
}
static UINT __cdecl fci_cb_write(INT_PTR hf, void *buf, UINT cb, int *err, void *pv) {
    (void)hf; (void)buf; (void)err; (void)pv; return cb;
}
static int __cdecl fci_cb_close(INT_PTR hf, int *err, void *pv) {
    (void)hf; (void)err; (void)pv; return 0;
}
static LONG __cdecl fci_cb_seek(INT_PTR hf, LONG d, int t, int *err, void *pv) {
    (void)hf; (void)d; (void)t; (void)err; (void)pv; return 0;
}
static int __cdecl fci_cb_del(char *n, int *err, void *pv) {
    (void)n; (void)err; (void)pv; return 0;
}
static BOOL __cdecl fci_cb_temp(char *buf, int len, void *pv) {
    (void)pv; snprintf(buf, (size_t)len, "tmp_h14l.tmp"); return TRUE;
}
static int __cdecl fci_cb_placed(MY_CCAB *c, char *n, LONG sz, BOOL cont, void *pv) {
    (void)c; (void)n; (void)sz; (void)cont; (void)pv; return 0;
}
static BOOL __cdecl fci_cb_nextcab(MY_CCAB *c, ULONG cb, void *pv) {
    (void)c; (void)cb; (void)pv; return TRUE;
}
static LONG __cdecl fci_cb_status(UINT t, ULONG cb1, ULONG cb2, void *pv) {
    (void)t; (void)cb1; (void)cb2; (void)pv; return 0;
}
static INT_PTR __cdecl fci_cb_goi(char *n, USHORT *d, USHORT *t, USHORT *a, int *err, void *pv) {
    (void)n; (void)err; (void)pv; *d = 0; *t = 0; *a = 0; return 200;
}

static void test_h14l_8_fci_reentrant_destroy(HMODULE hCab)
{
    pFCICreate_t pCreate = (pFCICreate_t)GetProcAddress(hCab, "FCICreate");
    pFCIAddFile_t pAdd = (pFCIAddFile_t)GetProcAddress(hCab, "FCIAddFile");
    g_pFCIDestroy = (pFCIDestroy_t)GetProcAddress(hCab, "FCIDestroy");
    CHECK(pCreate && pAdd && g_pFCIDestroy, "FCI exports missing");
    if (!pCreate || !pAdd || !g_pFCIDestroy) return;

    MY_ERF erf = {0};
    MY_CCAB ccab = {0};
    ccab.cb = 0x100000;
    ccab.cbFolderThresh = 0x100000;
    strcpy(ccab.szCab, "test.cab");
    strcpy(ccab.szCabPath, "C:\\");

    g_fci_free_while_in_cb = 0;
    g_fci_free_count = 0;
    g_fci_read_pos = 0;
    g_fci_handle = pCreate(&erf, fci_cb_placed, fci_cb_alloc, fci_cb_free,
                           fci_cb_open, fci_cb_read, fci_cb_write, fci_cb_close,
                           fci_cb_seek, fci_cb_del, fci_cb_temp, &ccab, NULL);
    CHECK(g_fci_handle != NULL, "FCICreate failed");
    if (!g_fci_handle) return;

    pAdd(g_fci_handle, "src.txt", "dst.txt", FALSE, fci_cb_nextcab, fci_cb_status, fci_cb_goi, 0);

    CHECK(g_fci_free_while_in_cb == 0,
          "H14L-8: FCIDestroy freed handle synchronously inside callback (%d)",
          g_fci_free_while_in_cb);
    CHECK(g_fci_free_count == 1,
          "H14L-8: deferred FCIDestroy free count=%d (expected 1)", g_fci_free_count);
    g_fci_handle = NULL;
}

/* ================================================================== H14L-28 CAB ACP member names */
typedef struct {
    LONG   cb;
    char  *psz1;
    char  *psz2;
    char  *psz3;
    void  *pv;
    INT_PTR hf;
    USHORT date;
    USHORT time;
    USHORT attribs;
    USHORT setID;
    USHORT iCabinet;
    USHORT iFolder;
    int    fdie;
} MY_FDINOTIF;

typedef void *(__cdecl *fdi_alloc_t)(ULONG);
typedef void  (__cdecl *fdi_free_t)(void *);
typedef INT_PTR (__cdecl *fdi_open_t)(char *, int, int);
typedef UINT  (__cdecl *fdi_read_t)(INT_PTR, void *, UINT);
typedef UINT  (__cdecl *fdi_write_t)(INT_PTR, void *, UINT);
typedef int   (__cdecl *fdi_close_t)(INT_PTR);
typedef LONG  (__cdecl *fdi_seek_t)(INT_PTR, LONG, int);
typedef INT_PTR (__cdecl *fdi_notify_t)(int, MY_FDINOTIF *);

typedef void *(__cdecl *pFDICreate_t)(fdi_alloc_t, fdi_free_t, fdi_open_t, fdi_read_t, fdi_write_t, fdi_close_t, fdi_seek_t, int, MY_ERF *);
typedef BOOL (__cdecl *pFDICopy_t)(void *, char *, char *, int, fdi_notify_t, void *, void *);
typedef BOOL (__cdecl *pFDIDestroy_t)(void *);

typedef struct MY_FILELIST {
    LPSTR FileName;
    struct MY_FILELIST *next;
    BOOL DoExtract;
} MY_FILELIST;

typedef struct {
    INT FileSize;
    MY_ERF Error;
    MY_FILELIST *FileList;
    INT FileCount;
    INT Operation;
    CHAR Destination[MAX_PATH];
    CHAR CurrentFile[MAX_PATH];
    BYTE Reserved[MAX_PATH];
    MY_FILELIST *FilterList;
} MY_SESSION;

typedef HRESULT (WINAPI *pExtract_t)(MY_SESSION *, LPCSTR);
typedef void (WINAPI *pDeleteExtractedFiles_t)(MY_SESSION *);

static uint8_t g_mem_cab[512];
static size_t  g_mem_cab_len;
static size_t  g_mem_cab_pos;
static char    g_fdi_copy_name[128];
static char    g_fdi_close_name[128];

static size_t build_stored_cab(uint8_t *buf, const char *member_name, USHORT attribs, const char *payload)
{
    size_t nlen = strlen(member_name) + 1;
    size_t plen = strlen(payload);
    uint32_t coff_files = 36 + 8;
    uint32_t coff_data = (uint32_t)(coff_files + 16 + nlen);
    uint32_t total = (uint32_t)(coff_data + 8 + plen);
    memset(buf, 0, total);
    memcpy(buf, "MSCF", 4);
    *(uint32_t *)(buf + 8) = total;
    *(uint32_t *)(buf + 16) = coff_files;
    buf[24] = 3; buf[25] = 1; /* v1.3 */
    *(uint16_t *)(buf + 26) = 1; /* cFolders */
    *(uint16_t *)(buf + 28) = 1; /* cFiles */
    /* CFFOLDER at 36 */
    *(uint32_t *)(buf + 36) = coff_data;
    *(uint16_t *)(buf + 40) = 1; /* cCFData */
    *(uint16_t *)(buf + 42) = 0; /* stored */
    /* CFFILE at coff_files */
    *(uint32_t *)(buf + coff_files + 0) = (uint32_t)plen;
    *(uint32_t *)(buf + coff_files + 4) = 0;
    *(uint16_t *)(buf + coff_files + 8) = 0;
    *(uint16_t *)(buf + coff_files + 14) = attribs;
    memcpy(buf + coff_files + 16, member_name, nlen);
    /* CFDATA at coff_data */
    *(uint32_t *)(buf + coff_data + 0) = 0; /* csum=0 (unchecked) */
    *(uint16_t *)(buf + coff_data + 4) = (uint16_t)plen;
    *(uint16_t *)(buf + coff_data + 6) = (uint16_t)plen;
    memcpy(buf + coff_data + 8, payload, plen);
    return total;
}

static void *__cdecl fdi_cb_alloc(ULONG cb) { return malloc(cb); }
static void __cdecl fdi_cb_free(void *p) { free(p); }
static INT_PTR __cdecl fdi_cb_open(char *n, int f, int m) {
    (void)n; (void)f; (void)m; g_mem_cab_pos = 0; return 11;
}
static UINT __cdecl fdi_cb_read(INT_PTR hf, void *buf, UINT cb) {
    (void)hf;
    if (g_mem_cab_pos >= g_mem_cab_len) return 0;
    size_t r = g_mem_cab_len - g_mem_cab_pos;
    if (r > cb) r = cb;
    memcpy(buf, g_mem_cab + g_mem_cab_pos, r);
    g_mem_cab_pos += r;
    return (UINT)r;
}
static UINT __cdecl fdi_cb_write(INT_PTR hf, void *buf, UINT cb) { (void)hf; (void)buf; return cb; }
static int __cdecl fdi_cb_close(INT_PTR hf) { (void)hf; return 0; }
static LONG __cdecl fdi_cb_seek(INT_PTR hf, LONG d, int t) {
    (void)hf;
    size_t np = (t == 0) ? (size_t)d : (t == 1) ? g_mem_cab_pos + (size_t)d : g_mem_cab_len + (size_t)d;
    if (np > g_mem_cab_len) return -1;
    g_mem_cab_pos = np;
    return (LONG)np;
}
static INT_PTR __cdecl fdi_cb_notify(int fdint, MY_FDINOTIF *p) {
    if (fdint == 2 /* fdintCOPY_FILE */) {
        snprintf(g_fdi_copy_name, sizeof(g_fdi_copy_name), "%s", p->psz1 ? p->psz1 : "");
        return 22;
    }
    if (fdint == 3 /* fdintCLOSE_FILE_INFO */) {
        snprintf(g_fdi_close_name, sizeof(g_fdi_close_name), "%s", p->psz1 ? p->psz1 : "");
        return TRUE;
    }
    return 0;
}

static void test_h14l_28_cab_acp_names(HMODULE hCab)
{
    /* Only run CP1252-specific Euro check when ACP is 1252; 0xE9 works on 1252 too */
    UINT acp = GetACP();
    const char *acp_name = (acp == 1252) ? "caf\xE9_\x80.txt" : "caf\xE9.txt";
    const WCHAR *wide_name = (acp == 1252) ? L"caf\x00E9_\x20AC.txt" : L"caf\x00E9.txt";

    g_mem_cab_len = build_stored_cab(g_mem_cab, acp_name, 0x20 /* archive, no _A_NAME_IS_UTF */, "hello acp");

    pFDICreate_t pFdiCreate = (pFDICreate_t)GetProcAddress(hCab, "FDICreate");
    pFDICopy_t pFdiCopy = (pFDICopy_t)GetProcAddress(hCab, "FDICopy");
    pFDIDestroy_t pFdiDestroy = (pFDIDestroy_t)GetProcAddress(hCab, "FDIDestroy");
    if (pFdiCreate && pFdiCopy && pFdiDestroy) {
        MY_ERF erf = {0};
        g_fdi_copy_name[0] = 0; g_fdi_close_name[0] = 0;
        void *hfdi = pFdiCreate(fdi_cb_alloc, fdi_cb_free, fdi_cb_open, fdi_cb_read,
                                fdi_cb_write, fdi_cb_close, fdi_cb_seek, -1, &erf);
        CHECK(hfdi != NULL, "FDICreate failed");
        if (hfdi) {
            BOOL ok = pFdiCopy(hfdi, "mem.cab", "", 0, fdi_cb_notify, NULL, NULL);
            CHECK(ok == TRUE, "FDICopy failed (oper=%d)", erf.erfOper);
            CHECK(strcmp(g_fdi_copy_name, acp_name) == 0,
                  "H14L-28: FDICopy COPY_FILE name mismatch (got '%s')", g_fdi_copy_name);
            CHECK(strcmp(g_fdi_close_name, acp_name) == 0,
                  "H14L-28: FDICopy CLOSE_FILE_INFO name mismatch (got '%s')", g_fdi_close_name);
            pFdiDestroy(hfdi);
        }
    }

    pExtract_t pExtract = (pExtract_t)GetProcAddress(hCab, "Extract");
    pDeleteExtractedFiles_t pDelExt = (pDeleteExtractedFiles_t)GetProcAddress(hCab, "DeleteExtractedFiles");
    if (pExtract && pDelExt) {
        char tmpdir[MAX_PATH], cabpath[MAX_PATH], dstdir[MAX_PATH];
        GetTempPathA(MAX_PATH, tmpdir);
        snprintf(cabpath, sizeof(cabpath), "%sh14l28_%lu.cab", tmpdir, (unsigned long)GetCurrentProcessId());
        snprintf(dstdir, sizeof(dstdir), "%sh14l28_out_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
        CreateDirectoryA(dstdir, NULL);

        HANDLE hf = CreateFileA(cabpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD wr = 0;
        if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, g_mem_cab, (DWORD)g_mem_cab_len, &wr, NULL); CloseHandle(hf); }

        MY_FILELIST flt = { (LPSTR)acp_name, NULL, TRUE };
        MY_SESSION sess;
        memset(&sess, 0, sizeof(sess));
        sess.Operation = 3; /* EXTRACT_FILLFILELIST | EXTRACT_EXTRACTFILES */
        snprintf(sess.Destination, sizeof(sess.Destination), "%s", dstdir);
        sess.FilterList = &flt;

        HRESULT hr = pExtract(&sess, cabpath);
        CHECK(hr == S_OK, "H14L-28: Extract failed hr=0x%08lx", (unsigned long)hr);
        CHECK(sess.FileCount == 1 && sess.FileList != NULL, "H14L-28: Extract FileList missing");
        if (sess.FileList && sess.FileList->FileName) {
            CHECK(strcmp(sess.FileList->FileName, acp_name) == 0,
                  "H14L-28: Extract FileList->FileName not ACP");
            CHECK(sess.FileList->DoExtract == FALSE, "H14L-28: Extract DoExtract still TRUE");
        }
        WCHAR dstw[MAX_PATH], fullw[MAX_PATH];
        MultiByteToWideChar(CP_ACP, 0, dstdir, -1, dstw, MAX_PATH);
        swprintf(fullw, MAX_PATH, L"%ls\\%ls", dstw, wide_name);
        CHECK(GetFileAttributesW(fullw) != INVALID_FILE_ATTRIBUTES,
              "H14L-28: extracted Unicode file not found on disk");

        pDelExt(&sess);
        CHECK(GetFileAttributesW(fullw) == INVALID_FILE_ATTRIBUTES,
              "H14L-28: DeleteExtractedFiles failed to unlink ACP-named file");

        DeleteFileW(fullw);
        RemoveDirectoryA(dstdir);
        DeleteFileA(cabpath);
    }
}

/* ================================================================== H14L-9, H14L-29, H14L-10 (MSI) */
typedef UINT (WINAPI *pMsiOpenDatabaseW_t)(LPCWSTR, LPCWSTR, DWORD *);
typedef UINT (WINAPI *pMsiDatabaseOpenViewW_t)(DWORD, LPCWSTR, DWORD *);
typedef UINT (WINAPI *pMsiViewExecute_t)(DWORD, DWORD);
typedef UINT (WINAPI *pMsiViewFetch_t)(DWORD, DWORD *);
typedef UINT (WINAPI *pMsiViewModify_t)(DWORD, int, DWORD);
typedef UINT (WINAPI *pMsiViewClose_t)(DWORD);
typedef DWORD (WINAPI *pMsiCreateRecord_t)(UINT);
typedef UINT (WINAPI *pMsiRecordSetStringW_t)(DWORD, UINT, LPCWSTR);
typedef UINT (WINAPI *pMsiRecordSetInteger_t)(DWORD, UINT, int);
typedef UINT (WINAPI *pMsiRecordSetStreamW_t)(DWORD, UINT, LPCWSTR);
typedef UINT (WINAPI *pMsiRecordReadStream_t)(DWORD, UINT, char *, DWORD *);
typedef UINT (WINAPI *pMsiRecordGetStringW_t)(DWORD, UINT, LPWSTR, DWORD *);
typedef UINT (WINAPI *pMsiDatabaseCommit_t)(DWORD);
typedef UINT (WINAPI *pMsiCloseHandle_t)(DWORD);
typedef UINT (WINAPI *pMsiOpenPackageW_t)(LPCWSTR, DWORD *);
typedef UINT (WINAPI *pMsiDoActionW_t)(DWORD, LPCWSTR);

static void test_h14l_msi(void)
{
    HMODULE hMsi = LoadLibraryA("msi.dll");
    CHECK(hMsi != NULL, "LoadLibrary(msi.dll) failed");
    if (!hMsi) return;

    pMsiOpenDatabaseW_t pOpenDb = (pMsiOpenDatabaseW_t)GetProcAddress(hMsi, "MsiOpenDatabaseW");
    pMsiDatabaseOpenViewW_t pOpenView = (pMsiDatabaseOpenViewW_t)GetProcAddress(hMsi, "MsiDatabaseOpenViewW");
    pMsiViewExecute_t pExec = (pMsiViewExecute_t)GetProcAddress(hMsi, "MsiViewExecute");
    pMsiViewFetch_t pFetch = (pMsiViewFetch_t)GetProcAddress(hMsi, "MsiViewFetch");
    pMsiViewModify_t pModify = (pMsiViewModify_t)GetProcAddress(hMsi, "MsiViewModify");
    pMsiViewClose_t pCloseView = (pMsiViewClose_t)GetProcAddress(hMsi, "MsiViewClose");
    pMsiCreateRecord_t pCreateRec = (pMsiCreateRecord_t)GetProcAddress(hMsi, "MsiCreateRecord");
    pMsiRecordSetStringW_t pSetStr = (pMsiRecordSetStringW_t)GetProcAddress(hMsi, "MsiRecordSetStringW");
    pMsiRecordSetInteger_t pSetInt = (pMsiRecordSetInteger_t)GetProcAddress(hMsi, "MsiRecordSetInteger");
    pMsiRecordSetStreamW_t pSetStm = (pMsiRecordSetStreamW_t)GetProcAddress(hMsi, "MsiRecordSetStreamW");
    pMsiRecordReadStream_t pReadStm = (pMsiRecordReadStream_t)GetProcAddress(hMsi, "MsiRecordReadStream");
    pMsiRecordGetStringW_t pGetStr = (pMsiRecordGetStringW_t)GetProcAddress(hMsi, "MsiRecordGetStringW");
    pMsiDatabaseCommit_t pCommit = (pMsiDatabaseCommit_t)GetProcAddress(hMsi, "MsiDatabaseCommit");
    pMsiCloseHandle_t pClose = (pMsiCloseHandle_t)GetProcAddress(hMsi, "MsiCloseHandle");
    pMsiOpenPackageW_t pOpenPkg = (pMsiOpenPackageW_t)GetProcAddress(hMsi, "MsiOpenPackageW");
    pMsiDoActionW_t pDoAct = (pMsiDoActionW_t)GetProcAddress(hMsi, "MsiDoActionW");

    WCHAR tmp[MAX_PATH], db1[MAX_PATH], subdb[MAX_PATH], stmfile[MAX_PATH], stmfile2[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    DWORD pid = GetCurrentProcessId();
    swprintf(db1, MAX_PATH, L"%lsh14l9_%lu.msi", tmp, (unsigned long)pid);
    swprintf(subdb, MAX_PATH, L"%lsh14l9_sub_%lu.msi", tmp, (unsigned long)pid);
    swprintf(stmfile, MAX_PATH, L"%lsh14l9_s1_%lu.bin", tmp, (unsigned long)pid);
    swprintf(stmfile2, MAX_PATH, L"%lsh14l9_s2_%lu.bin", tmp, (unsigned long)pid);

    /* Write two tiny stream files and a valid sub-MSI compound file */
    {
        HANDLE f = CreateFileW(stmfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD w = 0; WriteFile(f, "STREAM_V1", 9, &w, NULL); CloseHandle(f);
        f = CreateFileW(stmfile2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        WriteFile(f, "STREAM_V2!", 10, &w, NULL); CloseHandle(f);
        DWORD hsub = 0;
        if (pOpenDb(subdb, (LPCWSTR)3 /* MSIDBOPEN_CREATE */, &hsub) == ERROR_SUCCESS) {
            pCommit(hsub);
            pClose(hsub);
        }
    }

    /* --- H14L-9: MsiViewModify on _Streams and _Storages --- */
    {
        DWORD hdb = 0;
        UINT rc = pOpenDb(db1, (LPCWSTR)3, &hdb);
        CHECK(rc == ERROR_SUCCESS, "MsiOpenDatabaseW CREATE failed %u", rc);
        if (rc == ERROR_SUCCESS) {
            DWORD hv = 0;
            CHECK(pOpenView(hdb, L"SELECT `Name`, `Data` FROM `_Streams`", &hv) == ERROR_SUCCESS, "open _Streams view");
            CHECK(pExec(hv, 0) == ERROR_SUCCESS, "exec _Streams view");

            DWORD rec = pCreateRec(2);
            pSetStr(rec, 1, L"MyCab.cab");
            pSetStm(rec, 2, stmfile);
            rc = pModify(hv, 1 /* MSIMODIFY_INSERT */, rec);
            CHECK(rc == ERROR_SUCCESS, "H14L-9: MsiViewModify INSERT _Streams failed %u", rc);
            /* Duplicate INSERT must fail */
            CHECK(pModify(hv, 1 /* MSIMODIFY_INSERT */, rec) != ERROR_SUCCESS,
                  "H14L-9: duplicate INSERT _Streams should fail");
            /* ASSIGN replaces stream data */
            pSetStm(rec, 2, stmfile2);
            CHECK(pModify(hv, 3 /* MSIMODIFY_ASSIGN */, rec) == ERROR_SUCCESS,
                  "H14L-9: MsiViewModify ASSIGN _Streams failed");
            /* REPLACE on missing fails */
            DWORD rec_miss = pCreateRec(2);
            pSetStr(rec_miss, 1, L"NoSuch.cab");
            pSetStm(rec_miss, 2, stmfile);
            CHECK(pModify(hv, 4 /* MSIMODIFY_REPLACE */, rec_miss) != ERROR_SUCCESS,
                  "H14L-9: REPLACE missing _Streams should fail");
            pClose(rec_miss);
            pClose(rec);
            pCloseView(hv); pClose(hv);

            /* Now insert into _Storages via MsiViewModify */
            DWORD hsv = 0;
            CHECK(pOpenView(hdb, L"SELECT `Name`, `Data` FROM `_Storages`", &hsv) == ERROR_SUCCESS, "open _Storages view");
            CHECK(pExec(hsv, 0) == ERROR_SUCCESS, "exec _Storages view");
            DWORD srec = pCreateRec(2);
            pSetStr(srec, 1, L"SubStg");
            pSetStm(srec, 2, subdb);
            rc = pModify(hsv, 1 /* MSIMODIFY_INSERT */, srec);
            CHECK(rc == ERROR_SUCCESS, "H14L-9: MsiViewModify INSERT _Storages failed %u", rc);
            pClose(srec);
            pCloseView(hsv); pClose(hsv);

            CHECK(pCommit(hdb) == ERROR_SUCCESS, "commit db1");
            pClose(hdb);

            /* Reopen and verify exact stream & storage names and contents */
            hdb = 0;
            CHECK(pOpenDb(db1, (LPCWSTR)0 /* READONLY */, &hdb) == ERROR_SUCCESS, "reopen db1");
            if (hdb) {
                DWORD qv = 0, frec = 0;
                CHECK(pOpenView(hdb, L"SELECT `Name`, `Data` FROM `_Streams` WHERE `Name`='MyCab.cab'", &qv) == ERROR_SUCCESS, "open stream query");
                CHECK(pExec(qv, 0) == ERROR_SUCCESS, "exec stream query");
                rc = pFetch(qv, &frec);
                CHECK(rc == ERROR_SUCCESS, "H14L-9: _Streams entry 'MyCab.cab' not found after MsiViewModify (%u)", rc);
                if (rc == ERROR_SUCCESS) {
                    char buf[32] = {0};
                    DWORD blen = sizeof(buf);
                    CHECK(pReadStm(frec, 2, buf, &blen) == ERROR_SUCCESS && blen == 10 && memcmp(buf, "STREAM_V2!", 10) == 0,
                          "H14L-9: _Streams data mismatch (len=%lu)", (unsigned long)blen);
                    pClose(frec);
                }
                pCloseView(qv); pClose(qv);

                DWORD sqv = 0, sfrec = 0;
                CHECK(pOpenView(hdb, L"SELECT `Name` FROM `_Storages` WHERE `Name`='SubStg'", &sqv) == ERROR_SUCCESS, "open storage query");
                CHECK(pExec(sqv, 0) == ERROR_SUCCESS, "exec storage query");
                rc = pFetch(sqv, &sfrec);
                CHECK(rc == ERROR_SUCCESS, "H14L-9: _Storages entry 'SubStg' not found after MsiViewModify (%u)", rc);
                if (rc == ERROR_SUCCESS) pClose(sfrec);
                pCloseView(sqv); pClose(sqv);
                pClose(hdb);
            }
        }
    }

    /* --- H14L-29: _StringPool 16-bit refcount wrap at 65536 refs --- */
    {
        WCHAR db29[MAX_PATH];
        swprintf(db29, MAX_PATH, L"%lsh14l29_%lu.msi", tmp, (unsigned long)pid);
        DWORD hdb = 0;
        UINT rc = pOpenDb(db29, (LPCWSTR)3, &hdb);
        CHECK(rc == ERROR_SUCCESS, "open db29");
        if (rc == ERROR_SUCCESS) {
            DWORD hv = 0;
            /* 32 string columns * 2048 rows = exactly 65536 refs to unique 1-char string "Z" */
            const WCHAR *ddl =
                L"CREATE TABLE `BigRefs` (`KK` INT NOT NULL,"
                L"`C1` CHAR(0),`C2` CHAR(0),`C3` CHAR(0),`C4` CHAR(0),"
                L"`C5` CHAR(0),`C6` CHAR(0),`C7` CHAR(0),`C8` CHAR(0),"
                L"`C9` CHAR(0),`C10` CHAR(0),`C11` CHAR(0),`C12` CHAR(0),"
                L"`C13` CHAR(0),`C14` CHAR(0),`C15` CHAR(0),`C16` CHAR(0),"
                L"`C17` CHAR(0),`C18` CHAR(0),`C19` CHAR(0),`C20` CHAR(0),"
                L"`C21` CHAR(0),`C22` CHAR(0),`C23` CHAR(0),`C24` CHAR(0),"
                L"`C25` CHAR(0),`C26` CHAR(0),`C27` CHAR(0),`C28` CHAR(0),"
                L"`C29` CHAR(0),`C30` CHAR(0),`C31` CHAR(0),`C32` CHAR(0) PRIMARY KEY `KK`)";
            CHECK(pOpenView(hdb, ddl, &hv) == ERROR_SUCCESS && pExec(hv, 0) == ERROR_SUCCESS, "create BigRefs");
            pCloseView(hv); pClose(hv);

            DWORD iv = 0;
            CHECK(pOpenView(hdb, L"SELECT * FROM `BigRefs`", &iv) == ERROR_SUCCESS && pExec(iv, 0) == ERROR_SUCCESS, "open BigRefs");
            DWORD r = pCreateRec(33);
            for (UINT c = 2; c <= 33; c++) pSetStr(r, c, L"Z");
            for (int row = 0; row < 2048; row++) {
                pSetInt(r, 1, row);
                pModify(iv, 1, r);
            }
            pClose(r); pCloseView(iv); pClose(iv);

            CHECK(pCommit(hdb) == ERROR_SUCCESS, "commit db29");
            pClose(hdb);

            /* Inspect _StringPool stream directly via IStorage to verify refcount saturated to 0xFFFF (not wrapped to 0) */
            IStorage *stg = NULL;
            if (SUCCEEDED(StgOpenStorage(db29, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg)) && stg) {
                IEnumSTATSTG *en = NULL;
                int found_sat = 0, found_zero = 0;
                if (SUCCEEDED(IStorage_EnumElements(stg, 0, NULL, 0, &en)) && en) {
                    STATSTG st;
                    while (IEnumSTATSTG_Next(en, 1, &st, NULL) == S_OK) {
                        if (st.type == STGTY_STREAM && st.pwcsName && st.cbSize.QuadPart >= 8 && st.cbSize.QuadPart <= 4096) {
                            IStream *stm = NULL;
                            if (SUCCEEDED(IStorage_OpenStream(stg, st.pwcsName, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm)) && stm) {
                                uint8_t buf[4096];
                                ULONG got = 0;
                                if (SUCCEEDED(IStream_Read(stm, buf, (ULONG)st.cbSize.QuadPart, &got)) && got >= 8 && (got % 4) == 0) {
                                    uint32_t cp = *(uint32_t *)buf & 0x7FFFFFFFu;
                                    if (cp == 1252 || cp == 0 || cp == 65001) {
                                        for (ULONG off = 4; off + 4 <= got; off += 4) {
                                            uint16_t slen = *(uint16_t *)(buf + off);
                                            uint16_t sref = *(uint16_t *)(buf + off + 2);
                                            if (slen == 1) {
                                                if (sref == 0xFFFFu) found_sat++;
                                                else if (sref == 0) found_zero++;
                                            }
                                        }
                                    }
                                }
                                IStream_Release(stm);
                            }
                        }
                        if (st.pwcsName) CoTaskMemFree(st.pwcsName);
                    }
                    IEnumSTATSTG_Release(en);
                }
                IStorage_Release(stg);
                CHECK(found_sat >= 1 && found_zero == 0,
                      "H14L-29: _StringPool 16-bit refcount wrapped at 65536 refs (sat=%d zero=%d)", found_sat, found_zero);
            } else {
                CHECK(0, "StgOpenStorage(db29) failed");
            }
        }
        DeleteFileW(db29);
    }

    /* --- H14L-10: run_dll tt::AppCall inside tt_seh_guard --- */
    {
        WCHAR self_exe[MAX_PATH], dll_copy[MAX_PATH], db10[MAX_PATH];
        GetModuleFileNameW(NULL, self_exe, MAX_PATH);
        swprintf(dll_copy, MAX_PATH, L"%lsh14l10_ca_%lu.dll", tmp, (unsigned long)pid);
        /* Copy self_exe to temp DLL with IMAGE_FILE_DLL set and AddressOfEntryPoint=0 so LoadLibrary resolves IAT cleanly */
        if (CopyFileW(self_exe, dll_copy, FALSE)) {
            HANDLE hf = CreateFileW(dll_copy, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                BYTE hdr[4096];
                DWORD rd = 0, wr = 0;
                if (ReadFile(hf, hdr, sizeof(hdr), &rd, NULL) && rd >= 0x40) {
                    DWORD pe = *(DWORD *)(hdr + 0x3C);
                    if (pe + 44 <= rd && memcmp(hdr + pe, "PE\0\0", 4) == 0) {
                        *(WORD *)(hdr + pe + 22) |= 0x2000; /* IMAGE_FILE_DLL */
                        *(DWORD *)(hdr + pe + 40) = 0;      /* AddressOfEntryPoint = 0 */
                        SetFilePointer(hf, 0, NULL, FILE_BEGIN);
                        WriteFile(hf, hdr, rd, &wr, NULL);
                    }
                }
                CloseHandle(hf);
            }
        }
        const char *ca_sym = GetProcAddress(GetModuleHandleW(NULL), "H14LTestCustomAction")
                           ? "H14LTestCustomAction" : "H14LTestCustomAction@4";
        WCHAR ca_sym_w[64];
        MultiByteToWideChar(CP_ACP, 0, ca_sym, -1, ca_sym_w, 64);

        swprintf(db10, MAX_PATH, L"%lsh14l10_%lu.msi", tmp, (unsigned long)pid);
        DWORD hdb = 0;
        if (pOpenDb(db10, (LPCWSTR)3, &hdb) == ERROR_SUCCESS) {
            DWORD hv = 0;
            pOpenView(hdb, L"CREATE TABLE `Binary` (`Name` CHAR(72) NOT NULL, `Data` OBJECT PRIMARY KEY `Name`)", &hv);
            pExec(hv, 0); pCloseView(hv); pClose(hv);
            pOpenView(hdb, L"CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)", &hv);
            pExec(hv, 0); pCloseView(hv); pClose(hv);
            pOpenView(hdb, L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)", &hv);
            pExec(hv, 0); pCloseView(hv); pClose(hv);

            pOpenView(hdb, L"SELECT `Name`, `Data` FROM `Binary`", &hv);
            pExec(hv, 0);
            DWORD br = pCreateRec(2);
            pSetStr(br, 1, L"SelfBin");
            pSetStm(br, 2, dll_copy);
            pModify(hv, 1, br);
            pClose(br); pCloseView(hv); pClose(hv);

            WCHAR ins_ca[256];
            swprintf(ins_ca, 256, L"INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('RunTestCA', 1, 'SelfBin', '%ls')", ca_sym_w);
            pOpenView(hdb, ins_ca, &hv);
            pExec(hv, 0); pCloseView(hv); pClose(hv);
            {
                typedef UINT (WINAPI *fnGetSiW)(DWORD, LPCWSTR, UINT, DWORD *);
                typedef UINT (WINAPI *fnSetSiW)(DWORD, UINT, UINT, int, FILETIME *, LPCWSTR);
                typedef UINT (WINAPI *fnPersSi)(DWORD);
                fnGetSiW pGetSi = (fnGetSiW)(void *)GetProcAddress(hMsi, "MsiGetSummaryInformationW");
                fnSetSiW pSetSi = (fnSetSiW)(void *)GetProcAddress(hMsi, "MsiSummaryInfoSetPropertyW");
                fnPersSi pPersSi = (fnPersSi)(void *)GetProcAddress(hMsi, "MsiSummaryInfoPersist");
                DWORD si = 0;
                if (pGetSi && pSetSi && pPersSi && pGetSi(hdb, NULL, 4, &si) == 0 && si) {
                    pSetSi(si, 9, 30, 0, NULL, L"{11111111-2222-3333-4444-555555551410}");
                    pSetSi(si, 14, 3, 200, NULL, NULL);
                    pPersSi(si);
                    pClose(si);
                }
            }
            pCommit(hdb);
            pClose(hdb);

            DWORD hpkg = 0;
            UINT orc = pOpenPkg(db10, &hpkg);
            CHECK(orc == ERROR_SUCCESS, "MsiOpenPackageW failed %u", orc);
            if (orc == ERROR_SUCCESS) {
                UINT arc = pDoAct(hpkg, L"RunTestCA");
                CHECK(arc == ERROR_SUCCESS,
                      "H14L-10: in-process DLL CA could not be suspended (missing tt::AppCall, rc=%u)", arc);
                pClose(hpkg);
            }
        }
        DeleteFileW(dll_copy);
        DeleteFileW(db10);
    }

    DeleteFileW(db1);
    DeleteFileW(subdb);
    DeleteFileW(stmfile);
    DeleteFileW(stmfile2);
    FreeLibrary(hMsi);
}

/* ================================================================== H14L-12 & H14L-52 (ETW) */
typedef ULONG (WINAPI *pEventRegister_t)(const GUID *, void *, void *, ULONGLONG *);
typedef ULONG (WINAPI *pEventUnregister_t)(ULONGLONG);
typedef ULONG (WINAPI *pRegisterTraceGuidsW_t)(void *, void *, const GUID *, ULONG, void *, LPCWSTR, LPCWSTR, ULONG64 *);
typedef ULONG (WINAPI *pSetTraceCallback_t)(const GUID *, void *);
typedef ULONG (WINAPI *pStartTraceW_t)(ULONG64 *, LPCWSTR, void *);
typedef ULONG (WINAPI *pControlTraceW_t)(ULONG64, LPCWSTR, void *, ULONG);
typedef ULONG64 (WINAPI *pOpenTraceW_t)(void *);
typedef ULONG (WINAPI *pProcessTrace_t)(ULONG64 *, ULONG, FILETIME *, FILETIME *);
typedef ULONG (WINAPI *pCloseTrace_t)(ULONG64);
typedef ULONG (WINAPI *pEnumerateTraceGuids_t)(void **, ULONG, ULONG *);

typedef struct {
    ULONG BufferSize;
    ULONG ProviderId;
    ULONG64 HistoricalContext;
    LARGE_INTEGER TimeStamp;
    GUID Guid;
    ULONG ClientContext;
    ULONG Flags;
} MY_WNODE_HDR;

typedef struct {
    MY_WNODE_HDR Wnode;
    ULONG BufferSize;
    ULONG MinimumBuffers;
    ULONG MaximumBuffers;
    ULONG MaximumFileSize;
    ULONG LogFileMode;
    ULONG FlushTimer;
    ULONG EnableFlags;
    LONG  AgeLimit;
    ULONG NumberOfBuffers;
    ULONG FreeBuffers;
    ULONG EventsLost;
    ULONG BuffersWritten;
    ULONG LogBuffersLost;
    ULONG RealTimeBuffersLost;
    HANDLE LoggerThreadId;
    ULONG LogFileNameOffset;
    ULONG LoggerNameOffset;
} MY_ETP;

/* Matches EVENT_TRACE_LOGFILEW layout */
typedef struct {
    ULONG BufferSize;
    ULONG Version;
    ULONG ProviderVersion;
    ULONG NumberOfProcessors;
    LARGE_INTEGER EndTime;
    ULONG TimerResolution;
    ULONG MaximumFileSize;
    ULONG LogFileMode;
    ULONG BuffersWritten;
    GUID  LogInstanceGuid;
    LPWSTR LoggerName;
    LPWSTR LogFileName;
    TIME_ZONE_INFORMATION TimeZone;
    LARGE_INTEGER BootTime;
    LARGE_INTEGER PerfFreq;
    LARGE_INTEGER StartTime;
    ULONG ReservedFlags;
    ULONG BuffersLost;
} MY_TRACE_LOGFILE_HDR;

typedef struct {
    USHORT Size;
    USHORT HeaderType;
    ULONG  MarkerFlags;
    ULONG  ThreadId;
    ULONG  ProcessId;
    LARGE_INTEGER TimeStamp;
    GUID   Guid;
    ULONG  KernelTime;
    ULONG  UserTime;
} MY_ET_HDR;

typedef struct {
    MY_ET_HDR Header;
    ULONG InstanceId;
    ULONG ParentInstanceId;
    GUID  ParentGuid;
    void *MofData;
    ULONG MofLength;
    ULONG BufferContext;
} MY_EVENT_TRACE;

typedef struct {
    LPWSTR LogFileName;
    LPWSTR LoggerName;
    LONGLONG CurrentTime;
    ULONG BuffersRead;
    ULONG ProcessTraceMode;
    MY_EVENT_TRACE CurrentEvent;
    MY_TRACE_LOGFILE_HDR LogfileHeader;
    void *BufferCallback;
    ULONG BufferSize;
    ULONG Filled;
    ULONG EventsLost;
    void *EventCallback;
    ULONG IsKernelTrace;
    void *Context;
} MY_EVENT_TRACE_LOGFILEW;

static jmp_buf g_etw_jb;
static ULONG WINAPI etw_unwind_buf_cb(void *lf)
{
    (void)lf;
    longjmp(g_etw_jb, 1);
    return 0;
}

static void test_h14l_etw(void *nx_page)
{
    HMODULE hAdv = LoadLibraryA("advapi32.dll");
    pEventRegister_t pEvReg = (pEventRegister_t)GetProcAddress(hAdv, "EventRegister");
    pRegisterTraceGuidsW_t pRegGuids = (pRegisterTraceGuidsW_t)GetProcAddress(hAdv, "RegisterTraceGuidsW");
    pSetTraceCallback_t pSetCb = (pSetTraceCallback_t)GetProcAddress(hAdv, "SetTraceCallback");
    pStartTraceW_t pStart = (pStartTraceW_t)GetProcAddress(hAdv, "StartTraceW");
    pControlTraceW_t pCtrl = (pControlTraceW_t)GetProcAddress(hAdv, "ControlTraceW");
    pOpenTraceW_t pOpen = (pOpenTraceW_t)GetProcAddress(hAdv, "OpenTraceW");
    pProcessTrace_t pProc = (pProcessTrace_t)GetProcAddress(hAdv, "ProcessTrace");
    pCloseTrace_t pClose = (pCloseTrace_t)GetProcAddress(hAdv, "CloseTrace");

    static const GUID g1 = { 0x14401201, 0x1111, 0x2222, {1,2,3,4,5,6,7,8} };
    ULONGLONG rh = 0;
    CHECK(pEvReg(&g1, nx_page, NULL, &rh) == ERROR_INVALID_PARAMETER,
          "H14L-12: EventRegister accepted NX callback");
    ULONG64 rh2 = 0;
    CHECK(pRegGuids(nx_page, NULL, &g1, 0, NULL, NULL, NULL, &rh2) == ERROR_INVALID_PARAMETER,
          "H14L-12: RegisterTraceGuidsW accepted NX callback");
    CHECK(pSetCb(&g1, nx_page) == ERROR_INVALID_PARAMETER,
          "H14L-12: SetTraceCallback accepted NX callback");

    /* Start a real-time session so OpenTraceW can validate callbacks and test ProcessTrace unwind */
    struct { MY_ETP p; WCHAR name[64]; } props;
    memset(&props, 0, sizeof(props));
    props.p.Wnode.BufferSize = sizeof(props);
    props.p.Wnode.Flags = 0x00020000; /* WNODE_FLAG_TRACED_GUID */
    props.p.LogFileMode = 0x00000100; /* EVENT_TRACE_REAL_TIME_MODE */
    props.p.LoggerNameOffset = (ULONG)offsetof(struct { MY_ETP p; WCHAR name[64]; }, name);
    WCHAR sess_name[48];
    swprintf(sess_name, 48, L"H14L12Sess_%lu", (unsigned long)GetCurrentProcessId());
    ULONG64 hSess = 0;
    ULONG st = pStart(&hSess, sess_name, &props);
    CHECK(st == ERROR_SUCCESS, "StartTraceW failed %lu", (unsigned long)st);
    if (st == ERROR_SUCCESS) {
        MY_EVENT_TRACE_LOGFILEW lf;
        memset(&lf, 0, sizeof(lf));
        lf.LoggerName = sess_name;
        lf.ProcessTraceMode = 0x00000100; /* REAL_TIME */
        lf.BufferCallback = nx_page;
        ULONG64 bad_ht = pOpen(&lf);
        /* Win11 26100 <evntrace.h> (S147-OPEN-2): INVALID_PROCESSTRACE_HANDLE is (TRACEHANDLE)(uintptr_t)-1 (0xFFFFFFFF on i386, ~0ULL on x64). */
        CHECK(bad_ht == (ULONG64)(uintptr_t)-1 && GetLastError() == ERROR_INVALID_PARAMETER,
              "H14L-12: OpenTraceW accepted NX BufferCallback");

        /* Now open valid trace, stop session so ProcessTrace runs 1 pass & calls BufferCallback, then longjmp out */
        memset(&lf, 0, sizeof(lf));
        lf.LoggerName = sess_name;
        lf.ProcessTraceMode = 0x00000100;
        lf.BufferCallback = (void *)etw_unwind_buf_cb;
        ULONG64 ht = pOpen(&lf);
        CHECK(ht != (ULONG64)(uintptr_t)-1, "OpenTraceW failed %lu", (unsigned long)GetLastError());

        /* Stop the session so ProcessTrace sees !any_rt_active and fires first_pass BufferCallback */
        /* Note: BufferCallback on first_pass runs for non-realtime, OR we write an event to fire BufferCallback! */
        if (ht != (ULONG64)(uintptr_t)-1) {
            typedef ULONG (WINAPI *pEnableTraceEx2_t)(ULONG64, const GUID *, ULONG, UCHAR, ULONGLONG, ULONGLONG, ULONG, void *);
            typedef ULONG (WINAPI *pEventWriteString_t)(ULONGLONG, UCHAR, ULONGLONG, LPCWSTR);
            pEnableTraceEx2_t pEnable = (pEnableTraceEx2_t)GetProcAddress(hAdv, "EnableTraceEx2");
            pEventWriteString_t pWriteStr = (pEventWriteString_t)GetProcAddress(hAdv, "EventWriteString");
            pEventUnregister_t pEvUnreg = (pEventUnregister_t)GetProcAddress(hAdv, "EventUnregister");
            ULONGLONG ph = 0;
            if (pEvReg(&g1, NULL, NULL, &ph) == ERROR_SUCCESS) {
                if (pEnable) pEnable(hSess, &g1, 1, 5, 0xFF, 0, 0, NULL);
                if (pWriteStr) pWriteStr(ph, 4, 1, L"hello");
                pEvUnreg(ph);
            }
            pCtrl(hSess, sess_name, &props, 1 /* EVENT_TRACE_CONTROL_STOP */);

            if (setjmp(g_etw_jb) == 0) {
                pProc(&ht, 1, NULL, NULL);
            }
            ULONG crc = pClose(ht);
            CHECK(crc == ERROR_SUCCESS,
                  "H14L-12: CloseTrace after longjmp out of ProcessTrace returned %lu (expected 0; 7007 = in_process leaked)",
                  (unsigned long)crc);
        } else {
            pCtrl(hSess, sess_name, &props, 1);
        }
    }
}

/* ================================================================== H14L-16 & H14L-52 (PowrProf) */
typedef BOOLEAN (WINAPI *pEnumPwrSchemes_t)(void *, LPARAM);
typedef DWORD (WINAPI *pPowerGetActiveScheme_t)(HKEY, GUID **);
typedef DWORD (WINAPI *pPowerRegSR_t)(DWORD, HANDLE, HANDLE *);
typedef DWORD (WINAPI *pPowerRegSet_t)(const GUID *, DWORD, HANDLE, HANDLE *);

typedef struct {
    void *Callback;
    void *Context;
} MY_DEV_NOTIFY_SUB;

static void test_h14l_powrprof(void *nx_page)
{
    HMODULE hPwr = LoadLibraryA("powrprof.dll");
    CHECK(hPwr != NULL, "LoadLibrary(powrprof.dll) failed");
    if (!hPwr) return;

    pEnumPwrSchemes_t pEnum = (pEnumPwrSchemes_t)GetProcAddress(hPwr, "EnumPwrSchemes");
    pPowerGetActiveScheme_t pGetAct = (pPowerGetActiveScheme_t)GetProcAddress(hPwr, "PowerGetActiveScheme");
    pPowerRegSR_t pRegSR = (pPowerRegSR_t)GetProcAddress(hPwr, "PowerRegisterSuspendResumeNotification");
    pPowerRegSet_t pRegSet = (pPowerRegSet_t)GetProcAddress(hPwr, "PowerSettingRegisterNotification");

    if (pEnum) {
        SetLastError(0);
        BOOLEAN ok = pEnum(nx_page, 0);
        CHECK(ok == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
              "H14L-16: EnumPwrSchemes accepted NX callback (ok=%d err=%lu)", ok, (unsigned long)GetLastError());
    }
    MY_DEV_NOTIFY_SUB sub = { nx_page, NULL };
    HANDLE hReg = NULL;
    if (pRegSR) {
        DWORD rc = pRegSR(2 /* DEVICE_NOTIFY_CALLBACK */, &sub, &hReg);
        CHECK(rc == ERROR_INVALID_PARAMETER,
              "H14L-16: PowerRegisterSuspendResumeNotification accepted NX callback (rc=%lu)", (unsigned long)rc);
    }
    if (pRegSet) {
        static const GUID guid_acdc = { 0x5d3e9a59, 0xe9d5, 0x4b00, {0xa6,0xbd,0xff,0x34,0xff,0x51,0x65,0x48} };
        DWORD rc = pRegSet(&guid_acdc, 2 /* DEVICE_NOTIFY_CALLBACK */, &sub, &hReg);
        CHECK(rc == ERROR_INVALID_PARAMETER,
              "H14L-16: PowerSettingRegisterNotification accepted NX callback (rc=%lu)", (unsigned long)rc);
    }
    if (pGetAct) {
        GUID *g = NULL;
        DWORD rc = pGetAct(NULL, &g);
        CHECK(rc == ERROR_SUCCESS && g != NULL, "H14L-52: PowerGetActiveScheme failed rc=%lu", (unsigned long)rc);
        if (g) LocalFree(g);
    }
    FreeLibrary(hPwr);
}

/* ================================================================== H14L-22 (Services) */
static void test_h14l_22_services(void *noaccess_page)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    CHECK(scm != NULL, "OpenSCManagerW failed %lu", (unsigned long)GetLastError());
    if (!scm) return;

    WCHAR sname[64];
    swprintf(sname, 64, L"tt_h14l22_%lu", (unsigned long)GetCurrentProcessId());
    SC_HANDLE svc = CreateServiceW(scm, sname, sname, SERVICE_ALL_ACCESS,
                                   SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                                   SERVICE_ERROR_NORMAL, L"C:\\windows\\system32\\cmd.exe",
                                   NULL, NULL, NULL, NULL, NULL);
    CHECK(svc != NULL, "CreateServiceW failed %lu", (unsigned long)GetLastError());
    if (svc) {
        SERVICE_DESCRIPTIONW d1 = { (LPWSTR)noaccess_page };
        SetLastError(0);
        CHECK(!ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &d1) &&
              GetLastError() == ERROR_INVALID_ADDRESS,
              "H14L-22: level 1 W bad description ptr err=%lu", (unsigned long)GetLastError());

        SERVICE_DESCRIPTIONA d1a = { (LPSTR)noaccess_page };
        SetLastError(0);
        CHECK(!ChangeServiceConfig2A(svc, SERVICE_CONFIG_DESCRIPTION, &d1a) &&
              GetLastError() == ERROR_INVALID_ADDRESS,
              "H14L-22: level 1 A bad description ptr err=%lu", (unsigned long)GetLastError());

        SERVICE_FAILURE_ACTIONSW fa;
        memset(&fa, 0, sizeof(fa));
        fa.lpRebootMsg = (LPWSTR)noaccess_page;
        SetLastError(0);
        CHECK(!ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa) &&
              GetLastError() == ERROR_INVALID_ADDRESS,
              "H14L-22: level 2 bad lpRebootMsg err=%lu", (unsigned long)GetLastError());

        /* Level 6 MULTI_SZ hitting NOACCESS guard page without double-NUL */
        char *two = (char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (two) {
            DWORD oldp = 0;
            VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp);
            WCHAR *tail = (WCHAR *)(two + 4096 - 16);
            for (int i = 0; i < 8; i++) tail[i] = L'X';
            SERVICE_REQUIRED_PRIVILEGES_INFOW priv = { tail };
            SetLastError(0);
            CHECK(!ChangeServiceConfig2W(svc, 6 /* SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO */, &priv) &&
                  GetLastError() == ERROR_INVALID_ADDRESS,
                  "H14L-22: level 6 unterminated MULTI_SZ err=%lu", (unsigned long)GetLastError());
            VirtualFree(two, 0, MEM_RELEASE);
        }

        DeleteService(svc);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

/* ================================================================== H14L-46 (Wevtapi) */
typedef struct {
    union {
        BOOL BooleanVal;
        INT8 SByteVal;
        INT16 Int16Val;
        INT32 Int32Val;
        INT64 Int64Val;
        BYTE ByteVal;
        UINT16 UInt16Val;
        UINT32 UInt32Val;
        UINT64 UInt64Val;
        float SingleVal;
        double DoubleVal;
        ULONGLONG FileTimeVal;
        LPCWSTR StringVal;
        LPCSTR AnsiStringVal;
        void *PtrVal;
    };
    DWORD Count;
    DWORD Type;
} MY_EVT_VARIANT;

typedef HANDLE (WINAPI *pEvtOpenChannelConfig_t)(HANDLE, LPCWSTR, DWORD);
typedef BOOL (WINAPI *pEvtGetChannelConfigProperty_t)(HANDLE, DWORD, DWORD, DWORD, MY_EVT_VARIANT *, DWORD *);
typedef BOOL (WINAPI *pEvtClose_t)(HANDLE);

static void test_h14l_46_wevtapi(void)
{
    HMODULE hEvt = LoadLibraryA("wevtapi.dll");
    CHECK(hEvt != NULL, "LoadLibrary(wevtapi.dll) failed");
    if (!hEvt) return;

    pEvtOpenChannelConfig_t pOpen = (pEvtOpenChannelConfig_t)GetProcAddress(hEvt, "EvtOpenChannelConfig");
    pEvtGetChannelConfigProperty_t pGet = (pEvtGetChannelConfigProperty_t)GetProcAddress(hEvt, "EvtGetChannelConfigProperty");
    pEvtClose_t pClose = (pEvtClose_t)GetProcAddress(hEvt, "EvtClose");
    HANDLE hCfg = pOpen ? pOpen(NULL, L"Application", 0) : NULL;
    CHECK(hCfg != NULL, "EvtOpenChannelConfig(Application) failed");
    if (hCfg && pGet) {
        BYTE buf[1024];
        memset(buf, 0xCC, sizeof(buf));
        DWORD used = 0;
        BOOL ok = pGet(hCfg, 9 /* EvtChannelLoggingConfigLogFilePath */, 0, sizeof(buf), (MY_EVT_VARIANT *)buf, &used);
        MY_EVT_VARIANT *v = (MY_EVT_VARIANT *)buf;
        CHECK(ok == TRUE, "EvtGetChannelConfigProperty failed %lu", (unsigned long)GetLastError());
        CHECK(v->Type == 1 /* EvtVarTypeString */ && v->StringVal != NULL, "expected string variant");
        CHECK(v->Count == 0, "H14L-46: write_variant_string leaked garbage Count=0x%08lx", (unsigned long)v->Count);
        pClose(hCfg);
    }
    FreeLibrary(hEvt);
}

/* ================================================================== H14L-53 (version.cpp) */
typedef DWORD (WINAPI *pGetFileVersionInfoSizeW_t)(LPCWSTR, DWORD *);
typedef DWORD (WINAPI *pGetFileVersionInfoSizeA_t)(LPCSTR, DWORD *);
typedef BOOL  (WINAPI *pGetFileVersionInfoW_t)(LPCWSTR, DWORD, DWORD, void *);
typedef BOOL  (WINAPI *pGetFileVersionInfoA_t)(LPCSTR, DWORD, DWORD, void *);
typedef DWORD (WINAPI *pVerFindFileW_t)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, UINT *, LPWSTR, UINT *);
typedef DWORD (WINAPI *pVerFindFileA_t)(DWORD, LPCSTR, LPCSTR, LPCSTR, LPSTR, UINT *, LPSTR, UINT *);
typedef DWORD (WINAPI *pVerInstallFileW_t)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, UINT *);
typedef DWORD (WINAPI *pVerInstallFileA_t)(DWORD, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPSTR, UINT *);

static void test_h14l_53_version(void *noaccess_page, void *ro_page)
{
    HMODULE hVer = LoadLibraryA("version.dll");
    CHECK(hVer != NULL, "LoadLibrary(version.dll) failed");
    if (!hVer) return;

    pGetFileVersionInfoSizeW_t pSzW = (pGetFileVersionInfoSizeW_t)GetProcAddress(hVer, "GetFileVersionInfoSizeW");
    pGetFileVersionInfoSizeA_t pSzA = (pGetFileVersionInfoSizeA_t)GetProcAddress(hVer, "GetFileVersionInfoSizeA");
    pGetFileVersionInfoW_t pInfoW = (pGetFileVersionInfoW_t)GetProcAddress(hVer, "GetFileVersionInfoW");
    pGetFileVersionInfoA_t pInfoA = (pGetFileVersionInfoA_t)GetProcAddress(hVer, "GetFileVersionInfoA");
    pVerFindFileW_t pFindW = (pVerFindFileW_t)GetProcAddress(hVer, "VerFindFileW");
    pVerFindFileA_t pFindA = (pVerFindFileA_t)GetProcAddress(hVer, "VerFindFileA");
    pVerInstallFileW_t pInstW = (pVerInstallFileW_t)GetProcAddress(hVer, "VerInstallFileW");
    pVerInstallFileA_t pInstA = (pVerInstallFileA_t)GetProcAddress(hVer, "VerInstallFileA");

    DWORD dummy = 0;
    CHECK(pSzW(L"kernel32.dll", (DWORD *)noaccess_page) == 0, "H14L-53: GetFileVersionInfoSizeW bad handle");
    CHECK(pSzW((LPCWSTR)noaccess_page, &dummy) == 0, "H14L-53: GetFileVersionInfoSizeW bad file");
    CHECK(pSzA((LPCSTR)noaccess_page, &dummy) == 0, "H14L-53: GetFileVersionInfoSizeA bad file");
    CHECK(pInfoW(L"kernel32.dll", 0, 4096, ro_page) == FALSE, "H14L-53: GetFileVersionInfoW RO buffer");
    CHECK(pInfoA((LPCSTR)noaccess_page, 0, 4096, ro_page) == FALSE, "H14L-53: GetFileVersionInfoA bad file");

    WCHAR cbuf[MAX_PATH], dbuf[MAX_PATH];
    UINT cl = MAX_PATH, dl = MAX_PATH;
    CHECK(pFindW(0, (LPCWSTR)noaccess_page, NULL, NULL, cbuf, &cl, dbuf, &dl) == 0, "H14L-53: VerFindFileW bad file");
    CHECK(pFindW(0, L"kernel32.dll", (LPCWSTR)noaccess_page, NULL, cbuf, &cl, dbuf, &dl) == 0, "H14L-53: VerFindFileW bad windir");
    char acbuf[MAX_PATH], adbuf[MAX_PATH];
    cl = MAX_PATH; dl = MAX_PATH;
    CHECK(pFindA(0, (LPCSTR)noaccess_page, NULL, NULL, acbuf, &cl, adbuf, &dl) == 0, "H14L-53: VerFindFileA bad file");

    UINT tl = MAX_PATH;
    CHECK(pInstW(0, L"a.dll", L"b.dll", (LPCWSTR)noaccess_page, L"C:\\", NULL, cbuf, &tl) != 0, "H14L-53: VerInstallFileW bad srcdir");
    tl = MAX_PATH;
    CHECK(pInstA(0, "a.dll", "b.dll", (LPCSTR)noaccess_page, "C:\\", NULL, acbuf, &tl) != 0, "H14L-53: VerInstallFileA bad srcdir");

    FreeLibrary(hVer);
}

/* ================================================================== H14L-44, H14L-45, H14L-57 (wbemdisp) */
static const GUID MY_CLSID_SWbemLocator = { 0x76a64158, 0xcb41, 0x11d1, {0x8b,0x02,0x00,0x60,0x08,0x06,0xd9,0xb6} };
static const GUID MY_IID_ISWbemLocator  = { 0x76a6415b, 0xcb41, 0x11d1, {0x8b,0x02,0x00,0x60,0x08,0x06,0xd9,0xb6} };
static const GUID MY_IID_IWbemContext   = { 0x44aca674, 0xe8fc, 0x11d0, {0xa0,0x7c,0x00,0xc0,0x4f,0xb6,0x88,0x20} };

/* Minimal vtable structs matching wbemdisp.cpp */
typedef struct MyISWbemObjectSetVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get__NewEnum)(void *, IUnknown **);
    HRESULT (WINAPI *Item)(void *, BSTR, LONG, void **);
    HRESULT (WINAPI *get_Count)(void *, LONG *);
    HRESULT (WINAPI *get_Security_)(void *, void **);
    HRESULT (WINAPI *ItemIndex)(void *, LONG, void **);
} MyISWbemObjectSetVtbl;
typedef struct { MyISWbemObjectSetVtbl *lpVtbl; } MyISWbemObjectSet;

typedef struct MyISWbemObjectVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *Put_)(void *, LONG, IDispatch *, void **);
    HRESULT (WINAPI *PutAsync_)(void *, IDispatch *, LONG, IDispatch *, IDispatch *);
    HRESULT (WINAPI *Delete_)(void *, LONG, IDispatch *);
    HRESULT (WINAPI *DeleteAsync_)(void *, IDispatch *, LONG, IDispatch *, IDispatch *);
    HRESULT (WINAPI *Instances_)(void *, LONG, IDispatch *, MyISWbemObjectSet **);
    HRESULT (WINAPI *InstancesAsync_)(void *, IDispatch *, LONG, IDispatch *, IDispatch *);
    HRESULT (WINAPI *Subclasses_)(void *, LONG, IDispatch *, MyISWbemObjectSet **);
    HRESULT (WINAPI *SubclassesAsync_)(void *, IDispatch *, LONG, IDispatch *, IDispatch *);
    HRESULT (WINAPI *Associators_)(void *, BSTR, BSTR, BSTR, BSTR, VARIANT_BOOL, VARIANT_BOOL, BSTR, BSTR, LONG, IDispatch *, MyISWbemObjectSet **);
    HRESULT (WINAPI *AssociatorsAsync_)(void *, IDispatch *, BSTR, BSTR, BSTR, BSTR, VARIANT_BOOL, VARIANT_BOOL, BSTR, BSTR, LONG, IDispatch *, IDispatch *);
    HRESULT (WINAPI *References_)(void *, BSTR, BSTR, VARIANT_BOOL, VARIANT_BOOL, BSTR, LONG, IDispatch *, MyISWbemObjectSet **);
    HRESULT (WINAPI *ReferencesAsync_)(void *, IDispatch *, BSTR, BSTR, VARIANT_BOOL, VARIANT_BOOL, BSTR, LONG, IDispatch *, IDispatch *);
    HRESULT (WINAPI *ExecMethod_)(void *, BSTR, IDispatch *, LONG, IDispatch *, void **);
    HRESULT (WINAPI *ExecMethodAsync_)(void *, IDispatch *, BSTR, IDispatch *, LONG, IDispatch *, IDispatch *);
    HRESULT (WINAPI *Clone_)(void *, void **);
    HRESULT (WINAPI *GetObjectText_)(void *, LONG, BSTR *);
    HRESULT (WINAPI *SpawnDerivedClass_)(void *, LONG, void **);
    HRESULT (WINAPI *SpawnInstance_)(void *, LONG, void **);
} MyISWbemObjectVtbl;
typedef struct { MyISWbemObjectVtbl *lpVtbl; } MyISWbemObject;

typedef struct MyISWbemServicesVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *Get)(void *, BSTR, LONG, IDispatch *, MyISWbemObject **);
    HRESULT (WINAPI *GetAsync)(void *, IDispatch *, BSTR, LONG, IDispatch *, IDispatch *);
    HRESULT (WINAPI *Delete)(void *, BSTR, LONG, IDispatch *);
    HRESULT (WINAPI *DeleteAsync)(void *, IDispatch *, BSTR, LONG, IDispatch *, IDispatch *);
    HRESULT (WINAPI *InstancesOf)(void *, BSTR, LONG, IDispatch *, MyISWbemObjectSet **);
    HRESULT (WINAPI *InstancesOfAsync)(void *, IDispatch *, BSTR, LONG, IDispatch *, IDispatch *);
    HRESULT (WINAPI *SubclassesOf)(void *, BSTR, LONG, IDispatch *, MyISWbemObjectSet **);
    HRESULT (WINAPI *SubclassesOfAsync)(void *, IDispatch *, BSTR, LONG, IDispatch *, IDispatch *);
    HRESULT (WINAPI *ExecQuery)(void *, BSTR, BSTR, LONG, IDispatch *, MyISWbemObjectSet **);
} MyISWbemServicesVtbl;
typedef struct { MyISWbemServicesVtbl *lpVtbl; } MyISWbemServices;

typedef struct MyISWbemLocatorVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *ConnectServer)(void *, BSTR, BSTR, BSTR, BSTR, BSTR, BSTR, LONG, IDispatch *, MyISWbemServices **);
} MyISWbemLocatorVtbl;
typedef struct { MyISWbemLocatorVtbl *lpVtbl; } MyISWbemLocator;

/* Dirty foreign IDispatch whose QI writes garbage to *ppv and returns E_NOINTERFACE */
static HRESULT WINAPI dirty_qi(IDispatch *self, REFIID riid, void **ppv) {
    (void)self; (void)riid;
    *ppv = (void *)(uintptr_t)0xDEAD0001u;
    return E_NOINTERFACE;
}
static ULONG WINAPI dirty_addref(IDispatch *self) { (void)self; return 2; }
static ULONG WINAPI dirty_release(IDispatch *self) { (void)self; return 1; }
static HRESULT WINAPI dirty_gtic(IDispatch *s, UINT *n) { (void)s; *n = 0; return S_OK; }
static HRESULT WINAPI dirty_gti(IDispatch *s, UINT i, LCID l, ITypeInfo **t) { (void)s;(void)i;(void)l;(void)t; return E_NOTIMPL; }
static HRESULT WINAPI dirty_gid(IDispatch *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)s;(void)r;(void)n;(void)c;(void)l;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI dirty_inv(IDispatch *s, DISPID d, REFIID r, LCID l, WORD w, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a) { (void)s;(void)d;(void)r;(void)l;(void)w;(void)p;(void)v;(void)e;(void)a; return E_NOTIMPL; }

static IDispatchVtbl g_dirty_vtbl = { dirty_qi, dirty_addref, dirty_release, dirty_gtic, dirty_gti, dirty_gid, dirty_inv };
static IDispatch g_dirty_disp = { &g_dirty_vtbl };

/* Foreign IWbemContext whose Release raises SEH to verify guarded release */
static int g_foreign_ctx_released = 0;
static HRESULT WINAPI fctx_qi(IUnknown *s, REFIID r, void **p) { (void)s;(void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fctx_ar(IUnknown *s) { (void)s; return 2; }
static ULONG WINAPI fctx_rel(IUnknown *s) { (void)s; g_foreign_ctx_released++; RaiseException(0xE0001445, 0, 0, NULL); return 1; }
static IUnknownVtbl g_fctx_vtbl = { fctx_qi, fctx_ar, fctx_rel };
static IUnknown g_fctx_obj = { &g_fctx_vtbl };

static HRESULT WINAPI good_qi(IDispatch *self, REFIID riid, void **ppv) {
    (void)self;
    if (IsEqualGUID(riid, &MY_IID_IWbemContext)) { *ppv = &g_fctx_obj; return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static IDispatchVtbl g_good_vtbl = { good_qi, dirty_addref, dirty_release, dirty_gtic, dirty_gti, dirty_gid, dirty_inv };
static IDispatch g_good_disp = { &g_good_vtbl };

static void test_h14l_wbemdisp(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    BOOL need_uninit = SUCCEEDED(hr);

    MyISWbemLocator *loc = NULL;
    hr = CoCreateInstance(&MY_CLSID_SWbemLocator, NULL, CLSCTX_INPROC_SERVER, &MY_IID_ISWbemLocator, (void **)&loc);
    CHECK(SUCCEEDED(hr) && loc != NULL, "CoCreateInstance(SWbemLocator) failed 0x%08lx", (unsigned long)hr);
    if (!loc) { if (need_uninit) CoUninitialize(); return; }

    BSTR ns = SysAllocString(L"root\\cimv2");
    MyISWbemServices *svc = NULL;
    hr = loc->lpVtbl->ConnectServer(loc, NULL, ns, NULL, NULL, NULL, NULL, 0, NULL, &svc);
    SysFreeString(ns);
    CHECK(SUCCEEDED(hr) && svc != NULL, "ConnectServer failed 0x%08lx", (unsigned long)hr);
    if (!svc) { loc->lpVtbl->Release(loc); if (need_uninit) CoUninitialize(); return; }

    /* H14L-45: dirty QI writing garbage *ppv on E_NOINTERFACE must not crash */
    BSTR os_cls = SysAllocString(L"Win32_OperatingSystem");
    MyISWbemObject *obj = NULL;
    hr = svc->lpVtbl->Get(svc, os_cls, 0, &g_dirty_disp, &obj);
    CHECK(SUCCEEDED(hr) && obj != NULL, "H14L-45: Get with dirty foreign IDispatch failed 0x%08lx", (unsigned long)hr);
    if (obj) obj->lpVtbl->Release(obj);

    /* H14L-45: foreign IWbemContext whose Release raises SEH must be caught cleanly */
    obj = NULL;
    g_foreign_ctx_released = 0;
    hr = svc->lpVtbl->Get(svc, os_cls, 0, &g_good_disp, &obj);
    CHECK(SUCCEEDED(hr) && obj != NULL && g_foreign_ctx_released == 1,
          "H14L-45: foreign IWbemContext guarded Release failed (hr=0x%08lx rel=%d)", (unsigned long)hr, g_foreign_ctx_released);
    if (obj) obj->lpVtbl->Release(obj);

    /* H14L-44: ExecQuery -> ItemIndex(0) -> Instances_ & Clone_ -> Instances_ */
    BSTR wql = SysAllocString(L"SELECT * FROM Win32_OperatingSystem");
    MyISWbemObjectSet *set = NULL;
    hr = svc->lpVtbl->ExecQuery(svc, wql, NULL, 0, NULL, &set);
    SysFreeString(wql);
    CHECK(SUCCEEDED(hr) && set != NULL, "ExecQuery failed 0x%08lx", (unsigned long)hr);
    if (set) {
        MyISWbemObject *item = NULL;
        hr = set->lpVtbl->ItemIndex(set, 0, (void **)&item);
        CHECK(SUCCEEDED(hr) && item != NULL, "ItemIndex(0) failed 0x%08lx", (unsigned long)hr);
        if (item) {
            MyISWbemObjectSet *assocs = NULL;
            hr = item->lpVtbl->Associators_(item, NULL, NULL, NULL, NULL, 0, 0, NULL, NULL, 0, NULL, &assocs);
            CHECK(SUCCEEDED(hr) && assocs != NULL,
                  "H14L-44: SWbemObject from ObjectSet dropped IWbemServices* (Associators_ hr=0x%08lx)", (unsigned long)hr);
            if (assocs) assocs->lpVtbl->Release(assocs);

            MyISWbemObject *cloned = NULL;
            hr = item->lpVtbl->Clone_(item, (void **)&cloned);
            CHECK(SUCCEEDED(hr) && cloned != NULL, "Clone_ failed 0x%08lx", (unsigned long)hr);
            if (cloned) {
                MyISWbemObjectSet *assocs2 = NULL;
                hr = cloned->lpVtbl->Associators_(cloned, NULL, NULL, NULL, NULL, 0, 0, NULL, NULL, 0, NULL, &assocs2);
                CHECK(SUCCEEDED(hr) && assocs2 != NULL,
                      "H14L-44: Clone_ dropped IWbemServices* (Associators_ hr=0x%08lx)", (unsigned long)hr);
                if (assocs2) assocs2->lpVtbl->Release(assocs2);
                cloned->lpVtbl->Release(cloned);
            }
            item->lpVtbl->Release(item);
        }
        set->lpVtbl->Release(set);
    }

    /* H14L-57: SWbemServices::Invoke missing DISPIDs (SubclassesOf=7, ExecNotificationQuery=15) */
    {
        LPOLESTR nm = (LPOLESTR)L"SubclassesOf";
        DISPID id = -1;
        hr = svc->lpVtbl->GetIDsOfNames(svc, &IID_NULL, &nm, 1, 0, &id);
        CHECK(SUCCEEDED(hr) && id == 7, "GetIDsOfNames(SubclassesOf) failed");
        DISPPARAMS dp = { NULL, NULL, 0, 0 };
        VARIANT vr; VariantInit(&vr);
        hr = svc->lpVtbl->Invoke(svc, id, &IID_NULL, 0, DISPATCH_METHOD, &dp, &vr, NULL, NULL);
        CHECK(hr != DISP_E_MEMBERNOTFOUND && SUCCEEDED(hr),
              "H14L-57: SWbemServices::Invoke(SubclassesOf) hr=0x%08lx", (unsigned long)hr);
        VariantClear(&vr);
    }

    /* H14L-57: SWbemObject::Invoke missing DISPIDs (Instances_=5) & dynamic method (__SystemSecurity::GetSD) */
    {
        MyISWbemObject *os_obj = NULL;
        if (SUCCEEDED(svc->lpVtbl->Get(svc, os_cls, 0, NULL, &os_obj)) && os_obj) {
            LPOLESTR nm = (LPOLESTR)L"Instances_";
            DISPID id = -1;
            hr = os_obj->lpVtbl->GetIDsOfNames(os_obj, &IID_NULL, &nm, 1, 0, &id);
            CHECK(SUCCEEDED(hr) && id == 5, "GetIDsOfNames(Instances_) failed");
            DISPPARAMS dp = { NULL, NULL, 0, 0 };
            VARIANT vr; VariantInit(&vr);
            hr = os_obj->lpVtbl->Invoke(os_obj, id, &IID_NULL, 0, DISPATCH_METHOD, &dp, &vr, NULL, NULL);
            CHECK(hr != DISP_E_MEMBERNOTFOUND && SUCCEEDED(hr) && vr.vt == VT_DISPATCH,
                  "H14L-57: SWbemObject::Invoke(Instances_) hr=0x%08lx vt=%u", (unsigned long)hr, vr.vt);
            VariantClear(&vr);
            os_obj->lpVtbl->Release(os_obj);
        }

        BSTR ss_cls = SysAllocString(L"__SystemSecurity");
        MyISWbemObject *ss_obj = NULL;
        if (SUCCEEDED(svc->lpVtbl->Get(svc, ss_cls, 0, NULL, &ss_obj)) && ss_obj) {
            LPOLESTR nm = (LPOLESTR)L"GetSD";
            DISPID id = -1;
            hr = ss_obj->lpVtbl->GetIDsOfNames(ss_obj, &IID_NULL, &nm, 1, 0, &id);
            CHECK(SUCCEEDED(hr) && id >= 0x2000, "GetIDsOfNames(GetSD) failed hr=0x%08lx id=%ld", (unsigned long)hr, (long)id);
            if (SUCCEEDED(hr)) {
                DISPPARAMS dp = { NULL, NULL, 0, 0 };
                VARIANT vr; VariantInit(&vr);
                hr = ss_obj->lpVtbl->Invoke(ss_obj, id, &IID_NULL, 0, DISPATCH_METHOD, &dp, &vr, NULL, NULL);
                CHECK(hr != (HRESULT)0x80041055 && hr != DISP_E_MEMBERNOTFOUND && SUCCEEDED(hr),
                      "H14L-57: SWbemObject::Invoke dynamic method GetSD failed hr=0x%08lx", (unsigned long)hr);
                VariantClear(&vr);
            }
            ss_obj->lpVtbl->Release(ss_obj);
        }
        SysFreeString(ss_cls);
    }

    SysFreeString(os_cls);
    svc->lpVtbl->Release(svc);
    loc->lpVtbl->Release(loc);
    if (need_uninit) CoUninitialize();
}

int main(void)
{
    void *nx_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    void *noaccess_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(nx_page && noaccess_page && ro_page, "VirtualAlloc helpers failed");
    if (!nx_page || !noaccess_page || !ro_page) return 1;

    HMODULE hCab = LoadLibraryA("cabinet.dll");
    if (hCab) {
        test_h14l_8_fci_reentrant_destroy(hCab);
        test_h14l_28_cab_acp_names(hCab);
        FreeLibrary(hCab);
    } else {
        CHECK(0, "LoadLibrary(cabinet.dll) failed");
    }

    test_h14l_msi();
    test_h14l_etw(nx_page);
    test_h14l_powrprof(nx_page);
    test_h14l_22_services(noaccess_page);
    test_h14l_46_wevtapi();
    test_h14l_53_version(noaccess_page, ro_page);
    test_h14l_wbemdisp();

    VirtualFree(nx_page, 0, MEM_RELEASE);
    VirtualFree(noaccess_page, 0, MEM_RELEASE);
    VirtualFree(ro_page, 0, MEM_RELEASE);

    if (g_failures == 0) {
        printf("TEST_H14L_SVCMSI_1440 OK\n");
        return 0;
    }
    printf("TEST_H14L_SVCMSI_1440 FAILED (%d)\n", g_failures);
    return 1;
}
