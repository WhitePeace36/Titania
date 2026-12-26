/*
 * Regression tests for Hunt-14 P6C DB/MSI/TaskSchd/Spooler batch:
 *   - H14P6C-10: odbccp32!SQLConfigDataSourceW/A SEH unwind (UnwindUndo restores
 *     config mode + unloads setup DLL) and guest-addressable ANSI staging for
 *     ConfigDSN fallback on non-LAA i386
 *   - H14P6C-15 / H14P6C-16: smoke/round-trip coverage across odbc32, esent,
 *     winsqlite3, winspool, and msi refactored non-throwing/intrusive-ref paths
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

/* ---- Cross-arch SEH helper ---- */
struct seh_ctx {
    DWORD code;
};

#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    volatile int caught = 0;
    volatile struct seh_frame32 f;
    f.prev = (struct seh_frame32 *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.ctx = ctx;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* ---- Exported ANSI ODBC setup callback (runs from copied .dll with EntryPoint=0; NO CRT calls!) ---- */
typedef BOOL (WINAPI *pfn_SQLGetConfigMode)(WORD *);
typedef BOOL (WINAPI *pfn_SQLSetConfigMode)(WORD);
typedef BOOL (WINAPI *pfn_SQLConfigDataSourceW)(HWND, WORD, LPCWSTR, LPCWSTR);
typedef BOOL (WINAPI *pfn_SQLConfigDataSourceA)(HWND, WORD, LPCSTR, LPCSTR);

__declspec(dllexport) BOOL WINAPI ConfigDSN(HWND hwnd, WORD req, LPCSTR drv, LPCSTR attr)
{
    (void)hwnd;
    if (req != 1 /* ODBC_ADD_DSN */ || !drv || !attr) return FALSE;
#ifndef __x86_64__
    /* On non-LAA i386, pointers staged for guest callbacks must lie below 0x7FFEFFFF */
    if ((uintptr_t)drv >= 0x7FFF0000u || (uintptr_t)attr >= 0x7FFF0000u) return FALSE;
#endif
    /* Verify clamped Win32 API accepts both pointers */
    if (CompareStringA(LOCALE_INVARIANT, 0, drv, -1, "TitaniaH14Drv", -1) != CSTR_EQUAL &&
        CompareStringA(LOCALE_INVARIANT, 0, drv, -1, "TitaniaH14LongDriverName24", -1) != CSTR_EQUAL)
        return FALSE;

    /* Verify config mode was switched to ODBC_SYSTEM_DSN (2) */
    HMODULE hcp = GetModuleHandleA("odbccp32.dll");
    if (!hcp) return FALSE;
    pfn_SQLGetConfigMode pGetMode = (pfn_SQLGetConfigMode)GetProcAddress(hcp, "SQLGetConfigMode");
    if (!pGetMode) return FALSE;
    WORD mode = 0xFFFFu;
    if (!pGetMode(&mode) || mode != 2 /* ODBC_SYSTEM_DSN */) return FALSE;

    /* Walk double-NUL attribute list looking for ACTION=OK or ACTION=RAISE */
    BOOL saw_dsn = FALSE;
    BOOL do_raise = FALSE;
    BOOL do_ok = FALSE;
    const char *p = attr;
    while (*p) {
        if (CompareStringA(LOCALE_INVARIANT, 0, p, -1, "DSN=MyDsn", -1) == CSTR_EQUAL)
            saw_dsn = TRUE;
        else if (CompareStringA(LOCALE_INVARIANT, 0, p, -1, "ACTION=OK", -1) == CSTR_EQUAL)
            do_ok = TRUE;
        else if (CompareStringA(LOCALE_INVARIANT, 0, p, -1, "ACTION=RAISE", -1) == CSTR_EQUAL)
            do_raise = TRUE;
        p += lstrlenA(p) + 1;
    }
    if (!saw_dsn) return FALSE;
    if (do_raise) {
        RaiseException(0xE0001440u, 0, 0, NULL);
    }
    return do_ok ? TRUE : FALSE;
}

static BOOL make_setup_dll_from_self(WCHAR *out_path, DWORD out_cap)
{
    WCHAR self[MAX_PATH], tmpdir[MAX_PATH];
    if (!GetModuleFileNameW(NULL, self, MAX_PATH)) return FALSE;
    if (!GetTempPathW(MAX_PATH, tmpdir)) return FALSE;
    _snwprintf(out_path, out_cap, L"%sh14_p6c_odbc_setup_%lu.dll", tmpdir, (unsigned long)GetCurrentProcessId());
    out_path[out_cap - 1] = 0;

    HANDLE hIn = CreateFileW(self, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hIn == INVALID_HANDLE_VALUE) return FALSE;
    DWORD sz = GetFileSize(hIn, NULL);
    if (sz == INVALID_FILE_SIZE || sz < 4096 || sz > (16u << 20)) { CloseHandle(hIn); return FALSE; }
    BYTE *buf = (BYTE *)malloc(sz);
    if (!buf) { CloseHandle(hIn); return FALSE; }
    DWORD got = 0;
    BOOL ok = ReadFile(hIn, buf, sz, &got, NULL) && got == sz;
    CloseHandle(hIn);
    if (!ok) { free(buf); return FALSE; }

    /* Patch copied PE into a DllMain-less DLL (IMAGE_FILE_DLL, EntryPoint = 0) */
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)buf;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || (DWORD)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > sz) {
        free(buf);
        return FALSE;
    }
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(buf + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) { free(buf); return FALSE; }
    nt->FileHeader.Characteristics |= IMAGE_FILE_DLL;
    nt->OptionalHeader.AddressOfEntryPoint = 0;

    HANDLE hOut = CreateFileW(out_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hOut == INVALID_HANDLE_VALUE) { free(buf); return FALSE; }
    DWORD wr = 0;
    ok = WriteFile(hOut, buf, sz, &wr, NULL) && wr == sz;
    CloseHandle(hOut);
    free(buf);
    return ok;
}

struct cfg_w_args {
    pfn_SQLConfigDataSourceW fn;
    WORD req;
    LPCWSTR drv;
    LPCWSTR attr;
    BOOL res;
};
static void invoke_cfg_w(void *p)
{
    struct cfg_w_args *a = (struct cfg_w_args *)p;
    a->res = a->fn(NULL, a->req, a->drv, a->attr);
}

struct cfg_a_args {
    pfn_SQLConfigDataSourceA fn;
    WORD req;
    LPCSTR drv;
    LPCSTR attr;
    BOOL res;
};
static void invoke_cfg_a(void *p)
{
    struct cfg_a_args *a = (struct cfg_a_args *)p;
    a->res = a->fn(NULL, a->req, a->drv, a->attr);
}

static SIZE_T heap_busy_bytes(void)
{
    HANDLE hp = GetProcessHeap();
    SIZE_T total = 0;
    PROCESS_HEAP_ENTRY e;
    memset(&e, 0, sizeof(e));
    if (HeapLock(hp)) {
        while (HeapWalk(hp, &e)) {
            if (e.wFlags & PROCESS_HEAP_ENTRY_BUSY) total += e.cbData;
        }
        HeapUnlock(hp);
    }
    return total;
}

static void test_odbc_config_dsn_seh_and_scratch(void)
{
    HMODULE hcp = LoadLibraryA("odbccp32.dll");
    CHECK(hcp != NULL, "LoadLibraryA(odbccp32.dll) failed err=%lu", (unsigned long)GetLastError());
    if (!hcp) return;
    pfn_SQLGetConfigMode pGetMode = (pfn_SQLGetConfigMode)GetProcAddress(hcp, "SQLGetConfigMode");
    pfn_SQLSetConfigMode pSetMode = (pfn_SQLSetConfigMode)GetProcAddress(hcp, "SQLSetConfigMode");
    pfn_SQLConfigDataSourceW pCfgW = (pfn_SQLConfigDataSourceW)GetProcAddress(hcp, "SQLConfigDataSourceW");
    pfn_SQLConfigDataSourceA pCfgA = (pfn_SQLConfigDataSourceA)GetProcAddress(hcp, "SQLConfigDataSource");
    CHECK(pGetMode && pSetMode && pCfgW && pCfgA, "odbccp32 exports missing");
    if (!pGetMode || !pSetMode || !pCfgW || !pCfgA) return;

    WCHAR dll_path[MAX_PATH] = {0};
    CHECK(make_setup_dll_from_self(dll_path, MAX_PATH), "make_setup_dll_from_self failed");
    if (!dll_path[0]) return;

    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\ODBC\\ODBCINST.INI\\TitaniaH14Drv",
                              0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW failed rc=%ld", rc);
    if (rc != ERROR_SUCCESS || !hk) { DeleteFileW(dll_path); return; }
    DWORD cb = (DWORD)((lstrlenW(dll_path) + 1) * sizeof(WCHAR));
    rc = RegSetValueExW(hk, L"Setup", 0, REG_SZ, (const BYTE *)dll_path, cb);
    RegCloseKey(hk);
    CHECK(rc == ERROR_SUCCESS, "RegSetValueExW(Setup) failed rc=%ld", rc);

    /* Subtest A: normal SQLConfigDataSourceW -> ANSI ConfigDSN (verifies GuestScratch + mode restore + unload) */
    CHECK(pSetMode(0 /* ODBC_BOTH_DSN */) == TRUE, "SQLSetConfigMode(0) failed");
    BOOL ok = pCfgW(NULL, 4 /* ODBC_ADD_SYS_DSN */, L"TitaniaH14Drv", L"DSN=MyDsn\0ACTION=OK\0");
    CHECK(ok == TRUE, "SQLConfigDataSourceW(ACTION=OK) returned FALSE (guest scratch or mode check failed)");
    WORD mode = 0xFFFFu;
    CHECK(pGetMode(&mode) == TRUE && mode == 0, "config mode after normal W call: got %u want 0", mode);
    CHECK(GetModuleHandleW(dll_path) == NULL, "setup DLL still loaded after normal W call");

    /* Subtest B: SEH unwind out of ConfigDSN via SQLConfigDataSourceW (repeated 3x) */
    for (int i = 0; i < 3; i++) {
        CHECK(pSetMode(1 /* ODBC_USER_DSN */) == TRUE, "SQLSetConfigMode(1) failed iter=%d", i);
        struct cfg_w_args wa = { pCfgW, 4 /* ODBC_ADD_SYS_DSN */, L"TitaniaH14Drv", L"DSN=MyDsn\0ACTION=RAISE\0", FALSE };
        struct seh_ctx sctx = {0};
        int caught = seh_call(invoke_cfg_w, &wa, &sctx);
        CHECK(caught == 1 && sctx.code == 0xE0001440u,
              "W SEH unwind iter=%d: caught=%d code=0x%08lx", i, caught, (unsigned long)sctx.code);
        mode = 0xFFFFu;
        CHECK(pGetMode(&mode) == TRUE && mode == 1,
              "H14P6C-10: config mode leaked after SEH unwind iter=%d: got %u want 1", i, mode);
        CHECK(GetModuleHandleW(dll_path) == NULL,
              "H14P6C-10: setup DLL refcount leaked after SEH unwind iter=%d", i);
    }

    /* Subtest B2: >1024-byte attribute list repeated 16x (verifies zero guest-heap leak on overflow SEH unwind) */
    {
        static WCHAR big_attr[1300];
        size_t pos = 0;
        const WCHAR *s1 = L"DSN=MyDsn";
        while (*s1) big_attr[pos++] = *s1++;
        big_attr[pos++] = 0;
        const WCHAR *p2 = L"PAD=";
        while (*p2) big_attr[pos++] = *p2++;
        for (int k = 0; k < 1100; k++) big_attr[pos++] = L'A';
        big_attr[pos++] = 0;
        const WCHAR *s3 = L"ACTION=RAISE";
        while (*s3) big_attr[pos++] = *s3++;
        big_attr[pos++] = 0;
        big_attr[pos++] = 0;

        /* Warmup 1 iteration then verify ProcessHeap busy bytes don't leak across 16 overflow SEH unwinds */
        CHECK(pSetMode(1) == TRUE, "SQLSetConfigMode(1) failed before big-attr warmup");
        struct cfg_w_args bwa = { pCfgW, 4 /* ODBC_ADD_SYS_DSN */, L"TitaniaH14Drv", big_attr, FALSE };
        struct seh_ctx bctx = {0};
        int bcaught = seh_call(invoke_cfg_w, &bwa, &bctx);
        CHECK(bcaught == 1 && bctx.code == 0xE0001440u,
              "big-attr warmup SEH unwind: caught=%d code=0x%08lx", bcaught, (unsigned long)bctx.code);
        SIZE_T before = heap_busy_bytes();
        for (int iter = 0; iter < 16; iter++) {
            CHECK(pSetMode(1) == TRUE, "SQLSetConfigMode(1) failed before big-attr iter=%d", iter);
            bctx.code = 0;
            bcaught = seh_call(invoke_cfg_w, &bwa, &bctx);
            CHECK(bcaught == 1 && bctx.code == 0xE0001440u,
                  "big-attr SEH unwind iter=%d: caught=%d code=0x%08lx", iter, bcaught, (unsigned long)bctx.code);
            mode = 0xFFFFu;
            CHECK(pGetMode(&mode) == TRUE && mode == 1,
                  "H14P6C-10: config mode leaked after big-attr SEH unwind iter=%d: got %u want 1", iter, mode);
            CHECK(GetModuleHandleW(dll_path) == NULL,
                  "H14P6C-10: setup DLL leaked after big-attr SEH unwind iter=%d", iter);
        }
        SIZE_T after = heap_busy_bytes();
        /* 16 iterations x >1024B would leak >16 KiB if either gs.ptr or u->guest_buf leaked */
        CHECK(after <= before + 4096u,
              "H14P6C-10: guest heap leaked across 16 overflow SEH unwinds: before=%zu after=%zu",
              (size_t)before, (size_t)after);
    }

    /* Subtest C2: ANSI SQLConfigDataSource with >15-char driver name (non-SSO std::string) SEH unwind */
    {
        HKEY hk2 = NULL;
        LONG rc2 = RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\ODBC\\ODBCINST.INI\\TitaniaH14LongDriverName24",
                                   0, NULL, 0, KEY_WRITE, NULL, &hk2, NULL);
        CHECK(rc2 == ERROR_SUCCESS && hk2 != NULL, "RegCreateKeyExW(long drv) failed rc=%ld", rc2);
        if (rc2 == ERROR_SUCCESS && hk2) {
            RegSetValueExW(hk2, L"Setup", 0, REG_SZ, (const BYTE *)dll_path, cb);
            RegCloseKey(hk2);
            CHECK(pSetMode(1) == TRUE, "SQLSetConfigMode(1) failed before long-drv A unwind");
            struct cfg_a_args laa = { pCfgA, 4 /* ODBC_ADD_SYS_DSN */, "TitaniaH14LongDriverName24", "DSN=MyDsn\0ACTION=RAISE\0", FALSE };
            struct seh_ctx lctx = {0};
            int lcaught = seh_call(invoke_cfg_a, &laa, &lctx);
            CHECK(lcaught == 1 && lctx.code == 0xE0001440u,
                  "long-drv A SEH unwind: caught=%d code=0x%08lx", lcaught, (unsigned long)lctx.code);
            mode = 0xFFFFu;
            CHECK(pGetMode(&mode) == TRUE && mode == 1,
                  "H14P6C-10: config mode leaked after long-drv A SEH unwind: got %u want 1", mode);
            CHECK(GetModuleHandleW(dll_path) == NULL,
                  "H14P6C-10: setup DLL leaked after long-drv A SEH unwind");
            RegDeleteKeyW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\ODBC\\ODBCINST.INI\\TitaniaH14LongDriverName24");
        }
    }

    /* Subtest C: ANSI SQLConfigDataSource normal + SEH unwind */
    CHECK(pSetMode(0) == TRUE, "SQLSetConfigMode(0) failed before A test");
    ok = pCfgA(NULL, 4 /* ODBC_ADD_SYS_DSN */, "TitaniaH14Drv", "DSN=MyDsn\0ACTION=OK\0");
    CHECK(ok == TRUE, "SQLConfigDataSource(A, ACTION=OK) returned FALSE");
    mode = 0xFFFFu;
    CHECK(pGetMode(&mode) == TRUE && mode == 0, "config mode after normal A call: got %u want 0", mode);
    CHECK(GetModuleHandleW(dll_path) == NULL, "setup DLL still loaded after normal A call");

    CHECK(pSetMode(1) == TRUE, "SQLSetConfigMode(1) failed before A unwind");
    struct cfg_a_args aa = { pCfgA, 4 /* ODBC_ADD_SYS_DSN */, "TitaniaH14Drv", "DSN=MyDsn\0ACTION=RAISE\0", FALSE };
    struct seh_ctx actx = {0};
    int acaught = seh_call(invoke_cfg_a, &aa, &actx);
    CHECK(acaught == 1 && actx.code == 0xE0001440u,
          "A SEH unwind: caught=%d code=0x%08lx", acaught, (unsigned long)actx.code);
    mode = 0xFFFFu;
    CHECK(pGetMode(&mode) == TRUE && mode == 1,
          "H14P6C-10: config mode leaked after A SEH unwind: got %u want 1", mode);
    CHECK(GetModuleHandleW(dll_path) == NULL,
          "H14P6C-10: setup DLL leaked after A SEH unwind");

    RegDeleteKeyW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\ODBC\\ODBCINST.INI\\TitaniaH14Drv");
    CHECK(DeleteFileW(dll_path) == TRUE, "DeleteFileW(setup dll) failed err=%lu", (unsigned long)GetLastError());
}

/* ---- Smoke coverage of refactored non-throwing / intrusive-ref paths ---- */
typedef short (WINAPI *pfn_SQLAllocHandle)(short, void *, void **);
typedef short (WINAPI *pfn_SQLSetEnvAttr)(void *, long, void *, long);
typedef short (WINAPI *pfn_SQLFreeHandle)(short, void *);

static void test_odbc_handles_smoke(void)
{
    HMODULE h = LoadLibraryA("odbc32.dll");
    CHECK(h != NULL, "LoadLibraryA(odbc32.dll) failed");
    if (!h) return;
    pfn_SQLAllocHandle pAlloc = (pfn_SQLAllocHandle)GetProcAddress(h, "SQLAllocHandle");
    pfn_SQLSetEnvAttr pSetEnv = (pfn_SQLSetEnvAttr)GetProcAddress(h, "SQLSetEnvAttr");
    pfn_SQLFreeHandle pFree = (pfn_SQLFreeHandle)GetProcAddress(h, "SQLFreeHandle");
    CHECK(pAlloc && pSetEnv && pFree, "odbc32 exports missing");
    if (!pAlloc || !pSetEnv || !pFree) return;

    void *env = NULL, *dbc = NULL;
    CHECK(pAlloc(1 /* ENV */, NULL, &env) == 0 && env != NULL, "SQLAllocHandle(ENV) failed");
    CHECK(pSetEnv(env, 200 /* SQL_ATTR_ODBC_VERSION */, (void *)(uintptr_t)3, 0) == 0, "SQLSetEnvAttr failed");
    CHECK(pAlloc(2 /* DBC */, env, &dbc) == 0 && dbc != NULL, "SQLAllocHandle(DBC) failed");
    CHECK(pFree(2, dbc) == 0, "SQLFreeHandle(DBC) failed");
    CHECK(pFree(1, env) == 0, "SQLFreeHandle(ENV) failed");
}

static void test_esent_smoke(void)
{
    HMODULE h = LoadLibraryA("esent.dll");
    CHECK(h != NULL, "LoadLibraryA(esent.dll) failed");
    if (!h) return;
    typedef LONG (WINAPI *pfn_CreateInstW)(ULONG_PTR *, const WCHAR *);
    typedef LONG (WINAPI *pfn_Init2)(ULONG_PTR *, ULONG);
    typedef LONG (WINAPI *pfn_BeginSesW)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
    typedef LONG (WINAPI *pfn_DupSes)(ULONG_PTR, ULONG_PTR *);
    typedef LONG (WINAPI *pfn_CreateDb2W)(ULONG_PTR, const WCHAR *, ULONG, ULONG *, ULONG);
    typedef LONG (WINAPI *pfn_AttachDb2W)(ULONG_PTR, const WCHAR *, ULONG, ULONG);
    typedef LONG (WINAPI *pfn_DetachDbW)(ULONG_PTR, const WCHAR *);
    typedef LONG (WINAPI *pfn_CreateTblW)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
    typedef LONG (WINAPI *pfn_OpenTblW)(ULONG_PTR, ULONG, const WCHAR *, const void *, ULONG, ULONG, ULONG_PTR *);
    typedef LONG (WINAPI *pfn_DupCur)(ULONG_PTR, ULONG_PTR, ULONG_PTR *, ULONG);
    typedef LONG (WINAPI *pfn_CloseTbl)(ULONG_PTR, ULONG_PTR);
    typedef LONG (WINAPI *pfn_BeginTx)(ULONG_PTR);
    typedef LONG (WINAPI *pfn_DelTblW)(ULONG_PTR, ULONG, const WCHAR *);
    typedef LONG (WINAPI *pfn_Rollback)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *pfn_EndSes)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *pfn_Term)(ULONG_PTR);

    pfn_CreateInstW pCreateInst = (pfn_CreateInstW)GetProcAddress(h, "JetCreateInstanceW");
    pfn_Init2 pInit2 = (pfn_Init2)GetProcAddress(h, "JetInit2");
    pfn_BeginSesW pBeginSes = (pfn_BeginSesW)GetProcAddress(h, "JetBeginSessionW");
    pfn_DupSes pDupSes = (pfn_DupSes)GetProcAddress(h, "JetDupSession");
    pfn_CreateDb2W pCreateDb = (pfn_CreateDb2W)GetProcAddress(h, "JetCreateDatabase2W");
    pfn_AttachDb2W pAttachDb = (pfn_AttachDb2W)GetProcAddress(h, "JetAttachDatabase2W");
    pfn_DetachDbW pDetachDb = (pfn_DetachDbW)GetProcAddress(h, "JetDetachDatabaseW");
    pfn_CreateTblW pCreateTbl = (pfn_CreateTblW)GetProcAddress(h, "JetCreateTableW");
    pfn_OpenTblW pOpenTbl = (pfn_OpenTblW)GetProcAddress(h, "JetOpenTableW");
    pfn_DupCur pDupCur = (pfn_DupCur)GetProcAddress(h, "JetDupCursor");
    pfn_CloseTbl pCloseTbl = (pfn_CloseTbl)GetProcAddress(h, "JetCloseTable");
    pfn_BeginTx pBeginTx = (pfn_BeginTx)GetProcAddress(h, "JetBeginTransaction");
    pfn_DelTblW pDelTbl = (pfn_DelTblW)GetProcAddress(h, "JetDeleteTableW");
    pfn_Rollback pRollback = (pfn_Rollback)GetProcAddress(h, "JetRollback");
    pfn_EndSes pEndSes = (pfn_EndSes)GetProcAddress(h, "JetEndSession");
    pfn_Term pTerm = (pfn_Term)GetProcAddress(h, "JetTerm");
    CHECK(pCreateInst && pInit2 && pBeginSes && pDupSes && pCreateDb && pAttachDb &&
          pDetachDb && pCreateTbl && pOpenTbl && pDupCur && pCloseTbl && pBeginTx &&
          pDelTbl && pRollback && pEndSes && pTerm, "esent exports missing");
    if (!pCreateInst || !pInit2 || !pBeginSes || !pCreateDb || !pTerm) return;

    WCHAR tmpdir[MAX_PATH], dbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    _snwprintf(dbpath, MAX_PATH, L"%sh14_p6c_ese_%lu.edb", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(dbpath);

    ULONG_PTR inst = 0, ses = 0, ses2 = 0, tbl = 0, tbl2 = 0, dup = 0;
    ULONG dbid = 0;
    CHECK(pCreateInst(&inst, L"h14_ese") == 0 && inst != 0, "JetCreateInstanceW failed");
    CHECK(pInit2(&inst, 0) == 0, "JetInit2 failed");
    CHECK(pBeginSes(inst, &ses, NULL, NULL) == 0 && ses != 0, "JetBeginSessionW failed");
    CHECK(pDupSes(ses, &ses2) == 0 && ses2 != 0, "JetDupSession failed");
    CHECK(pCreateDb(ses, dbpath, 0, &dbid, 0x200 /* overwrite */) == 0, "JetCreateDatabase2W failed");
    CHECK(pCreateTbl(ses, dbid, L"T1", 1, 100, &tbl) == 0 && tbl != 0, "JetCreateTableW failed");
    CHECK(pOpenTbl(ses, dbid, L"T1", NULL, 0, 0, &tbl2) == 0 && tbl2 != 0, "JetOpenTableW failed");
    CHECK(pDupCur(ses, tbl2, &dup, 0) == 0 && dup != 0, "JetDupCursor failed");
    CHECK(pCloseTbl(ses, dup) == 0, "JetCloseTable(dup) failed");
    CHECK(pCloseTbl(ses, tbl2) == 0, "JetCloseTable(tbl2) failed");
    CHECK(pCloseTbl(ses, tbl) == 0, "JetCloseTable(tbl) failed");
    CHECK(pBeginTx(ses) == 0, "JetBeginTransaction failed");
    CHECK(pDelTbl(ses, dbid, L"T1") == 0, "JetDeleteTableW failed");
    CHECK(pRollback(ses, 0) == 0, "JetRollback failed");
    CHECK(pEndSes(ses2, 0) == 0, "JetEndSession(ses2) failed");
    CHECK(pEndSes(ses, 0) == 0, "JetEndSession(ses) failed");
    CHECK(pTerm(inst) == 0, "JetTerm failed");

    /* Reopen persisted DB via JetAttachDatabase2W */
    inst = 0; ses = 0;
    CHECK(pCreateInst(&inst, L"h14_ese2") == 0, "JetCreateInstanceW #2 failed");
    CHECK(pInit2(&inst, 0) == 0, "JetInit2 #2 failed");
    CHECK(pBeginSes(inst, &ses, NULL, NULL) == 0, "JetBeginSessionW #2 failed");
    CHECK(pAttachDb(ses, dbpath, 0, 0) == 0, "JetAttachDatabase2W failed");
    CHECK(pDetachDb(ses, dbpath) == 0, "JetDetachDatabaseW failed");
    CHECK(pEndSes(ses, 0) == 0, "JetEndSession #2 failed");
    CHECK(pTerm(inst) == 0, "JetTerm #2 failed");
    DeleteFileW(dbpath);
}

static int WINAPI sq_busy_cb(void *arg, int cnt) { (void)arg; (void)cnt; return 0; }
static int WINAPI sq_commit_cb(void *arg) { (*(int *)arg)++; return 0; }

static void test_winsqlite3_smoke(void)
{
    HMODULE h = LoadLibraryA("winsqlite3.dll");
    CHECK(h != NULL, "LoadLibraryA(winsqlite3.dll) failed");
    if (!h) return;
    typedef int (WINAPI *pfn_open)(const char *, void **);
    typedef int (WINAPI *pfn_exec)(void *, const char *, void *, void *, char **);
    typedef int (WINAPI *pfn_busy)(void *, int (WINAPI *)(void *, int), void *);
    typedef void *(WINAPI *pfn_commit)(void *, int (WINAPI *)(void *), void *);
    typedef int (WINAPI *pfn_close_v2)(void *);

    pfn_open pOpen = (pfn_open)GetProcAddress(h, "sqlite3_open");
    pfn_exec pExec = (pfn_exec)GetProcAddress(h, "sqlite3_exec");
    pfn_busy pBusy = (pfn_busy)GetProcAddress(h, "sqlite3_busy_handler");
    pfn_commit pCommit = (pfn_commit)GetProcAddress(h, "sqlite3_commit_hook");
    pfn_close_v2 pClose = (pfn_close_v2)GetProcAddress(h, "sqlite3_close_v2");
    CHECK(pOpen && pExec && pBusy && pCommit && pClose, "winsqlite3 exports missing");
    if (!pOpen || !pExec || !pBusy || !pCommit || !pClose) return;

    void *db = NULL;
    int commits = 0;
    CHECK(pOpen(":memory:", &db) == 0 && db != NULL, "sqlite3_open failed");
    CHECK(pBusy(db, sq_busy_cb, NULL) == 0, "sqlite3_busy_handler failed");
    pCommit(db, sq_commit_cb, &commits);
    CHECK(pExec(db, "CREATE TABLE t(x INT); INSERT INTO t VALUES (42);", NULL, NULL, NULL) == 0,
          "sqlite3_exec failed");
    CHECK(commits >= 2, "commit hook did not run (commits=%d)", commits);
    CHECK(pClose(db) == 0, "sqlite3_close_v2 failed");
}

static void test_winspool_smoke(void)
{
    HMODULE h = LoadLibraryA("winspool.drv");
    CHECK(h != NULL, "LoadLibraryA(winspool.drv) failed");
    if (!h) return;
    typedef BOOL (WINAPI *pfn_OpenPrinterW)(LPCWSTR, HANDLE *, void *);
    typedef BOOL (WINAPI *pfn_ClosePrinter)(HANDLE);
    typedef BOOL (WINAPI *pfn_AddJobW)(HANDLE, DWORD, BYTE *, DWORD, DWORD *);
    pfn_OpenPrinterW pOpen = (pfn_OpenPrinterW)GetProcAddress(h, "OpenPrinterW");
    pfn_ClosePrinter pClose = (pfn_ClosePrinter)GetProcAddress(h, "ClosePrinter");
    pfn_AddJobW pAddJob = (pfn_AddJobW)GetProcAddress(h, "AddJobW");
    CHECK(pOpen && pClose && pAddJob, "winspool exports missing");
    if (!pOpen || !pClose || !pAddJob) return;

    HANDLE hp = NULL;
    CHECK(pOpen(NULL, &hp, NULL) == TRUE && hp != NULL, "OpenPrinterW(NULL) failed");
    if (hp) CHECK(pClose(hp) == TRUE, "ClosePrinter(server) failed");

    hp = NULL;
    CHECK(pOpen(L"Microsoft Print to PDF", &hp, NULL) == TRUE && hp != NULL,
          "OpenPrinterW(PDF) failed err=%lu", (unsigned long)GetLastError());
    if (hp) {
        BYTE buf[1024] = {0};
        DWORD needed = 0;
        CHECK(pAddJob(hp, 1, buf, sizeof(buf), &needed) == TRUE && needed > 0,
              "AddJobW failed err=%lu", (unsigned long)GetLastError());
        CHECK(pClose(hp) == TRUE, "ClosePrinter(PDF) failed");
    }
}

static void test_msi_smoke(void)
{
    HMODULE h = LoadLibraryA("msi.dll");
    CHECK(h != NULL, "LoadLibraryA(msi.dll) failed");
    if (!h) return;
    typedef UINT (WINAPI *pfn_OpenDbW)(LPCWSTR, LPCWSTR, ULONG *);
    typedef UINT (WINAPI *pfn_ImportW)(ULONG, LPCWSTR, LPCWSTR);
    typedef UINT (WINAPI *pfn_MergeW)(ULONG, ULONG, LPCWSTR);
    typedef UINT (WINAPI *pfn_GenXformW)(ULONG, ULONG, LPCWSTR, int, int);
    typedef UINT (WINAPI *pfn_ApplyXformW)(ULONG, LPCWSTR, int);
    typedef UINT (WINAPI *pfn_Commit)(ULONG);
    typedef UINT (WINAPI *pfn_Close)(ULONG);

    pfn_OpenDbW pOpen = (pfn_OpenDbW)GetProcAddress(h, "MsiOpenDatabaseW");
    pfn_ImportW pImport = (pfn_ImportW)GetProcAddress(h, "MsiDatabaseImportW");
    pfn_MergeW pMerge = (pfn_MergeW)GetProcAddress(h, "MsiDatabaseMergeW");
    pfn_GenXformW pGen = (pfn_GenXformW)GetProcAddress(h, "MsiDatabaseGenerateTransformW");
    pfn_ApplyXformW pApply = (pfn_ApplyXformW)GetProcAddress(h, "MsiDatabaseApplyTransformW");
    pfn_Commit pCommit = (pfn_Commit)GetProcAddress(h, "MsiDatabaseCommit");
    pfn_Close pClose = (pfn_Close)GetProcAddress(h, "MsiCloseHandle");
    CHECK(pOpen && pImport && pMerge && pGen && pApply && pCommit && pClose, "msi exports missing");
    if (!pOpen || !pImport || !pMerge || !pGen || !pApply || !pCommit || !pClose) return;

    WCHAR tmpdir[MAX_PATH], dir[MAX_PATH], db1[MAX_PATH], db2[MAX_PATH], mst[MAX_PATH], idt[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    _snwprintf(dir, MAX_PATH, L"%sh14_p6c_msi_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    _snwprintf(db1, MAX_PATH, L"%s\\a.msi", dir);
    _snwprintf(db2, MAX_PATH, L"%s\\b.msi", dir);
    _snwprintf(mst, MAX_PATH, L"%s\\t.mst", dir);

    /* Write _SummaryInformation.idt and Property.idt */
    _snwprintf(idt, MAX_PATH, L"%s\\_SummaryInformation.idt", dir);
    HANDLE f = CreateFileW(idt, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        const char *si = "PropertyId\tValue\r\ni2\tl255\r\n_SummaryInformation\tPropertyId\r\n2\tH14Test\r\n";
        DWORD wr = 0; WriteFile(f, si, (DWORD)strlen(si), &wr, NULL); CloseHandle(f);
    }
    _snwprintf(idt, MAX_PATH, L"%s\\Property.idt", dir);
    f = CreateFileW(idt, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        const char *pr = "Property\tValue\r\ns72\tl0\r\nProperty\tProperty\r\nK1\tV1\r\n";
        DWORD wr = 0; WriteFile(f, pr, (DWORD)strlen(pr), &wr, NULL); CloseHandle(f);
    }

    ULONG h1 = 0, h2 = 0;
    CHECK(pOpen(db1, (LPCWSTR)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &h1) == ERROR_SUCCESS, "MsiOpenDatabaseW(db1) failed");
    CHECK(pOpen(db2, (LPCWSTR)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &h2) == ERROR_SUCCESS, "MsiOpenDatabaseW(db2) failed");
    if (h1 && h2) {
        CHECK(pImport(h1, dir, L"_SummaryInformation.idt") == ERROR_SUCCESS, "MsiDatabaseImportW(_SummaryInfo) failed");
        CHECK(pImport(h1, dir, L"Property.idt") == ERROR_SUCCESS, "MsiDatabaseImportW(Property) failed");
        CHECK(pMerge(h2, h1, L"_MergeErrors") == ERROR_SUCCESS, "MsiDatabaseMergeW failed");
        /* Modify Property.idt so GenerateTransform + ApplyTransform (view) creates rows & _TransformView */
        f = CreateFileW(idt, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            const char *pr2 = "Property\tValue\r\ns72\tl0\r\nProperty\tProperty\r\nK1\tV1\r\nK2\tV2\r\n";
            DWORD wr = 0; WriteFile(f, pr2, (DWORD)strlen(pr2), &wr, NULL); CloseHandle(f);
        }
        CHECK(pImport(h2, dir, L"Property.idt") == ERROR_SUCCESS, "MsiDatabaseImportW(Property #2) failed");
        CHECK(pGen(h2, h1, mst, 0, 0) == ERROR_SUCCESS, "MsiDatabaseGenerateTransformW failed");
        CHECK(pApply(h1, mst, 0x100 /* MSITRANSFORM_ERROR_VIEWTRANSFORM */) == ERROR_SUCCESS,
              "MsiDatabaseApplyTransformW(VIEW) failed");
        CHECK(pCommit(h1) == ERROR_SUCCESS, "MsiDatabaseCommit failed");
    }
    if (h1) pClose(h1);
    if (h2) pClose(h2);
    DeleteFileW(db1); DeleteFileW(db2); DeleteFileW(mst); DeleteFileW(idt);
    _snwprintf(idt, MAX_PATH, L"%s\\_SummaryInformation.idt", dir);
    DeleteFileW(idt);
    RemoveDirectoryW(dir);
}

int main(void)
{
    test_odbc_config_dsn_seh_and_scratch();
    test_odbc_handles_smoke();
    test_esent_smoke();
    test_winsqlite3_smoke();
    test_winspool_smoke();
    test_msi_smoke();

    if (g_fails) {
        printf("TEST_H14_P6C_DB_1440 FAILED (%ld)\n", g_fails);
        return 1;
    }
    printf("TEST_H14_P6C_DB_1440 OK\n");
    return 0;
}
