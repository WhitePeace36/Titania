/*
 * test_crt_dbghelp_1440:
 *   walk  EXC2-7: StackWalk64 / StackWalkEx / SymFunctionTableAccess64 on a suspended thread of another process
 *   ansi  DUP-3 (+ ANSI3-8): ACP accented paths in dbghelp, imagehlp, and cabinet
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fails++; } \
} while (0)

/* ---- Minimal DBGHELP / IMAGEHLP / CABINET ABI definitions (self-contained, no extra link libs) ---- */
typedef enum { AddrMode1616, AddrMode1632, AddrModeReal, AddrModeFlat } ADDRESS_MODE_;
typedef struct { DWORD64 Offset; WORD Segment; ADDRESS_MODE_ Mode; } ADDRESS64_;
typedef struct {
    DWORD64 Thread; DWORD ThCallbackStack, ThCallbackBStore, NextCallback, FramePointer;
    DWORD64 KiCallUserMode, KeUserCallbackDispatcher, SystemRangeStart, KiUserExceptionDispatcher;
    DWORD64 StackBase, StackLimit; DWORD BuildVersion, RetpolineStubFunctionTableSize;
    DWORD64 RetpolineStubFunctionTable; DWORD RetpolineStubOffset, RetpolineStubSize; DWORD64 Reserved0[2];
} KDHELP64_;
typedef struct {
    ADDRESS64_ AddrPC, AddrReturn, AddrFrame, AddrStack, AddrBStore;
    void *FuncTableEntry; DWORD64 Params[4]; BOOL Far, Virtual; DWORD64 Reserved[3]; KDHELP64_ KdHelp;
} STACKFRAME64_;
typedef struct {
    DWORD SizeOfStruct; DWORD64 BaseOfImage; DWORD ImageSize, TimeDateStamp, CheckSum, NumSyms, SymType;
    CHAR ModuleName[32], ImageName[256], LoadedImageName[256], LoadedPdbName[256];
    DWORD CVSig; CHAR CVData[780]; DWORD PdbSig; GUID PdbSig70; DWORD PdbAge;
    BOOL PdbUnmatched, DbgUnmatched, LineNumbers, GlobalSymbols, TypeInfo, SourceIndexed, Publics;
    DWORD MachineType, Reserved;
} IMAGEHLP_MODULE64_;
typedef struct {
    DWORD sizeofstruct; CHAR file[261]; BOOL stripped; DWORD timestamp, size;
    CHAR dbgfile[261], pdbfile[261]; GUID guid; DWORD sig, age;
} SYMSRV_INDEX_INFO_;
typedef struct {
    DWORD sizeofstruct; WCHAR file[261]; BOOL stripped; DWORD timestamp, size;
    WCHAR dbgfile[261], pdbfile[261]; GUID guid; DWORD sig, age;
} SYMSRV_INDEX_INFOW_;
typedef struct {
    PSTR ModuleName; HANDLE hFile; PUCHAR MappedAddress; PIMAGE_NT_HEADERS FileHeader;
    PIMAGE_SECTION_HEADER LastRvaSection; ULONG NumberOfSections; PIMAGE_SECTION_HEADER Sections;
    ULONG Characteristics; BOOLEAN fSystemImage, fDOSImage, fReadOnly; UCHAR Version;
    LIST_ENTRY Links; ULONG SizeOfImage;
} LOADED_IMAGE_;
typedef struct { int erfOper, erfType; BOOL fError; } CAB_ERF_;
typedef struct cab_flist { LPSTR FileName; struct cab_flist *next; BOOL DoExtract; } CAB_FLIST_;
typedef struct {
    INT FileSize; CAB_ERF_ Error; CAB_FLIST_ *FileList; INT FileCount; INT Operation;
    CHAR Destination[MAX_PATH], CurrentFile[MAX_PATH], Reserved[MAX_PATH]; CAB_FLIST_ *FilterList;
} CAB_SESSION_;

typedef BOOL (WINAPI *pSymInitialize)(HANDLE, LPCSTR, BOOL);
typedef BOOL (WINAPI *pSymCleanup)(HANDLE);
typedef BOOL (WINAPI *pSymGetSearchPath)(HANDLE, LPSTR, DWORD);
typedef BOOL (WINAPI *pSymSetSearchPath)(HANDLE, LPCSTR);
typedef DWORD64 (WINAPI *pSymLoadModuleEx)(HANDLE, HANDLE, LPCSTR, LPCSTR, DWORD64, DWORD, void *, DWORD);
typedef BOOL (WINAPI *pSymGetModuleInfo64)(HANDLE, DWORD64, IMAGEHLP_MODULE64_ *);
typedef DWORD64 (WINAPI *pSymGetModuleBase64)(HANDLE, DWORD64);
typedef void *(WINAPI *pSymFunctionTableAccess64)(HANDLE, DWORD64);
typedef BOOL (WINAPI *pReadMem64)(HANDLE, DWORD64, void *, DWORD, DWORD *);
typedef BOOL (WINAPI *pStackWalk64)(DWORD, HANDLE, HANDLE, STACKFRAME64_ *, void *, pReadMem64, void *, void *, void *);
typedef DWORD (WINAPI *pMapFileAndCheckSumA)(LPCSTR, PDWORD, PDWORD);
typedef DWORD (WINAPI *pMapFileAndCheckSumW)(LPCWSTR, PDWORD, PDWORD);
typedef HANDLE (WINAPI *pFindExecutableImage)(LPCSTR, LPCSTR, LPSTR);
typedef BOOL (WINAPI *pSearchTreeForFile)(LPCSTR, LPCSTR, LPSTR);
typedef BOOL (WINAPI *pEnumDirTreeCb)(LPCSTR, void *);
typedef BOOL (WINAPI *pEnumDirTree)(HANDLE, LPCSTR, LPCSTR, LPSTR, pEnumDirTreeCb, void *);
typedef BOOL (WINAPI *pSymFindFileInPath)(HANDLE, LPCSTR, LPCSTR, void *, DWORD, DWORD, DWORD, LPSTR, void *, void *);
typedef BOOL (WINAPI *pSymGetSymbolFile)(HANDLE, LPCSTR, LPCSTR, DWORD, LPSTR, size_t, LPSTR, size_t);
typedef BOOL (WINAPI *pSymSrvIsStore)(HANDLE, LPCSTR);
typedef BOOL (WINAPI *pSymSrvGetFileIndexInfo)(LPCSTR, SYMSRV_INDEX_INFO_ *, DWORD);
typedef BOOL (WINAPI *pSymSrvGetFileIndexInfoW)(LPCWSTR, SYMSRV_INDEX_INFOW_ *, DWORD);
typedef BOOL (WINAPI *pSymSrvGetFileIndexString)(HANDLE, LPCSTR, LPCSTR, LPSTR, size_t, DWORD);
typedef LPSTR (WINAPI *pSymSetHomeDirectory)(HANDLE, LPCSTR);
typedef LPSTR (WINAPI *pSymGetHomeDirectory)(DWORD, LPSTR, size_t);
typedef BOOL (WINAPI *pMakeSureDirectoryPathExists)(LPCSTR);
typedef BOOL (WINAPI *pEnumLoadedModsCb64)(LPCSTR, DWORD64, ULONG, void *);
typedef BOOL (WINAPI *pEnumerateLoadedModules64)(HANDLE, pEnumLoadedModsCb64, void *);
typedef BOOL (WINAPI *pSymEnumModsCb64)(LPCSTR, DWORD64, void *);
typedef BOOL (WINAPI *pSymEnumerateModules64)(HANDLE, pSymEnumModsCb64, void *);
typedef BOOL (WINAPI *pMapAndLoad)(LPCSTR, LPCSTR, LOADED_IMAGE_ *, BOOL, BOOL);
typedef BOOL (WINAPI *pUnMapAndLoad)(LOADED_IMAGE_ *);
typedef LOADED_IMAGE_ *(WINAPI *pImageLoad)(LPCSTR, LPCSTR);
typedef BOOL (WINAPI *pImageUnload)(LOADED_IMAGE_ *);
typedef BOOL (WINAPI *pSplitSymbols)(LPSTR, LPCSTR, LPSTR, ULONG);
typedef BOOL (WINAPI *pUpdateDebugInfoFile)(LPCSTR, LPCSTR, LPSTR, PIMAGE_NT_HEADERS);
typedef LONG (WINAPI *pCabExtract)(CAB_SESSION_ *, LPCSTR);
typedef void (WINAPI *pCabDeleteExtractedFiles)(CAB_SESSION_ *);

/* ================================================================== EXC2-7: remote StackWalk64 */
static volatile LONG g_sink;

static __attribute__((noinline, optimize("no-omit-frame-pointer"))) DWORD walk_fn3(int mode, HANDLE ev_ready, HANDLE ev_never)
{
    volatile DWORD pad[8] = { 3, 1, 4, 1, 5, 9, 2, 6 };
    InterlockedExchangeAdd(&g_sink, (LONG)pad[0]);
    SetEvent(ev_ready);
    if (mode == 0) {
        /* Spin in user PE code so Rip is directly inside walk_fn3 */
        for (volatile DWORD k = 0; k < 400000000u; k++) {
            __asm__ __volatile__("" ::: "memory");
            if (WaitForSingleObject(ev_never, 0) == WAIT_OBJECT_0) break;
        }
    } else {
        /* Wait in kernel/host code so StackWalk64 must also bridge back into walk_fn3 */
        WaitForSingleObject(ev_never, 4000);
    }
    return pad[1] + 1;
}
static __attribute__((noinline, optimize("no-omit-frame-pointer"))) DWORD walk_fn2(int mode, HANDLE ev_ready, HANDLE ev_never)
{
    volatile DWORD pad[8] = { 2, 7, 1, 8, 2, 8, 1, 8 };
    DWORD r = walk_fn3(mode, ev_ready, ev_never);
    InterlockedExchangeAdd(&g_sink, (LONG)(r + pad[0]));
    return r + 2;
}
static __attribute__((noinline, optimize("no-omit-frame-pointer"))) DWORD walk_fn1(int mode, HANDLE ev_ready, HANDLE ev_never)
{
    volatile DWORD pad[8] = { 1, 6, 1, 8, 0, 3, 3, 9 };
    DWORD r = walk_fn2(mode, ev_ready, ev_never);
    InterlockedExchangeAdd(&g_sink, (LONG)(r + pad[0]));
    return r + 3;
}

static int run_child(const char *mode_s, const char *ev_name)
{
    int mode = atoi(mode_s);
    HANDLE ev_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_name);
    HANDLE ev_never = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!ev_ready) return 2;
    printf("ADDR %llx %llx %llx %llx\n",
           (unsigned long long)(uintptr_t)GetModuleHandleA(NULL),
           (unsigned long long)(uintptr_t)walk_fn1,
           (unsigned long long)(uintptr_t)walk_fn2,
           (unsigned long long)(uintptr_t)walk_fn3);
    fflush(stdout);
    DWORD r = walk_fn1(mode, ev_ready, ev_never);
    CloseHandle(ev_never);
    CloseHandle(ev_ready);
    return (int)(r & 0x7F);
}

static int g_custom_rm_calls;
static BOOL WINAPI custom_read_mem(HANDLE proc, DWORD64 addr, void *buf, DWORD sz, DWORD *got)
{
    SIZE_T n = 0;
    g_custom_rm_calls++;
    BOOL ok = ReadProcessMemory(proc, (const void *)(uintptr_t)addr, buf, sz, &n);
    if (got) *got = (DWORD)n;
    return ok;
}

static int which_walk_fn(DWORD64 pc, DWORD64 f1, DWORD64 f2, DWORD64 f3)
{
    /* Identify which of walk_fn{1,2,3} owns pc (closest start <= pc within 0x400 bytes) */
    DWORD64 addrs[3] = { f1, f2, f3 };
    int best = 0;
    DWORD64 best_diff = 0x400;
    for (int i = 0; i < 3; i++) {
        if (pc >= addrs[i] && pc - addrs[i] < best_diff) {
            best_diff = pc - addrs[i];
            best = i + 1;
        }
    }
    return best;
}

static void check_remote_walk_case(HMODULE hdbg, int mode, int use_custom_rm, int use_null_cbs)
{
    pSymInitialize fn_init = (pSymInitialize)(void *)GetProcAddress(hdbg, "SymInitialize");
    pSymCleanup fn_clean = (pSymCleanup)(void *)GetProcAddress(hdbg, "SymCleanup");
    pSymGetModuleBase64 fn_gmb = (pSymGetModuleBase64)(void *)GetProcAddress(hdbg, "SymGetModuleBase64");
    pSymFunctionTableAccess64 fn_fta = (pSymFunctionTableAccess64)(void *)GetProcAddress(hdbg, "SymFunctionTableAccess64");
    pStackWalk64 fn_walk = (pStackWalk64)(void *)GetProcAddress(hdbg, "StackWalk64");
    CHECK(fn_init && fn_clean && fn_gmb && fn_fta && fn_walk, "missing dbghelp walk exports");
    if (!fn_init || !fn_walk) return;

    char ev_name[96];
    snprintf(ev_name, sizeof ev_name, "Local\\titania_exc2_7_%lu_%d_%d_%d",
             (unsigned long)GetCurrentProcessId(), mode, use_custom_rm, use_null_cbs);
    HANDLE ev_ready = CreateEventA(NULL, TRUE, FALSE, ev_name);
    CHECK(ev_ready != NULL, "CreateEventA failed");

    HANDLE pr = NULL, pw = NULL;
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    CHECK(CreatePipe(&pr, &pw, &sa, 0), "CreatePipe failed");
    SetHandleInformation(pr, HANDLE_FLAG_INHERIT, 0);

    char me[MAX_PATH], cmd[MAX_PATH + 128];
    GetModuleFileNameA(NULL, me, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" child %d %s", me, mode, ev_name);
    STARTUPINFOA si = { .cb = sizeof si, .dwFlags = STARTF_USESTDHANDLES, .hStdOutput = pw, .hStdError = pw };
    PROCESS_INFORMATION pi = {};
    CHECK(CreateProcessA(me, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "CreateProcessA failed: %lu", GetLastError());
    CloseHandle(pw);
    if (!pi.hProcess) { CloseHandle(pr); CloseHandle(ev_ready); return; }

    CHECK(WaitForSingleObject(ev_ready, 4000) == WAIT_OBJECT_0, "child mode=%d did not signal ready", mode);
    if (mode == 1) Sleep(40); /* let child enter WaitForSingleObject */

    char line[256] = {};
    DWORD got = 0, total = 0;
    while (total < sizeof line - 1) {
        if (!ReadFile(pr, line + total, 1, &got, NULL) || !got) break;
        if (line[total] == '\n') { line[total] = 0; break; }
        total++;
    }
    CloseHandle(pr);

    unsigned long long base = 0, f1 = 0, f2 = 0, f3 = 0;
    CHECK(sscanf(line, "ADDR %llx %llx %llx %llx", &base, &f1, &f2, &f3) == 4, "bad child addr line: '%s'", line);

    DWORD sc = SuspendThread(pi.hThread);
    CHECK(sc != (DWORD)-1, "SuspendThread failed: %lu", GetLastError());

    alignas(16) CONTEXT ctx = {};
    ctx.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(pi.hThread, &ctx), "GetThreadContext failed: %lu", GetLastError());

    BOOL sym_ok = fn_init(pi.hProcess, NULL, TRUE);
    CHECK(sym_ok, "SymInitialize(child) failed: %lu", GetLastError());

#ifdef _WIN64
    if (sym_ok && f3) {
        DWORD64 mb = fn_gmb(pi.hProcess, f3);
        CHECK(mb == base, "SymGetModuleBase64(child, f3)=0x%llx want 0x%llx", (unsigned long long)mb, base);
        void *fte = fn_fta(pi.hProcess, f3);
        CHECK(fte != NULL, "SymFunctionTableAccess64(child, f3) returned NULL");
        if (fte) {
            DWORD rf[3];
            memcpy(rf, fte, sizeof rf);
            DWORD rva = (DWORD)(f3 - base);
            CHECK(rva >= rf[0] && rva < rf[1], "remote RF [%x,%x) does not cover f3 rva %x", rf[0], rf[1], rva);
        }
    }
    DWORD machine = IMAGE_FILE_MACHINE_AMD64;
    STACKFRAME64_ sf = {};
    sf.AddrPC.Offset = ctx.Rip; sf.AddrPC.Mode = AddrModeFlat;
    sf.AddrStack.Offset = ctx.Rsp; sf.AddrStack.Mode = AddrModeFlat;
    sf.AddrFrame.Offset = ctx.Rbp; sf.AddrFrame.Mode = AddrModeFlat;
#else
    DWORD machine = IMAGE_FILE_MACHINE_I386;
    STACKFRAME64_ sf = {};
    sf.AddrPC.Offset = ctx.Eip; sf.AddrPC.Mode = AddrModeFlat;
    sf.AddrStack.Offset = ctx.Esp; sf.AddrStack.Mode = AddrModeFlat;
    sf.AddrFrame.Offset = ctx.Ebp; sf.AddrFrame.Mode = AddrModeFlat;
#endif

    g_custom_rm_calls = 0;
    DWORD64 pcs[40] = {};
    int nframes = 0, same_first = 0;
    int idx3 = -1, idx2 = -1, idx1 = -1;
    for (int i = 0; i < 40; i++) {
        if (!fn_walk(machine, pi.hProcess, pi.hThread, &sf, &ctx,
                     use_custom_rm ? custom_read_mem : NULL,
                     use_null_cbs ? NULL : (void *)fn_fta,
                     use_null_cbs ? NULL : (void *)fn_gmb,
                     NULL))
            break;
        pcs[nframes] = sf.AddrPC.Offset;
        if (nframes > 0 && pcs[nframes] == pcs[0]) same_first++;
        int w = which_walk_fn(sf.AddrPC.Offset, f1, f2, f3);
        if (w == 3 && idx3 < 0) idx3 = nframes;
        if (w == 2 && idx2 < 0) idx2 = nframes;
        if (w == 1 && idx1 < 0) idx1 = nframes;
        nframes++;
    }

    CHECK(nframes >= 3 && nframes < 40, "mode=%d rm=%d null=%d: bad nframes=%d (same_first=%d)", mode, use_custom_rm, use_null_cbs, nframes, same_first);
    CHECK(same_first == 0, "mode=%d rm=%d null=%d: first frame repeated %d times (pc0=0x%llx)", mode, use_custom_rm, use_null_cbs, same_first, (unsigned long long)pcs[0]);
    CHECK(idx3 >= 0 && idx2 > idx3 && idx1 > idx2,
          "mode=%d rm=%d null=%d: expected w3->w2->w1 in order, got idx3=%d idx2=%d idx1=%d (n=%d pc0=0x%llx pc1=0x%llx pc2=0x%llx f3=0x%llx f2=0x%llx f1=0x%llx)",
          mode, use_custom_rm, use_null_cbs, idx3, idx2, idx1, nframes,
          (unsigned long long)pcs[0], (unsigned long long)pcs[1], (unsigned long long)pcs[2], f3, f2, f1);
    if (use_custom_rm) CHECK(g_custom_rm_calls > 0, "custom ReadMemoryRoutine was not called");

    if (sym_ok) fn_clean(pi.hProcess);
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 2000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(ev_ready);
}

static __attribute__((noinline, optimize("no-omit-frame-pointer"))) int local_walk_inner(pStackWalk64 fn_walk, pReadMem64 rm, void *fta, void *gmb)
{
    alignas(16) CONTEXT ctx = {};
    RtlCaptureContext(&ctx);
    STACKFRAME64_ sf = {};
#ifdef _WIN64
    DWORD machine = IMAGE_FILE_MACHINE_AMD64;
    sf.AddrPC.Offset = ctx.Rip; sf.AddrPC.Mode = AddrModeFlat;
    sf.AddrStack.Offset = ctx.Rsp; sf.AddrStack.Mode = AddrModeFlat;
    sf.AddrFrame.Offset = ctx.Rbp; sf.AddrFrame.Mode = AddrModeFlat;
#else
    DWORD machine = IMAGE_FILE_MACHINE_I386;
    sf.AddrPC.Offset = ctx.Eip; sf.AddrPC.Mode = AddrModeFlat;
    sf.AddrStack.Offset = ctx.Esp; sf.AddrStack.Mode = AddrModeFlat;
    sf.AddrFrame.Offset = ctx.Ebp; sf.AddrFrame.Mode = AddrModeFlat;
#endif
    int n = 0;
    for (int i = 0; i < 32; i++) {
        if (!fn_walk(machine, GetCurrentProcess(), GetCurrentThread(), &sf, &ctx, rm, fta, gmb, NULL)) break;
        n++;
    }
    return n;
}

static __attribute__((noinline, optimize("no-omit-frame-pointer"))) int local_walk_outer(pStackWalk64 fn_walk, pReadMem64 rm, void *fta, void *gmb)
{
    volatile int r = local_walk_inner(fn_walk, rm, fta, gmb);
    return r;
}

static void test_walk(void)
{
    HMODULE hdbg = LoadLibraryA("dbghelp.dll");
    CHECK(hdbg != NULL, "LoadLibraryA(dbghelp) failed");
    if (!hdbg) return;
    pStackWalk64 fn_walk = (pStackWalk64)(void *)GetProcAddress(hdbg, "StackWalk64");
    pSymFunctionTableAccess64 fn_fta = (pSymFunctionTableAccess64)(void *)GetProcAddress(hdbg, "SymFunctionTableAccess64");
    pSymGetModuleBase64 fn_gmb = (pSymGetModuleBase64)(void *)GetProcAddress(hdbg, "SymGetModuleBase64");
    /* Local walk WITHOUT SymInitialize: custom ReadMemoryRoutine + NULL fta/gmb (review #2) */
    g_custom_rm_calls = 0;
    int n_custom = local_walk_outer(fn_walk, custom_read_mem, NULL, NULL);
    CHECK(n_custom >= 3 && g_custom_rm_calls > 0,
          "local StackWalk64(custom rd, no SymInitialize) n=%d rm_calls=%d", n_custom, g_custom_rm_calls);
    /* Local walk with guest SymFunctionTableAccess64/SymGetModuleBase64 thunks (review #1) */
    int n_thunks = local_walk_outer(fn_walk, NULL, (void *)fn_fta, (void *)fn_gmb);
    CHECK(n_thunks >= 3, "local StackWalk64(Sym* thunks) n=%d", n_thunks);

    check_remote_walk_case(hdbg, 0, 0, 0); /* spin in w3, standard Sym* callbacks */
    check_remote_walk_case(hdbg, 0, 1, 1); /* spin in w3, custom ReadMemory + NULL fta/gmb */
    check_remote_walk_case(hdbg, 1, 0, 0); /* wait in kernel inside w3 */
}

/* ================================================================== DUP-3: ACP accented paths */
static void put16(unsigned char *p, unsigned v) { p[0] = (unsigned char)(v & 0xFF); p[1] = (unsigned char)((v >> 8) & 0xFF); }
static void put32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

static BOOL write_minimal_cab(const WCHAR *wpath, const char *member_name, const char *payload)
{
    size_t nlen = strlen(member_name) + 1;
    size_t plen = strlen(payload);
    size_t off_folder = 36, off_files = off_folder + 8, off_data = off_files + 16 + nlen;
    size_t total = off_data + 8 + plen;
    unsigned char *buf = (unsigned char *)calloc(1, total);
    if (!buf) return FALSE;
    memcpy(buf, "MSCF", 4);
    put32(buf + 8, (uint32_t)total);
    put32(buf + 16, (uint32_t)off_files);
    buf[24] = 3; buf[25] = 1;
    put16(buf + 26, 1); /* cFolders */
    put16(buf + 28, 1); /* cFiles */
    /* CFFOLDER */
    put32(buf + off_folder + 0, (uint32_t)off_data);
    put16(buf + off_folder + 4, 1); /* cCFData */
    put16(buf + off_folder + 6, 0); /* typeCompress = NONE */
    /* CFFILE */
    put32(buf + off_files + 0, (uint32_t)plen);
    put32(buf + off_files + 4, 0);
    put16(buf + off_files + 8, 0);
    put16(buf + off_files + 14, 0x20); /* _A_ARCH */
    memcpy(buf + off_files + 16, member_name, nlen);
    /* CFDATA (csum=0 allowed for uncompressed) */
    put16(buf + off_data + 4, (unsigned)plen);
    put16(buf + off_data + 6, (unsigned)plen);
    memcpy(buf + off_data + 8, payload, plen);

    HANDLE hf = CreateFileW(wpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) { free(buf); return FALSE; }
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, buf, (DWORD)total, &wr, NULL) && wr == (DWORD)total;
    CloseHandle(hf);
    free(buf);
    return ok;
}

static BOOL write_text_file_w(const WCHAR *wpath, const char *text)
{
    HANDLE hf = CreateFileW(wpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0, len = (DWORD)strlen(text);
    BOOL ok = WriteFile(hf, text, len, &wr, NULL) && wr == len;
    CloseHandle(hf);
    return ok;
}

static int g_enum_cb_hits;
static char g_enum_cb_path[MAX_PATH];
static BOOL WINAPI enum_dir_cb(LPCSTR path, void *ctx)
{
    (void)ctx;
    g_enum_cb_hits++;
    snprintf(g_enum_cb_path, sizeof g_enum_cb_path, "%s", path ? path : "");
    return TRUE;
}

static int g_enum_mod_hits;
static char g_enum_mod_name[MAX_PATH];
static BOOL WINAPI enum_mod_cb(LPCSTR name, DWORD64 base, void *ctx)
{
    (void)base; (void)ctx;
    g_enum_mod_hits++;
    snprintf(g_enum_mod_name, sizeof g_enum_mod_name, "%s", name ? name : "");
    return TRUE;
}

static int has_acp_e9_not_utf8(const char *s)
{
    int found = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (p[0] == 0xC3 && p[1] == 0xA9) return 0; /* UTF-8 'é' leaked! */
        if (p[0] == 0xE9) found = 1;
    }
    return found;
}
static int has_acp_fc_not_utf8(const char *s)
{
    int found = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (p[0] == 0xC3 && p[1] == 0xBC) return 0; /* UTF-8 'ü' leaked! */
        if (p[0] == 0xFC) found = 1;
    }
    return found;
}

static void test_ansi(void)
{
    if (GetACP() != 1252) {
        /* CP1252 is Titania's default; verify before running CP1252 byte assertions */
        printf("NOTE: GetACP()=%u\n", (unsigned)GetACP());
    }
    HMODULE hdbg = LoadLibraryA("dbghelp.dll");
    HMODULE himg = LoadLibraryA("imagehlp.dll");
    HMODULE hcab = LoadLibraryA("cabinet.dll");
    CHECK(hdbg && himg && hcab, "LoadLibrary failed: dbg=%p img=%p cab=%p", (void *)hdbg, (void *)himg, (void *)hcab);
    if (!hdbg || !himg || !hcab) return;

    pSymInitialize fn_init = (pSymInitialize)(void *)GetProcAddress(hdbg, "SymInitialize");
    pSymCleanup fn_clean = (pSymCleanup)(void *)GetProcAddress(hdbg, "SymCleanup");
    pSymGetSearchPath fn_gsp = (pSymGetSearchPath)(void *)GetProcAddress(hdbg, "SymGetSearchPath");
    pSymSetSearchPath fn_ssp = (pSymSetSearchPath)(void *)GetProcAddress(hdbg, "SymSetSearchPath");
    pSymLoadModuleEx fn_lme = (pSymLoadModuleEx)(void *)GetProcAddress(hdbg, "SymLoadModuleEx");
    pSymGetModuleInfo64 fn_gmi = (pSymGetModuleInfo64)(void *)GetProcAddress(hdbg, "SymGetModuleInfo64");
    pMapFileAndCheckSumA fn_csumA = (pMapFileAndCheckSumA)(void *)GetProcAddress(himg, "MapFileAndCheckSumA");
    pMapFileAndCheckSumW fn_csumW = (pMapFileAndCheckSumW)(void *)GetProcAddress(himg, "MapFileAndCheckSumW");
    pFindExecutableImage fn_fei = (pFindExecutableImage)(void *)GetProcAddress(hdbg, "FindExecutableImage");
    pSearchTreeForFile fn_stf = (pSearchTreeForFile)(void *)GetProcAddress(hdbg, "SearchTreeForFile");
    pEnumDirTree fn_edt = (pEnumDirTree)(void *)GetProcAddress(hdbg, "EnumDirTree");
    pSymFindFileInPath fn_ffip = (pSymFindFileInPath)(void *)GetProcAddress(hdbg, "SymFindFileInPath");
    pSymGetSymbolFile fn_gsf = (pSymGetSymbolFile)(void *)GetProcAddress(hdbg, "SymGetSymbolFile");
    pSymSrvIsStore fn_isstore = (pSymSrvIsStore)(void *)GetProcAddress(hdbg, "SymSrvIsStore");
    pSymSrvGetFileIndexInfo fn_fii = (pSymSrvGetFileIndexInfo)(void *)GetProcAddress(hdbg, "SymSrvGetFileIndexInfo");
    pSymSrvGetFileIndexInfoW fn_fiiW = (pSymSrvGetFileIndexInfoW)(void *)GetProcAddress(hdbg, "SymSrvGetFileIndexInfoW");
    pSymSrvGetFileIndexString fn_fis = (pSymSrvGetFileIndexString)(void *)GetProcAddress(hdbg, "SymSrvGetFileIndexString");
    pSymSetHomeDirectory fn_shd = (pSymSetHomeDirectory)(void *)GetProcAddress(hdbg, "SymSetHomeDirectory");
    pSymGetHomeDirectory fn_ghd = (pSymGetHomeDirectory)(void *)GetProcAddress(hdbg, "SymGetHomeDirectory");
    pMakeSureDirectoryPathExists fn_msdpe = (pMakeSureDirectoryPathExists)(void *)GetProcAddress(hdbg, "MakeSureDirectoryPathExists");
    pSymEnumerateModules64 fn_em64 = (pSymEnumerateModules64)(void *)GetProcAddress(hdbg, "SymEnumerateModules64");
    pMapAndLoad fn_mal = (pMapAndLoad)(void *)GetProcAddress(himg, "MapAndLoad");
    pUnMapAndLoad fn_umal = (pUnMapAndLoad)(void *)GetProcAddress(himg, "UnMapAndLoad");
    pImageLoad fn_il = (pImageLoad)(void *)GetProcAddress(himg, "ImageLoad");
    pImageUnload fn_iul = (pImageUnload)(void *)GetProcAddress(himg, "ImageUnload");
    pSplitSymbols fn_split = (pSplitSymbols)(void *)GetProcAddress(himg, "SplitSymbols");
    pUpdateDebugInfoFile fn_udif = (pUpdateDebugInfoFile)(void *)GetProcAddress(himg, "UpdateDebugInfoFile");
    pCabExtract fn_extract = (pCabExtract)(void *)GetProcAddress(hcab, "Extract");
    pCabDeleteExtractedFiles fn_delcab = (pCabDeleteExtractedFiles)(void *)GetProcAddress(hcab, "DeleteExtractedFiles");

    /* Build temp tree under %TEMP%\t1440_Jos<e9>_<pid> */
    char tmpA[MAX_PATH] = {};
    GetTempPathA(MAX_PATH - 80, tmpA);
    char rootA[MAX_PATH], storeA[MAX_PATH], outA[MAX_PATH], exeA[MAX_PATH], pdbA[MAX_PATH], cabA[MAX_PATH];
    char spExeA[MAX_PATH], pingA[MAX_PATH], deepA[MAX_PATH], deepDirA[MAX_PATH];
    snprintf(rootA, sizeof rootA, "%st1440_Jos\xE9_%lu", tmpA, (unsigned long)GetCurrentProcessId());
    snprintf(storeA, sizeof storeA, "%s\\store", rootA);
    snprintf(outA, sizeof outA, "%s\\out", rootA);
    snprintf(exeA, sizeof exeA, "%s\\t\xFC.exe", rootA);
    snprintf(pdbA, sizeof pdbA, "%s\\t\xFC.pdb", rootA);
    snprintf(cabA, sizeof cabA, "%s\\t\xFC.cab", rootA);
    snprintf(spExeA, sizeof spExeA, "%s\\sp\xFC.exe", rootA);
    snprintf(pingA, sizeof pingA, "%s\\pingme.txt", storeA);
    snprintf(deepDirA, sizeof deepDirA, "%s\\d\xE9\\sub", rootA);
    snprintf(deepA, sizeof deepA, "%s\\leaf.txt", deepDirA);

    WCHAR rootW[MAX_PATH], storeW[MAX_PATH], outW[MAX_PATH], exeW[MAX_PATH], pdbW[MAX_PATH], cabW[MAX_PATH], spExeW[MAX_PATH], pingW[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, rootA, -1, rootW, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, storeA, -1, storeW, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, outA, -1, outW, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, exeA, -1, exeW, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, pdbA, -1, pdbW, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, cabA, -1, cabW, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, spExeA, -1, spExeW, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, pingA, -1, pingW, MAX_PATH);

    WCHAR meW[MAX_PATH];
    GetModuleFileNameW(NULL, meW, MAX_PATH);
    CHECK(CreateDirectoryW(rootW, NULL), "CreateDirectoryW(root) failed: %lu", GetLastError());
    CHECK(CreateDirectoryW(storeW, NULL), "CreateDirectoryW(store) failed: %lu", GetLastError());
    CHECK(CreateDirectoryW(outW, NULL), "CreateDirectoryW(out) failed: %lu", GetLastError());
    CHECK(CopyFileW(meW, exeW, FALSE), "CopyFileW(exe) failed: %lu", GetLastError());
    CHECK(CopyFileW(meW, spExeW, FALSE), "CopyFileW(spExe) failed: %lu", GetLastError());
    CHECK(write_text_file_w(pdbW, "dummy pdb"), "write pdb failed");
    CHECK(write_text_file_w(pingW, "ping"), "write pingme failed");
    CHECK(write_minimal_cab(cabW, "hello.txt", "DUP3_CAB_OK"), "write cab failed");

    /* 1. SymInitialize + SymGetSearchPath + SymSetSearchPath */
    HANDLE hsym = (HANDLE)(ULONG_PTR)0x14401234u;
    CHECK(fn_init(hsym, rootA, FALSE), "SymInitialize(accented) failed: %lu", GetLastError());
    char buf[MAX_PATH] = {};
    CHECK(fn_gsp(hsym, buf, sizeof buf) && strcmp(buf, rootA) == 0 && has_acp_e9_not_utf8(buf),
          "SymGetSearchPath got '%s' want '%s'", buf, rootA);
    CHECK(fn_ssp(hsym, storeA), "SymSetSearchPath(accented) failed");
    buf[0] = 0;
    CHECK(fn_gsp(hsym, buf, sizeof buf) && strcmp(buf, storeA) == 0 && has_acp_e9_not_utf8(buf),
          "SymGetSearchPath after set got '%s' want '%s'", buf, storeA);
    CHECK(fn_ssp(hsym, rootA), "SymSetSearchPath back to root failed");

    /* 2. SymLoadModuleEx + SymGetModuleInfo64 + SymEnumerateModules64 (review #6) */
    DWORD64 mbase = fn_lme(hsym, NULL, exeA, "mod\xE9", 0x20000000u, 0, NULL, 0);
    CHECK(mbase == 0x20000000u, "SymLoadModuleEx(accented) returned 0x%llx err=%lu", (unsigned long long)mbase, GetLastError());
    IMAGEHLP_MODULE64_ mi = {};
    mi.SizeOfStruct = sizeof mi;
    CHECK(fn_gmi(hsym, mbase, &mi), "SymGetModuleInfo64 failed: %lu", GetLastError());
    CHECK(has_acp_e9_not_utf8(mi.ImageName), "SymGetModuleInfo64.ImageName='%s' not ACP", mi.ImageName);
    CHECK(mi.TimeDateStamp != 0, "SymLoadModuleEx did not read PE headers from accented path");
    g_enum_mod_hits = 0; g_enum_mod_name[0] = 0;
    CHECK(fn_em64 && fn_em64(hsym, enum_mod_cb, NULL) && g_enum_mod_hits == 1 && has_acp_fc_not_utf8(g_enum_mod_name),
          "SymEnumerateModules64 hits=%d name='%s' (expected ACP 't\\xFC')", g_enum_mod_hits, g_enum_mod_name);

    /* 3. MapFileAndCheckSumA == MapFileAndCheckSumW */
    DWORD hsA = 0, csA = 0, hsW = 0, csW = 0;
    DWORD rW = fn_csumW(exeW, &hsW, &csW);
    DWORD rA = fn_csumA(exeA, &hsA, &csA);
    CHECK(rW == 0 && rA == 0 && hsA == hsW && csA == csW,
          "MapFileAndCheckSum A=%lu(%lx,%lx) W=%lu(%lx,%lx)", rA, hsA, csA, rW, hsW, csW);

    /* 4. FindExecutableImage */
    buf[0] = 0;
    HANDLE hf = fn_fei("t\xFC.exe", rootA, buf);
    CHECK(hf != NULL && has_acp_e9_not_utf8(buf), "FindExecutableImage failed h=%p buf='%s' err=%lu", hf, buf, GetLastError());
    if (hf) CloseHandle(hf);

    /* 5. SearchTreeForFile */
    buf[0] = 0;
    CHECK(fn_stf(rootA, "t\xFC.exe", buf) && has_acp_e9_not_utf8(buf),
          "SearchTreeForFile failed buf='%s' err=%lu", buf, GetLastError());

    /* 6. EnumDirTree */
    buf[0] = 0; g_enum_cb_hits = 0; g_enum_cb_path[0] = 0;
    CHECK(fn_edt(hsym, rootA, "t\xFC.exe", buf, enum_dir_cb, NULL) &&
          g_enum_cb_hits == 1 && has_acp_e9_not_utf8(buf) && has_acp_e9_not_utf8(g_enum_cb_path),
          "EnumDirTree failed hits=%d buf='%s' cb='%s' err=%lu", g_enum_cb_hits, buf, g_enum_cb_path, GetLastError());

    /* 7. SymFindFileInPath */
    buf[0] = 0;
    CHECK(fn_ffip(hsym, rootA, "t\xFC.exe", NULL, 0, 0, 0, buf, NULL, NULL) && has_acp_e9_not_utf8(buf),
          "SymFindFileInPath failed buf='%s' err=%lu", buf, GetLastError());

    /* 8. SymGetSymbolFile */
    buf[0] = 0;
    CHECK(fn_gsf(hsym, rootA, exeA, 2 /* sfPdb */, buf, sizeof buf, NULL, 0) && has_acp_e9_not_utf8(buf),
          "SymGetSymbolFile failed buf='%s' err=%lu", buf, GetLastError());

    /* 9. SymSrvIsStore */
    CHECK(fn_isstore(hsym, storeA), "SymSrvIsStore(accented) failed");

    /* 10. SymSrvGetFileIndexInfo (A == W parity + ACP file field) + SymSrvGetFileIndexString */
    SYMSRV_INDEX_INFO_ sii = {};
    SYMSRV_INDEX_INFOW_ siiW = {};
    sii.sizeofstruct = sizeof sii;
    siiW.sizeofstruct = sizeof siiW;
    BOOL fiiW_ok = fn_fiiW(exeW, &siiW, 0);
    DWORD fiiW_err = GetLastError();
    BOOL fiiA_ok = fn_fii(exeA, &sii, 0);
    DWORD fiiA_err = GetLastError();
    CHECK(fiiA_ok == fiiW_ok && fiiA_err == fiiW_err && sii.size == siiW.size && sii.size > 0 &&
          sii.timestamp == siiW.timestamp && strcmp(sii.file, "t\xFC.exe") == 0,
          "SymSrvGetFileIndexInfo(accented) A=(%d,err=%lu,sz=%lu,f='%s') W=(%d,err=%lu,sz=%lu)",
          fiiA_ok, fiiA_err, sii.size, sii.file, fiiW_ok, fiiW_err, siiW.size);
    buf[0] = 0;
    CHECK(fn_fis(hsym, NULL, exeA, buf, sizeof buf, 0) && buf[0] != 0,
          "SymSrvGetFileIndexString(accented) failed err=%lu", GetLastError());

    /* 11. SymSetHomeDirectory + SymGetHomeDirectory */
    char *hd = fn_shd(NULL, rootA);
    CHECK(hd != NULL && strcmp(hd, rootA) == 0 && has_acp_e9_not_utf8(hd),
          "SymSetHomeDirectory returned '%s' want '%s'", hd ? hd : "(null)", rootA);
    buf[0] = 0;
    CHECK(fn_ghd(0, buf, sizeof buf) != NULL && strcmp(buf, rootA) == 0 && has_acp_e9_not_utf8(buf),
          "SymGetHomeDirectory returned '%s' want '%s'", buf, rootA);

    /* 12. MakeSureDirectoryPathExists (plain + \\?\ extended prefix, review #5) */
    CHECK(fn_msdpe(deepA), "MakeSureDirectoryPathExists(accented) failed err=%lu", GetLastError());
    WCHAR deepDirW[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, deepDirA, -1, deepDirW, MAX_PATH);
    DWORD attr = GetFileAttributesW(deepDirW);
    CHECK(attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY),
          "MakeSureDirectoryPathExists did not create '%s' (attr=0x%lx)", deepDirA, attr);
    char extDirA[MAX_PATH], extLeafA[MAX_PATH];
    snprintf(extDirA, sizeof extDirA, "\\\\?\\%s\\ext\xE9\\sub", rootA);
    snprintf(extLeafA, sizeof extLeafA, "%s\\leaf.txt", extDirA);
    CHECK(fn_msdpe(extLeafA), "MakeSureDirectoryPathExists(\\\\?\\...) failed err=%lu", GetLastError());
    WCHAR extDirW[MAX_PATH], extParW[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, extDirA, -1, extDirW, MAX_PATH);
    DWORD eattr = GetFileAttributesW(extDirW);
    CHECK(eattr != INVALID_FILE_ATTRIBUTES && (eattr & FILE_ATTRIBUTE_DIRECTORY),
          "MakeSureDirectoryPathExists did not create '%s' (attr=0x%lx)", extDirA, eattr);

    /* 13. MapAndLoad + UnMapAndLoad */
    LOADED_IMAGE_ li = {};
    CHECK(fn_mal(exeA, NULL, &li, FALSE, TRUE), "MapAndLoad(accented) failed err=%lu", GetLastError());
    if (li.MappedAddress) fn_umal(&li);

    /* 14. ImageLoad + ImageUnload */
    LOADED_IMAGE_ *pli = fn_il("t\xFC.exe", rootA);
    CHECK(pli != NULL, "ImageLoad(accented) failed err=%lu", GetLastError());
    if (pli) fn_iul(pli);

    /* 15. SplitSymbols + UpdateDebugInfoFile */
    char dbgOutA[MAX_PATH] = {}, dbgUpdA[MAX_PATH] = {};
    CHECK(fn_split(spExeA, rootA, dbgOutA, 0) && has_acp_e9_not_utf8(dbgOutA),
          "SplitSymbols(accented) failed out='%s' err=%lu", dbgOutA, GetLastError());
    LOADED_IMAGE_ li2 = {};
    if (fn_mal(spExeA, NULL, &li2, FALSE, TRUE)) {
        CHECK(fn_udif(spExeA, rootA, dbgUpdA, li2.FileHeader) && has_acp_e9_not_utf8(dbgUpdA),
              "UpdateDebugInfoFile(accented) failed out='%s' err=%lu", dbgUpdA, GetLastError());
        fn_umal(&li2);
    }

    /* 16. cabinet!Extract + cabinet!DeleteExtractedFiles */
    CAB_SESSION_ sess = {};
    sess.Operation = 1 /* EXTRACT_FILLFILELIST */ | 2 /* EXTRACT_EXTRACTFILES */;
    snprintf(sess.Destination, sizeof sess.Destination, "%s", outA);
    LONG hr = fn_extract(&sess, cabA);
    CHECK(hr == 0 && sess.FileCount == 1, "cabinet!Extract(accented) hr=0x%08lx count=%d", (unsigned long)hr, sess.FileCount);
    WCHAR extW[MAX_PATH];
    snprintf(buf, sizeof buf, "%s\\hello.txt", outA);
    MultiByteToWideChar(CP_ACP, 0, buf, -1, extW, MAX_PATH);
    HANDLE he = CreateFileW(extW, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(he != INVALID_HANDLE_VALUE, "extracted file missing in accented dir");
    if (he != INVALID_HANDLE_VALUE) {
        char data[32] = {}; DWORD nr = 0;
        ReadFile(he, data, sizeof data - 1, &nr, NULL);
        CloseHandle(he);
        CHECK(strcmp(data, "DUP3_CAB_OK") == 0, "extracted payload '%s'", data);
    }
    fn_delcab(&sess);
    CHECK(GetFileAttributesW(extW) == INVALID_FILE_ATTRIBUTES, "DeleteExtractedFiles did not remove file in accented dir");

    fn_clean(hsym);

    /* Cleanup temp files */
    WCHAR dbgW[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, dbgOutA, -1, dbgW, MAX_PATH);
    DeleteFileW(extW); DeleteFileW(dbgW); DeleteFileW(spExeW); DeleteFileW(cabW);
    DeleteFileW(pdbW); DeleteFileW(exeW); DeleteFileW(pingW);
    RemoveDirectoryW(deepDirW);
    char deepParA[MAX_PATH]; snprintf(deepParA, sizeof deepParA, "%s\\d\xE9", rootA);
    WCHAR deepParW[MAX_PATH]; MultiByteToWideChar(CP_ACP, 0, deepParA, -1, deepParW, MAX_PATH);
    RemoveDirectoryW(deepParW);
    RemoveDirectoryW(extDirW);
    char extParA[MAX_PATH]; snprintf(extParA, sizeof extParA, "\\\\?\\%s\\ext\xE9", rootA);
    MultiByteToWideChar(CP_ACP, 0, extParA, -1, extParW, MAX_PATH);
    RemoveDirectoryW(extParW);
    RemoveDirectoryW(outW); RemoveDirectoryW(storeW); RemoveDirectoryW(rootW);
}

int main(int argc, char **argv)
{
    if (argc >= 4 && !strcmp(argv[1], "child")) return run_child(argv[2], argv[3]);
    if (argc < 2) { printf("usage: %s walk|ansi\n", argv[0]); return 2; }
    if (!strcmp(argv[1], "walk")) test_walk();
    else if (!strcmp(argv[1], "ansi")) test_ansi();
    else { printf("unknown arg: %s\n", argv[1]); return 2; }
    if (fails) { printf("FAILURES: %d\n", fails); return 1; }
    printf("TEST_CRT_DBGHELP_1440 %s OK\n", argv[1]);
    return 0;
}
