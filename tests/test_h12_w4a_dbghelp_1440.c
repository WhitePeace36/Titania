/* Regression test for Hunt-12 Wave 4A (src/dbghelp.cpp):
 * H12K-2:  find_by_name GetProcAddress off sym_lock
 * H12K-3:  SymInitializeW & SymEnumSymbols unprobed guest strings under sym_lock
 * H12K-6:  MiniDumpWriteDump UserStreamCount overflow/TOCTOU + probes; MiniDumpReadDumpStream probes
 * H12K-7:  load_symbols/parse_pdb_file/load_pdb/SymGetUnwindInfo remote & 64-bit base isolation
 * H12K-8:  read_pdb_sig_info >4 MiB DBI Stream 3 age read from block 0
 * H12K-11: Systematic guest probes across dbghelp/imagehlp + SymGetTypeInfo LocalAlloc leak
 * H12K-16: tt_wdbg_fptr swapped buf/size args to SymGetUnwindInfo
 * H12K-17: SymGetSearchPath >= 1024 char support
 * H12K-18: i386 StackWalk custom ReadMemory/FunctionTableAccess/GetModuleBase routines
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

__declspec(dllexport) __attribute__((noinline)) int h12_local_exported_fn(int x)
{
    volatile int a = x + 1;
    volatile int b = a * 3;
    return b ^ 0x55;
}

typedef struct {
    ULONG SizeOfStruct;
    ULONG TypeIndex;
    ULONG64 Reserved[2];
    ULONG Index;
    ULONG Size;
    ULONG64 ModBase;
    ULONG Flags;
    ULONG64 Value;
    ULONG64 Address;
    ULONG Register;
    ULONG Scope;
    ULONG Tag;
    ULONG NameLen;
    ULONG MaxNameLen;
    CHAR Name[1];
} SYM_INFO_A;

typedef struct {
    ULONG SizeOfStruct;
    ULONG TypeIndex;
    ULONG64 Reserved[2];
    ULONG Index;
    ULONG Size;
    ULONG64 ModBase;
    ULONG Flags;
    ULONG64 Value;
    ULONG64 Address;
    ULONG Register;
    ULONG Scope;
    ULONG Tag;
    ULONG NameLen;
    ULONG MaxNameLen;
    WCHAR Name[1];
} SYM_INFO_W;

typedef struct {
    DWORD SizeOfStruct;
    DWORD BaseOfImage;
    DWORD ImageSize;
    DWORD TimeDateStamp;
    DWORD CheckSum;
    DWORD NumSyms;
    DWORD SymType;
    CHAR ModuleName[32];
    CHAR ImageName[256];
    CHAR LoadedImageName[256];
} MOD_INFO32_A;

typedef struct {
    DWORD SizeOfStruct;
    DWORD BaseOfImage;
    DWORD ImageSize;
    DWORD TimeDateStamp;
    DWORD CheckSum;
    DWORD NumSyms;
    DWORD SymType;
    WCHAR ModuleName[32];
    WCHAR ImageName[256];
    WCHAR LoadedImageName[256];
} MOD_INFO32_W;

#pragma pack(push, 4)
typedef struct {
    DWORD ThreadId;
    PEXCEPTION_POINTERS ExceptionPointers;
    BOOL ClientPointers;
} MD_EXC_INFO;

typedef struct {
    ULONG Type;
    ULONG BufferSize;
    PVOID Buffer;
} MD_USER_STREAM;

typedef struct {
    ULONG UserStreamCount;
    MD_USER_STREAM *UserStreamArray;
} MD_USER_STREAM_INFO;

typedef struct {
    ULONG Signature;
    ULONG Version;
    ULONG NumberOfStreams;
    ULONG StreamDirectoryRva;
    ULONG CheckSum;
    ULONG TimeDateStamp;
    ULONG64 Flags;
} MD_HDR;
#pragma pack(pop)

typedef struct {
    DWORD sizeofstruct;
    char file[261];
    BOOL stripped;
    DWORD timestamp;
    DWORD size;
    char dbgfile[261];
    char pdbfile[261];
    GUID guid;
    DWORD sig;
    DWORD age;
} SYMSRV_IDX_INFO_A;

typedef struct {
    ULONG nSize;
    void (__cdecl *lpOutputRoutine)(const char *, ...);
    ULONG64 (WINAPI *lpGetExpressionRoutine)(const char *);
} WDBG_EXT_HDR;

typedef struct {
    DWORD64 Offset;
    WORD Segment;
    DWORD Mode;
} ADDR64_;

typedef struct {
    DWORD64 Thread;
    DWORD ThCallbackStack, ThCallbackBStore, NextCallback, FramePointer;
    DWORD64 KiCallUserMode, KeUserCallbackDispatcher, SystemRangeStart, KiUserExceptionDispatcher, StackBase, StackLimit;
    DWORD BuildVersion, RetpolineStubFunctionTableSize;
    DWORD64 RetpolineStubFunctionTable;
    DWORD RetpolineStubOffset, RetpolineStubSize;
    DWORD64 Reserved0[2];
} KDH64_;

typedef struct {
    ADDR64_ AddrPC, AddrReturn, AddrFrame, AddrStack, AddrBStore;
    void *FuncTableEntry;
    DWORD64 Params[4];
    BOOL Far, Virtual;
    DWORD64 Reserved[3];
    KDH64_ KdHelp;
    DWORD StackFrameSize;
    DWORD InlineFrameContext;
} SF_EX_;

#ifndef _WIN64
typedef struct { DWORD Offset; WORD Segment; DWORD Mode; } ADDR32_;
typedef struct {
    DWORD Thread, ThCallbackStack, NextCallback, FramePointer, KiCallUserMode, KeUserCallbackDispatcher,
          SystemRangeStart, ThCallbackBStore, KiUserExceptionDispatcher, StackBase, StackLimit, Reserved[5];
} KDH32_;
typedef struct {
    ADDR32_ AddrPC, AddrReturn, AddrFrame, AddrStack;
    void *FuncTableEntry;
    DWORD Params[4];
    BOOL Far, Virtual;
    DWORD Reserved[3];
    KDH32_ KdHelp;
    ADDR32_ AddrBStore;
} SF32_;
#endif

typedef BOOL (WINAPI *pSymInitialize)(HANDLE, const char *, BOOL);
typedef BOOL (WINAPI *pSymInitializeW)(HANDLE, const WCHAR *, BOOL);
typedef BOOL (WINAPI *pSymCleanup)(HANDLE);
typedef BOOL (WINAPI *pSymSetSearchPath)(HANDLE, const char *);
typedef BOOL (WINAPI *pSymGetSearchPath)(HANDLE, char *, DWORD);
typedef DWORD64 (WINAPI *pSymLoadModuleEx)(HANDLE, HANDLE, const char *, const char *, DWORD64, DWORD, void *, DWORD);
typedef BOOL (WINAPI *pSymFromAddr)(HANDLE, DWORD64, DWORD64 *, SYM_INFO_A *);
typedef BOOL (WINAPI *pSymFromAddrW)(HANDLE, DWORD64, DWORD64 *, SYM_INFO_W *);
typedef BOOL (WINAPI *pSymFromName)(HANDLE, const char *, SYM_INFO_A *);
typedef BOOL (WINAPI *pSymFromNameW)(HANDLE, const WCHAR *, SYM_INFO_W *);
typedef BOOL (WINAPI *pSymEnumSymbols)(HANDLE, DWORD64, const char *, void *, void *);
typedef BOOL (WINAPI *pSymEnumSymbolsEx)(HANDLE, DWORD64, const char *, void *, void *, DWORD);
typedef BOOL (WINAPI *pSymGetModuleInfo)(HANDLE, DWORD, MOD_INFO32_A *);
typedef BOOL (WINAPI *pSymGetModuleInfoW)(HANDLE, DWORD, MOD_INFO32_W *);
typedef BOOL (WINAPI *pSymGetTypeFromName)(HANDLE, ULONG64, const char *, SYM_INFO_A *);
typedef BOOL (WINAPI *pSymGetTypeInfo)(HANDLE, DWORD64, ULONG, DWORD, void *);
typedef BOOL (WINAPI *pSymGetSourceFileToken)(HANDLE, ULONG64, const char *, void **, DWORD *);
typedef BOOL (WINAPI *pSymGetSourceFileTokenW)(HANDLE, ULONG64, const WCHAR *, void **, DWORD *);
typedef BOOL (WINAPI *pSymGetUnwindInfo)(HANDLE, DWORD64, void *, ULONG *);
typedef DWORD (WINAPI *pUnDecorateSymbolName)(const char *, char *, DWORD, DWORD);
typedef BOOL (WINAPI *pMiniDumpWriteDump)(HANDLE, DWORD, HANDLE, int, MD_EXC_INFO *, MD_USER_STREAM_INFO *, void *);
typedef BOOL (WINAPI *pMiniDumpReadDumpStream)(void *, ULONG, void **, void **, ULONG *);
typedef void *(WINAPI *pCheckSumMappedFile)(void *, DWORD, DWORD *, DWORD *);
typedef DWORD (WINAPI *pMapFileAndCheckSumA)(const char *, DWORD *, DWORD *);
typedef DWORD (WINAPI *pMapFileAndCheckSumW)(const WCHAR *, DWORD *, DWORD *);
typedef BOOL (WINAPI *pSymSrvGetFileIndexInfo)(const char *, SYMSRV_IDX_INFO_A *, DWORD);
typedef void (WINAPI *pWinDbgExtensionDllInit)(void *, WORD, WORD);
typedef void (WINAPI *pWdbgFptr)(HANDLE, HANDLE, ULONG64, ULONG, const char *);
typedef BOOL (WINAPI *pStackWalkEx)(DWORD, HANDLE, HANDLE, SF_EX_ *, void *, void *, void *, void *, void *, DWORD);
#ifndef _WIN64
typedef BOOL (WINAPI *pStackWalk)(DWORD, HANDLE, HANDLE, SF32_ *, void *, void *, void *, void *, void *);
#endif

static BOOL WINAPI dummy_enum_cb(SYM_INFO_A *si, ULONG sz, void *ctx)
{
    (void)si; (void)sz; (void)ctx;
    return TRUE;
}

static char g_wdbg_out[512];
static void __cdecl capture_wdbg_out(const char *fmt, ...)
{
    if (!fmt) return;
    size_t cur = strlen(g_wdbg_out);
    if (cur + 1 >= sizeof(g_wdbg_out)) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_wdbg_out + cur, sizeof(g_wdbg_out) - cur, fmt, ap);
    va_end(ap);
}

static void wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void wr16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }

/* Synthesize a compact MSF 7.00 PDB (~36 KiB) with:
 *  - Stream 1 (PDB Info): age = 1, GUID = { 0x11, 0x22, ... }
 *  - Stream 2 (TPI): 1 LF_STRUCTURE record named "MyStruct" (tid 0x1000)
 *  - Stream 3 (DBI): reported size = 5 MiB (> 4 MiB cap!), block 0 has dbi_age = 7
 */
static BOOL write_synth_pdb(const char *path)
{
    const uint32_t bs = 4096;
    const uint32_t nblocks = 9;
    /* Block layout:
     * 0: MSF superblock
     * 1: FPM1
     * 2: FPM2
     * 3: directory block map (points to blocks 4, 5)
     * 4, 5: stream directory (8192 bytes: nstreams=4, ssizes[4], s0=0 blks, s1=1 blk, s2=1 blk, s3=1280 blks)
     * 6: Stream 1 (PDB Info, age=1)
     * 7: Stream 2 (TPI, 1 LF_STRUCTURE "MyStruct")
     * 8: Stream 3 block 0 (DBI header, sig=-1, ver=19990903, age=7)
     */
    uint8_t *img = (uint8_t *)calloc(nblocks, bs);
    if (!img) return FALSE;

    static const char magic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0";
    memcpy(img, magic, 32);
    wr32(img + 32, bs);        /* block_size */
    wr32(img + 36, 1);         /* fpm */
    wr32(img + 40, nblocks);   /* num_blocks */

    const uint32_t s3_size = 5u * 1024u * 1024u; /* 5 MiB -> 1280 blocks */
    const uint32_t s3_blks = s3_size / bs;       /* 1280 */
    const uint32_t dir_bytes = (1u + 4u + 1u + 1u + s3_blks) * 4u; /* 5148 bytes (2 blocks) */
    wr32(img + 44, dir_bytes);
    wr32(img + 48, 0);
    wr32(img + 52, 3);         /* block_map = block 3 */

    /* Block 3: directory block map */
    wr32(img + 3 * bs + 0, 4);
    wr32(img + 3 * bs + 4, 5);

    /* Blocks 4..5: stream directory */
    uint8_t *dir = img + 4 * bs;
    size_t o = 0;
    wr32(dir + o, 4); o += 4;       /* nstreams = 4 */
    wr32(dir + o, 0); o += 4;       /* s0 size */
    wr32(dir + o, 28); o += 4;      /* s1 size */
    wr32(dir + o, 56 + 32); o += 4; /* s2 (TPI) size */
    wr32(dir + o, s3_size); o += 4; /* s3 (DBI) size = 5 MiB */
    wr32(dir + o, 6); o += 4;       /* s1 blk 0 = 6 */
    wr32(dir + o, 7); o += 4;       /* s2 blk 0 = 7 */
    for (uint32_t k = 0; k < s3_blks; k++) {
        wr32(dir + o, 8); o += 4;   /* all s3 blocks point to block 8 */
    }

    /* Block 6: Stream 1 (PDB Info) */
    uint8_t *s1 = img + 6 * bs;
    wr32(s1 + 0, 20000404u);        /* ver */
    wr32(s1 + 4, 0x12345678u);      /* sig */
    wr32(s1 + 8, 1u);               /* age = 1 (DBI overrides to 7!) */
    for (int i = 0; i < 16; i++) s1[12 + i] = (uint8_t)(0xA0 + i);

    /* Block 7: Stream 2 (TPI) */
    uint8_t *s2 = img + 7 * bs;
    wr32(s2 + 0, 20040203u);        /* ver */
    wr32(s2 + 4, 56u);              /* hdr_sz */
    wr32(s2 + 8, 0x1000u);          /* ti_begin */
    wr32(s2 + 12, 0x1001u);         /* ti_end */
    wr32(s2 + 16, 32u);             /* rec_bytes */
    uint8_t *rec = s2 + 56;
    /* LF_STRUCTURE (0x1505): rlen=30 (leaf(2)+cnt(2)+props(2)+fl(4)+derived(4)+vshape(4)+sz(2)+"MyStruct\0"(9)+pad(1)) */
    wr16(rec + 0, 30);
    wr16(rec + 2, 0x1505u);
    wr16(rec + 4, 0);               /* cnt */
    wr16(rec + 6, 0);               /* props */
    wr32(rec + 8, 0);               /* fieldlist */
    wr32(rec + 12, 0);              /* derived */
    wr32(rec + 16, 0);              /* vshape */
    wr16(rec + 20, 16);             /* size = 16 */
    memcpy(rec + 22, "MyStruct", 9);

    /* Block 8: Stream 3 (DBI) header */
    uint8_t *s3 = img + 8 * bs;
    wr32(s3 + 0, 0xFFFFFFFFu);      /* dbi_sig */
    wr32(s3 + 4, 19990903u);        /* dbi_ver */
    wr32(s3 + 8, 7u);               /* dbi_age = 7 */

    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) { free(img); return FALSE; }
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, img, nblocks * bs, &wr, NULL) && wr == nblocks * bs;
    CloseHandle(hf);
    free(img);
    return ok;
}

#ifndef _WIN64
static uint32_t g_fake_stack[32];
static const DWORD g_fake_base = 0x50001000u;
static int g_rd32_calls = 0;
static int g_gmb32_calls = 0;
static int g_fta32_calls = 0;

static BOOL WINAPI fake_rd32(HANDLE proc, DWORD addr, void *buf, DWORD n, DWORD *got)
{
    (void)proc;
    g_rd32_calls++;
    if (addr < g_fake_base || n > sizeof(g_fake_stack) || (addr - g_fake_base) > sizeof(g_fake_stack) - n) {
        if (got) *got = 0;
        return FALSE;
    }
    memcpy(buf, (const uint8_t *)g_fake_stack + (addr - g_fake_base), n);
    if (got) *got = n;
    return TRUE;
}

static DWORD WINAPI fake_gmb32(HANDLE proc, DWORD addr)
{
    (void)proc; (void)addr;
    g_gmb32_calls++;
    return 0;
}

static void *WINAPI fake_fta32(HANDLE proc, DWORD addr)
{
    (void)proc; (void)addr;
    g_fta32_calls++;
    return (void *)0x12345678u;
}
#endif

int main(void)
{
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    HMODULE ih = LoadLibraryA("imagehlp.dll");
    CHECK(dh != NULL, "LoadLibrary(dbghelp.dll)");
    CHECK(ih != NULL, "LoadLibrary(imagehlp.dll)");
    if (!dh || !ih) return 1;

    pSymInitialize          fnSymInitialize          = (pSymInitialize)GetProcAddress(dh, "SymInitialize");
    pSymInitializeW         fnSymInitializeW         = (pSymInitializeW)GetProcAddress(dh, "SymInitializeW");
    pSymCleanup             fnSymCleanup             = (pSymCleanup)GetProcAddress(dh, "SymCleanup");
    pSymSetSearchPath       fnSymSetSearchPath       = (pSymSetSearchPath)GetProcAddress(dh, "SymSetSearchPath");
    pSymGetSearchPath       fnSymGetSearchPath       = (pSymGetSearchPath)GetProcAddress(dh, "SymGetSearchPath");
    pSymLoadModuleEx        fnSymLoadModuleEx        = (pSymLoadModuleEx)GetProcAddress(dh, "SymLoadModuleEx");
    pSymFromName            fnSymFromName            = (pSymFromName)GetProcAddress(dh, "SymFromName");
    pSymFromNameW           fnSymFromNameW           = (pSymFromNameW)GetProcAddress(dh, "SymFromNameW");
    pSymEnumSymbols         fnSymEnumSymbols         = (pSymEnumSymbols)GetProcAddress(dh, "SymEnumSymbols");
    pSymEnumSymbolsEx       fnSymEnumSymbolsEx       = (pSymEnumSymbolsEx)GetProcAddress(dh, "SymEnumSymbolsEx");
    pSymGetModuleInfo       fnSymGetModuleInfo       = (pSymGetModuleInfo)GetProcAddress(dh, "SymGetModuleInfo");
    pSymGetModuleInfoW      fnSymGetModuleInfoW      = (pSymGetModuleInfoW)GetProcAddress(dh, "SymGetModuleInfoW");
    pSymGetTypeFromName     fnSymGetTypeFromName     = (pSymGetTypeFromName)GetProcAddress(dh, "SymGetTypeFromName");
    pSymGetTypeInfo         fnSymGetTypeInfo         = (pSymGetTypeInfo)GetProcAddress(dh, "SymGetTypeInfo");
    pSymGetSourceFileToken  fnSymGetSourceFileToken  = (pSymGetSourceFileToken)GetProcAddress(dh, "SymGetSourceFileToken");
    pSymGetSourceFileTokenW fnSymGetSourceFileTokenW = (pSymGetSourceFileTokenW)GetProcAddress(dh, "SymGetSourceFileTokenW");
    pSymGetUnwindInfo       fnSymGetUnwindInfo       = (pSymGetUnwindInfo)GetProcAddress(dh, "SymGetUnwindInfo");
    pUnDecorateSymbolName   fnUnDecorateSymbolName   = (pUnDecorateSymbolName)GetProcAddress(dh, "UnDecorateSymbolName");
    pMiniDumpWriteDump      fnMiniDumpWriteDump      = (pMiniDumpWriteDump)GetProcAddress(dh, "MiniDumpWriteDump");
    pMiniDumpReadDumpStream fnMiniDumpReadDumpStream = (pMiniDumpReadDumpStream)GetProcAddress(dh, "MiniDumpReadDumpStream");
    pCheckSumMappedFile     fnCheckSumMappedFile     = (pCheckSumMappedFile)GetProcAddress(ih, "CheckSumMappedFile");
    pMapFileAndCheckSumA    fnMapFileAndCheckSumA    = (pMapFileAndCheckSumA)GetProcAddress(ih, "MapFileAndCheckSumA");
    pMapFileAndCheckSumW    fnMapFileAndCheckSumW    = (pMapFileAndCheckSumW)GetProcAddress(ih, "MapFileAndCheckSumW");
    pSymSrvGetFileIndexInfo fnSymSrvGetFileIndexInfo = (pSymSrvGetFileIndexInfo)GetProcAddress(dh, "SymSrvGetFileIndexInfo");
    pWinDbgExtensionDllInit fnWinDbgExtensionDllInit = (pWinDbgExtensionDllInit)GetProcAddress(dh, "WinDbgExtensionDllInit");
    pWdbgFptr               fnWdbgFptr               = (pWdbgFptr)GetProcAddress(dh, "fptr");
    pStackWalkEx            fnStackWalkEx            = (pStackWalkEx)GetProcAddress(dh, "StackWalkEx");
#ifndef _WIN64
    pStackWalk              fnStackWalk              = (pStackWalk)GetProcAddress(dh, "StackWalk");
#endif

    /* Guarded pages: [0]=RW, [1]=NOACCESS; separate [ro]=READONLY */
    uint8_t *two_pages = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    CHECK(two_pages != NULL && VirtualProtect(two_pages + 4096, 4096, PAGE_NOACCESS, &oldp), "setup guard page");
    uint8_t *no_page = two_pages + 4096;
    uint8_t *ro_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "alloc ro_page");
    memset(ro_page, 0, 4096);
    CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp), "protect ro_page");

    HANDLE proc = GetCurrentProcess();
    CHECK(fnSymInitialize(proc, NULL, TRUE), "SymInitialize(self)");

    /* --- H12K-3: SymInitializeW & SymEnumSymbols unprobed guest strings under sym_lock --- */
    {
        /* Tail of RW page filled with non-NUL WCHARs abutting NOACCESS page */
        WCHAR *bad_wpath = (WCHAR *)(two_pages + 4096 - 16);
        for (int i = 0; i < 8; i++) bad_wpath[i] = L'C';
        HANDLE hBad = (HANDLE)(ULONG_PTR)0x77112233u;
        CHECK(!fnSymInitializeW(hBad, bad_wpath, FALSE), "H12K-3: SymInitializeW rejects unterminated path");

        /* Confirm sym_lock is still healthy and not leaked */
        HANDLE hOk = (HANDLE)(ULONG_PTR)0x77112234u;
        CHECK(fnSymInitialize(hOk, NULL, FALSE) && fnSymCleanup(hOk), "H12K-3: sym_lock healthy after SymInitializeW");

        char *bad_mask = (char *)(two_pages + 4096 - 8);
        memset(bad_mask, 'a', 8);
        SetLastError(0);
        CHECK(!fnSymEnumSymbols(proc, 0, bad_mask, (void *)dummy_enum_cb, NULL) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-3: SymEnumSymbols rejects unterminated mask");
        SetLastError(0);
        CHECK(!fnSymEnumSymbolsEx(proc, 0, bad_mask, (void *)dummy_enum_cb, NULL, 0) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-3: SymEnumSymbolsEx rejects unterminated mask");
        CHECK(fnSymInitialize(hOk, NULL, FALSE) && fnSymCleanup(hOk), "H12K-3: sym_lock healthy after SymEnumSymbols");
    }

    /* --- H12K-2: find_by_name GetProcAddress fallback (forwarded export off sym_lock) --- */
    {
        struct { SYM_INFO_A si; char extra[128]; } sb;
        memset(&sb, 0, sizeof(sb));
        sb.si.SizeOfStruct = sizeof(SYM_INFO_A);
        sb.si.MaxNameLen = 128;
        void *ha = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "HeapAlloc");
        CHECK(fnSymFromName(proc, "kernel32!HeapAlloc", &sb.si) &&
              sb.si.Address == (DWORD64)(ULONG_PTR)ha, "H12K-2: SymFromName resolves forwarded kernel32!HeapAlloc");
    }

    /* --- H12K-17: SymGetSearchPath >= 1024 chars --- */
    {
        char long_path[1600];
        size_t pos = 0;
        for (int i = 0; pos + 16 < 1500; i++) {
            int w = snprintf(long_path + pos, sizeof(long_path) - pos, "%sC:\\sym_%04d", i ? ";" : "", i);
            pos += (size_t)w;
        }
        CHECK(pos >= 1400, "H12K-17: constructed >=1400 char path");
        CHECK(fnSymSetSearchPath(proc, long_path), "H12K-17: SymSetSearchPath(long)");
        char got[2048];
        memset(got, 0xCC, sizeof(got));
        CHECK(fnSymGetSearchPath(proc, got, sizeof(got)) && strcmp(got, long_path) == 0,
              "H12K-17: SymGetSearchPath returns full >=1024 char path");
        /* Short buffer still yields empty string + TRUE (Win11 parity) */
        memset(got, 0xCC, sizeof(got));
        CHECK(fnSymGetSearchPath(proc, got, 512) && got[0] == '\0',
              "H12K-17: SymGetSearchPath short buffer writes empty string");
    }

    /* --- H12K-7: Remote/dump base isolation & i386 64-bit base truncation --- */
    {
        typedef DWORD (WINAPI *pSymGetOptions_)(void);
        typedef DWORD (WINAPI *pSymSetOptions_)(DWORD);
        pSymGetOptions_ fnGetOpt = (pSymGetOptions_)GetProcAddress(dh, "SymGetOptions");
        pSymSetOptions_ fnSetOpt = (pSymSetOptions_)GetProcAddress(dh, "SymSetOptions");
        /* Win11 26100 S143-RP-01: non-virtual missing image requires SYMOPT_DEFERRED_LOADS (4) */
        DWORD saved_opts = fnGetOpt ? fnGetOpt() : 0;
        if (fnSetOpt) fnSetOpt(saved_opts | 0x00000004u /* SYMOPT_DEFERRED_LOADS */);
        DWORD64 self_exe = (DWORD64)(ULONG_PTR)GetModuleHandleA(NULL);
        HANDLE hDump = (HANDLE)(ULONG_PTR)0x55AA1234u;
        CHECK(fnSymInitialize(hDump, NULL, FALSE), "H12K-7: SymInitialize(hDump)");
        CHECK(fnSymLoadModuleEx(hDump, NULL, "fake_dump.dll", NULL, self_exe, 0x20000, NULL, 0) == self_exe,
              "H12K-7: SymLoadModuleEx(hDump, self_exe)");
        struct { SYM_INFO_A si; char extra[128]; } sb;
        memset(&sb, 0, sizeof(sb));
        sb.si.SizeOfStruct = sizeof(SYM_INFO_A);
        sb.si.MaxNameLen = 128;
        CHECK(!fnSymFromName(hDump, "h12_local_exported_fn", &sb.si),
              "H12K-7: remote/dump handle must NOT read local EXE exports at colliding base");
#ifdef _WIN64
        ULONG uw_sz = 0x1234;
        CHECK(!fnSymGetUnwindInfo(hDump, (DWORD64)(ULONG_PTR)h12_local_exported_fn, NULL, &uw_sz),
              "H12K-7: SymGetUnwindInfo on fake remote handle must NOT read local memory");
#else
        /* On i386, a 64-bit dump base whose low 32 bits equal self_exe must NOT truncate and read local EXE */
        DWORD64 hi_base = 0x00007FF700000000ULL | (DWORD)(ULONG_PTR)GetModuleHandleA(NULL);
        CHECK(fnSymLoadModuleEx(proc, NULL, "dump64.dll", NULL, hi_base, 0x20000, NULL, 0) == hi_base,
              "H12K-7: SymLoadModuleEx(self, 64-bit base on i386)");
        memset(&sb, 0, sizeof(sb));
        sb.si.SizeOfStruct = sizeof(SYM_INFO_A);
        sb.si.MaxNameLen = 128;
        CHECK(!fnSymFromName(proc, "dump64!h12_local_exported_fn", &sb.si),
              "H12K-7: i386 64-bit dump base must NOT truncate and read local EXE exports");
#endif
        CHECK(fnSymCleanup(hDump), "H12K-7: SymCleanup(hDump)");
        if (fnSetOpt) fnSetOpt(saved_opts);
    }

    /* --- H12K-8 + H12K-11(TPI): >4 MiB DBI Stream 3 age + SymGetTypeInfo/FromName probes --- */
    {
        char tmpdir[MAX_PATH];
        CHECK(GetTempPathA(sizeof(tmpdir), tmpdir) > 0, "GetTempPathA");
        char pdb_path[MAX_PATH];
        snprintf(pdb_path, sizeof(pdb_path), "%sh12_w4a_%lu.pdb", tmpdir, (unsigned long)GetCurrentProcessId());
        CHECK(write_synth_pdb(pdb_path), "write_synth_pdb");

        SYMSRV_IDX_INFO_A idx;
        memset(&idx, 0, sizeof(idx));
        idx.sizeofstruct = sizeof(idx);
        CHECK(fnSymSrvGetFileIndexInfo(pdb_path, &idx, 0) && idx.age == 7u,
              "H12K-8: SymSrvGetFileIndexInfo reads DBI age=7 from >4 MiB Stream 3");

        /* Load PDB directly onto a virtual/dump handle to test real TPI probes (H12K-11) */
        HANDLE hPdb = (HANDLE)(ULONG_PTR)0x55AA5678u;
        DWORD64 pdb_base = 0x22000000ULL;
        CHECK(fnSymInitialize(hPdb, NULL, FALSE), "H12K-11: SymInitialize(hPdb)");
        CHECK(fnSymLoadModuleEx(hPdb, NULL, pdb_path, "synthpdb", pdb_base, 0x10000, NULL, 0) == pdb_base,
              "H12K-11: SymLoadModuleEx(synth.pdb)");

        struct { SYM_INFO_A si; char extra[64]; } sb;
        memset(&sb, 0, sizeof(sb));
        sb.si.SizeOfStruct = sizeof(SYM_INFO_A);
        sb.si.MaxNameLen = 64;
        CHECK(fnSymGetTypeFromName(hPdb, pdb_base, "MyStruct", &sb.si) && sb.si.TypeIndex == 0x1000u,
              "H12K-11: SymGetTypeFromName finds MyStruct");

        /* Unprobed pointer tests on SymGetTypeFromName */
        CHECK(!fnSymGetTypeFromName(hPdb, pdb_base, (const char *)no_page, &sb.si) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-11: SymGetTypeFromName bad name");
        CHECK(!fnSymGetTypeFromName(hPdb, pdb_base, "MyStruct", (SYM_INFO_A *)ro_page) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-11: SymGetTypeFromName RO si");

        /* Unprobed pointer + LocalAlloc leak test on SymGetTypeInfo */
        WCHAR *tname = NULL;
        CHECK(fnSymGetTypeInfo(hPdb, pdb_base, 0x1000u, 1 /* TI_GET_SYMNAME */, &tname) &&
              tname != NULL && wcscmp(tname, L"MyStruct") == 0, "H12K-11: SymGetTypeInfo(TI_GET_SYMNAME) valid");
        if (tname) LocalFree(tname);
        CHECK(!fnSymGetTypeInfo(hPdb, pdb_base, 0x1000u, 1 /* TI_GET_SYMNAME */, ro_page) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-11: SymGetTypeInfo(TI_GET_SYMNAME, RO) no crash/leak");
        CHECK(!fnSymGetTypeInfo(hPdb, pdb_base, 0x1000u, 0 /* TI_GET_SYMTAG */, ro_page) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-11: SymGetTypeInfo(TI_GET_SYMTAG, RO) no crash");
        CHECK(!fnSymGetTypeInfo(hPdb, pdb_base, 0x1000u, 2 /* TI_GET_LENGTH */, ro_page) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-11: SymGetTypeInfo(TI_GET_LENGTH, RO) no crash");

        CHECK(fnSymCleanup(hPdb), "H12K-11: SymCleanup(hPdb)");
        DeleteFileA(pdb_path);
    }

    /* --- H12K-11: Remaining unprobed guest pointer checks --- */
    {
        struct { SYM_INFO_W si; WCHAR extra[64]; } sbw;
        memset(&sbw, 0, sizeof(sbw)); sbw.si.SizeOfStruct = sizeof(SYM_INFO_W); sbw.si.MaxNameLen = 64;

        CHECK(fnUnDecorateSymbolName("?foo@@YAXXZ", (char *)ro_page, 64, 0) == 0 &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-11: UnDecorateSymbolName RO out");
        CHECK(fnUnDecorateSymbolName("plain", (char *)ro_page, 64, 0) == 0 &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-11: UnDecorateSymbolName plain RO out");

        CHECK(!fnSymGetModuleInfo(proc, (DWORD)(ULONG_PTR)h12_local_exported_fn, (MOD_INFO32_A *)ro_page) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-11: SymGetModuleInfo RO mi");
        CHECK(!fnSymGetModuleInfoW(proc, (DWORD)(ULONG_PTR)h12_local_exported_fn, (MOD_INFO32_W *)ro_page) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-11: SymGetModuleInfoW RO mi");

        CHECK(!fnSymFromNameW(proc, (const WCHAR *)no_page, &sbw.si) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-11: SymFromNameW bad spec");
        CHECK(!fnSymFromNameW(proc, L"h12_local_exported_fn", (SYM_INFO_W *)ro_page) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-11: SymFromNameW RO si");

        void *tok = NULL; DWORD tsz = 0;
        DWORD64 exe_base = (DWORD64)(ULONG_PTR)GetModuleHandleA(NULL);
        CHECK(!fnSymGetSourceFileToken(proc, exe_base, "a.c", (void **)ro_page, &tsz) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-11: SymGetSourceFileToken RO token");
        CHECK(!fnSymGetSourceFileTokenW(proc, exe_base, (const WCHAR *)no_page, &tok, &tsz) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-11: SymGetSourceFileTokenW bad src");
        CHECK(!fnSymGetSourceFileTokenW(proc, exe_base, L"a.c", (void **)ro_page, &tsz) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-11: SymGetSourceFileTokenW RO token");

        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        SF_EX_ sfex;
        memset(&sfex, 0, sizeof(sfex));
        sfex.StackFrameSize = sizeof(sfex);
#ifdef _WIN64
        DWORD mach = IMAGE_FILE_MACHINE_AMD64;
#else
        DWORD mach = IMAGE_FILE_MACHINE_I386;
#endif
        CHECK(!fnStackWalkEx(mach, proc, GetCurrentThread(), (SF_EX_ *)ro_page, &ctx, NULL, NULL, NULL, NULL, 0) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-11: StackWalkEx RO frame");
        CHECK(!fnStackWalkEx(mach, proc, GetCurrentThread(), &sfex, ro_page, NULL, NULL, NULL, NULL, 0) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-11: StackWalkEx RO ctx");

        DWORD hs = 0, cs = 0;
        CHECK(fnCheckSumMappedFile(no_page, 64, &hs, &cs) == NULL &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-11: CheckSumMappedFile bad base");
        CHECK(fnCheckSumMappedFile(ro_page, 64, (DWORD *)ro_page, &cs) == NULL &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-11: CheckSumMappedFile RO header_sum");
        CHECK(fnCheckSumMappedFile(ro_page, 64, &hs, (DWORD *)ro_page) == NULL &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H12K-11: CheckSumMappedFile RO check_sum");

        CHECK(fnMapFileAndCheckSumW((const WCHAR *)no_page, &hs, &cs) == 1u,
              "H12K-11: MapFileAndCheckSumW bad path");
        CHECK(fnMapFileAndCheckSumW(L"C:\\nope.exe", (DWORD *)ro_page, &cs) == 1u,
              "H12K-11: MapFileAndCheckSumW RO header_sum");
        CHECK(fnMapFileAndCheckSumA("C:\\nope.exe", &hs, (DWORD *)ro_page) == 1u,
              "H12K-11: MapFileAndCheckSumA RO check_sum");
    }

    /* --- H12K-6: MiniDumpWriteDump UserStreamCount overflow/probes & MiniDumpReadDumpStream probes --- */
    {
        char tmpdir[MAX_PATH], dmp_path[MAX_PATH];
        GetTempPathA(sizeof(tmpdir), tmpdir);
        snprintf(dmp_path, sizeof(dmp_path), "%sh12_w4a_%lu.dmp", tmpdir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileA(dmp_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "H12K-6: create dump file");

        if (hf != INVALID_HANDLE_VALUE) {
            MD_USER_STREAM_INFO usi;
            usi.UserStreamCount = 0xFFFFFFF8u; /* would wrap int nstreams -> 0! */
            usi.UserStreamArray = NULL;
            CHECK(!fnMiniDumpWriteDump(proc, GetCurrentProcessId(), hf, 0, NULL, &usi, NULL) &&
                  GetLastError() == (0x80070000u | ERROR_INVALID_PARAMETER),
                  "H12K-6: MiniDumpWriteDump rejects overflowing UserStreamCount");

            usi.UserStreamCount = 1;
            usi.UserStreamArray = (MD_USER_STREAM *)no_page;
            CHECK(!fnMiniDumpWriteDump(proc, GetCurrentProcessId(), hf, 0, NULL, &usi, NULL) &&
                  GetLastError() == (0x80070000u | ERROR_INVALID_PARAMETER),
                  "H12K-6: MiniDumpWriteDump rejects unmapped UserStreamArray");

            MD_USER_STREAM bad_us = { 0x10001u, 32, no_page };
            usi.UserStreamCount = 1;
            usi.UserStreamArray = &bad_us;
            CHECK(!fnMiniDumpWriteDump(proc, GetCurrentProcessId(), hf, 0, NULL, &usi, NULL) &&
                  GetLastError() == (0x80070000u | ERROR_INVALID_PARAMETER),
                  "H12K-6: MiniDumpWriteDump rejects unmapped user stream Buffer");

            CHECK(!fnMiniDumpWriteDump(proc, GetCurrentProcessId(), hf, 0, (MD_EXC_INFO *)no_page, NULL, NULL) &&
                  GetLastError() == (0x80070000u | ERROR_INVALID_PARAMETER),
                  "H12K-6: MiniDumpWriteDump rejects unmapped exc");

            MD_EXC_INFO bad_exc = { GetCurrentThreadId(), (PEXCEPTION_POINTERS)no_page, FALSE };
            CHECK(!fnMiniDumpWriteDump(proc, GetCurrentProcessId(), hf, 0, &bad_exc, NULL, NULL) &&
                  GetLastError() == (0x80070000u | ERROR_INVALID_PARAMETER),
                  "H12K-6: MiniDumpWriteDump rejects unmapped ExceptionPointers");

            /* Valid write + read-back + MiniDumpReadDumpStream probes */
            static const char payload[] = "H12K-6-STREAM";
            MD_USER_STREAM ok_us = { 0x10001u, (ULONG)sizeof(payload), (void *)payload };
            usi.UserStreamCount = 1;
            usi.UserStreamArray = &ok_us;
            SetFilePointer(hf, 0, NULL, FILE_BEGIN);
            SetEndOfFile(hf);
            CHECK(fnMiniDumpWriteDump(proc, GetCurrentProcessId(), hf, 0, NULL, &usi, NULL),
                  "H12K-6: valid MiniDumpWriteDump with user stream");

            DWORD dsz = GetFileSize(hf, NULL);
            uint8_t *dbuf = (uint8_t *)malloc(dsz ? dsz : 1);
            DWORD rd = 0;
            SetFilePointer(hf, 0, NULL, FILE_BEGIN);
            CHECK(dbuf && ReadFile(hf, dbuf, dsz, &rd, NULL) && rd == dsz, "H12K-6: read back dump");

            void *sdir = NULL, *sptr = NULL;
            ULONG slen = 0;
            CHECK(fnMiniDumpReadDumpStream(dbuf, 0x10001u, &sdir, &sptr, &slen) &&
                  slen == sizeof(payload) && memcmp(sptr, payload, sizeof(payload)) == 0,
                  "H12K-6: MiniDumpReadDumpStream reads valid user stream");
            CHECK(!fnMiniDumpReadDumpStream(no_page, 7, &sdir, &sptr, &slen),
                  "H12K-6: MiniDumpReadDumpStream rejects unmapped base");
            CHECK(!fnMiniDumpReadDumpStream(dbuf, 7, (void **)ro_page, &sptr, &slen),
                  "H12K-6: MiniDumpReadDumpStream rejects RO dir out");
            CHECK(!fnMiniDumpReadDumpStream(dbuf, 7, &sdir, (void **)ro_page, &slen),
                  "H12K-6: MiniDumpReadDumpStream rejects RO stream out");
            CHECK(!fnMiniDumpReadDumpStream(dbuf, 7, &sdir, &sptr, (ULONG *)ro_page),
                  "H12K-6: MiniDumpReadDumpStream rejects RO size out");

            /* Truncated header pointing StreamDirectoryRva into NOACCESS page */
            MD_HDR *bad_hdr = (MD_HDR *)(two_pages + 4096 - sizeof(MD_HDR));
            memset(bad_hdr, 0, sizeof(*bad_hdr));
            bad_hdr->Signature = 0x504D444Du;
            bad_hdr->NumberOfStreams = 4;
            bad_hdr->StreamDirectoryRva = sizeof(MD_HDR); /* lands directly on NOACCESS page */
            CHECK(!fnMiniDumpReadDumpStream(bad_hdr, 7, &sdir, &sptr, &slen),
                  "H12K-6: MiniDumpReadDumpStream rejects OOB StreamDirectoryRva");

            free(dbuf);
            CloseHandle(hf);
            DeleteFileA(dmp_path);
        }
    }

    /* --- H12K-16: tt_wdbg_fptr swapped buf/size args --- */
#ifdef _WIN64
    {
        WDBG_EXT_HDR ext = { sizeof(ext), capture_wdbg_out, NULL };
        fnWinDbgExtensionDllInit(&ext, 10, 0);
        g_wdbg_out[0] = '\0';
        fnWdbgFptr(proc, GetCurrentThread(), (ULONG64)(ULONG_PTR)h12_local_exported_fn, 0, "");
        const char *u = strstr(g_wdbg_out, "unwind_bytes=");
        unsigned uw = u ? (unsigned)strtoul(u + 13, NULL, 10) : 0u;
        CHECK(u != NULL && uw > 0u, "H12K-16: wdbg fptr reports nonzero unwind_bytes on x64");
    }
#endif

    /* --- H12K-18: i386 StackWalk custom ReadMemory/FunctionTableAccess/GetModuleBase --- */
#ifndef _WIN64
    {
        memset(g_fake_stack, 0, sizeof(g_fake_stack));
        /* Frame 0 at g_fake_base (ebp=0x50001000): saved_ebp=0x50001020, ret=0x40123456, param0=0xCAFEBABE */
        g_fake_stack[0] = g_fake_base + 0x20u;
        g_fake_stack[1] = 0x40123456u;
        g_fake_stack[2] = 0xCAFEBABEu;
        /* Frame 1 at g_fake_base+0x20: saved_ebp=0, ret=0 (end of chain) */
        g_fake_stack[8] = 0u;
        g_fake_stack[9] = 0u;

        g_rd32_calls = 0; g_gmb32_calls = 0; g_fta32_calls = 0;
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.Eip = 0x40100000u;
        ctx.Esp = g_fake_base;
        ctx.Ebp = g_fake_base;

        SF32_ sf;
        memset(&sf, 0, sizeof(sf));
        sf.AddrPC.Offset = ctx.Eip; sf.AddrPC.Mode = 3;
        sf.AddrFrame.Offset = ctx.Ebp; sf.AddrFrame.Mode = 3;
        sf.AddrStack.Offset = ctx.Esp; sf.AddrStack.Mode = 3;

        HANDLE hFake = (HANDLE)(ULONG_PTR)0x55AA9999u;
        BOOL r1 = fnStackWalk(IMAGE_FILE_MACHINE_I386, hFake, (HANDLE)1, &sf, &ctx,
                              (void *)fake_rd32, (void *)fake_fta32, (void *)fake_gmb32, NULL);
        CHECK(r1 && sf.AddrPC.Offset == 0x40100000u && sf.AddrReturn.Offset == 0x40123456u &&
              sf.Params[0] == 0xCAFEBABEu && sf.FuncTableEntry == (void *)0x12345678u,
              "H12K-18: i386 StackWalk frame 0 uses custom rd/gmb/fta");
        BOOL r2 = fnStackWalk(IMAGE_FILE_MACHINE_I386, hFake, (HANDLE)1, &sf, &ctx,
                              (void *)fake_rd32, (void *)fake_fta32, (void *)fake_gmb32, NULL);
        CHECK(r2 && sf.AddrPC.Offset == 0x40123456u && sf.AddrFrame.Offset == g_fake_base + 0x20u &&
              sf.AddrReturn.Offset == 0u,
              "H12K-18: i386 StackWalk frame 1 unwinds via custom rd");
        CHECK(g_rd32_calls > 0 && g_gmb32_calls > 0 && g_fta32_calls >= 2,
              "H12K-18: i386 StackWalk invoked rd32, gmb32, and fta32 callbacks");
    }
#endif

    CHECK(fnSymCleanup(proc), "SymCleanup(self)");
    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(two_pages, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H12_W4A_DBGHELP_1440 OK\n");
        return 0;
    }
    printf("TEST_H12_W4A_DBGHELP_1440 FAILED (%d)\n", g_fails);
    return 1;
}
