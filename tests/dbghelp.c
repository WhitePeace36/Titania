/* dbghelp (src/dbghelp.cpp): the symbol handler with export symbols, module information, StackWalk64
 * through real call chains, PE image helpers, EnumerateLoadedModules and MiniDumpWriteDump read back
 * with MiniDumpReadDumpStream. At least one successful and one failing case per function. */
#define _WIN32_WINNT 0x0A00
#define NTDDI_VERSION 0x0A000000
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <dbghelp.h>
#include <compressapi.h>
#include <werapi.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
static HANDLE proc;

__declspec(dllexport) __declspec(noinline) int dbg_exported_one(int x) { return x * 3 + 1; }
__declspec(dllexport) __declspec(noinline) int dbg_exported_two(int x) { return x * 5 + 2; }

/* a call chain with frame pointers (the x86 walk follows EBP) */
static DWORD64 frames[32]; static int nframes;
static CONTEXT captured;
__attribute__((noinline, optimize("no-omit-frame-pointer"))) __declspec(dllexport) void dbg_walk_c(void)
{
    RtlCaptureContext(&captured);
    STACKFRAME64 f; memset(&f, 0, sizeof f);
#ifdef _WIN64
    DWORD machine = IMAGE_FILE_MACHINE_AMD64;
#else
    DWORD machine = IMAGE_FILE_MACHINE_I386;
    f.AddrPC.Offset = captured.Eip; f.AddrFrame.Offset = captured.Ebp; f.AddrStack.Offset = captured.Esp;
    f.AddrPC.Mode = f.AddrFrame.Mode = f.AddrStack.Mode = AddrModeFlat;
#endif
    CONTEXT c = captured;
    nframes = 0;
    while (nframes < 32 && StackWalk64(machine, proc, GetCurrentThread(), &f, &c, NULL, SymFunctionTableAccess64, SymGetModuleBase64, NULL))
        frames[nframes++] = f.AddrPC.Offset;
}
__attribute__((noinline, optimize("no-omit-frame-pointer"))) __declspec(dllexport) void dbg_walk_b(void) { dbg_walk_c(); __asm__ volatile(""); }
__attribute__((noinline, optimize("no-omit-frame-pointer"))) __declspec(dllexport) void dbg_walk_a(void) { dbg_walk_b(); __asm__ volatile(""); }

static int name_at(DWORD64 addr, char *out, size_t n)
{
    char buf[sizeof(SYMBOL_INFO) + 256];
    SYMBOL_INFO *si = (SYMBOL_INFO *)buf;
    si->SizeOfStruct = sizeof(SYMBOL_INFO); si->MaxNameLen = 256;
    DWORD64 disp = 0;
    if (!SymFromAddr(proc, addr, &disp, si)) return 0;
    snprintf(out, n, "%s", si->Name);
    return 1;
}
static int enum_count;
static BOOL CALLBACK count_syms(PSYMBOL_INFO si, ULONG size, PVOID ctx) { (void)size; (void)ctx; if (!strncmp(si->Name, "dbg_exported_", 13)) enum_count++; return TRUE; }
static int mod_count, saw_exe;
static BOOL CALLBACK count_mods(PCSTR name, DWORD64 base, ULONG size, PVOID ctx) { (void)name; (void)size; (void)ctx; mod_count++; if (base == (DWORD64)(ULONG_PTR)GetModuleHandleA(NULL)) saw_exe = 1; return TRUE; }

static void test_symbols(void)
{
    char buf[sizeof(SYMBOL_INFO) + 256];
    SYMBOL_INFO *si = (SYMBOL_INFO *)buf;
    DWORD64 disp = 0;
    si->SizeOfStruct = sizeof(SYMBOL_INFO); si->MaxNameLen = 256;
    SetLastError(0xdeadbeef);
    CHECK(!SymFromAddr((HANDLE)0x1234, (DWORD64)(ULONG_PTR)dbg_exported_one, &disp, si) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(SymInitialize(proc, NULL, TRUE));
    CHECK(SymInitialize(proc, NULL, TRUE));                              /* again: still TRUE, like native */
    DWORD opts = SymGetOptions();
    CHECK(SymSetOptions(opts | SYMOPT_LOAD_LINES) == (opts | SYMOPT_LOAD_LINES) && SymGetOptions() == (opts | SYMOPT_LOAD_LINES));
    SymSetOptions(opts);
    char path[MAX_PATH];
    CHECK(SymSetSearchPath(proc, "C:\\symbols;C:\\more") && SymGetSearchPath(proc, path, sizeof path) && !strcmp(path, "C:\\symbols;C:\\more"));
    CHECK(!SymSetSearchPath((HANDLE)0x1234, "x"));

    DWORD64 exe = (DWORD64)(ULONG_PTR)GetModuleHandleA(NULL);
    CHECK(SymGetModuleBase64(proc, (DWORD64)(ULONG_PTR)dbg_exported_one) == exe);
    SetLastError(0xdeadbeef);
    CHECK(SymGetModuleBase64(proc, 0x10) == 0);
    IMAGEHLP_MODULE64 mi; memset(&mi, 0, sizeof mi); mi.SizeOfStruct = sizeof mi;
    CHECK(SymGetModuleInfo64(proc, (DWORD64)(ULONG_PTR)dbg_exported_one, &mi));
    CHECK(mi.BaseOfImage == exe && mi.ImageSize > 0 && !strcmp(mi.ModuleName, "dbghelp") && mi.SymType == SymExport && mi.NumSyms >= 5);
    mi.SizeOfStruct = 12;
    SetLastError(0xdeadbeef);
    CHECK(!SymGetModuleInfo64(proc, exe, &mi) && GetLastError() == ERROR_INVALID_PARAMETER);

    CHECK(SymFromAddr(proc, (DWORD64)(ULONG_PTR)dbg_exported_one + 2, &disp, si));
    CHECK(!strcmp(si->Name, "dbg_exported_one") && disp == 2 && si->ModBase == exe && si->Address == (DWORD64)(ULONG_PTR)dbg_exported_one);
    SetLastError(0xdeadbeef);
    CHECK(!SymFromAddr(proc, 0x10, &disp, si) && GetLastError() == ERROR_MOD_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(!SymFromAddr(proc, exe + 1, &disp, si) && GetLastError() == ERROR_INVALID_ADDRESS);   /* before any symbol */
    /* builtin functions resolve by their entry point */
    FARPROC cf = GetProcAddress(GetModuleHandleA("kernel32.dll"), "CreateFileW");
    char name[64];
    CHECK(name_at((DWORD64)(ULONG_PTR)cf, name, sizeof name) && !strcmp(name, "CreateFileW"));

    si->SizeOfStruct = sizeof(SYMBOL_INFO); si->MaxNameLen = 256;
    CHECK(SymFromName(proc, "dbg_exported_two", si) && si->Address == (DWORD64)(ULONG_PTR)dbg_exported_two);
    CHECK(SymFromName(proc, "dbghelp!dbg_exported_one", si) && si->Address == (DWORD64)(ULONG_PTR)dbg_exported_one);
    CHECK(SymFromName(proc, "kernel32!CreateFileW", si) && si->Address == (DWORD64)(ULONG_PTR)cf);
    CHECK(!SymFromName(proc, "no_such_symbol_here", si));
    enum_count = 0;
    CHECK(SymEnumSymbols(proc, 0, "dbghelp!dbg_exported_*", count_syms, NULL) && enum_count == 2);
    enum_count = 0;
    CHECK(SymEnumSymbols(proc, exe, "*two", count_syms, NULL) && enum_count == 1);
    CHECK(!SymEnumSymbols(proc, 0, "*", NULL, NULL));
    /* a byte buffer: GCC folds strcmp on a Name[1] member of an enclosing struct as if it held one char */
    char symbuf[sizeof(IMAGEHLP_SYMBOL64) + 128];
    IMAGEHLP_SYMBOL64 *s64 = (IMAGEHLP_SYMBOL64 *)symbuf;
    s64->SizeOfStruct = sizeof(IMAGEHLP_SYMBOL64); s64->MaxNameLength = 128;
    disp = 0;
    CHECK(SymGetSymFromAddr64(proc, (DWORD64)(ULONG_PTR)dbg_exported_two + 1, &disp, s64) && !strcmp(s64->Name, "dbg_exported_two") && disp == 1);
    CHECK(SymGetSymFromName64(proc, "dbg_exported_one", s64) && s64->Address == (DWORD64)(ULONG_PTR)dbg_exported_one);
    s64->SizeOfStruct = 4;
    CHECK(!SymGetSymFromAddr64(proc, (DWORD64)(ULONG_PTR)dbg_exported_two, &disp, s64));
    IMAGEHLP_LINE64 line = { sizeof line };
    DWORD ldisp;
    CHECK(!SymGetLineFromAddr64(proc, (DWORD64)(ULONG_PTR)dbg_exported_one, &ldisp, &line));   /* no line information */
    char und[64];
    CHECK(UnDecorateSymbolName("plain_name", und, sizeof und, UNDNAME_COMPLETE) == 10 && !strcmp(und, "plain_name"));
    CHECK(UnDecorateSymbolName("plain_name", und, 6, UNDNAME_COMPLETE) == 5 && !strcmp(und, "plain"));
    CHECK(UnDecorateSymbolName("x", NULL, 0, 0) == 0);
}

/* SymGetSymFromAddr / SymGetLineFromAddr: the 32-bit forms (DWORD address, IMAGEHLP_SYMBOL with a DWORD
 * Address), exported by both arches; called through GetProcAddress because x64 headers map the names to the 64
 * forms. Bug (topic 231): SymGetSymFromAddr was missing; SymGetLineFromAddr was the 64 form, whose 20 argument
 * bytes unbalanced an i386 caller's stack (16 bytes pushed). */
struct sym32 { DWORD SizeOfStruct, Address, Size, Flags, MaxNameLength; char Name[1]; };
typedef BOOL (WINAPI *symaddr32_fn)(HANDLE, DWORD, DWORD *, struct sym32 *);
typedef BOOL (WINAPI *lineaddr32_fn)(HANDLE, DWORD, DWORD *, void *);
#ifndef _WIN64
/* ESP change across a stdcall call with 4 DWORD arguments (0 when the callee pops exactly 16 bytes) */
static void *g_fn; static DWORD g_a1, g_a2;
static int esp_delta(void *fn, DWORD a1, DWORD a2)
{
    int delta;
    g_fn = fn; g_a1 = a1; g_a2 = a2;
    __asm__ volatile("movl %%esp, %%esi\n\tpushl $0\n\tpushl $0\n\tpushl %[a2]\n\tpushl %[a1]\n\tcall *%[fn]\n\t"
                     "movl %%esp, %%eax\n\tsubl %%esi, %%eax\n\tmovl %%esi, %%esp"
                     : "=a"(delta) : [a1] "m"(g_a1), [a2] "m"(g_a2), [fn] "m"(g_fn) : "ecx", "edx", "esi", "memory", "cc");
    return delta;
}
#endif
static void test_sym32(void)
{
    HMODULE dh = GetModuleHandleA("dbghelp.dll");
    symaddr32_fn get = (symaddr32_fn)GetProcAddress(dh, "SymGetSymFromAddr");
    lineaddr32_fn line = (lineaddr32_fn)GetProcAddress(dh, "SymGetLineFromAddr");
    CHECK(get != NULL && line != NULL);
    if (!get || !line) return;
    char buf[sizeof(struct sym32) + 64];
    struct sym32 *s = (struct sym32 *)buf;
    ULONG_PTR two = (ULONG_PTR)dbg_exported_two;
    DWORD disp;
    if ((ULONG_PTR)(DWORD)two == two) {   /* i386, or an x64 image below 4 GB */
        memset(buf, 0xcc, sizeof buf); s->SizeOfStruct = sizeof *s; s->MaxNameLength = 64; disp = 0xdeadbeef;
        CHECK(get(proc, (DWORD)two + 3, &disp, s));
        CHECK(!strcmp(s->Name, "dbg_exported_two") && s->Address == (DWORD)two && disp == 3 && s->Flags == SYMFLAG_EXPORT && s->Size == 0);
        CHECK(get(proc, (DWORD)two, NULL, s) && s->Address == (DWORD)two);   /* no displacement pointer */
        memset(buf, 0xcc, sizeof buf); s->SizeOfStruct = sizeof *s; s->MaxNameLength = 5;
        CHECK(get(proc, (DWORD)two, &disp, s) && !memcmp(s->Name, "dbg_", 5) && (BYTE)s->Name[5] == 0xcc && disp == 0);   /* truncated, terminated, no overrun */
        memset(buf, 0xcc, sizeof buf); s->SizeOfStruct = sizeof *s; s->MaxNameLength = 0;
        CHECK(get(proc, (DWORD)two, &disp, s) && (BYTE)s->Name[0] == 0xcc);   /* no name buffer: Name untouched */
    } else {
        s->SizeOfStruct = sizeof *s; s->MaxNameLength = 64; disp = 0xdeadbeef;
        SetLastError(0xdeadbeef);   /* the image is above 4 GB: the DWORD address cannot reach it */
        CHECK(!get(proc, (DWORD)two, &disp, s) && GetLastError() != 0xdeadbeef && disp == 0xdeadbeef);
    }
    s->SizeOfStruct = sizeof *s; s->MaxNameLength = 64; disp = 0xdeadbeef;
    SetLastError(0xdeadbeef);
    CHECK(!get(proc, 0x10, &disp, s) && GetLastError() == ERROR_MOD_NOT_FOUND && disp == 0xdeadbeef);
    SetLastError(0xdeadbeef);
    CHECK(!get(proc, 0xffffffff, &disp, s) && GetLastError() != 0xdeadbeef);
    SetLastError(0xdeadbeef);
    CHECK(!get(proc, (DWORD)two, &disp, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    s->SizeOfStruct = 4;
    SetLastError(0xdeadbeef);
    CHECK(!get(proc, (DWORD)two, &disp, s) && GetLastError() == ERROR_INVALID_PARAMETER);
    s->SizeOfStruct = sizeof *s;
    SetLastError(0xdeadbeef);
    CHECK(!get((HANDLE)0x1234, (DWORD)two, &disp, s) && GetLastError() == ERROR_INVALID_HANDLE);
    /* SymGetLineFromAddr: no line information, and the caller's stack stays balanced (i386 stdcall) */
    IMAGEHLP_LINE l32; memset(&l32, 0, sizeof l32); l32.SizeOfStruct = sizeof l32;
    DWORD ld = 0xdeadbeef;
    CHECK(!line(proc, (DWORD)two, &ld, &l32));
    CHECK(!line(proc, (DWORD)two, &ld, &l32));
    SetLastError(0xdeadbeef);
    CHECK(!line(proc, (DWORD)two, &ld, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
#ifndef _WIN64
    CHECK(esp_delta((void *)line, (DWORD)proc, (DWORD)two) == 0);
    CHECK(esp_delta((void *)get, (DWORD)proc, (DWORD)two) == 0);
#endif
}

static void test_walk(void)
{
    dbg_walk_a();
    CHECK(nframes >= 4);
    char n0[64] = "", n1[64] = "", n2[64] = "", n3[64] = "";
    name_at(frames[0], n0, sizeof n0); name_at(frames[1], n1, sizeof n1); name_at(frames[2], n2, sizeof n2); name_at(frames[3], n3, sizeof n3);
    if (strcmp(n0, "dbg_walk_c") || strcmp(n1, "dbg_walk_b") || strcmp(n2, "dbg_walk_a")) printf("  walk: %s %s %s %s\n", n0, n1, n2, n3);
    CHECK(!strcmp(n0, "dbg_walk_c") && !strcmp(n1, "dbg_walk_b") && !strcmp(n2, "dbg_walk_a"));
    STACKFRAME64 f; memset(&f, 0, sizeof f);
    CONTEXT c = captured;
    SetLastError(0xdeadbeef);
    CHECK(!StackWalk64(0x1234, proc, GetCurrentThread(), &f, &c, NULL, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!StackWalk64(IMAGE_FILE_MACHINE_AMD64 + IMAGE_FILE_MACHINE_I386, proc, GetCurrentThread(), NULL, &c, NULL, NULL, NULL, NULL));
#ifdef _WIN64
    CHECK(SymFunctionTableAccess64(proc, (DWORD64)(ULONG_PTR)dbg_walk_b) != NULL);
#endif
}

static void test_images(void)
{
    HMODULE exe = GetModuleHandleA(NULL);
    PIMAGE_NT_HEADERS nt = ImageNtHeader(exe);
    CHECK(nt && nt->Signature == IMAGE_NT_SIGNATURE);
    CHECK(ImageNtHeader((void *)GetModuleHandleA(NULL) + 0x100) == NULL);
    ULONG size = 0;
    PIMAGE_EXPORT_DIRECTORY ed = ImageDirectoryEntryToData(exe, TRUE, IMAGE_DIRECTORY_ENTRY_EXPORT, &size);
    CHECK(ed && size > 0 && ed->NumberOfNames >= 5);
    CHECK(ImageDirectoryEntryToData(exe, TRUE, IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR, &size) == NULL);
    PIMAGE_SECTION_HEADER sec = ImageRvaToSection(nt, exe, (ULONG)((BYTE *)dbg_exported_one - (BYTE *)exe));
    CHECK(sec && !memcmp(sec->Name, ".text", 5));
    CHECK(ImageRvaToSection(nt, exe, 0x7FFFFFF0) == NULL);
    CHECK(GetTimestampForLoadedLibrary(exe) == nt->FileHeader.TimeDateStamp);
    mod_count = saw_exe = 0;
    CHECK(EnumerateLoadedModules64(proc, count_mods, NULL) && mod_count >= 2 && saw_exe);
    CHECK(!EnumerateLoadedModules64(proc, NULL, NULL));
    char dir[MAX_PATH]; GetTempPathA(sizeof dir, dir);
    strcat(dir, "titania-dbghelp\\a\\b\\file.txt");
    CHECK(MakeSureDirectoryPathExists(dir));
    *strrchr(dir, '\\') = 0;
    CHECK(GetFileAttributesA(dir) & FILE_ATTRIBUTE_DIRECTORY);
    CHECK(!MakeSureDirectoryPathExists(""));
    CHECK(ImagehlpApiVersion() && ImagehlpApiVersion()->MajorVersion >= 4);
}

static LONG WINAPI capture_filter(EXCEPTION_POINTERS *ep, EXCEPTION_RECORD *rec, CONTEXT *ctx) { *rec = *ep->ExceptionRecord; *ctx = *ep->ContextRecord; return EXCEPTION_EXECUTE_HANDLER; }
static EXCEPTION_RECORD xrec; static CONTEXT xctx;
static LONG WINAPI veh(EXCEPTION_POINTERS *ep) { if (ep->ExceptionRecord->ExceptionCode == 0xE0000123) { capture_filter(ep, &xrec, &xctx); ep->ContextRecord->
#ifdef _WIN64
    Rip
#else
    Eip
#endif
    += 0; return EXCEPTION_CONTINUE_EXECUTION; } return EXCEPTION_CONTINUE_SEARCH; }

static void test_minidump(void)
{
    char path[MAX_PATH]; GetTempPathA(sizeof path, path); strcat(path, "titania-test.dmp");
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    PVOID h = AddVectoredExceptionHandler(1, veh);
    RaiseException(0xE0000123, 0, 0, NULL);                               /* continued by the handler */
    RemoveVectoredExceptionHandler(h);
    EXCEPTION_POINTERS ep = { &xrec, &xctx };
    MINIDUMP_EXCEPTION_INFORMATION mei = { GetCurrentThreadId(), &ep, FALSE };
    char note[] = "titania user stream";
    MINIDUMP_USER_STREAM us = { LastReservedStream + 1, sizeof note, note };
    MINIDUMP_USER_STREAM_INFORMATION usi = { 1, &us };
    CHECK(MiniDumpWriteDump(proc, GetCurrentProcessId(), f, MiniDumpNormal, &mei, &usi, NULL));
    SetLastError(0xdeadbeef);
    CHECK(!MiniDumpWriteDump(proc, GetCurrentProcessId(), INVALID_HANDLE_VALUE, MiniDumpNormal, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(!MiniDumpWriteDump(proc, GetCurrentProcessId() + 4, f, MiniDumpNormal, NULL, NULL, NULL));
    DWORD sz = GetFileSize(f, NULL);
    HANDLE map = CreateFileMappingA(f, NULL, PAGE_READONLY, 0, 0, NULL);
    BYTE *base = map ? MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0) : NULL;
    CHECK(base && sz > 4096 && !memcmp(base, "MDMP", 4));
    if (base) {
        PMINIDUMP_DIRECTORY d; PVOID s; ULONG ssz;
        CHECK(MiniDumpReadDumpStream(base, SystemInfoStream, &d, &s, &ssz) && ssz == sizeof(MINIDUMP_SYSTEM_INFO));
#ifdef _WIN64
        CHECK(((MINIDUMP_SYSTEM_INFO *)s)->ProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64);
#else
        CHECK(((MINIDUMP_SYSTEM_INFO *)s)->ProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL);
#endif
        CHECK(((MINIDUMP_SYSTEM_INFO *)s)->MajorVersion == 10);
        CHECK(MiniDumpReadDumpStream(base, ThreadListStream, &d, &s, &ssz));
        MINIDUMP_THREAD_LIST *tl = s;
        int me = 0;
        for (ULONG32 i = 0; i < tl->NumberOfThreads; i++) if (tl->Threads[i].ThreadId == GetCurrentThreadId()) { me = 1; CHECK(tl->Threads[i].Stack.Memory.DataSize > 0 && tl->Threads[i].ThreadContext.DataSize == sizeof(CONTEXT)); }
        CHECK(me);
        CHECK(MiniDumpReadDumpStream(base, ModuleListStream, &d, &s, &ssz));
        MINIDUMP_MODULE_LIST *ml = s;
        int exe = 0;
        for (ULONG32 i = 0; i < ml->NumberOfModules; i++) if (ml->Modules[i].BaseOfImage == (ULONG64)(ULONG_PTR)GetModuleHandleA(NULL)) {
            exe = 1;
            MINIDUMP_STRING *n = (MINIDUMP_STRING *)(base + ml->Modules[i].ModuleNameRva);
            CHECK(n->Length > 0 && wcsstr(n->Buffer, L"dbghelp.exe") != NULL);
        }
        CHECK(exe);
        CHECK(MiniDumpReadDumpStream(base, ExceptionStream, &d, &s, &ssz));
        CHECK(((MINIDUMP_EXCEPTION_STREAM *)s)->ExceptionRecord.ExceptionCode == 0xE0000123 && ((MINIDUMP_EXCEPTION_STREAM *)s)->ThreadId == GetCurrentThreadId());
        CHECK(MiniDumpReadDumpStream(base, MiscInfoStream, &d, &s, &ssz) && ((MINIDUMP_MISC_INFO *)s)->ProcessId == GetCurrentProcessId());
        CHECK(MiniDumpReadDumpStream(base, MemoryListStream, &d, &s, &ssz) && ((MINIDUMP_MEMORY_LIST *)s)->NumberOfMemoryRanges >= 1);
        CHECK(MiniDumpReadDumpStream(base, LastReservedStream + 1, &d, &s, &ssz) && ssz == sizeof note && !memcmp(s, note, sizeof note));
        CHECK(!MiniDumpReadDumpStream(base, HandleDataStream, &d, &s, &ssz) && s == NULL);
        UnmapViewOfFile(base);
    }
    CHECK(!MiniDumpReadDumpStream(NULL, ThreadListStream, NULL, NULL, NULL));
    if (map) CloseHandle(map);
    CloseHandle(f);
    DeleteFileA(path);
}

/* imagehlp.dll: PE checksums (alink.dll of the .NET Framework imports CheckSumMappedFile; imagehlp was missing) */
typedef PIMAGE_NT_HEADERS (WINAPI *csmf_t)(PVOID, DWORD, PDWORD, PDWORD);
typedef DWORD (WINAPI *mfcs_t)(const char *, PDWORD, PDWORD);
typedef DWORD (WINAPI *mfcsw_t)(const WCHAR *, PDWORD, PDWORD);
static void test_imagehlp(void)
{
    HMODULE ih = LoadLibraryA("imagehlp.dll");
    CHECK(ih != NULL);
    if (!ih) return;
    csmf_t csmf = (csmf_t)GetProcAddress(ih, "CheckSumMappedFile");
    mfcs_t mfcs = (mfcs_t)GetProcAddress(ih, "MapFileAndCheckSumA");
    mfcsw_t mfcsw = (mfcsw_t)GetProcAddress(ih, "MapFileAndCheckSumW");
    CHECK(csmf && mfcs && mfcsw && GetProcAddress(ih, "ImageNtHeader") != NULL);
    if (!csmf || !mfcs || !mfcsw) return;
    /* not a PE image: NULL, HeaderSum 0, the sum of the words (a trailing odd byte on its own) plus the length */
    BYTE five[5] = { 1, 2, 3, 4, 5 }, ff[4] = { 0xFF, 0xFF, 0xFF, 0xFF };
    DWORD hs = 0x1234, cs = 0x5678;
    CHECK(csmf(five, 5, &hs, &cs) == NULL && hs == 0 && cs == 0x0609 + 5);
    CHECK(csmf(ff, 4, &hs, &cs) == NULL && hs == 0 && cs == 0xFFFF + 4);   /* the carry is folded back */
    CHECK(csmf(five, 0, &hs, &cs) == NULL && hs == 0 && cs == 0);
    /* this program's file: the stored CheckSum field does not take part, HeaderSum reports it */
    char path[MAX_PATH];
    GetModuleFileNameA(NULL, path, MAX_PATH);
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    DWORD n = GetFileSize(f, NULL), got = 0;
    BYTE *buf = malloc(n);
    CHECK(f != INVALID_HANDLE_VALUE && buf && ReadFile(f, buf, n, &got, NULL) && got == n);
    CloseHandle(f);
    DWORD hs1, cs1, hs2, cs2;
    PIMAGE_NT_HEADERS nt = csmf(buf, n, &hs1, &cs1);
    CHECK(nt == (PIMAGE_NT_HEADERS)(buf + ((IMAGE_DOS_HEADER *)buf)->e_lfanew) && hs1 == nt->OptionalHeader.CheckSum && cs1 > n);
    nt->OptionalHeader.CheckSum = 0xA5A55A5A;
    CHECK(csmf(buf, n, &hs2, &cs2) == nt && hs2 == 0xA5A55A5A && cs2 == cs1);
    nt->OptionalHeader.CheckSum = cs1;   /* a file with the right checksum checks out */
    CHECK(csmf(buf, n, &hs2, &cs2) == nt && hs2 == cs1 && cs2 == cs1);
    free(buf);
    DWORD hs3 = 1, cs3 = 1;
    CHECK(mfcs(path, &hs3, &cs3) == 0 /* CHECKSUM_SUCCESS */ && hs3 == hs1 && cs3 == cs1);
    WCHAR wpath[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, path, -1, wpath, MAX_PATH);
    hs3 = cs3 = 1;
    CHECK(mfcsw(wpath, &hs3, &cs3) == 0 && hs3 == hs1 && cs3 == cs1);
    CHECK(mfcs("C:\\no\\such\\file.exe", &hs3, &cs3) == 1 /* CHECKSUM_OPEN_FAILURE */);
    CHECK(mfcsw(L"C:\\no\\such\\file.exe", &hs3, &cs3) == 1);
    /* the symbol functions Windows' imagehlp forwards to dbghelp: the same functions (review 231 L4; older i386 games
     * import SymGetSymFromAddr & co. from imagehlp) */
    static const char *const fwd[] = { "SymInitialize", "SymCleanup", "SymSetOptions", "SymGetOptions", "SymSetSearchPath",
        "SymGetSearchPath", "SymLoadModule", "SymLoadModule64", "SymUnloadModule", "SymUnloadModule64", "SymGetModuleBase",
        "SymGetModuleBase64", "SymGetModuleInfo64", "SymGetModuleInfoW64", "SymFunctionTableAccess", "SymFunctionTableAccess64",
        "SymFromAddr", "SymFromName", "SymGetSymFromAddr", "SymGetSymFromAddr64", "SymGetSymFromName64", "SymEnumSymbols",
        "SymEnumSymbolsW", "SymGetLineFromAddr", "SymGetLineFromAddr64", "SymRegisterCallback64", "UnDecorateSymbolName",
        "StackWalk", "StackWalk64", "EnumerateLoadedModules", "EnumerateLoadedModules64", "EnumerateLoadedModulesW64",
        "ImageNtHeader", "ImageDirectoryEntryToData", "ImageDirectoryEntryToDataEx", "ImageRvaToSection", "ImageRvaToVa",
        "GetTimestampForLoadedLibrary", "MakeSureDirectoryPathExists", "ImagehlpApiVersion", "ImagehlpApiVersionEx" };
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    for (size_t i = 0; i < sizeof fwd / sizeof *fwd; i++) {
        FARPROC a = GetProcAddress(ih, fwd[i]), b = GetProcAddress(dh, fwd[i]);
        if (!a || a != b) { printf("imagehlp!%s %p, dbghelp %p\n", fwd[i], (void *)a, (void *)b); CHECK(a && a == b); }
    }
    /* through imagehlp: this program's export, the 32-bit form */
    typedef BOOL (WINAPI *init_t)(HANDLE, const char *, BOOL);
    typedef BOOL (WINAPI *clean_t)(HANDLE);
    init_t init = (init_t)GetProcAddress(ih, "SymInitialize");
    clean_t clean = (clean_t)GetProcAddress(ih, "SymCleanup");
    symaddr32_fn get = (symaddr32_fn)GetProcAddress(ih, "SymGetSymFromAddr");
    ULONG_PTR two = (ULONG_PTR)dbg_exported_two;
    HANDLE me = OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId());   /* a session of its own */
    if (me && init && clean && get && (ULONG_PTR)(DWORD)two == two) {
        CHECK(init(me, NULL, TRUE));
        char sb[sizeof(struct sym32) + 64]; struct sym32 *sy = (struct sym32 *)sb; DWORD disp = 0xdeadbeef;
        memset(sb, 0xcc, sizeof sb); sy->SizeOfStruct = sizeof *sy; sy->MaxNameLength = 64;
        CHECK(get(me, (DWORD)two + 1, &disp, sy) && !strcmp(sy->Name, "dbg_exported_two") && disp == 1);
        CHECK(clean(me));
        SetLastError(0xdeadbeef);   /* the session is gone */
        CHECK(!get(me, (DWORD)two, &disp, sy));
    }
    if (me) CloseHandle(me);
}

static BOOL CALLBACK dbg_file_accept(HANDLE h, PCSTR path, PVOID ctx)
{
    (void)h; (void)path;
    (*(int *)ctx)++;
    return TRUE;
}
static BOOL CALLBACK dbg_file_reject(HANDLE h, PCSTR path, PVOID ctx)
{
    (void)h; (void)path;
    (*(int *)ctx)++;
    return FALSE;
}

static void test_dbghelp_318(void)
{
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    CHECK(dh != NULL);
    if (!dh) return;

    /* SymGetModuleInfo / SymGetModuleInfoW */
    IMAGEHLP_MODULE mi; memset(&mi, 0, sizeof mi); mi.SizeOfStruct = sizeof mi;
    CHECK(SymGetModuleInfo(proc, (ULONG_PTR)dbg_exported_one, &mi) && mi.BaseOfImage == (ULONG_PTR)GetModuleHandleA(NULL) && !strcmp(mi.ModuleName, "dbghelp"));
    mi.SizeOfStruct = 4;
    SetLastError(0xdead);
    CHECK(!SymGetModuleInfo(proc, (ULONG_PTR)dbg_exported_one, &mi) && GetLastError() == ERROR_INVALID_PARAMETER);

    IMAGEHLP_MODULEW miw; memset(&miw, 0, sizeof miw); miw.SizeOfStruct = sizeof miw;
    CHECK(SymGetModuleInfoW(proc, (ULONG_PTR)dbg_exported_one, &miw) && miw.BaseOfImage == (ULONG_PTR)GetModuleHandleA(NULL) && !wcscmp(miw.ModuleName, L"dbghelp"));

    /* SymGetSymFromName + SymGetSymNext/Prev (and 64 variants) */
    char sb64[sizeof(IMAGEHLP_SYMBOL64) + 128];
    IMAGEHLP_SYMBOL64 *s64 = (IMAGEHLP_SYMBOL64 *)sb64;
    memset(sb64, 0, sizeof sb64); s64->SizeOfStruct = sizeof *s64; s64->MaxNameLength = 128;
    CHECK(SymGetSymFromName64(proc, "dbghelp!dbg_exported_one", s64) && s64->Address == (DWORD64)(ULONG_PTR)dbg_exported_one);
    DWORD64 first_addr = s64->Address;
    BOOL (WINAPI *pNext64)(HANDLE, PIMAGEHLP_SYMBOL64) = (void *)GetProcAddress(dh, "SymGetSymNext64");
    BOOL (WINAPI *pPrev64)(HANDLE, PIMAGEHLP_SYMBOL64) = (void *)GetProcAddress(dh, "SymGetSymPrev64");
    CHECK(pNext64 && pPrev64);
    if (pNext64 && pPrev64) {
        if (pNext64(proc, s64)) {
            CHECK(s64->Address > first_addr);
            CHECK(pPrev64(proc, s64) && s64->Address == first_addr);
        } else {
            CHECK(pPrev64(proc, s64) && s64->Address < first_addr);
            CHECK(pNext64(proc, s64) && s64->Address == first_addr);
        }
    }

    char sb[sizeof(IMAGEHLP_SYMBOL) + 128];
    IMAGEHLP_SYMBOL *sy = (IMAGEHLP_SYMBOL *)sb;
    memset(sb, 0, sizeof sb); sy->SizeOfStruct = sizeof *sy; sy->MaxNameLength = 128;
    CHECK(SymGetSymFromName(proc, "dbghelp!dbg_exported_one", sy) && sy->Address == (ULONG_PTR)dbg_exported_one);
    ULONG_PTR sy_addr = sy->Address;
    if (SymGetSymNext(proc, sy)) {
        CHECK(sy->Address > sy_addr && SymGetSymPrev(proc, sy) && sy->Address == sy_addr);
    } else {
        CHECK(SymGetSymPrev(proc, sy) && sy->Address < sy_addr && SymGetSymNext(proc, sy) && sy->Address == sy_addr);
    }

    /* SymFromIndex / SymFromIndexW + SymFromInlineContext / W */
    BOOL (WINAPI *pFromIdx)(HANDLE, ULONG64, DWORD, PSYMBOL_INFO) = (void *)GetProcAddress(dh, "SymFromIndex");
    BOOL (WINAPI *pFromIdxW)(HANDLE, ULONG64, DWORD, PSYMBOL_INFOW) = (void *)GetProcAddress(dh, "SymFromIndexW");
    BOOL (WINAPI *pFromInl)(HANDLE, DWORD64, ULONG, PDWORD64, PSYMBOL_INFO) = (void *)GetProcAddress(dh, "SymFromInlineContext");
    BOOL (WINAPI *pFromInlW)(HANDLE, DWORD64, ULONG, PDWORD64, PSYMBOL_INFOW) = (void *)GetProcAddress(dh, "SymFromInlineContextW");
    CHECK(pFromIdx && pFromIdxW && pFromInl && pFromInlW);
    if (pFromIdx && pFromIdxW && pFromInl && pFromInlW) {
        char sib[sizeof(SYMBOL_INFO) + 128]; SYMBOL_INFO *si = (SYMBOL_INFO *)sib;
        memset(sib, 0, sizeof sib); si->SizeOfStruct = sizeof *si; si->MaxNameLen = 128;
        DWORD64 disp = 0;
        CHECK(SymFromAddr(proc, (DWORD64)(ULONG_PTR)dbg_exported_one, &disp, si) && si->info > 0);
        ULONG idx = si->info; DWORD64 base = si->ModBase;
        memset(sib, 0, sizeof sib); si->SizeOfStruct = sizeof *si; si->MaxNameLen = 128;
        CHECK(pFromIdx(proc, base, idx, si) && !strcmp(si->Name, "dbg_exported_one") && si->Address == (DWORD64)(ULONG_PTR)dbg_exported_one);
        SetLastError(0xdead);
        CHECK(!pFromIdx(proc, base, 999999, si) && GetLastError() == ERROR_NOT_FOUND);

        char sibw[sizeof(SYMBOL_INFOW) + 256]; SYMBOL_INFOW *siw = (SYMBOL_INFOW *)sibw;
        memset(sibw, 0, sizeof sibw); siw->SizeOfStruct = sizeof *siw; siw->MaxNameLen = 128;
        CHECK(pFromIdxW(proc, base, idx, siw) && !wcscmp(siw->Name, L"dbg_exported_one"));

        memset(sib, 0, sizeof sib); si->SizeOfStruct = sizeof *si; si->MaxNameLen = 128; disp = 99;
        CHECK(pFromInl(proc, (DWORD64)(ULONG_PTR)dbg_exported_one + 1, 0, &disp, si) && !strcmp(si->Name, "dbg_exported_one") && disp == 1);
        /* INLINE_FRAME_CONTEXT_IGNORE (0xFFFFFFFF) must be accepted */
        memset(sib, 0, sizeof sib); si->SizeOfStruct = sizeof *si; si->MaxNameLen = 128; disp = 99;
        CHECK(pFromInl(proc, (DWORD64)(ULONG_PTR)dbg_exported_one + 1, 0xFFFFFFFFu, &disp, si) && !strcmp(si->Name, "dbg_exported_one") && disp == 1);
        SetLastError(0xdead);
        CHECK(!pFromInl(proc, (DWORD64)(ULONG_PTR)dbg_exported_one, 0xC0000000u, &disp, si) && GetLastError() == ERROR_INVALID_PARAMETER);

        memset(sibw, 0, sizeof sibw); siw->SizeOfStruct = sizeof *siw; siw->MaxNameLen = 128; disp = 99;
        CHECK(pFromInlW(proc, (DWORD64)(ULONG_PTR)dbg_exported_one + 1, 0, &disp, siw) && !wcscmp(siw->Name, L"dbg_exported_one") && disp == 1);
        memset(sibw, 0, sizeof sibw); siw->SizeOfStruct = sizeof *siw; siw->MaxNameLen = 128; disp = 99;
        CHECK(pFromInlW(proc, (DWORD64)(ULONG_PTR)dbg_exported_one + 1, 0xFFFFFFFFu, &disp, siw) && !wcscmp(siw->Name, L"dbg_exported_one") && disp == 1);

        /* Unsuffixed 32-bit SymGetSymFromName export via GetProcAddress on both x64 and i386 */
        struct { DWORD SizeOfStruct, Address, Size, Flags, MaxNameLength; char Name[64]; } raw_sym32;
        memset(&raw_sym32, 0, sizeof raw_sym32);
        raw_sym32.SizeOfStruct = 24; raw_sym32.MaxNameLength = 64;
        BOOL (WINAPI *pSymName32)(HANDLE, const char *, void *) = (void *)GetProcAddress(dh, "SymGetSymFromName");
        CHECK(pSymName32 && pSymName32(proc, "dbghelp!dbg_exported_one", &raw_sym32) && !strcmp(raw_sym32.Name, "dbg_exported_one"));
    }

    /* SymGetExtendedOption / SymSetExtendedOption */
    BOOL (WINAPI *pGetExt)(DWORD) = (void *)GetProcAddress(dh, "SymGetExtendedOption");
    BOOL (WINAPI *pSetExt)(DWORD, BOOL) = (void *)GetProcAddress(dh, "SymSetExtendedOption");
    CHECK(pGetExt && pSetExt);
    if (pGetExt && pSetExt) {
        CHECK(!pGetExt(0));
        CHECK(!pSetExt(0, TRUE) && pGetExt(0));
        CHECK(pSetExt(0, FALSE) && !pGetExt(0));
        CHECK(!pGetExt(99) && !pSetExt(99, TRUE));
    }

    /* SymGetLineFromName / Next / Prev / FromInlineContext validation */
    IMAGEHLP_LINE64 l64 = { sizeof l64 }; LONG ldisp = 0; DWORD ddisp = 0;
    SetLastError(0xdead);
    CHECK(!SymGetLineFromName64(proc, "dbghelp", "dbghelp.c", 1, &ldisp, &l64) && GetLastError() == ERROR_NOT_FOUND);
    SetLastError(0xdead);
    CHECK(!SymGetLineFromName64(proc, "nosuchmod", "dbghelp.c", 1, &ldisp, &l64) && GetLastError() == ERROR_MOD_NOT_FOUND);
    SetLastError(0xdead);
    CHECK(!SymGetLineNext64(proc, &l64) && GetLastError() == ERROR_INVALID_ADDRESS);
    SetLastError(0xdead);
    CHECK(!SymGetLinePrev64(proc, &l64) && GetLastError() == ERROR_INVALID_ADDRESS);
    IMAGEHLP_LINEW64 lw64 = { sizeof lw64 };
    SetLastError(0xdead);
    CHECK(!SymGetLineFromNameW64(proc, L"dbghelp", L"dbghelp.c", 1, &ldisp, &lw64) && GetLastError() == ERROR_NOT_FOUND);
    SetLastError(0xdead);
    CHECK(!SymGetLineNextW64(proc, &lw64) && GetLastError() == ERROR_INVALID_ADDRESS);
    SetLastError(0xdead);
    CHECK(!SymGetLinePrevW64(proc, &lw64) && GetLastError() == ERROR_INVALID_ADDRESS);
    IMAGEHLP_LINE l32 = { sizeof l32 };
    SetLastError(0xdead);
    CHECK(!SymGetLineFromName(proc, "dbghelp", "dbghelp.c", 1, &ldisp, &l32) && GetLastError() == ERROR_NOT_FOUND);
    SetLastError(0xdead);
    CHECK(!SymGetLineNext(proc, &l32) && GetLastError() == ERROR_INVALID_ADDRESS);
    SetLastError(0xdead);
    CHECK(!SymGetLinePrev(proc, &l32) && GetLastError() == ERROR_INVALID_ADDRESS);
    BOOL (WINAPI *pLineInl)(HANDLE, DWORD64, ULONG, DWORD64, PDWORD, PIMAGEHLP_LINE64) = (void *)GetProcAddress(dh, "SymGetLineFromInlineContext");
    BOOL (WINAPI *pLineInlW)(HANDLE, DWORD64, ULONG, DWORD64, PDWORD, PIMAGEHLP_LINEW64) = (void *)GetProcAddress(dh, "SymGetLineFromInlineContextW");
    CHECK(pLineInl && pLineInlW);
    if (pLineInl && pLineInlW) {
        SetLastError(0xdead);
        CHECK(!pLineInl(proc, (DWORD64)(ULONG_PTR)dbg_exported_one, 0, 0, &ddisp, &l64) && GetLastError() == ERROR_INVALID_ADDRESS);
        SetLastError(0xdead);
        CHECK(!pLineInl(proc, (DWORD64)(ULONG_PTR)dbg_exported_one, 0xFFFFFFFFu, 0, &ddisp, &l64) && GetLastError() == ERROR_INVALID_ADDRESS);
        SetLastError(0xdead);
        CHECK(!pLineInlW(proc, (DWORD64)(ULONG_PTR)dbg_exported_one, 0, 0, &ddisp, &lw64) && GetLastError() == ERROR_INVALID_ADDRESS);
        SetLastError(0xdead);
        CHECK(!pLineInlW(proc, (DWORD64)(ULONG_PTR)dbg_exported_one, 0xFFFFFFFFu, 0, &ddisp, &lw64) && GetLastError() == ERROR_INVALID_ADDRESS);
        SetLastError(0xdead);
        CHECK(!pLineInl(proc, (DWORD64)(ULONG_PTR)dbg_exported_one, 0xC0000000u, 0, &ddisp, &l64) && GetLastError() == ERROR_INVALID_PARAMETER);
    }

    /* FindDebugInfoFile / FindDebugInfoFileEx */
    char tmp[MAX_PATH], fname[64], fpath[MAX_PATH], outp[MAX_PATH];
    GetTempPathA(sizeof tmp, tmp);
    snprintf(fname, sizeof fname, "tt_318_test_%lu.dbg", GetCurrentProcessId());
    snprintf(fpath, sizeof fpath, "%s%s", tmp, fname);
    HANDLE cf = CreateFileA(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(cf != INVALID_HANDLE_VALUE);
    if (cf != INVALID_HANDLE_VALUE) { CloseHandle(cf); }
    outp[0] = 0;
    HANDLE hf = FindDebugInfoFile(fname, tmp, outp);
    CHECK(hf != NULL && strstr(outp, fname) != NULL);
    if (hf) CloseHandle(hf);
    int cb_hits = 0;
    hf = FindDebugInfoFileEx(fname, tmp, outp, dbg_file_accept, &cb_hits);
    CHECK(hf != NULL && cb_hits == 1);
    if (hf) CloseHandle(hf);
    cb_hits = 0;
    strcpy(outp, "UNTOUCHED");
    hf = FindDebugInfoFileEx(fname, tmp, outp, dbg_file_reject, &cb_hits);
    CHECK(hf == NULL && cb_hits == 1 && !strcmp(outp, "UNTOUCHED"));
    /* Over-MAX_PATH path must fail cleanly without leaving outp uninitialized */
    char longname[300];
    memset(longname, 'a', sizeof longname - 5);
    strcpy(longname + sizeof longname - 5, ".dbg");
    strcpy(outp, "STILL_SAFE");
    hf = FindDebugInfoFileEx(longname, tmp, outp, dbg_file_accept, &cb_hits);
    CHECK(hf == NULL && !strcmp(outp, "STILL_SAFE"));
    DeleteFileA(fpath);
    SetLastError(0xdead);
    CHECK(FindDebugInfoFile("no_such_318.dbg", tmp, outp) == NULL && GetLastError() == ERROR_FILE_NOT_FOUND);

    /* UnDecorateSymbolNameW */
    WCHAR undw[128] = { 0 };
    CHECK(UnDecorateSymbolNameW(L"plain_sym_318", undw, 128, 0) == 13 && !wcscmp(undw, L"plain_sym_318"));
    CHECK(UnDecorateSymbolNameW(NULL, undw, 128, 0) == 0);
}

static size_t pdb_append_u16(BYTE *b, size_t o, WORD v) { memcpy(b + o, &v, 2); return o + 2; }
static size_t pdb_append_u32(BYTE *b, size_t o, DWORD v) { memcpy(b + o, &v, 4); return o + 4; }
static size_t pdb_append_str(BYTE *b, size_t o, const char *s) { size_t n = strlen(s) + 1; memcpy(b + o, s, n); return o + n; }

static BOOL write_test_pdb_388(const char *path)
{
    BYTE *img = (BYTE *)calloc(7, 4096);
    if (!img) return FALSE;
    /* Stream 1 (block 4): PDB Info with named stream "srcsrv" -> stream 3 */
    BYTE *s1 = img + 4 * 4096;
    size_t o1 = 0;
    o1 = pdb_append_u32(s1, o1, 20000404);
    o1 = pdb_append_u32(s1, o1, 1);
    o1 = pdb_append_u32(s1, o1, 1);
    for (int i = 0; i < 16; i++) s1[o1++] = (BYTE)(i + 1);
    o1 = pdb_append_u32(s1, o1, 7);
    o1 = pdb_append_str(s1, o1, "srcsrv");
    o1 = pdb_append_u32(s1, o1, 1); /* size */
    o1 = pdb_append_u32(s1, o1, 2); /* cap */
    o1 = pdb_append_u32(s1, o1, 1); /* present words */
    o1 = pdb_append_u32(s1, o1, 1); /* present bit 0 */
    o1 = pdb_append_u32(s1, o1, 0); /* deleted words */
    o1 = pdb_append_u32(s1, o1, 0); /* key name offset */
    o1 = pdb_append_u32(s1, o1, 3); /* val stream index */

    /* Stream 2 (block 5): TPI stream with 7 records (0x1000..0x1006) */
    BYTE *s2 = img + 5 * 4096;
    size_t o2 = 56;
    /* 0x1000: LF_BITFIELD (utype=0x0075 T_UINT4, len=5, pos=2) */
    {
        size_t start = o2; o2 += 2;
        o2 = pdb_append_u16(s2, o2, 0x1205);
        o2 = pdb_append_u32(s2, o2, 0x0075);
        s2[o2++] = 5; s2[o2++] = 2;
        WORD rl = (WORD)(o2 - start - 2); memcpy(s2 + start, &rl, 2);
    }
    /* 0x1001: LF_POINTER (referent=0x1004, PTR_64 size 8) */
    {
        size_t start = o2; o2 += 2;
        o2 = pdb_append_u16(s2, o2, 0x1002);
        o2 = pdb_append_u32(s2, o2, 0x1004);
        o2 = pdb_append_u32(s2, o2, 0x0001000C);
        WORD rl = (WORD)(o2 - start - 2); memcpy(s2 + start, &rl, 2);
    }
    /* 0x1002: LF_ARRAY (elem=0x0074 T_INT4, idx=0x0075, size=16) */
    {
        size_t start = o2; o2 += 2;
        o2 = pdb_append_u16(s2, o2, 0x1503);
        o2 = pdb_append_u32(s2, o2, 0x0074);
        o2 = pdb_append_u32(s2, o2, 0x0075);
        o2 = pdb_append_u16(s2, o2, 16);
        o2 = pdb_append_str(s2, o2, "");
        WORD rl = (WORD)(o2 - start - 2); memcpy(s2 + start, &rl, 2);
    }
    /* 0x1003: LF_FIELDLIST for TestPacket */
    {
        size_t start = o2; o2 += 2;
        o2 = pdb_append_u16(s2, o2, 0x1203);
        o2 = pdb_append_u16(s2, o2, 0x150D); o2 = pdb_append_u16(s2, o2, 0); o2 = pdb_append_u32(s2, o2, 0x0074); o2 = pdb_append_u16(s2, o2, 0);  o2 = pdb_append_str(s2, o2, "id");
        o2 = pdb_append_u16(s2, o2, 0x150D); o2 = pdb_append_u16(s2, o2, 0); o2 = pdb_append_u32(s2, o2, 0x1000); o2 = pdb_append_u16(s2, o2, 4);  o2 = pdb_append_str(s2, o2, "flags");
        o2 = pdb_append_u16(s2, o2, 0x150D); o2 = pdb_append_u16(s2, o2, 0); o2 = pdb_append_u32(s2, o2, 0x1001); o2 = pdb_append_u16(s2, o2, 8);  o2 = pdb_append_str(s2, o2, "next");
        o2 = pdb_append_u16(s2, o2, 0x150D); o2 = pdb_append_u16(s2, o2, 0); o2 = pdb_append_u32(s2, o2, 0x1002); o2 = pdb_append_u16(s2, o2, 16); o2 = pdb_append_str(s2, o2, "data");
        WORD rl = (WORD)(o2 - start - 2); memcpy(s2 + start, &rl, 2);
    }
    /* 0x1004: LF_STRUCTURE "TestPacket" (size=32, 4 fields) */
    {
        size_t start = o2; o2 += 2;
        o2 = pdb_append_u16(s2, o2, 0x1505);
        o2 = pdb_append_u16(s2, o2, 4);
        o2 = pdb_append_u16(s2, o2, 0);
        o2 = pdb_append_u32(s2, o2, 0x1003);
        o2 = pdb_append_u32(s2, o2, 0);
        o2 = pdb_append_u32(s2, o2, 0);
        o2 = pdb_append_u16(s2, o2, 32);
        o2 = pdb_append_str(s2, o2, "TestPacket");
        WORD rl = (WORD)(o2 - start - 2); memcpy(s2 + start, &rl, 2);
    }
    /* 0x1005: LF_FIELDLIST for TestColor */
    {
        size_t start = o2; o2 += 2;
        o2 = pdb_append_u16(s2, o2, 0x1203);
        o2 = pdb_append_u16(s2, o2, 0x1502); o2 = pdb_append_u16(s2, o2, 0); o2 = pdb_append_u16(s2, o2, 1); o2 = pdb_append_str(s2, o2, "ColorRed");
        o2 = pdb_append_u16(s2, o2, 0x1502); o2 = pdb_append_u16(s2, o2, 0); o2 = pdb_append_u16(s2, o2, 7); o2 = pdb_append_str(s2, o2, "ColorBlue");
        WORD rl = (WORD)(o2 - start - 2); memcpy(s2 + start, &rl, 2);
    }
    /* 0x1006: LF_ENUM "TestColor" */
    {
        size_t start = o2; o2 += 2;
        o2 = pdb_append_u16(s2, o2, 0x1507);
        o2 = pdb_append_u16(s2, o2, 2);
        o2 = pdb_append_u16(s2, o2, 0);
        o2 = pdb_append_u32(s2, o2, 0x0074);
        o2 = pdb_append_u32(s2, o2, 0x1005);
        o2 = pdb_append_str(s2, o2, "TestColor");
        WORD rl = (WORD)(o2 - start - 2); memcpy(s2 + start, &rl, 2);
    }
    /* 0x1007: LF_MODIFIER (const TestPacket) */
    {
        size_t start = o2; o2 += 2;
        o2 = pdb_append_u16(s2, o2, 0x1001);
        o2 = pdb_append_u32(s2, o2, 0x1004);
        o2 = pdb_append_u16(s2, o2, 1 /* const */);
        WORD rl = (WORD)(o2 - start - 2); memcpy(s2 + start, &rl, 2);
    }
    /* 0x1008: LF_MODIFIER (const int) */
    {
        size_t start = o2; o2 += 2;
        o2 = pdb_append_u16(s2, o2, 0x1001);
        o2 = pdb_append_u32(s2, o2, 0x0074);
        o2 = pdb_append_u16(s2, o2, 1);
        WORD rl = (WORD)(o2 - start - 2); memcpy(s2 + start, &rl, 2);
    }
    /* 0x1009: LF_ARRAY of const int (size=16 -> count=4 across LF_MODIFIER) */
    {
        size_t start = o2; o2 += 2;
        o2 = pdb_append_u16(s2, o2, 0x1503);
        o2 = pdb_append_u32(s2, o2, 0x1008);
        o2 = pdb_append_u32(s2, o2, 0x0075);
        o2 = pdb_append_u16(s2, o2, 16);
        o2 = pdb_append_str(s2, o2, "");
        WORD rl = (WORD)(o2 - start - 2); memcpy(s2 + start, &rl, 2);
    }
    /* 0x100A: cyclic LF_FIELDLIST (1 member + LF_INDEX -> 0x100A) */
    {
        size_t start = o2; o2 += 2;
        o2 = pdb_append_u16(s2, o2, 0x1203);
        o2 = pdb_append_u16(s2, o2, 0x150D); o2 = pdb_append_u16(s2, o2, 0); o2 = pdb_append_u32(s2, o2, 0x0074); o2 = pdb_append_u16(s2, o2, 0); o2 = pdb_append_str(s2, o2, "only");
        o2 = pdb_append_u16(s2, o2, 0x1404); o2 = pdb_append_u16(s2, o2, 0); o2 = pdb_append_u32(s2, o2, 0x100A);
        WORD rl = (WORD)(o2 - start - 2); memcpy(s2 + start, &rl, 2);
    }
    /* 0x100B: LF_STRUCTURE "CyclicStruct" referencing cyclic fieldlist 0x100A */
    {
        size_t start = o2; o2 += 2;
        o2 = pdb_append_u16(s2, o2, 0x1505);
        o2 = pdb_append_u16(s2, o2, 1);
        o2 = pdb_append_u16(s2, o2, 0);
        o2 = pdb_append_u32(s2, o2, 0x100A);
        o2 = pdb_append_u32(s2, o2, 0);
        o2 = pdb_append_u32(s2, o2, 0);
        o2 = pdb_append_u16(s2, o2, 4);
        o2 = pdb_append_str(s2, o2, "CyclicStruct");
        WORD rl = (WORD)(o2 - start - 2); memcpy(s2 + start, &rl, 2);
    }
    size_t h = 0;
    h = pdb_append_u32(s2, h, 20040203);
    h = pdb_append_u32(s2, h, 56);
    h = pdb_append_u32(s2, h, 0x1000);
    h = pdb_append_u32(s2, h, 0x100C);
    h = pdb_append_u32(s2, h, (DWORD)(o2 - 56));

    /* Stream 3 (block 6): srcsrv */
    static const char srcsrv_txt[] =
        "SRCSRV: ini ------------------------------------------------\r\n"
        "VERSION=1\r\n"
        "SRCSRV: source files ---------------------------------------\r\n"
        "c:\\src\\packet.c*repo*main*123\r\n"
        "SRCSRV: end ------------------------------------------------\r\n";
    size_t o3 = sizeof(srcsrv_txt) - 1;
    memcpy(img + 6 * 4096, srcsrv_txt, o3);

    /* Block 3: Stream directory */
    BYTE *dir = img + 3 * 4096;
    size_t od = 0;
    od = pdb_append_u32(dir, od, 4);
    od = pdb_append_u32(dir, od, 0);
    od = pdb_append_u32(dir, od, (DWORD)o1);
    od = pdb_append_u32(dir, od, (DWORD)o2);
    od = pdb_append_u32(dir, od, (DWORD)o3);
    od = pdb_append_u32(dir, od, 4);
    od = pdb_append_u32(dir, od, 5);
    od = pdb_append_u32(dir, od, 6);

    /* Block 2: Directory block map */
    pdb_append_u32(img + 2 * 4096, 0, 3);

    /* Block 0: Superblock */
    static const char magic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0";
    memcpy(img, magic, 32);
    size_t os = 32;
    os = pdb_append_u32(img, os, 4096);
    os = pdb_append_u32(img, os, 1);
    os = pdb_append_u32(img, os, 7);
    os = pdb_append_u32(img, os, (DWORD)od);
    os = pdb_append_u32(img, os, 0);
    os = pdb_append_u32(img, os, 2);

    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) { free(img); return FALSE; }
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, img, 7 * 4096, &wr, NULL) && wr == 7 * 4096;
    CloseHandle(hf);
    free(img);
    return ok;
}

static void test_dbghelp_388(void)
{
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    CHECK(dh != NULL);
    typedef BOOL (WINAPI *gtfn_t)(HANDLE, ULONG64, const char *, PSYMBOL_INFO);
    typedef BOOL (WINAPI *gti_t)(HANDLE, DWORD64, ULONG, DWORD, void *);
    typedef BOOL (WINAPI *sft_t)(HANDLE, ULONG64, const char *, void **, DWORD *);
    typedef BOOL (WINAPI *sftw_t)(HANDLE, ULONG64, const WCHAR *, void **, DWORD *);
    gtfn_t pGetTypeFromName = (gtfn_t)GetProcAddress(dh, "SymGetTypeFromName");
    gti_t  pGetTypeInfo     = (gti_t)GetProcAddress(dh, "SymGetTypeInfo");
    sft_t  pSrcTok          = (sft_t)GetProcAddress(dh, "SymGetSourceFileToken");
    sftw_t pSrcTokW         = (sftw_t)GetProcAddress(dh, "SymGetSourceFileTokenW");
    CHECK(pGetTypeFromName && pGetTypeInfo && pSrcTok && pSrcTokW);
    if (!pGetTypeFromName || !pGetTypeInfo || !pSrcTok || !pSrcTokW) return;

    BYTE sbuf[sizeof(SYMBOL_INFO) + 128];
    PSYMBOL_INFO si = (PSYMBOL_INFO)sbuf;
    memset(sbuf, 0, sizeof sbuf);
    si->SizeOfStruct = sizeof(SYMBOL_INFO);
    si->MaxNameLen = 128;
    DWORD tag = 0; void *tok = NULL; DWORD toksz = 0;

    /* Error paths: uninitialized handle, missing module, invalid args, module without PDB */
    HANDLE bad = (HANDLE)(ULONG_PTR)0x123456;
    SetLastError(0);
    CHECK(!pGetTypeFromName(bad, 0x1000, "Foo", si) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    CHECK(!pGetTypeInfo(bad, 0x1000, 0x1000, 0, &tag) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    CHECK(!pSrcTok(bad, 0x1000, "a.c", &tok, &toksz) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    CHECK(!pSrcTokW(bad, 0x1000, L"a.c", &tok, &toksz) && GetLastError() == ERROR_INVALID_HANDLE);

    SetLastError(0);
    CHECK(!pGetTypeFromName(proc, 0x77770000, "Foo", si) && GetLastError() == ERROR_MOD_NOT_FOUND);
    SetLastError(0);
    CHECK(!pGetTypeInfo(proc, 0x77770000, 0x1000, 0, &tag) && GetLastError() == ERROR_MOD_NOT_FOUND);
    SetLastError(0);
    CHECK(!pSrcTok(proc, 0x77770000, "a.c", &tok, &toksz) && GetLastError() == ERROR_MOD_NOT_FOUND);

    DWORD64 nt_base = (DWORD64)(ULONG_PTR)GetModuleHandleA("ntdll.dll");
    SetLastError(0);
    CHECK(!pGetTypeFromName(proc, nt_base, NULL, si) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!pGetTypeInfo(proc, nt_base, 0x1000, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!pSrcTok(proc, nt_base, NULL, &tok, &toksz) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!pSrcTok(proc, nt_base, "a.c", NULL, &toksz) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!pGetTypeFromName(proc, nt_base, "NoSuchType", si) && GetLastError() == ERROR_NOT_FOUND);
    SetLastError(0);
    CHECK(!pGetTypeInfo(proc, nt_base, 0x1000, 0, &tag) && GetLastError() == ERROR_NOT_FOUND);
    SetLastError(0);
    CHECK(!pSrcTok(proc, nt_base, "a.c", &tok, &toksz) && GetLastError() == ERROR_NOT_FOUND);

    /* Real synthetic MSF 7.00 PDB with TPI + srcsrv */
    char tmp[MAX_PATH] = { 0 }, pdb[MAX_PATH] = { 0 };
    GetTempPathA(MAX_PATH, tmp);
    snprintf(pdb, sizeof pdb, "%s\\tt_test_388.pdb", tmp);
    CHECK(write_test_pdb_388(pdb));
    DWORD64 fbase = 0x51000000ULL;
    CHECK(SymLoadModule64(proc, NULL, pdb, "tt_test_388", fbase, 0x10000) == fbase);

    /* SymGetTypeFromName -> TestPacket */
    memset(sbuf, 0, sizeof sbuf);
    si->SizeOfStruct = sizeof(SYMBOL_INFO);
    si->MaxNameLen = 128;
    CHECK(pGetTypeFromName(proc, fbase, "TestPacket", si));
    CHECK(si->Tag == 11 /* SymTagUDT */ && si->Size == 32 && si->TypeIndex == 0x1004 && !strcmp(si->Name, "TestPacket"));

    /* SymGetTypeInfo on TestPacket */
    DWORD64 tlen = 0; DWORD udtk = 99, nch = 0; WCHAR *wname = NULL;
    CHECK(pGetTypeInfo(proc, fbase, si->TypeIndex, 0 /* TI_GET_SYMTAG */, &tag) && tag == 11);
    CHECK(pGetTypeInfo(proc, fbase, si->TypeIndex, 24 /* TI_GET_UDTKIND */, &udtk) && udtk == 0);
    CHECK(pGetTypeInfo(proc, fbase, si->TypeIndex, 2 /* TI_GET_LENGTH */, &tlen) && tlen == 32);
    CHECK(pGetTypeInfo(proc, fbase, si->TypeIndex, 1 /* TI_GET_SYMNAME */, &wname) && wname && !wcscmp(wname, L"TestPacket"));
    if (wname) LocalFree(wname);
    CHECK(pGetTypeInfo(proc, fbase, si->TypeIndex, 13 /* TI_GET_CHILDRENCOUNT */, &nch) && nch == 4);

    struct { ULONG Count, Start, ChildId[4]; } fc = { 4, 0, { 0, 0, 0, 0 } };
    CHECK(pGetTypeInfo(proc, fbase, si->TypeIndex, 7 /* TI_FINDCHILDREN */, &fc));
    /* Child 0: int id @ offset 0 */
    DWORD off = 99, ctid = 0, bt = 0; wname = NULL;
    CHECK(pGetTypeInfo(proc, fbase, fc.ChildId[0], 1, &wname) && wname && !wcscmp(wname, L"id"));
    if (wname) LocalFree(wname);
    CHECK(pGetTypeInfo(proc, fbase, fc.ChildId[0], 10 /* TI_GET_OFFSET */, &off) && off == 0);
    CHECK(pGetTypeInfo(proc, fbase, fc.ChildId[0], 4 /* TI_GET_TYPEID */, &ctid) && ctid == 0x0074);
    CHECK(pGetTypeInfo(proc, fbase, ctid, 5 /* TI_GET_BASETYPE */, &bt) && bt == 6 /* btInt */);
    CHECK(pGetTypeInfo(proc, fbase, ctid, 2 /* TI_GET_LENGTH */, &tlen) && tlen == 4);
    /* Child 1: bitfield flags @ offset 4, bitpos 2, length 5 */
    DWORD bpos = 99; wname = NULL;
    CHECK(pGetTypeInfo(proc, fbase, fc.ChildId[1], 1, &wname) && wname && !wcscmp(wname, L"flags"));
    if (wname) LocalFree(wname);
    CHECK(pGetTypeInfo(proc, fbase, fc.ChildId[1], 10, &off) && off == 4);
    CHECK(pGetTypeInfo(proc, fbase, fc.ChildId[1], 14 /* TI_GET_BITPOSITION */, &bpos) && bpos == 2);
    CHECK(pGetTypeInfo(proc, fbase, fc.ChildId[1], 2, &tlen) && tlen == 5);
    /* Child 2: pointer next @ offset 8 */
    CHECK(pGetTypeInfo(proc, fbase, fc.ChildId[2], 4, &ctid) && ctid == 0x1001);
    CHECK(pGetTypeInfo(proc, fbase, ctid, 0, &tag) && tag == 14 /* SymTagPointerType */);
    CHECK(pGetTypeInfo(proc, fbase, ctid, 2, &tlen) && tlen == 8);
    /* Child 3: array data[4] @ offset 16 */
    DWORD arr_cnt = 0;
    CHECK(pGetTypeInfo(proc, fbase, fc.ChildId[3], 4, &ctid) && ctid == 0x1002);
    CHECK(pGetTypeInfo(proc, fbase, ctid, 0, &tag) && tag == 15 /* SymTagArrayType */);
    CHECK(pGetTypeInfo(proc, fbase, ctid, 2, &tlen) && tlen == 16);
    CHECK(pGetTypeInfo(proc, fbase, ctid, 12 /* TI_GET_COUNT */, &arr_cnt) && arr_cnt == 4);

    /* SymGetTypeFromName -> TestColor enum + L3 TI_GET_VALUE (full VARIANT zeroing) */
    memset(sbuf, 0, sizeof sbuf);
    si->SizeOfStruct = sizeof(SYMBOL_INFO);
    si->MaxNameLen = 128;
    CHECK(pGetTypeFromName(proc, fbase, "TestColor", si));
    CHECK(si->Tag == 12 /* SymTagEnum */ && si->TypeIndex == 0x1006);
    CHECK(pGetTypeInfo(proc, fbase, si->TypeIndex, 5, &bt) && bt == 6);
    CHECK(pGetTypeInfo(proc, fbase, si->TypeIndex, 13, &nch) && nch == 2);
    {
        struct { ULONG Count, Start, ChildId[2]; } efc = { 2, 0, { 0, 0 } };
        CHECK(pGetTypeInfo(proc, fbase, si->TypeIndex, 7, &efc));
        BYTE vbuf[24];
        memset(vbuf, 0xAA, sizeof vbuf);
        CHECK(pGetTypeInfo(proc, fbase, efc.ChildId[0], 11 /* TI_GET_VALUE */, vbuf));
        WORD vt = 0; ULONGLONG val = 0;
        memcpy(&vt, vbuf, 2); memcpy(&val, vbuf + 8, 8);
        CHECK(vt == 21 /* VT_UI8 */ && val == 1);
#ifdef _WIN64
        for (int k = 16; k < 24; k++) CHECK(vbuf[k] == 0);
#endif
        memset(vbuf, 0xAA, sizeof vbuf);
        CHECK(pGetTypeInfo(proc, fbase, efc.ChildId[1], 11, vbuf));
        memcpy(&vt, vbuf, 2); memcpy(&val, vbuf + 8, 8);
        CHECK(vt == 21 && val == 7);
    }

    /* L4: LF_MODIFIER (const TestPacket) + array of const int */
    CHECK(pGetTypeInfo(proc, fbase, 0x1007, 0, &tag) && tag == 11 /* SymTagUDT */);
    CHECK(pGetTypeInfo(proc, fbase, 0x1007, 2, &tlen) && tlen == 32);
    CHECK(pGetTypeInfo(proc, fbase, 0x1007, 4, &ctid) && ctid == 0x1004);
    arr_cnt = 0;
    CHECK(pGetTypeInfo(proc, fbase, 0x1009, 12 /* TI_GET_COUNT */, &arr_cnt) && arr_cnt == 4);

    /* H3: cyclic LF_INDEX must not duplicate fields 16x */
    memset(sbuf, 0, sizeof sbuf);
    si->SizeOfStruct = sizeof(SYMBOL_INFO);
    si->MaxNameLen = 128;
    CHECK(pGetTypeFromName(proc, fbase, "CyclicStruct", si));
    CHECK(pGetTypeInfo(proc, fbase, si->TypeIndex, 13, &nch) && nch == 1);

    /* SymGetSourceFileToken / SymGetSourceFileTokenW */
    tok = NULL; toksz = 0;
    CHECK(pSrcTok(proc, fbase, "c:\\src\\packet.c", &tok, &toksz) && tok && strstr((const char *)tok, "repo*main*123") && toksz == strlen((const char *)tok) + 1);
    tok = NULL; toksz = 0;
    CHECK(pSrcTok(proc, fbase, "packet.c", &tok, &toksz) && tok && strstr((const char *)tok, "repo*main*123"));
    tok = NULL; toksz = 0;
    CHECK(pSrcTokW(proc, fbase, L"packet.c", &tok, &toksz) && tok && wcsstr((const WCHAR *)tok, L"repo*main*123") && toksz == (wcslen((const WCHAR *)tok) + 1) * sizeof(WCHAR));
    SetLastError(0);
    CHECK(!pSrcTok(proc, fbase, "missing.c", &tok, &toksz) && GetLastError() == ERROR_NOT_FOUND && tok == NULL && toksz == 0);
    SetLastError(0);
    CHECK(!pSrcTokW(proc, fbase, L"missing.c", &tok, &toksz) && GetLastError() == ERROR_NOT_FOUND && tok == NULL && toksz == 0);

    CHECK(SymUnloadModule64(proc, fbase));
    DeleteFileA(pdb);

    /* H3 + M1: malformed PDBs (ssizes=0xFFFFFFFE overflow on i386, ti_end=0xFFFFFFFF wrap, truncated MSF) */
    {
        char bad_pdb[MAX_PATH] = { 0 };
        snprintf(bad_pdb, sizeof bad_pdb, "%s\\tt_bad_388.pdb", tmp);
        /* Case 1: ssizes[1] = 0xFFFFFFFE (32-bit size_t overflow on i386) */
        BYTE *img = (BYTE *)calloc(4, 4096);
        if (img) {
            static const char magic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0";
            memcpy(img, magic, 32);
            pdb_append_u32(img, 32, 4096); pdb_append_u32(img, 36, 1); pdb_append_u32(img, 40, 4);
            pdb_append_u32(img, 44, 16);   pdb_append_u32(img, 48, 0); pdb_append_u32(img, 52, 2);
            pdb_append_u32(img + 2 * 4096, 0, 3);
            pdb_append_u32(img + 3 * 4096, 0, 2);
            pdb_append_u32(img + 3 * 4096, 4, 0);
            pdb_append_u32(img + 3 * 4096, 8, 0xFFFFFFFEu);
            HANDLE hf = CreateFileA(bad_pdb, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, img, 4 * 4096, &wr, NULL); CloseHandle(hf); }
            DWORD64 b1 = 0x52000000ULL;
            CHECK(SymLoadModule64(proc, NULL, bad_pdb, "tt_bad1", b1, 0x1000) == b1);
            SetLastError(0);
            CHECK(!pGetTypeInfo(proc, b1, 0x1000, 0, &tag) && GetLastError() == ERROR_NOT_FOUND);
            CHECK(SymUnloadModule64(proc, b1));

            /* Case 2: ti_end = 0xFFFFFFFF (next_id wrap) */
            memset(img, 0, 4 * 4096);
            memcpy(img, magic, 32);
            pdb_append_u32(img, 32, 4096); pdb_append_u32(img, 36, 1); pdb_append_u32(img, 40, 4);
            pdb_append_u32(img, 44, 24);   pdb_append_u32(img, 48, 0); pdb_append_u32(img, 52, 1);
            pdb_append_u32(img + 1 * 4096, 0, 2);
            pdb_append_u32(img + 2 * 4096, 0, 3);
            pdb_append_u32(img + 2 * 4096, 4, 0);
            pdb_append_u32(img + 2 * 4096, 8, 0);
            pdb_append_u32(img + 2 * 4096, 12, 64);
            pdb_append_u32(img + 2 * 4096, 16, 3);
            BYTE *tpi = img + 3 * 4096;
            pdb_append_u32(tpi, 0, 20040203); pdb_append_u32(tpi, 4, 56);
            pdb_append_u32(tpi, 8, 0xFFFFFFF0u); pdb_append_u32(tpi, 12, 0xFFFFFFFFu); pdb_append_u32(tpi, 16, 8);
            hf = CreateFileA(bad_pdb, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, img, 4 * 4096, &wr, NULL); CloseHandle(hf); }
            DWORD64 b2 = 0x53000000ULL;
            CHECK(SymLoadModule64(proc, NULL, bad_pdb, "tt_bad2", b2, 0x1000) == b2);
            SetLastError(0);
            CHECK(!pGetTypeInfo(proc, b2, 0xFFFFFFF0u, 0, &tag) && GetLastError() == ERROR_NOT_FOUND);
            CHECK(SymUnloadModule64(proc, b2));
            free(img);
            DeleteFileA(bad_pdb);
        }
    }
}

/* ------------------------------------------------------------------ Topic 407: cabinet.dll Compression API & wer.dll */

static int eat_find_export(HMODULE mod, const char *name, WORD *out_ord)
{
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    const IMAGE_DATA_DIRECTORY *dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir->VirtualAddress || !dir->Size) return 0;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + dir->VirtualAddress);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    const WORD *ords = (const WORD *)(base + ed->AddressOfNameOrdinals);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *en = (const char *)(base + names[i]);
        if (!strcmp(en, name)) {
            if (out_ord) *out_ord = (WORD)(ed->Base + ords[i]);
            return 1;
        }
    }
    return 0;
}

typedef struct {
    DWORD magic;
    int allocs;
    int frees;
    int fail_next;
} comp_alloc_ctx_t;

static PVOID __cdecl test_comp_alloc(PVOID ctx, SIZE_T sz)
{
    comp_alloc_ctx_t *c = (comp_alloc_ctx_t *)ctx;
    if (!c || c->magic != 0xC0407AA1u) return NULL;
    if (c->fail_next) return NULL;
    c->allocs++;
    return malloc(sz ? sz : 1);
}

static VOID __cdecl test_comp_free(PVOID ctx, PVOID mem)
{
    comp_alloc_ctx_t *c = (comp_alloc_ctx_t *)ctx;
    if (!c || c->magic != 0xC0407AA1u) return;
    if (mem) {
        c->frees++;
        free(mem);
    }
}

typedef BOOL (WINAPI *pfn_CreateCompressor)(DWORD, PCOMPRESS_ALLOCATION_ROUTINES, PCOMPRESSOR_HANDLE);
typedef BOOL (WINAPI *pfn_SetCompressorInformation)(COMPRESSOR_HANDLE, COMPRESS_INFORMATION_CLASS, PVOID, SIZE_T);
typedef BOOL (WINAPI *pfn_QueryCompressorInformation)(COMPRESSOR_HANDLE, COMPRESS_INFORMATION_CLASS, PVOID, SIZE_T);
typedef BOOL (WINAPI *pfn_Compress)(COMPRESSOR_HANDLE, PVOID, SIZE_T, PVOID, SIZE_T, PSIZE_T);
typedef BOOL (WINAPI *pfn_ResetCompressor)(COMPRESSOR_HANDLE);
typedef BOOL (WINAPI *pfn_CloseCompressor)(COMPRESSOR_HANDLE);
typedef BOOL (WINAPI *pfn_CreateDecompressor)(DWORD, PCOMPRESS_ALLOCATION_ROUTINES, PDECOMPRESSOR_HANDLE);
typedef BOOL (WINAPI *pfn_SetDecompressorInformation)(DECOMPRESSOR_HANDLE, COMPRESS_INFORMATION_CLASS, PVOID, SIZE_T);
typedef BOOL (WINAPI *pfn_QueryDecompressorInformation)(DECOMPRESSOR_HANDLE, COMPRESS_INFORMATION_CLASS, PVOID, SIZE_T);
typedef BOOL (WINAPI *pfn_Decompress)(DECOMPRESSOR_HANDLE, PVOID, SIZE_T, PVOID, SIZE_T, PSIZE_T);
typedef BOOL (WINAPI *pfn_ResetDecompressor)(DECOMPRESSOR_HANDLE);
typedef BOOL (WINAPI *pfn_CloseDecompressor)(DECOMPRESSOR_HANDLE);

static void test_cabinet_roundtrip(
    pfn_CreateCompressor pCreateC, pfn_Compress pCompress, pfn_ResetCompressor pResetC, pfn_CloseCompressor pCloseC,
    pfn_CreateDecompressor pCreateD, pfn_Decompress pDecompress, pfn_ResetDecompressor pResetD, pfn_CloseDecompressor pCloseD,
    DWORD algo, const BYTE *src, SIZE_T src_len, PCOMPRESS_ALLOCATION_ROUTINES alloc_r, int expect_ck, int expect_shrink)
{
    COMPRESSOR_HANDLE hc = NULL;
    DECOMPRESSOR_HANDLE hd = NULL;
    CHECK(pCreateC(algo, alloc_r, &hc) && hc != NULL);
    CHECK(pCreateD(algo, alloc_r, &hd) && hd != NULL);
    if (!hc || !hd) {
        if (hc) pCloseC(hc);
        if (hd) pCloseD(hd);
        return;
    }

    for (int pass = 0; pass < 2; pass++) {
        SIZE_T csize = 0;
        SetLastError(0);
        CHECK(!pCompress(hc, (PVOID)src, src_len, NULL, 0, &csize) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && csize > 0);
        if (csize > 1) {
            BYTE tiny[1];
            SIZE_T csize2 = 0;
            SetLastError(0);
            CHECK(!pCompress(hc, (PVOID)src, src_len, tiny, 1, &csize2) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && csize2 == csize);
        }
        BYTE *cbuf = (BYTE *)malloc(csize + 16);
        CHECK(cbuf != NULL);
        if (cbuf) {
            SIZE_T cwritten = 0;
            CHECK(pCompress(hc, (PVOID)src, src_len, cbuf, csize, &cwritten) && cwritten == csize);
            if (expect_ck) CHECK(cwritten >= 4 && cbuf[0] == 'C' && cbuf[1] == 'K');
            if (expect_shrink) CHECK(cwritten < src_len);

            SIZE_T usize = 0;
            SetLastError(0);
            CHECK(!pDecompress(hd, cbuf, cwritten, NULL, 0, &usize) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && usize == src_len);
            if (src_len > 1) {
                BYTE utiny[1];
                SIZE_T usize2 = 0;
                SetLastError(0);
                CHECK(!pDecompress(hd, cbuf, cwritten, utiny, 1, &usize2) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && usize2 == src_len);
            }
            BYTE *ubuf = (BYTE *)malloc(src_len ? src_len : 1);
            CHECK(ubuf != NULL);
            if (ubuf) {
                SIZE_T uwritten = 999999;
                CHECK(pDecompress(hd, cbuf, cwritten, ubuf, src_len, &uwritten) && uwritten == src_len);
                if (src_len > 0) CHECK(memcmp(ubuf, src, src_len) == 0);
                free(ubuf);
            }
            /* Truncated compressed buffer must be rejected across all algorithms & modes */
            if (cwritten > 2) {
                BYTE *ubuf2 = (BYTE *)malloc(src_len + 64);
                SIZE_T uout = 0;
                SetLastError(0);
                BOOL ok_trunc = pDecompress(hd, cbuf, cwritten / 2, ubuf2, src_len + 64, &uout);
                CHECK(!ok_trunc && GetLastError() == ERROR_BAD_COMPRESSION_BUFFER);
                free(ubuf2);
            }
            free(cbuf);
        }
        CHECK(pResetC(hc));
        CHECK(pResetD(hd));
    }

    CHECK(pCloseC(hc));
    SetLastError(0);
    CHECK(!pCloseC(hc) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(pCloseD(hd));
    SetLastError(0);
    CHECK(!pCloseD(hd) && GetLastError() == ERROR_INVALID_HANDLE);
}

static void test_cabinet_compress(void)
{
    HMODULE cab = LoadLibraryA("cabinet.dll");
    CHECK(cab != NULL);
    if (!cab) return;

    static const struct { const char *name; WORD ord; } expected[] = {
        { "CreateCompressor", 30 },
        { "SetCompressorInformation", 31 },
        { "QueryCompressorInformation", 32 },
        { "Compress", 33 },
        { "ResetCompressor", 34 },
        { "CloseCompressor", 35 },
        { "CreateDecompressor", 40 },
        { "SetDecompressorInformation", 41 },
        { "QueryDecompressorInformation", 42 },
        { "Decompress", 43 },
        { "ResetDecompressor", 44 },
        { "CloseDecompressor", 45 },
    };
    for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
        WORD got_ord = 0;
        CHECK(eat_find_export(cab, expected[i].name, &got_ord) && got_ord == expected[i].ord);
        FARPROC by_name = GetProcAddress(cab, expected[i].name);
        FARPROC by_ord = GetProcAddress(cab, MAKEINTRESOURCEA(expected[i].ord));
        CHECK(by_name != NULL && by_ord == by_name);
    }

    pfn_CreateCompressor pCreateC = (pfn_CreateCompressor)GetProcAddress(cab, "CreateCompressor");
    pfn_SetCompressorInformation pSetC = (pfn_SetCompressorInformation)GetProcAddress(cab, "SetCompressorInformation");
    pfn_QueryCompressorInformation pQueryC = (pfn_QueryCompressorInformation)GetProcAddress(cab, "QueryCompressorInformation");
    pfn_Compress pCompress = (pfn_Compress)GetProcAddress(cab, "Compress");
    pfn_ResetCompressor pResetC = (pfn_ResetCompressor)GetProcAddress(cab, "ResetCompressor");
    pfn_CloseCompressor pCloseC = (pfn_CloseCompressor)GetProcAddress(cab, "CloseCompressor");
    pfn_CreateDecompressor pCreateD = (pfn_CreateDecompressor)GetProcAddress(cab, "CreateDecompressor");
    pfn_SetDecompressorInformation pSetD = (pfn_SetDecompressorInformation)GetProcAddress(cab, "SetDecompressorInformation");
    pfn_QueryDecompressorInformation pQueryD = (pfn_QueryDecompressorInformation)GetProcAddress(cab, "QueryDecompressorInformation");
    pfn_Decompress pDecompress = (pfn_Decompress)GetProcAddress(cab, "Decompress");
    pfn_ResetDecompressor pResetD = (pfn_ResetDecompressor)GetProcAddress(cab, "ResetDecompressor");
    pfn_CloseDecompressor pCloseD = (pfn_CloseDecompressor)GetProcAddress(cab, "CloseDecompressor");
    if (!pCreateC || !pSetC || !pQueryC || !pCompress || !pResetC || !pCloseC ||
        !pCreateD || !pSetD || !pQueryD || !pDecompress || !pResetD || !pCloseD) {
        FreeLibrary(cab);
        return;
    }

    /* Prepare test payloads: empty, small, RLE long-match, and multi-block >64 KiB (96 KiB) */
    const BYTE small_msg[] = "Titania cabinet.dll Windows Compression API regression payload! Titania cabinet.dll!";
    BYTE *rle_buf = (BYTE *)malloc(5000);
    BYTE *big_buf = (BYTE *)malloc(98304);
    CHECK(rle_buf && big_buf);
    if (rle_buf && big_buf) {
        memset(rle_buf, 'A', 5000);
        rle_buf[0] = 'X'; rle_buf[2500] = 'Y'; rle_buf[4999] = 'Z';
        DWORD rng = 0x12345678u;
        for (SIZE_T i = 0; i < 98304; i++) {
            if ((i & 255) < 192) big_buf[i] = (BYTE)('A' + ((i / 7) % 26));
            else { rng = rng * 1664525u + 1013904223u; big_buf[i] = (BYTE)(rng >> 24); }
        }

        const DWORD algos[] = {
            COMPRESS_ALGORITHM_MSZIP,
            COMPRESS_ALGORITHM_MSZIP | COMPRESS_RAW,
            COMPRESS_ALGORITHM_XPRESS,
            COMPRESS_ALGORITHM_XPRESS | COMPRESS_RAW,
            COMPRESS_ALGORITHM_XPRESS_HUFF,
            COMPRESS_ALGORITHM_XPRESS_HUFF | COMPRESS_RAW,
        };
        for (size_t i = 0; i < sizeof(algos) / sizeof(algos[0]); i++) {
            int is_mszip_raw = (algos[i] == (COMPRESS_ALGORITHM_MSZIP | COMPRESS_RAW));
            test_cabinet_roundtrip(pCreateC, pCompress, pResetC, pCloseC, pCreateD, pDecompress, pResetD, pCloseD,
                                   algos[i], small_msg, 0, NULL, is_mszip_raw, 0);
            test_cabinet_roundtrip(pCreateC, pCompress, pResetC, pCloseC, pCreateD, pDecompress, pResetD, pCloseD,
                                   algos[i], small_msg, sizeof(small_msg) - 1, NULL, is_mszip_raw, 0);
            test_cabinet_roundtrip(pCreateC, pCompress, pResetC, pCloseC, pCreateD, pDecompress, pResetD, pCloseD,
                                   algos[i], rle_buf, 5000, NULL, is_mszip_raw, 1);
            test_cabinet_roundtrip(pCreateC, pCompress, pResetC, pCloseC, pCreateD, pDecompress, pResetD, pCloseD,
                                   algos[i], big_buf, 98304, NULL, is_mszip_raw, 1);
        }

        /* Custom COMPRESS_ALLOCATION_ROUTINES test */
        comp_alloc_ctx_t actx = { 0xC0407AA1u, 0, 0, 0 };
        COMPRESS_ALLOCATION_ROUTINES routines = { test_comp_alloc, test_comp_free, &actx };
        test_cabinet_roundtrip(pCreateC, pCompress, pResetC, pCloseC, pCreateD, pDecompress, pResetD, pCloseD,
                               COMPRESS_ALGORITHM_MSZIP, big_buf, 98304, &routines, 0, 1);
        CHECK(actx.allocs > 0 && actx.allocs == actx.frees);

        /* Failing custom allocator returns ERROR_NOT_ENOUGH_MEMORY */
        actx.fail_next = 1;
        COMPRESSOR_HANDLE hf = NULL;
        SetLastError(0);
        CHECK(!pCreateC(COMPRESS_ALGORITHM_MSZIP, &routines, &hf) && hf == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
        actx.fail_next = 0;

        /* Partially-NULL allocation routines rejected */
        COMPRESS_ALLOCATION_ROUTINES bad_routines = { test_comp_alloc, NULL, &actx };
        SetLastError(0);
        CHECK(!pCreateC(COMPRESS_ALGORITHM_MSZIP, &bad_routines, &hf) && GetLastError() == ERROR_INVALID_PARAMETER);

        /* Set/Query information + cross-type handle rejection + algorithm mismatch */
        COMPRESSOR_HANDLE hc = NULL;
        DECOMPRESSOR_HANDLE hd = NULL;
        CHECK(pCreateC(COMPRESS_ALGORITHM_XPRESS, NULL, &hc));
        CHECK(pCreateD(COMPRESS_ALGORITHM_MSZIP, NULL, &hd));
        if (hc && hd) {
            DWORD val = 0;
            CHECK(pQueryC(hc, COMPRESS_INFORMATION_CLASS_LEVEL, &val, sizeof(val)) && val == 0);
            val = 1;
            CHECK(pSetC(hc, COMPRESS_INFORMATION_CLASS_LEVEL, &val, sizeof(val)));
            val = 0;
            CHECK(pQueryC(hc, COMPRESS_INFORMATION_CLASS_LEVEL, &val, sizeof(val)) && val == 1);
            val = 2;
            SetLastError(0);
            CHECK(!pSetC(hc, COMPRESS_INFORMATION_CLASS_LEVEL, &val, sizeof(val)) && GetLastError() == ERROR_INVALID_PARAMETER);
            val = 16384;
            CHECK(pSetC(hc, COMPRESS_INFORMATION_CLASS_BLOCK_SIZE, &val, sizeof(val)));
            val = 0;
            CHECK(pQueryC(hc, COMPRESS_INFORMATION_CLASS_BLOCK_SIZE, &val, sizeof(val)) && val == 16384);
            SetLastError(0);
            CHECK(!pQueryD(hd, COMPRESS_INFORMATION_CLASS_LEVEL, &val, sizeof(val)) && GetLastError() == ERROR_NOT_SUPPORTED);

            /* Cross-type handle misuse */
            SetLastError(0);
            CHECK(!pResetD((DECOMPRESSOR_HANDLE)hc) && GetLastError() == ERROR_INVALID_HANDLE);
            SetLastError(0);
            CHECK(!pResetC((COMPRESSOR_HANDLE)hd) && GetLastError() == ERROR_INVALID_HANDLE);

            /* Topic 407 H1: PAGE_NOACCESS guest pointer probing on cabinet.dll Compression API */
            void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
            CHECK(noacc != NULL);
            if (noacc) {
                COMPRESSOR_HANDLE htmp = NULL;
                BYTE ctmp[128], utmp[128];
                SIZE_T csz_p = 0, usz_p = 0;
                SetLastError(0);
                CHECK(!pCreateC(COMPRESS_ALGORITHM_MSZIP, NULL, (PCOMPRESSOR_HANDLE)noacc) && GetLastError() == ERROR_NOACCESS);
                SetLastError(0);
                CHECK(!pCreateC(COMPRESS_ALGORITHM_MSZIP, (PCOMPRESS_ALLOCATION_ROUTINES)noacc, &htmp) && GetLastError() == ERROR_NOACCESS);
                SetLastError(0);
                CHECK(!pSetC(hc, COMPRESS_INFORMATION_CLASS_LEVEL, noacc, sizeof(DWORD)) && GetLastError() == ERROR_NOACCESS);
                SetLastError(0);
                CHECK(!pQueryC(hc, COMPRESS_INFORMATION_CLASS_LEVEL, noacc, sizeof(DWORD)) && GetLastError() == ERROR_NOACCESS);
                SetLastError(0);
                CHECK(!pCompress(hc, noacc, 16, ctmp, sizeof(ctmp), &csz_p) && GetLastError() == ERROR_NOACCESS);
                SetLastError(0);
                CHECK(!pCompress(hc, (PVOID)small_msg, 16, noacc, 4096, &csz_p) && GetLastError() == ERROR_NOACCESS);
                SetLastError(0);
                CHECK(!pCompress(hc, (PVOID)small_msg, 16, ctmp, sizeof(ctmp), (PSIZE_T)noacc) && GetLastError() == ERROR_NOACCESS);
                SetLastError(0);
                CHECK(!pDecompress(hd, noacc, 24, utmp, sizeof(utmp), &usz_p) && GetLastError() == ERROR_NOACCESS);
                SetLastError(0);
                CHECK(!pDecompress(hd, ctmp, 24, utmp, sizeof(utmp), (PSIZE_T)noacc) && GetLastError() == ERROR_NOACCESS);
                /* Valid MSZIP buffer decompressed into PAGE_NOACCESS output must fail cleanly */
                COMPRESSOR_HANDLE hmc = NULL;
                if (pCreateC(COMPRESS_ALGORITHM_MSZIP, NULL, &hmc) && hmc) {
                    if (pCompress(hmc, (PVOID)small_msg, 16, ctmp, sizeof(ctmp), &csz_p)) {
                        SetLastError(0);
                        CHECK(!pDecompress(hd, ctmp, csz_p, noacc, 4096, &usz_p) && GetLastError() == ERROR_NOACCESS);
                    }
                    pCloseC(hmc);
                }
                VirtualFree(noacc, 0, MEM_RELEASE);
            }

            /* Topic 407 M1 & L1: crafted 24-byte Buffer Mode header claiming 256 MiB (no OOM abort) + block overrun -> ERROR_BAD_COMPRESSION_BUFFER */
            {
                BYTE hostile_hdr[24] = {
                    0x0A, 0x51, 0xE5, 0xC0, 0x18, 0x00, COMPRESS_ALGORITHM_MSZIP, 0x00,
                    0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, /* total_uncomp = 256 MiB */
                    0x01, 0x00, 0x00, 0x00,                         /* block_size = 1 */
                    0x01, 0x00, 0x00, 0x00                          /* nblocks = 1 */
                };
                BYTE utmp[64];
                SIZE_T usz_h = 0;
                SetLastError(0);
                CHECK(!pDecompress(hd, hostile_hdr, sizeof(hostile_hdr), utmp, sizeof(utmp), &usz_h) && GetLastError() == ERROR_BAD_COMPRESSION_BUFFER);

                /* Block claims ulen=3, payload decompresses to 5 bytes ("hello") -> must be ERROR_BAD_COMPRESSION_BUFFER (L1) */
                COMPRESSOR_HANDLE hmr_c = NULL;
                if (pCreateC(COMPRESS_ALGORITHM_MSZIP | COMPRESS_RAW, NULL, &hmr_c) && hmr_c) {
                    BYTE raw5[32];
                    SIZE_T raw5_len = 0;
                    if (pCompress(hmr_c, (PVOID)"hello", 5, raw5, sizeof(raw5), &raw5_len)) {
                        BYTE bad_blk[24 + 8 + 32];
                        memset(bad_blk, 0, sizeof(bad_blk));
                        bad_blk[0] = 0x0A; bad_blk[1] = 0x51; bad_blk[2] = 0xE5; bad_blk[3] = 0xC0;
                        bad_blk[4] = 0x18; bad_blk[5] = 0x00; bad_blk[6] = COMPRESS_ALGORITHM_MSZIP; bad_blk[7] = 0x00;
                        bad_blk[8] = 3;    /* total_uncomp = 3 */
                        bad_blk[16] = 32;  /* block_size = 32 */
                        bad_blk[20] = 1;   /* nblocks = 1 */
                        bad_blk[24] = 3;   /* block ulen = 3 (less than actual 5!) */
                        bad_blk[28] = (BYTE)raw5_len;
                        memcpy(bad_blk + 32, raw5, raw5_len);
                        SetLastError(0);
                        CHECK(!pDecompress(hd, bad_blk, 32 + raw5_len, utmp, sizeof(utmp), &usz_h) && GetLastError() == ERROR_BAD_COMPRESSION_BUFFER);
                    }
                    pCloseC(hmr_c);
                }
            }

            /* Algorithm mismatch in buffer mode (XPRESS data fed to MSZIP decompressor) */
            BYTE cbuf[256], ubuf[256];
            SIZE_T csz = 0, usz = 0;
            CHECK(pCompress(hc, (PVOID)small_msg, sizeof(small_msg) - 1, cbuf, sizeof(cbuf), &csz));
            SetLastError(0);
            CHECK(!pDecompress(hd, cbuf, csz, ubuf, sizeof(ubuf), &usz) && GetLastError() == ERROR_BAD_COMPRESSION_BUFFER);

            /* Corrupt / empty / bogus buffers */
            BYTE garbage[300];
            memset(garbage, 0xFF, sizeof(garbage));
            SetLastError(0);
            CHECK(!pDecompress(hd, garbage, 0, ubuf, sizeof(ubuf), &usz) && GetLastError() == ERROR_BAD_COMPRESSION_BUFFER);
            SetLastError(0);
            CHECK(!pDecompress(hd, garbage, sizeof(garbage), ubuf, sizeof(ubuf), &usz) && GetLastError() == ERROR_BAD_COMPRESSION_BUFFER);

            CHECK(pCloseC(hc));
            CHECK(pCloseD(hd));
        }

        /* Corrupt raw streams: bad MSZIP signature, truncated/bad-distance XPRESS, and bad XPRESS_HUFF Kraft table */
        DECOMPRESSOR_HANDLE hmr = NULL, hxr = NULL, hhr = NULL;
        CHECK(pCreateD(COMPRESS_ALGORITHM_MSZIP | COMPRESS_RAW, NULL, &hmr));
        CHECK(pCreateD(COMPRESS_ALGORITHM_XPRESS | COMPRESS_RAW, NULL, &hxr));
        CHECK(pCreateD(COMPRESS_ALGORITHM_XPRESS_HUFF | COMPRESS_RAW, NULL, &hhr));
        if (hmr && hxr && hhr) {
            BYTE bad_ck[16] = { 'X', 'Y', 0x03, 0x00 };
            BYTE bad_xp_trunc[3] = { 0x00, 0x00, 0x00 };                  /* truncated 32-bit flag word */
            BYTE bad_xp_match[5] = { 0x00, 0x00, 0x00, 0x80, 0x11 };      /* match bit set, truncated 16-bit match */
            BYTE bad_xp_dist[6]  = { 0x00, 0x00, 0x00, 0x80, 0x00, 0x00 };/* match dist=1 on empty output */
            BYTE bad_huff[264];
            memset(bad_huff, 0x11, sizeof(bad_huff)); /* huge Kraft overflow */
            BYTE outb[64];
            SIZE_T osz = 0;
            SetLastError(0);
            CHECK(!pDecompress(hmr, bad_ck, sizeof(bad_ck), outb, sizeof(outb), &osz) && GetLastError() == ERROR_BAD_COMPRESSION_BUFFER);
            SetLastError(0);
            CHECK(!pDecompress(hxr, bad_xp_trunc, sizeof(bad_xp_trunc), outb, sizeof(outb), &osz) && GetLastError() == ERROR_BAD_COMPRESSION_BUFFER);
            SetLastError(0);
            CHECK(!pDecompress(hxr, bad_xp_match, sizeof(bad_xp_match), outb, sizeof(outb), &osz) && GetLastError() == ERROR_BAD_COMPRESSION_BUFFER);
            SetLastError(0);
            CHECK(!pDecompress(hxr, bad_xp_dist, sizeof(bad_xp_dist), outb, sizeof(outb), &osz) && GetLastError() == ERROR_BAD_COMPRESSION_BUFFER);
            SetLastError(0);
            CHECK(!pDecompress(hhr, bad_huff, sizeof(bad_huff), outb, sizeof(outb), &osz) && GetLastError() == ERROR_BAD_COMPRESSION_BUFFER);

            /* Topic 407 H3: [MS-XCA] Plain LZ77 Windows known-answer vectors (1-padded & single-1 EOF) */
            {
                const BYTE win_xp_abc_ones[7] = { 0xFF, 0xFF, 0xFF, 0x1F, 'A', 'B', 'C' };
                const BYTE win_xp_abc_1eof[7] = { 0x00, 0x00, 0x00, 0x10, 'A', 'B', 'C' };
                const BYTE win_xp_empty[4]    = { 0xFF, 0xFF, 0xFF, 0xFF };
                const BYTE bad_xp_zero_pad[7] = { 0x00, 0x00, 0x00, 0x00, 'A', 'B', 'C' };
                memset(outb, 0, sizeof(outb)); osz = 0;
                CHECK(pDecompress(hxr, (PVOID)win_xp_abc_ones, sizeof(win_xp_abc_ones), outb, sizeof(outb), &osz) && osz == 3 && !memcmp(outb, "ABC", 3));
                memset(outb, 0, sizeof(outb)); osz = 0;
                CHECK(pDecompress(hxr, (PVOID)win_xp_abc_1eof, sizeof(win_xp_abc_1eof), outb, sizeof(outb), &osz) && osz == 3 && !memcmp(outb, "ABC", 3));
                osz = 99;
                CHECK(pDecompress(hxr, (PVOID)win_xp_empty, sizeof(win_xp_empty), outb, sizeof(outb), &osz) && osz == 0);
                SetLastError(0);
                CHECK(!pDecompress(hxr, (PVOID)bad_xp_zero_pad, sizeof(bad_xp_zero_pad), outb, sizeof(outb), &osz) && GetLastError() == ERROR_BAD_COMPRESSION_BUFFER);
            }

            /* Topic 407 H4: [MS-XCA] XPRESS Huffman known-answer vectors (< 0 refill & 260-byte minimal EOF) */
            {
                /* Vector 1: 260-byte minimal Windows stream (16x 'A' in w0 + 2-bit EOF 256 in w1, pos == in_size) */
                BYTE huff_min[260];
                memset(huff_min, 0, sizeof(huff_min));
                huff_min[65 / 2] |= (1 << 4);  /* sym 65 ('A'): len 1 -> code 0 */
                huff_min[66 / 2] |= 2;         /* sym 66 ('B'): len 2 -> code 10 */
                huff_min[256 / 2] |= 2;        /* sym 256 (EOF): len 2 -> code 11 */
                huff_min[256] = 0x00; huff_min[257] = 0x00; /* w0 = 0x0000: 16x 'A' */
                huff_min[258] = 0x00; huff_min[259] = 0xC0; /* w1 = 0xC000: EOF '11' */
                memset(outb, 0, sizeof(outb)); osz = 0;
                CHECK(pDecompress(hhr, huff_min, sizeof(huff_min), outb, sizeof(outb), &osz) && osz == 16 && !memcmp(outb, "AAAAAAAAAAAAAAAA", 16));

                /* Vector 2: long match (len_nib=15) ending at exact bit 16 -> extra length byte MUST be read before refill */
                BYTE huff_b16[263];
                memset(huff_b16, 0, sizeof(huff_b16));
                huff_b16[65 / 2] |= (2 << 4);  /* sym 65 ('A'): len 2 -> code 00 */
                huff_b16[66 / 2] |= 2;         /* sym 66 ('B'): len 2 -> code 01 */
                huff_b16[256 / 2] |= 2;        /* sym 256 (EOF): len 2 -> code 10 */
                huff_b16[271 / 2] |= (2 << 4); /* sym 271 (dist=1, len_nib=15): len 2 -> code 11 */
                huff_b16[256] = 0x03; huff_b16[257] = 0x00; /* w0 = 0x0003: 7x 'A' (14b) + sym 271 (2b) = exact 16b */
                huff_b16[258] = 0x00; huff_b16[259] = 0x60; /* w1 = 0x6000: 'B' (01) + EOF (10) */
                huff_b16[260] = 0x05;                       /* interleaved extra len byte: 5 + 15 + 3 = 23 'A's */
                huff_b16[261] = 0x00; huff_b16[262] = 0x00; /* w2 = 0x0000 */
                memset(outb, 0, sizeof(outb)); osz = 0;
                CHECK(pDecompress(hhr, huff_b16, sizeof(huff_b16), outb, sizeof(outb), &osz) && osz == 31 &&
                      !memcmp(outb, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB", 31));
            }

            CHECK(pCloseD(hmr));
            CHECK(pCloseD(hxr));
            CHECK(pCloseD(hhr));
        }

        /* Invalid & unsupported algorithms */
        COMPRESSOR_HANDLE hbad = NULL;
        SetLastError(0);
        CHECK(!pCreateC(COMPRESS_ALGORITHM_INVALID, NULL, &hbad) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(!pCreateC(COMPRESS_ALGORITHM_NULL, NULL, &hbad) && GetLastError() == ERROR_NOT_SUPPORTED);
        SetLastError(0);
        CHECK(!pCreateC(COMPRESS_ALGORITHM_LZMS, NULL, &hbad) && GetLastError() == ERROR_NOT_SUPPORTED);
        SetLastError(0);
        CHECK(!pCreateC(COMPRESS_ALGORITHM_MSZIP | 0x40000000u, NULL, &hbad) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    free(rle_buf);
    free(big_buf);
    FreeLibrary(cab);
}

static void test_wer(void)
{
    HMODULE wer = LoadLibraryA("wer.dll");
    CHECK(wer != NULL);
    if (!wer) return;

    static const char *const wer_exports[] = {
        "WerReportCreate",
        "WerReportSetParameter",
        "WerReportSetUIOption",
        "WerReportAddFile",
        "WerReportAddDump",
        "WerReportSubmit",
        "WerReportCloseHandle",
        "WerAddExcludedApplication",
        "WerRemoveExcludedApplication",
    };
    for (size_t i = 0; i < sizeof(wer_exports) / sizeof(wer_exports[0]); i++) {
        CHECK(eat_find_export(wer, wer_exports[i], NULL));
        CHECK(GetProcAddress(wer, wer_exports[i]) != NULL);
    }

    typedef HRESULT (WINAPI *pfn_WerReportCreate)(PCWSTR, WER_REPORT_TYPE, PWER_REPORT_INFORMATION, HREPORT *);
    typedef HRESULT (WINAPI *pfn_WerReportSetParameter)(HREPORT, DWORD, PCWSTR, PCWSTR);
    typedef HRESULT (WINAPI *pfn_WerReportSetUIOption)(HREPORT, WER_REPORT_UI, PCWSTR);
    typedef HRESULT (WINAPI *pfn_WerReportAddFile)(HREPORT, PCWSTR, WER_FILE_TYPE, DWORD);
    typedef HRESULT (WINAPI *pfn_WerReportAddDump)(HREPORT, HANDLE, HANDLE, WER_DUMP_TYPE, PWER_EXCEPTION_INFORMATION, PWER_DUMP_CUSTOM_OPTIONS, DWORD);
    typedef HRESULT (WINAPI *pfn_WerReportSubmit)(HREPORT, WER_CONSENT, DWORD, PWER_SUBMIT_RESULT);
    typedef HRESULT (WINAPI *pfn_WerReportCloseHandle)(HREPORT);
    typedef HRESULT (WINAPI *pfn_WerAddExcludedApplication)(PCWSTR, BOOL);
    typedef HRESULT (WINAPI *pfn_WerRemoveExcludedApplication)(PCWSTR, BOOL);

    pfn_WerReportCreate pCreate = (pfn_WerReportCreate)GetProcAddress(wer, "WerReportCreate");
    pfn_WerReportSetParameter pSetParam = (pfn_WerReportSetParameter)GetProcAddress(wer, "WerReportSetParameter");
    pfn_WerReportSetUIOption pSetUI = (pfn_WerReportSetUIOption)GetProcAddress(wer, "WerReportSetUIOption");
    pfn_WerReportAddFile pAddFile = (pfn_WerReportAddFile)GetProcAddress(wer, "WerReportAddFile");
    pfn_WerReportAddDump pAddDump = (pfn_WerReportAddDump)GetProcAddress(wer, "WerReportAddDump");
    pfn_WerReportSubmit pSubmit = (pfn_WerReportSubmit)GetProcAddress(wer, "WerReportSubmit");
    pfn_WerReportCloseHandle pClose = (pfn_WerReportCloseHandle)GetProcAddress(wer, "WerReportCloseHandle");
    pfn_WerAddExcludedApplication pAddExcl = (pfn_WerAddExcludedApplication)GetProcAddress(wer, "WerAddExcludedApplication");
    pfn_WerRemoveExcludedApplication pRemExcl = (pfn_WerRemoveExcludedApplication)GetProcAddress(wer, "WerRemoveExcludedApplication");
    if (!pCreate || !pSetParam || !pSetUI || !pAddFile || !pAddDump || !pSubmit || !pClose || !pAddExcl || !pRemExcl) {
        FreeLibrary(wer);
        return;
    }

    /* Invalid create arguments */
    HREPORT hrep = (HREPORT)(ULONG_PTR)0xdeadbeef;
    CHECK(pCreate(NULL, WerReportApplicationCrash, NULL, &hrep) == E_INVALIDARG && hrep == NULL);
    CHECK(pCreate(L"", WerReportApplicationCrash, NULL, &hrep) == E_INVALIDARG);
    CHECK(pCreate(L"APPCRASH", WerReportInvalid, NULL, &hrep) == E_INVALIDARG);
    CHECK(pCreate(L"APPCRASH", WerReportApplicationCrash, NULL, NULL) == E_INVALIDARG);

    WER_REPORT_INFORMATION info;
    memset(&info, 0, sizeof(info));
    info.dwSize = 12;
    CHECK(pCreate(L"APPCRASH", WerReportApplicationCrash, &info, &hrep) == E_INVALIDARG);

    /* Full valid report lifecycle */
    info.dwSize = sizeof(info);
    info.hProcess = GetCurrentProcess();
    wcscpy(info.wzFriendlyEventName, L"Titania Crash Test");
    wcscpy(info.wzApplicationName, L"dbghelp.exe");
    wcscpy(info.wzDescription, L"Regression test report");
    CHECK(pCreate(L"APPCRASH", WerReportApplicationCrash, &info, &hrep) == S_OK && hrep != NULL);

    CHECK(pSetParam(hrep, WER_P0, L"AppName", L"dbghelp.exe") == S_OK);
    CHECK(pSetParam(hrep, WER_P1, NULL, L"1.0.0") == S_OK);
    CHECK(pSetParam(hrep, WER_MAX_PARAM_COUNT, L"Bad", L"x") == E_INVALIDARG);
    CHECK(pSetParam(hrep, WER_P2, L"NullVal", NULL) == E_INVALIDARG);

    CHECK(pSetUI(hrep, WerUIConsentDlgHeader, L"Crash Report") == S_OK);
    CHECK(pSetUI(hrep, WerUIConsentDlgHeader, NULL) == S_OK);
    CHECK(pSetUI(hrep, (WER_REPORT_UI)0, L"bad") == E_INVALIDARG);
    CHECK(pSetUI(hrep, WerUIMax, L"bad") == E_INVALIDARG);

    CHECK(pAddFile(hrep, L"C:\\temp\\crash_407.log", WerFileTypeOther, WER_FILE_ANONYMOUS_DATA) == S_OK);
    CHECK(pAddFile(hrep, NULL, WerFileTypeOther, 0) == E_INVALIDARG);
    CHECK(pAddFile(hrep, L"", WerFileTypeOther, 0) == E_INVALIDARG);
    CHECK(pAddFile(hrep, L"C:\\temp\\x.log", (WER_FILE_TYPE)0, 0) == E_INVALIDARG);
    CHECK(pAddFile(hrep, L"C:\\temp\\x.log", WerFileTypeOther, 0x100) == E_INVALIDARG);

    WER_EXCEPTION_INFORMATION exc_info;
    memset(&exc_info, 0, sizeof(exc_info));
    WER_DUMP_CUSTOM_OPTIONS dump_opts;
    memset(&dump_opts, 0, sizeof(dump_opts));
    dump_opts.dwSize = 4;
    CHECK(pAddDump(hrep, GetCurrentProcess(), GetCurrentThread(), WerDumpTypeMiniDump, &exc_info, &dump_opts, 0) == E_INVALIDARG);
    dump_opts.dwSize = sizeof(dump_opts);
    CHECK(pAddDump(hrep, GetCurrentProcess(), GetCurrentThread(), WerDumpTypeMiniDump, &exc_info, &dump_opts, 0) == S_OK);
    CHECK(pAddDump(hrep, NULL, GetCurrentThread(), WerDumpTypeMiniDump, NULL, NULL, 0) == E_INVALIDARG);
    CHECK(pAddDump(hrep, GetCurrentProcess(), GetCurrentThread(), WerDumpTypeNone, NULL, NULL, 0) == E_INVALIDARG);
    CHECK(pAddDump(hrep, GetCurrentProcess(), GetCurrentThread(), WerDumpTypeMiniDump, NULL, NULL, 0x100) == E_INVALIDARG);

    WER_SUBMIT_RESULT sres = (WER_SUBMIT_RESULT)0;
    CHECK(pSubmit(hrep, WerConsentApproved, 0, NULL) == S_OK); /* H2: optional pSubmitResult */
    CHECK(pSubmit(hrep, (WER_CONSENT)0, 0, &sres) == E_INVALIDARG);
    CHECK(pSubmit(hrep, WerConsentApproved, 0, &sres) == S_OK && sres == WerDisabled);
    CHECK(pSubmit(hrep, WerConsentDenied, 0, &sres) == S_OK && sres == WerReportCancelled);

    /* Topic 407 H1 & L2: PAGE_NOACCESS probes + truncated V3 struct straddling guard page */
    {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pages != NULL);
        if (pages) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp));
            void *noacc = pages + 4096;
            HREPORT hbad = NULL;
            CHECK(pCreate((PCWSTR)noacc, WerReportApplicationCrash, NULL, &hbad) == E_INVALIDARG);
            CHECK(pCreate(L"APPCRASH", WerReportApplicationCrash, (PWER_REPORT_INFORMATION)noacc, &hbad) == E_INVALIDARG);
            CHECK(pCreate(L"APPCRASH", WerReportApplicationCrash, NULL, (HREPORT *)noacc) == E_INVALIDARG);

            /* L2: V3 struct whose V1 prefix fits in readable page, but V3 tail crosses into PAGE_NOACCESS */
            WER_REPORT_INFORMATION_V3 *trunc_v3 = (WER_REPORT_INFORMATION_V3 *)(pages + 4096 - sizeof(WER_REPORT_INFORMATION));
            memset(trunc_v3, 0, sizeof(WER_REPORT_INFORMATION));
            trunc_v3->dwSize = sizeof(WER_REPORT_INFORMATION_V3);
            CHECK(pCreate(L"APPCRASH", WerReportApplicationCrash, (PWER_REPORT_INFORMATION)trunc_v3, &hbad) == E_INVALIDARG);

            CHECK(pSetParam(hrep, WER_P0, (PCWSTR)noacc, L"v") == E_INVALIDARG);
            CHECK(pSetParam(hrep, WER_P0, L"k", (PCWSTR)noacc) == E_INVALIDARG);
            CHECK(pSetUI(hrep, WerUIConsentDlgHeader, (PCWSTR)noacc) == E_INVALIDARG);
            CHECK(pAddFile(hrep, (PCWSTR)noacc, WerFileTypeOther, 0) == E_INVALIDARG);
            CHECK(pAddDump(hrep, GetCurrentProcess(), GetCurrentThread(), WerDumpTypeMiniDump, (PWER_EXCEPTION_INFORMATION)noacc, NULL, 0) == E_INVALIDARG);
            CHECK(pAddDump(hrep, GetCurrentProcess(), GetCurrentThread(), WerDumpTypeMiniDump, NULL, (PWER_DUMP_CUSTOM_OPTIONS)noacc, 0) == E_INVALIDARG);
            CHECK(pSubmit(hrep, WerConsentApproved, 0, (PWER_SUBMIT_RESULT)noacc) == E_INVALIDARG);
            CHECK(pAddExcl((PCWSTR)noacc, FALSE) == E_INVALIDARG);
            CHECK(pRemExcl((PCWSTR)noacc, FALSE) == E_INVALIDARG);
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }

    CHECK(pClose(hrep) == S_OK);
    CHECK(pClose(hrep) == E_INVALIDARG);
    CHECK(pClose(NULL) == E_INVALIDARG);
    CHECK(pSetParam(hrep, WER_P0, L"AfterClose", L"x") == E_INVALIDARG);
    CHECK(pSubmit(hrep, WerConsentApproved, 0, &sres) == E_INVALIDARG);

    /* Excluded applications registry persistence (HKCU & HKLM) + M4 (. / .. / MAX_PATH bounds) */
    CHECK(pAddExcl(NULL, FALSE) == E_INVALIDARG);
    CHECK(pAddExcl(L"", FALSE) == E_INVALIDARG);
    CHECK(pAddExcl(L"C:\\trailing\\", FALSE) == E_INVALIDARG);
    CHECK(pAddExcl(L".", FALSE) == E_INVALIDARG);
    CHECK(pAddExcl(L"..", FALSE) == E_INVALIDARG);
    CHECK(pAddExcl(L"C:\\dir\\.", FALSE) == E_INVALIDARG);
    CHECK(pAddExcl(L"C:\\dir\\..", FALSE) == E_INVALIDARG);
    CHECK(pRemExcl(L"..", FALSE) == E_INVALIDARG);
    {
        WCHAR too_long[270];
        for (int i = 0; i < 265; i++) too_long[i] = L'a';
        too_long[265] = 0;
        CHECK(pAddExcl(too_long, FALSE) == E_INVALIDARG);
        CHECK(pRemExcl(too_long, FALSE) == E_INVALIDARG);
    }
    CHECK(pRemExcl(NULL, FALSE) == E_INVALIDARG);

    const WCHAR *excl_key = L"Software\\Microsoft\\Windows\\Windows Error Reporting\\ExcludedApplications";
    for (int all_users = 0; all_users <= 1; all_users++) {
        HKEY root = all_users ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
        const WCHAR *full_path = all_users ? L"C:\\Games\\tt_wer_hklm_407.exe" : L"C:\\Games\\tt_wer_hkcu_407.exe";
        const WCHAR *base_name = all_users ? L"tt_wer_hklm_407.exe" : L"tt_wer_hkcu_407.exe";

        /* Clean up any pre-existing state, then add */
        pRemExcl(base_name, all_users);
        CHECK(pAddExcl(full_path, all_users) == S_OK);

        HKEY hk = NULL;
        DWORD val = 0, type = 0, cb = sizeof(val);
        CHECK(RegOpenKeyExW(root, excl_key, 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS);
        if (hk) {
            CHECK(RegQueryValueExW(hk, base_name, NULL, &type, (LPBYTE)&val, &cb) == ERROR_SUCCESS && type == REG_DWORD && val == 1);
            RegCloseKey(hk);
        }

        CHECK(pRemExcl(full_path, all_users) == S_OK);
        CHECK(pRemExcl(base_name, all_users) == HRESULT_FROM_WIN32(ERROR_ENVVAR_NOT_FOUND));

        hk = NULL;
        if (RegOpenKeyExW(root, excl_key, 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS && hk) {
            cb = sizeof(val);
            CHECK(RegQueryValueExW(hk, base_name, NULL, &type, (LPBYTE)&val, &cb) == ERROR_FILE_NOT_FOUND);
            RegCloseKey(hk);
        }
    }

    FreeLibrary(wer);
}

int main(void)
{
    proc = GetCurrentProcess();
    test_symbols();
    test_sym32();
    test_dbghelp_318();
    test_dbghelp_388();
    test_walk();
    test_images();
    test_imagehlp();
    test_minidump();
    test_cabinet_compress();
    test_wer();
    CHECK(SymCleanup(proc));
    SetLastError(0xdeadbeef);
    CHECK(!SymCleanup(proc) && GetLastError() == ERROR_INVALID_HANDLE);
    if (!fails) printf("DBGHELP OK\n");
    return fails;
}
