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
#include <psapi.h>
#include <werapi.h>
#include <pdh.h>
#include <pdhmsg.h>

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
    CHECK(SymGetOptions() == SYMOPT_UNDNAME);   /* Windows' default */
    CHECK(SymInitialize(proc, NULL, TRUE));
    SetLastError(0xdeadbeef);
    CHECK(SymInitialize(proc, NULL, TRUE) && GetLastError() == ERROR_INVALID_HANDLE);   /* again: still TRUE, like native */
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
    CHECK(UnDecorateSymbolName("plain_name", und, 6, UNDNAME_COMPLETE) == 4 && !strcmp(und, "plai"));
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
    /* Win11 26100 (S139-RP-03 & classified.tsv:2174): ANSI SymGetLineFromAddr checks module/lines before NULL line */
    CHECK(!line(proc, (DWORD)two, &ld, NULL) &&
          GetLastError() == (((ULONG_PTR)(DWORD)two == two) ? ERROR_INVALID_ADDRESS : ERROR_MOD_NOT_FOUND));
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
#ifdef _WIN64
    int walk_ok = !strcmp(n0, "dbg_walk_c") && !strcmp(n1, "dbg_walk_b") && !strcmp(n2, "dbg_walk_a");
#else   /* i386 RtlCaptureContext reports the caller's caller (EBP chain), like Windows */
    int walk_ok = !strcmp(n0, "dbg_walk_b") && !strcmp(n1, "dbg_walk_a");
#endif
    if (!walk_ok) printf("  walk: %s %s %s %s\n", n0, n1, n2, n3);
    CHECK(walk_ok);
    STACKFRAME64 f; memset(&f, 0, sizeof f);
    CONTEXT c = captured;
    SetLastError(0xdeadbeef);
    CHECK(!StackWalk64(0x1234, proc, GetCurrentThread(), &f, &c, NULL, NULL, NULL, NULL) && GetLastError() == ERROR_SUCCESS);   /* Windows 10.0.26100 */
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
    CHECK(!MiniDumpWriteDump(proc, GetCurrentProcessId(), INVALID_HANDLE_VALUE, MiniDumpNormal, NULL, NULL, NULL) && GetLastError() == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE));
    CHECK(!MiniDumpWriteDump(proc, GetCurrentProcessId() + 4, f, MiniDumpNormal, NULL, NULL, NULL));
    {   /* a failed write is an HRESULT like the other failures: a read-only handle gives 0x80070005 */
        char ro[MAX_PATH]; GetTempPathA(sizeof ro, ro); strcat(ro, "titania-test-ro.dmp");
        HANDLE w = CreateFileA(ro, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CloseHandle(w);
        HANDLE r = CreateFileA(ro, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(r != INVALID_HANDLE_VALUE);
        SetLastError(0xdeadbeef);
        CHECK(!MiniDumpWriteDump(proc, GetCurrentProcessId(), r, MiniDumpNormal, NULL, NULL, NULL) &&
              GetLastError() == 0x80070005 /* HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED) */);
        CloseHandle(r);
        DeleteFileA(ro);
    }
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
    SetLastError(0);
    CHECK(csmf(five, 0, &hs, &cs) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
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
typedef BOOL (WINAPI *pfn_Decompress)(DECOMPRESSOR_HANDLE, LPCVOID, SIZE_T, PVOID, SIZE_T, PSIZE_T);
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
            if (algo & COMPRESS_RAW) {
                CHECK(!pDecompress(hd, cbuf, cwritten, NULL, 0, &usize) && GetLastError() == ERROR_INVALID_PARAMETER && usize == 0);
            } else {
                CHECK(!pDecompress(hd, cbuf, cwritten, NULL, 0, &usize) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && usize == src_len);
            }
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

/* LZMS block mode (COMPRESS_RAW): the block does not record its size, Decompress gets the exact original size */
static void test_cabinet_lzms_raw(pfn_CreateCompressor pCreateC, pfn_Compress pCompress, pfn_CloseCompressor pCloseC,
                                  pfn_CreateDecompressor pCreateD, pfn_Decompress pDecompress, pfn_CloseDecompressor pCloseD,
                                  const BYTE *big, SIZE_T big_len)
{
    COMPRESSOR_HANDLE hc = NULL;
    DECOMPRESSOR_HANDLE hd = NULL;
    CHECK(pCreateC(COMPRESS_ALGORITHM_LZMS | COMPRESS_RAW, NULL, &hc) && hc);
    CHECK(pCreateD(COMPRESS_ALGORITHM_LZMS | COMPRESS_RAW, NULL, &hd) && hd);
    BYTE *src = (BYTE *)malloc(big_len), *cbuf = (BYTE *)malloc(big_len * 2 + 64), *ubuf = (BYTE *)malloc(big_len + 64);
    CHECK(src && cbuf && ubuf);
    if (!hc || !hd || !src || !cbuf || !ubuf) goto out;
    /* x86-like code (E8 calls to a few shared targets) exercises the address filter */
    for (SIZE_T i = 0; i < big_len; i++) src[i] = big[i];
    for (SIZE_T i = 64; i + 5 < big_len / 2; i += 9) {
        DWORD rel = (DWORD)(0x4000 - i);
        src[i] = 0xE8;
        memcpy(src + i + 1, &rel, 4);
    }
    {
        SIZE_T c0 = 0x1234;
        SetLastError(0);
        CHECK(!pCompress(hc, src, 0, cbuf, big_len * 2 + 64, &c0) && GetLastError() == ERROR_INVALID_PARAMETER && c0 == 0);
    }
    static const SIZE_T sizes[] = { 1, 2, 3, 17, 18, 100, 4096, 98304 };
    for (size_t k = 0; k < sizeof(sizes) / sizeof(sizes[0]); k++) {
        SIZE_T n = sizes[k] <= big_len ? sizes[k] : big_len, c = 0, u = 0;
        CHECK(pCompress(hc, src, n, cbuf, big_len * 2 + 64, &c) && c >= 4 && !(c & 1));
        memset(ubuf, 0xCC, n + 64);
        CHECK(pDecompress(hd, cbuf, c, ubuf, n, &u) && u == n && !memcmp(ubuf, src, n));
        if (n == 98304) CHECK(c < n);
    }
    {
        SIZE_T n = 4096, c = 0, u = 0;
        CHECK(pCompress(hc, src, n, cbuf, big_len * 2 + 64, &c));
        /* too small an output buffer for the compressed block */
        SIZE_T c2 = 0;
        SetLastError(0);
        CHECK(!pCompress(hc, src, n, cbuf, c - 1, &c2) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && c2 == c);
        /* truncated, odd-sized, too short and junk blocks */
        SetLastError(0);
        CHECK(!pDecompress(hd, cbuf, c / 2 & ~(SIZE_T)1, ubuf, n, &u) && GetLastError() == ERROR_BAD_COMPRESSION_BUFFER);
        SetLastError(0);
        CHECK(!pDecompress(hd, cbuf, c - 1, ubuf, n, &u) && GetLastError() == ERROR_BAD_COMPRESSION_BUFFER);
        SetLastError(0);
        CHECK(!pDecompress(hd, cbuf, 2, ubuf, n, &u) && GetLastError() == ERROR_BAD_COMPRESSION_BUFFER);
        SetLastError(0);
        CHECK(!pDecompress(hd, big, 64, ubuf, n, &u) && GetLastError() == ERROR_BAD_COMPRESSION_BUFFER);
        /* raw LZMS probes writability of the claimed output range (uncapped after 91101443b): ubuf < 1 GiB -> ERROR_NOACCESS */
        SetLastError(0);
        CHECK(!pDecompress(hd, cbuf, c, ubuf, (SIZE_T)1 << 30, &u) && GetLastError() == ERROR_NOACCESS);
        /* bit flips and wrong sizes: success or ERROR_BAD_COMPRESSION_BUFFER, never a crash or hang */
        DWORD rng = 0xC0FFEEu;
        BYTE *fz = (BYTE *)malloc(c);
        for (int it = 0; fz && it < 2000; it++) {
            memcpy(fz, cbuf, c);
            for (int f = 0; f <= it % 6; f++) { rng = rng * 1664525u + 1013904223u; fz[(rng >> 8) % c] ^= (BYTE)(1 + (rng >> 24) % 255); }
            SetLastError(0);
            BOOL ok = pDecompress(hd, fz, c, ubuf, n + (it % 3) * 32, &u);
            CHECK(ok || GetLastError() == ERROR_BAD_COMPRESSION_BUFFER);
        }
        free(fz);
    }
out:
    free(src);
    free(cbuf);
    free(ubuf);
    if (hc) CHECK(pCloseC(hc));
    if (hd) CHECK(pCloseD(hd));
}

/* A raw LZMS block made by wimlib 1.14.4 (wimlib_compress, level 50) from lzms_fixture_input(): text repeats
 * plus E8/E9 rel32 targets for the x86 filter. Independent of Titania's encoder. */
#define LZMS_FIXTURE_LEN 512
static const unsigned char lzms_wimlib_block[] = {
    0x04, 0x00, 0x32, 0xf9, 0x3c, 0xe8, 0x98, 0x40, 0x6b, 0x89, 0xcd, 0x65, 0x94, 0x04, 0x6e, 0x8a,
    0x03, 0x6b, 0x35, 0xcb, 0x15, 0xe2, 0x0e, 0xfb, 0x45, 0x42, 0x40, 0xc4, 0x00, 0x00, 0x90, 0xee,
    0x85, 0x72, 0xb4, 0xfe, 0xd2, 0xcb, 0x11, 0x31, 0x34, 0xd2, 0x6a, 0x4d, 0x2f, 0xed, 0xc3, 0xa8,
    0xc8, 0xca, 0x61, 0x3b, 0xbd, 0x4c, 0x0e, 0x03, 0x21, 0xad, 0x84, 0xf4, 0x92, 0x17, 0xe6, 0x42,
    0x5a, 0x37, 0xe9, 0xe5, 0x23, 0xec, 0x8c, 0xb4, 0xd2, 0x97, 0xa5, 0x97, 0x62, 0x2a, 0x08, 0x00,
    0xf4, 0x37, 0xd2, 0x9a, 0x4c, 0x2f, 0x2b, 0x2c, 0x55, 0x74, 0x32, 0xd2, 0xf2, 0x0e, 0x4e, 0x27,
    0xd1, 0x53, 0x01, 0x00, 0x3c, 0x60, 0xa3, 0x83, 0xe4, 0xe9, 0x85, 0xb1, 0x59, 0xe6, 0x74, 0x20,
    0x72, 0x65, 0x76, 0x6f, 0x20, 0x73, 0x70, 0x6d, 0x75, 0x6a, 0x20, 0x78, 0x6f, 0x66, 0x20, 0x6e,
    0x77, 0x6f, 0x72, 0x62, 0x20, 0x6b, 0x63, 0x69, 0x75, 0x71, 0x20, 0x65, 0x68, 0x54,
};

static void lzms_fixture_input(BYTE *p)
{
    static const char t[] = "The quick brown fox jumps over the lazy dog. ";
    for (unsigned i = 0; i < LZMS_FIXTURE_LEN; i++) p[i] = (BYTE)t[i % (sizeof(t) - 1)];
    for (unsigned i = 40; i + 5 < 400; i += 23) {
        DWORD rel = 0x1000u - i;
        p[i] = (i & 1) ? 0xE9 : 0xE8;
        memcpy(p + i + 1, &rel, 4);
    }
}

/* wimlib interop, buffer-mode LZMS output buffers above 256 MiB, and a tiny stream claiming 256 MiB */
static void test_cabinet_lzms_interop(pfn_CreateCompressor pCreateC, pfn_Compress pCompress, pfn_CloseCompressor pCloseC,
                                      pfn_CreateDecompressor pCreateD, pfn_Decompress pDecompress, pfn_CloseDecompressor pCloseD)
{
    BYTE want[LZMS_FIXTURE_LEN], got[LZMS_FIXTURE_LEN + 16];
    SIZE_T u = 0, c = 0;
    DECOMPRESSOR_HANDLE hd = NULL;
    lzms_fixture_input(want);
    CHECK(pCreateD(COMPRESS_ALGORITHM_LZMS | COMPRESS_RAW, NULL, &hd) && hd);
    if (hd) {
        memset(got, 0xCC, sizeof(got));
        CHECK(pDecompress(hd, lzms_wimlib_block, sizeof(lzms_wimlib_block), got, LZMS_FIXTURE_LEN, &u) &&
              u == LZMS_FIXTURE_LEN && !memcmp(got, want, LZMS_FIXTURE_LEN) && got[LZMS_FIXTURE_LEN] == 0xCC);
        /* raw LZMS decodes in place: an unwritable output buffer fails cleanly */
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(noacc != NULL);
        if (noacc) {
            SetLastError(0);
            CHECK(!pDecompress(hd, lzms_wimlib_block, sizeof(lzms_wimlib_block), noacc, LZMS_FIXTURE_LEN, &u) &&
                  GetLastError() == ERROR_NOACCESS);
            VirtualFree(noacc, 0, MEM_RELEASE);
        }
        CHECK(pCloseD(hd));
    }

    COMPRESSOR_HANDLE hc = NULL;
    hd = NULL;
    CHECK(pCreateC(COMPRESS_ALGORITHM_LZMS, NULL, &hc) && hc);
    CHECK(pCreateD(COMPRESS_ALGORITHM_LZMS, NULL, &hd) && hd);
    if (!hc || !hd) goto out;
    {
        BYTE cbuf[1024];
        CHECK(pCompress(hc, want, LZMS_FIXTURE_LEN, cbuf, sizeof(cbuf), &c) && c > 24);
        /* buffer mode records its size: an output buffer above the 256 MiB raw-mode limit is fine (only u bytes
         * are written, so the claimed size may exceed the real allocation here) */
        memset(got, 0, sizeof(got));
        CHECK(pDecompress(hd, cbuf, c, got, (SIZE_T)1 << 30, &u) && u == LZMS_FIXTURE_LEN && !memcmp(got, want, u));

        /* 36 bytes: header and one block claiming 256 MiB with a 4-byte junk payload; an error, not an abort */
        BYTE bomb[36] = { 0x0A, 0x51, 0xE5, 0xC0, 0x18, 0x00, 0x05, 0x00 };
        DWORD huge = 256u << 20, one = 1, four = 4;
        memcpy(bomb + 8, &huge, 4);         /* total_uncomp (64-bit, high half 0) */
        memcpy(bomb + 16, &huge, 4);        /* block_size */
        memcpy(bomb + 20, &one, 4);         /* nblocks */
        memcpy(bomb + 24, &huge, 4);        /* ulen */
        memcpy(bomb + 28, &four, 4);        /* clen */
        SetLastError(0);
        u = 0;
        BOOL ok = pDecompress(hd, bomb, sizeof(bomb), got, sizeof(got), &u);
        DWORD gle = GetLastError();
        CHECK(!ok && gle == ERROR_INSUFFICIENT_BUFFER && u == huge); /* buffer mode sizes from the header before decoding */
    }
out:
    if (hc) CHECK(pCloseC(hc));
    if (hd) CHECK(pCloseD(hd));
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
            COMPRESS_ALGORITHM_LZMS,
        };
        for (size_t i = 0; i < sizeof(algos) / sizeof(algos[0]); i++) {
            int is_mszip_raw = (algos[i] == (COMPRESS_ALGORITHM_MSZIP | COMPRESS_RAW));
            /* Win11 26100 (S125-WO-53): 0-byte Compress returns FALSE / ERROR_INVALID_PARAMETER with *CompressedDataSize == 0 */
            {
                COMPRESSOR_HANDLE hz = NULL;
                BYTE zb[64];
                SIZE_T zsz = 0x1234;
                CHECK(pCreateC(algos[i], NULL, &hz) && hz != NULL);
                if (hz) {
                    SetLastError(0);
                    CHECK(!pCompress(hz, (PVOID)small_msg, 0, zb, sizeof(zb), &zsz) &&
                          GetLastError() == ERROR_INVALID_PARAMETER && zsz == 0);
                    CHECK(pCloseC(hz));
                }
            }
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

                /* A well-formed header claiming 256 MiB is sized from the header, before any decoding: a 64-byte
                 * buffer (or none) is ERROR_INSUFFICIENT_BUFFER with the size (bug: decoded 256 MiB into a vector
                 * first, an abort on i386 when it failed); the peak working set shows nothing was touched */
                BOOL (WINAPI *pMemInfo)(HANDLE, PROCESS_MEMORY_COUNTERS *, DWORD) =
                    (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "K32GetProcessMemoryInfo");
                PROCESS_MEMORY_COUNTERS pm0 = { sizeof pm0 }, pm1 = { sizeof pm1 };
                CHECK(pMemInfo && pMemInfo(GetCurrentProcess(), &pm0, sizeof pm0));
                BYTE big_hdr[24 + 8 + 7] = {
                    0x0A, 0x51, 0xE5, 0xC0, 0x18, 0x00, COMPRESS_ALGORITHM_MSZIP, 0x00,
                    0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, /* total_uncomp = 256 MiB */
                    0x00, 0x00, 0x00, 0x10,                         /* block_size = 256 MiB */
                    0x01, 0x00, 0x00, 0x00,                         /* nblocks = 1 */
                    0x00, 0x00, 0x00, 0x10, 0x07, 0x00, 0x00, 0x00, /* ulen = 256 MiB, clen = 7 */
                    'C', 'K', 0x03, 0x00, 0x00, 0x00, 0x00
                };
                usz_h = 0; SetLastError(0);
                CHECK(!pDecompress(hd, big_hdr, sizeof(big_hdr), utmp, sizeof(utmp), &usz_h) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
                      usz_h == 0x10000000);
                usz_h = 0; SetLastError(0);
                CHECK(!pDecompress(hd, big_hdr, sizeof(big_hdr), NULL, 0, &usz_h) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
                      usz_h == 0x10000000);

                /* Raw XPRESS, 15 bytes: a literal, then one match of 0xFFFFFFF3 bytes. A 64-byte buffer gets its first
                 * 64 bytes and fails with ERROR_INSUFFICIENT_BUFFER + exact uncapped count 0xFFFFFFF4; NULL output
                 * on COMPRESS_RAW returns ERROR_INVALID_PARAMETER (Win11 26100 S125-WO-52). */
                DECOMPRESSOR_HANDLE hxr15 = NULL;
                CHECK(pCreateD(COMPRESS_ALGORITHM_XPRESS | COMPRESS_RAW, NULL, &hxr15) && hxr15);
                if (hxr15) {
                    BYTE xp15[15] = { 0xFF, 0xFF, 0xFF, 0x7F, 'A', 0x07, 0x00, 0x0F, 0xFF, 0x00, 0x00, 0xF0, 0xFF, 0xFF, 0xFF };
                    memset(utmp, 0, sizeof(utmp)); usz_h = 0; SetLastError(0);
                    CHECK(!pDecompress(hxr15, xp15, sizeof(xp15), utmp, sizeof(utmp), &usz_h) &&
                          GetLastError() == ERROR_INSUFFICIENT_BUFFER && usz_h == 0xFFFFFFF4u);
                    CHECK(utmp[0] == 'A' && utmp[63] == 'A');
                    SetLastError(0);
                    CHECK(!pDecompress(hxr15, xp15, sizeof(xp15), NULL, 0, &usz_h) && GetLastError() == ERROR_INVALID_PARAMETER);
                    /* the same match at 1 MiB: undersized buffer reports 1 + 0x100003 bytes; NULL returns 87 */
                    xp15[11] = 0x00; xp15[12] = 0x00; xp15[13] = 0x10; xp15[14] = 0x00;
                    usz_h = 0; SetLastError(0);
                    CHECK(!pDecompress(hxr15, xp15, sizeof(xp15), utmp, sizeof(utmp), &usz_h) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
                          usz_h == 0x100004);
                    usz_h = 0; SetLastError(0);
                    CHECK(!pDecompress(hxr15, xp15, sizeof(xp15), NULL, 0, &usz_h) && GetLastError() == ERROR_INVALID_PARAMETER);
                    /* a 16 MiB scratch buffer with only the pages the output needs committed: raw decode touches
                     * only what it writes, so the reserved tail is never probed */
                    BYTE *scr = (BYTE *)VirtualAlloc(NULL, 16u << 20, MEM_RESERVE, PAGE_READWRITE);
                    CHECK(scr && VirtualAlloc(scr, 0x101000, MEM_COMMIT, PAGE_READWRITE) == scr);
                    if (scr) {
                        usz_h = 0; SetLastError(0);
                        CHECK(pDecompress(hxr15, xp15, sizeof(xp15), scr, 16u << 20, &usz_h) && usz_h == 0x100004 &&
                              scr[0] == 'A' && scr[0x100003] == 'A');
                        VirtualFree(scr, 0, MEM_RELEASE);
                    }
                    pCloseD(hxr15);
                }
                CHECK(pMemInfo && pMemInfo(GetCurrentProcess(), &pm1, sizeof pm1) &&
                      pm1.PeakWorkingSetSize < pm0.PeakWorkingSetSize + 64 * 1024 * 1024);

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
            CHECK(!pDecompress(hd, garbage, 0, ubuf, sizeof(ubuf), &usz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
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
        /* Windows 10.0.26100 accepts the NULL algorithm (stored data) */
        CHECK(pCreateC(COMPRESS_ALGORITHM_NULL, NULL, &hbad) && hbad);
        if (hbad) {
            BYTE nb[64]; SIZE_T nsz = 0;
            CHECK(pCompress(hbad, "abc", 3, nb, sizeof(nb), &nsz) && nsz >= 3);
            CHECK(pCloseC(hbad));
            hbad = NULL;
        }
        test_cabinet_lzms_raw(pCreateC, pCompress, pCloseC, pCreateD, pDecompress, pCloseD, big_buf, 98304);
        test_cabinet_lzms_interop(pCreateC, pCompress, pCloseC, pCreateD, pDecompress, pCloseD);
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
    CHECK(pAddFile(hrep, L"", WerFileTypeOther, 0) == HRESULT_FROM_WIN32(ERROR_INVALID_NAME));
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

/* ------------------------------------------------------------------ Topic 413: pdh.dll & dbghelp.dll */

_Static_assert(sizeof(PDH_RAW_COUNTER) == 40, "PDH_RAW_COUNTER size");
_Static_assert(sizeof(PDH_FMT_COUNTERVALUE) == 16, "PDH_FMT_COUNTERVALUE size");
_Static_assert(sizeof(PDH_FMT_COUNTERVALUE_ITEM_A) == 24, "PDH_FMT_COUNTERVALUE_ITEM_A size");
_Static_assert(sizeof(PDH_FMT_COUNTERVALUE_ITEM_W) == 24, "PDH_FMT_COUNTERVALUE_ITEM_W size");
_Static_assert(sizeof(PDH_RAW_COUNTER_ITEM_A) == 48, "PDH_RAW_COUNTER_ITEM_A size");
_Static_assert(sizeof(PDH_RAW_COUNTER_ITEM_W) == 48, "PDH_RAW_COUNTER_ITEM_W size");
_Static_assert(sizeof(PDH_STATISTICS) == 56, "PDH_STATISTICS size");
#ifdef _WIN64
_Static_assert(sizeof(PDH_COUNTER_PATH_ELEMENTS_A) == 48, "PDH_COUNTER_PATH_ELEMENTS_A x64");
_Static_assert(sizeof(PDH_COUNTER_INFO_A) == 112, "PDH_COUNTER_INFO_A x64");
_Static_assert(sizeof(SRCCODEINFO) == 560, "SRCCODEINFO x64");
_Static_assert(sizeof(SRCCODEINFOW) == 1080, "SRCCODEINFOW x64");
#else
_Static_assert(sizeof(PDH_COUNTER_PATH_ELEMENTS_A) == 24, "PDH_COUNTER_PATH_ELEMENTS_A i386");
_Static_assert(sizeof(PDH_COUNTER_INFO_A) == 72, "PDH_COUNTER_INFO_A i386");
_Static_assert(sizeof(SRCCODEINFO) == 552, "SRCCODEINFO i386");
_Static_assert(sizeof(SRCCODEINFOW) == 1072, "SRCCODEINFOW i386");
#endif

static int multisz_contains_a(const char *msz, const char *needle)
{
    for (const char *p = msz; *p; p += strlen(p) + 1)
        if (!_stricmp(p, needle)) return 1;
    return 0;
}

static int multisz_contains_w(const WCHAR *msz, const WCHAR *needle)
{
    for (const WCHAR *p = msz; *p; p += wcslen(p) + 1)
        if (!_wcsicmp(p, needle)) return 1;
    return 0;
}

static void test_pdh_413(void)
{
    HMODULE pdh = LoadLibraryA("pdh.dll");
    CHECK(pdh != NULL);
    if (!pdh) return;

    typedef PDH_STATUS (WINAPI *pfn_OpenQuery)(LPCWSTR, DWORD_PTR, PDH_HQUERY *);
    typedef PDH_STATUS (WINAPI *pfn_GetLogFileTypeA)(LPCSTR, LPDWORD);
    typedef PDH_STATUS (WINAPI *pfn_GetLogFileTypeW)(LPCWSTR, LPDWORD);
    pfn_OpenQuery pOpenQuery = (pfn_OpenQuery)GetProcAddress(pdh, "PdhOpenQuery");
    pfn_GetLogFileTypeA pLogTypeA = (pfn_GetLogFileTypeA)GetProcAddress(pdh, "PdhGetLogFileTypeA");
    pfn_GetLogFileTypeW pLogTypeW = (pfn_GetLogFileTypeW)GetProcAddress(pdh, "PdhGetLogFileTypeW");
    CHECK(pOpenQuery != NULL && pLogTypeA != NULL && pLogTypeW != NULL);

    /* H1: PdhOpenQuery is Unicode (PdhOpenQueryW) */
    {
        PDH_HQUERY qtmp = NULL;
        CHECK(pOpenQuery && pOpenQuery(L"", 0, &qtmp) == PDH_INVALID_ARGUMENT && qtmp == NULL); /* Win11 26100 S124-CSR-38 + own-tests/table.tsv:2310 */
        CHECK(pOpenQuery && pOpenQuery(NULL, 0, &qtmp) == ERROR_SUCCESS && qtmp != NULL);
        if (qtmp) CHECK(PdhCloseQuery(qtmp) == ERROR_SUCCESS);
        qtmp = NULL;
        CHECK(pOpenQuery && pOpenQuery(L"nonexistent_413.blg", 0, &qtmp) == PDH_CSTATUS_NO_MACHINE && qtmp == NULL);
    }

    /* Version, bind, connect, default real-time data source */
    DWORD ver = 0;
    CHECK(PdhGetDllVersion(&ver) == ERROR_SUCCESS && ver >= PDH_CVERSION_WIN50);
    CHECK(PdhGetDllVersion(NULL) == ERROR_SUCCESS);   /* nothing to write (Windows 10.0.26100) */

    PDH_HLOG hlog = (PDH_HLOG)(ULONG_PTR)0x1234;
    CHECK(PdhBindInputDataSourceA(&hlog, NULL) == ERROR_SUCCESS && hlog == H_REALTIME_DATASOURCE);
    hlog = (PDH_HLOG)(ULONG_PTR)0x1234;
    CHECK(PdhBindInputDataSourceW(&hlog, L"") == ERROR_SUCCESS && hlog == H_REALTIME_DATASOURCE);
    CHECK(PdhBindInputDataSourceA(NULL, NULL) == PDH_INVALID_ARGUMENT);
    CHECK(PdhBindInputDataSourceA(&hlog, "C:\\no_such_log_413.blg") == PDH_FILE_NOT_FOUND);

    CHECK(PdhConnectMachineA(NULL) == ERROR_SUCCESS);
    CHECK(PdhConnectMachineA(".") == ERROR_SUCCESS);
    CHECK(PdhConnectMachineW(L"\\\\localhost") == ERROR_SUCCESS);
    CHECK(PdhConnectMachineA("\\\\NO_SUCH_REMOTE_MACHINE_413") == PDH_CSTATUS_NO_MACHINE);

    CHECK(PdhSetDefaultRealTimeDataSource(DATA_SOURCE_REGISTRY) == ERROR_SUCCESS);
    CHECK(PdhSetDefaultRealTimeDataSource(DATA_SOURCE_WBEM) == ERROR_SUCCESS);
    CHECK(PdhSetDefaultRealTimeDataSource(DATA_SOURCE_REGISTRY) == ERROR_SUCCESS);
    CHECK(PdhSetDefaultRealTimeDataSource(999) == PDH_INVALID_ARGUMENT);

    /* PdhMakeCounterPathA/W + PdhParseCounterPathA/W roundtrip */
    {
        PDH_COUNTER_PATH_ELEMENTS_A el = { "\\\\MYHOST", "Process", "app", "parent", 2, "Working Set" };
        DWORD cch = 0;
        CHECK(PdhMakeCounterPathA(&el, NULL, &cch, 0) == PDH_MORE_DATA && cch > 20);
        char path[256] = {};
        CHECK(PdhMakeCounterPathA(&el, path, &cch, 0) == ERROR_SUCCESS);
        CHECK(!strcmp(path, "\\\\MYHOST\\Process(parent/app#2)\\Working Set"));

        DWORD bsz = 0;
        CHECK(PdhParseCounterPathA(path, NULL, &bsz, 0) == PDH_MORE_DATA && bsz > sizeof(PDH_COUNTER_PATH_ELEMENTS_A));
        BYTE pbuf[512] = {};
        PDH_COUNTER_PATH_ELEMENTS_A *pe = (PDH_COUNTER_PATH_ELEMENTS_A *)pbuf;
        bsz = sizeof(pbuf);
        CHECK(PdhParseCounterPathA(path, pe, &bsz, 0) == ERROR_SUCCESS);
        CHECK(pe->szMachineName && !strcmp(pe->szMachineName, "\\\\MYHOST"));
        CHECK(pe->szObjectName && !strcmp(pe->szObjectName, "Process"));
        CHECK(pe->szParentInstance && !strcmp(pe->szParentInstance, "parent"));
        CHECK(pe->szInstanceName && !strcmp(pe->szInstanceName, "app"));
        CHECK(pe->dwInstanceIndex == 2);
        CHECK(pe->szCounterName && !strcmp(pe->szCounterName, "Working Set"));
        CHECK(PdhParseCounterPathA("bad_path_without_slash", pe, &bsz, 0) == (PDH_STATUS)0xC0000BC4 /* PDH_INVALID_PATH */);

        PDH_COUNTER_PATH_ELEMENTS_W elw = { NULL, L"Processor", L"_Total", NULL, 0, L"% Processor Time" };
        WCHAR wpath[256] = {};
        DWORD wcch = 256;
        CHECK(PdhMakeCounterPathW(&elw, wpath, &wcch, 0) == ERROR_SUCCESS);
        CHECK(!wcscmp(wpath, L"\\Processor(_Total)\\% Processor Time"));
        BYTE wpbuf[1024] = {};
        DWORD wbsz = sizeof(wpbuf);
        PDH_COUNTER_PATH_ELEMENTS_W *pew = (PDH_COUNTER_PATH_ELEMENTS_W *)wpbuf;
        CHECK(PdhParseCounterPathW(wpath, pew, &wbsz, 0) == ERROR_SUCCESS);
        /* Win11 names the local machine when the path has none */
        CHECK(pew->szMachineName && pew->szMachineName[0] == '\\' && pew->szMachineName[1] == '\\' && pew->szMachineName[2] && pew->szParentInstance == NULL);
        CHECK(pew->szObjectName && !wcscmp(pew->szObjectName, L"Processor"));
        CHECK(pew->szInstanceName && !wcscmp(pew->szInstanceName, L"_Total"));
        CHECK(pew->szCounterName && !wcscmp(pew->szCounterName, L"% Processor Time"));
    }

    /* PdhValidatePathA/W + PdhValidatePathExA/W */
    CHECK(PdhValidatePathA("\\Processor(_Total)\\% Processor Time") == ERROR_SUCCESS);
    CHECK(PdhValidatePathW(L"\\Memory\\Available MBytes") == ERROR_SUCCESS);
    CHECK(PdhValidatePathA("\\Process(_Total)\\Working Set") == ERROR_SUCCESS);
    CHECK(PdhValidatePathA("\\NoSuchObj\\NoSuchCtr") == PDH_CSTATUS_NO_OBJECT);
    CHECK(PdhValidatePathA("\\Memory\\NoSuchCtr") == PDH_CSTATUS_NO_COUNTER);
    CHECK(PdhValidatePathA("not_a_counter_path") == PDH_CSTATUS_BAD_COUNTERNAME);
    /* an unclosed instance: the '(' belongs to the object name, no such object (Windows 10.0.26100) */
    CHECK(PdhValidatePathW(L"\\Process(x\\ID Process") == PDH_CSTATUS_NO_OBJECT);
    CHECK(PdhValidatePathExA(H_REALTIME_DATASOURCE, "\\System\\Processor Queue Length") == ERROR_SUCCESS);
    CHECK(PdhValidatePathExW(H_REALTIME_DATASOURCE, L"\\Memory\\Committed Bytes") == ERROR_SUCCESS);
    CHECK(PdhValidatePathExA((PDH_HLOG)(ULONG_PTR)0x4321, "\\Memory\\Available Bytes") == PDH_INVALID_HANDLE);

    /* PdhLookupPerfIndexByNameA/W + PdhLookupPerfNameByIndexA/W */
    {
        static const struct { DWORD idx; const char *name; } pairs[] = {
            { 238, "Processor" }, { 6, "% Processor Time" }, { 2, "System" }, { 4, "Memory" },
            { 1382, "Available MBytes" }, { 24, "Available Bytes" }, { 26, "Committed Bytes" },
            { 230, "Process" }, { 180, "Working Set" }, { 186, "Private Bytes" },
            { 784, "ID Process" }, { 680, "Thread Count" }, { 952, "Handle Count" },
            { 234, "PhysicalDisk" }, { 510, "Network Interface" },
        };
        for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
            DWORD idx = 0;
            CHECK(PdhLookupPerfIndexByNameA(NULL, pairs[i].name, &idx) == ERROR_SUCCESS && idx == pairs[i].idx);
            char nbuf[128] = {};
            DWORD ncch = 0;
            CHECK(PdhLookupPerfNameByIndexA(NULL, pairs[i].idx, NULL, &ncch) == PDH_MORE_DATA && ncch == strlen(pairs[i].name) + 1);
            CHECK(PdhLookupPerfNameByIndexA(NULL, pairs[i].idx, nbuf, &ncch) == ERROR_SUCCESS && !strcmp(nbuf, pairs[i].name));
        }
        DWORD idx = 0;
        CHECK(PdhLookupPerfIndexByNameW(NULL, L"Processor", &idx) == ERROR_SUCCESS && idx == 238);
        WCHAR wnbuf[128] = {};
        DWORD wncch = 128;
        CHECK(PdhLookupPerfNameByIndexW(NULL, 1382, wnbuf, &wncch) == ERROR_SUCCESS && !wcscmp(wnbuf, L"Available MBytes"));
        CHECK(PdhLookupPerfIndexByNameA(NULL, "NoSuchPerfCounter413", &idx) == PDH_STRING_NOT_FOUND);
        CHECK(PdhLookupPerfNameByIndexA(NULL, 999999, NULL, &wncch) == PDH_INVALID_ARGUMENT);
    }

    /* PdhEnumObjectsA/W + PdhEnumObjectItemsA/W + PdhExpandWildCardPath/CounterPath */
    {
        DWORD occh = 0;
        CHECK(PdhEnumObjectsA(NULL, NULL, NULL, &occh, PERF_DETAIL_WIZARD, TRUE) == PDH_MORE_DATA && occh > 20);
        char *obuf = (char *)calloc(occh, 1);
        CHECK(obuf && PdhEnumObjectsA(NULL, NULL, obuf, &occh, PERF_DETAIL_WIZARD, FALSE) == ERROR_SUCCESS);
        if (obuf) {
            CHECK(multisz_contains_a(obuf, "Processor"));
            CHECK(multisz_contains_a(obuf, "Memory"));
            CHECK(multisz_contains_a(obuf, "System"));
            CHECK(multisz_contains_a(obuf, "Process"));
            CHECK(multisz_contains_a(obuf, "PhysicalDisk"));
            CHECK(multisz_contains_a(obuf, "Network Interface"));
            free(obuf);
        }

        DWORD wocch = 0;
        CHECK(PdhEnumObjectsW(NULL, NULL, NULL, &wocch, PERF_DETAIL_WIZARD, TRUE) == PDH_MORE_DATA && wocch > 20);
        WCHAR *wobuf = (WCHAR *)calloc(wocch, sizeof(WCHAR));
        CHECK(wobuf && PdhEnumObjectsW(NULL, NULL, wobuf, &wocch, PERF_DETAIL_WIZARD, FALSE) == ERROR_SUCCESS);
        if (wobuf) {
            CHECK(multisz_contains_w(wobuf, L"Processor") && multisz_contains_w(wobuf, L"Memory"));
            free(wobuf);
        }

        /* Processor object items: counters + _Total & 0 instances */
        DWORD ccch = 0, icch = 0;
        CHECK(PdhEnumObjectItemsA(NULL, NULL, "Processor", NULL, &ccch, NULL, &icch, PERF_DETAIL_WIZARD, 0) == PDH_MORE_DATA);
        CHECK(ccch > 10 && icch > 6);
        char *cbuf = (char *)calloc(ccch, 1);
        char *ibuf = (char *)calloc(icch, 1);
        CHECK(cbuf && ibuf && PdhEnumObjectItemsA(NULL, NULL, "Processor", cbuf, &ccch, ibuf, &icch, PERF_DETAIL_WIZARD, 0) == ERROR_SUCCESS);
        if (cbuf && ibuf) {
            CHECK(multisz_contains_a(cbuf, "% Processor Time") && multisz_contains_a(cbuf, "% Idle Time"));
            CHECK(multisz_contains_a(ibuf, "_Total") && multisz_contains_a(ibuf, "0"));
        }
        free(cbuf); free(ibuf);

        /* Memory object has no instances (inst_len == 0) */
        ccch = 0; icch = 99;
        CHECK(PdhEnumObjectItemsW(NULL, NULL, L"Memory", NULL, &ccch, NULL, &icch, PERF_DETAIL_WIZARD, 0) == PDH_MORE_DATA);
        CHECK(ccch > 10 && icch == 0);
        WCHAR *wcbuf = (WCHAR *)calloc(ccch, sizeof(WCHAR));
        CHECK(wcbuf && PdhEnumObjectItemsW(NULL, NULL, L"Memory", wcbuf, &ccch, NULL, &icch, PERF_DETAIL_WIZARD, 0) == ERROR_SUCCESS);
        if (wcbuf) {
            CHECK(multisz_contains_w(wcbuf, L"Available MBytes") && multisz_contains_w(wcbuf, L"Committed Bytes"));
            free(wcbuf);
        }
        CHECK(PdhEnumObjectItemsA(NULL, NULL, "NoSuchObject413", NULL, &ccch, NULL, &icch, PERF_DETAIL_WIZARD, 0) == PDH_CSTATUS_NO_OBJECT);

        /* PdhExpandWildCardPathA/W + PdhExpandCounterPathA/W */
        DWORD ecch = 0;
        CHECK(PdhExpandWildCardPathA(NULL, "\\Processor(*)\\% Processor Time", NULL, &ecch, 0) == PDH_MORE_DATA && ecch > 30);
        char *ebuf = (char *)calloc(ecch, 1);
        CHECK(ebuf && PdhExpandWildCardPathA(NULL, "\\Processor(*)\\% Processor Time", ebuf, &ecch, 0) == ERROR_SUCCESS);
        if (ebuf) {
            CHECK(multisz_contains_a(ebuf, "\\Processor(_Total)\\% Processor Time"));
            CHECK(multisz_contains_a(ebuf, "\\Processor(0)\\% Processor Time"));
            free(ebuf);
        }

        DWORD wecch = 0;
        CHECK(PdhExpandCounterPathW(L"\\Processor(*)\\% Idle Time", NULL, &wecch) == PDH_MORE_DATA && wecch > 30);
        WCHAR *webuf = (WCHAR *)calloc(wecch, sizeof(WCHAR));
        CHECK(webuf && PdhExpandCounterPathW(L"\\Processor(*)\\% Idle Time", webuf, &wecch) == ERROR_SUCCESS);
        if (webuf) {
            CHECK(multisz_contains_w(webuf, L"\\Processor(_Total)\\% Idle Time"));
            free(webuf);
        }
    }

    /* Full live query: OpenQuery, AddEnglishCounter, CollectWithTime, Raw, Calc, Arrays, CounterInfo, Scale, Stats, CollectEx */
    {
        PDH_HQUERY q = NULL;
        CHECK(pOpenQuery && pOpenQuery(NULL, 0x1234, &q) == ERROR_SUCCESS && q != NULL);
        CHECK(PdhCollectQueryData(q) == PDH_NO_DATA);

        PDH_HCOUNTER h_cpu = NULL, h_cpu_all = NULL, h_mem = NULL, h_proc_pid = NULL, h_proc_ws = NULL;
        CHECK(PdhAddEnglishCounterA(q, "\\Processor(_Total)\\% Processor Time", 0x5678, &h_cpu) == ERROR_SUCCESS);
        CHECK(PdhAddEnglishCounterA(q, "\\Processor(*)\\% Processor Time", 0, &h_cpu_all) == ERROR_SUCCESS);
        CHECK(PdhAddEnglishCounterA(q, "\\Memory\\Available Bytes", 0, &h_mem) == ERROR_SUCCESS);
        CHECK(PdhAddEnglishCounterA(q, "\\Process(dbghelp)\\ID Process", 0, &h_proc_pid) == ERROR_SUCCESS);
        CHECK(PdhAddEnglishCounterW(q, L"\\Process(dbghelp)\\Working Set", 0, &h_proc_ws) == ERROR_SUCCESS);

        LONGLONG ts1 = 0, ts2 = 0;
        CHECK(PdhCollectQueryDataWithTime(q, &ts1) == ERROR_SUCCESS && ts1 > 100000000000000000LL);

        PDH_RAW_COUNTER r1 = {}, r2 = {};
        DWORD ctype = 0;
        CHECK(PdhGetRawCounterValue(h_cpu, &ctype, &r1) == ERROR_SUCCESS && r1.CStatus == PDH_CSTATUS_VALID_DATA && r1.SecondValue > 0);
        CHECK(ctype != 0);

        /* Current process metrics from /proc/<pid> */
        PDH_FMT_COUNTERVALUE fv = {};
        CHECK(PdhGetFormattedCounterValue(h_proc_pid, PDH_FMT_LONG, NULL, &fv) == ERROR_SUCCESS && fv.longValue == (LONG)GetCurrentProcessId());
        CHECK(PdhGetFormattedCounterValue(h_proc_ws, PDH_FMT_LARGE, NULL, &fv) == ERROR_SUCCESS && fv.largeValue > 0);

        volatile double spin = 0;
        for (int i = 0; i < 5000000; i++) spin += i * 0.5;
        Sleep(30);
        CHECK(PdhCollectQueryDataWithTime(q, &ts2) == ERROR_SUCCESS && ts2 >= ts1);
        CHECK(PdhGetRawCounterValue(h_cpu, NULL, &r2) == ERROR_SUCCESS && r2.SecondValue >= r1.SecondValue);

        /* PdhCalculateCounterFromRawValue */
        PDH_FMT_COUNTERVALUE cfv = {};
        CHECK(PdhCalculateCounterFromRawValue(h_cpu, PDH_FMT_DOUBLE, &r2, &r1, &cfv) == ERROR_SUCCESS &&
              cfv.CStatus == PDH_CSTATUS_VALID_DATA && cfv.doubleValue >= 0.0 && cfv.doubleValue <= 100.0);

        /* PdhGetFormattedCounterArrayA/W + PdhGetRawCounterArrayA/W */
        DWORD asz = 0, acnt = 0;
        CHECK(PdhGetFormattedCounterArrayA(h_cpu_all, PDH_FMT_DOUBLE, &asz, &acnt, NULL) == PDH_MORE_DATA && acnt >= 2 && asz >= acnt * sizeof(PDH_FMT_COUNTERVALUE_ITEM_A));
        BYTE *abuf = (BYTE *)calloc(asz, 1);
        CHECK(abuf && PdhGetFormattedCounterArrayA(h_cpu_all, PDH_FMT_DOUBLE, &asz, &acnt, (PPDH_FMT_COUNTERVALUE_ITEM_A)abuf) == ERROR_SUCCESS);
        if (abuf) {
            PPDH_FMT_COUNTERVALUE_ITEM_A it = (PPDH_FMT_COUNTERVALUE_ITEM_A)abuf;
            int saw_tot = 0, saw_0 = 0;
            for (DWORD i = 0; i < acnt; i++) {
                if (it[i].szName && !strcmp(it[i].szName, "_Total")) saw_tot = 1;
                if (it[i].szName && !strcmp(it[i].szName, "0")) saw_0 = 1;
                CHECK(it[i].FmtValue.doubleValue >= 0.0 && it[i].FmtValue.doubleValue <= 100.0);
            }
            CHECK(saw_tot && saw_0);
            free(abuf);
        }

        DWORD rasz = 0, racnt = 0;
        CHECK(PdhGetRawCounterArrayW(h_cpu_all, &rasz, &racnt, NULL) == PDH_MORE_DATA && racnt >= 2);
        BYTE *rabuf = (BYTE *)calloc(rasz, 1);
        CHECK(rabuf && PdhGetRawCounterArrayW(h_cpu_all, &rasz, &racnt, (PPDH_RAW_COUNTER_ITEM_W)rabuf) == ERROR_SUCCESS);
        if (rabuf) {
            PPDH_RAW_COUNTER_ITEM_W rit = (PPDH_RAW_COUNTER_ITEM_W)rabuf;
            CHECK(rit[0].szName != NULL && rit[0].RawValue.SecondValue > 0);
            free(rabuf);
        }

        /* PdhGetCounterInfoA/W + PdhGetCounterTimeBase + PdhSetCounterScaleFactor */
        DWORD isz = 0;
        CHECK(PdhGetCounterInfoA(h_cpu, TRUE, &isz, NULL) == PDH_MORE_DATA && isz > sizeof(PDH_COUNTER_INFO_A));
        BYTE *cibuf = (BYTE *)calloc(isz, 1);
        CHECK(cibuf && PdhGetCounterInfoA(h_cpu, TRUE, &isz, (PPDH_COUNTER_INFO_A)cibuf) == ERROR_SUCCESS);
        if (cibuf) {
            PPDH_COUNTER_INFO_A ci = (PPDH_COUNTER_INFO_A)cibuf;
            CHECK(ci->dwUserData == 0x5678 && ci->dwQueryUserData == 0x1234);
            CHECK(ci->szFullPath && !strcmp(ci->szFullPath, "\\Processor(_Total)\\% Processor Time"));
            CHECK(ci->szObjectName && !strcmp(ci->szObjectName, "Processor"));
            CHECK(ci->szInstanceName && !strcmp(ci->szInstanceName, "_Total"));
            CHECK(ci->szCounterName && !strcmp(ci->szCounterName, "% Processor Time"));
            CHECK(ci->szExplainText && strlen(ci->szExplainText) > 5);
            free(cibuf);
        }

        DWORD wisz = 0;
        CHECK(PdhGetCounterInfoW(h_cpu, FALSE, &wisz, NULL) == PDH_MORE_DATA && wisz > sizeof(PDH_COUNTER_INFO_W));
        BYTE *wcibuf = (BYTE *)calloc(wisz, 1);
        CHECK(wcibuf && PdhGetCounterInfoW(h_cpu, FALSE, &wisz, (PPDH_COUNTER_INFO_W)wcibuf) == ERROR_SUCCESS);
        if (wcibuf) {
            PPDH_COUNTER_INFO_W ciw = (PPDH_COUNTER_INFO_W)wcibuf;
            CHECK(ciw->szObjectName && !wcscmp(ciw->szObjectName, L"Processor"));
            CHECK(ciw->szExplainText == NULL);
            free(wcibuf);
        }

        LONGLONG tbase = 0;
        CHECK(PdhGetCounterTimeBase(h_cpu, &tbase) == ERROR_SUCCESS && tbase == 10000000LL);

        /* Scale factor */
        PDH_FMT_COUNTERVALUE m0 = {}, m_scaled = {}, m_noscale = {};
        CHECK(PdhGetFormattedCounterValue(h_mem, PDH_FMT_DOUBLE, NULL, &m0) == ERROR_SUCCESS && m0.doubleValue > 0);
        CHECK(PdhSetCounterScaleFactor(h_mem, -3) == ERROR_SUCCESS);
        CHECK(PdhGetFormattedCounterValue(h_mem, PDH_FMT_DOUBLE, NULL, &m_scaled) == ERROR_SUCCESS);
        CHECK(m_scaled.doubleValue > 0 && m_scaled.doubleValue < m0.doubleValue * 0.002);
        CHECK(PdhGetFormattedCounterValue(h_mem, PDH_FMT_DOUBLE | PDH_FMT_NOSCALE, NULL, &m_noscale) == ERROR_SUCCESS);
        CHECK(m_noscale.doubleValue == m0.doubleValue);
        CHECK(PdhSetCounterScaleFactor(h_mem, 8) == PDH_INVALID_ARGUMENT);
        CHECK(PdhSetCounterScaleFactor(h_mem, -8) == PDH_INVALID_ARGUMENT);
        CHECK(PdhSetCounterScaleFactor(h_mem, 0) == ERROR_SUCCESS);

        /* PdhComputeCounterStatistics (instantaneous + circular wraparound) */
        {
            PDH_RAW_COUNTER samples[4];
            memset(samples, 0, sizeof(samples));
            samples[0].FirstValue = 400;
            samples[1].FirstValue = 100;
            samples[2].FirstValue = 200;
            samples[3].FirstValue = 300;
            PDH_STATISTICS st = {};
            CHECK(PdhComputeCounterStatistics(h_mem, PDH_FMT_DOUBLE, 1, 4, samples, &st) == ERROR_SUCCESS);
            CHECK(st.count == 4 && st.min.doubleValue == 100.0 && st.max.doubleValue == 400.0 && st.mean.doubleValue == 250.0);
        }
        /* PdhComputeCounterStatistics on rate counter (CPU: 3 samples -> 2 deltas: 25% and 75%, mean 50%) */
        {
            PDH_RAW_COUNTER cs[3];
            memset(cs, 0, sizeof(cs));
            cs[0].FirstValue = 0;   cs[0].SecondValue = 1000;
            cs[1].FirstValue = 25;  cs[1].SecondValue = 1100;
            cs[2].FirstValue = 100; cs[2].SecondValue = 1200;
            PDH_STATISTICS st = {};
            CHECK(PdhComputeCounterStatistics(h_cpu, PDH_FMT_DOUBLE, 0, 3, cs, &st) == ERROR_SUCCESS);
            CHECK(st.count == 2 && st.min.doubleValue == 25.0 && st.max.doubleValue == 75.0 && st.mean.doubleValue == 50.0);
        }

        /* M3: #index edge cases in PdhParseCounterPathA (reject negative/empty-prefix #idx) */
        {
            BYTE pbuf2[512] = {};
            PDH_COUNTER_PATH_ELEMENTS_A *pe2 = (PDH_COUNTER_PATH_ELEMENTS_A *)pbuf2;
            DWORD bsz2 = sizeof(pbuf2);
            CHECK(PdhParseCounterPathA("\\Process(foo#-1)\\ID Process", pe2, &bsz2, 0) == ERROR_SUCCESS);
            CHECK(pe2->szInstanceName && !strcmp(pe2->szInstanceName, "foo#-1") && pe2->dwInstanceIndex == 0);
            bsz2 = sizeof(pbuf2);
            CHECK(PdhParseCounterPathA("\\Process(#1)\\ID Process", pe2, &bsz2, 0) == ERROR_SUCCESS);
            CHECK(pe2->szInstanceName && !strcmp(pe2->szInstanceName, "#1") && pe2->dwInstanceIndex == 0);
        }

        /* PdhCollectQueryDataEx: C1 + M1 + L5 (invalid/read-only handle, periodic interval_sec > 0, closed-handle safety) */
        CHECK(PdhCollectQueryDataEx(q, 1, (HANDLE)(ULONG_PTR)0x1234) == PDH_INVALID_HANDLE);
        {
            HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL); /* auto-reset */
            CHECK(ev != NULL);
            if (ev) {
                /* Read-only duplicated event handle without EVENT_MODIFY_STATE -> PDH_ACCESS_DENIED */
                HANDLE ev_ro = NULL;
                if (DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &ev_ro, SYNCHRONIZE, FALSE, 0) && ev_ro) {
                    CHECK(PdhCollectQueryDataEx(q, 1, ev_ro) == PDH_ACCESS_DENIED);
                    CloseHandle(ev_ro);
                }

                /* Immediate collection + periodic 1s timer wakeup on background thread */
                CHECK(PdhCollectQueryDataEx(q, 1, ev) == ERROR_SUCCESS);
                CHECK(WaitForSingleObject(ev, 500) == WAIT_OBJECT_0);  /* immediate signal */
                CHECK(WaitForSingleObject(ev, 2500) == WAIT_OBJECT_0); /* periodic bg wakeup */

                /* Close event handle while bg thread is still ticking (C1: refcounted tt_object * must not crash) */
                HANDLE ev2 = CreateEventA(NULL, FALSE, FALSE, NULL);
                CHECK(ev2 != NULL);
                if (ev2) {
                    CHECK(PdhCollectQueryDataEx(q, 1, ev2) == ERROR_SUCCESS);
                    CHECK(WaitForSingleObject(ev2, 500) == WAIT_OBJECT_0);
                    CloseHandle(ev2);
                    Sleep(1150); /* allow bg thread to tick and call tt_event_set on refcounted object */
                }
                CHECK(PdhCollectQueryDataEx(q, 0, NULL) == ERROR_SUCCESS);
                CloseHandle(ev);
            }
        }

        /* M2: dwFormat validation, signed-overflow-free raw diff, float-to-int clamping */
        {
            PDH_FMT_COUNTERVALUE badv = {};
            CHECK(PdhGetFormattedCounterValue(h_mem, 0, NULL, &badv) == PDH_INVALID_ARGUMENT);
            PDH_RAW_COUNTER big1 = {}, big2 = {};
            big1.FirstValue = 0x7FFFFFFFFFFFFFFFLL; big1.SecondValue = 2000;
            big2.FirstValue = -1000LL;              big2.SecondValue = 1000;
            PDH_FMT_COUNTERVALUE clampv = {};
            clampv.largeValue = -1LL;
            CHECK(PdhCalculateCounterFromRawValue(h_mem, PDH_FMT_LONG, &big1, NULL, &clampv) == ERROR_SUCCESS);
            CHECK(clampv.longValue == 0x7FFFFFFF && clampv.largeValue == 0x7FFFFFFFLL);
            CHECK(PdhCalculateCounterFromRawValue(h_cpu, PDH_FMT_DOUBLE, &big1, &big2, &clampv) == ERROR_SUCCESS &&
                  clampv.doubleValue == 100.0);
            PDH_STATISTICS badst = {};
            CHECK(PdhComputeCounterStatistics(h_mem, 0, 0, 1, &big1, &badst) == PDH_INVALID_ARGUMENT);
        }

        /* M3 + L1: #index preserved during collection & empty-after-comma CPU instance rejected */
        {
            PDH_HQUERY q2 = NULL;
            PDH_HCOUNTER h_idx = NULL, h_comma = NULL;
            CHECK(PdhOpenQueryA(NULL, 0, &q2) == ERROR_SUCCESS && q2);
            CHECK(PdhAddEnglishCounterA(q2, "\\Process(dbghelp#99)\\ID Process", 0, &h_idx) == ERROR_SUCCESS);
            CHECK(PdhAddEnglishCounterA(q2, "\\Processor Information(0,)\\% Processor Time", 0, &h_comma) == ERROR_SUCCESS);
            CHECK(PdhCollectQueryData(q2) == ERROR_SUCCESS);
            PDH_RAW_COUNTER rv = {};
            CHECK(PdhGetRawCounterValue(h_idx, NULL, &rv) == ERROR_SUCCESS && rv.CStatus == PDH_CSTATUS_NO_INSTANCE);
            CHECK(PdhGetRawCounterValue(h_comma, NULL, &rv) == ERROR_SUCCESS && rv.CStatus == PDH_CSTATUS_NO_INSTANCE);
            CHECK(PdhCloseQuery(q2) == ERROR_SUCCESS);
        }

        /* Defaults & log file types */
        char defo[64] = {}, defc[64] = {};
        DWORD dl = sizeof(defo);
        CHECK(PdhGetDefaultPerfObjectA(NULL, NULL, defo, &dl) == ERROR_SUCCESS && !strcmp(defo, "Processor"));
        dl = sizeof(defc);
        CHECK(PdhGetDefaultPerfCounterA(NULL, NULL, "Memory", defc, &dl) == ERROR_SUCCESS && !strcmp(defc, "Available Bytes"));
        WCHAR wdefo[64] = {}, wdefc[64] = {};
        dl = 64;
        CHECK(PdhGetDefaultPerfObjectW(NULL, NULL, wdefo, &dl) == ERROR_SUCCESS && !wcscmp(wdefo, L"Processor"));
        dl = 64;
        CHECK(PdhGetDefaultPerfCounterW(NULL, NULL, L"Processor", wdefc, &dl) == ERROR_SUCCESS && !wcscmp(wdefc, L"% Processor Time"));

        DWORD lt = 99;
        CHECK(pLogTypeA && pLogTypeA("trace.csv", &lt) == ERROR_SUCCESS && lt == PDH_LOG_TYPE_CSV);
        CHECK(pLogTypeW && pLogTypeW(L"perf.blg", &lt) == ERROR_SUCCESS && lt == PDH_LOG_TYPE_BINARY);
        CHECK(pLogTypeA && pLogTypeA("weird.xyz", &lt) == PDH_UNKNOWN_LOG_FORMAT);

        /* PAGE_NOACCESS guest probe hardening */
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        if (noacc) {
            CHECK(PdhGetDllVersion((LPDWORD)noacc) == PDH_INVALID_ARGUMENT);
            CHECK(PdhCollectQueryDataWithTime(q, (LONGLONG *)noacc) == PDH_INVALID_ARGUMENT);
            CHECK(PdhValidatePathA((LPCSTR)noacc) == PDH_INVALID_ARGUMENT);
            CHECK(PdhGetRawCounterValue(h_cpu, NULL, (PPDH_RAW_COUNTER)noacc) == PDH_INVALID_ARGUMENT);
            VirtualFree(noacc, 0, MEM_RELEASE);
        }

        CHECK(PdhCloseQuery(q) == ERROR_SUCCESS);
    }

    FreeLibrary(pdh);
}

/* a module image in memory only (no file, no sections): headers at 0x80, 64 KiB */
static BYTE *fake_image(void)
{
    BYTE *m = (BYTE *)VirtualAlloc(NULL, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!m) return NULL;
    m[0] = 'M'; m[1] = 'Z'; *(LONG *)(m + 0x3C) = 0x80;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(m + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
#endif
    nt->FileHeader.SizeOfOptionalHeader = sizeof nt->OptionalHeader;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR_MAGIC;
    nt->OptionalHeader.SizeOfImage = 0x10000;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    return m;
}
/* a module whose RSDS record names a PDB with this GUID and age */
static BYTE *fake_image_rsds(const GUID *guid, DWORD age)
{
    BYTE *m = fake_image();
    if (!m) return NULL;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(m + 0x80);
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress = 0x2000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size = sizeof(IMAGE_DEBUG_DIRECTORY);
    IMAGE_DEBUG_DIRECTORY *dd = (IMAGE_DEBUG_DIRECTORY *)(m + 0x2000);
    static const char name[] = "tt_lines_413.pdb";
    dd->Type = IMAGE_DEBUG_TYPE_CODEVIEW;
    dd->AddressOfRawData = 0x2100;
    dd->SizeOfData = 24 + sizeof name;
    memcpy(m + 0x2100, "RSDS", 4);
    memcpy(m + 0x2104, guid, 16);
    memcpy(m + 0x2114, &age, 4);
    memcpy(m + 0x2118, name, sizeof name);
    return m;
}
/* an image file (not loaded) whose RSDS record names tt_lines_413.pdb with this GUID and age */
static BOOL write_rsds_exe(const char *path, const GUID *guid, DWORD age)
{
    static BYTE f[0x400];
    static const char name[] = "tt_lines_413.pdb";
    memset(f, 0, sizeof f);
    f[0] = 'M'; f[1] = 'Z'; *(LONG *)(f + 0x3C) = 0x80;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(f + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
#endif
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof nt->OptionalHeader;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR_MAGIC;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.SizeOfImage = 0x10000;
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress = 0x2000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size = sizeof(IMAGE_DEBUG_DIRECTORY);
    IMAGE_SECTION_HEADER *sh = IMAGE_FIRST_SECTION(nt);
    memcpy(sh->Name, ".rdata", 6);
    sh->Misc.VirtualSize = 0x200; sh->VirtualAddress = 0x2000;
    sh->SizeOfRawData = 0x200; sh->PointerToRawData = 0x200;
    sh->Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
    IMAGE_DEBUG_DIRECTORY *dd = (IMAGE_DEBUG_DIRECTORY *)(f + 0x200);
    dd->Type = IMAGE_DEBUG_TYPE_CODEVIEW;
    dd->SizeOfData = 24 + sizeof name;
    dd->AddressOfRawData = 0x2100;
    dd->PointerToRawData = 0x300;
    memcpy(f + 0x300, "RSDS", 4);
    memcpy(f + 0x304, guid, 16);
    memcpy(f + 0x314, &age, 4);
    memcpy(f + 0x318, name, sizeof name);
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, f, sizeof f, &wr, NULL) && wr == sizeof f;
    CloseHandle(h);
    return ok;
}
/* SymFromAddr on modules whose export table points outside the image or at an unterminated name (packed or
 * protected modules; the loader does not check it): FALSE (bug: the walk read off the image under the symbol lock) */
static void test_bad_eat(void)
{
    for (int k = 0; k < 5; k++) {
        BYTE *m = fake_image();
        CHECK(m != NULL);
        if (!m) return;
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(m + 0x80);
        nt->OptionalHeader.DataDirectory[0].VirtualAddress = 0x1000;
        nt->OptionalHeader.DataDirectory[0].Size = 0x40;
        IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(m + 0x1000);
        ed->NumberOfFunctions = 1; ed->NumberOfNames = 1;
        ed->AddressOfFunctions = 0x1100; ed->AddressOfNames = 0x1104; ed->AddressOfNameOrdinals = 0x1108;
        *(DWORD *)(m + 0x1100) = 0x3000;
        *(DWORD *)(m + 0x1104) = 0x1110;
        strcpy((char *)m + 0x1110, "tt_eat_fn");
        if (k == 0) ed->NumberOfNames = 0x10000000;                     /* name and ordinal arrays far past the image */
        if (k == 1) ed->AddressOfFunctions = 0xFFFFFFF0u;               /* wraps */
        if (k == 2) *(DWORD *)(m + 0x1104) = 0xFFFFFF00u;               /* a name outside the image */
        if (k == 3) memset(m + 0x1110, 'A', 0x10000 - 0x1110);          /* a name unterminated to the image end */
        if (k == 4) {   /* the directory's last 4 bytes before a no-access page (bug: its header was read unchecked) */
            nt->OptionalHeader.DataDirectory[0].VirtualAddress = 0xEFFC;
            nt->OptionalHeader.DataDirectory[0].Size = 4;
            DWORD old;
            CHECK(VirtualProtect(m + 0xF000, 0x1000, PAGE_NOACCESS, &old));
        }
        DWORD64 base = (DWORD64)(ULONG_PTR)m, disp = 0;
        CHECK(SymLoadModuleEx(proc, NULL, NULL, "tt_bad_eat", base, 0x10000, NULL, SLMFLAG_VIRTUAL) == base);
        char sbuf[sizeof(SYMBOL_INFO) + 64]; SYMBOL_INFO *ps = (SYMBOL_INFO *)sbuf;
        memset(sbuf, 0, sizeof sbuf); ps->SizeOfStruct = sizeof *ps; ps->MaxNameLen = 64;
        CHECK(!SymFromAddr(proc, base + 0x3004, &disp, ps));
        CHECK(SymUnloadModule64(proc, base));
        VirtualFree(m, 0, MEM_RELEASE);
    }
}
/* Synthetic MSF 7.00 PDB with Stream 1 (GUID + age + /names), Stream 3 (DBI), Stream 4 (/names), Stream 5 (Module C13
 * lines); mods module records in the DBI all name stream 5 (more than one: a crafted PDB) */
static BOOL write_test_pdb_lines_413(const char *path, const GUID *guid, DWORD age, int mods)
{
    BYTE *img = (BYTE *)calloc(10, 4096);
    if (!img) return FALSE;

    /* Stream 1 (block 4): PDB Info with named stream "/names" -> stream 4 */
    BYTE *s1 = img + 4 * 4096;
    size_t o1 = 0;
    o1 = pdb_append_u32(s1, o1, 20000404);
    o1 = pdb_append_u32(s1, o1, 0x55667788u); /* signature */
    o1 = pdb_append_u32(s1, o1, age);
    memcpy(s1 + o1, guid, 16); o1 += 16;
    o1 = pdb_append_u32(s1, o1, 7); /* names buffer size: "/names\0" */
    o1 = pdb_append_str(s1, o1, "/names");
    o1 = pdb_append_u32(s1, o1, 1); /* hash size */
    o1 = pdb_append_u32(s1, o1, 2); /* hash cap */
    o1 = pdb_append_u32(s1, o1, 1); /* present words */
    o1 = pdb_append_u32(s1, o1, 1); /* present bit 0 */
    o1 = pdb_append_u32(s1, o1, 0); /* deleted words */
    o1 = pdb_append_u32(s1, o1, 0); /* key offset 0 ("/names") */
    o1 = pdb_append_u32(s1, o1, 4); /* stream 4 */

    /* Stream 4 (block 6): /names string table */
    BYTE *s4 = img + 6 * 4096;
    size_t o4 = 0;
    o4 = pdb_append_u32(s4, o4, 0xEFFEEFFEu);
    o4 = pdb_append_u32(s4, o4, 1);
    size_t nsz_off = o4; o4 += 4;
    size_t nstart = o4;
    s4[o4++] = 0; /* offset 0 = empty string */
    DWORD off_main = (DWORD)(o4 - nstart);
    o4 = pdb_append_str(s4, o4, "C:\\src\\main_413.c");
    DWORD off_util = (DWORD)(o4 - nstart);
    o4 = pdb_append_str(s4, o4, "C:\\src\\util_413.c");
    pdb_append_u32(s4, nsz_off, (DWORD)(o4 - nstart));

    /* Stream 5 (block 7): Module stream with C13 DEBUG_S_FILECHKSMS (0xF4) + DEBUG_S_LINES (0xF2) */
    BYTE *s5 = img + 7 * 4096;
    size_t o5 = 0;
    /* Subsection 1: DEBUG_S_FILECHKSMS (0xF4) */
    o5 = pdb_append_u32(s5, o5, 0xF4u);
    size_t fchk_len_off = o5; o5 += 4;
    size_t fchk_start = o5;
    DWORD fid_main = 0;
    o5 = pdb_append_u32(s5, o5, off_main);
    s5[o5++] = 0; s5[o5++] = 0; s5[o5++] = 0; s5[o5++] = 0; /* hash_len=0, type=0, 2 pad -> 8 bytes */
    DWORD fid_util = (DWORD)(o5 - fchk_start);
    o5 = pdb_append_u32(s5, o5, off_util);
    s5[o5++] = 0; s5[o5++] = 0; s5[o5++] = 0; s5[o5++] = 0;
    pdb_append_u32(s5, fchk_len_off, (DWORD)(o5 - fchk_start));

    /* Subsection 2: DEBUG_S_LINES (0xF2): seg=1 (rva 0x1000), off_con=0x100 */
    o5 = pdb_append_u32(s5, o5, 0xF2u);
    size_t lines_len_off = o5; o5 += 4;
    size_t lines_start = o5;
    o5 = pdb_append_u32(s5, o5, 0x100); /* off_con */
    o5 = pdb_append_u16(s5, o5, 1);     /* seg_con */
    o5 = pdb_append_u16(s5, o5, 0);     /* flags */
    o5 = pdb_append_u32(s5, o5, 0x80);  /* len_con */
    /* File block 1: main_413.c lines 10 (@ +0x00) and 20 (@ +0x10) */
    o5 = pdb_append_u32(s5, o5, fid_main);
    o5 = pdb_append_u32(s5, o5, 2);
    o5 = pdb_append_u32(s5, o5, 12 + 2 * 8);
    o5 = pdb_append_u32(s5, o5, 0x00); o5 = pdb_append_u32(s5, o5, 10u | 0x80000000u);
    o5 = pdb_append_u32(s5, o5, 0x10); o5 = pdb_append_u32(s5, o5, 20u | 0x80000000u);
    /* File block 2: util_413.c line 42 (@ +0x30) */
    o5 = pdb_append_u32(s5, o5, fid_util);
    o5 = pdb_append_u32(s5, o5, 1);
    o5 = pdb_append_u32(s5, o5, 12 + 1 * 8);
    o5 = pdb_append_u32(s5, o5, 0x30); o5 = pdb_append_u32(s5, o5, 42u | 0x80000000u);
    pdb_append_u32(s5, lines_len_off, (DWORD)(o5 - lines_start));

    /* Stream 3 (block 5): DBI stream with 1 module entry pointing to Stream 5 */
    BYTE *s3 = img + 5 * 4096;
    size_t mod_start = 64;
    size_t mp = mod_start;
    for (int i = 0; i < mods && mp + 64 + 32 <= 4096; i++) {
        pdb_append_u16(s3, mp + 34, 5); /* ModuleSymStream = 5 */
        pdb_append_u32(s3, mp + 36, 0); /* SymByteSize */
        pdb_append_u32(s3, mp + 40, 0); /* C11ByteSize */
        pdb_append_u32(s3, mp + 44, (DWORD)o5); /* C13ByteSize */
        mp += 64;
        mp = pdb_append_str(s3, mp, "main_413.obj");
        mp = pdb_append_str(s3, mp, "main_413.obj");
        while (mp & 3) s3[mp++] = 0;
    }
    DWORD mod_info_sz = (DWORD)(mp - mod_start);

    pdb_append_u32(s3, 0, 0xFFFFFFFFu); /* VersionSignature */
    pdb_append_u32(s3, 4, 19990903u);   /* VersionHeader */
    pdb_append_u32(s3, 8, age);
    pdb_append_u32(s3, 24, mod_info_sz);

    /* Block 3: Stream directory (6 streams: 0..5) */
    BYTE *dir = img + 3 * 4096;
    size_t od = 0;
    od = pdb_append_u32(dir, od, 6);
    od = pdb_append_u32(dir, od, 0);         /* stream 0 */
    od = pdb_append_u32(dir, od, (DWORD)o1); /* stream 1: PDB info */
    od = pdb_append_u32(dir, od, 0);         /* stream 2: TPI (empty) */
    od = pdb_append_u32(dir, od, (DWORD)mp); /* stream 3: DBI */
    od = pdb_append_u32(dir, od, (DWORD)o4); /* stream 4: /names */
    od = pdb_append_u32(dir, od, (DWORD)o5); /* stream 5: module C13 lines */
    od = pdb_append_u32(dir, od, 4); /* stream 1 block */
    od = pdb_append_u32(dir, od, 5); /* stream 3 block */
    od = pdb_append_u32(dir, od, 6); /* stream 4 block */
    od = pdb_append_u32(dir, od, 7); /* stream 5 block */

    /* Block 2: Directory block map */
    pdb_append_u32(img + 2 * 4096, 0, 3);

    /* Block 0: Superblock */
    static const char magic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0";
    memcpy(img, magic, 32);
    size_t os = 32;
    os = pdb_append_u32(img, os, 4096);
    os = pdb_append_u32(img, os, 1);
    os = pdb_append_u32(img, os, 8);
    os = pdb_append_u32(img, os, (DWORD)od);
    os = pdb_append_u32(img, os, 0);
    os = pdb_append_u32(img, os, 2);

    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) { free(img); return FALSE; }
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, img, 8 * 4096, &wr, NULL) && wr == 8 * 4096;
    CloseHandle(hf);
    free(img);
    return ok;
}

static int g_413_modex_cnt, g_413_modex_saw_exe;
static BOOL CALLBACK cb_modex_a(PCSTR name, DWORD64 base, ULONG size, PVOID ctx)
{
    (void)name; (void)size;
    g_413_modex_cnt++;
    if (base == (DWORD64)(ULONG_PTR)GetModuleHandleA(NULL)) g_413_modex_saw_exe = 1;
    return ctx ? FALSE : TRUE;
}
static BOOL CALLBACK cb_modex_w(PCWSTR name, DWORD64 base, ULONG size, PVOID ctx)
{
    (void)name; (void)size;
    g_413_modex_cnt++;
    if (base == (DWORD64)(ULONG_PTR)GetModuleHandleA(NULL)) g_413_modex_saw_exe = 1;
    return ctx ? FALSE : TRUE;
}

static BOOL CALLBACK cb_dirtree_all_a(PCSTR path, PVOID ctx)
{
    (void)path;
    (*(int *)ctx)++;
    return FALSE; /* FALSE = keep searching */
}
static BOOL CALLBACK cb_dirtree_stop_a(PCSTR path, PVOID ctx)
{
    (void)path;
    (*(int *)ctx)++;
    return TRUE; /* TRUE = found & stop */
}
static BOOL CALLBACK cb_dirtree_stop_w(PCWSTR path, PVOID ctx)
{
    (void)path;
    (*(int *)ctx)++;
    return TRUE;
}

static BOOL CALLBACK cb_fex_w_accept(HANDLE h, PCWSTR path, PVOID ctx)
{
    (void)h; (void)path;
    (*(int *)ctx)++;
    return TRUE;
}
static BOOL CALLBACK cb_fex_w_reject(HANDLE h, PCWSTR path, PVOID ctx)
{
    (void)h; (void)path;
    (*(int *)ctx)++;
    return FALSE;
}

static BOOL CALLBACK cb_sffip_reject_then_accept_a(PCSTR path, PVOID ctx)
{
    (void)path;
    int *cnt = (int *)ctx;
    (*cnt)++;
    /* PFINDFILEINPATHCALLBACK: TRUE = continue searching, FALSE = accept & stop */
    return (*cnt == 1) ? TRUE : FALSE;
}
static BOOL CALLBACK cb_sffip_accept_w(PCWSTR path, PVOID ctx)
{
    (void)path;
    (*(int *)ctx)++;
    return FALSE; /* FALSE = accept & stop */
}

struct enum_lines_ctx_413 { int count; int stop_at; DWORD lines[8]; DWORD64 addrs[8]; };
static BOOL CALLBACK cb_enum_lines_a(PSRCCODEINFO sci, PVOID ctx)
{
    struct enum_lines_ctx_413 *c = (struct enum_lines_ctx_413 *)ctx;
    if (c->count < 8) {
        c->lines[c->count] = sci->LineNumber;
        c->addrs[c->count] = sci->Address;
    }
    c->count++;
    if (c->stop_at && c->count >= c->stop_at) return FALSE;
    return TRUE;
}
static BOOL CALLBACK cb_enum_lines_w(PSRCCODEINFOW sci, PVOID ctx)
{
    struct enum_lines_ctx_413 *c = (struct enum_lines_ctx_413 *)ctx;
    if (c->count < 8) {
        c->lines[c->count] = sci->LineNumber;
        c->addrs[c->count] = sci->Address;
    }
    c->count++;
    if (c->stop_at && c->count >= c->stop_at) return FALSE;
    return TRUE;
}

static void test_dbghelp_413(void)
{
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    CHECK(dh != NULL);
    if (!dh) return;

    typedef BOOL (WINAPI *pfn_EnumModEx)(HANDLE, PENUMLOADED_MODULES_CALLBACK64, PVOID);
    typedef BOOL (WINAPI *pfn_EnumModExW)(HANDLE, PENUMLOADED_MODULES_CALLBACKW64, PVOID);
    typedef BOOL (WINAPI *pfn_EnumDirTree)(HANDLE, PCSTR, PCSTR, PSTR, PENUMDIRTREE_CALLBACK, PVOID);
    typedef BOOL (WINAPI *pfn_EnumDirTreeW)(HANDLE, PCWSTR, PCWSTR, PWSTR, BOOL (CALLBACK *)(PCWSTR, PVOID), PVOID);
    typedef BOOL (WINAPI *pfn_SearchTree)(PCSTR, PCSTR, PSTR);
    typedef BOOL (WINAPI *pfn_SearchTreeW)(PCWSTR, PCWSTR, PWSTR);
    typedef HANDLE (WINAPI *pfn_FindExe)(PCSTR, PCSTR, PSTR);
    typedef HANDLE (WINAPI *pfn_FindExeEx)(PCSTR, PCSTR, PSTR, PFIND_EXE_FILE_CALLBACK, PVOID);
    typedef HANDLE (WINAPI *pfn_FindExeExW)(PCWSTR, PCWSTR, PWSTR, PFIND_EXE_FILE_CALLBACKW, PVOID);
    typedef HANDLE (WINAPI *pfn_FindDbgExW)(PCWSTR, PCWSTR, PWSTR, PFIND_DEBUG_FILE_CALLBACKW, PVOID);
    typedef BOOL (WINAPI *pfn_SymFind)(HANDLE, PCSTR, PCSTR, PVOID, DWORD, DWORD, DWORD, PSTR, PFINDFILEINPATHCALLBACK, PVOID);
    typedef BOOL (WINAPI *pfn_SymFindW)(HANDLE, PCWSTR, PCWSTR, PVOID, DWORD, DWORD, DWORD, PWSTR, PFINDFILEINPATHCALLBACKW, PVOID);
    typedef BOOL (WINAPI *pfn_SymGetSymFile)(HANDLE, PCSTR, PCSTR, DWORD, PSTR, size_t, PSTR, size_t);
    typedef BOOL (WINAPI *pfn_SymGetSymFileW)(HANDLE, PCWSTR, PCWSTR, DWORD, PWSTR, size_t, PWSTR, size_t);
    typedef BOOL (WINAPI *pfn_SymEnumLines)(HANDLE, ULONG64, PCSTR, PCSTR, PSYM_ENUMLINES_CALLBACK, PVOID);
    typedef BOOL (WINAPI *pfn_SymEnumLinesW)(HANDLE, ULONG64, PCWSTR, PCWSTR, PSYM_ENUMLINES_CALLBACKW, PVOID);

    pfn_EnumModEx pEnumModEx = (pfn_EnumModEx)GetProcAddress(dh, "EnumerateLoadedModulesEx");
    pfn_EnumModExW pEnumModExW = (pfn_EnumModExW)GetProcAddress(dh, "EnumerateLoadedModulesExW");
    pfn_EnumDirTree pEnumTree = (pfn_EnumDirTree)GetProcAddress(dh, "EnumDirTree");
    pfn_EnumDirTreeW pEnumTreeW = (pfn_EnumDirTreeW)GetProcAddress(dh, "EnumDirTreeW");
    pfn_SearchTree pSearchTree = (pfn_SearchTree)GetProcAddress(dh, "SearchTreeForFile");
    pfn_SearchTreeW pSearchTreeW = (pfn_SearchTreeW)GetProcAddress(dh, "SearchTreeForFileW");
    pfn_FindExe pFindExe = (pfn_FindExe)GetProcAddress(dh, "FindExecutableImage");
    pfn_FindExeEx pFindExeEx = (pfn_FindExeEx)GetProcAddress(dh, "FindExecutableImageEx");
    pfn_FindExeExW pFindExeExW = (pfn_FindExeExW)GetProcAddress(dh, "FindExecutableImageExW");
    pfn_FindDbgExW pFindDbgExW = (pfn_FindDbgExW)GetProcAddress(dh, "FindDebugInfoFileExW");
    pfn_SymFind pSymFind = (pfn_SymFind)GetProcAddress(dh, "SymFindFileInPath");
    pfn_SymFindW pSymFindW = (pfn_SymFindW)GetProcAddress(dh, "SymFindFileInPathW");
    pfn_SymGetSymFile pSymGetSym = (pfn_SymGetSymFile)GetProcAddress(dh, "SymGetSymbolFile");
    pfn_SymGetSymFileW pSymGetSymW = (pfn_SymGetSymFileW)GetProcAddress(dh, "SymGetSymbolFileW");
    pfn_SymEnumLines pSymEnumLines = (pfn_SymEnumLines)GetProcAddress(dh, "SymEnumLines");
    pfn_SymEnumLinesW pSymEnumLinesW = (pfn_SymEnumLinesW)GetProcAddress(dh, "SymEnumLinesW");

    CHECK(pEnumModEx && pEnumModExW && pEnumTree && pEnumTreeW && pSearchTree && pSearchTreeW);
    CHECK(pFindExe && pFindExeEx && pFindExeExW && pFindDbgExW);
    CHECK(pSymFind && pSymFindW && pSymGetSym && pSymGetSymW && pSymEnumLines && pSymEnumLinesW);
    if (!pEnumModEx || !pEnumModExW || !pEnumTree || !pEnumTreeW || !pSearchTree || !pSearchTreeW ||
        !pFindExe || !pFindExeEx || !pFindExeExW || !pFindDbgExW || !pSymFind || !pSymFindW ||
        !pSymGetSym || !pSymGetSymW || !pSymEnumLines || !pSymEnumLinesW)
        return;

    /* 1. EnumerateLoadedModulesEx / ExW (and cancellation) */
    g_413_modex_cnt = g_413_modex_saw_exe = 0;
    CHECK(pEnumModEx(proc, cb_modex_a, NULL) && g_413_modex_cnt >= 2 && g_413_modex_saw_exe);
    g_413_modex_cnt = 0;
    CHECK(pEnumModEx(proc, cb_modex_a, (void *)1) && g_413_modex_cnt == 1);
    g_413_modex_cnt = g_413_modex_saw_exe = 0;
    CHECK(pEnumModExW(proc, cb_modex_w, NULL) && g_413_modex_cnt >= 2 && g_413_modex_saw_exe);
    CHECK(!pEnumModExW(proc, NULL, NULL));

    /* 2. Temp directory tree for EnumDirTree / SearchTreeForFile / FindExecutableImage / FindDebugInfoFileExW / SymFindFileInPath */
    char tmp[MAX_PATH] = {}, root[MAX_PATH] = {}, d1[MAX_PATH] = {}, d2[MAX_PATH] = {}, f1[MAX_PATH] = {}, f2[MAX_PATH] = {};
    GetTempPathA(sizeof(tmp), tmp);
    snprintf(root, sizeof(root), "%stt_dbg413_%lu", tmp, (unsigned long)GetCurrentProcessId());
    snprintf(d1, sizeof(d1), "%s\\dir1", root);
    snprintf(d2, sizeof(d2), "%s\\dir2", root);
    snprintf(f1, sizeof(f1), "%s\\target_413.bin", d1);
    snprintf(f2, sizeof(f2), "%s\\target_413.bin", d2);
    CreateDirectoryA(root, NULL);
    CreateDirectoryA(d1, NULL);
    CreateDirectoryA(d2, NULL);
    {
        HANDLE h = CreateFileA(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        h = CreateFileA(f2, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }

    char outa[MAX_PATH] = {};
    WCHAR outw[MAX_PATH] = {}, wroot[MAX_PATH] = {}, wd1[MAX_PATH] = {}, wd2[MAX_PATH] = {};
    MultiByteToWideChar(CP_ACP, 0, root, -1, wroot, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, d1, -1, wd1, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, d2, -1, wd2, MAX_PATH);

    CHECK(pSearchTree(root, "target_413.bin", outa) && strstr(outa, "target_413.bin") != NULL);
    CHECK(pSearchTreeW(wroot, L"target_413.bin", outw) && wcsstr(outw, L"target_413.bin") != NULL);
    CHECK(!pSearchTree(root, "no_such_413.bin", outa));

    int hits = 0;
    CHECK(!pEnumTree(proc, root, "target_413.bin", outa, cb_dirtree_all_a, &hits) && hits == 2);
    hits = 0; outa[0] = 0;
    CHECK(pEnumTree(proc, root, "target_413.bin", outa, cb_dirtree_stop_a, &hits) && hits == 1 && strstr(outa, "target_413.bin") != NULL);
    hits = 0; outw[0] = 0;
    CHECK(pEnumTreeW(proc, wroot, L"target_413.bin", outw, cb_dirtree_stop_w, &hits) && hits == 1 && wcsstr(outw, L"target_413.bin") != NULL);

    /* 3. FindExecutableImage{,Ex,ExW} & FindDebugInfoFileExW */
    char multi_sp[MAX_PATH * 2] = {};
    snprintf(multi_sp, sizeof(multi_sp), "%s;%s", d1, d2);
    WCHAR wmulti_sp[MAX_PATH * 2] = {};
    MultiByteToWideChar(CP_ACP, 0, multi_sp, -1, wmulti_sp, MAX_PATH * 2);

    outa[0] = 0;
    HANDLE hf = pFindExe("target_413.bin", multi_sp, outa);
    CHECK(hf != NULL && strstr(outa, "dir1") != NULL);
    if (hf) CloseHandle(hf);

    hits = 0; outa[0] = 0;
    hf = pFindExeEx("target_413.bin", multi_sp, outa, dbg_file_accept, &hits);
    CHECK(hf != NULL && hits == 1);
    if (hf) CloseHandle(hf);

    hits = 0; outw[0] = 0;
    hf = pFindExeExW(L"target_413.bin", wmulti_sp, outw, cb_fex_w_accept, &hits);
    CHECK(hf != NULL && hits == 1 && wcsstr(outw, L"target_413.bin") != NULL);
    if (hf) CloseHandle(hf);

    hits = 0;
    hf = pFindDbgExW(L"target_413.bin", wmulti_sp, outw, cb_fex_w_reject, &hits);
    CHECK(hf == NULL && hits == 2); /* rejected both dir1 and dir2 */

    /* 4. Synthetic PDB with GUID + age + real C13 line table */
    GUID pdb_guid = { 0x11223344u, 0x5566u, 0x7788u, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };
    GUID wrong_guid = { 0xDEADBEEFu, 0x1111u, 0x2222u, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    char pdb1[MAX_PATH] = {}, pdb2[MAX_PATH] = {};
    snprintf(pdb1, sizeof(pdb1), "%s\\tt_lines_413.pdb", d1);
    snprintf(pdb2, sizeof(pdb2), "%s\\tt_lines_413.pdb", d2);
    CHECK(write_test_pdb_lines_413(pdb1, &pdb_guid, 3, 1));
    CHECK(write_test_pdb_lines_413(pdb2, &pdb_guid, 3, 1));

    /* SymFindFileInPath{,W}: GUID + age matching + callback convention */
    outa[0] = 0;
    CHECK(pSymFind(proc, multi_sp, "tt_lines_413.pdb", &pdb_guid, 3, 0, SSRVOPT_GUIDPTR, outa, NULL, NULL));
    CHECK(strstr(outa, "dir1") != NULL && strstr(outa, "tt_lines_413.pdb") != NULL);
    CHECK(!pSymFind(proc, multi_sp, "tt_lines_413.pdb", &wrong_guid, 3, 0, SSRVOPT_GUIDPTR, outa, NULL, NULL));
    CHECK(!pSymFind(proc, multi_sp, "tt_lines_413.pdb", &pdb_guid, 99, 0, SSRVOPT_GUIDPTR, outa, NULL, NULL));

    hits = 0; outa[0] = 0;
    CHECK(pSymFind(proc, multi_sp, "tt_lines_413.pdb", &pdb_guid, 3, 0, SSRVOPT_GUIDPTR, outa, cb_sffip_reject_then_accept_a, &hits));
    CHECK(hits == 2 && strstr(outa, "dir2") != NULL);

    hits = 0; outw[0] = 0;
    CHECK(pSymFindW(proc, wmulti_sp, L"tt_lines_413.pdb", &pdb_guid, 3, 0, SSRVOPT_GUIDPTR, outw, cb_sffip_accept_w, &hits));
    CHECK(hits == 1 && wcsstr(outw, L"tt_lines_413.pdb") != NULL);

    /* H3: FindExecutableImageEx / FindDebugInfoFileEx upfront out_path probe (must NOT clobber LastError or invoke cb) */
    {
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        if (noacc) {
            hits = 0;
            SetLastError(0);
            CHECK(pFindExeEx("target_413.bin", multi_sp, (PSTR)noacc, dbg_file_accept, &hits) == NULL &&
                  GetLastError() == ERROR_INVALID_PARAMETER && hits == 0);
            hits = 0;
            SetLastError(0);
            CHECK(pFindDbgExW(L"target_413.bin", wmulti_sp, (PWSTR)noacc, cb_fex_w_accept, &hits) == NULL &&
                  GetLastError() == ERROR_INVALID_PARAMETER && hits == 0);
            VirtualFree(noacc, 0, MEM_RELEASE);
        }
    }

    /* SymGetSymbolFile{,W} + L4 dbg_file buffer-too-small check */
    char symout[MAX_PATH] = {}, dbgout[MAX_PATH] = {};
    CHECK(pSymGetSym(proc, multi_sp, "tt_lines_413.exe", 2 /* sfPdb */, symout, sizeof(symout), dbgout, sizeof(dbgout)));
    CHECK(strstr(symout, "tt_lines_413.pdb") != NULL);
    SetLastError(0);
    CHECK(!pSymGetSym(proc, multi_sp, "tt_lines_413.exe", 2, symout, 4, NULL, 0) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    WCHAR wsymout[MAX_PATH] = {};
    CHECK(pSymGetSymW(proc, wmulti_sp, L"tt_lines_413.exe", 2, wsymout, MAX_PATH, NULL, 0) && wcsstr(wsymout, L"tt_lines_413.pdb") != NULL);
    {
        char dbg_f[MAX_PATH] = {};
        snprintf(dbg_f, sizeof(dbg_f), "%s\\tt_lines_413.dbg", d1);
        HANDLE hd = CreateFileA(dbg_f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);
        SetLastError(0);
        CHECK(!pSymGetSym(proc, multi_sp, "tt_lines_413.exe", 1 /* sfDbg */, symout, sizeof(symout), dbgout, 4) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        DeleteFileA(dbg_f);
    }

    /* 5. Real PDB C13 lines: SymGetLineFromAddr{64,W64}, SymGetLineNext/Prev{64,W64}, SymGetLineFromName{64,W64}, SymEnumLines{,W} */
    /* H2: on x64, use >4 GiB base to verify un-suffixed SymGetLineFromAddr/FromName/Next/Prev preserve 64-bit addresses */
#ifdef _WIN64
    DWORD64 base = 0x154000000ULL;
#else
    DWORD64 base = 0x54000000ULL;
#endif
    CHECK(SymLoadModule64(proc, NULL, pdb1, "tt_lines_413", base, 0x10000) == base);

    IMAGEHLP_LINE64 l64 = { sizeof(l64) };
    DWORD disp = 99;
    /* seg=1 -> rva 0x1000, off_con=0x100 -> lines at base+0x1100 (line 10), base+0x1110 (line 20), base+0x1130 (line 42) */
    CHECK(SymGetLineFromAddr64(proc, base + 0x1104, &disp, &l64));
    CHECK(disp == 4 && l64.LineNumber == 10 && l64.Address == base + 0x1100 && l64.FileName && strstr(l64.FileName, "main_413.c"));
#ifdef _WIN64
    {
        typedef BOOL (WINAPI *pfn_LineAddr64)(HANDLE, DWORD64, PDWORD, PIMAGEHLP_LINE64);
        typedef BOOL (WINAPI *pfn_LineName64)(HANDLE, PCSTR, PCSTR, DWORD, PLONG, PIMAGEHLP_LINE64);
        typedef BOOL (WINAPI *pfn_LineStep64)(HANDLE, PIMAGEHLP_LINE64);
        pfn_LineAddr64 pLA = (pfn_LineAddr64)GetProcAddress(dh, "SymGetLineFromAddr");
        pfn_LineName64 pLN = (pfn_LineName64)GetProcAddress(dh, "SymGetLineFromName");
        pfn_LineStep64 pLNext = (pfn_LineStep64)GetProcAddress(dh, "SymGetLineNext");
        pfn_LineStep64 pLPrev = (pfn_LineStep64)GetProcAddress(dh, "SymGetLinePrev");
        IMAGEHLP_LINE64 lx = { sizeof(lx) };
        DWORD d64 = 99; LONG nd64 = 99;
        CHECK(pLA && pLA(proc, base + 0x1104, &d64, &lx) && d64 == 4 && lx.Address == base + 0x1100);
        CHECK(pLNext && pLNext(proc, &lx) && lx.Address == base + 0x1110 && lx.LineNumber == 20);
        CHECK(pLPrev && pLPrev(proc, &lx) && lx.Address == base + 0x1100 && lx.LineNumber == 10);
        lx.Address = 0xDEADBEEFDEADBEEFULL;
        CHECK(pLN && pLN(proc, "tt_lines_413", "util_413.c", 42, &nd64, &lx) && nd64 == 0 && lx.Address == base + 0x1130);
    }
#endif

    /* Step forward through all 3 lines and hit end */
    CHECK(SymGetLineNext64(proc, &l64) && l64.LineNumber == 20 && l64.Address == base + 0x1110);
    CHECK(SymGetLineNext64(proc, &l64) && l64.LineNumber == 42 && l64.Address == base + 0x1130 && strstr(l64.FileName, "util_413.c"));
    SetLastError(0);
    CHECK(!SymGetLineNext64(proc, &l64) && GetLastError() == ERROR_NOT_FOUND);
    /* Step backward to start and hit beginning */
    CHECK(SymGetLinePrev64(proc, &l64) && l64.LineNumber == 20 && l64.Address == base + 0x1110);
    CHECK(SymGetLinePrev64(proc, &l64) && l64.LineNumber == 10 && l64.Address == base + 0x1100);
    SetLastError(0);
    CHECK(!SymGetLinePrev64(proc, &l64) && GetLastError() == ERROR_NOT_FOUND);

    /* Wide variants */
    IMAGEHLP_LINEW64 lw64 = { sizeof(lw64) };
    disp = 99;
    CHECK(SymGetLineFromAddrW64(proc, base + 0x1110, &disp, &lw64));
    CHECK(disp == 0 && lw64.LineNumber == 20 && lw64.FileName && wcsstr(lw64.FileName, L"main_413.c"));
    CHECK(SymGetLineNextW64(proc, &lw64) && lw64.LineNumber == 42 && wcsstr(lw64.FileName, L"util_413.c"));
    CHECK(SymGetLinePrevW64(proc, &lw64) && lw64.LineNumber == 20);

    /* SymGetLineFromName64 / W64 */
    LONG ndisp = 99;
    memset(&l64, 0, sizeof(l64)); l64.SizeOfStruct = sizeof(l64);
    CHECK(SymGetLineFromName64(proc, "tt_lines_413", "util_413.c", 40, &ndisp, &l64));
    CHECK(l64.LineNumber == 42 && ndisp == 2 && l64.Address == base + 0x1130);

    /* SymEnumLines / SymEnumLinesW */
    struct enum_lines_ctx_413 lctx = {};
    CHECK(pSymEnumLines(proc, base, NULL, NULL, cb_enum_lines_a, &lctx));
    CHECK(lctx.count == 3 && lctx.lines[0] == 10 && lctx.lines[1] == 20 && lctx.lines[2] == 42);

    memset(&lctx, 0, sizeof(lctx));
    CHECK(pSymEnumLines(proc, base, NULL, "*util_413*", cb_enum_lines_a, &lctx));
    CHECK(lctx.count == 1 && lctx.lines[0] == 42);

    memset(&lctx, 0, sizeof(lctx));
    lctx.stop_at = 2;
    CHECK(pSymEnumLinesW(proc, base, NULL, NULL, cb_enum_lines_w, &lctx) && lctx.count == 2);

    /* Topic 441: SymEnumSourceFiles(W), SymEnumSourceLines(W), SymEnumTypes(W)/ByName(W),
     * SymAddSymbol(W), SymSearch(W), SymMatchString*, SymMatchFileName*, SymSrvGetFileIndex* */
    typedef BOOL (WINAPI *pfn_EnumSrcFilesA)(HANDLE, ULONG64, PCSTR, void *, PVOID);
    typedef BOOL (WINAPI *pfn_EnumSrcLinesA)(HANDLE, ULONG64, PCSTR, PCSTR, DWORD, DWORD, void *, PVOID);
    typedef BOOL (WINAPI *pfn_EnumTypesA)(HANDLE, ULONG64, void *, PVOID);
    typedef BOOL (WINAPI *pfn_EnumTypesByNameA)(HANDLE, ULONG64, PCSTR, void *, PVOID);
    typedef BOOL (WINAPI *pfn_AddSymA)(HANDLE, ULONG64, PCSTR, DWORD64, DWORD, DWORD);
    typedef BOOL (WINAPI *pfn_MatchStrA)(PCSTR, PCSTR, BOOL);
    typedef BOOL (WINAPI *pfn_MatchFileA)(PCSTR, PCSTR, PSTR *, PSTR *);
    pfn_EnumSrcFilesA pEnumSrc = (pfn_EnumSrcFilesA)GetProcAddress(dh, "SymEnumSourceFiles");
    pfn_EnumSrcLinesA pEnumSrcL = (pfn_EnumSrcLinesA)GetProcAddress(dh, "SymEnumSourceLines");
    pfn_EnumTypesA pEnumTypes = (pfn_EnumTypesA)GetProcAddress(dh, "SymEnumTypes");
    pfn_EnumTypesByNameA pEnumTypesBN = (pfn_EnumTypesByNameA)GetProcAddress(dh, "SymEnumTypesByName");
    pfn_AddSymA pAddSym = (pfn_AddSymA)GetProcAddress(dh, "SymAddSymbol");
    pfn_MatchStrA pMatchStr = (pfn_MatchStrA)GetProcAddress(dh, "SymMatchString");
    pfn_MatchFileA pMatchFile = (pfn_MatchFileA)GetProcAddress(dh, "SymMatchFileName");
    CHECK(pEnumSrc && pEnumSrcL && pEnumTypes && pEnumTypesBN && pAddSym && pMatchStr && pMatchFile);
    memset(&lctx, 0, sizeof(lctx));
    CHECK(pEnumSrcL(proc, base, NULL, "*util_413*", 42, 0, cb_enum_lines_a, &lctx) && lctx.count == 1 && lctx.lines[0] == 42);
    CHECK(pAddSym(proc, base, "added_sym_441", base + 0x1200, 32, 0));
    CHECK(pMatchStr("added_sym_441", "added_*441", TRUE) && !pMatchStr("added_sym_441", "ADDED_*", TRUE) &&
          pMatchStr("added_sym_441", "ADDED_*", FALSE));
    CHECK(pMatchFile("C:\\src\\util_413.c", "src/UTIL_413.c", NULL, NULL));

    CHECK(SymUnloadModule64(proc, base));

    /* a module whose RSDS GUID/age differ from the PDB gets no lines from it, unless SYMOPT_LOAD_ANYTHING
     * (bug: load_pdb took the first MSF file it found, so crash dumps showed another build's lines) */
    for (int k = 0; k < 4; k++) {
        BOOL match = k == 0, anything = k == 3;
        BYTE *m = fake_image_rsds(k == 0 || k == 2 ? &pdb_guid : &wrong_guid, k == 2 ? 4 : 3);   /* 2: another age */
        CHECK(m != NULL);
        if (!m) break;
        DWORD opts = SymGetOptions();
        if (anything) SymSetOptions(opts | SYMOPT_LOAD_ANYTHING);
        DWORD64 mb = (DWORD64)(ULONG_PTR)m;
        CHECK(SymLoadModule64(proc, NULL, pdb1, "tt_rsds", mb, 0x10000) == mb);
        IMAGEHLP_LINE64 ml = { sizeof(ml) };
        DWORD md = 0;
        BOOL got = SymGetLineFromAddr64(proc, mb + 0x1104, &md, &ml);
        CHECK(got == (match || anything));
        if (got) CHECK(ml.LineNumber == 10);
        CHECK(SymUnloadModule64(proc, mb));
        SymSetOptions(opts);
        VirtualFree(m, 0, MEM_RELEASE);
    }

    /* an image file not mapped at the load base (dump analysers, out-of-process symbolizers), loaded now and deferred:
     * the RSDS GUID/age come from the file, so a PDB from another build gives no lines (bug: only memory at the base
     * was read, so any PDB was taken); SymGetModuleInfo64 reports the file's CodeView record */
    char exe1[MAX_PATH];
    snprintf(exe1, sizeof exe1, "%s\\tt_lines_413.exe", d1);
    for (int k = 0; k < 4; k++) {
        BOOL match = !(k & 1), deferred = k >= 2;
        CHECK(write_rsds_exe(exe1, match ? &pdb_guid : &wrong_guid, 3));
        DWORD opts = SymGetOptions();
        SymSetOptions(deferred ? opts | SYMOPT_DEFERRED_LOADS : opts & ~SYMOPT_DEFERRED_LOADS);
        CHECK(SymLoadModuleEx(proc, NULL, exe1, NULL, base, 0x10000, NULL, 0) == base);
        if (!deferred) {
            IMAGEHLP_MODULE64 im;
            memset(&im, 0, sizeof im);
            im.SizeOfStruct = sizeof im;
            CHECK(SymGetModuleInfo64(proc, base, &im));
            CHECK(im.CVSig == 0x53445352u /* 'RSDS' */ && !strcmp(im.CVData, "tt_lines_413.pdb"));
            CHECK(!memcmp(&im.PdbSig70, match ? &pdb_guid : &wrong_guid, sizeof(GUID)) && im.PdbAge == 3);
            CHECK(match ? !_stricmp(im.LoadedPdbName, pdb1) : !im.LoadedPdbName[0]);
        }
        IMAGEHLP_LINE64 ml = { sizeof(ml) };
        DWORD md = 0;
        BOOL got = SymGetLineFromAddr64(proc, base + 0x1104, &md, &ml);
        CHECK(got == match);
        if (got) CHECK(ml.LineNumber == 10);
        CHECK(SymUnloadModule64(proc, base));
        SymSetOptions(opts);
    }
    DeleteFileA(exe1);

    /* a crafted PDB whose DBI module records all name one stream: its lines once, not once per record (bug: each
     * record parsed and copied the stream again) */
    CHECK(write_test_pdb_lines_413(pdb2, &pdb_guid, 3, 40));
    CHECK(SymLoadModule64(proc, NULL, pdb2, "tt_lines_dup", base, 0x10000) == base);
    memset(&lctx, 0, sizeof(lctx));
    CHECK(pSymEnumLines(proc, base, NULL, NULL, cb_enum_lines_a, &lctx));
    CHECK(lctx.count == 3);
    CHECK(SymUnloadModule64(proc, base));

    /* Cleanup temp files and directories */
    DeleteFileA(pdb1); DeleteFileA(pdb2);
    DeleteFileA(f1); DeleteFileA(f2);
    RemoveDirectoryA(d1); RemoveDirectoryA(d2); RemoveDirectoryA(root);
    FreeLibrary(dh);
}

/* wave 816 (Windows 10.0.26100): PE32 and PE32+ images whatever the caller's bitness, ImageRvaToVa within the raw data,
 * UnDecorateSymbolName's empty name and buffer limit, and the Sym* error semantics */
static ULONGLONG pe_q[0x80];
static void build_pe(int plus)
{
    BYTE *b = (BYTE *)pe_q;
    memset(b, 0, 0x400);
    ((IMAGE_DOS_HEADER *)b)->e_magic = IMAGE_DOS_SIGNATURE; ((IMAGE_DOS_HEADER *)b)->e_lfanew = 0x80;
    *(DWORD *)(b + 0x80) = IMAGE_NT_SIGNATURE;
    IMAGE_FILE_HEADER *fh = (IMAGE_FILE_HEADER *)(b + 0x84);
    fh->Machine = plus ? IMAGE_FILE_MACHINE_AMD64 : IMAGE_FILE_MACHINE_I386; fh->NumberOfSections = 1;
    IMAGE_DATA_DIRECTORY *dd;
    if (plus) { IMAGE_OPTIONAL_HEADER64 *o = (void *)(b + 0x98); fh->SizeOfOptionalHeader = sizeof *o; o->Magic = 0x20b; o->SizeOfHeaders = 0x200; o->NumberOfRvaAndSizes = 16; dd = o->DataDirectory; }
    else { IMAGE_OPTIONAL_HEADER32 *o = (void *)(b + 0x98); fh->SizeOfOptionalHeader = sizeof *o; o->Magic = 0x10b; o->SizeOfHeaders = 0x200; o->NumberOfRvaAndSizes = 16; dd = o->DataDirectory; }
    dd[0].VirtualAddress = 0x1000; dd[0].Size = 0x28;   /* in .text's raw data */
    dd[1].VirtualAddress = 0x100;  dd[1].Size = 0x10;   /* in the headers */
    dd[3].VirtualAddress = 0x5000; dd[3].Size = 0x10;   /* in no section */
    IMAGE_SECTION_HEADER *sh = (IMAGE_SECTION_HEADER *)(b + 0x98 + fh->SizeOfOptionalHeader);
    sh->Misc.VirtualSize = 0x1000; sh->VirtualAddress = 0x1000; sh->SizeOfRawData = 0x200; sh->PointerToRawData = 0x200;
}
static void test_dbghelp_816(void)
{
    BYTE *b = (BYTE *)pe_q;
    for (int plus = 0; plus < 2; plus++) {
        build_pe(plus);
        ULONG sz; PIMAGE_SECTION_HEADER sec;
        sz = 0xAAAA; sec = (void *)1;
        CHECK(ImageDirectoryEntryToDataEx(b, FALSE, 0, &sz, &sec) == b + 0x200 && sz == 0x28 && sec && sec != (void *)1);
        sz = 0xAAAA; sec = (void *)1;
        CHECK(ImageDirectoryEntryToDataEx(b, FALSE, 1, &sz, &sec) == b + 0x100 && sz == 0x10 && !sec);   /* the headers */
        sz = 0xAAAA; sec = (void *)1; SetLastError(0xdeadbeef);
        CHECK(!ImageDirectoryEntryToDataEx(b, FALSE, 3, &sz, &sec) && sz == 0x10 && sec == (void *)1 && GetLastError() == 0xdeadbeef);
        sz = 0xAAAA; sec = (void *)1;
        CHECK(ImageDirectoryEntryToDataEx(b, TRUE, 3, &sz, &sec) == b + 0x5000 && sz == 0x10 && !sec);   /* mapped: base + rva */
        sz = 0xAAAA; sec = (void *)1; SetLastError(0xdeadbeef);
        CHECK(!ImageDirectoryEntryToDataEx(b, TRUE, 99, &sz, &sec) && sz == 0 && sec == (void *)1 && GetLastError() == 0xdeadbeef);
        PIMAGE_SECTION_HEADER last = NULL;
        CHECK(ImageRvaToVa((PIMAGE_NT_HEADERS)(b + 0x80), b, 0x1000, &last) == b + 0x200 && last);
        last = NULL; SetLastError(0xdeadbeef);
        CHECK(!ImageRvaToVa((PIMAGE_NT_HEADERS)(b + 0x80), b, 0x1200, &last) && !last && GetLastError() == 0xdeadbeef);   /* past the raw data */
        CHECK(!ImageRvaToVa((PIMAGE_NT_HEADERS)(b + 0x80), b, 0x80, &last) && !last);   /* the headers are in no section */
    }
    char und[16] = "~";
    CHECK(UnDecorateSymbolName("", und, sizeof und, 0) == 4 && !strcmp(und, " ?? "));
    CHECK(UnDecorateSymbolName("?x@@3HA", und, 4, 0) == 2 && !strcmp(und, "in"));   /* the undecorator gets n - 1 */

    const DWORD64 vb = 0x10000000;
    SYMBOL_INFO si = { 0 };
    si.SizeOfStruct = 4;
    SetLastError(0xdeadbeef);
    CHECK(!SymFromAddr(proc, vb + 4, NULL, &si) && GetLastError() == ERROR_INVALID_PARAMETER);   /* before the lookup */
    CHECK(SymLoadModuleEx(proc, NULL, "tt816virt", NULL, vb, 0x1000, NULL, SLMFLAG_VIRTUAL) == vb);
    SetLastError(0xdeadbeef);
    CHECK(SymLoadModuleEx(proc, NULL, "tt816virt", NULL, vb, 0x1000, NULL, SLMFLAG_VIRTUAL) == vb && GetLastError() == ERROR_SUCCESS);
    CHECK(SymAddSymbol(proc, vb, "tt816sym", vb + 0x100, 0x10, 0));
    char sbuf[sizeof(SYMBOL_INFO) + 64]; SYMBOL_INFO *ps = (SYMBOL_INFO *)sbuf; DWORD64 disp = 0;
    memset(sbuf, 0, sizeof sbuf); ps->SizeOfStruct = sizeof *ps; ps->MaxNameLen = 64;
    CHECK(SymFromAddr(proc, vb + 0x104, &disp, ps) && disp == 4 && ps->Size == 0x10 && !strcmp(ps->Name, "tt816sym"));
    SetLastError(0xdeadbeef);
    CHECK(SymGetModuleBase64(proc, 0x70000000) == 0 && GetLastError() == ERROR_SUCCESS);
    CHECK(SymUnloadModule64(proc, vb));
    SetLastError(0xdeadbeef);
    CHECK(!SymUnloadModule64(proc, vb) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* an image file not loaded here: looked for as named, then in the search path (the last attempt's error) */
    char old[512] = "";
    SymGetSearchPath(proc, old, sizeof old);
    CHECK(SymSetSearchPath(proc, "C:\\tt816_no_dir"));
    SetLastError(0xdeadbeef);
    CHECK(SymLoadModuleEx(proc, NULL, "C:\\tt816_no_such.dll", NULL, 0, 0, NULL, 0) == 0 && GetLastError() == ERROR_PATH_NOT_FOUND);
    char img[MAX_PATH];
    GetTempPathA(MAX_PATH, img); strcat(img, "tt816_img.dll");
    for (int plus = 0; plus < 2; plus++) {   /* a PE32 and a PE32+ file: the preferred base and size from the headers */
        build_pe(plus);
        if (plus) { ((IMAGE_OPTIONAL_HEADER64 *)(b + 0x98))->ImageBase = 0x31000000; ((IMAGE_OPTIONAL_HEADER64 *)(b + 0x98))->SizeOfImage = 0x2000; }
        else { ((IMAGE_OPTIONAL_HEADER32 *)(b + 0x98))->ImageBase = 0x30000000; ((IMAGE_OPTIONAL_HEADER32 *)(b + 0x98))->SizeOfImage = 0x2000; }
        HANDLE f = CreateFileA(img, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        DWORD w = 0;
        CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, b, 0x400, &w, NULL) && w == 0x400);
        CloseHandle(f);
        DWORD64 want = plus ? 0x31000000 : 0x30000000, ib = SymLoadModuleEx(proc, NULL, img, NULL, 0, 0, NULL, 0);
        CHECK(ib == want);
        if (ib) CHECK(SymUnloadModule64(proc, ib));
    }
    /* bad headers: no "MZ", or an e_lfanew that would wrap past the buffer on i386 -> ERROR_BAD_EXE_FORMAT */
    for (int bad = 0; bad < 2; bad++) {
        build_pe(0);
        if (bad) { DWORD lf = 0xFFFFFFF0u; memcpy(b + 0x3C, &lf, 4); } else b[0] = 'X';
        HANDLE f = CreateFileA(img, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        DWORD w = 0;
        CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, b, 0x400, &w, NULL) && w == 0x400);
        CloseHandle(f);
        SetLastError(0xdeadbeef);
        CHECK(SymLoadModuleEx(proc, NULL, img, NULL, 0, 0, NULL, 0) == 0 && GetLastError() == ERROR_BAD_EXE_FORMAT);
    }
    DeleteFileA(img);
    SymSetSearchPath(proc, old);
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
    test_pdh_413();
    test_dbghelp_413();
    test_dbghelp_816();
    test_bad_eat();
    /* one SymCleanup per SymInitialize (test_symbols initialises twice; Windows 10.0.26100) */
    CHECK(SymCleanup(proc));
    SetLastError(0xdeadbeef);
    CHECK(SymCleanup(proc) && GetLastError() == ERROR_SUCCESS);
    SetLastError(0xdeadbeef);
    CHECK(!SymCleanup(proc) && GetLastError() == ERROR_INVALID_HANDLE);
    if (!fails) printf("DBGHELP OK\n");
    return fails;
}
