/* dbghelp (src/dbghelp.cpp): the symbol handler with export symbols, module information, StackWalk64
 * through real call chains, PE image helpers, EnumerateLoadedModules and MiniDumpWriteDump read back
 * with MiniDumpReadDumpStream. At least one successful and one failing case per function. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <dbghelp.h>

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
}

int main(void)
{
    proc = GetCurrentProcess();
    test_symbols();
    test_walk();
    test_images();
    test_imagehlp();
    test_minidump();
    CHECK(SymCleanup(proc));
    SetLastError(0xdeadbeef);
    CHECK(!SymCleanup(proc) && GetLastError() == ERROR_INVALID_HANDLE);
    if (!fails) printf("DBGHELP OK\n");
    return fails;
}
