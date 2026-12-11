/* oracle_pass12.h — Pass 12: DbgHelp/minidump/PE, HSTRING/Ro/AppModel, volumes & file info,
 * timers/affinity/throttling, keyboard layouts & IMM32.
 * Included by errcode_oracle.c right before main(); entry point: probe_pass12_all().
 * IDs are p12.*; a missing export emits extra="nofn" so it still shows up in the diff. */

#define P12_U(x)      ((uint64_t)(uint32_t)(x))
#define P12_QUIET()   SetLastError(GLE_SENTINEL) /* GLE is noise here (HRESULT/LSTATUS APIs, success) */
#define P12_X(...)    snprintf(_extra, sizeof(_extra), __VA_ARGS__)
#define P12_B(id, fn) PROBE_BEGIN(id) if (!(fn)) { P12_X("nofn"); } else {
#define P12_E         } PROBE_END()
#define P12_HR(expr)  do { HRESULT hr_ = (HRESULT)(expr); P12_QUIET(); _ret = P12_U(hr_); } while (0)
#define P12_FN(r, dll, name, ...) \
    typedef r (WINAPI *p12_t_##name)(__VA_ARGS__); \
    p12_t_##name p##name = (p12_t_##name)p12_gpa(dll, #name)
#define P12_N(a)      (sizeof(a) / sizeof((a)[0]))

static char p12_id[96];
static ULONGLONG p12_buf[8192];                 /* 64 KB, 8-aligned scratch */

/* kernelbase exports that some builds only have in kernel32 */
static void *p12_gpa(const char *dll, const char *fn)
{
    void *p = gpa(dll, fn);
    if (!p && !strcmp(dll, "kernelbase.dll")) p = gpa("kernel32.dll", fn);
    return p;
}

/* printable ASCII copy; everything else as \uXXXX */
static const char *p12_a(const WCHAR *w)
{
    static char out[96];
    size_t n = 0;
    if (!w) return "(null)";
    for (; *w && n + 8 < sizeof(out); w++) {
        if (*w >= 0x20 && *w < 0x7f) out[n++] = (char)*w;
        else n += (size_t)sprintf(out + n, "\\u%04x", (unsigned)*w);
    }
    out[n] = 0;
    return out;
}

static int p12_ends(const WCHAR *s, size_t n, const WCHAR *tail)
{
    size_t t = wcslen(tail);
    return n >= t && !memcmp(s + n - t, tail, t * sizeof(WCHAR));
}

/* ========================================================== 1. DbgHelp, minidumps, PE helpers */
static ULONGLONG p12_pe_q[0x80];
#define P12_PE ((BYTE *)p12_pe_q)

static void p12_build_pe(int plus)
{
    BYTE *b = P12_PE;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)b;
    IMAGE_FILE_HEADER *fh = (IMAGE_FILE_HEADER *)(b + 0x84);
    IMAGE_DATA_DIRECTORY *dd;
    IMAGE_SECTION_HEADER *sh;
    memset(b, 0, 0x400);
    for (int i = 0x200; i < 0x400; i++) b[i] = (BYTE)(i * 7);
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    *(DWORD *)(b + 0x80) = IMAGE_NT_SIGNATURE;
    fh->Machine = plus ? IMAGE_FILE_MACHINE_AMD64 : IMAGE_FILE_MACHINE_I386;
    fh->NumberOfSections = 1;
    fh->Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL;
#define P12_OPT(T, mag) do { T *o = (T *)(b + 0x98); fh->SizeOfOptionalHeader = sizeof(*o); o->Magic = mag; \
        o->SectionAlignment = 0x1000; o->FileAlignment = 0x200; o->SizeOfHeaders = 0x200; o->SizeOfImage = 0x2000; \
        o->CheckSum = 0x12345678; o->NumberOfRvaAndSizes = 16; dd = o->DataDirectory; } while (0)
    if (plus) P12_OPT(IMAGE_OPTIONAL_HEADER64, 0x20b);
    else P12_OPT(IMAGE_OPTIONAL_HEADER32, 0x10b);
#undef P12_OPT
    dd[0].VirtualAddress = 0x1000; dd[0].Size = 0x28;  /* inside .text */
    dd[1].VirtualAddress = 0x100;  dd[1].Size = 0x10;  /* inside the headers */
    dd[3].VirtualAddress = 0x5000; dd[3].Size = 0x10;  /* in no section */
    sh = (IMAGE_SECTION_HEADER *)(b + 0x98 + fh->SizeOfOptionalHeader);
    memcpy(sh->Name, ".text", 5);
    sh->Misc.VirtualSize = 0x1000;
    sh->VirtualAddress = 0x1000;
    sh->SizeOfRawData = 0x200;
    sh->PointerToRawData = 0x200;
}

static void p12_dbg_pe(void)
{
    P12_FN(void *, "dbghelp.dll", ImageNtHeader, void *);
    P12_FN(void *, "dbghelp.dll", ImageDirectoryEntryToDataEx, void *, BOOLEAN, USHORT, ULONG *, void **);
    P12_FN(void *, "dbghelp.dll", ImageRvaToVa, void *, void *, ULONG, void **);
    P12_FN(void *, "imagehlp.dll", CheckSumMappedFile, void *, DWORD, DWORD *, DWORD *);
    static const char *const kind[2] = { "pe32", "pe64" };

    static const struct { const char *id; int what; } nh[] = {
        { "self", 0 }, { "ntdll", 1 }, { "zero_buf", 2 }, { "mz_no_pe", 3 }, { "lfanew_huge", 4 },
        { "minus1", 5 }, { "pe_buf", 6 },
    };
    for (size_t i = 0; i < P12_N(nh); i++) {
        BYTE *base = P12_PE;
        p12_build_pe(0);
        switch (nh[i].what) {
        case 0: base = (BYTE *)GetModuleHandleW(NULL); break;
        case 1: base = (BYTE *)GetModuleHandleW(L"ntdll.dll"); break;
        case 2: memset(base, 0, 0x400); break;
        case 3: base[0x80] = 'X'; break;
        case 4: ((IMAGE_DOS_HEADER *)base)->e_lfanew = 0x7fffff00; break;
        case 5: base = (BYTE *)(intptr_t)-1; break;
        }
        snprintf(p12_id, sizeof(p12_id), "p12.dbg.ImageNtHeader.%s", nh[i].id);
        P12_B(p12_id, pImageNtHeader)
            BYTE *r = (BYTE *)pImageNtHeader(base);
            if (nh[i].what >= 3) P12_X("off=%ld", r ? (long)(r - base) : -1L);
            _ret = r ? *(DWORD *)r : 0;
        P12_E;
    }

    static const USHORT dirs[] = { 0, 1, 3, 99 };
    static const ULONG rvas[] = { 0x1000, 0x1200, 0x80, 0x5000 };
    for (int plus = 0; plus < 2; plus++) {
        p12_build_pe(plus);
        for (int img = 0; img < 2; img++) for (size_t i = 0; i < P12_N(dirs); i++) {
            snprintf(p12_id, sizeof(p12_id), "p12.dbg.DirEntryEx.%s.mapped%d.dir%u", kind[plus], img, dirs[i]);
            P12_B(p12_id, pImageDirectoryEntryToDataEx)
                ULONG sz = 0xAAAA; void *sec = (void *)(uintptr_t)1;
                BYTE *r = (BYTE *)pImageDirectoryEntryToDataEx(P12_PE, (BOOLEAN)img, dirs[i], &sz, &sec);
                _ret = r ? (uint64_t)(r - P12_PE) : (uint64_t)-1;
                P12_X("sz=0x%lx sec=%s", (unsigned long)sz,
                      !sec ? "null" : sec == (void *)(uintptr_t)1 ? "kept" : "set");
            P12_E;
        }
        for (size_t i = 0; i < P12_N(rvas); i++) {
            snprintf(p12_id, sizeof(p12_id), "p12.dbg.ImageRvaToVa.%s.rva%lx", kind[plus], (unsigned long)rvas[i]);
            P12_B(p12_id, pImageRvaToVa)
                void *last = NULL;
                BYTE *r = (BYTE *)pImageRvaToVa(P12_PE + 0x80, P12_PE, rvas[i], &last);
                _ret = r ? (uint64_t)(r - P12_PE) : (uint64_t)-1;
                P12_X("last=%d", last != NULL);
            P12_E;
        }

        static const DWORD lens[] = { 0x400, 0x3ff };
        for (size_t i = 0; i < P12_N(lens); i++) {
            snprintf(p12_id, sizeof(p12_id), "p12.dbg.CheckSumMappedFile.%s.len%lx", kind[plus], (unsigned long)lens[i]);
            P12_B(p12_id, pCheckSumMappedFile)
                DWORD hs = 0xAAAA, cs = 0xAAAA;
                BYTE *r = (BYTE *)pCheckSumMappedFile(P12_PE, lens[i], &hs, &cs);
                _ret = r ? (uint64_t)(r - P12_PE) : (uint64_t)-1;
                P12_X("hdr=0x%lx sum=0x%lx", (unsigned long)hs, (unsigned long)cs);
            P12_E;
        }
    }
    P12_B("p12.dbg.DirEntryEx.ntdll.export", pImageDirectoryEntryToDataEx)
        ULONG sz = 0; void *sec = NULL;
        _ret = pImageDirectoryEntryToDataEx(GetModuleHandleW(L"ntdll.dll"), TRUE, 0, &sz, &sec) != NULL;
        P12_X("sz=%d", sz > 0);
    P12_E;
    P12_B("p12.dbg.DirEntryEx.ntdll.dir99", pImageDirectoryEntryToDataEx)
        ULONG sz = 0xAAAA; void *sec = NULL;
        _ret = pImageDirectoryEntryToDataEx(GetModuleHandleW(L"ntdll.dll"), TRUE, 99, &sz, &sec) != NULL;
        P12_X("sz=0x%lx", (unsigned long)sz);
    P12_E;

    memset(P12_PE, 0, 0x400);
    P12_B("p12.dbg.CheckSumMappedFile.not_pe", pCheckSumMappedFile)
        DWORD hs = 0xAAAA, cs = 0xAAAA;
        _ret = pCheckSumMappedFile(P12_PE, 0x400, &hs, &cs) != NULL;
        P12_X("hdr=0x%lx sum=0x%lx", (unsigned long)hs, (unsigned long)cs);
    P12_E;
}

static void p12_dbg_undname(void)
{
    P12_FN(DWORD, "dbghelp.dll", UnDecorateSymbolName, const char *, char *, DWORD, DWORD);
    P12_FN(DWORD, "dbghelp.dll", UnDecorateSymbolNameW, const WCHAR *, WCHAR *, DWORD, DWORD);
    static const struct { const char *id, *in; DWORD max, flags; } t[] = {
        { "complete",      "?foo@Bar@@QEAAHH@Z",  96, 0 },
        { "name_only",     "?foo@Bar@@QEAAHH@Z",  96, 0x1000 },
        { "no_access",     "?foo@Bar@@QEAAHH@Z",  96, 0x80 },
        { "x86_thiscall",  "?foo@Bar@@QAEHH@Z",   96, 0 },
        { "ctor",          "??0Bar@@QEAA@XZ",     96, 0 },
        { "dtor_virtual",  "??1Bar@@UEAA@XZ",     96, 0 },
        { "vftable",       "??_7Bar@@6B@",        96, 0 },
        { "template",      "??$t@H@@YAHH@Z",      96, 0 },
        { "undecorated",   "foo",                 96, 0 },
        { "empty",         "",                    96, 0 },
        { "malformed",     "?@@@",                96, 0 },
        { "max0",          "?x@@3HA",             0,  0 },
        { "max4",          "?x@@3HA",             4,  0 },
    };
    for (size_t i = 0; i < P12_N(t); i++) {
        snprintf(p12_id, sizeof(p12_id), "p12.dbg.UnDecorate.%s", t[i].id);
        P12_B(p12_id, pUnDecorateSymbolName)
            char out[100] = "~";
            _ret = pUnDecorateSymbolName(t[i].in, out, t[i].max, t[i].flags);
            out[99] = 0;
            P12_X("%s", out);
            if (_ret) P12_QUIET();
        P12_E;
    }
    P12_B("p12.dbg.UnDecorateW.complete", pUnDecorateSymbolNameW)
        WCHAR out[100] = L"~";
        _ret = pUnDecorateSymbolNameW(L"?foo@Bar@@QEAAHH@Z", out, 96, 0);
        P12_X("%s", p12_a(out));
        if (_ret) P12_QUIET();
    P12_E;
}

typedef struct {
    ULONG SizeOfStruct, TypeIndex; ULONG64 Reserved[2]; ULONG Index, Size; ULONG64 ModBase;
    ULONG Flags; ULONG64 Value, Address; ULONG Register, Scope, Tag, NameLen, MaxNameLen;
    WCHAR Name[64];
} p12_SYMBOL_INFOW;
#define P12_SYMINFO(si) p12_SYMBOL_INFOW si; memset(&si, 0, sizeof(si)); si.SizeOfStruct = 88; si.MaxNameLen = 64

typedef struct { DWORD64 Offset; WORD Segment; DWORD Mode; } p12_ADDR64;
typedef struct { p12_ADDR64 PC, Return, Frame, Stack, BStore; ULONG64 rest[64]; } p12_STACKFRAME64;

static DWORD WINAPI p12_wait_thread(void *arg) /* { ready, quit } */
{
    HANDLE *ev = (HANDLE *)arg;
    SetEvent(ev[0]);
    WaitForSingleObject(ev[1], 3000);
    return 0;
}

/* walk ctx; number of frames, -1 when the first PC isn't the context's own */
static int p12_walk(HANDLE thread, CONTEXT *ctx, DWORD machine)
{
    P12_FN(BOOL, "dbghelp.dll", StackWalk64, DWORD, HANDLE, HANDLE, void *, void *, void *, void *, void *, void *);
    static p12_STACKFRAME64 sf;
    int n = 0;
    memset(&sf, 0, sizeof(sf));
#ifdef _WIN64
    sf.PC.Offset = ctx->Rip; sf.Frame.Offset = ctx->Rbp; sf.Stack.Offset = ctx->Rsp;
#else
    sf.PC.Offset = ctx->Eip; sf.Frame.Offset = ctx->Ebp; sf.Stack.Offset = ctx->Esp;
#endif
    DWORD64 pc = sf.PC.Offset;
    sf.PC.Mode = sf.Frame.Mode = sf.Stack.Mode = 3; /* AddrModeFlat */
    while (n < 64 && pStackWalk64(machine, GetCurrentProcess(), thread, &sf, ctx, NULL,
                                  gpa("dbghelp.dll", "SymFunctionTableAccess64"),
                                  gpa("dbghelp.dll", "SymGetModuleBase64"), NULL)) {
        if (!n && sf.PC.Offset != pc) return -1;
        n++;
    }
    return n;
}

static void p12_dbg_sym(void)
{
    P12_FN(BOOL, "dbghelp.dll", SymInitializeW, HANDLE, const WCHAR *, BOOL);
    P12_FN(BOOL, "dbghelp.dll", SymCleanup, HANDLE);
    P12_FN(DWORD, "dbghelp.dll", SymGetOptions, void);
    P12_FN(DWORD, "dbghelp.dll", SymSetOptions, DWORD);
    P12_FN(DWORD64, "dbghelp.dll", SymLoadModuleExW, HANDLE, HANDLE, const WCHAR *, const WCHAR *, DWORD64, DWORD, void *, DWORD);
    P12_FN(BOOL, "dbghelp.dll", SymUnloadModule64, HANDLE, DWORD64);
    P12_FN(DWORD64, "dbghelp.dll", SymGetModuleBase64, HANDLE, DWORD64);
    P12_FN(BOOL, "dbghelp.dll", SymFromAddrW, HANDLE, DWORD64, DWORD64 *, p12_SYMBOL_INFOW *);
    P12_FN(BOOL, "dbghelp.dll", SymFromNameW, HANDLE, const WCHAR *, p12_SYMBOL_INFOW *);
    P12_FN(BOOL, "dbghelp.dll", SymAddSymbolW, HANDLE, ULONG64, const WCHAR *, DWORD64, DWORD, DWORD);
    P12_FN(BOOL, "dbghelp.dll", SymDeleteSymbolW, HANDLE, ULONG64, const WCHAR *, DWORD64, DWORD);
    HANDLE me = GetCurrentProcess();
    const DWORD64 vb = 0x10000000;              /* virtual module: fully deterministic symbols */
    DWORD opt0 = 0;
    WCHAR nt[MAX_PATH] = L"";
    HMODULE hnt = GetModuleHandleW(L"ntdll.dll");
    DWORD64 ntb = (DWORD64)(uintptr_t)hnt;
    GetModuleFileNameW(hnt, nt, MAX_PATH);
    if (pSymGetOptions) opt0 = pSymGetOptions();

    P12_B("p12.dbg.SymGetOptions.default", pSymGetOptions)
        _ret = pSymGetOptions();
    P12_E;
    P12_B("p12.dbg.SymSetOptions.roundtrip", pSymSetOptions && pSymGetOptions)
        _ret = pSymSetOptions(0x16); /* UNDNAME | DEFERRED_LOADS | LOAD_LINES */
        P12_X("get=0x%lx", (unsigned long)pSymGetOptions());
    P12_E;
    P12_B("p12.dbg.SymCleanup.uninit", pSymCleanup) _ret = P12_U(pSymCleanup(me)); P12_E;
    P12_B("p12.dbg.SymLoadModuleExW.uninit", pSymLoadModuleExW)
        _ret = pSymLoadModuleExW(me, NULL, L"p12virt", NULL, vb, 0x1000, NULL, 1) != 0;
    P12_E;
    P12_B("p12.dbg.SymInitializeW.first", pSymInitializeW)
        _ret = P12_U(pSymInitializeW(me, L"C:\\p12nosym", FALSE));
        if (_ret) P12_QUIET();
    P12_E;
    P12_B("p12.dbg.SymInitializeW.double", pSymInitializeW)
        _ret = P12_U(pSymInitializeW(me, L"C:\\p12nosym", FALSE));
    P12_E;
    P12_B("p12.dbg.SymInitializeW.null_handle", pSymInitializeW)
        _ret = P12_U(pSymInitializeW(NULL, L"C:\\p12nosym", FALSE));
        DWORD e = GetLastError();
        if (_ret && pSymCleanup) pSymCleanup(NULL);
        SetLastError(_ret ? GLE_SENTINEL : e);
    P12_E;
    P12_B("p12.dbg.SymInitializeW.bogus_invade", pSymInitializeW)
        _ret = P12_U(pSymInitializeW(g_bogus_h, NULL, TRUE));
        DWORD e = GetLastError();
        if (_ret && pSymCleanup) pSymCleanup(g_bogus_h);
        SetLastError(_ret ? GLE_SENTINEL : e);
    P12_E;
    P12_B("p12.dbg.SymFromAddrW.no_module", pSymFromAddrW)
        P12_SYMINFO(si); DWORD64 d = 0;
        _ret = P12_U(pSymFromAddrW(me, vb + 0x104, &d, &si));
    P12_E;
    P12_B("p12.dbg.SymFromAddrW.bad_size", pSymFromAddrW)
        P12_SYMINFO(si); DWORD64 d = 0; si.SizeOfStruct = 4;
        _ret = P12_U(pSymFromAddrW(me, vb + 0x104, &d, &si));
    P12_E;
    P12_B("p12.dbg.SymFromAddrW.bad_handle", pSymFromAddrW)
        P12_SYMINFO(si); DWORD64 d = 0;
        _ret = P12_U(pSymFromAddrW(g_bogus_h, vb + 0x104, &d, &si));
    P12_E;
    P12_B("p12.dbg.SymLoadModuleExW.virtual", pSymLoadModuleExW)
        _ret = pSymLoadModuleExW(me, NULL, L"p12virt", NULL, vb, 0x1000, NULL, 1);
        if (_ret) P12_QUIET();
    P12_E;
    P12_B("p12.dbg.SymLoadModuleExW.virtual_again", pSymLoadModuleExW)
        _ret = pSymLoadModuleExW(me, NULL, L"p12virt", NULL, vb, 0x1000, NULL, 1);
    P12_E;
    P12_B("p12.dbg.SymLoadModuleExW.missing_file", pSymLoadModuleExW)
        _ret = pSymLoadModuleExW(me, NULL, L"C:\\p12_no_such.dll", NULL, 0, 0, NULL, 0) != 0;
    P12_E;
    P12_B("p12.dbg.SymLoadModuleExW.bad_handle", pSymLoadModuleExW)
        _ret = pSymLoadModuleExW(g_bogus_h, NULL, L"p12virt", NULL, vb, 0x1000, NULL, 1) != 0;
    P12_E;
    P12_B("p12.dbg.SymAddSymbolW.valid", pSymAddSymbolW)
        _ret = P12_U(pSymAddSymbolW(me, vb, L"p12sym", vb + 0x100, 0x10, 0));
        if (_ret) P12_QUIET();
    P12_E;
    P12_B("p12.dbg.SymAddSymbolW.no_module", pSymAddSymbolW)
        _ret = P12_U(pSymAddSymbolW(me, 0x70000000, L"p12sym2", 0x70000100, 0x10, 0));
    P12_E;
    P12_B("p12.dbg.SymFromAddrW.virtual", pSymFromAddrW)
        P12_SYMINFO(si); DWORD64 d = 0xAA;
        _ret = P12_U(pSymFromAddrW(me, vb + 0x104, &d, &si));
        P12_X("disp=0x%lx base=%d size=0x%lx %s", (unsigned long)d, si.ModBase == vb, (unsigned long)si.Size, p12_a(si.Name));
        if (_ret) P12_QUIET();
    P12_E;
    P12_B("p12.dbg.SymFromNameW.virtual", pSymFromNameW)
        P12_SYMINFO(si);
        _ret = P12_U(pSymFromNameW(me, L"p12sym", &si));
        P12_X("addr=0x%llx", (unsigned long long)si.Address);
        if (_ret) P12_QUIET();
    P12_E;
    P12_B("p12.dbg.SymFromNameW.missing", pSymFromNameW)
        P12_SYMINFO(si);
        _ret = P12_U(pSymFromNameW(me, L"p12_no_such_symbol", &si));
    P12_E;
    P12_B("p12.dbg.SymDeleteSymbolW.valid", pSymDeleteSymbolW)
        _ret = P12_U(pSymDeleteSymbolW(me, vb, L"p12sym", vb + 0x100, 0));
        if (_ret) P12_QUIET();
    P12_E;
    P12_B("p12.dbg.SymGetModuleBase64.inside", pSymGetModuleBase64)
        _ret = pSymGetModuleBase64(me, vb + 0x800);
        if (_ret) P12_QUIET();
    P12_E;
    P12_B("p12.dbg.SymGetModuleBase64.outside", pSymGetModuleBase64)
        _ret = pSymGetModuleBase64(me, 0x70000000);
    P12_E;
    P12_B("p12.dbg.SymUnloadModule64.valid", pSymUnloadModule64)
        _ret = P12_U(pSymUnloadModule64(me, vb));
        if (_ret) P12_QUIET();
    P12_E;
    P12_B("p12.dbg.SymUnloadModule64.again", pSymUnloadModule64)
        _ret = P12_U(pSymUnloadModule64(me, vb));
    P12_E;
    P12_B("p12.dbg.SymLoadModuleExW.ntdll", pSymLoadModuleExW)
        const IMAGE_NT_HEADERS *nh = (const IMAGE_NT_HEADERS *)((const BYTE *)hnt + ((const IMAGE_DOS_HEADER *)hnt)->e_lfanew);
        _ret = pSymLoadModuleExW(me, NULL, nt, NULL, ntb, nh->OptionalHeader.SizeOfImage, NULL, 0) == ntb;
        if (_ret) P12_QUIET();
    P12_E;
    P12_B("p12.dbg.SymFromAddrW.ntdll_export", pSymFromAddrW)
        P12_SYMINFO(si); DWORD64 d = 0xAA;
        _ret = P12_U(pSymFromAddrW(me, (DWORD64)(uintptr_t)gpa("ntdll.dll", "LdrLoadDll"), &d, &si));
        P12_X("disp=%lu %s", (unsigned long)d, p12_a(si.Name));
        if (_ret) P12_QUIET();
    P12_E;

    /* StackWalk64 */
    static CONTEXT ctx;
#ifdef _WIN64
    const DWORD mach = IMAGE_FILE_MACHINE_AMD64;
#else
    const DWORD mach = IMAGE_FILE_MACHINE_I386;
    static DWORD fake_frame[4]; /* saved ebp = 0, return address: -O2 code has no ebp chain to start from */
#endif
    for (int c = 0; c < 2; c++) {
        P12_B(c ? "p12.dbg.StackWalk64.bad_machine" : "p12.dbg.StackWalk64.current", gpa("dbghelp.dll", "StackWalk64"))
            memset(&ctx, 0, sizeof(ctx));
            ctx.ContextFlags = CONTEXT_FULL;
#ifdef _WIN64
            RtlCaptureContext(&ctx);
#else
            fake_frame[1] = ctx.Eip = (DWORD)(uintptr_t)p12_walk;
            ctx.Esp = ctx.Ebp = (DWORD)(uintptr_t)fake_frame;
#endif
            int n = p12_walk(GetCurrentThread(), &ctx, c ? 0xffff : mach);
            _ret = n >= 1 ? 1 : P12_U(n);
            if (n >= 1) P12_QUIET();
        P12_E;
    }
    {
        static HANDLE ev[2];
        for (int i = 0; i < 2; i++) ev[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, p12_wait_thread, ev, 0, NULL);
        /* past its start-up, so it can't be suspended inside the loader lock */
        DWORD sus = WaitForSingleObject(ev[0], 3000) == WAIT_OBJECT_0 ? SuspendThread(th) : (DWORD)-1;
        P12_B("p12.dbg.StackWalk64.suspended_thread", gpa("dbghelp.dll", "StackWalk64"))
            memset(&ctx, 0, sizeof(ctx));
            ctx.ContextFlags = CONTEXT_FULL;
            BOOL ok = GetThreadContext(th, &ctx);
            int n = ok ? p12_walk(th, &ctx, mach) : -2;
            _ret = n >= 1 ? 1 : P12_U(n);
            P12_QUIET();
        P12_E;
        if (sus != (DWORD)-1) ResumeThread(th);
        SetEvent(ev[1]);
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        for (int i = 0; i < 2; i++) CloseHandle(ev[i]);
    }
    P12_B("p12.dbg.SymCleanup.valid", pSymCleanup)
        _ret = P12_U(pSymCleanup(me));
        if (_ret) P12_QUIET();
    P12_E;
    P12_B("p12.dbg.SymCleanup.double", pSymCleanup) _ret = P12_U(pSymCleanup(me)); P12_E;
    if (pSymSetOptions) pSymSetOptions(opt0);
}

static void p12_dbg_dump(void)
{
    P12_FN(BOOL, "dbghelp.dll", MiniDumpWriteDump, HANDLE, DWORD, HANDLE, int, void *, void *, void *);
    static const struct { const char *id; int type; } t[] = {
        { "normal", 0 }, { "thread_info", 0x1000 },
    };
    WCHAR path[MAX_PATH + 32];
    swprintf(path, P12_N(path), L"%ls\\p12md_%lu.dmp", g_tmp_dir, (unsigned long)GetCurrentProcessId());
    for (size_t i = 0; i < P12_N(t); i++) {
        HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        snprintf(p12_id, sizeof(p12_id), "p12.dbg.MiniDumpWriteDump.%s", t[i].id);
        P12_B(p12_id, pMiniDumpWriteDump)
            DWORD *h = (DWORD *)p12_buf, rd = 0, seen = 0;
            _ret = P12_U(pMiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), f, t[i].type, NULL, NULL, NULL));
            DWORD e = GetLastError();
            memset(h, 0, 4096);
            SetFilePointer(f, 0, NULL, FILE_BEGIN);
            ReadFile(f, h, 4096, &rd, NULL);
            for (DWORD k = 0; k < h[2] && h[3] + 12 * (k + 1) <= rd; k++) {
                DWORD st = *(DWORD *)((BYTE *)h + h[3] + 12 * k);
                if (st < 32) seen |= 1u << st;
            }
            P12_X("mdmp=%d ver=0x%x streams=%d thr=%d mod=%d sys=%d", h[0] == 0x504D444D, (unsigned)(h[1] & 0xffff),
                  h[2] > 0, (int)(seen >> 3) & 1, (int)(seen >> 4) & 1, (int)(seen >> 7) & 1);
            SetLastError(_ret ? GLE_SENTINEL : e);
        P12_E;
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    }
    P12_B("p12.dbg.MiniDumpWriteDump.bad_file", pMiniDumpWriteDump)
        _ret = P12_U(pMiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), INVALID_HANDLE_VALUE, 0, NULL, NULL, NULL));
    P12_E;
    P12_B("p12.dbg.MiniDumpWriteDump.bogus_process", pMiniDumpWriteDump)
        _ret = P12_U(pMiniDumpWriteDump(g_bogus_h, 0, INVALID_HANDLE_VALUE, 0, NULL, NULL, NULL));
    P12_E;
}

/* ========================================================== 2. HSTRING, Ro*, package identity */
typedef void *p12_HS;

static void p12_hstring(void)
{
    P12_FN(HRESULT, "combase.dll", WindowsCreateString, const WCHAR *, UINT32, p12_HS *);
    P12_FN(HRESULT, "combase.dll", WindowsCreateStringReference, const WCHAR *, UINT32, void *, p12_HS *);
    P12_FN(HRESULT, "combase.dll", WindowsDeleteString, p12_HS);
    P12_FN(const WCHAR *, "combase.dll", WindowsGetStringRawBuffer, p12_HS, UINT32 *);
    P12_FN(UINT32, "combase.dll", WindowsGetStringLen, p12_HS);
    P12_FN(BOOL, "combase.dll", WindowsIsStringEmpty, p12_HS);
    P12_FN(HRESULT, "combase.dll", WindowsStringHasEmbeddedNull, p12_HS, BOOL *);
    P12_FN(HRESULT, "combase.dll", WindowsDuplicateString, p12_HS, p12_HS *);
    P12_FN(HRESULT, "combase.dll", WindowsConcatString, p12_HS, p12_HS, p12_HS *);
    P12_FN(HRESULT, "combase.dll", WindowsSubstring, p12_HS, UINT32, p12_HS *);
    P12_FN(HRESULT, "combase.dll", WindowsTrimStringStart, p12_HS, p12_HS, p12_HS *);
    P12_FN(HRESULT, "combase.dll", WindowsTrimStringEnd, p12_HS, p12_HS, p12_HS *);
    P12_FN(HRESULT, "combase.dll", WindowsCompareStringOrdinal, p12_HS, p12_HS, INT32 *);
    static ULONGLONG hdr[4];
    /* s[0] is the empty string: a NULL HSTRING */
    static p12_HS s[7];
    static const WCHAR *const lit[7] = { NULL, L"abc", L"def", L"a\0b", L"  abc  ", L" ", L"ABC" };
    static const UINT32 ll[7] = { 0, 3, 3, 3, 7, 1, 3 };
    if (!pWindowsCreateString || !pWindowsDeleteString || !pWindowsGetStringRawBuffer || !pWindowsGetStringLen) {
        PROBE_BEGIN("p12.winrt.hstring.unavailable") P12_X("nofn"); PROBE_END();
        return;
    }
    for (int i = 1; i < 7; i++) pWindowsCreateString(lit[i], ll[i], &s[i]);
#define P12_OUT(h) do { UINT32 n_ = 0xAA; const WCHAR *w_ = pWindowsGetStringRawBuffer(h, &n_); \
        P12_X("null=%d len=%u '%s'", (h) == NULL, (unsigned)n_, p12_a(w_)); } while (0)
#define P12_HS1(id, fn, call) P12_B("p12.winrt." id, fn) p12_HS o = (p12_HS)(uintptr_t)1; HRESULT hr = (call); \
        if (FAILED(hr)) P12_X("out=%s", !o ? "null" : "kept"); \
        else { P12_OUT(o); pWindowsDeleteString(o); } P12_HR(hr); P12_E

    P12_HS1("CreateString.abc", pWindowsCreateString, pWindowsCreateString(L"abc", 3, &o));
    P12_HS1("CreateString.prefix", pWindowsCreateString, pWindowsCreateString(L"abcdef", 3, &o));
    P12_HS1("CreateString.embedded_nul", pWindowsCreateString, pWindowsCreateString(L"a\0b", 3, &o));
    P12_HS1("CreateString.empty", pWindowsCreateString, pWindowsCreateString(L"", 0, &o));
    P12_HS1("CreateString.null_0", pWindowsCreateString, pWindowsCreateString(NULL, 0, &o));
    P12_HS1("CreateString.null_3", pWindowsCreateString, pWindowsCreateString(NULL, 3, &o));
    P12_B("p12.winrt.CreateString.null_out", 1) P12_HR(pWindowsCreateString(L"abc", 3, NULL)); P12_E;
    P12_HS1("CreateStringReference.abc", pWindowsCreateStringReference, pWindowsCreateStringReference(L"abc", 3, hdr, &o));
    P12_HS1("CreateStringReference.no_nul", pWindowsCreateStringReference, pWindowsCreateStringReference(L"abcdef", 3, hdr, &o));
    P12_HS1("CreateStringReference.empty", pWindowsCreateStringReference, pWindowsCreateStringReference(L"", 0, hdr, &o));
    P12_HS1("CreateStringReference.null_0", pWindowsCreateStringReference, pWindowsCreateStringReference(NULL, 0, hdr, &o));
    P12_HS1("CreateStringReference.null_3", pWindowsCreateStringReference, pWindowsCreateStringReference(NULL, 3, hdr, &o));
    P12_HS1("CreateStringReference.null_hdr", pWindowsCreateStringReference, pWindowsCreateStringReference(L"abc", 3, NULL, &o));
    P12_B("p12.winrt.CreateStringReference.null_out", pWindowsCreateStringReference)
        P12_HR(pWindowsCreateStringReference(L"abc", 3, hdr, NULL));
    P12_E;
    P12_B("p12.winrt.DeleteString.null", 1) P12_HR(pWindowsDeleteString(NULL)); P12_E;
    P12_B("p12.winrt.DeleteString.reference", pWindowsCreateStringReference)
        p12_HS o = NULL;
        pWindowsCreateStringReference(L"abc", 3, hdr, &o);
        P12_HR(pWindowsDeleteString(o));
    P12_E;
    P12_B("p12.winrt.GetStringRawBuffer.null", 1)
        UINT32 n = 0xAA; const WCHAR *w = pWindowsGetStringRawBuffer(NULL, &n);
        _ret = w && !*w; P12_X("len=%u", (unsigned)n);
    P12_E;
    P12_B("p12.winrt.GetStringRawBuffer.null_len", 1) _ret = !wcscmp(pWindowsGetStringRawBuffer(s[1], NULL), L"abc"); P12_E;
    P12_B("p12.winrt.GetStringLen.null", 1) _ret = pWindowsGetStringLen(NULL); P12_E;
    P12_B("p12.winrt.GetStringLen.embedded", 1) _ret = pWindowsGetStringLen(s[3]); P12_E;
    P12_B("p12.winrt.IsStringEmpty.null", pWindowsIsStringEmpty) _ret = P12_U(pWindowsIsStringEmpty(NULL)); P12_E;
    P12_B("p12.winrt.IsStringEmpty.abc", pWindowsIsStringEmpty) _ret = P12_U(pWindowsIsStringEmpty(s[1])); P12_E;
    for (int i = 0; i < 4; i++) {
        static const char *const cn[] = { "null", "abc", "def", "embedded" };
        if (i == 2) continue;
        snprintf(p12_id, sizeof(p12_id), "p12.winrt.HasEmbeddedNull.%s", cn[i]);
        P12_B(p12_id, pWindowsStringHasEmbeddedNull)
            BOOL b = 0xAA;
            P12_HR(pWindowsStringHasEmbeddedNull(s[i], &b)); P12_X("b=%d", b);
        P12_E;
    }
    P12_B("p12.winrt.HasEmbeddedNull.null_out", pWindowsStringHasEmbeddedNull)
        P12_HR(pWindowsStringHasEmbeddedNull(s[1], NULL));
    P12_E;
    P12_HS1("DuplicateString.null", pWindowsDuplicateString, pWindowsDuplicateString(NULL, &o));
    P12_HS1("DuplicateString.abc", pWindowsDuplicateString, pWindowsDuplicateString(s[1], &o));
    P12_B("p12.winrt.DuplicateString.refcounted", pWindowsDuplicateString)
        p12_HS o = NULL;
        P12_HR(pWindowsDuplicateString(s[1], &o)); P12_X("same=%d", o == s[1]);
        pWindowsDeleteString(o); P12_QUIET();
    P12_E;
    P12_B("p12.winrt.DuplicateString.of_reference", pWindowsDuplicateString && pWindowsCreateStringReference)
        p12_HS r = NULL, o = NULL;
        pWindowsCreateStringReference(L"abc", 3, hdr, &r);
        P12_HR(pWindowsDuplicateString(r, &o)); P12_X("same=%d", o == r);
        pWindowsDeleteString(o); P12_QUIET();
    P12_E;
    P12_B("p12.winrt.DuplicateString.null_out", pWindowsDuplicateString) P12_HR(pWindowsDuplicateString(s[1], NULL)); P12_E;
    P12_HS1("ConcatString.null_null", pWindowsConcatString, pWindowsConcatString(NULL, NULL, &o));
    P12_HS1("ConcatString.abc_null", pWindowsConcatString, pWindowsConcatString(s[1], NULL, &o));
    P12_HS1("ConcatString.null_abc", pWindowsConcatString, pWindowsConcatString(NULL, s[1], &o));
    P12_HS1("ConcatString.abc_def", pWindowsConcatString, pWindowsConcatString(s[1], s[2], &o));
    P12_B("p12.winrt.ConcatString.null_out", pWindowsConcatString) P12_HR(pWindowsConcatString(s[1], s[2], NULL)); P12_E;
    P12_HS1("Substring.start0", pWindowsSubstring, pWindowsSubstring(s[1], 0, &o));
    P12_HS1("Substring.start1", pWindowsSubstring, pWindowsSubstring(s[1], 1, &o));
    P12_HS1("Substring.at_end", pWindowsSubstring, pWindowsSubstring(s[1], 3, &o));
    P12_HS1("Substring.past_end", pWindowsSubstring, pWindowsSubstring(s[1], 4, &o));
    P12_HS1("Substring.null_0", pWindowsSubstring, pWindowsSubstring(NULL, 0, &o));
    P12_HS1("Substring.null_1", pWindowsSubstring, pWindowsSubstring(NULL, 1, &o));
    P12_HS1("TrimStringStart.spaces", pWindowsTrimStringStart, pWindowsTrimStringStart(s[4], s[5], &o));
    P12_HS1("TrimStringStart.nomatch", pWindowsTrimStringStart, pWindowsTrimStringStart(s[1], s[5], &o));
    P12_HS1("TrimStringStart.all", pWindowsTrimStringStart, pWindowsTrimStringStart(s[1], s[1], &o));
    P12_HS1("TrimStringStart.null_set", pWindowsTrimStringStart, pWindowsTrimStringStart(s[1], NULL, &o));
    P12_HS1("TrimStringStart.null_str", pWindowsTrimStringStart, pWindowsTrimStringStart(NULL, s[5], &o));
    P12_HS1("TrimStringEnd.spaces", pWindowsTrimStringEnd, pWindowsTrimStringEnd(s[4], s[5], &o));
    P12_HS1("TrimStringEnd.all", pWindowsTrimStringEnd, pWindowsTrimStringEnd(s[1], s[1], &o));
    P12_HS1("TrimStringEnd.null_set", pWindowsTrimStringEnd, pWindowsTrimStringEnd(s[1], NULL, &o));

    static const struct { const char *id; int a, b; } cmp[] = {
        { "null_null", 0, 0 }, { "abc_abc", 1, 1 }, { "abc_def", 1, 2 }, { "def_abc", 2, 1 },
        { "abc_null", 1, 0 }, { "null_abc", 0, 1 }, { "abc_ABC", 1, 6 }, { "embedded_abc", 3, 1 },
    };
    for (size_t i = 0; i < P12_N(cmp); i++) {
        snprintf(p12_id, sizeof(p12_id), "p12.winrt.CompareStringOrdinal.%s", cmp[i].id);
        P12_B(p12_id, pWindowsCompareStringOrdinal)
            INT32 r = 0xAA;
            P12_HR(pWindowsCompareStringOrdinal(s[cmp[i].a], s[cmp[i].b], &r)); P12_X("r=%d", (int)r);
        P12_E;
    }
    P12_B("p12.winrt.CompareStringOrdinal.null_out", pWindowsCompareStringOrdinal)
        P12_HR(pWindowsCompareStringOrdinal(s[1], s[2], NULL));
    P12_E;
#undef P12_HS1
#undef P12_OUT
    for (int i = 1; i < 7; i++) { pWindowsDeleteString(s[i]); s[i] = NULL; }
}

static const GUID p12_iid_factory = { 0x00000035, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID p12_iid_bogus = { 0x12345678, 0x1234, 0x1234, { 1, 2, 3, 4, 5, 6, 7, 8 } };

static void p12_release(void *unk)
{
    if (unk) ((ULONG (WINAPI *)(void *))(*(void ***)unk)[2])(unk);
}

/* Fresh thread per apartment type, so nothing the earlier passes left behind matters. */
static DWORD WINAPI p12_ro_thread(void *arg)
{
    const int sta = arg != NULL;
    P12_FN(HRESULT, "combase.dll", RoInitialize, int);
    P12_FN(void, "combase.dll", RoUninitialize, void);
    P12_FN(HRESULT, "combase.dll", RoGetActivationFactory, p12_HS, const GUID *, void **);
    P12_FN(HRESULT, "combase.dll", RoActivateInstance, p12_HS, void **);
    P12_FN(HRESULT, "combase.dll", CoInitializeEx, void *, DWORD);
    P12_FN(HRESULT, "combase.dll", WindowsCreateString, const WCHAR *, UINT32, p12_HS *);
    P12_FN(HRESULT, "combase.dll", WindowsDeleteString, p12_HS);
    const char *ap = sta ? "sta" : "mta";
    static p12_HS none, real;
    if (!pRoInitialize || !pRoUninitialize || !pWindowsCreateString || !pWindowsDeleteString) return 0;
#define P12_RO(name) snprintf(p12_id, sizeof(p12_id), "p12.winrt.%s.%s", name, ap)
    if (!sta) {
        P12_B("p12.winrt.RoInitialize.bad_type", 1)
            P12_HR(pRoInitialize(2));
            if (!_ret) { pRoUninitialize(); P12_QUIET(); } /* accepted: don't let it skew the rest */
        P12_E;
    }
    P12_RO("RoInitialize.first");    P12_B(p12_id, 1) P12_HR(pRoInitialize(sta ? 0 : 1)); P12_E;
    P12_RO("RoInitialize.again");    P12_B(p12_id, 1) P12_HR(pRoInitialize(sta ? 0 : 1)); P12_E;
    P12_RO("RoInitialize.mismatch"); P12_B(p12_id, 1) P12_HR(pRoInitialize(sta ? 1 : 0)); P12_E;
    P12_RO("CoInitializeEx.mismatch"); P12_B(p12_id, pCoInitializeEx) P12_HR(pCoInitializeEx(NULL, sta ? 0 : 2)); P12_E;
    pWindowsCreateString(L"Titania.No.Such.Class", 21, &none);
    pWindowsCreateString(L"Windows.Foundation.PropertyValue", 32, &real);
    static const struct { const char *id; int cls, iid, out; } af[] = {
        { "RoGetActivationFactory.nonexistent", 1, 1, 1 }, { "RoGetActivationFactory.null_class", 0, 1, 1 },
        { "RoGetActivationFactory.nonexistent_bogus_iid", 1, 2, 1 }, { "RoGetActivationFactory.real", 2, 1, 1 },
        { "RoGetActivationFactory.real_bogus_iid", 2, 2, 1 }, { "RoGetActivationFactory.null_out", 1, 1, 0 },
    };
    for (size_t i = 0; i < P12_N(af); i++) {
        P12_RO(af[i].id);
        P12_B(p12_id, pRoGetActivationFactory)
            void *o = NULL;
            HRESULT hr = pRoGetActivationFactory(af[i].cls == 2 ? real : af[i].cls ? none : NULL,
                                                 af[i].iid == 2 ? &p12_iid_bogus : &p12_iid_factory, af[i].out ? &o : NULL);
            P12_X("out=%d", o != NULL);
            p12_release(o);
            P12_HR(hr);
        P12_E;
    }
    P12_RO("RoActivateInstance.nonexistent");
    P12_B(p12_id, pRoActivateInstance)
        void *o = NULL;
        P12_HR(pRoActivateInstance(none, &o)); P12_X("out=%d", o != NULL);
    P12_E;
    P12_RO("RoActivateInstance.null_class");
    P12_B(p12_id, pRoActivateInstance)
        void *o = NULL;
        P12_HR(pRoActivateInstance(NULL, &o)); P12_X("out=%d", o != NULL);
    P12_E;
#undef P12_RO
    pWindowsDeleteString(none);
    pWindowsDeleteString(real);
    pRoUninitialize();
    pRoUninitialize();
    return 0;
}

static void p12_package(void)
{
    typedef LONG (WINAPI *lenbuf_t)(UINT32 *, void *);
    typedef LONG (WINAPI *hlenbuf_t)(HANDLE, UINT32 *, void *);
    static const char *const cur[] = { "GetCurrentPackageFullName", "GetCurrentPackageFamilyName",
        "GetCurrentPackageId", "GetCurrentApplicationUserModelId" };
    static const char *const prc[] = { "GetPackageFullName", "GetPackageFamilyName" };
    static const char *const cn[] = { "query", "buf", "null_len" };
    for (size_t i = 0; i < P12_N(cur); i++) for (int c = 0; c < 3; c++) {
        lenbuf_t fn = (lenbuf_t)p12_gpa("kernelbase.dll", cur[i]);
        snprintf(p12_id, sizeof(p12_id), "p12.winrt.%s.%s", cur[i], cn[c]);
        P12_B(p12_id, fn)
            UINT32 n = c == 1 ? 256 : 0;
            P12_HR(fn(c == 2 ? NULL : &n, c == 1 ? p12_buf : NULL)); P12_X("len=%u", (unsigned)n);
        P12_E;
    }
    for (size_t i = 0; i < P12_N(prc); i++) for (int c = 0; c < 2; c++) {
        hlenbuf_t fn = (hlenbuf_t)p12_gpa("kernelbase.dll", prc[i]);
        snprintf(p12_id, sizeof(p12_id), "p12.winrt.%s.%s", prc[i], c ? "bogus" : "self");
        P12_B(p12_id, fn)
            UINT32 n = 0;
            P12_HR(fn(c ? g_bogus_h : GetCurrentProcess(), &n, NULL)); P12_X("len=%u", (unsigned)n);
        P12_E;
    }
}

/* ========================================================== 3. volumes and file information */
static void p12_vol_names(void)
{
    static WCHAR b[512];
    static const struct { const char *id; const WCHAR *p; } dt[] = {
        { "c_root", L"C:\\" }, { "c_noslash", L"C:" }, { "q_nonexistent", L"Q:\\nonexistent\\" }, { "q_root", L"Q:\\" },
        { "subdir", L"C:\\Windows\\" }, { "subdir_noslash", L"C:\\Windows" }, { "win32_prefix", L"\\\\?\\C:\\" },
        { "digit", L"1:\\" },
    };
    for (size_t i = 0; i < P12_N(dt); i++) {
        snprintf(p12_id, sizeof(p12_id), "p12.vol.GetDriveTypeW.%s", dt[i].id);
        PROBE_BEGIN(p12_id) _ret = GetDriveTypeW(dt[i].p); if (_ret > DRIVE_NO_ROOT_DIR) P12_QUIET(); PROBE_END();
    }
    PROBE_BEGIN("p12.vol.GetLogicalDrives.c") _ret = (GetLogicalDrives() >> 2) & 1; PROBE_END();
    PROBE_BEGIN("p12.vol.GetLogicalDriveStringsW.query")
        DWORD n = GetLogicalDriveStringsW(0, NULL);
        _ret = n > 4 && (n - 1) % 4 == 0;
    PROBE_END();
    PROBE_BEGIN("p12.vol.GetLogicalDriveStringsW.small")
        DWORD n = GetLogicalDriveStringsW(2, b), q = GetLogicalDriveStringsW(0, NULL);
        _ret = n == q;
    PROBE_END();
    PROBE_BEGIN("p12.vol.GetLogicalDriveStringsW.valid")
        DWORD n = GetLogicalDriveStringsW(512, b), q = GetLogicalDriveStringsW(0, NULL);
        int c = 0;
        for (WCHAR *p = b; n && *p; p += wcslen(p) + 1) c |= !wcscmp(p, L"C:\\");
        _ret = c; P12_X("len_ok=%d", n + 1 == q);
    PROBE_END();

    static const struct { const char *id; const WCHAR *p; DWORD n; } vp[] = {
        { "deep", L"C:\\Windows\\System32", 64 }, { "root", L"C:\\", 64 }, { "nonexistent", L"C:\\p12none\\x", 64 },
        { "win32_prefix", L"\\\\?\\C:\\Windows", 64 }, { "no_drive", L"Q:\\foo", 64 },
        { "small", L"C:\\Windows", 2 }, { "exact", L"C:\\Windows", 4 }, { "zero", L"C:\\Windows", 0 },
    };
    for (size_t i = 0; i < P12_N(vp); i++) {
        snprintf(p12_id, sizeof(p12_id), "p12.vol.GetVolumePathNameW.%s", vp[i].id);
        PROBE_BEGIN(p12_id)
            b[0] = 0;
            _ret = P12_U(GetVolumePathNameW(vp[i].p, b, vp[i].n));
            if (_ret) { P12_X("%s", p12_a(b)); P12_QUIET(); }
        PROBE_END();
    }
    static const struct { const char *id; const WCHAR *p; DWORD n; } vm[] = {
        { "c_root", L"C:\\", 64 }, { "c_noslash", L"C:", 64 }, { "no_drive", L"Q:\\", 64 },
        { "not_mount", L"C:\\Windows\\", 64 }, { "small", L"C:\\", 10 },
    };
    for (size_t i = 0; i < P12_N(vm); i++) {
        snprintf(p12_id, sizeof(p12_id), "p12.vol.GetVolumeNameForMountPoint.%s", vm[i].id);
        PROBE_BEGIN(p12_id)
            b[0] = 0;
            _ret = P12_U(GetVolumeNameForVolumeMountPointW(vm[i].p, b, vm[i].n));
            if (_ret) { P12_X("pfx=%d len=%d", !wcsncmp(b, L"\\\\?\\Volume{", 11), (int)wcslen(b)); P12_QUIET(); }
        PROBE_END();
    }
    PROBE_BEGIN("p12.vol.FindFirstVolumeW.enum")
        HANDLE h = FindFirstVolumeW(b, 512);
        int n = 0, pfx = 1;
        DWORD e = GetLastError();
        if (h != INVALID_HANDLE_VALUE) {
            do { n++; pfx &= !wcsncmp(b, L"\\\\?\\Volume{", 11); } while (n < 256 && FindNextVolumeW(h, b, 512));
            e = GetLastError();
            _ret = P12_U(FindVolumeClose(h));
        }
        P12_X("found=%d pfx=%d", n >= 1, pfx);
        SetLastError(e);
    PROBE_END();
    PROBE_BEGIN("p12.vol.FindFirstVolumeW.small")
        HANDLE h = FindFirstVolumeW(b, 5);
        DWORD e = GetLastError();
        _ret = h != INVALID_HANDLE_VALUE;
        if (_ret) FindVolumeClose(h);
        SetLastError(e);
    PROBE_END();
}

static void p12_vol_files(void)
{
    static WCHAR path[MAX_PATH + 32], dir[MAX_PATH + 32], base[32];
    static HANDLE hf, hd;
    DWORD w;
    swprintf(base, P12_N(base), L"p12v_%lu.tmp", (unsigned long)GetCurrentProcessId());
    swprintf(path, P12_N(path), L"%ls\\%ls", g_tmp_dir, base);
    hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    swprintf(dir, P12_N(dir), L"%ls\\p12d_%lu", g_tmp_dir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    hd = CreateFileW(dir, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (hf == INVALID_HANDLE_VALUE || hd == INVALID_HANDLE_VALUE) {
        PROBE_BEGIN("p12.vol.files.setup_failed") PROBE_END();
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);
        DeleteFileW(path);
        RemoveDirectoryW(dir);
        return;
    }
    memset(p12_buf, 'x', 4096);
    WriteFile(hf, p12_buf, 4096, &w, NULL);

    /* FILE_INFO_BY_HANDLE_CLASS values (names per the SDK enum): file or directory, 1-byte buffer, bogus handle */
    static const struct { int c; const char *id; } cls[] = { { 0, "Basic" }, { 1, "Standard" }, { 2, "Name" }, { 4, "Disposition" },
        { 5, "Allocation" }, { 6, "EndOfFile" }, { 7, "Stream" }, { 8, "Compression" }, { 9, "AttributeTag" }, { 10, "IdBothDirectory" },
        { 13, "RemoteProtocol" }, { 15, "FullDirectoryRestart" }, { 17, "Alignment" }, { 18, "Id" }, { 20, "IdExtdDirectoryRestart" }, { 99, "invalid" } };
    for (size_t k = 0; k < P12_N(cls); k++) {
        const int c = cls[k].c;
        const int isdir = c == 10 || c == 15 || c == 20;
        for (int m = 0; m < 3; m++) {
            static const char *const mn[] = { "full", "small", "bogus" };
            HANDLE h = m == 2 ? g_bogus_h : isdir ? hd : hf;
            snprintf(p12_id, sizeof(p12_id), "p12.vol.GetFileInfoEx.%02d_%s.%s", c, cls[k].id, mn[m]);
            PROBE_BEGIN(p12_id)
                memset(p12_buf, 0, 4096);
                _ret = P12_U(GetFileInformationByHandleEx(h, (FILE_INFO_BY_HANDLE_CLASS)c, p12_buf, m == 1 ? 1 : sizeof(p12_buf)));
                if (_ret) {
                    const DWORD *d = (const DWORD *)p12_buf;
                    const BYTE *by = (const BYTE *)p12_buf;
                    const WCHAR *nm = (const WCHAR *)(by + 4);
                    switch (c) {
                    case 1: P12_X("eof=%lu links=%lu del=%u dir=%u", (unsigned long)d[2], (unsigned long)d[4], by[20], by[21]); break;
                    case 2: P12_X("tail=%d", p12_ends(nm, d[0] / 2, base)); break;
                    case 7: P12_X("next=%lu nlen=%lu size=%lu %s", (unsigned long)d[0], (unsigned long)d[1],
                                  (unsigned long)d[2], p12_a((const WCHAR *)(by + 24))); break;
                    case 8: P12_X("fmt=%u", *(const WORD *)(by + 8)); break;
                    case 9: P12_X("tag=0x%lx dir=%d", (unsigned long)d[1], (d[0] & FILE_ATTRIBUTE_DIRECTORY) != 0); break;
                    case 18: P12_X("nz=%d", d[2] || d[3] || d[4] || d[5]); break;
                    default: break;
                    }
                }
            PROBE_END();
        }
    }
    PROBE_BEGIN("p12.vol.GetFileInfoEx.null_buf") _ret = P12_U(GetFileInformationByHandleEx(hf, (FILE_INFO_BY_HANDLE_CLASS)0, NULL, 40)); PROBE_END();
    PROBE_BEGIN("p12.vol.GetFileInfoEx.dir_class_on_file")
        _ret = P12_U(GetFileInformationByHandleEx(hf, (FILE_INFO_BY_HANDLE_CLASS)10, p12_buf, sizeof(p12_buf)));
    PROBE_END();

    /* FSCTL_QUERY_ALLOCATED_RANGES: dense 4 KB file, then sparse with two allocated 64 KB units */
    static const struct { const char *id; LONGLONG off; DWORD in, out; } qr[] = {
        { "valid", 0, 16, 4096 }, { "out0", 0, 16, 0 }, { "out8", 0, 16, 8 }, { "in0", 0, 0, 4096 },
        { "neg_off", -1, 16, 4096 }, { "past_eof", 0x100000, 16, 4096 },
        { "sparse", 0, 16, 4096 }, { "sparse_more", 0, 16, 16 },
    };
    for (size_t i = 0; i < P12_N(qr); i++) {
        if (i == 6) {
            LARGE_INTEGER p;
            DeviceIoControl(hf, 0x900C4 /* FSCTL_SET_SPARSE */, NULL, 0, NULL, 0, &w, NULL);
            p.QuadPart = 0x200000; SetFilePointerEx(hf, p, NULL, FILE_BEGIN); SetEndOfFile(hf);
            p.QuadPart = 0x100000; SetFilePointerEx(hf, p, NULL, FILE_BEGIN); WriteFile(hf, "y", 1, &w, NULL);
        }
        snprintf(p12_id, sizeof(p12_id), "p12.vol.FsctlQueryAllocatedRanges.%s", qr[i].id);
        PROBE_BEGIN(p12_id)
            LONGLONG in[2]; DWORD n = 0xAA;
            in[0] = qr[i].off; in[1] = 0x200000;
            memset(p12_buf, 0, 4096);
            _ret = P12_U(DeviceIoControl(hf, 0x940CF, in, qr[i].in, p12_buf, qr[i].out, &n, NULL));
            DWORD e = GetLastError();
            P12_X("n=%lu r0=%lx+%lx r1=%lx+%lx", (unsigned long)n, (unsigned long)p12_buf[0], (unsigned long)p12_buf[1],
                  (unsigned long)p12_buf[2], (unsigned long)p12_buf[3]);
            SetLastError(e);
        PROBE_END();
    }
    static const struct { const char *id; DWORD code; int h; DWORD in, out; } io[] = {
        { "get_reparse.file", 0x900A8, 0, 0, 4096 }, { "get_reparse.dir", 0x900A8, 1, 0, 4096 },
        { "get_reparse.out0", 0x900A8, 0, 0, 0 },    { "get_reparse.bogus", 0x900A8, 2, 0, 4096 },
        { "storage_query.file", 0x2D1400, 0, 12, 4096 },
        { "storage_query.bogus", 0x2D1400, 2, 12, 4096 },
    };
    for (size_t i = 0; i < P12_N(io); i++) {
        snprintf(p12_id, sizeof(p12_id), "p12.vol.DeviceIoControl.%s", io[i].id);
        PROBE_BEGIN(p12_id)
            BYTE in[16] = { 0 }; DWORD n = 0xAA;
            _ret = P12_U(DeviceIoControl(io[i].h == 2 ? g_bogus_h : io[i].h ? hd : hf, io[i].code, io[i].in ? in : NULL,
                                         io[i].in, io[i].out ? p12_buf : NULL, io[i].out, &n, NULL));
            P12_X("n=%lu", (unsigned long)n);
        PROBE_END();
    }
    CloseHandle(hd);
    CloseHandle(hf);
    DeleteFileW(path);
    RemoveDirectoryW(dir);
}

/* ========================================================== 4. timers, affinity, names, throttling */
static int p12_apc_hits;
static void CALLBACK p12_apc(void *ctx, DWORD lo, DWORD hi) { (void)ctx; (void)lo; (void)hi; p12_apc_hits++; }

static void p12_time_timers(void)
{
    static HANDLE t;
    static const DWORD flags[] = { 0, 1, 2, 3, 4, 0xff };
    for (size_t i = 0; i < P12_N(flags); i++) {
        snprintf(p12_id, sizeof(p12_id), "p12.time.CreateWaitableTimerExW.flags%lx", (unsigned long)flags[i]);
        PROBE_BEGIN(p12_id)
            HANDLE h = CreateWaitableTimerExW(NULL, NULL, flags[i], TIMER_ALL_ACCESS);
            _ret = h != NULL;
            DWORD e = GetLastError();
            if (h) CloseHandle(h);
            SetLastError(e);
        PROBE_END();
    }
    /* fire: 1 ms, then whether the handle is still signalled (manual) or consumed (auto) */
    static const struct { const char *id; DWORD fl; LONG period; } fire[] = {
        { "auto", 0, 0 }, { "manual", 1, 0 }, { "highres_auto", 2, 0 }, { "highres_manual", 3, 0 }, { "periodic", 0, 1 },
    };
    for (size_t i = 0; i < P12_N(fire); i++) {
        t = CreateWaitableTimerExW(NULL, NULL, fire[i].fl, TIMER_ALL_ACCESS);
        snprintf(p12_id, sizeof(p12_id), "p12.time.SetWaitableTimerEx.fire_%s", fire[i].id);
        PROBE_BEGIN(p12_id)
            LARGE_INTEGER due; due.QuadPart = -10000;
            _ret = P12_U(SetWaitableTimerEx(t, &due, fire[i].period, NULL, NULL, NULL, 0));
            DWORD e = GetLastError();
            DWORD a = WaitForSingleObject(t, 3000), b = WaitForSingleObject(t, fire[i].period ? 3000 : 0);
            P12_X("w1=0x%lx w2=0x%lx", (unsigned long)a, (unsigned long)b);
            SetLastError(e);
        PROBE_END();
        if (t) CloseHandle(t);
    }
    t = CreateWaitableTimerExW(NULL, NULL, 0, TIMER_ALL_ACCESS);
    PROBE_BEGIN("p12.time.SetWaitableTimerEx.neg_period")
        LARGE_INTEGER due; due.QuadPart = -10000;
        _ret = P12_U(SetWaitableTimerEx(t, &due, -1, NULL, NULL, NULL, 0));
    PROBE_END();
    PROBE_BEGIN("p12.time.SetWaitableTimerEx.bogus")
        LARGE_INTEGER due; due.QuadPart = -10000;
        _ret = P12_U(SetWaitableTimerEx(g_bogus_h, &due, 0, NULL, NULL, NULL, 0));
    PROBE_END();
    PROBE_BEGIN("p12.time.SetWaitableTimerEx.apc")
        LARGE_INTEGER due; due.QuadPart = -10000;
        SleepEx(0, TRUE); /* drain APCs of earlier passes */
        p12_apc_hits = 0;
        SetLastError(GLE_SENTINEL);
        _ret = P12_U(SetWaitableTimerEx(t, &due, 0, p12_apc, NULL, NULL, 0));
        DWORD e = GetLastError(), s = SleepEx(3000, TRUE);
        P12_X("sleep=0x%lx hits=%d", (unsigned long)s, p12_apc_hits);
        SetLastError(e);
    PROBE_END();
    PROBE_BEGIN("p12.time.CancelWaitableTimer.armed")
        LARGE_INTEGER due; due.QuadPart = -100000000LL;
        SetWaitableTimerEx(t, &due, 0, NULL, NULL, NULL, 0);
        _ret = P12_U(CancelWaitableTimer(t));
        P12_X("w=0x%lx", (unsigned long)WaitForSingleObject(t, 0));
    PROBE_END();
    PROBE_BEGIN("p12.time.CancelWaitableTimer.idle") _ret = P12_U(CancelWaitableTimer(t)); PROBE_END();
    PROBE_BEGIN("p12.time.CancelWaitableTimer.bogus") _ret = P12_U(CancelWaitableTimer(g_bogus_h)); PROBE_END();
    CloseHandle(t);
}

static void p12_time_threads(void)
{
    P12_FN(HRESULT, "kernelbase.dll", SetThreadDescription, HANDLE, const WCHAR *);
    P12_FN(HRESULT, "kernelbase.dll", GetThreadDescription, HANDLE, WCHAR **);
    HANDLE me = GetCurrentThread();
    static const struct { const char *id; const WCHAR *s; } nm[] = { { "set", L"TitaniaP12" }, { "unicode", L"\x00e4\x20ac" }, { "clear", L"" } };
    for (size_t i = 0; i < P12_N(nm); i++) {
        snprintf(p12_id, sizeof(p12_id), "p12.time.ThreadDescription.%s", nm[i].id);
        P12_B(p12_id, pSetThreadDescription && pGetThreadDescription)
            WCHAR *w = NULL;
            HRESULT hr = pSetThreadDescription(me, nm[i].s), hg = pGetThreadDescription(me, &w);
            P12_X("get=0x%lx eq=%d", (unsigned long)hg, w && !wcscmp(w, nm[i].s));
            LocalFree(w);
            P12_HR(hr);
        P12_E;
    }
    P12_B("p12.time.SetThreadDescription.bogus", pSetThreadDescription) P12_HR(pSetThreadDescription(g_bogus_h, L"x")); P12_E;
    P12_B("p12.time.SetThreadDescription.process_handle", pSetThreadDescription) P12_HR(pSetThreadDescription(GetCurrentProcess(), L"x")); P12_E;
    P12_B("p12.time.SetThreadDescription.null", pSetThreadDescription) P12_HR(pSetThreadDescription(me, NULL)); P12_E;
    P12_B("p12.time.GetThreadDescription.bogus", pGetThreadDescription)
        WCHAR *w = NULL;
        P12_HR(pGetThreadDescription(g_bogus_h, &w)); P12_X("out=%d", w != NULL);
    P12_E;

    static const int prio[] = { 1, -1, 2, -2, 15, -15, 3, 99, 0 };
    for (size_t i = 0; i < P12_N(prio); i++) {
        snprintf(p12_id, sizeof(p12_id), "p12.time.SetThreadPriority.%d", prio[i]);
        PROBE_BEGIN(p12_id)
            _ret = P12_U(SetThreadPriority(me, prio[i]));
            P12_X("get=%d", GetThreadPriority(me));
        PROBE_END();
    }
    PROBE_BEGIN("p12.time.SetThreadPriority.bogus") _ret = P12_U(SetThreadPriority(g_bogus_h, 0)); PROBE_END();
    PROBE_BEGIN("p12.time.GetThreadPriority.bogus") _ret = P12_U(GetThreadPriority(g_bogus_h)); PROBE_END();

    PROBE_BEGIN("p12.time.GetProcessAffinityMask.self")
        DWORD_PTR p = 0, s = 0;
        _ret = P12_U(GetProcessAffinityMask(GetCurrentProcess(), &p, &s));
        P12_X("nz=%d subset=%d", p != 0, !(p & ~s));
    PROBE_END();
    PROBE_BEGIN("p12.time.GetProcessAffinityMask.bogus")
        DWORD_PTR p = 0, s = 0;
        _ret = P12_U(GetProcessAffinityMask(g_bogus_h, &p, &s));
    PROBE_END();
    PROBE_BEGIN("p12.time.SetThreadAffinityMask.zero") _ret = SetThreadAffinityMask(me, 0) != 0; PROBE_END();
    PROBE_BEGIN("p12.time.SetThreadAffinityMask.one_restore")
        DWORD_PTR p = 0, s = 0, old, back;
        GetProcessAffinityMask(GetCurrentProcess(), &p, &s);
        old = SetThreadAffinityMask(me, p & (~p + 1));
        back = SetThreadAffinityMask(me, p);
        _ret = old == p; P12_X("back=%d", back == (p & (~p + 1)));
    PROBE_END();
    PROBE_BEGIN("p12.time.SetThreadIdealProcessor.query") _ret = SetThreadIdealProcessor(me, MAXIMUM_PROCESSORS) < MAXIMUM_PROCESSORS; PROBE_END();
    PROBE_BEGIN("p12.time.SetThreadIdealProcessor.invalid") _ret = P12_U(SetThreadIdealProcessor(me, 0xff)); PROBE_END();

    static const struct { const char *id; WORD g; BYTE n, r; int bogus; } ip[] = {
        { "valid", 0, 0, 0, 0 }, { "bad_group", 99, 0, 0, 0 }, { "reserved", 0, 0, 1, 0 }, { "bogus", 0, 0, 0, 1 },
    };
    for (size_t i = 0; i < P12_N(ip); i++) {
        snprintf(p12_id, sizeof(p12_id), "p12.time.SetThreadIdealProcessorEx.%s", ip[i].id);
        PROBE_BEGIN(p12_id)
            PROCESSOR_NUMBER pn, g;
            memset(&pn, 0, sizeof(pn)); memset(&g, 0xff, sizeof(g));
            pn.Group = ip[i].g; pn.Number = ip[i].n; pn.Reserved = ip[i].r;
            _ret = P12_U(SetThreadIdealProcessorEx(ip[i].bogus ? g_bogus_h : me, &pn, NULL));
            DWORD e = GetLastError();
            GetThreadIdealProcessorEx(me, &g);
            P12_X("get=%u.%u", g.Group, g.Number);
            SetLastError(e);
        PROBE_END();
    }
    static GROUP_AFFINITY ga0;
    GetThreadGroupAffinity(me, &ga0);
    PROBE_BEGIN("p12.time.GetThreadGroupAffinity.self")
        GROUP_AFFINITY ga; memset(&ga, 0xff, sizeof(ga));
        _ret = P12_U(GetThreadGroupAffinity(me, &ga));
        P12_X("grp=%u nz=%d rsv=%u", ga.Group, ga.Mask != 0, ga.Reserved[0]);
    PROBE_END();
    PROBE_BEGIN("p12.time.GetThreadGroupAffinity.bogus")
        GROUP_AFFINITY ga;
        _ret = P12_U(GetThreadGroupAffinity(g_bogus_h, &ga));
    PROBE_END();
    for (int c = 0; c < 5; c++) {
        static const char *const cn[] = { "same", "bad_group", "reserved", "zero_mask", "bogus" };
        snprintf(p12_id, sizeof(p12_id), "p12.time.SetThreadGroupAffinity.%s", cn[c]);
        PROBE_BEGIN(p12_id)
            GROUP_AFFINITY ga = ga0;
            if (c == 1) ga.Group = 99;
            if (c == 2) ga.Reserved[0] = 1;
            if (c == 3) ga.Mask = 0;
            _ret = P12_U(SetThreadGroupAffinity(c == 4 ? g_bogus_h : me, &ga, NULL));
        PROBE_END();
    }

    /* classes: thread 0 memory priority, 3 power throttling, 4 is past PowerThrottling; process 0, 4.
       Values are {Version, ControlMask, StateMask}; the first ULONG doubles as the memory priority. */
    static const struct { const char *id; int proc, cls; DWORD len; ULONG v[3]; int bogus; } in[] = {
        { "thread.mem_low", 0, 0, 4, { 2, 0, 0 }, 0 },          { "thread.mem_normal", 0, 0, 4, { 5, 0, 0 }, 0 },
        { "thread.mem_bad", 0, 0, 4, { 6, 0, 0 }, 0 },          { "thread.mem_size", 0, 0, 8, { 5, 0, 0 }, 0 },
        { "thread.mem_bogus", 0, 0, 4, { 5, 0, 0 }, 1 },        { "thread.power_on", 0, 3, 12, { 1, 1, 1 }, 0 },
        { "thread.power_reset", 0, 3, 12, { 1, 0, 0 }, 0 },     { "thread.power_version", 0, 3, 12, { 2, 1, 1 }, 0 },
        { "thread.power_mask", 0, 3, 12, { 1, 0x80, 0 }, 0 },  
        { "thread.power_size", 0, 3, 4, { 1, 1, 1 }, 0 },       { "thread.class4", 0, 4, 12, { 1, 1, 1 }, 0 },
        { "thread.class99", 0, 99, 4, { 0, 0, 0 }, 0 },
        { "process.mem_normal", 1, 0, 4, { 5, 0, 0 }, 0 },      { "process.mem_bad", 1, 0, 4, { 6, 0, 0 }, 0 },
               { "process.power_on", 1, 4, 12, { 1, 1, 0 }, 0 },
        { "process.power_reset", 1, 4, 12, { 1, 0, 0 }, 0 },    { "process.power_version", 1, 4, 12, { 2, 1, 0 }, 0 },
        { "process.power_mask", 1, 4, 12, { 1, 0x80, 0 }, 0 },  { "process.class99", 1, 99, 4, { 0, 0, 0 }, 0 },
        { "process.bogus", 1, 4, 12, { 1, 0, 0 }, 1 },
    };
    P12_FN(BOOL, "kernelbase.dll", SetThreadInformation, HANDLE, int, void *, DWORD);
    P12_FN(BOOL, "kernelbase.dll", GetThreadInformation, HANDLE, int, void *, DWORD);
    P12_FN(BOOL, "kernelbase.dll", SetProcessInformation, HANDLE, int, void *, DWORD);
    P12_FN(BOOL, "kernelbase.dll", GetProcessInformation, HANDLE, int, void *, DWORD);
    for (size_t i = 0; i < P12_N(in); i++) {
        snprintf(p12_id, sizeof(p12_id), "p12.time.SetInformation.%s", in[i].id);
        P12_B(p12_id, in[i].proc ? pSetProcessInformation : pSetThreadInformation)
            ULONG v[3];
            memcpy(v, in[i].v, sizeof(v));
            _ret = P12_U((in[i].proc ? pSetProcessInformation : pSetThreadInformation)(
                in[i].bogus ? g_bogus_h : in[i].proc ? GetCurrentProcess() : me, in[i].cls, v, in[i].len));
        P12_E;
    }
    static const struct { const char *id; int proc, cls; DWORD len; } gi[] = {
        { "thread.mem", 0, 0, 4 }, { "thread.mem_size", 0, 0, 1 }, { "thread.power", 0, 3, 12 }, { "thread.class99", 0, 99, 4 },
        { "process.mem", 1, 0, 4 }, { "process.power", 1, 4, 12 },
    };
    for (size_t i = 0; i < P12_N(gi); i++) {
        snprintf(p12_id, sizeof(p12_id), "p12.time.GetInformation.%s", gi[i].id);
        P12_B(p12_id, gi[i].proc ? pGetProcessInformation : pGetThreadInformation)
            ULONG v[3] = { gi[i].len == 12 ? 1 : 0, 0, 0 }; /* throttling: Version is an input */
            _ret = P12_U((gi[i].proc ? pGetProcessInformation : pGetThreadInformation)(
                gi[i].proc ? GetCurrentProcess() : me, gi[i].cls, v, gi[i].len));
            P12_X("v=%lu,%lu,%lu", (unsigned long)v[0], (unsigned long)v[1], (unsigned long)v[2]);
        P12_E;
    }

    P12_FN(HANDLE, "avrt.dll", AvSetMmThreadCharacteristicsW, const WCHAR *, DWORD *);
    P12_FN(BOOL, "avrt.dll", AvRevertMmThreadCharacteristics, HANDLE);
    P12_FN(BOOL, "avrt.dll", AvSetMmThreadPriority, HANDLE, int);
    static const struct { const char *id; const WCHAR *s; DWORD idx; } av[] = {
        { "games", L"Games", 0 }, { "pro_audio", L"Pro Audio", 0 }, { "invalid", L"P12NoTask", 0 },
    };
    for (size_t i = 0; i < P12_N(av); i++) {
        snprintf(p12_id, sizeof(p12_id), "p12.time.AvSetMmThreadCharacteristics.%s", av[i].id);
        P12_B(p12_id, pAvSetMmThreadCharacteristicsW && pAvRevertMmThreadCharacteristics && pAvSetMmThreadPriority)
            DWORD idx = av[i].idx;
            HANDLE h = pAvSetMmThreadCharacteristicsW(av[i].s, &idx);
            DWORD e = GetLastError();
            _ret = h != NULL;
            if (h) {
                BOOL p = pAvSetMmThreadPriority(h, 1);
                P12_X("idx=%d prio=%d revert=%d", idx != 0, p, pAvRevertMmThreadCharacteristics(h));
            }
            SetLastError(h ? GLE_SENTINEL : e);
        P12_E;
    }
    P12_B("p12.time.AvRevertMmThreadCharacteristics.null", pAvRevertMmThreadCharacteristics)
        _ret = P12_U(pAvRevertMmThreadCharacteristics(NULL));
    P12_E;
}

/* ========================================================== 5. keyboard layouts, dead keys, IME */
static void p12_kbd_layout(void)
{
    const HKL old = GetKeyboardLayout(0);
    PROBE_BEGIN("p12.kbd.GetKeyboardLayout.self") _ret = GetKeyboardLayout(0) != NULL; PROBE_END();
    PROBE_BEGIN("p12.kbd.GetKeyboardLayout.bad_tid") _ret = GetKeyboardLayout(0xfffffff0u) != NULL; PROBE_END();
    PROBE_BEGIN("p12.kbd.GetKeyboardLayoutList.count") _ret = GetKeyboardLayoutList(0, NULL) >= 1; PROBE_END();
    PROBE_BEGIN("p12.kbd.GetKeyboardLayoutList.contains_current")
        HKL l[32]; int c = 0, n = GetKeyboardLayoutList(32, l);
        for (int i = 0; i < n; i++) c |= l[i] == old;
        _ret = c;
    PROBE_END();
    PROBE_BEGIN("p12.kbd.GetKeyboardLayoutNameW.self")
        WCHAR n[KL_NAMELENGTH] = L""; int hex = 1;
        _ret = P12_U(GetKeyboardLayoutNameW(n));
        for (int i = 0; n[i]; i++) hex &= (n[i] >= '0' && n[i] <= '9') || (n[i] >= 'A' && n[i] <= 'F') || (n[i] >= 'a' && n[i] <= 'f');
        P12_X("len=%d hex=%d", (int)wcslen(n), hex);
    PROBE_END();
    PROBE_BEGIN("p12.kbd.GetKeyboardLayoutNameW.null") _ret = P12_U(GetKeyboardLayoutNameW(NULL)); PROBE_END();

    /* US layout for the key probes, whatever the host uses. Both loaded layouts go again unless they were there before. */
    HKL l[32];
    const int n = GetKeyboardLayoutList(32, l);
    const HKL us = LoadKeyboardLayoutW(L"00000409", KLF_NOTELLSHELL);
    ActivateKeyboardLayout(us, 0);

    static const struct { const char *id; UINT c, t; } mv[] = {
        { "A.vsc", 'A', 0 }, { "A.char", 'A', 2 }, { "A.vsc_ex", 'A', 4 },
        { "RETURN.vsc", VK_RETURN, 0 }, { "RETURN.char", VK_RETURN, 2 }, { "LSHIFT.vsc", VK_LSHIFT, 0 },
        { "RSHIFT.vsc", VK_RSHIFT, 0 },
        { "RCONTROL.vsc_ex", VK_RCONTROL, 4 },
        { "sc1e.vk", 0x1e, 1 }, { "sc1c.vk", 0x1c, 1 }, { "sc2a.vk", 0x2a, 1 }, { "sc36.vk", 0x36, 1 },
        { "sc2a.vk_ex", 0x2a, 3 }, { "sc36.vk_ex", 0x36, 3 }, { "sce01d.vk_ex", 0xe01d, 3 },
        { "A.type99", 'A', 99 },
    };
    for (size_t i = 0; i < P12_N(mv); i++) {
        snprintf(p12_id, sizeof(p12_id), "p12.kbd.MapVirtualKeyW.%s", mv[i].id);
        PROBE_BEGIN(p12_id)
            _ret = MapVirtualKeyExW(mv[i].c, mv[i].t, us);
            P12_X("ex_eq=%d", MapVirtualKeyW(mv[i].c, mv[i].t) == _ret);
        PROBE_END();
    }
    static const struct { const char *id; WCHAR c; } vs[] = {
        { "a", L'a' }, { "A", L'A' }, { "1", L'1' }, { "cr", L'\r' }, { "tab", L'\t' }, { "space", L' ' }, { "cjk", 0x4e2d },
    };
    for (size_t i = 0; i < P12_N(vs); i++) {
        snprintf(p12_id, sizeof(p12_id), "p12.kbd.VkKeyScanW.%s", vs[i].id);
        PROBE_BEGIN(p12_id)
            SHORT r = VkKeyScanExW(vs[i].c, us);
            _ret = (USHORT)r;
            P12_X("ex_eq=%d", VkKeyScanW(vs[i].c) == r);
        PROBE_END();
    }
    static const struct { const char *id; LONG lp; int n; } kn[] = {
        { "A", 0x1e << 16, 64 }, { "enter", 0x1c << 16, 64 }, { "buf0", 0x1e << 16, 0 }, { "enter_buf3", 0x1c << 16, 3 },
        { "rctrl", (0x1d << 16) | (1 << 24), 64 }, { "rshift_dontcare", (0x36 << 16) | (1 << 25), 64 },
    };
    for (size_t i = 0; i < P12_N(kn); i++) {
        snprintf(p12_id, sizeof(p12_id), "p12.kbd.GetKeyNameTextW.%s", kn[i].id);
        PROBE_BEGIN(p12_id)
            WCHAR n[64] = L"";
            _ret = P12_U(GetKeyNameTextW(kn[i].lp, n, kn[i].n));
            P12_X("%s", p12_a(n));
        PROBE_END();
    }
    /* mods: 1 shift, 2 ctrl, 4 caps toggle, 8 alt */
    static const struct { const char *id; UINT vk, sc; int mods, n; UINT fl; } tu[] = {
        { "A", 'A', 0x1e, 0, 8, 0 }, { "A_shift", 'A', 0x1e, 1, 8, 0 }, { "A_ctrl", 'A', 0x1e, 2, 8, 0 },
        { "A_caps", 'A', 0x1e, 4, 8, 0 }, { "A_caps_shift", 'A', 0x1e, 5, 8, 0 }, { "A_keyup", 'A', 0x801e, 0, 8, 0 },
        { "A_nochange", 'A', 0x1e, 0, 8, 4 }, { "return", VK_RETURN, 0x1c, 0, 8, 0 }, { "escape", VK_ESCAPE, 1, 0, 8, 0 },
        { "space", VK_SPACE, 0x39, 0, 8, 0 }, { "F1", VK_F1, 0x3b, 0, 8, 0 }, { "A_buf0", 'A', 0x1e, 0, 0, 0 },
        { "vk1ff", 0x1ff, 0, 0, 8, 0 },
    };
    for (size_t i = 0; i < P12_N(tu); i++) {
        snprintf(p12_id, sizeof(p12_id), "p12.kbd.ToUnicode.%s", tu[i].id);
        PROBE_BEGIN(p12_id)
            BYTE st[256] = { 0 }; WCHAR o[16] = { 0 }, x[16] = { 0 };
            if (tu[i].mods & 1) st[VK_SHIFT] = 0x80;
            if (tu[i].mods & 2) st[VK_CONTROL] = 0x80;
            if (tu[i].mods & 4) st[VK_CAPITAL] = 1;
            int r = ToUnicodeEx(tu[i].vk, tu[i].sc, st, o, tu[i].n, tu[i].fl, us);
            int rx = ToUnicode(tu[i].vk, tu[i].sc, st, x, tu[i].n, tu[i].fl);
            _ret = P12_U(r);
            P12_X("%04x %04x ex_eq=%d", (unsigned)o[0], (unsigned)o[1], r == rx && o[0] == x[0]);
        PROBE_END();
    }

    static const int ks[] = { VK_F24, 256, 999, -1 };
    for (size_t i = 0; i < P12_N(ks); i++) {
        snprintf(p12_id, sizeof(p12_id), "p12.kbd.GetKeyState.vk%d", ks[i]);
        PROBE_BEGIN(p12_id) _ret = (USHORT)GetKeyState(ks[i]); PROBE_END();
        snprintf(p12_id, sizeof(p12_id), "p12.kbd.GetAsyncKeyState.vk%d", ks[i]);
        PROBE_BEGIN(p12_id) _ret = (USHORT)GetAsyncKeyState(ks[i]); PROBE_END();
    }
    PROBE_BEGIN("p12.kbd.GetKeyboardState.null") _ret = P12_U(GetKeyboardState(NULL)); PROBE_END();
    PROBE_BEGIN("p12.kbd.SetKeyboardState.roundtrip")
        BYTE old[256], st[256], got[256] = { 0 };
        _ret = P12_U(GetKeyboardState(old));
        memcpy(st, old, 256); st[VK_F24] = 0x81;
        BOOL set = SetKeyboardState(st);
        GetKeyboardState(got);
        SHORT gk = GetKeyState(VK_F24);
        SetKeyboardState(old);
        P12_X("set=%d arr=0x%x gks=0x%x", set, got[VK_F24], (unsigned)(USHORT)gk);
    PROBE_END();

    /* German layout: dead circumflex on VK_OEM_5 */
    const HKL de = LoadKeyboardLayoutW(L"00000407", KLF_NOTELLSHELL);
    PROBE_BEGIN("p12.kbd.de.LoadKeyboardLayoutW") _ret = LOWORD((uintptr_t)de); PROBE_END();
    PROBE_BEGIN("p12.kbd.de.MapVirtualKeyExW.oem5_char") _ret = MapVirtualKeyExW(VK_OEM_5, 2, de); PROBE_END();
    PROBE_BEGIN("p12.kbd.de.MapVirtualKeyExW.sc15_vk") _ret = MapVirtualKeyExW(0x15, 1, de); PROBE_END();
    PROBE_BEGIN("p12.kbd.de.VkKeyScanExW.adiaeresis") _ret = (USHORT)VkKeyScanExW(0xe4, de); PROBE_END();
    PROBE_BEGIN("p12.kbd.de.VkKeyScanExW.at") _ret = (USHORT)VkKeyScanExW(L'@', de); PROBE_END();
    static const struct { const char *id; UINT vk, sc, fl; } dk[] = {
        { "dead", 0, 0, 0 }, { "dead_A", 'A', 0x1e, 0 }, { "dead_space", VK_SPACE, 0x39, 0 },
        { "dead_X", 'X', 0x2d, 0 }, { "dead_dead", VK_OEM_5, 0x29, 0 }, { "dead_nochange_A", 'A', 0x1e, 4 },
    };
    for (size_t i = 0; i < P12_N(dk); i++) {
        snprintf(p12_id, sizeof(p12_id), "p12.kbd.de.ToUnicodeEx.%s", dk[i].id);
        PROBE_BEGIN(p12_id)
            BYTE st[256] = { 0 }; WCHAR o[16] = { 0 }; int r, r2 = 0;
            r = ToUnicodeEx(VK_OEM_5, 0x29, st, o, 8, dk[i].fl, de);
            if (dk[i].vk) { o[0] = o[1] = 0; r2 = ToUnicodeEx(dk[i].vk, dk[i].sc, st, o, 8, 0, de); }
            _ret = P12_U(r);
            P12_X("r2=%d %04x %04x", r2, (unsigned)o[0], (unsigned)o[1]);
            for (int k = 0; k < 2; k++) ToUnicodeEx(VK_SPACE, 0x39, st, o, 8, 0, de); /* flush dead state */
        PROBE_END();
    }
    PROBE_BEGIN("p12.kbd.de.ToUnicodeEx.altgr_q")
        BYTE st[256] = { 0 }; WCHAR o[16] = { 0 };
        st[VK_CONTROL] = st[VK_MENU] = 0x80;
        _ret = P12_U(ToUnicodeEx('Q', 0x10, st, o, 8, 0, de)); P12_X("%04x", (unsigned)o[0]);
    PROBE_END();
    ActivateKeyboardLayout(old, 0);
    int had_us = 0, had_de = 0;
    for (int i = 0; i < n; i++) { had_us |= l[i] == us; had_de |= l[i] == de; }
    if (us && !had_us) UnloadKeyboardLayout(us);
    if (de && !had_de) UnloadKeyboardLayout(de);
}

static void p12_kbd_imm(void)
{
    P12_FN(HANDLE, "imm32.dll", ImmCreateContext, void);
    P12_FN(BOOL, "imm32.dll", ImmDestroyContext, HANDLE);
    P12_FN(HANDLE, "imm32.dll", ImmAssociateContext, HWND, HANDLE);
    P12_FN(HANDLE, "imm32.dll", ImmGetContext, HWND);
    P12_FN(BOOL, "imm32.dll", ImmReleaseContext, HWND, HANDLE);
    P12_FN(BOOL, "imm32.dll", ImmGetOpenStatus, HANDLE);
    P12_FN(BOOL, "imm32.dll", ImmSetOpenStatus, HANDLE, BOOL);
    P12_FN(BOOL, "imm32.dll", ImmGetConversionStatus, HANDLE, DWORD *, DWORD *);
    P12_FN(BOOL, "imm32.dll", ImmSetConversionStatus, HANDLE, DWORD, DWORD);
    P12_FN(LONG, "imm32.dll", ImmGetCompositionStringW, HANDLE, DWORD, void *, DWORD);
    P12_FN(BOOL, "imm32.dll", ImmIsIME, HKL);
    static HANDLE ctx, def;
    static HWND wnd;
    wnd = CreateWindowExW(0, L"STATIC", L"p12", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
    PROBE_BEGIN("p12.kbd.imm.window") _ret = wnd != NULL; P12_QUIET(); PROBE_END();
    P12_B("p12.kbd.imm.CreateContext", pImmCreateContext) ctx = pImmCreateContext(); _ret = ctx != NULL; P12_E;
    P12_B("p12.kbd.imm.GetOpenStatus.fresh", pImmGetOpenStatus) _ret = P12_U(pImmGetOpenStatus(ctx)); P12_E;
    P12_B("p12.kbd.imm.SetOpenStatus.open", pImmSetOpenStatus && pImmGetOpenStatus)
        _ret = P12_U(pImmSetOpenStatus(ctx, TRUE)); P12_X("get=%d", pImmGetOpenStatus(ctx));
    P12_E;
    P12_B("p12.kbd.imm.SetOpenStatus.close", pImmSetOpenStatus && pImmGetOpenStatus)
        _ret = P12_U(pImmSetOpenStatus(ctx, FALSE)); P12_X("get=%d", pImmGetOpenStatus(ctx));
    P12_E;
    P12_B("p12.kbd.imm.SetOpenStatus.bogus", pImmSetOpenStatus) _ret = P12_U(pImmSetOpenStatus(g_bogus_h, TRUE)); P12_E;
    P12_B("p12.kbd.imm.GetConversionStatus.fresh", pImmGetConversionStatus)
        DWORD c = 0xAA, s = 0xAA;
        _ret = P12_U(pImmGetConversionStatus(ctx, &c, &s)); P12_X("c=0x%lx s=0x%lx", (unsigned long)c, (unsigned long)s);
    P12_E;
    P12_B("p12.kbd.imm.SetConversionStatus.roundtrip", pImmSetConversionStatus && pImmGetConversionStatus)
        DWORD c = 0xAA, s = 0xAA;
        _ret = P12_U(pImmSetConversionStatus(ctx, 0x11, 0)); pImmGetConversionStatus(ctx, &c, &s);
        P12_X("c=0x%lx s=0x%lx", (unsigned long)c, (unsigned long)s);
    P12_E;
    P12_B("p12.kbd.imm.GetConversionStatus.bogus", pImmGetConversionStatus)
        DWORD c = 0xAA, s = 0xAA;
        _ret = P12_U(pImmGetConversionStatus(g_bogus_h, &c, &s)); P12_X("c=0x%lx", (unsigned long)c);
    P12_E;
    static const struct { const char *id; DWORD gcs; int bogus; } cs[] = {
        { "compstr", 8, 0 }, { "resultstr", 0x800, 0 },
        { "bogus", 8, 1 },
    };
    for (size_t i = 0; i < P12_N(cs); i++) {
        snprintf(p12_id, sizeof(p12_id), "p12.kbd.imm.GetCompositionStringW.%s", cs[i].id);
        P12_B(p12_id, pImmGetCompositionStringW)
            _ret = P12_U(pImmGetCompositionStringW(cs[i].bogus ? g_bogus_h : ctx, cs[i].gcs, p12_buf, 64));
        P12_E;
    }
    P12_B("p12.kbd.imm.GetContext.hwnd", pImmGetContext && pImmReleaseContext)
        def = pImmGetContext(wnd);
        _ret = def != NULL; P12_X("rel=%d", pImmReleaseContext(wnd, def));
    P12_E;
    P12_B("p12.kbd.imm.AssociateContext.new", pImmAssociateContext && pImmGetContext && pImmReleaseContext)
        HANDLE old = pImmAssociateContext(wnd, ctx), now = pImmGetContext(wnd);
        pImmReleaseContext(wnd, now);
        _ret = old == def; P12_X("now=%d", now == ctx);
    P12_E;
    P12_B("p12.kbd.imm.DestroyContext.associated", pImmDestroyContext && pImmGetContext && pImmReleaseContext)
        _ret = P12_U(pImmDestroyContext(ctx));
        HANDLE now = pImmGetContext(wnd);
        P12_X("same=%d def=%d", now == ctx, now == def);
        pImmReleaseContext(wnd, now);
    P12_E;
    P12_B("p12.kbd.imm.DestroyContext.double", pImmDestroyContext) _ret = P12_U(pImmDestroyContext(ctx)); P12_E;
    P12_B("p12.kbd.imm.DestroyContext.default", pImmDestroyContext) _ret = P12_U(pImmDestroyContext(def)); P12_E;
    P12_B("p12.kbd.imm.AssociateContext.null", pImmAssociateContext && pImmGetContext)
        pImmAssociateContext(wnd, NULL);
        _ret = pImmGetContext(wnd) != NULL;
    P12_E;
    P12_B("p12.kbd.imm.IsIME.current", pImmIsIME) _ret = P12_U(pImmIsIME(GetKeyboardLayout(0))); P12_E;
    if (wnd) DestroyWindow(wnd);
}

static void probe_pass12_all(void)
{
    p12_dbg_pe();
    p12_dbg_undname();
    p12_dbg_sym();
    p12_dbg_dump();
    p12_hstring();
    p10_bounded("p12.winrt.mta.timeout", p12_ro_thread, NULL, 3000);
    p10_bounded("p12.winrt.sta.timeout", p12_ro_thread, (void *)(uintptr_t)1, 3000);
    p12_package();
    p12_vol_names();
    p12_vol_files();
    p12_time_timers();
    p12_time_threads();
    p12_kbd_layout();
    p12_kbd_imm();
}
