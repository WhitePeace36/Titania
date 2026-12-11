/* ==================================================================
 * Oracle Pass 10: PE loader, heap/placeholder VM/mitigations, topology/power/
 * SetupAPI/ETW/PDH, console/ConPTY, WOW64 interop.
 *
 * Last error is normalized: a successful call reports UNCHANGED, a failing one its exact code.
 * A missing export reports P10_MISSING, so both sides always emit the same probe IDs.
 * ================================================================== */
#define P10_MISSING 0xDEADFEEDu
#define P10_A(x) ((ULONG_PTR)(x))
#define P10_N(a) (sizeof(a) / sizeof((a)[0]))
/* 64-bit by-value argument: one slot on x64, low+high slots on x86 stdcall */
#ifdef _WIN64
#define P10_U64(x) ((ULONG_PTR)(x))
#else
#define P10_U64(x) ((ULONG_PTR)(uint32_t)(x)), ((ULONG_PTR)(uint32_t)((uint64_t)(x) >> 32))
#endif

/* k: 'B' BOOL, 'Z' BOOLEAN, 'H' handle/pointer, 'S' status/value (no last error), 'V' value + last error */
static uint64_t p10_norm(char k, ULONG_PTR r)
{
    if (k == 'V') return (uint32_t)r;
    if (k == 'B') r = (uint32_t)r != 0;
    if (k == 'Z') r = (r & 0xff) != 0;
    if (k == 'H' && r) {
        if (r == (ULONG_PTR)-1) return 0xffffffffu;
        r = 1;
    }
    if (k == 'S' || r) SetLastError(GLE_SENTINEL);
    return (uint32_t)r;
}

static ULONG_PTR p10_call(void *f, size_t n, const ULONG_PTR *a)
{
#define P10_T ULONG_PTR
    switch (n) {
    case 0: return ((P10_T (WINAPI *)(void))f)();
    case 1: return ((P10_T (WINAPI *)(P10_T))f)(a[0]);
    case 2: return ((P10_T (WINAPI *)(P10_T, P10_T))f)(a[0], a[1]);
    case 3: return ((P10_T (WINAPI *)(P10_T, P10_T, P10_T))f)(a[0], a[1], a[2]);
    case 4: return ((P10_T (WINAPI *)(P10_T, P10_T, P10_T, P10_T))f)(a[0], a[1], a[2], a[3]);
    case 5: return ((P10_T (WINAPI *)(P10_T, P10_T, P10_T, P10_T, P10_T))f)(a[0], a[1], a[2], a[3], a[4]);
    case 6: return ((P10_T (WINAPI *)(P10_T, P10_T, P10_T, P10_T, P10_T, P10_T))f)(a[0], a[1], a[2], a[3], a[4], a[5]);
    case 7: return ((P10_T (WINAPI *)(P10_T, P10_T, P10_T, P10_T, P10_T, P10_T, P10_T))f)(a[0], a[1], a[2], a[3], a[4], a[5], a[6]);
    case 8: return ((P10_T (WINAPI *)(P10_T, P10_T, P10_T, P10_T, P10_T, P10_T, P10_T, P10_T))f)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]);
    case 9: return ((P10_T (WINAPI *)(P10_T, P10_T, P10_T, P10_T, P10_T, P10_T, P10_T, P10_T, P10_T))f)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8]);
    case 10: return ((P10_T (WINAPI *)(P10_T, P10_T, P10_T, P10_T, P10_T, P10_T, P10_T, P10_T, P10_T, P10_T))f)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9]);
    }
#undef P10_T
    return 0;
}

/* direct expression probe */
#define P10_P(id, k, e) do { PROBE_BEGIN(id); _ret = p10_norm(k, (ULONG_PTR)(e)); PROBE_END(); } while (0)
/* dynamically resolved call; X: statement run after the call (fills _extra) */
#define P10_CX(id, k, dll, fn, X, ...) do { \
    ULONG_PTR a_[] = { 0, __VA_ARGS__ }; void *f_ = gpa(dll, fn); \
    PROBE_BEGIN(id); \
        if (f_) { _ret = p10_norm(k, p10_call(f_, P10_N(a_) - 1, a_ + 1)); X; } \
        else { _ret = P10_MISSING; SetLastError(GLE_SENTINEL); } \
    PROBE_END(); } while (0)
#define P10_C(id, k, dll, fn, ...) P10_CX(id, k, dll, fn, (void)0, __VA_ARGS__)
#define P10_X(...) snprintf(_extra, sizeof(_extra), __VA_ARGS__)
#define P10_K32 "kernel32.dll"
/*
 * The loader catches a fault in DllMain itself (LoadLibrary then fails). MinGW's vectored handler would come first
 * and jump out with the loader lock held; MSVC's __except comes after the loader's own handler.
 */
#ifdef _MSC_VER
#define P10_DISARM() ((void)0)
#else
#define P10_DISARM() (g_veh_armed = 0)
#endif

/* runs fn on a thread, at most ms; emits id when it had to be cut short */
static void p10_bounded(const char *id, LPTHREAD_START_ROUTINE fn, void *arg, DWORD ms)
{
    HANDLE t = CreateThread(NULL, 0, fn, arg, 0, NULL);
    DWORD w = t ? WaitForSingleObject(t, ms) : WAIT_FAILED;
    if (w != WAIT_OBJECT_0) {
        if (t) {
            TerminateThread(t, 0);
            WaitForSingleObject(t, ms); /* really gone before the next probe reuses the shared state */
        }
#ifndef _MSC_VER
        g_veh_armed = 0;
#endif
        emit_ok(id, w, GLE_SENTINEL, "timeout");
    }
    if (t) CloseHandle(t);
}

static DWORD WINAPI p10_nop_thread(LPVOID p) { (void)p; return 0; }

/* ------------------------------------------------------------------ 1. PE loader */
#define P10_F_FALSE  1   /* DllMain returns FALSE */
#define P10_F_IMP    2   /* import kernel32!GetTickCount */
#define P10_F_NODLL  4   /* ... from a missing DLL */
#define P10_F_NOFN   8   /* ... a missing function */
#define P10_IMG_SIZE 0x600
#define P10_NT(m)    (0x80 + offsetof(IMAGE_NT_HEADERS, m))
#define P10_SH(m)    (0x80 + sizeof(IMAGE_NT_HEADERS) + offsetof(IMAGE_SECTION_HEADER, m))
#define P10_OTHER_MACHINE (sizeof(void *) == 8 ? 0x14c : 0x8664)
#define P10_OTHER_MAGIC   (sizeof(void *) == 8 ? 0x10b : 0x20b)

static BYTE p10_img[P10_IMG_SIZE];
static WCHAR p10_txt[MAX_PATH + 32]; /* a 5-byte text file; earlier passes change g_tmp_file */

/*
 * One RWX section (RVA 0x1000, file 0x200): 0x000 DllMain, 0x040 p10_val, 0x080 p10_cnt[4] (DllMain calls by
 * reason), 0x100-0x1ff exports, 0x200 relocs, 0x240 imports.
 */
static void p10_build(unsigned flags)
{
#ifdef _WIN64
    static const BYTE entry[] = { 0x48, 0x8d, 0x05, 0x79, 0, 0, 0,       /* lea rax, [rip+p10_cnt] */
                                  0x89, 0xd2, 0xff, 0x04, 0x90,          /* mov edx, edx; inc dword [rax+rdx*4] */
                                  0xb8, 1, 0, 0, 0, 0xc3 };              /* mov eax, 1; ret */
    const int imm = 13;
#else
    static const BYTE entry[] = { 0xe8, 0, 0, 0, 0, 0x58,                /* call $+5; pop eax */
                                  0x8b, 0x4c, 0x24, 0x08,                /* mov ecx, [esp+8] */
                                  0xff, 0x44, 0x88, 0x7b,                /* inc dword [eax+ecx*4+0x7b] */
                                  0xb8, 1, 0, 0, 0, 0xc2, 0x0c, 0 };     /* mov eax, 1; ret 12 */
    const int imm = 15;
#endif
    static const BYTE val[] = { 0xb8, 0x34, 0x12, 0, 0, 0xc3 };
    /* DLL name, the sorted export names, then the forwarder targets */
    static const char *const strs[] = { "p10.dll", "p10_cnt", "p10_fwd", "p10_fwd_bad", "p10_fwd_nodll", "p10_val",
                                        "KERNEL32.GetTickCount", "KERNEL32.P10NoSuch", "P10NOSUCHDLL.x" };
    DWORD rva[P10_N(strs)], pos = 0x160;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)p10_img;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(p10_img + 0x80);
    IMAGE_SECTION_HEADER *sh = (IMAGE_SECTION_HEADER *)(nt + 1);
    BYTE *s = p10_img + 0x200;
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(s + 0x100);
    DWORD *eat = (DWORD *)(s + 0x128), *names = (DWORD *)(s + 0x140), *rel = (DWORD *)(s + 0x200);
    WORD *ords = (WORD *)(s + 0x154);
    size_t i;

    memset(p10_img, 0, sizeof(p10_img));
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = sizeof(void *) == 8 ? 0x8664 : 0x14c;
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(nt->OptionalHeader);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL |
        (sizeof(void *) == 8 ? IMAGE_FILE_LARGE_ADDRESS_AWARE : IMAGE_FILE_32BIT_MACHINE);
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR_MAGIC;
    nt->OptionalHeader.SizeOfCode = 0x400;
    nt->OptionalHeader.AddressOfEntryPoint = 0x1000;
    nt->OptionalHeader.BaseOfCode = 0x1000;
    nt->OptionalHeader.ImageBase = sizeof(void *) == 8 ? (ULONG_PTR)0x180000000ULL : 0x10000000;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.MajorOperatingSystemVersion = 6;
    nt->OptionalHeader.MajorSubsystemVersion = 6;
    nt->OptionalHeader.SizeOfImage = 0x2000;
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_GUI;
    nt->OptionalHeader.DllCharacteristics = IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | IMAGE_DLLCHARACTERISTICS_NX_COMPAT;
    nt->OptionalHeader.SizeOfStackReserve = nt->OptionalHeader.SizeOfHeapReserve = 0x100000;
    nt->OptionalHeader.SizeOfStackCommit = nt->OptionalHeader.SizeOfHeapCommit = 0x1000;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    nt->OptionalHeader.DataDirectory[0].VirtualAddress = 0x1100;
    nt->OptionalHeader.DataDirectory[0].Size = 0x100;
    nt->OptionalHeader.DataDirectory[5].VirtualAddress = 0x1200;
    nt->OptionalHeader.DataDirectory[5].Size = 12;
    memcpy(sh->Name, ".text", 5);
    sh->Misc.VirtualSize = 0x400;
    sh->VirtualAddress = 0x1000;
    sh->SizeOfRawData = 0x400;
    sh->PointerToRawData = 0x200;
    sh->Characteristics = 0xE0000060;

    memcpy(s, entry, sizeof(entry));
    if (flags & P10_F_FALSE) s[imm] = 0;
    memcpy(s + 0x40, val, sizeof(val));
    for (i = 0; i < P10_N(strs); i++) {
        rva[i] = 0x1000 + pos;
        strcpy((char *)s + pos, strs[i]);
        pos += (DWORD)strlen(strs[i]) + 1;
    }
    ed->Name = rva[0];
    ed->Base = 5;
    ed->NumberOfFunctions = 6; /* ordinal 10 is an empty slot */
    ed->NumberOfNames = 5;
    ed->AddressOfFunctions = 0x1128;
    ed->AddressOfNames = 0x1140;
    ed->AddressOfNameOrdinals = 0x1154;
    for (i = 0; i < 5; i++) { names[i] = rva[1 + i]; ords[i] = (WORD)i; }
    eat[0] = 0x1080;
    eat[1] = rva[6];
    eat[2] = rva[7];
    eat[3] = rva[8];
    eat[4] = 0x1040;
    rel[0] = 0x1000; /* one block of two padding entries */
    rel[1] = 12;
    if (flags & (P10_F_IMP | P10_F_NODLL | P10_F_NOFN)) {
        IMAGE_IMPORT_DESCRIPTOR *id = (IMAGE_IMPORT_DESCRIPTOR *)(s + 0x240);
        id->OriginalFirstThunk = 0x1280;
        id->FirstThunk = 0x12a0;
        id->Name = 0x12e0;
        *(ULONG_PTR *)(s + 0x280) = *(ULONG_PTR *)(s + 0x2a0) = 0x12c0;
        strcpy((char *)s + 0x2c2, flags & P10_F_NOFN ? "P10NoSuch" : "GetTickCount");
        strcpy((char *)s + 0x2e0, flags & P10_F_NODLL ? "P10NOSUCH.dll" : "KERNEL32.dll");
        nt->OptionalHeader.DataDirectory[1].VirtualAddress = 0x1240;
        nt->OptionalHeader.DataDirectory[1].Size = 40;
    }
}

static BOOL p10_write(const WCHAR *path, DWORD len)
{
    DWORD w = 0;
    BOOL ok;
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    ok = !len || (WriteFile(h, p10_img, len, &w, NULL) && w == len);
    CloseHandle(h);
    return ok;
}

typedef struct { const char *id; unsigned flags; size_t off; unsigned size; DWORD val; DWORD len; } p10_pe_case_t;

static void p10_ldr_images(void)
{
    const p10_pe_case_t cases[] = {
        { "ok",              0,           0, 0, 0, P10_IMG_SIZE },
        { "dllmain_false",   P10_F_FALSE, 0, 0, 0, P10_IMG_SIZE },
        { "dllmain_av",      0, 0x200, 4, 0x008bc033 /* xor eax, eax; mov eax, [eax] */, P10_IMG_SIZE },
        { "imp_ok",          P10_F_IMP,   0, 0, 0, P10_IMG_SIZE },
        { "imp_nodll",       P10_F_NODLL, 0, 0, 0, P10_IMG_SIZE },
        { "imp_nofn",        P10_F_NOFN,  0, 0, 0, P10_IMG_SIZE },
        { "no_entry",        0, P10_NT(OptionalHeader.AddressOfEntryPoint), 4, 0, P10_IMG_SIZE },
        { "not_dll",         0, P10_NT(FileHeader.Characteristics), 2, IMAGE_FILE_EXECUTABLE_IMAGE, P10_IMG_SIZE },
        { "relocs_stripped", 0, P10_NT(FileHeader.Characteristics), 2, IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL | IMAGE_FILE_RELOCS_STRIPPED, P10_IMG_SIZE },
        { "checksum_bad",    0, P10_NT(OptionalHeader.CheckSum), 4, 0x1234, P10_IMG_SIZE },
        { "force_integrity", 0, P10_NT(OptionalHeader.DllCharacteristics), 2, 0x01c0, P10_IMG_SIZE },
        { "dllchar_0",       0, P10_NT(OptionalHeader.DllCharacteristics), 2, 0, P10_IMG_SIZE },
        { "rva_count_0",     0, P10_NT(OptionalHeader.NumberOfRvaAndSizes), 4, 0, P10_IMG_SIZE },
        { "subsys_native",   0, P10_NT(OptionalHeader.Subsystem), 2, 1, P10_IMG_SIZE },
        { "subsys_unknown",  0, P10_NT(OptionalHeader.Subsystem), 2, 0, P10_IMG_SIZE },
        { "subsysver_99",    0, P10_NT(OptionalHeader.MajorSubsystemVersion), 2, 99, P10_IMG_SIZE },
        { "bad_mz",          0, 0, 2, 0x4142, P10_IMG_SIZE },
        { "lfanew_oob",      0, 0x3c, 4, 0x10000, P10_IMG_SIZE },
        { "sig_ne",          0, 0x80, 4, 0x454e, P10_IMG_SIZE },
        { "sig_le",          0, 0x80, 4, 0x454c, P10_IMG_SIZE },
        { "sig_junk",        0, 0x80, 4, 0x12345678, P10_IMG_SIZE },
        { "machine_other",   0, P10_NT(FileHeader.Machine), 2, P10_OTHER_MACHINE, P10_IMG_SIZE },
        { "machine_arm64",   0, P10_NT(FileHeader.Machine), 2, 0xaa64, P10_IMG_SIZE },
        { "machine_0",       0, P10_NT(FileHeader.Machine), 2, 0, P10_IMG_SIZE },
        { "magic_other",     0, P10_NT(OptionalHeader.Magic), 2, P10_OTHER_MAGIC, P10_IMG_SIZE },
        { "opt_size_0",      0, P10_NT(FileHeader.SizeOfOptionalHeader), 2, 0, P10_IMG_SIZE },
        { "sections_0",      0, P10_NT(FileHeader.NumberOfSections), 2, 0, P10_IMG_SIZE },
        { "salign_odd",      0, P10_NT(OptionalHeader.SectionAlignment), 4, 0x1001, P10_IMG_SIZE },
        { "falign_0",        0, P10_NT(OptionalHeader.FileAlignment), 4, 0, P10_IMG_SIZE },
        { "falign_odd",      0, P10_NT(OptionalHeader.FileAlignment), 4, 0x201, P10_IMG_SIZE },
        { "soi_0",           0, P10_NT(OptionalHeader.SizeOfImage), 4, 0, P10_IMG_SIZE },
        { "soi_short",       0, P10_NT(OptionalHeader.SizeOfImage), 4, 0x1000, P10_IMG_SIZE },
        { "soh_big",         0, P10_NT(OptionalHeader.SizeOfHeaders), 4, 0x100000, P10_IMG_SIZE },
        { "sect_va_gap",     0, P10_SH(VirtualAddress), 4, 0x3000, P10_IMG_SIZE },
        { "raw_oob",         0, P10_SH(PointerToRawData), 4, 0x10000, P10_IMG_SIZE },
        { "len_0",           0, 0, 0, 0, 0 },
        { "len_2",           0, 0, 0, 0, 2 },
        { "len_64",          0, 0, 0, 0, 64 },
        { "len_headers",     0, 0, 0, 0, 0x200 },
        { "len_half_sect",   0, 0, 0, 0, 0x300 },
    };
    static const struct { const char *id; DWORD fl; } modes[] = {
        { "load", 0 }, { "data", LOAD_LIBRARY_AS_DATAFILE }, { "imgres", LOAD_LIBRARY_AS_IMAGE_RESOURCE }, { "noresolve", DONT_RESOLVE_DLL_REFERENCES },
    };
    size_t i, j;
    for (i = 0; i < P10_N(cases); i++) {
        const p10_pe_case_t *c = &cases[i];
        WCHAR path[MAX_PATH + 32];
        swprintf(path, P10_N(path), L"%ls\\tt_p10i_%lu_%u.dll", g_tmp_dir, (unsigned long)GetCurrentProcessId(), (unsigned)i);
        p10_build(c->flags);
        memcpy(p10_img + c->off, &c->val, c->size);
        if (p10_write(path, c->len)) for (j = 0; j < P10_N(modes); j++) {
            HMODULE volatile m = NULL;
            char id[64];
            snprintf(id, sizeof(id), "p10.ldr.img.%s.%s", c->id, modes[j].id);
            PROBE_BEGIN(id);
                P10_DISARM();
                m = LoadLibraryExW(path, NULL, modes[j].fl);
                _ret = p10_norm('H', P10_A(m));
                if (m) P10_X("tag=%d", (int)(P10_A(m) & 3)); /* 1: datafile, 2: image mapping */
            PROBE_END();
            if (m) FreeLibrary(m);
        }
        DeleteFileW(path);
    }
}

static HMODULE p10_mod;
static DWORD WINAPI p10_fleat_thread(LPVOID p) { (void)p; FreeLibraryAndExitThread(p10_mod, 77); return 0; }

static void p10_ldr(void)
{
    WCHAR path[MAX_PATH + 32], base[32], upper[MAX_PATH + 32], alt[MAX_PATH + 40], buf[MAX_PATH];
    HMODULE m, k32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE volatile v = NULL;
    HANDLE t;
    DWORD *cnt, n;
    void *cookie = NULL;
    size_t i;
    DWORD code = 0;

    p10_build(0);
    swprintf(base, P10_N(base), L"tt_p10_%lu.dll", (unsigned long)GetCurrentProcessId());
    swprintf(path, P10_N(path), L"%ls\\%ls", g_tmp_dir, base);
    if (!p10_write(path, P10_IMG_SIZE)) return;
    wcscpy(upper, path);
    CharUpperW(upper);

    /* path forms: all must name the same module */
    m = LoadLibraryW(path);
    P10_P("p10.ldr.load.full_path", 'H', m);
    P10_P("p10.ldr.load.upper_same_module", 'S', (v = LoadLibraryW(upper)) == m && m);
    if (v) FreeLibrary(v);
    swprintf(alt, P10_N(alt), L"\\\\?\\%ls", path);
    PROBE_BEGIN("p10.ldr.load.nt_prefix"); v = LoadLibraryW(alt); _ret = p10_norm('H', P10_A(v)); P10_X("same=%d", v == m); PROBE_END();
    if (v) FreeLibrary(v);
    wcscpy(alt, path);
    for (i = 0; alt[i]; i++) if (alt[i] == L'\\') alt[i] = L'/';
    P10_P("p10.ldr.load.fwd_slashes", 'H', v = LoadLibraryW(alt));
    if (v) FreeLibrary(v);
    wcscpy(alt, path);
    alt[wcslen(alt) - 4] = 0;
    P10_P("p10.ldr.load.no_ext", 'H', v = LoadLibraryW(alt));
    if (v) FreeLibrary(v);
    wcscat(alt, L".");
    P10_P("p10.ldr.load.trailing_dot", 'H', v = LoadLibraryW(alt));
    if (v) FreeLibrary(v);
    P10_P("p10.ldr.load.by_loaded_basename", 'S', (v = LoadLibraryW(base)) == m && m);
    if (v) FreeLibrary(v);
    P10_P("p10.ldr.load.directory", 'H', v = LoadLibraryW(g_tmp_dir));
    P10_P("p10.ldr.load.text_file", 'H', v = LoadLibraryW(p10_txt));
    P10_P("p10.ldr.load.bad_drive_path", 'H', v = LoadLibraryW(L"C:\\p10nosuchdir\\x.dll"));
    P10_P("p10.ldr.load.null", 'H', v = LoadLibraryW(NULL));
    P10_C("p10.ldr.load.packaged_unpackaged_proc", 'H', P10_K32, "LoadPackagedLibrary", P10_A(L"version.dll"), 0);

    /* handle lookup */
    P10_P("p10.ldr.gmh.basename", 'S', GetModuleHandleW(base) == m && m);
    P10_P("p10.ldr.gmh.full_path_upper", 'S', GetModuleHandleW(upper) == m && m);
    P10_P("p10.ldr.gmh.null_is_exe", 'S', GetModuleHandleW(NULL) == (HMODULE)*(void **)((BYTE *)read_teb_ptr(sizeof(void *) * 12) + sizeof(void *) * 2));
    P10_P("p10.ldr.gmh.missing", 'H', GetModuleHandleW(L"p10nosuch.dll"));
    P10_P("p10.ldr.gmfn.matches_path", 'S', GetModuleFileNameW(m, buf, MAX_PATH) && !_wcsicmp(buf, path));
    P10_P("p10.ldr.gmfn.bogus", 'V', GetModuleFileNameW((HMODULE)P10_A(0x12340000), buf, MAX_PATH));
    PROBE_BEGIN("p10.ldr.modinfo.image_size");
        struct { void *base; DWORD size; void *entry; } mi = { 0, 0, 0 };
        void *f = gpa(P10_K32, "K32GetModuleInformation");
        ULONG_PTR a[4];
        a[0] = P10_A(GetCurrentProcess()); a[1] = P10_A(m); a[2] = P10_A(&mi); a[3] = sizeof(mi);
        _ret = f ? p10_norm('B', p10_call(f, 4, a)) : P10_MISSING;
        P10_X("size=0x%lx entry=0x%lx base=%d", (unsigned long)mi.size, (unsigned long)((BYTE *)mi.entry - (BYTE *)m), mi.base == (void *)m);
    PROBE_END();

    /* exports */
    cnt = m ? (DWORD *)(uintptr_t)GetProcAddress(m, "p10_cnt") : NULL;
    if (m) {
        int (*val)(void) = (int (*)(void))(uintptr_t)GetProcAddress(m, "p10_val");
        static const struct { const char *id; const char *name; } gp[] = {
            { "name", "p10_val" }, { "data", "p10_cnt" }, { "wrong_case", "P10_VAL" }, { "missing", "p10_none" }, { "empty", "" }, { "fwd_bad_fn", "p10_fwd_bad" }, { "fwd_bad_dll", "p10_fwd_nodll" },
        };
        for (i = 0; i < P10_N(gp); i++) {
            char id[64];
            snprintf(id, sizeof(id), "p10.ldr.gpa.%s", gp[i].id);
            P10_P(id, 'H', GetProcAddress(m, gp[i].name));
        }
        for (i = 0; i <= 12; i++) {
            char id[64];
            if (i == 1) i = 4;
            snprintf(id, sizeof(id), "p10.ldr.gpa.ord%u", (unsigned)i);
            P10_P(id, 'H', GetProcAddress(m, MAKEINTRESOURCEA(i)));
        }
        P10_P("p10.ldr.gpa.call", 'S', val ? val() : -1);
        P10_P("p10.ldr.gpa.fwd_same_as_target", 'S', GetProcAddress(m, "p10_fwd") == GetProcAddress(k32, "GetTickCount"));
        P10_P("p10.ldr.gpa.bogus_module", 'H', GetProcAddress((HMODULE)P10_A(0x12340000), "x"));
        P10_P("p10.ldr.gpa.null_module", 'H', GetProcAddress(NULL, "GetTickCount"));
    }

    /* DllMain notifications */
    if (cnt) {
        P10_P("p10.ldr.main.attach_once", 'S', cnt[1]);
        P10_P("p10.ldr.main.no_detach_yet", 'S', cnt[0]);
        t = CreateThread(NULL, 0, p10_nop_thread, NULL, 0, NULL);
        if (t) { WaitForSingleObject(t, 3000); CloseHandle(t); }
        P10_P("p10.ldr.main.thread_attach_detach", 'S', cnt[2] >= 1 && cnt[3] >= 1);
        P10_P("p10.ldr.dtlc.ok", 'B', DisableThreadLibraryCalls(m));
        n = cnt[2] + cnt[3];
        t = CreateThread(NULL, 0, p10_nop_thread, NULL, 0, NULL);
        if (t) { WaitForSingleObject(t, 3000); CloseHandle(t); }
        P10_P("p10.ldr.dtlc.no_more_calls", 'S', cnt[2] + cnt[3] - n);
    }
    P10_P("p10.ldr.dtlc.bogus", 'B', DisableThreadLibraryCalls((HMODULE)P10_A(0x12340000)));
    P10_P("p10.ldr.dtlc.null", 'B', DisableThreadLibraryCalls(NULL));

    /* GetModuleHandleEx and the reference count; m holds one reference */
    {
        HMODULE o = (HMODULE)P10_A(0x55);
        P10_P("p10.ldr.gmhex.unchanged", 'B', GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, base, &o));
        P10_P("p10.ldr.gmhex.from_addr_unchanged", 'S', GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)cnt, &o) && o == m);
        PROBE_BEGIN("p10.ldr.gmhex.pin_and_unchanged"); o = (HMODULE)P10_A(0x55); _ret = p10_norm('B', GetModuleHandleExW(3, base, &o)); P10_X("out=0x%x", (unsigned)P10_A(o)); PROBE_END();
        PROBE_BEGIN("p10.ldr.gmhex.unknown_flag"); o = (HMODULE)P10_A(0x55); _ret = p10_norm('B', GetModuleHandleExW(8, base, &o)); P10_X("out=0x%x", (unsigned)P10_A(o)); PROBE_END();
        PROBE_BEGIN("p10.ldr.gmhex.missing"); o = (HMODULE)P10_A(0x55); _ret = p10_norm('B', GetModuleHandleExW(0, L"p10nosuch.dll", &o)); P10_X("out=0x%x", (unsigned)P10_A(o)); PROBE_END();
        PROBE_BEGIN("p10.ldr.gmhex.from_addr_bogus"); o = (HMODULE)P10_A(0x55); _ret = p10_norm('B', GetModuleHandleExW(4, (LPCWSTR)P10_A(0x12340000), &o)); P10_X("out=0x%x", (unsigned)P10_A(o)); PROBE_END();
        P10_P("p10.ldr.gmhex.null_out", 'B', GetModuleHandleExW(0, base, NULL));
        P10_P("p10.ldr.gmhex.null_name_is_exe", 'S', GetModuleHandleExW(2, NULL, &o) && o == GetModuleHandleW(NULL));
        P10_P("p10.ldr.gmhex.pin_kernel32", 'S', GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN, L"kernel32.dll", &o) && o == k32);
        P10_P("p10.ldr.gmhex.pinned_free", 'B', FreeLibrary(k32));
        P10_P("p10.ldr.gmhex.pinned_still_loaded", 'S', GetModuleHandleW(L"kernel32.dll") == k32);
        P10_P("p10.ldr.ref.add", 'B', GetModuleHandleExW(0, base, &o));
        P10_P("p10.ldr.ref.free_1", 'B', FreeLibrary(m));
        P10_P("p10.ldr.ref.still_loaded", 'S', GetModuleHandleW(base) == m && m);
        P10_P("p10.ldr.ref.delete_while_loaded", 'B', DeleteFileW(path));
        p10_build(0); /* only matters if the delete wrongly succeeded */
        if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) p10_write(path, P10_IMG_SIZE);
        PROBE_BEGIN("p10.ldr.ref.open_write_while_loaded");
            HANDLE w = CreateFileW(path, GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
            _ret = p10_norm('H', P10_A(w));
            if (w != INVALID_HANDLE_VALUE) CloseHandle(w);
        PROBE_END();
        P10_P("p10.ldr.ref.free_2", 'B', FreeLibrary(m));
        P10_P("p10.ldr.ref.unloaded", 'H', GetModuleHandleW(base));
        P10_P("p10.ldr.ref.free_unloaded", 'B', FreeLibrary(m));
        P10_P("p10.ldr.ref.free_null", 'B', FreeLibrary(NULL));
        P10_P("p10.ldr.ref.free_bogus", 'B', FreeLibrary((HMODULE)P10_A(0x12340000)));
        P10_P("p10.ldr.ref.free_bogus_datafile_tag", 'B', FreeLibrary((HMODULE)P10_A(0x12340001)));
        P10_P("p10.ldr.ref.gmfn_unloaded", 'V', GetModuleFileNameW(m, buf, MAX_PATH));
    }

    /* FreeLibraryAndExitThread */
    p10_mod = LoadLibraryW(path);
    if (p10_mod && (t = CreateThread(NULL, 0, p10_fleat_thread, NULL, 0, NULL)) != NULL) {
        P10_P("p10.ldr.fleat.thread_ends", 'S', WaitForSingleObject(t, 3000));
        GetExitCodeThread(t, &code);
        CloseHandle(t);
        P10_P("p10.ldr.fleat.exit_code", 'S', code);
        P10_P("p10.ldr.fleat.unloaded", 'H', GetModuleHandleW(base));
    }

    /* DONT_RESOLVE_DLL_REFERENCES never calls DllMain */
    m = LoadLibraryExW(path, NULL, DONT_RESOLVE_DLL_REFERENCES);
    cnt = m ? (DWORD *)(uintptr_t)GetProcAddress(m, "p10_cnt") : NULL;
    if (cnt) {
        P10_P("p10.ldr.noresolve.no_attach", 'S', cnt[1]);
        v = LoadLibraryW(path);
        P10_P("p10.ldr.noresolve.later_load_attach", 'S', cnt[1]);
        if (v) FreeLibrary(v);
    }
    if (m) FreeLibrary(m);

    /* datafile handles */
    m = LoadLibraryExW(path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    if (m) {
        P10_P("p10.ldr.datafile.not_in_list", 'H', GetModuleHandleW(base));
        P10_P("p10.ldr.datafile.gpa", 'H', GetProcAddress(m, "p10_val"));
        P10_P("p10.ldr.datafile.gmfn", 'V', GetModuleFileNameW(m, buf, MAX_PATH));
        P10_P("p10.ldr.datafile.dtlc", 'B', DisableThreadLibraryCalls(m));
        P10_P("p10.ldr.datafile.find_resource", 'H', FindResourceW(m, MAKEINTRESOURCEW(1), MAKEINTRESOURCEW(16)));
        P10_P("p10.ldr.datafile.free", 'B', FreeLibrary(m));
    }
    m = LoadLibraryExW(path, NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    if (m) {
        P10_P("p10.ldr.imgres.not_in_list", 'H', GetModuleHandleW(base));
        P10_P("p10.ldr.imgres.find_resource", 'H', FindResourceW(m, MAKEINTRESOURCEW(1), MAKEINTRESOURCEW(16)));
        P10_P("p10.ldr.imgres.free", 'B', FreeLibrary(m));
    }

    /* LoadLibraryEx flags, on a full path and on a bare name outside the search path */
    {
        static const DWORD fl[] = { 0x4, 0x8, 0x10, 0x22, 0x40, 0x42, 0x62, 0x80, 0x100, 0x108, 0x200, 0x400, 0x800, 0x1000, 0x1100, 0x2000, 0x4000, 0x8000, 0x10000, 0x80000000 };
        for (i = 0; i < 2 * P10_N(fl); i++) {
            DWORD f = fl[i / 2];
            char id[64];
            if ((i & 1) && !(f & 0x1f00)) continue;
            snprintf(id, sizeof(id), "p10.ldr.loadex.%s.0x%lx", i & 1 ? "name" : "path", (unsigned long)f);
            P10_P(id, 'H', v = LoadLibraryExW(i & 1 ? base : path, NULL, f));
            if (v) FreeLibrary(v);
        }
    }
    P10_P("p10.ldr.loadex.hfile_not_null", 'H', v = LoadLibraryExW(path, g_bogus_h, 0));
    if (v) FreeLibrary(v);
    P10_P("p10.ldr.loadex.system32_version", 'H', v = LoadLibraryExW(L"version.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32));
    if (v) FreeLibrary(v);
    P10_P("p10.ldr.loadex.null_datafile", 'H', LoadLibraryExW(NULL, NULL, LOAD_LIBRARY_AS_DATAFILE));
    P10_P("p10.ldr.loadex.missing_datafile", 'H', LoadLibraryExW(L"C:\\p10nosuch.dll", NULL, LOAD_LIBRARY_AS_DATAFILE));

    /* search directories */
    P10_P("p10.ldr.dir.name_not_found", 'H', v = LoadLibraryW(base));
    if (v) FreeLibrary(v);
    P10_P("p10.ldr.dir.get_default", 'S', GetDllDirectoryW(MAX_PATH, buf));
    P10_P("p10.ldr.dir.set", 'B', SetDllDirectoryW(g_tmp_dir));
    P10_P("p10.ldr.dir.get_small_wants_len_plus_1", 'S', GetDllDirectoryW(2, buf) == wcslen(g_tmp_dir) + 1);
    P10_P("p10.ldr.dir.get_zero_null", 'S', GetDllDirectoryW(0, NULL) == wcslen(g_tmp_dir) + 1);
    P10_P("p10.ldr.dir.get_full", 'S', GetDllDirectoryW(MAX_PATH, buf) == wcslen(g_tmp_dir) && !wcscmp(buf, g_tmp_dir));
    P10_P("p10.ldr.dir.name_found", 'H', v = LoadLibraryW(base));
    if (v) FreeLibrary(v);
    P10_P("p10.ldr.dir.set_semicolon", 'B', SetDllDirectoryW(L"C:\\a;C:\\b"));
    P10_P("p10.ldr.dir.set_empty", 'B', SetDllDirectoryW(L""));
    P10_P("p10.ldr.dir.set_null", 'B', SetDllDirectoryW(NULL));
    P10_P("p10.ldr.dir.name_not_found_again", 'H', v = LoadLibraryW(base));
    if (v) FreeLibrary(v);
    {
        void *(WINAPI *pAdd)(PCWSTR) = (void *(WINAPI *)(PCWSTR))gpa(P10_K32, "AddDllDirectory");
        if (pAdd) {
            P10_P("p10.ldr.adddir.ok", 'H', cookie = pAdd(g_tmp_dir));
            P10_P("p10.ldr.adddir.user_dirs_found", 'H', v = LoadLibraryExW(base, NULL, LOAD_LIBRARY_SEARCH_USER_DIRS));
            if (v) FreeLibrary(v);
            P10_P("p10.ldr.adddir.default_dirs_found", 'H', v = LoadLibraryExW(base, NULL, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS));
            if (v) FreeLibrary(v);
            P10_P("p10.ldr.adddir.plain_load_ignores", 'H', v = LoadLibraryW(base));
            if (v) FreeLibrary(v);
            P10_P("p10.ldr.adddir.missing", 'H', pAdd(L"C:\\p10nosuchdir"));
            P10_P("p10.ldr.adddir.drive_relative", 'H', pAdd(L"C:p10"));
        }
        if (cookie) P10_C("p10.ldr.adddir.remove_once", 'B', P10_K32, "RemoveDllDirectory", P10_A(cookie));
        P10_P("p10.ldr.adddir.gone", 'H', v = LoadLibraryExW(base, NULL, LOAD_LIBRARY_SEARCH_USER_DIRS));
        if (v) FreeLibrary(v);
    }
    P10_C("p10.ldr.defdirs.zero", 'B', P10_K32, "SetDefaultDllDirectories", 0);
    P10_C("p10.ldr.defdirs.dll_load_dir", 'B', P10_K32, "SetDefaultDllDirectories", 0x100);
    P10_C("p10.ldr.defdirs.datafile", 'B', P10_K32, "SetDefaultDllDirectories", 0x2);
    P10_C("p10.ldr.defdirs.mixed_bad", 'B', P10_K32, "SetDefaultDllDirectories", 0x1008);
    P10_P("p10.ldr.cleanup.delete_after_unload", 'B', DeleteFileW(path));
}

/* ------------------------------------------------------------------ 2. heap, placeholder VM, mitigations */
#ifndef _MSC_VER
/* oracle_veh does not take the codes HEAP_GENERATE_EXCEPTIONS raises */
static LONG CALLBACK p10_heap_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_armed || ep->ExceptionRecord->ExceptionCode != 0xC0000017u) return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_veh_jmp, 1);
}
#endif

static int p10_all_bytes(const BYTE *p, size_t n, BYTE v)
{
    while (n--) if (*p++ != v) return 0;
    return 1;
}

static void p10_heap(void)
{
    static const BYTE statbuf[256];
    static const SIZE_T sizes[] = { 0, 1, 7, 16, 100, 4096, 0x7f000, 0x200000 };
    volatile SIZE_T huge = ~(SIZE_T)0 - 0x1000;
    HANDLE h = NULL, ns = NULL, ex = NULL, ge = NULL, fx = NULL, junk = NULL;
    BYTE *volatile p = NULL, *volatile q = NULL;
    ULONG info;
    SIZE_T len;
    DWORD before;
    size_t i;

    P10_P("p10.heap.create.plain", 'H', h = HeapCreate(0, 0, 0));
    P10_P("p10.heap.create.no_serialize", 'H', ns = HeapCreate(HEAP_NO_SERIALIZE, 0, 0));
    P10_P("p10.heap.create.execute", 'H', ex = HeapCreate(HEAP_CREATE_ENABLE_EXECUTE, 0, 0));
    P10_P("p10.heap.create.gen_exc", 'H', ge = HeapCreate(HEAP_GENERATE_EXCEPTIONS, 0, 0));
    P10_P("p10.heap.create.fixed_64k", 'H', fx = HeapCreate(0, 0x1000, 0x10000));
    P10_P("p10.heap.create.init_above_max", 'H', junk = HeapCreate(0, 0x100000, 0x10000));
    if (junk) HeapDestroy(junk);
    P10_P("p10.heap.create.huge_initial", 'H', HeapCreate(0, huge, 0));
    if (!h || !ns || !ex || !ge || !fx) return;
    P10_P("p10.heap.create.aligned_64k", 'S', (P10_A(h) & 0xffff) == 0);

    before = GetProcessHeaps(0, NULL);
    junk = HeapCreate(0, 0, 0);
    P10_P("p10.heap.list.create_adds_1", 'S', GetProcessHeaps(0, NULL) - before);
    PROBE_BEGIN("p10.heap.list.small_array_wants_all"); HANDLE one[1]; _ret = p10_norm('S', GetProcessHeaps(1, one) == before + 1); PROBE_END();
    PROBE_BEGIN("p10.heap.list.first_is_process_heap"); HANDLE hs[64]; _ret = p10_norm('S', GetProcessHeaps(64, hs) && hs[0] == GetProcessHeap()); PROBE_END();
    P10_P("p10.heap.destroy.plain", 'B', HeapDestroy(junk));
    P10_P("p10.heap.list.destroy_removes_1", 'S', GetProcessHeaps(0, NULL) - before);

    for (i = 0; i < P10_N(sizes); i++) {
        char id[64];
        p = HeapAlloc(h, HEAP_ZERO_MEMORY, sizes[i]);
        if (!p) continue;
        snprintf(id, sizeof(id), "p10.heap.alloc.size_0x%lx", (unsigned long)sizes[i]);
        PROBE_BEGIN(id);
            _ret = p10_norm('S', HeapSize(h, 0, p));
            P10_X("aligned=%d zero=%d valid=%d", (P10_A(p) & (2 * sizeof(void *) - 1)) == 0, p10_all_bytes(p, sizes[i], 0), HeapValidate(h, 0, p) != 0);
        PROBE_END();
        HeapFree(h, 0, p);
    }
    P10_P("p10.heap.alloc.huge", 'H', HeapAlloc(h, 0, huge));
    P10_P("p10.heap.alloc.fixed_above_max", 'H', HeapAlloc(fx, 0, 0x20000));
    PROBE_BEGIN("p10.heap.alloc.fixed_exhaust");
        for (i = 0; i < 64 && HeapAlloc(fx, 0, 0x1000); i++) ;
        _ret = i > 0 && i < 64;
    PROBE_END();
#ifndef _MSC_VER
    void *veh = AddVectoredExceptionHandler(1, p10_heap_veh);
#endif
    P10_P("p10.heap.alloc.huge_exc_heap_flag", 'H', HeapAlloc(ge, 0, huge));
    P10_P("p10.heap.alloc.huge_exc_call_flag", 'H', HeapAlloc(h, HEAP_GENERATE_EXCEPTIONS, huge));
    p = HeapAlloc(ge, 0, 32);
    if (p) P10_P("p10.heap.realloc.huge_exc", 'H', HeapReAlloc(ge, 0, p, huge));
#ifndef _MSC_VER
    RemoveVectoredExceptionHandler(veh);
#endif

    p = HeapAlloc(h, 0, 64);
    if (p) {
        memset(p, 0xab, 64);
        PROBE_BEGIN("p10.heap.realloc.in_place_shrink"); q = HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, p, 16); _ret = p10_norm('H', P10_A(q)); P10_X("same=%d size=%u", q == p, (unsigned)HeapSize(h, 0, p)); PROBE_END();
        P10_P("p10.heap.realloc.in_place_huge_grow", 'H', HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, p, 0x1000000));
        P10_P("p10.heap.realloc.in_place_fail_keeps_size", 'S', HeapSize(h, 0, p));
        P10_P("p10.heap.realloc.impossible", 'H', HeapReAlloc(h, 0, p, huge));
        PROBE_BEGIN("p10.heap.realloc.zero_fill");
            q = HeapReAlloc(h, HEAP_ZERO_MEMORY, p, 0x3000);
            _ret = p10_norm('H', P10_A(q));
            if (q) { p = q; P10_X("kept=%d zero=%d", p10_all_bytes(p, 16, 0xab), p10_all_bytes(p + 16, 0x3000 - 16, 0)); }
        PROBE_END();
        PROBE_BEGIN("p10.heap.realloc.to_zero");
            q = HeapReAlloc(h, 0, p, 0);
            _ret = p10_norm('H', P10_A(q));
            if (q) { p = q; P10_X("size=%u", (unsigned)HeapSize(h, 0, p)); }
        PROBE_END();
        P10_P("p10.heap.free.ok", 'B', HeapFree(h, 0, p));
    }
    P10_P("p10.heap.realloc.null_ptr", 'H', HeapReAlloc(h, 0, NULL, 16));
    P10_P("p10.heap.free.null_ptr", 'B', HeapFree(h, 0, NULL));
    P10_P("p10.heap.validate.whole", 'B', HeapValidate(h, 0, NULL));
    P10_P("p10.heap.validate.foreign_ptr", 'B', HeapValidate(h, 0, (const BYTE *)((P10_A(statbuf) + 127) & ~(ULONG_PTR)63)));
    P10_P("p10.heap.lock.ok", 'B', HeapLock(h));
    P10_P("p10.heap.unlock.ok", 'B', HeapUnlock(h));
    P10_P("p10.heap.lock.no_serialize", 'B', HeapLock(ns));
    P10_P("p10.heap.unlock.no_serialize", 'B', HeapUnlock(ns));
    P10_P("p10.heap.compact.nonzero", 'S', HeapCompact(h, 0) != 0);

    /* walk: both blocks found, ends with ERROR_NO_MORE_ITEMS */
    {
        PROCESS_HEAP_ENTRY e;
        int first = -1, found = 0, steps = 0;
        p = HeapAlloc(h, 0, 0x123);
        q = HeapAlloc(h, 0, 0x2345);
        memset(&e, 0, sizeof(e));
        PROBE_BEGIN("p10.heap.walk.to_end");
            while (steps < 10000 && HeapWalk(h, &e)) {
                if (!steps++) first = e.wFlags;
                if ((e.wFlags & PROCESS_HEAP_ENTRY_BUSY) && ((e.lpData == p && e.cbData == 0x123) || (e.lpData == q && e.cbData == 0x2345))) found++;
            }
            _ret = steps > 0;
            P10_X("first_flags=0x%x found=%d", first, found);
        PROBE_END();
        HeapFree(h, 0, p);
        HeapFree(h, 0, q);
    }

    /* heap information */
    PROBE_BEGIN("p10.heap.info.default"); info = 0x55; len = 0; _ret = p10_norm('B', HeapQueryInformation(h, HeapCompatibilityInformation, &info, 4, &len)); P10_X("info=%lu len=%u", (unsigned long)info, (unsigned)len); PROBE_END();
    PROBE_BEGIN("p10.heap.info.no_serialize"); info = 0x55; _ret = p10_norm('B', HeapQueryInformation(ns, HeapCompatibilityInformation, &info, 4, NULL)); P10_X("info=%lu", (unsigned long)info); PROBE_END();
    PROBE_BEGIN("p10.heap.info.fixed"); info = 0x55; _ret = p10_norm('B', HeapQueryInformation(fx, HeapCompatibilityInformation, &info, 4, NULL)); P10_X("info=%lu", (unsigned long)info); PROBE_END();
    PROBE_BEGIN("p10.heap.info.small_buf"); len = 0; _ret = p10_norm('B', HeapQueryInformation(h, HeapCompatibilityInformation, &info, 2, &len)); P10_X("len=%u", (unsigned)len); PROBE_END();
    P10_P("p10.heap.info.bad_class", 'B', HeapQueryInformation(h, (HEAP_INFORMATION_CLASS)99, &info, 4, &len));
    for (i = 0; i < 4; i++) {
        char id[64];
        info = (ULONG)i;
        snprintf(id, sizeof(id), "p10.heap.setinfo.compat_%u", (unsigned)i);
        P10_P(id, 'B', HeapSetInformation(h, HeapCompatibilityInformation, &info, 4));
    }
    info = 2;
    P10_P("p10.heap.setinfo.lfh_no_serialize", 'B', HeapSetInformation(ns, HeapCompatibilityInformation, &info, 4));
    P10_P("p10.heap.setinfo.lfh_fixed", 'B', HeapSetInformation(fx, HeapCompatibilityInformation, &info, 4));
    P10_P("p10.heap.setinfo.lfh_short_len", 'B', HeapSetInformation(h, HeapCompatibilityInformation, &info, 2));
    PROBE_BEGIN("p10.heap.info.after_lfh"); info = 0x55; _ret = p10_norm('B', HeapQueryInformation(h, HeapCompatibilityInformation, &info, 4, NULL)); P10_X("info=%lu", (unsigned long)info); PROBE_END();
    P10_P("p10.heap.setinfo.terminate_on_corruption", 'B', HeapSetInformation(NULL, HeapEnableTerminationOnCorruption, NULL, 0));
    P10_P("p10.heap.setinfo.terminate_with_len", 'B', HeapSetInformation(NULL, HeapEnableTerminationOnCorruption, &info, 4));
    P10_P("p10.heap.setinfo.bad_class", 'B', HeapSetInformation(h, (HEAP_INFORMATION_CLASS)99, &info, 4));
    {
        DWORD opt[2] = { 1, 0 };
        P10_P("p10.heap.setinfo.optimize_resources", 'B', HeapSetInformation(h, (HEAP_INFORMATION_CLASS)3, opt, sizeof(opt)));
        opt[0] = 99;
        P10_P("p10.heap.setinfo.optimize_bad_version", 'B', HeapSetInformation(h, (HEAP_INFORMATION_CLASS)3, opt, sizeof(opt)));
        P10_P("p10.heap.setinfo.optimize_short_len", 'B', HeapSetInformation(h, (HEAP_INFORMATION_CLASS)3, opt, 4));
    }
    PROBE_BEGIN("p10.heap.exec.block_protect");
        MEMORY_BASIC_INFORMATION mi;
        void *a = HeapAlloc(ex, 0, 64), *b = HeapAlloc(h, 0, 64);
        _ret = 0;
        if (a && VirtualQuery(a, &mi, sizeof(mi))) _ret = mi.Protect;
        if (b && VirtualQuery(b, &mi, sizeof(mi))) P10_X("plain=0x%lx", (unsigned long)mi.Protect);
        SetLastError(GLE_SENTINEL);
    PROBE_END();
    {
        struct { DWORD cb; SIZE_T alloc, commit, reserve, max; } sum;
        memset(&sum, 0, sizeof(sum));
        P10_C("p10.heap.summary.cb_zero", 'B', P10_K32, "HeapSummary", P10_A(h), 0, P10_A(&sum));
        sum.cb = sizeof(sum);
        P10_CX("p10.heap.summary.ok", 'B', P10_K32, "HeapSummary", P10_X("sane=%d", sum.commit && sum.alloc <= sum.commit && sum.commit <= sum.reserve), P10_A(h), 0, P10_A(&sum));
    }
    P10_P("p10.heap.destroy.no_serialize", 'B', HeapDestroy(ns));
    P10_P("p10.heap.destroy.execute", 'B', HeapDestroy(ex));
    P10_P("p10.heap.destroy.gen_exc", 'B', HeapDestroy(ge));
    P10_P("p10.heap.destroy.fixed", 'B', HeapDestroy(fx));
    P10_P("p10.heap.destroy.lfh", 'B', HeapDestroy(h));
    P10_P("p10.heap.destroy.bogus", 'B', HeapDestroy(g_bogus_h));
}

typedef struct { uint64_t type; union { uint64_t u; void *p; } v; } P10_MEM_EXT; /* MEM_EXTENDED_PARAMETER */
typedef struct { void *lo, *hi; SIZE_T align; } P10_MEM_REQ;                     /* MEM_ADDRESS_REQUIREMENTS */
typedef void *(WINAPI *p10_fn_va2)(HANDLE, void *, SIZE_T, ULONG, ULONG, P10_MEM_EXT *, ULONG);
typedef void *(WINAPI *p10_fn_mv3)(HANDLE, HANDLE, void *, ULONG64, SIZE_T, ULONG, ULONG, P10_MEM_EXT *, ULONG);

#define P10_RSV_PH (MEM_RESERVE | 0x40000)  /* MEM_RESERVE_PLACEHOLDER */
#define P10_REPL   0x4000                   /* MEM_REPLACE_PLACEHOLDER */
#define P10_REL_PH (MEM_RELEASE | 2)        /* MEM_PRESERVE_PLACEHOLDER */
#define P10_REL_CO (MEM_RELEASE | 1)        /* MEM_COALESCE_PLACEHOLDERS */

static void p10_vq(const char *id, void *p, SIZE_T size)
{
    PROBE_BEGIN(id);
        MEMORY_BASIC_INFORMATION m;
        memset(&m, 0, sizeof(m));
        _ret = p10_norm('B', VirtualQuery(p, &m, sizeof(m)) != 0);
        P10_X("state=0x%lx type=0x%lx prot=0x%lx aprot=0x%lx own_alloc=%d size_ok=%d", (unsigned long)m.State, (unsigned long)m.Type,
              (unsigned long)m.Protect, (unsigned long)m.AllocationProtect, m.AllocationBase == p, m.RegionSize == size);
    PROBE_END();
}

static void p10_vm(void)
{
    p10_fn_va2 va2 = (p10_fn_va2)gpa("kernelbase.dll", "VirtualAlloc2");
    p10_fn_mv3 mv3 = (p10_fn_mv3)gpa("kernelbase.dll", "MapViewOfFile3");
    BOOL (WINAPI *uv2)(HANDLE, void *, ULONG) = (BOOL (WINAPI *)(HANDLE, void *, ULONG))gpa("kernelbase.dll", "UnmapViewOfFile2");
    const SIZE_T G = 0x10000;
    HANDLE self = GetCurrentProcess(), sec;
    BYTE *volatile p = NULL, *volatile q = NULL, *volatile r = NULL;
    P10_MEM_EXT ep[2];
    P10_MEM_REQ req;
    size_t i;

    P10_P("p10.heap.vm2.exported", 'S', va2 && mv3 && uv2);
    if (!va2 || !mv3 || !uv2) return;

    P10_P("p10.heap.va2.commit", 'H', p = va2(NULL, NULL, G, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, NULL, 0));
    if (p) VirtualFree(p, 0, MEM_RELEASE);
    P10_P("p10.heap.va2.commit_self_handle", 'H', p = va2(self, NULL, G, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, NULL, 0));
    if (p) VirtualFree(p, 0, MEM_RELEASE);
    P10_P("p10.heap.va2.bad_handle", 'H', va2(g_bogus_h, NULL, G, MEM_RESERVE, PAGE_NOACCESS, NULL, 0));
    P10_P("p10.heap.va2.size_zero", 'H', va2(NULL, NULL, 0, MEM_RESERVE, PAGE_NOACCESS, NULL, 0));
    P10_P("p10.heap.va2.type_zero", 'H', va2(NULL, NULL, G, 0, PAGE_NOACCESS, NULL, 0));
    P10_P("p10.heap.va2.prot_zero", 'H', va2(NULL, NULL, G, MEM_RESERVE, 0, NULL, 0));
    P10_P("p10.heap.va2.params_null_count_1", 'H', va2(NULL, NULL, G, MEM_RESERVE, PAGE_NOACCESS, NULL, 1));
    P10_P("p10.heap.ph.not_noaccess", 'H', va2(NULL, NULL, G, P10_RSV_PH, PAGE_READWRITE, NULL, 0));
    P10_P("p10.heap.ph.with_commit", 'H', va2(NULL, NULL, G, P10_RSV_PH | MEM_COMMIT, PAGE_NOACCESS, NULL, 0));
    P10_P("p10.heap.ph.without_reserve", 'H', va2(NULL, NULL, G, 0x40000, PAGE_NOACCESS, NULL, 0));
    P10_P("p10.heap.ph.plain_virtualalloc", 'H', VirtualAlloc(NULL, G, P10_RSV_PH, PAGE_NOACCESS));

    /* address requirements */
    {
        static const struct { const char *id; SIZE_T align; ULONG_PTR lo, hi; int type, count; BOOL base; } ar[] = {
            { "align_1m",      0x100000, 0, 0, 1, 1, 0 }, { "align_zero",   0, 0, 0, 1, 1, 0 },          { "align_4k",     0x1000, 0, 0, 1, 1, 0 },
            { "align_odd",     0x30000, 0, 0, 1, 1, 0 },  { "hi_below_16m", 0, 0, 0xffffff, 1, 1, 0 },   { "hi_unaligned", 0, 0, 0x1000000, 1, 1, 0 },
            { "lo_unaligned",  0, 0x1234, 0, 1, 1, 0 },   { "lo_above_hi",  0, 0x20000000, 0x1ffffff, 1, 1, 0 }, { "duplicate", 0x100000, 0, 0, 1, 2, 0 },
            { "type_zero",     0, 0, 0, 0, 1, 0 },        { "type_bad",     0, 0, 0, 99, 1, 0 },          { "with_base", 0x100000, 0, 0, 1, 1, 1 },
        };
        for (i = 0; i < P10_N(ar); i++) {
            char id[64];
            memset(ep, 0, sizeof(ep));
            req.lo = (void *)ar[i].lo; req.hi = (void *)ar[i].hi; req.align = ar[i].align;
            ep[0].type = ep[1].type = (uint64_t)ar[i].type;
            ep[0].v.p = ep[1].v.p = &req;
            snprintf(id, sizeof(id), "p10.heap.va2.req.%s", ar[i].id);
            PROBE_BEGIN(id);
                p = va2(NULL, ar[i].base ? (void *)P10_A(0x30000000) : NULL, G, MEM_RESERVE, PAGE_NOACCESS, ep, (ULONG)ar[i].count);
                _ret = p10_norm('H', P10_A(p));
                if (p) P10_X("honoured=%d", (!req.align || !(P10_A(p) & (req.align - 1))) && (!req.hi || P10_A(p) + G - 1 <= P10_A(req.hi)));
            PROBE_END();
            if (p) VirtualFree(p, 0, MEM_RELEASE);
        }
    }

    /* an ordinary reservation is not a placeholder */
    p = VirtualAlloc(NULL, 2 * G, MEM_RESERVE, PAGE_NOACCESS);
    if (p) {
        P10_P("p10.heap.ph.split_plain_reserve", 'B', VirtualFree(p, G, P10_REL_PH));
        P10_P("p10.heap.ph.coalesce_plain_reserve", 'B', VirtualFree(p, 2 * G, P10_REL_CO));
        P10_P("p10.heap.ph.replace_plain_reserve", 'H', va2(NULL, p, 2 * G, MEM_RESERVE | MEM_COMMIT | P10_REPL, PAGE_READWRITE, NULL, 0));
        VirtualFree(p, 0, MEM_RELEASE);
    }

    P10_P("p10.heap.ph.reserve", 'H', p = va2(NULL, NULL, 2 * G, P10_RSV_PH, PAGE_NOACCESS, NULL, 0));
    if (!p) return;
    q = p + G;
    p10_vq("p10.heap.ph.query_whole", p, 2 * G);
    P10_P("p10.heap.ph.commit_without_replace", 'H', VirtualAlloc(p, G, MEM_COMMIT, PAGE_READWRITE));
    P10_P("p10.heap.ph.preserve_whole_size_zero", 'B', VirtualFree(p, 0, P10_REL_PH));
    P10_P("p10.heap.ph.preserve_and_coalesce", 'B', VirtualFree(p, G, MEM_RELEASE | 3));
    P10_P("p10.heap.ph.preserve_with_decommit", 'B', VirtualFree(p, G, MEM_DECOMMIT | 2));
    P10_P("p10.heap.ph.split_past_end", 'B', VirtualFree(p, 3 * G, P10_REL_PH));
    P10_P("p10.heap.ph.replace_part_unsplit", 'H', va2(NULL, p, G, MEM_RESERVE | MEM_COMMIT | P10_REPL, PAGE_READWRITE, NULL, 0));
    P10_P("p10.heap.ph.split", 'B', VirtualFree(p, G, P10_REL_PH));
    p10_vq("p10.heap.ph.query_low", p, G);
    p10_vq("p10.heap.ph.query_high", q, G);
    P10_P("p10.heap.ph.coalesce_one", 'B', VirtualFree(p, G, P10_REL_CO));
    P10_P("p10.heap.ph.coalesce", 'B', VirtualFree(p, 2 * G, P10_REL_CO));
    p10_vq("p10.heap.ph.query_merged", p, 2 * G);
    P10_P("p10.heap.ph.split_4k", 'B', VirtualFree(p, 0x1000, P10_REL_PH));
    P10_P("p10.heap.ph.coalesce_4k", 'B', VirtualFree(p, 2 * G, P10_REL_CO));
    P10_P("p10.heap.ph.split_again", 'B', VirtualFree(p, G, P10_REL_PH));

    /* private memory into a placeholder and back */
    P10_P("p10.heap.ph.replace_wrong_size", 'H', va2(NULL, p, G / 2, MEM_RESERVE | MEM_COMMIT | P10_REPL, PAGE_READWRITE, NULL, 0));
    P10_P("p10.heap.ph.replace_across_two", 'H', va2(NULL, p, 2 * G, MEM_RESERVE | MEM_COMMIT | P10_REPL, PAGE_READWRITE, NULL, 0));
    P10_P("p10.heap.ph.replace_private", 'B', (r = va2(NULL, p, G, MEM_RESERVE | MEM_COMMIT | P10_REPL, PAGE_READWRITE, NULL, 0)) == p);
    p10_vq("p10.heap.ph.query_private", p, G);
    if (r) {
        P10_P("p10.heap.ph.private_rw", 'S', (p[0] = 0x5a, p[0]));
        P10_P("p10.heap.ph.replace_twice", 'H', va2(NULL, p, G, MEM_RESERVE | MEM_COMMIT | P10_REPL, PAGE_READWRITE, NULL, 0));
        P10_P("p10.heap.ph.coalesce_with_private", 'B', VirtualFree(p, 2 * G, P10_REL_CO));
        P10_P("p10.heap.ph.private_back", 'B', VirtualFree(p, G, P10_REL_PH));
        p10_vq("p10.heap.ph.query_private_back", p, G);
    }

    /* section views */
    BOOL volatile lo = FALSE, hi = FALSE;
    sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, (DWORD)G, NULL);
    if (sec) {
        P10_P("p10.heap.mv3.plain", 'H', r = mv3(sec, self, NULL, 0, G, 0, PAGE_READWRITE, NULL, 0));
        if (r) {
            P10_P("p10.heap.mv3.plain_unmap_preserve", 'B', uv2(self, r, 2));
            P10_P("p10.heap.mv3.plain_vfree_preserve", 'B', VirtualFree(r, G, P10_REL_PH));
            P10_P("p10.heap.mv3.plain_unmap", 'B', uv2(self, r, 0));
        }
        P10_P("p10.heap.mv3.null_process", 'H', r = mv3(sec, NULL, NULL, 0, G, 0, PAGE_READWRITE, NULL, 0));
        if (r) UnmapViewOfFile(r);
        P10_P("p10.heap.mv3.bad_section", 'H', mv3(g_bogus_h, self, NULL, 0, G, 0, PAGE_READWRITE, NULL, 0));
        P10_P("p10.heap.mv3.bad_process", 'H', mv3(sec, g_bogus_h, NULL, 0, G, 0, PAGE_READWRITE, NULL, 0));
        P10_P("p10.heap.mv3.offset_unaligned", 'H', mv3(sec, self, NULL, 0x100, 0x100, 0, PAGE_READWRITE, NULL, 0));
        P10_P("p10.heap.mv3.too_big", 'H', mv3(sec, self, NULL, 0, 4 * G, 0, PAGE_READWRITE, NULL, 0));
        P10_P("p10.heap.mv3.prot_zero", 'H', mv3(sec, self, NULL, 0, G, 0, 0, NULL, 0));
        P10_P("p10.heap.mv3.over_placeholder_no_replace", 'H', mv3(sec, self, p, 0, G, 0, PAGE_READWRITE, NULL, 0));
        P10_P("p10.heap.mv3.replace_null_base", 'H', mv3(sec, self, NULL, 0, G, P10_REPL, PAGE_READWRITE, NULL, 0));
        P10_P("p10.heap.mv3.replace_wrong_size", 'H', mv3(sec, self, p, 0, 0x1000, P10_REPL, PAGE_READWRITE, NULL, 0));
        P10_P("p10.heap.mv3.replace_low", 'B', lo = mv3(sec, self, p, 0, G, P10_REPL, PAGE_READWRITE, NULL, 0) == p);
        P10_P("p10.heap.mv3.replace_high", 'B', hi = mv3(sec, self, q, 0, G, P10_REPL, PAGE_READWRITE, NULL, 0) == q);
        p10_vq("p10.heap.mv3.query_view", p, G);
        PROBE_BEGIN("p10.heap.mv3.ring_mirror"); if (lo && hi) { p[16] = 0x77; q[17] = 0x78; _ret = q[16] == 0x77 && p[17] == 0x78; } SetLastError(GLE_SENTINEL); PROBE_END();
        P10_P("p10.heap.mv3.vfree_view", 'B', VirtualFree(p, G, P10_REL_PH));
        P10_P("p10.heap.mv3.unmap_bad_flag", 'B', uv2(self, p, 4));
        P10_P("p10.heap.mv3.unmap_bad_process", 'B', uv2(g_bogus_h, p, 0));
        P10_P("p10.heap.mv3.unmap_preserve", 'B', uv2(self, p, 2));
        p10_vq("p10.heap.mv3.query_preserved", p, G);
        P10_P("p10.heap.mv3.unmap_twice", 'B', uv2(self, p, 2));
        P10_P("p10.heap.mv3.unmap_high_plain", 'B', uv2(self, q, 0));
        PROBE_BEGIN("p10.heap.mv3.query_high_freed"); MEMORY_BASIC_INFORMATION mi; memset(&mi, 0, sizeof(mi)); VirtualQuery(q, &mi, sizeof(mi)); _ret = p10_norm('S', mi.State); PROBE_END();
        CloseHandle(sec);
    }
    P10_P("p10.heap.ph.release_low", 'B', VirtualFree(p, 0, MEM_RELEASE));
    P10_P("p10.heap.ph.release_low_twice", 'B', VirtualFree(p, 0, MEM_RELEASE));
}

static void p10_mitigation(void)
{
    size_t i;
    for (i = 0; i < 21; i++) {
        DWORD v[2] = { 0, 0 };
        char id[64];
        int env = i == 1 || i == 7 || i == 14 || i == 15 || i == 16; /* depends on exe headers or CPU */
        snprintf(id, sizeof(id), "p10.heap.mitig.get_%u", (unsigned)i);
        P10_CX(id, 'B', P10_K32, "GetProcessMitigationPolicy", if (_ret && !env && i != 5) P10_X("flags=0x%lx", (unsigned long)v[0]), P10_A(GetCurrentProcess()), i, P10_A(v), i == 0 || i == 5 ? 8 : 4);
    }
    {
        DWORD v[4] = { 0, 0, 0, 0 };
        P10_C("p10.heap.mitig.get_bad_enum", 'B', P10_K32, "GetProcessMitigationPolicy", P10_A(GetCurrentProcess()), 99, P10_A(v), 4);
        P10_C("p10.heap.mitig.get_short", 'B', P10_K32, "GetProcessMitigationPolicy", P10_A(GetCurrentProcess()), 2, P10_A(v), 2);
        P10_C("p10.heap.mitig.get_long", 'B', P10_K32, "GetProcessMitigationPolicy", P10_A(GetCurrentProcess()), 2, P10_A(v), 16);
        P10_C("p10.heap.mitig.get_null", 'B', P10_K32, "GetProcessMitigationPolicy", P10_A(GetCurrentProcess()), 2, 0, 4);
        P10_C("p10.heap.mitig.get_bad_handle", 'B', P10_K32, "GetProcessMitigationPolicy", P10_A(g_bogus_h), 2, P10_A(v), 4);
        P10_C("p10.heap.mitig.set_bad_enum", 'B', P10_K32, "SetProcessMitigationPolicy", 99, P10_A(v), 4);
        P10_C("p10.heap.mitig.set_short", 'B', P10_K32, "SetProcessMitigationPolicy", 2, P10_A(v), 2);
        P10_C("p10.heap.mitig.set_mask_readonly", 'B', P10_K32, "SetProcessMitigationPolicy", 5, P10_A(v), 8);
        P10_C("p10.heap.mitig.cfg_targets_null", 'B', "kernelbase.dll", "SetProcessValidCallTargets", P10_A(GetCurrentProcess()), 0, 0x1000, 0, 0);
        P10_C("p10.heap.mitig.dep_policy_set_bad", 'B', P10_K32, "SetProcessDEPPolicy", 0xff);
        P10_C("p10.heap.mitig.dep_policy_get", 'B', P10_K32, "GetProcessDEPPolicy", P10_A(GetCurrentProcess()), P10_A(&v[0]), P10_A(&v[1]));
    }
}

/* ------------------------------------------------------------------ 3. topology, power, SetupAPI, ETW, PDH */
static void p10_cpu(void)
{
    static const struct { const char *id; DWORD rel; } rels[] = {
        { "core", 0 }, { "numa", 1 }, { "cache", 2 }, { "package", 3 }, { "group", 4 }, { "die", 5 }, { "numa_ex", 6 }, { "module", 7 }, { "bad_8", 8 }, { "bad_0x1234", 0x1234 }, { "all", 0xffff },
    };
    void *f = gpa(P10_K32, "GetLogicalProcessorInformationEx");
    char id[64];
    size_t i;
    if (f) for (i = 0; i < P10_N(rels); i++) {
        DWORD len = 0, full;
        BYTE *b, dummy[4];
        ULONG_PTR a[3];
        a[0] = rels[i].rel; a[1] = 0; a[2] = P10_A(&len);
        snprintf(id, sizeof(id), "p10.topo.glpie.%s.size", rels[i].id);
        PROBE_BEGIN(id); _ret = p10_norm('B', p10_call(f, 3, a)); P10_X("len_gt0=%d", len > 0); PROBE_END();
        full = len;
        len = 1;
        a[1] = P10_A(dummy);
        snprintf(id, sizeof(id), "p10.topo.glpie.%s.small", rels[i].id);
        PROBE_BEGIN(id); _ret = p10_norm('B', p10_call(f, 3, a)); P10_X("same_len=%d", len == full); PROBE_END();
        if (!full || full > 0x100000 || !(b = calloc(1, full))) continue;
        len = full;
        a[1] = P10_A(b);
        snprintf(id, sizeof(id), "p10.topo.glpie.%s.full", rels[i].id);
        PROBE_BEGIN(id);
            DWORD off = 0, recs = 0, bad = 0;
            _ret = p10_norm('B', p10_call(f, 3, a));
            while (_ret && off + 8 <= len) {
                DWORD rel = *(DWORD *)(b + off), sz = *(DWORD *)(b + off + 4);
                if (sz < 8) break;
                /* RelationNumaNodeEx answers as RelationNumaNode */
                if (rels[i].rel != 0xffff && rel != rels[i].rel && !(rels[i].rel == 6 && rel == 1)) bad++;
                if (rel == 2 && (b[off + 8] < 1 || b[off + 8] > 4)) bad++;                         /* cache level */
                if (rel == 4 && (*(WORD *)(b + off + 10) < 1 || *(WORD *)(b + off + 8) < *(WORD *)(b + off + 10))) bad++; /* group counts */
                recs++;
                off += sz;
            }
            P10_X("recs_gt0=%d bad=%lu exact=%d", recs > 0, (unsigned long)bad, off == len);
        PROBE_END();
        free(b);
    }
    P10_C("p10.topo.glpie.null_len", 'B', P10_K32, "GetLogicalProcessorInformationEx", 0, 0, 0);
    {
        DWORD len = 0;
        P10_CX("p10.topo.glpi.size", 'B', P10_K32, "GetLogicalProcessorInformation", P10_X("rec_multiple=%d", len && len % (sizeof(void *) == 8 ? 32 : 24) == 0), 0, P10_A(&len));
        P10_C("p10.topo.glpi.null_len", 'B', P10_K32, "GetLogicalProcessorInformation", 0, 0);
    }
    {
        DWORD buf[64]; USHORT node = 0; ULONG64 mask[4]; UCHAR uc = 0; ULONG ul = 0;
        PROCESSOR_NUMBER pn = { 0, 0, 0 };
        void *pa = gpa(P10_K32, "GetActiveProcessorCount"), *pm = gpa(P10_K32, "GetMaximumProcessorCount");
        ULONG_PTR all = 0xffff;
        memset(buf, 0, sizeof(buf));
        P10_P("p10.topo.count.active_le_max", 'S', pa && pm && (DWORD)p10_call(pa, 1, &all) && (DWORD)p10_call(pa, 1, &all) <= (DWORD)p10_call(pm, 1, &all));
        P10_C("p10.topo.count.active_bad_group", 'V', P10_K32, "GetActiveProcessorCount", 99);
        P10_C("p10.topo.count.max_bad_group", 'V', P10_K32, "GetMaximumProcessorCount", 99);
        P10_CX("p10.topo.count.groups", 'S', P10_K32, "GetActiveProcessorGroupCount", _ret = (_ret & 0xffff) >= 1);
        P10_C("p10.topo.numa.highest", 'B', P10_K32, "GetNumaHighestNodeNumber", P10_A(&ul));
        P10_C("p10.topo.numa.highest_null", 'B', P10_K32, "GetNumaHighestNodeNumber", 0);
        P10_C("p10.topo.numa.mask_node0", 'B', P10_K32, "GetNumaNodeProcessorMaskEx", 0, P10_A(mask));
        P10_C("p10.topo.numa.mask_bad_node", 'B', P10_K32, "GetNumaNodeProcessorMaskEx", 0xfffe, P10_A(mask));
        P10_C("p10.topo.numa.old_mask_bad_node", 'B', P10_K32, "GetNumaNodeProcessorMask", 0xfe, P10_A(mask));
        P10_CX("p10.topo.numa.node_bad_cpu", 'B', P10_K32, "GetNumaProcessorNode", P10_X("node=0x%x", uc), 0xfe, P10_A(&uc));
        P10_C("p10.topo.numa.avail_bad_node", 'B', P10_K32, "GetNumaAvailableMemoryNodeEx", 0xfffe, P10_A(mask));
        pn.Group = 99;
        P10_C("p10.topo.numa.node_ex_bad_group", 'B', P10_K32, "GetNumaProcessorNodeEx", P10_A(&pn), P10_A(&node));
        P10_C("p10.topo.numa.valloc_bad_node", 'H', P10_K32, "VirtualAllocExNuma", P10_A(GetCurrentProcess()), 0, 0x1000, MEM_RESERVE, PAGE_NOACCESS, 0xfffe);
        P10_CX("p10.topo.affinity.process_in_system", 'B', P10_K32, "GetProcessAffinityMask", P10_X("subset=%d", mask[0] && !((ULONG_PTR)mask[0] & ~(ULONG_PTR)mask[1])), P10_A(GetCurrentProcess()), P10_A(memset(mask, 0, sizeof(mask))), P10_A(&mask[1]));
        P10_C("p10.topo.affinity.thread_zero", 'V', P10_K32, "SetThreadAffinityMask", P10_A(GetCurrentThread()), 0);
        P10_C("p10.topo.affinity.process_zero", 'B', P10_K32, "SetProcessAffinityMask", P10_A(GetCurrentProcess()), 0);
        P10_C("p10.topo.affinity.group_bad", 'B', P10_K32, "SetThreadGroupAffinity", P10_A(GetCurrentThread()), P10_A(memset(buf, 0xff, 16)), 0);
        P10_C("p10.topo.ideal.bad", 'V', P10_K32, "SetThreadIdealProcessor", P10_A(GetCurrentThread()), 200);
        P10_CX("p10.topo.ideal.query", 'S', P10_K32, "SetThreadIdealProcessor", _ret = (uint32_t)_ret != 0xffffffffu, P10_A(GetCurrentThread()), 64 /* MAXIMUM_PROCESSORS on x64 */ >> (sizeof(void *) == 4));
        P10_CX("p10.topo.cpusets.system_size", 'B', P10_K32, "GetSystemCpuSetInformation", P10_X("len_gt0=%d", ul > 0), 0, 0, P10_A(&ul), P10_A(GetCurrentProcess()), 0);
        P10_C("p10.topo.cpusets.default_none", 'B', P10_K32, "GetProcessDefaultCpuSets", P10_A(GetCurrentProcess()), 0, 0, P10_A(&ul));
        buf[0] = 0xffffffff;
        P10_C("p10.topo.cpusets.set_bad_id", 'B', P10_K32, "SetThreadSelectedCpuSets", P10_A(GetCurrentThread()), P10_A(buf), 1);
    }
}

static void p10_display(void)
{
    UINT32 np = 0, nm = 0;
    static uint64_t paths[16 * 72 / 8], modes[32 * 64 / 8];
    DWORD hdr[64];
    static const DWORD fl[] = { 0, 1, 2, 3, 4, 6, 0x80000000 };
    char id[64];
    size_t i;
    for (i = 0; i < P10_N(fl); i++) {
        snprintf(id, sizeof(id), "p10.topo.qdc.sizes_0x%lx", (unsigned long)fl[i]);
        P10_C(id, 'S', "user32.dll", "GetDisplayConfigBufferSizes", fl[i], P10_A(&np), P10_A(&nm));
    }
    P10_C("p10.topo.qdc.sizes_null_paths", 'S', "user32.dll", "GetDisplayConfigBufferSizes", 2, 0, P10_A(&nm));
    P10_C("p10.topo.qdc.sizes_null_modes", 'S', "user32.dll", "GetDisplayConfigBufferSizes", 2, P10_A(&np), 0);
    np = 16; nm = 32;
    P10_C("p10.topo.qdc.null_all", 'S', "user32.dll", "QueryDisplayConfig", 2, 0, 0, 0, 0, 0);
    P10_C("p10.topo.qdc.null_paths", 'S', "user32.dll", "QueryDisplayConfig", 2, P10_A(&np), 0, P10_A(&nm), P10_A(modes), 0);
    np = 16; nm = 32;
    P10_C("p10.topo.qdc.flags_zero", 'S', "user32.dll", "QueryDisplayConfig", 0, P10_A(&np), P10_A(paths), P10_A(&nm), P10_A(modes), 0);
    np = 16; nm = 32;
    P10_C("p10.topo.qdc.active_with_topology", 'S', "user32.dll", "QueryDisplayConfig", 2, P10_A(&np), P10_A(paths), P10_A(&nm), P10_A(modes), P10_A(hdr));
    np = 16; nm = 32;
    P10_C("p10.topo.qdc.database_no_topology", 'S', "user32.dll", "QueryDisplayConfig", 4, P10_A(&np), P10_A(paths), P10_A(&nm), P10_A(modes), 0);
    np = nm = 0;
    P10_C("p10.topo.qdc.counts_zero", 'S', "user32.dll", "QueryDisplayConfig", 2, P10_A(&np), P10_A(paths), P10_A(&nm), P10_A(modes), 0);
    np = 16; nm = 32;
    P10_CX("p10.topo.qdc.active", 'S', "user32.dll", "QueryDisplayConfig", P10_X("np_le=%d nm_le=%d", np <= 16, nm <= 32), 2, P10_A(&np), P10_A(paths), P10_A(&nm), P10_A(modes), 0);
    memset(hdr, 0, sizeof(hdr));
    P10_C("p10.topo.dcgdi.null", 'S', "user32.dll", "DisplayConfigGetDeviceInfo", 0);
    P10_C("p10.topo.dcgdi.zero", 'S', "user32.dll", "DisplayConfigGetDeviceInfo", P10_A(hdr));
    hdr[0] = 1; hdr[1] = 20; /* DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME with a short size */
    P10_C("p10.topo.dcgdi.short", 'S', "user32.dll", "DisplayConfigGetDeviceInfo", P10_A(hdr));
    hdr[1] = 84; hdr[2] = 0x7fff1234; hdr[4] = 99;
    P10_C("p10.topo.dcgdi.bad_adapter", 'S', "user32.dll", "DisplayConfigGetDeviceInfo", P10_A(hdr));
    P10_C("p10.topo.dcsdi.null", 'S', "user32.dll", "DisplayConfigSetDeviceInfo", 0);
    P10_C("p10.topo.sdc.flags_zero", 'S', "user32.dll", "SetDisplayConfig", 0, 0, 0, 0, 0);
    P10_C("p10.topo.sdc.validate_no_source", 'S', "user32.dll", "SetDisplayConfig", 0, 0, 0, 0, 0x40); /* SDC_VALIDATE only */
}

static const GUID p10_guid_hid   = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };
static const GUID p10_guid_disk  = { 0x53F56307, 0xB6BF, 0x11D0, { 0x94, 0xF2, 0x00, 0xA0, 0xC9, 0x1E, 0xFB, 0x8B } };
static const GUID p10_guid_bogus = { 0x10101010, 0x1234, 0x4321, { 1, 2, 3, 4, 5, 6, 7, 8 } };

static DWORD WINAPI p10_setupapi(LPVOID param)
{
    static const struct { const char *id; const GUID *g; const WCHAR *en; DWORD fl; } gcd[] = {
        { "hid", &p10_guid_hid, NULL, 0x12 }, { "disk", &p10_guid_disk, NULL, 0x12 }, { "bogus_class", &p10_guid_bogus, NULL, 0x12 }, { "null_flags0", NULL, NULL, 0 },
        { "all", NULL, NULL, 0x4 }, { "bad_enumerator", NULL, L"P10NOSUCH", 0x4 }, { "setup_class_bogus", &p10_guid_bogus, NULL, 0x2 }, { "all_iface", NULL, NULL, 0x14 },
    };
    HANDLE (WINAPI *pGet)(const GUID *, const WCHAR *, HWND, DWORD) = (HANDLE (WINAPI *)(const GUID *, const WCHAR *, HWND, DWORD))gpa("setupapi.dll", "SetupDiGetClassDevsW");
    struct { DWORD cb; GUID g; DWORD inst; ULONG_PTR rsv; } did;
    GUID g;
    ULONG len = 0;
    DWORD node = 0, need = 0;
    WCHAR wb[8];
    char id[64];
    size_t i;
    (void)param;
    if (pGet) for (i = 0; i < P10_N(gcd); i++) {
        HANDLE volatile s = INVALID_HANDLE_VALUE;
        snprintf(id, sizeof(id), "p10.topo.setup.classdevs_%s", gcd[i].id);
        P10_P(id, 'H', s = pGet(gcd[i].g, gcd[i].en, NULL, gcd[i].fl));
        if (s == INVALID_HANDLE_VALUE) continue;
        memset(&did, 0, sizeof(did));
        if (i > 1) { /* hid and disk: whether a device exists depends on the host */
            snprintf(id, sizeof(id), "p10.topo.setup.enum_cb0_%s", gcd[i].id);
            P10_C(id, 'B', "setupapi.dll", "SetupDiEnumDeviceInfo", P10_A(s), 0, P10_A(&did));
        }
        did.cb = sizeof(did);
        snprintf(id, sizeof(id), "p10.topo.setup.enum_end_%s", gcd[i].id);
        P10_C(id, 'B', "setupapi.dll", "SetupDiEnumDeviceInfo", P10_A(s), 1000000, P10_A(&did));
        snprintf(id, sizeof(id), "p10.topo.setup.destroy_%s", gcd[i].id);
        P10_C(id, 'B', "setupapi.dll", "SetupDiDestroyDeviceInfoList", P10_A(s));
    }
    did.cb = sizeof(did);
    P10_C("p10.topo.setup.destroy_invalid", 'B', "setupapi.dll", "SetupDiDestroyDeviceInfoList", (ULONG_PTR)-1);
    P10_C("p10.topo.setup.destroy_null", 'B', "setupapi.dll", "SetupDiDestroyDeviceInfoList", 0);
    P10_C("p10.topo.setup.enum_bad_set", 'B', "setupapi.dll", "SetupDiEnumDeviceInfo", (ULONG_PTR)-1, 0, P10_A(&did));
    P10_C("p10.topo.setup.iface_bad_set", 'B', "setupapi.dll", "SetupDiEnumDeviceInterfaces", (ULONG_PTR)-1, 0, P10_A(&p10_guid_hid), 0, P10_A(&did));
    P10_C("p10.topo.setup.class_name_small", 'B', "setupapi.dll", "SetupDiClassNameFromGuidW", P10_A(&p10_guid_bogus), P10_A(wb), 8, P10_A(&need));
    P10_CX("p10.topo.setup.class_guids_none", 'B', "setupapi.dll", "SetupDiClassGuidsFromNameW", P10_X("need=%lu", (unsigned long)need), P10_A(L"P10NoSuchClass"), P10_A(&g), 1, P10_A(&need));
    P10_CX("p10.topo.hid.guid", 'S', "hid.dll", "HidD_GetHidGuid", _ret = !memcmp(&g, &p10_guid_hid, sizeof(g)), P10_A(memset(&g, 0, sizeof(g))));
    P10_C("p10.topo.hid.attributes_bad_handle", 'Z', "hid.dll", "HidD_GetAttributes", (ULONG_PTR)-1, P10_A(&did));
    P10_C("p10.topo.hid.preparsed_bad_handle", 'Z', "hid.dll", "HidD_GetPreparsedData", (ULONG_PTR)-1, P10_A(&did));

    P10_CX("p10.topo.cm.list_size", 'S', "cfgmgr32.dll", "CM_Get_Device_ID_List_SizeW", P10_X("len_gt0=%d", len > 0), P10_A(&len), 0, 0);
    P10_C("p10.topo.cm.list_size_null", 'S', "cfgmgr32.dll", "CM_Get_Device_ID_List_SizeW", 0, 0, 0);
    P10_C("p10.topo.cm.list_size_bad_flags", 'S', "cfgmgr32.dll", "CM_Get_Device_ID_List_SizeW", P10_A(&len), 0, 0x80000000);
    P10_C("p10.topo.cm.list_size_bad_enumerator", 'S', "cfgmgr32.dll", "CM_Get_Device_ID_List_SizeW", P10_A(&len), P10_A(L"P10NOSUCH"), 1);
    P10_C("p10.topo.cm.list_small", 'S', "cfgmgr32.dll", "CM_Get_Device_ID_ListW", 0, P10_A(wb), 1, 0);
    P10_C("p10.topo.cm.list_null", 'S', "cfgmgr32.dll", "CM_Get_Device_ID_ListW", 0, 0, 8, 0);
    P10_C("p10.topo.cm.locate_root", 'S', "cfgmgr32.dll", "CM_Locate_DevNodeW", P10_A(&node), 0, 0);
    P10_C("p10.topo.cm.locate_missing", 'S', "cfgmgr32.dll", "CM_Locate_DevNodeW", P10_A(&node), P10_A(L"ROOT\\P10NOSUCH\\0000"), 0);
    P10_C("p10.topo.cm.locate_bad_id", 'S', "cfgmgr32.dll", "CM_Locate_DevNodeW", P10_A(&node), P10_A(L"p10"), 0);
    P10_C("p10.topo.cm.locate_null_out", 'S', "cfgmgr32.dll", "CM_Locate_DevNodeW", 0, 0, 0);
    P10_C("p10.topo.cm.locate_bad_flags", 'S', "cfgmgr32.dll", "CM_Locate_DevNodeW", P10_A(&node), 0, 0x1000);
    P10_C("p10.topo.cm.status_bad_node", 'S', "cfgmgr32.dll", "CM_Get_DevNode_Status", P10_A(&len), P10_A(&need), 0x7fffffff, 0);
    P10_C("p10.topo.cm.child_null_out", 'S', "cfgmgr32.dll", "CM_Get_Child", 0, 1, 0);
    P10_CX("p10.topo.cm.iface_size_bogus", 'S', "cfgmgr32.dll", "CM_Get_Device_Interface_List_SizeW", P10_X("len=%lu", (unsigned long)len), P10_A(&len), P10_A(&p10_guid_bogus), 0, 0);
    P10_C("p10.topo.cm.map_cr_to_win32", 'S', "cfgmgr32.dll", "CM_MapCrToWin32Err", 0xd, 0x1234);
    return 0;
}

static void p10_power(void)
{
    BYTE buf[256];
    struct { ULONG ver; DWORD flags; const WCHAR *s; ULONG_PTR pad[3]; } rc;
    HANDLE volatile rq = NULL;
    HANDLE (WINAPI *create)(void *) = (HANDLE (WINAPI *)(void *))gpa(P10_K32, "PowerCreateRequest");
    void *scheme = NULL;
    size_t i;
    static const struct { const char *id; DWORD fl; } es[] = {
        { "continuous", ES_CONTINUOUS }, { "zero", 0 }, { "system", ES_SYSTEM_REQUIRED }, { "system_display", ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED },
        { "user_present", 4 }, { "awaymode_alone", 0x40 }, { "awaymode_continuous", ES_CONTINUOUS | 0x40 | ES_SYSTEM_REQUIRED }, { "unknown_bit", 0x10 }, { "restore", ES_CONTINUOUS },
    };
    char id[64];
    for (i = 0; i < P10_N(es); i++) {
        snprintf(id, sizeof(id), "p10.topo.power.es_%s", es[i].id);
        P10_P(id, 'V', SetThreadExecutionState(es[i].fl));
    }
    memset(buf, 0, sizeof(buf));
    P10_C("p10.topo.power.caps", 'S', "powrprof.dll", "CallNtPowerInformation", 4, 0, 0, P10_A(buf), 76);
    P10_C("p10.topo.power.caps_short", 'S', "powrprof.dll", "CallNtPowerInformation", 4, 0, 0, P10_A(buf), 4);
    P10_C("p10.topo.power.caps_null_out", 'S', "powrprof.dll", "CallNtPowerInformation", 4, 0, 0, 0, 0);
    P10_C("p10.topo.power.caps_with_input", 'S', "powrprof.dll", "CallNtPowerInformation", 4, P10_A(buf), 4, P10_A(buf), 76);
    P10_C("p10.topo.power.cpu_short", 'S', "powrprof.dll", "CallNtPowerInformation", 11, 0, 0, P10_A(buf), 1);
    P10_C("p10.topo.power.battery", 'S', "powrprof.dll", "CallNtPowerInformation", 5, 0, 0, P10_A(buf), 32);
    P10_C("p10.topo.power.level_minus_1", 'S', "powrprof.dll", "CallNtPowerInformation", 0xffffffff, 0, 0, P10_A(buf), 32);
    P10_C("p10.topo.power.pwr_caps", 'Z', "powrprof.dll", "GetPwrCapabilities", P10_A(buf));
    P10_C("p10.topo.power.active_scheme", 'S', "powrprof.dll", "PowerGetActiveScheme", 0, P10_A(&scheme));
    if (scheme) LocalFree(scheme);
    P10_C("p10.topo.power.active_scheme_null", 'S', "powrprof.dll", "PowerGetActiveScheme", 0, 0);
    P10_C("p10.topo.power.status", 'B', P10_K32, "GetSystemPowerStatus", P10_A(buf));
    P10_C("p10.topo.power.status_null", 'B', P10_K32, "GetSystemPowerStatus", 0);
    P10_C("p10.topo.power.device_state_bogus", 'B', P10_K32, "GetDevicePowerState", P10_A(g_bogus_h), P10_A(buf));

    memset(&rc, 0, sizeof(rc));
    rc.flags = 1; /* POWER_REQUEST_CONTEXT_SIMPLE_STRING */
    rc.s = L"p10";
    P10_P("p10.topo.power.request_create", 'H', rq = create ? create(&rc) : NULL);
    if (rq && rq != INVALID_HANDLE_VALUE) {
        P10_C("p10.topo.power.request_set", 'B', P10_K32, "PowerSetRequest", P10_A(rq), 1);
        P10_C("p10.topo.power.request_clear", 'B', P10_K32, "PowerClearRequest", P10_A(rq), 1);
        P10_C("p10.topo.power.request_clear_unset", 'B', P10_K32, "PowerClearRequest", P10_A(rq), 1);
        P10_C("p10.topo.power.request_set_bad_type", 'B', P10_K32, "PowerSetRequest", P10_A(rq), 99);
        CloseHandle(rq);
    }
    P10_C("p10.topo.power.request_set_bogus", 'B', P10_K32, "PowerSetRequest", P10_A(g_bogus_h), 1);
    rc.ver = 99;
    P10_P("p10.topo.power.request_bad_version", 'H', create ? create(&rc) : NULL);
    rc.ver = 0; rc.flags = 0;
    P10_P("p10.topo.power.request_bad_flags", 'H', create ? create(&rc) : NULL);
}

static DWORD WINAPI p10_etw(LPVOID param)
{
    static const char *const A = "advapi32.dll";
    struct { USHORT id; UCHAR ver, chan, level, op; USHORT task; ULONG64 kw; } ev = { 1, 0, 0, 4, 0, 0, 1 };
    struct { ULONG64 ptr; ULONG size, rsv; } dd[1] = { { 0, 4, 0 } };
    static union { uint64_t q[64]; DWORD d[128]; } props;
    uint64_t h = 0;
    GUID g, set = p10_guid_bogus;
    static const GUID zero;
    size_t i;
    (void)param;
    dd[0].ptr = P10_A(&h);

    P10_C("p10.topo.etw.register_null_guid", 'S', A, "EventRegister", 0, 0, 0, P10_A(&h));
    P10_C("p10.topo.etw.register_null_handle", 'S', A, "EventRegister", P10_A(&p10_guid_bogus), 0, 0, 0);
    P10_CX("p10.topo.etw.register", 'S', A, "EventRegister", P10_X("handle=%d", h != 0), P10_A(&p10_guid_bogus), 0, 0, P10_A(&h));
    P10_C("p10.topo.etw.write", 'S', A, "EventWrite", P10_U64(h), P10_A(&ev), 0, 0);
    P10_C("p10.topo.etw.write_data", 'S', A, "EventWrite", P10_U64(h), P10_A(&ev), 1, P10_A(dd));
    P10_C("p10.topo.etw.write_handle_0", 'S', A, "EventWrite", P10_U64(0ull), P10_A(&ev), 0, 0);
    P10_C("p10.topo.etw.write_string", 'S', A, "EventWriteString", P10_U64(h), 4, P10_U64(1ull), P10_A(L"p10"));
    P10_C("p10.topo.etw.write_string_null", 'S', A, "EventWriteString", P10_U64(h), 4, P10_U64(1ull), 0);
    P10_C("p10.topo.etw.write_string_handle_0", 'S', A, "EventWriteString", P10_U64(0ull), 4, P10_U64(1ull), P10_A(L"p10"));
    P10_C("p10.topo.etw.write_transfer", 'S', A, "EventWriteTransfer", P10_U64(h), P10_A(&ev), 0, 0, 0, 0);
    P10_C("p10.topo.etw.write_ex", 'S', A, "EventWriteEx", P10_U64(h), P10_A(&ev), P10_U64(0ull), 0, 0, 0, 0, 0);
    P10_C("p10.topo.etw.enabled", 'Z', A, "EventEnabled", P10_U64(h), P10_A(&ev));
    P10_C("p10.topo.etw.provider_enabled", 'Z', A, "EventProviderEnabled", P10_U64(h), 4, P10_U64(1ull));
    P10_C("p10.topo.etw.set_info_bad_class", 'S', A, "EventSetInformation", P10_U64(h), 99, 0, 0);
    P10_C("p10.topo.etw.set_info_short_traits", 'S', A, "EventSetInformation", P10_U64(h), 2, P10_A(&props), 1);
    P10_C("p10.topo.etw.set_info_handle_0", 'S', A, "EventSetInformation", P10_U64(0ull), 2, P10_A(&props), 1);
    for (i = 0; i <= 6; i++) { /* GET, SET, CREATE, GET_SET, CREATE_SET and the invalid ends */
        char id[64];
        snprintf(id, sizeof(id), "p10.topo.etw.activity_%u", (unsigned)i);
        g = set;
        P10_CX(id, 'S', A, "EventActivityIdControl", P10_X("in=%d zero=%d", !memcmp(&g, &set, sizeof(g)), !memcmp(&g, &zero, sizeof(g))), i, P10_A(&g));
        g = zero;
        {
            ULONG_PTR a[2];
            void *f = gpa(A, "EventActivityIdControl");
            a[0] = 2; a[1] = P10_A(&g);
            if (f) p10_call(f, 2, a); /* back to the zero activity ID */
        }
    }
    P10_C("p10.topo.etw.activity_null", 'S', A, "EventActivityIdControl", 1, 0);
    P10_C("p10.topo.etw.unregister", 'S', A, "EventUnregister", P10_U64(h));
    P10_C("p10.topo.etw.unregister_0", 'S', A, "EventUnregister", P10_U64(0ull));

    memset(&props, 0, sizeof(props)); /* EVENT_TRACE_PROPERTIES */
    P10_C("p10.topo.etw.start_null", 'S', A, "StartTraceW", P10_A(&h), P10_A(L"p10"), 0);
    P10_C("p10.topo.etw.start_size_0", 'S', A, "StartTraceW", P10_A(&h), P10_A(L"p10"), P10_A(&props));
    P10_C("p10.topo.etw.control_null", 'S', A, "ControlTraceW", P10_U64(0ull), P10_A(L"p10"), 0, 0);
    props.d[0] = sizeof(props);
    props.d[11] = 0x20000; /* WNODE_FLAG_TRACED_GUID */
    props.d[sizeof(void *) == 8 ? 29 : 28] = 120; /* LoggerNameOffset */
    P10_C("p10.topo.etw.query_missing_session", 'S', A, "ControlTraceW", P10_U64(0ull), P10_A(L"P10NoSuchSession"), P10_A(&props), 0);
    P10_C("p10.topo.etw.control_bad_code", 'S', A, "ControlTraceW", P10_U64(0ull), P10_A(L"P10NoSuchSession"), P10_A(&props), 99);
    P10_C("p10.topo.etw.query_all_null", 'S', A, "QueryAllTracesW", 0, 0, 0);
    P10_C("p10.topo.etw.close_invalid", 'S', A, "CloseTrace", P10_U64(~0ull));
    P10_C("p10.topo.etw.process_null", 'S', A, "ProcessTrace", 0, 0, 0, 0);
    return 0;
}

static DWORD WINAPI p10_pdh(LPVOID param)
{
    static const char *const P = "pdh.dll";
    static const struct { const char *id; const WCHAR *path; } vp[] = {
        { "null", NULL }, { "empty", L"" }, { "junk", L"p10 junk" }, { "backslash", L"\\" }, { "no_counter", L"\\System" }, { "no_object", L"\\P10NoSuchObject\\X" },
        { "no_such_counter", L"\\System\\P10NoSuch" }, { "unclosed_instance", L"\\Process(x\\ID Process" },
    };
    HANDLE q = NULL;
    void *volatile c = NULL;
    BYTE val[32];
    DWORD len = 0;
    size_t i;
    (void)param;
    P10_C("p10.topo.pdh.open_null", 'S', P, "PdhOpenQueryW", 0, 0, 0);
    P10_CX("p10.topo.pdh.open", 'S', P, "PdhOpenQueryW", P10_X("handle=%d", q != NULL), 0, 0, P10_A(&q));
    P10_C("p10.topo.pdh.collect_empty", 'S', P, "PdhCollectQueryData", P10_A(q));
    P10_C("p10.topo.pdh.add_null_out", 'S', P, "PdhAddEnglishCounterW", P10_A(q), P10_A(L"\\System\\Processes"), 0, 0);
    P10_C("p10.topo.pdh.add_null_path", 'S', P, "PdhAddEnglishCounterW", P10_A(q), 0, 0, P10_A(&c));
    P10_C("p10.topo.pdh.close", 'S', P, "PdhCloseQuery", P10_A(q));
    P10_C("p10.topo.pdh.close_null", 'S', P, "PdhCloseQuery", 0);
    P10_C("p10.topo.pdh.close_bogus", 'S', P, "PdhCloseQuery", P10_A(g_bogus_h));
    P10_C("p10.topo.pdh.collect_bogus", 'S', P, "PdhCollectQueryData", P10_A(g_bogus_h));
    P10_C("p10.topo.pdh.collect_null", 'S', P, "PdhCollectQueryData", 0);
    P10_C("p10.topo.pdh.remove_bogus", 'S', P, "PdhRemoveCounter", P10_A(g_bogus_h));
    P10_C("p10.topo.pdh.add_bogus_query", 'S', P, "PdhAddEnglishCounterW", P10_A(g_bogus_h), P10_A(L"\\System\\Processes"), 0, P10_A(&c));
    P10_C("p10.topo.pdh.format_bogus", 'S', P, "PdhGetFormattedCounterValue", P10_A(g_bogus_h), 0x200, 0, P10_A(val));
    P10_C("p10.topo.pdh.version_null", 'S', P, "PdhGetDllVersion", 0);
    P10_CX("p10.topo.pdh.version", 'S', P, "PdhGetDllVersion", P10_X("ver=0x%lx", (unsigned long)len), P10_A(&len));
    for (i = 0; i < P10_N(vp); i++) {
        char id[64];
        snprintf(id, sizeof(id), "p10.topo.pdh.validate_%s", vp[i].id);
        P10_C(id, 'S', P, "PdhValidatePathW", P10_A(vp[i].path));
    }
    return 0;
}

/* ------------------------------------------------------------------ 4. console, ConPTY, stdio */
static BOOL WINAPI p10_ctrl(DWORD t) { (void)t; return FALSE; }

static void p10_console(void)
{
    static const struct { const char *id; DWORD n; } std[] = { { "in", (DWORD)-10 }, { "out", (DWORD)-11 }, { "err", (DWORD)-12 } };
    static const char *const hn[] = { "pipe", "file", "bogus", "null" };
    HANDLE hs[4] = { NULL, NULL, NULL, NULL }, w = NULL, sb = INVALID_HANDLE_VALUE;
    CONSOLE_SCREEN_BUFFER_INFO bi;
    CONSOLE_CURSOR_INFO ci = { 25, TRUE };
    INPUT_RECORD ir[1];
    SMALL_RECT sr = { 5, 5, 1, 1 };
    COORD o = { 0, 0 };
    WCHAR wb[16];
    WORD attr[8];
    char id[80];
    UINT cp;
    DWORD n = 0;
    size_t i;

    for (i = 0; i < P10_N(std); i++) {
        HANDLE old = GetStdHandle(std[i].n);
        snprintf(id, sizeof(id), "p10.con.std.%s_not_invalid", std[i].id);
        P10_P(id, 'S', old != INVALID_HANDLE_VALUE);
        snprintf(id, sizeof(id), "p10.con.std.%s_peb_match", std[i].id); /* ProcessParameters->Standard* */
        P10_P(id, 'S', *(HANDLE *)(*(BYTE **)((BYTE *)read_teb_ptr(sizeof(void *) * 12) + sizeof(void *) * 4) + (sizeof(void *) == 8 ? 0x20 : 0x18) + sizeof(void *) * i) == old);
        snprintf(id, sizeof(id), "p10.con.std.%s_roundtrip", std[i].id);
        PROBE_BEGIN(id);
            BOOL s = SetStdHandle(std[i].n, g_bogus_h);
            HANDLE g = GetStdHandle(std[i].n);
            _ret = p10_norm('S', s && g == g_bogus_h && SetStdHandle(std[i].n, old) && GetStdHandle(std[i].n) == old);
        PROBE_END();
        SetStdHandle(std[i].n, old);
    }
    P10_P("p10.con.std.get_0", 'H', GetStdHandle(0));
    P10_P("p10.con.std.get_minus_1", 'H', GetStdHandle((DWORD)-1));
    P10_P("p10.con.std.get_minus_9", 'H', GetStdHandle((DWORD)-9));
    P10_P("p10.con.std.get_minus_13", 'H', GetStdHandle((DWORD)-13));
    P10_P("p10.con.std.set_0", 'B', SetStdHandle(0, NULL));
    P10_P("p10.con.std.set_minus_13", 'B', SetStdHandle((DWORD)-13, NULL));

    /* console calls on handles that are no console; the pipe has no writer, so nothing can block */
    CreatePipe(&hs[0], &w, NULL, 0);
    CloseHandle(w);
    hs[1] = CreateFileW(p10_txt, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    hs[2] = g_bogus_h;
    for (i = 0; i < 4; i++) {
#define P10_H(fn, ...) do { snprintf(id, sizeof(id), "p10.con.%s.%s", fn, hn[i]); P10_C(id, 'B', P10_K32, fn, P10_A(hs[i]), __VA_ARGS__); } while (0)
        P10_H("GetConsoleMode", P10_A(&n));
        P10_H("SetConsoleMode", 3);
        P10_H("GetConsoleScreenBufferInfo", P10_A(&bi));
        P10_H("GetConsoleCursorInfo", P10_A(&ci));
        P10_H("GetNumberOfConsoleInputEvents", P10_A(&n));
        P10_H("SetConsoleTextAttribute", 7);
        P10_H("WriteConsoleW", P10_A(L"x"), 1, P10_A(&n), 0);
        P10_H("ReadConsoleW", P10_A(wb), 1, P10_A(&n), 0);
        P10_H("PeekConsoleInputW", P10_A(ir), 1, P10_A(&n));
        P10_H("ReadConsoleInputW", P10_A(ir), 1, P10_A(&n));
        P10_H("SetConsoleWindowInfo", TRUE, P10_A(&sr));
#undef P10_H
        snprintf(id, sizeof(id), "p10.con.FlushConsoleInputBuffer.%s", hn[i]);
        P10_C(id, 'B', P10_K32, "FlushConsoleInputBuffer", P10_A(hs[i]));
        snprintf(id, sizeof(id), "p10.con.SetConsoleActiveScreenBuffer.%s", hn[i]);
        P10_C(id, 'B', P10_K32, "SetConsoleActiveScreenBuffer", P10_A(hs[i]));
        snprintf(id, sizeof(id), "p10.con.SetConsoleCursorPosition.%s", hn[i]);
        P10_P(id, 'B', SetConsoleCursorPosition(hs[i], o));
        snprintf(id, sizeof(id), "p10.con.FillConsoleOutputCharacterW.%s", hn[i]);
        P10_P(id, 'B', FillConsoleOutputCharacterW(hs[i], L'x', 1, o, &n));
    }
    P10_P("p10.con.GetFileType.pipe", 'V', GetFileType(hs[0]));
    P10_P("p10.con.GetFileType.file", 'V', GetFileType(hs[1]));
    P10_P("p10.con.GetFileType.bogus", 'V', GetFileType(hs[2]));
    CloseHandle(hs[0]);
    if (hs[1] != INVALID_HANDLE_VALUE) CloseHandle(hs[1]);

    /* code pages, control handlers, process list */
    P10_P("p10.con.cp.in_nonzero", 'B', GetConsoleCP() != 0);
    P10_P("p10.con.cp.out_nonzero", 'B', GetConsoleOutputCP() != 0);
    P10_P("p10.con.cp.set_in_bad", 'B', SetConsoleCP(54321));
    P10_P("p10.con.cp.set_out_bad", 'B', SetConsoleOutputCP(54321));
    cp = GetConsoleOutputCP();
    PROBE_BEGIN("p10.con.cp.set_out_utf8"); _ret = p10_norm('B', SetConsoleOutputCP(65001)); P10_X("now=%u", GetConsoleOutputCP()); PROBE_END();
    if (cp) SetConsoleOutputCP(cp);
    P10_P("p10.con.ctrl.add", 'B', SetConsoleCtrlHandler(p10_ctrl, TRUE));
    P10_P("p10.con.ctrl.add_twice", 'B', SetConsoleCtrlHandler(p10_ctrl, TRUE));
    P10_P("p10.con.ctrl.remove", 'B', SetConsoleCtrlHandler(p10_ctrl, FALSE));
    P10_P("p10.con.ctrl.remove_second", 'B', SetConsoleCtrlHandler(p10_ctrl, FALSE));
    P10_P("p10.con.ctrl.remove_unknown", 'B', SetConsoleCtrlHandler(p10_ctrl, FALSE));
    P10_P("p10.con.ctrl.ignore_ctrl_c", 'B', SetConsoleCtrlHandler(NULL, TRUE));
    P10_P("p10.con.ctrl.restore_ctrl_c", 'B', SetConsoleCtrlHandler(NULL, FALSE));
    P10_P("p10.con.ctrl.generate_bad_event", 'B', GenerateConsoleCtrlEvent(99, 0));
    P10_P("p10.con.proclist.null", 'V', GetConsoleProcessList(NULL, 0));
    P10_P("p10.con.proclist.null_count_1", 'V', GetConsoleProcessList(NULL, 1));
    for (i = 0; i < 2; i++) { /* a handle of its own; never close one that aliases stdin/stdout */
        HANDLE c = CreateFileW(i ? L"CONOUT$" : L"CONIN$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
        DWORD err = GetLastError();
        BOOL own = c != INVALID_HANDLE_VALUE && c != GetStdHandle(i ? STD_OUTPUT_HANDLE : STD_INPUT_HANDLE);
        snprintf(id, sizeof(id), "p10.con.open.%s", i ? "conout" : "conin");
        PROBE_BEGIN(id); SetLastError(err); _ret = p10_norm('H', P10_A(c)); P10_X("own=%d", own); PROBE_END();
        if (own) CloseHandle(c);
    }

    /* an inactive screen buffer; without a console every call reports the bad handle */
    P10_P("p10.con.sb.create_bad_flags", 'H', sb = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 3, NULL, 0, NULL));
    if (sb != INVALID_HANDLE_VALUE) CloseHandle(sb);
    P10_P("p10.con.sb.create_with_data", 'H', sb = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 3, NULL, CONSOLE_TEXTMODE_BUFFER, wb));
    if (sb != INVALID_HANDLE_VALUE) CloseHandle(sb);
    P10_P("p10.con.sb.create", 'H', sb = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 3, NULL, CONSOLE_TEXTMODE_BUFFER, NULL));
    P10_P("p10.con.sb.file_type", 'S', GetFileType(sb));
    PROBE_BEGIN("p10.con.sb.mode_default"); n = 0; _ret = p10_norm('B', GetConsoleMode(sb, &n)); P10_X("mode=0x%lx", (unsigned long)n); PROBE_END();
    P10_P("p10.con.sb.mode_set", 'B', SetConsoleMode(sb, ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT));
    P10_P("p10.con.sb.mode_set_bad", 'B', SetConsoleMode(sb, 0xffff0000));
    P10_P("p10.con.sb.input_call", 'B', GetNumberOfConsoleInputEvents(sb, &n));
    PROBE_BEGIN("p10.con.sb.info"); memset(&bi, 0, sizeof(bi)); _ret = p10_norm('B', GetConsoleScreenBufferInfo(sb, &bi)); P10_X("size_gt0=%d cur=%d,%d", bi.dwSize.X > 0 && bi.dwSize.Y > 0, bi.dwCursorPosition.X, bi.dwCursorPosition.Y); PROBE_END();
    PROBE_BEGIN("p10.con.sb.fill_char"); n = 99; _ret = p10_norm('B', FillConsoleOutputCharacterW(sb, L'z', 5, o, &n)); P10_X("n=%lu", (unsigned long)n); PROBE_END();
    PROBE_BEGIN("p10.con.sb.read_char"); n = 99; memset(wb, 0, sizeof(wb)); _ret = p10_norm('B', ReadConsoleOutputCharacterW(sb, wb, 6, o, &n)); P10_X("n=%lu match=%d", (unsigned long)n, !wcsncmp(wb, L"zzzzz ", 6)); PROBE_END();
    PROBE_BEGIN("p10.con.sb.fill_attr"); n = 99; _ret = p10_norm('B', FillConsoleOutputAttribute(sb, 0x1e, 4, o, &n)); P10_X("n=%lu", (unsigned long)n); PROBE_END();
    PROBE_BEGIN("p10.con.sb.read_attr"); n = 99; memset(attr, 0, sizeof(attr)); _ret = p10_norm('B', ReadConsoleOutputAttribute(sb, attr, 4, o, &n)); P10_X("n=%lu a0=0x%x a3=0x%x", (unsigned long)n, attr[0], attr[3]); PROBE_END();
    PROBE_BEGIN("p10.con.sb.write_console"); n = 99; _ret = p10_norm('B', WriteConsoleW(sb, L"abc\r\nd", 6, &n, NULL)); memset(&bi, 0, sizeof(bi)); GetConsoleScreenBufferInfo(sb, &bi); P10_X("n=%lu cur=%d,%d", (unsigned long)n, bi.dwCursorPosition.X, bi.dwCursorPosition.Y); if (_ret) SetLastError(GLE_SENTINEL); PROBE_END();
    PROBE_BEGIN("p10.con.sb.cursor_set"); COORD c = { 3, 1 }; _ret = p10_norm('B', SetConsoleCursorPosition(sb, c)); PROBE_END();
    PROBE_BEGIN("p10.con.sb.cursor_oob"); COORD c = { 30000, 30000 }; _ret = p10_norm('B', SetConsoleCursorPosition(sb, c)); PROBE_END();
    PROBE_BEGIN("p10.con.sb.cursor_negative"); COORD c = { -1, 0 }; _ret = p10_norm('B', SetConsoleCursorPosition(sb, c)); PROBE_END();
    P10_P("p10.con.sb.attr_set", 'B', SetConsoleTextAttribute(sb, 0x1f));
    P10_P("p10.con.sb.attr_bad", 'B', SetConsoleTextAttribute(sb, 0x2000));
    ci.dwSize = 0;
    P10_P("p10.con.sb.cursor_size_0", 'B', SetConsoleCursorInfo(sb, &ci));
    ci.dwSize = 101;
    P10_P("p10.con.sb.cursor_size_101", 'B', SetConsoleCursorInfo(sb, &ci));
    P10_P("p10.con.sb.size_0x0", 'B', SetConsoleScreenBufferSize(sb, o));
    P10_P("p10.con.sb.window_bad_rect", 'B', SetConsoleWindowInfo(sb, TRUE, &sr));
    P10_P("p10.con.sb.info_null", 'B', GetConsoleScreenBufferInfo(sb, NULL));
    if (sb != INVALID_HANDLE_VALUE) P10_P("p10.con.sb.close", 'B', CloseHandle(sb));
}

static DWORD WINAPI p10_conpty(LPVOID param)
{
    typedef HRESULT (WINAPI *fn_create)(COORD, HANDLE, HANDLE, DWORD, void **);
    typedef HRESULT (WINAPI *fn_resize)(void *, COORD);
    typedef void (WINAPI *fn_close)(void *);
    fn_create cr = (fn_create)gpa(P10_K32, "CreatePseudoConsole");
    fn_resize rs = (fn_resize)gpa(P10_K32, "ResizePseudoConsole");
    fn_close cl = (fn_close)gpa(P10_K32, "ClosePseudoConsole");
    static const struct { const char *id; SHORT x, y; int in, out, pc; } bad[] = { /* in/out: 0 pipe, 1 NULL, 2 invalid, 3 bogus */
        { "size_0x0", 0, 0, 0, 0, 1 }, { "size_40x0", 40, 0, 0, 0, 1 }, { "size_0x25", 0, 25, 0, 0, 1 }, { "size_negative", -1, -1, 0, 0, 1 }, { "null_out", 80, 25, 0, 0, 0 },
        { "both_null", 80, 25, 1, 1, 1 }, { "both_invalid", 80, 25, 2, 2, 1 }, { "both_bogus", 80, 25, 3, 3, 1 }, { "bogus_in", 80, 25, 3, 0, 1 }, { "bogus_out", 80, 25, 0, 3, 1 },
    };
    HANDLE ir = NULL, iw = NULL, or = NULL, ow = NULL;
    void *volatile out = NULL;
    COORD sz = { 80, 25 }, z = { 0, 0 }, big = { 120, 40 }, neg = { -1, -1 };
    size_t i;
    (void)param;
    P10_P("p10.con.pty.exported", 'S', cr && rs && cl);
    if (!cr || !rs || !cl) return 0;
    if (CreatePipe(&ir, &iw, NULL, 0) && CreatePipe(&or, &ow, NULL, 0)) {
        HANDLE hi[4], ho[4];
        hi[0] = ir; ho[0] = ow; hi[1] = ho[1] = NULL; hi[2] = ho[2] = INVALID_HANDLE_VALUE; hi[3] = ho[3] = g_bogus_h;
        for (i = 0; i < P10_N(bad); i++) {
            char id[64];
            COORD c;
            c.X = bad[i].x; c.Y = bad[i].y;
            out = NULL;
            snprintf(id, sizeof(id), "p10.con.pty.create_%s", bad[i].id);
            PROBE_BEGIN(id); _ret = p10_norm('S', (uint32_t)cr(c, hi[bad[i].in], ho[bad[i].out], 0, bad[i].pc ? (void **)&out : NULL)); P10_X("out=%d", out != NULL); PROBE_END();
            if (out) cl(out);
        }
        out = NULL;
        PROBE_BEGIN("p10.con.pty.create_ok"); _ret = p10_norm('S', (uint32_t)cr(sz, ir, ow, 0, (void **)&out)); P10_X("out=%d", out != NULL); PROBE_END();
        if (out) {
            P10_P("p10.con.pty.resize_ok", 'S', (uint32_t)rs(out, big));
            P10_P("p10.con.pty.resize_0x0", 'S', (uint32_t)rs(out, z));
            P10_P("p10.con.pty.resize_negative", 'S', (uint32_t)rs(out, neg));
        }
    }
    P10_P("p10.con.pty.resize_null", 'S', (uint32_t)rs(NULL, sz));
    /* every pipe end goes first: the pseudo console then sees a broken pipe instead of waiting for a reader */
    if (or) CloseHandle(or);
    if (ow) CloseHandle(ow);
    if (iw) CloseHandle(iw);
    if (ir) CloseHandle(ir);
    if (out) { PROBE_BEGIN("p10.con.pty.close"); cl(out); _ret = p10_norm('S', 1); PROBE_END(); }
    PROBE_BEGIN("p10.con.pty.close_null"); cl(NULL); _ret = p10_norm('S', 1); PROBE_END();
    return 0;
}

/* ------------------------------------------------------------------ 5. WOW64 */
/* probes p (may be NULL) as a process of unknown bitness */
static void p10_wow_proc(const char *who, HANDLE p)
{
    BOOL w = 99;
    USHORT pm = 0x5555, nm = 0x5555;
    ULONG_PTR peb = 0;
    char id[64];
    snprintf(id, sizeof(id), "p10.wow64.%s.IsWow64Process", who);
    P10_CX(id, 'B', P10_K32, "IsWow64Process", P10_X("wow=%d", (int)w), P10_A(p), P10_A(&w));
    snprintf(id, sizeof(id), "p10.wow64.%s.IsWow64Process2", who);
    P10_CX(id, 'B', P10_K32, "IsWow64Process2", P10_X("proc=0x%x native=0x%x", pm, nm), P10_A(p), P10_A(&pm), P10_A(&nm));
    pm = 0x5555;
    snprintf(id, sizeof(id), "p10.wow64.%s.IsWow64Process2_null_native", who);
    P10_CX(id, 'B', P10_K32, "IsWow64Process2", P10_X("proc=0x%x", pm), P10_A(p), P10_A(&pm), 0);
    snprintf(id, sizeof(id), "p10.wow64.%s.RtlWow64GetProcessMachines", who);
    pm = nm = 0x5555;
    P10_CX(id, 'S', "ntdll.dll", "RtlWow64GetProcessMachines", P10_X("proc=0x%x native=0x%x", pm, nm), P10_A(p), P10_A(&pm), P10_A(&nm));
    snprintf(id, sizeof(id), "p10.wow64.%s.qip26", who);
    P10_CX(id, 'S', "ntdll.dll", "NtQueryInformationProcess", P10_X("nonzero=%d", peb != 0), P10_A(p), 26, P10_A(&peb), sizeof(peb), 0);
    {
        struct { USHORT m, r; DWORD attr; } mt = { 0x5555, 0, 0 };
        snprintf(id, sizeof(id), "p10.wow64.%s.ProcessMachineTypeInfo", who);
        P10_CX(id, 'B', P10_K32, "GetProcessInformation", P10_X("machine=0x%x attr=0x%lx", mt.m, (unsigned long)mt.attr), P10_A(p), 9, P10_A(&mt), sizeof(mt));
    }
}

static void p10_wow64(void)
{
    static const struct { const char *id; USHORT m; } mach[] = { { "i386", 0x14c }, { "amd64", 0x8664 }, { "armnt", 0x1c4 }, { "arm64", 0xaa64 }, { "unknown_0", 0 }, { "host_1", 1 }, { "bad_ffff", 0xffff } };
    static union { uint64_t q[128]; DWORD d[256]; } ctx;
    static uint64_t nctx[256];
    WCHAR buf[MAX_PATH], win[MAX_PATH], path[MAX_PATH + 40];
    UINT wl;
    BOOL w = 0;
    USHORT pm = 0;
    ULONG_PTR peb = 0;
    HANDLE t;
    char id[64];
    size_t i;
    SYSTEM_INFO si, ni;

    p10_wow_proc("self", GetCurrentProcess());
    P10_C("p10.wow64.IsWow64Process.bogus", 'B', P10_K32, "IsWow64Process", P10_A(g_bogus_h), P10_A(&w));
    P10_C("p10.wow64.IsWow64Process.null_handle", 'B', P10_K32, "IsWow64Process", 0, P10_A(&w));
    P10_C("p10.wow64.IsWow64Process.null_out", 'B', P10_K32, "IsWow64Process", P10_A(GetCurrentProcess()), 0);
    P10_C("p10.wow64.IsWow64Process2.bogus", 'B', P10_K32, "IsWow64Process2", P10_A(g_bogus_h), P10_A(&pm), P10_A(&pm));
    P10_C("p10.wow64.IsWow64Process2.null_out", 'B', P10_K32, "IsWow64Process2", P10_A(GetCurrentProcess()), 0, 0);
    P10_C("p10.wow64.qip26.bogus", 'S', "ntdll.dll", "NtQueryInformationProcess", P10_A(g_bogus_h), 26, P10_A(&peb), sizeof(peb), 0);
    P10_C("p10.wow64.qip26.short", 'S', "ntdll.dll", "NtQueryInformationProcess", P10_A(GetCurrentProcess()), 26, P10_A(&peb), 2, 0);
    P10_C("p10.wow64.qip26.null", 'S', "ntdll.dll", "NtQueryInformationProcess", P10_A(GetCurrentProcess()), 26, 0, sizeof(peb), 0);
    P10_C("p10.wow64.GetProcessInformation.machine_short", 'B', P10_K32, "GetProcessInformation", P10_A(GetCurrentProcess()), 9, P10_A(buf), 4);
    /* a WOW64 TEB carries the transition stub (fs:[C0]), a native one the same slot as Reserved */
    P10_P("p10.wow64.teb.wow32_reserved", 'S', read_teb_ptr(sizeof(void *) == 8 ? 0x100 : 0xc0) != 0);

    /* directories; reported relative to the Windows directory */
    wl = GetWindowsDirectoryW(win, MAX_PATH);
    P10_CX("p10.wow64.dir.full", 'V', P10_K32, "GetSystemWow64DirectoryW", if (_ret) { _ret = (uint32_t)(_ret - wl); P10_X("match=%d", !_wcsicmp(buf + wl, L"\\SysWOW64")); SetLastError(GLE_SENTINEL); }, P10_A(buf), MAX_PATH);
    P10_CX("p10.wow64.dir.size_query", 'V', P10_K32, "GetSystemWow64DirectoryW", if (_ret) { _ret = (uint32_t)(_ret - wl); SetLastError(GLE_SENTINEL); }, 0, 0);
    P10_CX("p10.wow64.dir.small", 'V', P10_K32, "GetSystemWow64DirectoryW", if (_ret) { _ret = (uint32_t)(_ret - wl); SetLastError(GLE_SENTINEL); }, P10_A(buf), 3);
    for (i = 0; i < P10_N(mach); i++) {
        BOOL sup = 99;
        DWORD ma = 0;
        buf[0] = 0;
        snprintf(id, sizeof(id), "p10.wow64.dir2.%s", mach[i].id);
        P10_CX(id, 'V', "kernelbase.dll", "GetSystemWow64Directory2W",
               if (_ret) { _ret = (uint32_t)(_ret - wl); P10_X("tail=%ls", _ret < 32 ? buf + wl : L"?"); SetLastError(GLE_SENTINEL); }, P10_A(buf), MAX_PATH, mach[i].m);
        snprintf(id, sizeof(id), "p10.wow64.guest.%s", mach[i].id);
        P10_CX(id, 'S', P10_K32, "IsWow64GuestMachineSupported", P10_X("sup=%d", (int)sup), mach[i].m, P10_A(&sup));
        snprintf(id, sizeof(id), "p10.wow64.machattr.%s", mach[i].id);
        P10_CX(id, 'S', P10_K32, "GetMachineTypeAttributes", P10_X("attr=0x%lx", (unsigned long)ma), mach[i].m, P10_A(&ma));
    }
    P10_CX("p10.wow64.dir2.small", 'V', "kernelbase.dll", "GetSystemWow64Directory2W", if (_ret) { _ret = (uint32_t)(_ret - wl); SetLastError(GLE_SENTINEL); }, P10_A(buf), 3, 0x14c);
    swprintf(path, P10_N(path), L"%ls\\Sysnative", win);
    P10_P("p10.wow64.dir.sysnative_visible", 'B', GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES);
    swprintf(path, P10_N(path), L"%ls\\SysWOW64", win);
    P10_P("p10.wow64.dir.syswow64_visible", 'B', GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES);

    /* file system redirection; nothing may load a DLL in between */
    {
        void *o1 = (void *)P10_A(0x5555), *o2 = (void *)P10_A(0x5555);
        P10_CX("p10.wow64.fsredir.disable", 'B', P10_K32, "Wow64DisableWow64FsRedirection", P10_X("old=0x%x", (unsigned)P10_A(o1)), P10_A(&o1));
        P10_CX("p10.wow64.fsredir.disable_nested", 'B', P10_K32, "Wow64DisableWow64FsRedirection", P10_X("old=0x%x", (unsigned)P10_A(o2)), P10_A(&o2));
        P10_C("p10.wow64.fsredir.revert_nested", 'B', P10_K32, "Wow64RevertWow64FsRedirection", P10_A(o2));
        P10_C("p10.wow64.fsredir.revert", 'B', P10_K32, "Wow64RevertWow64FsRedirection", P10_A(o1));
        P10_C("p10.wow64.fsredir.disable_null", 'B', P10_K32, "Wow64DisableWow64FsRedirection", 0);
        P10_C("p10.wow64.fsredir.enable_true", 'Z', P10_K32, "Wow64EnableWow64FsRedirection", TRUE);
        P10_C("p10.wow64.fsredir.rtl_null_old", 'S', "ntdll.dll", "RtlWow64EnableFsRedirectionEx", 0, 0);
        P10_C("p10.wow64.fsredir.rtl_enable", 'S', "ntdll.dll", "RtlWow64EnableFsRedirection", TRUE);
    }

    memset(&si, 0, sizeof(si));
    memset(&ni, 0, sizeof(ni));
    GetSystemInfo(&si);
    GetNativeSystemInfo(&ni);
#define P10_SI(id_, f, g) do { PROBE_BEGIN(id_); _ret = p10_norm('S', f); P10_X("native=0x%lx", (unsigned long)(g)); PROBE_END(); } while (0)
    P10_SI("p10.wow64.sysinfo.arch", si.wProcessorArchitecture, ni.wProcessorArchitecture);
    P10_SI("p10.wow64.sysinfo.type", si.dwProcessorType, ni.dwProcessorType);
    P10_SI("p10.wow64.sysinfo.page", si.dwPageSize, ni.dwPageSize);
    P10_SI("p10.wow64.sysinfo.granularity", si.dwAllocationGranularity, ni.dwAllocationGranularity);
    P10_SI("p10.wow64.sysinfo.min_addr", P10_A(si.lpMinimumApplicationAddress), P10_A(ni.lpMinimumApplicationAddress));
    P10_SI("p10.wow64.sysinfo.max_addr_low32", P10_A(si.lpMaximumApplicationAddress), (uint32_t)P10_A(ni.lpMaximumApplicationAddress));
    P10_SI("p10.wow64.sysinfo.same_cpu_count", si.dwNumberOfProcessors == ni.dwNumberOfProcessors, 0);
#undef P10_SI
    P10_P("p10.wow64.env.arch_is_x86", 'S', GetEnvironmentVariableW(L"PROCESSOR_ARCHITECTURE", buf, MAX_PATH) && !wcscmp(buf, L"x86"));
    P10_P("p10.wow64.env.archiW6432_is_amd64", 'S', GetEnvironmentVariableW(L"PROCESSOR_ARCHITEW6432", buf, MAX_PATH) && !wcscmp(buf, L"AMD64"));
    P10_P("p10.wow64.env.program_w6432", 'S', GetEnvironmentVariableW(L"ProgramW6432", buf, MAX_PATH) != 0);

    /* exports that only one bitness has */
    {
        static const char *const ex[] = { "NtWow64ReadVirtualMemory64", "NtWow64QueryInformationProcess64", "NtWow64GetNativeSystemInformation", "Wow64Transition", "RtlWow64GetThreadContext",
                                          "RtlWow64SetThreadContext", "RtlWow64GetThreadSelectorEntry", "RtlWow64IsWowGuestMachineSupported", "RtlWow64GetCurrentMachine", "RtlWow64CallFunction64" };
        for (i = 0; i < P10_N(ex); i++) {
            snprintf(id, sizeof(id), "p10.wow64.ntdll_export.%s", ex[i]);
            P10_P(id, 'S', gpa("ntdll.dll", ex[i]) != NULL);
        }
        if (gpa("ntdll.dll", "NtWow64QueryInformationProcess64")) {
            uint64_t pbi[6] = { 0, 0, 0, 0, 0, 0 };
            P10_CX("p10.wow64.nt64.qip0", 'S', "ntdll.dll", "NtWow64QueryInformationProcess64", P10_X("peb64=%d", pbi[1] != 0), P10_A(GetCurrentProcess()), 0, P10_A(pbi), sizeof(pbi), 0);
            P10_C("p10.wow64.nt64.qip0_short", 'S', "ntdll.dll", "NtWow64QueryInformationProcess64", P10_A(GetCurrentProcess()), 0, P10_A(pbi), 4, 0);
        }
        P10_CX("p10.wow64.rtl.current_machine", 'S', "ntdll.dll", "RtlWow64GetCurrentMachine", _ret &= 0xffff);
    }

    /* thread contexts */
    t = CreateThread(NULL, 0, p10_nop_thread, NULL, CREATE_SUSPENDED, NULL);
    if (t) {
        ctx.d[0] = 0x10007; /* WOW64_CONTEXT_FULL */
        P10_C("p10.wow64.ctx.get_suspended", 'B', P10_K32, "Wow64GetThreadContext", P10_A(t), P10_A(&ctx));
        P10_P("p10.wow64.ctx.eip_set", 'S', ctx.d[0xb8 / 4] != 0);
        P10_C("p10.wow64.ctx.set_suspended", 'B', P10_K32, "Wow64SetThreadContext", P10_A(t), P10_A(&ctx));
        P10_C("p10.wow64.ctx.get_null", 'B', P10_K32, "Wow64GetThreadContext", P10_A(t), 0);
        P10_C("p10.wow64.ctx.suspend_again", 'V', P10_K32, "Wow64SuspendThread", P10_A(t));
        ResumeThread(t);
        ResumeThread(t);
        P10_P("p10.wow64.ctx.thread_ends", 'S', WaitForSingleObject(t, 3000));
        CloseHandle(t);
    }
    ctx.d[0] = 0x10007;
    P10_C("p10.wow64.ctx.get_bogus", 'B', P10_K32, "Wow64GetThreadContext", P10_A(g_bogus_h), P10_A(&ctx));
    P10_C("p10.wow64.ctx.set_bogus", 'B', P10_K32, "Wow64SetThreadContext", P10_A(g_bogus_h), P10_A(&ctx));
    P10_C("p10.wow64.ctx.suspend_bogus", 'V', P10_K32, "Wow64SuspendThread", P10_A(g_bogus_h));
    P10_C("p10.wow64.ctx.selector_bogus", 'B', P10_K32, "Wow64GetThreadSelectorEntry", P10_A(g_bogus_h), 0x23, P10_A(&ctx));
    P10_C("p10.wow64.ctx.native_selector_cs", 'B', P10_K32, "GetThreadSelectorEntry", P10_A(GetCurrentThread()), 0x23, P10_A(&ctx));

    /* executable types */
    GetModuleFileNameW(NULL, path, MAX_PATH);
    PROBE_BEGIN("p10.wow64.bintype.self"); DWORD bt = 99; _ret = p10_norm('B', GetBinaryTypeW(path, &bt)); P10_X("type=%lu", (unsigned long)bt); PROBE_END();
    P10_P("p10.wow64.bintype.text", 'B', GetBinaryTypeW(p10_txt, (DWORD *)&w));
    P10_P("p10.wow64.bintype.missing", 'B', GetBinaryTypeW(L"C:\\p10nosuch.exe", (DWORD *)&w));

    /* a suspended child of the other bitness, ended before it runs; NULL handles if it cannot start */
    {
        STARTUPINFOW su;
        PROCESS_INFORMATION pi = { NULL, NULL, 0, 0 };
        CONTEXT *nc = (CONTEXT *)((P10_A(nctx) + 15) & ~(ULONG_PTR)15);
        DWORD code = 0;
        memset(&su, 0, sizeof(su));
        su.cb = sizeof(su);
        swprintf(path, P10_N(path), L"%ls\\%ls\\cmd.exe", win, sizeof(void *) == 8 ? L"SysWOW64" : L"Sysnative");
        P10_P("p10.wow64.child.create", 'B', CreateProcessW(path, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &su, &pi));
        p10_wow_proc("child", pi.hProcess);
        memset(&ctx, 0, sizeof(ctx));
        ctx.d[0] = 0x10001; /* WOW64_CONTEXT_CONTROL */
        P10_CX("p10.wow64.child.Wow64GetThreadContext", 'B', P10_K32, "Wow64GetThreadContext", if (_ret) P10_X("cs=0x%lx", (unsigned long)ctx.d[0xbc / 4]), P10_A(pi.hThread), P10_A(&ctx));
        nc->ContextFlags = CONTEXT_CONTROL;
        PROBE_BEGIN("p10.wow64.child.GetThreadContext"); _ret = p10_norm('B', GetThreadContext(pi.hThread, nc)); if (_ret) P10_X("cs=0x%lx", (unsigned long)nc->SegCs); PROBE_END();
        P10_P("p10.wow64.child.terminate", 'B', TerminateProcess(pi.hProcess, 77));
        if (pi.hProcess) {
            P10_P("p10.wow64.child.ended", 'S', WaitForSingleObject(pi.hProcess, 3000));
            GetExitCodeProcess(pi.hProcess, &code);
            P10_P("p10.wow64.child.exit_code", 'S', code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
}

static void probe_pass10_all(void)
{
    UINT mode = SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX); /* no "bad image" boxes */
    swprintf(p10_txt, P10_N(p10_txt), L"%ls\\tt_p10_%lu.txt", g_tmp_dir, (unsigned long)GetCurrentProcessId());
    memcpy(p10_img, "hello", 5);
    p10_write(p10_txt, 5);
    p10_ldr_images();
    p10_ldr();
    SetErrorMode(mode);
    p10_heap();
    p10_vm();
    p10_mitigation();
    p10_cpu();
    p10_display();
    p10_bounded("p10.topo.setup.timeout", p10_setupapi, NULL, 3000);
    p10_power();
    p10_bounded("p10.topo.etw.timeout", p10_etw, NULL, 3000);
    p10_bounded("p10.topo.pdh.timeout", p10_pdh, NULL, 3000);
    p10_console();
    p10_bounded("p10.con.pty.timeout", p10_conpty, NULL, 3000);
    p10_wow64();
    DeleteFileW(p10_txt);
}
