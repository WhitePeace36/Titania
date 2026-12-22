/*
 * Regression test for FragPunk startup regression (commit a350e49e787):
 *   1. Static import & LoadLibraryA of api-ms-win-crt-* ignore app-local ucrtbase.dll and resolve
 *      to system32/builtin ucrtbase.dll; GetModuleHandleA/ExA and LdrGetDllHandle(Ex) return that
 *      exact handle.
 *   2. Zero-UCRT child with app-local ucrtbase.dll: bare LoadLibraryA("ucrtbase.dll") resolves to
 *      system32/builtin ucrtbase.dll (no split UCRT).
 *   3. Explicit-path LoadLibraryA("<tmp>\\psapi.dll") loads local copy; GetModuleHandleA("psapi.dll")
 *      returns it; API-set GetModuleHandleA/ExA/LdrGetDllHandle("ext-ms-win-base-psapi-l1-1-0.dll")
 *      return NULL / STATUS_DLL_NOT_FOUND.
 *   4. Dual-loaded case: explicit local psapi.dll + LoadLibraryA("ext-ms-win-base-psapi-l1-1-0.dll")
 *      -> API-set GetModuleHandleA/ExA/LdrGetDllHandle return the system/builtin handle (not NULL).
 *   5. Zero-UCRT child dual-loaded forwarder: explicit local ucrtbase.dll loaded first, then export
 *      forwarder api-ms-win-crt-string-l1-1-0.strlen skips local copy and resolves system/builtin ucrtbase.
 *   6. Non-KnownDLL API-set under LOAD_LIBRARY_SEARCH_APPLICATION_DIR returns ERROR_MOD_NOT_FOUND.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { \
    if (!(c)) { \
        printf("FAIL %s:%d: %s (err=%lu)\n", __FILE__, __LINE__, #c, (unsigned long)GetLastError()); \
        fails++; \
    } \
} while (0)

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef LONG (WINAPI *ldr_get_t)(PCWSTR, PULONG, const USTR_ *, HMODULE *);
typedef LONG (WINAPI *ldr_getex_t)(ULONG, PCWSTR, PULONG, const USTR_ *, HMODULE *);

static int is_in_system_path(HMODULE h)
{
    char p[MAX_PATH] = "";
    DWORD n = GetModuleFileNameA(h, p, sizeof p);
    if (!n || n >= sizeof p) return 0;
    for (DWORD i = 0; i < n; i++) if (p[i] >= 'A' && p[i] <= 'Z') p[i] += 32;
    return strstr(p, "\\windows\\system32\\") != NULL || strstr(p, "\\windows\\syswow64\\") != NULL;
}

static int write_pe_file(const char *path, const BYTE *buf, DWORD len)
{
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0;
    BOOL ok = WriteFile(f, buf, len, &w, NULL) && w == len;
    CloseHandle(f);
    return ok ? 1 : 0;
}

static void init_min_pe(BYTE pe[0x2000], int is_dll)
{
    memset(pe, 0, 0x2000);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)pe;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(pe + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE | (is_dll ? IMAGE_FILE_DLL : 0);
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = is_dll ? 0x180000000ULL : 0x140000000ULL;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_32BIT_MACHINE | (is_dll ? IMAGE_FILE_DLL : 0);
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.ImageBase = is_dll ? 0x10000000U : 0x00400000U;
#endif
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x1000;
    nt->OptionalHeader.MajorOperatingSystemVersion = 6;
    nt->OptionalHeader.MajorSubsystemVersion = 6;
    nt->OptionalHeader.SizeOfImage = 0x2000;
    nt->OptionalHeader.SizeOfHeaders = 0x1000;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt->OptionalHeader.AddressOfEntryPoint = 0x1000;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;

    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec->Name, ".text", 5);
    sec->Misc.VirtualSize = 0x1000;
    sec->VirtualAddress = 0x1000;
    sec->SizeOfRawData = 0x1000;
    sec->PointerToRawData = 0x1000;
    sec->Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;

    if (is_dll) {
#ifdef _WIN64
        static const BYTE entry[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
#else
        static const BYTE entry[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC2, 0x0C, 0x00 };
#endif
        memcpy(pe + 0x1000, entry, sizeof entry);
    }
}

static int write_dummy_dll(const char *path, const char *export_name)
{
    BYTE pe[0x2000];
    init_min_pe(pe, 1);
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(pe + 0x80);
    static const BYTE fn[] = { 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3 };
    memcpy(pe + 0x1010, fn, sizeof fn);

    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x1100;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = 0x100;
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(pe + 0x1100);
    ed->Name = 0x1140;
    ed->Base = 1;
    ed->NumberOfFunctions = 1;
    ed->NumberOfNames = 1;
    ed->AddressOfFunctions = 0x1150;
    ed->AddressOfNames = 0x1154;
    ed->AddressOfNameOrdinals = 0x1158;
    strcpy((char *)(pe + 0x1140), "dummy_local.dll");
    *(DWORD *)(pe + 0x1150) = 0x1010;
    *(DWORD *)(pe + 0x1154) = 0x1160;
    *(WORD *)(pe + 0x1158) = 0;
    strcpy((char *)(pe + 0x1160), export_name);
    return write_pe_file(path, pe, sizeof pe);
}

static int write_apiset_helper_dll(const char *path, int with_import)
{
    BYTE pe[0x2000];
    init_min_pe(pe, 1);
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(pe + 0x80);

    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x1100;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = 0x100;
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(pe + 0x1100);
    ed->Name = 0x1140;
    ed->Base = 1;
    ed->NumberOfFunctions = 1;
    ed->NumberOfNames = 1;
    ed->AddressOfFunctions = 0x1150;
    ed->AddressOfNames = 0x1154;
    ed->AddressOfNameOrdinals = 0x1158;
    strcpy((char *)(pe + 0x1140), "helper.dll");
    *(DWORD *)(pe + 0x1150) = 0x1180;   /* RVA inside export dir -> forwarder */
    *(DWORD *)(pe + 0x1154) = 0x1160;
    *(WORD *)(pe + 0x1158) = 0;
    strcpy((char *)(pe + 0x1160), "fwd_strlen");
    strcpy((char *)(pe + 0x1180), "api-ms-win-crt-string-l1-1-0.strlen");

    if (with_import) {
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = 0x1200;
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = sizeof(IMAGE_IMPORT_DESCRIPTOR) * 2;
        IMAGE_IMPORT_DESCRIPTOR *imp = (IMAGE_IMPORT_DESCRIPTOR *)(pe + 0x1200);
        imp->OriginalFirstThunk = 0x1260;
        imp->Name = 0x1280;
        imp->FirstThunk = 0x12B0;
        strcpy((char *)(pe + 0x1280), "api-ms-win-crt-string-l1-1-0.dll");
        *(ULONG_PTR *)(pe + 0x1260) = 0x12D0;
        *(ULONG_PTR *)(pe + 0x12B0) = 0x12D0;
        strcpy((char *)(pe + 0x12D2), "strlen");
    }
    return write_pe_file(path, pe, sizeof pe);
}

/* Tiny position-independent code emitter for pure-kernel32 (zero-UCRT) child EXEs. */
typedef struct { BYTE *pe; DWORD pos; } Emit;
static void emit_bytes(Emit *e, const BYTE *b, DWORD n) { memcpy(e->pe + e->pos, b, n); e->pos += n; }
static void emit_u32(Emit *e, DWORD v) { memcpy(e->pe + e->pos, &v, 4); e->pos += 4; }

enum { IAT_LOADLIB = 0, IAT_GMH = 1, IAT_GPA = 2, IAT_EXIT = 3 };
static DWORD iat_rva(int slot) { return 0x1280u + (DWORD)slot * (DWORD)sizeof(ULONG_PTR); }

static void emit_call1_str(Emit *e, int slot, DWORD str_rva)
{
#ifdef _WIN64
    BYTE lea[] = { 0x48, 0x8D, 0x0D };
    emit_bytes(e, lea, 3); emit_u32(e, str_rva - (e->pos + 4));
    BYTE call[] = { 0xFF, 0x15 };
    emit_bytes(e, call, 2); emit_u32(e, iat_rva(slot) - (e->pos + 4));
#else
    BYTE lea[] = { 0x8D, 0x83 };
    emit_bytes(e, lea, 2); emit_u32(e, str_rva - 0x1005u);
    BYTE push_call[] = { 0x50, 0xFF, 0x93 };
    emit_bytes(e, push_call, 3); emit_u32(e, iat_rva(slot) - 0x1005u);
#endif
}

static void emit_gpa_reg_str(Emit *e, int reg_id, DWORD str_rva)
{
#ifdef _WIN64
    /* reg_id 0 = r12, 1 = r13 */
    BYTE mv[3] = { 0x4C, 0x89, (BYTE)(reg_id ? 0xE9 : 0xE1) }; /* mov rcx, r13/r12 */
    emit_bytes(e, mv, 3);
    BYTE lea[] = { 0x48, 0x8D, 0x15 };
    emit_bytes(e, lea, 3); emit_u32(e, str_rva - (e->pos + 4));
    BYTE call[] = { 0xFF, 0x15 };
    emit_bytes(e, call, 2); emit_u32(e, iat_rva(IAT_GPA) - (e->pos + 4));
#else
    /* reg_id 0 = esi, 1 = edi */
    BYTE lea[] = { 0x8D, 0x83 };
    emit_bytes(e, lea, 2); emit_u32(e, str_rva - 0x1005u);
    BYTE push_s[2] = { 0x50, (BYTE)(reg_id ? 0x57 : 0x56) }; /* push eax; push edi/esi */
    emit_bytes(e, push_s, 2);
    BYTE call[] = { 0xFF, 0x93 };
    emit_bytes(e, call, 2); emit_u32(e, iat_rva(IAT_GPA) - 0x1005u);
#endif
}

static void emit_exit(Emit *e, DWORD code)
{
#ifdef _WIN64
    BYTE mv = 0xB9; emit_bytes(e, &mv, 1); emit_u32(e, code);
    BYTE call[] = { 0xFF, 0x15 };
    emit_bytes(e, call, 2); emit_u32(e, iat_rva(IAT_EXIT) - (e->pos + 4));
#else
    BYTE p = 0x68; emit_bytes(e, &p, 1); emit_u32(e, code);
    BYTE call[] = { 0xFF, 0x93 };
    emit_bytes(e, call, 2); emit_u32(e, iat_rva(IAT_EXIT) - 0x1005u);
#endif
}

static void emit_save_ret(Emit *e, int reg_id)
{
#ifdef _WIN64
    BYTE mv[3] = { 0x49, 0x89, (BYTE)(reg_id ? 0xC5 : 0xC4) }; /* mov r13/r12, rax */
    emit_bytes(e, mv, 3);
#else
    BYTE mv[2] = { 0x89, (BYTE)(reg_id ? 0xC7 : 0xC6) }; /* mov edi/esi, eax */
    emit_bytes(e, mv, 2);
#endif
}

/* Emit: if (cond_fail) ExitProcess(code). kind: 0 = fail if rax==0, 1 = fail if rax!=0,
 * 2 = fail if rax != reg0, 3 = fail if rax == reg0 */
static void emit_check(Emit *e, int kind, DWORD code)
{
#ifdef _WIN64
    if (kind == 0 || kind == 1) { BYTE t[] = { 0x48, 0x85, 0xC0 }; emit_bytes(e, t, 3); }
    else                        { BYTE c[] = { 0x4C, 0x39, 0xE0 }; emit_bytes(e, c, 3); } /* cmp rax, r12 */
#else
    if (kind == 0 || kind == 1) { BYTE t[] = { 0x85, 0xC0 }; emit_bytes(e, t, 2); }
    else                        { BYTE c[] = { 0x39, 0xF0 }; emit_bytes(e, c, 2); } /* cmp eax, esi */
#endif
    /* Jump over emit_exit if check PASSES:
     * kind 0 (want !=0): jnz (0x75); kind 1 (want ==0): jz (0x74);
     * kind 2 (want ==reg0): jz (0x74); kind 3 (want !=reg0): jnz (0x75). */
    BYTE jcc = (kind == 0 || kind == 3) ? 0x75 : 0x74;
    emit_bytes(e, &jcc, 1);
    DWORD patch = e->pos;
    BYTE zero = 0; emit_bytes(e, &zero, 1);
    emit_exit(e, code);
    e->pe[patch] = (BYTE)(e->pos - (patch + 1));
}

/* Build a pure-kernel32 PE EXE (imports ONLY kernel32.dll, zero UCRT at startup).
 * mode 0 (--bare-ucrt): LoadLibraryA("ucrtbase.dll") ignores app-local ucrtbase.dll and matches API-set.
 * mode 1 (--dual-fwd):  LoadLibraryA("<dir>\\ucrtbase.dll") -> API-set GMH is NULL -> LoadLibraryA("<dir>\\fwd_apiset.dll")
 *                       -> GetProcAddress(hfwd, "fwd_strlen") != NULL -> API-set GMH returns system ucrtbase != local. */
static int write_nocrt_exe(const char *path, const char *dir, int mode)
{
    BYTE pe[0x2000];
    init_min_pe(pe, 0);
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(pe + 0x80);

    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = 0x1200;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = sizeof(IMAGE_IMPORT_DESCRIPTOR) * 2;
    IMAGE_IMPORT_DESCRIPTOR *imp = (IMAGE_IMPORT_DESCRIPTOR *)(pe + 0x1200);
    imp->OriginalFirstThunk = 0x1240;
    imp->Name = 0x12C0;
    imp->FirstThunk = 0x1280;
    strcpy((char *)(pe + 0x12C0), "kernel32.dll");

    static const char *const k32_syms[4] = { "LoadLibraryA", "GetModuleHandleA", "GetProcAddress", "ExitProcess" };
    DWORD hn = 0x12E0;
    for (int i = 0; i < 4; i++) {
        *(ULONG_PTR *)(pe + 0x1240 + i * sizeof(ULONG_PTR)) = hn;
        *(ULONG_PTR *)(pe + 0x1280 + i * sizeof(ULONG_PTR)) = hn;
        strcpy((char *)(pe + hn + 2), k32_syms[i]);
        hn += (DWORD)((strlen(k32_syms[i]) + 4u) & ~1u);
    }

    const DWORD S_UCRT = 0x1380, S_DUMMY = 0x13A0, S_APISET = 0x13D0, S_FWD = 0x1400;
    const DWORD S_LOCAL_UCRT = 0x1500, S_LOCAL_FWD = 0x1680;
    strcpy((char *)(pe + S_UCRT), "ucrtbase.dll");
    strcpy((char *)(pe + S_DUMMY), "dummy_local_export_1440");
    strcpy((char *)(pe + S_APISET), "api-ms-win-crt-string-l1-1-0.dll");
    strcpy((char *)(pe + S_FWD), "fwd_strlen");
    snprintf((char *)(pe + S_LOCAL_UCRT), 0x170, "%s\\ucrtbase.dll", dir);
    snprintf((char *)(pe + S_LOCAL_FWD), 0x170, "%s\\fwd_apiset.dll", dir);

    Emit e = { pe, 0x1000 };
#ifdef _WIN64
    static const BYTE pro[] = { 0x48, 0x83, 0xEC, 0x28 }; /* sub rsp, 0x28 */
    emit_bytes(&e, pro, sizeof pro);
#else
    static const BYTE pro[] = { 0xE8, 0x00, 0x00, 0x00, 0x00, 0x5B }; /* call +0; pop ebx (= 0x1005) */
    emit_bytes(&e, pro, sizeof pro);
#endif

    if (mode == 0) {
        /* 1. Confirm ucrtbase.dll is not loaded yet */
        emit_call1_str(&e, IAT_GMH, S_UCRT);
        emit_check(&e, 1, 10);
        /* 2. Bare LoadLibraryA("ucrtbase.dll") must ignore app-local ucrtbase.dll */
        emit_call1_str(&e, IAT_LOADLIB, S_UCRT);
        emit_check(&e, 0, 11);
        emit_save_ret(&e, 0);
        /* 3. Must NOT have dummy_local_export_1440 */
        emit_gpa_reg_str(&e, 0, S_DUMMY);
        emit_check(&e, 1, 12);
        /* 4. GetModuleHandleA("api-ms-win-crt-string-l1-1-0.dll") must return the same handle */
        emit_call1_str(&e, IAT_GMH, S_APISET);
        emit_check(&e, 2, 13);
        emit_exit(&e, 0);
    } else {
        /* 1. Confirm ucrtbase.dll is not loaded yet */
        emit_call1_str(&e, IAT_GMH, S_UCRT);
        emit_check(&e, 1, 20);
        /* 2. Explicit-path load of app-local ucrtbase.dll */
        emit_call1_str(&e, IAT_LOADLIB, S_LOCAL_UCRT);
        emit_check(&e, 0, 21);
        emit_save_ret(&e, 0); /* reg0 = h_local */
        /* 3. Confirm it IS the local dummy copy */
        emit_gpa_reg_str(&e, 0, S_DUMMY);
        emit_check(&e, 0, 22);
        /* 4. API-set GetModuleHandleA must reject the local copy and return NULL */
        emit_call1_str(&e, IAT_GMH, S_APISET);
        emit_check(&e, 1, 23);
        /* 5. Load forwarder-only DLL and resolve fwd_strlen -> api-ms-win-crt-string-l1-1-0.strlen */
        emit_call1_str(&e, IAT_LOADLIB, S_LOCAL_FWD);
        emit_check(&e, 0, 24);
        emit_save_ret(&e, 1); /* reg1 = h_fwd */
        emit_gpa_reg_str(&e, 1, S_FWD);
        emit_check(&e, 0, 25);
        /* 6. API-set GetModuleHandleA must now return system/builtin ucrtbase (!= NULL, != h_local) */
        emit_call1_str(&e, IAT_GMH, S_APISET);
        emit_check(&e, 0, 26);
        emit_check(&e, 3, 27);
        emit_exit(&e, 0);
    }
    return write_pe_file(path, pe, sizeof pe);
}

static void get_ldr_apis(ldr_get_t *pGet, ldr_getex_t *pGetEx)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    *pGet = (ldr_get_t)(void *)GetProcAddress(nt, "LdrGetDllHandle");
    *pGetEx = (ldr_getex_t)(void *)GetProcAddress(nt, "LdrGetDllHandleEx");
    CHECK(*pGet != NULL && *pGetEx != NULL);
}

static int child_apiset_and_psapi(const char *dir)
{
    ldr_get_t pLdrGet = NULL;
    ldr_getex_t pLdrGetEx = NULL;
    get_ldr_apis(&pLdrGet, &pLdrGetEx);

    /* Exact FragPunk scenario: child.exe + imp_apiset.dll statically import api-ms-win-crt-string-l1-1-0.dll
     * while a decoy ucrtbase.dll sits in the application directory. */
    char imp_path[MAX_PATH];
    snprintf(imp_path, sizeof imp_path, "%s\\imp_apiset.dll", dir);
    HMODULE himp = LoadLibraryA(imp_path);
    CHECK(himp != NULL);

    HMODULE h_gmh = GetModuleHandleA("api-ms-win-crt-string-l1-1-0.dll");
    HMODULE h_ucrt = GetModuleHandleA("ucrtbase.dll");
    CHECK(h_gmh != NULL && h_gmh == h_ucrt);
    if (h_gmh) {
        CHECK(is_in_system_path(h_gmh));
        CHECK(GetProcAddress(h_gmh, "dummy_local_export_1440") == NULL);
        CHECK(GetProcAddress(h_gmh, "strlen") != NULL);
    }

    HMODULE h_ll = LoadLibraryA("api-ms-win-crt-string-l1-1-0.dll");
    CHECK(h_ll != NULL && h_ll == h_gmh);

    HMODULE h_ex = NULL;
    CHECK(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, "api-ms-win-crt-string-l1-1-0.dll", &h_ex));
    CHECK(h_ex == h_gmh);

    if (pLdrGet && pLdrGetEx) {
        WCHAR w_api[] = L"api-ms-win-crt-string-l1-1-0.dll";
        USTR_ us = { (USHORT)(wcslen(w_api) * 2), (USHORT)(wcslen(w_api) * 2 + 2), w_api };
        HMODULE lh = NULL, lxh = NULL;
        CHECK(pLdrGet(NULL, NULL, &us, &lh) == 0 && lh == h_gmh);
        CHECK(pLdrGetEx(1 /* UNCHANGED_REFCOUNT */, NULL, NULL, &us, &lxh) == 0 && lxh == h_gmh);
    }

    if (himp && h_gmh) {
        FARPROC pfwd = GetProcAddress(himp, "fwd_strlen");
        FARPROC pstr = GetProcAddress(h_gmh, "strlen");
        CHECK(pfwd != NULL && pfwd == pstr);
    }

    /* Non-KnownDLL API-set under LOAD_LIBRARY_SEARCH_APPLICATION_DIR must fail with ERROR_MOD_NOT_FOUND. */
    SetLastError(0xdeadbeef);
    HMODULE h_ras = LoadLibraryExA("ext-ms-win-ras-rasapi32-l1-1-0.dll", NULL, LOAD_LIBRARY_SEARCH_APPLICATION_DIR);
    CHECK(h_ras == NULL && GetLastError() == ERROR_MOD_NOT_FOUND);

    if (h_ll) FreeLibrary(h_ll);
    if (himp) FreeLibrary(himp);

    /* psapi.dll explicit local load + dual-loaded API-set lookup */
    CHECK(GetModuleHandleA("psapi.dll") == NULL);
    CHECK(GetModuleHandleA("ext-ms-win-base-psapi-l1-1-0.dll") == NULL);

    char local_psapi[MAX_PATH];
    snprintf(local_psapi, sizeof local_psapi, "%s\\psapi.dll", dir);
    HMODULE h_local = LoadLibraryA(local_psapi);
    CHECK(h_local != NULL);
    if (h_local) {
        CHECK(!is_in_system_path(h_local));
        CHECK(GetProcAddress(h_local, "dummy_local_export_1440") != NULL);
        CHECK(GetModuleHandleA("psapi.dll") == h_local);
        CHECK(GetModuleHandleA("ext-ms-win-base-psapi-l1-1-0.dll") == NULL);
        HMODULE h_ex_p = (HMODULE)(uintptr_t)0x1234;
        CHECK(!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, "ext-ms-win-base-psapi-l1-1-0.dll", &h_ex_p) && h_ex_p == NULL);
        if (pLdrGet) {
            WCHAR w_ps[] = L"ext-ms-win-base-psapi-l1-1-0.dll";
            USTR_ us = { (USHORT)(wcslen(w_ps) * 2), (USHORT)(wcslen(w_ps) * 2 + 2), w_ps };
            HMODULE lh = (HMODULE)(uintptr_t)0x1234;
            CHECK(pLdrGet(NULL, NULL, &us, &lh) == (LONG)0xC0000135 && lh == NULL);
        }

        /* Dual-loaded case: loading via API-set loads system/builtin psapi.dll alongside local copy,
         * and subsequent API-set lookups return the system/builtin handle (not NULL, not local). */
        HMODULE h_sys = LoadLibraryA("ext-ms-win-base-psapi-l1-1-0.dll");
        CHECK(h_sys != NULL && h_sys != h_local);
        if (h_sys) {
            CHECK(is_in_system_path(h_sys));
            CHECK(GetProcAddress(h_sys, "dummy_local_export_1440") == NULL);
            CHECK(GetModuleHandleA("ext-ms-win-base-psapi-l1-1-0.dll") == h_sys);
            HMODULE h_ex2 = NULL;
            CHECK(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, "ext-ms-win-base-psapi-l1-1-0.dll", &h_ex2) && h_ex2 == h_sys);
            if (pLdrGet && pLdrGetEx) {
                WCHAR w_ps[] = L"ext-ms-win-base-psapi-l1-1-0.dll";
                USTR_ us = { (USHORT)(wcslen(w_ps) * 2), (USHORT)(wcslen(w_ps) * 2 + 2), w_ps };
                HMODULE lh = NULL, lxh = NULL;
                CHECK(pLdrGet(NULL, NULL, &us, &lh) == 0 && lh == h_sys);
                CHECK(pLdrGetEx(1 /* UNCHANGED_REFCOUNT */, NULL, NULL, &us, &lxh) == 0 && lxh == h_sys);
            }
            FreeLibrary(h_sys);
        }
        FreeLibrary(h_local);
    }
    return fails != 0;
}

static void run_child(const char *exe, const char *arg, const char *dir)
{
    char cmd[MAX_PATH * 3];
    if (arg) snprintf(cmd, sizeof cmd, "\"%s\" %s \"%s\"", exe, arg, dir);
    else     snprintf(cmd, sizeof cmd, "\"%s\"", exe);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, dir, &si, &pi));
    if (pi.hProcess) {
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0);
        DWORD ec = 99;
        CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 0);
        if (ec != 0) printf("child %s exited with %lu\n", exe, (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "--apiset-psapi"))
        return child_apiset_and_psapi(argv[2]);

    char tmp[MAX_PATH], dir[MAX_PATH], self[MAX_PATH];
    char child_exe[MAX_PATH], nocrt_bare[MAX_PATH], nocrt_fwd[MAX_PATH];
    char ucrt_p[MAX_PATH], psapi_p[MAX_PATH], imp_p[MAX_PATH], fwd_p[MAX_PATH];
    CHECK(GetTempPathA(sizeof tmp, tmp) > 0);
    CHECK(GetModuleFileNameA(NULL, self, sizeof self) > 0);
    snprintf(dir, sizeof dir, "%stt_apiset1440_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryA(dir, NULL));

    snprintf(child_exe, sizeof child_exe, "%s\\child.exe", dir);
    snprintf(nocrt_bare, sizeof nocrt_bare, "%s\\nocrt_bare.exe", dir);
    snprintf(nocrt_fwd, sizeof nocrt_fwd, "%s\\nocrt_fwd.exe", dir);
    snprintf(ucrt_p, sizeof ucrt_p, "%s\\ucrtbase.dll", dir);
    snprintf(psapi_p, sizeof psapi_p, "%s\\psapi.dll", dir);
    snprintf(imp_p, sizeof imp_p, "%s\\imp_apiset.dll", dir);
    snprintf(fwd_p, sizeof fwd_p, "%s\\fwd_apiset.dll", dir);

    CHECK(CopyFileA(self, child_exe, FALSE));
    CHECK(write_dummy_dll(ucrt_p, "dummy_local_export_1440"));
    CHECK(write_dummy_dll(psapi_p, "dummy_local_export_1440"));
    CHECK(write_apiset_helper_dll(imp_p, 1));
    CHECK(write_apiset_helper_dll(fwd_p, 0));
    CHECK(write_nocrt_exe(nocrt_bare, dir, 0));
    CHECK(write_nocrt_exe(nocrt_fwd, dir, 1));

    run_child(child_exe, "--apiset-psapi", dir);
    run_child(nocrt_bare, NULL, dir);
    run_child(nocrt_fwd, NULL, dir);

    DeleteFileA(nocrt_fwd);
    DeleteFileA(nocrt_bare);
    DeleteFileA(fwd_p);
    DeleteFileA(imp_p);
    DeleteFileA(psapi_p);
    DeleteFileA(ucrt_p);
    DeleteFileA(child_exe);
    RemoveDirectoryA(dir);

    if (!fails) printf("TEST_APISET_LOCAL_UCRT_1440 OK\n");
    return fails != 0;
}
