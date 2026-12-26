/*
 * Regression tests for Hunt-15 Sibling Scan Class H15S-S8b (GetProcAddress guest DLL DDI
 * calls missing tt_code_callable and/or tt::AppCall / i386 non-LAA scratch / SEH unwind):
 *   - SIB-H15-6  : winmm_driver.cpp  (DriverProc in OpenDriver / SendDriverMessage / CloseDriver)
 *   - SIB-H15-7  : msi_remote.cpp    (ca_server_main remote custom-action entry point)
 *   - SIB-H15-8  : fusion.cpp        (mscoree!GetCORVersion + i386 scratch + SEH FreeLibrary)
 *                  shdocvw.cpp       (ieframe!DllGetClassObject + SEH FreeLibrary)
 *   - SIB-H15-9  : regsvr32.cpp      (DllRegisterServer / DllInstall + i386 empty cmdline)
 *                  builtin_programs.cpp (rundll32 <ep>W/<ep>A + i386 guest-heap ANSI args)
 *   - SIB-H15-10 : odbc32.cpp        (load_odbc_driver SQL* exports)
 *                  setupapi_inf.cpp  (RegisterDlls DllRegisterServer / DllInstall)
 *                  msi_package.cpp   (act_selfreg SelfRegModules DllRegisterServer)
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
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

/* ---- Exported callbacks (run from self-copied DllMain-less DLL: NO CRT calls!) ---- */
__declspec(dllexport) LRESULT WINAPI DriverProc(DWORD_PTR id, HANDLE h, UINT msg, LPARAM lp1, LPARAM lp2)
{
    (void)id; (void)h; (void)lp1; (void)lp2;
    if (msg == 0x400 /* DRV_USER */) return 0x58B6;
    return 1;
}

__declspec(dllexport) UINT WINAPI S8bMsiCa(DWORD hinst)
{
    (void)hinst;
    return 77;
}

__declspec(dllexport) HRESULT WINAPI GetCORVersion(WCHAR *buf, DWORD cch, DWORD *out_len)
{
    if (!buf || !out_len || cch < 11) return E_INVALIDARG;
#ifndef __x86_64__
    if ((uintptr_t)buf >= 0x7FFF0000u || (uintptr_t)out_len >= 0x7FFF0000u) return E_POINTER;
#endif
    WCHAR env[8];
    if (GetEnvironmentVariableW(L"S8B_FUSION_RAISE", env, 8) && env[0] == L'1')
        RaiseException(0xE00058B1u, 0, 0, NULL);
    static const WCHAR ver[] = L"v4.0.88888";
    /* Exercise a Win32 API on the staged buffer to verify guest-addressable probe acceptance */
    lstrcpynW(buf, ver, (int)cch);
    if (CompareStringW(LOCALE_INVARIANT, 0, buf, -1, ver, -1) != CSTR_EQUAL) return E_FAIL;
    *out_len = 11;
    return S_OK;
}

__declspec(dllexport) HRESULT WINAPI DllGetClassObject(const GUID *clsid, const GUID *iid, void **ppv)
{
    (void)clsid; (void)iid;
    if (!ppv) return E_POINTER;
    WCHAR env[8];
    if (GetEnvironmentVariableW(L"S8B_IEFRAME_RAISE", env, 8) && env[0] == L'1')
        RaiseException(0xE00058B2u, 0, 0, NULL);
    *ppv = (void *)(uintptr_t)0x58B8;
    return S_OK;
}

__declspec(dllexport) HRESULT WINAPI DllRegisterServer(void)
{
    return S_OK;
}

__declspec(dllexport) HRESULT WINAPI DllInstall(BOOL install, const WCHAR *cmdline)
{
    (void)install;
    if (!cmdline) return E_POINTER;
#ifndef __x86_64__
    if ((uintptr_t)cmdline >= 0x7FFF0000u) return E_POINTER;
#endif
    if (CompareStringW(LOCALE_INVARIANT, 0, cmdline, -1, L"", -1) != CSTR_EQUAL) return E_FAIL;
    return S_OK;
}

__declspec(dllexport) void WINAPI RunAnsiA(HWND hwnd, HINSTANCE hinst, LPCSTR cmdline, int show)
{
    (void)hwnd; (void)hinst; (void)show;
    if (!cmdline) return;
#ifndef __x86_64__
    if ((uintptr_t)cmdline >= 0x7FFF0000u) return;
#endif
    if (CompareStringA(LOCALE_INVARIANT, 0, cmdline, -1, "hello_s8b", -1) != CSTR_EQUAL) return;
    HKEY hk = NULL;
    if (RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaS8bTest", 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        DWORD one = 1;
        RegSetValueExA(hk, "rundll_ok", 0, REG_DWORD, (const BYTE *)&one, sizeof(one));
        RegCloseKey(hk);
    }
}

/* ---- Helpers ---- */
static BOOL write_file_bytes(const WCHAR *path, const void *buf, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, buf, len, &wr, NULL) && wr == len;
    CloseHandle(h);
    return ok;
}

/* Writes a minimal PE32/PE32+ DLL with 2 sections so RVA 0x1000 (code/data target) and RVA 0x2000
 * (.rdata export directory) lie on separate 4 KiB pages (allows PAGE_GUARD on 0x1000 without faulting GetProcAddress).
 * executable == 0 -> RVA 0x1000 is .data (PAGE_READONLY, NX); executable == 1 -> .text (PAGE_EXECUTE_READ). */
static BOOL write_min_dll(const WCHAR *path, const char *dll_name, const char *const *names, int count, int executable)
{
    BYTE img[0x800];
    memset(img, 0, sizeof(img));
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef __x86_64__
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL | IMAGE_FILE_LARGE_ADDRESS_AWARE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = 0x180000000ULL;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL | IMAGE_FILE_32BIT_MACHINE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.ImageBase = 0x10000000U;
#endif
    nt->FileHeader.NumberOfSections = 2;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(nt->OptionalHeader);
    nt->OptionalHeader.AddressOfEntryPoint = 0;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.MajorOperatingSystemVersion = 6;
    nt->OptionalHeader.MajorSubsystemVersion = 6;
    nt->OptionalHeader.SizeOfImage = 0x3000;
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt->OptionalHeader.DllCharacteristics = IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | IMAGE_DLLCHARACTERISTICS_NX_COMPAT;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x2000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = 0x400;

    IMAGE_SECTION_HEADER *sec0 = IMAGE_FIRST_SECTION(nt);
    memcpy(sec0->Name, executable ? ".text" : ".rodat", 5);
    sec0->Misc.VirtualSize = 0x200;
    sec0->VirtualAddress = 0x1000;
    sec0->SizeOfRawData = 0x200;
    sec0->PointerToRawData = 0x200;
    sec0->Characteristics = executable
        ? (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ)
        : (IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ);

    IMAGE_SECTION_HEADER *sec1 = sec0 + 1;
    memcpy(sec1->Name, ".rdata", 6);
    sec1->Misc.VirtualSize = 0x400;
    sec1->VirtualAddress = 0x2000;
    sec1->SizeOfRawData = 0x400;
    sec1->PointerToRawData = 0x400;
    sec1->Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    /* RVA 0x1000 (file 0x200): xor eax, eax; ret */
    static const BYTE stub[] = { 0x31, 0xC0, 0xC3 };
    memcpy(img + 0x200, stub, sizeof(stub));

    /* RVA 0x2000 (file 0x400): IMAGE_EXPORT_DIRECTORY */
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(img + 0x400);
    DWORD funcs_off = 0x440;
    DWORD names_off = funcs_off + (DWORD)count * 4;
    DWORD ords_off  = names_off + (DWORD)count * 4;
    DWORD str_off   = (ords_off + (DWORD)count * 2 + 3) & ~3u;

    ed->Base = 1;
    ed->NumberOfFunctions = (DWORD)count;
    ed->NumberOfNames = (DWORD)count;
    ed->AddressOfFunctions = 0x2000 + (funcs_off - 0x400);
    ed->AddressOfNames = 0x2000 + (names_off - 0x400);
    ed->AddressOfNameOrdinals = 0x2000 + (ords_off - 0x400);

    ed->Name = 0x2000 + (str_off - 0x400);
    size_t dn_len = strlen(dll_name) + 1;
    memcpy(img + str_off, dll_name, dn_len);
    str_off += (DWORD)dn_len;

    for (int i = 0; i < count; i++) {
        DWORD fn_rva = 0x1000;
        DWORD nm_rva = 0x2000 + (str_off - 0x400);
        WORD ord = (WORD)i;
        memcpy(img + funcs_off + i * 4, &fn_rva, 4);
        memcpy(img + names_off + i * 4, &nm_rva, 4);
        memcpy(img + ords_off  + i * 2, &ord, 2);
        size_t nlen = strlen(names[i]) + 1;
        memcpy(img + str_off, names[i], nlen);
        str_off += (DWORD)nlen;
    }
    return write_file_bytes(path, img, sizeof(img));
}

static BOOL make_dll_from_self(const WCHAR *out_path)
{
    WCHAR self[MAX_PATH];
    if (!GetModuleFileNameW(NULL, self, MAX_PATH)) return FALSE;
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
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)buf;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(buf + dos->e_lfanew);
    nt->FileHeader.Characteristics |= IMAGE_FILE_DLL;
    nt->OptionalHeader.AddressOfEntryPoint = 0;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress = 0;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size = 0;
#ifndef __x86_64__
    /* Strip i386 __stdcall @N suffixes from export names so GetProcAddress finds undecorated names */
    {
        DWORD exp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        IMAGE_SECTION_HEADER *secs = IMAGE_FIRST_SECTION(nt);
        WORD nsec = nt->FileHeader.NumberOfSections;
        DWORD exp_off = 0;
        for (WORD s = 0; s < nsec; s++) {
            if (exp_rva >= secs[s].VirtualAddress && exp_rva < secs[s].VirtualAddress + secs[s].SizeOfRawData) {
                exp_off = secs[s].PointerToRawData + (exp_rva - secs[s].VirtualAddress);
                break;
            }
        }
        if (exp_off && exp_off + sizeof(IMAGE_EXPORT_DIRECTORY) <= sz) {
            IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(buf + exp_off);
            DWORD names_off = 0;
            for (WORD s = 0; s < nsec; s++) {
                if (ed->AddressOfNames >= secs[s].VirtualAddress && ed->AddressOfNames < secs[s].VirtualAddress + secs[s].SizeOfRawData) {
                    names_off = secs[s].PointerToRawData + (ed->AddressOfNames - secs[s].VirtualAddress);
                    break;
                }
            }
            if (names_off) {
                for (DWORD i = 0; i < ed->NumberOfNames; i++) {
                    DWORD nrva = 0;
                    memcpy(&nrva, buf + names_off + i * 4, 4);
                    for (WORD s = 0; s < nsec; s++) {
                        if (nrva >= secs[s].VirtualAddress && nrva < secs[s].VirtualAddress + secs[s].SizeOfRawData) {
                            char *nm = (char *)(buf + secs[s].PointerToRawData + (nrva - secs[s].VirtualAddress));
                            char *at = strchr(nm, '@');
                            if (at) *at = '\0';
                            break;
                        }
                    }
                }
            }
        }
    }
#endif
    ok = write_file_bytes(out_path, buf, sz);
    free(buf);
    return ok;
}

static DWORD run_child(const WCHAR *cmdline)
{
    WCHAR buf[1024];
    lstrcpynW(buf, cmdline, 1024);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (!CreateProcessW(NULL, buf, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
        return 0xDEADBEEFu;
    WaitForSingleObject(pi.hProcess, 10000);
    DWORD ec = 0xDEADBEEFu;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return ec;
}

static WCHAR g_base_dir[MAX_PATH];
static WCHAR g_good_dll[MAX_PATH];

/* =========================================================================
 * 1. SIB-H15-6: src/winmm_driver.cpp (DriverProc tt_code_callable + AppCall)
 * ========================================================================= */
typedef HANDLE  (WINAPI *pfn_OpenDriver)(LPCWSTR, LPCWSTR, LPARAM);
typedef LRESULT (WINAPI *pfn_SendDriverMessage)(HANDLE, UINT, LPARAM, LPARAM);
typedef LRESULT (WINAPI *pfn_CloseDriver)(HANDLE, LPARAM, LPARAM);
typedef HMODULE (WINAPI *pfn_GetDriverModuleHandle)(HANDLE);

struct winmm_call {
    pfn_OpenDriver open_fn;
    pfn_SendDriverMessage send_fn;
    pfn_CloseDriver close_fn;
    const WCHAR *path;
    HANDLE hdrvr;
    LRESULT res;
};
static void call_open_driver(void *p) { struct winmm_call *c = (struct winmm_call *)p; c->hdrvr = c->open_fn(c->path, NULL, 0); }
static void call_send_driver(void *p) { struct winmm_call *c = (struct winmm_call *)p; c->res = c->send_fn(c->hdrvr, 0x400, 0, 0); }
static void call_close_driver(void *p) { struct winmm_call *c = (struct winmm_call *)p; c->res = c->close_fn(c->hdrvr, 0, 0); }

static void test_sib_h15_6_winmm_driver(void)
{
    HMODULE hm = LoadLibraryA("winmm.dll");
    CHECK(hm != NULL, "LoadLibraryA(winmm.dll)");
    if (!hm) return;
    pfn_OpenDriver pOpen = (pfn_OpenDriver)GetProcAddress(hm, "OpenDriver");
    pfn_SendDriverMessage pSend = (pfn_SendDriverMessage)GetProcAddress(hm, "SendDriverMessage");
    pfn_CloseDriver pClose = (pfn_CloseDriver)GetProcAddress(hm, "CloseDriver");
    pfn_GetDriverModuleHandle pMod = (pfn_GetDriverModuleHandle)GetProcAddress(hm, "GetDriverModuleHandle");
    CHECK(pOpen && pSend && pClose && pMod, "winmm driver exports");
    if (!pOpen || !pSend || !pClose || !pMod) return;

    WCHAR nx_path[MAX_PATH];
    _snwprintf(nx_path, MAX_PATH, L"%s\\s8b_nx_drv.dll", g_base_dir);
    const char *exp1[] = { "DriverProc" };
    CHECK(write_min_dll(nx_path, "s8b_nx_drv.dll", exp1, 1, 0), "write nx winmm dll");

    /* 1a. NX DriverProc rejected cleanly by OpenDriver without AV */
    struct winmm_call wc = { pOpen, pSend, pClose, nx_path, (HANDLE)(uintptr_t)1, 0 };
    struct seh_ctx sc = { 0 };
    int caught = seh_call(call_open_driver, &wc, &sc);
    CHECK(!caught, "SIB-H15-6: OpenDriver(NX) raised 0x%08lx", (unsigned long)sc.code);
    CHECK(wc.hdrvr == NULL, "SIB-H15-6: OpenDriver(NX) returned %p (expected NULL)", wc.hdrvr);

    /* 1b. Valid DriverProc works, then flipping its page to PAGE_READONLY is rejected by SendDriverMessage & CloseDriver */
    wc.path = g_good_dll;
    wc.hdrvr = NULL;
    caught = seh_call(call_open_driver, &wc, &sc);
    CHECK(!caught && wc.hdrvr != NULL, "SIB-H15-6: OpenDriver(good) failed caught=%d h=%p", caught, wc.hdrvr);
    if (wc.hdrvr) {
        caught = seh_call(call_send_driver, &wc, &sc);
        CHECK(!caught && wc.res == 0x58B6, "SIB-H15-6: SendDriverMessage(good) caught=%d res=0x%lx", caught, (unsigned long)wc.res);
        HMODULE dmod = pMod(wc.hdrvr);
        void *dproc = dmod ? (void *)GetProcAddress(dmod, "DriverProc") : NULL;
        DWORD oldp = 0;
        CHECK(dproc && VirtualProtect(dproc, 1, PAGE_READONLY, &oldp), "SIB-H15-6: VirtualProtect DriverProc -> RO");
        if (dproc) {
            wc.res = 0x1111;
            caught = seh_call(call_send_driver, &wc, &sc);
            CHECK(!caught && wc.res == 0, "SIB-H15-6: SendDriverMessage(RO) caught=%d code=0x%08lx res=0x%lx", caught, (unsigned long)sc.code, (unsigned long)wc.res);
            caught = seh_call(call_close_driver, &wc, &sc);
            CHECK(!caught && wc.res != 0, "SIB-H15-6: CloseDriver(RO) caught=%d code=0x%08lx res=0x%lx", caught, (unsigned long)sc.code, (unsigned long)wc.res);
        }
    }
    DeleteFileW(nx_path);
}

/* =========================================================================
 * 2. SIB-H15-7: src/msi_remote.cpp (ca_server_main tt_code_callable + AppCall)
 * ========================================================================= */
static BOOL pipe_wr(HANDLE h, const void *p, DWORD n)
{
    DWORD wr = 0;
    return WriteFile(h, p, n, &wr, NULL) && wr == n;
}
static BOOL pipe_rd(HANDLE h, void *p, DWORD n)
{
    BYTE *b = (BYTE *)p;
    while (n) {
        DWORD got = 0;
        if (!ReadFile(h, b, n, &got, NULL) || !got) return FALSE;
        b += got; n -= got;
    }
    return TRUE;
}
static BOOL send_op_call(HANDLE h, DWORD hinst, const WCHAR *dll, const WCHAR *entry)
{
    uint32_t dlen = (uint32_t)lstrlenW(dll);
    uint32_t elen = (uint32_t)lstrlenW(entry);
    uint32_t total = 4 + 4 + 4 + dlen * 2 + 4 + elen * 2;
    BYTE *buf = (BYTE *)malloc(4 + total);
    if (!buf) return FALSE;
    BYTE *p = buf;
    uint32_t op = 1; /* OP_CALL */
    memcpy(p, &total, 4); p += 4;
    memcpy(p, &op, 4);    p += 4;
    memcpy(p, &hinst, 4); p += 4;
    memcpy(p, &dlen, 4);  p += 4;
    memcpy(p, dll, dlen * 2); p += dlen * 2;
    memcpy(p, &elen, 4);  p += 4;
    memcpy(p, entry, elen * 2);
    BOOL ok = pipe_wr(h, buf, 4 + total);
    free(buf);
    return ok;
}
static BOOL recv_op_done(HANDLE h, uint32_t *status_out, uint32_t *val_out)
{
    uint32_t len = 0;
    if (!pipe_rd(h, &len, 4) || len < 12 || len > 1024) return FALSE;
    uint32_t words[3] = { 0, 0, 0 };
    BYTE *buf = (BYTE *)malloc(len);
    if (!buf) return FALSE;
    BOOL ok = pipe_rd(h, buf, len);
    if (ok) memcpy(words, buf, 12);
    free(buf);
    if (!ok || words[0] != 2 /* OP_DONE */) return FALSE;
    *status_out = words[1];
    *val_out = words[2];
    return TRUE;
}

static void test_sib_h15_7_msi_remote(void)
{
    WCHAR nx_ca[MAX_PATH];
    _snwprintf(nx_ca, MAX_PATH, L"%s\\s8b_nx_ca.dll", g_base_dir);
    const char *exp1[] = { "CaEntry" };
    CHECK(write_min_dll(nx_ca, "s8b_nx_ca.dll", exp1, 1, 0), "write nx msi ca dll");

    HANDLE h2s_r = NULL, h2s_w = NULL, s2h_r = NULL, s2h_w = NULL;
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    CHECK(CreatePipe(&h2s_r, &h2s_w, &sa, 0) && CreatePipe(&s2h_r, &s2h_w, &sa, 0), "CreatePipe msi_remote");
    if (!h2s_r || !s2h_r) return;
    SetHandleInformation(h2s_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(s2h_r, HANDLE_FLAG_INHERIT, 0);

    WCHAR cmd[256];
    _snwprintf(cmd, 256, L"\"C:\\windows\\system32\\msiexec.exe\" -Embedding %016llX%016llX E",
               (unsigned long long)(uintptr_t)h2s_r, (unsigned long long)(uintptr_t)s2h_w);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL spawned = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(h2s_r);
    CloseHandle(s2h_w);
    CHECK(spawned, "SIB-H15-7: spawn msiexec -Embedding err=%lu", (unsigned long)GetLastError());
    if (spawned) {
        /* 2a. NX export must be rejected BEFORE calling -> DONE_NO_EXPORT (2), val 0 */
        uint32_t st = 99, val = 99;
        CHECK(send_op_call(h2s_w, 1, nx_ca, L"CaEntry") && recv_op_done(s2h_r, &st, &val), "SIB-H15-7: NX RPC");
        CHECK(st == 2 /* DONE_NO_EXPORT */ && val == 0,
              "SIB-H15-7: NX CA expected DONE_NO_EXPORT(2)/0, got st=%u val=%u", (unsigned)st, (unsigned)val);

        /* 2b. Valid executable export runs under AppCall and returns 77 */
        st = 99; val = 99;
        CHECK(send_op_call(h2s_w, 1, g_good_dll, L"S8bMsiCa") && recv_op_done(s2h_r, &st, &val), "SIB-H15-7: good RPC");
        CHECK(st == 0 /* DONE_RAN */ && val == 77,
              "SIB-H15-7: good CA expected DONE_RAN(0)/77, got st=%u val=%u", (unsigned)st, (unsigned)val);

        CloseHandle(h2s_w);
        CloseHandle(s2h_r);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        CloseHandle(h2s_w);
        CloseHandle(s2h_r);
    }
    DeleteFileW(nx_ca);
}

/* =========================================================================
 * 3. SIB-H15-8: src/fusion.cpp + src/shdocvw.cpp
 * ========================================================================= */
typedef HRESULT (WINAPI *pfn_GetCachePath)(DWORD, WCHAR *, DWORD *);
struct fusion_call {
    pfn_GetCachePath fn;
    WCHAR buf[260];
    DWORD cch;
    HRESULT hr;
};
static void call_get_cache_path(void *p)
{
    struct fusion_call *c = (struct fusion_call *)p;
    c->hr = c->fn(1 /* ASM_CACHE_ZAP */, c->buf, &c->cch);
}

typedef HRESULT (WINAPI *pfn_DllGetClassObject)(const GUID *, const GUID *, void **);
struct shdocvw_call {
    pfn_DllGetClassObject fn;
    const GUID *clsid;
    const GUID *iid;
    void *pv;
    HRESULT hr;
};
static void call_shdocvw_dgco(void *p)
{
    struct shdocvw_call *c = (struct shdocvw_call *)p;
    c->hr = c->fn(c->clsid, c->iid, &c->pv);
}

static void test_sib_h15_8_fusion_and_shdocvw(void)
{
    /* ---- 3a. fusion.cpp (mscoree!GetCORVersion) ---- */
    HMODULE hfus = LoadLibraryA("fusion.dll");
    pfn_GetCachePath pGCP = hfus ? (pfn_GetCachePath)GetProcAddress(hfus, "GetCachePath") : NULL;
    CHECK(pGCP != NULL, "fusion!GetCachePath");
    if (pGCP && GetModuleHandleW(L"mscoree.dll") == NULL) {
        WCHAR nx_dir[MAX_PATH], nx_dll[MAX_PATH];
        _snwprintf(nx_dir, MAX_PATH, L"%s\\fus_nx", g_base_dir);
        CreateDirectoryW(nx_dir, NULL);
        _snwprintf(nx_dll, MAX_PATH, L"%s\\mscoree.dll", nx_dir);
        const char *exp1[] = { "GetCORVersion" };
        CHECK(write_min_dll(nx_dll, "mscoree.dll", exp1, 1, 0), "write nx mscoree.dll");

        HMODULE hnx = LoadLibraryW(nx_dll);
        CHECK(hnx != NULL, "LoadLibraryW(nx mscoree.dll)");
        if (hnx) {
            struct fusion_call fc;
            memset(&fc, 0, sizeof(fc));
            fc.fn = pGCP;
            fc.cch = 260;
            struct seh_ctx sc = { 0 };
            int caught = seh_call(call_get_cache_path, &fc, &sc);
            CHECK(!caught, "SIB-H15-8(fusion): NX GetCORVersion raised 0x%08lx", (unsigned long)sc.code);
            CHECK(fc.hr == S_OK && wcsstr(fc.buf, L"NativeImages_v4.0.30319_") != NULL,
                  "SIB-H15-8(fusion): NX fallback hr=0x%08lx", (unsigned long)fc.hr);
            FreeLibrary(hnx);
        }
        DeleteFileW(nx_dll);
        RemoveDirectoryW(nx_dir);

        /* Positive + i386 scratch + SEH unwind refcount check */
        WCHAR ok_dir[MAX_PATH], ok_dll[MAX_PATH];
        _snwprintf(ok_dir, MAX_PATH, L"%s\\fus_ok", g_base_dir);
        CreateDirectoryW(ok_dir, NULL);
        _snwprintf(ok_dll, MAX_PATH, L"%s\\mscoree.dll", ok_dir);
        CHECK(CopyFileW(g_good_dll, ok_dll, FALSE), "copy good mscoree.dll");
        HMODULE hok = LoadLibraryW(ok_dll);
        CHECK(hok != NULL, "LoadLibraryW(good mscoree.dll)");
        if (hok) {
            struct fusion_call fc;
            memset(&fc, 0, sizeof(fc));
            fc.fn = pGCP;
            fc.cch = 260;
            struct seh_ctx sc = { 0 };
            int caught = seh_call(call_get_cache_path, &fc, &sc);
            CHECK(!caught && fc.hr == S_OK && wcsstr(fc.buf, L"NativeImages_v4.0.88888_") != NULL,
                  "SIB-H15-8(fusion): good GetCORVersion caught=%d hr=0x%08lx", caught, (unsigned long)fc.hr);

            SetEnvironmentVariableW(L"S8B_FUSION_RAISE", L"1");
            fc.cch = 260;
            sc.code = 0;
            caught = seh_call(call_get_cache_path, &fc, &sc);
            SetEnvironmentVariableW(L"S8B_FUSION_RAISE", NULL);
            CHECK(caught && sc.code == 0xE00058B1u, "SIB-H15-8(fusion): SEH unwind caught=%d code=0x%08lx", caught, (unsigned long)sc.code);
            FreeLibrary(hok);
            CHECK(GetModuleHandleW(L"mscoree.dll") == NULL,
                  "SIB-H15-8(fusion): mscoree.dll refcount leaked across SEH unwind");
        }
        DeleteFileW(ok_dll);
        RemoveDirectoryW(ok_dir);
    }

    /* ---- 3b. shdocvw.cpp (ieframe!DllGetClassObject) ---- */
    HMODULE hsh = LoadLibraryA("shdocvw.dll");
    pfn_DllGetClassObject pDGCO = hsh ? (pfn_DllGetClassObject)GetProcAddress(hsh, "DllGetClassObject") : NULL;
    CHECK(pDGCO != NULL, "shdocvw!DllGetClassObject");
    if (pDGCO) {
        static const GUID CLSID_TaskbarList_ = { 0x56FDF344, 0xFD6D, 0x11D0, { 0x95, 0x8A, 0x00, 0x60, 0x97, 0xC9, 0xA0, 0x90 } };
        static const GUID IID_IClassFactory_ = { 0x00000001, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        SetEnvironmentVariableA("TITANIA_DLLOVERRIDES", "ieframe=n");

        WCHAR nx_dir[MAX_PATH], nx_dll[MAX_PATH];
        _snwprintf(nx_dir, MAX_PATH, L"%s\\shd_nx", g_base_dir);
        CreateDirectoryW(nx_dir, NULL);
        _snwprintf(nx_dll, MAX_PATH, L"%s\\ieframe.dll", nx_dir);
        const char *exp1[] = { "DllGetClassObject" };
        CHECK(write_min_dll(nx_dll, "ieframe.dll", exp1, 1, 0), "write nx ieframe.dll");

        HMODULE hnx = LoadLibraryW(nx_dll);
        CHECK(hnx != NULL, "LoadLibraryW(nx ieframe.dll)");
        if (hnx) {
            struct shdocvw_call sc_arg = { pDGCO, &CLSID_TaskbarList_, &IID_IClassFactory_, (void *)1, 0 };
            struct seh_ctx sc = { 0 };
            int caught = seh_call(call_shdocvw_dgco, &sc_arg, &sc);
            CHECK(!caught, "SIB-H15-8(shdocvw): NX DllGetClassObject raised 0x%08lx", (unsigned long)sc.code);
            CHECK(sc_arg.hr == (HRESULT)0x80040111 /* CLASS_E_CLASSNOTAVAILABLE */ && sc_arg.pv == NULL,
                  "SIB-H15-8(shdocvw): NX hr=0x%08lx pv=%p", (unsigned long)sc_arg.hr, sc_arg.pv);
            FreeLibrary(hnx);
        }
        DeleteFileW(nx_dll);
        RemoveDirectoryW(nx_dir);

        /* Positive + SEH unwind refcount check */
        WCHAR ok_dir[MAX_PATH], ok_dll[MAX_PATH];
        _snwprintf(ok_dir, MAX_PATH, L"%s\\shd_ok", g_base_dir);
        CreateDirectoryW(ok_dir, NULL);
        _snwprintf(ok_dll, MAX_PATH, L"%s\\ieframe.dll", ok_dir);
        CHECK(CopyFileW(g_good_dll, ok_dll, FALSE), "copy good ieframe.dll");
        HMODULE hok = LoadLibraryW(ok_dll);
        CHECK(hok != NULL, "LoadLibraryW(good ieframe.dll)");
        if (hok) {
            struct shdocvw_call sc_arg = { pDGCO, &CLSID_TaskbarList_, &IID_IClassFactory_, NULL, 0 };
            struct seh_ctx sc = { 0 };
            int caught = seh_call(call_shdocvw_dgco, &sc_arg, &sc);
            CHECK(!caught && sc_arg.hr == S_OK && sc_arg.pv == (void *)(uintptr_t)0x58B8,
                  "SIB-H15-8(shdocvw): good caught=%d hr=0x%08lx pv=%p", caught, (unsigned long)sc_arg.hr, sc_arg.pv);

            SetEnvironmentVariableW(L"S8B_IEFRAME_RAISE", L"1");
            sc.code = 0;
            caught = seh_call(call_shdocvw_dgco, &sc_arg, &sc);
            SetEnvironmentVariableW(L"S8B_IEFRAME_RAISE", NULL);
            CHECK(caught && sc.code == 0xE00058B2u, "SIB-H15-8(shdocvw): SEH unwind caught=%d code=0x%08lx", caught, (unsigned long)sc.code);
            FreeLibrary(hok);
            CHECK(GetModuleHandleW(L"ieframe.dll") == NULL,
                  "SIB-H15-8(shdocvw): ieframe.dll refcount leaked across SEH unwind");
        }
        DeleteFileW(ok_dll);
        RemoveDirectoryW(ok_dir);
        SetEnvironmentVariableA("TITANIA_DLLOVERRIDES", NULL);
    }
}

/* =========================================================================
 * 4. SIB-H15-9: src/regsvr32.cpp + src/builtin_programs.cpp (rundll32)
 * ========================================================================= */
static void test_sib_h15_9_regsvr32_and_rundll32(void)
{
    WCHAR nx_reg[MAX_PATH], nx_run[MAX_PATH], cmd[1024];
    _snwprintf(nx_reg, MAX_PATH, L"%s\\s8b_nx_reg.dll", g_base_dir);
    const char *reg_exps[] = { "DllInstall", "DllRegisterServer", "DllUnregisterServer" };
    CHECK(write_min_dll(nx_reg, "s8b_nx_reg.dll", reg_exps, 3, 0), "write nx regsvr32 dll");

    /* 4a. regsvr32 NX DllRegisterServer -> exit 4 (not AV) */
    _snwprintf(cmd, 1024, L"\"C:\\windows\\system32\\regsvr32.exe\" /s \"%s\"", nx_reg);
    DWORD ec = run_child(cmd);
    CHECK(ec == 4, "SIB-H15-9(regsvr32): NX DllRegisterServer exit=%lu (expected 4)", (unsigned long)ec);

    /* 4b. regsvr32 NX DllInstall -> exit 4 (not AV) */
    _snwprintf(cmd, 1024, L"\"C:\\windows\\system32\\regsvr32.exe\" /s /n /i \"%s\"", nx_reg);
    ec = run_child(cmd);
    CHECK(ec == 4, "SIB-H15-9(regsvr32): NX DllInstall exit=%lu (expected 4)", (unsigned long)ec);

    /* 4c. regsvr32 positive + i386 empty cmdline check -> exit 0 */
    _snwprintf(cmd, 1024, L"\"C:\\windows\\system32\\regsvr32.exe\" /s /i \"%s\"", g_good_dll);
    ec = run_child(cmd);
    CHECK(ec == 0, "SIB-H15-9(regsvr32): good /i exit=%lu (expected 0)", (unsigned long)ec);

    /* 4d. rundll32 NX wide & ANSI entry points -> exit 0 (not AV) */
    _snwprintf(nx_run, MAX_PATH, L"%s\\s8b_nx_run.dll", g_base_dir);
    const char *run_exps[] = { "NxAnsiA", "NxWideW" };
    CHECK(write_min_dll(nx_run, "s8b_nx_run.dll", run_exps, 2, 0), "write nx rundll32 dll");

    _snwprintf(cmd, 1024, L"\"C:\\windows\\system32\\rundll32.exe\" \"%s\",NxWide arg", nx_run);
    ec = run_child(cmd);
    CHECK(ec == 0, "SIB-H15-9(rundll32): NX wide exit=0x%08lx (expected 0)", (unsigned long)ec);

    _snwprintf(cmd, 1024, L"\"C:\\windows\\system32\\rundll32.exe\" \"%s\",NxAnsi arg", nx_run);
    ec = run_child(cmd);
    CHECK(ec == 0, "SIB-H15-9(rundll32): NX ansi exit=0x%08lx (expected 0)", (unsigned long)ec);

    /* 4e. rundll32 positive ANSI entry + i386 guest-heap staging */
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaS8bTest");
    _snwprintf(cmd, 1024, L"\"C:\\windows\\system32\\rundll32.exe\" \"%s\",RunAnsi hello_s8b", g_good_dll);
    ec = run_child(cmd);
    CHECK(ec == 0, "SIB-H15-9(rundll32): good RunAnsi exit=0x%08lx", (unsigned long)ec);
    HKEY hk = NULL;
    DWORD val = 0, cb = sizeof(val);
    LONG r = RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaS8bTest", 0, KEY_READ, &hk);
    if (r == ERROR_SUCCESS && hk) {
        RegQueryValueExA(hk, "rundll_ok", NULL, NULL, (BYTE *)&val, &cb);
        RegCloseKey(hk);
    }
    CHECK(val == 1, "SIB-H15-9(rundll32): RunAnsiA marker=%lu (expected 1)", (unsigned long)val);
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaS8bTest");

    DeleteFileW(nx_reg);
    DeleteFileW(nx_run);
}

/* =========================================================================
 * 5. SIB-H15-10: src/odbc32.cpp + src/setupapi_inf.cpp + src/msi_package.cpp
 * ========================================================================= */
typedef short SQLRETURN;
typedef short SQLSMALLINT;
typedef unsigned short SQLUSMALLINT;
typedef int SQLINTEGER;
typedef void *SQLHANDLE;

typedef SQLRETURN (WINAPI *pfn_SQLAllocHandle)(SQLSMALLINT, SQLHANDLE, SQLHANDLE *);
typedef SQLRETURN (WINAPI *pfn_SQLFreeHandle)(SQLSMALLINT, SQLHANDLE);
typedef SQLRETURN (WINAPI *pfn_SQLSetEnvAttr)(SQLHANDLE, SQLINTEGER, void *, SQLINTEGER);
typedef SQLRETURN (WINAPI *pfn_SQLDriverConnectW)(SQLHANDLE, HWND, const WCHAR *, SQLSMALLINT, WCHAR *, SQLSMALLINT, SQLSMALLINT *, SQLUSMALLINT);

struct odbc_call {
    pfn_SQLDriverConnectW fn;
    SQLHANDLE dbc;
    SQLRETURN rc;
};
static void call_sql_driver_connect(void *p)
{
    struct odbc_call *c = (struct odbc_call *)p;
    static const WCHAR conn[] = L"DRIVER={TitaniaS8bNxDrv};";
    WCHAR out[64];
    SQLSMALLINT outlen = 0;
    c->rc = c->fn(c->dbc, NULL, conn, -3 /* SQL_NTS */, out, 64, &outlen, 0 /* SQL_DRIVER_NOPROMPT */);
}

/* SetupAPI RegisterDlls */
typedef struct {
    DWORD cbSize;
    LPCWSTR FileName;
    DWORD Win32Error;
    DWORD FailureCode;
} SP_REGISTER_CONTROL_STATUSW_;

typedef UINT (CALLBACK *pfn_SP_FILE_CALLBACK_W)(PVOID, UINT, UINT_PTR, UINT_PTR);
typedef HANDLE (WINAPI *pfn_SetupOpenInfFileW)(LPCWSTR, LPCWSTR, DWORD, PUINT);
typedef void   (WINAPI *pfn_SetupCloseInfFile)(HANDLE);
typedef BOOL   (WINAPI *pfn_SetupInstallFromInfSectionW)(HWND, HANDLE, LPCWSTR, UINT, HKEY, LPCWSTR, UINT, pfn_SP_FILE_CALLBACK_W, PVOID, HANDLE, void *);

struct setup_cb_ctx {
    int count;
    DWORD fail_codes[4];
    DWORD win32_errs[4];
};
static UINT CALLBACK setup_reg_cb(PVOID ctx_p, UINT notif, UINT_PTR p1, UINT_PTR p2)
{
    (void)p2;
    struct setup_cb_ctx *ctx = (struct setup_cb_ctx *)ctx_p;
    if (notif == 0x20 /* SPFILENOTIFY_ENDREGISTRATION */ && p1 && ctx->count < 4) {
        const SP_REGISTER_CONTROL_STATUSW_ *st = (const SP_REGISTER_CONTROL_STATUSW_ *)p1;
        ctx->fail_codes[ctx->count] = st->FailureCode;
        ctx->win32_errs[ctx->count] = st->Win32Error;
        ctx->count++;
    }
    return 1; /* FILEOP_DOIT */
}

struct setup_call {
    pfn_SetupInstallFromInfSectionW fn;
    HANDLE hinf;
    struct setup_cb_ctx *ctx;
    BOOL ok;
};
static void call_setup_install(void *p)
{
    struct setup_call *c = (struct setup_call *)p;
    c->ok = c->fn(NULL, c->hinf, L"DefaultInstall", 0x40 /* SPINST_REGSVR */ | 0x80000 /* SPINST_REGISTERCALLBACKAWARE */, NULL, NULL, 0, setup_reg_cb, c->ctx, NULL, NULL);
}

/* MSI SelfReg */
typedef UINT (WINAPI *pfn_MsiOpenDatabaseW)(LPCWSTR, LPCWSTR, DWORD *);
typedef UINT (WINAPI *pfn_MsiDatabaseOpenViewW)(DWORD, LPCWSTR, DWORD *);
typedef UINT (WINAPI *pfn_MsiViewExecute)(DWORD, DWORD);
typedef UINT (WINAPI *pfn_MsiDatabaseCommit)(DWORD);
typedef UINT (WINAPI *pfn_MsiCloseHandle)(DWORD);
typedef UINT (WINAPI *pfn_MsiInstallProductW)(LPCWSTR, LPCWSTR);

static pfn_MsiDatabaseOpenViewW g_pMsiOpenView;
static pfn_MsiViewExecute g_pMsiViewExec;
static pfn_MsiCloseHandle g_pMsiClose;

static void msi_sql(DWORD db, const WCHAR *q)
{
    DWORD view = 0;
    UINT r = g_pMsiOpenView(db, q, &view);
    CHECK(r == ERROR_SUCCESS && view, "msi_sql open err=%u", r);
    if (view) {
        r = g_pMsiViewExec(view, 0);
        CHECK(r == ERROR_SUCCESS, "msi_sql exec err=%u", r);
        g_pMsiClose(view);
    }
}

static void test_sib_h15_10_odbc_setupapi_msi(void)
{
    /* ---- 5a. odbc32.cpp ---- */
    HMODULE hodbc = LoadLibraryA("odbc32.dll");
    CHECK(hodbc != NULL, "LoadLibraryA(odbc32.dll)");
    if (hodbc) {
        pfn_SQLAllocHandle pAlloc = (pfn_SQLAllocHandle)GetProcAddress(hodbc, "SQLAllocHandle");
        pfn_SQLFreeHandle pFree = (pfn_SQLFreeHandle)GetProcAddress(hodbc, "SQLFreeHandle");
        pfn_SQLSetEnvAttr pSetEnv = (pfn_SQLSetEnvAttr)GetProcAddress(hodbc, "SQLSetEnvAttr");
        pfn_SQLDriverConnectW pConn = (pfn_SQLDriverConnectW)GetProcAddress(hodbc, "SQLDriverConnectW");
        CHECK(pAlloc && pFree && pSetEnv && pConn, "odbc32 exports");
        if (pAlloc && pFree && pSetEnv && pConn) {
            WCHAR nx_odbc[MAX_PATH];
            _snwprintf(nx_odbc, MAX_PATH, L"%s\\s8b_nx_odbc.dll", g_base_dir);
            const char *odbc_exps[] = { "SQLAllocHandle", "SQLFreeHandle" };
            CHECK(write_min_dll(nx_odbc, "s8b_nx_odbc.dll", odbc_exps, 2, 0), "write nx odbc dll");

            HKEY hk = NULL;
            LONG rr = RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\ODBC\\ODBCINST.INI\\TitaniaS8bNxDrv",
                                      0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
            CHECK(rr == ERROR_SUCCESS && hk, "reg create odbc driver key rr=%ld", (long)rr);
            if (hk) {
                RegSetValueExW(hk, L"Driver", 0, REG_SZ, (const BYTE *)nx_odbc, (DWORD)((lstrlenW(nx_odbc) + 1) * sizeof(WCHAR)));
                RegCloseKey(hk);
            }

            SQLHANDLE env = NULL, dbc = NULL;
            CHECK(pAlloc(1 /* ENV */, NULL, &env) == 0 && env, "SQLAllocHandle ENV");
            if (env) {
                pSetEnv(env, 200 /* SQL_ATTR_ODBC_VERSION */, (void *)(uintptr_t)3, 0);
                CHECK(pAlloc(2 /* DBC */, env, &dbc) == 0 && dbc, "SQLAllocHandle DBC");
                if (dbc) {
                    struct odbc_call oc = { pConn, dbc, 0 };
                    struct seh_ctx sc = { 0 };
                    int caught = seh_call(call_sql_driver_connect, &oc, &sc);
                    CHECK(!caught, "SIB-H15-10(odbc32): NX SQLAllocHandle raised 0x%08lx", (unsigned long)sc.code);
                    CHECK(oc.rc == -1 /* SQL_ERROR */, "SIB-H15-10(odbc32): expected SQL_ERROR(-1), got %d", (int)oc.rc);
                    pFree(2, dbc);
                }
                pFree(1, env);
            }
            RegDeleteKeyW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\ODBC\\ODBCINST.INI\\TitaniaS8bNxDrv");
            DeleteFileW(nx_odbc);
        }
    }

    /* ---- 5b. setupapi_inf.cpp ---- */
    HMODULE hset = LoadLibraryA("setupapi.dll");
    CHECK(hset != NULL, "LoadLibraryA(setupapi.dll)");
    if (hset) {
        pfn_SetupOpenInfFileW pOpenInf = (pfn_SetupOpenInfFileW)GetProcAddress(hset, "SetupOpenInfFileW");
        pfn_SetupCloseInfFile pCloseInf = (pfn_SetupCloseInfFile)GetProcAddress(hset, "SetupCloseInfFile");
        pfn_SetupInstallFromInfSectionW pInstInf = (pfn_SetupInstallFromInfSectionW)GetProcAddress(hset, "SetupInstallFromInfSectionW");
        CHECK(pOpenInf && pCloseInf && pInstInf, "setupapi exports");
        if (pOpenInf && pCloseInf && pInstInf) {
            WCHAR sr_dir[MAX_PATH], nx_dll[MAX_PATH], inf_path[MAX_PATH];
            char subdir_a[64], inf_txt[512];
            snprintf(subdir_a, sizeof(subdir_a), "s8b_inf_%lu", (unsigned long)GetCurrentProcessId());
            _snwprintf(sr_dir, MAX_PATH, L"C:\\%hs", subdir_a);
            CreateDirectoryW(sr_dir, NULL);
            _snwprintf(nx_dll, MAX_PATH, L"%s\\s8b_inf_nx.dll", sr_dir);
            const char *inf_exps[] = { "DllInstall", "DllRegisterServer" };
            CHECK(write_min_dll(nx_dll, "s8b_inf_nx.dll", inf_exps, 2, 0), "write nx setupapi dll");

            _snwprintf(inf_path, MAX_PATH, L"%s\\s8b_reg.inf", sr_dir);
            snprintf(inf_txt, sizeof(inf_txt),
                     "[Version]\r\nSignature=\"$Windows NT$\"\r\n"
                     "[DefaultInstall]\r\nRegisterDlls=S8bReg\r\n"
                     "[S8bReg]\r\n"
                     "24,%s,s8b_inf_nx.dll,1\r\n"
                     "24,%s,s8b_inf_nx.dll,2\r\n",
                     subdir_a, subdir_a);
            CHECK(write_file_bytes(inf_path, inf_txt, (DWORD)strlen(inf_txt)), "write inf");

            HANDLE hinf = pOpenInf(inf_path, NULL, 2 /* INF_STYLE_WIN4 */, NULL);
            CHECK(hinf != INVALID_HANDLE_VALUE, "SetupOpenInfFileW err=%lu", (unsigned long)GetLastError());
            if (hinf != INVALID_HANDLE_VALUE) {
                struct setup_cb_ctx cb_ctx;
                memset(&cb_ctx, 0, sizeof(cb_ctx));
                struct setup_call sc_arg = { pInstInf, hinf, &cb_ctx, FALSE };
                struct seh_ctx sc = { 0 };
                int caught = seh_call(call_setup_install, &sc_arg, &sc);
                CHECK(!caught, "SIB-H15-10(setupapi): NX RegisterDlls raised 0x%08lx", (unsigned long)sc.code);
                CHECK(sc_arg.ok && cb_ctx.count == 2,
                      "SIB-H15-10(setupapi): ok=%d count=%d (expected 2)", sc_arg.ok, cb_ctx.count);
                for (int i = 0; i < 2 && i < cb_ctx.count; i++) {
                    CHECK(cb_ctx.fail_codes[i] == 2 /* SPREG_GETPROCADDR */ && cb_ctx.win32_errs[i] == ERROR_PROC_NOT_FOUND,
                          "SIB-H15-10(setupapi)[%d]: fail_code=%lu err=%lu (expected 2/127)",
                          i, (unsigned long)cb_ctx.fail_codes[i], (unsigned long)cb_ctx.win32_errs[i]);
                }
                pCloseInf(hinf);
            }
            DeleteFileW(inf_path);
            DeleteFileW(nx_dll);
            RemoveDirectoryW(sr_dir);
        }
    }

    /* ---- 5c. msi_package.cpp (act_selfreg PAGE_GUARD witness) ---- */
    HMODULE hmsi = LoadLibraryA("msi.dll");
    CHECK(hmsi != NULL, "LoadLibraryA(msi.dll)");
    if (hmsi) {
        pfn_MsiOpenDatabaseW pOpenDb = (pfn_MsiOpenDatabaseW)GetProcAddress(hmsi, "MsiOpenDatabaseW");
        g_pMsiOpenView = (pfn_MsiDatabaseOpenViewW)GetProcAddress(hmsi, "MsiDatabaseOpenViewW");
        g_pMsiViewExec = (pfn_MsiViewExecute)GetProcAddress(hmsi, "MsiViewExecute");
        pfn_MsiDatabaseCommit pCommit = (pfn_MsiDatabaseCommit)GetProcAddress(hmsi, "MsiDatabaseCommit");
        g_pMsiClose = (pfn_MsiCloseHandle)GetProcAddress(hmsi, "MsiCloseHandle");
        pfn_MsiInstallProductW pInstall = (pfn_MsiInstallProductW)GetProcAddress(hmsi, "MsiInstallProductW");
        CHECK(pOpenDb && g_pMsiOpenView && g_pMsiViewExec && pCommit && g_pMsiClose && pInstall, "msi exports");
        if (pOpenDb && g_pMsiOpenView && g_pMsiViewExec && pCommit && g_pMsiClose && pInstall) {
            WCHAR sr_dir[MAX_PATH], sr_dll[MAX_PATH], msi_path[MAX_PATH], q[256];
            char sr_sub[64];
            snprintf(sr_sub, sizeof(sr_sub), "s8b_msr_%lu", (unsigned long)GetCurrentProcessId());
            _snwprintf(sr_dir, MAX_PATH, L"C:\\%hs", sr_sub);
            CreateDirectoryW(sr_dir, NULL);
            _snwprintf(sr_dll, MAX_PATH, L"%s\\s8b_sr.dll", sr_dir);
            _snwprintf(msi_path, MAX_PATH, L"%s\\s8b_sr.msi", g_base_dir);

            const char *sr_exps[] = { "DllRegisterServer" };
            CHECK(write_min_dll(sr_dll, "s8b_sr.dll", sr_exps, 1, 1), "write msi selfreg dll");

            /* Pre-load DLL and arm PAGE_GUARD on DllRegisterServer so any call strips PAGE_GUARD */
            HMODULE hsr = LoadLibraryW(sr_dll);
            void *fn = hsr ? (void *)GetProcAddress(hsr, "DllRegisterServer") : NULL;
            DWORD oldp = 0;
            CHECK(fn && VirtualProtect(fn, 1, PAGE_EXECUTE_READ | PAGE_GUARD, &oldp), "arm PAGE_GUARD on SelfReg");

            DWORD db = 0;
            DeleteFileW(msi_path);
            CHECK(pOpenDb(msi_path, (LPCWSTR)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &db) == ERROR_SUCCESS && db, "MsiOpenDatabaseW");
            if (db) {
                msi_sql(db, L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)");
                msi_sql(db, L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)");
                msi_sql(db, L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)");
                msi_sql(db, L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)");
                msi_sql(db, L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)");
                msi_sql(db, L"CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)");
                msi_sql(db, L"CREATE TABLE `SelfReg` (`File_` CHAR(72) NOT NULL, `Cost` SHORT PRIMARY KEY `File_`)");
                msi_sql(db, L"CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)");

                msi_sql(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{144058B0-1440-4000-8000-000000000001}')");
                msi_sql(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'S8b SelfReg')");
                msi_sql(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')");
                msi_sql(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')");
                msi_sql(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')");
                msi_sql(db, L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')");
                _snwprintf(q, 256, L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('SRDIR', 'TARGETDIR', '%hs')", sr_sub);
                msi_sql(db, q);
                msi_sql(db, L"INSERT INTO `Feature` (`Feature`, `Feature_Parent`, `Title`, `Description`, `Display`, `Level`, `Directory_`, `Attributes`) VALUES ('Main', '', 'Main', 'Main', 1, 1, 'SRDIR', 0)");
                msi_sql(db, L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `Condition`, `KeyPath`) VALUES ('CompSR', '{144058B0-1440-4000-8000-000000000002}', 'SRDIR', 0, '', 'FileSR')");
                msi_sql(db, L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'CompSR')");
                msi_sql(db, L"INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Version`, `Language`, `Attributes`, `Sequence`) VALUES ('FileSR', 'CompSR', 's8b_sr.dll', 1024, '', '', 0, 1)");
                msi_sql(db, L"INSERT INTO `SelfReg` (`File_`, `Cost`) VALUES ('FileSR', 0)");
                msi_sql(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('CostInitialize', '', 100)");
                msi_sql(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('FileCost', '', 200)");
                msi_sql(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('CostFinalize', '', 300)");
                msi_sql(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallValidate', '', 400)");
                msi_sql(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallInitialize', '', 500)");
                msi_sql(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('SelfRegModules', '', 600)");
                msi_sql(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('InstallFinalize', '', 700)");
                CHECK(pCommit(db) == ERROR_SUCCESS, "MsiDatabaseCommit");
                g_pMsiClose(db);

                UINT ir = pInstall(msi_path, L"TARGETDIR=C:\\");
                CHECK(ir == ERROR_SUCCESS, "SIB-H15-10(msi): MsiInstallProductW=%u", ir);

                if (fn) {
                    MEMORY_BASIC_INFORMATION mbi;
                    memset(&mbi, 0, sizeof(mbi));
                    VirtualQuery(fn, &mbi, sizeof(mbi));
                    CHECK((mbi.Protect & PAGE_GUARD) != 0,
                          "SIB-H15-10(msi): act_selfreg invoked guarded DllRegisterServer (Protect=0x%lx)",
                          (unsigned long)mbi.Protect);
                    VirtualProtect(fn, 1, oldp, &oldp);
                }
            }
            if (hsr) FreeLibrary(hsr);
            DeleteFileW(msi_path);
            DeleteFileW(sr_dll);
            RemoveDirectoryW(sr_dir);
        }
    }
}

int main(void)
{
    WCHAR tmp[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tmp)) lstrcpyW(tmp, L"C:\\");
    _snwprintf(g_base_dir, MAX_PATH, L"%ss8b_1440_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_base_dir, NULL);
    _snwprintf(g_good_dll, MAX_PATH, L"%s\\s8b_good.dll", g_base_dir);
    CHECK(make_dll_from_self(g_good_dll), "make_dll_from_self");

    test_sib_h15_6_winmm_driver();
    test_sib_h15_7_msi_remote();
    test_sib_h15_8_fusion_and_shdocvw();
    test_sib_h15_9_regsvr32_and_rundll32();
    test_sib_h15_10_odbc_setupapi_msi();

    DeleteFileW(g_good_dll);
    RemoveDirectoryW(g_base_dir);

    if (g_fails != 0) {
        printf("TEST_SIB_H15_S8B_1440 FAILED (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_SIB_H15_S8B_1440 OK\n");
    return 0;
}
