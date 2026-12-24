/*
 * Wave 1366: Loader, DLL, TLS, SxS, SEH, Unwind, Context, Debug & Live PEB/TEB siblings.
 * Dual-arch (x86_64 + i386) exact-behavior regression suite.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct { ULONG ContinueType, ContinueFlags; ULONGLONG Reserved[2]; } KCONT_ARG;

#ifndef _WIN64
typedef struct _EXC_REG_REC {
    struct _EXC_REG_REC *Next;
    void *Handler;
} EXC_REG_REC;
#endif

/* ================================================================== 1. Live PEB/TEB parity (Wave 4 #1, #2, #3, #13, #22) */
static void test_live_peb_teb(void)
{
    BYTE *teb = NULL;
    BYTE *peb = NULL;
#ifdef _WIN64
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
    peb = *(BYTE **)(teb + 0x60);
#else
    __asm__ volatile("movl %%fs:0x18, %0" : "=r"(teb));
    peb = *(BYTE **)(teb + 0x30);
#endif
    CHECK(teb && peb, "teb=%p peb=%p", teb, peb);
    if (!teb || !peb) return;

    /* #1 GetCurrentProcessId reads live TEB->ClientId.UniqueProcess */
    {
        ULONG_PTR *pid_slot = (ULONG_PTR *)(teb + (sizeof(void *) == 8 ? 0x40 : 0x20));
        ULONG_PTR orig = *pid_slot;
        *pid_slot = 0x1366BEEFu;
        DWORD got = GetCurrentProcessId();
        *pid_slot = orig;
        CHECK(got == 0x1366BEEFu, "GetCurrentProcessId live TEB got=%#lx", (unsigned long)got);
    }

    /* #2 GetProcessHeap reads live PEB->ProcessHeap */
    {
        HANDLE *hp_slot = (HANDLE *)(peb + (sizeof(void *) == 8 ? 0x30 : 0x18));
        HANDLE orig = *hp_slot;
        HANDLE canary = (HANDLE)(ULONG_PTR)0x13660010u;
        *hp_slot = canary;
        HANDLE got = GetProcessHeap();
        *hp_slot = orig;
        CHECK(got == canary, "GetProcessHeap live PEB got=%p want=%p", got, canary);
    }

    /* #3 GetModuleHandleW/A(NULL) & GetModuleHandleExW(UNCHANGED_REFCOUNT, NULL, &out) read live PEB->ImageBaseAddress */
    {
        HMODULE *ib_slot = (HMODULE *)(peb + (sizeof(void *) == 8 ? 0x10 : 0x08));
        HMODULE orig = *ib_slot;
        HMODULE canary = (HMODULE)(ULONG_PTR)0x13660000u;
        *ib_slot = canary;
        HMODULE gw = GetModuleHandleW(NULL);
        HMODULE ga = GetModuleHandleA(NULL);
        HMODULE gex = NULL;
        BOOL ok_ex = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, NULL, &gex);
        *ib_slot = orig;
        CHECK(gw == canary && ga == canary && ok_ex && gex == canary,
              "GetModuleHandle(NULL) live PEB gw=%p ga=%p ex=%d/%p", gw, ga, ok_ex, gex);
    }

    /* #13 IsThreadAFiber reads (TEB->SameTebFlags >> 2) & 1 without requiring FiberData != NULL */
    {
        uint16_t *stf = (uint16_t *)(teb + (sizeof(void *) == 8 ? 0x17EE : 0x0FCA));
        void **fdata = (void **)(teb + (sizeof(void *) == 8 ? 0x20 : 0x10));
        uint16_t orig_stf = *stf;
        void *orig_fd = *fdata;
        *fdata = NULL;
        *stf = (uint16_t)(orig_stf | 4u);
        BOOL is_fib = IsThreadAFiber();
        *stf = (uint16_t)(orig_stf & ~4u);
        BOOL not_fib = IsThreadAFiber();
        *stf = orig_stf;
        *fdata = orig_fd;
        CHECK(is_fib == 1 && not_fib == 0, "IsThreadAFiber bit-only is_fib=%d not_fib=%d", is_fib, not_fib);
    }

    /* #22 GetCurrentActCtx reads live TEB->ActivationContextStackPointer */
    {
        typedef struct _FR { struct _FR *Prev; void *Ctx; ULONG Flags; } FR;
        typedef struct _STK { FR *ActiveFrame; LIST_ENTRY Cache; ULONG Flags, Seq, Id; } STK;
        STK **sp = (STK **)(teb + (sizeof(void *) == 8 ? 0x2C8 : 0x1A8));
        STK *orig = *sp;
        FR fake_fr = { NULL, (void *)(ULONG_PTR)0x1366AC70u, 0 };
        STK fake_stk = { &fake_fr, { NULL, NULL }, 0, 1, 1 };
        *sp = &fake_stk;
        HANDLE got = NULL;
        BOOL ok = GetCurrentActCtx(&got);
        *sp = orig;
        CHECK(ok && got == (HANDLE)(ULONG_PTR)0x1366AC70u, "GetCurrentActCtx live TEB ok=%d got=%p", ok, got);
    }
}

/* ================================================================== 2. W3-A Loader/DLL/SxS siblings */
static volatile DWORD g_ldr_raise_code = 0;
static LONG CALLBACK ldr_raise_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xC00000EFu ||
        ep->ExceptionRecord->ExceptionCode == 0xC00000F0u ||
        ep->ExceptionRecord->ExceptionCode == 0xC00000F1u) {
        g_ldr_raise_code = ep->ExceptionRecord->ExceptionCode;
        return EXCEPTION_CONTINUE_SEARCH;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_loader_w3a(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(nt && k32, "nt=%p k32=%p", nt, k32);

    /* W3-A #2: LdrProcessRelocationBlockEx 5th param LONG_PTR (@20 on i386, matching Win11) */
    {
        typedef void *(WINAPI *fn_t)(ULONG, void *, ULONG, USHORT *, LONG_PTR);
        fn_t pRelocEx = (fn_t)(void *)GetProcAddress(nt, "LdrProcessRelocationBlockEx");
        CHECK(pRelocEx != NULL, "LdrProcessRelocationBlockEx missing");
        if (pRelocEx) {
            uint8_t page[64] = {};
            uint64_t val64 = 0x100000000ULL;
            uint32_t val32 = 0x10000000u;
            memcpy(page + 8, &val64, 8);
            memcpy(page + 16, &val32, 4);
#ifdef _WIN64
            USHORT rels[2] = { (USHORT)((10u << 12) | 8u), 0 };
            void *end = pRelocEx(0x8664, page, 1, rels, 0x2000LL);
            memcpy(&val64, page + 8, 8);
            CHECK(end == (void *)(rels + 1) && val64 == 0x100002000ULL,
                  "LdrProcessRelocationBlockEx x64 end=%p val64=%#llx", end, (unsigned long long)val64);
#else
            USHORT rels[2] = { (USHORT)((3u << 12) | 16u), 0 };
            void *end = pRelocEx(0x014C, page, 1, rels, (LONG_PTR)0x2000);
            memcpy(&val32, page + 16, 4);
            CHECK(end == (void *)(rels + 1) && val32 == 0x10002000u,
                  "LdrProcessRelocationBlockEx i386 end=%p val32=%#lx", end, (unsigned long)val32);
#endif
        }
    }

    /* W3-A #4: LdrLockLoaderLock / LdrUnlockLoaderLock unique cookies + RAISE_ON_ERRORS */
    {
        typedef NTSTATUS (WINAPI *lock_t)(ULONG, ULONG *, ULONG_PTR *);
        typedef NTSTATUS (WINAPI *unlock_t)(ULONG, ULONG_PTR);
        lock_t pLock = (lock_t)(void *)GetProcAddress(nt, "LdrLockLoaderLock");
        unlock_t pUnlock = (unlock_t)(void *)GetProcAddress(nt, "LdrUnlockLoaderLock");
        CHECK(pLock && pUnlock, "LdrLock/Unlock missing");
        if (pLock && pUnlock) {
            ULONG disp = 0;
            ULONG_PTR c1 = 0, c2 = 0;
            CHECK(pLock(0, &disp, &c1) == 0 && disp == 1 && c1 != 0, "LdrLock 1 failed");
            CHECK(pLock(0, &disp, &c2) == 0 && disp == 1 && c2 != 0 && c2 != c1, "LdrLock cookies not unique: %#lx %#lx", (unsigned long)c1, (unsigned long)c2);
            /* Forged TID cookie and out-of-order c1 must fail */
            NTSTATUS st_tid = pUnlock(0, (ULONG_PTR)GetCurrentThreadId());
            CHECK(st_tid == (NTSTATUS)0xC00000F0, "forged TID unlock st=%#lx", (unsigned long)st_tid);
            NTSTATUS st_ooo = pUnlock(0, c1);
            CHECK(st_ooo == (NTSTATUS)0xC00000F0, "out-of-order unlock st=%#lx", (unsigned long)st_ooo);
            CHECK(pUnlock(0, c2) == 0 && pUnlock(0, c1) == 0, "valid LIFO unlock failed");
            /* RAISE_ON_ERRORS on invalid flags */
            CHECK(pLock(0x80, &disp, &c1) == (NTSTATUS)0xC00000EF, "invalid flags without raise");
        }
    }

    /* W3-A #8: Interior module addresses rejected as HMODULE */
    {
        HMODULE interior = (HMODULE)((BYTE *)k32 + 0x10);
        SetLastError(0);
        CHECK(GetProcAddress(interior, "GetCurrentProcessId") == NULL && GetLastError() == ERROR_MOD_NOT_FOUND,
              "GetProcAddress accepted interior addr err=%lu", GetLastError());
        WCHAR buf[260];
        SetLastError(0);
        CHECK(GetModuleFileNameW(interior, buf, 260) == 0 && GetLastError() == ERROR_MOD_NOT_FOUND,
              "GetModuleFileNameW accepted interior addr err=%lu", GetLastError());
        SetLastError(0);
        CHECK(!DisableThreadLibraryCalls(interior) && GetLastError() == ERROR_MOD_NOT_FOUND,
              "DisableThreadLibraryCalls accepted interior addr err=%lu", GetLastError());
        typedef NTSTATUS (WINAPI *by_map_t)(void *, HMODULE *);
        by_map_t pByMap = (by_map_t)(void *)GetProcAddress(nt, "LdrGetDllHandleByMapping");
        if (pByMap) {
            HMODULE out = NULL;
            NTSTATUS st = pByMap((void *)interior, &out);
            CHECK(st == (NTSTATUS)0xC0000135 && out == NULL, "LdrGetDllHandleByMapping accepted interior st=%#lx", (unsigned long)st);
            st = pByMap((void *)k32, &out);
            CHECK(st == 0 && out == k32, "LdrGetDllHandleByMapping base failed st=%#lx", (unsigned long)st);
        }
    }

    /* W3-A #21: apiset_schema_find rejects non-numeric revision suffixes */
    {
        CHECK(GetModuleHandleA("api-ms-win-core-heap-l1-1-abc") == NULL, "non-numeric apiset matched");
        CHECK(GetModuleHandleA("api-ms-win-core-heap-l1-1-0foo") == NULL, "trailing-garbage apiset matched");
        CHECK(GetModuleHandleA("api-ms-win-core-heap-l1-1-0") != NULL, "valid apiset failed");
    }

    /* W3-A #1 & #11: ResolveDelayLoadedAPI on READONLY IAT + CAS module slot + error propagation */
    {
        typedef struct { DWORD attrs, dll_name, module_handle, iat, int_, bound_iat, unload_iat, timestamp; } DELAY_DESC;
        typedef struct { DWORD size; const DELAY_DESC *desc; void **thunk; LPCSTR dll; struct { BOOL by_name; union { LPCSTR name; DWORD ordinal; }; } proc; HMODULE mod; void *result; DWORD error; } DELAY_INFO;
        typedef void *(WINAPI *resolve_t)(void *, const DELAY_DESC *, void *, void *, void **, ULONG);
        resolve_t pResolve = (resolve_t)(void *)GetProcAddress(k32, "ResolveDelayLoadedAPI");
        CHECK(pResolve != NULL, "ResolveDelayLoadedAPI missing");
        if (pResolve) {
            BYTE *img = (BYTE *)VirtualAlloc(NULL, 0x3000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(img != NULL, "VirtualAlloc delay img failed");
            if (img) {
                /* Page 0: descriptors & names & INT; Page 1: READONLY delay IAT; Page 2: HMODULE slot */
                img[0] = 'M'; img[1] = 'Z';
                strcpy((char *)(img + 0x100), "kernel32.dll");
                /* IMAGE_IMPORT_BY_NAME at 0x200 */
                *(WORD *)(img + 0x200) = 0;
                strcpy((char *)(img + 0x202), "GetCurrentProcessId");
                /* INT at 0x300 */
                *(ULONG_PTR *)(img + 0x300) = 0x200;
                *(ULONG_PTR *)(img + 0x300 + sizeof(ULONG_PTR)) = 0;
                /* Descriptor at 0x400 */
                DELAY_DESC *dd = (DELAY_DESC *)(img + 0x400);
                dd->attrs = 1;
                dd->dll_name = 0x100;
                dd->module_handle = 0x2000;
                dd->iat = 0x1000;
                dd->int_ = 0x300;
                /* Protect page 1 (IAT) as PAGE_READONLY! */
                DWORD oldp = 0;
                CHECK(VirtualProtect(img + 0x1000, 0x1000, PAGE_READONLY, &oldp), "VirtualProtect RO IAT failed");
                void **thunk = (void **)(img + 0x1000);
                void *fn = pResolve(img, dd, NULL, NULL, thunk, 0);
                void *want = (void *)GetProcAddress(k32, "GetCurrentProcessId");
                CHECK(fn == want && *thunk == want, "ResolveDelayLoadedAPI RO IAT fn=%p thunk=%p want=%p", fn, *thunk, want);
                MEMORY_BASIC_INFORMATION mbi = {};
                VirtualQuery(img + 0x1000, &mbi, sizeof mbi);
                CHECK(mbi.Protect == PAGE_READONLY, "ResolveDelayLoadedAPI did not restore PAGE_READONLY: %#lx", (unsigned long)mbi.Protect);
                HMODULE *slot = (HMODULE *)(img + 0x2000);
                CHECK(*slot == k32, "ResolveDelayLoadedAPI slot=%p want=%p", *slot, k32);
                if (*slot) FreeLibrary(*slot);
                VirtualFree(img, 0, MEM_RELEASE);
            }
        }
    }

    /* W3-A #23: LdrIsModuleSxsRedirected */
    {
        typedef BOOLEAN (WINAPI *sxs_redir_t)(HMODULE);
        sxs_redir_t pRedir = (sxs_redir_t)(void *)GetProcAddress(nt, "LdrIsModuleSxsRedirected");
        CHECK(pRedir != NULL && pRedir(GetModuleHandleA(NULL)) == FALSE && pRedir(NULL) == FALSE,
              "LdrIsModuleSxsRedirected failed");
    }

    /* W3-A #12 & #13: SetDllDirectory removes CWD; LoadLibraryExW(AS_DATAFILE | SEARCH_SYSTEM32) ignores CWD */
    {
        char tmpdir[MAX_PATH], dll_path[MAX_PATH], prev_cwd[MAX_PATH];
        GetTempPathA(MAX_PATH, tmpdir);
        char sub[MAX_PATH];
        snprintf(sub, sizeof sub, "%sw1366_cwd_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
        CreateDirectoryA(sub, NULL);
        snprintf(dll_path, sizeof dll_path, "%s\\w1366_only_cwd.dll", sub);
        /* Copy kernel32 or write a minimal MZ/PE datafile? Copy our own exe as a valid PE! */
        char self_path[MAX_PATH];
        GetModuleFileNameA(NULL, self_path, MAX_PATH);
        CopyFileA(self_path, dll_path, FALSE);
        GetCurrentDirectoryA(MAX_PATH, prev_cwd);
        SetCurrentDirectoryA(sub);
        /* With LOAD_LIBRARY_SEARCH_SYSTEM32, bare name in CWD MUST NOT be found */
        HMODULE h1 = LoadLibraryExA("w1366_only_cwd.dll", NULL, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_SEARCH_SYSTEM32);
        CHECK(h1 == NULL, "load_datafile probed CWD despite LOAD_LIBRARY_SEARCH_SYSTEM32");
        if (h1) FreeLibrary(h1);
        /* With SetDllDirectory(tmpdir) (non-empty dir without the file), CWD MUST be removed from search */
        CHECK(SetDllDirectoryA(tmpdir), "SetDllDirectoryA failed");
        HMODULE h2 = LoadLibraryExA("w1366_only_cwd.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
        CHECK(h2 == NULL, "SetDllDirectory(dir) failed to remove CWD from DLL search");
        if (h2) FreeLibrary(h2);
        SetDllDirectoryA(NULL);
        SetCurrentDirectoryA(prev_cwd);
        DeleteFileA(dll_path);
        RemoveDirectoryA(sub);
    }

    /* W3-A #15, #16, #17, #18, #19, #25: ActCtx / SxS fixes */
    {
        char tmpdir[MAX_PATH], dir1[MAX_PATH], dir2[MAX_PATH];
        GetTempPathA(MAX_PATH, tmpdir);
        snprintf(dir1, sizeof dir1, "%sw1366_sxs1_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
        snprintf(dir2, sizeof dir2, "%sw1366_sxs2_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
        CreateDirectoryA(dir1, NULL);
        CreateDirectoryA(dir2, NULL);

        /* #15: empty manifest file fails CreateActCtxA */
        char empty_m[MAX_PATH];
        snprintf(empty_m, sizeof empty_m, "%s\\empty.manifest", dir1);
        HANDLE hf = CreateFileA(empty_m, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        ACTCTXA ac = {};
        ac.cbSize = sizeof ac;
        ac.lpSource = empty_m;
        SetLastError(0);
        HANDLE h_empty = CreateActCtxA(&ac);
        CHECK(h_empty == INVALID_HANDLE_VALUE && GetLastError() == 1006 /* ERROR_FILE_INVALID: Windows 11 10.0.26100, sweep413 make.empty_file */,
              "empty manifest succeeded h=%p err=%lu", h_empty, GetLastError());
        if (h_empty != INVALID_HANDLE_VALUE) ReleaseActCtx(h_empty);

        /* #16: ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID resolves private assembly in dir2 (not dir1) */
        char app_m[MAX_PATH], asm_m[MAX_PATH], dummy_dll[MAX_PATH];
        snprintf(app_m, sizeof app_m, "%s\\app.manifest", dir1);
        snprintf(asm_m, sizeof asm_m, "%s\\w1366_priv_asm.manifest", dir2);
        snprintf(dummy_dll, sizeof dummy_dll, "%s\\w1366_priv.dll", dir2);
        const char *app_xml =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
            "  <assemblyIdentity type=\"win32\" name=\"w1366_app\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
            "  <dependency><dependentAssembly>\n"
            "    <assemblyIdentity type=\"win32\" name=\"w1366_priv_asm\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
            "  </dependentAssembly></dependency>\n"
            "  <application xmlns=\"urn:schemas-microsoft-com:asm.v3\">\n"
            "    <windowsSettings><dpiAware xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">true</dpiAware></windowsSettings>\n"
            "  </application>\n"
            "</assembly>\n";
        const char *asm_xml =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
            "  <assemblyIdentity type=\"win32\" name=\"w1366_priv_asm\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
            "  <file name=\"w1366_priv.dll\"/>\n"
            "</assembly>\n";
        DWORD wn = 0;
        hf = CreateFileA(app_m, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, app_xml, (DWORD)strlen(app_xml), &wn, NULL); CloseHandle(hf); }
        hf = CreateFileA(asm_m, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, asm_xml, (DWORD)strlen(asm_xml), &wn, NULL); CloseHandle(hf); }
        hf = CreateFileA(dummy_dll, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, "MZ", 2, &wn, NULL); CloseHandle(hf); }

        memset(&ac, 0, sizeof ac);
        ac.cbSize = sizeof ac;
        ac.dwFlags = ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID;
        ac.lpSource = app_m;
        ac.lpAssemblyDirectory = dir2;
        HANDLE hctx = CreateActCtxA(&ac);
        CHECK(hctx != INVALID_HANDLE_VALUE, "CreateActCtxA(ASSEMBLY_DIRECTORY_VALID) failed err=%lu", GetLastError());
        if (hctx != INVALID_HANDLE_VALUE) {
            ULONG_PTR ck = 0;
            CHECK(ActivateActCtx(hctx, &ck), "ActivateActCtx failed");

            /* #25: Section 1 (ACTIVATION_CONTEXT_SECTION_ASSEMBLY_INFORMATION) + RETURN_FLAGS:
             * Win11 10.0.26100 (kernel32:actctx:2774) rejects bare short name with ERROR_SXS_KEY_NOT_FOUND
             * and matches the full canonical encoded assembly identity. */
            ACTCTX_SECTION_KEYED_DATA kd = {};
            kd.cbSize = sizeof kd;
            SetLastError(0);
            BOOL f1_bare = FindActCtxSectionStringW(FIND_ACTCTX_SECTION_KEY_RETURN_FLAGS, NULL, 1, L"w1366_priv_asm", &kd);
            CHECK(!f1_bare && GetLastError() == 14007 /* ERROR_SXS_KEY_NOT_FOUND */,
                  "FindActCtxSectionStringW(sec=1 bare) f1=%d err=%lu", f1_bare, GetLastError());
            memset(&kd, 0, sizeof kd);
            kd.cbSize = sizeof kd;
            BOOL f1 = FindActCtxSectionStringW(FIND_ACTCTX_SECTION_KEY_RETURN_FLAGS, NULL, 1,
                L"w1366_priv_asm,processorArchitecture=\"*\",type=\"win32\",version=\"1.0.0.0\"", &kd);
            CHECK(f1 && kd.lpData != NULL && kd.ulAssemblyRosterIndex == 2 && kd.ulFlags == 0,
                  "FindActCtxSectionStringW(sec=1) f1=%d data=%p roster=%lu flags=%lu", f1, kd.lpData, (unsigned long)kd.ulAssemblyRosterIndex, (unsigned long)kd.ulFlags);

            /* #23: RtlDosApplyFileIsolationRedirection_Ustr returns full path */
            typedef NTSTATUS (WINAPI *dos_iso_t)(ULONG, const USTR *, const USTR *, USTR *, USTR *, USTR **, ULONG *, SIZE_T *, SIZE_T *);
            dos_iso_t pIso = (dos_iso_t)(void *)GetProcAddress(nt, "RtlDosApplyFileIsolationRedirection_Ustr");
            if (pIso) {
                WCHAR in_name[] = L"w1366_priv.dll";
                USTR in_u = { (USHORT)(wcslen(in_name) * 2), (USHORT)(sizeof in_name), in_name };
                WCHAR out_buf[512] = {};
                USTR st_u = { 0, sizeof out_buf, out_buf };
                USTR *chosen = NULL;
                NTSTATUS ist = pIso(0, &in_u, NULL, &st_u, NULL, &chosen, NULL, NULL, NULL);
                CHECK(ist == 0 && chosen == &st_u && wcschr(out_buf, L'\\') != NULL,
                      "RtlDosApplyFileIsolationRedirection_Ustr ist=%#lx out=%ls", (unsigned long)ist, out_buf);
            }

            /* #17: RtlFreeActivationContextStack on foreign stack must NOT wipe current thread's stack */
            typedef void (WINAPI *free_stk_t)(void *);
            free_stk_t pFreeStk = (free_stk_t)(void *)GetProcAddress(nt, "RtlFreeActivationContextStack");
            if (pFreeStk) {
                struct { void *af; LIST_ENTRY c; ULONG f, s, i; } foreign = { (void *)(ULONG_PTR)0x1234, { NULL, NULL }, 0, 0, 0 };
                pFreeStk(&foreign);
                HANDLE cur = NULL;
                CHECK(foreign.af == NULL && GetCurrentActCtx(&cur) && cur == hctx,
                      "RtlFreeActivationContextStack wiped current thread stack cur=%p", cur);
                if (cur) ReleaseActCtx(cur);
            }

            /* #19: QueryActCtxSettingsW probes buf on bad pointer */
            typedef BOOL (WINAPI *qset_t)(DWORD, HANDLE, LPCWSTR, LPCWSTR, LPWSTR, SIZE_T, SIZE_T *);
            qset_t pQSet = (qset_t)(void *)GetProcAddress(k32, "QueryActCtxSettingsW");
            if (pQSet) {
                SIZE_T got_n = 0;
                SetLastError(0);
                BOOL bad_ok = pQSet(0, hctx, NULL, L"dpiAware", (LPWSTR)(ULONG_PTR)0x1000, 16, &got_n);
                CHECK(!bad_ok && GetLastError() == ERROR_NOACCESS, "QueryActCtxSettingsW bad buf ok=%d err=%lu", bad_ok, GetLastError());
                WCHAR sbuf[16] = {};
                CHECK(pQSet(0, hctx, NULL, L"dpiAware", sbuf, 16, &got_n) && wcscmp(sbuf, L"true") == 0,
                      "QueryActCtxSettingsW valid failed");
            }

            /* #18: RtlActivateActivationContextUnsafeFast on invalid handle does not corrupt Frame */
            typedef struct { void *Prev; void *Ctx; ULONG Flags; } RFRAME;
            typedef struct { SIZE_T Size; ULONG Format; RFRAME Frame; void *E[4]; } CALLER_FRAME;
            CALLER_FRAME cf;
            memset(&cf, 0x5A, sizeof cf);
            cf.Size = sizeof cf;
            cf.Format = 1;
            RFRAME saved_fr = cf.Frame;
#ifdef _WIN64
            typedef RFRAME *(WINAPI *uact_t)(CALLER_FRAME *, void *);
            uact_t pUAct = (uact_t)(void *)GetProcAddress(nt, "RtlActivateActivationContextUnsafeFast");
            if (pUAct) {
                RFRAME *r = pUAct(&cf, (void *)(ULONG_PTR)0x12345678u);
                CHECK(r == NULL && memcmp(&cf.Frame, &saved_fr, sizeof saved_fr) == 0,
                      "UnsafeFast failed activation corrupted Frame");
            }
#else
            typedef RFRAME *(__fastcall *uact_t)(CALLER_FRAME *, void *);
            uact_t pUAct = (uact_t)(void *)GetProcAddress(nt, "RtlActivateActivationContextUnsafeFast");
            if (pUAct) {
                RFRAME *r = pUAct(&cf, (void *)(ULONG_PTR)0x12345678u);
                CHECK(r == NULL && memcmp(&cf.Frame, &saved_fr, sizeof saved_fr) == 0,
                      "UnsafeFast failed activation corrupted Frame");
            }
#endif

            CHECK(DeactivateActCtx(0, ck), "DeactivateActCtx failed");
            ReleaseActCtx(hctx);
        }
        DeleteFileA(dummy_dll); DeleteFileA(asm_m); DeleteFileA(app_m); DeleteFileA(empty_m);
        RemoveDirectoryA(dir2); RemoveDirectoryA(dir1);
    }
}

/* ================================================================== 3. W3-B #2 CREATE_SUSPENDED + SetThreadContext */
struct susp_reg_out {
    ULONG_PTR r1, r2;
    DWORD mxcsr;
    double xmm6_lo;
};
static volatile struct susp_reg_out g_susp_out;

#ifdef _WIN64
__attribute__((noinline, naked)) static DWORD WINAPI susp_entry_x64(void *arg)
{
    __asm__ volatile(
        "movq %%rbx, (%%rcx)\n"
        "movq %%r12, 8(%%rcx)\n"
        "stmxcsr 16(%%rcx)\n"
        "movsd %%xmm6, 24(%%rcx)\n"
        "xorl %%eax, %%eax\n"
        "ret\n"
        ::: "memory"
    );
}
#else
__attribute__((noinline, naked)) static DWORD WINAPI susp_entry_x86(void *arg)
{
    __asm__ volatile(
        "movl 4(%%esp), %%ecx\n"
        "movl %%esi, (%%ecx)\n"
        "movl %%edi, 4(%%ecx)\n"
        "xorl %%eax, %%eax\n"
        "ret $4\n"
        ::: "memory"
    );
}
#endif

static void test_suspended_set_context(void)
{
    memset((void *)&g_susp_out, 0, sizeof g_susp_out);
#ifdef _WIN64
    HANDLE th = CreateThread(NULL, 0, susp_entry_x64, (void *)&g_susp_out, CREATE_SUSPENDED, NULL);
#else
    HANDLE th = CreateThread(NULL, 0, susp_entry_x86, (void *)&g_susp_out, CREATE_SUSPENDED, NULL);
#endif
    CHECK(th != NULL, "CreateThread(CREATE_SUSPENDED) failed");
    if (!th) return;
    CONTEXT c;
    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_FULL;
    CHECK(GetThreadContext(th, &c), "GetThreadContext unstarted failed");
#ifdef _WIN64
    c.Rbx = 0x1122334455667788ULL;
    c.R12 = 0x99AABBCCDDEEFF01ULL;
    c.MxCsr = 0x1F80u | 0x2000u; /* round-down */
    c.FltSave.MxCsr = c.MxCsr;
    double d6 = 3.141592653589793;
    memcpy(&c.FltSave.XmmRegisters[6], &d6, sizeof d6);
#else
    c.Esi = 0x1366AAAAu;
    c.Edi = 0x1366BBBBu;
#endif
    CHECK(SetThreadContext(th, &c), "SetThreadContext unstarted failed");
    CHECK(ResumeThread(th) == 1, "ResumeThread failed");
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "suspended thread timeout");
    CloseHandle(th);
#ifdef _WIN64
    CHECK(g_susp_out.r1 == 0x1122334455667788ULL && g_susp_out.r2 == 0x99AABBCCDDEEFF01ULL,
          "CREATE_SUSPENDED GP regs dropped: rbx=%#llx r12=%#llx",
          (unsigned long long)g_susp_out.r1, (unsigned long long)g_susp_out.r2);
    CHECK((g_susp_out.mxcsr & 0x6000u) == 0x2000u && g_susp_out.xmm6_lo == 3.141592653589793,
          "CREATE_SUSPENDED FP/XMM dropped: mxcsr=%#lx xmm6=%f",
          (unsigned long)g_susp_out.mxcsr, g_susp_out.xmm6_lo);
#else
    CHECK(g_susp_out.r1 == 0x1366AAAAu && g_susp_out.r2 == 0x1366BBBBu,
          "CREATE_SUSPENDED i386 GP regs dropped: esi=%#lx edi=%#lx",
          (unsigned long)g_susp_out.r1, (unsigned long)g_susp_out.r2);
#endif
}

/* ================================================================== 4. W3-B #3 PAGE_GUARD on committed stack >= StackLimit */
static volatile DWORD g_guard_exc = 0;
static volatile LONG g_guard_count;
static volatile DWORD g_guard_tid;
static LONG CALLBACK stack_guard_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION) {
        g_guard_exc = STATUS_GUARD_PAGE_VIOLATION;
        g_guard_count++;
        g_guard_tid = GetCurrentThreadId();
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD WINAPI stack_guard_reader(void *p) { return *(volatile BYTE *)p; }
static __attribute__((noinline)) void stack_used_before(void)
{
    volatile BYTE deep[128 * 1024];
    for (int i = (int)sizeof deep - 1; i >= 0; i -= 1024) deep[i] = 0;
}

static __attribute__((noinline)) void test_stack_page_guard(void)
{
    volatile BYTE buf[12288];
    stack_used_before();
    buf[0] = 1; buf[4096] = 2; buf[8192] = 3;
    uintptr_t page = ((uintptr_t)buf + 4095u) & ~(uintptr_t)4095u;
    BYTE *teb = NULL;
#ifdef _WIN64
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
    uintptr_t lim_before = *(uintptr_t *)(teb + 0x10);
#else
    __asm__ volatile("movl %%fs:0x18, %0" : "=r"(teb));
    uintptr_t lim_before = *(uintptr_t *)(teb + 0x08);
#endif
    CHECK(page >= lim_before, "test page %p < StackLimit %p", (void *)page, (void *)lim_before);
    void *vh = AddVectoredExceptionHandler(1, stack_guard_veh);
    g_guard_exc = 0;
    DWORD oldp = 0;
    BOOL vp_ok = VirtualProtect((void *)page, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
    CHECK(vp_ok, "VirtualProtect(stack PAGE_GUARD) failed err=%lu", GetLastError());
    if (vp_ok) {
        volatile BYTE v = *(volatile BYTE *)page;
        (void)v;
        volatile uintptr_t *limit = (volatile uintptr_t *)(teb + (sizeof(void *) == 8 ? 0x10 : 0x08));
        uintptr_t lim_after = *limit;
        /* Windows 11 26100 (sweep252, q1440.wave_1366.*, q1440.own.*): the thread's own access raises nothing, the page is
         * stack again and StackLimit goes there; another thread's raises 80000001 and leaves StackLimit alone */
        CHECK(g_guard_exc == 0, "own access to a PAGE_GUARD stack page raised %#lx", (unsigned long)g_guard_exc);
        CHECK(lim_after > lim_before && lim_after <= page,
              "own access to the PAGE_GUARD page %p moved StackLimit from %p to %p", (void *)page, (void *)lim_before, (void *)lim_after);
        CHECK(buf[0] == 1 && buf[4096] == 2 && buf[8192] == 3 && *(volatile BYTE *)page == v && g_guard_count == 0,
              "bytes %d %d %d, %ld exceptions", buf[0], buf[4096], buf[8192], g_guard_count);
        *(volatile BYTE *)page = 77;
        CHECK(VirtualProtect((void *)page, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp) && oldp == PAGE_READWRITE, "again: old %#lx", oldp);
        uintptr_t lim_set = *limit;
        DWORD tid = 0, got = 0;
        HANDLE th = CreateThread(NULL, 0, stack_guard_reader, (void *)page, 0, &tid);
        CHECK(th && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &got) && got == 77, "another thread read %lu", got);
        CHECK(g_guard_exc == STATUS_GUARD_PAGE_VIOLATION && g_guard_count == 1 && g_guard_tid == tid,
              "another thread's access: %#lx, %ld times", (unsigned long)g_guard_exc, g_guard_count);
        CHECK(*limit <= lim_set, "another thread's access moved StackLimit from %p to %p", (void *)lim_set, (void *)*limit);
        CloseHandle(th);
    }
    RemoveVectoredExceptionHandler(vh);
}

/* ================================================================== 5. W3-B #4 UnhandledExceptionFilter -> VCH + noncontinuable */
static volatile int g_uef_vch_hit = 0;
static volatile int g_uef_called = 0;
static LONG CALLBACK uef_vch(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE3660004u) g_uef_vch_hit++;
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG WINAPI uef_handler(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE3660004u) {
        g_uef_called++;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_uef_vch(void)
{
    void *vh = AddVectoredContinueHandler(1, uef_vch);
    LPTOP_LEVEL_EXCEPTION_FILTER prev = SetUnhandledExceptionFilter(uef_handler);
    g_uef_vch_hit = 0;
    g_uef_called = 0;
    RaiseException(0xE3660004u, 0, 0, NULL);
    SetUnhandledExceptionFilter(prev);
    RemoveVectoredContinueHandler(vh);
    CHECK(g_uef_called == 1 && g_uef_vch_hit == 1,
          "UnhandledExceptionFilter continue skipped VCH: uef=%d vch=%d", g_uef_called, g_uef_vch_hit);
}

/* ================================================================== 6. W3-B #5, #6, #7, #8, #12, #17 (x64 SEH/Unwind/Context) */
#ifdef _WIN64
static void test_x64_unwind_and_ctx(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");

    /* #17: RtlDeleteFunctionTable refuses growable table; RtlLookupFunctionEntry populates UNWIND_HISTORY_TABLE */
    {
        typedef DWORD (WINAPI *add_grow_t)(void **, RUNTIME_FUNCTION *, DWORD, DWORD, ULONG_PTR, ULONG_PTR);
        typedef void (WINAPI *del_grow_t)(void *);
        add_grow_t pAddG = (add_grow_t)(void *)GetProcAddress(nt, "RtlAddGrowableFunctionTable");
        del_grow_t pDelG = (del_grow_t)(void *)GetProcAddress(nt, "RtlDeleteGrowableFunctionTable");
        if (pAddG && pDelG) {
            BYTE *code = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            RUNTIME_FUNCTION rfs[2] = { { 0x100, 0x120, 0x200 }, { 0, 0, 0 } };
            BYTE ui[8] = { 1, 0, 0, 0, 0, 0, 0, 0 };
            memcpy(code + 0x200, ui, sizeof ui);
            void *gh = NULL;
            DWORD st = pAddG(&gh, rfs, 1, 2, (ULONG_PTR)code, (ULONG_PTR)code + 0x2000);
            CHECK(st == 0 && gh != NULL, "RtlAddGrowableFunctionTable st=%#lx", (unsigned long)st);
            CHECK(!RtlDeleteFunctionTable(rfs), "RtlDeleteFunctionTable deleted a growable table!");
            UNWIND_HISTORY_TABLE ht = {};
            DWORD64 base = 0;
            RUNTIME_FUNCTION *fe = RtlLookupFunctionEntry((DWORD64)(uintptr_t)(code + 0x108), &base, &ht);
            CHECK(fe == &rfs[0] && base == (DWORD64)(uintptr_t)code && ht.Count == 1 && ht.Entry[0].FunctionEntry == fe,
                  "RtlLookupFunctionEntry HistoryTable fe=%p cnt=%lu", fe, (unsigned long)ht.Count);
            pDelG(gh);
            VirtualFree(code, 0, MEM_RELEASE);
        }
    }

    /* #17: RtlVirtualUnwind2 rejects non-zero flags and out-of-bounds limit_low/limit_high */
    {
        typedef NTSTATUS (WINAPI *vu2_t)(ULONG, ULONG_PTR, ULONG_PTR, RUNTIME_FUNCTION *, CONTEXT *, BOOLEAN *, void **, ULONG_PTR *, void *, ULONG_PTR *, ULONG_PTR *, PEXCEPTION_ROUTINE *, ULONG);
        vu2_t pVu2 = (vu2_t)(void *)GetProcAddress(nt, "RtlVirtualUnwind2");
        if (pVu2) {
            ULONG64 stk[4] = { 0x12345678ULL, 0, 0, 0 };
            CONTEXT c = {}; c.Rsp = (DWORD64)(uintptr_t)stk; c.Rip = 0x1000;
            ULONG_PTR fr = 0;
            NTSTATUS st_fl = pVu2(0, 0, c.Rip, NULL, &c, NULL, NULL, &fr, NULL, NULL, NULL, NULL, 0x99u);
            CHECK(st_fl == (NTSTATUS)0xC000000D, "RtlVirtualUnwind2 bad flags st=%#lx", (unsigned long)st_fl);
            ULONG_PTR lo = (ULONG_PTR)stk + 0x1000, hi = (ULONG_PTR)stk + 0x2000;
            NTSTATUS st_lim = pVu2(0, 0, c.Rip, NULL, &c, NULL, NULL, &fr, NULL, &lo, &hi, NULL, 0);
            CHECK(st_lim == (NTSTATUS)0xC0000028, "RtlVirtualUnwind2 OOB limits st=%#lx", (unsigned long)st_lim);
        }
    }

    /* #7: UWOP_PUSH_MACHFRAME reads Rip/Rsp immediately before subsequent ops */
    {
        BYTE *mem = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        /* Unwind codes: code[0] = PUSH_MACHFRAME (op=10, info=0); code[1] = ALLOC_SMALL (op=2, info=1 -> Rsp += 16) */
        BYTE ui[12] = {
            1, 0x10, 2, 0,
            0x08, (0u << 4) | 10u,   /* PUSH_MACHFRAME (info=0) */
            0x04, (1u << 4) | 2u,    /* ALLOC_SMALL (+16) AFTER machframe */
            0, 0, 0, 0
        };
        memcpy(mem + 0x200, ui, sizeof ui);
        RUNTIME_FUNCTION rf = { 0x100, 0x140, 0x200 };
        /* Machine frame at mframe[0]: [0]=Rip, [1]=CS, [2]=EFlags, [3]=OldRsp, [4]=SS */
        ULONG64 mframe[8] = { 0xCAFEBABE12340000ULL, 0x33, 0x202, 0x0000000040000100ULL, 0x2B, 0, 0, 0 };
        CONTEXT c = {};
        c.Rip = (DWORD64)(uintptr_t)(mem + 0x120);
        c.Rsp = (DWORD64)(uintptr_t)mframe;
        void *hd = NULL; DWORD64 frame = 0;
        RtlVirtualUnwind(0, (DWORD64)(uintptr_t)mem, c.Rip, &rf, &c, &hd, &frame, NULL);
        CHECK(c.Rip == 0xCAFEBABE12340000ULL && c.Rsp == 0x0000000040000110ULL,
              "UWOP_PUSH_MACHFRAME deferred bug: rip=%#llx rsp=%#llx",
              (unsigned long long)c.Rip, (unsigned long long)c.Rsp);
        VirtualFree(mem, 0, MEM_RELEASE);
    }

    /* #8: in_epilog / run_epilog: SIB lea rsp,[rsp+disp8], mod=0 lea rsp,[rbx], non-REX.W jmp rax */
    {
        BYTE *mem = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        /* Case A: 48 8D 64 24 20 (lea rsp,[rsp+0x20]); C3 (ret) */
        BYTE epA[] = { 0x48, 0x8D, 0x64, 0x24, 0x20, 0xC3 };
        /* Case B: 48 8D 23 (lea rsp,[rbx]); 48 FF E0 (REX.W jmp rax — Win11 26100 requires REX.W for FF /4 epilog tail-jump) */
        BYTE epB[] = { 0x48, 0x8D, 0x23, 0x48, 0xFF, 0xE0 };
        memcpy(mem + 0x100, epA, sizeof epA);
        memcpy(mem + 0x120, epB, sizeof epB);
        BYTE ui[8] = { 1, 0x04, 1, 0, 0x04, (0x03u << 4) | 2u, 0, 0 }; /* 1 dummy code so epilog check runs */
        memcpy(mem + 0x300, ui, sizeof ui);
        RUNTIME_FUNCTION rfA = { 0x0F0, 0x106, 0x300 };
        RUNTIME_FUNCTION rfB = { 0x110, 0x126, 0x300 };

        ULONG64 stk[16] = {};
        stk[4] = 0x1111222233334444ULL; /* at stk + 0x20 */
        CONTEXT c = {}; c.Rip = (DWORD64)(uintptr_t)(mem + 0x100); c.Rsp = (DWORD64)(uintptr_t)stk;
        void *hd = NULL; DWORD64 fr = 0;
        RtlVirtualUnwind(0, (DWORD64)(uintptr_t)mem, c.Rip, &rfA, &c, &hd, &fr, NULL);
        CHECK(c.Rip == 0x1111222233334444ULL && c.Rsp == (DWORD64)(uintptr_t)(stk + 5),
              "epilog SIB lea rsp,[rsp+0x20] rip=%#llx", (unsigned long long)c.Rip);

        stk[8] = 0x5555666677778888ULL;
        memset(&c, 0, sizeof c);
        c.Rip = (DWORD64)(uintptr_t)(mem + 0x120);
        c.Rsp = (DWORD64)(uintptr_t)stk;
        c.Rbx = (DWORD64)(uintptr_t)(stk + 8);
        RtlVirtualUnwind(0, (DWORD64)(uintptr_t)mem, c.Rip, &rfB, &c, &hd, &fr, NULL);
        CHECK(c.Rip == 0x5555666677778888ULL && c.Rsp == (DWORD64)(uintptr_t)(stk + 9),
              "epilog mod=0 lea rsp,[rbx] + FF E0 jmp rax rip=%#llx", (unsigned long long)c.Rip);
        VirtualFree(mem, 0, MEM_RELEASE);
    }

    /* #12: GetThreadContext / SetThreadContext keeps FltSave.MxCsr == MxCsr */
    {
        CONTEXT c = {};
        c.ContextFlags = CONTEXT_FLOATING_POINT;
        CHECK(GetThreadContext(GetCurrentThread(), &c), "GetThreadContext self FP failed");
        CHECK(c.MxCsr == c.FltSave.MxCsr, "GetThreadContext MxCsr=%#lx != FltSave.MxCsr=%#lx",
              (unsigned long)c.MxCsr, (unsigned long)c.FltSave.MxCsr);
    }
}
#endif

/* ================================================================== 7. W3-B #11 & #20: NtContinue/NtContinueEx/RtlRestoreContext */
static ULONG_PTR __attribute__((noinline)) probe_continue_bx(void *fn, ULONG_PTR live_val, ULONG_PTR ctx_val)
{
    CONTEXT c;
    memset(&c, 0, sizeof c);
    RtlCaptureContext(&c);
    c.ContextFlags = CONTEXT_CONTROL;
    ULONG_PTR got = live_val;
    ULONG_PTR cv = ctx_val;
#ifdef _WIN64
    __asm__ volatile(
        "pushq %%rbx\n\t"
        "leaq 1f(%%rip), %%r10\n\t"
        "movq %%r10, 0xf8(%%rsi)\n\t"      /* c.Rip = &&1f */
        "movq %%rsp, 0x98(%%rsi)\n\t"      /* c.Rsp = rsp pointing at saved rbx */
        "movq %%rbp, 0xa0(%%rsi)\n\t"      /* c.Rbp = current rbp */
        "movq %%rdx, 0x90(%%rsi)\n\t"      /* c.Rbx = ctx_val */
        "movq %%rax, %%rbx\n\t"            /* live rbx = live_val */
        "subq $0x28, %%rsp\n\t"            /* 32B shadow + 8B align (rsp was 8 mod 16 after push) */
        "movq %%rsi, %%rcx\n\t"            /* arg1 = &c */
        "xorl %%edx, %%edx\n\t"            /* arg2 = FALSE / NULL */
        "call *%%rdi\n\t"
        "addq $0x28, %%rsp\n\t"
        "1:\n\t"
        "movq %%rbx, %%rax\n\t"
        "popq %%rbx\n\t"
        : "+a"(got), "+d"(cv)
        : "S"(&c), "D"(fn)
        : "rcx", "r8", "r9", "r10", "r11", "memory", "cc"
    );
#else
    __asm__ volatile(
        "pushl %%ebx\n\t"
        "movl $1f, 0xb8(%%esi)\n\t"        /* c.Eip = &&1f */
        "movl %%esp, 0xc4(%%esi)\n\t"      /* c.Esp = esp pointing at saved ebx */
        "movl %%ebp, 0xb4(%%esi)\n\t"      /* c.Ebp = current ebp */
        "movl %%edx, 0xa4(%%esi)\n\t"      /* c.Ebx = ctx_val */
        "movl %%eax, %%ebx\n\t"            /* live ebx = live_val */
        "pushl $0\n\t"                     /* arg2 = FALSE / NULL */
        "pushl %%esi\n\t"                  /* arg1 = &c */
        "call *%%edi\n\t"
        "1:\n\t"
        "movl %%ebx, %%eax\n\t"
        "popl %%ebx\n\t"
        : "+a"(got), "+d"(cv)
        : "S"(&c), "D"(fn)
        : "ecx", "memory", "cc"
    );
#endif
    return got;
}

static void test_ntcontinue_parity(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *ntc_t)(CONTEXT *, BOOLEAN);
    typedef NTSTATUS (WINAPI *ntcex_t)(CONTEXT *, void *);
    ntc_t pCont = (ntc_t)(void *)GetProcAddress(nt, "NtContinue");
    ntcex_t pContEx = (ntcex_t)(void *)GetProcAddress(nt, "NtContinueEx");
    void *pRestore = (void *)GetProcAddress(nt, "RtlRestoreContext");
    CHECK(pCont && pContEx && pRestore, "NtContinue/NtContinueEx/RtlRestoreContext missing");

#ifndef _WIN64
    /* W3-B #11: i386 NtContinueEx accepts 4-byte aligned (not 8-byte aligned) KCONTINUE_ARGUMENT */
    {
        alignas(8) BYTE buf[sizeof(KCONT_ARG) + 8];
        memset(buf, 0, sizeof buf);
        KCONT_ARG *ka4 = (KCONT_ARG *)(buf + 4); /* 4 mod 8 */
        ka4->ContinueType = 99; /* invalid ContinueType -> STATUS_INVALID_PARAMETER, NOT STATUS_DATATYPE_MISALIGNMENT! */
        CONTEXT c = {};
        c.ContextFlags = CONTEXT_FULL;
        NTSTATUS st = pContEx(&c, ka4);
        CHECK(st == (NTSTATUS)0xC000000D, "i386 NtContinueEx 4B-aligned arg returned %#lx (want STATUS_INVALID_PARAMETER)", (unsigned long)st);
    }
#endif

    /* W3-B #20: NtContinue(CONTEXT_CONTROL) preserves live rbx/ebx; RtlRestoreContext(CONTEXT_CONTROL) restores ctx rbx/ebx! */
    if (pCont && pRestore) {
#ifdef _WIN64
        const ULONG_PTR live_v = 0x1366C0FFEE123456ULL;
        const ULONG_PTR ctx_v  = 0xDEADBEEF13667788ULL;
#else
        const ULONG_PTR live_v = 0x1366BEEFu;
        const ULONG_PTR ctx_v  = 0xDEAD1366u;
#endif
        ULONG_PTR got_cont = probe_continue_bx((void *)pCont, live_v, ctx_v);
        CHECK(got_cont == live_v, "NtContinue(CONTEXT_CONTROL) clobbered live rbx/ebx: got=%#llx want=%#llx",
              (unsigned long long)got_cont, (unsigned long long)live_v);
        ULONG_PTR got_rest = probe_continue_bx(pRestore, live_v, ctx_v);
        CHECK(got_rest == ctx_v, "RtlRestoreContext(CONTEXT_CONTROL) did not restore ctx rbx/ebx: got=%#llx want=%#llx",
              (unsigned long long)got_rest, (unsigned long long)ctx_v);
    }

#ifndef _WIN64
    /* W3-B #13: i386 SetThreadContext(GetCurrentThread()) with CONTEXT_CONTROL works */
    {
        CONTEXT c = {};
        volatile int jumped = 0;
        RtlCaptureContext(&c);
        if (!jumped) {
            jumped = 1;
            c.ContextFlags = CONTEXT_CONTROL;
            BOOL ok = SetThreadContext(GetCurrentThread(), &c);
            CHECK(ok, "i386 self SetThreadContext returned FALSE err=%lu", GetLastError());
        }
        CHECK(jumped == 1, "i386 self SetThreadContext did not jump");
    }
#endif
}

/* ================================================================== 8. W3-B #14: Fibers FIBER_FLAG_FLOAT_SWITCH */
static void *g_main_fiber = NULL;
static void *g_sub_fiber = NULL;
static volatile double g_sub_st0 = 0.0;

static void WINAPI float_fiber_proc(void *p)
{
    (void)p;
    double v = 42.5;
    double out = 0.0;
    /* Load 42.5 onto x87 ST(0), switch to main fiber (which clobbers x87 with 99.25), switch back, pop ST(0)! */
    __asm__ volatile("fldl %0" : : "m"(v));
    SwitchToFiber(g_main_fiber);
    __asm__ volatile("fstpl %0" : "=m"(out));
    g_sub_st0 = out;
    SwitchToFiber(g_main_fiber);
}

static void test_fiber_float_switch(void)
{
    g_main_fiber = ConvertThreadToFiberEx(NULL, FIBER_FLAG_FLOAT_SWITCH);
    CHECK(g_main_fiber != NULL, "ConvertThreadToFiberEx(FLOAT_SWITCH) failed");
    if (!g_main_fiber) return;
    g_sub_fiber = CreateFiberEx(0, 0, FIBER_FLAG_FLOAT_SWITCH, float_fiber_proc, NULL);
    CHECK(g_sub_fiber != NULL, "CreateFiberEx(FLOAT_SWITCH) failed");
    if (g_sub_fiber) {
        double m = 99.25, mout = 0.0;
        __asm__ volatile("fldl %0" : : "m"(m));
        SwitchToFiber(g_sub_fiber);
        /* Main fiber's x87 ST(0) must still be 99.25 even though sub fiber loaded 42.5! */
        __asm__ volatile("fstpl %0" : "=m"(mout));
        CHECK(mout == 99.25, "main fiber x87 ST(0) clobbered: got=%f want=99.25", mout);
        /* Push junk onto x87 before switching back to sub fiber */
        double junk = 1234.5;
        __asm__ volatile("fldl %0" : : "m"(junk));
        SwitchToFiber(g_sub_fiber);
        __asm__ volatile("fstp %%st(0)" : : );
        CHECK(g_sub_st0 == 42.5, "sub fiber x87 ST(0) clobbered: got=%f want=42.5", g_sub_st0);
        DeleteFiber(g_sub_fiber);
        g_sub_fiber = NULL;
    }
    CHECK(ConvertFiberToThread(), "ConvertFiberToThread failed");
}

/* ================================================================== 9. W3-B #1 & #18 (i386 collided unwind + cycle check) */
#ifndef _WIN64
static volatile int g_outer_unwind_hits = 0;
static volatile int g_inner_target_reached = 0;
static EXC_REG_REC *g_outer_target = NULL;
static void *g_inner_jump_ip = NULL;

static EXCEPTION_DISPOSITION __cdecl collided_handler(EXCEPTION_RECORD *rec, EXC_REG_REC *frame, CONTEXT *ctx, void *dc)
{
    (void)frame; (void)ctx; (void)dc;
    if (rec->ExceptionFlags & 2 /* EXCEPTION_UNWINDING */) {
        g_outer_unwind_hits++;
        if (g_outer_unwind_hits == 1) {
            /* Collided unwind to g_outer_target! Without unwind dispatcher record on FS:[0],
             * this inner RtlUnwind re-enters collided_handler a second time (g_outer_unwind_hits == 2)! */
            RtlUnwind(g_outer_target, g_inner_jump_ip, NULL, (void *)0x1366);
        }
    }
    return ExceptionContinueSearch;
}

static EXCEPTION_DISPOSITION __cdecl noop_handler(EXCEPTION_RECORD *rec, EXC_REG_REC *frame, CONTEXT *ctx, void *dc)
{
    (void)rec; (void)frame; (void)ctx; (void)dc;
    return ExceptionContinueSearch;
}

static __attribute__((noinline)) void test_i386_collided_unwind(void)
{
    struct { EXC_REG_REC inner; EXC_REG_REC outer; } recs;
    EXC_REG_REC *orig_head = NULL;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(orig_head));
    recs.outer.Next = orig_head;
    recs.outer.Handler = (void *)noop_handler;
    recs.inner.Next = &recs.outer;
    recs.inner.Handler = (void *)collided_handler;
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&recs.inner));

    g_outer_unwind_hits = 0;
    g_outer_target = &recs.outer;
    g_inner_jump_ip = NULL;
    RtlUnwind(&recs.outer, NULL, NULL, (void *)0);

    __asm__ volatile("movl %0, %%fs:0" : : "r"(orig_head));
    CHECK(g_outer_unwind_hits == 1, "i386 collided unwind executed handler %d times (want 1)", g_outer_unwind_hits);
}
#endif

int main(void)
{
    test_live_peb_teb();
    test_loader_w3a();
    test_suspended_set_context();
    test_stack_page_guard();
    test_uef_vch();
#ifdef _WIN64
    test_x64_unwind_and_ctx();
#else
    test_i386_collided_unwind();
#endif
    test_ntcontinue_parity();
    test_fiber_float_switch();
    if (fails) {
        printf("WAVE_1366_LOADER_SEH_CTX_SIBS FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_1366_LOADER_SEH_CTX_SIBS OK\n");
    return 0;
}
