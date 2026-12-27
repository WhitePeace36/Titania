/*
 * Wave 1368 dual-arch regression test:
 *  - Wave 4 live PEB/TEB/ProcessParameters reads (#4, #6, #7, #8, #11, #14, #15, #16, #17, #18, #19, #21, #23)
 *  - W3-D filesystem (#2, #3, #4, #5, #13), SIB-SD-8 downgraded handle checks, SIB-SD-11 user.wine.sd DACL enforcement
 *  - W3-A (#8, #12, #22), W3-B (#12 x64 MxCsr sync, #13 i386 self SetThreadContext), BO4 FSCTL_CREATE_OR_GET_OBJECT_ID
 *  - W3-C D3DKMT (#4 VidPn exclusive ownership + release), W2-D HTTPAPI CancelIoEx completion barrier
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <sddl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifdef _WIN64
#define IS_X64 1
static inline uint8_t *cur_teb(void)
{
    uint8_t *p;
    __asm__ volatile ("movq %%gs:0x30, %0" : "=r"(p));
    return p;
}
#else
#define IS_X64 0
static inline uint8_t *cur_teb(void)
{
    uint8_t *p;
    __asm__ volatile ("movl %%fs:0x18, %0" : "=r"(p));
    return p;
}
#endif

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    char *Buffer;
} ANSI_STR_;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} UNI_STR_;

static volatile LONG g_dbgprint_hits = 0;
static LONG WINAPI dbgprint_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0x40010006u /* DBG_PRINTEXCEPTION_C */) {
        InterlockedIncrement(&g_dbgprint_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_wave4_peb_teb_live(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    uint8_t *teb = cur_teb();
    uint8_t *peb = *(uint8_t **)(teb + (IS_X64 ? 0x60 : 0x30));
    uint8_t *pp  = *(uint8_t **)(peb + (IS_X64 ? 0x20 : 0x10));
    CHECK(teb && peb && pp, "valid TEB/PEB/ProcessParameters");

    /* #7: RtlGetCurrentPeb & RtlGetNtGlobalFlags */
    void *(WINAPI *pGetPeb)(void) = (void *)GetProcAddress(nt, "RtlGetCurrentPeb");
    ULONG (WINAPI *pNtGFlags)(void) = (void *)GetProcAddress(nt, "RtlGetNtGlobalFlags");
    CHECK(pGetPeb && pGetPeb() == peb, "RtlGetCurrentPeb matches TEB->Peb");
    if (pNtGFlags) {
        volatile ULONG *gf = (volatile ULONG *)(peb + (IS_X64 ? 0xBC : 0x68));
        ULONG orig = *gf;
        *gf = 0x70u;
        CHECK(pNtGFlags() == 0x70u, "RtlGetNtGlobalFlags live PEB read=%#lx", (unsigned long)pNtGFlags());
        *gf = orig;
    }

    /* #4: GetStdHandle / SetStdHandle / SetStdHandleEx live PEB->ProcessParameters->StandardError */
    {
        HANDLE *pp_err = (HANDLE *)(pp + (IS_X64 ? 0x30 : 0x20));
        HANDLE orig = GetStdHandle(STD_ERROR_HANDLE);
        CHECK(*pp_err == orig, "PEB StdError matches GetStdHandle");
        HANDLE canary = (HANDLE)(ULONG_PTR)0x13680010u;
        *pp_err = canary;
        CHECK(GetStdHandle(STD_ERROR_HANDLE) == canary, "GetStdHandle reads live PEB canary");
        BOOL (WINAPI *pSetStdEx)(DWORD, HANDLE, HANDLE *) = (void *)GetProcAddress(k32, "SetStdHandleEx");
        if (!pSetStdEx) {
            HMODULE kb = GetModuleHandleA("kernelbase.dll");
            if (kb) pSetStdEx = (void *)GetProcAddress(kb, "SetStdHandleEx");
        }
        HANDLE canary2 = (HANDLE)(ULONG_PTR)0x13680020u;
        HANDLE prev = NULL;
        if (pSetStdEx) {
            CHECK(pSetStdEx(STD_ERROR_HANDLE, canary2, &prev) && prev == canary && *pp_err == canary2,
                  "SetStdHandleEx reads/writes live PEB StdError");
        }
        CHECK(SetStdHandle(STD_ERROR_HANDLE, orig) && *pp_err == orig, "SetStdHandle restores live PEB StdError");
    }

    /* #6: GetThreadLocale & lstrcmpW read live TEB->CurrentLocale */
    {
        volatile ULONG *loc = (volatile ULONG *)(teb + (IS_X64 ? 0x108 : 0xC4));
        ULONG orig = *loc;
        *loc = 0x0407u;
        CHECK(GetThreadLocale() == 0x0407u, "GetThreadLocale live TEB=%#lx", (unsigned long)GetThreadLocale());
        /* Swedish (0x041D) sorts 'z' before U+00F6 ('ö'), whereas en-US (0x0409) sorts 'ö' before 'z' */
        const WCHAR w_z[] = { L'z', 0 }, w_oe[] = { 0x00F6, 0 };
        *loc = 0x0409u;
        int cmp_en = lstrcmpW(w_z, w_oe);
        *loc = 0x041Du;
        int cmp_sv = lstrcmpW(w_z, w_oe);
        CHECK(cmp_en > 0 && cmp_sv < 0, "lstrcmpW respects live TEB->CurrentLocale en=%d sv=%d", cmp_en, cmp_sv);
        *loc = orig;
    }

    /* #8: GetCommandLineW reads live PEB->ProcessParameters->CommandLine.Buffer */
    {
        UNI_STR_ *cl = (UNI_STR_ *)(pp + (IS_X64 ? 0x70 : 0x40));
        CHECK(GetCommandLineW() == cl->Buffer, "GetCommandLineW pointer == PEB CommandLine.Buffer");
        WCHAR custom[] = L"w1368_live_cmdline.exe --canary";
        WCHAR *orig_buf = cl->Buffer;
        cl->Buffer = custom;
        CHECK(GetCommandLineW() == custom, "GetCommandLineW sees live PEB swap");
        cl->Buffer = orig_buf;
    }

    /* #11: RtlIsCurrentThreadAttachExempt reads TEB->SameTebFlags */
    {
        BOOLEAN (WINAPI *pExempt)(void) = (void *)GetProcAddress(nt, "RtlIsCurrentThreadAttachExempt");
        if (pExempt) {
            volatile USHORT *stf = (volatile USHORT *)(teb + (IS_X64 ? 0x17EE : 0x0FCA));
            USHORT orig = *stf;
            *stf = (USHORT)((orig & ~0x0028u) | 0x0008u);
            CHECK(pExempt() == TRUE, "AttachExempt TRUE when SKIP_THREAD_ATTACH & !RAN_PROCESS_INIT");
            *stf = (USHORT)((orig & ~0x0028u) | 0x0028u);
            CHECK(pExempt() == FALSE, "AttachExempt FALSE when RAN_PROCESS_INIT also set");
            *stf = (USHORT)(orig & ~0x0028u);
            CHECK(pExempt() == FALSE, "AttachExempt FALSE when SKIP_THREAD_ATTACH clear");
            *stf = orig;
        }
    }

    /* #14: RtlGetCurrentTransaction / RtlSetCurrentTransaction */
    {
        HANDLE (WINAPI *pGetTx)(void) = (void *)GetProcAddress(nt, "RtlGetCurrentTransaction");
        BOOL (WINAPI *pSetTx)(HANDLE) = (void *)GetProcAddress(nt, "RtlSetCurrentTransaction");
        if (pGetTx && pSetTx) {
            volatile HANDLE *tx_slot = (volatile HANDLE *)(teb + (IS_X64 ? 0x17B8 : 0x0FAC));
            HANDLE orig = *tx_slot;
            HANDLE c1 = (HANDLE)(ULONG_PTR)0x13681111u;
            HANDLE c2 = (HANDLE)(ULONG_PTR)0x13682222u;
            CHECK(pSetTx(c1) && *tx_slot == c1 && pGetTx() == c1, "RtlSet/GetCurrentTransaction writes TEB");
            *tx_slot = c2;
            CHECK(pGetTx() == c2, "RtlGetCurrentTransaction reads live TEB");
            CHECK(!pSetTx((HANDLE)(LONG_PTR)-1) && *tx_slot == c2, "RtlSetCurrentTransaction(-1) returns FALSE");
            *tx_slot = orig;
        }
    }

    /* #15: RtlSetThreadSubProcessTag */
    {
        void (WINAPI *pSetTag)(void *) = (void *)GetProcAddress(nt, "RtlSetThreadSubProcessTag");
        if (pSetTag) {
            void *volatile *tag_slot = (void *volatile *)(teb + (IS_X64 ? 0x1720 : 0x0F60));
            void *orig = *tag_slot;
            void *canary = (void *)(ULONG_PTR)0x13683333u;
            pSetTag(canary);
            CHECK(*tag_slot == canary, "RtlSetThreadSubProcessTag writes live TEB");
            *tag_slot = orig;
        }
    }

    /* #16: PlaceholderCompatibilityMode (thread & process) */
    {
        char (WINAPI *pQThr)(void) = (void *)GetProcAddress(nt, "RtlQueryThreadPlaceholderCompatibilityMode");
        char (WINAPI *pSThr)(char) = (void *)GetProcAddress(nt, "RtlSetThreadPlaceholderCompatibilityMode");
        char (WINAPI *pSProc)(char) = (void *)GetProcAddress(nt, "RtlSetProcessPlaceholderCompatibilityMode");
        if (pQThr && pSThr && pSProc) {
            volatile char *teb_m = (volatile char *)(teb + (IS_X64 ? 0x280 : 0x174));
            volatile char *peb_m = (volatile char *)(peb + (IS_X64 ? 0x7B0 : 0x468));
            char orig_t = *teb_m, orig_p = *peb_m;
            *teb_m = 2;
            CHECK(pQThr() == 2, "RtlQueryThreadPlaceholderCompatibilityMode reads live TEB");
            CHECK(pSThr(1) == 2 && *teb_m == 1, "RtlSetThreadPlaceholderCompatibilityMode writes live TEB");
            CHECK(pSThr(9) == (char)-1 && *teb_m == 1, "RtlSetThreadPlaceholderCompatibilityMode rejects invalid mode");
            *peb_m = 1;
            CHECK(pSProc(2) == 1 && *peb_m == 2, "RtlSetProcessPlaceholderCompatibilityMode writes live PEB");
            CHECK(pSProc(9) == (char)-1 && *peb_m == 2, "RtlSetProcessPlaceholderCompatibilityMode rejects invalid mode");
            *teb_m = orig_t;
            *peb_m = orig_p;
        }
    }

    /* #17: GetProcessVersion(0 / cur_pid) reads live PEB->ImageSubsystemMajor/Minor */
    {
        volatile ULONG *maj = (volatile ULONG *)(peb + (IS_X64 ? 0x12C : 0xB8));
        volatile ULONG *min = (volatile ULONG *)(peb + (IS_X64 ? 0x130 : 0xBC));
        ULONG omaj = *maj, omin = *min;
        *maj = 7; *min = 3;
        CHECK(GetProcessVersion(0) == ((7u << 16) | 3u), "GetProcessVersion(0) reads live PEB");
        CHECK(GetProcessVersion(GetCurrentProcessId()) == ((7u << 16) | 3u), "GetProcessVersion(pid) reads live PEB");
        *maj = omaj; *min = omin;
    }

    /* #18: GetEnvironmentVariableW/A & GetEnvironmentStringsW/A read live PEB->ProcessParameters->Environment */
    {
        void **pp_env = (void **)(pp + (IS_X64 ? 0x80 : 0x48));
        void *orig_env = *pp_env;
        static WCHAR custom_env[] = L"W1368_ENV_KEY=LIVE_VALUE_1368\0";
        /* ensure double NUL */
        WCHAR blk[64];
        memset(blk, 0, sizeof blk);
        wcscpy(blk, custom_env);
        *pp_env = blk;
        WCHAR wbuf[64] = { 0 };
        char abuf[64] = { 0 };
        CHECK(GetEnvironmentVariableW(L"W1368_ENV_KEY", wbuf, 64) == 15 && wcscmp(wbuf, L"LIVE_VALUE_1368") == 0,
              "GetEnvironmentVariableW reads live PEB Environment");
        CHECK(GetEnvironmentVariableA("W1368_ENV_KEY", abuf, 64) == 15 && strcmp(abuf, "LIVE_VALUE_1368") == 0,
              "GetEnvironmentVariableA reads live PEB Environment");
        LPWSTR esw = GetEnvironmentStringsW();
        CHECK(esw && wcscmp(esw, L"W1368_ENV_KEY=LIVE_VALUE_1368") == 0, "GetEnvironmentStringsW reads live PEB Environment");
        if (esw) FreeEnvironmentStringsW(esw);
        LPSTR esa = GetEnvironmentStringsA();
        CHECK(esa && strcmp(esa, "W1368_ENV_KEY=LIVE_VALUE_1368") == 0, "GetEnvironmentStringsA reads live PEB Environment");
        if (esa) FreeEnvironmentStringsA(esa);
        *pp_env = orig_env;
    }

    /* #19: GetCurrentDirectoryW/A & RtlGetCurrentDirectory_U read live PEB->ProcessParameters->CurrentDirectory.DosPath */
    {
        UNI_STR_ *cd = (UNI_STR_ *)(pp + (IS_X64 ? 0x38 : 0x24));
        UNI_STR_ orig = *cd;
        WCHAR cdir[] = L"C:\\W1368LiveCwd\\";
        cd->Buffer = cdir;
        cd->Length = (USHORT)(wcslen(cdir) * sizeof(WCHAR));
        cd->MaximumLength = (USHORT)((wcslen(cdir) + 1) * sizeof(WCHAR));
        WCHAR wbuf[128] = { 0 };
        char abuf[128] = { 0 };
        CHECK(GetCurrentDirectoryW(128, wbuf) == 15 && wcscmp(wbuf, L"C:\\W1368LiveCwd") == 0,
              "GetCurrentDirectoryW live PEB=%ls", wbuf);
        CHECK(GetCurrentDirectoryA(128, abuf) == 15 && strcmp(abuf, "C:\\W1368LiveCwd") == 0,
              "GetCurrentDirectoryA live PEB=%s", abuf);
        ULONG (WINAPI *pRtlCwd)(ULONG, WCHAR *) = (void *)GetProcAddress(nt, "RtlGetCurrentDirectory_U");
        if (pRtlCwd) {
            memset(wbuf, 0, sizeof wbuf);
            ULONG r = pRtlCwd(sizeof wbuf, wbuf);
            CHECK(r == 30 && wcscmp(wbuf, L"C:\\W1368LiveCwd") == 0, "RtlGetCurrentDirectory_U live PEB r=%lu", (unsigned long)r);
        }
        *cd = orig;
    }

    /* #21: DbgPrint re-entrancy guard checks TEB->SameTebFlags & TEB_STF_IN_DEBUG_PRINT */
    {
        ULONG (__cdecl *pDbgEx)(ULONG, ULONG, const char *, ...) = (void *)GetProcAddress(nt, "DbgPrintEx");
        NTSTATUS (WINAPI *pSetFilt)(ULONG, ULONG, BOOLEAN) = (void *)GetProcAddress(nt, "NtSetDebugFilterState");
        if (pDbgEx && pSetFilt) {
            PVOID vh = AddVectoredExceptionHandler(1, dbgprint_veh);
            pSetFilt(0, 0, TRUE);
            volatile USHORT *stf = (volatile USHORT *)(teb + (IS_X64 ? 0x17EE : 0x0FCA));
            USHORT orig = *stf;
            g_dbgprint_hits = 0;
            *stf = (USHORT)(orig | 0x0002u /* TEB_STF_IN_DEBUG_PRINT */);
            pDbgEx(0, 0, "w1368_suppressed\n");
            CHECK(g_dbgprint_hits == 0, "DbgPrint suppressed when TEB_STF_IN_DEBUG_PRINT set");
            *stf = (USHORT)(orig & ~0x0002u);
            pDbgEx(0, 0, "w1368_allowed\n");
            CHECK(g_dbgprint_hits == 1, "DbgPrint delivered when TEB_STF_IN_DEBUG_PRINT clear");
            *stf = orig;
            if (vh) RemoveVectoredExceptionHandler(vh);
        }
    }

    /* #23: RtlSetProxiedProcessId writes live TEB->ProxiedProcessId */
    {
        NTSTATUS (WINAPI *pSetProx)(ULONG) = (void *)GetProcAddress(nt, "RtlSetProxiedProcessId");
        if (pSetProx) {
            volatile ULONG *pslot = (volatile ULONG *)(teb + (IS_X64 ? 0x28C : 0x180));
            ULONG orig = *pslot;
            CHECK(pSetProx(0x1368u) == 0 && *pslot == 0x1368u, "RtlSetProxiedProcessId writes live TEB");
            *pslot = orig;
        }
    }
}

static void test_w3d_filesystem_and_sd(void)
{
    WCHAR tmp[MAX_PATH], base[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH], sub[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(base, MAX_PATH, L"%sw1368_fs_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(base, NULL);

    /* W3-D #2 (odd FileNameLength) & #3 (FileNameInfo/NormalizedNameInfo after rename) & #13 (GetFinalPathNameByHandleA) */
    swprintf(f1, MAX_PATH, L"%s\\orig.txt", base);
    swprintf(f2, MAX_PATH, L"%s\\renamed.txt", base);
    HANDLE h = CreateFileW(f1, GENERIC_READ | GENERIC_WRITE | DELETE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create orig.txt");
    if (h != INVALID_HANDLE_VALUE) {
        /* W3-D #2: an odd FileNameLength: NtSetInformationFile refuses it, for SetFileInformationByHandle the length does not count
         * and the bare name goes to the current directory (Windows 11 26100, sweep194 rename.NtSetInformationFile.*.length_odd,
         * sweep205 rename.FileRenameInfo.bare_name.length_count_of_characters) */
        BYTE rbuf[64] = { 0 };
        const size_t P = sizeof(void *);
        *(DWORD *)(rbuf + 2 * P) = 3; /* odd byte length */
        memcpy(rbuf + 2 * P + 4, L"x", 4);
        LONG (WINAPI *pNtSet)(HANDLE, void *, void *, ULONG, int) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetInformationFile");
        ULONG_PTR iosb[2];
        LONG st = pNtSet(h, iosb, rbuf, sizeof rbuf, 10 /* FileRenameInformation */);
        CHECK(st == (LONG)0xC000000D && GetFileAttributesW(f1) != INVALID_FILE_ATTRIBUTES, "odd FileNameLength rejected st=%#lx", st);
        WCHAR cwd[MAX_PATH], fx[MAX_PATH];
        swprintf(fx, MAX_PATH, L"%s\\x", base);
        CHECK(GetCurrentDirectoryW(MAX_PATH, cwd) && SetCurrentDirectoryW(base), "current directory");
        SetLastError(0);
        CHECK(SetFileInformationByHandle(h, FileRenameInfo, rbuf, sizeof rbuf) &&
              GetFileAttributesW(fx) != INVALID_FILE_ATTRIBUTES && GetFileAttributesW(f1) == INVALID_FILE_ATTRIBUTES,
              "odd FileNameLength does not count gle=%lu", (unsigned long)GetLastError());
        SetCurrentDirectoryW(cwd);
        CHECK(MoveFileW(fx, f1), "MoveFileW back gle=%lu", (unsigned long)GetLastError());

        /* W3-D #3: rename while open -> FileNameInfo & FileNormalizedNameInfo reflect renamed.txt */
        CHECK(MoveFileW(f1, f2), "MoveFileW while open");
        BYTE nbuf[512];
        memset(nbuf, 0, sizeof nbuf);
        CHECK(GetFileInformationByHandleEx(h, FileNameInfo, nbuf, sizeof nbuf), "FileNameInfo after rename");
        DWORD fnl = *(DWORD *)nbuf;
        WCHAR *fnw = (WCHAR *)(nbuf + 4);
        fnw[fnl / 2] = 0;
        CHECK(wcsstr(fnw, L"renamed.txt") != NULL, "FileNameInfo refreshed=%ls", fnw);

        memset(nbuf, 0, sizeof nbuf);
        CHECK(GetFileInformationByHandleEx(h, 24 /* FileNormalizedNameInfo */, nbuf, sizeof nbuf), "FileNormalizedNameInfo after rename");
        fnl = *(DWORD *)nbuf;
        fnw = (WCHAR *)(nbuf + 4);
        fnw[fnl / 2] = 0;
        CHECK(wcsstr(fnw, L"renamed.txt") != NULL, "FileNormalizedNameInfo refreshed=%ls", fnw);

        /* S121-OPEN-44 (sweep121_win26100_{x64,x86}.tsv S121-OSS-24 sma=0/0/1): GetFinalPathNameByHandleA small buffer returns strlen (without NUL) and clears LastError to 0 */
        char full_a[MAX_PATH] = { 0 };
        DWORD full_len = GetFinalPathNameByHandleA(h, full_a, MAX_PATH, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        CHECK(full_len > 0 && full_len == strlen(full_a), "GetFinalPathNameByHandleA full len=%lu", (unsigned long)full_len);
        char small_a[4] = { 0 };
        SetLastError(0xBEEF);
        DWORD sm_len = GetFinalPathNameByHandleA(h, small_a, 4, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        CHECK(sm_len == full_len && GetLastError() == 0,
              "GetFinalPathNameByHandleA small ret=%lu gle=%lu", (unsigned long)sm_len, (unsigned long)GetLastError());

        /* BO4 FSCTL_CREATE_OR_GET_OBJECT_ID (0x000900C0) */
        BYTE oid1[64] = { 0 }, oid2[64] = { 0 };
        DWORD br = 0;
        CHECK(!DeviceIoControl(h, 0x000900C0u, NULL, 0, oid1, 16, &br, NULL) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER, "FSCTL_CREATE_OR_GET_OBJECT_ID short buf rejected");
        CHECK(DeviceIoControl(h, 0x000900C0u, NULL, 0, oid1, sizeof oid1, &br, NULL) && br == 64,
              "FSCTL_CREATE_OR_GET_OBJECT_ID #1 br=%lu gle=%lu", (unsigned long)br, (unsigned long)GetLastError());
        CHECK(DeviceIoControl(h, 0x000900C0u, NULL, 0, oid2, sizeof oid2, &br, NULL) && br == 64 &&
              memcmp(oid1, oid2, 64) == 0 && memcmp(oid1, oid1 + 32, 16) == 0,
              "FSCTL_CREATE_OR_GET_OBJECT_ID deterministic & BirthObjectId==ObjectId");

        /* SIB-SD-8: downgraded file handle (FILE_READ_DATA only) blocked on SetFileTime and FSCTL_SET_SPARSE */
        HANDLE hro = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &hro, FILE_READ_DATA, FALSE, 0) && hro,
              "DuplicateHandle downgrade to FILE_READ_DATA");
        if (hro) {
            FILETIME ft = { 1, 0x01D00000u };
            SetLastError(0);
            CHECK(!SetFileTime(hro, NULL, NULL, &ft) && GetLastError() == ERROR_ACCESS_DENIED,
                  "downgraded handle SetFileTime denied gle=%lu", (unsigned long)GetLastError());
            BYTE sp = 1;
            SetLastError(0);
            CHECK(!DeviceIoControl(hro, 0x000900C4u /* FSCTL_SET_SPARSE */, &sp, 1, NULL, 0, &br, NULL) &&
                  GetLastError() == ERROR_ACCESS_DENIED,
                  "downgraded handle FSCTL_SET_SPARSE denied gle=%lu", (unsigned long)GetLastError());
            CloseHandle(hro);
        }

        CloseHandle(h);

        /* SIB-SD-11: explicit user.wine.sd DACL denying write-specific bits (0x116) to Everyone (keeping READ_CONTROL|SYNCHRONIZE) */
        PSECURITY_DESCRIPTOR sd = NULL;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(D;;0x00000116;;;WD)(A;;FA;;;WD)", SDDL_REVISION_1, &sd, NULL) && sd) {
            CHECK(SetFileSecurityW(f2, DACL_SECURITY_INFORMATION, sd), "SetFileSecurityW deny write");
            SetLastError(0);
            HANDLE hw = CreateFileW(f2, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hw == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
                  "SIB-SD-11 CreateFileW(GENERIC_WRITE) denied gle=%lu", (unsigned long)GetLastError());
            if (hw != INVALID_HANDLE_VALUE) CloseHandle(hw);
            HANDLE hr = CreateFileW(f2, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hr != INVALID_HANDLE_VALUE, "SIB-SD-11 CreateFileW(GENERIC_READ) allowed gle=%lu", (unsigned long)GetLastError());
            if (hr != INVALID_HANDLE_VALUE) CloseHandle(hr);
            HANDLE hm = CreateFileW(f2, MAXIMUM_ALLOWED, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hm != INVALID_HANDLE_VALUE, "SIB-SD-11 CreateFileW(MAXIMUM_ALLOWED) allowed gle=%lu", (unsigned long)GetLastError());
            if (hm != INVALID_HANDLE_VALUE) CloseHandle(hm);
            LocalFree(sd);
        }
        DeleteFileW(f2);
    }

    /* W3-D #4: delete-pending directory blocks child file/dir creation & CreateDirectoryW returns ERROR_ACCESS_DENIED */
    {
        WCHAR dpend[MAX_PATH], child_f[MAX_PATH], child_d[MAX_PATH];
        swprintf(dpend, MAX_PATH, L"%s\\dpend", base);
        swprintf(child_f, MAX_PATH, L"%s\\child.txt", dpend);
        swprintf(child_d, MAX_PATH, L"%s\\sub", dpend);
        CHECK(CreateDirectoryW(dpend, NULL), "create dpend");
        HANDLE hd = CreateFileW(dpend, DELETE | FILE_LIST_DIRECTORY,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(hd != INVALID_HANDLE_VALUE, "open dpend");
        if (hd != INVALID_HANDLE_VALUE) {
            FILE_DISPOSITION_INFO fdi = { TRUE };
            CHECK(SetFileInformationByHandle(hd, FileDispositionInfo, &fdi, sizeof fdi), "mark dpend delete-pending");
            SetLastError(0);
            HANDLE hc = CreateFileW(child_f, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hc == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
                  "create file inside delete-pending dir denied gle=%lu", (unsigned long)GetLastError());
            if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
            SetLastError(0);
            CHECK(!CreateDirectoryW(child_d, NULL) && GetLastError() == ERROR_ACCESS_DENIED,
                  "create subdir inside delete-pending dir denied gle=%lu", (unsigned long)GetLastError());
            WCHAR child_d_slash[MAX_PATH];
            swprintf(child_d_slash, MAX_PATH, L"%s\\sub2\\", dpend);
            SetLastError(0);
            CHECK(!CreateDirectoryW(child_d_slash, NULL) && GetLastError() == ERROR_ACCESS_DENIED,
                  "create subdir with trailing slash inside delete-pending dir denied gle=%lu", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(!CreateDirectoryW(dpend, NULL) && GetLastError() == ERROR_ACCESS_DENIED,
                  "recreate delete-pending dir returns ERROR_ACCESS_DENIED gle=%lu", (unsigned long)GetLastError());
            CloseHandle(hd);
            CHECK(GetFileAttributesW(dpend) == INVALID_FILE_ATTRIBUTES, "dpend removed on close");
        }
    }

    /* W3-D #5: POSIX rename cannot overwrite running EXE (B_IMAGE) */
    {
        WCHAR exe[MAX_PATH], src[MAX_PATH];
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        swprintf(src, MAX_PATH, L"%s\\src_ren.bin", base);
        HANDLE hs = CreateFileW(src, GENERIC_WRITE | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hs != INVALID_HANDLE_VALUE) {
            size_t elen = wcslen(exe) * sizeof(WCHAR);
            const size_t P = sizeof(void *);
            BYTE buf[1024] = { 0 };
            *(DWORD *)buf = 3u; /* FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS */
            *(DWORD *)(buf + 2 * P) = (DWORD)elen;
            memcpy(buf + 2 * P + 4, exe, elen);
            SetLastError(0);
            CHECK(!SetFileInformationByHandle(hs, 22 /* FileRenameInfoEx */, buf, (DWORD)(2 * P + 4 + elen + 2)) &&
                  GetLastError() == ERROR_ACCESS_DENIED,
                  "POSIX rename over running EXE blocked gle=%lu", (unsigned long)GetLastError());
            CloseHandle(hs);
            DeleteFileW(src);
        }
    }

    (void)sub;
    RemoveDirectoryW(base);
}

static void test_w3a_w3b_loader_and_context(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");

    /* W3-A #8: interior module address rejected by LdrDisableThreadCalloutsForDll & LdrGetDllFullName */
    {
        HMODULE interior = (HMODULE)((BYTE *)k32 + 0x100);
        LONG (WINAPI *pDis)(HMODULE) = (void *)GetProcAddress(nt, "LdrDisableThreadCalloutsForDll");
        LONG (WINAPI *pFull)(HMODULE, UNI_STR_ *) = (void *)GetProcAddress(nt, "LdrGetDllFullName");
        if (pDis) CHECK(pDis(interior) == (LONG)0xC0000135, "LdrDisableThreadCalloutsForDll interior rejected");
        if (pFull) {
            WCHAR buf[MAX_PATH];
            UNI_STR_ us = { 0, sizeof buf, buf };
            CHECK(pFull(interior, &us) == (LONG)0xC0000135, "LdrGetDllFullName interior rejected");
        }
    }

    /* W3-A #12: SetDllDirectoryW(L"") */
    {
        WCHAR buf[64] = { L'X', 0 };
        CHECK(SetDllDirectoryW(L""), "SetDllDirectoryW(L\"\") succeeds");
        CHECK(GetDllDirectoryW(64, buf) == 0 && buf[0] == 0, "GetDllDirectoryW empty after L\"\"");
        CHECK(SetDllDirectoryW(NULL), "SetDllDirectoryW(NULL) restores");
    }

    /* W3-A #22: LdrGetProcedureAddress invalid HMODULE -> STATUS_DLL_NOT_FOUND; empty ANSI_STRING falls back to ordinal */
    {
        NTSTATUS (WINAPI *pLdrGpa)(HMODULE, const ANSI_STR_ *, ULONG, void **) =
            (void *)GetProcAddress(nt, "LdrGetProcedureAddress");
        if (pLdrGpa) {
            char nm[] = "GetTickCount";
            ANSI_STR_ as = { (USHORT)strlen(nm), (USHORT)(strlen(nm) + 1), nm };
            void *fn = (void *)(ULONG_PTR)0xdead;
            NTSTATUS st = pLdrGpa((HMODULE)(ULONG_PTR)0x12340000u, &as, 0, &fn);
            CHECK(st == (NTSTATUS)0xC0000135, "LdrGetProcedureAddress invalid HMODULE st=%#lx", (unsigned long)st);

            HMODULE ws2 = LoadLibraryA("ws2_32.dll");
            if (ws2) {
                char empty[] = "";
                ANSI_STR_ eas = { 0, 1, empty };
                fn = NULL;
                st = pLdrGpa(ws2, &eas, 9 /* htonl */, &fn);
                CHECK(st == 0 && fn != NULL, "LdrGetProcedureAddress empty ANSI_STRING ordinal fallback st=%#lx", (unsigned long)st);
                FreeLibrary(ws2);
            }
        }
    }

#ifdef _WIN64
    /* W3-B #12: x64 SetThreadContext syncs FltSave.MxCsr with CONTEXT::MxCsr */
    {
        HANDLE th = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)Sleep, (void *)1000, CREATE_SUSPENDED, NULL);
        CHECK(th != NULL, "create suspended thread for MxCsr test");
        if (th) {
            CONTEXT ctx;
            memset(&ctx, 0, sizeof ctx);
            ctx.ContextFlags = CONTEXT_ALL;
            CHECK(GetThreadContext(th, &ctx), "GetThreadContext suspended");
            ctx.MxCsr = 0x1F81u;
            ctx.FltSave.MxCsr = 0x1F82u;
            ctx.ContextFlags = CONTEXT_FLOATING_POINT;
            CHECK(SetThreadContext(th, &ctx), "SetThreadContext FLOATING_POINT");
            memset(&ctx, 0, sizeof ctx);
            ctx.ContextFlags = CONTEXT_ALL;
            CHECK(GetThreadContext(th, &ctx) && ctx.MxCsr == 0x1F81u && ctx.FltSave.MxCsr == 0x1F81u,
                  "x64 MxCsr synced: MxCsr=%#lx FltSave.MxCsr=%#lx",
                  (unsigned long)ctx.MxCsr, (unsigned long)ctx.FltSave.MxCsr);
            TerminateThread(th, 0);
            CloseHandle(th);
        }
    }
#else
    /* W3-B #13: i386 self SetThreadContext / NtSetContextThread with FP/SSE succeeds */
    {
        CONTEXT ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_FLOATING_POINT | CONTEXT_EXTENDED_REGISTERS;
        CHECK(GetThreadContext(GetCurrentThread(), &ctx), "i386 self GetThreadContext");
        DWORD orig_mxcsr = 0;
        memcpy(&orig_mxcsr, ctx.ExtendedRegisters + 24, 4);
        DWORD want_mxcsr = (orig_mxcsr & ~0x3Fu) | 0x01u;
        memcpy(ctx.ExtendedRegisters + 24, &want_mxcsr, 4);
        CHECK(SetThreadContext(GetCurrentThread(), &ctx), "i386 self SetThreadContext gle=%lu", (unsigned long)GetLastError());
        DWORD now_mxcsr = 0;
        __asm__ volatile ("stmxcsr %0" : "=m"(now_mxcsr));
        CHECK((now_mxcsr & 0x1FFFu) == (want_mxcsr & 0x1FFFu),
              "i386 self SetThreadContext updated MXCSR now=%#lx want=%#lx",
              (unsigned long)now_mxcsr, (unsigned long)want_mxcsr);
        memcpy(ctx.ExtendedRegisters + 24, &orig_mxcsr, 4);
        SetThreadContext(GetCurrentThread(), &ctx);

        /* CONTEXT_INTEGER without CONTEXT_CONTROL must not clobber PIC %ebx or crash */
        CONTEXT ictx;
        memset(&ictx, 0, sizeof ictx);
        ictx.ContextFlags = CONTEXT_INTEGER;
        ictx.Ebx = 0x12345678u;
        ictx.Esi = 0xdeadbeefu;
        CHECK(SetThreadContext(GetCurrentThread(), &ictx),
              "i386 self SetThreadContext(CONTEXT_INTEGER) safe gle=%lu", (unsigned long)GetLastError());
    }
#endif
}

static void test_d3dkmt_dshow_httpapi(void)
{
    /* W3-C #4: D3DKMTCheckExclusiveOwnership & D3DKMTReleaseProcessVidPnSourceOwners */
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    if (gdi) {
        typedef BOOLEAN (WINAPI *chk_t)(void);
        typedef NTSTATUS (WINAPI *rel_t)(HANDLE);
        typedef NTSTATUS (WINAPI *ea2_t)(void *);
        typedef NTSTATUS (WINAPI *cd_t)(void *);
        typedef NTSTATUS (WINAPI *dd_t)(void *);
        typedef NTSTATUS (WINAPI *ca_t)(void *);
        typedef NTSTATUS (WINAPI *seto_t)(void *);
        chk_t pChk = (void *)GetProcAddress(gdi, "D3DKMTCheckExclusiveOwnership");
        rel_t pRel = (void *)GetProcAddress(gdi, "D3DKMTReleaseProcessVidPnSourceOwners");
        ea2_t pEA2 = (void *)GetProcAddress(gdi, "D3DKMTEnumAdapters2");
        cd_t  pCD  = (void *)GetProcAddress(gdi, "D3DKMTCreateDevice");
        dd_t  pDD  = (void *)GetProcAddress(gdi, "D3DKMTDestroyDevice");
        ca_t  pCA  = (void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
        seto_t pSO = (void *)GetProcAddress(gdi, "D3DKMTSetVidPnSourceOwner");
        if (pChk && pRel && pEA2 && pCD && pDD && pCA && pSO) {
            CHECK(pChk() == FALSE, "D3DKMTCheckExclusiveOwnership initially FALSE");
            CHECK(pRel((HANDLE)(ULONG_PTR)0xDEADu) == (NTSTATUS)0xC0000008, "D3DKMTReleaseProcessVidPnSourceOwners bad handle");
            struct { ULONG NumAdapters; void *pAdapters; } ea = { 0, NULL };
            if (pEA2(&ea) == 0 && ea.NumAdapters > 0) {
                struct { UINT hAdapter; LUID luid; ULONG nSrc; ULONG nPres; } ad[8];
                ea.NumAdapters = ea.NumAdapters > 8 ? 8 : ea.NumAdapters;
                ea.pAdapters = ad;
                if (pEA2(&ea) == 0 && ea.NumAdapters > 0) {
                    struct { UINT hAdapter; UINT Flags; UINT hDevice; void *pCmd; UINT cbCmd; void *pAlloc; UINT nAlloc; void *pPatch; UINT nPatch; } cd = { ad[0].hAdapter };
                    if (pCD(&cd) == 0 && cd.hDevice) {
                        UINT type = 3 /* D3DKMT_VIDPNSOURCEOWNER_EXCLUSIVE */, src = 0;
                        struct { UINT hDevice; const UINT *pType; const UINT *pId; UINT Count; } so = { cd.hDevice, &type, &src, 1 };
                        if (pSO(&so) == 0) {
                            CHECK(pChk() == TRUE, "D3DKMTCheckExclusiveOwnership TRUE while owned");
                            CHECK(pRel(GetCurrentProcess()) == 0, "D3DKMTReleaseProcessVidPnSourceOwners(self) ok");
                            CHECK(pChk() == FALSE, "D3DKMTCheckExclusiveOwnership FALSE after release");
                        }
                        UINT dd = cd.hDevice; pDD(&dd);
                    }
                    for (ULONG i = 0; i < ea.NumAdapters; i++) { UINT ca = ad[i].hAdapter; pCA(&ca); }
                }
            }
        }
    }

    /* W2-D #1: HTTPAPI CancelIoEx completion barrier stress */
    HMODULE hapi = LoadLibraryA("httpapi.dll");
    if (hapi) {
        typedef struct { USHORT maj, min; } VER_;
        typedef ULONG (WINAPI *init_t)(VER_, ULONG, void *);
        typedef ULONG (WINAPI *term_t)(ULONG, void *);
        typedef ULONG (WINAPI *crq_t)(VER_, const WCHAR *, void *, ULONG, HANDLE *);
        typedef ULONG (WINAPI *clq_t)(HANDLE);
        typedef ULONG (WINAPI *rcv_t)(HANDLE, ULONGLONG, ULONG, void *, ULONG, ULONG *, OVERLAPPED *);
        init_t pInit = (void *)GetProcAddress(hapi, "HttpInitialize");
        term_t pTerm = (void *)GetProcAddress(hapi, "HttpTerminate");
        crq_t  pCrQ  = (void *)GetProcAddress(hapi, "HttpCreateRequestQueue");
        clq_t  pClQ  = (void *)GetProcAddress(hapi, "HttpCloseRequestQueue");
        rcv_t  pRcv  = (void *)GetProcAddress(hapi, "HttpReceiveHttpRequest");
        if (pInit && pTerm && pCrQ && pClQ && pRcv) {
            VER_ v = { 2, 0 };
            if (pInit(v, 1 /* HTTP_INITIALIZE_SERVER */, NULL) == NO_ERROR) {
                HANDLE q = NULL;
                if (pCrQ(v, NULL, NULL, 0, &q) == NO_ERROR && q) {
                    int ok_n = 0;
                    for (int i = 0; i < 8; i++) {
                        OVERLAPPED *ov = (OVERLAPPED *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *ov);
                        BYTE *buf = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 4096);
                        ov->hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                        ULONG rc = pRcv(q, 0, 0, buf, 4096, NULL, ov);
                        if (rc == ERROR_IO_PENDING) {
                            BOOL c = CancelIoEx(q, ov);
                            DWORD got = 0;
                            BOOL gor = GetOverlappedResult(q, ov, &got, TRUE);
                            if (c && !gor && GetLastError() == ERROR_OPERATION_ABORTED) ok_n++;
                        }
                        CloseHandle(ov->hEvent);
                        HeapFree(GetProcessHeap(), 0, buf);
                        HeapFree(GetProcessHeap(), 0, ov);
                    }
                    CHECK(ok_n == 8, "HTTPAPI CancelIoEx barrier loop %d/8", ok_n);
                    pClQ(q);
                }
                pTerm(1, NULL);
            }
        }
        FreeLibrary(hapi);
    }
}

int main(void)
{
    test_wave4_peb_teb_live();
    test_w3d_filesystem_and_sd();
    test_w3a_w3b_loader_and_context();
    test_d3dkmt_dshow_httpapi();
    if (g_fail) {
        fprintf(stderr, "WAVE_1368_PEB_FS_KMT_IO_SIBS FAIL (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("WAVE_1368_PEB_FS_KMT_IO_SIBS OK (%d checks)\n", g_pass);
    return 0;
}
