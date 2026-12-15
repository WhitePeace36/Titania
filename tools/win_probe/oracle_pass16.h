/*
 * oracle_pass16.h: Oracle Pass 16 — Dual LastStatusValue/GLE Audit, Extended NtQuery*,
 * Virtual Memory Lifecycle, KUSER_SHARED_DATA/PEB/TEB, XState, VCH/Raise & ntdll RTL
 *   p16.lsv.*  Systematic RtlGetLastNtStatus() + GetLastError() dual-audit
 *   p16.ntq.*  Extended NtQueryVirtualMemory/Sync/Section/NtQuerySystemInformation
 *   p16.vm.*   MEM_WRITE_WATCH, MEM_RESET(_UNDO), VirtualLock, FlushView, QWSEx, Offer/Discard
 *   p16.sys.*  KUSER_SHARED_DATA, PEB/TEB, XState API, VCH/Raise/CaptureContext, API-sets & RTL
 *
 * Included by errcode_oracle.c right before main(). Entry point:
 *   probe_pass16_all()
 */

#define P16_LSV_SENTINEL 0xE0165AA6u
#define P16_MISSING      0xDEADFEEDu
#define P16_N(a)         (sizeof(a) / sizeof((a)[0]))

#ifdef _MSC_VER
#define P16_NOINLINE __declspec(noinline)
#define P16_DISARM() ((void)0)
#else
#define P16_NOINLINE __attribute__((noinline))
#define P16_DISARM() (g_veh_armed = 0)
#endif

/* Portable Win8+/Win10+ constants (avoid MinGW header version drift) */
#define P16_MEM_WRITE_WATCH        0x00200000u
#define P16_WRITE_WATCH_FLAG_RESET 0x00000001u
#define P16_MEM_RESET              0x00080000u
#define P16_MEM_RESET_UNDO         0x01000000u
#define P16_SECTION_ALL_ACCESS     0x000F001Fu
#define P16_SEC_COMMIT             0x08000000u
#define P16_ALL_PROCESSOR_GROUPS   0xFFFFu

#ifdef _WIN64
#define P16_CONTEXT_ALL    0x0010001Fu
#define P16_CONTEXT_XSTATE 0x00100040u
#else
#define P16_CONTEXT_ALL    0x0001003Fu
#define P16_CONTEXT_XSTATE 0x00010040u
#endif

#define P16_XSTATE_LEGACY_SSE      1u
#define P16_XSTATE_AVX             2u
#define P16_XSTATE_MASK_LEGACY     0x3ULL
#define P16_XSTATE_MASK_AVX        0x4ULL

typedef NTSTATUS (NTAPI *fn_p16_RtlGetLastNtStatus)(void);
typedef ULONG    (NTAPI *fn_p16_RtlSetLastErrorFromStatus)(NTSTATUS);
typedef NTSTATUS (NTAPI *fn_p16_NtQueryVirtualMemory)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (NTAPI *fn_p16_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_p16_NtQueryMutant)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_p16_NtQuerySemaphore)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_p16_NtQueryIoCompletion)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_p16_NtQueryTimer)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_p16_NtCreateSection)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *,
                                                 PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS (NTAPI *fn_p16_NtExtendSection)(HANDLE, PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *fn_p16_NtClose)(HANDLE);

static void p16_seed_lsv(fn_p16_RtlSetLastErrorFromStatus pSetLsv)
{
    if (pSetLsv) pSetLsv((NTSTATUS)P16_LSV_SENTINEL);
    SetLastError(GLE_SENTINEL);
}

static void p16_fmt_lsv_val(char *dst, size_t cap, uint32_t lsv, int has_fn, const char *suf)
{
    if (!has_fn)
        snprintf(dst, cap, "lsv=NOEXP%s", suf ? suf : "");
    else if (lsv == P16_LSV_SENTINEL)
        snprintf(dst, cap, "lsv=UNCHANGED%s", suf ? suf : "");
    else
        snprintf(dst, cap, "lsv=0x%08lx%s", (unsigned long)lsv, suf ? suf : "");
}

static void p16_init_ustr(TT_UNICODE_STRING *us, const WCHAR *s)
{
    size_t n = wcslen(s);
    us->Length = (USHORT)(n * sizeof(WCHAR));
    us->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    us->Buffer = (PWSTR)s;
}

#define P16_LSV_CAPTURE(gle_v, lsv_v) do { \
    (gle_v) = GetLastError(); \
    (lsv_v) = pGetLsv ? (uint32_t)pGetLsv() : 0u; \
} while (0)

#define P16_LSV_FINISH(ret_v, gle_v, lsv_v, suf) do { \
    p16_fmt_lsv_val(_extra, sizeof(_extra), (lsv_v), pGetLsv != NULL, (suf)); \
    _ret = (uint64_t)(ret_v); \
    SetLastError(gle_v); \
} while (0)

/* ================================================================== 1. p16.lsv.* */
static P16_NOINLINE void p16_lsv_audit(void)
{
    fn_p16_RtlGetLastNtStatus pGetLsv = (fn_p16_RtlGetLastNtStatus)gpa("ntdll.dll", "RtlGetLastNtStatus");
    fn_p16_RtlSetLastErrorFromStatus pSetLsv =
        (fn_p16_RtlSetLastErrorFromStatus)gpa("ntdll.dll", "RtlSetLastWin32ErrorAndNtStatusFromNtStatus");

    DWORD pid = GetCurrentProcessId();
    WCHAR dir_path[MAX_PATH], file_path[MAX_PATH], over_path[MAX_PATH], nonpe_path[MAX_PATH];
    WCHAR miss_file[MAX_PATH], miss_dir[MAX_PATH], bad_chars[MAX_PATH];
    swprintf(dir_path,   P16_N(dir_path),   L"%ls\\tt_p16_dir_%lu",      g_tmp_dir, (unsigned long)pid);
    swprintf(file_path,  P16_N(file_path),  L"%ls\\tt_p16_file_%lu.txt", g_tmp_dir, (unsigned long)pid);
    swprintf(over_path,  P16_N(over_path),  L"%ls\\tt_p16_over_%lu.txt", g_tmp_dir, (unsigned long)pid);
    swprintf(nonpe_path, P16_N(nonpe_path), L"%ls\\tt_p16_nonpe_%lu.bin", g_tmp_dir, (unsigned long)pid);
    swprintf(miss_file,  P16_N(miss_file),  L"%ls\\tt_p16_missing_%lu.txt", g_tmp_dir, (unsigned long)pid);
    swprintf(miss_dir,   P16_N(miss_dir),   L"%ls\\tt_p16_nodir_%lu\\sub.txt", g_tmp_dir, (unsigned long)pid);
    swprintf(bad_chars,  P16_N(bad_chars),  L"%ls\\tt_p16_bad|?_%lu.txt", g_tmp_dir, (unsigned long)pid);

    CreateDirectoryW(dir_path, NULL);
    {
        HANDLE h = CreateFileW(file_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(h, "hello world", 11, &w, NULL); CloseHandle(h); }
        h = CreateFileW(over_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(h, "abc", 3, &w, NULL); CloseHandle(h); }
        h = CreateFileW(nonpe_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(h, "NOT_A_PE_FILE_1234", 18, &w, NULL); CloseHandle(h); }
    }

    /* --- 1A. CreateFileW (11 probes) --- */
    {
        HANDLE hExcl = CreateFileW(file_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

        PROBE_BEGIN("p16.lsv.cf.missing_file");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = CreateFileW(miss_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            P16_LSV_CAPTURE(g, lsv);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            P16_LSV_FINISH(h != INVALID_HANDLE_VALUE ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.cf.missing_dir");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = CreateFileW(miss_dir, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            P16_LSV_CAPTURE(g, lsv);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            P16_LSV_FINISH(h != INVALID_HANDLE_VALUE ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.cf.create_missing_dir");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = CreateFileW(miss_dir, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            P16_LSV_CAPTURE(g, lsv);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            P16_LSV_FINISH(h != INVALID_HANDLE_VALUE ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.cf.sharing_violation");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = CreateFileW(file_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            P16_LSV_CAPTURE(g, lsv);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            P16_LSV_FINISH(h != INVALID_HANDLE_VALUE ? 1u : 0u, g, lsv, "");
        PROBE_END();

        if (hExcl != INVALID_HANDLE_VALUE) CloseHandle(hExcl);

        PROBE_BEGIN("p16.lsv.cf.create_new_exists");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = CreateFileW(file_path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
            P16_LSV_CAPTURE(g, lsv);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            P16_LSV_FINISH(h != INVALID_HANDLE_VALUE ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.cf.create_always_exists");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = CreateFileW(over_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            P16_LSV_CAPTURE(g, lsv);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            P16_LSV_FINISH(h != INVALID_HANDLE_VALUE ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.cf.dir_as_file_read");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = CreateFileW(dir_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            P16_LSV_CAPTURE(g, lsv);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            P16_LSV_FINISH(h != INVALID_HANDLE_VALUE ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.cf.dir_as_file_create_new");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = CreateFileW(dir_path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
            P16_LSV_CAPTURE(g, lsv);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            P16_LSV_FINISH(h != INVALID_HANDLE_VALUE ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.cf.invalid_chars");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = CreateFileW(bad_chars, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
            P16_LSV_CAPTURE(g, lsv);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            P16_LSV_FINISH(h != INVALID_HANDLE_VALUE ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.cf.bad_disp");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = CreateFileW(file_path, GENERIC_READ, FILE_SHARE_READ, NULL, 99u, 0, NULL);
            P16_LSV_CAPTURE(g, lsv);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            P16_LSV_FINISH(h != INVALID_HANDLE_VALUE ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.cf.empty_name");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = CreateFileW(L"", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
            P16_LSV_CAPTURE(g, lsv);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            P16_LSV_FINISH(h != INVALID_HANDLE_VALUE ? 1u : 0u, g, lsv, "");
        PROBE_END();
    }

    /* --- 1B. ReadFile / WriteFile (11 probes) --- */
    {
        HANDLE hRo = CreateFileW(file_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        HANDLE hWo = CreateFileW(file_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        HANDLE pr1 = NULL, pw1 = NULL, pr2 = NULL, pw2 = NULL;
        CreatePipe(&pr1, &pw1, NULL, 0);
        if (pw1) { CloseHandle(pw1); pw1 = NULL; }
        CreatePipe(&pr2, &pw2, NULL, 0);
        if (pr2) { CloseHandle(pr2); pr2 = NULL; }

        char rbuf[16];
        DWORD nio = 0;

        PROBE_BEGIN("p16.lsv.rf.bogus_handle");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = ReadFile(g_bogus_h, rbuf, 4, &nio, NULL);
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.rf.closed_handle");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = ReadFile(g_closed_h, rbuf, 4, &nio, NULL);
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.rf.wo_access_denied");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = (hWo != INVALID_HANDLE_VALUE) ? ReadFile(hWo, rbuf, 4, &nio, NULL) : FALSE;
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.rf.broken_pipe");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = pr1 ? ReadFile(pr1, rbuf, 4, &nio, NULL) : FALSE;
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.rf.file_eof");
            DWORD g; uint32_t lsv;
            nio = 99;
            if (hRo != INVALID_HANDLE_VALUE) SetFilePointer(hRo, 0, NULL, FILE_END);
            p16_seed_lsv(pSetLsv);
            BOOL r = (hRo != INVALID_HANDLE_VALUE) ? ReadFile(hRo, rbuf, 4, &nio, NULL) : FALSE;
            P16_LSV_CAPTURE(g, lsv);
            char suf[32];
            snprintf(suf, sizeof(suf), " nr=%lu", (unsigned long)nio);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, suf);
        PROBE_END();

        PROBE_BEGIN("p16.lsv.rf.null_bytes_sync");
            DWORD g; uint32_t lsv;
            if (hRo != INVALID_HANDLE_VALUE) SetFilePointer(hRo, 0, NULL, FILE_BEGIN);
            p16_seed_lsv(pSetLsv);
            BOOL r = (hRo != INVALID_HANDLE_VALUE) ? ReadFile(hRo, rbuf, 4, NULL, NULL) : FALSE;
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.wf.bogus_handle");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = WriteFile(g_bogus_h, "a", 1, &nio, NULL);
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.wf.closed_handle");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = WriteFile(g_closed_h, "a", 1, &nio, NULL);
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.wf.ro_access_denied");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = (hRo != INVALID_HANDLE_VALUE) ? WriteFile(hRo, "a", 1, &nio, NULL) : FALSE;
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.wf.broken_pipe");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = pw2 ? WriteFile(pw2, "a", 1, &nio, NULL) : FALSE;
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.wf.null_bytes_sync");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = (hWo != INVALID_HANDLE_VALUE) ? WriteFile(hWo, "a", 1, NULL, NULL) : FALSE;
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        if (hRo != INVALID_HANDLE_VALUE) CloseHandle(hRo);
        if (hWo != INVALID_HANDLE_VALUE) CloseHandle(hWo);
        if (pr1) CloseHandle(pr1);
        if (pw2) CloseHandle(pw2);
    }

    /* --- 1C. CloseHandle (5 probes) --- */
    {
        HANDLE hDbl = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (hDbl) CloseHandle(hDbl);

        PROBE_BEGIN("p16.lsv.ch.null");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = CloseHandle(NULL);
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.ch.bogus");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = CloseHandle(g_bogus_h);
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.ch.double_close");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = CloseHandle(hDbl);
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.ch.pseudo_proc");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = CloseHandle((HANDLE)(LONG_PTR)-1);
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.ch.pseudo_thread");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = CloseHandle((HANDLE)(LONG_PTR)-2);
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();
    }

    /* --- 1D. VirtualAlloc / VirtualFree / VirtualProtect / VirtualQuery (13 probes) --- */
    {
        void *va_c = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        void *va_r = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_READWRITE);
        DWORD oldp = 0;
        MEMORY_BASIC_INFORMATION mbi;

        PROBE_BEGIN("p16.lsv.va.size0");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            void *p = VirtualAlloc(NULL, 0, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            P16_LSV_CAPTURE(g, lsv);
            if (p) VirtualFree(p, 0, MEM_RELEASE);
            P16_LSV_FINISH(p ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.va.bad_type");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            void *p = VirtualAlloc(NULL, 4096, 0x00800000u, PAGE_READWRITE);
            P16_LSV_CAPTURE(g, lsv);
            if (p) VirtualFree(p, 0, MEM_RELEASE);
            P16_LSV_FINISH(p ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.va.bad_protect");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, 0x7777u);
            P16_LSV_CAPTURE(g, lsv);
            if (p) VirtualFree(p, 0, MEM_RELEASE);
            P16_LSV_FINISH(p ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.va.zero_type");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            void *p = VirtualAlloc(NULL, 4096, 0, PAGE_READWRITE);
            P16_LSV_CAPTURE(g, lsv);
            if (p) VirtualFree(p, 0, MEM_RELEASE);
            P16_LSV_FINISH(p ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.vf.null");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = VirtualFree(NULL, 0, MEM_RELEASE);
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.vf.release_nonzero_size");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = va_c ? VirtualFree(va_c, 4096, MEM_RELEASE) : FALSE;
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.vf.bad_type");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = va_c ? VirtualFree(va_c, 0, MEM_RELEASE | MEM_DECOMMIT) : FALSE;
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.vp.uncommitted");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = va_r ? VirtualProtect(va_r, 4096, PAGE_READONLY, &oldp) : FALSE;
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.vp.bad_protect");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = va_c ? VirtualProtect(va_c, 4096, 0x7777u, &oldp) : FALSE;
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.vp.size0");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = va_c ? VirtualProtect(va_c, 0, PAGE_READONLY, &oldp) : FALSE;
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.vp.null_oldprot");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = va_c ? VirtualProtect(va_c, 4096, PAGE_READONLY, NULL) : FALSE;
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.vq.small_len");
            DWORD g; uint32_t lsv;
            memset(&mbi, 0, sizeof(mbi));
            p16_seed_lsv(pSetLsv);
            SIZE_T r = va_c ? VirtualQuery(va_c, &mbi, 4) : 0;
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH((uint64_t)r, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.vq.kernel_addr");
            DWORD g; uint32_t lsv;
            memset(&mbi, 0, sizeof(mbi));
            p16_seed_lsv(pSetLsv);
            SIZE_T r = VirtualQuery((LPCVOID)(uintptr_t)-4096, &mbi, sizeof(mbi));
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH((uint64_t)r, g, lsv, "");
        PROBE_END();

        if (va_c) VirtualFree(va_c, 0, MEM_RELEASE);
        if (va_r) VirtualFree(va_r, 0, MEM_RELEASE);
    }

    /* --- 1E. Sync Objects (12 probes) --- */
    {
        WCHAR mut_name[96], ev_name[96], sem_name[96], miss_name[96];
        swprintf(mut_name,  P16_N(mut_name),  L"Local\\tt_p16_mut_%lu",  (unsigned long)pid);
        swprintf(ev_name,   P16_N(ev_name),   L"Local\\tt_p16_ev_%lu",   (unsigned long)pid);
        swprintf(sem_name,  P16_N(sem_name),  L"Local\\tt_p16_sem_%lu",  (unsigned long)pid);
        swprintf(miss_name, P16_N(miss_name), L"Local\\tt_p16_none_%lu", (unsigned long)pid);

        HANDLE hMut = NULL;
        PROBE_BEGIN("p16.lsv.sync.create_mutex_new");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            hMut = CreateMutexW(NULL, FALSE, mut_name);
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(hMut ? 1u : 0u, g, lsv, "");
        PROBE_END();

        HANDLE hEv = CreateEventW(NULL, TRUE, FALSE, ev_name);
        HANDLE hSem = CreateSemaphoreW(NULL, 1, 4, sem_name);

        PROBE_BEGIN("p16.lsv.sync.create_mutex_exists");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = CreateMutexW(NULL, FALSE, mut_name);
            P16_LSV_CAPTURE(g, lsv);
            if (h) CloseHandle(h);
            P16_LSV_FINISH(h ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.sync.create_event_exists");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = CreateEventW(NULL, TRUE, FALSE, ev_name);
            P16_LSV_CAPTURE(g, lsv);
            if (h) CloseHandle(h);
            P16_LSV_FINISH(h ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.sync.create_sem_exists");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = CreateSemaphoreW(NULL, 1, 4, sem_name);
            P16_LSV_CAPTURE(g, lsv);
            if (h) CloseHandle(h);
            P16_LSV_FINISH(h ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.sync.create_sem_bad_max");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = CreateSemaphoreW(NULL, 0, 0, NULL);
            P16_LSV_CAPTURE(g, lsv);
            if (h) CloseHandle(h);
            P16_LSV_FINISH(h ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.sync.create_sem_init_gt_max");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = CreateSemaphoreW(NULL, 5, 2, NULL);
            P16_LSV_CAPTURE(g, lsv);
            if (h) CloseHandle(h);
            P16_LSV_FINISH(h ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.sync.cross_type_ev_on_mut");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = CreateEventW(NULL, FALSE, FALSE, mut_name);
            P16_LSV_CAPTURE(g, lsv);
            if (h) CloseHandle(h);
            P16_LSV_FINISH(h ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.sync.cross_type_mut_on_ev");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = CreateMutexW(NULL, FALSE, ev_name);
            P16_LSV_CAPTURE(g, lsv);
            if (h) CloseHandle(h);
            P16_LSV_FINISH(h ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.sync.open_mutex_missing");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = OpenMutexW(SYNCHRONIZE, FALSE, miss_name);
            P16_LSV_CAPTURE(g, lsv);
            if (h) CloseHandle(h);
            P16_LSV_FINISH(h ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.sync.open_event_missing");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = OpenEventW(SYNCHRONIZE, FALSE, miss_name);
            P16_LSV_CAPTURE(g, lsv);
            if (h) CloseHandle(h);
            P16_LSV_FINISH(h ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.sync.open_event_on_mut");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = OpenEventW(SYNCHRONIZE, FALSE, mut_name);
            P16_LSV_CAPTURE(g, lsv);
            if (h) CloseHandle(h);
            P16_LSV_FINISH(h ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.sync.invalid_backslash");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = CreateEventW(NULL, FALSE, FALSE, L"Local\\p16_bad\\sub");
            P16_LSV_CAPTURE(g, lsv);
            if (h) CloseHandle(h);
            P16_LSV_FINISH(h ? 1u : 0u, g, lsv, "");
        PROBE_END();

        if (hMut) CloseHandle(hMut);
        if (hEv)  CloseHandle(hEv);
        if (hSem) CloseHandle(hSem);
    }

    /* --- 1F. LoadLibraryW / GetProcAddress (6 probes) --- */
    {
        HMODULE hk32 = GetModuleHandleW(L"kernel32.dll");

        PROBE_BEGIN("p16.lsv.ldr.load_missing");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HMODULE m = LoadLibraryW(L"tt_p16_nonexistent_xyz.dll");
            P16_LSV_CAPTURE(g, lsv);
            if (m) FreeLibrary(m);
            P16_LSV_FINISH(m ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.ldr.load_nonpe");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HMODULE m = LoadLibraryW(nonpe_path);
            P16_LSV_CAPTURE(g, lsv);
            if (m) FreeLibrary(m);
            P16_LSV_FINISH(m ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.ldr.load_dir");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HMODULE m = LoadLibraryW(dir_path);
            P16_LSV_CAPTURE(g, lsv);
            if (m) FreeLibrary(m);
            P16_LSV_FINISH(m ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.ldr.gpa_missing");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            FARPROC p = GetProcAddress(hk32, "TtP16NoSuchExport999");
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(p ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.ldr.gpa_bad_ord");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            FARPROC p = GetProcAddress(hk32, MAKEINTRESOURCEA(65530));
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(p ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.ldr.gpa_null_mod");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            FARPROC p = GetProcAddress(NULL, "TtP16NoSuchExport999");
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(p ? 1u : 0u, g, lsv, "");
        PROBE_END();
    }

    /* --- 1G. CreateProcessW (5 probes) --- */
    {
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        WCHAR empty_cmd[4] = L"";

        PROBE_BEGIN("p16.lsv.cp.missing_exe");
            DWORD g; uint32_t lsv;
            memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
            memset(&pi, 0, sizeof(pi));
            p16_seed_lsv(pSetLsv);
            BOOL r = CreateProcessW(miss_file, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
            P16_LSV_CAPTURE(g, lsv);
            if (r) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.cp.dir_as_exe");
            DWORD g; uint32_t lsv;
            memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
            memset(&pi, 0, sizeof(pi));
            p16_seed_lsv(pSetLsv);
            BOOL r = CreateProcessW(dir_path, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
            P16_LSV_CAPTURE(g, lsv);
            if (r) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.cp.nonpe_file");
            DWORD g; uint32_t lsv;
            memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
            memset(&pi, 0, sizeof(pi));
            p16_seed_lsv(pSetLsv);
            BOOL r = CreateProcessW(nonpe_path, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
            P16_LSV_CAPTURE(g, lsv);
            if (r) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.cp.empty_cmdline");
            DWORD g; uint32_t lsv;
            memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
            memset(&pi, 0, sizeof(pi));
            empty_cmd[0] = 0;
            p16_seed_lsv(pSetLsv);
            BOOL r = CreateProcessW(NULL, empty_cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
            P16_LSV_CAPTURE(g, lsv);
            if (r) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.cp.both_null");
            DWORD g; uint32_t lsv;
            memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
            memset(&pi, 0, sizeof(pi));
            p16_seed_lsv(pSetLsv);
            BOOL r = CreateProcessW(NULL, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
            P16_LSV_CAPTURE(g, lsv);
            if (r) { TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();
    }

    /* --- 1H. Wait / ExitCode (8 probes) --- */
    {
        HANDLE hUnsig = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE hSig   = CreateEventW(NULL, TRUE, TRUE, NULL);
        HANDLE arr65[65];
        for (size_t i = 0; i < 65; i++) arr65[i] = hSig;
        DWORD ec = 0;

        PROBE_BEGIN("p16.lsv.wait.single_bogus");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            DWORD r = WaitForSingleObject(g_bogus_h, 0);
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.wait.single_timeout");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            DWORD r = hUnsig ? WaitForSingleObject(hUnsig, 0) : WAIT_FAILED;
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.wait.single_signaled");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            DWORD r = hSig ? WaitForSingleObject(hSig, 0) : WAIT_FAILED;
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.wait.multi_count0");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            DWORD r = WaitForMultipleObjects(0, arr65, FALSE, 0);
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.wait.multi_count65");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            DWORD r = WaitForMultipleObjects(65, arr65, FALSE, 0);
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.wait.multi_bogus");
            DWORD g; uint32_t lsv;
            HANDLE hb = g_bogus_h;
            p16_seed_lsv(pSetLsv);
            DWORD r = WaitForMultipleObjects(1, &hb, FALSE, 0);
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.exit.proc_bogus");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = GetExitCodeProcess(g_bogus_h, &ec);
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.exit.thread_bogus");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            BOOL r = GetExitCodeThread(g_bogus_h, &ec);
            P16_LSV_CAPTURE(g, lsv);
            P16_LSV_FINISH(r ? 1u : 0u, g, lsv, "");
        PROBE_END();

        if (hUnsig) CloseHandle(hUnsig);
        if (hSig)   CloseHandle(hSig);
    }

    /* --- 1I. OpenProcess / OpenThread (6 probes) --- */
    {
        PROBE_BEGIN("p16.lsv.op.pid0");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0);
            P16_LSV_CAPTURE(g, lsv);
            if (h) CloseHandle(h);
            P16_LSV_FINISH(h ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.op.bogus_pid");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0x7FFFFFFCu);
            P16_LSV_CAPTURE(g, lsv);
            if (h) CloseHandle(h);
            P16_LSV_FINISH(h ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.op.pid4");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = OpenProcess(PROCESS_ALL_ACCESS, FALSE, 4);
            P16_LSV_CAPTURE(g, lsv);
            if (h) CloseHandle(h);
            P16_LSV_FINISH(h ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.ot.tid0");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0);
            P16_LSV_CAPTURE(g, lsv);
            if (h) CloseHandle(h);
            P16_LSV_FINISH(h ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.ot.bogus_tid");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0x7FFFFFFCu);
            P16_LSV_CAPTURE(g, lsv);
            if (h) CloseHandle(h);
            P16_LSV_FINISH(h ? 1u : 0u, g, lsv, "");
        PROBE_END();

        PROBE_BEGIN("p16.lsv.ot.self_ok");
            DWORD g; uint32_t lsv;
            p16_seed_lsv(pSetLsv);
            HANDLE h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
            P16_LSV_CAPTURE(g, lsv);
            if (h) CloseHandle(h);
            P16_LSV_FINISH(h ? 1u : 0u, g, lsv, "");
        PROBE_END();
    }

    DeleteFileW(file_path);
    DeleteFileW(over_path);
    DeleteFileW(nonpe_path);
    RemoveDirectoryW(dir_path);
}

/* ================================================================== 2. p16.ntq.* */

typedef struct {
    PVOID  AllocationBase;
    ULONG  AllocationProtect;
    ULONG  RegionType;
    SIZE_T RegionSize;
    SIZE_T CommitSize;
    ULONG_PTR PartitionId;
    ULONG_PTR NodePreference;
} P16_MEMORY_REGION_INFO;

typedef struct {
    PVOID     VirtualAddress;
    ULONG_PTR VirtualAttributes;
} P16_MEMORY_WS_EX_INFO;

typedef struct {
    SIZE_T CommitSize;
} P16_MEMORY_SHARED_COMMIT_INFO;

typedef struct {
    PVOID  ImageBase;
    SIZE_T SizeOfImage;
    ULONG  ImageFlags;
} P16_MEMORY_IMAGE_INFO;

typedef struct {
    LONG    CurrentCount;
    BOOLEAN OwnedByCaller;
    BOOLEAN AbandonedState;
} P16_MUTANT_BASIC_INFO;

typedef struct {
    LONG CurrentCount;
    LONG MaximumCount;
} P16_SEMAPHORE_BASIC_INFO;

typedef struct {
    LONG Depth;
} P16_IOCP_BASIC_INFO;

typedef struct {
    LARGE_INTEGER RemainingTime;
    BOOLEAN       TimerState;
} P16_TIMER_BASIC_INFO;

typedef struct {
    USHORT UniqueProcessId;
    USHORT CreatorBackTraceIndex;
    UCHAR  ObjectTypeIndex;
    UCHAR  HandleAttributes;
    USHORT HandleValue;
    PVOID  Object;
    ULONG  GrantedAccess;
} P16_SYS_HANDLE_ENTRY;

typedef struct {
    ULONG NumberOfHandles;
    P16_SYS_HANDLE_ENTRY Handles[1];
} P16_SYS_HANDLE_INFO;

typedef struct {
    PVOID     Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG     GrantedAccess;
    USHORT    CreatorBackTraceIndex;
    USHORT    ObjectTypeIndex;
    ULONG     HandleAttributes;
    ULONG     Reserved;
} P16_SYS_HANDLE_EX_ENTRY;

typedef struct {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    P16_SYS_HANDLE_EX_ENTRY Handles[1];
} P16_SYS_HANDLE_EX_INFO;

typedef struct {
    ULONG ProviderSignature;
    ULONG Action;
    ULONG TableID;
    ULONG TableBufferLength;
    UCHAR TableBuffer[1];
} P16_SYS_FW_TABLE_INFO;

typedef struct {
    PVOID             ProcessId;
    TT_UNICODE_STRING ImageName;
} P16_SYS_PROC_ID_INFO;

static DWORD WINAPI p16_abandon_mutex_thread(LPVOID param)
{
    HANDLE hMut = (HANDLE)param;
    WaitForSingleObject(hMut, 2000);
    return 0; /* exit while holding mutex -> abandoned */
}

static P16_NOINLINE void p16_ntq_probes(void)
{
    fn_p16_NtQueryVirtualMemory   pQVM  = (fn_p16_NtQueryVirtualMemory)gpa("ntdll.dll", "NtQueryVirtualMemory");
    fn_p16_NtQuerySystemInformation pQSI = (fn_p16_NtQuerySystemInformation)gpa("ntdll.dll", "NtQuerySystemInformation");
    fn_p16_NtQueryMutant          pQMut = (fn_p16_NtQueryMutant)gpa("ntdll.dll", "NtQueryMutant");
    fn_p16_NtQuerySemaphore       pQSem = (fn_p16_NtQuerySemaphore)gpa("ntdll.dll", "NtQuerySemaphore");
    fn_p16_NtQueryIoCompletion    pQIoc = (fn_p16_NtQueryIoCompletion)gpa("ntdll.dll", "NtQueryIoCompletion");
    fn_p16_NtQueryTimer           pQTim = (fn_p16_NtQueryTimer)gpa("ntdll.dll", "NtQueryTimer");
    fn_p16_NtCreateSection        pCSec = (fn_p16_NtCreateSection)gpa("ntdll.dll", "NtCreateSection");
    fn_p16_NtExtendSection        pESec = (fn_p16_NtExtendSection)gpa("ntdll.dll", "NtExtendSection");
    fn_p16_NtClose                pNCls = (fn_p16_NtClose)gpa("ntdll.dll", "NtClose");

    HANDLE cur = GetCurrentProcess();
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");

    /* --- 2A. NtQueryVirtualMemory classes 3, 4, 5, 6 (18 probes) --- */
    {
        void *priv = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (priv) ((volatile unsigned char *)priv)[0] = 0x5Au;

        HANDLE hMap = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 8192, NULL);
        void *view = hMap ? MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, 8192) : NULL;
        if (view) ((volatile unsigned char *)view)[0] = 0xA5u;

        void *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
        if (unmapped) VirtualFree(unmapped, 0, MEM_RELEASE);

        /* Class 3: MemoryRegionInformation */
        PROBE_BEGIN("p16.ntq.qvm.region_private");
            if (!pQVM || !priv) { _ret = P16_MISSING; }
            else {
                P16_MEMORY_REGION_INFO ri; SIZE_T rl = 0;
                memset(&ri, 0, sizeof(ri));
                NTSTATUS st = pQVM(cur, priv, 3, &ri, sizeof(ri), &rl);
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "rl=%zu base=%d prot=0x%lx priv=%d rge=%d cge=%d",
                         (size_t)rl, ri.AllocationBase == priv, (unsigned long)ri.AllocationProtect,
                         (int)(ri.RegionType & 1u), ri.RegionSize >= 8192, ri.CommitSize >= 8192);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qvm.region_mapped");
            if (!pQVM || !view) { _ret = P16_MISSING; }
            else {
                P16_MEMORY_REGION_INFO ri; SIZE_T rl = 0;
                memset(&ri, 0, sizeof(ri));
                NTSTATUS st = pQVM(cur, view, 3, &ri, sizeof(ri), &rl);
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "rl=%zu base=%d priv=%d mdata=%d",
                         (size_t)rl, ri.AllocationBase == view,
                         (int)(ri.RegionType & 1u), (int)((ri.RegionType >> 1) & 1u));
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qvm.region_image");
            if (!pQVM || !hNtdll) { _ret = P16_MISSING; }
            else {
                P16_MEMORY_REGION_INFO ri; SIZE_T rl = 0;
                memset(&ri, 0, sizeof(ri));
                NTSTATUS st = pQVM(cur, (PVOID)hNtdll, 3, &ri, sizeof(ri), &rl);
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "rl=%zu base=%d priv=%d img=%d",
                         (size_t)rl, ri.AllocationBase == (PVOID)hNtdll,
                         (int)(ri.RegionType & 1u), (int)((ri.RegionType >> 2) & 1u));
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qvm.region_unmapped");
            if (!pQVM || !unmapped) { _ret = P16_MISSING; }
            else {
                P16_MEMORY_REGION_INFO ri; SIZE_T rl = 0xdead;
                memset(&ri, 0, sizeof(ri));
                _ret = (uint32_t)pQVM(cur, unmapped, 3, &ri, sizeof(ri), &rl);
                snprintf(_extra, sizeof(_extra), "rl=0x%zx", (size_t)rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qvm.region_small");
            if (!pQVM || !priv) { _ret = P16_MISSING; }
            else {
                uint64_t sb = 0; SIZE_T rl = 0xdead;
                _ret = (uint32_t)pQVM(cur, priv, 3, &sb, 4, &rl);
                snprintf(_extra, sizeof(_extra), "rl=%zu", (size_t)rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        /* Class 4: MemoryWorkingSetExInformation */
        PROBE_BEGIN("p16.ntq.qvm.wsex_touched");
            if (!pQVM || !priv) { _ret = P16_MISSING; }
            else {
                P16_MEMORY_WS_EX_INFO ws; SIZE_T rl = 0;
                ws.VirtualAddress = priv; ws.VirtualAttributes = 0;
                NTSTATUS st = pQVM(cur, NULL, 4, &ws, sizeof(ws), &rl);
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "rl=%zu valid=%d shared=%d",
                         (size_t)rl, (int)(ws.VirtualAttributes & 1u),
                         (int)((ws.VirtualAttributes >> 15) & 1u));
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qvm.wsex_unmapped");
            if (!pQVM || !unmapped) { _ret = P16_MISSING; }
            else {
                P16_MEMORY_WS_EX_INFO ws; SIZE_T rl = 0;
                ws.VirtualAddress = unmapped; ws.VirtualAttributes = 0xFFu;
                NTSTATUS st = pQVM(cur, NULL, 4, &ws, sizeof(ws), &rl);
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "rl=%zu valid=%d",
                         (size_t)rl, (int)(ws.VirtualAttributes & 1u));
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qvm.wsex_small");
            if (!pQVM) { _ret = P16_MISSING; }
            else {
                uint64_t sb = 0; SIZE_T rl = 0xdead;
                _ret = (uint32_t)pQVM(cur, NULL, 4, &sb, 4, &rl);
                snprintf(_extra, sizeof(_extra), "rl=%zu", (size_t)rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        /* Class 5: MemorySharedCommitInformation */
        PROBE_BEGIN("p16.ntq.qvm.shared_commit_private");
            if (!pQVM || !priv) { _ret = P16_MISSING; }
            else {
                P16_MEMORY_SHARED_COMMIT_INFO sc; SIZE_T rl = 0;
                sc.CommitSize = 0xdead;
                _ret = (uint32_t)pQVM(cur, priv, 5, &sc, sizeof(sc), &rl);
                snprintf(_extra, sizeof(_extra), "rl=%zu csz_eq0=%d", (size_t)rl, sc.CommitSize == 0);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qvm.shared_commit_mapped");
            if (!pQVM || !view) { _ret = P16_MISSING; }
            else {
                P16_MEMORY_SHARED_COMMIT_INFO sc; SIZE_T rl = 0;
                sc.CommitSize = 0;
                _ret = (uint32_t)pQVM(cur, view, 5, &sc, sizeof(sc), &rl);
                snprintf(_extra, sizeof(_extra), "rl=%zu ge4k=%d", (size_t)rl, sc.CommitSize >= 4096);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qvm.shared_commit_image");
            if (!pQVM || !hNtdll) { _ret = P16_MISSING; }
            else {
                P16_MEMORY_SHARED_COMMIT_INFO sc; SIZE_T rl = 0;
                sc.CommitSize = 0;
                _ret = (uint32_t)pQVM(cur, (PVOID)hNtdll, 5, &sc, sizeof(sc), &rl);
                snprintf(_extra, sizeof(_extra), "rl=%zu", (size_t)rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qvm.shared_commit_small");
            if (!pQVM || !view) { _ret = P16_MISSING; }
            else {
                uint64_t sb = 0; SIZE_T rl = 0xdead;
                _ret = (uint32_t)pQVM(cur, view, 5, &sb, 1, &rl);
                snprintf(_extra, sizeof(_extra), "rl=%zu", (size_t)rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        /* Class 6: MemoryImageInformation */
        PROBE_BEGIN("p16.ntq.qvm.image_ntdll");
            if (!pQVM || !hNtdll) { _ret = P16_MISSING; }
            else {
                P16_MEMORY_IMAGE_INFO ii; SIZE_T rl = 0;
                memset(&ii, 0, sizeof(ii));
                _ret = (uint32_t)pQVM(cur, (PVOID)hNtdll, 6, &ii, sizeof(ii), &rl);
                snprintf(_extra, sizeof(_extra), "rl=%zu base=%d sz_gt0=%d",
                         (size_t)rl, ii.ImageBase == (PVOID)hNtdll, ii.SizeOfImage > 0);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qvm.image_private");
            if (!pQVM || !priv) { _ret = P16_MISSING; }
            else {
                P16_MEMORY_IMAGE_INFO ii; SIZE_T rl = 0xdead;
                memset(&ii, 0, sizeof(ii));
                _ret = (uint32_t)pQVM(cur, priv, 6, &ii, sizeof(ii), &rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qvm.image_mapped");
            if (!pQVM || !view) { _ret = P16_MISSING; }
            else {
                P16_MEMORY_IMAGE_INFO ii; SIZE_T rl = 0xdead;
                memset(&ii, 0, sizeof(ii));
                _ret = (uint32_t)pQVM(cur, view, 6, &ii, sizeof(ii), &rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qvm.image_small");
            if (!pQVM || !hNtdll) { _ret = P16_MISSING; }
            else {
                uint64_t sb = 0; SIZE_T rl = 0xdead;
                _ret = (uint32_t)pQVM(cur, (PVOID)hNtdll, 6, &sb, 4, &rl);
                snprintf(_extra, sizeof(_extra), "rl=%zu", (size_t)rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        /* Probe order: bogus handle vs bad output buffer */
        PROBE_BEGIN("p16.ntq.qvm.prec_bogus_h_bad_buf");
            if (!pQVM || !priv) { _ret = P16_MISSING; }
            else {
                SIZE_T rl = 0;
                _ret = (uint32_t)pQVM(g_bogus_h, priv, 3, (PVOID)(uintptr_t)0x10, sizeof(P16_MEMORY_REGION_INFO), &rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qvm.prec_curproc_bad_buf");
            if (!pQVM || !priv) { _ret = P16_MISSING; }
            else {
                SIZE_T rl = 0;
                _ret = (uint32_t)pQVM(cur, priv, 3, (PVOID)(uintptr_t)0x10, sizeof(P16_MEMORY_REGION_INFO), &rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (view) UnmapViewOfFile(view);
        if (hMap) CloseHandle(hMap);
        if (priv) VirtualFree(priv, 0, MEM_RELEASE);
    }

    /* --- 2B. NtQueryMutant / Semaphore / IoCompletion / Timer / NtExtendSection (22 probes) --- */
    {
        HANDLE hMut = CreateMutexW(NULL, FALSE, NULL);
        P16_MUTANT_BASIC_INFO mi;
        ULONG rl = 0;

        PROBE_BEGIN("p16.ntq.mutant.unowned");
            if (!pQMut || !hMut) { _ret = P16_MISSING; }
            else {
                memset(&mi, 0, sizeof(mi)); rl = 0;
                _ret = (uint32_t)pQMut(hMut, 0, &mi, sizeof(mi), &rl);
                snprintf(_extra, sizeof(_extra), "rl=%lu cnt=%ld own=%d ab=%d",
                         (unsigned long)rl, (long)mi.CurrentCount, (int)mi.OwnedByCaller, (int)mi.AbandonedState);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hMut) WaitForSingleObject(hMut, 2000);
        PROBE_BEGIN("p16.ntq.mutant.owned");
            if (!pQMut || !hMut) { _ret = P16_MISSING; }
            else {
                memset(&mi, 0, sizeof(mi)); rl = 0;
                _ret = (uint32_t)pQMut(hMut, 0, &mi, sizeof(mi), &rl);
                snprintf(_extra, sizeof(_extra), "rl=%lu cnt=%ld own=%d ab=%d",
                         (unsigned long)rl, (long)mi.CurrentCount, (int)mi.OwnedByCaller, (int)mi.AbandonedState);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hMut) WaitForSingleObject(hMut, 2000);
        PROBE_BEGIN("p16.ntq.mutant.recursive");
            if (!pQMut || !hMut) { _ret = P16_MISSING; }
            else {
                memset(&mi, 0, sizeof(mi)); rl = 0;
                _ret = (uint32_t)pQMut(hMut, 0, &mi, sizeof(mi), &rl);
                snprintf(_extra, sizeof(_extra), "rl=%lu cnt=%ld own=%d ab=%d",
                         (unsigned long)rl, (long)mi.CurrentCount, (int)mi.OwnedByCaller, (int)mi.AbandonedState);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hMut) { ReleaseMutex(hMut); ReleaseMutex(hMut); }

        /* Abandoned mutant: worker acquires & exits without release; query before re-acquire */
        {
            HANDLE hAb = CreateMutexW(NULL, FALSE, NULL);
            HANDLE hTh = hAb ? CreateThread(NULL, 0, p16_abandon_mutex_thread, hAb, 0, NULL) : NULL;
            if (hTh) { WaitForSingleObject(hTh, 2000); CloseHandle(hTh); }

            PROBE_BEGIN("p16.ntq.mutant.abandoned");
                if (!pQMut || !hAb) { _ret = P16_MISSING; }
                else {
                    memset(&mi, 0, sizeof(mi)); rl = 0;
                    _ret = (uint32_t)pQMut(hAb, 0, &mi, sizeof(mi), &rl);
                    DWORD w = WaitForSingleObject(hAb, 0);
                    if (w == WAIT_ABANDONED || w == WAIT_OBJECT_0) ReleaseMutex(hAb);
                    snprintf(_extra, sizeof(_extra), "cnt=%ld own=%d ab=%d w=0x%lx",
                             (long)mi.CurrentCount, (int)mi.OwnedByCaller, (int)mi.AbandonedState, (unsigned long)w);
                }
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            if (hAb) CloseHandle(hAb);
        }

        PROBE_BEGIN("p16.ntq.mutant.small_buf");
            if (!pQMut || !hMut) { _ret = P16_MISSING; }
            else {
                uint64_t sb = 0; rl = 0xdead;
                _ret = (uint32_t)pQMut(hMut, 0, &sb, 4, &rl);
                snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.mutant.bad_handle");
            if (!pQMut) { _ret = P16_MISSING; }
            else {
                memset(&mi, 0, sizeof(mi)); rl = 0;
                _ret = (uint32_t)pQMut(g_bogus_h, 0, &mi, sizeof(mi), &rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hMut) CloseHandle(hMut);
    }

    {
        HANDLE hSem = CreateSemaphoreW(NULL, 2, 5, NULL);
        P16_SEMAPHORE_BASIC_INFO si;
        ULONG rl = 0;

        PROBE_BEGIN("p16.ntq.sem.initial");
            if (!pQSem || !hSem) { _ret = P16_MISSING; }
            else {
                memset(&si, 0, sizeof(si)); rl = 0;
                _ret = (uint32_t)pQSem(hSem, 0, &si, sizeof(si), &rl);
                snprintf(_extra, sizeof(_extra), "rl=%lu cur=%ld max=%ld",
                         (unsigned long)rl, (long)si.CurrentCount, (long)si.MaximumCount);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hSem) { WaitForSingleObject(hSem, 2000); ReleaseSemaphore(hSem, 3, NULL); }
        PROBE_BEGIN("p16.ntq.sem.after_wait_rel");
            if (!pQSem || !hSem) { _ret = P16_MISSING; }
            else {
                memset(&si, 0, sizeof(si)); rl = 0;
                _ret = (uint32_t)pQSem(hSem, 0, &si, sizeof(si), &rl);
                snprintf(_extra, sizeof(_extra), "rl=%lu cur=%ld max=%ld",
                         (unsigned long)rl, (long)si.CurrentCount, (long)si.MaximumCount);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.sem.small_buf");
            if (!pQSem || !hSem) { _ret = P16_MISSING; }
            else {
                uint64_t sb = 0; rl = 0xdead;
                _ret = (uint32_t)pQSem(hSem, 0, &sb, 4, &rl);
                snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.sem.bad_handle");
            if (!pQSem) { _ret = P16_MISSING; }
            else {
                memset(&si, 0, sizeof(si)); rl = 0;
                _ret = (uint32_t)pQSem(g_bogus_h, 0, &si, sizeof(si), &rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hSem) CloseHandle(hSem);
    }

    {
        HANDLE hIocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        P16_IOCP_BASIC_INFO ii;
        ULONG rl = 0;

        PROBE_BEGIN("p16.ntq.iocp.depth_0");
            if (!pQIoc || !hIocp) { _ret = P16_MISSING; }
            else {
                ii.Depth = -1; rl = 0;
                _ret = (uint32_t)pQIoc(hIocp, 0, &ii, sizeof(ii), &rl);
                snprintf(_extra, sizeof(_extra), "rl=%lu depth=%ld", (unsigned long)rl, (long)ii.Depth);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hIocp) {
            PostQueuedCompletionStatus(hIocp, 1, 0x11, NULL);
            PostQueuedCompletionStatus(hIocp, 2, 0x22, NULL);
        }
        PROBE_BEGIN("p16.ntq.iocp.depth_2");
            if (!pQIoc || !hIocp) { _ret = P16_MISSING; }
            else {
                ii.Depth = -1; rl = 0;
                _ret = (uint32_t)pQIoc(hIocp, 0, &ii, sizeof(ii), &rl);
                snprintf(_extra, sizeof(_extra), "rl=%lu depth=%ld", (unsigned long)rl, (long)ii.Depth);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hIocp) {
            DWORD nb = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
            GetQueuedCompletionStatus(hIocp, &nb, &key, &ov, 1000);
        }
        PROBE_BEGIN("p16.ntq.iocp.depth_1");
            if (!pQIoc || !hIocp) { _ret = P16_MISSING; }
            else {
                ii.Depth = -1; rl = 0;
                _ret = (uint32_t)pQIoc(hIocp, 0, &ii, sizeof(ii), &rl);
                snprintf(_extra, sizeof(_extra), "rl=%lu depth=%ld", (unsigned long)rl, (long)ii.Depth);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.iocp.small_buf");
            if (!pQIoc || !hIocp) { _ret = P16_MISSING; }
            else {
                uint64_t sb = 0; rl = 0xdead;
                _ret = (uint32_t)pQIoc(hIocp, 0, &sb, 2, &rl);
                snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hIocp) CloseHandle(hIocp);
    }

    {
        HANDLE hTim = CreateWaitableTimerW(NULL, TRUE, NULL);
        P16_TIMER_BASIC_INFO ti;
        ULONG rl = 0;

        PROBE_BEGIN("p16.ntq.timer.unsignaled");
            if (!pQTim || !hTim) { _ret = P16_MISSING; }
            else {
                memset(&ti, 0, sizeof(ti)); rl = 0;
                _ret = (uint32_t)pQTim(hTim, 0, &ti, sizeof(ti), &rl);
                snprintf(_extra, sizeof(_extra), "rl=%lu state=%d", (unsigned long)rl, (int)ti.TimerState);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.timer.pending");
            if (!pQTim || !hTim) { _ret = P16_MISSING; }
            else {
                LARGE_INTEGER due; due.QuadPart = -50000000LL; /* 5s relative */
                SetWaitableTimer(hTim, &due, 0, NULL, NULL, FALSE);
                memset(&ti, 0, sizeof(ti)); rl = 0;
                _ret = (uint32_t)pQTim(hTim, 0, &ti, sizeof(ti), &rl);
                CancelWaitableTimer(hTim);
                snprintf(_extra, sizeof(_extra), "rl=%lu state=%d rem_gt0=%d",
                         (unsigned long)rl, (int)ti.TimerState, ti.RemainingTime.QuadPart > 0);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.timer.signaled");
            if (!pQTim || !hTim) { _ret = P16_MISSING; }
            else {
                LARGE_INTEGER due; due.QuadPart = -10000LL; /* 1ms relative */
                SetWaitableTimer(hTim, &due, 0, NULL, NULL, FALSE);
                WaitForSingleObject(hTim, 2000);
                memset(&ti, 0, sizeof(ti)); rl = 0;
                _ret = (uint32_t)pQTim(hTim, 0, &ti, sizeof(ti), &rl);
                snprintf(_extra, sizeof(_extra), "rl=%lu state=%d", (unsigned long)rl, (int)ti.TimerState);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.timer.small_buf");
            if (!pQTim || !hTim) { _ret = P16_MISSING; }
            else {
                uint64_t sb = 0; rl = 0xdead;
                _ret = (uint32_t)pQTim(hTim, 0, &sb, 4, &rl);
                snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hTim) CloseHandle(hTim);
    }

    /* NtExtendSection (4 probes) */
    {
        HANDLE hSec = NULL;
        LARGE_INTEGER init_sz; init_sz.QuadPart = 4096;
        if (pCSec) pCSec(&hSec, P16_SECTION_ALL_ACCESS, NULL, &init_sz, PAGE_READWRITE, P16_SEC_COMMIT, NULL);

        PROBE_BEGIN("p16.ntq.section.extend_grow");
            if (!pESec || !hSec) { _ret = P16_MISSING; }
            else {
                LARGE_INTEGER ns; ns.QuadPart = 65536;
                _ret = (uint32_t)pESec(hSec, &ns);
                snprintf(_extra, sizeof(_extra), "sz=%lld", (long long)ns.QuadPart);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.section.extend_shrink");
            if (!pESec || !hSec) { _ret = P16_MISSING; }
            else {
                LARGE_INTEGER ns; ns.QuadPart = 4096;
                _ret = (uint32_t)pESec(hSec, &ns);
                snprintf(_extra, sizeof(_extra), "sz=%lld", (long long)ns.QuadPart);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hSec && pNCls) pNCls(hSec);

        {
            WCHAR sfile[MAX_PATH];
            swprintf(sfile, P16_N(sfile), L"%ls\\tt_p16_sec_%lu.bin", g_tmp_dir, (unsigned long)GetCurrentProcessId());
            HANDLE hf = CreateFileW(sfile, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(hf, "0123456789abcdef", 16, &w, NULL); }
            HANDLE hFSec = NULL;
            LARGE_INTEGER fsz; fsz.QuadPart = 4096;
            if (pCSec && hf != INVALID_HANDLE_VALUE)
                pCSec(&hFSec, P16_SECTION_ALL_ACCESS, NULL, &fsz, PAGE_READWRITE, P16_SEC_COMMIT, hf);

            PROBE_BEGIN("p16.ntq.section.extend_file");
                if (!pESec || !hFSec) { _ret = P16_MISSING; }
                else {
                    LARGE_INTEGER ns; ns.QuadPart = 8192;
                    _ret = (uint32_t)pESec(hFSec, &ns);
                    LARGE_INTEGER cur_fsz; cur_fsz.QuadPart = 0;
                    GetFileSizeEx(hf, &cur_fsz);
                    snprintf(_extra, sizeof(_extra), "sz=%lld fsz=%lld",
                             (long long)ns.QuadPart, (long long)cur_fsz.QuadPart);
                }
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            if (hFSec && pNCls) pNCls(hFSec);
            if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
            DeleteFileW(sfile);
        }

        PROBE_BEGIN("p16.ntq.section.extend_bad_h");
            if (!pESec) { _ret = P16_MISSING; }
            else {
                LARGE_INTEGER ns; ns.QuadPart = 8192;
                _ret = (uint32_t)pESec(g_bogus_h, &ns);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    }

    /* --- 2C. NtQuerySystemInformation extended classes (18 probes) --- */
    {
        unsigned char buf[16384];
        ULONG rl = 0;

        PROBE_BEGIN("p16.ntq.qsi.tod_3");
            if (!pQSI) { _ret = P16_MISSING; }
            else {
                int64_t tod[6]; memset(tod, 0, sizeof(tod)); rl = 0;
                _ret = (uint32_t)pQSI(3, tod, sizeof(tod), &rl);
                snprintf(_extra, sizeof(_extra), "rl=%lu boot_gt0=%d cur_ge=%d",
                         (unsigned long)rl, tod[0] > 0, tod[1] >= tod[0]);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qsi.tod_3_small");
            if (!pQSI) { _ret = P16_MISSING; }
            else {
                uint64_t sb = 0; rl = 0xdead;
                _ret = (uint32_t)pQSI(3, &sb, 4, &rl);
                snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qsi.procperf_8");
            if (!pQSI) { _ret = P16_MISSING; }
            else {
                memset(buf, 0, sizeof(buf)); rl = 0;
                _ret = (uint32_t)pQSI(8, buf, sizeof(buf), &rl);
                snprintf(_extra, sizeof(_extra), "mult48=%d", (rl > 0 && (rl % 48u) == 0));
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qsi.procperf_8_small");
            if (!pQSI) { _ret = P16_MISSING; }
            else {
                uint64_t sb = 0; rl = 0xdead;
                _ret = (uint32_t)pQSI(8, &sb, 4, &rl);
                snprintf(_extra, sizeof(_extra), "rl_gt0=%d", rl > 0 && rl != 0xdead);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qsi.handles_16_small");
            if (!pQSI) { _ret = P16_MISSING; }
            else {
                uint64_t sb = 0; rl = 0;
                _ret = (uint32_t)pQSI(16, &sb, 4, &rl);
                snprintf(_extra, sizeof(_extra), "rl_gt0=%d", rl > 0);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qsi.handles_16_full");
            if (!pQSI) { _ret = P16_MISSING; }
            else {
                ULONG cap = 256u * 1024u;
                unsigned char *hb = NULL;
                NTSTATUS st = (NTSTATUS)0xC0000004u;
                for (int tries = 0; tries < 8 && cap <= 32u * 1024u * 1024u; tries++) {
                    free(hb);
                    hb = (unsigned char *)malloc(cap);
                    if (!hb) break;
                    rl = 0;
                    st = pQSI(16, hb, cap, &rl);
                    if (st != (NTSTATUS)0xC0000004u) break;
                    cap = (rl > cap) ? (rl + 65536u) : (cap * 2u);
                }
                ULONG cnt = (st == 0 && hb) ? ((const P16_SYS_HANDLE_INFO *)hb)->NumberOfHandles : 0;
                free(hb);
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "cnt_gt0=%d", cnt > 0);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qsi.exthandles_64_small");
            if (!pQSI) { _ret = P16_MISSING; }
            else {
                uint64_t sb = 0; rl = 0;
                _ret = (uint32_t)pQSI(64, &sb, 4, &rl);
                snprintf(_extra, sizeof(_extra), "rl_gt0=%d", rl > 0);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qsi.exthandles_64_self");
            if (!pQSI) { _ret = P16_MISSING; }
            else {
                HANDLE hMark = CreateEventW(NULL, FALSE, FALSE, NULL);
                ULONG cap = 512u * 1024u;
                unsigned char *hb = NULL;
                NTSTATUS st = (NTSTATUS)0xC0000004u;
                for (int tries = 0; tries < 8 && cap <= 64u * 1024u * 1024u; tries++) {
                    free(hb);
                    hb = (unsigned char *)malloc(cap);
                    if (!hb) break;
                    rl = 0;
                    st = pQSI(64, hb, cap, &rl);
                    if (st != (NTSTATUS)0xC0000004u) break;
                    cap = (rl > cap) ? (rl + 131072u) : (cap * 2u);
                }
                int found = 0;
                ULONG_PTR cnt = 0;
                if (st == 0 && hb && hMark) {
                    const P16_SYS_HANDLE_EX_INFO *hi = (const P16_SYS_HANDLE_EX_INFO *)hb;
                    cnt = hi->NumberOfHandles;
                    ULONG_PTR my_pid = (ULONG_PTR)GetCurrentProcessId();
                    ULONG_PTR want_h = (ULONG_PTR)hMark;
                    for (ULONG_PTR i = 0; i < cnt; i++) {
                        if (hi->Handles[i].UniqueProcessId == my_pid &&
                            hi->Handles[i].HandleValue == want_h) {
                            found = 1;
                            break;
                        }
                    }
                }
                free(hb);
                if (hMark) CloseHandle(hMark);
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "cnt_gt0=%d self_found=%d", cnt > 0, found);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qsi.interrupt_23");
            if (!pQSI) { _ret = P16_MISSING; }
            else {
                memset(buf, 0, sizeof(buf)); rl = 0;
                _ret = (uint32_t)pQSI(23, buf, sizeof(buf), &rl);
                snprintf(_extra, sizeof(_extra), "mult24=%d", (rl > 0 && (rl % 24u) == 0));
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qsi.exception_33");
            if (!pQSI) { _ret = P16_MISSING; }
            else {
                ULONG exi[4]; memset(exi, 0, sizeof(exi)); rl = 0;
                _ret = (uint32_t)pQSI(33, exi, sizeof(exi), &rl);
                snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qsi.fwtable_76_rsmb");
            if (!pQSI) { _ret = P16_MISSING; }
            else {
                memset(buf, 0, 256);
                P16_SYS_FW_TABLE_INFO *fw = (P16_SYS_FW_TABLE_INFO *)buf;
                fw->ProviderSignature = 0x52534D42u; /* 'RSMB' */
                fw->Action = 0; /* Enumerate */
                fw->TableID = 0;
                fw->TableBufferLength = 256u - 16u;
                rl = 0;
                _ret = (uint32_t)pQSI(76, fw, 256, &rl);
                snprintf(_extra, sizeof(_extra), "tbl_gt0=%d", fw->TableBufferLength > 0);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qsi.fwtable_76_bogus");
            if (!pQSI) { _ret = P16_MISSING; }
            else {
                memset(buf, 0, 64);
                P16_SYS_FW_TABLE_INFO *fw = (P16_SYS_FW_TABLE_INFO *)buf;
                fw->ProviderSignature = 0x5A5A5A5Au; /* 'ZZZZ' */
                fw->Action = 0;
                fw->TableBufferLength = 64u - 16u;
                rl = 0;
                _ret = (uint32_t)pQSI(76, fw, 64, &rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qsi.procid_88_self");
            if (!pQSI) { _ret = P16_MISSING; }
            else {
                P16_SYS_PROC_ID_INFO pi;
                memset(&pi, 0, sizeof(pi));
                pi.ProcessId = (PVOID)(uintptr_t)GetCurrentProcessId();
                rl = 0;
                NTSTATUS st1 = pQSI(88, &pi, sizeof(pi), &rl);
                int need_gt0 = pi.ImageName.MaximumLength > 0;
                NTSTATUS st2 = st1;
                int len_gt0 = 0;
                if (st1 == (NTSTATUS)0xC0000004u && pi.ImageName.MaximumLength > 0) {
                    WCHAR *ib = (WCHAR *)calloc(1, pi.ImageName.MaximumLength + 4u);
                    if (ib) {
                        pi.ImageName.Buffer = ib;
                        st2 = pQSI(88, &pi, sizeof(pi), &rl);
                        len_gt0 = (st2 == 0 && pi.ImageName.Length > 0);
                        free(ib);
                    }
                }
                _ret = (uint32_t)st2;
                snprintf(_extra, sizeof(_extra), "st1=0x%08lx need=%d len=%d",
                         (unsigned long)(uint32_t)st1, need_gt0, len_gt0);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qsi.procid_88_bogus");
            if (!pQSI) { _ret = P16_MISSING; }
            else {
                WCHAR ib[256];
                P16_SYS_PROC_ID_INFO pi;
                memset(&pi, 0, sizeof(pi));
                pi.ProcessId = (PVOID)(uintptr_t)0x7FFFFFFCu;
                pi.ImageName.MaximumLength = sizeof(ib);
                pi.ImageName.Buffer = ib;
                rl = 0;
                _ret = (uint32_t)pQSI(88, &pi, sizeof(pi), &rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qsi.procid_88_small");
            if (!pQSI) { _ret = P16_MISSING; }
            else {
                uint64_t sb = 0; rl = 0xdead;
                _ret = (uint32_t)pQSI(88, &sb, 4, &rl);
                snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qsi.dtzi_102");
            if (!pQSI) { _ret = P16_MISSING; }
            else {
                unsigned char dtzi[432]; memset(dtzi, 0, sizeof(dtzi)); rl = 0;
                _ret = (uint32_t)pQSI(102, dtzi, sizeof(dtzi), &rl);
                snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qsi.lpiex_107");
            if (!pQSI) { _ret = P16_MISSING; }
            else {
                memset(buf, 0, sizeof(buf)); rl = 0;
                NTSTATUS st = pQSI(107, buf, sizeof(buf), &rl);
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "rl_gt0=%d", rl > 0);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.ntq.qsi.kdbgex_149");
            if (!pQSI) { _ret = P16_MISSING; }
            else {
                unsigned char kdb[3] = { 0xFF, 0xFF, 0xFF }; rl = 0;
                _ret = (uint32_t)pQSI(149, kdb, sizeof(kdb), &rl);
                int ok_bool = (kdb[0] <= 1 && kdb[1] <= 1 && kdb[2] <= 1);
                snprintf(_extra, sizeof(_extra), "rl=%lu bool=%d pres=%d",
                         (unsigned long)rl, ok_bool, (int)kdb[2]);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    }
}

/* ================================================================== 3. p16.vm.* */

typedef struct {
    PVOID  VirtualAddress;
    SIZE_T NumberOfBytes;
} P16_WIN32_MEM_RANGE;

typedef struct {
    PVOID     VirtualAddress;
    ULONG_PTR VirtualAttributes;
} P16_PSAPI_WS_EX_INFO;

static P16_NOINLINE void p16_vm_probes(void)
{
    typedef UINT  (WINAPI *fn_GetWriteWatch)(DWORD, PVOID, SIZE_T, PVOID *, ULONG_PTR *, LPDWORD);
    typedef UINT  (WINAPI *fn_ResetWriteWatch)(LPVOID, SIZE_T);
    typedef BOOL  (WINAPI *fn_QueryWorkingSetEx)(HANDLE, PVOID, DWORD);
    typedef BOOL  (WINAPI *fn_PrefetchVirtualMemory)(HANDLE, ULONG_PTR, P16_WIN32_MEM_RANGE *, ULONG);
    typedef DWORD (WINAPI *fn_OfferVirtualMemory)(PVOID, SIZE_T, DWORD);
    typedef DWORD (WINAPI *fn_ReclaimVirtualMemory)(const void *, SIZE_T);
    typedef DWORD (WINAPI *fn_DiscardVirtualMemory)(PVOID, SIZE_T);
    typedef HANDLE (WINAPI *fn_CreateMemNotify)(DWORD);
    typedef BOOL  (WINAPI *fn_QueryMemNotify)(HANDLE, PBOOL);

    fn_GetWriteWatch         pGWW   = (fn_GetWriteWatch)gpa("kernel32.dll", "GetWriteWatch");
    fn_ResetWriteWatch       pRWW   = (fn_ResetWriteWatch)gpa("kernel32.dll", "ResetWriteWatch");
    fn_QueryWorkingSetEx     pQWSE  = (fn_QueryWorkingSetEx)gpa("kernel32.dll", "K32QueryWorkingSetEx");
    if (!pQWSE)              pQWSE  = (fn_QueryWorkingSetEx)gpa("psapi.dll", "QueryWorkingSetEx");
    fn_PrefetchVirtualMemory pPref  = (fn_PrefetchVirtualMemory)gpa("kernel32.dll", "PrefetchVirtualMemory");
    fn_OfferVirtualMemory    pOffer = (fn_OfferVirtualMemory)gpa("kernel32.dll", "OfferVirtualMemory");
    fn_ReclaimVirtualMemory  pRecl  = (fn_ReclaimVirtualMemory)gpa("kernel32.dll", "ReclaimVirtualMemory");
    fn_DiscardVirtualMemory  pDisc  = (fn_DiscardVirtualMemory)gpa("kernel32.dll", "DiscardVirtualMemory");
    fn_CreateMemNotify       pCMN   = (fn_CreateMemNotify)gpa("kernel32.dll", "CreateMemoryResourceNotification");
    fn_QueryMemNotify        pQMN   = (fn_QueryMemNotify)gpa("kernel32.dll", "QueryMemoryResourceNotification");

    HANDLE cur = GetCurrentProcess();
    void *norm = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *resv = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_READWRITE);

    /* --- 3A. MEM_WRITE_WATCH (9 probes) --- */
    {
        unsigned char *ww = (unsigned char *)VirtualAlloc(
            NULL, 4u * 4096u, MEM_COMMIT | MEM_RESERVE | P16_MEM_WRITE_WATCH, PAGE_READWRITE);

        PROBE_BEGIN("p16.vm.ww.alloc");
            _ret = ww ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.ww.initial_empty");
            if (!pGWW || !ww) { _ret = P16_MISSING; }
            else {
                PVOID addrs[8]; ULONG_PTR cnt = 8; DWORD gran = 0;
                UINT rc = pGWW(0, ww, 4u * 4096u, addrs, &cnt, &gran);
                _ret = rc;
                snprintf(_extra, sizeof(_extra), "cnt=%zu gran=%lu", (size_t)cnt, (unsigned long)gran);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (ww) {
            ((volatile unsigned char *)ww)[0] = 0x11;
            ((volatile unsigned char *)ww)[2 * 4096] = 0x22;
        }
        PROBE_BEGIN("p16.vm.ww.write_two_pages");
            if (!pGWW || !ww) { _ret = P16_MISSING; }
            else {
                PVOID addrs[8]; ULONG_PTR cnt = 8; DWORD gran = 0;
                UINT rc = pGWW(0, ww, 4u * 4096u, addrs, &cnt, &gran);
                int m = (cnt == 2 && addrs[0] == (PVOID)ww && addrs[1] == (PVOID)(ww + 2 * 4096));
                _ret = rc;
                snprintf(_extra, sizeof(_extra), "cnt=%zu match=%d", (size_t)cnt, m);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.ww.still_dirty");
            if (!pGWW || !ww) { _ret = P16_MISSING; }
            else {
                PVOID addrs[8]; ULONG_PTR cnt = 8; DWORD gran = 0;
                UINT rc = pGWW(0, ww, 4u * 4096u, addrs, &cnt, &gran);
                _ret = rc;
                snprintf(_extra, sizeof(_extra), "cnt=%zu", (size_t)cnt);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.ww.partial_count");
            if (!pGWW || !ww) { _ret = P16_MISSING; }
            else {
                PVOID addrs[1]; ULONG_PTR cnt = 1; DWORD gran = 0;
                UINT rc = pGWW(0, ww, 4u * 4096u, addrs, &cnt, &gran);
                _ret = rc;
                snprintf(_extra, sizeof(_extra), "cnt=%zu first=%d", (size_t)cnt, addrs[0] == (PVOID)ww);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.ww.flag_reset");
            if (!pGWW || !ww) { _ret = P16_MISSING; }
            else {
                PVOID addrs[8]; ULONG_PTR cnt1 = 8, cnt2 = 8; DWORD gran = 0;
                UINT rc1 = pGWW(P16_WRITE_WATCH_FLAG_RESET, ww, 4u * 4096u, addrs, &cnt1, &gran);
                UINT rc2 = pGWW(0, ww, 4u * 4096u, addrs, &cnt2, &gran);
                _ret = (rc1 == 0 && rc2 == 0) ? 0u : 1u;
                snprintf(_extra, sizeof(_extra), "c1=%zu c2=%zu", (size_t)cnt1, (size_t)cnt2);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.ww.reset_api");
            if (!pGWW || !pRWW || !ww) { _ret = P16_MISSING; }
            else {
                ((volatile unsigned char *)ww)[4096] = 0x33;
                UINT r1 = pRWW(ww, 4u * 4096u);
                PVOID addrs[8]; ULONG_PTR cnt = 8; DWORD gran = 0;
                UINT r2 = pGWW(0, ww, 4u * 4096u, addrs, &cnt, &gran);
                _ret = (r1 == 0 && r2 == 0) ? 0u : 1u;
                snprintf(_extra, sizeof(_extra), "cnt=%zu", (size_t)cnt);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.ww.non_watch_err");
            if (!pGWW || !norm) { _ret = P16_MISSING; SetLastError(GLE_SENTINEL); }
            else {
                PVOID addrs[4]; ULONG_PTR cnt = 4; DWORD gran = 0;
                _ret = pGWW(0, norm, 4096, addrs, &cnt, &gran);
            }
        PROBE_END();

        PROBE_BEGIN("p16.vm.ww.reset_non_watch_err");
            if (!pRWW || !norm) { _ret = P16_MISSING; SetLastError(GLE_SENTINEL); }
            else {
                _ret = pRWW(norm, 4096);
            }
        PROBE_END();

        if (ww) VirtualFree(ww, 0, MEM_RELEASE);
    }

    /* --- 3B. MEM_RESET & MEM_RESET_UNDO (6 probes) --- */
    {
        void *rp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (rp) ((volatile DWORD *)rp)[0] = 0xCAFEBABEu;

        PROBE_BEGIN("p16.vm.reset.basic");
            void *r = rp ? VirtualAlloc(rp, 4096, P16_MEM_RESET, PAGE_READWRITE) : NULL;
            _ret = (r == rp && r != NULL) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.reset.vq_unchanged");
            MEMORY_BASIC_INFORMATION mbi; memset(&mbi, 0, sizeof(mbi));
            SIZE_T q = rp ? VirtualQuery(rp, &mbi, sizeof(mbi)) : 0;
            _ret = (q > 0 && mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READWRITE) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "st=0x%lx pr=0x%lx",
                     (unsigned long)mbi.State, (unsigned long)mbi.Protect);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.reset.prot_preserved");
            DWORD oldp = 0;
            if (rp) VirtualProtect(rp, 4096, PAGE_READONLY, &oldp);
            void *r = rp ? VirtualAlloc(rp, 4096, P16_MEM_RESET, PAGE_NOACCESS) : NULL;
            MEMORY_BASIC_INFORMATION mbi; memset(&mbi, 0, sizeof(mbi));
            if (rp) VirtualQuery(rp, &mbi, sizeof(mbi));
            if (rp) VirtualProtect(rp, 4096, PAGE_READWRITE, &oldp);
            _ret = (r == rp && mbi.Protect == PAGE_READONLY) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "pr=0x%lx", (unsigned long)mbi.Protect);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.reset.undo");
            void *r = rp ? VirtualAlloc(rp, 4096, P16_MEM_RESET_UNDO, PAGE_READWRITE) : NULL;
            _ret = (r == rp && r != NULL) ? 1u : 0u;
            if (_ret) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.reset.reserved_fail");
            void *r = resv ? VirtualAlloc(resv, 4096, P16_MEM_RESET, PAGE_READWRITE) : NULL;
            _ret = r ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p16.vm.reset.with_commit_fail");
            void *r = rp ? VirtualAlloc(rp, 4096, P16_MEM_RESET | MEM_COMMIT, PAGE_READWRITE) : NULL;
            _ret = r ? 1u : 0u;
        PROBE_END();

        if (rp) VirtualFree(rp, 0, MEM_RELEASE);
    }

    /* --- 3C. VirtualLock / VirtualUnlock (5 probes) --- */
    {
        PROBE_BEGIN("p16.vm.lock.committed");
            BOOL r = norm ? VirtualLock(norm, 4096) : FALSE;
            _ret = r ? 1u : 0u;
            if (r) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.lock.unlock_ok");
            BOOL r = norm ? VirtualUnlock(norm, 4096) : FALSE;
            _ret = r ? 1u : 0u;
            if (r) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.lock.unlock_not_locked");
            BOOL r = norm ? VirtualUnlock(norm, 4096) : FALSE;
            _ret = r ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p16.vm.lock.reserved_fail");
            BOOL r = resv ? VirtualLock(resv, 4096) : FALSE;
            _ret = r ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p16.vm.lock.size0_fail");
            BOOL r = norm ? VirtualLock(norm, 0) : FALSE;
            _ret = r ? 1u : 0u;
        PROBE_END();
    }

    /* --- 3D. FlushViewOfFile (6 probes) --- */
    {
        WCHAR fpath[MAX_PATH];
        swprintf(fpath, P16_N(fpath), L"%ls\\tt_p16_fl_%lu.bin", g_tmp_dir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            unsigned char z[4096]; memset(z, 0x41, sizeof(z));
            DWORD w = 0; WriteFile(hf, z, sizeof(z), &w, NULL);
        }
        HANDLE hmF = (hf != INVALID_HANDLE_VALUE) ? CreateFileMappingW(hf, NULL, PAGE_READWRITE, 0, 4096, NULL) : NULL;
        void *vF = hmF ? MapViewOfFile(hmF, FILE_MAP_ALL_ACCESS, 0, 0, 4096) : NULL;
        if (vF) ((volatile unsigned char *)vF)[0] = 0x42;

        HANDLE hmP = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
        void *vP = hmP ? MapViewOfFile(hmP, FILE_MAP_ALL_ACCESS, 0, 0, 4096) : NULL;
        if (vP) ((volatile unsigned char *)vP)[0] = 0x43;

        PROBE_BEGIN("p16.vm.flush.file_backed");
            BOOL r = vF ? FlushViewOfFile(vF, 4096) : FALSE;
            _ret = r ? 1u : 0u;
            if (r) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.flush.file_len0");
            BOOL r = vF ? FlushViewOfFile(vF, 0) : FALSE;
            _ret = r ? 1u : 0u;
            if (r) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.flush.pagefile_backed");
            BOOL r = vP ? FlushViewOfFile(vP, 4096) : FALSE;
            _ret = r ? 1u : 0u;
            if (r) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.flush.private_err");
            BOOL r = norm ? FlushViewOfFile(norm, 4096) : FALSE;
            _ret = r ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p16.vm.flush.bogus_addr");
            BOOL r = FlushViewOfFile((LPCVOID)(uintptr_t)0x10000u, 4096);
            _ret = r ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p16.vm.flush.null_addr");
            BOOL r = FlushViewOfFile(NULL, 4096);
            _ret = r ? 1u : 0u;
        PROBE_END();

        if (vP) UnmapViewOfFile(vP);
        if (hmP) CloseHandle(hmP);
        if (vF) UnmapViewOfFile(vF);
        if (hmF) CloseHandle(hmF);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        DeleteFileW(fpath);
    }

    /* --- 3E. QueryWorkingSetEx (5 probes) --- */
    {
        void *touched = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (touched) ((volatile DWORD *)touched)[0] = 0x12345678u;
        void *untouched = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        HANDLE hmS = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
        void *vS = hmS ? MapViewOfFile(hmS, FILE_MAP_ALL_ACCESS, 0, 0, 4096) : NULL;
        if (vS) ((volatile DWORD *)vS)[0] = 0x87654321u;
        /* Allocate+free AFTER vS is mapped so MapViewOfFile cannot reuse unmap's VA */
        void *unmap = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
        if (unmap) VirtualFree(unmap, 0, MEM_RELEASE);

        PROBE_BEGIN("p16.vm.qws.touched");
            if (!pQWSE || !touched) { _ret = P16_MISSING; }
            else {
                P16_PSAPI_WS_EX_INFO ws; ws.VirtualAddress = touched; ws.VirtualAttributes = 0;
                BOOL r = pQWSE(cur, &ws, sizeof(ws));
                _ret = r ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "valid=%d prot=0x%lx shared=%d",
                         (int)(ws.VirtualAttributes & 1u),
                         (unsigned long)((ws.VirtualAttributes >> 4) & 0x7FFu),
                         (int)((ws.VirtualAttributes >> 15) & 1u));
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.qws.untouched");
            if (!pQWSE || !untouched) { _ret = P16_MISSING; }
            else {
                P16_PSAPI_WS_EX_INFO ws; ws.VirtualAddress = untouched; ws.VirtualAttributes = 0xFFu;
                BOOL r = pQWSE(cur, &ws, sizeof(ws));
                _ret = r ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "valid=%d", (int)(ws.VirtualAttributes & 1u));
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.qws.reserved");
            if (!pQWSE || !resv) { _ret = P16_MISSING; }
            else {
                P16_PSAPI_WS_EX_INFO ws; ws.VirtualAddress = resv; ws.VirtualAttributes = 0xFFu;
                BOOL r = pQWSE(cur, &ws, sizeof(ws));
                _ret = r ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "valid=%d", (int)(ws.VirtualAttributes & 1u));
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.qws.unmapped");
            if (!pQWSE || !unmap) { _ret = P16_MISSING; }
            else {
                P16_PSAPI_WS_EX_INFO ws; ws.VirtualAddress = unmap; ws.VirtualAttributes = 0xFFu;
                BOOL r = pQWSE(cur, &ws, sizeof(ws));
                _ret = r ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "valid=%d", (int)(ws.VirtualAttributes & 1u));
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.qws.shared_view");
            if (!pQWSE || !vS) { _ret = P16_MISSING; }
            else {
                P16_PSAPI_WS_EX_INFO ws; ws.VirtualAddress = vS; ws.VirtualAttributes = 0;
                BOOL r = pQWSE(cur, &ws, sizeof(ws));
                _ret = r ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "valid=%d shared=%d",
                         (int)(ws.VirtualAttributes & 1u),
                         (int)((ws.VirtualAttributes >> 15) & 1u));
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (vS) UnmapViewOfFile(vS);
        if (hmS) CloseHandle(hmS);
        if (touched) VirtualFree(touched, 0, MEM_RELEASE);
        if (untouched) VirtualFree(untouched, 0, MEM_RELEASE);
    }

    /* --- 3F. Prefetch / Offer / Reclaim / Discard / GlobalMemoryStatusEx / MemNotify (11 probes) --- */
    {
        P16_WIN32_MEM_RANGE rng;
        rng.VirtualAddress = norm;
        rng.NumberOfBytes = 4096;

        PROBE_BEGIN("p16.vm.prefetch.valid");
            if (!pPref || !norm) { _ret = P16_MISSING; SetLastError(GLE_SENTINEL); }
            else {
                BOOL r = pPref(cur, 1, &rng, 0);
                _ret = r ? 1u : 0u;
                if (r) SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p16.vm.prefetch.bad_handle");
            if (!pPref || !norm) { _ret = P16_MISSING; SetLastError(GLE_SENTINEL); }
            else {
                BOOL r = pPref(g_bogus_h, 1, &rng, 0);
                _ret = r ? 1u : 0u;
            }
        PROBE_END();

        void *op = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (op) ((volatile DWORD *)op)[0] = 0x55AAu;

        PROBE_BEGIN("p16.vm.offer.valid");
            if (!pOffer || !op) { _ret = P16_MISSING; }
            else _ret = pOffer(op, 4096, 3u /* VmOfferPriorityNormal */);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.reclaim.after_offer");
            if (!pRecl || !op) { _ret = P16_MISSING; }
            else _ret = pRecl(op, 4096);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.offer.bad_priority");
            if (!pOffer || !op) { _ret = P16_MISSING; }
            else _ret = pOffer(op, 4096, 99u);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.discard.valid");
            if (!pDisc || !op) { _ret = P16_MISSING; }
            else _ret = pDisc(op, 4096);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (op) VirtualFree(op, 0, MEM_RELEASE);

        PROBE_BEGIN("p16.vm.gms.valid");
            MEMORYSTATUSEX ms; memset(&ms, 0, sizeof(ms)); ms.dwLength = sizeof(ms);
            BOOL r = GlobalMemoryStatusEx(&ms);
            _ret = r ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "phys=%d virt=%d avail_le=%d",
                     ms.ullTotalPhys > 0, ms.ullTotalVirtual > 0,
                     ms.ullAvailPhys <= ms.ullTotalPhys);
            if (r) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.vm.gms.bad_len");
            MEMORYSTATUSEX ms; memset(&ms, 0, sizeof(ms)); ms.dwLength = 0;
            BOOL r = GlobalMemoryStatusEx(&ms);
            _ret = r ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p16.vm.memnotify.low");
            if (!pCMN || !pQMN) { _ret = P16_MISSING; SetLastError(GLE_SENTINEL); }
            else {
                HANDLE h = pCMN(0u /* LowMemoryResourceNotification */);
                BOOL st = (BOOL)0x77;
                BOOL q = h ? pQMN(h, &st) : FALSE;
                if (h) CloseHandle(h);
                _ret = (h && q) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "is_bool=%d", st == 0 || st == 1);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p16.vm.memnotify.high");
            if (!pCMN || !pQMN) { _ret = P16_MISSING; SetLastError(GLE_SENTINEL); }
            else {
                HANDLE h = pCMN(1u /* HighMemoryResourceNotification */);
                BOOL st = (BOOL)0x77;
                BOOL q = h ? pQMN(h, &st) : FALSE;
                if (h) CloseHandle(h);
                _ret = (h && q) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "is_bool=%d", st == 0 || st == 1);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p16.vm.memnotify.bad_type");
            if (!pCMN) { _ret = P16_MISSING; SetLastError(GLE_SENTINEL); }
            else {
                HANDLE h = pCMN(99u);
                if (h) CloseHandle(h);
                _ret = h ? 1u : 0u;
            }
        PROBE_END();
    }

    if (norm) VirtualFree(norm, 0, MEM_RELEASE);
    if (resv) VirtualFree(resv, 0, MEM_RELEASE);
}

/* ================================================================== 4. p16.sys.* */

/* --- VCH / RaiseException helpers --- */
static volatile int    g_p16_exc_mode = 0; /* 1=VEH continue custom, 2=VEH continue guard, 3=VEH capture noncont/ntraise */
static volatile DWORD  g_p16_exc_tid  = 0;
static volatile DWORD  g_p16_exc_code = 0;
static volatile DWORD  g_p16_exc_flags = 0;
static volatile DWORD  g_p16_exc_nparams = 0;
static volatile ULONG_PTR g_p16_exc_p0 = 0, g_p16_exc_p1 = 0;
static volatile int    g_p16_vch_log_n = 0;
static volatile char   g_p16_vch_log[16];
static volatile DWORD  g_p16_vch_last_code = 0;
#ifndef _MSC_VER
static jmp_buf         g_p16_exc_jmp;
#endif

static LONG CALLBACK p16_exc_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_p16_exc_mode || GetCurrentThreadId() != g_p16_exc_tid)
        return EXCEPTION_CONTINUE_SEARCH;
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_p16_exc_mode == 1 && c == 0xE0160001u) {
        g_p16_exc_code = c;
        g_p16_exc_flags = ep->ExceptionRecord->ExceptionFlags;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (g_p16_exc_mode == 2 && c == 0x80000001u /* STATUS_GUARD_PAGE_VIOLATION */) {
        g_p16_exc_code = c;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (g_p16_exc_mode == 3 && (c == 0xE0160002u || c == 0xE0160003u)) {
        g_p16_exc_code    = c;
        g_p16_exc_flags   = ep->ExceptionRecord->ExceptionFlags;
        g_p16_exc_nparams = ep->ExceptionRecord->NumberParameters;
        g_p16_exc_p0 = ep->ExceptionRecord->NumberParameters >= 1 ? ep->ExceptionRecord->ExceptionInformation[0] : 0;
        g_p16_exc_p1 = ep->ExceptionRecord->NumberParameters >= 2 ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
        g_p16_exc_mode = 0;
#ifdef _MSC_VER
        return EXCEPTION_CONTINUE_SEARCH; /* handled by enclosing __except */
#else
        longjmp(g_p16_exc_jmp, 1);
#endif
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void p16_vch_record(char tag, DWORD code)
{
    if (GetCurrentThreadId() != g_p16_exc_tid) return;
    int idx = g_p16_vch_log_n;
    if (idx < (int)sizeof(g_p16_vch_log) - 1) {
        g_p16_vch_log[idx] = tag;
        g_p16_vch_log[idx + 1] = 0;
    }
    g_p16_vch_log_n = idx + 1;
    g_p16_vch_last_code = code;
}

static LONG CALLBACK p16_vch_a(EXCEPTION_POINTERS *ep)
{
    p16_vch_record('A', ep->ExceptionRecord->ExceptionCode);
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK p16_vch_b(EXCEPTION_POINTERS *ep)
{
    p16_vch_record('B', ep->ExceptionRecord->ExceptionCode);
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK p16_vch_c(EXCEPTION_POINTERS *ep)
{
    p16_vch_record('C', ep->ExceptionRecord->ExceptionCode);
    return EXCEPTION_CONTINUE_SEARCH;
}

/* --- LdrEnumerateLoadedModules helper --- */
typedef struct {
    LIST_ENTRY        InLoadOrderLinks;
    LIST_ENTRY        InMemoryOrderLinks;
    LIST_ENTRY        InInitializationOrderLinks;
    PVOID             DllBase;
    PVOID             EntryPoint;
    ULONG             SizeOfImage;
    TT_UNICODE_STRING FullDllName;
    TT_UNICODE_STRING BaseDllName;
} P16_LDR_ENTRY;

typedef struct {
    int   count;
    int   stop_at;
    int   found_ntdll;
    int   found_k32;
    int   found_self;
    PVOID self_base;
} P16_LDR_ENUM_CTX;

static int p16_wstr_ieq(const WCHAR *a, size_t a_chars, const WCHAR *b)
{
    size_t bl = wcslen(b);
    if (a_chars != bl) return 0;
    for (size_t i = 0; i < bl; i++) {
        WCHAR ca = a[i], cb = b[i];
        if (ca >= L'A' && ca <= L'Z') ca = (WCHAR)(ca + 32);
        if (cb >= L'A' && cb <= L'Z') cb = (WCHAR)(cb + 32);
        if (ca != cb) return 0;
    }
    return 1;
}

static VOID NTAPI p16_ldr_enum_cb(const P16_LDR_ENTRY *entry, PVOID context, BOOLEAN *stop)
{
    P16_LDR_ENUM_CTX *c = (P16_LDR_ENUM_CTX *)context;
    c->count++;
    if (entry) {
        if (entry->DllBase == c->self_base) c->found_self = 1;
        if (entry->BaseDllName.Buffer && entry->BaseDllName.Length > 0) {
            size_t nc = entry->BaseDllName.Length / sizeof(WCHAR);
            if (p16_wstr_ieq(entry->BaseDllName.Buffer, nc, L"ntdll.dll")) c->found_ntdll = 1;
            if (p16_wstr_ieq(entry->BaseDllName.Buffer, nc, L"kernel32.dll")) c->found_k32 = 1;
        }
    }
    if (c->stop_at > 0 && c->count >= c->stop_at) *stop = TRUE;
}

typedef struct {
    ULONG  SizeOfBitMap;
    PULONG Buffer;
} P16_RTL_BITMAP;

static P16_NOINLINE void p16_sys_kusd_peb_probes(void)
{
    typedef DWORD   (WINAPI *fn_GetActiveProcessorCount)(WORD);
    typedef DWORD64 (WINAPI *fn_GetEnabledXStateFeatures)(void);
    fn_GetActiveProcessorCount  pGAPC = (fn_GetActiveProcessorCount)gpa("kernel32.dll", "GetActiveProcessorCount");
    fn_GetEnabledXStateFeatures pGEXF = (fn_GetEnabledXStateFeatures)gpa("kernel32.dll", "GetEnabledXStateFeatures");
    fn_p16_RtlGetLastNtStatus   pGetLsv = (fn_p16_RtlGetLastNtStatus)gpa("ntdll.dll", "RtlGetLastNtStatus");
    fn_p16_RtlSetLastErrorFromStatus pSetLsv =
        (fn_p16_RtlSetLastErrorFromStatus)gpa("ntdll.dll", "RtlSetLastWin32ErrorAndNtStatusFromNtStatus");

    const volatile unsigned char *kusd = (const volatile unsigned char *)(uintptr_t)0x7FFE0000u;

    /* --- 4A. KUSER_SHARED_DATA (10 probes) --- */
    PROBE_BEGIN("p16.sys.kusd.nt_system_root");
        WCHAR kroot[260], wdir[MAX_PATH];
        for (size_t i = 0; i < 259; i++) {
            kroot[i] = ((const volatile WCHAR *)(kusd + 0x030))[i];
            if (kroot[i] == 0) break;
        }
        kroot[259] = 0;
        UINT wl = GetWindowsDirectoryW(wdir, MAX_PATH);
        size_t kl = wcslen(kroot);
        int has_drv = (kl >= 3 && ((kroot[0] >= L'A' && kroot[0] <= L'Z') || (kroot[0] >= L'a' && kroot[0] <= L'z')) &&
                       kroot[1] == L':' && kroot[2] == L'\\');
        int match = (wl > 0 && p16_wstr_ieq(kroot, kl, wdir));
        _ret = (has_drv && match) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "drv=%d match=%d", has_drv, match);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p16.sys.kusd.proc_features_match");
        int mismatches = 0;
        for (DWORD i = 0; i < 64; i++) {
            unsigned char kb = kusd[0x274 + i];
            BOOL api = IsProcessorFeaturePresent(i);
            if ((kb != 0) != (api != 0)) mismatches++;
        }
        _ret = (mismatches == 0) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "mis=%d", mismatches);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p16.sys.kusd.shared_data_flags");
        uint32_t sdf = *(const volatile uint32_t *)(kusd + 0x2F0);
        MEMORY_BASIC_INFORMATION mbi; memset(&mbi, 0, sizeof(mbi));
        VirtualQuery((LPCVOID)(uintptr_t)0x7FFE0000u, &mbi, sizeof(mbi));
        _ret = (mbi.Protect == PAGE_READONLY && sdf != 0xFFFFFFFFu) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "prot=0x%lx", (unsigned long)mbi.Protect);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p16.sys.kusd.qpc_freq_match");
        int64_t kfreq = *(const volatile int64_t *)(kusd + 0x300);
        LARGE_INTEGER qpf; qpf.QuadPart = 0;
        QueryPerformanceFrequency(&qpf);
        _ret = (kfreq > 0 && kfreq == qpf.QuadPart) ? 1u : 0u;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p16.sys.kusd.active_proc_count");
        uint32_t apc = *(const volatile uint32_t *)(kusd + 0x3C0);
        DWORD api_cnt = pGAPC ? pGAPC(P16_ALL_PROCESSOR_GROUPS) : 0;
        _ret = (apc > 0 && (api_cnt == 0 || apc == api_cnt)) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "gt0=%d eq=%d", apc > 0, apc == api_cnt);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p16.sys.kusd.qpc_bypass_byte");
        unsigned char qb = kusd[0x3C6];
        LARGE_INTEGER t1, t2; t1.QuadPart = 0; t2.QuadPart = 0;
        QueryPerformanceCounter(&t1);
        QueryPerformanceCounter(&t2);
        _ret = (t1.QuadPart > 0 && t2.QuadPart >= t1.QuadPart && qb != 0xFFu) ? 1u : 0u;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p16.sys.kusd.xstate_enabled_match");
        uint64_t kxs = *(const volatile uint64_t *)(kusd + 0x3D8);
        uint64_t axs = pGEXF ? (uint64_t)pGEXF() : 0;
        _ret = (pGEXF && kxs == axs && (kxs & 3u) == 3u) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "eq=%d leg=%d", kxs == axs, (int)(kxs & 3u));
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p16.sys.kusd.xstate_size_vol");
        uint64_t kxs  = *(const volatile uint64_t *)(kusd + 0x3D8);
        uint64_t kvol = *(const volatile uint64_t *)(kusd + 0x3E0);
        uint32_t ksz  = *(const volatile uint32_t *)(kusd + 0x3E8);
        _ret = (ksz >= 512u && (kvol & ~kxs) == 0) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "ge512=%d sub=%d", ksz >= 512u, (kvol & ~kxs) == 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p16.sys.kusd.xstate_features");
        uint64_t kxs = *(const volatile uint64_t *)(kusd + 0x3D8);
        uint32_t f0_off = *(const volatile uint32_t *)(kusd + 0x3F0);
        uint32_t f0_sz  = *(const volatile uint32_t *)(kusd + 0x3F4);
        uint32_t f1_off = *(const volatile uint32_t *)(kusd + 0x3F8);
        uint32_t f1_sz  = *(const volatile uint32_t *)(kusd + 0x3FC);
        uint32_t f2_off = *(const volatile uint32_t *)(kusd + 0x400);
        uint32_t f2_sz  = *(const volatile uint32_t *)(kusd + 0x404);
        int ok01 = (f0_off == 0 && f0_sz == 160 && f1_off == 160 && f1_sz == 256);
        int ok2  = !(kxs & 4u) || (f2_off == 576 && f2_sz == 256);
        _ret = (ok01 && ok2) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "f01=%d f2=%d", ok01, ok2);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p16.sys.kusd.readonly_write_fault");
        *(volatile uint32_t *)(uintptr_t)0x7FFE0000u = 0;
        _ret = 1u; /* must not reach here */
    PROBE_END();

    /* --- 4B. PEB / TEB Invariants (7 probes) --- */
    {
#ifdef _WIN64
        const size_t teb_sb_off   = 0x08u, teb_sl_off   = 0x10u;
        const size_t teb_self_off = 0x30u, teb_peb_off  = 0x60u, teb_lsv_off = 0x1250u;
        const size_t peb_img_off  = 0x10u, peb_pp_off   = 0x20u, peb_heap_off = 0x30u;
        const size_t peb_nh_off   = 0xE8u, peb_phs_off  = 0xF0u;
        const size_t pp_img_off   = 0x60u, pp_cmd_off   = 0x70u;
#else
        const size_t teb_sb_off   = 0x04u, teb_sl_off   = 0x08u;
        const size_t teb_self_off = 0x18u, teb_peb_off  = 0x30u, teb_lsv_off = 0xBF4u;
        const size_t peb_img_off  = 0x08u, peb_pp_off   = 0x10u, peb_heap_off = 0x18u;
        const size_t peb_nh_off   = 0x88u, peb_phs_off  = 0x90u;
        const size_t pp_img_off   = 0x38u, pp_cmd_off   = 0x40u;
#endif
        uintptr_t teb = read_teb_ptr(teb_self_off);
        uintptr_t peb = read_teb_ptr(teb_peb_off);

        PROBE_BEGIN("p16.sys.peb.process_heap_match");
            HANDLE ph = peb ? *(HANDLE *)(peb + peb_heap_off) : NULL;
            _ret = (ph != NULL && ph == GetProcessHeap()) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.peb.num_heaps_ge1");
            uint32_t nh = peb ? *(uint32_t *)(peb + peb_nh_off) : 0;
            HANDLE *phs = peb ? *(HANDLE **)(peb + peb_phs_off) : NULL;
            int first_ok = (nh >= 1 && phs != NULL && phs[0] == GetProcessHeap());
            _ret = first_ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ge1=%d first=%d", nh >= 1, first_ok);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.peb.proc_params_nonempty");
            uintptr_t pp = peb ? *(uintptr_t *)(peb + peb_pp_off) : 0;
            int img_ok = 0, cmd_ok = 0;
            if (pp) {
                const TT_UNICODE_STRING *iu = (const TT_UNICODE_STRING *)(pp + pp_img_off);
                const TT_UNICODE_STRING *cu = (const TT_UNICODE_STRING *)(pp + pp_cmd_off);
                img_ok = (iu->Length > 0 && iu->Buffer != NULL);
                cmd_ok = (cu->Length > 0 && cu->Buffer != NULL);
            }
            _ret = (img_ok && cmd_ok) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "img=%d cmd=%d", img_ok, cmd_ok);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.peb.image_base_match");
            PVOID ib = peb ? *(PVOID *)(peb + peb_img_off) : NULL;
            _ret = (ib != NULL && ib == (PVOID)GetModuleHandleW(NULL)) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.teb.stack_bounds");
            volatile uintptr_t stack_var = 0;
            uintptr_t sb = read_teb_ptr(teb_sb_off);
            uintptr_t sl = read_teb_ptr(teb_sl_off);
            uintptr_t sp = (uintptr_t)&stack_var;
            _ret = (sb > sl && sp >= sl && sp < sb) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.teb.last_status_match");
            p16_seed_lsv(pSetLsv);
            uint32_t teb_lsv = teb ? *(uint32_t *)(teb + teb_lsv_off) : 0;
            uint32_t api_lsv = pGetLsv ? (uint32_t)pGetLsv() : 0;
            _ret = (pGetLsv && teb_lsv == api_lsv && api_lsv == P16_LSV_SENTINEL) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.teb.self_and_peb_nonzero");
            uintptr_t self_in_teb = teb ? *(uintptr_t *)(teb + teb_self_off) : 0;
            _ret = (teb != 0 && self_in_teb == teb && peb != 0) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    }
}

static P16_NOINLINE void p16_sys_xstate_probes(void)
{
    typedef DWORD64 (WINAPI *fn_GetEnabledXStateFeatures)(void);
    typedef BOOL    (WINAPI *fn_InitializeContext2)(PVOID, DWORD, PCONTEXT *, PDWORD, ULONG64);
    typedef BOOL    (WINAPI *fn_InitializeContext)(PVOID, DWORD, PCONTEXT *, PDWORD);
    typedef BOOL    (WINAPI *fn_SetXStateFeaturesMask)(PCONTEXT, DWORD64);
    typedef BOOL    (WINAPI *fn_GetXStateFeaturesMask)(PCONTEXT, PDWORD64);
    typedef PVOID   (WINAPI *fn_LocateXStateFeature)(PCONTEXT, DWORD, PDWORD);
    typedef BOOL    (WINAPI *fn_CopyContext)(PCONTEXT, DWORD, PCONTEXT);

    fn_GetEnabledXStateFeatures pGEXF  = (fn_GetEnabledXStateFeatures)gpa("kernel32.dll", "GetEnabledXStateFeatures");
    fn_InitializeContext2       pInit2 = (fn_InitializeContext2)gpa("kernel32.dll", "InitializeContext2");
    fn_InitializeContext        pInit1 = (fn_InitializeContext)gpa("kernel32.dll", "InitializeContext");
    fn_SetXStateFeaturesMask    pSetM  = (fn_SetXStateFeaturesMask)gpa("kernel32.dll", "SetXStateFeaturesMask");
    fn_GetXStateFeaturesMask    pGetM  = (fn_GetXStateFeaturesMask)gpa("kernel32.dll", "GetXStateFeaturesMask");
    fn_LocateXStateFeature      pLoc   = (fn_LocateXStateFeature)gpa("kernel32.dll", "LocateXStateFeature");
    fn_CopyContext              pCopy  = (fn_CopyContext)gpa("kernel32.dll", "CopyContext");

    DWORD64 enabled = pGEXF ? pGEXF() : 0;
    int has_avx = (enabled & P16_XSTATE_MASK_AVX) != 0;
    DWORD64 req_mask = P16_XSTATE_MASK_LEGACY | (has_avx ? P16_XSTATE_MASK_AVX : 0ULL);
    DWORD xs_flags = P16_CONTEXT_ALL | P16_CONTEXT_XSTATE;

    DWORD cb = 0;
    unsigned char *buf1 = NULL, *buf2 = NULL;
    PCONTEXT ctx1 = NULL, ctx2 = NULL;

    PROBE_BEGIN("p16.sys.xstate.init2_size");
        if (!pInit2) { _ret = P16_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            cb = 0;
            BOOL r = pInit2(NULL, xs_flags, NULL, &cb, req_mask);
            _ret = r ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ge_ctx=%d", cb >= sizeof(CONTEXT));
        }
    PROBE_END();

    PROBE_BEGIN("p16.sys.xstate.init2_ok");
        if (!pInit2 || cb < sizeof(CONTEXT)) { _ret = P16_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            buf1 = (unsigned char *)calloc(1, cb + 64u);
            DWORD cb_use = cb;
            BOOL r = buf1 ? pInit2(buf1, xs_flags, &ctx1, &cb_use, req_mask) : FALSE;
            _ret = (r && ctx1 != NULL) ? 1u : 0u;
            if (_ret) SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p16.sys.xstate.set_get_mask");
        if (!pSetM || !pGetM || !ctx1) { _ret = P16_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            DWORD64 outm = 0;
            BOOL r1 = pSetM(ctx1, req_mask);
            BOOL r2 = pGetM(ctx1, &outm);
            _ret = (r1 && r2 && (outm & req_mask) == req_mask) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "r1=%d r2=%d match=%d", r1 != 0, r2 != 0, (outm & req_mask) == req_mask);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p16.sys.xstate.set_mask_invalid");
        if (!pSetM || !ctx1) { _ret = P16_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            BOOL r = pSetM(ctx1, 1ULL << 62);
            _ret = r ? 1u : 0u;
        }
    PROBE_END();

    PROBE_BEGIN("p16.sys.xstate.locate_sse");
        if (!pLoc || !ctx1) { _ret = P16_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            DWORD flen = 0;
            PVOID p = pLoc(ctx1, P16_XSTATE_LEGACY_SSE, &flen);
            _ret = p ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "len=%lu", (unsigned long)flen);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p16.sys.xstate.locate_avx");
        if (!pLoc || !ctx1) { _ret = P16_MISSING; SetLastError(GLE_SENTINEL); }
        else if (!has_avx) {
            _ret = 0u;
            snprintf(_extra, sizeof(_extra), "no_avx");
            SetLastError(GLE_SENTINEL);
        } else {
            DWORD flen = 0;
            PVOID p = pLoc(ctx1, P16_XSTATE_AVX, &flen);
            _ret = p ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "len=%lu", (unsigned long)flen);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p16.sys.xstate.locate_invalid");
        if (!pLoc || !ctx1) { _ret = P16_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            DWORD flen = 0xdead;
            PVOID p = pLoc(ctx1, 60u, &flen);
            _ret = p ? 1u : 0u;
        }
    PROBE_END();

    PROBE_BEGIN("p16.sys.xstate.copy_valid");
        if (!pInit2 || !pCopy || !pLoc || !pGetM || !ctx1) { _ret = P16_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            buf2 = (unsigned char *)calloc(1, cb + 64u);
            DWORD cb2 = cb;
            BOOL ok2 = buf2 ? pInit2(buf2, xs_flags, &ctx2, &cb2, req_mask) : FALSE;
            int data_ok = 0;
            BOOL r = FALSE;
            if (ok2 && ctx2) {
                DWORD flen1 = 0, flen2 = 0;
                unsigned char *s1 = (unsigned char *)pLoc(ctx1, P16_XSTATE_LEGACY_SSE, &flen1);
                if (s1 && flen1 >= 16) memset(s1, 0x5Au, 16);
                r = pCopy(ctx2, xs_flags, ctx1);
                unsigned char *s2 = (unsigned char *)pLoc(ctx2, P16_XSTATE_LEGACY_SSE, &flen2);
                if (r && s2 && flen2 >= 16 && s2[0] == 0x5Au && s2[15] == 0x5Au) data_ok = 1;
            }
            _ret = (r && data_ok) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "cp=%d data=%d", r != 0, data_ok);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p16.sys.xstate.copy_truncated");
        if (!pInit1 || !pCopy || !ctx1) { _ret = P16_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            DWORD small_cb = 0;
            pInit1(NULL, CONTEXT_FULL, NULL, &small_cb);
            unsigned char *sb = small_cb >= sizeof(CONTEXT) ? (unsigned char *)calloc(1, small_cb + 64u) : NULL;
            PCONTEXT sctx = NULL;
            BOOL ok_s = sb ? pInit1(sb, CONTEXT_FULL, &sctx, &small_cb) : FALSE;
            BOOL r = (ok_s && sctx) ? pCopy(sctx, xs_flags, ctx1) : FALSE;
            DWORD g = GetLastError();
            free(sb);
            _ret = r ? 1u : 0u;
            SetLastError(g);
        }
    PROBE_END();

    PROBE_BEGIN("p16.sys.xstate.copy_bad_flags");
        if (!pCopy || !ctx1 || !ctx2) { _ret = P16_MISSING; SetLastError(GLE_SENTINEL); }
        else {
            BOOL r = pCopy(ctx2, 0x7FFF0000u, ctx1);
            _ret = r ? 1u : 0u;
        }
    PROBE_END();

    free(buf1);
    free(buf2);
}

static P16_NOINLINE int p16_do_capture_context_check(void (NTAPI *pCap)(PCONTEXT))
{
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    pCap(&ctx);
    HMODULE self = GetModuleHandleW(NULL);
    const unsigned char *base = (const unsigned char *)self;
    size_t img_sz = 0;
    if (base) {
        const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
        const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
        img_sz = nt->OptionalHeader.SizeOfImage;
    }
#ifdef _WIN64
    uintptr_t ip = (uintptr_t)ctx.Rip;
    uintptr_t sp = (uintptr_t)ctx.Rsp;
    uintptr_t sb = read_teb_ptr(0x08u);
    uintptr_t sl = read_teb_ptr(0x10u);
    int fp_ok = ((ctx.MxCsr & ~0xFFFFu) == 0 && (ctx.MxCsr & 0x1F80u) != 0);
#else
    uintptr_t ip = (uintptr_t)ctx.Eip;
    uintptr_t sp = (uintptr_t)ctx.Esp;
    uintptr_t sb = read_teb_ptr(0x04u);
    uintptr_t sl = read_teb_ptr(0x08u);
    /* x86 RtlCaptureContext captures control/integer/segments, not FXSAVE */
    int fp_ok = (ctx.SegCs != 0 && ctx.SegSs != 0 && (ctx.ContextFlags & 0x10007u) == 0x10007u);
#endif
    int ip_ok = (base && img_sz > 0 && ip >= (uintptr_t)base && ip < (uintptr_t)base + img_sz);
    int sp_ok = (sb > sl && sp >= sl && sp < sb);
    int fl_ok = (ctx.ContextFlags != 0);
    return (ip_ok ? 1 : 0) | (sp_ok ? 2 : 0) | (fp_ok ? 4 : 0) | (fl_ok ? 8 : 0);
}

static P16_NOINLINE void p16_sys_exc_probes(void)
{
    typedef PVOID    (WINAPI *fn_AddVCH)(ULONG, PVECTORED_EXCEPTION_HANDLER);
    typedef ULONG    (WINAPI *fn_RemVCH)(PVOID);
    typedef VOID     (NTAPI  *fn_RtlRaiseStatus)(NTSTATUS);
    typedef NTSTATUS (NTAPI  *fn_NtRaiseException)(PEXCEPTION_RECORD, PCONTEXT, BOOLEAN);
    typedef VOID     (NTAPI  *fn_RtlCaptureContext)(PCONTEXT);

    fn_AddVCH          pAddVCH = (fn_AddVCH)gpa("kernel32.dll", "AddVectoredContinueHandler");
    fn_RemVCH          pRemVCH = (fn_RemVCH)gpa("kernel32.dll", "RemoveVectoredContinueHandler");
    fn_RtlRaiseStatus  pRaiseS = (fn_RtlRaiseStatus)gpa("ntdll.dll", "RtlRaiseStatus");
    fn_NtRaiseException pNtRE  = (fn_NtRaiseException)gpa("ntdll.dll", "NtRaiseException");
    fn_RtlCaptureContext pCap  = (fn_RtlCaptureContext)gpa("ntdll.dll", "RtlCaptureContext");

    PVOID hVeh = AddVectoredExceptionHandler(1, p16_exc_veh);
    g_p16_exc_tid = GetCurrentThreadId();

    /* 1. VCH fires after VEH EXCEPTION_CONTINUE_EXECUTION */
    PROBE_BEGIN("p16.sys.exc.vch_after_veh_ce");
        if (!pAddVCH || !pRemVCH || !hVeh) { _ret = P16_MISSING; }
        else {
            P16_DISARM();
            PVOID hc = pAddVCH(1, p16_vch_a);
            g_p16_vch_log_n = 0; g_p16_vch_log[0] = 0; g_p16_vch_last_code = 0;
            g_p16_exc_code = 0; g_p16_exc_mode = 1;
            RaiseException(0xE0160001u, 0, 0, NULL);
            g_p16_exc_mode = 0;
            if (hc) pRemVCH(hc);
            _ret = (g_p16_exc_code == 0xE0160001u && g_p16_vch_log_n == 1 && g_p16_vch_last_code == 0xE0160001u) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "veh=0x%lx vchn=%d log=%s",
                     (unsigned long)g_p16_exc_code, (int)g_p16_vch_log_n, (const char *)g_p16_vch_log);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* 2. VCH first vs last ordering: add A(first=1), B(first=0), C(first=1) -> C, A, B */
    PROBE_BEGIN("p16.sys.exc.vch_order");
        if (!pAddVCH || !pRemVCH || !hVeh) { _ret = P16_MISSING; }
        else {
            P16_DISARM();
            PVOID ha = pAddVCH(1, p16_vch_a);
            PVOID hb = pAddVCH(0, p16_vch_b);
            PVOID hc = pAddVCH(1, p16_vch_c);
            g_p16_vch_log_n = 0; g_p16_vch_log[0] = 0;
            g_p16_exc_code = 0; g_p16_exc_mode = 1;
            RaiseException(0xE0160001u, 0, 0, NULL);
            g_p16_exc_mode = 0;
            if (hc) pRemVCH(hc);
            if (hb) pRemVCH(hb);
            if (ha) pRemVCH(ha);
            _ret = (strcmp((const char *)g_p16_vch_log, "CAB") == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "log=%s", (const char *)g_p16_vch_log);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* 3. VCH after PAGE_GUARD fault continued by VEH */
    PROBE_BEGIN("p16.sys.exc.vch_after_page_guard");
        if (!pAddVCH || !pRemVCH || !hVeh) { _ret = P16_MISSING; }
        else {
            volatile DWORD *pg = (volatile DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (!pg) { _ret = 0u; }
            else {
                *pg = 0x13579BDFu;
                DWORD oldp = 0;
                VirtualProtect((void *)pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
                P16_DISARM();
                PVOID hc = pAddVCH(1, p16_vch_a);
                g_p16_vch_log_n = 0; g_p16_vch_log[0] = 0; g_p16_vch_last_code = 0;
                g_p16_exc_code = 0; g_p16_exc_mode = 2;
                DWORD v = *pg;
                g_p16_exc_mode = 0;
                if (hc) pRemVCH(hc);
                VirtualFree((void *)pg, 0, MEM_RELEASE);
                _ret = (v == 0x13579BDFu && g_p16_exc_code == 0x80000001u && g_p16_vch_log_n == 1) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "veh=0x%lx vchn=%d vchc=0x%lx",
                         (unsigned long)g_p16_exc_code, (int)g_p16_vch_log_n, (unsigned long)g_p16_vch_last_code);
            }
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* 4. VCH behavior when SEH handles exception (OutputDebugStringA internal kernelbase SEH) */
    PROBE_BEGIN("p16.sys.exc.vch_after_ods_seh");
        if (!pAddVCH || !pRemVCH) { _ret = P16_MISSING; }
        else {
            P16_DISARM();
            PVOID hc = pAddVCH(1, p16_vch_a);
            g_p16_vch_log_n = 0; g_p16_vch_log[0] = 0; g_p16_vch_last_code = 0;
            g_p16_exc_mode = 0;
            OutputDebugStringA("p16_vch_seh");
            if (hc) pRemVCH(hc);
            _ret = (uint32_t)g_p16_vch_log_n;
            snprintf(_extra, sizeof(_extra), "log=%s", (const char *)g_p16_vch_log);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* 5. RemoveVectoredContinueHandler(NULL) */
    PROBE_BEGIN("p16.sys.exc.vch_remove_null");
        if (!pRemVCH) { _ret = P16_MISSING; }
        else _ret = pRemVCH(NULL);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* 6. RtlRaiseStatus sets EXCEPTION_NONCONTINUABLE */
    PROBE_BEGIN("p16.sys.exc.rtl_raise_status");
        if (!pRaiseS || !hVeh) { _ret = P16_MISSING; }
        else {
            g_p16_exc_code = 0; g_p16_exc_flags = 0; g_p16_exc_nparams = 0;
            g_p16_exc_mode = 3;
#ifdef _MSC_VER
            __try {
                pRaiseS((NTSTATUS)0xE0160002u);
            } __except(EXCEPTION_EXECUTE_HANDLER) {
                /* VEH already captured code/flags */
            }
#else
            P16_DISARM();
            if (setjmp(g_p16_exc_jmp) == 0) {
                pRaiseS((NTSTATUS)0xE0160002u);
            }
#endif
            g_p16_exc_mode = 0;
            _ret = (g_p16_exc_code == 0xE0160002u && (g_p16_exc_flags & 1u /* EXCEPTION_NONCONTINUABLE */)) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "code=0x%lx flags=0x%lx np=%lu",
                     (unsigned long)g_p16_exc_code, (unsigned long)g_p16_exc_flags, (unsigned long)g_p16_exc_nparams);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* 7. NtRaiseException(FirstChance=TRUE) dispatches to VEH with exact record */
#ifdef _WIN64
    PROBE_BEGIN("p16.sys.exc.nt_raise_first_chance");
        if (!pNtRE || !pCap || !hVeh) { _ret = P16_MISSING; }
        else {
            EXCEPTION_RECORD er;
            CONTEXT ctx;
            memset(&er, 0, sizeof(er));
            memset(&ctx, 0, sizeof(ctx));
            er.ExceptionCode = 0xE0160003u;
            er.ExceptionFlags = 0;
            er.NumberParameters = 2;
            er.ExceptionInformation[0] = 0x11u;
            er.ExceptionInformation[1] = 0x22u;
            g_p16_exc_code = 0; g_p16_exc_flags = 0xFF; g_p16_exc_nparams = 0;
            g_p16_exc_p0 = 0; g_p16_exc_p1 = 0;
            g_p16_exc_mode = 3;
#ifdef _MSC_VER
            __try {
                pCap(&ctx);
                pNtRE(&er, &ctx, TRUE);
            } __except(EXCEPTION_EXECUTE_HANDLER) {
            }
#else
            P16_DISARM();
            if (setjmp(g_p16_exc_jmp) == 0) {
                pCap(&ctx);
                pNtRE(&er, &ctx, TRUE);
            }
#endif
            g_p16_exc_mode = 0;
            _ret = (g_p16_exc_code == 0xE0160003u && g_p16_exc_nparams == 2 &&
                    g_p16_exc_p0 == 0x11u && g_p16_exc_p1 == 0x22u) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "code=0x%lx fl=0x%lx np=%lu",
                     (unsigned long)g_p16_exc_code, (unsigned long)g_p16_exc_flags, (unsigned long)g_p16_exc_nparams);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
#else
    /* x86 RtlCaptureContext captures caller's caller frame under FPO, bypassing local __try */
    printf("p16.sys.exc.nt_raise_first_chance\tSKIP\t-\t-\tx86\n");
    fflush(stdout);
#endif

    /* 8. NtRaiseException(NULL, NULL, TRUE) */
    PROBE_BEGIN("p16.sys.exc.nt_raise_null");
        if (!pNtRE) { _ret = P16_MISSING; }
        else _ret = (uint32_t)pNtRE(NULL, NULL, TRUE);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* 9. RtlCaptureContext GP/IP/SP/MXCSR sanity */
    PROBE_BEGIN("p16.sys.exc.rtl_capture_context");
        if (!pCap) { _ret = P16_MISSING; }
        else {
            int mask = p16_do_capture_context_check(pCap);
            _ret = (mask == 0xFu) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "mask=0x%x", mask);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    if (hVeh) RemoveVectoredExceptionHandler(hVeh);
}

static P16_NOINLINE void p16_sys_rtl_apiset_probes(void)
{
    typedef NTSTATUS (NTAPI *fn_ApiSetPresence)(const TT_UNICODE_STRING *, PBOOLEAN);
    typedef NTSTATUS (NTAPI *fn_LdrEnum)(BOOLEAN, VOID (NTAPI *)(const P16_LDR_ENTRY *, PVOID, BOOLEAN *), PVOID);
    typedef BOOLEAN  (NTAPI *fn_RtlIsNameInExpr)(TT_UNICODE_STRING *, TT_UNICODE_STRING *, BOOLEAN, PWCHAR);
    typedef ULONG    (NTAPI *fn_RtlDetDosPath)(PCWSTR);
    typedef ULONG    (NTAPI *fn_RtlComputeCrc32)(ULONG, const void *, ULONG);
    typedef VOID     (NTAPI *fn_RtlInitBitMap)(P16_RTL_BITMAP *, PULONG, ULONG);
    typedef VOID     (NTAPI *fn_RtlClearAllBits)(P16_RTL_BITMAP *);
    typedef VOID     (NTAPI *fn_RtlSetAllBits)(P16_RTL_BITMAP *);
    typedef VOID     (NTAPI *fn_RtlSetBits)(P16_RTL_BITMAP *, ULONG, ULONG);
    typedef ULONG    (NTAPI *fn_RtlFindClearSet)(P16_RTL_BITMAP *, ULONG, ULONG);
    typedef ULONG    (NTAPI *fn_RtlNumSetBits)(P16_RTL_BITMAP *);
    typedef NTSTATUS (NTAPI *fn_RtlCreateEnv)(BOOLEAN, PVOID *);
    typedef NTSTATUS (NTAPI *fn_RtlDestroyEnv)(PVOID);
    typedef NTSTATUS (NTAPI *fn_RtlSetEnvVar)(PVOID *, TT_UNICODE_STRING *, TT_UNICODE_STRING *);
    typedef NTSTATUS (NTAPI *fn_RtlQueryEnvVar)(PVOID, TT_UNICODE_STRING *, TT_UNICODE_STRING *);

    fn_ApiSetPresence  pApiSet = (fn_ApiSetPresence)gpa("ntdll.dll", "ApiSetQueryApiSetPresence");
    fn_LdrEnum         pLdrEn  = (fn_LdrEnum)gpa("ntdll.dll", "LdrEnumerateLoadedModules");
    fn_RtlIsNameInExpr pExpr   = (fn_RtlIsNameInExpr)gpa("ntdll.dll", "RtlIsNameInExpression");
    fn_RtlDetDosPath   pPathT  = (fn_RtlDetDosPath)gpa("ntdll.dll", "RtlDetermineDosPathNameType_U");
    fn_RtlComputeCrc32 pCrc32  = (fn_RtlComputeCrc32)gpa("ntdll.dll", "RtlComputeCrc32");
    fn_RtlInitBitMap   pBmInit = (fn_RtlInitBitMap)gpa("ntdll.dll", "RtlInitializeBitMap");
    fn_RtlClearAllBits pBmClr  = (fn_RtlClearAllBits)gpa("ntdll.dll", "RtlClearAllBits");
    fn_RtlSetAllBits   pBmSetA = (fn_RtlSetAllBits)gpa("ntdll.dll", "RtlSetAllBits");
    fn_RtlSetBits      pBmSet  = (fn_RtlSetBits)gpa("ntdll.dll", "RtlSetBits");
    fn_RtlFindClearSet pBmFind = (fn_RtlFindClearSet)gpa("ntdll.dll", "RtlFindClearBitsAndSet");
    fn_RtlNumSetBits   pBmCnt  = (fn_RtlNumSetBits)gpa("ntdll.dll", "RtlNumberOfSetBits");
    fn_RtlCreateEnv    pEnvNew = (fn_RtlCreateEnv)gpa("ntdll.dll", "RtlCreateEnvironment");
    fn_RtlDestroyEnv   pEnvDel = (fn_RtlDestroyEnv)gpa("ntdll.dll", "RtlDestroyEnvironment");
    fn_RtlSetEnvVar    pEnvSet = (fn_RtlSetEnvVar)gpa("ntdll.dll", "RtlSetEnvironmentVariable");
    fn_RtlQueryEnvVar  pEnvQry = (fn_RtlQueryEnvVar)gpa("ntdll.dll", "RtlQueryEnvironmentVariable_U");

    /* --- 4E1. ApiSetQueryApiSetPresence (4 probes) --- */
    {
        static const struct { const char *tag; const WCHAR *ns; } cases[] = {
            { "synch_l1_2_0",       L"api-ms-win-core-synch-l1-2-0" },
            { "crt_runtime_l1_1_0", L"api-ms-win-crt-runtime-l1-1-0" },
            { "bogus",              L"api-ms-win-core-nonexistent-l9-9-0" },
            { "non_apiset",         L"kernel32.dll" },
        };
        for (size_t i = 0; i < P16_N(cases); i++) {
            char id[64];
            snprintf(id, sizeof(id), "p16.sys.apiset.%s", cases[i].tag);
            PROBE_BEGIN(id);
                if (!pApiSet) { _ret = P16_MISSING; }
                else {
                    TT_UNICODE_STRING u; p16_init_ustr(&u, cases[i].ns);
                    BOOLEAN pres = 0xAA;
                    _ret = (uint32_t)pApiSet(&u, &pres);
                    snprintf(_extra, sizeof(_extra), "pres=%d", (int)pres);
                }
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        }
    }

    /* --- 4E2. LdrEnumerateLoadedModules (4 probes) --- */
    {
        PROBE_BEGIN("p16.sys.ldr.enum_modules");
            if (!pLdrEn) { _ret = P16_MISSING; }
            else {
                P16_LDR_ENUM_CTX c; memset(&c, 0, sizeof(c));
                c.self_base = (PVOID)GetModuleHandleW(NULL);
                _ret = (uint32_t)pLdrEn(FALSE, p16_ldr_enum_cb, &c);
                snprintf(_extra, sizeof(_extra), "ge2=%d nt=%d k32=%d self=%d",
                         c.count >= 2, c.found_ntdll, c.found_k32, c.found_self);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.ldr.enum_stop_early");
            if (!pLdrEn) { _ret = P16_MISSING; }
            else {
                P16_LDR_ENUM_CTX c; memset(&c, 0, sizeof(c));
                c.stop_at = 1;
                _ret = (uint32_t)pLdrEn(FALSE, p16_ldr_enum_cb, &c);
                snprintf(_extra, sizeof(_extra), "cnt=%d", c.count);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.ldr.enum_bad_flag");
            if (!pLdrEn) { _ret = P16_MISSING; }
            else {
                P16_LDR_ENUM_CTX c; memset(&c, 0, sizeof(c));
                _ret = (uint32_t)pLdrEn(TRUE, p16_ldr_enum_cb, &c);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.ldr.enum_null_cb");
            if (!pLdrEn) { _ret = P16_MISSING; }
            else _ret = (uint32_t)pLdrEn(FALSE, NULL, NULL);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    }

    /* --- 4E3. RtlIsNameInExpression (6 probes) --- */
    {
        PROBE_BEGIN("p16.sys.rtl.expr_star");
            if (!pExpr) { _ret = P16_MISSING; }
            else {
                TT_UNICODE_STRING e, n1, n2;
                p16_init_ustr(&e, L"*.TXT"); p16_init_ustr(&n1, L"foo.txt"); p16_init_ustr(&n2, L"foo.bin");
                _ret = ((pExpr(&e, &n1, TRUE, NULL) ? 1u : 0u) << 0) |
                       ((pExpr(&e, &n2, TRUE, NULL) ? 1u : 0u) << 1);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.rtl.expr_qmark");
            if (!pExpr) { _ret = P16_MISSING; }
            else {
                TT_UNICODE_STRING e, n1, n2, n3;
                p16_init_ustr(&e, L"A?C");
                p16_init_ustr(&n1, L"abc"); p16_init_ustr(&n2, L"ac"); p16_init_ustr(&n3, L"abbc");
                _ret = ((pExpr(&e, &n1, TRUE, NULL) ? 1u : 0u) << 0) |
                       ((pExpr(&e, &n2, TRUE, NULL) ? 1u : 0u) << 1) |
                       ((pExpr(&e, &n3, TRUE, NULL) ? 1u : 0u) << 2);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.rtl.expr_dos_star");
            if (!pExpr) { _ret = P16_MISSING; }
            else {
                /* '<' (DOS_STAR): matches 0+ chars up to last dot */
                TT_UNICODE_STRING e, n1, n2, n3;
                p16_init_ustr(&e, L"FOO<");
                p16_init_ustr(&n1, L"foo"); p16_init_ustr(&n2, L"foobar"); p16_init_ustr(&n3, L"foo.txt");
                _ret = ((pExpr(&e, &n1, TRUE, NULL) ? 1u : 0u) << 0) |
                       ((pExpr(&e, &n2, TRUE, NULL) ? 1u : 0u) << 1) |
                       ((pExpr(&e, &n3, TRUE, NULL) ? 1u : 0u) << 2);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.rtl.expr_dos_qm");
            if (!pExpr) { _ret = P16_MISSING; }
            else {
                /* '>' (DOS_QM): matches 1 char, or 0 chars before '.' or end */
                TT_UNICODE_STRING e, n1, n2, n3;
                p16_init_ustr(&e, L"A>.TXT");
                p16_init_ustr(&n1, L"ab.txt"); p16_init_ustr(&n2, L"a.txt"); p16_init_ustr(&n3, L"abc.txt");
                _ret = ((pExpr(&e, &n1, TRUE, NULL) ? 1u : 0u) << 0) |
                       ((pExpr(&e, &n2, TRUE, NULL) ? 1u : 0u) << 1) |
                       ((pExpr(&e, &n3, TRUE, NULL) ? 1u : 0u) << 2);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.rtl.expr_dos_dot");
            if (!pExpr) { _ret = P16_MISSING; }
            else {
                /* '"' (DOS_DOT): matches '.' or end of string */
                TT_UNICODE_STRING e, n1, n2, n3;
                p16_init_ustr(&e, L"FOO\"");
                p16_init_ustr(&n1, L"foo."); p16_init_ustr(&n2, L"foo"); p16_init_ustr(&n3, L"fooa");
                _ret = ((pExpr(&e, &n1, TRUE, NULL) ? 1u : 0u) << 0) |
                       ((pExpr(&e, &n2, TRUE, NULL) ? 1u : 0u) << 1) |
                       ((pExpr(&e, &n3, TRUE, NULL) ? 1u : 0u) << 2);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.rtl.expr_case_sens");
            if (!pExpr) { _ret = P16_MISSING; }
            else {
                TT_UNICODE_STRING e, n1, n2;
                p16_init_ustr(&e, L"Foo"); p16_init_ustr(&n1, L"foo"); p16_init_ustr(&n2, L"Foo");
                _ret = ((pExpr(&e, &n1, FALSE, NULL) ? 1u : 0u) << 0) |
                       ((pExpr(&e, &n2, FALSE, NULL) ? 1u : 0u) << 1);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    }

    /* --- 4E4. RtlDetermineDosPathNameType_U (all 7 RTL_PATH_TYPEs + extended prefix = 8 probes) --- */
    {
        static const struct { const char *tag; const WCHAR *path; } paths[] = {
            { "unc_abs",     L"\\\\server\\share\\file" }, /* 1 */
            { "drive_abs",   L"C:\\Windows" },             /* 2 */
            { "drive_rel",   L"C:foo" },                   /* 3 */
            { "rooted",      L"\\Windows" },               /* 4 */
            { "relative",    L"foo\\bar" },                /* 5 */
            { "local_dev",   L"\\\\.\\PhysicalDrive0" },   /* 6 */
            { "root_ldev",   L"\\\\." },                   /* 7 */
            { "ext_prefix",  L"\\\\?\\C:\\a" },            /* 6 */
        };
        for (size_t i = 0; i < P16_N(paths); i++) {
            char id[64];
            snprintf(id, sizeof(id), "p16.sys.rtl.pathtype.%s", paths[i].tag);
            PROBE_BEGIN(id);
                if (!pPathT) _ret = P16_MISSING;
                else _ret = pPathT(paths[i].path);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        }
    }

    /* --- 4E5. RtlComputeCrc32 (3 probes) --- */
    {
        PROBE_BEGIN("p16.sys.rtl.crc32_empty");
            if (!pCrc32) _ret = P16_MISSING;
            else _ret = pCrc32(0, "", 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.rtl.crc32_vec");
            if (!pCrc32) _ret = P16_MISSING;
            else _ret = pCrc32(0, "123456789", 9);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.rtl.crc32_chain");
            if (!pCrc32) _ret = P16_MISSING;
            else {
                ULONG c1 = pCrc32(0, "1234", 4);
                _ret = pCrc32(c1, "56789", 5);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    }

    /* --- 4E6. RtlBitMap (4 probes) --- */
    {
        ULONG bm_buf[2] = { 0, 0 };
        P16_RTL_BITMAP bm;
        int bm_ok = (pBmInit && pBmClr && pBmSetA && pBmSet && pBmFind && pBmCnt);

        PROBE_BEGIN("p16.sys.rtl.bitmap_init_set");
            if (!bm_ok) { _ret = P16_MISSING; }
            else {
                pBmInit(&bm, bm_buf, 64);
                pBmClr(&bm);
                pBmSet(&bm, 5, 3);
                _ret = pBmCnt(&bm);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.rtl.bitmap_find_and_set");
            if (!bm_ok) { _ret = P16_MISSING; }
            else {
                ULONG idx1 = pBmFind(&bm, 4, 0); /* expects 0 */
                ULONG idx2 = pBmFind(&bm, 4, 0); /* expects 8 (skips 5..7) */
                ULONG cnt  = pBmCnt(&bm);        /* expects 11 */
                _ret = (idx1 == 0 && idx2 == 8 && cnt == 11) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "i1=%lu i2=%lu cnt=%lu",
                         (unsigned long)idx1, (unsigned long)idx2, (unsigned long)cnt);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.rtl.bitmap_exhausted");
            if (!bm_ok) { _ret = P16_MISSING; }
            else _ret = pBmFind(&bm, 60, 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.rtl.bitmap_set_all");
            if (!bm_ok) { _ret = P16_MISSING; }
            else {
                pBmSetA(&bm);
                _ret = pBmCnt(&bm);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    }

    /* --- 4E7. RtlCreateEnvironment / Set / Query / Destroy (4 probes) --- */
    {
        int env_ok = (pEnvNew && pEnvDel && pEnvSet && pEnvQry);
        PVOID env = NULL;
        TT_UNICODE_STRING k, v;
        p16_init_ustr(&k, L"TT_P16_VAR");
        p16_init_ustr(&v, L"val123");

        PROBE_BEGIN("p16.sys.rtl.env_create");
            if (!env_ok) { _ret = P16_MISSING; }
            else {
                _ret = (uint32_t)pEnvNew(FALSE, &env);
                snprintf(_extra, sizeof(_extra), "nonnull=%d", env != NULL);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.rtl.env_set_query");
            if (!env_ok || !env) { _ret = P16_MISSING; }
            else {
                NTSTATUS s1 = pEnvSet(&env, &k, &v);
                WCHAR ob[32]; memset(ob, 0, sizeof(ob));
                TT_UNICODE_STRING out;
                out.Length = 0; out.MaximumLength = sizeof(ob); out.Buffer = ob;
                NTSTATUS s2 = pEnvQry(env, &k, &out);
                int match = (s2 == 0 && out.Length == 12 && memcmp(ob, L"val123", 12) == 0);
                _ret = (uint32_t)(s1 ? s1 : s2);
                snprintf(_extra, sizeof(_extra), "len=%u match=%d", (unsigned)out.Length, match);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.rtl.env_query_small");
            if (!env_ok || !env) { _ret = P16_MISSING; }
            else {
                WCHAR ob[2] = {0, 0};
                TT_UNICODE_STRING out;
                out.Length = 0; out.MaximumLength = sizeof(ob); out.Buffer = ob;
                _ret = (uint32_t)pEnvQry(env, &k, &out);
                snprintf(_extra, sizeof(_extra), "need=%u", (unsigned)out.Length);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p16.sys.rtl.env_delete_missing");
            if (!env_ok || !env) { _ret = P16_MISSING; }
            else {
                NTSTATUS s1 = pEnvSet(&env, &k, NULL);
                WCHAR ob[32]; memset(ob, 0, sizeof(ob));
                TT_UNICODE_STRING out;
                out.Length = 0; out.MaximumLength = sizeof(ob); out.Buffer = ob;
                NTSTATUS s2 = pEnvQry(env, &k, &out);
                _ret = (uint32_t)s2;
                snprintf(_extra, sizeof(_extra), "del=0x%08lx", (unsigned long)(uint32_t)s1);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (env && pEnvDel) pEnvDel(env);
    }
}

static P16_NOINLINE void probe_pass16_all(void)
{
    p16_lsv_audit();
    p16_ntq_probes();
    p16_vm_probes();
    p16_sys_kusd_peb_probes();
    p16_sys_xstate_probes();
    p16_sys_exc_probes();
    p16_sys_rtl_apiset_probes();
}
