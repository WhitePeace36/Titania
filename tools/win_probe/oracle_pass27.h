/*
 * oracle_pass27.h: Oracle Pass 27 — Discovered Win26100 & Runtime Deep Invariants.
 *
 *   p27.vm.*     MEM_RESET_UNDO+PAGE_NOACCESS, ProcessAppMemoryInfo, bad SD LastStatusValue,
 *                GetExitCodeThread, DuplicateHandle token pseudo-handles (-4/-5/-6),
 *                NtReadVirtualMemory mapped/NOACCESS boundary
 *   p27.fs.*     FileDispositionInfoEx precedence (handle vs access vs flags), ADS path edges
 *   p27.nt.*     RtlQueryAtomInAtomTable (NULL name + valid len, small buf, pin/delete),
 *                NtQueryWnfStateData (well-known unwritten, temp/perm nonexistent, malformed)
 *   p27.com.*    CLSID_PSFactoryBuffer marshal/release/disconnect, CreateClassMoniker QI/marshal,
 *                ext-ms-win-usp10 + gdi32full ScriptItemize, InputPane STA vs MTA,
 *                CryptographicBuffer::DecodeFromBase64String edge cases
 *   p27.secui.*  LsaOpenPolicy access masks, DCompositionCreateDevice2(NULL),
 *                ITfThreadMgr::GetFocus, ITfCategoryMgr::GetGUID(0), IUIAutomation bogus HWND,
 *                EM_GETTEXTLENGTHEX matrix, mscms NULL vs bogus handle
 *   p27.ldr.*    kernel32 ordinal #1 vs #97, NtQuerySystemInformation(5/11),
 *                EnumServicesStatusExW(SERVICE_DRIVER) PID==0, RtlIsNameInExpression DOS wildcards
 *
 * Included by errcode_oracle.c right before main(). Entry point:
 *   probe_pass27_all()
 */

#define P27_MISSING      0xDEADFEEDu
#define P27_LSV_SENTINEL 0x55AA2727u
#define P27_N(a)         (sizeof(a) / sizeof((a)[0]))
#define P27_VTBL(p)      (*(void ***)(p))
#define P27_M(p, s, r, a) ((r (WINAPI *) a)(P27_VTBL(p)[s]))

typedef NTSTATUS (NTAPI *fn_p27_RtlGetLastNtStatus)(void);
typedef ULONG    (NTAPI *fn_p27_RtlSetLastErrorFromStatus)(NTSTATUS);

static void p27_rel(void **pp)
{
    if (pp && *pp) {
        void *p = *pp;
        *pp = NULL;
        P27_M(p, 2, ULONG, (void *))(p);
    }
}

static HRESULT p27_qi(void *obj, const GUID *iid, void **out)
{
    if (!obj || !out) return (HRESULT)0x80070057u;
    *out = NULL;
    return P27_M(obj, 0, HRESULT, (void *, const GUID *, void **))(obj, iid, out);
}

static void p27_seed_lsv(fn_p27_RtlSetLastErrorFromStatus pSet)
{
    if (pSet) pSet((NTSTATUS)P27_LSV_SENTINEL);
    SetLastError(GLE_SENTINEL);
}

static void p27_fmt_lsv(char *buf, size_t cap, fn_p27_RtlGetLastNtStatus pGet, const char *tail)
{
    if (!pGet) {
        snprintf(buf, cap, "lsv=NA%s%s", (tail && tail[0]) ? " " : "", tail ? tail : "");
        return;
    }
    uint32_t v = (uint32_t)pGet();
    if (v == P27_LSV_SENTINEL)
        snprintf(buf, cap, "lsv=UNCHANGED%s%s", (tail && tail[0]) ? " " : "", tail ? tail : "");
    else
        snprintf(buf, cap, "lsv=0x%08lx%s%s", (unsigned long)v, (tail && tail[0]) ? " " : "", tail ? tail : "");
}

static void p27_us_init(TT_UNICODE_STRING *us, WCHAR *buf)
{
    size_t len = buf ? wcslen(buf) : 0;
    us->Length = (USHORT)(len * sizeof(WCHAR));
    us->MaximumLength = (USHORT)((len + 1) * sizeof(WCHAR));
    us->Buffer = buf;
}

static const GUID p27_iid_unknown    = {0x00000000u,0x0000u,0x0000u,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID p27_iid_cf         = {0x00000001u,0x0000u,0x0000u,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID p27_iid_imarshal   = {0x00000003u,0x0000u,0x0000u,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID p27_iid_imoniker   = {0x0000000Fu,0x0000u,0x0000u,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID p27_iid_ipersist   = {0x0000010Cu,0x0000u,0x0000u,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID p27_clsid_psfac    = {0x00000320u,0x0000u,0x0000u,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static const GUID p27_iid_insp       = {0xAF86E2E0u,0xB12Du,0x4C6Au,{0x9C,0x5A,0xD7,0xAA,0x65,0x10,0x1E,0x90}};
static const GUID p27_iid_cbstat     = {0x320B7E22u,0x3CB0u,0x4CDFu,{0x86,0x63,0x1D,0x28,0x91,0x00,0x65,0xEB}};
static const GUID p27_iid_dcomp2     = {0x75F6468Du,0x1B8Eu,0x447Cu,{0x9B,0xC6,0x75,0xFE,0xA8,0x0B,0x5B,0x25}};
static const GUID p27_iid_dcomp_desk = {0x5F4633FEu,0x1E08u,0x4CB8u,{0x8C,0x75,0xCE,0x24,0x33,0x3F,0x56,0x02}};
static const GUID p27_clsid_tf_tm    = {0x529A9E6Bu,0x6587u,0x4F23u,{0xAB,0x9E,0x9C,0x7D,0x68,0x3E,0x3C,0x50}};
static const GUID p27_iid_tf_tm      = {0xAA80E801u,0x2021u,0x11D2u,{0x93,0xE0,0x00,0x60,0xB0,0x67,0xB8,0x6E}};
static const GUID p27_clsid_tf_cat   = {0xA4B544A1u,0x438Du,0x4B41u,{0x93,0x25,0x86,0x95,0x23,0xE2,0xD6,0xC7}};
static const GUID p27_iid_tf_cat     = {0xC3ACEFB5u,0xF69Du,0x4905u,{0x93,0x8F,0xFC,0xAD,0xCF,0x4B,0xE8,0x30}};
static const GUID p27_clsid_uia      = {0xFF48DBA4u,0x60EFu,0x4201u,{0xAA,0x87,0x54,0x10,0x3E,0xEF,0x59,0x4E}};
static const GUID p27_iid_uia        = {0x30CBE57Du,0xD9D0u,0x452Au,{0xAB,0x13,0x7A,0xC5,0xAC,0x48,0x25,0xEE}};

/* ================================================================== 1. VM / Process / LastStatusValue */

typedef struct {
    ULONG64 AvailableCommit;
    ULONG64 PrivateCommitUsage;
    ULONG64 PeakPrivateCommitUsage;
    ULONG64 TotalCommitUsage;
} P27_APP_MEMORY_INFORMATION;

static void probe_pass27_vm(void)
{
    typedef BOOL     (WINAPI *fn_GetProcInfo)(HANDLE, ULONG, PVOID, DWORD);
    typedef NTSTATUS (NTAPI  *fn_NtReadVM)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);

    fn_p27_RtlGetLastNtStatus        pGetLsv  = (fn_p27_RtlGetLastNtStatus)gpa("ntdll.dll", "RtlGetLastNtStatus");
    fn_p27_RtlSetLastErrorFromStatus pSetLsv  = (fn_p27_RtlSetLastErrorFromStatus)gpa("ntdll.dll", "RtlSetLastWin32ErrorAndNtStatusFromNtStatus");
    fn_GetProcInfo                   pGPI     = (fn_GetProcInfo)gpa("kernel32.dll", "GetProcessInformation");
    fn_NtReadVM                      pNtRead  = (fn_NtReadVM)gpa("ntdll.dll", "NtReadVirtualMemory");
    HANDLE cur = GetCurrentProcess();

    /* VirtualAlloc(MEM_RESET_UNDO, PAGE_NOACCESS): must succeed AND keep PAGE_READWRITE */
    PROBE_BEGIN("p27.vm.reset_undo_noaccess");
        void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!p) {
            _ret = 0;
        } else {
            *(volatile DWORD *)p = 0x12345678u;
            void *r1 = VirtualAlloc(p, 4096, MEM_RESET, PAGE_READWRITE);
            void *r2 = VirtualAlloc(p, 4096, MEM_RESET_UNDO, PAGE_NOACCESS);
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            SIZE_T q = VirtualQuery(p, &mbi, sizeof(mbi));
            *(volatile DWORD *)p = 0x87654321u;
            DWORD v = *(volatile DWORD *)p;
            _ret = (r1 != NULL && r2 != NULL && q != 0 && mbi.Protect == PAGE_READWRITE && v == 0x87654321u) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "r2=%d prot=0x%lx rw=%d",
                     r2 != NULL ? 1 : 0, (unsigned long)mbi.Protect, v == 0x87654321u ? 1 : 0);
            VirtualFree(p, 0, MEM_RELEASE);
        }
    PROBE_END();

    /* GetProcessInformation(ProcessAppMemoryInfo = 2): valid / small / NULL / read-only */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (ro_page) {
        DWORD oldp = 0;
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);
    }

    PROBE_BEGIN("p27.vm.proc_appmem_valid");
        if (!pGPI) { _ret = P27_MISSING; }
        else {
            P27_APP_MEMORY_INFORMATION ami;
            memset(&ami, 0, sizeof(ami));
            p27_seed_lsv(pSetLsv);
            BOOL ok = pGPI(cur, 2 /* ProcessAppMemoryInfo */, &ami, (DWORD)sizeof(ami));
            DWORD gle = GetLastError();
            char tail[32];
            snprintf(tail, sizeof(tail), "nz=%d", (ami.TotalCommitUsage > 0 || ami.AvailableCommit > 0) ? 1 : 0);
            p27_fmt_lsv(_extra, sizeof(_extra), pGetLsv, tail);
            _ret = ok ? 1u : 0u;
            SetLastError(gle);
        }
    PROBE_END();

    PROBE_BEGIN("p27.vm.proc_appmem_small");
        if (!pGPI) { _ret = P27_MISSING; }
        else {
            P27_APP_MEMORY_INFORMATION ami;
            memset(&ami, 0, sizeof(ami));
            p27_seed_lsv(pSetLsv);
            BOOL ok = pGPI(cur, 2, &ami, 16u);
            DWORD gle = GetLastError();
            p27_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
            _ret = ok ? 1u : 0u;
            SetLastError(gle);
        }
    PROBE_END();

    PROBE_BEGIN("p27.vm.proc_appmem_null");
        if (!pGPI) { _ret = P27_MISSING; }
        else {
            p27_seed_lsv(pSetLsv);
            BOOL ok = pGPI(cur, 2, NULL, (DWORD)sizeof(P27_APP_MEMORY_INFORMATION));
            DWORD gle = GetLastError();
            p27_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
            _ret = ok ? 1u : 0u;
            SetLastError(gle);
        }
    PROBE_END();

    PROBE_BEGIN("p27.vm.proc_appmem_ro");
        if (!pGPI || !ro_page) { _ret = P27_MISSING; }
        else {
            p27_seed_lsv(pSetLsv);
            BOOL ok = pGPI(cur, 2, ro_page, (DWORD)sizeof(P27_APP_MEMORY_INFORMATION));
            DWORD gle = GetLastError();
            p27_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
            _ret = ok ? 1u : 0u;
            SetLastError(gle);
        }
    PROBE_END();

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);

    /* CreateEventA / CreateMutexA / CreateWaitableTimerA with invalid SD (Revision = 7) */
    {
        SECURITY_DESCRIPTOR sd;
        SECURITY_ATTRIBUTES sa;
        memset(&sd, 0, sizeof(sd));
        sd.Revision = 7;
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = &sd;
        sa.bInheritHandle = FALSE;

        PROBE_BEGIN("p27.vm.create_event_bad_sd");
            p27_seed_lsv(pSetLsv);
            HANDLE h = CreateEventA(&sa, FALSE, FALSE, NULL);
            DWORD gle = GetLastError();
            p27_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
            _ret = h ? 1u : 0u;
            if (h) CloseHandle(h);
            SetLastError(gle);
        PROBE_END();

        PROBE_BEGIN("p27.vm.create_mutex_bad_sd");
            p27_seed_lsv(pSetLsv);
            HANDLE h = CreateMutexA(&sa, FALSE, NULL);
            DWORD gle = GetLastError();
            p27_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
            _ret = h ? 1u : 0u;
            if (h) CloseHandle(h);
            SetLastError(gle);
        PROBE_END();

        PROBE_BEGIN("p27.vm.create_timer_bad_sd");
            p27_seed_lsv(pSetLsv);
            HANDLE h = CreateWaitableTimerA(&sa, FALSE, NULL);
            DWORD gle = GetLastError();
            p27_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
            _ret = h ? 1u : 0u;
            if (h) CloseHandle(h);
            SetLastError(gle);
        PROBE_END();
    }

    /* GetExitCodeThread: bogus handle, NULL out, THREAD_QUERY_LIMITED_INFORMATION */
    PROBE_BEGIN("p27.vm.exit_code_thread_bogus");
        DWORD ec = 0xDEADu;
        p27_seed_lsv(pSetLsv);
        BOOL ok = GetExitCodeThread(g_bogus_h, &ec);
        DWORD gle = GetLastError();
        p27_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
        _ret = ok ? 1u : 0u;
        SetLastError(gle);
    PROBE_END();

    PROBE_BEGIN("p27.vm.exit_code_thread_null_out");
        p27_seed_lsv(pSetLsv);
        BOOL ok = GetExitCodeThread(GetCurrentThread(), NULL);
        DWORD gle = GetLastError();
        p27_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
        _ret = ok ? 1u : 0u;
        SetLastError(gle);
    PROBE_END();

    PROBE_BEGIN("p27.vm.exit_code_thread_limited");
        HANDLE ht = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
        DWORD ec = 0;
        p27_seed_lsv(pSetLsv);
        BOOL ok = ht ? GetExitCodeThread(ht, &ec) : FALSE;
        DWORD gle = GetLastError();
        char tail[32];
        snprintf(tail, sizeof(tail), "open=%d sa=%d", ht != NULL ? 1 : 0, ec == STILL_ACTIVE ? 1 : 0);
        p27_fmt_lsv(_extra, sizeof(_extra), pGetLsv, tail);
        _ret = ok ? 1u : 0u;
        if (ht) CloseHandle(ht);
        SetLastError(gle);
    PROBE_END();

    /* DuplicateHandle on token pseudo-handles -4, -5, -6 (not impersonating vs impersonating) */
    {
        static const struct { const char *tag; LONG_PTR val; } phs[] = {
            { "m4", -4 }, { "m5", -5 }, { "m6", -6 }
        };
        for (int imp = 0; imp < 2; imp++) {
            BOOL did_imp = FALSE;
            if (imp) did_imp = ImpersonateSelf(SecurityImpersonation);
            for (size_t i = 0; i < P27_N(phs); i++) {
                char id[64];
                snprintf(id, sizeof(id), "p27.vm.dup_pseudo_%s_%s", phs[i].tag, imp ? "imp" : "noimp");
                PROBE_BEGIN(id);
                    if (imp && !did_imp) {
                        _ret = P27_MISSING;
                    } else {
                        HANDLE out = NULL;
                        p27_seed_lsv(pSetLsv);
                        BOOL ok = DuplicateHandle(cur, (HANDLE)phs[i].val, cur, &out, 0, FALSE, DUPLICATE_SAME_ACCESS);
                        DWORD gle = GetLastError();
                        char tail[32];
                        snprintf(tail, sizeof(tail), "h=%d", out != NULL ? 1 : 0);
                        p27_fmt_lsv(_extra, sizeof(_extra), pGetLsv, tail);
                        _ret = ok ? 1u : 0u;
                        if (out) CloseHandle(out);
                        SetLastError(gle);
                    }
                PROBE_END();
            }
            if (did_imp) RevertToSelf();
        }
    }

    /* NtReadVirtualMemory across RW-page + PAGE_NOACCESS-page boundary */
    PROBE_BEGIN("p27.vm.ntreadvm_boundary");
        if (!pNtRead) { _ret = P27_MISSING; }
        else {
            BYTE *p = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (!p) {
                _ret = P27_MISSING;
            } else {
                memset(p, 0xAB, 4096);
                DWORD oldp = 0;
                VirtualProtect(p + 4096, 4096, PAGE_NOACCESS, &oldp);
                BYTE dst[32];
                memset(dst, 0x55, sizeof(dst));
                SIZE_T nr = 0xDEADu;
                NTSTATUS st = pNtRead(cur, p + 4096 - 16, dst, 32, &nr);
                _ret = (uint32_t)st;
                snprintf(_extra, sizeof(_extra), "nr=%lu b0=0x%02x", (unsigned long)nr, (unsigned)dst[0]);
                VirtualFree(p, 0, MEM_RELEASE);
            }
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
}

/* ================================================================== 2. NTFS / File / Path / Disposition */

static void probe_pass27_fs(void)
{
    typedef BOOL (WINAPI *fn_SetFileInfoByHandle)(HANDLE, DWORD, LPVOID, DWORD);

    fn_p27_RtlGetLastNtStatus        pGetLsv = (fn_p27_RtlGetLastNtStatus)gpa("ntdll.dll", "RtlGetLastNtStatus");
    fn_p27_RtlSetLastErrorFromStatus pSetLsv = (fn_p27_RtlSetLastErrorFromStatus)gpa("ntdll.dll", "RtlSetLastWin32ErrorAndNtStatusFromNtStatus");
    fn_SetFileInfoByHandle           pSFIH   = (fn_SetFileInfoByHandle)gpa("kernel32.dll", "SetFileInformationByHandle");

    WCHAR fpath[MAX_PATH];
    swprintf(fpath, MAX_PATH, L"%ls\\tt_p27_disp_%lu.tmp", g_tmp_dir, (unsigned long)GetCurrentProcessId());
    {
        HANDLE h = CreateFileW(fpath, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }

    /* SetFileInformationByHandle(FileDispositionInfoEx = 21) invalid flags 0x80000000 precedence */
    PROBE_BEGIN("p27.fs.dispex_bad_flags_invalid_h");
        if (!pSFIH) { _ret = P27_MISSING; }
        else {
            DWORD fl = 0x80000000u;
            p27_seed_lsv(pSetLsv);
            BOOL ok = pSFIH(INVALID_HANDLE_VALUE, 21 /* FileDispositionInfoEx */, &fl, sizeof(fl));
            DWORD gle = GetLastError();
            p27_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
            _ret = ok ? 1u : 0u;
            SetLastError(gle);
        }
    PROBE_END();

    PROBE_BEGIN("p27.fs.dispex_bad_flags_readonly");
        if (!pSFIH) { _ret = P27_MISSING; }
        else {
            HANDLE h = CreateFileW(fpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h == INVALID_HANDLE_VALUE) { _ret = P27_MISSING; }
            else {
                DWORD fl = 0x80000000u;
                p27_seed_lsv(pSetLsv);
                BOOL ok = pSFIH(h, 21, &fl, sizeof(fl));
                DWORD gle = GetLastError();
                p27_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
                _ret = ok ? 1u : 0u;
                CloseHandle(h);
                SetLastError(gle);
            }
        }
    PROBE_END();

    PROBE_BEGIN("p27.fs.dispex_bad_flags_delete");
        if (!pSFIH) { _ret = P27_MISSING; }
        else {
            HANDLE h = CreateFileW(fpath, DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h == INVALID_HANDLE_VALUE) { _ret = P27_MISSING; }
            else {
                DWORD fl = 0x80000000u;
                p27_seed_lsv(pSetLsv);
                BOOL ok = pSFIH(h, 21, &fl, sizeof(fl));
                DWORD gle = GetLastError();
                p27_fmt_lsv(_extra, sizeof(_extra), pGetLsv, "");
                _ret = ok ? 1u : 0u;
                CloseHandle(h);
                SetLastError(gle);
            }
        }
    PROBE_END();

    DeleteFileW(fpath);

    /* CreateFileW ADS path edge cases */
    WCHAR ads_base[MAX_PATH], ads_nt[MAX_PATH + 32], ads_gr[MAX_PATH + 48];
    swprintf(ads_base, MAX_PATH, L"%ls\\tt_p27_ads_%lu.txt", g_tmp_dir, (unsigned long)GetCurrentProcessId());
    {
        HANDLE h = CreateFileW(ads_base, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
    swprintf(ads_nt, P27_N(ads_nt), L"\\??\\%ls:bar", ads_base);
    swprintf(ads_gr, P27_N(ads_gr), L"\\\\?\\GLOBALROOT\\??\\%ls:bar", ads_base);

    PROBE_BEGIN("p27.fs.ads_nt_prefix");
        HANDLE h = CreateFileW(ads_nt, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD gle = GetLastError();
        _ret = (h != INVALID_HANDLE_VALUE) ? 1u : 0u;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        SetLastError(gle);
    PROBE_END();

    PROBE_BEGIN("p27.fs.ads_globalroot");
        HANDLE h = CreateFileW(ads_gr, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD gle = GetLastError();
        DWORD wr = 0;
        if (h != INVALID_HANDLE_VALUE) {
            WriteFile(h, "ads!", 4, &wr, NULL);
            CloseHandle(h);
        }
        _ret = (h != INVALID_HANDLE_VALUE) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "wr=%lu", (unsigned long)wr);
        SetLastError(gle);
    PROBE_END();

    DeleteFileW(ads_base);

    /* Read-only OPEN_EXISTING probes on C:\ root ADS malformed names (never mutates C:\) */
    {
        static const struct { const char *id; LPCWSTR path; } bad_ads[] = {
            { "p27.fs.ads_dot_evil",        L"C:\\.:evil"  },
            { "p27.fs.ads_dotdot_evil",     L"C:\\..:evil" },
            { "p27.fs.ads_root_colon_evil", L"C:\\:evil"   },
        };
        for (size_t i = 0; i < P27_N(bad_ads); i++) {
            PROBE_BEGIN(bad_ads[i].id);
                HANDLE h = CreateFileW(bad_ads[i].path, GENERIC_READ,
                                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                       NULL, OPEN_EXISTING, 0, NULL);
                DWORD gle = GetLastError();
                _ret = (h != INVALID_HANDLE_VALUE) ? 1u : 0u;
                if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
                SetLastError(gle);
            PROBE_END();
        }
    }
}

/* ================================================================== 3. Atom Table & WNF Edge Cases */

static void probe_pass27_nt(void)
{
    typedef NTSTATUS (NTAPI *fn_RtlCreateAtomTable)(ULONG, void **);
    typedef NTSTATUS (NTAPI *fn_RtlAddAtomToAtomTable)(void *, const WCHAR *, USHORT *);
    typedef NTSTATUS (NTAPI *fn_RtlQueryAtomInAtomTable)(void *, USHORT, ULONG *, ULONG *, WCHAR *, ULONG *);
    typedef NTSTATUS (NTAPI *fn_RtlPinAtomInAtomTable)(void *, USHORT);
    typedef NTSTATUS (NTAPI *fn_RtlDeleteAtomFromAtomTable)(void *, USHORT);
    typedef NTSTATUS (NTAPI *fn_RtlDestroyAtomTable)(void *);
    typedef NTSTATUS (NTAPI *fn_NtQueryWnfStateData)(const ULONGLONG *, const void *, const void *, ULONG *, void *, ULONG *);

    fn_RtlCreateAtomTable        pAtCreate  = (fn_RtlCreateAtomTable)gpa("ntdll.dll", "RtlCreateAtomTable");
    fn_RtlAddAtomToAtomTable     pAtAdd     = (fn_RtlAddAtomToAtomTable)gpa("ntdll.dll", "RtlAddAtomToAtomTable");
    fn_RtlQueryAtomInAtomTable   pAtQuery   = (fn_RtlQueryAtomInAtomTable)gpa("ntdll.dll", "RtlQueryAtomInAtomTable");
    fn_RtlPinAtomInAtomTable     pAtPin     = (fn_RtlPinAtomInAtomTable)gpa("ntdll.dll", "RtlPinAtomInAtomTable");
    fn_RtlDeleteAtomFromAtomTable pAtDel    = (fn_RtlDeleteAtomFromAtomTable)gpa("ntdll.dll", "RtlDeleteAtomFromAtomTable");
    fn_RtlDestroyAtomTable       pAtDestroy = (fn_RtlDestroyAtomTable)gpa("ntdll.dll", "RtlDestroyAtomTable");
    fn_NtQueryWnfStateData       pWnf       = (fn_NtQueryWnfStateData)gpa("ntdll.dll", "NtQueryWnfStateData");

    void *atbl = NULL;
    USHORT a1 = 0;
    if (pAtCreate && pAtAdd) {
        if (pAtCreate(37, &atbl) == 0 && atbl) {
            if (pAtAdd(atbl, L"P27AtomEdge", &a1) != 0) a1 = 0;
        }
    }

    PROBE_BEGIN("p27.nt.atom_query_null_name_valid_len");
        if (!pAtQuery || !atbl || !a1) { _ret = P27_MISSING; }
        else {
            ULONG ref = 99, pin = 99, len = 64;
            _ret = (uint32_t)pAtQuery(atbl, a1, &ref, &pin, NULL, &len);
            snprintf(_extra, sizeof(_extra), "ref=%lu pin=%lu len=%lu",
                     (unsigned long)ref, (unsigned long)pin, (unsigned long)len);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p27.nt.atom_query_small_buf");
        if (!pAtQuery || !atbl || !a1) { _ret = P27_MISSING; }
        else {
            ULONG ref = 99, pin = 99, len = 4;
            WCHAR nbuf[8];
            memset(nbuf, 0, sizeof(nbuf));
            _ret = (uint32_t)pAtQuery(atbl, a1, &ref, &pin, nbuf, &len);
            snprintf(_extra, sizeof(_extra), "ref=%lu len=%lu", (unsigned long)ref, (unsigned long)len);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p27.nt.atom_pin_delete");
        if (!pAtPin || !pAtDel || !pAtQuery || !atbl || !a1) { _ret = P27_MISSING; }
        else {
            NTSTATUS sp = pAtPin(atbl, a1);
            NTSTATUS sd = pAtDel(atbl, a1);
            ULONG ref = 99, pin = 99, len = 64;
            WCHAR nbuf[32];
            memset(nbuf, 0, sizeof(nbuf));
            NTSTATUS sq = pAtQuery(atbl, a1, &ref, &pin, nbuf, &len);
            _ret = (uint32_t)sd;
            snprintf(_extra, sizeof(_extra), "sp=0x%lx sq=0x%lx ref=%lu pin=%lu",
                     (unsigned long)(uint32_t)sp, (unsigned long)(uint32_t)sq,
                     (unsigned long)ref, (unsigned long)pin);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    if (atbl && pAtDestroy) pAtDestroy(atbl);

    /* WNF state name edge cases (raw header XOR WNF_STATE_KEY) */
    {
        const ULONGLONG wnf_key = 0x41C64E6DA3BC0074ULL;
        /* Low 32 bits: version[3:0] | lifetime[5:4] | scope[9:6] | permData[10] | unique[31:11] */
        const ULONGLONG sn_wk_unwritten = (((ULONGLONG)0x50323757u << 32) | (1u | (0u << 4) | (0u << 6) | (0x12345u << 11))) ^ wnf_key;
        const ULONGLONG sn_temp_missing = (((ULONGLONG)0x50323754u << 32) | (1u | (3u << 4) | (3u << 6) | (0x12345u << 11))) ^ wnf_key;
        const ULONGLONG sn_perm_missing = (((ULONGLONG)0x50323750u << 32) | (1u | (1u << 4) | (0u << 6) | (0x12345u << 11))) ^ wnf_key;
        const ULONGLONG sn_bad_ver      = (((ULONGLONG)0x50323756u << 32) | (0u | (0u << 4) | (0u << 6) | (0x12345u << 11))) ^ wnf_key;
        const ULONGLONG sn_bad_scope    = (((ULONGLONG)0x50323753u << 32) | (1u | (0u << 4) | (15u << 6) | (0x12345u << 11))) ^ wnf_key;

        static const struct { const char *id; int idx; } wcases[] = {
            { "p27.nt.wnf_wellknown_unwritten", 0 },
            { "p27.nt.wnf_temp_nonexistent",    1 },
            { "p27.nt.wnf_perm_nonexistent",    2 },
            { "p27.nt.wnf_bad_version",         3 },
            { "p27.nt.wnf_bad_scope",           4 },
        };
        const ULONGLONG sns[5] = { sn_wk_unwritten, sn_temp_missing, sn_perm_missing, sn_bad_ver, sn_bad_scope };

        for (size_t i = 0; i < P27_N(wcases); i++) {
            PROBE_BEGIN(wcases[i].id);
                if (!pWnf) { _ret = P27_MISSING; }
                else {
                    ULONGLONG sn = sns[wcases[i].idx];
                    ULONG stamp = 0xDEADu, sz = 64;
                    BYTE wbuf[64];
                    memset(wbuf, 0, sizeof(wbuf));
                    _ret = (uint32_t)pWnf(&sn, NULL, NULL, &stamp, wbuf, &sz);
                    snprintf(_extra, sizeof(_extra), "stamp=%lu sz=%lu", (unsigned long)stamp, (unsigned long)sz);
                }
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        }
    }
}

/* ================================================================== 4. COM / OLE / WinRT / API-Set */

static DWORD WINAPI p27_winrt_inputpane_thread(LPVOID param)
{
    int is_mta = (int)(intptr_t)param;
    typedef HRESULT (WINAPI *fn_RoInit)(ULONG);
    typedef void    (WINAPI *fn_RoUnin)(void);
    typedef HRESULT (WINAPI *fn_RoFac)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_WCreate)(const WCHAR *, UINT32, void **);
    typedef HRESULT (WINAPI *fn_WDel)(void *);

    fn_RoInit   pRoInit   = (fn_RoInit)gpa("combase.dll", "RoInitialize");
    fn_RoUnin   pRoUnin   = (fn_RoUnin)gpa("combase.dll", "RoUninitialize");
    fn_RoFac    pRoFac    = (fn_RoFac)gpa("combase.dll", "RoGetActivationFactory");
    fn_WCreate  pWCreate  = (fn_WCreate)gpa("combase.dll", "WindowsCreateString");
    fn_WDel     pWDel     = (fn_WDel)gpa("combase.dll", "WindowsDeleteString");

    const char *pid = is_mta ? "p27.com.winrt_inputpane_mta" : "p27.com.winrt_inputpane_sta";
    HRESULT hr_init = pRoInit ? pRoInit(is_mta ? 1u /* RO_INIT_MULTITHREADED */ : 0u /* RO_INIT_SINGLETHREADED */) : (HRESULT)0x80004005u;

    PROBE_BEGIN(pid);
        if (!pRoInit || !pRoFac || !pWCreate || !pWDel) { _ret = P27_MISSING; }
        else {
            static const WCHAR cname[] = L"Windows.UI.ViewManagement.InputPane";
            void *cid = NULL, *fac = NULL;
            pWCreate(cname, (UINT32)(P27_N(cname) - 1), &cid);
            HRESULT hr = cid ? pRoFac(cid, &p27_iid_insp, &fac) : (HRESULT)0x80004005u;
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "init=0x%lx fac=%d",
                     (unsigned long)(uint32_t)hr_init, fac != NULL ? 1 : 0);
            if (cid) pWDel(cid);
            p27_rel(&fac);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    if (SUCCEEDED(hr_init) && pRoUnin) pRoUnin();
    return 0;
}

static DWORD WINAPI p27_com_sta_thread(LPVOID param)
{
    (void)param;
    typedef HRESULT (WINAPI *fn_CoInitEx)(void *, DWORD);
    typedef void    (WINAPI *fn_CoUninit)(void);
    typedef HRESULT (WINAPI *fn_CoGetClassObject)(const GUID *, DWORD, void *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_CreateStreamOnHGlobal)(HGLOBAL, BOOL, void **);
    typedef HRESULT (WINAPI *fn_CoMarshalInterface)(void *, const GUID *, void *, DWORD, void *, DWORD);
    typedef HRESULT (WINAPI *fn_CoUnmarshalInterface)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_CoReleaseMarshalData)(void *);
    typedef HRESULT (WINAPI *fn_CoDisconnectObject)(void *, DWORD);
    typedef HRESULT (WINAPI *fn_CreateClassMoniker)(const GUID *, void **);
    typedef HRESULT (WINAPI *fn_RoInit)(ULONG);
    typedef void    (WINAPI *fn_RoUnin)(void);
    typedef HRESULT (WINAPI *fn_RoFac)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_WCreate)(const WCHAR *, UINT32, void **);
    typedef HRESULT (WINAPI *fn_WDel)(void *);

    fn_CoInitEx             pCoInit   = (fn_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
    fn_CoUninit             pCoUnin   = (fn_CoUninit)gpa("ole32.dll", "CoUninitialize");
    fn_CoGetClassObject     pGCO      = (fn_CoGetClassObject)gpa("ole32.dll", "CoGetClassObject");
    fn_CreateStreamOnHGlobal pMkStm   = (fn_CreateStreamOnHGlobal)gpa("ole32.dll", "CreateStreamOnHGlobal");
    fn_CoMarshalInterface   pMarshal  = (fn_CoMarshalInterface)gpa("ole32.dll", "CoMarshalInterface");
    fn_CoUnmarshalInterface pUnmarsh  = (fn_CoUnmarshalInterface)gpa("ole32.dll", "CoUnmarshalInterface");
    fn_CoReleaseMarshalData pRelMsh   = (fn_CoReleaseMarshalData)gpa("ole32.dll", "CoReleaseMarshalData");
    fn_CoDisconnectObject   pDisconn  = (fn_CoDisconnectObject)gpa("ole32.dll", "CoDisconnectObject");
    fn_CreateClassMoniker   pClsMk    = (fn_CreateClassMoniker)gpa("ole32.dll", "CreateClassMoniker");
    fn_RoInit               pRoInit   = (fn_RoInit)gpa("combase.dll", "RoInitialize");
    fn_RoUnin               pRoUnin   = (fn_RoUnin)gpa("combase.dll", "RoUninitialize");
    fn_RoFac                pRoFac    = (fn_RoFac)gpa("combase.dll", "RoGetActivationFactory");
    fn_WCreate              pWCreate  = (fn_WCreate)gpa("combase.dll", "WindowsCreateString");
    fn_WDel                 pWDel     = (fn_WDel)gpa("combase.dll", "WindowsDeleteString");

    HRESULT hr_co = pCoInit ? pCoInit(NULL, 2 /* COINIT_APARTMENTTHREADED */) : (HRESULT)0x80004005u;

    /* CLSID_PSFactoryBuffer: CoGetClassObject -> CreateInstance -> QI(IMarshal) -> Marshal/Release/Disconnect */
    void *ps_cf = NULL, *ps_obj = NULL;
    PROBE_BEGIN("p27.com.psfactory_gco");
        if (!pGCO) { _ret = P27_MISSING; }
        else {
            _ret = (uint32_t)pGCO(&p27_clsid_psfac, 1 /* CLSCTX_INPROC_SERVER */, NULL, &p27_iid_cf, &ps_cf);
            snprintf(_extra, sizeof(_extra), "nonnull=%d", ps_cf != NULL ? 1 : 0);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p27.com.psfactory_create");
        if (!ps_cf) { _ret = P27_MISSING; }
        else {
            _ret = (uint32_t)P27_M(ps_cf, 3, HRESULT, (void *, void *, const GUID *, void **))(
                ps_cf, NULL, &p27_iid_unknown, &ps_obj);
            snprintf(_extra, sizeof(_extra), "nonnull=%d", ps_obj != NULL ? 1 : 0);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p27.com.psfactory_qi_imarshal");
        if (!ps_obj) { _ret = P27_MISSING; }
        else {
            void *im = NULL;
            _ret = (uint32_t)p27_qi(ps_obj, &p27_iid_imarshal, &im);
            snprintf(_extra, sizeof(_extra), "nonnull=%d", im != NULL ? 1 : 0);
            p27_rel(&im);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p27.com.psfactory_marshal_release");
        if (!ps_obj || !pMkStm || !pMarshal || !pRelMsh || !pDisconn) { _ret = P27_MISSING; }
        else {
            void *stm = NULL;
            HRESULT hm = pMkStm(NULL, TRUE, &stm);
            HRESULT hr_m = SUCCEEDED(hm) ? pMarshal(stm, &p27_iid_unknown, ps_obj, 3 /* MSHCTX_INPROC */, NULL, 0) : hm;
            LARGE_INTEGER z; z.QuadPart = 0;
            if (SUCCEEDED(hr_m) && stm)
                P27_M(stm, 5, HRESULT, (void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *))(stm, z, 0 /* STREAM_SEEK_SET */, NULL);
            HRESULT hr_r = SUCCEEDED(hr_m) ? pRelMsh(stm) : hr_m;
            HRESULT hr_d = pDisconn(ps_obj, 0);
            _ret = (uint32_t)(FAILED(hr_m) ? hr_m : (FAILED(hr_r) ? hr_r : hr_d));
            snprintf(_extra, sizeof(_extra), "m=0x%lx r=0x%lx d=0x%lx",
                     (unsigned long)(uint32_t)hr_m, (unsigned long)(uint32_t)hr_r, (unsigned long)(uint32_t)hr_d);
            p27_rel(&stm);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    p27_rel(&ps_obj);
    p27_rel(&ps_cf);

    /* CreateClassMoniker: QI(IPersist), QI(IMarshal), CoMarshalInterface + CoUnmarshalInterface roundtrip */
    void *cmk = NULL;
    PROBE_BEGIN("p27.com.clsmk_create");
        if (!pClsMk) { _ret = P27_MISSING; }
        else {
            _ret = (uint32_t)pClsMk(&p27_clsid_psfac, &cmk);
            snprintf(_extra, sizeof(_extra), "nonnull=%d", cmk != NULL ? 1 : 0);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p27.com.clsmk_qi_ipersist");
        if (!cmk) { _ret = P27_MISSING; }
        else {
            void *p = NULL;
            _ret = (uint32_t)p27_qi(cmk, &p27_iid_ipersist, &p);
            snprintf(_extra, sizeof(_extra), "nonnull=%d", p != NULL ? 1 : 0);
            p27_rel(&p);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p27.com.clsmk_qi_imarshal");
        if (!cmk) { _ret = P27_MISSING; }
        else {
            void *im = NULL;
            _ret = (uint32_t)p27_qi(cmk, &p27_iid_imarshal, &im);
            snprintf(_extra, sizeof(_extra), "nonnull=%d", im != NULL ? 1 : 0);
            p27_rel(&im);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p27.com.clsmk_marshal_rt");
        if (!cmk || !pMkStm || !pMarshal || !pUnmarsh) { _ret = P27_MISSING; }
        else {
            void *stm = NULL, *cmk2 = NULL;
            HRESULT hm = pMkStm(NULL, TRUE, &stm);
            HRESULT hr_m = SUCCEEDED(hm) ? pMarshal(stm, &p27_iid_imoniker, cmk, 3 /* MSHCTX_INPROC */, NULL, 0) : hm;
            LARGE_INTEGER z; z.QuadPart = 0;
            if (SUCCEEDED(hr_m) && stm)
                P27_M(stm, 5, HRESULT, (void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *))(stm, z, 0, NULL);
            HRESULT hr_u = SUCCEEDED(hr_m) ? pUnmarsh(stm, &p27_iid_imoniker, &cmk2) : hr_m;
            HRESULT hr_eq = (SUCCEEDED(hr_u) && cmk2) ? P27_M(cmk, 13, HRESULT, (void *, void *))(cmk, cmk2) : (HRESULT)0x80004005u;
            _ret = (uint32_t)(FAILED(hr_m) ? hr_m : hr_u);
            snprintf(_extra, sizeof(_extra), "m=0x%lx u=0x%lx eq=0x%lx",
                     (unsigned long)(uint32_t)hr_m, (unsigned long)(uint32_t)hr_u, (unsigned long)(uint32_t)hr_eq);
            p27_rel(&cmk2);
            p27_rel(&stm);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    p27_rel(&cmk);

    /* CryptographicBuffer::DecodeFromBase64String edge cases */
    {
        HRESULT hr_ro = pRoInit ? pRoInit(0 /* RO_INIT_SINGLETHREADED */) : (HRESULT)0x80004005u;
        void *cbfac = NULL;
        if (pRoFac && pWCreate && pWDel) {
            void *cid = NULL;
            pWCreate(L"Windows.Security.Cryptography.CryptographicBuffer", 49, &cid);
            if (cid) { pRoFac(cid, &p27_iid_cbstat, &cbfac); pWDel(cid); }
        }
        static const struct { const char *id; LPCWSTR b64; UINT32 len; } b64_cases[] = {
            { "p27.com.winrt_b64_empty",    L"",         0 },
            { "p27.com.winrt_b64_valid",    L"SGVsbG8=", 8 },
            { "p27.com.winrt_b64_bad_len",  L"ABC",      3 },
            { "p27.com.winrt_b64_bad_char", L"AB@D",     4 },
            { "p27.com.winrt_b64_bad_pad",  L"A=BC",     4 },
        };
        for (size_t i = 0; i < P27_N(b64_cases); i++) {
            PROBE_BEGIN(b64_cases[i].id);
                if (!cbfac || !pWCreate || !pWDel) { _ret = P27_MISSING; }
                else {
                    void *hin = NULL, *ibuf = NULL;
                    UINT32 blen = 0xFFFFFFFFu;
                    if (b64_cases[i].len > 0) pWCreate(b64_cases[i].b64, b64_cases[i].len, &hin);
                    HRESULT hr = P27_M(cbfac, 13, HRESULT, (void *, void *, void **))(cbfac, hin, &ibuf);
                    if (SUCCEEDED(hr) && ibuf)
                        P27_M(ibuf, 7, HRESULT, (void *, UINT32 *))(ibuf, &blen);
                    _ret = (uint32_t)hr;
                    snprintf(_extra, sizeof(_extra), "buf=%d blen=%u", ibuf != NULL ? 1 : 0, (unsigned)(ibuf ? blen : 0u));
                    if (hin) pWDel(hin);
                    p27_rel(&ibuf);
                }
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        }
        p27_rel(&cbfac);
        if (SUCCEEDED(hr_ro) && pRoUnin) pRoUnin();
    }

    /* TSF / UIA probes (STA apartment) */
    {
        typedef HRESULT (WINAPI *fn_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
        fn_CoCreateInstance pCCI = (fn_CoCreateInstance)gpa("ole32.dll", "CoCreateInstance");

        PROBE_BEGIN("p27.secui.tsf_get_focus_unfocused");
            if (!pCCI) { _ret = P27_MISSING; }
            else {
                void *tm = NULL, *dm = (void *)(uintptr_t)0x1;
                HRESULT hc = pCCI(&p27_clsid_tf_tm, NULL, 1 /* CLSCTX_INPROC_SERVER */, &p27_iid_tf_tm, &tm);
                HRESULT hf = (SUCCEEDED(hc) && tm) ? P27_M(tm, 7, HRESULT, (void *, void **))(tm, &dm) : hc;
                _ret = (uint32_t)hf;
                snprintf(_extra, sizeof(_extra), "cc=0x%lx dm_null=%d",
                         (unsigned long)(uint32_t)hc, dm == NULL ? 1 : 0);
                if (dm && dm != (void *)(uintptr_t)0x1) p27_rel(&dm);
                p27_rel(&tm);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p27.secui.tsf_catmgr_getguid_zero");
            if (!pCCI) { _ret = P27_MISSING; }
            else {
                void *cm = NULL;
                GUID g;
                memset(&g, 0xAA, sizeof(g));
                HRESULT hc = pCCI(&p27_clsid_tf_cat, NULL, 1, &p27_iid_tf_cat, &cm);
                HRESULT hg = (SUCCEEDED(hc) && cm) ? P27_M(cm, 15, HRESULT, (void *, DWORD, GUID *))(cm, 0u, &g) : hc;
                _ret = (uint32_t)hg;
                snprintf(_extra, sizeof(_extra), "cc=0x%lx", (unsigned long)(uint32_t)hc);
                p27_rel(&cm);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p27.secui.uia_elem_from_bogus_hwnd");
            if (!pCCI) { _ret = P27_MISSING; }
            else {
                void *uia = NULL, *el = NULL;
                HRESULT hc = pCCI(&p27_clsid_uia, NULL, 1, &p27_iid_uia, &uia);
                HRESULT he = (SUCCEEDED(hc) && uia)
                    ? P27_M(uia, 6, HRESULT, (void *, HWND, void **))(uia, (HWND)(uintptr_t)0xdeadbeefu, &el)
                    : hc;
                _ret = (uint32_t)he;
                snprintf(_extra, sizeof(_extra), "cc=0x%lx el=%d",
                         (unsigned long)(uint32_t)hc, el != NULL ? 1 : 0);
                p27_rel(&el);
                p27_rel(&uia);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    }

    if (SUCCEEDED(hr_co) && pCoUnin) pCoUnin();
    return 0;
}

static void probe_pass27_com_winrt(void)
{
    /* API-set / gdi32full ScriptItemize probes */
    PROBE_BEGIN("p27.com.apiset_usp10");
        HMODULE m = LoadLibraryA("ext-ms-win-usp10-l1-1-0.dll");
        void *fn = m ? (void *)(uintptr_t)GetProcAddress(m, "ScriptItemize") : NULL;
        DWORD gle = GetLastError();
        _ret = (m != NULL && fn != NULL) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "mod=%d proc=%d", m != NULL ? 1 : 0, fn != NULL ? 1 : 0);
        if (m) FreeLibrary(m);
        SetLastError(gle);
    PROBE_END();

    PROBE_BEGIN("p27.com.gdi32full_scriptitemize");
        HMODULE m = LoadLibraryA("gdi32full.dll");
        void *fn = m ? (void *)(uintptr_t)GetProcAddress(m, "ScriptItemize") : NULL;
        DWORD gle = GetLastError();
        _ret = (m != NULL && fn != NULL) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "mod=%d proc=%d", m != NULL ? 1 : 0, fn != NULL ? 1 : 0);
        if (m) FreeLibrary(m);
        SetLastError(gle);
    PROBE_END();

    /* Run STA COM + WinRT + TSF/UIA on dedicated STA thread */
    {
        HANDLE th = CreateThread(NULL, 0, p27_com_sta_thread, NULL, 0, NULL);
        if (th) { WaitForSingleObject(th, 15000); CloseHandle(th); }
        else p27_com_sta_thread(NULL);
    }

    /* InputPane STA vs MTA on dedicated fresh threads */
    for (int mta = 0; mta < 2; mta++) {
        HANDLE th = CreateThread(NULL, 0, p27_winrt_inputpane_thread, (LPVOID)(intptr_t)mta, 0, NULL);
        if (th) { WaitForSingleObject(th, 15000); CloseHandle(th); }
        else p27_winrt_inputpane_thread((LPVOID)(intptr_t)mta);
    }
}

/* ================================================================== 5. Security / UI / Color / RichEdit */

typedef struct {
    DWORD flags;
    UINT  codepage;
} P27_GETTEXTLENGTHEX;

static void probe_pass27_secui(void)
{
    /* LsaOpenPolicy access mask matrix */
    {
        typedef NTSTATUS (NTAPI *fn_LsaOpenPolicy)(TT_UNICODE_STRING *, TT_OBJECT_ATTRIBUTES *, ACCESS_MASK, PVOID *);
        typedef NTSTATUS (NTAPI *fn_LsaClose)(PVOID);
        fn_LsaOpenPolicy pLsaOpen  = (fn_LsaOpenPolicy)gpa("advapi32.dll", "LsaOpenPolicy");
        fn_LsaClose      pLsaClose = (fn_LsaClose)gpa("advapi32.dll", "LsaClose");

        static const struct { const char *id; ACCESS_MASK access; } lsa_cases[] = {
            { "p27.secui.lsa_max_allowed", 0x02000000u /* MAXIMUM_ALLOWED */ },
            { "p27.secui.lsa_view_local",  0x00000001u /* POLICY_VIEW_LOCAL_INFORMATION */ },
            { "p27.secui.lsa_undef_bit",   0x00002000u },
            { "p27.secui.lsa_all_bits",    0xFFFFFFFFu },
        };
        for (size_t i = 0; i < P27_N(lsa_cases); i++) {
            PROBE_BEGIN(lsa_cases[i].id);
                if (!pLsaOpen || !pLsaClose) { _ret = P27_MISSING; }
                else {
                    TT_OBJECT_ATTRIBUTES oa;
                    PVOID ph = NULL;
                    memset(&oa, 0, sizeof(oa));
                    oa.Length = sizeof(oa);
                    NTSTATUS st = pLsaOpen(NULL, &oa, lsa_cases[i].access, &ph);
                    _ret = (uint32_t)st;
                    snprintf(_extra, sizeof(_extra), "h=%d", ph != NULL ? 1 : 0);
                    if (ph) pLsaClose(ph);
                }
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        }
    }

    /* DCompositionCreateDevice2(NULL, IID_IDCompositionDevice2 vs IID_IDCompositionDesktopDevice) */
    {
        typedef HRESULT (WINAPI *fn_DCompCreate2)(void *, const GUID *, void **);
        fn_DCompCreate2 pDComp2 = (fn_DCompCreate2)gpa("dcomp.dll", "DCompositionCreateDevice2");

        PROBE_BEGIN("p27.secui.dcomp_dev2_null_dxgi");
            if (!pDComp2) { _ret = P27_MISSING; }
            else {
                void *out = NULL;
                _ret = (uint32_t)pDComp2(NULL, &p27_iid_dcomp2, &out);
                snprintf(_extra, sizeof(_extra), "nonnull=%d", out != NULL ? 1 : 0);
                p27_rel(&out);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p27.secui.dcomp_desktop_null_dxgi");
            if (!pDComp2) { _ret = P27_MISSING; }
            else {
                void *out = NULL;
                _ret = (uint32_t)pDComp2(NULL, &p27_iid_dcomp_desk, &out);
                snprintf(_extra, sizeof(_extra), "nonnull=%d", out != NULL ? 1 : 0);
                p27_rel(&out);
            }
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    }

    /* EM_GETTEXTLENGTHEX matrix (10 probes: 5 flag combos x cp=1200 / cp=CP_ACP) */
    {
        HMODULE hre = LoadLibraryA("msftedit.dll");
        LPCWSTR cls = L"RICHEDIT50W";
        if (!hre) {
            hre = LoadLibraryA("riched20.dll");
            cls = L"RichEdit20W";
        }
        HWND hw = hre ? CreateWindowExW(0, cls, L"", WS_POPUP | ES_MULTILINE,
                                        0, 0, 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL) : NULL;
        if (hw) SetWindowTextW(hw, L"ab\r\ncd");

        static const struct { const char *tag; DWORD flags; } gtl_flags[] = {
            { "default",  0u },
            { "precise",  2u /* GTL_PRECISE */ },
            { "numchars", 10u /* GTL_NUMCHARS | GTL_PRECISE */ },
            { "numbytes", 16u /* GTL_NUMBYTES */ },
            { "usecrlf",  3u /* GTL_USECRLF | GTL_PRECISE */ },
        };
        static const struct { const char *tag; UINT cp; } gtl_cps[] = {
            { "cp1200", 1200u },
            { "cpacp",  0u /* CP_ACP */ },
        };
        for (size_t c = 0; c < P27_N(gtl_cps); c++) {
            for (size_t f = 0; f < P27_N(gtl_flags); f++) {
                char id[64];
                snprintf(id, sizeof(id), "p27.secui.re_gtl_%s_%s", gtl_flags[f].tag, gtl_cps[c].tag);
                PROBE_BEGIN(id);
                    if (!hw) { _ret = P27_MISSING; }
                    else {
                        P27_GETTEXTLENGTHEX gtl;
                        gtl.flags = gtl_flags[f].flags;
                        gtl.codepage = gtl_cps[c].cp;
                        LRESULT r = SendMessageW(hw, WM_USER + 95 /* EM_GETTEXTLENGTHEX */, (WPARAM)&gtl, 0);
                        _ret = (uint32_t)r;
                    }
                    SetLastError(GLE_SENTINEL);
                PROBE_END();
            }
        }
        if (hw) DestroyWindow(hw);
        if (hre) FreeLibrary(hre);
    }

    /* Color profile (mscms.dll): NULL vs forged bogus handle 0xdeadbeef */
    {
        typedef HANDLE (WINAPI *fn_OpenColorProfileW)(void *, DWORD, DWORD, DWORD);
        typedef BOOL   (WINAPI *fn_CloseColorProfile)(HANDLE);
        typedef HANDLE (WINAPI *fn_CreateColorTransformW)(LOGCOLORSPACEW *, HANDLE, HANDLE, DWORD);
        typedef BOOL   (WINAPI *fn_DeleteColorTransform)(HANDLE);

        fn_OpenColorProfileW    pOpenCP  = (fn_OpenColorProfileW)gpa("mscms.dll", "OpenColorProfileW");
        fn_CloseColorProfile    pCloseCP = (fn_CloseColorProfile)gpa("mscms.dll", "CloseColorProfile");
        fn_CreateColorTransformW pXform  = (fn_CreateColorTransformW)gpa("mscms.dll", "CreateColorTransformW");
        fn_DeleteColorTransform pDelXf   = (fn_DeleteColorTransform)gpa("mscms.dll", "DeleteColorTransform");

        PROBE_BEGIN("p27.secui.mscms_open_null");
            if (!pOpenCP) { _ret = P27_MISSING; }
            else {
                HANDLE h = pOpenCP(NULL, 1 /* PROFILE_READ */, FILE_SHARE_READ, OPEN_EXISTING);
                DWORD gle = GetLastError();
                _ret = h ? 1u : 0u;
                if (h && pCloseCP) pCloseCP(h);
                SetLastError(gle);
            }
        PROBE_END();

        PROBE_BEGIN("p27.secui.mscms_close_null");
            if (!pCloseCP) { _ret = P27_MISSING; }
            else { _ret = pCloseCP(NULL) ? 1u : 0u; }
        PROBE_END();

        PROBE_BEGIN("p27.secui.mscms_close_bogus");
            if (!pCloseCP) { _ret = P27_MISSING; }
            else { _ret = pCloseCP(g_bogus_h) ? 1u : 0u; }
        PROBE_END();

        PROBE_BEGIN("p27.secui.mscms_xform_null");
            if (!pXform) { _ret = P27_MISSING; }
            else {
                HANDLE h = pXform(NULL, NULL, NULL, 0);
                DWORD gle = GetLastError();
                _ret = h ? 1u : 0u;
                if (h && pDelXf) pDelXf(h);
                SetLastError(gle);
            }
        PROBE_END();

        PROBE_BEGIN("p27.secui.mscms_xform_bogus");
            if (!pXform) { _ret = P27_MISSING; }
            else {
                LOGCOLORSPACEW lcs;
                memset(&lcs, 0, sizeof(lcs));
                lcs.lcsSignature = 0x50534F43u; /* LCS_SIGNATURE 'PSOC' */
                lcs.lcsVersion = 0x400u;
                lcs.lcsSize = sizeof(lcs);
                lcs.lcsCSType = 0x73524742u; /* LCS_sRGB */
                lcs.lcsIntent = 4u; /* LCS_GM_IMAGES */
                HANDLE h = pXform(&lcs, g_bogus_h, NULL, 0);
                DWORD gle = GetLastError();
                _ret = h ? 1u : 0u;
                if (h && pDelXf) pDelXf(h);
                SetLastError(gle);
            }
        PROBE_END();
    }
}

/* ================================================================== 6. Loader / PE EAT & Anti-Cheat */

typedef struct {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    BYTE  Reserved[48];
    TT_UNICODE_STRING ImageName;
    LONG  BasePriority;
    HANDLE UniqueProcessId;
} P27_SYS_PROC_INFO;

static void probe_pass27_ldr(void)
{
    typedef NTSTATUS (NTAPI *fn_NtQuerySysInfo)(ULONG, PVOID, ULONG, PULONG);
    typedef BOOLEAN  (NTAPI *fn_RtlIsNameInExpr)(TT_UNICODE_STRING *, TT_UNICODE_STRING *, BOOLEAN, PWCH);

    fn_NtQuerySysInfo  pNtQSI = (fn_NtQuerySysInfo)gpa("ntdll.dll", "NtQuerySystemInformation");
    fn_RtlIsNameInExpr pMatch = (fn_RtlIsNameInExpr)gpa("ntdll.dll", "RtlIsNameInExpression");

    /* kernel32 ordinal #1 vs #97 (catches Win95 VxDCall ordinal shift) */
    PROBE_BEGIN("p27.ldr.k32_ord1_vs_ord97");
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        void *p1  = k32 ? (void *)(uintptr_t)GetProcAddress(k32, (LPCSTR)(uintptr_t)1) : NULL;
        void *p97 = k32 ? (void *)(uintptr_t)GetProcAddress(k32, (LPCSTR)(uintptr_t)97) : NULL;
        _ret = (p1 != NULL && p97 != NULL && p1 != p97) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "p1=%d p97=%d neq=%d",
                 p1 != NULL ? 1 : 0, p97 != NULL ? 1 : 0, (p1 != p97) ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* NtQuerySystemInformation(SystemProcessInformation = 5) */
    PROBE_BEGIN("p27.ldr.sysinfo_proc");
        if (!pNtQSI) { _ret = P27_MISSING; }
        else {
            BYTE tiny[8];
            ULONG need = 0;
            NTSTATUS s0 = pNtQSI(5 /* SystemProcessInformation */, tiny, sizeof(tiny), &need);
            ULONG cap = (need > 65536u ? need : 65536u) + 65536u;
            BYTE *buf = (BYTE *)malloc(cap);
            NTSTATUS s1 = (NTSTATUS)0xC0000017u;
            int found_self = 0;
            if (buf) {
                for (int tries = 0; tries < 4; tries++) {
                    s1 = pNtQSI(5, buf, cap, &need);
                    if (s1 != (NTSTATUS)0xC0000004u) break;
                    cap = (need > cap ? need : cap * 2u) + 65536u;
                    BYTE *nb = (BYTE *)realloc(buf, cap);
                    if (!nb) break;
                    buf = nb;
                }
                if (s1 == 0) {
                    DWORD my_pid = GetCurrentProcessId();
                    size_t off = 0;
                    for (int guard = 0; guard < 16384 && off + sizeof(P27_SYS_PROC_INFO) <= cap; guard++) {
                        const P27_SYS_PROC_INFO *pi = (const P27_SYS_PROC_INFO *)(buf + off);
                        if ((DWORD)(uintptr_t)pi->UniqueProcessId == my_pid) { found_self = 1; break; }
                        if (pi->NextEntryOffset == 0) break;
                        off += pi->NextEntryOffset;
                    }
                }
                free(buf);
            }
            _ret = (uint32_t)s1;
            snprintf(_extra, sizeof(_extra), "s0=0x%lx self=%d", (unsigned long)(uint32_t)s0, found_self);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* NtQuerySystemInformation(SystemModuleInformation = 11) */
    PROBE_BEGIN("p27.ldr.sysinfo_mod");
        if (!pNtQSI) { _ret = P27_MISSING; }
        else {
            BYTE tiny[8];
            ULONG need = 0;
            NTSTATUS s0 = pNtQSI(11 /* SystemModuleInformation */, tiny, sizeof(tiny), &need);
            ULONG cap = (need > 65536u ? need : 65536u) + 65536u;
            BYTE *buf = (BYTE *)malloc(cap);
            NTSTATUS s1 = (NTSTATUS)0xC0000017u;
            ULONG cnt = 0;
            if (buf) {
                s1 = pNtQSI(11, buf, cap, &need);
                if (s1 == 0) cnt = *(const ULONG *)buf;
                free(buf);
            }
            _ret = (uint32_t)s1;
            snprintf(_extra, sizeof(_extra), "s0=0x%lx gt0=%d", (unsigned long)(uint32_t)s0, cnt > 0 ? 1 : 0);
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* OpenSCManagerW + EnumServicesStatusExW(SERVICE_DRIVER): kernel drivers have dwProcessId == 0 */
    PROBE_BEGIN("p27.ldr.scm_enum_drivers_pid0");
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
        if (!scm) {
            DWORD gle = GetLastError();
            _ret = 0;
            SetLastError(gle);
        } else {
            DWORD needed = 0, cnt = 0, resume = 0;
            EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_STATE_ALL,
                                  NULL, 0, &needed, &cnt, &resume, NULL);
            DWORD cap = needed + 4096u;
            BYTE *buf = (BYTE *)malloc(cap);
            BOOL ok = FALSE;
            int nonzero_pid = 0;
            if (buf) {
                resume = 0;
                ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_STATE_ALL,
                                           buf, cap, &needed, &cnt, &resume, NULL);
                if (ok) {
                    const ENUM_SERVICE_STATUS_PROCESSW *arr = (const ENUM_SERVICE_STATUS_PROCESSW *)buf;
                    for (DWORD i = 0; i < cnt; i++) {
                        if (arr[i].ServiceStatusProcess.dwProcessId != 0) nonzero_pid++;
                    }
                }
                free(buf);
            }
            DWORD gle = GetLastError();
            _ret = (ok && cnt > 0 && nonzero_pid == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ok=%d gt0=%d nzpid=%d", ok ? 1 : 0, cnt > 0 ? 1 : 0, nonzero_pid);
            CloseServiceHandle(scm);
            SetLastError(ok ? GLE_SENTINEL : gle);
        }
    PROBE_END();

    /* RtlIsNameInExpression DOS wildcards: DOS_STAR '<', DOS_QM '>', DOS_DOT '"' */
    {
        static const struct { const char *id; const WCHAR *expr; const WCHAR *name; } dos_cases[] = {
            { "p27.ldr.dos_star_plain",       L"FOO<",     L"foobar"  },
            { "p27.ldr.dos_star_ext_dot",     L"FOO<.TXT", L"foo.txt" },
            { "p27.ldr.dos_star_ext_nodot",   L"FOO<",     L"foo.txt" },
            { "p27.ldr.dos_star_mid_match",   L"FOO<BAR",  L"foo.bar" },
            { "p27.ldr.dos_star_mid_nomatch", L"FOO<BAR",  L"foo.baz" },
            { "p27.ldr.dos_qm_char",          L"A>B",      L"axb"     },
            { "p27.ldr.dos_qm_dot",           L"A>B",      L"a.b"     },
            { "p27.ldr.dos_qm_before_dot",    L"A>.B",     L"a.b"     },
            { "p27.ldr.dos_dot_end",          L"FOO\"",    L"foo"     },
            { "p27.ldr.dos_dot_period",       L"FOO\"",    L"foo."    },
            { "p27.ldr.dos_dot_other",        L"FOO\"",    L"foox"    },
        };
        for (size_t i = 0; i < P27_N(dos_cases); i++) {
            PROBE_BEGIN(dos_cases[i].id);
                if (!pMatch) { _ret = P27_MISSING; }
                else {
                    WCHAR eb[32], nb[32];
                    size_t el = wcslen(dos_cases[i].expr), nl = wcslen(dos_cases[i].name);
                    memcpy(eb, dos_cases[i].expr, (el + 1) * sizeof(WCHAR));
                    memcpy(nb, dos_cases[i].name, (nl + 1) * sizeof(WCHAR));
                    TT_UNICODE_STRING ue, un;
                    p27_us_init(&ue, eb);
                    p27_us_init(&un, nb);
                    _ret = pMatch(&ue, &un, TRUE, NULL) ? 1u : 0u;
                }
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        }
    }
}

static void probe_pass27_all(void)
{
    probe_pass27_vm();
    probe_pass27_fs();
    probe_pass27_nt();
    probe_pass27_com_winrt();
    probe_pass27_secui();
    probe_pass27_ldr();
}
