/*
 * Regression test for Hunt-14 P6C core/NLS/CRT/OLE1/sysadmin/formatmsg/KTM/comm fixes:
 *   - H14P6C-1:  unixlib.cpp (__wine_unix_call validation)
 *   - H14P6C-8:  nls.cpp + nls_geo.cpp (19 NLS Enum* exports: tt_code_callable, AppCall, GuestScratch)
 *   - H14P6C-9:  msvcrt_fenv.cpp (_fpieee_flt: tt_code_callable, writable ExceptionInformation[0], AppCall)
 *   - H14P6C-10: ole32_ole1.cpp (CallRefs across AppCall in GetDocumentBitStg/SetDocumentBitStg/ReadOleStg/WriteOleStg)
 *   - H14P6C-11: ntdll_sysadmin_syscalls.cpp (NtSaveMergedKeys hive copy)
 *   - H14P6C-13 (wontfix): ntdll_sysadmin_syscalls.cpp (NtSubmitIoRing Win11 handle-before-timeout parity)
 *   - H14P6C-14: formatmsg.cpp (RtlFindMessage probes *ret writable)
 *   - H14P6C-16: ntdll_sysadmin_syscalls.cpp (NtCreateCpuPartition/NtOpenCpuPartition intrusive refcount)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Shared SEH unwind harness (VEH + longjmp) ---- */
static jmp_buf g_jb;
static volatile int g_catch = 0;
static volatile DWORD g_exc_code = 0;
static const DWORD TEST_SEH_CODE = 0xE0001441u;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (g_catch && ep && ep->ExceptionRecord) {
        DWORD code = ep->ExceptionRecord->ExceptionCode;
        if (code == TEST_SEH_CODE || code == EXCEPTION_ACCESS_VIOLATION) {
            g_catch = 0;
            g_exc_code = code;
            longjmp(g_jb, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ================================================================== 1. H14P6C-8: 19 NLS Enum* exports */

static volatile int g_nls_hits = 0;
static volatile int g_nls_bad_ptr = 0;
static volatile int g_nls_raise = 0;

static void check_guest_str_addr(const void *p)
{
    if (!p) { g_nls_bad_ptr++; return; }
#if !defined(_WIN64)
    /* Non-LAA i386: guest-addressable pointers must be < 0x7FFEFFFF */
    if ((uintptr_t)p > 0x7FFEFFFFu) g_nls_bad_ptr++;
#endif
}

static BOOL CALLBACK cb_loc_w(LPWSTR s)
{
    check_guest_str_addr(s);
    if (s && s[0]) g_nls_hits++;
    if (g_nls_raise) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return FALSE;
}
static BOOL CALLBACK cb_loc_a(LPSTR s)
{
    check_guest_str_addr(s);
    if (s && s[0]) g_nls_hits++;
    return FALSE;
}
static BOOL CALLBACK cb_loc_ex(LPWSTR s, DWORD flags, LPARAM lp)
{
    (void)flags;
    check_guest_str_addr(s);
    if (s && s[0] && lp == 0x1234) g_nls_hits++;
    return FALSE;
}
static BOOL CALLBACK cb_cal_w(LPWSTR s)
{
    check_guest_str_addr(s);
    if (s && lstrlenW(s) > 0) g_nls_hits++;
    if (g_nls_raise) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return FALSE;
}
static BOOL CALLBACK cb_cal_a(LPSTR s)
{
    check_guest_str_addr(s);
    if (s && lstrlenA(s) > 0) g_nls_hits++;
    return FALSE;
}
static BOOL CALLBACK cb_cal_exw(LPWSTR s, CALID cid)
{
    (void)cid;
    check_guest_str_addr(s);
    if (s && lstrlenW(s) > 0) g_nls_hits++;
    return FALSE;
}
static BOOL CALLBACK cb_cal_exa(LPSTR s, CALID cid)
{
    (void)cid;
    check_guest_str_addr(s);
    if (s && lstrlenA(s) > 0) g_nls_hits++;
    return FALSE;
}
static BOOL CALLBACK cb_cal_exex(LPWSTR s, CALID cid, LPWSTR res, LPARAM lp)
{
    (void)cid; (void)res;
    check_guest_str_addr(s);
    if (s && lstrlenW(s) > 0 && lp == 0x5678) g_nls_hits++;
    return FALSE;
}
static BOOL CALLBACK cb_fmt_w(LPWSTR s)
{
    check_guest_str_addr(s);
    if (s && lstrlenW(s) > 0) g_nls_hits++;
    if (g_nls_raise) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return FALSE;
}
static BOOL CALLBACK cb_fmt_a(LPSTR s)
{
    check_guest_str_addr(s);
    if (s && lstrlenA(s) > 0) g_nls_hits++;
    return FALSE;
}
static BOOL CALLBACK cb_fmt_exw(LPWSTR s, CALID cid)
{
    (void)cid;
    check_guest_str_addr(s);
    if (s && lstrlenW(s) > 0) g_nls_hits++;
    return FALSE;
}
static BOOL CALLBACK cb_fmt_exa(LPSTR s, CALID cid)
{
    (void)cid;
    check_guest_str_addr(s);
    if (s && lstrlenA(s) > 0) g_nls_hits++;
    return FALSE;
}
static BOOL CALLBACK cb_fmt_exex(LPWSTR s, CALID cid, LPARAM lp)
{
    (void)cid;
    check_guest_str_addr(s);
    if (s && lstrlenW(s) > 0 && lp == 0x2222) g_nls_hits++;
    return FALSE;
}
static BOOL CALLBACK cb_time_ex(LPWSTR s, LPARAM lp)
{
    check_guest_str_addr(s);
    if (s && lstrlenW(s) > 0 && lp == 0x3333) g_nls_hits++;
    return FALSE;
}
static BOOL CALLBACK cb_lgrp_w(LGRPID id, LPWSTR sid, LPWSTR name, DWORD flags, LONG_PTR lp)
{
    (void)id; (void)flags;
    check_guest_str_addr(sid);
    check_guest_str_addr(name);
    if (sid && name && sid[0] && name[0] && lp == 0x4444) g_nls_hits++;
    if (g_nls_raise) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return FALSE;
}
static BOOL CALLBACK cb_lgrp_a(LGRPID id, LPSTR sid, LPSTR name, DWORD flags, LONG_PTR lp)
{
    (void)id; (void)flags;
    check_guest_str_addr(sid);
    check_guest_str_addr(name);
    if (sid && name && sid[0] && name[0] && lp == 0x4444) g_nls_hits++;
    return FALSE;
}
static BOOL CALLBACK cb_geo(GEOID id)
{
    if (id != 0) g_nls_hits++;
    if (g_nls_raise) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return FALSE;
}

static void test_nls_enums(void *nx)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(k32 != NULL, "kernel32 handle");

    typedef BOOL (WINAPI *pfn_loc_w)(void *, DWORD);
    typedef BOOL (WINAPI *pfn_loc_ex)(void *, DWORD, LPARAM, void *);
    typedef BOOL (WINAPI *pfn_cal)(void *, LCID, CALID, CALTYPE);
    typedef BOOL (WINAPI *pfn_cal_exex)(void *, LPCWSTR, CALID, LPCWSTR, CALTYPE, LPARAM);
    typedef BOOL (WINAPI *pfn_fmt)(void *, LCID, DWORD);
    typedef BOOL (WINAPI *pfn_fmt_exex)(void *, LPCWSTR, DWORD, LPARAM);
    typedef BOOL (WINAPI *pfn_lgrp)(void *, DWORD, LONG_PTR);
    typedef BOOL (WINAPI *pfn_geo)(GEOCLASS, GEOID, void *);

    pfn_loc_w    pLocW     = (pfn_loc_w)(void *)GetProcAddress(k32, "EnumSystemLocalesW");
    pfn_loc_w    pLocA     = (pfn_loc_w)(void *)GetProcAddress(k32, "EnumSystemLocalesA");
    pfn_loc_ex   pLocEx    = (pfn_loc_ex)(void *)GetProcAddress(k32, "EnumSystemLocalesEx");
    pfn_cal      pCalW     = (pfn_cal)(void *)GetProcAddress(k32, "EnumCalendarInfoW");
    pfn_cal      pCalA     = (pfn_cal)(void *)GetProcAddress(k32, "EnumCalendarInfoA");
    pfn_cal      pCalExW   = (pfn_cal)(void *)GetProcAddress(k32, "EnumCalendarInfoExW");
    pfn_cal      pCalExA   = (pfn_cal)(void *)GetProcAddress(k32, "EnumCalendarInfoExA");
    pfn_cal_exex pCalExEx  = (pfn_cal_exex)(void *)GetProcAddress(k32, "EnumCalendarInfoExEx");
    pfn_fmt      pDateW    = (pfn_fmt)(void *)GetProcAddress(k32, "EnumDateFormatsW");
    pfn_fmt      pDateA    = (pfn_fmt)(void *)GetProcAddress(k32, "EnumDateFormatsA");
    pfn_fmt      pDateExW  = (pfn_fmt)(void *)GetProcAddress(k32, "EnumDateFormatsExW");
    pfn_fmt      pDateExA  = (pfn_fmt)(void *)GetProcAddress(k32, "EnumDateFormatsExA");
    pfn_fmt_exex pDateExEx = (pfn_fmt_exex)(void *)GetProcAddress(k32, "EnumDateFormatsExEx");
    pfn_fmt      pTimeW    = (pfn_fmt)(void *)GetProcAddress(k32, "EnumTimeFormatsW");
    pfn_fmt      pTimeA    = (pfn_fmt)(void *)GetProcAddress(k32, "EnumTimeFormatsA");
    pfn_fmt_exex pTimeEx   = (pfn_fmt_exex)(void *)GetProcAddress(k32, "EnumTimeFormatsEx");
    pfn_lgrp     pLgrpW    = (pfn_lgrp)(void *)GetProcAddress(k32, "EnumSystemLanguageGroupsW");
    pfn_lgrp     pLgrpA    = (pfn_lgrp)(void *)GetProcAddress(k32, "EnumSystemLanguageGroupsA");
    pfn_geo      pGeo      = (pfn_geo)(void *)GetProcAddress(k32, "EnumSystemGeoID");

    CHECK(pLocW && pLocA && pLocEx && pCalW && pCalA && pCalExW && pCalExA && pCalExEx &&
          pDateW && pDateA && pDateExW && pDateExA && pDateExEx && pTimeW && pTimeA && pTimeEx &&
          pLgrpW && pLgrpA && pGeo, "all 19 NLS Enum* exports resolved");
    if (!pLocW || !pGeo) return;

    /* 1a. All 19 exports must reject NX callback pointer cleanly with ERROR_INVALID_PARAMETER */
#define CHECK_NX(name, expr) do { \
    SetLastError(0); \
    g_exc_code = 0; \
    BOOL ok_ = FALSE; \
    if (!setjmp(g_jb)) { \
        g_catch = 1; \
        ok_ = (expr); \
        g_catch = 0; \
    } else { \
        g_catch = 0; \
    } \
    CHECK(g_exc_code == 0 && !ok_ && GetLastError() == ERROR_INVALID_PARAMETER, \
          "NLS NX %s: exc=%#lx ok=%d err=%lu", name, (unsigned long)g_exc_code, (int)ok_, (unsigned long)GetLastError()); \
} while (0)

    CHECK_NX("EnumSystemLocalesW", pLocW(nx, LCID_INSTALLED));
    CHECK_NX("EnumSystemLocalesA", pLocA(nx, LCID_INSTALLED));
    CHECK_NX("EnumSystemLocalesEx", pLocEx(nx, 0, 0, NULL));
    CHECK_NX("EnumCalendarInfoW", pCalW(nx, 0x0409, CAL_GREGORIAN, CAL_SSHORTDATE));
    CHECK_NX("EnumCalendarInfoA", pCalA(nx, 0x0409, CAL_GREGORIAN, CAL_SSHORTDATE));
    CHECK_NX("EnumCalendarInfoExW", pCalExW(nx, 0x0409, CAL_GREGORIAN, CAL_SSHORTDATE));
    CHECK_NX("EnumCalendarInfoExA", pCalExA(nx, 0x0409, CAL_GREGORIAN, CAL_SSHORTDATE));
    CHECK_NX("EnumCalendarInfoExEx", pCalExEx(nx, L"en-US", CAL_GREGORIAN, NULL, CAL_SSHORTDATE, 0));
    CHECK_NX("EnumDateFormatsW", pDateW(nx, 0x0409, DATE_SHORTDATE));
    CHECK_NX("EnumDateFormatsA", pDateA(nx, 0x0409, DATE_SHORTDATE));
    CHECK_NX("EnumDateFormatsExW", pDateExW(nx, 0x0409, DATE_SHORTDATE));
    CHECK_NX("EnumDateFormatsExA", pDateExA(nx, 0x0409, DATE_SHORTDATE));
    CHECK_NX("EnumDateFormatsExEx", pDateExEx(nx, L"en-US", DATE_SHORTDATE, 0));
    CHECK_NX("EnumTimeFormatsW", pTimeW(nx, 0x0409, 0));
    CHECK_NX("EnumTimeFormatsA", pTimeA(nx, 0x0409, 0));
    CHECK_NX("EnumTimeFormatsEx", pTimeEx(nx, L"en-US", 0, 0));
    CHECK_NX("EnumSystemLanguageGroupsW", pLgrpW(nx, LGRPID_INSTALLED, 0));
    CHECK_NX("EnumSystemLanguageGroupsA", pLgrpA(nx, LGRPID_INSTALLED, 0));
    CHECK_NX("EnumSystemGeoID", pGeo(GEOCLASS_NATION, 0, nx));
#undef CHECK_NX

    /* 1b. Normal callbacks work + strings are guest-addressable (< 2 GiB on non-LAA i386) */
    g_nls_hits = 0; g_nls_bad_ptr = 0; g_nls_raise = 0;
    CHECK(pLocW((void *)cb_loc_w, LCID_INSTALLED), "EnumSystemLocalesW valid");
    CHECK(pLocA((void *)cb_loc_a, LCID_INSTALLED), "EnumSystemLocalesA valid");
    CHECK(pLocEx((void *)cb_loc_ex, 0, 0x1234, NULL), "EnumSystemLocalesEx valid");
    CHECK(pCalW((void *)cb_cal_w, 0x0409, CAL_GREGORIAN, CAL_SSHORTDATE), "EnumCalendarInfoW valid");
    CHECK(pCalA((void *)cb_cal_a, 0x0409, CAL_GREGORIAN, CAL_SSHORTDATE), "EnumCalendarInfoA valid");
    CHECK(pCalExW((void *)cb_cal_exw, 0x0409, CAL_GREGORIAN, CAL_SSHORTDATE), "EnumCalendarInfoExW valid");
    CHECK(pCalExA((void *)cb_cal_exa, 0x0409, CAL_GREGORIAN, CAL_SSHORTDATE), "EnumCalendarInfoExA valid");
    CHECK(pCalExEx((void *)cb_cal_exex, L"en-US", CAL_GREGORIAN, NULL, CAL_SSHORTDATE, 0x5678), "EnumCalendarInfoExEx valid");
    CHECK(pDateW((void *)cb_fmt_w, 0x0409, DATE_SHORTDATE), "EnumDateFormatsW valid");
    CHECK(pDateA((void *)cb_fmt_a, 0x0409, DATE_SHORTDATE), "EnumDateFormatsA valid");
    CHECK(pDateExW((void *)cb_fmt_exw, 0x0409, DATE_SHORTDATE), "EnumDateFormatsExW valid");
    CHECK(pDateExA((void *)cb_fmt_exa, 0x0409, DATE_SHORTDATE), "EnumDateFormatsExA valid");
    CHECK(pDateExEx((void *)cb_fmt_exex, L"en-US", DATE_SHORTDATE, 0x2222), "EnumDateFormatsExEx valid");
    CHECK(pTimeW((void *)cb_fmt_w, 0x0409, 0), "EnumTimeFormatsW valid");
    CHECK(pTimeA((void *)cb_fmt_a, 0x0409, 0), "EnumTimeFormatsA valid");
    CHECK(pTimeEx((void *)cb_time_ex, L"en-US", 0, 0x3333), "EnumTimeFormatsEx valid");
    CHECK(pLgrpW((void *)cb_lgrp_w, LGRPID_INSTALLED, 0x4444), "EnumSystemLanguageGroupsW valid");
    CHECK(pLgrpA((void *)cb_lgrp_a, LGRPID_INSTALLED, 0x4444), "EnumSystemLanguageGroupsA valid");
    CHECK(pGeo(GEOCLASS_NATION, 0, (void *)cb_geo), "EnumSystemGeoID valid");
    CHECK(g_nls_hits == 19, "all 19 valid NLS callbacks ran (got %d)", (int)g_nls_hits);
    CHECK(g_nls_bad_ptr == 0, "all NLS callback string pointers guest-addressable (bad=%d)", (int)g_nls_bad_ptr);

    /* 1c. SEH unwind inside NLS callbacks leaves runtime clean */
#define CHECK_UNWIND(name, expr) do { \
    g_exc_code = 0; \
    g_nls_raise = 1; \
    if (!setjmp(g_jb)) { \
        g_catch = 1; \
        (void)(expr); \
        g_catch = 0; \
    } else { \
        g_catch = 0; \
    } \
    g_nls_raise = 0; \
    CHECK(g_exc_code == TEST_SEH_CODE, "NLS SEH unwind %s (got %#lx)", name, (unsigned long)g_exc_code); \
} while (0)

    CHECK_UNWIND("EnumSystemLocalesW", pLocW((void *)cb_loc_w, LCID_INSTALLED));
    CHECK_UNWIND("EnumCalendarInfoW", pCalW((void *)cb_cal_w, 0x0409, CAL_GREGORIAN, CAL_SSHORTDATE));
    CHECK_UNWIND("EnumDateFormatsW", pDateW((void *)cb_fmt_w, 0x0409, DATE_SHORTDATE));
    CHECK_UNWIND("EnumTimeFormatsW", pTimeW((void *)cb_fmt_w, 0x0409, 0));
    CHECK_UNWIND("EnumSystemLanguageGroupsW", pLgrpW((void *)cb_lgrp_w, LGRPID_INSTALLED, 0x4444));
    CHECK_UNWIND("EnumSystemGeoID", pGeo(GEOCLASS_NATION, 0, (void *)cb_geo));
#undef CHECK_UNWIND
}

/* ================================================================== 2. H14P6C-9: _fpieee_flt */

typedef struct {
    unsigned char raw[16];
    unsigned int flags;
    unsigned int pad[3];
} fpieee_val_t;

typedef struct {
    unsigned int header;
    unsigned int cause;
    unsigned int enable;
    unsigned int status;
    fpieee_val_t op1;
    fpieee_val_t op2;
    fpieee_val_t result;
} fpieee_rec_t;

typedef int (__cdecl *fpieee_cb_t)(fpieee_rec_t *);
typedef int (__cdecl *fpieee_flt_t)(ULONG, EXCEPTION_POINTERS *, fpieee_cb_t);

static volatile int g_fp_raise = 0;
static void *volatile g_fp_got_rec = NULL;

static int __cdecl fp_write_handler(fpieee_rec_t *rec)
{
    g_fp_got_rec = rec;
    if (g_fp_raise) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    /* Write to rec->result: faults if _fpieee_flt passed a PAGE_READONLY ExceptionInformation[0] */
    double v = 42.0;
    memcpy(rec->result.raw, &v, sizeof v);
    rec->result.flags = 3;
    return EXCEPTION_EXECUTE_HANDLER;
}

static void test_fpieee_flt(void *nx, void *ro_page)
{
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    CHECK(ucrt != NULL, "LoadLibraryA(ucrtbase.dll)");
    if (!ucrt) return;
    fpieee_flt_t pFlt = (fpieee_flt_t)(void *)GetProcAddress(ucrt, "_fpieee_flt");
    CHECK(pFlt != NULL, "GetProcAddress(_fpieee_flt)");
    if (!pFlt) { FreeLibrary(ucrt); return; }

    EXCEPTION_RECORD er;
    memset(&er, 0, sizeof er);
    er.ExceptionCode = STATUS_FLOAT_DIVIDE_BY_ZERO;
    EXCEPTION_POINTERS ep = { &er, NULL };

    /* 2a. NX handler rejected cleanly (returns 0, no fault) */
    g_exc_code = 0;
    int r_nx = -1;
    if (!setjmp(g_jb)) {
        g_catch = 1;
        r_nx = pFlt(STATUS_FLOAT_DIVIDE_BY_ZERO, &ep, (fpieee_cb_t)nx);
        g_catch = 0;
    } else {
        g_catch = 0;
    }
    CHECK(g_exc_code == 0 && r_nx == 0, "_fpieee_flt(NX): exc=%#lx r=%d", (unsigned long)g_exc_code, r_nx);

    /* 2b. PAGE_READONLY ExceptionInformation[0] must NOT be passed to handler; must synthesize writable rec */
    er.NumberParameters = 1;
    er.ExceptionInformation[0] = (ULONG_PTR)ro_page;
    g_fp_got_rec = NULL;
    g_fp_raise = 0;
    g_exc_code = 0;
    int r_ro = -1;
    if (!setjmp(g_jb)) {
        g_catch = 1;
        r_ro = pFlt(STATUS_FLOAT_DIVIDE_BY_ZERO, &ep, fp_write_handler);
        g_catch = 0;
    } else {
        g_catch = 0;
    }
    CHECK(g_exc_code == 0 && r_ro == EXCEPTION_EXECUTE_HANDLER && g_fp_got_rec != NULL && g_fp_got_rec != ro_page,
          "_fpieee_flt(RO rec): exc=%#lx r=%d got=%p ro=%p",
          (unsigned long)g_exc_code, r_ro, g_fp_got_rec, ro_page);

    /* 2c. Writable ExceptionInformation[0] is passed directly */
    fpieee_rec_t rw_rec;
    memset(&rw_rec, 0, sizeof rw_rec);
    er.ExceptionInformation[0] = (ULONG_PTR)&rw_rec;
    g_fp_got_rec = NULL;
    int r_rw = pFlt(STATUS_FLOAT_DIVIDE_BY_ZERO, &ep, fp_write_handler);
    CHECK(r_rw == EXCEPTION_EXECUTE_HANDLER && g_fp_got_rec == &rw_rec && rw_rec.result.flags == 3,
          "_fpieee_flt(RW rec): r=%d got=%p flags=%u", r_rw, g_fp_got_rec, rw_rec.result.flags);

    /* 2d. SEH unwind inside handler works cleanly */
    g_fp_raise = 1;
    g_exc_code = 0;
    if (!setjmp(g_jb)) {
        g_catch = 1;
        pFlt(STATUS_FLOAT_DIVIDE_BY_ZERO, &ep, fp_write_handler);
        g_catch = 0;
    } else {
        g_catch = 0;
    }
    g_fp_raise = 0;
    CHECK(g_exc_code == TEST_SEH_CODE, "_fpieee_flt SEH unwind caught (%#lx)", (unsigned long)g_exc_code);

    FreeLibrary(ucrt);
}

/* ================================================================== 3. H14P6C-10: ole32_ole1 CallRefs */

typedef struct {
    IStreamVtbl *lpVtbl;
    volatile LONG refs;
    int raise_on_read;
    int raise_on_write;
} MockStm;

static HRESULT STDMETHODCALLTYPE ms_qi(IStream *s, REFIID riid, void **ppv)
{ (void)s; (void)riid; if (ppv) *ppv = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE ms_addref(IStream *s)
{ return (ULONG)InterlockedIncrement(&((MockStm *)s)->refs); }
static ULONG STDMETHODCALLTYPE ms_release(IStream *s)
{ return (ULONG)InterlockedDecrement(&((MockStm *)s)->refs); }
static HRESULT STDMETHODCALLTYPE ms_read(IStream *s, void *pv, ULONG cb, ULONG *pcb)
{
    MockStm *m = (MockStm *)s;
    if (m->raise_on_read) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    memset(pv, 0, cb);
    if (pcb) *pcb = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ms_write(IStream *s, const void *pv, ULONG cb, ULONG *pcb)
{
    (void)pv;
    MockStm *m = (MockStm *)s;
    if (m->raise_on_write) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (pcb) *pcb = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE ms_seek(IStream *s, LARGE_INTEGER dlib, DWORD orig, ULARGE_INTEGER *np)
{ (void)s; (void)dlib; (void)orig; if (np) np->QuadPart = 0; return S_OK; }

static IStreamVtbl g_mock_stm_vtbl = {
    ms_qi, ms_addref, ms_release, ms_read, ms_write, ms_seek,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

typedef struct {
    IMonikerVtbl *lpVtbl;
    volatile LONG refs;
} MockMk;

static HRESULT STDMETHODCALLTYPE mk_qi(IMoniker *m, REFIID riid, void **ppv)
{ (void)m; (void)riid; if (ppv) *ppv = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE mk_addref(IMoniker *m)
{ return (ULONG)InterlockedIncrement(&((MockMk *)m)->refs); }
static ULONG STDMETHODCALLTYPE mk_release(IMoniker *m)
{ return (ULONG)InterlockedDecrement(&((MockMk *)m)->refs); }

static IMonikerVtbl g_mock_mk_vtbl = {
    mk_qi, mk_addref, mk_release,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

typedef struct {
    IStorageVtbl *lpVtbl;
    MockStm *stm;
    int open_fails;
} MockStg;

static HRESULT STDMETHODCALLTYPE stg_qi(IStorage *s, REFIID riid, void **ppv)
{ (void)s; (void)riid; if (ppv) *ppv = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE stg_addref(IStorage *s) { (void)s; return 1; }
static ULONG STDMETHODCALLTYPE stg_release(IStorage *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE stg_create_stream(IStorage *s, const OLECHAR *name, DWORD mode, DWORD r1, DWORD r2, IStream **pp)
{
    (void)name; (void)mode; (void)r1; (void)r2;
    MockStg *ms = (MockStg *)s;
    InterlockedIncrement(&ms->stm->refs);
    *pp = (IStream *)ms->stm;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE stg_open_stream(IStorage *s, const OLECHAR *name, void *r1, DWORD mode, DWORD r2, IStream **pp)
{
    (void)name; (void)r1; (void)mode; (void)r2;
    MockStg *ms = (MockStg *)s;
    if (ms->open_fails) { *pp = NULL; return STG_E_FILENOTFOUND; }
    InterlockedIncrement(&ms->stm->refs);
    *pp = (IStream *)ms->stm;
    return S_OK;
}

static IStorageVtbl g_mock_stg_vtbl = {
    stg_qi, stg_addref, stg_release, stg_create_stream, stg_open_stream,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

/* Minimal IOleObject whose slot 8 is GetMoniker */
typedef struct MockOleObj MockOleObj;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MockOleObj *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(MockOleObj *);
    ULONG   (STDMETHODCALLTYPE *Release)(MockOleObj *);
    void   *s3, *s4, *s5, *s6, *s7;
    HRESULT (STDMETHODCALLTYPE *GetMoniker)(MockOleObj *, DWORD, DWORD, IMoniker **);
} MockOleObjVtbl;
struct MockOleObj { MockOleObjVtbl *lpVtbl; MockMk *mk; };

static HRESULT STDMETHODCALLTYPE oo_qi(MockOleObj *o, REFIID r, void **p) { (void)o; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE oo_ar(MockOleObj *o) { (void)o; return 1; }
static ULONG STDMETHODCALLTYPE oo_rel(MockOleObj *o) { (void)o; return 1; }
static HRESULT STDMETHODCALLTYPE oo_get_mk(MockOleObj *o, DWORD a, DWORD w, IMoniker **out)
{
    (void)a; (void)w;
    InterlockedIncrement(&o->mk->refs);
    *out = (IMoniker *)o->mk;
    return S_OK;
}
static MockOleObjVtbl g_mock_oo_vtbl = { oo_qi, oo_ar, oo_rel, NULL, NULL, NULL, NULL, NULL, oo_get_mk };

static void test_ole1_callrefs(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "LoadLibraryA(ole32.dll)");
    if (!ole) return;

    typedef HRESULT (WINAPI *pfn_get_doc)(IStorage *);
    typedef HRESULT (WINAPI *pfn_set_doc)(IStorage *, BOOL);
    typedef HRESULT (WINAPI *pfn_read_ole)(IStorage *, DWORD *, DWORD *, DWORD *, IMoniker **, IStream **);
    typedef HRESULT (WINAPI *pfn_write_ole)(IStorage *, void *, DWORD, IStream **);

    pfn_get_doc   pGetDoc   = (pfn_get_doc)(void *)GetProcAddress(ole, "GetDocumentBitStg");
    pfn_set_doc   pSetDoc   = (pfn_set_doc)(void *)GetProcAddress(ole, "SetDocumentBitStg");
    pfn_read_ole  pReadOle  = (pfn_read_ole)(void *)GetProcAddress(ole, "ReadOleStg");
    pfn_write_ole pWriteOle = (pfn_write_ole)(void *)GetProcAddress(ole, "WriteOleStg");
    CHECK(pGetDoc && pSetDoc && pReadOle && pWriteOle, "ole32_ole1 exports resolved");
    if (!pGetDoc || !pSetDoc || !pReadOle || !pWriteOle) { FreeLibrary(ole); return; }

    MockStm stm = { &g_mock_stm_vtbl, 0, 1, 0 };
    MockStg stg = { &g_mock_stg_vtbl, &stm, 0 };

    /* 3a. GetDocumentBitStg: IStream::Read raises SEH -> IStream must be released */
    stm.refs = 0; stm.raise_on_read = 1; stm.raise_on_write = 0; stg.open_fails = 0;
    g_exc_code = 0;
    if (!setjmp(g_jb)) { g_catch = 1; pGetDoc((IStorage *)&stg); g_catch = 0; } else g_catch = 0;
    CHECK(g_exc_code == TEST_SEH_CODE && stm.refs == 0,
          "GetDocumentBitStg SEH unwind: exc=%#lx stm.refs=%ld", (unsigned long)g_exc_code, (long)stm.refs);

    /* 3b. SetDocumentBitStg: IStream::Read raises SEH -> IStream must be released */
    stm.refs = 0; stm.raise_on_read = 1; stm.raise_on_write = 0;
    g_exc_code = 0;
    if (!setjmp(g_jb)) { g_catch = 1; pSetDoc((IStorage *)&stg, TRUE); g_catch = 0; } else g_catch = 0;
    CHECK(g_exc_code == TEST_SEH_CODE && stm.refs == 0,
          "SetDocumentBitStg SEH unwind: exc=%#lx stm.refs=%ld", (unsigned long)g_exc_code, (long)stm.refs);

    /* 3c. ReadOleStg: IStream::Read raises SEH -> IStream must be released */
    stm.refs = 0; stm.raise_on_read = 1; stm.raise_on_write = 0;
    g_exc_code = 0;
    if (!setjmp(g_jb)) { g_catch = 1; pReadOle((IStorage *)&stg, NULL, NULL, NULL, NULL, NULL); g_catch = 0; } else g_catch = 0;
    CHECK(g_exc_code == TEST_SEH_CODE && stm.refs == 0,
          "ReadOleStg SEH unwind: exc=%#lx stm.refs=%ld", (unsigned long)g_exc_code, (long)stm.refs);

    /* 3d. WriteOleStg: IStream::Write raises SEH -> BOTH IStream and IMoniker must be released */
    MockMk mk = { &g_mock_mk_vtbl, 0 };
    MockOleObj oo = { &g_mock_oo_vtbl, &mk };
    stm.refs = 0; stm.raise_on_read = 0; stm.raise_on_write = 1; stg.open_fails = 1;
    g_exc_code = 0;
    if (!setjmp(g_jb)) { g_catch = 1; pWriteOle((IStorage *)&stg, &oo, 0, NULL); g_catch = 0; } else g_catch = 0;
    CHECK(g_exc_code == TEST_SEH_CODE && stm.refs == 0 && mk.refs == 0,
          "WriteOleStg SEH unwind: exc=%#lx stm.refs=%ld mk.refs=%ld",
          (unsigned long)g_exc_code, (long)stm.refs, (long)mk.refs);

    FreeLibrary(ole);
}

/* ================================================================== 4. H14P6C-13/14/16/11/1: ntdll */

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA_;

static void test_ntdll_fixes(void *ro_page)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll handle");
    if (!nt) return;

    /* 4a. H14P6C-13 (wontfix): Win11 NtSubmitIoRing validates handle BEFORE probing optional timeout */
    typedef NTSTATUS_ (WINAPI *pfn_create_ioring)(HANDLE *, ULONG, const void *, ULONG, PVOID);
    typedef NTSTATUS_ (WINAPI *pfn_submit_ioring)(HANDLE, ULONG, ULONG, const int64_t *);
    pfn_create_ioring pCreateIoRing = (pfn_create_ioring)(void *)GetProcAddress(nt, "NtCreateIoRing");
    pfn_submit_ioring pSubmit = (pfn_submit_ioring)(void *)GetProcAddress(nt, "NtSubmitIoRing");
    CHECK(pCreateIoRing != NULL && pSubmit != NULL, "NtCreateIoRing/NtSubmitIoRing exports");
    if (pCreateIoRing && pSubmit) {
        NTSTATUS_ st1 = pSubmit((HANDLE)(ULONG_PTR)0xDEAD1234u, 0, 0, (const int64_t *)(ULONG_PTR)0x1000u);
        CHECK((ULONG)st1 == 0xC0000008u, "NtSubmitIoRing(bad_h, bad_timeout) = %#lx (want STATUS_INVALID_HANDLE)", (unsigned long)st1);
        NTSTATUS_ st2 = pSubmit((HANDLE)(LONG_PTR)-2, 0, 0, (const int64_t *)(ULONG_PTR)0x1000u);
        CHECK((ULONG)st2 == 0xC0000024u, "NtSubmitIoRing(pseudo -2, bad_timeout) = %#lx (want STATUS_OBJECT_TYPE_MISMATCH)", (unsigned long)st2);
        HANDLE hRing = NULL;
        ULONG ver = 300;
        NTSTATUS_ stc = pCreateIoRing(&hRing, sizeof(ver), &ver, 0, NULL);
        CHECK(stc == 0 && hRing != NULL, "NtCreateIoRing = %#lx h=%p", (unsigned long)stc, hRing);
        if (hRing) {
            NTSTATUS_ st3 = pSubmit(hRing, 0, 0, (const int64_t *)(ULONG_PTR)0x1000u);
            CHECK((ULONG)st3 == 0xC0000005u, "NtSubmitIoRing(valid_h, bad_timeout) = %#lx (want STATUS_ACCESS_VIOLATION)", (unsigned long)st3);
            CloseHandle(hRing);
        }
    }

    /* 4b. H14P6C-14: RtlFindMessage probes ret writable */
    typedef NTSTATUS_ (WINAPI *pfn_rtl_find_msg)(HMODULE, ULONG, ULONG, ULONG, const void **);
    pfn_rtl_find_msg pFindMsg = (pfn_rtl_find_msg)(void *)GetProcAddress(nt, "RtlFindMessage");
    CHECK(pFindMsg != NULL, "RtlFindMessage export");
    if (pFindMsg) {
        g_exc_code = 0;
        NTSTATUS_ st_ro = 0;
        if (!setjmp(g_jb)) {
            g_catch = 1;
            st_ro = pFindMsg(nt, 11, 0x0409, 0xC0000005u, (const void **)ro_page);
            g_catch = 0;
        } else g_catch = 0;
        CHECK(g_exc_code == 0 && (ULONG)st_ro == 0xC0000005u,
              "RtlFindMessage(RO ret): exc=%#lx st=%#lx", (unsigned long)g_exc_code, (unsigned long)st_ro);

        g_exc_code = 0;
        NTSTATUS_ st_unmap = 0;
        if (!setjmp(g_jb)) {
            g_catch = 1;
            st_unmap = pFindMsg(nt, 11, 0x0409, 0xC0000005u, (const void **)(ULONG_PTR)0x1000u);
            g_catch = 0;
        } else g_catch = 0;
        CHECK(g_exc_code == 0 && (ULONG)st_unmap == 0xC0000005u,
              "RtlFindMessage(unmapped ret): exc=%#lx st=%#lx", (unsigned long)g_exc_code, (unsigned long)st_unmap);

        NTSTATUS_ st_null = pFindMsg(nt, 11, 0x0409, 0xC0000005u, NULL);
        CHECK((ULONG)st_null == 0xC000000Du, "RtlFindMessage(NULL ret) = %#lx", (unsigned long)st_null);

        const void *ent = NULL;
        NTSTATUS_ st_ok = pFindMsg(nt, 11, 0x0409, 0xC0000005u, &ent);
        CHECK(st_ok == 0 && ent != NULL, "RtlFindMessage(valid ret) = %#lx ent=%p", (unsigned long)st_ok, ent);
    }

    /* 4c. H14P6C-16: CpuPartition intrusive refcount create/open/query/set/close/recreate */
#if defined(_WIN64)
    typedef NTSTATUS_ (WINAPI *pfn_create_cp)(HANDLE *, DWORD, const void *, ULONG);
#else
    typedef NTSTATUS_ (WINAPI *pfn_create_cp)(HANDLE *, DWORD, const void *, ULONG, ULONG);
#endif
    typedef NTSTATUS_ (WINAPI *pfn_open_cp)(HANDLE *, DWORD, const void *);
    typedef NTSTATUS_ (WINAPI *pfn_query_cp)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS_ (WINAPI *pfn_set_cp)(HANDLE, ULONG, void *, ULONG, void *, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *pfn_close)(HANDLE);

    pfn_create_cp pCreateCp = (pfn_create_cp)(void *)GetProcAddress(nt, "NtCreateCpuPartition");
    pfn_open_cp   pOpenCp   = (pfn_open_cp)(void *)GetProcAddress(nt, "NtOpenCpuPartition");
    pfn_query_cp  pQueryCp  = (pfn_query_cp)(void *)GetProcAddress(nt, "NtQueryInformationCpuPartition");
    pfn_set_cp    pSetCp    = (pfn_set_cp)(void *)GetProcAddress(nt, "NtSetInformationCpuPartition");
    pfn_close     pClose    = (pfn_close)(void *)GetProcAddress(nt, "NtClose");
    if (pCreateCp && pOpenCp && pQueryCp && pSetCp && pClose) {
        WCHAR nm[64];
        wsprintfW(nm, L"\\H14P6C_CpuPart_%lu", (unsigned long)GetCurrentProcessId());
        USTR_ us = { (USHORT)(lstrlenW(nm) * sizeof(WCHAR)), (USHORT)((lstrlenW(nm) + 1) * sizeof(WCHAR)), nm };
        OA_ oa = { sizeof(OA_), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };

        HANDLE h1 = NULL, h2 = NULL, hdup = NULL;
#if defined(_WIN64)
        NTSTATUS_ st = pCreateCp(&h1, 0x001F0003u, &oa, 0);
#else
        NTSTATUS_ st = pCreateCp(&h1, 0x001F0003u, &oa, 0, 0);
#endif
        CHECK(st == 0 && h1 != NULL, "NtCreateCpuPartition st=%#lx", (unsigned long)st);

#if defined(_WIN64)
        NTSTATUS_ st_col = pCreateCp(&hdup, 0x001F0003u, &oa, 0);
#else
        NTSTATUS_ st_col = pCreateCp(&hdup, 0x001F0003u, &oa, 0, 0);
#endif
        CHECK((ULONG)st_col == 0xC0000035u, "NtCreateCpuPartition collision st=%#lx", (unsigned long)st_col);

        st = pOpenCp(&h2, 0x001F0003u, &oa);
        CHECK(st == 0 && h2 != NULL, "NtOpenCpuPartition st=%#lx", (unsigned long)st);

        ULONG64 aff_set = 1ULL, aff_got = 0;
        ULONG rlen = 0;
        CHECK(pSetCp(h1, 0, &aff_set, sizeof aff_set, NULL, 0, 0) == 0, "NtSetInformationCpuPartition");
        CHECK(pQueryCp(h2, 0, &aff_got, sizeof aff_got, &rlen) == 0 && aff_got == 1ULL,
              "NtQueryInformationCpuPartition shared state got=%llu", (unsigned long long)aff_got);

        pClose(h1);
        /* h2 still alive -> Open still succeeds */
        HANDLE h3 = NULL;
        CHECK(pOpenCp(&h3, 0x001F0003u, &oa) == 0 && h3 != NULL, "NtOpenCpuPartition while h2 alive");
        pClose(h3);
        pClose(h2);

        /* Last handle closed -> removed from table, Open fails, Create succeeds again */
        HANDLE h4 = NULL;
        NTSTATUS_ st_gone = pOpenCp(&h4, 0x001F0003u, &oa);
        CHECK((ULONG)st_gone == 0xC000003Au, "NtOpenCpuPartition after close st=%#lx", (unsigned long)st_gone);
#if defined(_WIN64)
        st = pCreateCp(&h4, 0x001F0003u, &oa, 0);
#else
        st = pCreateCp(&h4, 0x001F0003u, &oa, 0, 0);
#endif
        CHECK(st == 0 && h4 != NULL, "NtCreateCpuPartition recreate after close st=%#lx", (unsigned long)st);
        if (h4) pClose(h4);
    }

    /* 4d. H14P6C-1: __wine_unix_call rejects invalid/unmapped tables cleanly */
    typedef NTSTATUS_ (WINAPI *pfn_unix_call)(UINT64, unsigned int, void *);
    pfn_unix_call pUnixCall = (pfn_unix_call)(void *)GetProcAddress(nt, "__wine_unix_call");
    CHECK(pUnixCall != NULL, "__wine_unix_call export");
    if (pUnixCall) {
        CHECK((ULONG)pUnixCall(0, 0, NULL) == 0xC0000135u, "__wine_unix_call(0) = STATUS_DLL_NOT_FOUND");
        CHECK((ULONG)pUnixCall(0x1000u, 0, NULL) == 0xC000000Du, "__wine_unix_call(unmapped) = STATUS_INVALID_PARAMETER");
    }
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    void *nx = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx && ro, "VirtualAlloc nx/ro pages");
    if (!nx || !ro) return 1;
    memset(nx, 0xC3, 64); /* ret opcode in non-executable memory */
    memset(ro, 0, 4096);
    DWORD oldp = 0;
    CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "VirtualProtect PAGE_READONLY");

    test_nls_enums(nx);
    test_fpieee_flt(nx, ro);
    test_ole1_callrefs();
    test_ntdll_fixes(ro);

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(nx, 0, MEM_RELEASE);
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail) {
        fprintf(stderr, "TEST_H14_P6C_CORE_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H14_P6C_CORE_1440 OK\n");
    return 0;
}
