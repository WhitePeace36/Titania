/*
 * Bug Hunt 37 P2 RTL/NTDLL Hot-Path Perf + KeepLastError + H35-UNIFY-10 regression test:
 *   1. src/rtl.cpp: H35-UNIFY-10 calendar unification (RtlTimeFieldsToTime/RtlTimeToTimeFields,
 *      FileTimeToDosDateTime/DosDateTimeToFileTime), H37-PERF-11 0-spill PE/GUID/Upcase/IPv4/IPv6/
 *      IsTextUnicode/WorkingSet/locale_uint paths.
 *   2. src/rtl_path.cpp: H37-UNIFY-08 TEB-guarded KeepLastError, H37-PERF-11 0-spill
 *      RtlDetermineDosPathNameType_U (+ NULL AV), RtlDoesFileExists_U, RtlGetFullPathName_UEx,
 *      RtlDosPathNameTo{,Relative}NtPathName_U{,_WithStatus}.
 *   3. src/ntdll_nls_ext.cpp: H37-PERF-11 0-spill RtlGetNtSystemRoot, RtlInit{,UTF8}StringEx,
 *      RtlMultiByteToUnicodeSize, RtlIsNameIn{,UnUpcased}Expression, Rtl*UnicodeStringTo*String,
 *      RtlGetIntegerAtom, RtlGetMultiTimePrecise, RtlInitCodePageTable, Rtlp* MUI/registry helpers.
 *   4. src/ntdll_thread.cpp: H37-UNIFY-08 TEB-guarded KeepLastError, H37-PERF-11 0-spill
 *      NtQueueApcThread{,Ex,Ex2}, QueueUserAPC2, NtOpenThread, NtCreateThreadEx, NtGetCurrentProcessorNumberEx.
 *   5. x64 XMM6-15 preservation across hot 0-spill WINAPI exports.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static volatile LONG g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s: ", __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
typedef struct { USHORT Length, MaximumLength; char  *Buffer; } ASTR;
typedef struct { SHORT Year, Month, Day, Hour, Minute, Second, Milliseconds, Weekday; } TIME_FIELDS_;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OA_;
typedef struct { HANDLE UniqueProcess, UniqueThread; } CID_;
typedef struct { USTR DosPath; HANDLE Handle; } CURDIR_;
typedef struct { USTR RelativeName; HANDLE ContainingDirectory; void *CurDirRef; } RELNAME_;

typedef LONG NTSTATUS_;
#define ST_SUCCESS              ((NTSTATUS_)0x00000000)
#define ST_BUFFER_OVERFLOW      ((NTSTATUS_)0x80000005)
#define ST_ACCESS_VIOLATION     ((NTSTATUS_)0xC0000005)
#define ST_INVALID_HANDLE       ((NTSTATUS_)0xC0000008)
#define ST_INVALID_CID          ((NTSTATUS_)0xC000000B)
#define ST_INVALID_PARAMETER    ((NTSTATUS_)0xC000000D)
#define ST_OBJECT_NAME_INVALID  ((NTSTATUS_)0xC0000033)
#define ST_NAME_TOO_LONG        ((NTSTATUS_)0xC0000106)

/* ---- VEH for NULL RtlDetermineDosPathNameType_U AV test ---- */
static jmp_buf g_av_jb;
static volatile LONG g_av_armed = 0;
static volatile DWORD g_av_code = 0;

static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        InterlockedCompareExchange(&g_av_armed, 0, 1) == 1) {
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_av_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- Helpers ---- */
static void init_ustr(USTR *u, WCHAR *buf)
{
    size_t n = wcslen(buf);
    u->Length = (USHORT)(n * 2);
    u->MaximumLength = (USHORT)((n + 1) * 2);
    u->Buffer = buf;
}

static volatile LONG g_apc_hits = 0;
static volatile ULONG_PTR g_apc_a1 = 0, g_apc_a2 = 0, g_apc_a3 = 0;
static void WINAPI test_apc3(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3)
{
    g_apc_a1 = a1;
    g_apc_a2 = a2;
    g_apc_a3 = a3;
    InterlockedIncrement(&g_apc_hits);
}
static volatile LONG g_apc1_hits = 0;
static volatile ULONG_PTR g_apc1_arg = 0;
static void WINAPI test_apc1(ULONG_PTR arg)
{
    g_apc1_arg = arg;
    InterlockedIncrement(&g_apc1_hits);
}
static DWORD WINAPI dummy_thread_proc(void *arg)
{
    return (DWORD)(ULONG_PTR)arg;
}

/* ---- 1. src/rtl.cpp ---- */
static void test_rtl(HMODULE ntdll, HMODULE k32)
{
    typedef BOOLEAN (WINAPI *tf2t_t)(const TIME_FIELDS_ *, LARGE_INTEGER *);
    typedef void    (WINAPI *t2tf_t)(const LARGE_INTEGER *, TIME_FIELDS_ *);
    typedef NTSTATUS_ (WINAPI *g2s_t)(const USTR *, GUID *);
    typedef void *  (WINAPI *dir2d_t)(HMODULE, BOOLEAN, USHORT, ULONG *);
    typedef void *  (WINAPI *rva2s_t)(const void *, HMODULE, ULONG);
    typedef void *  (WINAPI *rva2v_t)(const void *, HMODULE, ULONG, const void **);
    typedef NTSTATUS_ (WINAPI *upus_t)(USTR *, const USTR *, BOOLEAN);
    typedef void    (WINAPI *freeus_t)(USTR *);
    typedef NTSTATUS_ (WINAPI *v4s2a_ex_a_t)(const char *, BOOLEAN, void *, USHORT *);
    typedef NTSTATUS_ (WINAPI *v4s2a_ex_w_t)(const WCHAR *, BOOLEAN, void *, USHORT *);
    typedef NTSTATUS_ (WINAPI *v4a2s_ex_a_t)(const void *, USHORT, char *, ULONG *);
    typedef NTSTATUS_ (WINAPI *v4a2s_ex_w_t)(const void *, USHORT, WCHAR *, ULONG *);
    typedef char *  (WINAPI *v4a2s_a_t)(const void *, char *);
    typedef WCHAR * (WINAPI *v4a2s_w_t)(const void *, WCHAR *);
    typedef NTSTATUS_ (WINAPI *v6a2s_ex_a_t)(const void *, ULONG, USHORT, char *, ULONG *);
    typedef NTSTATUS_ (WINAPI *v6a2s_ex_w_t)(const void *, ULONG, USHORT, WCHAR *, ULONG *);
    typedef char *  (WINAPI *v6a2s_a_t)(const void *, char *);
    typedef WCHAR * (WINAPI *v6a2s_w_t)(const void *, WCHAR *);
    typedef BOOLEAN (WINAPI *istxt_t)(const void *, INT, INT *);

    tf2t_t pTf2t = (tf2t_t)GetProcAddress(ntdll, "RtlTimeFieldsToTime");
    t2tf_t pT2tf = (t2tf_t)GetProcAddress(ntdll, "RtlTimeToTimeFields");
    g2s_t  pGuid = (g2s_t)GetProcAddress(ntdll, "RtlGUIDFromString");
    dir2d_t pDir = (dir2d_t)GetProcAddress(ntdll, "RtlImageDirectoryEntryToData");
    rva2s_t pRvaS = (rva2s_t)GetProcAddress(ntdll, "RtlImageRvaToSection");
    rva2v_t pRvaV = (rva2v_t)GetProcAddress(ntdll, "RtlImageRvaToVa");
    upus_t  pUpUs = (upus_t)GetProcAddress(ntdll, "RtlUpcaseUnicodeString");
    freeus_t pFreeUs = (freeus_t)GetProcAddress(ntdll, "RtlFreeUnicodeString");
    v4s2a_ex_a_t pV4S2A = (v4s2a_ex_a_t)GetProcAddress(ntdll, "RtlIpv4StringToAddressExA");
    v4s2a_ex_w_t pV4S2W = (v4s2a_ex_w_t)GetProcAddress(ntdll, "RtlIpv4StringToAddressExW");
    v4a2s_ex_a_t pV4A2SA = (v4a2s_ex_a_t)GetProcAddress(ntdll, "RtlIpv4AddressToStringExA");
    v4a2s_ex_w_t pV4A2SW = (v4a2s_ex_w_t)GetProcAddress(ntdll, "RtlIpv4AddressToStringExW");
    v4a2s_a_t pV4A = (v4a2s_a_t)GetProcAddress(ntdll, "RtlIpv4AddressToStringA");
    v4a2s_w_t pV4W = (v4a2s_w_t)GetProcAddress(ntdll, "RtlIpv4AddressToStringW");
    v6a2s_ex_a_t pV6A2SA = (v6a2s_ex_a_t)GetProcAddress(ntdll, "RtlIpv6AddressToStringExA");
    v6a2s_ex_w_t pV6A2SW = (v6a2s_ex_w_t)GetProcAddress(ntdll, "RtlIpv6AddressToStringExW");
    v6a2s_a_t pV6A = (v6a2s_a_t)GetProcAddress(ntdll, "RtlIpv6AddressToStringA");
    v6a2s_w_t pV6W = (v6a2s_w_t)GetProcAddress(ntdll, "RtlIpv6AddressToStringW");
    istxt_t pIsTxt = (istxt_t)GetProcAddress(ntdll, "RtlIsTextUnicode");
    (void)k32;

    CHECK(pTf2t && pT2tf && pGuid && pDir && pRvaS && pRvaV && pUpUs && pFreeUs, "rtl exports present");

    /* Calendar unification (H35-UNIFY-10) */
    TIME_FIELDS_ tf = { 1601, 1, 1, 0, 0, 0, 0, 0 }, out_tf = {};
    LARGE_INTEGER li = {};
    CHECK(pTf2t(&tf, &li) == TRUE && li.QuadPart == 0, "1601-01-01 -> 0, got %lld", (long long)li.QuadPart);
    pT2tf(&li, &out_tf);
    CHECK(out_tf.Year == 1601 && out_tf.Month == 1 && out_tf.Day == 1 && out_tf.Weekday == 1,
          "0 -> 1601-01-01 Mon, got %d-%d-%d wd=%d", out_tf.Year, out_tf.Month, out_tf.Day, out_tf.Weekday);

    tf = (TIME_FIELDS_){ 1970, 1, 1, 0, 0, 0, 0, 0 };
    CHECK(pTf2t(&tf, &li) == TRUE && li.QuadPart == 116444736000000000LL,
          "1970-01-01 -> 116444736000000000, got %lld", (long long)li.QuadPart);
    pT2tf(&li, &out_tf);
    CHECK(out_tf.Year == 1970 && out_tf.Month == 1 && out_tf.Day == 1 && out_tf.Weekday == 4,
          "1970-01-01 Thu, got %d-%d-%d wd=%d", out_tf.Year, out_tf.Month, out_tf.Day, out_tf.Weekday);

    /* Leap-year boundaries: 1900 non-leap, 2000 leap, 2024 leap, 2100 non-leap */
    tf = (TIME_FIELDS_){ 1900, 2, 29, 0, 0, 0, 0, 0 };
    CHECK(pTf2t(&tf, &li) == FALSE, "1900-02-29 invalid");
    tf = (TIME_FIELDS_){ 2100, 2, 29, 0, 0, 0, 0, 0 };
    CHECK(pTf2t(&tf, &li) == FALSE, "2100-02-29 invalid");
    tf = (TIME_FIELDS_){ 2000, 2, 29, 12, 34, 56, 789, 0 };
    CHECK(pTf2t(&tf, &li) == TRUE, "2000-02-29 valid");
    pT2tf(&li, &out_tf);
    CHECK(out_tf.Year == 2000 && out_tf.Month == 2 && out_tf.Day == 29 &&
          out_tf.Hour == 12 && out_tf.Minute == 34 && out_tf.Second == 56 &&
          out_tf.Milliseconds == 789 && out_tf.Weekday == 2,
          "2000-02-29 round-trip got %d-%d-%d %d:%d:%d.%d wd=%d",
          out_tf.Year, out_tf.Month, out_tf.Day, out_tf.Hour, out_tf.Minute, out_tf.Second, out_tf.Milliseconds, out_tf.Weekday);

    /* FileTimeToDosDateTime / DosDateTimeToFileTime */
    FILETIME ft1 = {}, ft2 = {};
    WORD dd = 0, dt = 0;
    CHECK(DosDateTimeToFileTime((WORD)((2024 - 1980) << 9 | 2 << 5 | 29), (WORD)(13 << 11 | 45 << 5 | 15), &ft1),
          "DosDateTimeToFileTime 2024-02-29");
    CHECK(FileTimeToDosDateTime(&ft1, &dd, &dt), "FileTimeToDosDateTime");
    CHECK(dd == (WORD)((2024 - 1980) << 9 | 2 << 5 | 29) && dt == (WORD)(13 << 11 | 45 << 5 | 15),
          "DOS date/time round-trip dd=%#x dt=%#x", dd, dt);
    CHECK(DosDateTimeToFileTime(dd, dt, &ft2) && ft1.dwLowDateTime == ft2.dwLowDateTime && ft1.dwHighDateTime == ft2.dwHighDateTime,
          "FT round-trip");
    CHECK(!FileTimeToDosDateTime(NULL, &dd, &dt) && GetLastError() == ERROR_INVALID_PARAMETER, "FT NULL");

    /* RtlGUIDFromString */
    WCHAR gs[] = L"{12345678-9aBc-DeF0-1234-56789AbCdEf0}";
    USTR gus; init_ustr(&gus, gs);
    GUID g = {};
    CHECK(pGuid(&gus, &g) == ST_SUCCESS, "RtlGUIDFromString valid");
    CHECK(g.Data1 == 0x12345678u && g.Data2 == 0x9ABCu && g.Data3 == 0xDEF0u &&
          g.Data4[0] == 0x12 && g.Data4[1] == 0x34 && g.Data4[2] == 0x56 && g.Data4[3] == 0x78 &&
          g.Data4[4] == 0x9A && g.Data4[5] == 0xBC && g.Data4[6] == 0xDE && g.Data4[7] == 0xF0,
          "GUID fields mismatch %08lx-%04x-%04x", (unsigned long)g.Data1, g.Data2, g.Data3);
    WCHAR bad_gs[] = L"{12345678-9aBc-DeF0-1234-56789AbCdEfG}";
    init_ustr(&gus, bad_gs);
    CHECK(pGuid(&gus, &g) == ST_INVALID_PARAMETER, "RtlGUIDFromString bad hex");
    CHECK(pGuid(NULL, &g) == ST_INVALID_PARAMETER, "RtlGUIDFromString NULL");

    /* RtlImageDirectoryEntryToData / RtlImageRvaToSection / RtlImageRvaToVa */
    HMODULE self = GetModuleHandleW(NULL);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)self;
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)((BYTE *)self + dos->e_lfanew);
    ULONG dir_sz = 0xDEADBEEFu;
    void *imp = pDir(self, TRUE, IMAGE_DIRECTORY_ENTRY_IMPORT, &dir_sz);
    CHECK(imp != NULL && dir_sz > 0, "RtlImageDirectoryEntryToData import dir imp=%p sz=%lu", imp, (unsigned long)dir_sz);
    ULONG sentinel = 0x12345678u;
    CHECK(pDir(self, TRUE, 99, &sentinel) == NULL && sentinel == 0x12345678u, "out-of-range dir leaves *size untouched");
    CHECK(pDir((HMODULE)(uintptr_t)0x1000, TRUE, 0, &dir_sz) == NULL, "unmapped base returns NULL");
    IMAGE_SECTION_HEADER *first_sec = IMAGE_FIRST_SECTION(nth);
    void *sec = pRvaS(nth, self, first_sec->VirtualAddress);
    CHECK(sec == first_sec, "RtlImageRvaToSection matched first section");
    const void *cache = NULL;
    void *va = pRvaV(nth, self, first_sec->VirtualAddress, &cache);
    CHECK(va == (BYTE *)self + first_sec->PointerToRawData && cache == first_sec, "RtlImageRvaToVa matched");

    /* RtlUpcaseUnicodeString (alloc=FALSE fast path & alloc=TRUE path) */
    WCHAR src_w[] = L"aBcDeF123";
    WCHAR dst_w[16] = {};
    USTR us_src, us_dst = { 0, sizeof(dst_w), dst_w };
    init_ustr(&us_src, src_w);
    CHECK(pUpUs(&us_dst, &us_src, FALSE) == ST_SUCCESS && us_dst.Length == us_src.Length &&
          memcmp(dst_w, L"ABCDEF123", us_src.Length) == 0, "RtlUpcaseUnicodeString in-place");
    USTR us_small = { 0, 4, dst_w };
    CHECK(pUpUs(&us_small, &us_src, FALSE) == ST_BUFFER_OVERFLOW, "RtlUpcaseUnicodeString overflow");
    USTR us_alloc = {};
    CHECK(pUpUs(&us_alloc, &us_src, TRUE) == ST_SUCCESS && us_alloc.Buffer &&
          wcscmp(us_alloc.Buffer, L"ABCDEF123") == 0, "RtlUpcaseUnicodeString alloc");
    pFreeUs(&us_alloc);

    /* IPv4 & IPv6 parsing and formatting */
    BYTE ip4[4] = {}; USHORT port = 0;
    CHECK(pV4S2A("192.168.1.42:8080", TRUE, ip4, &port) == ST_SUCCESS &&
          ip4[0] == 192 && ip4[1] == 168 && ip4[2] == 1 && ip4[3] == 42 && port == 0x901F,
          "RtlIpv4StringToAddressExA");
    memset(ip4, 0, sizeof ip4); port = 0;
    CHECK(pV4S2W(L"10.0.0.1:443", TRUE, ip4, &port) == ST_SUCCESS &&
          ip4[0] == 10 && ip4[3] == 1 && port == 0xBB01, "RtlIpv4StringToAddressExW");
    char s4a[32] = {}; WCHAR s4w[32] = {}; ULONG len = sizeof(s4a);
    CHECK(pV4A2SA(ip4, port, s4a, &len) == ST_SUCCESS && strcmp(s4a, "10.0.0.1:443") == 0 && len == 13,
          "RtlIpv4AddressToStringExA got '%s' len=%lu", s4a, (unsigned long)len);
    len = 32;
    CHECK(pV4A2SW(ip4, port, s4w, &len) == ST_SUCCESS && wcscmp(s4w, L"10.0.0.1:443") == 0 && len == 13,
          "RtlIpv4AddressToStringExW");
    CHECK(pV4A(ip4, s4a) == s4a + 8 && strcmp(s4a, "10.0.0.1") == 0, "RtlIpv4AddressToStringA");
    CHECK(pV4W(ip4, s4w) == s4w + 8 && wcscmp(s4w, L"10.0.0.1") == 0, "RtlIpv4AddressToStringW");

    BYTE ip6_mapped[16] = { 0,0,0,0, 0,0,0,0, 0,0,0xFF,0xFF, 192,0,2,1 };
    char s6a[80] = {}; WCHAR s6w[80] = {};
    len = sizeof(s6a);
    CHECK(pV6A2SA(ip6_mapped, 42, 0x901F, s6a, &len) == ST_SUCCESS &&
          strcmp(s6a, "[::ffff:192.0.2.1%42]:8080") == 0, "RtlIpv6AddressToStringExA mapped got '%s'", s6a);
    len = 80;
    CHECK(pV6A2SW(ip6_mapped, 42, 0x901F, s6w, &len) == ST_SUCCESS &&
          wcscmp(s6w, L"[::ffff:192.0.2.1%42]:8080") == 0, "RtlIpv6AddressToStringExW mapped");
    /* Max-length IPv6 + max 32-bit scope + max port (>64 chars: checks widened t[80]) */
    BYTE ip6_max[16] = { 0xFF,0xFF, 0xFF,0xFF, 0xFF,0xFF, 0xFF,0xFF, 0xFF,0xFF, 0xFF,0xFF, 0xFF,0xFF, 0xFF,0xFF };
    len = sizeof(s6a);
    CHECK(pV6A2SA(ip6_max, 0xFFFFFFFFu, 0xFFFFu, s6a, &len) == ST_SUCCESS &&
          strcmp(s6a, "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff%4294967295]:65535") == 0,
          "RtlIpv6AddressToStringExA max got '%s'", s6a);
    BYTE ip6_loop[16] = { 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1 };
    CHECK(pV6A(ip6_loop, s6a) == s6a + 3 && strcmp(s6a, "::1") == 0, "RtlIpv6AddressToStringA");
    CHECK(pV6W(ip6_loop, s6w) == s6w + 3 && wcscmp(s6w, L"::1") == 0, "RtlIpv6AddressToStringW");

    /* RtlIsTextUnicode / IsTextUnicode (inline probe_read/write_range) */
    WCHAR utxt[] = L"Hello Unicode Text!";
    INT uflags = 0xFFFF;
    CHECK(pIsTxt(utxt, (INT)(wcslen(utxt) * 2), &uflags) == TRUE && (uflags & 1), "RtlIsTextUnicode valid");
    CHECK(pIsTxt((const void *)(uintptr_t)0x1000, 16, &uflags) == FALSE && uflags == 0, "RtlIsTextUnicode unmapped src");
    CHECK(pIsTxt(utxt, 16, (INT *)(uintptr_t)0x1000) == FALSE, "RtlIsTextUnicode unmapped flags");

    /* GetProcessWorkingSetSize + GetNumberFormatW (locale_uint) */
    SIZE_T ws_min = 0, ws_max = 0;
    CHECK(GetProcessWorkingSetSize(GetCurrentProcess(), &ws_min, &ws_max) && ws_max >= ws_min && ws_min > 0,
          "GetProcessWorkingSetSize");
    WCHAR nf_out[64] = {};
    CHECK(GetNumberFormatW(0x0409, 0, L"1234567.89", NULL, nf_out, 64) > 0 && wcscmp(nf_out, L"1,234,567.89") == 0,
          "GetNumberFormatW en-US");
}

/* ---- 2. src/rtl_path.cpp ---- */
static void test_rtl_path(HMODULE ntdll)
{
    typedef ULONG     (WINAPI *ptype_t)(const WCHAR *);
    typedef BOOLEAN   (WINAPI *fex_t)(const WCHAR *);
    typedef NTSTATUS_ (WINAPI *full_ex_t)(const WCHAR *, ULONG, WCHAR *, WCHAR **, ULONG *);
    typedef NTSTATUS_ (WINAPI *d2nt_st_t)(const WCHAR *, USTR *, WCHAR **, void *);
    typedef BOOLEAN   (WINAPI *d2nt_b_t)(const WCHAR *, USTR *, WCHAR **, void *);
    typedef void      (WINAPI *freeus_t)(USTR *);

    ptype_t   pType = (ptype_t)GetProcAddress(ntdll, "RtlDetermineDosPathNameType_U");
    fex_t     pFex  = (fex_t)GetProcAddress(ntdll, "RtlDoesFileExists_U");
    full_ex_t pFull = (full_ex_t)GetProcAddress(ntdll, "RtlGetFullPathName_UEx");
    d2nt_st_t pNtSt = (d2nt_st_t)GetProcAddress(ntdll, "RtlDosPathNameToNtPathName_U_WithStatus");
    d2nt_b_t  pNtB  = (d2nt_b_t)GetProcAddress(ntdll, "RtlDosPathNameToNtPathName_U");
    d2nt_st_t pRelSt = (d2nt_st_t)GetProcAddress(ntdll, "RtlDosPathNameToRelativeNtPathName_U_WithStatus");
    d2nt_b_t  pRelB  = (d2nt_b_t)GetProcAddress(ntdll, "RtlDosPathNameToRelativeNtPathName_U");
    freeus_t  pFree = (freeus_t)GetProcAddress(ntdll, "RtlFreeUnicodeString");

    CHECK(pType && pFex && pFull && pNtSt && pNtB && pRelSt && pRelB && pFree, "rtl_path exports present");

    CHECK(pType(L"\\\\srv\\share") == 1, "PT_UNC");
    CHECK(pType(L"C:\\foo") == 2, "PT_DRIVE_ABS");
    CHECK(pType(L"C:foo") == 3, "PT_DRIVE_REL");
    CHECK(pType(L"\\foo") == 4, "PT_ROOTED");
    CHECK(pType(L"foo") == 5, "PT_RELATIVE");
    CHECK(pType(L"\\\\.\\COM1") == 6, "PT_LOCAL_DEVICE");
    CHECK(pType(L"\\\\.") == 7, "PT_ROOT_LOCAL_DEVICE");

    /* NULL RtlDetermineDosPathNameType_U must raise STATUS_ACCESS_VIOLATION */
    PVOID veh = AddVectoredExceptionHandler(1, av_veh);
    g_av_code = 0;
    if (setjmp(g_av_jb) == 0) {
        InterlockedExchange(&g_av_armed, 1);
        (void)pType(NULL);
        InterlockedExchange(&g_av_armed, 0);
        CHECK(0, "RtlDetermineDosPathNameType_U(NULL) did not fault");
    } else {
        CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "NULL AV code %#lx", (unsigned long)g_av_code);
    }
    RemoveVectoredExceptionHandler(veh);

    /* RtlDoesFileExists_U + LastError preservation (H37-UNIFY-08) */
    WCHAR exe_path[MAX_PATH] = {};
    GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    SetLastError(0x1440BEEFu);
    CHECK(pFex(NULL) == FALSE && GetLastError() == 0x1440BEEFu, "RtlDoesFileExists_U(NULL) preserves LE");
    CHECK(pFex(L"") == FALSE && GetLastError() == 0x1440BEEFu, "RtlDoesFileExists_U(empty) preserves LE");
    CHECK(pFex(exe_path) == TRUE && GetLastError() == 0x1440BEEFu, "RtlDoesFileExists_U(exe) preserves LE");
    CHECK(pFex(L"C:\\nonexistent_h37_p2_1440_xyz") == FALSE && GetLastError() == 0x1440BEEFu,
          "RtlDoesFileExists_U(missing) preserves LE");

    /* RtlGetFullPathName_UEx */
    WCHAR fbuf[MAX_PATH] = {}; WCHAR *fpart = NULL; ULONG needed = 0;
    CHECK(pFull(L"", sizeof(fbuf), fbuf, &fpart, &needed) == ST_OBJECT_NAME_INVALID, "FullPath empty");
    CHECK(pFull(L"C:\\a", 16, NULL, &fpart, &needed) == ST_INVALID_PARAMETER, "FullPath null buf with size");
    CHECK(pFull(L"C:\\foo\\bar.txt", sizeof(fbuf), fbuf, &fpart, &needed) == ST_SUCCESS &&
          wcscmp(fbuf, L"C:\\foo\\bar.txt") == 0 && fpart && wcscmp(fpart, L"bar.txt") == 0,
          "RtlGetFullPathName_UEx valid");

    /* RtlDosPathNameTo{,Relative}NtPathName_U{,_WithStatus} */
    USTR nt = {}; CURDIR_ cd; memset(&cd, 0xAA, sizeof cd); WCHAR *part = NULL;
    CHECK(pNtSt(L"C:\\foo\\bar.txt", &nt, &part, &cd) == ST_SUCCESS && nt.Buffer &&
          wcscmp(nt.Buffer, L"\\??\\C:\\foo\\bar.txt") == 0 && part && wcscmp(part, L"bar.txt") == 0 &&
          cd.DosPath.Length == 0 && cd.Handle == NULL, "RtlDosPathNameToNtPathName_U_WithStatus");
    pFree(&nt);
    CHECK(pNtB(L"C:\\x", &nt, NULL, NULL) == TRUE && wcscmp(nt.Buffer, L"\\??\\C:\\x") == 0, "RtlDosPathNameToNtPathName_U");
    pFree(&nt);
    RELNAME_ rel; memset(&rel, 0xBB, sizeof rel);
    CHECK(pRelSt(L"C:\\y", &nt, NULL, &rel) == ST_SUCCESS && wcscmp(nt.Buffer, L"\\??\\C:\\y") == 0 &&
          rel.RelativeName.Length == 0 && rel.ContainingDirectory == NULL && rel.CurDirRef == NULL,
          "RtlDosPathNameToRelativeNtPathName_U_WithStatus");
    pFree(&nt);
    CHECK(pRelB(L"", &nt, NULL, NULL) == FALSE, "RtlDosPathNameToRelativeNtPathName_U empty");
}

/* ---- 3. src/ntdll_nls_ext.cpp ---- */
static void test_ntdll_nls_ext(HMODULE ntdll)
{
    typedef const WCHAR * (WINAPI *sysroot_t)(void);
    typedef NTSTATUS_ (WINAPI *initex_t)(ASTR *, const char *);
    typedef NTSTATUS_ (WINAPI *mb2usz_t)(DWORD *, const char *, ULONG);
    typedef BOOLEAN   (WINAPI *inexpr_t)(const USTR *, const USTR *, BOOLEAN, const WCHAR *);
    typedef NTSTATUS_ (WINAPI *u2mb_t)(ASTR *, const USTR *, BOOLEAN);
    typedef void      (WINAPI *freea_t)(ASTR *);
    typedef BOOLEAN   (WINAPI *intatom_t)(const WCHAR *, USHORT *);
    typedef NTSTATUS_ (WINAPI *mtime_t)(ULONG64 *, ULONG, ULONG *);
    typedef NTSTATUS_ (WINAPI *stbias_t)(ULONG64 *, ULONG64 *, ULONG *);
    typedef NTSTATUS_ (WINAPI *uiinfo_t)(ULONG, const WCHAR *, WCHAR *, ULONG *, ULONG *);
    typedef void      (WINAPI *devfam_t)(ULONG64 *, ULONG *, ULONG *);
    typedef NTSTATUS_ (WINAPI *reginfo_t)(void **);
    typedef NTSTATUS_ (WINAPI *pol_t)(void *, ULONG, void **);
    typedef NTSTATUS_ (WINAPI *setpref_t)(ULONG, const WCHAR *, ULONG *);
    typedef BOOLEAN   (WINAPI *quallang_t)(const void *, const WCHAR *, BOOLEAN *);
    typedef void      (WINAPI *initcp_t)(USHORT *, void *);

    sysroot_t pSysRoot = (sysroot_t)GetProcAddress(ntdll, "RtlGetNtSystemRoot");
    initex_t  pInitStr = (initex_t)GetProcAddress(ntdll, "RtlInitStringEx");
    initex_t  pInitU8  = (initex_t)GetProcAddress(ntdll, "RtlInitUTF8StringEx");
    mb2usz_t  pMbSz    = (mb2usz_t)GetProcAddress(ntdll, "RtlMultiByteToUnicodeSize");
    inexpr_t  pInExpr  = (inexpr_t)GetProcAddress(ntdll, "RtlIsNameInExpression");
    inexpr_t  pInUnup  = (inexpr_t)GetProcAddress(ntdll, "RtlIsNameInUnUpcasedExpression");
    u2mb_t    pU2Oem   = (u2mb_t)GetProcAddress(ntdll, "RtlUnicodeStringToOemString");
    u2mb_t    pU2COem  = (u2mb_t)GetProcAddress(ntdll, "RtlUnicodeStringToCountedOemString");
    u2mb_t    pUp2Ansi = (u2mb_t)GetProcAddress(ntdll, "RtlUpcaseUnicodeStringToAnsiString");
    u2mb_t    pUp2Oem  = (u2mb_t)GetProcAddress(ntdll, "RtlUpcaseUnicodeStringToOemString");
    u2mb_t    pUp2COem = (u2mb_t)GetProcAddress(ntdll, "RtlUpcaseUnicodeStringToCountedOemString");
    freea_t   pFreeOem = (freea_t)GetProcAddress(ntdll, "RtlFreeOemString");
    freea_t   pFreeAnsi = (freea_t)GetProcAddress(ntdll, "RtlFreeAnsiString");
    intatom_t pAtom    = (intatom_t)GetProcAddress(ntdll, "RtlGetIntegerAtom");
    mtime_t   pMTime   = (mtime_t)GetProcAddress(ntdll, "RtlGetMultiTimePrecise");
    stbias_t  pStBias  = (stbias_t)GetProcAddress(ntdll, "RtlGetSystemTimeAndBias");
    uiinfo_t  pUiInfo  = (uiinfo_t)GetProcAddress(ntdll, "RtlGetUILanguageInfo");
    devfam_t  pDevFam  = (devfam_t)GetProcAddress(ntdll, "RtlpGetDeviceFamilyInfoEnum");
    reginfo_t pCreateR = (reginfo_t)GetProcAddress(ntdll, "RtlpCreateProcessRegistryInfo");
    reginfo_t pInitR   = (reginfo_t)GetProcAddress(ntdll, "RtlpInitializeLangRegistryInfo");
    pol_t     pLoadM   = (pol_t)GetProcAddress(ntdll, "RtlpLoadMachineUIByPolicy");
    pol_t     pLoadU   = (pol_t)GetProcAddress(ntdll, "RtlpLoadUserUIByPolicy");
    setpref_t pSetP    = (setpref_t)GetProcAddress(ntdll, "RtlpSetPreferredUILanguages");
    setpref_t pSetUP   = (setpref_t)GetProcAddress(ntdll, "RtlpSetUserPreferredUILanguages");
    quallang_t pQual   = (quallang_t)GetProcAddress(ntdll, "RtlpIsQualifiedLanguage");
    initcp_t  pInitCp  = (initcp_t)GetProcAddress(ntdll, "RtlInitCodePageTable");

    CHECK(pSysRoot && pInitStr && pInitU8 && pMbSz && pInExpr && pInUnup && pAtom && pMTime && pInitCp,
          "nls_ext exports present");

    const WCHAR *sr = pSysRoot();
    CHECK(sr && sr[0] && sr[1] == L':', "RtlGetNtSystemRoot='%ls'", sr ? sr : L"(null)");

    /* RtlInitStringEx / RtlInitUTF8StringEx */
    ASTR as = {};
    CHECK(pInitStr(&as, NULL) == ST_SUCCESS && as.Length == 0 && as.MaximumLength == 0 && as.Buffer == NULL, "InitStringEx NULL");
    CHECK(pInitStr(&as, "hello") == ST_SUCCESS && as.Length == 5 && as.MaximumLength == 6, "InitStringEx valid");
    CHECK(pInitU8(&as, "utf8!") == ST_SUCCESS && as.Length == 5 && as.MaximumLength == 6, "InitUTF8StringEx valid");
    CHECK(pInitStr(&as, (const char *)(uintptr_t)0x1000) == ST_ACCESS_VIOLATION, "InitStringEx unmapped");
    char *longs = (char *)malloc(70000);
    memset(longs, 'a', 69999); longs[69999] = 0;
    CHECK(pInitStr(&as, longs) == ST_NAME_TOO_LONG && as.Length == 0 && as.MaximumLength == 0, "InitStringEx NAME_TOO_LONG");
    free(longs);

    /* RtlMultiByteToUnicodeSize */
    DWORD sz = 0;
    CHECK(pMbSz(&sz, "abcd", 4) == ST_SUCCESS && sz == 8, "RtlMultiByteToUnicodeSize ASCII");
    CHECK(pMbSz(&sz, NULL, 0) == ST_SUCCESS && sz == 0, "RtlMultiByteToUnicodeSize empty");
    CHECK(pMbSz(&sz, (const char *)(uintptr_t)0x1000, 4) == ST_ACCESS_VIOLATION, "RtlMultiByteToUnicodeSize AV");

    /* RtlIsNameInExpression / RtlIsNameInUnUpcasedExpression */
    WCHAR ew[] = L"*.TXT", ew_lo[] = L"*.txt", nw[] = L"readme.txt";
    USTR ue, ue_lo, un;
    init_ustr(&ue, ew); init_ustr(&ue_lo, ew_lo); init_ustr(&un, nw);
    CHECK(pInExpr(&ue, &un, TRUE, NULL) == TRUE, "RtlIsNameInExpression upcased match");
    CHECK(pInExpr(&ue_lo, &un, TRUE, NULL) == FALSE, "RtlIsNameInExpression unupcased expr fails");
    CHECK(pInUnup(&ue_lo, &un, TRUE, NULL) == TRUE, "RtlIsNameInUnUpcasedExpression match");
    CHECK(pInExpr((const USTR *)(uintptr_t)0x1000, &un, TRUE, NULL) == FALSE, "RtlIsNameInExpression unmapped");

    /* Rtl*UnicodeStringTo*String wrappers */
    WCHAR mixw[] = L"AbCd";
    USTR umix; init_ustr(&umix, mixw);
    ASTR out_a = {};
    CHECK(pU2Oem(&out_a, &umix, TRUE) == ST_SUCCESS && out_a.Length == 4 && strcmp(out_a.Buffer, "AbCd") == 0, "U2Oem");
    pFreeOem(&out_a);
    CHECK(pU2COem(&out_a, &umix, TRUE) == ST_SUCCESS && out_a.Length == 4 && memcmp(out_a.Buffer, "AbCd", 4) == 0, "U2COem");
    pFreeOem(&out_a);
    CHECK(pUp2Ansi(&out_a, &umix, TRUE) == ST_SUCCESS && out_a.Length == 4 && strcmp(out_a.Buffer, "ABCD") == 0, "Up2Ansi");
    pFreeAnsi(&out_a);
    CHECK(pUp2Oem(&out_a, &umix, TRUE) == ST_SUCCESS && out_a.Length == 4 && strcmp(out_a.Buffer, "ABCD") == 0, "Up2Oem");
    pFreeOem(&out_a);
    CHECK(pUp2COem(&out_a, &umix, TRUE) == ST_SUCCESS && out_a.Length == 4 && memcmp(out_a.Buffer, "ABCD", 4) == 0, "Up2COem");
    pFreeOem(&out_a);

    /* RtlGetIntegerAtom */
    USHORT atom = 0;
    CHECK(pAtom((const WCHAR *)(uintptr_t)42, &atom) == TRUE && atom == 42, "IntAtom raw");
    CHECK(pAtom(L"#1234", &atom) == TRUE && atom == 1234, "IntAtom #1234");
    CHECK(pAtom(L"#0", &atom) == FALSE && pAtom(L"#49152", &atom) == FALSE, "IntAtom bounds");
    CHECK(pAtom((const WCHAR *)(uintptr_t)0x100000, &atom) == FALSE, "IntAtom unmapped");

    /* RtlGetMultiTimePrecise (fast path types=3 & cold unbiased path types=7) */
    ULONG64 mt[3] = {}; ULONG rtypes = 0;
    CHECK(pMTime(mt, 3, &rtypes) == ST_SUCCESS && rtypes == 3 && mt[0] > 0 && mt[1] > 0, "MultiTime fast");
    CHECK(pMTime(mt, 7, &rtypes) == ST_SUCCESS && rtypes == 7 && mt[2] > 0, "MultiTime unbiased");
    CHECK(pMTime(NULL, 3, &rtypes) == ST_INVALID_PARAMETER, "MultiTime NULL");
    CHECK(pMTime((ULONG64 *)(uintptr_t)0x1000, 3, &rtypes) == ST_ACCESS_VIOLATION, "MultiTime AV");

    /* RtlGetSystemTimeAndBias, RtlGetUILanguageInfo, Rtlp* helpers */
    ULONG64 stv = 0, bsv = 99; ULONG bt = 99;
    CHECK(pStBias(&stv, &bsv, &bt) == ST_SUCCESS && stv > 0 && bsv == 0 && bt == 0, "SysTimeAndBias");
    ULONG fb = 99, attrs = 0;
    CHECK(pUiInfo(0, NULL, NULL, &fb, &attrs) == ST_SUCCESS && fb == 0 && attrs == 0x171u, "UILanguageInfo");
    ULONG64 osver = 0; ULONG fam = 0, form = 99;
    pDevFam(&osver, &fam, &form);
    CHECK(osver != 0 && fam == 3 && form == 0, "DeviceFamilyInfoEnum");
    void *rp = (void *)(uintptr_t)1;
    CHECK(pCreateR(&rp) == ST_SUCCESS && rp == NULL, "CreateProcessRegistryInfo");
    CHECK(pCreateR((void **)(uintptr_t)0x1000) == ST_ACCESS_VIOLATION, "CreateProcessRegistryInfo AV");
    rp = (void *)(uintptr_t)1; CHECK(pInitR(&rp) == ST_SUCCESS && rp == NULL, "InitLangRegistryInfo");
    rp = (void *)(uintptr_t)1; CHECK(pLoadM(NULL, 0, &rp) == ST_SUCCESS && rp == NULL, "LoadMachineUIByPolicy");
    rp = (void *)(uintptr_t)1; CHECK(pLoadU(NULL, 0, &rp) == ST_SUCCESS && rp == NULL, "LoadUserUIByPolicy");
    ULONG nl = 0;
    CHECK(pSetP(0, NULL, &nl) == ST_SUCCESS && nl == 1, "SetPreferredUILanguages");
    nl = 0;
    CHECK(pSetUP(0, NULL, &nl) == ST_SUCCESS && nl == 1, "SetUserPreferredUILanguages");
    CHECK(pSetUP(0, NULL, (ULONG *)(uintptr_t)0x1000) == ST_ACCESS_VIOLATION, "SetUserPreferredUILanguages AV");
    BOOLEAN q = FALSE;
    CHECK(pQual(NULL, L"en-US", &q) == TRUE && q == TRUE, "IsQualifiedLanguage valid");
    CHECK(pQual(NULL, L"", &q) == FALSE && q == FALSE, "IsQualifiedLanguage empty");
    CHECK(pQual(NULL, (const WCHAR *)(uintptr_t)0x1000, &q) == FALSE, "IsQualifiedLanguage AV");

    /* RtlInitCodePageTable (CP 65001 fast path + synthetic SBCS table) */
    USHORT cp65001[16] = { 13, 65001 };
    BYTE cpi[128]; memset(cpi, 0xCC, sizeof cpi);
    pInitCp(cp65001, cpi);
    CHECK(*(USHORT *)cpi == 65001 && *(USHORT *)(cpi + 2) == 4, "InitCodePageTable UTF-8");
    USHORT sbcs[300]; memset(sbcs, 0, sizeof sbcs);
    sbcs[0] = 13; sbcs[1] = 1252; sbcs[2] = 1; sbcs[3] = '?'; sbcs[4] = '?'; sbcs[5] = '?'; sbcs[6] = '?';
    sbcs[13] = 260; /* WideCharTable offset */
    memset(cpi, 0xCC, sizeof cpi);
    pInitCp(sbcs, cpi);
    CHECK(*(USHORT *)cpi == 1252 && *(USHORT *)(cpi + 2) == 1, "InitCodePageTable SBCS");
}

/* ---- 4. src/ntdll_thread.cpp ---- */
static void test_ntdll_thread(HMODULE ntdll, HMODULE k32)
{
    typedef NTSTATUS_ (WINAPI *qapc_t)(HANDLE, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    typedef NTSTATUS_ (WINAPI *qapcex_t)(HANDLE, HANDLE, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    typedef NTSTATUS_ (WINAPI *qapcex2_t)(HANDLE, HANDLE, ULONG, void *, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    typedef NTSTATUS_ (WINAPI *testalert_t)(void);
    typedef BOOL      (WINAPI *quapc2_t)(void *, HANDLE, ULONG_PTR, int);
    typedef NTSTATUS_ (WINAPI *openth_t)(HANDLE *, DWORD, const OA_ *, const CID_ *);
    typedef NTSTATUS_ (WINAPI *createth_t)(HANDLE *, DWORD, const OA_ *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *);
    typedef NTSTATUS_ (WINAPI *resumeth_t)(HANDLE, ULONG *);
    typedef NTSTATUS_ (WINAPI *getcpuex_t)(PROCESSOR_NUMBER *);

    qapc_t     pQApc    = (qapc_t)GetProcAddress(ntdll, "NtQueueApcThread");
    qapcex_t   pQApcEx  = (qapcex_t)GetProcAddress(ntdll, "NtQueueApcThreadEx");
    qapcex2_t  pQApcEx2 = (qapcex2_t)GetProcAddress(ntdll, "NtQueueApcThreadEx2");
    testalert_t pAlert  = (testalert_t)GetProcAddress(ntdll, "NtTestAlert");
    quapc2_t   pQUApc2  = (quapc2_t)GetProcAddress(k32, "QueueUserAPC2");
    openth_t   pOpenTh  = (openth_t)GetProcAddress(ntdll, "NtOpenThread");
    createth_t pCreateTh = (createth_t)GetProcAddress(ntdll, "NtCreateThreadEx");
    resumeth_t pResume  = (resumeth_t)GetProcAddress(ntdll, "NtResumeThread");
    getcpuex_t pCpuEx   = (getcpuex_t)GetProcAddress(ntdll, "NtGetCurrentProcessorNumberEx");

    CHECK(pQApc && pQApcEx && pQApcEx2 && pAlert && pQUApc2 && pOpenTh && pCreateTh && pResume && pCpuEx,
          "ntdll_thread exports present");

    /* NtQueueApcThread / Ex / Ex2 + NtTestAlert */
    g_apc_hits = 0;
    CHECK(pQApc(GetCurrentThread(), (void *)test_apc3, 0x11, 0x22, 0x33) == ST_SUCCESS, "NtQueueApcThread");
    pAlert();
    CHECK(g_apc_hits == 1 && g_apc_a1 == 0x11 && g_apc_a2 == 0x22 && g_apc_a3 == 0x33, "NtQueueApcThread delivered");
    CHECK(pQApcEx(GetCurrentThread(), NULL, (void *)test_apc3, 0x44, 0x55, 0x66) == ST_SUCCESS, "NtQueueApcThreadEx");
    pAlert();
    CHECK(g_apc_hits == 2 && g_apc_a1 == 0x44 && g_apc_a2 == 0x55 && g_apc_a3 == 0x66, "NtQueueApcThreadEx delivered");
    CHECK(pQApcEx2(GetCurrentThread(), NULL, 0, (void *)test_apc3, 0x77, 0x88, 0x99) == ST_SUCCESS, "NtQueueApcThreadEx2");
    pAlert();
    CHECK(g_apc_hits == 3 && g_apc_a1 == 0x77 && g_apc_a2 == 0x88 && g_apc_a3 == 0x99, "NtQueueApcThreadEx2 delivered");
    CHECK(pQApcEx2(GetCurrentThread(), NULL, 0x100, (void *)test_apc3, 0, 0, 0) == ST_INVALID_PARAMETER, "NtQueueApcThreadEx2 bad flags");

    /* QueueUserAPC2 flags=0 fast path & invalid flags */
    g_apc1_hits = 0;
    CHECK(pQUApc2((void *)test_apc1, GetCurrentThread(), 0x1440u, 0) == TRUE, "QueueUserAPC2 flags=0");
    pAlert();
    CHECK(g_apc1_hits == 1 && g_apc1_arg == 0x1440u, "QueueUserAPC2 delivered");
    CHECK(pQUApc2((void *)test_apc1, GetCurrentThread(), 0, 2) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
          "QueueUserAPC2 bad flags");

    /* NtOpenThread + KeepLastError preservation (H37-UNIFY-08) */
    OA_ oa = { sizeof(OA_), NULL, NULL, 0, NULL, NULL };
    CID_ cid = { (HANDLE)(ULONG_PTR)GetCurrentProcessId(), (HANDLE)(ULONG_PTR)GetCurrentThreadId() };
    HANDLE th = NULL;
    SetLastError(0x1440CAFEu);
    CHECK(pOpenTh(&th, THREAD_QUERY_LIMITED_INFORMATION, &oa, &cid) == ST_SUCCESS && th != NULL, "NtOpenThread self");
    CHECK(GetLastError() == 0x1440CAFEu, "NtOpenThread preserved LastError");
    CloseHandle(th);
    CHECK(pOpenTh((HANDLE *)(uintptr_t)0x1000, THREAD_QUERY_LIMITED_INFORMATION, &oa, &cid) == ST_ACCESS_VIOLATION,
          "NtOpenThread unmapped out");

    /* NtCreateThreadEx (suspended) + NtResumeThread + LastError preservation */
    HANDLE hnew = NULL;
    SetLastError(0x14405678u);
    CHECK(pCreateTh(&hnew, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), (void *)dummy_thread_proc,
                    (void *)(ULONG_PTR)0x42, 1 /* CREATE_SUSPENDED */, 0, 0, 0, NULL) == ST_SUCCESS && hnew != NULL,
          "NtCreateThreadEx suspended");
    ULONG prev_susp = 99;
    CHECK(pResume(hnew, &prev_susp) == ST_SUCCESS && prev_susp == 1, "NtResumeThread prev=%lu", (unsigned long)prev_susp);
    CHECK(GetLastError() == 0x14405678u, "NtResumeThread preserved LastError");
    CHECK(WaitForSingleObject(hnew, 5000) == WAIT_OBJECT_0, "NtCreateThreadEx thread exited");
    DWORD ec = 0;
    CHECK(GetExitCodeThread(hnew, &ec) && ec == 0x42, "NtCreateThreadEx exit code %#lx", (unsigned long)ec);
    CloseHandle(hnew);

    /* NtGetCurrentProcessorNumberEx */
    PROCESSOR_NUMBER pn = { 0xFFFF, 0xFF, 0xFF };
    CHECK(pCpuEx(&pn) == ST_SUCCESS && pn.Group == 0 && pn.Reserved == 0, "NtGetCurrentProcessorNumberEx");
    CHECK(pCpuEx((PROCESSOR_NUMBER *)(uintptr_t)0x1000) == ST_ACCESS_VIOLATION, "NtGetCurrentProcessorNumberEx AV");
}

/* ---- 5. x64 XMM6-15 callee-save verification ---- */
#ifdef __x86_64__
static void test_xmm_preservation(HMODULE ntdll)
{
    typedef const WCHAR * (WINAPI *sysroot_t)(void);
    typedef ULONG (WINAPI *ptype_t)(const WCHAR *);
    typedef NTSTATUS_ (WINAPI *initex_t)(ASTR *, const char *);
    typedef NTSTATUS_ (WINAPI *mtime_t)(ULONG64 *, ULONG, ULONG *);
    typedef void * (WINAPI *rva2s_t)(const void *, HMODULE, ULONG);

    sysroot_t pSysRoot = (sysroot_t)GetProcAddress(ntdll, "RtlGetNtSystemRoot");
    ptype_t   pType    = (ptype_t)GetProcAddress(ntdll, "RtlDetermineDosPathNameType_U");
    initex_t  pInitStr = (initex_t)GetProcAddress(ntdll, "RtlInitStringEx");
    mtime_t   pMTime   = (mtime_t)GetProcAddress(ntdll, "RtlGetMultiTimePrecise");
    rva2s_t   pRvaS    = (rva2s_t)GetProcAddress(ntdll, "RtlImageRvaToSection");

    HMODULE self = GetModuleHandleW(NULL);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)self;
    IMAGE_NT_HEADERS *nth = (IMAGE_NT_HEADERS *)((BYTE *)self + dos->e_lfanew);
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nth);

    uint64_t expected[20], actual[20];
    for (int i = 0; i < 20; i++) expected[i] = 0x1440A5A500000000ULL | (uint64_t)(i * 0x1111u + 0x37u);
    memset(actual, 0, sizeof actual);

    ASTR as = {};
    ULONG64 mt[2] = {};
    ULONG rtypes = 0;
    const WCHAR *sr = NULL;
    ULONG pt = 0;
    void *sh = NULL;

    __asm__ __volatile__(
        "movdqu 0x00(%0), %%xmm6\n\t"
        "movdqu 0x10(%0), %%xmm7\n\t"
        "movdqu 0x20(%0), %%xmm8\n\t"
        "movdqu 0x30(%0), %%xmm9\n\t"
        "movdqu 0x40(%0), %%xmm10\n\t"
        "movdqu 0x50(%0), %%xmm11\n\t"
        "movdqu 0x60(%0), %%xmm12\n\t"
        "movdqu 0x70(%0), %%xmm13\n\t"
        "movdqu 0x80(%0), %%xmm14\n\t"
        "movdqu 0x90(%0), %%xmm15\n\t"
        : : "r"(expected) : "memory");

    sr = pSysRoot();
    pt = pType(L"C:\\Windows\\System32");
    (void)pInitStr(&as, "xmm_check");
    (void)pMTime(mt, 3, &rtypes);
    sh = pRvaS(nth, self, sec->VirtualAddress);

    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        : : "r"(actual) : "memory");

    CHECK(sr != NULL && pt == 2 && as.Length == 9 && rtypes == 3 && sh == sec, "XMM batch calls ok");
    CHECK(memcmp(expected, actual, sizeof expected) == 0, "XMM6-15 preserved across 0-spill WINAPI exports");
}
#endif

int main(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    HMODULE k32   = GetModuleHandleW(L"kernel32.dll");
    CHECK(ntdll && k32, "core modules loaded");

    test_rtl(ntdll, k32);
    test_rtl_path(ntdll);
    test_ntdll_nls_ext(ntdll);
    test_ntdll_thread(ntdll, k32);
#ifdef __x86_64__
    test_xmm_preservation(ntdll);
#endif

    if (g_fails == 0) {
        printf("TEST_H37_P2_RTL_NTTH_NL_1440 OK\n");
        return 0;
    }
    printf("TEST_H37_P2_RTL_NTTH_NL_1440 FAILED (%ld failures)\n", (long)g_fails);
    return 1;
}
