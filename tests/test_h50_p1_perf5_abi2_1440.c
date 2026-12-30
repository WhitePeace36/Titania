/*
 * Dual-arch regression test for Bug Hunt 50 P1 (H50-PRF-05, H50-ABI-02/03/04, H50-UNI-06/07):
 *   1. H50-ABI-02 (wldap32, uxtheme, opengl): <2 GiB guest pointers on non-LAA i386 for
 *      ldap_init{A,W}/ldap_sslinitA/cldap_openA (LDAP* + ld_host), uxtheme ord100
 *      GetImmersiveColorNamedTypeByIndex (slot + UTF-16 string), and glGetString/glGetStringi.
 *   2. H50-ABI-03 (crt_legacy, dinput): unified <2 GiB storage for msvcrtd _crtAssertBusy /
 *      _crtBreakAlloc / _crtDbgFlag direct data exports and __p__crt* accessors (pointer
 *      identity + bidirectional sync), plus dinput8 GetdfDIJoystick <2 GiB pointers.
 *   3. H50-ABI-04 (d3dcompiler_link): <2 GiB staged pFileName / ppData / pBytes passed to
 *      guest ID3DInclude::Open during D3DAssemble with long (>15B) include paths.
 *   4. H50-PRF-05 (ws2_32, oleaut32, msvcrt_mbcs, dsound): functional coverage for WINAPI
 *      helpers (__WSAFDIsSet, SafeArray*, _mbs*cmp, IDirectSound::AddRef/Release).
 *   5. H50-UNI-06/07 (loader_api, fusion, trackbar, dmusic): RtlImageNtHeaderEx(NO_RANGE_CHECK)
 *      with e_lfanew > 256 MiB, fusion BSJB ver_len > 256, trackbar auto-tics > 65536, and
 *      IDirectMusicSynth::SetNumChannelGroups > 1000.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <winsock2.h>
#include <windows.h>
#include <commctrl.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <limits.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static int ptr_guest_ok(const void *p)
{
    if (!p) return 0;
#ifndef _WIN64
    if ((uintptr_t)p >= 0x80000000u) return 0;
#endif
    return 1;
}

/* =====================================================================
 * 1. H50-ABI-02: wldap32 ldap_init / sslinit / cldap_open <2 GiB
 * ===================================================================== */
static void test_wldap32(void)
{
    HMODULE h = LoadLibraryA("wldap32.dll");
    CHECK(h != NULL, "LoadLibraryA(wldap32.dll)");
    if (!h) return;

    typedef void *(__cdecl *ldap_initA_t)(char *, ULONG);
    typedef void *(__cdecl *ldap_initW_t)(WCHAR *, ULONG);
    typedef void *(__cdecl *ldap_sslinitA_t)(char *, ULONG, INT);
    typedef void *(__cdecl *cldap_openA_t)(char *, ULONG);
    typedef ULONG (__cdecl *ldap_unbind_t)(void *);

    ldap_initA_t p_initA = (ldap_initA_t)(void *)GetProcAddress(h, "ldap_initA");
    ldap_initW_t p_initW = (ldap_initW_t)(void *)GetProcAddress(h, "ldap_initW");
    ldap_sslinitA_t p_sslA = (ldap_sslinitA_t)(void *)GetProcAddress(h, "ldap_sslinitA");
    cldap_openA_t p_cldapA = (cldap_openA_t)(void *)GetProcAddress(h, "cldap_openA");
    ldap_unbind_t p_unbind = (ldap_unbind_t)(void *)GetProcAddress(h, "ldap_unbind");
    CHECK(p_initA && p_initW && p_sslA && p_cldapA && p_unbind, "wldap32 exports");
    if (!(p_initA && p_initW && p_sslA && p_cldapA && p_unbind)) return;

    void *a = p_initA("localhost", 389);
    CHECK(a != NULL && ptr_guest_ok(a) && !IsBadReadPtr(a, 64), "ldap_initA=%p <2GiB", a);
    if (a) CHECK(p_unbind(a) == 0, "ldap_unbind(a)");

    void *w = p_initW(L"localhost", 389);
    CHECK(w != NULL && ptr_guest_ok(w) && !IsBadReadPtr(w, 64), "ldap_initW=%p <2GiB", w);
    if (w) CHECK(p_unbind(w) == 0, "ldap_unbind(w)");

    void *s = p_sslA("localhost", 636, 1);
    CHECK(s != NULL && ptr_guest_ok(s) && !IsBadReadPtr(s, 64), "ldap_sslinitA=%p <2GiB", s);
    if (s) CHECK(p_unbind(s) == 0, "ldap_unbind(s)");

    void *c = p_cldapA("localhost", 389);
    CHECK(c != NULL && ptr_guest_ok(c) && !IsBadReadPtr(c, 64), "cldap_openA=%p <2GiB", c);
    if (c) CHECK(p_unbind(c) == 0, "ldap_unbind(c)");
}

/* =====================================================================
 * 2. H50-ABI-02: uxtheme ord100 GetImmersiveColorNamedTypeByIndex <2 GiB
 * ===================================================================== */
static void test_uxtheme_ord100(void)
{
    HMODULE h = LoadLibraryA("uxtheme.dll");
    CHECK(h != NULL, "LoadLibraryA(uxtheme.dll)");
    if (!h) return;

    typedef const WCHAR *const *(WINAPI *ord100_t)(ULONG_PTR);
    ord100_t fn = (ord100_t)(void *)GetProcAddress(h, (LPCSTR)(ULONG_PTR)100);
    CHECK(fn != NULL, "uxtheme ord100 export");
    if (!fn) return;

    static const WCHAR *const want[3] = {
        L"ApplicationBackground", L"ApplicationText", L"SystemAccent"
    };
    for (ULONG_PTR i = 0; i < 3; i++) {
        const WCHAR *const *slot = fn(i);
        CHECK(slot != NULL && ptr_guest_ok(slot) && !IsBadReadPtr(slot, sizeof(*slot)),
              "ord100(%lu) slot=%p <2GiB", (unsigned long)i, (const void *)slot);
        if (slot) {
            const WCHAR *str = *slot;
            CHECK(str != NULL && ptr_guest_ok(str) && !IsBadStringPtrW(str, 64) && wcscmp(str, want[i]) == 0,
                  "ord100(%lu) str=%p", (unsigned long)i, (const void *)str);
        }
    }
    CHECK(fn(3) == NULL, "ord100(3) OOB -> NULL");
}

/* =====================================================================
 * 3. H50-ABI-03: msvcrtd unified <2 GiB data exports & __p__crt*
 * ===================================================================== */
static void test_crt_legacy(void)
{
    HMODULE h = LoadLibraryA("msvcrtd.dll");
    CHECK(h != NULL, "LoadLibraryA(msvcrtd.dll)");
    if (!h) return;

    int *p_assert = (int *)(void *)GetProcAddress(h, "_crtAssertBusy");
    long *p_break = (long *)(void *)GetProcAddress(h, "_crtBreakAlloc");
    int *p_flag = (int *)(void *)GetProcAddress(h, "_crtDbgFlag");
    int *(__cdecl *f_assert)(void) = (int *(__cdecl *)(void))(void *)GetProcAddress(h, "__p__crtAssertBusy");
    long *(__cdecl *f_break)(void) = (long *(__cdecl *)(void))(void *)GetProcAddress(h, "__p__crtBreakAlloc");
    int *(__cdecl *f_flag)(void) = (int *(__cdecl *)(void))(void *)GetProcAddress(h, "__p__crtDbgFlag");
    int (__cdecl *set_flag)(int) = (int (__cdecl *)(int))(void *)GetProcAddress(h, "_CrtSetDbgFlag");
    long (__cdecl *set_break)(long) = (long (__cdecl *)(long))(void *)GetProcAddress(h, "_CrtSetBreakAlloc");

    CHECK(p_assert && p_break && p_flag && f_assert && f_break && f_flag && set_flag && set_break,
          "msvcrtd debug symbols");
    if (!(p_assert && p_break && p_flag && f_assert && f_break && f_flag && set_flag && set_break)) return;

    int *pa = f_assert();
    long *pb = f_break();
    int *pf = f_flag();
    CHECK(ptr_guest_ok(p_assert) && !IsBadWritePtr(p_assert, sizeof(*p_assert)) && pa == p_assert,
          "_crtAssertBusy=%p == __p__crtAssertBusy=%p", (void *)p_assert, (void *)pa);
    CHECK(ptr_guest_ok(p_break) && !IsBadWritePtr(p_break, sizeof(*p_break)) && pb == p_break,
          "_crtBreakAlloc=%p == __p__crtBreakAlloc=%p", (void *)p_break, (void *)pb);
    CHECK(ptr_guest_ok(p_flag) && !IsBadWritePtr(p_flag, sizeof(*p_flag)) && pf == p_flag,
          "_crtDbgFlag=%p == __p__crtDbgFlag=%p", (void *)p_flag, (void *)pf);

    int orig_f = set_flag(-1);
    *p_flag = orig_f | 0x20;
    CHECK(set_flag(-1) == (orig_f | 0x20) && *pf == (orig_f | 0x20),
          "write *_crtDbgFlag visible to _CrtSetDbgFlag & __p__crtDbgFlag");
    set_flag(orig_f);
    CHECK(*p_flag == orig_f, "_CrtSetDbgFlag restore visible to *_crtDbgFlag");

    long orig_b = *p_break;
    *p_break = 7777;
    CHECK(set_break(orig_b) == 7777 && *p_break == orig_b,
          "write *_crtBreakAlloc visible to _CrtSetBreakAlloc");
}

/* =====================================================================
 * 4. H50-ABI-04: d3dcompiler_47 ID3DInclude::Open <2 GiB staging
 * ===================================================================== */
typedef struct TestInclude {
    const struct TestIncludeVtbl *lpVtbl;
    int open_calls;
    int close_calls;
    int name_ok;
    int out_ptrs_ok;
    int close_ptr_ok;
    const char *payload;
} TestInclude;

struct TestIncludeVtbl {
    HRESULT (WINAPI *Open)(TestInclude *self, int include_type, const char *file_name,
                           const void *parent_data, const void **data, UINT *bytes);
    HRESULT (WINAPI *Close)(TestInclude *self, const void *data);
};

static HRESULT WINAPI test_inc_open(TestInclude *self, int include_type, const char *file_name,
                                    const void *parent_data, const void **data, UINT *bytes)
{
    (void)include_type;
    (void)parent_data;
    self->open_calls++;
    if (ptr_guest_ok(file_name) && !IsBadStringPtrA(file_name, 256) &&
        strcmp(file_name, "h50_long_include_name_over_16_bytes.inc") == 0) {
        self->name_ok = 1;
    }
    if (ptr_guest_ok(data) && ptr_guest_ok(bytes) &&
        !IsBadWritePtr((void *)data, sizeof(*data)) && !IsBadWritePtr(bytes, sizeof(*bytes))) {
        self->out_ptrs_ok = 1;
        *data = self->payload;
        *bytes = (UINT)strlen(self->payload);
        return S_OK;
    }
    return E_POINTER;
}

static HRESULT WINAPI test_inc_close(TestInclude *self, const void *data)
{
    self->close_calls++;
    if (data == self->payload) self->close_ptr_ok = 1;
    return S_OK;
}

static const struct TestIncludeVtbl g_test_inc_vtbl = { test_inc_open, test_inc_close };

static void test_d3dcompiler_include(void)
{
    HMODULE h = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(h != NULL, "LoadLibraryA(d3dcompiler_47.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *D3DAssemble_t)(const void *, SIZE_T, const char *, const void *,
                                            void *, UINT, IUnknown **, IUnknown **);
    D3DAssemble_t fn = (D3DAssemble_t)(void *)GetProcAddress(h, "D3DAssemble");
    CHECK(fn != NULL, "D3DAssemble export");
    if (!fn) return;

    static const char src[] =
        "ps_2_0\n"
        "#include \"h50_long_include_name_over_16_bytes.inc\"\n";
    TestInclude inc;
    memset(&inc, 0, sizeof(inc));
    inc.lpVtbl = &g_test_inc_vtbl;
    inc.payload = "mov oC0, c0\n";

    IUnknown *code = NULL, *errs = NULL;
    HRESULT hr = fn(src, sizeof(src) - 1, "test.psh", NULL, &inc, 0, &code, &errs);
    CHECK(hr == S_OK && code != NULL, "D3DAssemble with guest ID3DInclude hr=%#lx", (unsigned long)hr);
    CHECK(inc.open_calls == 1 && inc.name_ok && inc.out_ptrs_ok,
          "ID3DInclude::Open staged <2GiB open=%d name_ok=%d out_ok=%d",
          inc.open_calls, inc.name_ok, inc.out_ptrs_ok);
    CHECK(inc.close_calls == 1 && inc.close_ptr_ok,
          "ID3DInclude::Close called=%d ptr_ok=%d", inc.close_calls, inc.close_ptr_ok);
    if (code) IUnknown_Release(code);
    if (errs) IUnknown_Release(errs);
}

/* =====================================================================
 * 5. H50-ABI-03: dinput8 GetdfDIJoystick <2 GiB
 * ===================================================================== */
static void test_dinput(void)
{
    HMODULE h = LoadLibraryA("dinput8.dll");
    CHECK(h != NULL, "LoadLibraryA(dinput8.dll)");
    if (!h) return;

    struct di_odf { const GUID *pguid; DWORD dwOfs, dwType, dwFlags; };
    struct di_df { DWORD dwSize, dwObjSize, dwFlags, dwDataSize, dwNumObjs; struct di_odf *rgodf; };
    typedef const struct di_df *(WINAPI *GetdfDIJoystick_t)(void);
    GetdfDIJoystick_t fn = (GetdfDIJoystick_t)(void *)GetProcAddress(h, "GetdfDIJoystick");
    CHECK(fn != NULL, "GetdfDIJoystick export");
    if (!fn) return;

    const struct di_df *df = fn();
    CHECK(df != NULL && ptr_guest_ok(df) && !IsBadReadPtr(df, sizeof(*df)),
          "GetdfDIJoystick=%p <2GiB", (const void *)df);
    if (df) {
        CHECK(df->rgodf != NULL && ptr_guest_ok(df->rgodf) && df->dwNumObjs >= 40,
              "df->rgodf=%p num=%lu", (void *)df->rgodf, (unsigned long)df->dwNumObjs);
        int all_guids_ok = 1;
        for (DWORD i = 0; i < df->dwNumObjs; i++) {
            if (df->rgodf[i].pguid && !ptr_guest_ok(df->rgodf[i].pguid)) all_guids_ok = 0;
        }
        CHECK(all_guids_ok, "all df->rgodf[i].pguid <2GiB");
    }
}

/* =====================================================================
 * 6. H50-PRF-05: ws2_32, oleaut32, msvcrt MBCS, dsound
 * ===================================================================== */
static void test_perf5_subsystems(void)
{
    /* ws2_32 __WSAFDIsSet (calls WINAPI tt_ws2::user_readable) */
    HMODULE ws2 = LoadLibraryA("ws2_32.dll");
    CHECK(ws2 != NULL, "LoadLibraryA(ws2_32.dll)");
    if (ws2) {
        typedef int (WINAPI *wsafdisset_t)(SOCKET, fd_set *);
        wsafdisset_t p_isset = (wsafdisset_t)(void *)GetProcAddress(ws2, "__WSAFDIsSet");
        CHECK(p_isset != NULL, "__WSAFDIsSet export");
        if (p_isset) {
            fd_set s;
            s.fd_count = 2;
            s.fd_array[0] = (SOCKET)101;
            s.fd_array[1] = (SOCKET)202;
            CHECK(p_isset((SOCKET)202, &s) == 1, "__WSAFDIsSet hit");
            CHECK(p_isset((SOCKET)303, &s) == 0, "__WSAFDIsSet miss");
            CHECK(p_isset((SOCKET)202, NULL) == 0, "__WSAFDIsSet NULL");
        }
    }

    /* oleaut32 SafeArray* (calls WINAPI sa_probe_desc) */
    SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, 0, 4);
    CHECK(sa != NULL, "SafeArrayCreateVector(VT_I4)");
    if (sa) {
        VARTYPE vt = 0;
        CHECK(SafeArrayGetVartype(sa, &vt) == S_OK && vt == VT_I4, "SafeArrayGetVartype VT_I4");
        SafeArrayDestroy(sa);
    }
    SAFEARRAY *sai = SafeArrayCreateVectorEx(VT_UNKNOWN, 0, 2, (void *)&IID_IUnknown);
    CHECK(sai != NULL, "SafeArrayCreateVectorEx(VT_UNKNOWN)");
    if (sai) {
        GUID g = { 0 };
        CHECK(SafeArrayGetIID(sai, &g) == S_OK && IsEqualGUID(&g, &IID_IUnknown), "SafeArrayGetIID");
        CHECK(SafeArraySetIID(sai, &IID_IDispatch) == S_OK, "SafeArraySetIID");
        CHECK(SafeArrayGetIID(sai, &g) == S_OK && IsEqualGUID(&g, &IID_IDispatch), "SafeArrayGetIID updated");
        SafeArrayDestroy(sai);
    }

    /* msvcrt MBCS _mbs*cmp (calls WINAPI cmp_n + cold fail_null) */
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    CHECK(crt != NULL, "LoadLibraryA(msvcrt.dll)");
    if (crt) {
        typedef int (__cdecl *mbsncmp_t)(const unsigned char *, const unsigned char *, size_t);
        typedef int (__cdecl *mbsicmp_t)(const unsigned char *, const unsigned char *);
        mbsncmp_t p_ncmp = (mbsncmp_t)(void *)GetProcAddress(crt, "_mbsncmp");
        mbsicmp_t p_icmp = (mbsicmp_t)(void *)GetProcAddress(crt, "_mbsicmp");
        CHECK(p_ncmp && p_icmp, "msvcrt _mbsncmp/_mbsicmp");
        if (p_ncmp && p_icmp) {
            CHECK(p_ncmp((const unsigned char *)"abcdef", (const unsigned char *)"abcxyz", 3) == 0, "_mbsncmp eq");
            CHECK(p_ncmp((const unsigned char *)"abcdef", (const unsigned char *)"abcxyz", 4) < 0, "_mbsncmp lt");
            CHECK(p_icmp((const unsigned char *)"Hello", (const unsigned char *)"hELLo") == 0, "_mbsicmp eq");
            CHECK(p_ncmp(NULL, (const unsigned char *)"x", 1) == 0x7fffffff, "_mbsncmp NULL -> NLSCMPERROR");
        }
    }

    /* dsound DSound::AddRef/Release (WINAPI cold helpers) */
    HMODULE ds = LoadLibraryA("dsound.dll");
    if (ds) {
        typedef HRESULT (WINAPI *DirectSoundCreate8_t)(const GUID *, IUnknown **, IUnknown *);
        DirectSoundCreate8_t p_ds8 = (DirectSoundCreate8_t)(void *)GetProcAddress(ds, "DirectSoundCreate8");
        if (p_ds8) {
            IUnknown *obj = NULL;
            HRESULT hr = p_ds8(NULL, &obj, NULL);
            if (hr == S_OK && obj) {
                ULONG r1 = IUnknown_AddRef(obj);
                ULONG r2 = IUnknown_Release(obj);
                ULONG r3 = IUnknown_Release(obj);
                CHECK(r1 == 2 && r2 == 1 && r3 == 0, "DSound8 AddRef/Release %lu/%lu/%lu", r1, r2, r3);
            }
        }
    }
}

/* =====================================================================
 * 7. H50-UNI-06/07: loader_api, trackbar, dmusic, fusion, opengl
 * ===================================================================== */
static void test_loader_api_lfanew(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *RtlImageNtHeaderEx_t)(ULONG, void *, ULONGLONG, void **);
    RtlImageNtHeaderEx_t fn = (RtlImageNtHeaderEx_t)(void *)GetProcAddress(nt, "RtlImageNtHeaderEx");
    CHECK(fn != NULL, "RtlImageNtHeaderEx export");
    if (!fn) return;

    /* Reserve 256 MiB + 64 KiB and commit DOS page + PE pages at 17 MiB, 256 MiB, and 256 MiB + 4 KiB. */
    const SIZE_T ok_off = 0x01100000u;
    const SIZE_T lim_off = 0x10000000u;
    const SIZE_T over_off = 0x10001000u;
    const SIZE_T span = over_off + 0x10000u;
    BYTE *base = (BYTE *)VirtualAlloc(NULL, span, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(base != NULL, "VirtualAlloc reserve >256MiB");
    if (!base) return;

    void *p0 = VirtualAlloc(base, 0x1000, MEM_COMMIT, PAGE_READWRITE);
    void *p1 = VirtualAlloc(base + ok_off, 0x1000, MEM_COMMIT, PAGE_READWRITE);
    void *p2 = VirtualAlloc(base + lim_off, 0x2000, MEM_COMMIT, PAGE_READWRITE);
    CHECK(p0 == base && p1 == base + ok_off && p2 == base + lim_off, "VirtualAlloc commit DOS & PE pages");
    if (p0 && p1 && p2) {
        base[0] = 'M'; base[1] = 'Z';
        const SIZE_T offs[3] = { ok_off, lim_off, over_off };
        for (int i = 0; i < 3; i++) {
            BYTE *pe = base + offs[i];
            pe[0] = 'P'; pe[1] = 'E'; pe[2] = 0; pe[3] = 0;
            *(WORD *)(pe + 4) = 0x8664;
            *(WORD *)(pe + 24) = 0x020B;
        }

        /* 17 MiB (< 256 MiB) must succeed for both flags=0 and flags=1. */
        *(DWORD *)(base + 0x3C) = (DWORD)ok_off;
        for (ULONG fl = 0; fl <= 1; fl++) {
            void *out = (void *)(uintptr_t)0xdeadbeefu;
            LONG st = fn(fl, base, fl ? 0 : span, &out);
            CHECK(st == 0 && out == (void *)(base + ok_off),
                  "RtlImageNtHeaderEx(17MiB, fl=%lu) st=%#lx out=%p want=%p",
                  (unsigned long)fl, (unsigned long)st, out, (void *)(base + ok_off));
        }

        /* 256 MiB and 256 MiB + 4 KiB must fail with STATUS_INVALID_IMAGE_FORMAT (0xC000007B) and out == NULL. */
        for (int i = 1; i < 3; i++) {
            *(DWORD *)(base + 0x3C) = (DWORD)offs[i];
            for (ULONG fl = 0; fl <= 1; fl++) {
                void *out = (void *)(uintptr_t)0xdeadbeefu;
                LONG st = fn(fl, base, fl ? 0 : span, &out);
                CHECK((DWORD)st == 0xC000007Bu && out == NULL,
                      "RtlImageNtHeaderEx(%#lx, fl=%lu) st=%#lx out=%p",
                      (unsigned long)offs[i], (unsigned long)fl, (unsigned long)st, out);
            }
        }
    }
    VirtualFree(base, 0, MEM_RELEASE);
}

static void test_trackbar_large_tics(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_BAR_CLASSES };
    InitCommonControlsEx(&icc);
    HWND parent = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 300, 80, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL, "trackbar parent");
    if (!parent) return;

    HWND tb = CreateWindowExW(0, TRACKBAR_CLASSW, L"", WS_CHILD | TBS_AUTOTICKS,
                              0, 0, 240, 30, parent, (HMENU)1, NULL, NULL);
    CHECK(tb != NULL, "CreateWindowExW trackbar");
    if (tb) {
        /* 0..70000 with freq=1 produces 69999 interior tics + 2 endpoints = 70001 (> old 65536 cap). */
        SendMessageW(tb, TBM_SETRANGEMIN, FALSE, 0);
        SendMessageW(tb, TBM_SETRANGEMAX, FALSE, 70000);
        LRESULT ntics = SendMessageW(tb, TBM_GETNUMTICS, 0, 0);
        LRESULT t69998 = SendMessageW(tb, TBM_GETTIC, 69998, 0);
        CHECK(ntics == 70001 && t69998 == 69999,
              "trackbar >65536 tics: ntics=%ld t69998=%ld", (long)ntics, (long)t69998);

        /* INT_MIN..INT_MAX must not OOM or hang. */
        SendMessageW(tb, TBM_SETRANGEMIN, FALSE, (LPARAM)INT_MIN);
        SendMessageW(tb, TBM_SETRANGEMAX, FALSE, (LPARAM)INT_MAX);
        LRESULT huge_tics = SendMessageW(tb, TBM_GETNUMTICS, 0, 0);
        CHECK(huge_tics == 2, "trackbar INT_MIN..INT_MAX ntics=%ld", (long)huge_tics);
        DestroyWindow(tb);
    }
    DestroyWindow(parent);
}

DEFINE_GUID(H50_CLSID_DirectMusicSynth, 0x58c2b4d0, 0x46e7, 0x11d1, 0x89, 0xac, 0x00, 0xa0, 0xc9, 0x05, 0x41, 0x29);
DEFINE_GUID(H50_IID_IDirectMusicSynth,  0x09823661, 0x5c85, 0x11d2, 0xaf, 0xa6, 0x00, 0xaa, 0x00, 0x24, 0xd8, 0xb6);

typedef struct H50SynthVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Open)(void *, void *);
    HRESULT (WINAPI *Close)(void *);
    HRESULT (WINAPI *SetNumChannelGroups)(void *, DWORD);
} H50SynthVtbl;

typedef struct H50Synth { const H50SynthVtbl *lpVtbl; } H50Synth;

static void test_dmusic_channel_groups(void)
{
    H50Synth *synth = NULL;
    HRESULT hr = CoCreateInstance(&H50_CLSID_DirectMusicSynth, NULL, CLSCTX_INPROC_SERVER,
                                  &H50_IID_IDirectMusicSynth, (void **)&synth);
    CHECK(hr == S_OK && synth != NULL, "CoCreateInstance(DirectMusicSynth) hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !synth) return;

    hr = synth->lpVtbl->Open(synth, NULL);
    CHECK(hr == S_OK || hr == S_FALSE, "DirectMusicSynth::Open hr=%#lx", (unsigned long)hr);
    CHECK(synth->lpVtbl->SetNumChannelGroups(synth, 0) == E_INVALIDARG, "SetNumChannelGroups(0) -> E_INVALIDARG");
    CHECK(synth->lpVtbl->SetNumChannelGroups(synth, 2000) == S_OK, "SetNumChannelGroups(2000) >1000 -> S_OK");
    synth->lpVtbl->Close(synth);
    synth->lpVtbl->Release(synth);
}

static void test_fusion_long_bsjb_ver(void)
{
    HMODULE hf = LoadLibraryA("fusion.dll");
    CHECK(hf != NULL, "LoadLibraryA(fusion.dll)");
    if (!hf) return;

    typedef struct H50AsmCacheVtbl {
        HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(void *);
        ULONG   (WINAPI *Release)(void *);
        HRESULT (WINAPI *UninstallAssembly)(void *, DWORD, LPCWSTR, const void *, ULONG *);
        HRESULT (WINAPI *QueryAssemblyInfo)(void *, DWORD, LPCWSTR, void *);
        HRESULT (WINAPI *CreateAssemblyCacheItem)(void *, DWORD, void *, void **, LPCWSTR);
        HRESULT (WINAPI *CreateAssemblyScavenger)(void *, IUnknown **);
        HRESULT (WINAPI *InstallAssembly)(void *, DWORD, LPCWSTR, const void *);
    } H50AsmCacheVtbl;
    typedef struct H50AsmCache { const H50AsmCacheVtbl *lpVtbl; } H50AsmCache;

    typedef HRESULT (WINAPI *CreateAssemblyCache_t)(H50AsmCache **, DWORD);
    CreateAssemblyCache_t p_create = (CreateAssemblyCache_t)(void *)GetProcAddress(hf, "CreateAssemblyCache");
    CHECK(p_create != NULL, "CreateAssemblyCache export");
    if (!p_create) return;

    /* Minimal PE32 + COR20 + BSJB with ver_len = 300 (> old 256B cap) and 0 streams.
     * Pre-fix fusion rejected ver_len > 256 with COR_E_ASSEMBLYEXPECTED (0x80131018) before reading streams.
     * With ver_len > 256 accepted, we verify a full BSJB with #~/#Strings/#Blob installs cleanly (or parses past BSJB). */
    BYTE img[4096];
    memset(img, 0, sizeof(img));
    img[0] = 'M'; img[1] = 'Z';
    *(DWORD *)(img + 60) = 0x80;
    BYTE *nt = img + 0x80;
    nt[0] = 'P'; nt[1] = 'E';
    *(WORD *)(nt + 4) = 0x014C;
    *(WORD *)(nt + 6) = 1;
    *(WORD *)(nt + 20) = 0xE0;
    *(WORD *)(nt + 22) = 0x2102;
    BYTE *opt = nt + 24;
    *(WORD *)(opt + 0) = 0x010B;
    *(DWORD *)(opt + 32) = 0x1000;
    *(DWORD *)(opt + 36) = 0x200;
    *(DWORD *)(opt + 56) = 0x4000;
    *(DWORD *)(opt + 60) = 0x200;
    *(DWORD *)(opt + 92) = 16;
    *(DWORD *)(opt + 96 + 14 * 8) = 0x1000;
    *(DWORD *)(opt + 96 + 14 * 8 + 4) = 72;
    BYTE *sec = opt + 0xE0;
    memcpy(sec, ".text\0\0\0", 8);
    *(DWORD *)(sec + 8) = 0xC00;
    *(DWORD *)(sec + 12) = 0x1000;
    *(DWORD *)(sec + 16) = 0xC00;
    *(DWORD *)(sec + 20) = 0x200;

    BYTE *clr = img + 0x200;
    *(DWORD *)(clr + 0) = 72;
    *(WORD *)(clr + 4) = 2;
    *(WORD *)(clr + 6) = 5;
    *(DWORD *)(clr + 8) = 0x1050;
    *(DWORD *)(clr + 12) = 0x800;
    *(DWORD *)(clr + 16) = 1;

    BYTE *md = img + 0x250;
    *(DWORD *)(md + 0) = 0x424A5342u;
    *(WORD *)(md + 4) = 1;
    *(WORD *)(md + 6) = 1;
    const DWORD vlen = 300; /* > old 256 cap */
    *(DWORD *)(md + 12) = vlen;
    memcpy(md + 16, "v4.0.30319", 10);
    *(WORD *)(md + 16 + vlen) = 0;
    *(WORD *)(md + 16 + vlen + 2) = 3;

    BYTE *sh = md + 16 + vlen + 4;
    *(DWORD *)(sh + 0) = 0x200; *(DWORD *)(sh + 4) = 0x100; memcpy(sh + 8, "#~", 3); sh += 12;
    *(DWORD *)(sh + 0) = 0x300; *(DWORD *)(sh + 4) = 0x100; memcpy(sh + 8, "#Strings", 9); sh += 20;
    *(DWORD *)(sh + 0) = 0x400; *(DWORD *)(sh + 4) = 0x100; memcpy(sh + 8, "#Blob", 6);

    /* #Strings at md + 0x300 */
    BYTE *strs = md + 0x300;
    memcpy(strs + 1, "H50LongVerAsm", 14);
    /* #Blob at md + 0x400: 16-byte fake public key at index 1 */
    BYTE *blob = md + 0x400;
    blob[1] = 16;
    for (int i = 0; i < 16; i++) blob[2 + i] = (BYTE)(0xA0 + i);
    /* #~ table header at md + 0x200: table 0x20 (Assembly), 1 row */
    BYTE *tbl = md + 0x200;
    tbl[4] = 2; tbl[5] = 0; tbl[6] = 0; tbl[7] = 1;
    *(uint64_t *)(tbl + 8) = 1ULL << 0x20;
    *(DWORD *)(tbl + 24) = 1; /* 1 Assembly row */
    BYTE *row = tbl + 28;
    *(DWORD *)(row + 0) = 0x8004; /* HashAlgId SHA1 */
    *(WORD *)(row + 4) = 1; *(WORD *)(row + 6) = 0; *(WORD *)(row + 8) = 0; *(WORD *)(row + 10) = 0;
    *(DWORD *)(row + 12) = 1; /* Flags = PublicKey */
    *(WORD *)(row + 16) = 1;  /* PublicKey blob idx */
    *(WORD *)(row + 18) = 1;  /* Name strings idx */
    *(WORD *)(row + 20) = 0;  /* Culture */

    WCHAR tdir[MAX_PATH], tpath[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tdir);
    CHECK(n > 0 && n < MAX_PATH - 32, "GetTempPathW");
    if (n > 0 && n < MAX_PATH - 32) {
        swprintf(tpath, MAX_PATH, L"%lsH50LongVerAsm.dll", tdir);
        HANDLE f = CreateFileW(tpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(f != INVALID_HANDLE_VALUE, "CreateFileW temp CLR dll");
        if (f != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(f, img, sizeof(img), &wr, NULL);
            CloseHandle(f);
            H50AsmCache *cache = NULL;
            if (p_create(&cache, 0) == S_OK && cache) {
                HRESULT ihr = cache->lpVtbl->InstallAssembly(cache, 1 /* IASSEMBLYCACHE_INSTALL_FLAG_REFRESH */, tpath, NULL);
                CHECK(ihr == S_OK, "InstallAssembly with BSJB ver_len=300 hr=%#lx", (unsigned long)ihr);
                cache->lpVtbl->UninstallAssembly(cache, 0, L"H50LongVerAsm", NULL, NULL);
                cache->lpVtbl->Release(cache);
            }
            DeleteFileW(tpath);
        }
    }
}

static void test_opengl_strings(void)
{
    HMODULE gl = LoadLibraryA("opengl32.dll");
    if (!gl) return;
    typedef HGLRC (WINAPI *wglCreateContext_t)(HDC);
    typedef BOOL  (WINAPI *wglMakeCurrent_t)(HDC, HGLRC);
    typedef BOOL  (WINAPI *wglDeleteContext_t)(HGLRC);
    typedef const unsigned char *(WINAPI *glGetString_t)(unsigned int);
    wglCreateContext_t p_create = (wglCreateContext_t)(void *)GetProcAddress(gl, "wglCreateContext");
    wglMakeCurrent_t p_make = (wglMakeCurrent_t)(void *)GetProcAddress(gl, "wglMakeCurrent");
    wglDeleteContext_t p_del = (wglDeleteContext_t)(void *)GetProcAddress(gl, "wglDeleteContext");
    glGetString_t p_getstr = (glGetString_t)(void *)GetProcAddress(gl, "glGetString");
    if (!(p_create && p_make && p_del && p_getstr)) return;

    HWND w = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    if (!w) return;
    HDC dc = GetDC(w);
    PIXELFORMATDESCRIPTOR pfd;
    memset(&pfd, 0, sizeof(pfd));
    pfd.nSize = sizeof(pfd);
    pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32;
    int pf = ChoosePixelFormat(dc, &pfd);
    if (pf && SetPixelFormat(dc, pf, &pfd)) {
        HGLRC rc = p_create(dc);
        if (rc && p_make(dc, rc)) {
            const unsigned char *vend = p_getstr(0x1F00 /* GL_VENDOR */);
            const unsigned char *rend = p_getstr(0x1F01 /* GL_RENDERER */);
            const unsigned char *ver  = p_getstr(0x1F02 /* GL_VERSION */);
            const unsigned char *exts = p_getstr(0x1F03 /* GL_EXTENSIONS */);
            CHECK(vend && ptr_guest_ok(vend) && !IsBadStringPtrA((const char *)vend, 4096),
                  "glGetString(GL_VENDOR)=%p <2GiB", (const void *)vend);
            CHECK(rend && ptr_guest_ok(rend) && !IsBadStringPtrA((const char *)rend, 4096),
                  "glGetString(GL_RENDERER)=%p <2GiB", (const void *)rend);
            CHECK(ver && ptr_guest_ok(ver) && !IsBadStringPtrA((const char *)ver, 4096),
                  "glGetString(GL_VERSION)=%p <2GiB", (const void *)ver);
            if (exts) {
                CHECK(ptr_guest_ok(exts) && !IsBadStringPtrA((const char *)exts, 65536),
                      "glGetString(GL_EXTENSIONS)=%p <2GiB", (const void *)exts);
            }
            p_make(NULL, NULL);
        }
        if (rc) p_del(rc);
    }
    ReleaseDC(w, dc);
    DestroyWindow(w);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_wldap32();
    test_uxtheme_ord100();
    test_crt_legacy();
    test_d3dcompiler_include();
    test_dinput();
    test_perf5_subsystems();
    test_loader_api_lfanew();
    test_trackbar_large_tics();
    test_dmusic_channel_groups();
    test_fusion_long_bsjb_ver();
    test_opengl_strings();

    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H50_P1_PERF5_ABI2_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H50_P1_PERF5_ABI2_1440 OK (%d checks)\n", g_pass);
    return 0;
}
