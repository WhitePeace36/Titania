/*
 * Dual-arch regression tests for Bug Hunt 72 Domain-2 Part A:
 *   - H72-AV-01: DeriveAppContainerSidFromAppContainerName 64-char OK, 65/100-char E_INVALIDARG (no stack smash)
 *   - H72-AV-05: InetPtonW / QueryDosDeviceW / CreateSymbolicLinkW non-NUL buffer flush against PAGE_NOACCESS
 *   - H72-AV-06: mmioOpenW + mmioStringToFOURCCA/W (TOCTOU-free, page-boundary safe)
 *   - H72-AV-07: Post-alloc RO output fault rollback (NetApi, Advapi32, ResUtil, Shlwapi, XAudio2Hrtf, UIA)
 *   - H72-LIM-01: Long strings (>32768 / >65536 chars) in shfileinfo, gdi_ext, resutils, dwrite_fontset
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shellapi.h>
#include <mmsystem.h>
#include <dwrite_3.h>
#include <uiautomationclient.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_unmapped = NULL;
static BYTE *g_ro_page = NULL;

/* Build a 2-region allocation: rw_pages of PAGE_READWRITE immediately followed by 1 page of PAGE_NOACCESS. */
static BYTE *alloc_guarded(size_t rw_bytes)
{
    size_t pages = (rw_bytes + 4095u) / 4096u;
    size_t total = (pages + 1u) * 4096u;
    BYTE *base = (BYTE *)VirtualAlloc(NULL, total, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!base) return NULL;
    DWORD old = 0;
    if (!VirtualProtect(base + pages * 4096u, 4096u, PAGE_NOACCESS, &old)) {
        VirtualFree(base, 0, MEM_RELEASE);
        return NULL;
    }
    return base;
}

static void test_av01_appcontainer_sid(void)
{
    HMODULE huserenv = LoadLibraryA("userenv.dll");
    CHECK(huserenv != NULL, "LoadLibrary userenv.dll");
    if (!huserenv) return;

    typedef HRESULT (WINAPI *pfn_derive)(LPCWSTR, PSID *);
    pfn_derive derive = (pfn_derive)GetProcAddress(huserenv, "DeriveAppContainerSidFromAppContainerName");
    CHECK(derive != NULL, "DeriveAppContainerSidFromAppContainerName exported");
    if (!derive) return;

    WCHAR name64[65];
    for (int i = 0; i < 64; i++) name64[i] = L'A' + (i % 26);
    name64[64] = 0;

    PSID sid = NULL;
    HRESULT hr = derive(name64, &sid);
    CHECK(hr == S_OK && sid != NULL && IsValidSid(sid),
          "DeriveAppContainerSid(64-char) hr=%#lx sid=%p", (unsigned long)hr, sid);
    if (sid) FreeSid(sid);

    WCHAR name65[66];
    for (int i = 0; i < 65; i++) name65[i] = L'B' + (i % 26);
    name65[65] = 0;
    sid = (PSID)(uintptr_t)0x1234;
    hr = derive(name65, &sid);
    CHECK(hr == E_INVALIDARG, "DeriveAppContainerSid(65-char) hr=%#lx", (unsigned long)hr);

    WCHAR name100[101];
    for (int i = 0; i < 100; i++) name100[i] = L'C' + (i % 26);
    name100[100] = 0;
    hr = derive(name100, &sid);
    CHECK(hr == E_INVALIDARG, "DeriveAppContainerSid(100-char) hr=%#lx", (unsigned long)hr);

    hr = derive(name64, (PSID *)g_ro_page);
    CHECK(hr == E_INVALIDARG, "DeriveAppContainerSid(RO out) hr=%#lx", (unsigned long)hr);
}

static void test_av05_guard_page_strings(void)
{
    /* 1. InetPtonW with 256 non-NUL WCHARs flush against PAGE_NOACCESS */
    HMODULE hws = LoadLibraryA("ws2_32.dll");
    CHECK(hws != NULL, "LoadLibrary ws2_32.dll");
    if (hws) {
        typedef int (WINAPI *pfn_iptw)(int, LPCWSTR, void *);
        pfn_iptw iptw = (pfn_iptw)GetProcAddress(hws, "InetPtonW");
        CHECK(iptw != NULL, "InetPtonW exported");
        if (iptw) {
            BYTE *g = alloc_guarded(4096);
            CHECK(g != NULL, "alloc_guarded(4096)");
            if (g) {
                WCHAR *buf = (WCHAR *)(g + 4096 - 256 * sizeof(WCHAR));
                for (int i = 0; i < 256; i++) buf[i] = L'1';
                DWORD addr = 0;
                int r = iptw(2 /* AF_INET */, buf, &addr);
                CHECK(r == -1, "InetPtonW(256 non-NUL vs PAGE_NOACCESS) r=%d", r);

                r = iptw(2 /* AF_INET */, L"127.0.0.1", &addr);
                CHECK(r == 1 && addr == 0x0100007Fu, "InetPtonW(127.0.0.1) r=%d addr=%#lx", r, (unsigned long)addr);
                VirtualFree(g, 0, MEM_RELEASE);
            }
        }
    }

    /* 2. QueryDosDeviceW & CreateSymbolicLinkW with 32768 non-NUL WCHARs flush against PAGE_NOACCESS */
    size_t big_bytes = 32768u * sizeof(WCHAR); /* 65536 bytes = 16 pages */
    BYTE *bg = alloc_guarded(big_bytes);
    CHECK(bg != NULL, "alloc_guarded(65536)");
    if (bg) {
        WCHAR *wbuf = (WCHAR *)bg;
        for (size_t i = 0; i < 32768u; i++) wbuf[i] = L'C';

        WCHAR out[256] = { 0 };
        SetLastError(0);
        DWORD qlen = QueryDosDeviceW(wbuf, out, 256);
        CHECK(qlen == 0 && GetLastError() == ERROR_NOACCESS,
              "QueryDosDeviceW(32768 non-NUL vs PAGE_NOACCESS) qlen=%lu gle=%lu",
              (unsigned long)qlen, (unsigned long)GetLastError());

        SetLastError(0);
        qlen = QueryDosDeviceW(L"C:", out, 256);
        CHECK(qlen > 0, "QueryDosDeviceW(C:) qlen=%lu", (unsigned long)qlen);

        HMODULE hk32 = GetModuleHandleA("kernel32.dll");
        typedef BOOLEAN (WINAPI *pfn_csymw)(LPCWSTR, LPCWSTR, DWORD);
        pfn_csymw csymw = hk32 ? (pfn_csymw)GetProcAddress(hk32, "CreateSymbolicLinkW") : NULL;
        CHECK(csymw != NULL, "CreateSymbolicLinkW exported");
        if (csymw) {
            SetLastError(0);
            BOOLEAN sr = csymw(wbuf, L"target", 0);
            CHECK(!sr && GetLastError() == ERROR_NOACCESS,
                  "CreateSymbolicLinkW(non-NUL link vs PAGE_NOACCESS) sr=%u gle=%lu",
                  (unsigned)sr, (unsigned long)GetLastError());
            SetLastError(0);
            sr = csymw(L"C:\\h72_nonexistent_link", wbuf, 0);
            CHECK(!sr && GetLastError() == ERROR_NOACCESS,
                  "CreateSymbolicLinkW(non-NUL target vs PAGE_NOACCESS) sr=%u gle=%lu",
                  (unsigned)sr, (unsigned long)GetLastError());
        }
        VirtualFree(bg, 0, MEM_RELEASE);
    }
}

static void test_av06_mmio(void)
{
    HMODULE hwinmm = LoadLibraryA("winmm.dll");
    CHECK(hwinmm != NULL, "LoadLibrary winmm.dll");
    if (!hwinmm) return;

    typedef HMMIO (WINAPI *pfn_openw)(LPWSTR, LPMMIOINFO, DWORD);
    typedef FOURCC (WINAPI *pfn_fcca)(LPCSTR, UINT);
    typedef FOURCC (WINAPI *pfn_fccw)(LPCWSTR, UINT);
    pfn_openw openw = (pfn_openw)GetProcAddress(hwinmm, "mmioOpenW");
    pfn_fcca fcca = (pfn_fcca)GetProcAddress(hwinmm, "mmioStringToFOURCCA");
    pfn_fccw fccw = (pfn_fccw)GetProcAddress(hwinmm, "mmioStringToFOURCCW");
    CHECK(openw && fcca && fccw, "winmm mmio exports");
    if (!openw || !fcca || !fccw) return;

    MMIOINFO mi;
    memset(&mi, 0, sizeof(mi));
    HMMIO h = openw((LPWSTR)g_unmapped, &mi, MMIO_READ);
    CHECK(h == NULL && mi.wErrorRet != 0, "mmioOpenW(unmapped) h=%p err=%u", h, mi.wErrorRet);

    memset(&mi, 0, sizeof(mi));
    h = openw((LPWSTR)g_ro_page, &mi, MMIO_PARSE);
    CHECK(h == NULL, "mmioOpenW(MMIO_PARSE, RO buf) h=%p", h);

    WCHAR pbuf[128] = L"h72_parse_test.wav";
    memset(&mi, 0, sizeof(mi));
    h = openw(pbuf, &mi, MMIO_PARSE);
    CHECK(h == (HMMIO)(uintptr_t)1 && pbuf[0] != 0, "mmioOpenW(MMIO_PARSE, valid) h=%p", h);

    BYTE *g = alloc_guarded(4096);
    CHECK(g != NULL, "alloc_guarded(mmio)");
    if (g) {
        /* 2-char NUL-terminated string flush at end of page */
        char *a_ok = (char *)(g + 4096 - 3);
        a_ok[0] = 'a'; a_ok[1] = 'b'; a_ok[2] = '\0';
        FOURCC fc = fcca(a_ok, MMIO_TOUPPER);
        CHECK(fc == mmioFOURCC('A', 'B', ' ', ' '), "mmioStringToFOURCCA(flush NUL) fc=%#lx", (unsigned long)fc);

        /* 2-char non-NUL buffer flush against PAGE_NOACCESS -> must return 0 cleanly */
        char *a_bad = (char *)(g + 4096 - 2);
        a_bad[0] = 'a'; a_bad[1] = 'b';
        fc = fcca(a_bad, 0);
        CHECK(fc == 0, "mmioStringToFOURCCA(flush non-NUL) fc=%#lx", (unsigned long)fc);

        /* Wide 2-char NUL-terminated flush at end of page */
        WCHAR *w_ok = (WCHAR *)(g + 4096 - 3 * sizeof(WCHAR));
        w_ok[0] = L'x'; w_ok[1] = L'y'; w_ok[2] = 0;
        fc = fccw(w_ok, MMIO_TOUPPER);
        CHECK(fc == mmioFOURCC('X', 'Y', ' ', ' '), "mmioStringToFOURCCW(flush NUL) fc=%#lx", (unsigned long)fc);

        /* Wide 2-char non-NUL flush against PAGE_NOACCESS -> must return 0 cleanly */
        WCHAR *w_bad = (WCHAR *)(g + 4096 - 2 * sizeof(WCHAR));
        w_bad[0] = L'x'; w_bad[1] = L'y';
        fc = fccw(w_bad, 0);
        CHECK(fc == 0, "mmioStringToFOURCCW(flush non-NUL) fc=%#lx", (unsigned long)fc);

        VirtualFree(g, 0, MEM_RELEASE);
    }
}

static void test_av07_ro_rollbacks(void)
{
    /* 1. NetApi */
    HMODULE hnet = LoadLibraryA("netapi32.dll");
    CHECK(hnet != NULL, "LoadLibrary netapi32.dll");
    if (hnet) {
        typedef DWORD (WINAPI *pfn_join)(LPCWSTR, LPWSTR *, int *);
        typedef DWORD (WINAPI *pfn_wksta)(LPCWSTR, DWORD, LPBYTE *);
        typedef DWORD (WINAPI *pfn_tod)(LPCWSTR, LPBYTE *);
        typedef DWORD (WINAPI *pfn_mod)(LPCWSTR, DWORD, LPBYTE *);
        typedef DWORD (WINAPI *pfn_free)(LPVOID);
        pfn_join njoin = (pfn_join)GetProcAddress(hnet, "NetGetJoinInformation");
        pfn_wksta nwksta = (pfn_wksta)GetProcAddress(hnet, "NetWkstaGetInfo");
        pfn_tod ntod = (pfn_tod)GetProcAddress(hnet, "NetRemoteTOD");
        pfn_mod nmod = (pfn_mod)GetProcAddress(hnet, "NetUserModalsGet");
        pfn_free nfree = (pfn_free)GetProcAddress(hnet, "NetApiBufferFree");
        CHECK(njoin && nwksta && ntod && nmod && nfree, "netapi32 exports");
        if (njoin && nwksta && ntod && nmod && nfree) {
            int jst = 0;
            LPWSTR jname = NULL;
            CHECK(njoin(NULL, (LPWSTR *)g_ro_page, &jst) == ERROR_NOACCESS, "NetGetJoinInformation(RO name)");
            CHECK(njoin(NULL, &jname, (int *)g_ro_page) == ERROR_NOACCESS, "NetGetJoinInformation(RO status)");
            CHECK(njoin(NULL, &jname, &jst) == 0 && jname != NULL, "NetGetJoinInformation(valid)");
            if (jname) nfree(jname);

            LPBYTE buf = NULL;
            CHECK(nwksta(NULL, 502, (LPBYTE *)g_ro_page) == ERROR_NOACCESS, "NetWkstaGetInfo(502, RO)");
            CHECK(nwksta(NULL, 502, &buf) == 0 && buf != NULL, "NetWkstaGetInfo(502, valid)");
            if (buf) nfree(buf);

            buf = NULL;
            CHECK(ntod(NULL, (LPBYTE *)g_ro_page) == ERROR_NOACCESS, "NetRemoteTOD(RO)");
            CHECK(ntod(NULL, &buf) == 0 && buf != NULL, "NetRemoteTOD(valid)");
            if (buf) nfree(buf);

            buf = NULL;
            CHECK(nmod(NULL, 0, (LPBYTE *)g_ro_page) == ERROR_NOACCESS, "NetUserModalsGet(0, RO)");
            CHECK(nmod(NULL, 0, &buf) == 0 && buf != NULL, "NetUserModalsGet(0, valid)");
            if (buf) nfree(buf);
        }
    }

    /* 2. Advapi32 (AuditEnumerateCategories + LsaLookupPrivilegeName) */
    HMODULE hadv = GetModuleHandleA("advapi32.dll");
    if (hadv) {
        typedef BOOLEAN (WINAPI *pfn_aec)(GUID **, ULONG *);
        typedef void (WINAPI *pfn_af)(void *);
        pfn_aec aec = (pfn_aec)GetProcAddress(hadv, "AuditEnumerateCategories");
        pfn_af af = (pfn_af)GetProcAddress(hadv, "AuditFree");
        if (aec && af) {
            ULONG cnt = 0;
            GUID *cats = NULL;
            CHECK(!aec((GUID **)g_ro_page, &cnt), "AuditEnumerateCategories(RO cats)");
            CHECK(!aec(&cats, (ULONG *)g_ro_page), "AuditEnumerateCategories(RO count)");
            CHECK(aec(&cats, &cnt) && cats != NULL && cnt > 0, "AuditEnumerateCategories(valid)");
            if (cats) af(cats);
        }

        typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } LSA_US_T;
        typedef struct { ULONG Length; HANDLE RootDirectory; void *ObjectName; ULONG Attributes; void *SD; void *SQoS; } LSA_OA_T;
        typedef LONG (WINAPI *pfn_open)(void *, LSA_OA_T *, ULONG, HANDLE *);
        typedef LONG (WINAPI *pfn_lpn)(HANDLE, LUID *, LSA_US_T **);
        typedef LONG (WINAPI *pfn_free)(void *);
        typedef LONG (WINAPI *pfn_close)(HANDLE);
        pfn_open lopen = (pfn_open)GetProcAddress(hadv, "LsaOpenPolicy");
        pfn_lpn llpn = (pfn_lpn)GetProcAddress(hadv, "LsaLookupPrivilegeName");
        pfn_free lfree = (pfn_free)GetProcAddress(hadv, "LsaFreeMemory");
        pfn_close lclose = (pfn_close)GetProcAddress(hadv, "LsaClose");
        if (lopen && llpn && lfree && lclose) {
            LSA_OA_T oa;
            memset(&oa, 0, sizeof(oa));
            oa.Length = sizeof(oa);
            HANDLE pol = NULL;
            if (lopen(NULL, &oa, 0x00000800u /* POLICY_LOOKUP_NAMES */, &pol) == 0 && pol) {
                LUID l = { 2, 0 };
                CHECK(llpn(pol, &l, (LSA_US_T **)g_ro_page) != 0, "LsaLookupPrivilegeName(RO out)");
                LSA_US_T *us = NULL;
                CHECK(llpn(pol, &l, &us) == 0 && us != NULL, "LsaLookupPrivilegeName(valid)");
                if (us) lfree(us);
                lclose(pol);
            }
        }
    }

    /* 3. ResUtil */
    HMODULE hres = LoadLibraryA("resutils.dll");
    CHECK(hres != NULL, "LoadLibrary resutils.dll");
    if (hres) {
        typedef DWORD (WINAPI *pfn_fbp)(const void *, DWORD, LPCWSTR, BYTE **, DWORD *);
        typedef DWORD (WINAPI *pfn_fsz)(const void *, DWORD, LPCWSTR, LPWSTR *);
        pfn_fbp fbp = (pfn_fbp)GetProcAddress(hres, "ResUtilFindBinaryProperty");
        pfn_fsz fsz = (pfn_fsz)GetProcAddress(hres, "ResUtilFindSzProperty");
        CHECK(fbp && fsz, "resutils find exports");
        if (fbp && fsz) {
            /* Minimal CLUSPROP_LIST: 1 binary prop named L"B" (4 bytes + NUL -> 4B), value 4 bytes {1,2,3,4}, endmark */
            DWORD plist[] = {
                1u,
                (4u << 16) | 3u, 4u, 0x00000042u, /* Name "B\0" */
                (1u << 16) | 1u, 4u, 0x04030201u, /* Binary 4 bytes */
                0u                                /* ENDMARK */
            };
            DWORD cbsz = 0;
            BYTE *bval = NULL;
            CHECK(fbp(plist, sizeof(plist), L"B", (BYTE **)g_ro_page, &cbsz) == ERROR_INVALID_PARAMETER,
                  "ResUtilFindBinaryProperty(RO ptr)");
            CHECK(fbp(plist, sizeof(plist), L"B", &bval, (DWORD *)g_ro_page) == ERROR_INVALID_PARAMETER,
                  "ResUtilFindBinaryProperty(RO size)");
            CHECK(fbp(plist, sizeof(plist), L"B", &bval, &cbsz) == ERROR_SUCCESS && bval != NULL && cbsz == 4,
                  "ResUtilFindBinaryProperty(valid)");
            if (bval) LocalFree(bval);
        }
    }

    /* 4. Shlwapi */
    HMODULE hshl = LoadLibraryA("shlwapi.dll");
    CHECK(hshl != NULL, "LoadLibrary shlwapi.dll");
    if (hshl) {
        typedef HRESULT (WINAPI *pfn_agpt)(LPCWSTR, int *, DWORD *, PWSTR *);
        pfn_agpt agpt = (pfn_agpt)GetProcAddress(hshl, "AssocGetPerceivedType");
        CHECK(agpt != NULL, "AssocGetPerceivedType exported");
        if (agpt) {
            int pt = 0;
            DWORD pf = 0;
            PWSTR pstr = NULL;
            HRESULT hr = agpt(L".txt", &pt, &pf, (PWSTR *)g_ro_page);
            CHECK(hr == E_POINTER || hr == E_INVALIDARG, "AssocGetPerceivedType(RO name) hr=%#lx", (unsigned long)hr);
            hr = agpt(L".txt", &pt, &pf, &pstr);
            CHECK(hr == S_OK && pstr != NULL, "AssocGetPerceivedType(valid) hr=%#lx", (unsigned long)hr);
            if (pstr) CoTaskMemFree(pstr);
        }
    }

    /* 5. XAudio2Hrtf (hrtfapo.dll) */
    HMODULE hhrtf = LoadLibraryA("hrtfapo.dll");
    if (hhrtf) {
        typedef struct { int type; int env; float *max_gain; float *cutoff; } HRTF_INIT_T;
        typedef HRESULT (WINAPI *pfn_chrtf)(const void *, void **);
        pfn_chrtf chrtf = (pfn_chrtf)GetProcAddress(hhrtf, "CreateHrtfApo");
        if (chrtf) {
            void *xapo = NULL;
            HRESULT hr = chrtf(NULL, &xapo);
            CHECK(hr == S_OK && xapo != NULL, "CreateHrtfApo hr=%#lx", (unsigned long)hr);
            if (hr == S_OK && xapo) {
                /* IXAPO vtable: QI(0), AddRef(1), Release(2), GetRegProps(3), IsInputFormatSupported(4) */
                typedef HRESULT (STDMETHODCALLTYPE *pfn_iifs)(void *, const WAVEFORMATEX *, const WAVEFORMATEX *, WAVEFORMATEX **);
                typedef ULONG (STDMETHODCALLTYPE *pfn_rel)(void *);
                void **vt = *(void ***)xapo;
                pfn_iifs iifs = (pfn_iifs)vt[4];
                pfn_rel rel = (pfn_rel)vt[2];

                WAVEFORMATEX bad_fmt;
                memset(&bad_fmt, 0, sizeof(bad_fmt));
                bad_fmt.wFormatTag = 1; /* PCM instead of IEEE_FLOAT */
                bad_fmt.nChannels = 2;
                bad_fmt.nSamplesPerSec = 44100;
                bad_fmt.wBitsPerSample = 16;
                bad_fmt.nBlockAlign = 4;
                bad_fmt.nAvgBytesPerSec = 44100 * 4;

                hr = iifs(xapo, NULL, &bad_fmt, (WAVEFORMATEX **)g_ro_page);
                CHECK(hr == E_POINTER, "HrtfApo::IsInputFormatSupported(RO supported) hr=%#lx", (unsigned long)hr);

                WAVEFORMATEX *supp = NULL;
                hr = iifs(xapo, NULL, &bad_fmt, &supp);
                CHECK(hr == (HRESULT)0x88970001u && supp != NULL,
                      "HrtfApo::IsInputFormatSupported(valid) hr=%#lx supp=%p", (unsigned long)hr, supp);
                if (supp) CoTaskMemFree(supp);
                rel(xapo);
            }
        }
    }

    /* 6. UIA: SafeArrayToRectNativeArray */
    IUIAutomation *uia = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER, &IID_IUIAutomation, (void **)&uia);
    CHECK(hr == S_OK && uia != NULL, "CoCreateInstance IUIAutomation hr=%#lx", (unsigned long)hr);
    if (hr == S_OK && uia) {
        SAFEARRAYBOUND b = { 4, 0 };
        SAFEARRAY *sa = SafeArrayCreate(VT_R8, 1, &b);
        CHECK(sa != NULL, "SafeArrayCreate(VT_R8, 4)");
        if (sa) {
            double *d = NULL;
            if (SafeArrayAccessData(sa, (void **)&d) == S_OK && d) {
                d[0] = 10.0; d[1] = 20.0; d[2] = 30.0; d[3] = 40.0;
                SafeArrayUnaccessData(sa);
            }
            RECT *rects = NULL;
            int cnt = 0;
            hr = IUIAutomation_SafeArrayToRectNativeArray(uia, sa, (RECT **)g_ro_page, &cnt);
            CHECK(hr == E_POINTER, "UIA::SafeArrayToRectNativeArray(RO arr) hr=%#lx", (unsigned long)hr);
            hr = IUIAutomation_SafeArrayToRectNativeArray(uia, sa, &rects, (int *)g_ro_page);
            CHECK(hr == E_POINTER, "UIA::SafeArrayToRectNativeArray(RO cnt) hr=%#lx", (unsigned long)hr);
            hr = IUIAutomation_SafeArrayToRectNativeArray(uia, sa, &rects, &cnt);
            CHECK(hr == S_OK && rects != NULL && cnt == 1 && rects[0].left == 10 && rects[0].right == 40,
                  "UIA::SafeArrayToRectNativeArray(valid) hr=%#lx cnt=%d", (unsigned long)hr, cnt);
            if (rects) CoTaskMemFree(rects);
            SafeArrayDestroy(sa);
        }
        IUIAutomation_Release(uia);
    }
}

static int CALLBACK enum_icm_cb(LPWSTR name, LPARAM lp)
{
    size_t *out = (size_t *)lp;
    if (name && out) *out = wcslen(name);
    return 1;
}

static void test_lim01_long_strings(void)
{
    /* Build a 40000-char valid path and a 70000-char valid path */
    size_t len40 = 40000;
    WCHAR *p40 = (WCHAR *)calloc(len40 + 1, sizeof(WCHAR));
    size_t len70 = 70000;
    WCHAR *p70 = (WCHAR *)calloc(len70 + 1, sizeof(WCHAR));
    CHECK(p40 && p70, "calloc long paths");
    if (!p40 || !p70) { free(p40); free(p70); return; }

    p40[0] = L'C'; p40[1] = L':'; p40[2] = L'\\';
    for (size_t i = 3; i < len40 - 4; i++) p40[i] = (i % 64 == 0) ? L'\\' : L'a';
    p40[len40 - 4] = L'.'; p40[len40 - 3] = L't'; p40[len40 - 2] = L'x'; p40[len40 - 1] = L't';
    p40[len40] = 0;

    p70[0] = L'C'; p70[1] = L':'; p70[2] = L'\\';
    for (size_t i = 3; i < len70 - 4; i++) p70[i] = L'b';
    p70[len70 - 4] = L'.'; p70[len70 - 3] = L'i'; p70[len70 - 2] = L'c'; p70[len70 - 1] = L'm';
    p70[len70] = 0;

    /* 1. shfileinfo: SHGetFileInfoW with 40000-char path + SHGFI_USEFILEATTRIBUTES */
    SHFILEINFOW sfi;
    memset(&sfi, 0, sizeof(sfi));
    DWORD_PTR r = SHGetFileInfoW(p40, FILE_ATTRIBUTE_NORMAL, &sfi, sizeof(sfi),
                                 SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME);
    CHECK(r != 0 && sfi.szTypeName[0] != 0, "SHGetFileInfoW(40000-char) r=%#Ix", (size_t)r);

    /* 2. gdi_ext: SetICMProfileW + EnumICMProfilesW with 70000-char path (> old 0x10000 cap) */
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (dc) {
        BOOL ok = SetICMProfileW(dc, p70);
        CHECK(ok, "SetICMProfileW(70000-char) ok=%d gle=%lu", (int)ok, (unsigned long)GetLastError());
        size_t got_len = 0;
        EnumICMProfilesW(dc, enum_icm_cb, (LPARAM)&got_len);
        CHECK(got_len == len70, "EnumICMProfilesW len=%Iu (want %Iu)", got_len, len70);
        DeleteDC(dc);
    }

    /* 3. resutils: ResUtilIsPathValid with 40000-char path (> old 32768 cap) */
    HMODULE hres = LoadLibraryA("resutils.dll");
    if (hres) {
        typedef BOOL (WINAPI *pfn_ipv)(LPCWSTR);
        pfn_ipv ipv = (pfn_ipv)GetProcAddress(hres, "ResUtilIsPathValid");
        CHECK(ipv != NULL, "ResUtilIsPathValid exported");
        if (ipv) {
            CHECK(ipv(p40) == TRUE, "ResUtilIsPathValid(40000-char)");
        }
    }

    /* 4. dwrite_fontset: IDWriteFontSetBuilder2::AddFontFile(40000-char) -> DWRITE_E_FILENOTFOUND (not E_INVALIDARG) */
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    if (hdw) {
        typedef HRESULT (WINAPI *pfn_dwcf)(DWORD, REFIID, IUnknown **);
        pfn_dwcf dwcf = (pfn_dwcf)GetProcAddress(hdw, "DWriteCreateFactory");
        if (dwcf) {
            IDWriteFactory3 *fac = NULL;
            HRESULT hr = dwcf(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory3, (IUnknown **)&fac);
            CHECK(hr == S_OK && fac != NULL, "DWriteCreateFactory(IDWriteFactory3) hr=%#lx", (unsigned long)hr);
            if (hr == S_OK && fac) {
                IDWriteFontSetBuilder *b1 = NULL;
                hr = IDWriteFactory3_CreateFontSetBuilder(fac, &b1);
                CHECK(hr == S_OK && b1 != NULL, "CreateFontSetBuilder hr=%#lx", (unsigned long)hr);
                if (hr == S_OK && b1) {
                    static const GUID IID_IDWriteFontSetBuilder2_T = { 0xEE5BA612, 0xB131, 0x463C, { 0x8F, 0x4F, 0x31, 0x89, 0xB9, 0x40, 0x1E, 0x45 } };
                    IUnknown *b2 = NULL;
                    hr = IDWriteFontSetBuilder_QueryInterface(b1, &IID_IDWriteFontSetBuilder2_T, (void **)&b2);
                    CHECK(hr == S_OK && b2 != NULL, "QI IDWriteFontSetBuilder2 hr=%#lx", (unsigned long)hr);
                    if (hr == S_OK && b2) {
                        /* IDWriteFontSetBuilder2::AddFontFile(const WCHAR *) is slot 9 (IUnknown 0..2, Builder 3..6, Builder1 7, AddFont 8, AddFontFile(WCHAR*) 9) */
                        typedef HRESULT (STDMETHODCALLTYPE *pfn_affw)(void *, const WCHAR *);
                        void **bvt = *(void ***)b2;
                        hr = ((pfn_affw)bvt[9])(b2, p40);
                        CHECK(hr == (HRESULT)0x88985003u /* DWRITE_E_FILENOTFOUND */,
                              "FontSetBuilder2::AddFontFile(40000-char) hr=%#lx", (unsigned long)hr);
                        IUnknown_Release(b2);
                    }
                    IDWriteFontSetBuilder_Release(b1);
                }
                IDWriteFactory3_Release(fac);
            }
        }
    }

    free(p40);
    free(p70);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    g_unmapped = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(g_unmapped != NULL && g_ro_page != NULL, "VirtualAlloc fixtures");
    if (g_ro_page) {
        DWORD old = 0;
        VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old);
    }

    test_av01_appcontainer_sid();
    test_av05_guard_page_strings();
    test_av06_mmio();
    test_av07_ro_rollbacks();
    test_lim01_long_strings();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_unmapped) VirtualFree(g_unmapped, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H72_P0_AV_CORE_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H72_P0_AV_CORE_1440 FAILED (%d)\n", g_fails);
    return 1;
}
