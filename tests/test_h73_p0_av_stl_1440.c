/*
 * Focused dual-arch regression test for Bug Hunt 73 Domain-2 Part B:
 *   - H73-AV-02: D3DKMTCreateAllocation resource create (try_make_shared before map probe)
 *   - H73-AV-03: crypt32 prop_set / store_try_add / cert_idx_detach_all_locked,
 *                samlib create user/group/alias + enum/membership, user32_display SPI_SETDESKWALLPAPER
 *   - H73-AV-07: samlib (SamGetGroupsForUser / SamEnumerateAliasesInDomain / SamGetAliasMembership)
 *                and p2_security_ext (msv1_0 LsaApCallPackage) post-alloc RO output fault rollback
 *   - H73-AV-06 & H73-LIM-01: resutils >4096 property table + SZ entry, proton_ntdll
 *                wine_get_dos_file_name >32768-char path, schannel SslEmptyCacheW/A >512-char target,
 *                user32_display SPI_SETDESKWALLPAPER >32768-char path + fault safety
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#define ST_SUCCESS           ((LONG)0x00000000L)
#define ST_INVALID_PARAMETER ((LONG)0xC000000DL)
#define ST_ACCESS_VIOLATION  ((LONG)0xC0000005L)

static BYTE *g_ro_page = NULL;
static void *g_noaccess_page = NULL;

/* ---- 1. samlib RO output fault rollback + locked mutations ---- */
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } UNI_STR_T;
typedef struct { ULONG RelativeId; ULONG Attributes; } GROUP_MEM_T;
typedef struct { ULONG RelativeId; UNI_STR_T Name; } SAM_RID_ENUM_T;

static void init_ustr(UNI_STR_T *u, WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = s;
}

static void test_samlib_ro_rollback(void)
{
    HMODULE hsam = LoadLibraryA("samlib.dll");
    CHECK(hsam != NULL, "LoadLibraryA(samlib.dll)");
    if (!hsam) return;

    typedef LONG (WINAPI *pfn_connect)(UNI_STR_T *, HANDLE *, ACCESS_MASK, void *);
    typedef LONG (WINAPI *pfn_close)(HANDLE);
    typedef LONG (WINAPI *pfn_free)(void *);
    typedef LONG (WINAPI *pfn_enum_dom)(HANDLE, ULONG *, void **, ULONG, ULONG *);
    typedef LONG (WINAPI *pfn_lookup_dom)(HANDLE, UNI_STR_T *, PSID *);
    typedef LONG (WINAPI *pfn_open_dom)(HANDLE, ACCESS_MASK, PSID, HANDLE *);
    typedef LONG (WINAPI *pfn_create_user2)(HANDLE, UNI_STR_T *, ULONG, ACCESS_MASK, HANDLE *, ACCESS_MASK *, ULONG *);
    typedef LONG (WINAPI *pfn_create_grp)(HANDLE, UNI_STR_T *, ACCESS_MASK, HANDLE *, ULONG *);
    typedef LONG (WINAPI *pfn_add_grp_mem)(HANDLE, ULONG, ULONG);
    typedef LONG (WINAPI *pfn_get_grps)(HANDLE, GROUP_MEM_T **, ULONG *);
    typedef LONG (WINAPI *pfn_create_alias)(HANDLE, UNI_STR_T *, ACCESS_MASK, HANDLE *, ULONG *);
    typedef LONG (WINAPI *pfn_enum_alias)(HANDLE, ULONG *, void **, ULONG, ULONG *);
    typedef LONG (WINAPI *pfn_add_alias_mem)(HANDLE, PSID);
    typedef LONG (WINAPI *pfn_get_alias_mem)(HANDLE, ULONG, PSID *, ULONG *, ULONG **);

    pfn_connect       fnConnect      = (pfn_connect)GetProcAddress(hsam, "SamConnect");
    pfn_close         fnClose        = (pfn_close)GetProcAddress(hsam, "SamCloseHandle");
    pfn_free          fnFree         = (pfn_free)GetProcAddress(hsam, "SamFreeMemory");
    pfn_enum_dom      fnEnumDom      = (pfn_enum_dom)GetProcAddress(hsam, "SamEnumerateDomainsInSamServer");
    pfn_lookup_dom    fnLookupDom    = (pfn_lookup_dom)GetProcAddress(hsam, "SamLookupDomainInSamServer");
    pfn_open_dom      fnOpenDom      = (pfn_open_dom)GetProcAddress(hsam, "SamOpenDomain");
    pfn_create_user2  fnCreateUser2  = (pfn_create_user2)GetProcAddress(hsam, "SamCreateUser2InDomain");
    pfn_create_grp    fnCreateGrp    = (pfn_create_grp)GetProcAddress(hsam, "SamCreateGroupInDomain");
    pfn_add_grp_mem   fnAddGrpMem    = (pfn_add_grp_mem)GetProcAddress(hsam, "SamAddMemberToGroup");
    pfn_get_grps      fnGetGrps      = (pfn_get_grps)GetProcAddress(hsam, "SamGetGroupsForUser");
    pfn_create_alias  fnCreateAlias  = (pfn_create_alias)GetProcAddress(hsam, "SamCreateAliasInDomain");
    pfn_enum_alias    fnEnumAlias    = (pfn_enum_alias)GetProcAddress(hsam, "SamEnumerateAliasesInDomain");
    pfn_add_alias_mem fnAddAliasMem  = (pfn_add_alias_mem)GetProcAddress(hsam, "SamAddMemberToAlias");
    pfn_get_alias_mem fnGetAliasMem  = (pfn_get_alias_mem)GetProcAddress(hsam, "SamGetAliasMembership");

    CHECK(fnConnect && fnClose && fnFree && fnEnumDom && fnLookupDom && fnOpenDom &&
          fnCreateUser2 && fnCreateGrp && fnAddGrpMem && fnGetGrps &&
          fnCreateAlias && fnEnumAlias && fnAddAliasMem && fnGetAliasMem,
          "samlib exports resolved");
    if (!fnConnect || !fnClose || !fnFree || !fnEnumDom || !fnLookupDom || !fnOpenDom ||
        !fnCreateUser2 || !fnCreateGrp || !fnAddGrpMem || !fnGetGrps ||
        !fnCreateAlias || !fnEnumAlias || !fnAddAliasMem || !fnGetAliasMem) {
        FreeLibrary(hsam);
        return;
    }

    HANDLE hSrv = NULL, hDom = NULL;
    LONG st = fnConnect(NULL, &hSrv, MAXIMUM_ALLOWED, NULL);
    CHECK(st == ST_SUCCESS && hSrv != NULL, "SamConnect st=0x%08lx", (unsigned long)st);
    if (st != ST_SUCCESS || !hSrv) { FreeLibrary(hsam); return; }

    ULONG ctx = 0, dcnt = 0;
    SAM_RID_ENUM_T *doms = NULL;
    st = fnEnumDom(hSrv, &ctx, (void **)&doms, 0xFFFFFFFFu, &dcnt);
    CHECK(st == ST_SUCCESS && doms != NULL && dcnt > 0, "SamEnumerateDomains st=0x%08lx cnt=%lu",
          (unsigned long)st, (unsigned long)dcnt);
    if (st == ST_SUCCESS && doms && dcnt > 0) {
        PSID domSid = NULL;
        st = fnLookupDom(hSrv, &doms[0].Name, &domSid);
        CHECK(st == ST_SUCCESS && domSid != NULL, "SamLookupDomain st=0x%08lx", (unsigned long)st);
        if (st == ST_SUCCESS && domSid) {
            st = fnOpenDom(hSrv, MAXIMUM_ALLOWED, domSid, &hDom);
            CHECK(st == ST_SUCCESS && hDom != NULL, "SamOpenDomain st=0x%08lx", (unsigned long)st);
            fnFree(domSid);
        }
        fnFree(doms);
    }

    if (hDom) {
        WCHAR uname_buf[] = L"h73_test_user";
        WCHAR gname_buf[] = L"h73_test_group";
        WCHAR aname_buf[] = L"h73_test_alias";
        UNI_STR_T uname, gname, aname;
        init_ustr(&uname, uname_buf);
        init_ustr(&gname, gname_buf);
        init_ustr(&aname, aname_buf);

        HANDLE hUser = NULL, hGrp = NULL, hAlias = NULL;
        ACCESS_MASK ugranted = 0;
        ULONG urid = 0, grid = 0, arid = 0;
        st = fnCreateUser2(hDom, &uname, 0x10u, MAXIMUM_ALLOWED, &hUser, &ugranted, &urid);
        CHECK(st == ST_SUCCESS && hUser != NULL, "SamCreateUser2InDomain st=0x%08lx", (unsigned long)st);
        st = fnCreateGrp(hDom, &gname, MAXIMUM_ALLOWED, &hGrp, &grid);
        CHECK(st == ST_SUCCESS && hGrp != NULL, "SamCreateGroupInDomain st=0x%08lx", (unsigned long)st);
        if (hUser && hGrp) {
            st = fnAddGrpMem(hGrp, urid, 7u);
            CHECK(st == ST_SUCCESS, "SamAddMemberToGroup st=0x%08lx", (unsigned long)st);

            GROUP_MEM_T *grps = NULL;
            ULONG gcnt = 0;
            st = fnGetGrps(hUser, &grps, &gcnt);
            CHECK(st == ST_SUCCESS && grps != NULL && gcnt >= 1,
                  "SamGetGroupsForUser valid st=0x%08lx cnt=%lu", (unsigned long)st, (unsigned long)gcnt);
            if (grps) fnFree(grps);

            /* RO output fault rollback checks */
            st = fnGetGrps(hUser, (GROUP_MEM_T **)g_ro_page, &gcnt);
            CHECK(st == ST_INVALID_PARAMETER, "SamGetGroupsForUser RO Groups st=0x%08lx", (unsigned long)st);
            st = fnGetGrps(hUser, &grps, (ULONG *)g_ro_page);
            CHECK(st == ST_INVALID_PARAMETER, "SamGetGroupsForUser RO Count st=0x%08lx", (unsigned long)st);
        }

        st = fnCreateAlias(hDom, &aname, MAXIMUM_ALLOWED, &hAlias, &arid);
        CHECK(st == ST_SUCCESS && hAlias != NULL, "SamCreateAliasInDomain st=0x%08lx", (unsigned long)st);
        if (hAlias) {
            ULONG ectx = 0, acnt = 0;
            void *abuf = NULL;
            st = fnEnumAlias(hDom, &ectx, &abuf, 0xFFFFFFFFu, &acnt);
            CHECK(st == ST_SUCCESS && abuf != NULL && acnt >= 1,
                  "SamEnumerateAliasesInDomain valid st=0x%08lx cnt=%lu", (unsigned long)st, (unsigned long)acnt);
            if (abuf) fnFree(abuf);

            ectx = 0;
            st = fnEnumAlias(hDom, &ectx, (void **)g_ro_page, 0xFFFFFFFFu, &acnt);
            CHECK(st == ST_INVALID_PARAMETER, "SamEnumerateAliasesInDomain RO Buffer st=0x%08lx", (unsigned long)st);

            /* Add a valid SID to alias and check SamGetAliasMembership valid + RO rollback */
            SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
            PSID memSid = NULL;
            if (AllocateAndInitializeSid(&nt_auth, 1, 1001, 0, 0, 0, 0, 0, 0, 0, &memSid)) {
                st = fnAddAliasMem(hAlias, memSid);
                CHECK(st == ST_SUCCESS, "SamAddMemberToAlias st=0x%08lx", (unsigned long)st);
                ULONG mcnt = 0;
                ULONG *aliases = NULL;
                st = fnGetAliasMem(hDom, 1, &memSid, &mcnt, &aliases);
                CHECK(st == ST_SUCCESS && aliases != NULL && mcnt >= 1,
                      "SamGetAliasMembership valid st=0x%08lx cnt=%lu", (unsigned long)st, (unsigned long)mcnt);
                if (aliases) fnFree(aliases);

                st = fnGetAliasMem(hDom, 1, &memSid, &mcnt, (ULONG **)g_ro_page);
                CHECK(st == ST_INVALID_PARAMETER, "SamGetAliasMembership RO Aliases st=0x%08lx", (unsigned long)st);
                st = fnGetAliasMem(hDom, 1, &memSid, (ULONG *)g_ro_page, &aliases);
                CHECK(st == ST_INVALID_PARAMETER, "SamGetAliasMembership RO Count st=0x%08lx", (unsigned long)st);
                FreeSid(memSid);
            }
            fnClose(hAlias);
        }
        if (hGrp) fnClose(hGrp);
        if (hUser) fnClose(hUser);
        fnClose(hDom);
    }
    fnClose(hSrv);
    FreeLibrary(hsam);
}

/* ---- 2. p2_security_ext Msv1_0 LsaApCallPackage RO rollback & peek safety ---- */
static void test_msv1_0_call_package(void)
{
    HMODULE hmsv = LoadLibraryA("msv1_0.dll");
    CHECK(hmsv != NULL, "LoadLibraryA(msv1_0.dll)");
    if (!hmsv) return;

    typedef LONG (WINAPI *pfn_call)(void *, void *, void *, ULONG, void **, ULONG *, LONG *);
    pfn_call fnCall = (pfn_call)GetProcAddress(hmsv, "LsaApCallPackage");
    CHECK(fnCall != NULL, "LsaApCallPackage export");
    if (!fnCall) { FreeLibrary(hmsv); return; }

    ULONG req = 0u; /* MsV1_0Lm20ChallengeRequest */
    void *rbuf = NULL;
    ULONG rlen = 0;
    LONG pstatus = -1;
    LONG st = fnCall(NULL, &req, NULL, sizeof(req), &rbuf, &rlen, &pstatus);
    CHECK(st == ST_SUCCESS && rbuf != NULL && rlen == 12u,
          "LsaApCallPackage valid st=0x%08lx rbuf=%p rlen=%lu", (unsigned long)st, rbuf, (unsigned long)rlen);
    if (rbuf) HeapFree(GetProcessHeap(), 0, rbuf);

    /* RO output pointers must fail cleanly without leaking or crashing */
    st = fnCall(NULL, &req, NULL, sizeof(req), (void **)g_ro_page, &rlen, &pstatus);
    CHECK(st == ST_INVALID_PARAMETER, "LsaApCallPackage RO ret_buf st=0x%08lx", (unsigned long)st);
    st = fnCall(NULL, &req, NULL, sizeof(req), &rbuf, (ULONG *)g_ro_page, &pstatus);
    CHECK(st == ST_INVALID_PARAMETER, "LsaApCallPackage RO ret_len st=0x%08lx", (unsigned long)st);
    st = fnCall(NULL, g_noaccess_page, NULL, sizeof(req), &rbuf, &rlen, &pstatus);
    CHECK(st == ST_INVALID_PARAMETER, "LsaApCallPackage unmapped submit_buf st=0x%08lx", (unsigned long)st);

    FreeLibrary(hmsv);
}

/* ---- 3. resutils >4096 property table & SZ peek ---- */
typedef struct {
    WCHAR *Name;
    WCHAR *KeyName;
    DWORD Format;
    ULONG_PTR DefaultPtr;
    DWORD Minimum;
    DWORD Maximum;
    DWORD Flags;
    DWORD Offset;
} RESUTIL_PROP_ITEM_T;

static void test_resutils_large_table(void)
{
    HMODULE hres = LoadLibraryA("resutils.dll");
    CHECK(hres != NULL, "LoadLibraryA(resutils.dll)");
    if (!hres) return;

    typedef DWORD (WINAPI *pfn_plfpb)(const RESUTIL_PROP_ITEM_T *, void *, DWORD *, const BYTE *, DWORD *, DWORD *);
    pfn_plfpb fnPl = (pfn_plfpb)GetProcAddress(hres, "ResUtilPropertyListFromParameterBlock");
    CHECK(fnPl != NULL, "ResUtilPropertyListFromParameterBlock export");
    if (!fnPl) { FreeLibrary(hres); return; }

    const size_t N = 4200;
    RESUTIL_PROP_ITEM_T *tbl = (RESUTIL_PROP_ITEM_T *)calloc(N + 1, sizeof(RESUTIL_PROP_ITEM_T));
    CHECK(tbl != NULL, "alloc 4201 RESUTIL_PROPERTY_ITEMs");
    if (!tbl) { FreeLibrary(hres); return; }

    static WCHAR kPropName[] = L"P";
    static WCHAR kStrName[]  = L"S";
    static WCHAR kStrVal[]   = L"HelloResUtil";
    struct { DWORD dw; WCHAR *str; } params = { 0x12345678u, kStrVal };

    for (size_t i = 0; i < N - 1; i++) {
        tbl[i].Name = kPropName;
        tbl[i].Format = 2u; /* CLUSPROP_FORMAT_DWORD */
        tbl[i].Offset = 0u;
    }
    tbl[N - 1].Name = kStrName;
    tbl[N - 1].Format = 3u; /* CLUSPROP_FORMAT_SZ */
    tbl[N - 1].Offset = (DWORD)offsetof(__typeof__(params), str);

    DWORD out_sz = 0, ret_b = 0, req_b = 0;
    DWORD err = fnPl(tbl, NULL, &out_sz, (const BYTE *)&params, &ret_b, &req_b);
    CHECK(err == ERROR_MORE_DATA && req_b > 0,
          "ResUtilPropertyListFromParameterBlock(4200 entries size query) err=%lu req=%lu",
          (unsigned long)err, (unsigned long)req_b);
    if (err == ERROR_MORE_DATA && req_b > 0) {
        void *out_buf = malloc(req_b);
        CHECK(out_buf != NULL, "malloc resutils prop list %lu", (unsigned long)req_b);
        if (out_buf) {
            out_sz = req_b;
            err = fnPl(tbl, out_buf, &out_sz, (const BYTE *)&params, &ret_b, &req_b);
            CHECK(err == ERROR_SUCCESS && *(DWORD *)out_buf == (DWORD)N,
                  "ResUtilPropertyListFromParameterBlock(4200 entries write) err=%lu count=%lu",
                  (unsigned long)err, (unsigned long)*(DWORD *)out_buf);
            free(out_buf);
        }
    }

    /* Faulty string pointer inside params must return ERROR_INVALID_PARAMETER, not crash */
    params.str = (WCHAR *)g_noaccess_page;
    RESUTIL_PROP_ITEM_T bad_tbl[2];
    memset(bad_tbl, 0, sizeof(bad_tbl));
    bad_tbl[0] = tbl[N - 1];
    out_sz = 0;
    err = fnPl(bad_tbl, NULL, &out_sz, (const BYTE *)&params, &ret_b, &req_b);
    CHECK(err == ERROR_INVALID_PARAMETER, "ResUtil bad SZ ptr err=%lu", (unsigned long)err);

    free(tbl);
    FreeLibrary(hres);
}

/* ---- 4. proton_ntdll wine_get_dos_file_name >32768-char path ---- */
static void test_proton_dos_file_name(void)
{
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    CHECK(hk32 != NULL, "GetModuleHandleA(kernel32.dll)");
    if (!hk32) return;

    typedef WCHAR *(__cdecl *pfn_dos)(const char *);
    pfn_dos fnDos = (pfn_dos)GetProcAddress(hk32, "wine_get_dos_file_name");
    CHECK(fnDos != NULL, "wine_get_dos_file_name export");
    if (!fnDos) return;

    const size_t path_len = 34000;
    char *long_unix = (char *)malloc(path_len + 1);
    CHECK(long_unix != NULL, "malloc 34000-char unix path");
    if (long_unix) {
        memcpy(long_unix, "/tmp/", 5);
        memset(long_unix + 5, 'a', path_len - 5);
        long_unix[path_len] = '\0';

        SetLastError(0);
        WCHAR *dos = fnDos(long_unix);
        CHECK(dos != NULL && wcslen(dos) > 32768u,
              "wine_get_dos_file_name(>32768) dos=%p len=%zu gle=%lu",
              (void *)dos, dos ? wcslen(dos) : 0, (unsigned long)GetLastError());
        if (dos) HeapFree(GetProcessHeap(), 0, dos);
        free(long_unix);
    }

    SetLastError(0);
    WCHAR *bad = fnDos((const char *)g_noaccess_page);
    CHECK(bad == NULL && GetLastError() == ERROR_NOACCESS,
          "wine_get_dos_file_name(unmapped) bad=%p gle=%lu", (void *)bad, (unsigned long)GetLastError());
}

/* ---- 5. schannel SslEmptyCacheW/A >512-char target ---- */
static void test_schannel_empty_cache(void)
{
    HMODULE hsch = LoadLibraryA("schannel.dll");
    CHECK(hsch != NULL, "LoadLibraryA(schannel.dll)");
    if (!hsch) return;

    typedef BOOL (WINAPI *pfn_ecw)(const WCHAR *, DWORD);
    typedef BOOL (WINAPI *pfn_eca)(const char *, DWORD);
    pfn_ecw fnW = (pfn_ecw)GetProcAddress(hsch, "SslEmptyCacheW");
    pfn_eca fnA = (pfn_eca)GetProcAddress(hsch, "SslEmptyCacheA");
    CHECK(fnW != NULL && fnA != NULL, "SslEmptyCacheW/A exports");
    if (fnW && fnA) {
        WCHAR wtarget[1025];
        char  atarget[1025];
        for (int i = 0; i < 1024; i++) {
            wtarget[i] = L'x';
            atarget[i] = 'x';
        }
        wtarget[1024] = 0;
        atarget[1024] = 0;

        CHECK(fnW(wtarget, 0) == TRUE, "SslEmptyCacheW(1024-char) gle=%lu", (unsigned long)GetLastError());
        CHECK(fnA(atarget, 0) == TRUE, "SslEmptyCacheA(1024-char) gle=%lu", (unsigned long)GetLastError());

        SetLastError(0);
        CHECK(fnW((const WCHAR *)g_noaccess_page, 0) == FALSE && GetLastError() == ERROR_NOACCESS,
              "SslEmptyCacheW(unmapped) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(fnA((const char *)g_noaccess_page, 0) == FALSE && GetLastError() == ERROR_NOACCESS,
              "SslEmptyCacheA(unmapped) gle=%lu", (unsigned long)GetLastError());
    }
    FreeLibrary(hsch);
}

/* ---- 6. user32_display SPI_SETDESKWALLPAPER >32768-char & fault safety ---- */
static void test_user32_wallpaper(void)
{
    const size_t n = 34000;
    WCHAR *wpath = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    char  *apath = (char *)malloc(n + 1);
    CHECK(wpath != NULL && apath != NULL, "malloc 34000-char wallpaper paths");
    if (wpath && apath) {
        wpath[0] = L'C'; wpath[1] = L':'; wpath[2] = L'\\';
        apath[0] = 'C';  apath[1] = ':';  apath[2] = '\\';
        for (size_t i = 3; i < n; i++) { wpath[i] = L'w'; apath[i] = 'a'; }
        wpath[n] = 0;
        apath[n] = 0;

        CHECK(SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, wpath, 0) == TRUE,
              "SPI_SETDESKWALLPAPER W (>32768) gle=%lu", (unsigned long)GetLastError());
        WCHAR gotW[64] = { 0 };
        CHECK(SystemParametersInfoW(SPI_GETDESKWALLPAPER, 64, gotW, 0) == TRUE &&
              gotW[0] == L'C' && gotW[3] == L'w',
              "SPI_GETDESKWALLPAPER W roundtrip");

        CHECK(SystemParametersInfoA(SPI_SETDESKWALLPAPER, 0, apath, 0) == TRUE,
              "SPI_SETDESKWALLPAPER A (>32768) gle=%lu", (unsigned long)GetLastError());
        char gotA[64] = { 0 };
        CHECK(SystemParametersInfoA(SPI_GETDESKWALLPAPER, 64, gotA, 0) == TRUE &&
              gotA[0] == 'C' && gotA[3] == 'a',
              "SPI_GETDESKWALLPAPER A roundtrip");

        SetLastError(0);
        CHECK(SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, g_noaccess_page, 0) == FALSE &&
              GetLastError() == ERROR_NOACCESS,
              "SPI_SETDESKWALLPAPER W unmapped gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(SystemParametersInfoA(SPI_SETDESKWALLPAPER, 0, g_noaccess_page, 0) == FALSE &&
              GetLastError() == ERROR_NOACCESS,
              "SPI_SETDESKWALLPAPER A unmapped gle=%lu", (unsigned long)GetLastError());

        /* Restore empty wallpaper */
        CHECK(SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, (void *)L"", 0) == TRUE,
              "SPI_SETDESKWALLPAPER restore empty");
    }
    free(wpath);
    free(apath);
}

/* ---- 7. crypt32 prop_set / set_prop_raw / store_try_add / cert_idx_detach_all_locked ---- */
static void test_crypt32_prop_set(void)
{
    BYTE subj_buf[128];
    DWORD subj_cb = sizeof(subj_buf);
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=Hunt73PropSet", CERT_X500_NAME_STR, NULL, subj_buf, &subj_cb, NULL),
          "CertStrToNameW");
    CERT_NAME_BLOB subj = { subj_cb, subj_buf };
    PCCERT_CONTEXT ss = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
    CHECK(ss != NULL, "CertCreateSelfSignCertificate");
    if (!ss) return;

    HCERTSTORE hStore = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(hStore != NULL, "CertOpenStore(MEMORY)");
    if (hStore) {
        PCCERT_CONTEXT c1 = NULL;
        CHECK(CertAddEncodedCertificateToStore(hStore, X509_ASN_ENCODING, ss->pbCertEncoded, ss->cbCertEncoded,
                                               CERT_STORE_ADD_ALWAYS, &c1) && c1 != NULL,
              "CertAddEncodedCertificateToStore 1");
        if (c1) {
            static const WCHAR kName1[] = L"Hunt73Friendly1";
            static const WCHAR kName2[] = L"Hunt73Friendly2_Updated";
            CRYPT_DATA_BLOB b1 = { (DWORD)sizeof(kName1), (BYTE *)kName1 };
            CRYPT_DATA_BLOB b2 = { (DWORD)sizeof(kName2), (BYTE *)kName2 };
            CRYPT_DATA_BLOB empty = { 0, NULL };
            CHECK(CertSetCertificateContextProperty(c1, CERT_FRIENDLY_NAME_PROP_ID, 0, &b1), "prop_set insert");
            CHECK(CertSetCertificateContextProperty(c1, CERT_FRIENDLY_NAME_PROP_ID, 0, &b2), "prop_set update");
            CHECK(CertSetCertificateContextProperty(c1, CERT_ARCHIVED_PROP_ID, 0, &empty), "prop_set archived");

            /* Trigger store_try_add olds collection with REPLACE_EXISTING_INHERIT_PROPERTIES */
            PCCERT_CONTEXT c2 = NULL;
            CHECK(CertAddCertificateContextToStore(hStore, ss, CERT_STORE_ADD_REPLACE_EXISTING_INHERIT_PROPERTIES, &c2) && c2 != NULL,
                  "CertAddCertificateContextToStore REPLACE_INHERIT");
            if (c2) {
                DWORD cb = 0;
                CHECK(CertGetCertificateContextProperty(c2, CERT_FRIENDLY_NAME_PROP_ID, NULL, &cb) && cb == sizeof(kName2),
                      "inherited prop cb=%lu", (unsigned long)cb);
                CHECK(CertGetCertificateContextProperty(c2, CERT_ARCHIVED_PROP_ID, NULL, &cb),
                      "inherited archived prop");
                CertFreeCertificateContext(c2);
            }
            CertFreeCertificateContext(c1);
        }
        /* Close store to exercise cert_idx_detach_all_locked */
        CHECK(CertCloseStore(hStore, 0) == TRUE, "CertCloseStore");
    }
    CertFreeCertificateContext(ss);
}

/* ---- 8. d3dkmt resource create (try_make_shared before map probe) ---- */
typedef struct { UINT hAdapter; LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecise; } KMT_ADAPTERINFO_T;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO_T Adapters[16]; } KMT_ENUMADAPTERS_T;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER_T;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags, hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE_T;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE_T;
typedef struct {
    UINT hAllocation;
    const void *pSystemMem;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT VidPnSourceId;
    UINT Flags;
} KMT_ALLOCINFO_T;
typedef struct {
    UINT hDevice;
    UINT hResource;
    UINT hGlobalShare;
    const void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    const void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT NumAllocations;
    KMT_ALLOCINFO_T *pAllocationInfo;
    UINT Flags;
    HANDLE hPrivateRuntimeResourceHandle;
} KMT_CREATEALLOC_T;
typedef struct {
    UINT hDevice;
    UINT hResource;
    const UINT *phAllocationList;
    UINT AllocationCount;
} KMT_DESTROYALLOC_T;

static void test_d3dkmt_resource_create(void)
{
    HMODULE hgdi = LoadLibraryA("gdi32.dll");
    CHECK(hgdi != NULL, "LoadLibraryA(gdi32.dll)");
    if (!hgdi) return;

    typedef LONG (WINAPI *pfn_enum)(KMT_ENUMADAPTERS_T *);
    typedef LONG (WINAPI *pfn_close)(const KMT_CLOSEADAPTER_T *);
    typedef LONG (WINAPI *pfn_cdev)(KMT_CREATEDEVICE_T *);
    typedef LONG (WINAPI *pfn_ddev)(const KMT_DESTROYDEVICE_T *);
    typedef LONG (WINAPI *pfn_calloc)(KMT_CREATEALLOC_T *);
    typedef LONG (WINAPI *pfn_dalloc)(const KMT_DESTROYALLOC_T *);

    pfn_enum   fnEnum   = (pfn_enum)GetProcAddress(hgdi, "D3DKMTEnumAdapters");
    pfn_close  fnClose  = (pfn_close)GetProcAddress(hgdi, "D3DKMTCloseAdapter");
    pfn_cdev   fnCDev   = (pfn_cdev)GetProcAddress(hgdi, "D3DKMTCreateDevice");
    pfn_ddev   fnDDev   = (pfn_ddev)GetProcAddress(hgdi, "D3DKMTDestroyDevice");
    pfn_calloc fnCAlloc = (pfn_calloc)GetProcAddress(hgdi, "D3DKMTCreateAllocation");
    pfn_dalloc fnDAlloc = (pfn_dalloc)GetProcAddress(hgdi, "D3DKMTDestroyAllocation");
    CHECK(fnEnum && fnClose && fnCDev && fnDDev && fnCAlloc && fnDAlloc, "D3DKMT exports resolved");
    if (!fnEnum || !fnClose || !fnCDev || !fnDDev || !fnCAlloc || !fnDAlloc) { FreeLibrary(hgdi); return; }

    KMT_ENUMADAPTERS_T ea;
    memset(&ea, 0, sizeof(ea));
    LONG st = fnEnum(&ea);
    CHECK(st == ST_SUCCESS && ea.NumAdapters > 0, "D3DKMTEnumAdapters st=0x%08lx n=%lu",
          (unsigned long)st, (unsigned long)ea.NumAdapters);
    if (st != ST_SUCCESS || ea.NumAdapters == 0) { FreeLibrary(hgdi); return; }

    KMT_CREATEDEVICE_T cd;
    memset(&cd, 0, sizeof(cd));
    cd.hAdapter = ea.Adapters[0].hAdapter;
    st = fnCDev(&cd);
    CHECK(st == ST_SUCCESS && cd.hDevice != 0, "D3DKMTCreateDevice st=0x%08lx dev=0x%x",
          (unsigned long)st, cd.hDevice);
    if (st == ST_SUCCESS && cd.hDevice) {
        /* Local resource (Flags = 1: CreateResource) */
        BYTE drv_data[16] = { 1, 2, 3, 4 };
        KMT_ALLOCINFO_T ai;
        memset(&ai, 0, sizeof(ai));
        ai.pPrivateDriverData = drv_data;
        ai.PrivateDriverDataSize = sizeof(drv_data);

        KMT_CREATEALLOC_T ca;
        memset(&ca, 0, sizeof(ca));
        ca.hDevice = cd.hDevice;
        ca.NumAllocations = 1;
        ca.pAllocationInfo = &ai;
        ca.Flags = 1u; /* CreateResource */
        st = fnCAlloc(&ca);
        CHECK(st == ST_SUCCESS && ca.hResource != 0 && ai.hAllocation != 0,
              "D3DKMTCreateAllocation(CreateResource) st=0x%08lx res=0x%x alloc=0x%x",
              (unsigned long)st, ca.hResource, ai.hAllocation);
        if (st == ST_SUCCESS && ca.hResource) {
            KMT_DESTROYALLOC_T da = { cd.hDevice, ca.hResource, NULL, 0 };
            CHECK(fnDAlloc(&da) == ST_SUCCESS, "D3DKMTDestroyAllocation(local)");
        }

        /* Shared resource (Flags = 3: CreateResource | CreateShared -> hits global_resources + resources) */
        memset(&ai, 0, sizeof(ai));
        ai.pPrivateDriverData = drv_data;
        ai.PrivateDriverDataSize = sizeof(drv_data);
        memset(&ca, 0, sizeof(ca));
        ca.hDevice = cd.hDevice;
        ca.NumAllocations = 1;
        ca.pAllocationInfo = &ai;
        ca.Flags = 3u; /* CreateResource | CreateShared */
        st = fnCAlloc(&ca);
        CHECK(st == ST_SUCCESS && ca.hResource != 0 && ca.hGlobalShare != 0 && ai.hAllocation != 0,
              "D3DKMTCreateAllocation(CreateShared) st=0x%08lx res=0x%x global=0x%x",
              (unsigned long)st, ca.hResource, ca.hGlobalShare);
        if (st == ST_SUCCESS && ca.hResource) {
            KMT_DESTROYALLOC_T da = { cd.hDevice, ca.hResource, NULL, 0 };
            CHECK(fnDAlloc(&da) == ST_SUCCESS, "D3DKMTDestroyAllocation(shared)");
        }

        KMT_DESTROYDEVICE_T dd = { cd.hDevice };
        fnDDev(&dd);
    }
    for (ULONG i = 0; i < ea.NumAdapters && i < 16; i++) {
        KMT_CLOSEADAPTER_T cl = { ea.Adapters[i].hAdapter };
        fnClose(&cl);
    }
    FreeLibrary(hgdi);
}

int main(void)
{
    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    g_noaccess_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    DWORD old = 0;
    CHECK(g_ro_page != NULL && VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old), "setup RO page");
    CHECK(g_noaccess_page != NULL, "setup NOACCESS page");
    if (!g_ro_page || !g_noaccess_page) return 1;

    test_samlib_ro_rollback();
    test_msv1_0_call_package();
    test_resutils_large_table();
    test_proton_dos_file_name();
    test_schannel_empty_cache();
    test_user32_wallpaper();
    test_crypt32_prop_set();
    test_d3dkmt_resource_create();

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_noaccess_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H73_P0_AV_STL_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H73_P0_AV_STL_1440 OK (%d checks)\n", g_checks);
    return 0;
}
