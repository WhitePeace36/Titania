/*
 * Regression test for Phase 2 i386/x64 struct-packing & alignment ABI fixes (w1440):
 *   1. MPR_IPINIP_INTERFACE_0 (532B, Guid@516 both arches) — mprapi.dll Create/Enum/Delete/Free
 *   2. USER_ALL_INFORMATION (i386 196B / x64 316B, pack(4)) — samlib.dll SamQueryInformationUser(21)
 *   3. FILE_IN_CABINET_INFO_W (i386 538B / x64 544B), FILE_IN_CABINET_INFO_A (i386 278B / x64 288B),
 *      SP_INF_INFORMATION (i386 9B / x64 12B) — setupapi.dll SetupIterateCabinetW/A & SetupGetInfInformationW/A
 *   4. FILE_IN_CABINET_INFO_W in advpack.dll — ExtractFilesW
 *   5. WAVEFORMATEX (18B, pack(1) both arches) — kernel32.dll Beep
 */
#include <windows.h>
#include <mprapi.h>
#include <subauth.h>
#include <setupapi.h>
#include <mmeapi.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- Compile-time ABI checks against real MinGW SDK headers ---- */
#ifdef _WIN64
#define IS_64 1
#else
#define IS_64 0
#endif

_Static_assert(sizeof(MPR_IPINIP_INTERFACE_0) == 532, "MPR_IPINIP_INTERFACE_0 size");
_Static_assert(offsetof(MPR_IPINIP_INTERFACE_0, wszFriendlyName) == 0, "MPR_IPINIP_INTERFACE_0 wszFriendlyName");
_Static_assert(offsetof(MPR_IPINIP_INTERFACE_0, Guid) == 516, "MPR_IPINIP_INTERFACE_0 Guid");

_Static_assert(sizeof(USER_ALL_INFORMATION) == (IS_64 ? 316 : 196), "USER_ALL_INFORMATION size");
_Static_assert(offsetof(USER_ALL_INFORMATION, UserName) == 48, "USER_ALL_INFORMATION UserName");
_Static_assert(offsetof(USER_ALL_INFORMATION, SecurityDescriptor) == (IS_64 ? 256 : 152), "USER_ALL_INFORMATION SecurityDescriptor");
_Static_assert(offsetof(USER_ALL_INFORMATION, UserId) == (IS_64 ? 272 : 160), "USER_ALL_INFORMATION UserId");
_Static_assert(offsetof(USER_ALL_INFORMATION, LogonHours) == (IS_64 ? 288 : 176), "USER_ALL_INFORMATION LogonHours");
_Static_assert(offsetof(USER_ALL_INFORMATION, BadPasswordCount) == (IS_64 ? 304 : 184), "USER_ALL_INFORMATION BadPasswordCount");
_Static_assert(offsetof(USER_ALL_INFORMATION, PrivateDataSensitive) == (IS_64 ? 315 : 195), "USER_ALL_INFORMATION PrivateDataSensitive");

_Static_assert(sizeof(FILE_IN_CABINET_INFO_W) == (IS_64 ? 544 : 538), "FILE_IN_CABINET_INFO_W size");
_Static_assert(offsetof(FILE_IN_CABINET_INFO_W, FileSize) == (IS_64 ? 8 : 4), "FILE_IN_CABINET_INFO_W FileSize");
_Static_assert(offsetof(FILE_IN_CABINET_INFO_W, DosDate) == (IS_64 ? 16 : 12), "FILE_IN_CABINET_INFO_W DosDate");
_Static_assert(offsetof(FILE_IN_CABINET_INFO_W, FullTargetName) == (IS_64 ? 22 : 18), "FILE_IN_CABINET_INFO_W FullTargetName");

_Static_assert(sizeof(FILE_IN_CABINET_INFO_A) == (IS_64 ? 288 : 278), "FILE_IN_CABINET_INFO_A size");
_Static_assert(offsetof(FILE_IN_CABINET_INFO_A, FileSize) == (IS_64 ? 8 : 4), "FILE_IN_CABINET_INFO_A FileSize");
_Static_assert(offsetof(FILE_IN_CABINET_INFO_A, DosDate) == (IS_64 ? 16 : 12), "FILE_IN_CABINET_INFO_A DosDate");
_Static_assert(offsetof(FILE_IN_CABINET_INFO_A, FullTargetName) == (IS_64 ? 22 : 18), "FILE_IN_CABINET_INFO_A FullTargetName");

_Static_assert(sizeof(SP_INF_INFORMATION) == (IS_64 ? 12 : 9), "SP_INF_INFORMATION size");
_Static_assert(offsetof(SP_INF_INFORMATION, InfCount) == 4, "SP_INF_INFORMATION InfCount");
_Static_assert(offsetof(SP_INF_INFORMATION, VersionData) == 8, "SP_INF_INFORMATION VersionData");

_Static_assert(sizeof(WAVEFORMATEX) == 18, "WAVEFORMATEX size");
_Static_assert(offsetof(WAVEFORMATEX, nSamplesPerSec) == 4, "WAVEFORMATEX nSamplesPerSec");
_Static_assert(offsetof(WAVEFORMATEX, cbSize) == 16, "WAVEFORMATEX cbSize");

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

/* ---- 1. MPR_IPINIP_INTERFACE_0 stride & GUID round-trip ---- */
static void test_mpr_ipinip(void)
{
    HMODULE h = LoadLibraryW(L"mprapi.dll");
    CHECK(h != NULL, "LoadLibraryW(mprapi.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *pCreate_t)(PWCHAR, PMPR_IPINIP_INTERFACE_0);
    typedef DWORD (WINAPI *pEnum_t)(PWCHAR, LPBYTE *, LPDWORD);
    typedef DWORD (WINAPI *pDelete_t)(PWCHAR, GUID *);
    typedef DWORD (WINAPI *pFree_t)(LPVOID);

    pCreate_t fnCreate = (pCreate_t)(void *)GetProcAddress(h, "MprSetupIpInIpInterfaceFriendlyNameCreate");
    pEnum_t   fnEnum   = (pEnum_t)(void *)GetProcAddress(h, "MprSetupIpInIpInterfaceFriendlyNameEnum");
    pDelete_t fnDelete = (pDelete_t)(void *)GetProcAddress(h, "MprSetupIpInIpInterfaceFriendlyNameDelete");
    pFree_t   fnFree   = (pFree_t)(void *)GetProcAddress(h, "MprSetupIpInIpInterfaceFriendlyNameFree");
    CHECK(fnCreate && fnEnum && fnDelete && fnFree, "mprapi friendly-name exports present");
    if (!fnCreate || !fnEnum || !fnDelete || !fnFree) { FreeLibrary(h); return; }

    /* NULL / invalid pointer checks */
    CHECK(fnCreate(NULL, NULL) == ERROR_INVALID_PARAMETER, "Create(NULL, NULL) fails");
    CHECK(fnDelete(NULL, NULL) == ERROR_INVALID_PARAMETER, "Delete(NULL, NULL) fails");

    MPR_IPINIP_INTERFACE_0 e1, e2;
    memset(&e1, 0, sizeof(e1));
    memset(&e2, 0, sizeof(e2));
    wcscpy(e1.wszFriendlyName, L"TunnelAlpha");
    e1.Guid.Data1 = 0x11223344u;
    e1.Guid.Data2 = 0x5566u;
    e1.Guid.Data3 = 0x7788u;
    for (int i = 0; i < 8; i++) e1.Guid.Data4[i] = (BYTE)(0xA0 + i);

    wcscpy(e2.wszFriendlyName, L"TunnelBeta");
    e2.Guid.Data1 = 0xCAFEBABEu;
    e2.Guid.Data2 = 0x1357u;
    e2.Guid.Data3 = 0x2468u;
    for (int i = 0; i < 8; i++) e2.Guid.Data4[i] = (BYTE)(0xD0 + i);

    CHECK(fnCreate(NULL, &e1) == NO_ERROR, "Create e1");
    CHECK(fnCreate(NULL, &e2) == NO_ERROR, "Create e2");

    LPBYTE buf = NULL;
    DWORD cnt = 0;
    CHECK(fnEnum(NULL, &buf, &cnt) == NO_ERROR && cnt == 2 && buf != NULL, "Enum returned 2 entries (cnt=%lu)", cnt);
    if (buf && cnt == 2) {
        const MPR_IPINIP_INTERFACE_0 *arr = (const MPR_IPINIP_INTERFACE_0 *)buf;
        CHECK(wcscmp(arr[0].wszFriendlyName, L"TunnelAlpha") == 0, "arr[0].wszFriendlyName");
        CHECK(memcmp(&arr[0].Guid, &e1.Guid, sizeof(GUID)) == 0, "arr[0].Guid exact match at offset 516");
        CHECK(wcscmp(arr[1].wszFriendlyName, L"TunnelBeta") == 0, "arr[1].wszFriendlyName at 532B stride");
        CHECK(memcmp(&arr[1].Guid, &e2.Guid, sizeof(GUID)) == 0, "arr[1].Guid exact match at 532B stride");
        fnFree(buf);
    }

    /* Update e1 by matching GUID */
    wcscpy(e1.wszFriendlyName, L"TunnelAlphaV2");
    CHECK(fnCreate(NULL, &e1) == NO_ERROR, "Update e1 by GUID");

    /* Delete e2 by GUID, verify only updated e1 remains */
    CHECK(fnDelete(NULL, &e2.Guid) == NO_ERROR, "Delete e2 by GUID");
    buf = NULL; cnt = 0;
    CHECK(fnEnum(NULL, &buf, &cnt) == NO_ERROR && cnt == 1 && buf != NULL, "Enum after delete returned 1 (cnt=%lu)", cnt);
    if (buf && cnt == 1) {
        const MPR_IPINIP_INTERFACE_0 *arr = (const MPR_IPINIP_INTERFACE_0 *)buf;
        CHECK(wcscmp(arr[0].wszFriendlyName, L"TunnelAlphaV2") == 0, "arr[0] updated name");
        CHECK(memcmp(&arr[0].Guid, &e1.Guid, sizeof(GUID)) == 0, "arr[0] GUID still matches");
        fnFree(buf);
    }
    CHECK(fnDelete(NULL, &e1.Guid) == NO_ERROR, "Cleanup e1");
    FreeLibrary(h);
}

/* ---- 2. USER_ALL_INFORMATION pack(4) ABI ---- */
typedef struct {
    ULONG RelativeId;
    UNICODE_STRING Name;
} SAM_RID_ENUM_SDK_;

static void test_samlib_user_all(void)
{
    HMODULE h = LoadLibraryW(L"samlib.dll");
    CHECK(h != NULL, "LoadLibraryW(samlib.dll)");
    if (!h) return;

    typedef LONG (WINAPI *pSamConnect)(UNICODE_STRING *, HANDLE *, DWORD, void *);
    typedef LONG (WINAPI *pSamEnumDomains)(HANDLE, ULONG *, void **, ULONG, ULONG *);
    typedef LONG (WINAPI *pSamLookupDomain)(HANDLE, UNICODE_STRING *, void **);
    typedef LONG (WINAPI *pSamOpenDomain)(HANDLE, DWORD, void *, HANDLE *);
    typedef LONG (WINAPI *pSamCreateUser)(HANDLE, UNICODE_STRING *, DWORD, HANDLE *, ULONG *);
    typedef LONG (WINAPI *pSamQueryUser)(HANDLE, ULONG, void **);
    typedef LONG (WINAPI *pSamDeleteUser)(HANDLE);
    typedef LONG (WINAPI *pSamClose)(HANDLE);
    typedef LONG (WINAPI *pSamFree)(void *);

    pSamConnect fnConnect = (pSamConnect)(void *)GetProcAddress(h, "SamConnect");
    pSamEnumDomains fnEnumDom = (pSamEnumDomains)(void *)GetProcAddress(h, "SamEnumerateDomainsInSamServer");
    pSamLookupDomain fnLookupDom = (pSamLookupDomain)(void *)GetProcAddress(h, "SamLookupDomainInSamServer");
    pSamOpenDomain fnOpenDom = (pSamOpenDomain)(void *)GetProcAddress(h, "SamOpenDomain");
    pSamCreateUser fnCreateUser = (pSamCreateUser)(void *)GetProcAddress(h, "SamCreateUserInDomain");
    pSamQueryUser fnQueryUser = (pSamQueryUser)(void *)GetProcAddress(h, "SamQueryInformationUser");
    pSamDeleteUser fnDeleteUser = (pSamDeleteUser)(void *)GetProcAddress(h, "SamDeleteUser");
    pSamClose fnClose = (pSamClose)(void *)GetProcAddress(h, "SamCloseHandle");
    pSamFree fnFree = (pSamFree)(void *)GetProcAddress(h, "SamFreeMemory");

    HANDLE hSrv = NULL, hDom = NULL, hUser = NULL;
    CHECK(fnConnect(NULL, &hSrv, 0x000F003F, NULL) == 0 && hSrv, "SamConnect");
    ULONG ctx = 0, cnt = 0; void *domBuf = NULL, *domSid = NULL;
    CHECK(fnEnumDom(hSrv, &ctx, &domBuf, 0xFFFFFFFF, &cnt) == 0 && cnt >= 1 && domBuf, "SamEnumerateDomains");
    if (domBuf) {
        SAM_RID_ENUM_SDK_ *doms = (SAM_RID_ENUM_SDK_ *)domBuf;
        CHECK(fnLookupDom(hSrv, &doms[0].Name, &domSid) == 0 && domSid, "SamLookupDomain");
        if (domSid) {
            CHECK(fnOpenDom(hSrv, 0x000F07FF, domSid, &hDom) == 0 && hDom, "SamOpenDomain");
            fnFree(domSid);
        }
        fnFree(domBuf);
    }
    if (hDom) {
        WCHAR uname[] = L"PackSib1440User";
        UNICODE_STRING u = { (USHORT)(wcslen(uname) * 2), (USHORT)((wcslen(uname) + 1) * 2), uname };
        ULONG rid = 0;
        CHECK(fnCreateUser(hDom, &u, 0x000F07FF, &hUser, &rid) == 0 && hUser && rid >= 1001, "SamCreateUserInDomain");
        if (hUser) {
            void *uinfo = NULL;
            CHECK(fnQueryUser(hUser, 21 /* UserAllInformation */, &uinfo) == 0 && uinfo, "SamQueryInformationUser(21)");
            if (uinfo) {
                USER_ALL_INFORMATION *ua = (USER_ALL_INFORMATION *)uinfo;
                CHECK(ua->UserId == rid, "USER_ALL_INFORMATION.UserId=%lu expected %lu", ua->UserId, rid);
                CHECK(ua->PrimaryGroupId == 513, "USER_ALL_INFORMATION.PrimaryGroupId=%lu expected 513", ua->PrimaryGroupId);
                CHECK(ua->WhichFields == 0x00FFFFFFu, "USER_ALL_INFORMATION.WhichFields=0x%lx", ua->WhichFields);
                CHECK(ua->PasswordExpired == FALSE && ua->PrivateDataSensitive == FALSE,
                      "USER_ALL_INFORMATION trailing booleans");
                CHECK(ua->UserName.Buffer != NULL && ua->UserName.Length == wcslen(uname) * 2 &&
                      memcmp(ua->UserName.Buffer, uname, ua->UserName.Length) == 0,
                      "USER_ALL_INFORMATION.UserName matches");
                CHECK((const BYTE *)ua->UserName.Buffer >= (const BYTE *)ua + sizeof(USER_ALL_INFORMATION),
                      "USER_ALL_INFORMATION string buffer after packed sizeof(%zu)", sizeof(USER_ALL_INFORMATION));
                fnFree(uinfo);
            }
            CHECK(fnDeleteUser(hUser) == 0, "SamDeleteUser");
        }
        fnClose(hDom);
    }
    if (hSrv) fnClose(hSrv);
    FreeLibrary(h);
}

/* ---- 3 & 4. setupapi SP_INF_INFORMATION, FILE_IN_CABINET_INFO_W/A, and advpack ExtractFilesW ---- */
static size_t make_cab(BYTE *out, const char *const *names, const char *const *datas, int n)
{
    size_t hdr = 36, fold = 8, files = 0, total = 0;
    for (int i = 0; i < n; i++) { files += 16 + strlen(names[i]) + 1; total += strlen(datas[i]); }
    size_t data_off = hdr + fold + files, size = data_off + 8 + total;
    memset(out, 0, size);
    BYTE *p = out;
    memcpy(p, "MSCF", 4);
    *(DWORD *)(p + 8) = (DWORD)size;
    *(DWORD *)(p + 16) = (DWORD)(hdr + fold);
    p[24] = 3; p[25] = 1;
    *(WORD *)(p + 26) = 1; *(WORD *)(p + 28) = (WORD)n; *(WORD *)(p + 32) = 0x1234;
    p += hdr;
    *(DWORD *)p = (DWORD)data_off; *(WORD *)(p + 4) = 1; *(WORD *)(p + 6) = 0;
    p += fold;
    DWORD off = 0;
    for (int i = 0; i < n; i++) {
        *(DWORD *)p = (DWORD)strlen(datas[i]); *(DWORD *)(p + 4) = off;
        *(WORD *)(p + 10) = 0x5A21; *(WORD *)(p + 12) = 0x6000; *(WORD *)(p + 14) = 0x20;
        strcpy((char *)p + 16, names[i]);
        off += (DWORD)strlen(datas[i]);
        p += 16 + strlen(names[i]) + 1;
    }
    *(WORD *)(p + 4) = (WORD)total; *(WORD *)(p + 6) = (WORD)total;
    p += 8;
    for (int i = 0; i < n; i++) { memcpy(p, datas[i], strlen(datas[i])); p += strlen(datas[i]); }
    return size;
}

typedef struct {
    WCHAR out_dir[MAX_PATH];
    int count;
    int bad;
} CabWTestCtx;

static UINT WINAPI cab_cb_w(PVOID ctx, UINT notif, UINT_PTR p1, UINT_PTR p2)
{
    (void)p2;
    CabWTestCtx *c = (CabWTestCtx *)ctx;
    if (notif == SPFILENOTIFY_FILEINCABINET) {
        FILE_IN_CABINET_INFO_W *fi = (FILE_IN_CABINET_INFO_W *)p1;
        if (fi->DosDate != 0x5A21 || fi->DosTime != 0x6000 || fi->DosAttribs != 0x20) c->bad++;
        if (wcscmp(fi->NameInCabinet, L"alpha.txt") == 0) {
            if (fi->FileSize != 5) c->bad++;
        } else if (wcscmp(fi->NameInCabinet, L"beta.txt") == 0) {
            if (fi->FileSize != 6) c->bad++;
        } else {
            c->bad++;
        }
        swprintf(fi->FullTargetName, MAX_PATH, L"%ls\\%ls", c->out_dir, fi->NameInCabinet);
        c->count++;
        return FILEOP_DOIT;
    }
    return 0;
}

typedef struct {
    char out_dir[MAX_PATH];
    int count;
    int bad;
} CabATestCtx;

static UINT WINAPI cab_cb_a(PVOID ctx, UINT notif, UINT_PTR p1, UINT_PTR p2)
{
    (void)p2;
    CabATestCtx *c = (CabATestCtx *)ctx;
    if (notif == SPFILENOTIFY_FILEINCABINET) {
        FILE_IN_CABINET_INFO_A *fi = (FILE_IN_CABINET_INFO_A *)p1;
        if (fi->DosDate != 0x5A21 || fi->DosTime != 0x6000 || fi->DosAttribs != 0x20) c->bad++;
        if (strcmp(fi->NameInCabinet, "alpha.txt") == 0) {
            if (fi->FileSize != 5) c->bad++;
        } else if (strcmp(fi->NameInCabinet, "beta.txt") == 0) {
            if (fi->FileSize != 6) c->bad++;
        } else {
            c->bad++;
        }
        snprintf(fi->FullTargetName, MAX_PATH, "%s\\%s", c->out_dir, fi->NameInCabinet);
        c->count++;
        return FILEOP_DOIT;
    }
    return 0;
}

static int read_file_exact(const WCHAR *path, const char *expected)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    char buf[64];
    DWORD n = 0;
    BOOL ok = ReadFile(h, buf, sizeof(buf) - 1, &n, NULL);
    CloseHandle(h);
    if (!ok) return 0;
    buf[n] = 0;
    return strcmp(buf, expected) == 0;
}

static void test_setupapi_and_advpack(void)
{
    HMODULE hSetup = LoadLibraryW(L"setupapi.dll");
    HMODULE hAdv   = LoadLibraryW(L"advpack.dll");
    CHECK(hSetup != NULL && hAdv != NULL, "LoadLibraryW(setupapi.dll & advpack.dll)");
    if (!hSetup || !hAdv) return;

    typedef BOOL (WINAPI *pGetInfInfoW)(LPCVOID, DWORD, PSP_INF_INFORMATION, DWORD, PDWORD);
    typedef BOOL (WINAPI *pGetInfInfoA)(LPCVOID, DWORD, PSP_INF_INFORMATION, DWORD, PDWORD);
    typedef BOOL (WINAPI *pQueryInfFileW)(PSP_INF_INFORMATION, UINT, PWSTR, DWORD, PDWORD);
    typedef BOOL (WINAPI *pIterCabW)(PCWSTR, DWORD, PSP_FILE_CALLBACK_W, PVOID);
    typedef BOOL (WINAPI *pIterCabA)(PCSTR, DWORD, PSP_FILE_CALLBACK_A, PVOID);
    typedef HRESULT (WINAPI *pExtractFilesW)(LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPVOID, DWORD);

    pGetInfInfoW   fnGetInfInfoW  = (pGetInfInfoW)(void *)GetProcAddress(hSetup, "SetupGetInfInformationW");
    pGetInfInfoA   fnGetInfInfoA  = (pGetInfInfoA)(void *)GetProcAddress(hSetup, "SetupGetInfInformationA");
    pQueryInfFileW fnQueryInfFile = (pQueryInfFileW)(void *)GetProcAddress(hSetup, "SetupQueryInfFileInformationW");
    pIterCabW      fnIterCabW     = (pIterCabW)(void *)GetProcAddress(hSetup, "SetupIterateCabinetW");
    pIterCabA      fnIterCabA     = (pIterCabA)(void *)GetProcAddress(hSetup, "SetupIterateCabinetA");
    pExtractFilesW fnExtractW     = (pExtractFilesW)(void *)GetProcAddress(hAdv, "ExtractFilesW");
    CHECK(fnGetInfInfoW && fnGetInfInfoA && fnQueryInfFile && fnIterCabW && fnIterCabA && fnExtractW,
          "setupapi & advpack exports present");
    if (!fnGetInfInfoW || !fnGetInfInfoA || !fnQueryInfFile || !fnIterCabW || !fnIterCabA || !fnExtractW) return;

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], dir_w[MAX_PATH], dir_a[MAX_PATH], dir_adv[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%lsp2_pack_1440_%lu", tmp, GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    swprintf(dir_w, MAX_PATH, L"%ls\\w", dir); CreateDirectoryW(dir_w, NULL);
    swprintf(dir_a, MAX_PATH, L"%ls\\a", dir); CreateDirectoryW(dir_a, NULL);
    swprintf(dir_adv, MAX_PATH, L"%ls\\adv", dir); CreateDirectoryW(dir_adv, NULL);

    /* SP_INF_INFORMATION test (including unaligned +1 buffer) */
    WCHAR inf_path[MAX_PATH];
    swprintf(inf_path, MAX_PATH, L"%ls\\test.inf", dir);
    {
        const char inf_txt[] = "[Version]\r\nSignature=\"$Windows NT$\"\r\nDriverVer=01/01/2025,1.0.0.0\r\n";
        HANDLE hf = CreateFileW(inf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        DWORD wr = 0;
        CHECK(hf != INVALID_HANDLE_VALUE && WriteFile(hf, inf_txt, (DWORD)(sizeof(inf_txt) - 1), &wr, NULL), "write test.inf");
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    }

    DWORD req = 0;
    CHECK(fnGetInfInfoW(inf_path, INFINFO_INF_NAME_IS_ABSOLUTE, NULL, 0, &req) && req >= sizeof(SP_INF_INFORMATION),
          "SetupGetInfInformationW size query (req=%lu)", req);
    if (req >= sizeof(SP_INF_INFORMATION)) {
        BYTE *raw = (BYTE *)calloc(1, req + 4);
        SP_INF_INFORMATION *unaligned = (SP_INF_INFORMATION *)(raw + 1);
        CHECK(fnGetInfInfoW(inf_path, INFINFO_INF_NAME_IS_ABSOLUTE, unaligned, req, &req),
              "SetupGetInfInformationW into unaligned buffer");
        DWORD style = 0, icnt = 0;
        memcpy(&style, (const BYTE *)unaligned + offsetof(SP_INF_INFORMATION, InfStyle), 4);
        memcpy(&icnt, (const BYTE *)unaligned + offsetof(SP_INF_INFORMATION, InfCount), 4);
        CHECK(style == INF_STYLE_WIN4 && icnt == 1, "SP_INF_INFORMATION style=%lu count=%lu", style, icnt);
        WCHAR qpath[MAX_PATH] = { 0 };
        DWORD qreq = 0;
        CHECK(fnQueryInfFile(unaligned, 0, qpath, MAX_PATH, &qreq) && wcsstr(qpath, L"test.inf") != NULL,
              "SetupQueryInfFileInformationW on unaligned SP_INF_INFORMATION");
        free(raw);
    }

    /* CAB creation + SetupIterateCabinetW, SetupIterateCabinetA, advpack ExtractFilesW */
    WCHAR cab_w[MAX_PATH];
    char cab_a[MAX_PATH], dir_a_ansi[MAX_PATH];
    swprintf(cab_w, MAX_PATH, L"%ls\\pack.cab", dir);
    WideCharToMultiByte(CP_ACP, 0, cab_w, -1, cab_a, MAX_PATH, NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, dir_a, -1, dir_a_ansi, MAX_PATH, NULL, NULL);
    {
        static const char *const names[2] = { "alpha.txt", "beta.txt" };
        static const char *const datas[2] = { "hello", "world!" };
        BYTE cab_buf[1024];
        size_t cab_sz = make_cab(cab_buf, names, datas, 2);
        HANDLE hf = CreateFileW(cab_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        DWORD wr = 0;
        CHECK(hf != INVALID_HANDLE_VALUE && WriteFile(hf, cab_buf, (DWORD)cab_sz, &wr, NULL) && wr == cab_sz, "write pack.cab");
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    }

    CabWTestCtx cw;
    memset(&cw, 0, sizeof(cw));
    wcscpy(cw.out_dir, dir_w);
    CHECK(fnIterCabW(cab_w, 0, cab_cb_w, &cw) && cw.count == 2 && cw.bad == 0,
          "SetupIterateCabinetW count=%d bad=%d", cw.count, cw.bad);
    {
        WCHAR p1[MAX_PATH], p2[MAX_PATH];
        swprintf(p1, MAX_PATH, L"%ls\\alpha.txt", dir_w);
        swprintf(p2, MAX_PATH, L"%ls\\beta.txt", dir_w);
        CHECK(read_file_exact(p1, "hello") && read_file_exact(p2, "world!"), "SetupIterateCabinetW extracted contents");
    }

    CabATestCtx ca;
    memset(&ca, 0, sizeof(ca));
    strcpy(ca.out_dir, dir_a_ansi);
    CHECK(fnIterCabA(cab_a, 0, cab_cb_a, &ca) && ca.count == 2 && ca.bad == 0,
          "SetupIterateCabinetA count=%d bad=%d", ca.count, ca.bad);
    {
        WCHAR p1[MAX_PATH], p2[MAX_PATH];
        swprintf(p1, MAX_PATH, L"%ls\\alpha.txt", dir_a);
        swprintf(p2, MAX_PATH, L"%ls\\beta.txt", dir_a);
        CHECK(read_file_exact(p1, "hello") && read_file_exact(p2, "world!"), "SetupIterateCabinetA extracted contents");
    }

    HRESULT hr = fnExtractW(cab_w, dir_adv, 0, NULL, NULL, 0);
    CHECK(SUCCEEDED(hr), "advpack ExtractFilesW hr=0x%08lx", (unsigned long)hr);
    {
        WCHAR p1[MAX_PATH], p2[MAX_PATH];
        swprintf(p1, MAX_PATH, L"%ls\\alpha.txt", dir_adv);
        swprintf(p2, MAX_PATH, L"%ls\\beta.txt", dir_adv);
        CHECK(read_file_exact(p1, "hello") && read_file_exact(p2, "world!"), "advpack ExtractFilesW extracted contents");
    }

    FreeLibrary(hAdv);
    FreeLibrary(hSetup);
}

/* ---- 5. WAVEFORMATEX pack(1) via Beep ---- */
static void test_beep_waveformatex(void)
{
    SetLastError(0);
    CHECK(!Beep(10, 10) && GetLastError() == ERROR_INVALID_PARAMETER, "Beep rejects freq < 37");
    CHECK(Beep(440, 10), "Beep(440, 10) succeeds with 18-byte WAVEFORMATEX");
}

int main(void)
{
    test_mpr_ipinip();
    test_samlib_user_all();
    test_setupapi_and_advpack();
    test_beep_waveformatex();
    if (g_failures == 0) {
        printf("TEST_P2_I386_PACK_SIBS_1440 OK\n");
        return 0;
    }
    printf("TEST_P2_I386_PACK_SIBS_1440 FAILED (%d failures)\n", g_failures);
    return 1;
}
