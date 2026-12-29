/*
 * Bug Hunt 31 regression test (w1440-h31-sec-rpc-appm):
 *   1. ntdll_sec_ext.cpp (H31-NFP-04): tt_poke rollback on RtlAllocateAndInitializeSid,
 *      RtlDefaultNpAcl, RtlConvertToAutoInheritSecurityObject, RtlConvertSidToUnicodeString,
 *      RtlCopySecurityDescriptor, RtlCreateAndSetSD, RtlCreateUserSecurityObject,
 *      RtlNewInstanceSecurityObject, and RtlSetSecurityObjectEx (no old_sd UAF/leak).
 *   2. kernelbase_appmodel_ext.cpp (H31-NFP-04): tt_poke rollback on
 *      AppContainerDeriveSidFromMoniker, AppContainerLookupMoniker,
 *      AppContainerLookupDisplayNameMrtReference, AppXGetPackageSid,
 *      AppXLookupMoniker, AppXLookupDisplayName.
 *   3. ws2_32.cpp (H31-NHS-06): AF_UNIX long-path (>108 bytes) dirfd open via tt_open_eintr.
 *   4. rasapi32_pbk.cpp (H31-NHS-08): RasEnumEntriesW default phonebook lookup via
 *      SHGetKnownFolderPath + CoTaskMemFree and >260-char explicit phonebook path.
 *   5. crypto.cpp (H31-NHS-05, H31-NHS-08): CPSetKeyParam(KP_X, NULL) parity and
 *      SslProtectSessionTicket / SslUnprotectSessionTicket NTE_BUFFER_TOO_SMALL vs
 *      NTE_INVALID_PARAMETER separation on read-only/noaccess output buffers.
 *   6. dsound.cpp (H31-MIS-08): Buffer::QueryInterface, Buffer::GetObjectInPath,
 *      BufferConfig::QueryInterface / GetClassID, BufferConfigDmObj::QueryInterface
 *      probed out/iid pointers with zero COM refcount leaks.
 *   7. wic_meta.cpp (H31-GFX-07 + sibling QI sweep): MetaReader, EnumItems, EnumStrings,
 *      QueryReader, BlockReader, QueryWriter, MetadataReaderInfo, MetadataWriterInfo
 *      QueryInterface & getter/creator output probes + refcount rollback.
 *   8. ndr_ext.cpp & rpc_rt.cpp (H31-NHS-01): NdrContextHandleSize, NDRCContextMarshall,
 *      NDRCContextUnmarshall, NdrClientContextMarshall, NdrClientContextUnmarshall
 *      probing + tt_rpc_cctx_unmarshal rollback on read-only cctx.
 *   9. orpc.cpp (H31-NHS-07 / H31-CSW-08, H31-NHS-02): >4096 disconnected OIDs retain
 *      RPC_E_DISCONNECTED (no 4096 eviction) and exec_call SEH unwind in ReleaseTypeAttr
 *      releases call_itf cleanly without leaking COM references.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oaidl.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
    } \
} while (0)

static BYTE *g_ro_page = NULL;
static BYTE *g_na_page = NULL;

/* VEH helper for catching RpcRaiseException / SEH exceptions */
static jmp_buf g_veh_jmp;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (g_veh_armed) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c == 87u /* RPC_S_INVALID_ARG */ ||
            c == 1783u /* RPC_X_BAD_STUB_DATA */ ||
            c == 1775u /* RPC_X_SS_IN_NULL_CONTEXT */ ||
            c == 1779u /* RPC_X_SS_CANNOT_GET_CALL_HANDLE */ ||
            c == 1702u /* RPC_S_INVALID_BINDING */ ||
            c == 0xE0001440u) {
            g_veh_code = c;
            g_veh_armed = 0;
            longjmp(g_veh_jmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define CATCH_RPC(code_var, stmt) do { \
    g_veh_code = 0; \
    if (setjmp(g_veh_jmp) == 0) { \
        g_veh_armed = 1; \
        stmt; \
        g_veh_armed = 0; \
    } \
    (code_var) = g_veh_code; \
} while (0)

/* ================================================================== 1. ntdll_sec_ext */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} UNICODE_STRING_T;

typedef struct {
    BYTE AceType;
    BYTE InheritFlags;
    BYTE AceFlags;
    ACCESS_MASK Mask;
    PSID *Sid;
} RTL_ACE_DATA_T;

static void test_ntdll_sec_ext(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll loaded");
    if (!nt) return;

    typedef NTSTATUS (WINAPI *pfn_AllocSid)(const BYTE *, BYTE, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, void **);
    typedef void *(WINAPI *pfn_FreeSid)(void *);
    typedef NTSTATUS (WINAPI *pfn_DefaultNpAcl)(PACL *);
    typedef NTSTATUS (WINAPI *pfn_ConvAuto)(void *, void *, void **, GUID *, BOOLEAN, GENERIC_MAPPING *);
    typedef NTSTATUS (WINAPI *pfn_ConvSidStr)(UNICODE_STRING_T *, const void *, BOOLEAN);
    typedef NTSTATUS (WINAPI *pfn_CopySD)(const void *, void *);
    typedef NTSTATUS (WINAPI *pfn_CreateAndSetSD)(const RTL_ACE_DATA_T *, ULONG, void *, void *, void **);
    typedef NTSTATUS (WINAPI *pfn_CreateUserSO)(const RTL_ACE_DATA_T *, ULONG, void *, void *, BOOLEAN, GENERIC_MAPPING *, void **);
    typedef NTSTATUS (WINAPI *pfn_NewInstSO)(BOOLEAN, BOOLEAN, const LUID *, LUID *, void *, void *, void **, BOOLEAN, HANDLE, GENERIC_MAPPING *);
    typedef NTSTATUS (WINAPI *pfn_SetSOEx)(DWORD, const void *, void **, ULONG, const GENERIC_MAPPING *, HANDLE);
    typedef BOOLEAN (WINAPI *pfn_FreeHeap)(HANDLE, ULONG, void *);
    typedef NTSTATUS (WINAPI *pfn_CreateSD)(void *, DWORD);
    typedef NTSTATUS (WINAPI *pfn_SetOwnerSD)(void *, void *, BOOLEAN);

    pfn_AllocSid fAllocSid = (pfn_AllocSid)(void *)GetProcAddress(nt, "RtlAllocateAndInitializeSid");
    pfn_FreeSid fFreeSid = (pfn_FreeSid)(void *)GetProcAddress(nt, "RtlFreeSid");
    pfn_DefaultNpAcl fDefaultNpAcl = (pfn_DefaultNpAcl)(void *)GetProcAddress(nt, "RtlDefaultNpAcl");
    pfn_ConvAuto fConvAuto = (pfn_ConvAuto)(void *)GetProcAddress(nt, "RtlConvertToAutoInheritSecurityObject");
    pfn_ConvSidStr fConvSidStr = (pfn_ConvSidStr)(void *)GetProcAddress(nt, "RtlConvertSidToUnicodeString");
    pfn_CopySD fCopySD = (pfn_CopySD)(void *)GetProcAddress(nt, "RtlCopySecurityDescriptor");
    pfn_CreateAndSetSD fCreateAndSetSD = (pfn_CreateAndSetSD)(void *)GetProcAddress(nt, "RtlCreateAndSetSD");
    pfn_CreateUserSO fCreateUserSO = (pfn_CreateUserSO)(void *)GetProcAddress(nt, "RtlCreateUserSecurityObject");
    pfn_NewInstSO fNewInstSO = (pfn_NewInstSO)(void *)GetProcAddress(nt, "RtlNewInstanceSecurityObject");
    pfn_SetSOEx fSetSOEx = (pfn_SetSOEx)(void *)GetProcAddress(nt, "RtlSetSecurityObjectEx");
    pfn_FreeHeap fFreeHeap = (pfn_FreeHeap)(void *)GetProcAddress(nt, "RtlFreeHeap");
    pfn_CreateSD fCreateSD = (pfn_CreateSD)(void *)GetProcAddress(nt, "RtlCreateSecurityDescriptor");
    pfn_SetOwnerSD fSetOwnerSD = (pfn_SetOwnerSD)(void *)GetProcAddress(nt, "RtlSetOwnerSecurityDescriptor");

    CHECK(fAllocSid && fFreeSid && fDefaultNpAcl && fConvAuto && fConvSidStr && fCopySD &&
          fCreateAndSetSD && fCreateUserSO && fNewInstSO && fSetSOEx && fFreeHeap && fCreateSD && fSetOwnerSD,
          "ntdll_sec_ext exports resolved");

    const BYTE nt_auth[6] = { 0, 0, 0, 0, 0, 5 };
    void *sid = NULL;
    NTSTATUS st = fAllocSid(nt_auth, 1, 18, 0, 0, 0, 0, 0, 0, 0, &sid);
    CHECK(st == 0 && sid != NULL, "RtlAllocateAndInitializeSid ok st=0x%08lx", (unsigned long)st);
    st = fAllocSid(nt_auth, 1, 18, 0, 0, 0, 0, 0, 0, 0, (void **)g_ro_page);
    CHECK(st == (NTSTATUS)0xC0000005u, "RtlAllocateAndInitializeSid RO out -> AV (0x%08lx)", (unsigned long)st);
    st = fAllocSid(nt_auth, 1, 18, 0, 0, 0, 0, 0, 0, 0, (void **)g_na_page);
    CHECK(st == (NTSTATUS)0xC0000005u, "RtlAllocateAndInitializeSid NA out -> AV (0x%08lx)", (unsigned long)st);

    PACL np_acl = NULL;
    st = fDefaultNpAcl(&np_acl);
    CHECK(st == 0 && np_acl != NULL, "RtlDefaultNpAcl ok st=0x%08lx", (unsigned long)st);
    if (np_acl) fFreeHeap(GetProcessHeap(), 0, np_acl);
    st = fDefaultNpAcl((PACL *)g_ro_page);
    CHECK(st == (NTSTATUS)0xC0000005u, "RtlDefaultNpAcl RO out -> AV (0x%08lx)", (unsigned long)st);

    UNICODE_STRING_T us = { 0, 0, NULL };
    st = fConvSidStr(&us, sid, TRUE);
    CHECK(st == 0 && us.Buffer != NULL, "RtlConvertSidToUnicodeString ok st=0x%08lx", (unsigned long)st);
    if (us.Buffer) fFreeHeap(GetProcessHeap(), 0, us.Buffer);
    st = fConvSidStr((UNICODE_STRING_T *)g_ro_page, sid, TRUE);
    CHECK(st == (NTSTATUS)0xC0000005u, "RtlConvertSidToUnicodeString RO -> AV (0x%08lx)", (unsigned long)st);

    BYTE abs_sd[64] = { 0 };
    CHECK(fCreateSD(abs_sd, 1) == 0 && fSetOwnerSD(abs_sd, sid, FALSE) == 0, "create abs_sd");
    GENERIC_MAPPING gm = { 1, 2, 4, 7 };

    void *auto_sd = NULL;
    st = fConvAuto(NULL, abs_sd, &auto_sd, NULL, FALSE, &gm);
    CHECK(st == 0 && auto_sd != NULL, "RtlConvertToAutoInheritSecurityObject ok st=0x%08lx", (unsigned long)st);
    if (auto_sd) fFreeHeap(GetProcessHeap(), 0, auto_sd);
    st = fConvAuto(NULL, abs_sd, (void **)g_ro_page, NULL, FALSE, &gm);
    CHECK(st == (NTSTATUS)0xC0000005u, "RtlConvertToAutoInheritSecurityObject RO -> AV (0x%08lx)", (unsigned long)st);

    st = fCopySD(abs_sd, g_ro_page);
    CHECK(st == (NTSTATUS)0xC0000005u, "RtlCopySecurityDescriptor RO -> AV (0x%08lx)", (unsigned long)st);

    void *csd = NULL;
    st = fCreateAndSetSD(NULL, 0, sid, sid, &csd);
    CHECK(st == 0 && csd != NULL, "RtlCreateAndSetSD ok st=0x%08lx", (unsigned long)st);
    if (csd) fFreeHeap(GetProcessHeap(), 0, csd);
    st = fCreateAndSetSD(NULL, 0, sid, sid, (void **)g_ro_page);
    CHECK(st == (NTSTATUS)0xC0000005u, "RtlCreateAndSetSD RO -> AV (0x%08lx)", (unsigned long)st);

    void *usd = NULL;
    st = fCreateUserSO(NULL, 0, sid, sid, FALSE, &gm, &usd);
    CHECK(st == 0 && usd != NULL, "RtlCreateUserSecurityObject ok st=0x%08lx", (unsigned long)st);
    st = fCreateUserSO(NULL, 0, sid, sid, FALSE, &gm, (void **)g_ro_page);
    CHECK(st == (NTSTATUS)0xC0000005u, "RtlCreateUserSecurityObject RO -> AV (0x%08lx)", (unsigned long)st);

    LUID new_mod = { 0, 0 };
    void *isd = NULL;
    st = fNewInstSO(TRUE, TRUE, NULL, &new_mod, NULL, NULL, &isd, FALSE, NULL, &gm);
    CHECK(st == 0 && isd != NULL, "RtlNewInstanceSecurityObject ok st=0x%08lx", (unsigned long)st);
    if (isd) fFreeHeap(GetProcessHeap(), 0, isd);
    st = fNewInstSO(TRUE, TRUE, NULL, &new_mod, NULL, NULL, (void **)g_ro_page, FALSE, NULL, &gm);
    CHECK(st == (NTSTATUS)0xC0000005u, "RtlNewInstanceSecurityObject RO new_sd -> AV (0x%08lx)", (unsigned long)st);
    st = fNewInstSO(TRUE, TRUE, NULL, (LUID *)g_ro_page, NULL, NULL, &isd, FALSE, NULL, &gm);
    CHECK(st == (NTSTATUS)0xC0000005u, "RtlNewInstanceSecurityObject RO new_mod -> AV (0x%08lx)", (unsigned long)st);

    /* RtlSetSecurityObjectEx: put valid heap SD pointer into a page, then mark RO; old_sd must survive! */
    BYTE *ro_sd_slot = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_sd_slot != NULL, "alloc ro_sd_slot");
    if (ro_sd_slot && usd) {
        *(void **)ro_sd_slot = usd;
        DWORD oldp = 0;
        VirtualProtect(ro_sd_slot, 4096, PAGE_READONLY, &oldp);
        st = fSetSOEx(OWNER_SECURITY_INFORMATION, abs_sd, (void **)ro_sd_slot, 0, &gm, NULL);
        CHECK(st == (NTSTATUS)0xC0000005u, "RtlSetSecurityObjectEx RO obj_sd_ptr -> AV (0x%08lx)", (unsigned long)st);
        CHECK(*(void **)ro_sd_slot == usd, "old_sd pointer intact");
        /* Now verify usd is still valid & unfreed by passing it to a writable slot */
        void *live_sd = usd;
        st = fSetSOEx(OWNER_SECURITY_INFORMATION, abs_sd, &live_sd, 0, &gm, NULL);
        CHECK(st == 0 && live_sd != NULL, "RtlSetSecurityObjectEx after RO failure succeeds (0x%08lx)", (unsigned long)st);
        if (live_sd) fFreeHeap(GetProcessHeap(), 0, live_sd);
        VirtualFree(ro_sd_slot, 0, MEM_RELEASE);
    } else if (usd) {
        fFreeHeap(GetProcessHeap(), 0, usd);
    }
    if (sid) fFreeSid(sid);
}

/* ================================================================== 2. kernelbase_appmodel_ext */
static void test_appmodel(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    CHECK(kb != NULL, "kernelbase loaded");
    if (!kb) return;

    typedef HRESULT (WINAPI *pfn_Derive)(const WCHAR *, void **);
    typedef BOOL    (WINAPI *pfn_AcFree)(void *);
    typedef HRESULT (WINAPI *pfn_RegSid)(void *, const WCHAR *, const WCHAR *);
    typedef HRESULT (WINAPI *pfn_UnregSid)(void *);
    typedef HRESULT (WINAPI *pfn_Lookup)(void *, WCHAR **);
    typedef void    (WINAPI *pfn_AppxFree)(void *);

    pfn_Derive fDerive = (pfn_Derive)(void *)GetProcAddress(kb, "AppContainerDeriveSidFromMoniker");
    pfn_AcFree fAcFree = (pfn_AcFree)(void *)GetProcAddress(kb, "AppContainerFreeMemory");
    pfn_RegSid fReg = (pfn_RegSid)(void *)GetProcAddress(kb, "AppContainerRegisterSid");
    pfn_UnregSid fUnreg = (pfn_UnregSid)(void *)GetProcAddress(kb, "AppContainerUnregisterSid");
    pfn_Lookup fLookMon = (pfn_Lookup)(void *)GetProcAddress(kb, "AppContainerLookupMoniker");
    pfn_Lookup fLookDisp = (pfn_Lookup)(void *)GetProcAddress(kb, "AppContainerLookupDisplayNameMrtReference");
    pfn_Derive fAppxSid = (pfn_Derive)(void *)GetProcAddress(kb, "AppXGetPackageSid");
    pfn_Lookup fAppxMon = (pfn_Lookup)(void *)GetProcAddress(kb, "AppXLookupMoniker");
    pfn_Lookup fAppxDisp = (pfn_Lookup)(void *)GetProcAddress(kb, "AppXLookupDisplayName");
    pfn_AppxFree fAppxFree = (pfn_AppxFree)(void *)GetProcAddress(kb, "AppXFreeMemory");

    CHECK(fDerive && fAcFree && fReg && fUnreg && fLookMon && fLookDisp &&
          fAppxSid && fAppxMon && fAppxDisp && fAppxFree, "appmodel exports resolved");

    const HRESULT HR_NOACCESS = (HRESULT)0x800703E6u;
    const WCHAR *mon = L"Titania.H31.TestContainer";

    void *ac_sid = NULL;
    HRESULT hr = fDerive(mon, &ac_sid);
    CHECK(hr == S_OK && ac_sid != NULL, "AppContainerDeriveSidFromMoniker ok hr=0x%08lx", (unsigned long)hr);
    hr = fDerive(mon, (void **)g_ro_page);
    CHECK(hr == HR_NOACCESS, "AppContainerDeriveSidFromMoniker RO -> 0x800703E6 (0x%08lx)", (unsigned long)hr);
    hr = fDerive(mon, (void **)g_na_page);
    CHECK(hr == HR_NOACCESS, "AppContainerDeriveSidFromMoniker NA -> 0x800703E6 (0x%08lx)", (unsigned long)hr);

    if (ac_sid) {
        hr = fReg(ac_sid, mon, L"H31 Display Name");
        CHECK(hr == S_OK, "AppContainerRegisterSid ok hr=0x%08lx", (unsigned long)hr);

        WCHAR *s = NULL;
        CHECK(fLookMon(ac_sid, &s) == S_OK && s && wcscmp(s, mon) == 0, "AppContainerLookupMoniker ok");
        if (s) fAcFree(s);
        CHECK(fLookMon(ac_sid, (WCHAR **)g_ro_page) == HR_NOACCESS, "AppContainerLookupMoniker RO -> NOACCESS");

        s = NULL;
        CHECK(fLookDisp(ac_sid, &s) == S_OK && s && wcscmp(s, L"H31 Display Name") == 0, "AppContainerLookupDisplayName ok");
        if (s) fAcFree(s);
        CHECK(fLookDisp(ac_sid, (WCHAR **)g_ro_page) == HR_NOACCESS, "AppContainerLookupDisplayName RO -> NOACCESS");

        s = NULL;
        CHECK(fAppxMon(ac_sid, &s) == S_OK && s, "AppXLookupMoniker ok");
        if (s) fAppxFree(s);
        CHECK(fAppxMon(ac_sid, (WCHAR **)g_ro_page) == HR_NOACCESS, "AppXLookupMoniker RO -> NOACCESS");

        s = NULL;
        CHECK(fAppxDisp(ac_sid, &s) == S_OK && s, "AppXLookupDisplayName ok");
        if (s) fAppxFree(s);
        CHECK(fAppxDisp(ac_sid, (WCHAR **)g_ro_page) == HR_NOACCESS, "AppXLookupDisplayName RO -> NOACCESS");

        CHECK(fUnreg(ac_sid) == S_OK, "AppContainerUnregisterSid ok");
        fAcFree(ac_sid);
    }

    void *pkg_sid = NULL;
    hr = fAppxSid(L"Titania.H31.Pkg_1234567890abc", &pkg_sid);
    CHECK(hr == S_OK && pkg_sid != NULL, "AppXGetPackageSid ok hr=0x%08lx", (unsigned long)hr);
    if (pkg_sid) fAppxFree(pkg_sid);
    hr = fAppxSid(L"Titania.H31.Pkg_1234567890abc", (void **)g_ro_page);
    CHECK(hr == HR_NOACCESS, "AppXGetPackageSid RO -> 0x800703E6 (0x%08lx)", (unsigned long)hr);
}

/* ================================================================== 3. ws2_32 */
typedef struct {
    ADDRESS_FAMILY sun_family;
    char sun_path[108];
} SOCKADDR_UN_T;

static void test_ws2_32(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup ok");

    /* Build a nested directory path so the unix path exceeds sizeof(sun_path)=108 and triggers dirfd open */
    char tmp[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(tmp), tmp);
    CHECK(n > 0 && n < sizeof(tmp), "GetTempPathA ok");
    char dir[512];
    snprintf(dir, sizeof(dir), "%sh31_ws2_unix_long_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);
    /* Keep Windows sun_path <= 107 bytes while Unix Z: path (or prefix path) exceeds 108 bytes */
    char sub[512];
    snprintf(sub, sizeof(sub), "%s\\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", dir);
    CreateDirectoryA(sub, NULL);
    char sock_path[512];
    snprintf(sock_path, sizeof(sock_path), "%s\\s.sock", sub);
    DeleteFileA(sock_path);

    if (strlen(sock_path) < 108) {
        SOCKET srv = socket(AF_UNIX, SOCK_STREAM, 0);
        SOCKET cli = socket(AF_UNIX, SOCK_STREAM, 0);
        CHECK(srv != INVALID_SOCKET && cli != INVALID_SOCKET, "AF_UNIX sockets created");
        if (srv != INVALID_SOCKET && cli != INVALID_SOCKET) {
            SOCKADDR_UN_T addr;
            memset(&addr, 0, sizeof(addr));
            addr.sun_family = AF_UNIX;
            memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1);
            int br = bind(srv, (struct sockaddr *)&addr, (int)sizeof(addr));
            CHECK(br == 0, "AF_UNIX bind long unix path ok (wsa=%d)", WSAGetLastError());
            CHECK(listen(srv, 1) == 0, "AF_UNIX listen ok");
            CHECK(connect(cli, (struct sockaddr *)&addr, (int)sizeof(addr)) == 0, "AF_UNIX connect ok");
            SOCKET acc = accept(srv, NULL, NULL);
            CHECK(acc != INVALID_SOCKET, "AF_UNIX accept ok");
            if (acc != INVALID_SOCKET) {
                const char msg[] = "H31-WS2";
                CHECK(send(cli, msg, (int)sizeof(msg), 0) == (int)sizeof(msg), "AF_UNIX send ok");
                char buf[32] = { 0 };
                CHECK(recv(acc, buf, sizeof(buf), 0) == (int)sizeof(msg) && memcmp(buf, msg, sizeof(msg)) == 0,
                      "AF_UNIX recv ok");
                closesocket(acc);
            }
            closesocket(cli);
            closesocket(srv);
        }
    }
    DeleteFileA(sock_path);
    RemoveDirectoryA(sub);
    RemoveDirectoryA(dir);
    WSACleanup();
}

/* ================================================================== 4. rasapi32_pbk */
static void test_rasapi32_pbk(void)
{
    HMODULE ras = LoadLibraryA("rasapi32.dll");
    CHECK(ras != NULL, "rasapi32.dll loaded");
    if (!ras) return;

    typedef DWORD (WINAPI *pfn_RasEnumEntriesW)(const WCHAR *, const WCHAR *, void *, DWORD *, DWORD *);
    pfn_RasEnumEntriesW fEnum = (pfn_RasEnumEntriesW)(void *)GetProcAddress(ras, "RasEnumEntriesW");
    CHECK(fEnum != NULL, "RasEnumEntriesW resolved");
    if (fEnum) {
        DWORD cb = 0, cnt = 0;
        DWORD r = fEnum(NULL, NULL, NULL, &cb, &cnt);
        CHECK(r == 0 || r == 603 /* ERROR_BUFFER_TOO_SMALL */,
              "RasEnumEntriesW(NULL pbk) via SHGetKnownFolderPath ok r=%lu", (unsigned long)r);

        /* Also test explicit >260-char phonebook path */
        WCHAR long_pbk[400];
        WCHAR tmpw[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpw);
        wcscpy(long_pbk, tmpw);
        size_t pos = wcslen(long_pbk);
        while (pos < 270) {
            long_pbk[pos++] = L'a';
        }
        wcscpy(long_pbk + pos, L"_h31_nonexist.pbk");
        cb = 0; cnt = 0;
        r = fEnum(NULL, long_pbk, NULL, &cb, &cnt);
        CHECK(r == 0 || r == 603 || r == 621 /* ERROR_CANNOT_OPEN_PHONEBOOK */,
              "RasEnumEntriesW(>260-char pbk) handled cleanly r=%lu", (unsigned long)r);
    }
    FreeLibrary(ras);
}

/* ================================================================== 5. crypto */
static void test_crypto(void)
{
    /* 5a: CPSetKeyParam(KP_X=14, NULL) on DH key via rsaenh.dll (src/crypto.cpp) */
    HMODULE rsa = LoadLibraryA("rsaenh.dll");
    CHECK(rsa != NULL, "rsaenh.dll loaded");
    if (rsa) {
        typedef BOOL (WINAPI *pfn_CPSetKeyParam)(HCRYPTPROV, HCRYPTKEY, DWORD, const BYTE *, DWORD);
        pfn_CPSetKeyParam fSet = (pfn_CPSetKeyParam)(void *)GetProcAddress(rsa, "CPSetKeyParam");
        CHECK(fSet != NULL, "rsaenh CPSetKeyParam resolved");
        if (fSet) {
            HCRYPTPROV hp = 0;
            CHECK(CryptAcquireContextW(&hp, NULL, NULL, PROV_DSS_DH, CRYPT_VERIFYCONTEXT) && hp,
                  "CryptAcquireContextW(PROV_DSS_DH) ok");
            if (hp) {
                HCRYPTKEY hk = 0;
                /* CALG_DH_EPHEM = 0xAA02, 512-bit + CRYPT_PREGEN (0x40) */
                CHECK(CryptGenKey(hp, 0xAA02u, (512u << 16) | 0x40u | CRYPT_EXPORTABLE, &hk) && hk,
                      "CryptGenKey DH_EPHEM pregen ok");
                if (hk) {
                    /* Set valid 64-byte P (odd, MSB set) and G (=2) */
                    BYTE p_bytes[64], g_bytes[64];
                    memset(p_bytes, 0xFF, sizeof(p_bytes));
                    memset(g_bytes, 0, sizeof(g_bytes));
                    g_bytes[0] = 2;
                    CRYPT_DATA_BLOB pb = { sizeof(p_bytes), p_bytes };
                    CRYPT_DATA_BLOB gb = { sizeof(g_bytes), g_bytes };
                    CHECK(fSet(hp, hk, 11 /* KP_P */, (const BYTE *)&pb, 0), "CPSetKeyParam KP_P ok");
                    CHECK(fSet(hp, hk, 12 /* KP_G */, (const BYTE *)&gb, 0), "CPSetKeyParam KP_G ok");
                    SetLastError(0);
                    BOOL ok_x = fSet(hp, hk, 14 /* KP_X */, NULL, 0);
                    CHECK(ok_x, "CPSetKeyParam(KP_X, NULL) generates random exponent (le=%lu)", (unsigned long)GetLastError());

                    /* NULL pbData for non-KP_X param (KP_IV=1) still fails with ERROR_INVALID_PARAMETER */
                    SetLastError(0);
                    BOOL bad_iv = fSet(hp, hk, 1 /* KP_IV */, NULL, 0);
                    CHECK(!bad_iv && GetLastError() == ERROR_INVALID_PARAMETER,
                          "CPSetKeyParam(KP_IV, NULL) fails ERROR_INVALID_PARAMETER (le=%lu)", (unsigned long)GetLastError());
                    CryptDestroyKey(hk);
                }
                CryptReleaseContext(hp, 0);
            }
        }
        FreeLibrary(rsa);
    }

    /* 5b: SslProtectSessionTicket / SslUnprotectSessionTicket error separation */
    HMODULE nc = LoadLibraryA("ncrypt.dll");
    CHECK(nc != NULL, "ncrypt.dll loaded");
    if (nc) {
        typedef LONG (WINAPI *pfn_SslOpenProv)(ULONG_PTR *, const WCHAR *, DWORD);
        typedef LONG (WINAPI *pfn_SslFreeObj)(ULONG_PTR, DWORD);
        typedef LONG (WINAPI *pfn_SslDerive)(ULONG_PTR, ULONG_PTR *, const BYTE *, DWORD, DWORD);
        typedef LONG (WINAPI *pfn_SslProt)(ULONG_PTR, ULONG_PTR, const BYTE *, DWORD, BYTE *, DWORD, DWORD *, DWORD);
        typedef LONG (WINAPI *pfn_SslUnprot)(ULONG_PTR, ULONG_PTR, const BYTE *, DWORD, BYTE *, DWORD, DWORD *, DWORD);

        pfn_SslOpenProv fOpen = (pfn_SslOpenProv)(void *)GetProcAddress(nc, "SslOpenProvider");
        pfn_SslFreeObj fFree = (pfn_SslFreeObj)(void *)GetProcAddress(nc, "SslFreeObject");
        pfn_SslDerive fDerive = (pfn_SslDerive)(void *)GetProcAddress(nc, "SslDeriveSessionTicketKey");
        pfn_SslProt fProt = (pfn_SslProt)(void *)GetProcAddress(nc, "SslProtectSessionTicket");
        pfn_SslUnprot fUnprot = (pfn_SslUnprot)(void *)GetProcAddress(nc, "SslUnprotectSessionTicket");

        CHECK(fOpen && fFree && fDerive && fProt && fUnprot, "ncrypt Ssl*Ticket exports resolved");
        if (fOpen && fFree && fDerive && fProt && fUnprot) {
            ULONG_PTR prov = 0, key = 0;
            const BYTE seed[32] = { 1, 2, 3, 4, 5, 6, 7, 8 };
            CHECK(fOpen(&prov, L"Microsoft SSL Protocol Provider", 0) == 0 && prov, "SslOpenProvider ok");
            CHECK(fDerive(prov, &key, seed, sizeof(seed), 0) == 0 && key, "SslDeriveSessionTicketKey ok");
            if (prov && key) {
                const BYTE plain[16] = "H31-Ticket-Data";
                DWORD need = 0;
                CHECK(fProt(prov, key, plain, sizeof(plain), NULL, 0, &need, 0) == 0 && need == sizeof(plain) + 28,
                      "SslProtectSessionTicket size query ok need=%lu", (unsigned long)need);

                BYTE small_buf[16];
                DWORD cb = 0;
                LONG st = fProt(prov, key, plain, sizeof(plain), small_buf, sizeof(small_buf), &cb, 0);
                CHECK(st == (LONG)0x80090028u /* NTE_BUFFER_TOO_SMALL */,
                      "SslProtectSessionTicket small buf -> NTE_BUFFER_TOO_SMALL (0x%08lx)", (unsigned long)st);

                st = fProt(prov, key, plain, sizeof(plain), g_ro_page, need + 64, &cb, 0);
                CHECK(st == (LONG)0x80090027u /* NTE_INVALID_PARAMETER */,
                      "SslProtectSessionTicket RO buf -> NTE_INVALID_PARAMETER (0x%08lx)", (unsigned long)st);

                st = fProt(prov, key, plain, sizeof(plain), g_na_page, need + 64, &cb, 0);
                CHECK(st == (LONG)0x80090027u /* NTE_INVALID_PARAMETER */,
                      "SslProtectSessionTicket NA buf -> NTE_INVALID_PARAMETER (0x%08lx)", (unsigned long)st);

                BYTE ct[64];
                st = fProt(prov, key, plain, sizeof(plain), ct, sizeof(ct), &cb, 0);
                CHECK(st == 0 && cb == need, "SslProtectSessionTicket valid ok");

                DWORD pt_cb = 0;
                st = fUnprot(prov, key, ct, cb, small_buf, 4, &pt_cb, 0);
                CHECK(st == (LONG)0x80090028u /* NTE_BUFFER_TOO_SMALL */,
                      "SslUnprotectSessionTicket small buf -> NTE_BUFFER_TOO_SMALL (0x%08lx)", (unsigned long)st);

                st = fUnprot(prov, key, ct, cb, g_ro_page, sizeof(plain) + 64, &pt_cb, 0);
                CHECK(st == (LONG)0x80090027u /* NTE_INVALID_PARAMETER */,
                      "SslUnprotectSessionTicket RO buf -> NTE_INVALID_PARAMETER (0x%08lx)", (unsigned long)st);

                st = fUnprot(prov, key, ct, cb, g_na_page, sizeof(plain) + 64, &pt_cb, 0);
                CHECK(st == (LONG)0x80090027u /* NTE_INVALID_PARAMETER */,
                      "SslUnprotectSessionTicket NA buf -> NTE_INVALID_PARAMETER (0x%08lx)", (unsigned long)st);

                BYTE pt[64] = { 0 };
                st = fUnprot(prov, key, ct, cb, pt, sizeof(pt), &pt_cb, 0);
                CHECK(st == 0 && pt_cb == sizeof(plain) && memcmp(pt, plain, sizeof(plain)) == 0,
                      "SslUnprotectSessionTicket round-trip ok");

                fFree(key, 0);
                fFree(prov, 0);
            }
        }
        FreeLibrary(nc);
    }
}

/* ================================================================== 6. dsound */
static const GUID CLSID_DSBufCfg_t = { 0xb2f586d4, 0x5558, 0x49d1, { 0xa0, 0x7b, 0x32, 0x49, 0xdb, 0xbb, 0x33, 0xc2 } };
static const GUID IID_IPersistStream_t = { 0x00000109, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IDirectMusicObject_t = { 0xd2ac28b5, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
static const GUID IID_IDirectSoundBuffer8_t = { 0x6825a449, 0x7524, 0x4d82, { 0x92, 0x0f, 0x50, 0xe3, 0x6a, 0xb3, 0xab, 0x1e } };

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    DWORD dwBufferBytes;
    DWORD dwReserved;
    void *lpwfxFormat;
    GUID guid3DAlgorithm;
} DSBUFFERDESC_T;

typedef struct {
    WORD wFormatTag, nChannels;
    DWORD nSamplesPerSec, nAvgBytesPerSec;
    WORD nBlockAlign, wBitsPerSample, cbSize;
} WAVEFORMATEX_T;

static void test_dsound(void)
{
    /* 6a: BufferConfig + BufferConfigDmObj QI / GetClassID probes + refcount balance */
    IPersistStream *ps = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DSBufCfg_t, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream_t, (void **)&ps);
    CHECK(hr == S_OK && ps != NULL, "CoCreateInstance(DirectSoundBufferConfig) ok hr=0x%08lx", (unsigned long)hr);
    if (ps) {
        /* Measure baseline refcount: AddRef -> 2, Release -> 1 */
        ULONG r0 = IPersistStream_AddRef(ps);
        IPersistStream_Release(ps);
        CHECK(r0 == 2, "BufferConfig initial ref=1 (AddRef=%lu)", (unsigned long)r0);

        /* Bad RO out on IID_IDirectMusicObject must fail E_POINTER without leaking BufferConfigDmObj */
        hr = IPersistStream_QueryInterface(ps, &IID_IDirectMusicObject_t, (void **)g_ro_page);
        CHECK(hr == E_POINTER, "BufferConfig::QI(DMObj, RO) -> E_POINTER (0x%08lx)", (unsigned long)hr);
        /* Verify refcount unchanged! */
        ULONG r1 = IPersistStream_AddRef(ps);
        IPersistStream_Release(ps);
        CHECK(r1 == 2, "BufferConfig refcount unchanged after RO QI (%lu)", (unsigned long)r1);

        /* Bad NA iid */
        void *tmp_out = (void *)(uintptr_t)0x1234;
        hr = IPersistStream_QueryInterface(ps, (const IID *)g_na_page, &tmp_out);
        CHECK(hr == E_POINTER && tmp_out == NULL, "BufferConfig::QI(NA iid) -> E_POINTER + NULL (0x%08lx)", (unsigned long)hr);

        /* GetClassID RO */
        hr = IPersistStream_GetClassID(ps, (CLSID *)g_ro_page);
        CHECK(hr == E_POINTER, "BufferConfig::GetClassID(RO) -> E_POINTER (0x%08lx)", (unsigned long)hr);

        /* Valid QI to IDirectMusicObject -> test BufferConfigDmObj::QueryInterface */
        IUnknown *dm = NULL;
        hr = IPersistStream_QueryInterface(ps, &IID_IDirectMusicObject_t, (void **)&dm);
        CHECK(hr == S_OK && dm != NULL, "BufferConfig::QI(DMObj) ok");
        if (dm) {
            hr = IUnknown_QueryInterface(dm, &IID_IDirectMusicObject_t, (void **)g_ro_page);
            CHECK(hr == E_POINTER, "BufferConfigDmObj::QI(DMObj, RO) -> E_POINTER (0x%08lx)", (unsigned long)hr);
            tmp_out = (void *)(uintptr_t)0x1234;
            hr = IUnknown_QueryInterface(dm, (const IID *)g_na_page, &tmp_out);
            CHECK(hr == E_POINTER && tmp_out == NULL, "BufferConfigDmObj::QI(NA iid) -> E_POINTER");
            IUnknown *back = NULL;
            hr = IUnknown_QueryInterface(dm, &IID_IPersistStream_t, (void **)&back);
            CHECK(hr == S_OK && back == (IUnknown *)ps, "BufferConfigDmObj::QI back to IPersistStream ok");
            if (back) IUnknown_Release(back);
            ULONG dmr = IUnknown_Release(dm);
            CHECK(dmr == 0, "BufferConfigDmObj released cleanly (%lu)", (unsigned long)dmr);
        }
        ULONG psr = IPersistStream_Release(ps);
        CHECK(psr == 0, "BufferConfig released cleanly (%lu)", (unsigned long)psr);
    }

    /* 6b: DirectSound8 Buffer::QueryInterface + GetObjectInPath probes */
    HMODULE ds = LoadLibraryA("dsound.dll");
    CHECK(ds != NULL, "dsound.dll loaded");
    if (ds) {
        typedef HRESULT (WINAPI *pfn_DSCreate8)(const GUID *, void **, IUnknown *);
        pfn_DSCreate8 fCreate8 = (pfn_DSCreate8)(void *)GetProcAddress(ds, "DirectSoundCreate8");
        CHECK(fCreate8 != NULL, "DirectSoundCreate8 resolved");
        void *dev = NULL;
        if (fCreate8 && SUCCEEDED(fCreate8(NULL, &dev, NULL)) && dev) {
            /* IDirectSound8 vtable: 0=QI, 1=AddRef, 2=Release, 3=CreateSoundBuffer, 6=SetCooperativeLevel */
            typedef HRESULT (WINAPI *pfn_CreateBuf)(void *, const DSBUFFERDESC_T *, void **, IUnknown *);
            void **vt = *(void ***)dev;
            WAVEFORMATEX_T wf = { 1 /* PCM */, 2, 44100, 176400, 4, 16, 0 };
            DSBUFFERDESC_T bd;
            memset(&bd, 0, sizeof(bd));
            bd.dwSize = sizeof(bd);
            bd.dwFlags = 0x00000100u /* DSBCAPS_CTRLPOSITIONNOTIFY */;
            bd.dwBufferBytes = 4096;
            bd.lpwfxFormat = &wf;
            IUnknown *buf = NULL;
            hr = ((pfn_CreateBuf)vt[3])(dev, &bd, (void **)&buf, NULL);
            CHECK(hr == S_OK && buf != NULL, "CreateSoundBuffer ok hr=0x%08lx", (unsigned long)hr);
            if (buf) {
                ULONG b0 = IUnknown_AddRef(buf);
                IUnknown_Release(buf);
                hr = IUnknown_QueryInterface(buf, &IID_IDirectSoundBuffer8_t, (void **)g_ro_page);
                CHECK(hr == E_INVALIDARG, "Buffer::QI(RO out) -> E_INVALIDARG (0x%08lx)", (unsigned long)hr);
                ULONG b1 = IUnknown_AddRef(buf);
                IUnknown_Release(buf);
                CHECK(b1 == b0, "Buffer refcount unchanged after RO QI (%lu vs %lu)", (unsigned long)b1, (unsigned long)b0);

                void *tmp_out = (void *)(uintptr_t)0x5678;
                hr = IUnknown_QueryInterface(buf, (const IID *)g_na_page, &tmp_out);
                CHECK(hr == E_INVALIDARG && tmp_out == NULL, "Buffer::QI(NA iid) -> E_INVALIDARG + NULL");

                /* GetObjectInPath is slot 23 on IDirectSoundBuffer8 */
                IUnknown *buf8 = NULL;
                hr = IUnknown_QueryInterface(buf, &IID_IDirectSoundBuffer8_t, (void **)&buf8);
                CHECK(hr == S_OK && buf8 != NULL, "Buffer::QI(DSBuffer8) ok");
                if (buf8) {
                    typedef HRESULT (WINAPI *pfn_GetObj)(void *, const GUID *, DWORD, const GUID *, void **);
                    void **bvt = *(void ***)buf8;
                    hr = ((pfn_GetObj)bvt[23])(buf8, &IID_IUnknown, 0, &IID_IUnknown, (void **)g_ro_page);
                    CHECK(hr == (HRESULT)0x80070057u /* DSERR_INVALIDPARAM */, "GetObjectInPath(RO out) -> INVALIDPARAM");
                    hr = ((pfn_GetObj)bvt[23])(buf8, (const GUID *)g_na_page, 0, &IID_IUnknown, &tmp_out);
                    CHECK(hr == (HRESULT)0x80070057u, "GetObjectInPath(NA obj) -> INVALIDPARAM");
                    IUnknown_Release(buf8);
                }
                IUnknown_Release(buf);
            }
            IUnknown_Release((IUnknown *)dev);
        }
        FreeLibrary(ds);
    }
}

/* ================================================================== 7. wic_meta */
static const GUID CLSID_WICImagingFactory_t = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID IID_IWICComponentFactory_t = { 0x412d0c3a, 0x9650, 0x44fa, { 0xaf, 0x5b, 0xdd, 0x2a, 0x06, 0xc8, 0xe8, 0xfb } };
static const GUID IID_IWICMetadataReader_t = { 0x9204fe99, 0xd8fc, 0x4fd5, { 0xa0, 0x01, 0x95, 0x36, 0xb0, 0x67, 0xa8, 0x99 } };
static const GUID IID_IWICMetadataWriter_t = { 0xf7836e16, 0x3be0, 0x470b, { 0x86, 0xbb, 0x16, 0x0d, 0x0a, 0xec, 0xd7, 0xde } };
static const GUID IID_IWICPersistStream_t = { 0x00675040, 0x6908, 0x45f8, { 0x86, 0xa3, 0x49, 0xc7, 0xdf, 0xd6, 0xd9, 0xad } };
static const GUID IID_IWICStreamProvider_t = { 0x449494bc, 0xb468, 0x4927, { 0x96, 0xd7, 0xba, 0x90, 0xd3, 0x1a, 0xb5, 0x05 } };
static const GUID IID_IWICMetadataQueryReader_t = { 0x309896cd, 0x01c9, 0x48dc, { 0x9b, 0x55, 0x5c, 0x13, 0x60, 0x93, 0x0e, 0xd9 } };
static const GUID IID_IWICMetadataQueryWriter_t = { 0xa721791a, 0x0def, 0x4d06, { 0xbd, 0x91, 0x21, 0x18, 0xbf, 0x1d, 0xb1, 0x0b } };
static const GUID IID_IWICMetadataBlockReader_t = { 0xfeaa2a8d, 0xb3f3, 0x43e4, { 0xb2, 0x5c, 0xd1, 0xde, 0x99, 0x0a, 0x1a, 0xe1 } };
static const GUID IID_IWICMetadataReaderInfo_t = { 0xeebf1f5b, 0x07c1, 0x4447, { 0xa3, 0xab, 0x22, 0xac, 0xaf, 0x78, 0xa8, 0x04 } };
static const GUID IID_IWICMetadataWriterInfo_t = { 0xb22e3fba, 0x3925, 0x4323, { 0xb5, 0xc1, 0x9e, 0xbf, 0xc4, 0x30, 0xf2, 0x36 } };
static const GUID GUID_MetaFmt_tEXt_t = { 0x568d8936, 0xc0a9, 0x4923, { 0x90, 0x5d, 0xdf, 0x2b, 0x38, 0x23, 0x8f, 0xbc } };
static const GUID CLSID_WICTextReader_t = { 0x4b59afcc, 0xb8c3, 0x408a, { 0xb6, 0x70, 0x89, 0xe5, 0xfa, 0xb6, 0xfd, 0xa7 } };
static const GUID CLSID_WICTextWriter_t = { 0x1b7cfaf4, 0x713f, 0x473c, { 0xbb, 0xcd, 0x61, 0x37, 0x42, 0x5f, 0xae, 0xaf } };
static const GUID GUID_ContainerPng_t = { 0x1b7cfaf4, 0x713f, 0x473c, { 0xbb, 0xcd, 0x61, 0x37, 0x42, 0x5f, 0xae, 0xaf } };
static const GUID CLSID_WICTextWriter_real = { 0xba7e7c09, 0x7984, 0x4e44, { 0x85, 0x01, 0x15, 0x8b, 0x58, 0x61, 0x08, 0x2d } };

/* Minimal 1x1 PNG with a tEXt chunk ("Comment\0hi") */
static const BYTE kTinyPngWithText[] = {
    0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A,
    0x00,0x00,0x00,0x0D,'I','H','D','R', 0,0,0,1, 0,0,0,1, 8,2,0,0,0, 0x90,0x77,0x53,0xDE,
    0x00,0x00,0x00,0x0A,'t','E','X','t', 'C','o','m','m','e','n','t',0,'h','i', 0x6F,0x5C,0x58,0x85,
    0x00,0x00,0x00,0x0C,'I','D','A','T', 0x08,0xD7,0x63,0xF8,0xCF,0xC0,0x00,0x00,0x03,0x01,0x01,0x00, 0x18,0xDD,0x8D,0xB0,
    0x00,0x00,0x00,0x00,'I','E','N','D', 0xAE,0x42,0x60,0x82
};

static void check_qi_probes(IUnknown *u, const GUID *valid_iid, const char *label)
{
    ULONG r0 = IUnknown_AddRef(u);
    IUnknown_Release(u);
    HRESULT hr = IUnknown_QueryInterface(u, valid_iid, (void **)g_ro_page);
    CHECK(hr == E_POINTER, "%s::QI(RO out) -> E_POINTER (0x%08lx)", label, (unsigned long)hr);
    ULONG r1 = IUnknown_AddRef(u);
    IUnknown_Release(u);
    CHECK(r1 == r0, "%s refcount unchanged after RO QI (%lu vs %lu)", label, (unsigned long)r1, (unsigned long)r0);

    void *out = (void *)(uintptr_t)0x9999;
    hr = IUnknown_QueryInterface(u, (const IID *)g_na_page, &out);
    CHECK(hr == E_POINTER && out == NULL, "%s::QI(NA iid) -> E_POINTER + NULL (0x%08lx)", label, (unsigned long)hr);
}

static void test_wic_meta(void)
{
    void *cf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWICComponentFactory_t, &cf);
    CHECK(hr == S_OK && cf != NULL, "CoCreateInstance(WICComponentFactory) ok hr=0x%08lx", (unsigned long)hr);
    if (!cf) return;

    void **cfvt = *(void ***)cf;
    /* IWICImagingFactory slots:
       4=CreateDecoderFromStream, 6=CreateComponentInfo, 14=CreateStream
       IWICComponentFactory slots:
       28=CreateMetadataReader, 30=CreateMetadataWriter, 32=CreateQueryWriter */
    typedef HRESULT (WINAPI *pfn_CreateCompInfo)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *pfn_CreateMetaWriter)(void *, const GUID *, const GUID *, DWORD, void **);
    typedef HRESULT (WINAPI *pfn_CreateQueryWriter)(void *, const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *pfn_CreateDecStream)(void *, IStream *, const GUID *, DWORD, void **);

    /* 7a: CreateMetadataWriter + MetaReader + EnumItems probes */
    hr = ((pfn_CreateMetaWriter)cfvt[30])(cf, &GUID_MetaFmt_tEXt_t, NULL, 0, (void **)g_ro_page);
    CHECK(hr == E_INVALIDARG, "CreateMetadataWriter(RO out) -> E_INVALIDARG (0x%08lx)", (unsigned long)hr);
    void *mw = NULL;
    hr = ((pfn_CreateMetaWriter)cfvt[30])(cf, &GUID_MetaFmt_tEXt_t, NULL, 0, &mw);
    CHECK(hr == S_OK && mw != NULL, "CreateMetadataWriter(tEXt) ok");
    if (mw) {
        check_qi_probes((IUnknown *)mw, &IID_IWICMetadataWriter_t, "MetaReader(writer)");
        check_qi_probes((IUnknown *)mw, &IID_IWICPersistStream_t, "MetaReader(persist)");
        check_qi_probes((IUnknown *)mw, &IID_IWICStreamProvider_t, "MetaReader(stream_prov)");
        void **mvt = *(void ***)mw;
        /* IWICMetadataReader: 3=GetMetadataFormat, 4=GetMetadataHandlerInfo, 5=GetCount, 8=GetEnumerator */
        typedef HRESULT (WINAPI *pfn_GetFmt)(void *, GUID *);
        typedef HRESULT (WINAPI *pfn_GetInfo)(void *, void **);
        typedef HRESULT (WINAPI *pfn_GetEnum)(void *, void **);
        CHECK(((pfn_GetFmt)mvt[3])(mw, (GUID *)g_ro_page) == E_INVALIDARG, "MetaReader::GetMetadataFormat(RO)");
        CHECK(((pfn_GetInfo)mvt[4])(mw, (void **)g_ro_page) == E_INVALIDARG, "MetaReader::GetMetadataHandlerInfo(RO)");
        CHECK(((pfn_GetEnum)mvt[8])(mw, (void **)g_ro_page) == E_INVALIDARG, "MetaReader::GetEnumerator(RO)");
        void *en = NULL;
        if (SUCCEEDED(((pfn_GetEnum)mvt[8])(mw, &en)) && en) {
            check_qi_probes((IUnknown *)en, &IID_IUnknown, "EnumItems");
            void **evt = *(void ***)en;
            /* IWICEnumMetadataItem: 6=Clone */
            typedef HRESULT (WINAPI *pfn_Clone)(void *, void **);
            CHECK(((pfn_Clone)evt[6])(en, (void **)g_ro_page) == E_INVALIDARG, "EnumItems::Clone(RO)");
            IUnknown_Release((IUnknown *)en);
        }
        IUnknown_Release((IUnknown *)mw);
    }

    /* 7b: CreateQueryWriter (IWICImagingFactory slot 26) + QueryWriter probes */
    hr = ((pfn_CreateQueryWriter)cfvt[26])(cf, &GUID_MetaFmt_tEXt_t, NULL, (void **)g_ro_page);
    CHECK(hr == E_INVALIDARG, "CreateQueryWriter(RO out) -> E_INVALIDARG (0x%08lx)", (unsigned long)hr);
    void *qw = NULL;
    hr = ((pfn_CreateQueryWriter)cfvt[26])(cf, &GUID_MetaFmt_tEXt_t, NULL, &qw);
    CHECK(hr == S_OK && qw != NULL, "CreateQueryWriter(tEXt) ok hr=0x%08lx", (unsigned long)hr);
    if (qw) {
        check_qi_probes((IUnknown *)qw, &IID_IWICMetadataQueryWriter_t, "QueryWriter");
        void **qvt = *(void ***)qw;
        /* IWICMetadataQueryReader: 3=GetContainerFormat, 4=GetLocation, 6=GetEnumerator */
        typedef HRESULT (WINAPI *pfn_GetCF)(void *, GUID *);
        typedef HRESULT (WINAPI *pfn_GetLoc)(void *, UINT, WCHAR *, UINT *);
        typedef HRESULT (WINAPI *pfn_GetEnumS)(void *, void **);
        CHECK(((pfn_GetCF)qvt[3])(qw, (GUID *)g_ro_page) == E_INVALIDARG, "QueryWriter::GetContainerFormat(RO)");
        UINT act = 0;
        CHECK(((pfn_GetLoc)qvt[4])(qw, 0, NULL, (UINT *)g_ro_page) == E_INVALIDARG, "QueryWriter::GetLocation(RO actual)");
        CHECK(((pfn_GetLoc)qvt[4])(qw, 64, (WCHAR *)g_ro_page, &act) == E_INVALIDARG, "QueryWriter::GetLocation(RO buf)");
        void *es = NULL;
        if (SUCCEEDED(((pfn_GetEnumS)qvt[6])(qw, &es)) && es) {
            check_qi_probes((IUnknown *)es, &IID_IUnknown, "EnumStrings");
            void **svt = *(void ***)es;
            /* IEnumString: 3=Next, 6=Clone */
            typedef HRESULT (WINAPI *pfn_NextS)(void *, ULONG, WCHAR **, ULONG *);
            typedef HRESULT (WINAPI *pfn_CloneS)(void *, void **);
            ULONG fetched = 0;
            CHECK(((pfn_NextS)svt[3])(es, 1, (WCHAR **)g_ro_page, &fetched) == E_INVALIDARG, "EnumStrings::Next(RO)");
            CHECK(((pfn_CloneS)svt[6])(es, (void **)g_ro_page) == E_INVALIDARG, "EnumStrings::Clone(RO)");
            IUnknown_Release((IUnknown *)es);
        }
        IUnknown_Release((IUnknown *)qw);
    }

    /* 7c: MetadataReaderInfo & MetadataWriterInfo QI + getter + CreateInstance probes */
    void *ci = NULL;
    hr = ((pfn_CreateCompInfo)cfvt[6])(cf, &CLSID_WICTextReader_t, &ci);
    CHECK(hr == S_OK && ci != NULL, "CreateComponentInfo(WICTextMetadataReader) ok");
    if (ci) {
        check_qi_probes((IUnknown *)ci, &IID_IWICMetadataReaderInfo_t, "MetadataReaderInfo");
        void *ri = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)ci, &IID_IWICMetadataReaderInfo_t, &ri);
        CHECK(hr == S_OK && ri != NULL, "QI IWICMetadataReaderInfo ok");
        if (ri) {
            void **rvt = *(void ***)ri;
            /* IWICComponentInfo: 3=GetComponentType, 4=GetCLSID, 5=GetSigningStatus, 7=GetVendorGUID
               IWICMetadataHandlerInfo: 11=GetMetadataFormat, 12=GetContainerFormats, 15=DoesRequireFullStream
               IWICMetadataReaderInfo: 18=GetPatterns, 20=CreateInstance */
            typedef HRESULT (WINAPI *pfn_GetDW)(void *, DWORD *);
            typedef HRESULT (WINAPI *pfn_GetG)(void *, GUID *);
            typedef HRESULT (WINAPI *pfn_GetCFs)(void *, UINT, GUID *, UINT *);
            typedef HRESULT (WINAPI *pfn_GetPats)(void *, const GUID *, UINT, void *, UINT *, UINT *);
            typedef HRESULT (WINAPI *pfn_CreateInst)(void *, void **);
            UINT act = 0, cnt = 0;
            CHECK(((pfn_GetDW)rvt[3])(ri, (DWORD *)g_ro_page) == E_INVALIDARG, "MetaInfo::GetComponentType(RO)");
            CHECK(((pfn_GetG)rvt[4])(ri, (GUID *)g_ro_page) == E_INVALIDARG, "MetaInfo::GetCLSID(RO)");
            CHECK(((pfn_GetDW)rvt[5])(ri, (DWORD *)g_ro_page) == E_INVALIDARG, "MetaInfo::GetSigningStatus(RO)");
            CHECK(((pfn_GetG)rvt[7])(ri, (GUID *)g_ro_page) == E_INVALIDARG, "MetaInfo::GetVendorGUID(RO)");
            CHECK(((pfn_GetG)rvt[11])(ri, (GUID *)g_ro_page) == E_INVALIDARG, "MetaInfo::GetMetadataFormat(RO)");
            CHECK(((pfn_GetCFs)rvt[12])(ri, 1, (GUID *)g_ro_page, &act) == E_INVALIDARG, "MetaInfo::GetContainerFormats(RO)");
            CHECK(((pfn_GetDW)rvt[15])(ri, (DWORD *)g_ro_page) == E_INVALIDARG, "MetaInfo::DoesRequireFullStream(RO)");
            CHECK(((pfn_GetPats)rvt[18])(ri, (const GUID *)g_na_page, 0, NULL, &cnt, &act) == E_INVALIDARG, "MetaReaderInfo::GetPatterns(NA)");
            CHECK(((pfn_GetPats)rvt[18])(ri, &GUID_ContainerPng_t, 0, NULL, (UINT *)g_ro_page, &act) == E_INVALIDARG, "MetaReaderInfo::GetPatterns(RO cnt)");
            CHECK(((pfn_CreateInst)rvt[20])(ri, (void **)g_ro_page) == E_INVALIDARG, "MetaReaderInfo::CreateInstance(RO)");
            IUnknown_Release((IUnknown *)ri);
        }
        IUnknown_Release((IUnknown *)ci);
    }

    void *wci = NULL;
    hr = ((pfn_CreateCompInfo)cfvt[6])(cf, &CLSID_WICTextWriter_real, &wci);
    if (hr == S_OK && wci) {
        check_qi_probes((IUnknown *)wci, &IID_IWICMetadataWriterInfo_t, "MetadataWriterInfo");
        void *wi = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)wci, &IID_IWICMetadataWriterInfo_t, &wi)) && wi) {
            void **wvt = *(void ***)wi;
            /* IWICMetadataWriterInfo: 19=CreateInstance */
            typedef HRESULT (WINAPI *pfn_CreateInst)(void *, void **);
            CHECK(((pfn_CreateInst)wvt[19])(wi, (void **)g_ro_page) == E_INVALIDARG, "MetaWriterInfo::CreateInstance(RO)");
            IUnknown_Release((IUnknown *)wi);
        }
        IUnknown_Release((IUnknown *)wci);
    }

    /* 7d: Decode PNG with tEXt chunk to get BlockReader & QueryReader */
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(kTinyPngWithText));
    if (hg) {
        void *p = GlobalLock(hg);
        memcpy(p, kTinyPngWithText, sizeof(kTinyPngWithText));
        GlobalUnlock(hg);
        IStream *stm = NULL;
        if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm)) && stm) {
            void *dec = NULL;
            hr = ((pfn_CreateDecStream)cfvt[4])(cf, stm, NULL, 0, &dec);
            CHECK(hr == S_OK && dec != NULL, "PNG decode ok hr=0x%08lx", (unsigned long)hr);
            if (dec) {
                void **dvt = *(void ***)dec;
                /* IWICBitmapDecoder: 13=GetFrame */
                typedef HRESULT (WINAPI *pfn_GetFrame)(void *, UINT, void **);
                void *frame = NULL;
                if (SUCCEEDED(((pfn_GetFrame)dvt[13])(dec, 0, &frame)) && frame) {
                    void **fvt = *(void ***)frame;
                    /* IWICBitmapFrameDecode: 8=GetMetadataQueryReader */
                    typedef HRESULT (WINAPI *pfn_GetQR)(void *, void **);
                    void *qr = NULL;
                    if (SUCCEEDED(((pfn_GetQR)fvt[8])(frame, &qr)) && qr) {
                        check_qi_probes((IUnknown *)qr, &IID_IWICMetadataQueryReader_t, "QueryReader");
                        void **qrvt = *(void ***)qr;
                        typedef HRESULT (WINAPI *pfn_GetCF)(void *, GUID *);
                        CHECK(((pfn_GetCF)qrvt[3])(qr, (GUID *)g_ro_page) == E_INVALIDARG, "QueryReader::GetContainerFormat(RO)");
                        IUnknown_Release((IUnknown *)qr);
                    }
                    void *br = NULL;
                    if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)frame, &IID_IWICMetadataBlockReader_t, &br)) && br) {
                        check_qi_probes((IUnknown *)br, &IID_IWICMetadataBlockReader_t, "BlockReader");
                        void **bvt = *(void ***)br;
                        /* 3=GetContainerFormat, 4=GetCount, 5=GetReaderByIndex, 6=GetEnumerator */
                        typedef HRESULT (WINAPI *pfn_GetCF)(void *, GUID *);
                        typedef HRESULT (WINAPI *pfn_GetCnt)(void *, UINT *);
                        typedef HRESULT (WINAPI *pfn_GetRdr)(void *, UINT, void **);
                        typedef HRESULT (WINAPI *pfn_GetEn)(void *, void **);
                        CHECK(((pfn_GetCF)bvt[3])(br, (GUID *)g_ro_page) == E_INVALIDARG, "BlockReader::GetContainerFormat(RO)");
                        CHECK(((pfn_GetCnt)bvt[4])(br, (UINT *)g_ro_page) == E_INVALIDARG, "BlockReader::GetCount(RO)");
                        CHECK(((pfn_GetRdr)bvt[5])(br, 0, (void **)g_ro_page) == E_INVALIDARG, "BlockReader::GetReaderByIndex(RO)");
                        CHECK(((pfn_GetEn)bvt[6])(br, (void **)g_ro_page) == E_INVALIDARG, "BlockReader::GetEnumerator(RO)");
                        IUnknown_Release((IUnknown *)br);
                    }
                    IUnknown_Release((IUnknown *)frame);
                }
                IUnknown_Release((IUnknown *)dec);
            }
            IStream_Release(stm);
        }
    }
    IUnknown_Release((IUnknown *)cf);
}

/* ================================================================== 8. ndr_ext + rpc_rt */
typedef struct {
    void *RpcMsg;
    unsigned char *Buffer;
    unsigned char *BufferStart;
    unsigned char *BufferEnd;
    unsigned char *BufferMark;
    unsigned long BufferLength;
    unsigned long MemorySize;
    unsigned char *Memory;
    int IsClient;
    int Pad[64];
} MIDL_STUB_MSG_T;

static void test_rpc_ndr(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "rpcrt4.dll loaded");
    if (!rpc) return;

    typedef DWORD (WINAPI *pfn_BindFromStrA)(unsigned char *, void **);
    typedef DWORD (WINAPI *pfn_BindFree)(void **);
    typedef void  (WINAPI *pfn_CtxSize)(MIDL_STUB_MSG_T *, unsigned char *, const BYTE *);
    typedef void  (WINAPI *pfn_CCtxMarsh)(void *, void *);
    typedef void  (WINAPI *pfn_CCtxUnmarsh)(void **, void *, void *, ULONG);
    typedef void  (WINAPI *pfn_CliCtxMarsh)(MIDL_STUB_MSG_T *, void *, int);
    typedef void  (WINAPI *pfn_CliCtxUnmarsh)(MIDL_STUB_MSG_T *, void **, void *);
    typedef void *(WINAPI *pfn_SrvCtxUnmarsh)(MIDL_STUB_MSG_T *);
    typedef void *(WINAPI *pfn_SrvCtxNewUnmarsh)(MIDL_STUB_MSG_T *, const BYTE *);
    typedef void  (WINAPI *pfn_SCtxMarsh)(void *, void *, void *);

    pfn_BindFromStrA fBind = (pfn_BindFromStrA)(void *)GetProcAddress(rpc, "RpcBindingFromStringBindingA");
    pfn_BindFree fUnbind = (pfn_BindFree)(void *)GetProcAddress(rpc, "RpcBindingFree");
    pfn_CtxSize fCtxSize = (pfn_CtxSize)(void *)GetProcAddress(rpc, "NdrContextHandleSize");
    pfn_CCtxMarsh fMarsh = (pfn_CCtxMarsh)(void *)GetProcAddress(rpc, "NDRCContextMarshall");
    pfn_CCtxUnmarsh fUnmarsh = (pfn_CCtxUnmarsh)(void *)GetProcAddress(rpc, "NDRCContextUnmarshall");
    pfn_CliCtxMarsh fCliMarsh = (pfn_CliCtxMarsh)(void *)GetProcAddress(rpc, "NdrClientContextMarshall");
    pfn_CliCtxUnmarsh fCliUnmarsh = (pfn_CliCtxUnmarsh)(void *)GetProcAddress(rpc, "NdrClientContextUnmarshall");
    pfn_SrvCtxUnmarsh fSrvUnmarsh = (pfn_SrvCtxUnmarsh)(void *)GetProcAddress(rpc, "NdrServerContextUnmarshall");
    pfn_SrvCtxNewUnmarsh fSrvNewUnmarsh = (pfn_SrvCtxNewUnmarsh)(void *)GetProcAddress(rpc, "NdrServerContextNewUnmarshall");
    pfn_SCtxMarsh fSCtxMarsh = (pfn_SCtxMarsh)(void *)GetProcAddress(rpc, "NDRSContextMarshall");

    CHECK(fBind && fUnbind && fCtxSize && fMarsh && fUnmarsh && fCliMarsh && fCliUnmarsh &&
          fSrvUnmarsh && fSrvNewUnmarsh && fSCtxMarsh,
          "rpcrt4 context handle exports resolved");

    DWORD code = 0;
    CATCH_RPC(code, fCtxSize((MIDL_STUB_MSG_T *)g_ro_page, NULL, NULL));
    CHECK(code == 87u, "NdrContextHandleSize(RO) -> RPC_S_INVALID_ARG (%lu)", (unsigned long)code);
    CATCH_RPC(code, fCtxSize((MIDL_STUB_MSG_T *)g_na_page, NULL, NULL));
    CHECK(code == 87u, "NdrContextHandleSize(NA) -> RPC_S_INVALID_ARG (%lu)", (unsigned long)code);

    CATCH_RPC(code, fMarsh(NULL, g_ro_page));
    CHECK(code == 87u, "NDRCContextMarshall(RO) -> RPC_S_INVALID_ARG (%lu)", (unsigned long)code);
    CATCH_RPC(code, fMarsh(NULL, g_na_page));
    CHECK(code == 87u, "NDRCContextMarshall(NA) -> RPC_S_INVALID_ARG (%lu)", (unsigned long)code);

    void *binding = NULL;
    DWORD st = fBind((unsigned char *)"ncalrpc:[h31_test_ep]", &binding);
    CHECK(st == 0 && binding != NULL, "RpcBindingFromStringBindingA ok st=%lu", (unsigned long)st);

    BYTE wire[20] = { 0 };
    wire[4] = 0x11; wire[5] = 0x22; wire[19] = 0x99; /* non-nil UUID */
    BYTE nil_wire[20] = { 0 };

    /* RO cctx must raise RPC_S_INVALID_ARG without leaking CCtx/binding ref */
    CATCH_RPC(code, fUnmarsh((void **)g_ro_page, binding, wire, 0x10));
    CHECK(code == 87u, "NDRCContextUnmarshall(RO cctx) -> RPC_S_INVALID_ARG (%lu)", (unsigned long)code);

    void *cctx = NULL;
    CATCH_RPC(code, fUnmarsh(&cctx, binding, g_na_page, 0x10));
    CHECK(code == 87u, "NDRCContextUnmarshall(NA wire) -> RPC_S_INVALID_ARG (%lu)", (unsigned long)code);

    /* NdrClientContextMarshall / Unmarshall probes */
    CATCH_RPC(code, fCliMarsh((MIDL_STUB_MSG_T *)g_na_page, NULL, 0));
    CHECK(code == 87u, "NdrClientContextMarshall(NA m) -> RPC_S_INVALID_ARG (%lu)", (unsigned long)code);

    MIDL_STUB_MSG_T m;
    memset(&m, 0, sizeof(m));
    m.Buffer = g_ro_page;
    m.BufferStart = g_ro_page;
    m.BufferEnd = g_ro_page + 64;
    CATCH_RPC(code, fCliMarsh(&m, NULL, 0));
    CHECK(code == 1783u /* RPC_X_BAD_STUB_DATA */, "NdrClientContextMarshall(RO buf) -> BAD_STUB_DATA (%lu)", (unsigned long)code);

    memset(&m, 0, sizeof(m));
    m.Buffer = wire;
    m.BufferStart = wire;
    m.BufferEnd = wire + 20;
    CATCH_RPC(code, fCliUnmarsh(&m, (void **)g_ro_page, binding));
    CHECK(code == 87u, "NdrClientContextUnmarshall(RO pctx) -> RPC_S_INVALID_ARG (%lu)", (unsigned long)code);

    memset(&m, 0, sizeof(m));
    m.Buffer = g_na_page;
    m.BufferStart = g_na_page;
    m.BufferEnd = g_na_page + 64;
    CATCH_RPC(code, fCliUnmarsh(&m, &cctx, binding));
    CHECK(code == 1783u, "NdrClientContextUnmarshall(NA buf) -> BAD_STUB_DATA (%lu)", (unsigned long)code);

    /* NdrServerContextUnmarshall / NdrServerContextNewUnmarshall probes */
    CATCH_RPC(code, fSrvUnmarsh((MIDL_STUB_MSG_T *)g_ro_page));
    CHECK(code == 87u, "NdrServerContextUnmarshall(RO m) -> RPC_S_INVALID_ARG (%lu)", (unsigned long)code);
    CATCH_RPC(code, fSrvUnmarsh((MIDL_STUB_MSG_T *)g_na_page));
    CHECK(code == 87u, "NdrServerContextUnmarshall(NA m) -> RPC_S_INVALID_ARG (%lu)", (unsigned long)code);
    CATCH_RPC(code, fSrvNewUnmarsh((MIDL_STUB_MSG_T *)g_ro_page, NULL));
    CHECK(code == 87u, "NdrServerContextNewUnmarshall(RO m) -> RPC_S_INVALID_ARG (%lu)", (unsigned long)code);
    CATCH_RPC(code, fSrvNewUnmarsh((MIDL_STUB_MSG_T *)g_na_page, NULL));
    CHECK(code == 87u, "NdrServerContextNewUnmarshall(NA m) -> RPC_S_INVALID_ARG (%lu)", (unsigned long)code);

    memset(&m, 0, sizeof(m));
    m.Buffer = g_na_page;
    m.BufferStart = g_na_page;
    m.BufferEnd = g_na_page + 64;
    CATCH_RPC(code, fSrvUnmarsh(&m));
    CHECK(code == 1783u, "NdrServerContextUnmarshall(NA buf) -> BAD_STUB_DATA (%lu)", (unsigned long)code);
    CATCH_RPC(code, fSrvNewUnmarsh(&m, NULL));
    CHECK(code == 1783u, "NdrServerContextNewUnmarshall(NA buf) -> BAD_STUB_DATA (%lu)", (unsigned long)code);

    /* Unmapped m->RpcMsg with valid nil wire buffer must not fault reading DataRepresentation;
       outside an active RPC server call, tt_NDRSContextUnmarshall raises RPC_X_SS_CANNOT_GET_CALL_HANDLE (1779) */
    void *sctx = NULL;
    memset(&m, 0, sizeof(m));
    m.RpcMsg = g_na_page;
    m.Buffer = nil_wire;
    m.BufferStart = nil_wire;
    m.BufferEnd = nil_wire + 20;
    CATCH_RPC(code, { sctx = fSrvUnmarsh(&m); });
    CHECK(code == 1779u,
          "NdrServerContextUnmarshall(NA RpcMsg, valid buf) -> RPC_X_SS_CANNOT_GET_CALL_HANDLE (%lu)", (unsigned long)code);
    if (sctx) {
        BYTE tmp_s[20];
        fSCtxMarsh(sctx, tmp_s, NULL);
    }
    sctx = NULL;
    memset(&m, 0, sizeof(m));
    m.RpcMsg = g_na_page;
    m.Buffer = nil_wire;
    m.BufferStart = nil_wire;
    m.BufferEnd = nil_wire + 20;
    CATCH_RPC(code, { sctx = fSrvNewUnmarsh(&m, NULL); });
    CHECK(code == 1779u,
          "NdrServerContextNewUnmarshall(NA RpcMsg, valid buf) -> RPC_X_SS_CANNOT_GET_CALL_HANDLE (%lu)", (unsigned long)code);
    if (sctx) {
        BYTE tmp_s[20];
        fSCtxMarsh(sctx, tmp_s, NULL);
    }

    /* Valid round-trip */
    CATCH_RPC(code, fUnmarsh(&cctx, binding, wire, 0x10));
    CHECK(code == 0 && cctx != NULL, "NDRCContextUnmarshall valid ok (code=%lu)", (unsigned long)code);
    BYTE out_wire[20] = { 0 };
    CATCH_RPC(code, fMarsh(cctx, out_wire));
    CHECK(code == 0 && memcmp(out_wire, wire, 20) == 0, "NDRCContextMarshall round-trip matches");
    CATCH_RPC(code, fUnmarsh(&cctx, binding, nil_wire, 0x10));
    CHECK(code == 0 && cctx == NULL, "NDRCContextUnmarshall nil closes cctx");

    if (binding) CHECK(fUnbind(&binding) == 0, "RpcBindingFree ok");
    FreeLibrary(rpc);
}

/* ================================================================== 9. orpc */
/* Minimal COM object implementing ITypeInfo for ORPC >4096 disconnect + ReleaseTypeAttr SEH test */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    int throw_on_rel_ta;
    volatile LONG rel_ta_calls;
} FakeTypeInfo;

static TYPEATTR g_fake_ta;

static HRESULT WINAPI fti_QI(FakeTypeInfo *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ITypeInfo)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fti_AddRef(FakeTypeInfo *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI fti_Release(FakeTypeInfo *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI fti_GetTypeAttr(FakeTypeInfo *self, TYPEATTR **pp)
{
    (void)self;
    if (!pp) return E_INVALIDARG;
    memset(&g_fake_ta, 0, sizeof(g_fake_ta));
    g_fake_ta.typekind = TKIND_INTERFACE;
    g_fake_ta.cbSizeInstance = 4;
    *pp = &g_fake_ta;
    return S_OK;
}
static HRESULT WINAPI fti_StubE(FakeTypeInfo *self) { (void)self; return E_NOTIMPL; }
static void WINAPI fti_ReleaseTypeAttr(FakeTypeInfo *self, TYPEATTR *ta)
{
    (void)ta;
    InterlockedIncrement(&self->rel_ta_calls);
    if (self->throw_on_rel_ta) RaiseException(0xE0001440u, 0, 0, NULL);
}

static const void *g_fti_vtbl[22] = {
    (void *)fti_QI, (void *)fti_AddRef, (void *)fti_Release,
    (void *)fti_GetTypeAttr, (void *)fti_StubE, (void *)fti_StubE, (void *)fti_StubE,
    (void *)fti_StubE, (void *)fti_StubE, (void *)fti_StubE, (void *)fti_StubE,
    (void *)fti_StubE, (void *)fti_StubE, (void *)fti_StubE, (void *)fti_StubE,
    (void *)fti_StubE, (void *)fti_StubE, (void *)fti_StubE, (void *)fti_StubE,
    (void *)fti_ReleaseTypeAttr, (void *)fti_StubE, (void *)fti_StubE
};

static int write_objref_file(const char *path, IUnknown *obj, REFIID iid)
{
    IStream *stm = NULL;
    if (FAILED(CreateStreamOnHGlobal(NULL, TRUE, &stm))) return 0;
    HRESULT hr = CoMarshalInterface(stm, iid, obj, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
    if (FAILED(hr)) { IStream_Release(stm); return 0; }
    HGLOBAL hg = NULL;
    GetHGlobalFromStream(stm, &hg);
    SIZE_T sz = GlobalSize(hg);
    void *p = GlobalLock(hg);
    HANDLE fh = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    int ok = 0;
    if (fh != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        ok = WriteFile(fh, p, (DWORD)sz, &wr, NULL) && wr == (DWORD)sz;
        CloseHandle(fh);
    }
    GlobalUnlock(hg);
    IStream_Release(stm);
    return ok;
}

static HRESULT unmarshal_objref_file(const char *path, REFIID iid, void **out)
{
    *out = NULL;
    HANDLE fh = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (fh == INVALID_HANDLE_VALUE) return E_FAIL;
    DWORD sz = GetFileSize(fh, NULL);
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sz);
    void *p = GlobalLock(hg);
    DWORD rd = 0;
    ReadFile(fh, p, sz, &rd, NULL);
    GlobalUnlock(hg);
    CloseHandle(fh);
    IStream *stm = NULL;
    HRESULT hr = CreateStreamOnHGlobal(hg, TRUE, &stm);
    if (SUCCEEDED(hr)) {
        hr = CoUnmarshalInterface(stm, iid, out);
        IStream_Release(stm);
    }
    return hr;
}

/* Minimal IErrorInfo that raises SEH in AddRef when armed (pins exec_call saved_ei restore SEH path) */
typedef struct {
    const void *lpVtbl;
    volatile LONG refs;
    volatile LONG throw_on_addref;
    volatile LONG addref_calls;
    volatile LONG release_calls;
} FakeErrorInfo;

static HRESULT WINAPI fei_QI(FakeErrorInfo *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IErrorInfo)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fei_AddRef(FakeErrorInfo *self)
{
    InterlockedIncrement(&self->addref_calls);
    if (InterlockedExchange(&self->throw_on_addref, 0))
        RaiseException(0xE0001440u, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI fei_Release(FakeErrorInfo *self)
{
    InterlockedIncrement(&self->release_calls);
    return (ULONG)InterlockedDecrement(&self->refs);
}
static HRESULT WINAPI fei_GetGUID(FakeErrorInfo *self, GUID *g) { (void)self; if (g) memset(g, 0, sizeof(*g)); return S_OK; }
static HRESULT WINAPI fei_GetBstr(FakeErrorInfo *self, BSTR *b) { (void)self; if (b) *b = NULL; return S_OK; }
static HRESULT WINAPI fei_GetHelpCtx(FakeErrorInfo *self, DWORD *c) { (void)self; if (c) *c = 0; return S_OK; }

static const void *g_fei_vtbl[8] = {
    (void *)fei_QI, (void *)fei_AddRef, (void *)fei_Release,
    (void *)fei_GetGUID, (void *)fei_GetBstr, (void *)fei_GetBstr, (void *)fei_GetBstr, (void *)fei_GetHelpCtx
};

static int run_orpc_server(const char *dir)
{
    if (FAILED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED))) return 2;
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);

    char p_obj0[512], p_seh[512], p_ei[512];
    char p_ev1[128], p_ev2[128], p_ev3[128], p_ev4[128], p_ev5a[128], p_ev5b[128];
    const char *tag = strrchr(dir, '_') ? strrchr(dir, '_') + 1 : "0";
    snprintf(p_obj0, sizeof(p_obj0), "%s\\obj0.bin", dir);
    snprintf(p_seh, sizeof(p_seh), "%s\\seh.bin", dir);
    snprintf(p_ei, sizeof(p_ei), "%s\\ei.bin", dir);
    snprintf(p_ev1, sizeof(p_ev1), "Local\\H31OrpcEv1_%s", tag);
    snprintf(p_ev2, sizeof(p_ev2), "Local\\H31OrpcEv2_%s", tag);
    snprintf(p_ev3, sizeof(p_ev3), "Local\\H31OrpcEv3_%s", tag);
    snprintf(p_ev4, sizeof(p_ev4), "Local\\H31OrpcEv4_%s", tag);
    snprintf(p_ev5a, sizeof(p_ev5a), "Local\\H31OrpcEv5a_%s", tag);
    snprintf(p_ev5b, sizeof(p_ev5b), "Local\\H31OrpcEv5b_%s", tag);

    HANDLE ev1 = OpenEventA(EVENT_ALL_ACCESS, FALSE, p_ev1);
    HANDLE ev2 = OpenEventA(EVENT_ALL_ACCESS, FALSE, p_ev2);
    HANDLE ev3 = OpenEventA(EVENT_ALL_ACCESS, FALSE, p_ev3);
    HANDLE ev4 = OpenEventA(EVENT_ALL_ACCESS, FALSE, p_ev4);
    HANDLE ev5a = OpenEventA(EVENT_ALL_ACCESS, FALSE, p_ev5a);
    HANDLE ev5b = OpenEventA(EVENT_ALL_ACCESS, FALSE, p_ev5b);
    if (!ev1 || !ev2 || !ev3 || !ev4 || !ev5a || !ev5b) return 3;

    /* Export obj0 (connected initially), ei_obj (normal; triggers saved_ei SEH), and seh_obj (throws in ReleaseTypeAttr) */
    FakeTypeInfo obj0 = { g_fti_vtbl, 1, 0, 0 };
    FakeTypeInfo ei_obj = { g_fti_vtbl, 1, 0, 0 };
    FakeTypeInfo seh_obj = { g_fti_vtbl, 1, 1, 0 };
    if (!write_objref_file(p_obj0, (IUnknown *)&obj0, &IID_ITypeInfo)) return 4;
    if (!write_objref_file(p_ei, (IUnknown *)&ei_obj, &IID_ITypeInfo)) return 5;
    if (!write_objref_file(p_seh, (IUnknown *)&seh_obj, &IID_ITypeInfo)) return 6;
    SetEvent(ev1); /* signal client: objrefs ready */

    /* Pump STA messages while waiting for client to unmarshal all 3 objects */
    while (WaitForSingleObject(ev2, 0) != WAIT_OBJECT_0) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        MsgWaitForMultipleObjects(1, &ev2, FALSE, 20, QS_ALLINPUT);
    }

    /* Disconnect obj0 AND 4150 additional exported objects (> 4096 old cap!) */
    CoDisconnectObject((IUnknown *)&obj0, 0);
    IStream *scratch = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &scratch);
    for (int i = 0; i < 4150; i++) {
        FakeTypeInfo dummy = { g_fti_vtbl, 1, 0, 0 };
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Seek(scratch, z, STREAM_SEEK_SET, NULL);
        if (SUCCEEDED(CoMarshalInterface(scratch, &IID_IUnknown, (IUnknown *)&dummy, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL)))
            CoDisconnectObject((IUnknown *)&dummy, 0);
    }
    if (scratch) IStream_Release(scratch);

    /* Install outer thread IErrorInfo and arm AddRef SEH for the first ORPC call (ei_obj) */
    FakeErrorInfo fei = { g_fei_vtbl, 1, 0, 0, 0 };
    SetErrorInfo(0, (IErrorInfo *)&fei);
    InterlockedExchange(&fei.throw_on_addref, 1);

    LONG baseline_ei_refs = ei_obj.refs;
    LONG baseline_seh_refs = seh_obj.refs;
    SetEvent(ev3); /* signal client: 4151 objects disconnected & saved_ei armed */

    /* Pump STA messages until client finishes; signal ev5a after saved_ei SEH and ev5b after ReleaseTypeAttr SEH */
    int caught_seh = 0;
    while (WaitForSingleObject(ev4, 0) != WAIT_OBJECT_0) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            DWORD code = 0;
            CATCH_RPC(code, { TranslateMessage(&msg); DispatchMessageW(&msg); });
            if (code == 0xE0001440u) {
                caught_seh++;
                if (caught_seh == 1) SetEvent(ev5a);
                else if (caught_seh >= 2) SetEvent(ev5b);
            }
        }
        MsgWaitForMultipleObjects(1, &ev4, FALSE, 20, QS_ALLINPUT);
    }

    SetErrorInfo(0, NULL);

    /* Verify both SEH unwinds ran exec_call_cleanup with ZERO refcount leaks (saved_ei, ei_obj, seh_obj) */
    int rc = 0;
    if (seh_obj.rel_ta_calls < 1) { fprintf(stderr, "SRV: ReleaseTypeAttr not called\n"); rc = 7; }
    if (caught_seh < 2) { fprintf(stderr, "SRV: expected >=2 SEH unwinds, got %d\n", caught_seh); rc = 8; }
    if (fei.refs != 1 || fei.release_calls < 1) {
        fprintf(stderr, "SRV: saved_ei refcount leaked! refs=%ld rels=%ld\n",
                (long)fei.refs, (long)fei.release_calls);
        rc = 9;
    }
    if (ei_obj.refs != baseline_ei_refs) {
        fprintf(stderr, "SRV: ei_obj refcount leaked! got=%ld expected=%ld\n",
                (long)ei_obj.refs, (long)baseline_ei_refs);
        rc = 10;
    }
    if (seh_obj.refs != baseline_seh_refs) {
        fprintf(stderr, "SRV: seh_obj refcount leaked! got=%ld expected=%ld\n",
                (long)seh_obj.refs, (long)baseline_seh_refs);
        rc = 11;
    }
    CoDisconnectObject((IUnknown *)&ei_obj, 0);
    CoDisconnectObject((IUnknown *)&seh_obj, 0);
    if (ei_obj.refs != 1) {
        fprintf(stderr, "SRV: ei_obj refs after disconnect=%ld (expected 1)\n", (long)ei_obj.refs);
        rc = 12;
    }
    if (seh_obj.refs != 1) {
        fprintf(stderr, "SRV: seh_obj refs after disconnect=%ld (expected 1)\n", (long)seh_obj.refs);
        rc = 13;
    }
    RemoveVectoredExceptionHandler(veh);
    CloseHandle(ev1); CloseHandle(ev2); CloseHandle(ev3); CloseHandle(ev4);
    CloseHandle(ev5a); CloseHandle(ev5b);
    CoUninitialize();
    return rc;
}

typedef struct {
    ITypeInfo *ti;
    HRESULT hr;
    TYPEATTR *ta;
} OrpcCallArg;

static DWORD WINAPI orpc_call_thread(LPVOID p)
{
    OrpcCallArg *a = (OrpcCallArg *)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    a->hr = ITypeInfo_GetTypeAttr(a->ti, &a->ta);
    if (SUCCEEDED(a->hr) && a->ta) ITypeInfo_ReleaseTypeAttr(a->ti, a->ta);
    CoUninitialize();
    return 0;
}

static void test_orpc_full(void)
{
    char tmp[MAX_PATH], dir[512];
    char ev1n[128], ev2n[128], ev3n[128], ev4n[128], ev5an[128], ev5bn[128];
    GetTempPathA(sizeof(tmp), tmp);
    DWORD pid = GetCurrentProcessId();
    snprintf(dir, sizeof(dir), "%sh31_orpc_%lu", tmp, (unsigned long)pid);
    CreateDirectoryA(dir, NULL);
    snprintf(ev1n, sizeof(ev1n), "Local\\H31OrpcEv1_%lu", (unsigned long)pid);
    snprintf(ev2n, sizeof(ev2n), "Local\\H31OrpcEv2_%lu", (unsigned long)pid);
    snprintf(ev3n, sizeof(ev3n), "Local\\H31OrpcEv3_%lu", (unsigned long)pid);
    snprintf(ev4n, sizeof(ev4n), "Local\\H31OrpcEv4_%lu", (unsigned long)pid);
    snprintf(ev5an, sizeof(ev5an), "Local\\H31OrpcEv5a_%lu", (unsigned long)pid);
    snprintf(ev5bn, sizeof(ev5bn), "Local\\H31OrpcEv5b_%lu", (unsigned long)pid);

    HANDLE ev1 = CreateEventA(NULL, TRUE, FALSE, ev1n);
    HANDLE ev2 = CreateEventA(NULL, TRUE, FALSE, ev2n);
    HANDLE ev3 = CreateEventA(NULL, TRUE, FALSE, ev3n);
    HANDLE ev4 = CreateEventA(NULL, TRUE, FALSE, ev4n);
    HANDLE ev5a = CreateEventA(NULL, TRUE, FALSE, ev5an);
    HANDLE ev5b = CreateEventA(NULL, TRUE, FALSE, ev5bn);
    CHECK(ev1 && ev2 && ev3 && ev4 && ev5a && ev5b, "ORPC sync events created");

    char exe[MAX_PATH], cmd[1024];
    GetModuleFileNameA(NULL, exe, sizeof(exe));
    snprintf(cmd, sizeof(cmd), "\"%s\" --orpc-srv \"%s\"", exe, dir);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "spawned ORPC server child");
    if (ok) {
        CHECK(WaitForSingleObject(ev1, 15000) == WAIT_OBJECT_0, "ORPC server ready");

        char p_obj0[512], p_ei[512], p_seh[512];
        snprintf(p_obj0, sizeof(p_obj0), "%s\\obj0.bin", dir);
        snprintf(p_ei, sizeof(p_ei), "%s\\ei.bin", dir);
        snprintf(p_seh, sizeof(p_seh), "%s\\seh.bin", dir);

        ITypeInfo *p0 = NULL, *pe = NULL, *ps = NULL;
        CHECK(SUCCEEDED(unmarshal_objref_file(p_obj0, &IID_ITypeInfo, (void **)&p0)) && p0, "unmarshal obj0 ok");
        CHECK(SUCCEEDED(unmarshal_objref_file(p_ei, &IID_ITypeInfo, (void **)&pe)) && pe, "unmarshal ei_obj ok");
        CHECK(SUCCEEDED(unmarshal_objref_file(p_seh, &IID_ITypeInfo, (void **)&ps)) && ps, "unmarshal seh_obj ok");

        SetEvent(ev2);
        CHECK(WaitForSingleObject(ev3, 30000) == WAIT_OBJECT_0, "ORPC server finished 4151 disconnects");

        if (p0) {
            TYPEATTR *ta = NULL;
            HRESULT hr = ITypeInfo_GetTypeAttr(p0, &ta);
            CHECK(hr == (HRESULT)0x80010108u /* RPC_E_DISCONNECTED */,
                  "ORPC >4096 disconnects: obj0 returns RPC_E_DISCONNECTED (got 0x%08lx)", (unsigned long)hr);
            ITypeInfo_Release(p0);
        }

        /* 1. Trigger saved_ei restore SEH unwind on server STA (deterministic sync via ev5a) */
        if (pe) {
            OrpcCallArg arg_ei = { pe, S_OK, NULL };
            HANDLE thr_ei = CreateThread(NULL, 0, orpc_call_thread, &arg_ei, 0, NULL);
            CHECK(thr_ei != NULL, "spawned ORPC saved_ei SEH caller thread");
            if (thr_ei) {
                CHECK(WaitForSingleObject(ev5a, 15000) == WAIT_OBJECT_0, "ORPC server caught saved_ei SEH unwind");
                CHECK(WaitForSingleObject(thr_ei, 15000) == WAIT_OBJECT_0, "ORPC saved_ei caller thread returned");
                CloseHandle(thr_ei);
            }
        }

        /* 2. Trigger ReleaseTypeAttr SEH unwind on server STA (deterministic sync via ev5b) */
        if (ps) {
            OrpcCallArg arg = { ps, S_OK, NULL };
            HANDLE thr = CreateThread(NULL, 0, orpc_call_thread, &arg, 0, NULL);
            CHECK(thr != NULL, "spawned ORPC ReleaseTypeAttr SEH caller thread");
            if (thr) {
                CHECK(WaitForSingleObject(ev5b, 15000) == WAIT_OBJECT_0, "ORPC server caught ReleaseTypeAttr SEH unwind");
                SetEvent(ev4); /* let server verify all refcounts == baseline and exit */
                CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "ORPC server exited cleanly");
                DWORD ec = 999;
                GetExitCodeProcess(pi.hProcess, &ec);
                CHECK(ec == 0, "ORPC server exit code == 0 (no saved_ei/call_itf leaks on SEH unwind, got %lu)", (unsigned long)ec);
                CHECK(WaitForSingleObject(thr, 15000) == WAIT_OBJECT_0, "ORPC caller thread returned after server exit");
                CloseHandle(thr);
            } else {
                SetEvent(ev4);
            }
            ITypeInfo_Release(ps);
        } else {
            SetEvent(ev4);
            WaitForSingleObject(pi.hProcess, 15000);
        }
        if (pe) ITypeInfo_Release(pe);
        DeleteFileA(p_obj0);
        DeleteFileA(p_ei);
        DeleteFileA(p_seh);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    RemoveDirectoryA(dir);
    CloseHandle(ev1); CloseHandle(ev2); CloseHandle(ev3); CloseHandle(ev4);
    CloseHandle(ev5a); CloseHandle(ev5b);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--orpc-srv") == 0)
        return run_orpc_server(argv[2]);

    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "probe pages allocated");
    if (g_ro_page) {
        DWORD oldp = 0;
        memset(g_ro_page, 0xAA, 4096);
        VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);
    }

    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx ok");

    test_ntdll_sec_ext();
    test_appmodel();
    test_ws2_32();
    test_rasapi32_pbk();
    test_crypto();
    test_dsound();
    test_wic_meta();
    test_rpc_ndr();
    test_orpc_full();

    CoUninitialize();
    RemoveVectoredExceptionHandler(veh);
    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_na_page) VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H31_SEC_RPC_APPM_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H31_SEC_RPC_APPM_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
