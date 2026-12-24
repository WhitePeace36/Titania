/* Wave 1440: numbers, structures and parameter lists of Microsoft's headers that Titania had wrong (scan "constants",
 * checked here: CONST-10 to 13, 15, 17, 39, 49, 51 to 56, 58, 59, 91, 107, 138, 139, 145, 148, 154, 174, 175). Every number here is written out: MinGW's names are not asked. */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "abi32.h"
#include "k32_names.h"
#include "crypt32_fixtures.h"

static int g_fail;
#define IS(what, got, want) do { \
    long long g_ = (long long)(got), w_ = (long long)(want); \
    if (g_ != w_) { printf("FAIL line %d: %s: %#llx, Windows %#llx\n", __LINE__, what, g_, w_); g_fail++; } } while (0)
#define FN(ret, name, dll, ...) ret (WINAPI *name)(__VA_ARGS__) = (void *)GetProcAddress(LoadLibraryA(dll), #name); \
    if (!name) { printf("FAIL line %d: %s is missing\n", __LINE__, #name); g_fail++; return; }
#define ERR(call) (SetLastError(0), (call), GetLastError())

/* x86: the callee takes exactly its own arguments off the stack. One that does not cannot be called from C: ALL_POP ends the part. */
static int g_drift;
#ifdef __i386__
#define POPS(f, ...) do { const unsigned a_[] = { __VA_ARGS__ }; int d_ = abi32_esp_drift((const void *)f, a_, sizeof a_ / 4, 0, NULL); \
    IS(#f ", stack pointer after the call", d_, 0); g_drift |= d_; } while (0)
#define W(x) ((unsigned)(uintptr_t)(x))
#else
#define POPS(...) do { } while (0)
#endif
#define ALL_POP do { if (g_drift) { g_drift = 0; return; } } while (0)

static void *jb[5];
static volatile DWORD g_code;
static volatile ULONG_PTR g_address;
static LONG CALLBACK on_raise(EXCEPTION_POINTERS *ep)
{
    if (!g_code) return EXCEPTION_CONTINUE_SEARCH;
    g_code = ep->ExceptionRecord->ExceptionCode;
    g_address = ep->ExceptionRecord->ExceptionInformation[1];
    __builtin_longjmp(jb, 1);
}
#define RAISES(call) ({ g_code = 1; g_address = 99; void *v_ = AddVectoredExceptionHandler(1, on_raise); if (!__builtin_setjmp(jb)) (void)(call); \
    RemoveVectoredExceptionHandler(v_); DWORD c_ = g_code; g_code = 0; c_; })

/* ---- parameter lists ---- */
static void attestation(void)
{
    FN(BOOL, GetRuntimeAttestationReport, "kernelbase.dll", const BYTE *, UINT16, UINT64, void *, UINT32 *)
    BYTE nonce[32] = { 1 }, buf[16];
    UINT32 size = sizeof buf;
    POPS(GetRuntimeAttestationReport, W(nonce), 1, 1, 0, W(buf), W(&size));
    ALL_POP;
    size = sizeof buf;
    memset(buf, 0xAA, sizeof buf);
    IS("GetRuntimeAttestationReport", ERR(GetRuntimeAttestationReport(nonce, 1, 1, buf, &size)), 50);
    IS("GetRuntimeAttestationReport size", size, 0);
    IS("GetRuntimeAttestationReport buffer", *(DWORD *)buf, 0xAAAAAAAA);
}
static void package_dependencies(void)
{
    FN(HRESULT, TryCreatePackageDependency, "kernelbase.dll", PSID, LPCWSTR, UINT64, int, int, LPCWSTR, int, LPWSTR *)
    FN(HRESULT, AddPackageDependency2, "kernelbase.dll", LPCWSTR, INT32, int, HANDLE *, LPWSTR *)
    FN(HRESULT, FindPackageDependency, "kernelbase.dll", const void *, UINT32 *, LPWSTR **)
    FN(HRESULT, GetPackageDependencyInformation, "kernelbase.dll", LPCWSTR, PSID *, LPWSTR *, UINT64 *, int *, int *, LPWSTR *, int *, FILETIME *)
    FN(HRESULT, GetProcessesUsingPackageDependency, "kernelbase.dll", LPCWSTR, PSID, BOOL, UINT32 *, DWORD **)
    void *const no = (void *)(uintptr_t)0x5A5A5A5A;
    LPWSTR id = NULL, name = no;
    HANDLE ctx = no;
    POPS(AddPackageDependency2, W(L"none"), 0, 0, 0, 0);
    POPS(FindPackageDependency, 0, 0, 0);
    POPS(GetPackageDependencyInformation, W(L"none"), 0, 0, 0, 0, 0, 0, 0, 0);
    POPS(GetProcessesUsingPackageDependency, W(L"none"), 0, 0, 0, 0);
    ALL_POP;
    IS("TryCreatePackageDependency", TryCreatePackageDependency(NULL, L"Const.Core_1234567890abc", 0, 0, 0, NULL, 1 /* do not look for the package */, &id), 0);
    /* CONST-11: recorded for AddPackageDependency (sweep117, q1440.install.AddPackageDependency.unknown_id), inferred for the 2 */
    IS("AddPackageDependency2, unknown id", AddPackageDependency2(L"none", 0, 0, &ctx, &name), (HRESULT)0x80070490);
    IS("AddPackageDependency2, unknown id, context", (uintptr_t)ctx, 0);
    IS("AddPackageDependency2, unknown id, name", (uintptr_t)name, 0);

    struct { PSID user; BOOL system; LPCWSTR family; } criteria = { NULL, FALSE, L"No.Such_1234567890abc" };
    UINT32 count = 77;
    LPWSTR *ids = no;
    IS("FindPackageDependency", FindPackageDependency(&criteria, &count, &ids), 0);
    IS("FindPackageDependency count", count, 0);
    IS("FindPackageDependency ids", (uintptr_t)ids, 0);
    IS("FindPackageDependency(NULL)", FindPackageDependency(NULL, &count, &ids), (HRESULT)0x80070057);

    PSID user = no;
    LPWSTR family = no, artifact = no;
    UINT64 version = 77;
    int archs = 77, kind = 77, options = 77;
    FILETIME time = { 77, 77 };
    IS("GetPackageDependencyInformation", GetPackageDependencyInformation(L"none", &user, &family, &version, &archs, &kind, &artifact, &options, &time), (HRESULT)0x80070490);
    IS("GetPackageDependencyInformation out", (uintptr_t)user | (uintptr_t)family | (uintptr_t)artifact | version | archs | kind | options | time.dwLowDateTime | time.dwHighDateTime, 0);
    IS("GetPackageDependencyInformation without out values", GetPackageDependencyInformation(L"none", NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL), (HRESULT)0x80070490);

    BYTE sid[] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
    DWORD *pids = no;
    count = 77;
    IS("GetProcessesUsingPackageDependency", GetProcessesUsingPackageDependency(L"none", sid, TRUE, &count, &pids), 0);
    IS("GetProcessesUsingPackageDependency count", count, 0);
    IS("GetProcessesUsingPackageDependency pids", (uintptr_t)pids, 0);
    IS("GetProcessesUsingPackageDependency SID", sid[0], 1);
}
static void WINAPI buffer_done(void *buffer, void *ctx) { (void)buffer; (void)ctx; }
static void trace_buffers(void)
{
    FN(UINT64, OpenTraceFromBufferStream, "sechost.dll", const void *, void *, void *)
    FN(ULONG, ProcessTraceAddBufferToBufferStream, "sechost.dll", UINT64, const void *, ULONG)
    FN(ULONG, CloseTrace, "sechost.dll", UINT64)
    void *options[8] = { 0 };
    BYTE buf[128] = { 0 };
    POPS(ProcessTraceAddBufferToBufferStream, 0, 0, W(buf), sizeof buf);
    ALL_POP;
    UINT64 h = OpenTraceFromBufferStream(options, (void *)buffer_done, NULL);
    IS("ProcessTraceAddBufferToBufferStream", ProcessTraceAddBufferToBufferStream(h, buf, sizeof buf), 0);
    CloseTrace(h);
}
static void serialized_store(void)
{
    FN(HRESULT, SslDeserializeCertificateStore, "schannel.dll", CERT_BLOB, PCCERT_CONTEXT *)
    HCERTSTORE s = CertOpenStore((LPCSTR)2 /* MEMORY */, 0, 0, 0, NULL);
    CertAddEncodedCertificateToStore(s, 1, fx_leaf_der, sizeof fx_leaf_der, 4 /* ADD_ALWAYS */, NULL);
    static BYTE store[4096];
    CERT_BLOB blob = { sizeof store, store };
    IS("CertSaveStore", CertSaveStore(s, 0x10001, 1 /* AS_STORE */, 2 /* TO_MEMORY */, &blob, 0), TRUE);
    CertCloseStore(s, 0);
    PCCERT_CONTEXT c = NULL;
    IS("SslDeserializeCertificateStore", SslDeserializeCertificateStore(blob, &c), 0);
    IS("SslDeserializeCertificateStore certificate", c && c->cbCertEncoded == sizeof fx_leaf_der && !memcmp(c->pbCertEncoded, fx_leaf_der, sizeof fx_leaf_der), 1);
    if (c) CertFreeCertificateContext(c);
    blob.pbData = (BYTE *)"nothing"; blob.cbData = 7;
    IS("SslDeserializeCertificateStore of no store", SslDeserializeCertificateStore(blob, &c) < 0 && !c, 1);
}

/* ---- numbers ---- */
#define TREE L"CURRENT_USER\\Software\\ConstCore1440"
static int g_answer, g_calls;
static void WINAPI progress(LPWSTR name, DWORD status, PROG_INVOKE_SETTING *setting, PVOID args, BOOL set)
{
    (void)name; (void)status; (void)args; (void)set;
    if (!g_calls++) *(int *)setting = g_answer;
}
/* how many of the two subkeys, which have an entry of their own, the tree call changed until the callback gave its answer */
static int tree_reset(int answer)
{
    static WCHAR names[3][64] = { TREE, TREE L"\\a", TREE L"\\b" };
    DWORD everyone[3] = { 0x101, 0x01000000, 0 }, acl[7] = { 0x1C0002, 1, 0x00140000, 0x000F003F };   /* one entry: Everyone, KEY_ALL_ACCESS */
    int changed = 0;
    memcpy(acl + 4, everyone, sizeof everyone);
    for (int i = 0; i < 3; i++) {
        HKEY k = NULL;
        RegCreateKeyExW(HKEY_CURRENT_USER, wcschr(names[i], L'\\') + 1, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
        RegCloseKey(k);
        IS("SetNamedSecurityInfo", SetNamedSecurityInfoW(names[i], SE_REGISTRY_KEY, 0x80000004, NULL, NULL, (ACL *)acl, NULL), 0);
    }
    g_answer = answer;
    g_calls = 0;
    IS("TreeResetNamedSecurityInfo", TreeResetNamedSecurityInfoW(names[0], SE_REGISTRY_KEY, 4, NULL, NULL, (ACL *)acl, NULL, FALSE, (FN_PROGRESS)(void *)progress, 2 /* every object */, NULL), 0);
    for (int i = 1; i < 3; i++) {
        ACL *a = NULL;
        PSECURITY_DESCRIPTOR sd = NULL;
        GetNamedSecurityInfoW(names[i], SE_REGISTRY_KEY, 4, NULL, NULL, &a, NULL, &sd);
        BOOL own = FALSE;
        for (int j = 0; a && j < a->AceCount; j++) {
            ACE_HEADER *e;
            if (GetAce(a, j, (void **)&e) && !(e->AceFlags & 0x10) && !memcmp((BYTE *)e + 8, everyone, sizeof everyone)) own = TRUE;
        }
        changed += !own;
        LocalFree(sd);
    }
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\ConstCore1440");
    return changed;
}
static void security(void)
{
    IS("ProgressCancelOperation is 4: subkeys changed", tree_reset(4), 1);
    IS("ProgressRetryOperation is 5: subkeys changed", tree_reset(5), 2);

    DWORD everyone[3] = { 0x101, 0x01000000, 0 }, acl[2] = { 0x80004, 0 };   /* ACL_REVISION_DS, no room for an entry */
    IS("AddAccessAllowedObjectAce, small ACL", ERR(AddAccessAllowedObjectAce((ACL *)acl, 4, 0, 1, NULL, NULL, everyone)), 1344);
    IS("AddAccessDeniedObjectAce, small ACL", ERR(AddAccessDeniedObjectAce((ACL *)acl, 4, 0, 1, NULL, NULL, everyone)), 1344);
}
static void trusted_domain(void)
{
    typedef struct { USHORT len, max; WCHAR *s; } us;
    FN(LONG, LsaOpenPolicy, "advapi32.dll", void *, void *, DWORD, HANDLE *)
    FN(LONG, LsaClose, "advapi32.dll", HANDLE)
    FN(LONG, LsaFreeMemory, "advapi32.dll", void *)
    FN(LONG, LsaCreateTrustedDomain, "advapi32.dll", HANDLE, void *, DWORD, HANDLE *)
    FN(LONG, LsaOpenTrustedDomain, "advapi32.dll", HANDLE, PSID, DWORD, HANDLE *)
    FN(LONG, LsaQueryInfoTrustedDomain, "advapi32.dll", HANDLE, int, void **)
    FN(LONG, LsaSetInformationTrustedDomain, "advapi32.dll", HANDLE, int, void *)
    FN(LONG, LsaDeleteTrustedDomain, "advapi32.dll", HANDLE, PSID)
    DWORD sid[] = { 0x401, 0x05000000, 21, 1440, 1441, 1442 }, posix = 0x10000;
    static WCHAR name[] = L"const.core";
    struct { us name; void *sid; } info = { { 20, 22, name }, sid };
    void *attributes[8] = { 0 }, *buf;
    HANDLE pol = NULL, h = NULL, e = NULL, w = NULL;
    IS("LsaOpenPolicy", LsaOpenPolicy(NULL, attributes, 0xF0FFF, &pol), 0);
    IS("LsaCreateTrustedDomain", LsaCreateTrustedDomain(pol, &info, 0xF007F, &h), 0);
    IS("LsaOpenTrustedDomain(GENERIC_EXECUTE)", LsaOpenTrustedDomain(pol, sid, 0x20000000, &e), 0);
    buf = NULL;
    IS("TRUSTED_EXECUTE has QUERY_CONTROLLERS", LsaQueryInfoTrustedDomain(e, 2, &buf), 0);
    if (buf) LsaFreeMemory(buf);
    buf = NULL;
    IS("TRUSTED_EXECUTE has QUERY_POSIX", LsaQueryInfoTrustedDomain(e, 3, &buf), 0);
    if (buf) LsaFreeMemory(buf);
    IS("LsaOpenTrustedDomain(GENERIC_WRITE)", LsaOpenTrustedDomain(pol, sid, 0x40000000, &w), 0);
    IS("TRUSTED_WRITE has SET_POSIX", LsaSetInformationTrustedDomain(w, 3, &posix), 0);
    IS("TRUSTED_WRITE has no QUERY_POSIX", LsaQueryInfoTrustedDomain(w, 3, &buf), (LONG)0xC0000022);
    LsaClose(w); LsaClose(e); LsaClose(h);
    LsaDeleteTrustedDomain(pol, sid);
    LsaClose(pol);
}
static void ioring(void)
{
    typedef struct { DWORD required, advisory; } flags;
    typedef struct { DWORD kind; union { HANDLE h; UINT32 i; } u; } ref;
    FN(HRESULT, CreateIoRing, "kernelbase.dll", int, flags, UINT32, UINT32, HANDLE *)
    FN(HRESULT, BuildIoRingCancelRequest, "kernelbase.dll", HANDLE, ref, UINT_PTR, UINT_PTR)
    FN(HRESULT, CloseIoRing, "kernelbase.dll", HANDLE)
    HANDLE r = NULL;
    IS("CreateIoRing, unknown version", CreateIoRing(9999, (flags){ 0, 0 }, 8, 16, &r), (HRESULT)0x80460003);
    IS("CreateIoRing, unknown required flag", CreateIoRing(3, (flags){ 0x80, 0 }, 8, 16, &r), (HRESULT)0x80460001);
    IS("CreateIoRing", CreateIoRing(3, (flags){ 0, 0 }, 8, 16, &r), 0);
    HRESULT hr = 0;
    for (int i = 0; i < 100 && !hr; i++) hr = BuildIoRingCancelRequest(r, (ref){ 0, { GetCurrentProcess() } }, 1, 2);
    IS("a full submission queue", hr, (HRESULT)0x80460002);
    CloseIoRing(r);
}
static void placeholders(void)
{
    FN(char, RtlSetThreadPlaceholderCompatibilityMode, "ntdll.dll", char)
    FN(char, RtlSetProcessPlaceholderCompatibilityMode, "ntdll.dll", char)
    IS("RtlSetThreadPlaceholderCompatibilityMode(9)", (signed char)RtlSetThreadPlaceholderCompatibilityMode(9), -1);
    IS("RtlSetProcessPlaceholderCompatibilityMode(9)", (signed char)RtlSetProcessPlaceholderCompatibilityMode(9), -1);
}
static void ums(void)
{
    /* kernel32 has them on x64 only (kernel_exports_26100.inc: R(1, "QueryUmsThreadInformation", 0)): k32_fn wants that */
    BOOL (WINAPI *CreateUmsThreadContext)(void **) = (void *)k32_fn("CreateUmsThreadContext");
    BOOL (WINAPI *DeleteUmsThreadContext)(void *) = (void *)k32_fn("DeleteUmsThreadContext");
    BOOL (WINAPI *QueryUmsThreadInformation)(void *, int, void *, ULONG, ULONG *) = (void *)k32_fn("QueryUmsThreadInformation");
    IS("the three functions of UMS are there", CreateUmsThreadContext && DeleteUmsThreadContext && QueryUmsThreadInformation, TRUE);
    if (!CreateUmsThreadContext || !DeleteUmsThreadContext || !QueryUmsThreadInformation) return;
    void *ctx = NULL;
    BYTE b[16] = { 0 };
    IS("CreateUmsThreadContext", CreateUmsThreadContext(&ctx), TRUE);
    IS("UmsThreadIsSuspended is 5", QueryUmsThreadInformation(ctx, 5, b, 1, NULL), TRUE);
    IS("UmsThreadIsTerminated is 6", QueryUmsThreadInformation(ctx, 6, b, 1, NULL), TRUE);
    IS("UmsThreadPriority (2) cannot be asked", QueryUmsThreadInformation(ctx, 2, b, sizeof b, NULL), FALSE);
    IS("UmsThreadAffinity (3) cannot be asked", QueryUmsThreadInformation(ctx, 3, b, sizeof b, NULL), FALSE);
    DeleteUmsThreadContext(ctx);
}
static void ui_language(void)
{
    FN(LONG, RtlGetUILanguageInfo, "ntdll.dll", ULONG, LPCWSTR, LPWSTR, ULONG *, ULONG *)
    ULONG a = 0;
    IS("RtlGetUILanguageInfo", RtlGetUILanguageInfo(8, L"en-US\0", NULL, NULL, &a), 0);
    IS("RtlGetUILanguageInfo attributes (CONST-56, 174; sweep267 q1440.ui.en-US)", a, 0x171);
    a = 0;
    IS("GetUILanguageInfo", GetUILanguageInfo(8, L"en-US\0", NULL, NULL, &a), TRUE);
    IS("GetUILanguageInfo attributes (the same row)", a, 0x61);
}
/* CONST-59, sweep261 q1440.security.RtlMapSecurityErrorToNtStatus.*: these have a status, every other value comes back as it is */
static void security_errors(void)
{
    FN(LONG, RtlMapSecurityErrorToNtStatus, "ntdll.dll", LONG)
    static const DWORD rows[][2] = {
        { 0x80090300, 0xC000009A }, { 0x80090301, 0xC0000008 }, { 0x80090302, 0xC00000BB }, { 0x80090303, 0xC00000BE }, { 0x80090304, 0xC00000E5 },
        { 0x80090305, 0xC00000FE }, { 0x80090306, 0xC0000061 }, { 0x80090307, 0xC00000FE }, { 0x80090308, 0xC000000D }, { 0x80090309, 0xC000000D },
        { 0x8009030A, 0xC00000BB }, { 0x8009030B, 0xC000010D }, { 0x8009030C, 0xC000006D }, { 0x8009030D, 0xC000005F }, { 0x8009030E, 0xC000005F },
        { 0x8009030F, 0xC0000022 }, { 0x80090310, 0xC0000022 }, { 0x80090311, 0xC000005E }, { 0x80090316, 0xC00000FE }, { 0x80090324, 0xC0000133 },
        { 0x80090331, 0xC00000BB }, { 0x8009035D, 0xC000000D },
    };
    static const DWORD blocks[][2] = { { 0x80090000, 64 }, { 0x80090300, 128 }, { 0x80100000, 56 }, { 0x00090300, 64 }, { 0x80070000, 16 }, { 0xC0000000, 8 }, { 0, 8 } };
    for (int b = 0; b < 7; b++)
        for (DWORD e = blocks[b][0]; e < blocks[b][0] + blocks[b][1]; e++) {
            DWORD want = e, got = (DWORD)RtlMapSecurityErrorToNtStatus((LONG)e);
            for (int i = 0; i < 22; i++) if (rows[i][0] == e) want = rows[i][1];
            if (got != want) { printf("FAIL line %d: RtlMapSecurityErrorToNtStatus(%#lx): %#lx, Windows %#lx\n", __LINE__, e, got, want); g_fail++; }
        }
}
static void rxact(void)
{
    FN(LONG, RtlInitializeRXact, "ntdll.dll", HANDLE, BOOLEAN, void **)
    FN(LONG, RtlStartRXact, "ntdll.dll", void *)
    FN(LONG, RtlAbortRXact, "ntdll.dll", void *)
    FN(LONG, RtlApplyRXact, "ntdll.dll", void *)
    FN(LONG, RtlApplyRXactNoFlush, "ntdll.dll", void *)
    FN(LONG, RtlAddActionToRXact, "ntdll.dll", void *, ULONG, const void *, ULONG, const void *, ULONG)
    HKEY k = NULL;
    void *ctx = NULL;
    RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\ConstCoreRx1440", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
    IS("RtlInitializeRXact of a new key", RtlInitializeRXact(k, FALSE, &ctx), 0x40000004);
    if (!ctx) return;
    IS("RtlAbortRXact before the start", RtlAbortRXact(ctx), (LONG)0xC000011C);
    IS("RtlApplyRXact before the start", RAISES(RtlApplyRXact(ctx)), 0xC0000005);
    IS("RtlApplyRXact reads address (CONST-175; sweep267 q1440.rxact.*.not_started)", g_address, 8);
    IS("RtlApplyRXactNoFlush before the start", RAISES(RtlApplyRXactNoFlush(ctx)), 0xC0000005);
    IS("RtlApplyRXactNoFlush reads address (CONST-175)", g_address, 0);
    struct { USHORT len, max; const WCHAR *s; } sub = { 6, 8, L"Sub" };
    DWORD value = 1440;
    IS("RtlAddActionToRXact before the start (CONST-175)", RAISES(RtlAddActionToRXact(ctx, 2, &sub, REG_DWORD, &value, sizeof value)), 0xC0000005);
    IS("RtlAddActionToRXact reads address (CONST-175)", g_address, 8);
    IS("RtlStartRXact", RtlStartRXact(ctx), 0);
    IS("RtlStartRXact twice", RtlStartRXact(ctx), (LONG)0xC000011C);
    IS("RtlApplyRXact", RtlApplyRXact(ctx), 0);
    RegCloseKey(k);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\ConstCoreRx1440");
}
static void ktm_tdh_wer(void)
{
    FN(HANDLE, CreateTransactionManager, "ktmw32.dll", void *, LPWSTR, ULONG, ULONG)
    FN(BOOL, RecoverTransactionManager, "ktmw32.dll", HANDLE)
    HANDLE tm = CreateTransactionManager(NULL, NULL, 1 /* volatile */, 0);
    IS("RecoverTransactionManager, volatile", ERR(RecoverTransactionManager(tm)), 6828);
    CloseHandle(tm);

    typedef struct { LPCWSTR field; USHORT op; LPCWSTR value; } predicate;
    FN(ULONG, TdhCreatePayloadFilter, "tdh.dll", const GUID *, const void *, BOOLEAN, ULONG, const predicate *, void **)
    FN(ULONG, TdhDeletePayloadFilter, "tdh.dll", void **)
    static const GUID provider = { 0x14400001, 2, 3, { 4 } };
    BYTE event[16] = { 1 };
    predicate p[9];
    void *filter = NULL;
    for (int i = 0; i < 9; i++) p[i] = (predicate){ L"F", 0, L"1" };
    IS("TdhCreatePayloadFilter, 8 predicates", TdhCreatePayloadFilter(&provider, event, TRUE, 8, p, &filter), 0);
    TdhDeletePayloadFilter(&filter);
    IS("TdhCreatePayloadFilter, 9 predicates", TdhCreatePayloadFilter(&provider, event, TRUE, 9, p, &filter), 87);

    FN(HRESULT, WerReportCreate, "wer.dll", LPCWSTR, int, const void *, HANDLE *)
    FN(HRESULT, WerReportSetUIOption, "wer.dll", HANDLE, int, LPCWSTR)
    FN(HRESULT, WerReportCloseHandle, "wer.dll", HANDLE)
    HANDLE report = NULL;
    IS("WerReportCreate", WerReportCreate(L"ConstCore", 1, NULL, &report), 0);
    IS("WerReportSetUIOption(10)", WerReportSetUIOption(report, 10, L"x"), 0);
    IS("WerReportSetUIOption(11 = WerUIMax)", WerReportSetUIOption(report, 11, L"x"), (HRESULT)0x80070057);
    WerReportCloseHandle(report);
}
static void sign_in(void)
{
    FN(BOOL, CredPackAuthenticationBufferW, "credui.dll", DWORD, LPWSTR, LPWSTR, BYTE *, DWORD *)
    BYTE packed[256];
    DWORD n = sizeof packed;
    IS("CredPackAuthenticationBuffer(CRED_PACK_ID_PROVIDER_CREDENTIALS)", CredPackAuthenticationBufferW(8, (LPWSTR)L"a", (LPWSTR)L"b", packed, &n), TRUE);

    FN(LONG, LsaConnectUntrusted, "secur32.dll", HANDLE *)
    FN(LONG, LsaLookupAuthenticationPackage, "secur32.dll", HANDLE, void *, ULONG *)
    FN(LONG, LsaCallAuthenticationPackage, "secur32.dll", HANDLE, ULONG, void *, ULONG, void **, ULONG *, LONG *)
    FN(LONG, LsaFreeReturnBuffer, "secur32.dll", void *)
    FN(LONG, LsaDeregisterLogonProcess, "secur32.dll", HANDLE)
    static const struct { const char *package; ULONG message; BOOL answer; const char *name; } rows[] = {
        { "Kerberos", 20, TRUE, "KerbQueryTicketCacheEx2Message" }, { "Kerberos", 28, TRUE, "KerbQueryBindingCacheMessage" },
        { "Kerberos", 29, FALSE, "KerbPurgeBindingCacheMessage" }, { "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0", 14, FALSE, "MsV1_0ClearCachedCredentials" },
    };
    HANDLE lsa = NULL;
    LsaConnectUntrusted(&lsa);
    for (int i = 0; i < 4; i++) {
        struct { USHORT len, max; const char *s; } name = { (USHORT)strlen(rows[i].package), (USHORT)(strlen(rows[i].package) + 1), rows[i].package };
        ULONG package = 0, len = 0, message[8] = { rows[i].message };
        LONG status = -1;
        ULONG *answer = NULL;
        IS("LsaLookupAuthenticationPackage", LsaLookupAuthenticationPackage(lsa, &name, &package), 0);
        IS(rows[i].name, LsaCallAuthenticationPackage(lsa, package, message, sizeof message, (void **)&answer, &len, &status), 0);
        IS(rows[i].name, answer != NULL, rows[i].answer);
        if (answer) { IS(rows[i].name, answer[0], rows[i].message); LsaFreeReturnBuffer(answer); }
    }
    LsaDeregisterLogonProcess(lsa);

    FN(LONG, SCardEstablishContext, "winscard.dll", DWORD, void *, void *, ULONG_PTR *)
    FN(LONG, SCardReleaseContext, "winscard.dll", ULONG_PTR)
    FN(LONG, SCardIntroduceReaderW, "winscard.dll", ULONG_PTR, LPCWSTR, LPCWSTR)
    FN(LONG, SCardForgetReaderW, "winscard.dll", ULONG_PTR, LPCWSTR)
    FN(LONG, SCardGetDeviceTypeIdW, "winscard.dll", ULONG_PTR, LPCWSTR, DWORD *)
    ULONG_PTR card = 0;
    DWORD type = 0;
    SCardEstablishContext(0, NULL, NULL, &card);
    SCardIntroduceReaderW(card, L"Const Core 0", L"USB\\VID_1440&PID_0001");
    IS("SCardGetDeviceTypeId", SCardGetDeviceTypeIdW(card, L"Const Core 0", &type), 0);
    IS("SCARD_READER_TYPE_USB", type, 0x20);
    SCardForgetReaderW(card, L"Const Core 0");
    SCardReleaseContext(card);
}
static void x931(void)
{
    HCRYPTPROV p = 0;
    HCRYPTKEY k = 0;
    HCRYPTHASH h = 0;
    BYTE plain[128], sig[128];
    DWORD n = sizeof plain, m = sizeof sig;
    CryptAcquireContextW(&p, NULL, NULL, 24 /* PROV_RSA_AES */, 0xF0000000);
    IS("CryptGenKey", CryptGenKey(p, 2, 1024u << 16, &k), TRUE);
    CryptCreateHash(p, 0x8004 /* SHA-1 */, 0, 0, &h);
    CryptHashData(h, (const BYTE *)"abc", 3, 0);
    IS("CryptSignHash", CryptSignHashW(h, 2, NULL, 0, plain, &n), TRUE);
    IS("CryptSignHash(CRYPT_X931_FORMAT)", CryptSignHashW(h, 2, NULL, 4, sig, &m), TRUE);
    IS("the two formats differ", memcmp(plain, sig, sizeof sig) != 0, 1);
    IS("CryptVerifySignature(CRYPT_X931_FORMAT)", CryptVerifySignatureW(h, sig, m, k, NULL, 4), TRUE);
    IS("an X9.31 signature is none in PKCS #1", ERR(CryptVerifySignatureW(h, sig, m, k, NULL, 0)), 0x80090006);
    IS("a PKCS #1 signature is none in X9.31", ERR(CryptVerifySignatureW(h, plain, n, k, NULL, 4)), 0x80090006);
    m = sizeof sig;
    IS("CryptSignHash(8)", ERR(CryptSignHashW(h, 2, NULL, 8, sig, &m)), 0x80090009);
    CryptDestroyHash(h);
    CryptDestroyKey(k);
    CryptReleaseContext(p, 0);
}

int main(void)
{
    void (*const parts[])(void) = { attestation, package_dependencies, trace_buffers, serialized_store, security, trusted_domain, ioring,
                                    placeholders, ums, ui_language, security_errors, rxact, ktm_tdh_wer, sign_in, x931 };
    for (unsigned i = 0; i < sizeof parts / sizeof *parts; i++) { parts[i](); fflush(stdout); }
    puts(g_fail ? "TEST_CONST_CORE_1440 FAILED" : "TEST_CONST_CORE_1440 OK");
    return g_fail != 0;
}
