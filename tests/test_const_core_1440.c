/* Wave 1440: numbers, structures and parameter lists of Microsoft's headers that Titania had wrong (scan "constants",
 * CONST-10 to 17, 39, 49 to 58, 91, 107, 138, 139, 145, 148, 154). Every number here is written out: MinGW's names are not asked. */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "abi32.h"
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
static LONG CALLBACK on_raise(EXCEPTION_POINTERS *ep)
{
    if (!g_code) return EXCEPTION_CONTINUE_SEARCH;
    g_code = ep->ExceptionRecord->ExceptionCode;
    __builtin_longjmp(jb, 1);
}
#define RAISES(call) ({ g_code = 1; void *v_ = AddVectoredExceptionHandler(1, on_raise); if (!__builtin_setjmp(jb)) (void)(call); \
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
    FN(HRESULT, RemovePackageDependency, "kernelbase.dll", HANDLE)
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
    IS("TryCreatePackageDependency", TryCreatePackageDependency(NULL, L"Const.Core_1234567890abc", 0, 0, 0, NULL, 0, &id), 0);
    IS("AddPackageDependency2", AddPackageDependency2(id, 0, 0, &ctx, &name), 0);
    IS("AddPackageDependency2 context", ctx && ctx != no, 1);
    IS("AddPackageDependency2 name", ctx != no && name && !wcsncmp(name, L"Const.Core_", 11), 1);
    IS("RemovePackageDependency", RemovePackageDependency(ctx), 0);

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

int main(void)
{
    void (*const parts[])(void) = { attestation, package_dependencies, trace_buffers, serialized_store };
    for (unsigned i = 0; i < sizeof parts / sizeof *parts; i++) { parts[i](); fflush(stdout); }
    puts(g_fail ? "TEST_CONST_CORE_1440 FAILED" : "TEST_CONST_CORE_1440 OK");
    return g_fail != 0;
}
