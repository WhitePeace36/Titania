/*
 * bcryptprimitives.dll — CNG cryptographic primitives (CSPRNG ProcessPrng / ProcessPrngGuid
 * and primitive provider interface queries).
 */
#include "titania.h"
#include "com.h"

#include <cerrno>
#include <cstring>
#include <sys/syscall.h>
#include <unistd.h>

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
extern "C" NTSTATUS tt_bcp_get_interface(int kind, const WCHAR *alg, void **out);   /* src/crypto.cpp */

namespace {

constexpr NTSTATUS ST_INVALID_PARAMETER_ = (NTSTATUS)0xC000000Du;
constexpr NTSTATUS ST_NOT_SUPPORTED_ = (NTSTATUS)0xC00000BBu;
constexpr NTSTATUS NTE_BAD_DATA_ = (NTSTATUS)0x80090005u;

static bool fill_csprng(void *buf, size_t n)
{
    if (!n) return true;
    if (!buf || !tt_mem_writable(buf, n)) return false;
    uint8_t *p = (uint8_t *)buf;
    size_t left = n;
    while (left > 0) {
        long r = syscall(SYS_getrandom, p, left, 0);
        if (r > 0) { p += (size_t)r; left -= (size_t)r; }
        else if (r < 0 && errno == EINTR) continue;
        else return false;
    }
    return true;
}

static WINAPI BOOL tt_ProcessPrng(BYTE *pbData, SIZE_T cbData)
{
    if (!cbData) return TRUE;
    return fill_csprng(pbData, (size_t)cbData) ? TRUE : FALSE;
}

static WINAPI BOOL tt_ProcessPrngGuid(GUID *pGuid)
{
    if (!pGuid || !tt_mem_writable(pGuid, sizeof(GUID))) {   /* Win11 26100 faults on a bad pointer */
        ULONG_PTR info[2] = { 1, (ULONG_PTR)pGuid };
        tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
        return FALSE;
    }
    uint8_t b[16];
    if (!fill_csprng(b, sizeof b)) return FALSE;
    b[7] = (uint8_t)((b[7] & 0x0Fu) | 0x40u); /* RFC 4122 version 4 (Data3 high nibble, little-endian) */
    b[8] = (uint8_t)((b[8] & 0x3Fu) | 0x80u); /* RFC 4122 variant 1 */
    memcpy(pGuid, b, sizeof b);
    return TRUE;
}

/* the provider name and flags are not checked: this DLL is the primitive provider */
static WINAPI NTSTATUS tt_GetCipherInterface(const WCHAR *, const WCHAR *a, void **o, ULONG) { return tt_bcp_get_interface(1, a, o); }
static WINAPI NTSTATUS tt_GetHashInterface(const WCHAR *, const WCHAR *a, void **o, ULONG) { return tt_bcp_get_interface(2, a, o); }
static WINAPI NTSTATUS tt_GetAsymmetricEncryptionInterface(const WCHAR *, const WCHAR *a, void **o, ULONG) { return tt_bcp_get_interface(3, a, o); }
static WINAPI NTSTATUS tt_GetSecretAgreementInterface(const WCHAR *, const WCHAR *a, void **o, ULONG) { return tt_bcp_get_interface(4, a, o); }
static WINAPI NTSTATUS tt_GetSignatureInterface(const WCHAR *, const WCHAR *a, void **o, ULONG) { return tt_bcp_get_interface(5, a, o); }
static WINAPI NTSTATUS tt_GetRngInterface(const WCHAR *, void **o, ULONG) { return tt_bcp_get_interface(6, nullptr, o); }
static WINAPI NTSTATUS tt_GetKeyDerivationInterface(const WCHAR *, const WCHAR *a, void **o, ULONG) { return tt_bcp_get_interface(7, a, o); }
static WINAPI NTSTATUS tt_GetKeyEncapsulationInterface(const WCHAR *, const WCHAR *a, void **o, ULONG) { return tt_bcp_get_interface(8, a, o); }

static WINAPI NTSTATUS tt_MSCryptConvertRsaPrivateBlobToFullRsaBlob(
    const void *in_blob, ULONG in_len, void *out_blob, ULONG out_len, ULONG *res_len)
{
    if (res_len) {
        if (!tt_mem_writable(res_len, sizeof(*res_len))) return ST_INVALID_PARAMETER_;
        *res_len = 0;
    }
    /* Win11 26100: a missing or malformed blob (no BCRYPT_RSAPRIVATE_MAGIC header) is NTE_BAD_DATA */
    ULONG magic = 0;
    if (!in_blob || in_len < 24 /* BCRYPT_RSAKEY_BLOB */ || !tt_mem_readable(in_blob, in_len)) return NTE_BAD_DATA_;
    memcpy(&magic, in_blob, sizeof magic);
    if (magic != 0x32415352u /* "RSA2" */) return NTE_BAD_DATA_;
    (void)out_blob; (void)out_len;
    return ST_NOT_SUPPORTED_;
}

} /* namespace */

TT_EXPORTS("bcryptprimitives", bcryptprimitives_dll,
    TT_X(GetAsymmetricEncryptionInterface),
    TT_X(GetCipherInterface),
    TT_X(GetHashInterface),
    TT_X(GetKeyDerivationInterface),
    TT_X(GetKeyEncapsulationInterface),
    TT_X(GetRngInterface),
    TT_X(GetSecretAgreementInterface),
    TT_X(GetSignatureInterface),
    TT_X(MSCryptConvertRsaPrivateBlobToFullRsaBlob),
    TT_X(ProcessPrng),
    TT_X(ProcessPrngGuid))
