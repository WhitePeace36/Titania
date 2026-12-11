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

namespace {

constexpr NTSTATUS ST_INVALID_PARAMETER_ = (NTSTATUS)0xC000000Du;
constexpr NTSTATUS ST_NOT_SUPPORTED_ = (NTSTATUS)0xC00000BBu;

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
    if (!pGuid || !tt_mem_writable(pGuid, sizeof(GUID))) return FALSE;
    uint8_t b[16];
    if (!fill_csprng(b, sizeof b)) return FALSE;
    b[7] = (uint8_t)((b[7] & 0x0Fu) | 0x40u); /* RFC 4122 version 4 (Data3 high nibble, little-endian) */
    b[8] = (uint8_t)((b[8] & 0x3Fu) | 0x80u); /* RFC 4122 variant 1 */
    memcpy(pGuid, b, sizeof b);
    return TRUE;
}

static NTSTATUS get_iface_4(const WCHAR *prov, const WCHAR *alg, void **iface, ULONG flags)
{
    (void)prov; (void)alg; (void)flags;
    if (!iface || !tt_mem_writable(iface, sizeof(*iface))) return ST_INVALID_PARAMETER_;
    *iface = nullptr;
    return ST_NOT_SUPPORTED_;
}

static WINAPI NTSTATUS tt_GetAsymmetricEncryptionInterface(const WCHAR *p, const WCHAR *a, void **o, ULONG f) { return get_iface_4(p, a, o, f); }
static WINAPI NTSTATUS tt_GetCipherInterface(const WCHAR *p, const WCHAR *a, void **o, ULONG f) { return get_iface_4(p, a, o, f); }
static WINAPI NTSTATUS tt_GetHashInterface(const WCHAR *p, const WCHAR *a, void **o, ULONG f) { return get_iface_4(p, a, o, f); }
static WINAPI NTSTATUS tt_GetKeyDerivationInterface(const WCHAR *p, const WCHAR *a, void **o, ULONG f) { return get_iface_4(p, a, o, f); }
static WINAPI NTSTATUS tt_GetKeyEncapsulationInterface(const WCHAR *p, const WCHAR *a, void **o, ULONG f) { return get_iface_4(p, a, o, f); }
static WINAPI NTSTATUS tt_GetSecretAgreementInterface(const WCHAR *p, const WCHAR *a, void **o, ULONG f) { return get_iface_4(p, a, o, f); }
static WINAPI NTSTATUS tt_GetSignatureInterface(const WCHAR *p, const WCHAR *a, void **o, ULONG f) { return get_iface_4(p, a, o, f); }

static WINAPI NTSTATUS tt_GetRngInterface(const WCHAR *prov, void **iface, ULONG flags)
{
    (void)prov; (void)flags;
    if (!iface || !tt_mem_writable(iface, sizeof(*iface))) return ST_INVALID_PARAMETER_;
    *iface = nullptr;
    return ST_NOT_SUPPORTED_;
}

static WINAPI NTSTATUS tt_MSCryptConvertRsaPrivateBlobToFullRsaBlob(
    const void *in_blob, ULONG in_len, void *out_blob, ULONG out_len, ULONG *res_len)
{
    if (res_len) {
        if (!tt_mem_writable(res_len, sizeof(*res_len))) return ST_INVALID_PARAMETER_;
        *res_len = 0;
    }
    if (!in_blob || !in_len || !tt_mem_readable(in_blob, in_len)) return ST_INVALID_PARAMETER_;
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
