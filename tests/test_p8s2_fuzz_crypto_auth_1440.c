/*
 * Pass 1 Differential Fuzzer Suite 2 (p8s2):
 * 3-Stage Win11 26100 vs Titania Differential Fuzzer for Newly Implemented
 * Crypto / Cert / Trust / SSPI / CredUI / WebAuthN / MSISIP / SmartCard Stubs.
 *
 * Pools:
 *   cng_pq     : bcryptprimitives (MSCryptConvertRsaPrivateBlobToFullRsaBlob),
 *                bcrypt/ncrypt ML-KEM-512/768/1024 Encapsulate/Decapsulate,
 *                explicit non-named ECC BCRYPT_ECC_PARAMETERS/ECCFULLKEY_BLOB,
 *                AES-KW & RSA wrapped key export/import, encrypted PKCS#8 roundtrip,
 *                CryptExportPublicKeyInfoFromBCryptKeyHandle, NCryptNotifyChangeKey,
 *                GetKeyStorageInterface/GetSChannelInterface.
 *   cert_trust : CertOpenStore(CERT_SYSTEM_STORE_RELOCATE_FLAG),
 *                CryptVerifyCertificateSignatureEx(ISSUER_CHAIN),
 *                CryptSIPGetSealedDigest, I_CryptConvertIriToAsciiOrUnicodeWithFlags,
 *                CertDllVerifyCTLUsage, WTHelperIsChainedToMicrosoft*,
 *                TrustOpenStores/TrustDecode/ComputeFirstPageHash/WTHelperGetAgencyInfo,
 *                PFXExportCertStoreEx/PFXVerifyPassword/PFXImportCertStore/I_PFXDecrypt,
 *                MsiSIPCreateIndirectData/PutSignedDataMsg/Get/Verify/Remove,
 *                CryptUIWizExport/CryptUIWizImport(CRYPTUI_WIZ_NO_UI).
 *   sspi_cred  : SspiUnmarshalCredUIContext/SspiUpdateCredentials/SspiGetCredUIContext/
 *                SspiIsPromptingNeeded, LocalGetConditionForString (@36) /
 *                LocalGetStringForCondition (@28), SetContextAttributesW/A,
 *                SetCredentialsAttributesW/A, loopback NTLMv2 MIC + ESS/non-ESS
 *                MakeSignature/EncryptMessage/DecryptMessage + Export/ImportSecurityContext,
 *                SCH_CREDENTIALS v5 multi-TLS_PARAMETERS ALPN,
 *                SspiMarshal/UnmarshalAuthIdentity + PrepareForCredRead/Write +
 *                Encrypt/DecryptAuthIdentityEx,
 *                CredBackupCredentials/CredRestoreCredentials (real OpenProcessToken),
 *                WebAuthN COSE -7/-35/-36/-257/-8 validation (fresh cancelled GUID, zero UI),
 *                SCardControl + SCardGetReaderDeviceInstanceIdW/A.
 *
 * Stages:
 *   Stage 1 (seed=0)            : Deterministic parameter & boundary sweeps
 *   Stage 2 (seeds=16,steps=24) : Stateful multi-step lifecycles
 *   Stage 3A (seeds=16)         : Mutated structured binary/ASN.1/DER/PFX/MSI/NTLM blobs
 *   Stage 3B (step=9999, 150ms) : Multi-threaded concurrent handle stress (single DIFF line)
 */

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WINVER
#define WINVER 0x0A00
#endif
#ifndef COBJMACROS
#define COBJMACROS
#endif
#ifndef INITGUID
#define INITGUID
#endif
#ifndef SF_DEFAULT_SEEDS
#define SF_DEFAULT_SEEDS 16u
#endif
#ifndef SF_DEFAULT_STEPS
#define SF_DEFAULT_STEPS 24u
#endif
#ifndef SF_HEAVY_SEEDS
#define SF_HEAVY_SEEDS 128u
#endif

#include "seq_fuzz_common.h"

#include <wincrypt.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <wincred.h>
#include <objbase.h>
#include <wchar.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023L)
#endif
#ifndef STATUS_NOT_SUPPORTED
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BBL)
#endif
#ifndef STATUS_INVALID_SIGNATURE
#define STATUS_INVALID_SIGNATURE ((NTSTATUS)0xC000A000L)
#endif
#ifndef BCRYPT_ECDSA_ALGORITHM
#define BCRYPT_ECDSA_ALGORITHM L"ECDSA"
#endif
#ifndef BCRYPT_ECDH_ALGORITHM
#define BCRYPT_ECDH_ALGORITHM L"ECDH"
#endif
#ifndef BCRYPT_ECCFULLPRIVATE_BLOB
#define BCRYPT_ECCFULLPRIVATE_BLOB L"ECCFULLPRIVATEBLOB"
#endif
#ifndef BCRYPT_ECCFULLPUBLIC_BLOB
#define BCRYPT_ECCFULLPUBLIC_BLOB L"ECCFULLPUBLICBLOB"
#endif
#ifndef BCRYPT_ECDSA_PRIVATE_GENERIC_MAGIC
#define BCRYPT_ECDSA_PRIVATE_GENERIC_MAGIC 0x56434345u
#endif
#ifndef BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC
#define BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC 0x56434345u
#endif
#ifndef BCRYPT_ECC_FULLKEY_BLOB_V1
#define BCRYPT_ECC_FULLKEY_BLOB_V1 0x1u
#endif
#ifndef BCRYPT_ECC_PRIME_SHORT_WEIERSTRASS_CURVE
#define BCRYPT_ECC_PRIME_SHORT_WEIERSTRASS_CURVE 0x1u
#endif
#ifndef BCRYPT_NO_KEY_VALIDATION
#define BCRYPT_NO_KEY_VALIDATION 0x00000008u
#endif
#ifndef NCRYPT_ALLOW_EXPORT_FLAG
#define NCRYPT_ALLOW_EXPORT_FLAG 0x00000001u
#endif
#ifndef NCRYPT_PKCS8_PRIVATE_KEY_BLOB
#define NCRYPT_PKCS8_PRIVATE_KEY_BLOB L"PKCS8_PRIVATEKEY"
#endif
#ifndef NCRYPTBUFFER_PKCS_SECRET
#define NCRYPTBUFFER_PKCS_SECRET 46u
#endif
#ifndef NCRYPTBUFFER_PKCS_ALG_OID
#define NCRYPTBUFFER_PKCS_ALG_OID 41u
#endif
#ifndef NCRYPTBUFFER_PKCS_ALG_PARAM
#define NCRYPTBUFFER_PKCS_ALG_PARAM 42u
#endif
#ifndef NCRYPT_REGISTER_NOTIFY_FLAG
#define NCRYPT_REGISTER_NOTIFY_FLAG 0x00000001u
#endif
#ifndef CRYPT_VERIFY_CERT_SIGN_SUBJECT_BLOB
#define CRYPT_VERIFY_CERT_SIGN_SUBJECT_BLOB 1u
#endif
#ifndef CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT
#define CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT 2u
#endif
#ifndef CRYPT_VERIFY_CERT_SIGN_ISSUER_CHAIN
#define CRYPT_VERIFY_CERT_SIGN_ISSUER_CHAIN 3u
#endif
#ifndef CERT_SYSTEM_STORE_RELOCATE_FLAG
#define CERT_SYSTEM_STORE_RELOCATE_FLAG 0x80000000u
#endif
#ifndef CERT_STORE_PROV_SYSTEM_REGISTRY_W
#define CERT_STORE_PROV_SYSTEM_REGISTRY_W ((LPCSTR)13)
#endif
#ifndef CRYPTUI_WIZ_NO_UI
#define CRYPTUI_WIZ_NO_UI 0x00000001u
#endif

/* i386 frame-pointer guard for Win11 @36/@28 calls whose older Titania pre-S148-W1
 * or ARN-74 (I_PFXDecrypt) thunks may pop fewer stack bytes on i386. */
#if defined(__GNUC__) && !defined(__clang__) && defined(__i386__)
#define P8_FP_GUARD __attribute__((noinline, optimize("no-omit-frame-pointer")))
#else
#define P8_FP_GUARD
#endif

/* ============================================================================
 * Portable Struct Definitions (MinGW x64/i386 + MSVC)
 * ============================================================================ */

typedef struct {
    ULONG dwMagic;
    ULONG dwVersion;
    ULONG dwCurveType;
    ULONG dwCurveGenerationAlgId;
    ULONG cbFieldLength;
    ULONG cbSubgroupOrder;
    ULONG cbCofactor;
    ULONG cbSeed;
} P8_ECCFULLKEY_HDR;

typedef struct {
    ULONG dwMagic;
    ULONG cbParameterSet;
    ULONG cbKey;
} P8_MLKEM_HDR;

typedef struct {
    LPWSTR pszName;
    DWORD  dwClass;
    DWORD  dwAlgOperations;
    DWORD  dwFlags;
} P8_NC_ALG_NAME;

typedef struct {
    DWORD cbData;
    BYTE *pbData;
} P8_BLOB;

typedef struct {
    char   *pszObjId;
    P8_BLOB Parameters;
} P8_ALGID;

typedef struct {
    char   *pszObjId;
    P8_BLOB Value;
} P8_ATTR;

typedef struct {
    P8_ATTR  Data;
    P8_ALGID DigestAlgorithm;
    P8_BLOB  Digest;
} P8_SIP_INDIRECT_DATA;

typedef struct {
    DWORD cbStruct;
    DWORD cbMemObject;
    BYTE *pbMemObject;
    DWORD cbMemSignedMsg;
    BYTE *pbMemSignedMsg;
} P8_ADDINFO_BLOB;

#pragma pack(push, 8)
typedef struct {
    DWORD     cbSize;
    GUID     *pgSubjectType;
    HANDLE    hFile;
    LPCWSTR   pwsFileName;
    LPCWSTR   pwsDisplayName;
    DWORD     dwReserved1;
    DWORD     dwIntVersion;
    ULONG_PTR hProv;
    P8_ALGID  DigestAlgorithm;
    DWORD     dwFlags;
    DWORD     dwEncodingType;
    DWORD     dwReserved2;
    DWORD     fdwCAPISettings;
    DWORD     fdwSecuritySettings;
    DWORD     dwIndex;
    DWORD     dwUnionChoice;
    void     *psUnion;
    void     *pClientData;
} P8_SIP_SUBJECTINFO;
#pragma pack(pop)

typedef struct {
    DWORD   dwSize;
    DWORD   dwSubjectChoice;
    union {
        LPCWSTR        pwszFileName;
        PCCERT_CONTEXT pCertContext;
        HCERTSTORE     hCertStore;
    };
    DWORD   dwFlags;
    LPCWSTR pwszPassword;
} P8_CRYPTUI_IMPORT_SRC;

typedef struct {
    DWORD   dwSize;
    LPCWSTR pwszExportFileName;
    DWORD   dwSubjectChoice;
    union {
        PCCERT_CONTEXT pCertContext;
        HCERTSTORE     hCertStore;
    };
    DWORD       cStores;
    HCERTSTORE *rghStores;
} P8_CRYPTUI_EXPORT_INFO;

typedef struct {
    DWORD   dwSize;
    DWORD   dwExportFormat;
    BOOL    fExportChain;
    BOOL    fExportPrivateKeys;
    LPCWSTR pwszPassword;
    BOOL    fStrongEncryption;
} P8_CRYPTUI_EXPORT_CERT_INFO;

typedef struct { ULONG_PTR dwLower, dwUpper; } P8_SECH;
typedef struct { ULONG cbBuffer, BufferType; void *pvBuffer; } P8_SECBUF;
typedef struct { ULONG ulVersion, cBuffers; P8_SECBUF *pBuffers; } P8_SECBD;
typedef struct {
    WCHAR *User;     ULONG UserLength;
    WCHAR *Domain;   ULONG DomainLength;
    WCHAR *Password; ULONG PasswordLength;
    ULONG  Flags;
} P8_AUTH_ID_W;
typedef struct { USHORT Length, MaximumLength; const WCHAR *Buffer; } P8_USTR;
typedef struct {
    DWORD          cAlpnIds;
    const P8_USTR *rgstrAlpnIds;
    DWORD          grbitDisabledProtocols;
    DWORD          cDisabledCrypto;
    const void    *pDisabledCrypto;
    DWORD          dwFlags;
} P8_TLS_PARAMS;
typedef struct {
    DWORD                dwVersion, dwCredFormat, cCreds;
    const void          *paCred, *hRootStore;
    DWORD                cMappers;
    const void          *aphMappers;
    DWORD                dwSessionLifespan, dwFlags, cTlsParameters;
    const P8_TLS_PARAMS *pTlsParameters;
} P8_SCH_CRED5;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} P8_UNICODE_STRING;

typedef struct {
    ULONG  ByteArrayOffset;
    USHORT ByteArrayLength;
} P8_BYTE_VECTOR;

typedef struct {
    ULONG  CredUIContextArrayOffset;
    USHORT CredUIContextCount;
} P8_CREDUI_CONTEXT_VECTOR;

typedef struct {
    GUID   StructureType;
    USHORT cbHeaderLength;
    LUID   LogonId;
    GUID   MarshaledDataType;
    ULONG  MarshaledDataOffset;
    USHORT MarshaledDataLength;
} P8_CREDUIWIN_MARSHALED_CONTEXT;

typedef struct {
    USHORT             cbHeaderLength;
    HANDLE             CredUIContextHandle;
    PVOID              UIInfo;
    ULONG              dwAuthError;
    PVOID              pInputAuthIdentity;
    P8_UNICODE_STRING *TargetName;
} P8_CREDUI_CONTEXT;

typedef struct { DWORD dwVersion; const WCHAR *pwszId; const WCHAR *pwszName; const WCHAR *pwszIcon; } P8_WA_RP;
typedef struct { DWORD dwVersion; DWORD cbId; BYTE *pbId; const WCHAR *pwszName; const WCHAR *pwszIcon; const WCHAR *pwszDisplayName; } P8_WA_USER;
typedef struct { DWORD dwVersion; DWORD cbClientDataJSON; BYTE *pbClientDataJSON; const WCHAR *pwszHashAlgId; } P8_WA_CLIENT_DATA;
typedef struct { DWORD dwVersion; const WCHAR *pwszCredentialType; LONG lAlg; } P8_WA_COSE_PARAM;
typedef struct { DWORD cCredentialParameters; P8_WA_COSE_PARAM *pCredentialParameters; } P8_WA_COSE_PARAMS;
typedef struct { DWORD cCredentials; void *pCredentials; } P8_WA_CREDS;
typedef struct { DWORD cExtensions; void *pExtensions; } P8_WA_EXTS;
typedef struct {
    DWORD       dwVersion;
    DWORD       dwTimeoutMilliseconds;
    P8_WA_CREDS CredentialList;
    P8_WA_EXTS  Extensions;
    DWORD       dwAuthenticatorAttachment;
    BOOL        bRequireResidentKey;
    DWORD       dwUserVerificationRequirement;
    DWORD       dwAttestationConveyancePreference;
    DWORD       dwFlags;
    const GUID *pCancellationId;
} P8_WA_MAKE_OPTS_V2;

/* ============================================================================
 * Dynamic API Table (LoadLibraryA + GetProcAddress)
 * ============================================================================ */

typedef NTSTATUS (WINAPI *fn_rsa_to_full)(const void *, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *fn_bc_encap)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, PULONG, PUCHAR, ULONG, PULONG, ULONG);
typedef NTSTATUS (WINAPI *fn_bc_decap)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, ULONG);
typedef SECURITY_STATUS (WINAPI *fn_nc_open_prov)(NCRYPT_PROV_HANDLE *, LPCWSTR, DWORD);
typedef SECURITY_STATUS (WINAPI *fn_nc_free_obj)(NCRYPT_HANDLE);
typedef SECURITY_STATUS (WINAPI *fn_nc_free_buf)(PVOID);
typedef SECURITY_STATUS (WINAPI *fn_nc_create_key)(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE *, LPCWSTR, LPCWSTR, DWORD, DWORD);
typedef SECURITY_STATUS (WINAPI *fn_nc_finalize)(NCRYPT_KEY_HANDLE, DWORD);
typedef SECURITY_STATUS (WINAPI *fn_nc_set_prop)(NCRYPT_HANDLE, LPCWSTR, PBYTE, DWORD, DWORD);
typedef SECURITY_STATUS (WINAPI *fn_nc_export)(NCRYPT_KEY_HANDLE, NCRYPT_KEY_HANDLE, LPCWSTR, NCryptBufferDesc *, PBYTE, DWORD, DWORD *, DWORD);
typedef SECURITY_STATUS (WINAPI *fn_nc_import)(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE, LPCWSTR, NCryptBufferDesc *, NCRYPT_KEY_HANDLE *, PBYTE, DWORD, DWORD);
typedef SECURITY_STATUS (WINAPI *fn_nc_sign)(NCRYPT_KEY_HANDLE, void *, PBYTE, DWORD, PBYTE, DWORD, DWORD *, DWORD);
typedef SECURITY_STATUS (WINAPI *fn_nc_verify)(NCRYPT_KEY_HANDLE, void *, PBYTE, DWORD, PBYTE, DWORD, DWORD);
typedef SECURITY_STATUS (WINAPI *fn_nc_encap)(NCRYPT_KEY_HANDLE, PBYTE, DWORD, PDWORD, PBYTE, DWORD, PDWORD, DWORD);
typedef SECURITY_STATUS (WINAPI *fn_nc_decap)(NCRYPT_KEY_HANDLE, PBYTE, DWORD, PBYTE, DWORD, PDWORD, DWORD);
typedef SECURITY_STATUS (WINAPI *fn_nc_notify)(NCRYPT_PROV_HANDLE, HANDLE *, DWORD);
typedef SECURITY_STATUS (WINAPI *fn_nc_is_alg)(NCRYPT_PROV_HANDLE, LPCWSTR, DWORD);
typedef SECURITY_STATUS (WINAPI *fn_nc_enum_alg)(NCRYPT_PROV_HANDLE, DWORD, DWORD *, P8_NC_ALG_NAME **, DWORD);
typedef SECURITY_STATUS (WINAPI *fn_nc_get_iface)(LPCWSTR, void **, DWORD);

typedef BOOL (WINAPI *fn_exp_spki_bc)(BCRYPT_KEY_HANDLE, DWORD, LPCSTR, DWORD, void *, PCERT_PUBLIC_KEY_INFO, DWORD *);
typedef BOOL (WINAPI *fn_verify_cert_ex)(ULONG_PTR, DWORD, DWORD, void *, DWORD, void *, DWORD, void *);
typedef BOOL (WINAPI *fn_sip_sealed)(P8_SIP_SUBJECTINFO *, const BYTE *, DWORD, BYTE *, DWORD *);
typedef BOOL (WINAPI *fn_iri_flags)(DWORD, LPCWSTR, DWORD *, LPWSTR);
typedef BOOL (WINAPI *fn_verify_ctl)(DWORD, DWORD, void *, const CTL_USAGE *, DWORD, CTL_VERIFY_USAGE_PARA *, CTL_VERIFY_USAGE_STATUS *);
typedef BOOL (WINAPI *fn_wt_chained_ms)(PCCERT_CONTEXT, void *, BOOL);
typedef BOOL (WINAPI *fn_wt_chained_sd)(HANDLE, BOOL);
typedef BOOL (WINAPI *fn_trust_open_stores)(void *, DWORD *, HCERTSTORE *, DWORD);
typedef BOOL (WINAPI *fn_trust_decode)(void *, DWORD, LPCSTR, const BYTE *, DWORD, DWORD, void **, DWORD *, DWORD);
typedef void (WINAPI *fn_trust_free_decode)(void *, void *);
typedef BOOL (WINAPI *fn_first_page_hash)(LPCWSTR, LPCWSTR, BYTE *, DWORD *);
typedef BOOL (WINAPI *fn_agency_info)(PCCERT_CONTEXT, DWORD *, void *);
typedef BOOL (WINAPI *fn_pfx_export_ex)(HCERTSTORE, CRYPT_DATA_BLOB *, LPCWSTR, void *, DWORD);
typedef BOOL (WINAPI *fn_pfx_verify)(CRYPT_DATA_BLOB *, LPCWSTR, DWORD);
typedef HCERTSTORE (WINAPI *fn_pfx_import)(CRYPT_DATA_BLOB *, LPCWSTR, DWORD);
typedef BOOL (WINAPI *fn_i_pfx_decrypt_9)(const BYTE *, DWORD, const BYTE *, DWORD, const BYTE *, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *fn_msi_ismy)(LPWSTR, GUID *);
typedef BOOL (WINAPI *fn_msi_create)(P8_SIP_SUBJECTINFO *, DWORD *, P8_SIP_INDIRECT_DATA *);
typedef BOOL (WINAPI *fn_msi_verify)(P8_SIP_SUBJECTINFO *, P8_SIP_INDIRECT_DATA *);
typedef BOOL (WINAPI *fn_msi_put)(P8_SIP_SUBJECTINFO *, DWORD, DWORD *, DWORD, BYTE *);
typedef BOOL (WINAPI *fn_msi_get)(P8_SIP_SUBJECTINFO *, DWORD *, DWORD, DWORD *, BYTE *);
typedef BOOL (WINAPI *fn_msi_rem)(P8_SIP_SUBJECTINFO *, DWORD);
typedef BOOL (WINAPI *fn_cryptui_imp)(DWORD, HWND, LPCWSTR, const P8_CRYPTUI_IMPORT_SRC *, HCERTSTORE);
typedef BOOL (WINAPI *fn_cryptui_exp)(DWORD, HWND, LPCWSTR, const P8_CRYPTUI_EXPORT_INFO *, void *);

typedef LONG (WINAPI *fn_sspi_unmarshal_cui)(PUCHAR, ULONG, P8_CREDUI_CONTEXT **);
typedef LONG (WINAPI *fn_sspi_update_cred)(HANDLE, GUID *, ULONG, PUCHAR);
typedef LONG (WINAPI *fn_sspi_get_cui)(HANDLE, GUID *, LUID *, P8_CREDUI_CONTEXT_VECTOR **, HANDLE *);
typedef BOOLEAN (WINAPI *fn_sspi_need_prompt)(ULONG);
typedef DWORD (WINAPI *fn_cond_from_str)(LPCWSTR, DWORD, LPCWSTR *, BYTE **, ULONG *, void *, void *, DWORD, DWORD);
typedef DWORD (WINAPI *fn_str_from_cond)(const BYTE *, ULONG, DWORD, LPWSTR *, ULONG *, void *, void *);
typedef BOOL (WINAPI *fn_cred_backup)(HANDLE, LPCWSTR, void *, DWORD, DWORD);
typedef BOOL (WINAPI *fn_cred_restore)(LPCWSTR, void *, DWORD, DWORD);
typedef LONG (WINAPI *fn_acq_w)(const WCHAR *, const WCHAR *, ULONG, void *, void *, void *, void *, P8_SECH *, int64_t *);
typedef LONG (WINAPI *fn_free_c)(P8_SECH *);
typedef LONG (WINAPI *fn_isc_w)(P8_SECH *, P8_SECH *, const WCHAR *, ULONG, ULONG, ULONG, P8_SECBD *, ULONG, P8_SECH *, P8_SECBD *, ULONG *, int64_t *);
typedef LONG (WINAPI *fn_asc)(P8_SECH *, P8_SECH *, P8_SECBD *, ULONG, ULONG, P8_SECH *, P8_SECBD *, ULONG *, int64_t *);
typedef LONG (WINAPI *fn_del_c)(P8_SECH *);
typedef LONG (WINAPI *fn_fcb)(void *);
typedef LONG (WINAPI *fn_msig)(P8_SECH *, ULONG, P8_SECBD *, ULONG);
typedef LONG (WINAPI *fn_vsig)(P8_SECH *, P8_SECBD *, ULONG, ULONG *);
typedef LONG (WINAPI *fn_enc)(P8_SECH *, ULONG, P8_SECBD *, ULONG);
typedef LONG (WINAPI *fn_dec)(P8_SECH *, P8_SECBD *, ULONG, ULONG *);
typedef LONG (WINAPI *fn_exp_ctx)(P8_SECH *, ULONG, P8_SECBUF *, void **);
typedef LONG (WINAPI *fn_imp_ctx_w)(const WCHAR *, P8_SECBUF *, void *, P8_SECH *);
typedef LONG (WINAPI *fn_set_ctx_attr)(P8_SECH *, ULONG, void *, ULONG);
typedef LONG (WINAPI *fn_qry_ctx_attr)(P8_SECH *, ULONG, void *);
typedef LONG (WINAPI *fn_sspi_marshal_ai)(void *, ULONG *, char **);
typedef LONG (WINAPI *fn_sspi_unmarshal_ai)(ULONG, char *, void **);
typedef void (WINAPI *fn_sspi_free_ai)(void *);
typedef LONG (WINAPI *fn_sspi_prep_read)(void *, LPCWSTR, ULONG *, LPWSTR *);
typedef LONG (WINAPI *fn_sspi_prep_write)(void *, LPCWSTR, ULONG *, LPWSTR *, LPWSTR *, BYTE **, ULONG *);
typedef LONG (WINAPI *fn_sspi_enc_ai)(ULONG, void *);
typedef DWORD (WINAPI *fn_wa_ver)(void);
typedef HRESULT (WINAPI *fn_wa_uvpa)(BOOL *);
typedef const WCHAR *(WINAPI *fn_wa_errname)(HRESULT);
typedef HRESULT (WINAPI *fn_wa_domerr)(HRESULT);
typedef HRESULT (WINAPI *fn_wa_get_cancel)(GUID *);
typedef HRESULT (WINAPI *fn_wa_cancel)(const GUID *);
typedef HRESULT (WINAPI *fn_wa_make)(HWND, const P8_WA_RP *, const P8_WA_USER *, const P8_WA_COSE_PARAMS *, const P8_WA_CLIENT_DATA *, const void *, void **);
typedef void (WINAPI *fn_wa_free_att)(void *);
typedef LONG (WINAPI *fn_sc_est)(DWORD, const void *, const void *, ULONG_PTR *);
typedef LONG (WINAPI *fn_sc_rel)(ULONG_PTR);
typedef LONG (WINAPI *fn_sc_intro_w)(ULONG_PTR, LPCWSTR, LPCWSTR);
typedef LONG (WINAPI *fn_sc_forget_w)(ULONG_PTR, LPCWSTR);
typedef LONG (WINAPI *fn_sc_dev_w)(ULONG_PTR, LPCWSTR, LPWSTR, LPDWORD);
typedef LONG (WINAPI *fn_sc_dev_a)(ULONG_PTR, LPCSTR, LPSTR, LPDWORD);
typedef LONG (WINAPI *fn_sc_conn_w)(ULONG_PTR, LPCWSTR, DWORD, DWORD, ULONG_PTR *, LPDWORD);
typedef LONG (WINAPI *fn_sc_disc)(ULONG_PTR, DWORD);
typedef LONG (WINAPI *fn_sc_set_attr)(ULONG_PTR, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *fn_sc_ctrl)(ULONG_PTR, DWORD, const void *, DWORD, void *, DWORD, LPDWORD);

typedef struct {
    HMODULE hBcp, hBc, hNc, hC32, hCnet, hWt, hCui, hSh, hSec, hSspi, hCrUi, hWa, hMsi, hSc;
    fn_rsa_to_full        pRsaToFull;
    fn_bc_encap           pBcEncap;
    fn_bc_decap           pBcDecap;
    fn_nc_open_prov       pNcOpenProv;
    fn_nc_free_obj        pNcFreeObj;
    fn_nc_free_buf        pNcFreeBuf;
    fn_nc_create_key      pNcCreateKey;
    fn_nc_finalize        pNcFinalize;
    fn_nc_set_prop        pNcSetProp;
    fn_nc_export          pNcExport;
    fn_nc_import          pNcImport;
    fn_nc_sign            pNcSign;
    fn_nc_verify          pNcVerify;
    fn_nc_encap           pNcEncap;
    fn_nc_decap           pNcDecap;
    fn_nc_notify          pNcNotify;
    fn_nc_is_alg          pNcIsAlg;
    fn_nc_enum_alg        pNcEnumAlg;
    fn_nc_get_iface       pGetKspIface;
    fn_nc_get_iface       pGetSslIface;
    fn_exp_spki_bc        pExpSpkiBc;
    fn_verify_cert_ex     pVerifyCertEx;
    fn_sip_sealed         pSipSealed;
    fn_iri_flags          pIriFlags;
    fn_verify_ctl         pVerifyCtl;
    fn_wt_chained_ms      pWtChainedMs;
    fn_wt_chained_sd      pWtChainedSd;
    fn_trust_open_stores  pTrustOpenStores;
    fn_trust_decode       pTrustDecode;
    fn_trust_free_decode  pTrustFreeDecode;
    fn_first_page_hash    pFirstPageHash;
    fn_agency_info        pAgencyInfo;
    fn_pfx_export_ex      pPfxExportEx;
    fn_pfx_verify         pPfxVerify;
    fn_pfx_import         pPfxImport;
    fn_i_pfx_decrypt_9    pIPfxDecrypt;
    fn_msi_ismy           pMsiIsMy;
    fn_msi_create         pMsiCreate;
    fn_msi_verify         pMsiVerify;
    fn_msi_put            pMsiPut;
    fn_msi_get            pMsiGet;
    fn_msi_rem            pMsiRem;
    fn_cryptui_imp        pCryptUiImp;
    fn_cryptui_exp        pCryptUiExp;
    fn_sspi_unmarshal_cui pUnmarshalCui;
    fn_sspi_update_cred   pUpdateCred;
    fn_sspi_get_cui       pGetCui;
    fn_sspi_need_prompt   pNeedPrompt;
    fn_cond_from_str      pCondFromStr;
    fn_str_from_cond      pStrFromCond;
    fn_cred_backup        pCredBackup;
    fn_cred_restore       pCredRestore;
    fn_acq_w              pAcqW;
    fn_free_c             pFreeC;
    fn_isc_w              pIscW;
    fn_asc                pAsc;
    fn_del_c              pDelC;
    fn_fcb                pFcb;
    fn_msig               pMSig;
    fn_vsig               pVSig;
    fn_enc                pEnc;
    fn_dec                pDec;
    fn_exp_ctx            pExpCtx;
    fn_imp_ctx_w          pImpCtxW;
    fn_set_ctx_attr       pSetCtxW;
    fn_set_ctx_attr       pSetCtxA;
    fn_qry_ctx_attr       pQryCtxW;
    fn_set_ctx_attr       pSetCredW;
    fn_set_ctx_attr       pSetCredA;
    fn_sspi_marshal_ai    pMarshalAi;
    fn_sspi_unmarshal_ai  pUnmarshalAi;
    fn_sspi_free_ai       pFreeAi;
    fn_sspi_prep_read     pPrepRead;
    fn_sspi_prep_write    pPrepWrite;
    fn_sspi_enc_ai        pEncAi;
    fn_sspi_enc_ai        pDecAi;
    fn_wa_ver             pWaVer;
    fn_wa_uvpa            pWaUvpa;
    fn_wa_errname         pWaErrName;
    fn_wa_domerr          pWaDomErr;
    fn_wa_get_cancel      pWaGetCancel;
    fn_wa_cancel          pWaCancel;
    fn_wa_make            pWaMake;
    fn_wa_free_att        pWaFreeAtt;
    fn_sc_est             pScEst;
    fn_sc_rel             pScRel;
    fn_sc_intro_w         pScIntroW;
    fn_sc_forget_w        pScForgetW;
    fn_sc_dev_w           pScDevW;
    fn_sc_dev_a           pScDevA;
    fn_sc_conn_w          pScConnW;
    fn_sc_disc            pScDisc;
    fn_sc_set_attr        pScSetAttr;
    fn_sc_ctrl            pScCtrl;
} P8Api;

static P8Api g_api;
static WCHAR g_tmp_dir[MAX_PATH];

#define LOAD_FN(mod, field, type, name) \
    do { g_api.field = (mod) ? (type)(void *)GetProcAddress((mod), (name)) : NULL; } while (0)

static void init_apis(void) {
    memset(&g_api, 0, sizeof(g_api));
    g_api.hBcp  = LoadLibraryA("bcryptprimitives.dll");
    g_api.hBc   = LoadLibraryA("bcrypt.dll");
    g_api.hNc   = LoadLibraryA("ncrypt.dll");
    g_api.hC32  = LoadLibraryA("crypt32.dll");
    g_api.hCnet = LoadLibraryA("cryptnet.dll");
    g_api.hWt   = LoadLibraryA("wintrust.dll");
    g_api.hCui  = LoadLibraryA("credui.dll");
    g_api.hSh   = LoadLibraryA("sechost.dll");
    g_api.hSec  = LoadLibraryA("secur32.dll");
    g_api.hSspi = LoadLibraryA("sspicli.dll");
    g_api.hCrUi = LoadLibraryA("cryptui.dll");
    g_api.hWa   = LoadLibraryA("webauthn.dll");
    g_api.hMsi  = LoadLibraryA("msisip.dll");
    g_api.hSc   = LoadLibraryA("winscard.dll");

    LOAD_FN(g_api.hBcp, pRsaToFull, fn_rsa_to_full, "MSCryptConvertRsaPrivateBlobToFullRsaBlob");
    LOAD_FN(g_api.hBc,  pBcEncap,   fn_bc_encap,    "BCryptEncapsulate");
    LOAD_FN(g_api.hBc,  pBcDecap,   fn_bc_decap,    "BCryptDecapsulate");

    LOAD_FN(g_api.hNc, pNcOpenProv,  fn_nc_open_prov,  "NCryptOpenStorageProvider");
    LOAD_FN(g_api.hNc, pNcFreeObj,   fn_nc_free_obj,   "NCryptFreeObject");
    LOAD_FN(g_api.hNc, pNcFreeBuf,   fn_nc_free_buf,   "NCryptFreeBuffer");
    LOAD_FN(g_api.hNc, pNcCreateKey, fn_nc_create_key, "NCryptCreatePersistedKey");
    LOAD_FN(g_api.hNc, pNcFinalize,  fn_nc_finalize,   "NCryptFinalizeKey");
    LOAD_FN(g_api.hNc, pNcSetProp,   fn_nc_set_prop,   "NCryptSetProperty");
    LOAD_FN(g_api.hNc, pNcExport,    fn_nc_export,     "NCryptExportKey");
    LOAD_FN(g_api.hNc, pNcImport,    fn_nc_import,     "NCryptImportKey");
    LOAD_FN(g_api.hNc, pNcSign,      fn_nc_sign,       "NCryptSignHash");
    LOAD_FN(g_api.hNc, pNcVerify,    fn_nc_verify,     "NCryptVerifySignature");
    LOAD_FN(g_api.hNc, pNcEncap,     fn_nc_encap,      "NCryptEncapsulate");
    LOAD_FN(g_api.hNc, pNcDecap,     fn_nc_decap,      "NCryptDecapsulate");
    LOAD_FN(g_api.hNc, pNcNotify,    fn_nc_notify,     "NCryptNotifyChangeKey");
    LOAD_FN(g_api.hNc, pNcIsAlg,     fn_nc_is_alg,     "NCryptIsAlgSupported");
    LOAD_FN(g_api.hNc, pNcEnumAlg,   fn_nc_enum_alg,   "NCryptEnumAlgorithms");
    LOAD_FN(g_api.hNc, pGetKspIface, fn_nc_get_iface,  "GetKeyStorageInterface");
    LOAD_FN(g_api.hNc, pGetSslIface, fn_nc_get_iface,  "GetSChannelInterface");

    LOAD_FN(g_api.hC32,  pExpSpkiBc,       fn_exp_spki_bc,       "CryptExportPublicKeyInfoFromBCryptKeyHandle");
    LOAD_FN(g_api.hC32,  pVerifyCertEx,    fn_verify_cert_ex,    "CryptVerifyCertificateSignatureEx");
    LOAD_FN(g_api.hWt,   pSipSealed,       fn_sip_sealed,        "CryptSIPGetSealedDigest");
    if (!g_api.pSipSealed) LOAD_FN(g_api.hC32, pSipSealed, fn_sip_sealed, "CryptSIPGetSealedDigest");
    LOAD_FN(g_api.hCnet, pIriFlags,        fn_iri_flags,         "I_CryptConvertIriToAsciiOrUnicodeWithFlags");
    LOAD_FN(g_api.hCnet, pVerifyCtl,       fn_verify_ctl,        "CertDllVerifyCTLUsage");
    LOAD_FN(g_api.hWt,   pWtChainedMs,     fn_wt_chained_ms,     "WTHelperIsChainedToMicrosoft");
    LOAD_FN(g_api.hWt,   pWtChainedSd,     fn_wt_chained_sd,     "WTHelperIsChainedToMicrosoftFromStateData");
    LOAD_FN(g_api.hWt,   pTrustOpenStores, fn_trust_open_stores, "TrustOpenStores");
    LOAD_FN(g_api.hWt,   pTrustDecode,     fn_trust_decode,      "TrustDecode");
    LOAD_FN(g_api.hWt,   pTrustFreeDecode, fn_trust_free_decode, "TrustFreeDecode");
    LOAD_FN(g_api.hWt,   pFirstPageHash,   fn_first_page_hash,   "ComputeFirstPageHash");
    LOAD_FN(g_api.hWt,   pAgencyInfo,      fn_agency_info,       "WTHelperGetAgencyInfo");
    LOAD_FN(g_api.hC32,  pPfxExportEx,     fn_pfx_export_ex,     "PFXExportCertStoreEx");
    LOAD_FN(g_api.hC32,  pPfxVerify,       fn_pfx_verify,        "PFXVerifyPassword");
    LOAD_FN(g_api.hC32,  pPfxImport,       fn_pfx_import,        "PFXImportCertStore");
    LOAD_FN(g_api.hC32,  pIPfxDecrypt,     fn_i_pfx_decrypt_9,   "I_PFXDecrypt");
    LOAD_FN(g_api.hMsi,  pMsiIsMy,         fn_msi_ismy,          "MsiSIPIsMyTypeOfFile");
    LOAD_FN(g_api.hMsi,  pMsiCreate,       fn_msi_create,        "MsiSIPCreateIndirectData");
    LOAD_FN(g_api.hMsi,  pMsiVerify,       fn_msi_verify,        "MsiSIPVerifyIndirectData");
    LOAD_FN(g_api.hMsi,  pMsiPut,          fn_msi_put,           "MsiSIPPutSignedDataMsg");
    LOAD_FN(g_api.hMsi,  pMsiGet,          fn_msi_get,           "MsiSIPGetSignedDataMsg");
    LOAD_FN(g_api.hMsi,  pMsiRem,          fn_msi_rem,           "MsiSIPRemoveSignedDataMsg");
    LOAD_FN(g_api.hCrUi, pCryptUiImp,      fn_cryptui_imp,       "CryptUIWizImport");
    LOAD_FN(g_api.hCrUi, pCryptUiExp,      fn_cryptui_exp,       "CryptUIWizExport");

    LOAD_FN(g_api.hCui,  pUnmarshalCui, fn_sspi_unmarshal_cui, "SspiUnmarshalCredUIContext");
    LOAD_FN(g_api.hCui,  pUpdateCred,   fn_sspi_update_cred,   "SspiUpdateCredentials");
    LOAD_FN(g_api.hCui,  pGetCui,       fn_sspi_get_cui,       "SspiGetCredUIContext");
    LOAD_FN(g_api.hCui,  pNeedPrompt,   fn_sspi_need_prompt,   "SspiIsPromptingNeeded");
    LOAD_FN(g_api.hSh,   pCondFromStr,  fn_cond_from_str,      "LocalGetConditionForString");
    LOAD_FN(g_api.hSh,   pStrFromCond,  fn_str_from_cond,      "LocalGetStringForCondition");
    LOAD_FN(g_api.hSh,   pCredBackup,   fn_cred_backup,        "CredBackupCredentials");
    LOAD_FN(g_api.hSh,   pCredRestore,  fn_cred_restore,       "CredRestoreCredentials");
    LOAD_FN(g_api.hSec,  pAcqW,         fn_acq_w,              "AcquireCredentialsHandleW");
    LOAD_FN(g_api.hSec,  pFreeC,        fn_free_c,             "FreeCredentialsHandle");
    LOAD_FN(g_api.hSec,  pIscW,         fn_isc_w,              "InitializeSecurityContextW");
    LOAD_FN(g_api.hSec,  pAsc,          fn_asc,                "AcceptSecurityContext");
    LOAD_FN(g_api.hSec,  pDelC,         fn_del_c,              "DeleteSecurityContext");
    LOAD_FN(g_api.hSec,  pFcb,          fn_fcb,                "FreeContextBuffer");
    LOAD_FN(g_api.hSec,  pMSig,         fn_msig,               "MakeSignature");
    LOAD_FN(g_api.hSec,  pVSig,         fn_vsig,               "VerifySignature");
    LOAD_FN(g_api.hSec,  pEnc,          fn_enc,                "EncryptMessage");
    LOAD_FN(g_api.hSec,  pDec,          fn_dec,                "DecryptMessage");
    LOAD_FN(g_api.hSec,  pExpCtx,       fn_exp_ctx,            "ExportSecurityContext");
    LOAD_FN(g_api.hSec,  pImpCtxW,      fn_imp_ctx_w,          "ImportSecurityContextW");
    LOAD_FN(g_api.hSec,  pSetCtxW,      fn_set_ctx_attr,       "SetContextAttributesW");
    LOAD_FN(g_api.hSec,  pSetCtxA,      fn_set_ctx_attr,       "SetContextAttributesA");
    LOAD_FN(g_api.hSec,  pQryCtxW,      fn_qry_ctx_attr,       "QueryContextAttributesW");
    LOAD_FN(g_api.hSspi, pSetCredW,     fn_set_ctx_attr,       "SetCredentialsAttributesW");
    LOAD_FN(g_api.hSspi, pSetCredA,     fn_set_ctx_attr,       "SetCredentialsAttributesA");
    LOAD_FN(g_api.hSec,  pMarshalAi,    fn_sspi_marshal_ai,    "SspiMarshalAuthIdentity");
    LOAD_FN(g_api.hSec,  pUnmarshalAi,  fn_sspi_unmarshal_ai,  "SspiUnmarshalAuthIdentity");
    LOAD_FN(g_api.hSec,  pFreeAi,       fn_sspi_free_ai,       "SspiFreeAuthIdentity");
    if (!g_api.pFreeAi) LOAD_FN(g_api.hSspi, pFreeAi, fn_sspi_free_ai, "SspiFreeAuthIdentity");
    LOAD_FN(g_api.hSspi, pPrepRead,     fn_sspi_prep_read,     "SspiPrepareForCredRead");
    LOAD_FN(g_api.hSec,  pPrepWrite,    fn_sspi_prep_write,    "SspiPrepareForCredWrite");
    LOAD_FN(g_api.hSspi, pEncAi,        fn_sspi_enc_ai,        "SspiEncryptAuthIdentityEx");
    LOAD_FN(g_api.hSspi, pDecAi,        fn_sspi_enc_ai,        "SspiDecryptAuthIdentityEx");
    LOAD_FN(g_api.hWa,   pWaVer,        fn_wa_ver,             "WebAuthNGetApiVersionNumber");
    LOAD_FN(g_api.hWa,   pWaUvpa,       fn_wa_uvpa,            "WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable");
    LOAD_FN(g_api.hWa,   pWaErrName,    fn_wa_errname,         "WebAuthNGetErrorName");
    LOAD_FN(g_api.hWa,   pWaDomErr,     fn_wa_domerr,          "WebAuthNGetW3CExceptionDOMError");
    LOAD_FN(g_api.hWa,   pWaGetCancel,  fn_wa_get_cancel,      "WebAuthNGetCancellationId");
    LOAD_FN(g_api.hWa,   pWaCancel,     fn_wa_cancel,          "WebAuthNCancelCurrentOperation");
    LOAD_FN(g_api.hWa,   pWaMake,       fn_wa_make,            "WebAuthNAuthenticatorMakeCredential");
    LOAD_FN(g_api.hWa,   pWaFreeAtt,    fn_wa_free_att,        "WebAuthNFreeCredentialAttestation");
    LOAD_FN(g_api.hSc,   pScEst,        fn_sc_est,             "SCardEstablishContext");
    LOAD_FN(g_api.hSc,   pScRel,        fn_sc_rel,             "SCardReleaseContext");
    LOAD_FN(g_api.hSc,   pScIntroW,     fn_sc_intro_w,         "SCardIntroduceReaderW");
    LOAD_FN(g_api.hSc,   pScForgetW,    fn_sc_forget_w,        "SCardForgetReaderW");
    LOAD_FN(g_api.hSc,   pScDevW,       fn_sc_dev_w,           "SCardGetReaderDeviceInstanceIdW");
    LOAD_FN(g_api.hSc,   pScDevA,       fn_sc_dev_a,           "SCardGetReaderDeviceInstanceIdA");
    LOAD_FN(g_api.hSc,   pScConnW,      fn_sc_conn_w,          "SCardConnectW");
    LOAD_FN(g_api.hSc,   pScDisc,       fn_sc_disc,            "SCardDisconnect");
    LOAD_FN(g_api.hSc,   pScSetAttr,    fn_sc_set_attr,        "SCardSetAttrib");
    LOAD_FN(g_api.hSc,   pScCtrl,       fn_sc_ctrl,            "SCardControl");
}

/* ============================================================================
 * Fixed Deterministic Seed Blobs (Zero External Files)
 * ============================================================================ */

/* Valid 1024-bit BCRYPT_RSAPRIVATE_BLOB ("RSA2", e=65537, N=P*Q, 283 bytes) */
static const BYTE kRsa1024PrivBlob[283] = {
    0x52, 0x53, 0x41, 0x32, 0x00, 0x04, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
    0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0xd3, 0x44, 0xd0, 0xf5, 0x25,
    0x53, 0x11, 0x35, 0x6c, 0x67, 0x78, 0xf6, 0xbf, 0xb9, 0x2f, 0xa8, 0x3a, 0x35, 0x29, 0x5c, 0x78,
    0xf0, 0x43, 0x9e, 0xed, 0x8b, 0xfa, 0xfa, 0x52, 0x93, 0x7f, 0x9a, 0x29, 0x35, 0x52, 0x26, 0xfe,
    0x19, 0x21, 0x7e, 0x0d, 0x4a, 0xad, 0x5c, 0x3e, 0x68, 0x09, 0x1e, 0x72, 0xc1, 0xba, 0x2e, 0xc0,
    0x38, 0x03, 0x4d, 0xea, 0x96, 0x69, 0x51, 0x00, 0x11, 0x9f, 0xd8, 0xd1, 0xd3, 0xb8, 0xa8, 0xe2,
    0x33, 0x75, 0x46, 0x21, 0x3d, 0x9d, 0xb5, 0xbe, 0xf9, 0x3d, 0x1e, 0xe9, 0xec, 0xea, 0xf3, 0x12,
    0x52, 0x0f, 0x08, 0x15, 0xe9, 0xb9, 0x76, 0x5f, 0xc2, 0x48, 0x59, 0x4d, 0x8d, 0x1c, 0x49, 0xcb,
    0x0b, 0xda, 0xfc, 0x45, 0x2c, 0xad, 0x70, 0x31, 0x83, 0x78, 0x4b, 0xdd, 0x77, 0x47, 0xc0, 0x97,
    0xdb, 0x41, 0xa4, 0x48, 0x5c, 0x09, 0x4d, 0xe9, 0x5e, 0x3b, 0x61, 0xe8, 0xa0, 0x06, 0xe5, 0x61,
    0xfa, 0x43, 0xc7, 0x17, 0x8e, 0x92, 0x8f, 0x60, 0x37, 0xd6, 0x80, 0xf0, 0x85, 0xb0, 0x03, 0x1b,
    0xea, 0x86, 0xc9, 0xe7, 0x0c, 0x58, 0x38, 0xee, 0x68, 0x36, 0xd1, 0xcd, 0xaa, 0x9c, 0xab, 0x41,
    0x44, 0xde, 0xd7, 0x04, 0x09, 0x7b, 0x91, 0x33, 0x2c, 0xe2, 0xc7, 0xd6, 0x60, 0x07, 0x2b, 0xd8,
    0xf7, 0xf1, 0x94, 0x8b, 0x58, 0x87, 0xe2, 0xb3, 0xf4, 0xe0, 0x97, 0xe8, 0x7f, 0x6d, 0x4c, 0xb7,
    0x00, 0x9b, 0x0a, 0xda, 0xa1, 0x11, 0xa4, 0x73, 0xee, 0xb5, 0x57, 0xc0, 0x32, 0x53, 0xf7, 0x0b,
    0xcf, 0x41, 0x9a, 0xb0, 0x18, 0x57, 0x3b, 0xa1, 0x1e, 0x55, 0x76, 0x2d, 0xee, 0xf1, 0x35, 0x9c,
    0xfc, 0x12, 0xf3, 0xd9, 0x03, 0x0e, 0xeb, 0x57, 0xba, 0x9e, 0xba, 0x6b, 0x0b, 0x2d, 0x61, 0xe8,
    0xb6, 0xae, 0xc9, 0x09, 0xc3, 0x63, 0x64, 0x36, 0xa8, 0x4a, 0xc7,
};

/* Valid NIST P-256 BCRYPT_ECCPRIVATE_BLOB ("ECS2", d=5, Q=5*G, 104 bytes) */
static const BYTE kEccP256PrivBlob[104] = {
    0x45, 0x43, 0x53, 0x32, 0x20, 0x00, 0x00, 0x00,
    0x51, 0x59, 0x0b, 0x7a, 0x51, 0x51, 0x40, 0xd2, 0xd7, 0x84, 0xc8, 0x56, 0x08, 0x66, 0x8f, 0xdf,
    0xef, 0x8c, 0x82, 0xfd, 0x1f, 0x5b, 0xe5, 0x24, 0x21, 0x55, 0x4a, 0x0d, 0xc3, 0xd0, 0x33, 0xed,
    0xe0, 0xc1, 0x7d, 0xa8, 0x90, 0x4a, 0x72, 0x7d, 0x8a, 0xe1, 0xbf, 0x36, 0xbf, 0x8a, 0x79, 0x26,
    0x0d, 0x01, 0x2f, 0x00, 0xd4, 0xd8, 0x08, 0x88, 0xd1, 0xd0, 0xbb, 0x44, 0xfd, 0xa1, 0x6d, 0xa4,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
};

static const GUID kGuidFlatSip = { 0xDE351A42, 0x8E59, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
static const GUID kClsidMsiDb  = { 0x000C1084, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kGuidMsiSip  = { 0x000C10F1, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kCredTypePwd = { 0x28BFC32F, 0x10F6, 0x4738, { 0x98, 0xD1, 0x1A, 0xC0, 0x61, 0xDF, 0x71, 0x6A } };
static const GUID kCredTypeUnk = { 0x11111111, 0x2222, 0x3333, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB } };

static void hex_decode(const char *hex, BYTE *out) {
    size_t n = strlen(hex) / 2;
    for (size_t i = 0; i < n; i++) {
        unsigned hi = (hex[2 * i] >= 'a') ? (unsigned)(hex[2 * i] - 'a' + 10) : (unsigned)(hex[2 * i] - '0');
        unsigned lo = (hex[2 * i + 1] >= 'a') ? (unsigned)(hex[2 * i + 1] - 'a' + 10) : (unsigned)(hex[2 * i + 1] - '0');
        out[i] = (BYTE)((hi << 4) | lo);
    }
}

static ULONG build_explicit_ecc_blob(BYTE *blob, ULONG magic, BYTE d_val) {
    static const char p256_p[] = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
    static const char p256_a[] = "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc";
    static const char p256_b[] = "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b";
    static const char p256_n[] = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
    static const char g2x[]    = "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978";
    static const char g2y[]    = "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1";
    static const char qx[]     = "cef66d6b2a3a993e591214d1ea223fb545ca6c471c48306e4c36069404c5723f";
    static const char qy[]     = "878662a229aaae906e123cdd9d3b4c10590ded29fe751eeeca34bbaa44af0773";

    memset(blob, 0, sizeof(P8_ECCFULLKEY_HDR) + 289);
    P8_ECCFULLKEY_HDR *h = (P8_ECCFULLKEY_HDR *)blob;
    h->dwMagic         = magic;
    h->dwVersion       = BCRYPT_ECC_FULLKEY_BLOB_V1;
    h->dwCurveType     = BCRYPT_ECC_PRIME_SHORT_WEIERSTRASS_CURVE;
    h->cbFieldLength   = 32;
    h->cbSubgroupOrder = 32;
    h->cbCofactor      = 1;
    h->cbSeed          = 0;
    BYTE *p = blob + sizeof(*h);
    hex_decode(p256_p, p);
    hex_decode(p256_a, p + 32);
    hex_decode(p256_b, p + 64);
    hex_decode(g2x,    p + 96);
    hex_decode(g2y,    p + 128);
    hex_decode(p256_n, p + 160);
    p[192] = 1;
    hex_decode(qx, p + 193);
    hex_decode(qy, p + 225);
    memset(p + 257, 0, 32);
    p[257 + 31] = d_val;
    return (ULONG)(sizeof(*h) + 289);
}

static void wr16_le(BYTE *p, WORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32_le(BYTE *p, DWORD v) {
    p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24);
}

static void build_synthetic_pe(BYTE *buf, size_t sz) {
    memset(buf, 0, sz);
    buf[0] = 'M'; buf[1] = 'Z';
    wr32_le(buf + 0x3C, 0x80u);
    buf[0x80] = 'P'; buf[0x81] = 'E';
    wr16_le(buf + 0x84, 0x014Cu);
    wr16_le(buf + 0x86, 1u);
    wr16_le(buf + 0x94, 0x00E0u);
    wr16_le(buf + 0x96, 0x0102u);
    wr16_le(buf + 0x98, 0x010Bu);
    wr32_le(buf + 0xD4, 0x0200u);
    wr32_le(buf + 0xF4, 16u);
    memcpy(buf + 0x178, ".text\0\0\0", 8);
    wr32_le(buf + 0x180, 0x0200u);
    wr32_le(buf + 0x184, 0x1000u);
    wr32_le(buf + 0x188, 0x0200u);
    wr32_le(buf + 0x18C, 0x0200u);
}

static int write_file_bytes(const WCHAR *path, const BYTE *data, DWORD len) {
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, data, len, &wr, NULL) && wr == len;
    CloseHandle(hf);
    return ok ? 1 : 0;
}

/* Build a deterministic 1536-byte (3-sector) v3 CFB/MSI seed buffer (zero timestamps) */
static void build_synthetic_msi(BYTE *buf) {
    static const BYTE kCfbSig[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    memset(buf, 0, 1536);
    /* Sector -1: 512B CFB v3 header */
    memcpy(buf, kCfbSig, 8);
    wr16_le(buf + 0x18, 0x003Eu); /* MinorVersion */
    wr16_le(buf + 0x1A, 0x0003u); /* MajorVersion = 3 */
    wr16_le(buf + 0x1C, 0xFFFEu); /* ByteOrder = little-endian */
    wr16_le(buf + 0x1E, 9u);      /* SectorShift = 512B */
    wr16_le(buf + 0x20, 6u);      /* MiniSectorShift = 64B */
    wr32_le(buf + 0x2C, 1u);      /* NumberOfFatSectors = 1 */
    wr32_le(buf + 0x30, 1u);      /* FirstDirSectorLocation = sector 1 */
    wr32_le(buf + 0x38, 0x1000u); /* MiniStreamCutoffSize */
    wr32_le(buf + 0x3C, 0xFFFFFFFEu); /* FirstMiniFatSectorLocation = ENDOFCHAIN */
    wr32_le(buf + 0x44, 0xFFFFFFFEu); /* FirstDifatSectorLocation = ENDOFCHAIN */
    wr32_le(buf + 0x4C, 0u);          /* DIFAT[0] = sector 0 */
    for (int i = 1; i < 109; i++) wr32_le(buf + 0x4C + i * 4, 0xFFFFFFFFu);

    /* Sector 0 (offset 512): FAT */
    BYTE *fat = buf + 512;
    wr32_le(fat + 0, 0xFFFFFFFDu); /* FATSECT */
    wr32_le(fat + 4, 0xFFFFFFFEu); /* ENDOFCHAIN (dir sector 1) */
    for (int i = 2; i < 128; i++) wr32_le(fat + i * 4, 0xFFFFFFFFu);

    /* Sector 1 (offset 1024): Directory with Root Entry + CLSID_MSI_DB */
    BYTE *dir = buf + 1024;
    static const WCHAR kRoot[] = L"Root Entry";
    memcpy(dir, kRoot, sizeof(kRoot));
    wr16_le(dir + 0x40, (WORD)sizeof(kRoot)); /* Name length in bytes including NUL */
    dir[0x42] = 5;                            /* STGTY_ROOT */
    dir[0x43] = 1;                            /* Black */
    wr32_le(dir + 0x44, 0xFFFFFFFFu);         /* LeftSibling = NOSTREAM */
    wr32_le(dir + 0x48, 0xFFFFFFFFu);         /* RightSibling = NOSTREAM */
    wr32_le(dir + 0x4C, 0xFFFFFFFFu);         /* Child = NOSTREAM */
    memcpy(dir + 0x50, &kClsidMsiDb, 16);     /* CLSID_MSI_DB */
    wr32_le(dir + 0x74, 0xFFFFFFFEu);         /* StartingSector = ENDOFCHAIN */
}

static int strip_pfx_mac(const BYTE *in, DWORD in_len, BYTE *out, DWORD *out_len) {
    if (in_len < 6 || in[0] != 0x30) return 0;
    DWORD pos = 1, seq_len = 0;
    if (in[pos] & 0x80) {
        DWORD n = in[pos++] & 0x7Fu;
        if (!n || n > 4 || pos + n > in_len) return 0;
        for (DWORD i = 0; i < n; i++) seq_len = (seq_len << 8) | in[pos++];
    } else {
        seq_len = in[pos++];
    }
    if (pos + seq_len > in_len) return 0;
    DWORD body_start = pos, body_end = pos + seq_len;
    for (int elem = 0; elem < 2; elem++) {
        if (pos + 2 > body_end) return 0;
        pos++;
        DWORD elen = 0;
        if (in[pos] & 0x80) {
            DWORD n = in[pos++] & 0x7Fu;
            if (!n || n > 4 || pos + n > body_end) return 0;
            for (DWORD i = 0; i < n; i++) elen = (elen << 8) | in[pos++];
        } else {
            elen = in[pos++];
        }
        if (pos + elen > body_end) return 0;
        pos += elen;
    }
    if (pos >= body_end || in[pos] != 0x30) return 0;
    DWORD keep = pos - body_start, wp = 0;
    out[wp++] = 0x30;
    if (keep < 0x80) {
        out[wp++] = (BYTE)keep;
    } else if (keep <= 0xFF) {
        out[wp++] = 0x81; out[wp++] = (BYTE)keep;
    } else if (keep <= 0xFFFF) {
        out[wp++] = 0x82; out[wp++] = (BYTE)(keep >> 8); out[wp++] = (BYTE)(keep & 0xFF);
    } else {
        return 0;
    }
    memcpy(out + wp, in + body_start, keep);
    *out_len = wp + keep;
    return 1;
}

/* Frame-pointer-safe wrappers for Win11 @36/@28 calls */
static P8_FP_GUARD DWORD call_cond_from_str(LPCWSTR s, DWORD fl, LPCWSTR *endp, BYTE **out, ULONG *olen) {
    if (!g_api.pCondFromStr) return ERROR_PROC_NOT_FOUND;
    return g_api.pCondFromStr(s, fl, endp, out, olen, NULL, NULL, 0, 0);
}

static P8_FP_GUARD DWORD call_str_from_cond(const BYTE *cond, ULONG len, DWORD fl, LPWSTR *out, ULONG *olen) {
    if (!g_api.pStrFromCond) return ERROR_PROC_NOT_FOUND;
    return g_api.pStrFromCond(cond, len, fl, out, olen, NULL, NULL);
}

static P8_FP_GUARD BOOL call_i_pfx_decrypt(const BYTE *key, DWORD klen, const BYTE *iv, DWORD ilen,
                                           const BYTE *in, DWORD in_len, BYTE *out, DWORD *out_len) {
    if (!g_api.pIPfxDecrypt) { SetLastError(ERROR_PROC_NOT_FOUND); return FALSE; }
    return g_api.pIPfxDecrypt(key, klen, iv, ilen, in, in_len, out, out_len, 0);
}

static int create_temp_msi(const WCHAR *path, const char *s1_data, const char *s2_data) {
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    if (hr != S_OK || !stg) return 0;
    IStorage_SetClass(stg, &kClsidMsiDb);
    IStream *s = NULL;
    ULONG wr = 0;
    if (IStorage_CreateStream(stg, L"StreamAlpha", STGM_CREATE | STGM_WRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s) == S_OK && s) {
        IStream_Write(s, s1_data, (ULONG)strlen(s1_data), &wr);
        IStream_Release(s);
    }
    s = NULL;
    if (IStorage_CreateStream(stg, L"StreamBeta", STGM_CREATE | STGM_WRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s) == S_OK && s) {
        IStream_Write(s, s2_data, (ULONG)strlen(s2_data), &wr);
        IStream_Release(s);
    }
    IStorage_Commit(stg, STGC_DEFAULT);
    IStorage_Release(stg);
    return 1;
}

static PCCERT_CONTEXT make_self_signed_cert(const WCHAR *dn) {
    BYTE subj_der[128];
    DWORD subj_len = sizeof(subj_der);
    if (!CertStrToNameW(X509_ASN_ENCODING, dn, CERT_X500_NAME_STR, NULL, subj_der, &subj_len, NULL))
        return NULL;
    CERT_NAME_BLOB subj = { subj_len, subj_der };
    return CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
}

/* Clean up any persistent CryptoAPI key container created by CertCreateSelfSignCertificate */
static void free_self_signed_cert(PCCERT_CONTEXT cert) {
    if (!cert) return;
    DWORD cb = 0;
    if (CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, NULL, &cb) && cb >= sizeof(CRYPT_KEY_PROV_INFO)) {
        CRYPT_KEY_PROV_INFO *kpi = (CRYPT_KEY_PROV_INFO *)calloc(1, cb);
        if (kpi) {
            if (CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, kpi, &cb) && kpi->pwszContainerName) {
                HCRYPTPROV hProv = 0;
                CryptAcquireContextW(&hProv, kpi->pwszContainerName, kpi->pwszProvName,
                                     kpi->dwProvType, CRYPT_DELETEKEYSET | CRYPT_SILENT);
            }
            free(kpi);
        }
    }
    CertFreeCertificateContext(cert);
}

/* ============================================================================
 * POOL 1: cng_pq (CNG, ML-KEM, Explicit ECC, Wrapped Keys, PKCS#8, SPKI)
 * ============================================================================ */

static void cng_pq_stage1(sf_config_t *cfg) {
    const char *P = "cng_pq";
    uint32_t step = 0;

    /* 1a. MSCryptConvertRsaPrivateBlobToFullRsaBlob */
    if (g_api.pRsaToFull) {
        ULONG need = 0;
        volatile NTSTATUS st = 0;
        DWORD gle, exc_r = 0;
        BYTE bad[32];
        memset(bad, 0x41, sizeof(bad));

        sf_set_ctx(cfg, P, 0, step, "rsa_full_null");
        sf_gle_arm();
        SF_TRY { st = g_api.pRsaToFull(NULL, 0, NULL, 0, &need); } SF_CATCH(exc_r) { st = (NTSTATUS)exc_r; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "rsa_full_null", (int64_t)(uint32_t)st, gle, "n=%lu", (unsigned long)need);

        sf_set_ctx(cfg, P, 0, step, "rsa_full_bad_nullres");
        sf_gle_arm();
        SF_TRY { st = g_api.pRsaToFull(bad, sizeof(bad), NULL, 0, NULL); } SF_CATCH(exc_r) { st = (NTSTATUS)exc_r; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "rsa_full_bad_nullres", (int64_t)(uint32_t)st, gle, "");

        sf_set_ctx(cfg, P, 0, step, "rsa_full_valid_nullres");
        sf_gle_arm();
        SF_TRY { st = g_api.pRsaToFull(kRsa1024PrivBlob, sizeof(kRsa1024PrivBlob), NULL, 0, NULL); } SF_CATCH(exc_r) { st = (NTSTATUS)exc_r; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "rsa_full_valid_nullres", (int64_t)(uint32_t)st, gle, "");

        sf_set_ctx(cfg, P, 0, step, "rsa_full_size");
        need = 0;
        sf_gle_arm();
        st = g_api.pRsaToFull(kRsa1024PrivBlob, sizeof(kRsa1024PrivBlob), NULL, 0, &need);
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "rsa_full_size", (int64_t)(uint32_t)st, gle, "n=%lu", (unsigned long)need);

        BYTE full[1024];
        memset(full, 0, sizeof(full));
        ULONG out_cb = 0;
        if (need > 0 && need <= sizeof(full)) {
            sf_set_ctx(cfg, P, 0, step, "rsa_full_short");
            sf_gle_arm();
            st = g_api.pRsaToFull(kRsa1024PrivBlob, sizeof(kRsa1024PrivBlob), full, need - 1, &out_cb);
            gle = sf_gle_read();
            sf_log_step(cfg, P, 0, step++, "rsa_full_short", (int64_t)(uint32_t)st, gle, "n=%lu", (unsigned long)out_cb);

            sf_set_ctx(cfg, P, 0, step, "rsa_full_conv");
            out_cb = 0;
            sf_gle_arm();
            st = g_api.pRsaToFull(kRsa1024PrivBlob, sizeof(kRsa1024PrivBlob), full, sizeof(full), &out_cb);
            gle = sf_gle_read();
            uint64_t fh = (st == STATUS_SUCCESS && out_cb <= sizeof(full)) ? sf_hash_bytes(full, out_cb) : 0;
            sf_log_step(cfg, P, 0, step++, "rsa_full_conv", (int64_t)(uint32_t)st, gle,
                        "n=%lu,h=%016llx", (unsigned long)out_cb, (unsigned long long)fh);

            if (st == STATUS_SUCCESS) {
                BCRYPT_ALG_HANDLE ralg = NULL;
                BCRYPT_KEY_HANDLE rk = NULL;
                if (BCryptOpenAlgorithmProvider(&ralg, BCRYPT_RSA_ALGORITHM, NULL, 0) == STATUS_SUCCESS) {
                    sf_gle_arm();
                    NTSTATUS ist = BCryptImportKeyPair(ralg, NULL, BCRYPT_RSAFULLPRIVATE_BLOB, &rk, full, out_cb, 0);
                    gle = sf_gle_read();
                    int sv_ok = 0;
                    if (ist == STATUS_SUCCESS && rk) {
                        BYTE h32[32]; memset(h32, 0x3A, sizeof(h32));
                        BYTE sig[256]; ULONG sl = 0;
                        BCRYPT_PKCS1_PADDING_INFO pi = { BCRYPT_SHA256_ALGORITHM };
                        if (BCryptSignHash(rk, &pi, h32, sizeof(h32), sig, sizeof(sig), &sl, BCRYPT_PAD_PKCS1) == STATUS_SUCCESS &&
                            BCryptVerifySignature(rk, &pi, h32, sizeof(h32), sig, sl, BCRYPT_PAD_PKCS1) == STATUS_SUCCESS)
                            sv_ok = 1;
                        BCryptDestroyKey(rk);
                    }
                    sf_log_step(cfg, P, 0, step++, "rsa_full_reimport", (int64_t)(uint32_t)ist, gle, "sv=%d", sv_ok);
                    BCryptCloseAlgorithmProvider(ralg, 0);
                }
            }
        }
    }

    /* 1b. ML-KEM-512/768/1024 BCryptEncapsulate / BCryptDecapsulate & NCrypt */
    if (g_api.pBcEncap && g_api.pBcDecap) {
        BCRYPT_ALG_HANDLE alg = NULL;
        sf_gle_arm();
        NTSTATUS ost = BCryptOpenAlgorithmProvider(&alg, L"ML-KEM", NULL, 0);
        DWORD gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "mlkem_bc_open", (int64_t)(uint32_t)ost, gle, "ok=%d", alg != NULL);
        if (ost == STATUS_SUCCESS && alg) {
            static const struct { const WCHAR *ps; ULONG ct; } sets[3] = {
                { L"512", 768 }, { L"768", 1088 }, { L"1024", 1568 }
            };
            for (int i = 0; i < 3; i++) {
                BCRYPT_KEY_HANDLE k = NULL, kpub = NULL;
                ULONG pslen = (ULONG)((wcslen(sets[i].ps) + 1) * sizeof(WCHAR));
                if (BCryptGenerateKeyPair(alg, &k, 0, 0) == STATUS_SUCCESS && k) {
                    sf_gle_arm();
                    NTSTATUS f0 = BCryptFinalizeKeyPair(k, 0);
                    gle = sf_gle_read();
                    sf_log_step(cfg, P, 0, step++, "mlkem_fin_nops", (int64_t)(uint32_t)f0, gle, "i=%d", i);

                    sf_gle_arm();
                    NTSTATUS fl_bad = BCryptSetProperty(k, L"ParameterSetName", (PUCHAR)sets[i].ps, pslen, 1);
                    gle = sf_gle_read();
                    sf_log_step(cfg, P, 0, step++, "mlkem_set_badfl", (int64_t)(uint32_t)fl_bad, gle, "i=%d", i);

                    sf_gle_arm();
                    NTSTATUS sp = BCryptSetProperty(k, L"ParameterSetName", (PUCHAR)sets[i].ps, pslen, 0);
                    NTSTATUS fn = (sp == STATUS_SUCCESS) ? BCryptFinalizeKeyPair(k, 0) : sp;
                    gle = sf_gle_read();
                    sf_log_step(cfg, P, 0, step++, "mlkem_fin", (int64_t)(uint32_t)fn, gle, "i=%d", i);
                    if (fn == STATUS_SUCCESS) {
                        BYTE dh[32]; memset(dh, 0x11, sizeof(dh));
                        ULONG dsl = 0;
                        sf_gle_arm();
                        NTSTATUS sg = BCryptSignHash(k, NULL, dh, sizeof(dh), NULL, 0, &dsl, 0);
                        gle = sf_gle_read();
                        sf_log_step(cfg, P, 0, step++, "mlkem_sign_unsup", (int64_t)(uint32_t)sg, gle, "i=%d", i);

                        BYTE pub_b[2048]; ULONG cb_pub = 0;
                        NTSTATUS ex = BCryptExportKey(k, NULL, L"MLKEMPUBLICBLOB", pub_b, sizeof(pub_b), &cb_pub, 0);
                        if (ex == STATUS_SUCCESS)
                            BCryptImportKeyPair(alg, NULL, L"MLKEMPUBLICBLOB", &kpub, pub_b, cb_pub, 0);

                        BYTE ss1[32], ss2[32], ss_bad[32], ct[2048];
                        ULONG cb_ss = 0, cb_ct = 0;
                        BCRYPT_KEY_HANDLE enc_k = kpub ? kpub : k;

                        sf_gle_arm();
                        NTSTATUS e_sz = g_api.pBcEncap(enc_k, NULL, 0, &cb_ss, NULL, 0, &cb_ct, 0);
                        gle = sf_gle_read();
                        sf_log_step(cfg, P, 0, step++, "mlkem_encap_sz", (int64_t)(uint32_t)e_sz, gle,
                                    "i=%d,ss=%lu,ct=%lu", i, (unsigned long)cb_ss, (unsigned long)cb_ct);

                        sf_gle_arm();
                        NTSTATUS e_sm = g_api.pBcEncap(enc_k, ss1, 16, &cb_ss, ct, sets[i].ct, &cb_ct, 0);
                        gle = sf_gle_read();
                        sf_log_step(cfg, P, 0, step++, "mlkem_encap_small", (int64_t)(uint32_t)e_sm, gle, "i=%d", i);

                        NTSTATUS e_ok = g_api.pBcEncap(enc_k, ss1, sizeof(ss1), &cb_ss, ct, sets[i].ct, &cb_ct, 0);
                        int match = 0, tamper_diff = 0;
                        NTSTATUS d_pub = STATUS_NOT_SUPPORTED, d_ok = STATUS_NOT_SUPPORTED, d_tamp = STATUS_NOT_SUPPORTED;
                        if (e_ok == STATUS_SUCCESS) {
                            if (kpub) d_pub = g_api.pBcDecap(kpub, ct, cb_ct, ss2, sizeof(ss2), &cb_ss, 0);
                            d_ok = g_api.pBcDecap(k, ct, cb_ct, ss2, sizeof(ss2), &cb_ss, 0);
                            if (d_ok == STATUS_SUCCESS && cb_ss == 32 && memcmp(ss1, ss2, 32) == 0) match = 1;
                            ct[0] ^= 0xFF;
                            d_tamp = g_api.pBcDecap(k, ct, cb_ct, ss_bad, sizeof(ss_bad), &cb_ss, 0);
                            if (d_tamp == STATUS_SUCCESS && cb_ss == 32 && memcmp(ss1, ss_bad, 32) != 0) tamper_diff = 1;
                        }
                        sf_log_step(cfg, P, 0, step++, "mlkem_bc_rt", (int64_t)(uint32_t)e_ok, 0,
                                    "i=%d,dp=%lx,do=%lx,dt=%lx,m=%d,td=%d",
                                    i, (unsigned long)(uint32_t)d_pub, (unsigned long)(uint32_t)d_ok,
                                    (unsigned long)(uint32_t)d_tamp, match, tamper_diff);
                    }
                    if (kpub) BCryptDestroyKey(kpub);
                    BCryptDestroyKey(k);
                }
            }
            BCryptCloseAlgorithmProvider(alg, 0);
        }
    }

    if (g_api.pNcOpenProv && g_api.pNcFreeObj && g_api.pNcCreateKey && g_api.pNcSetProp &&
        g_api.pNcFinalize && g_api.pNcEncap && g_api.pNcDecap) {
        NCRYPT_PROV_HANDLE ksp = 0;
        if (g_api.pNcOpenProv(&ksp, MS_KEY_STORAGE_PROVIDER, 0) == ERROR_SUCCESS && ksp) {
            DWORD gle;
            if (g_api.pNcIsAlg) {
                sf_gle_arm();
                SECURITY_STATUS ia = g_api.pNcIsAlg(ksp, L"ML-KEM", 0);
                gle = sf_gle_read();
                sf_log_step(cfg, P, 0, step++, "mlkem_nc_isalg", (int64_t)(uint32_t)ia, gle, "");
            }
            if (g_api.pNcEnumAlg && g_api.pNcFreeBuf) {
                DWORD cnt = 0; P8_NC_ALG_NAME *algs = NULL;
                sf_gle_arm();
                SECURITY_STATUS ea = g_api.pNcEnumAlg(ksp, 0x80u, &cnt, &algs, 0);
                gle = sf_gle_read();
                if (algs) g_api.pNcFreeBuf(algs);
                sf_log_step(cfg, P, 0, step++, "mlkem_nc_enum", (int64_t)(uint32_t)ea, gle, "c=%lu", (unsigned long)cnt);
            }
            NCRYPT_KEY_HANDLE nk = 0;
            SECURITY_STATUS ck = g_api.pNcCreateKey(ksp, &nk, L"ML-KEM", NULL, 0, 0);
            if (ck == ERROR_SUCCESS && nk) {
                SECURITY_STATUS fn = g_api.pNcSetProp(nk, L"ParameterSetName", (BYTE *)L"768", sizeof(L"768"), 0);
                if (fn == ERROR_SUCCESS) fn = g_api.pNcFinalize(nk, 0);
                BYTE ss1[32], ss2[32], ct[1088];
                DWORD cb_ss = 0, cb_ct = 0;
                SECURITY_STATUS en = (fn == ERROR_SUCCESS) ? g_api.pNcEncap(nk, ss1, sizeof(ss1), &cb_ss, ct, sizeof(ct), &cb_ct, 0) : fn;
                int match = 0;
                if (en == ERROR_SUCCESS && g_api.pNcDecap(nk, ct, cb_ct, ss2, sizeof(ss2), &cb_ss, 0) == ERROR_SUCCESS &&
                    cb_ss == 32 && memcmp(ss1, ss2, 32) == 0)
                    match = 1;
                sf_log_step(cfg, P, 0, step++, "mlkem_nc_rt", (int64_t)(uint32_t)en, 0,
                            "ct=%lu,m=%d", (unsigned long)cb_ct, match);
                g_api.pNcFreeObj(nk);
            }
            if (g_api.pNcNotify) {
                HANDLE hev = NULL;
                sf_gle_arm();
                SECURITY_STATUS n0 = g_api.pNcNotify(ksp, &hev, 0);
                gle = sf_gle_read();
                sf_log_step(cfg, P, 0, step++, "nc_notify_fl0", (int64_t)(uint32_t)n0, gle, "");
                sf_gle_arm();
                SECURITY_STATUS n3 = g_api.pNcNotify(ksp, &hev, 3);
                gle = sf_gle_read();
                sf_log_step(cfg, P, 0, step++, "nc_notify_fl3", (int64_t)(uint32_t)n3, gle, "");
                sf_gle_arm();
                SECURITY_STATUS nn = g_api.pNcNotify(ksp, NULL, NCRYPT_REGISTER_NOTIFY_FLAG);
                gle = sf_gle_read();
                sf_log_step(cfg, P, 0, step++, "nc_notify_nullev", (int64_t)(uint32_t)nn, gle, "");
            }
            g_api.pNcFreeObj(ksp);
        }
    }
    if (g_api.pGetKspIface) {
        void *tbl = NULL;
        sf_gle_arm();
        SECURITY_STATUS st = g_api.pGetKspIface(L"NoSuchKspP8S2", &tbl, 0);
        DWORD gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "nc_get_ksp_iface", (int64_t)(uint32_t)st, gle, "ok=%d", tbl != NULL);
    }
    if (g_api.pGetSslIface) {
        void *tbl = NULL;
        sf_gle_arm();
        SECURITY_STATUS st = g_api.pGetSslIface(L"NoSuchSslP8S2", &tbl, 0);
        DWORD gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "nc_get_ssl_iface", (int64_t)(uint32_t)st, gle, "ok=%d", tbl != NULL);
    }

    /* 1c. Explicit non-named ECC BCRYPT_ECC_PARAMETERS / ECCFULLKEY_BLOB */
    {
        BYTE blob[512], pub_b[512];
        ULONG cb_priv = build_explicit_ecc_blob(blob, BCRYPT_ECDSA_PRIVATE_GENERIC_MAGIC, 5);
        BCRYPT_ALG_HANDLE alg = NULL;
        BCRYPT_KEY_HANDLE k = NULL, kpub = NULL;
        if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_ALGORITHM, NULL, 0) == STATUS_SUCCESS && alg) {
            sf_gle_arm();
            NTSTATUS im = BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k, blob, cb_priv, 0);
            DWORD gle = sf_gle_read();
            uint64_t pub_h = 0;
            int sv_ok = 0, tamp_bad = 0;
            if (im == STATUS_SUCCESS && k) {
                ULONG cb_pub = 0, cb_sig = 0;
                BYTE hash[32], sig[128];
                memset(hash, 0x55, sizeof(hash));
                if (BCryptExportKey(k, NULL, BCRYPT_ECCFULLPUBLIC_BLOB, pub_b, sizeof(pub_b), &cb_pub, 0) == STATUS_SUCCESS) {
                    pub_h = sf_hash_bytes(pub_b, cb_pub);
                    if (BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPUBLIC_BLOB, &kpub, pub_b, cb_pub, 0) == STATUS_SUCCESS && kpub) {
                        if (BCryptSignHash(k, NULL, hash, sizeof(hash), sig, sizeof(sig), &cb_sig, 0) == STATUS_SUCCESS) {
                            if (BCryptVerifySignature(kpub, NULL, hash, sizeof(hash), sig, cb_sig, 0) == STATUS_SUCCESS)
                                sv_ok = 1;
                            sig[0] ^= 0xFF;
                            if (BCryptVerifySignature(kpub, NULL, hash, sizeof(hash), sig, cb_sig, 0) == STATUS_INVALID_SIGNATURE)
                                tamp_bad = 1;
                        }
                        BCryptDestroyKey(kpub);
                    }
                }
                BCryptDestroyKey(k);
            }
            sf_log_step(cfg, P, 0, step++, "ecc_explicit_ecdsa", (int64_t)(uint32_t)im, gle,
                        "h=%016llx,sv=%d,tb=%d", (unsigned long long)pub_h, sv_ok, tamp_bad);

            BYTE bad_ecc[64]; memset(bad_ecc, 0, sizeof(bad_ecc));
            BCRYPT_KEY_HANDLE bk = NULL;
            sf_gle_arm();
            NTSTATUS b_st = BCryptImportKeyPair(alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &bk, bad_ecc, sizeof(bad_ecc), 0);
            gle = sf_gle_read();
            if (bk) BCryptDestroyKey(bk);
            sf_log_step(cfg, P, 0, step++, "ecc_explicit_bad", (int64_t)(uint32_t)b_st, gle, "");
            BCryptCloseAlgorithmProvider(alg, 0);
        }

        BCRYPT_ALG_HANDLE dh_alg = NULL;
        if (BCryptOpenAlgorithmProvider(&dh_alg, BCRYPT_ECDH_ALGORITHM, NULL, 0) == STATUS_SUCCESS && dh_alg) {
            BYTE b1[512], b2[512];
            ULONG c1 = build_explicit_ecc_blob(b1, BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC, 5);
            ULONG c2 = build_explicit_ecc_blob(b2, BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC, 7);
            BCRYPT_KEY_HANDLE k1 = NULL, k2 = NULL;
            NTSTATUS i1 = BCryptImportKeyPair(dh_alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k1, b1, c1, 0);
            NTSTATUS i2 = BCryptImportKeyPair(dh_alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k2, b2, c2, BCRYPT_NO_KEY_VALIDATION);
            uint64_t zh = 0; int zmatch = 0;
            if (i1 == STATUS_SUCCESS && i2 == STATUS_SUCCESS && k1 && k2) {
                BCRYPT_SECRET_HANDLE s1 = NULL, s2 = NULL;
                BYTE z1[64], z2[64]; ULONG l1 = 0, l2 = 0;
                if (BCryptSecretAgreement(k1, k2, &s1, 0) == STATUS_SUCCESS &&
                    BCryptSecretAgreement(k2, k1, &s2, 0) == STATUS_SUCCESS) {
                    if (BCryptDeriveKey(s1, BCRYPT_KDF_RAW_SECRET, NULL, z1, sizeof(z1), &l1, 0) == STATUS_SUCCESS &&
                        BCryptDeriveKey(s2, BCRYPT_KDF_RAW_SECRET, NULL, z2, sizeof(z2), &l2, 0) == STATUS_SUCCESS &&
                        l1 == 32 && l2 == 32 && memcmp(z1, z2, 32) == 0) {
                        zmatch = 1;
                        zh = sf_hash_bytes(z1, l1);
                    }
                }
                if (s1) BCryptDestroySecret(s1);
                if (s2) BCryptDestroySecret(s2);
            }
            sf_log_step(cfg, P, 0, step++, "ecc_explicit_ecdh", (int64_t)(uint32_t)(i1 ? i1 : i2), 0,
                        "m=%d,h=%016llx", zmatch, (unsigned long long)zh);
            if (k1) BCryptDestroyKey(k1);
            if (k2) BCryptDestroyKey(k2);
            BCryptCloseAlgorithmProvider(dh_alg, 0);
        }
    }

    /* 1d. CryptExportPublicKeyInfoFromBCryptKeyHandle (deterministic fixed keys) */
    if (g_api.pExpSpkiBc) {
        DWORD cb = 0, gle, exc_sp = 0;
        volatile BOOL ok0 = FALSE;
        sf_gle_arm();
        SF_TRY { ok0 = g_api.pExpSpkiBc(NULL, X509_ASN_ENCODING, NULL, 0, NULL, NULL, &cb); } SF_CATCH(exc_sp) { (void)exc_sp; ok0 = FALSE; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "spki_bc_null", (int64_t)ok0, gle, "");

        BCRYPT_ALG_HANDLE ralg = NULL; BCRYPT_KEY_HANDLE rk = NULL;
        if (BCryptOpenAlgorithmProvider(&ralg, BCRYPT_RSA_ALGORITHM, NULL, 0) == STATUS_SUCCESS) {
            if (BCryptImportKeyPair(ralg, NULL, BCRYPT_RSAPRIVATE_BLOB, &rk, (PUCHAR)kRsa1024PrivBlob, sizeof(kRsa1024PrivBlob), 0) == STATUS_SUCCESS && rk) {
                cb = 0;
                sf_gle_arm();
                BOOL ok_e0 = g_api.pExpSpkiBc(rk, 0, NULL, 0, NULL, NULL, &cb);
                gle = sf_gle_read();
                sf_log_step(cfg, P, 0, step++, "spki_bc_enc0", (int64_t)ok_e0, gle, "");

                cb = 0;
                sf_gle_arm();
                BOOL ok_sz = g_api.pExpSpkiBc(rk, X509_ASN_ENCODING, NULL, 0, NULL, NULL, &cb);
                gle = sf_gle_read();
                uint64_t pk_h = 0, oid_h = 0;
                DWORD pk_cb = 0;
                if (ok_sz && cb > 0 && cb < 4096) {
                    PCERT_PUBLIC_KEY_INFO info = (PCERT_PUBLIC_KEY_INFO)calloc(1, cb);
                    if (info) {
                        if (g_api.pExpSpkiBc(rk, X509_ASN_ENCODING, NULL, 0, NULL, info, &cb)) {
                            pk_cb = info->PublicKey.cbData;
                            pk_h = sf_hash_bytes(info->PublicKey.pbData, info->PublicKey.cbData);
                            if (info->Algorithm.pszObjId)
                                oid_h = sf_hash_bytes(info->Algorithm.pszObjId, strlen(info->Algorithm.pszObjId));
                        }
                        free(info);
                    }
                }
                sf_log_step(cfg, P, 0, step++, "spki_bc_rsa", (int64_t)ok_sz, gle,
                            "pk=%lu,h=%016llx,o=%016llx", (unsigned long)pk_cb,
                            (unsigned long long)pk_h, (unsigned long long)oid_h);
                BCryptDestroyKey(rk);
            }
            BCryptCloseAlgorithmProvider(ralg, 0);
        }

        BCRYPT_ALG_HANDLE ealg = NULL; BCRYPT_KEY_HANDLE ek = NULL;
        if (BCryptOpenAlgorithmProvider(&ealg, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0) == STATUS_SUCCESS) {
            if (BCryptImportKeyPair(ealg, NULL, BCRYPT_ECCPRIVATE_BLOB, &ek, (PUCHAR)kEccP256PrivBlob, sizeof(kEccP256PrivBlob), 0) == STATUS_SUCCESS && ek) {
                cb = 0;
                sf_gle_arm();
                BOOL ok_sz = g_api.pExpSpkiBc(ek, X509_ASN_ENCODING, NULL, 0, NULL, NULL, &cb);
                gle = sf_gle_read();
                uint64_t pk_h = 0;
                DWORD pk_cb = 0;
                if (ok_sz && cb > 0 && cb < 4096) {
                    PCERT_PUBLIC_KEY_INFO info = (PCERT_PUBLIC_KEY_INFO)calloc(1, cb);
                    if (info) {
                        if (g_api.pExpSpkiBc(ek, X509_ASN_ENCODING, NULL, 0, NULL, info, &cb)) {
                            pk_cb = info->PublicKey.cbData;
                            pk_h = sf_hash_bytes(info->PublicKey.pbData, info->PublicKey.cbData);
                        }
                        free(info);
                    }
                }
                sf_log_step(cfg, P, 0, step++, "spki_bc_ecdsa", (int64_t)ok_sz, gle,
                            "pk=%lu,h=%016llx", (unsigned long)pk_cb, (unsigned long long)pk_h);
                BCryptDestroyKey(ek);
            }
            BCryptCloseAlgorithmProvider(ealg, 0);
        }

        BCRYPT_ALG_HANDLE c255 = NULL; BCRYPT_KEY_HANDLE ck255 = NULL;
        if (BCryptOpenAlgorithmProvider(&c255, L"ECDH", NULL, 0) == STATUS_SUCCESS) {
            if (BCryptSetProperty(c255, L"ECCCurveName", (PUCHAR)L"curve25519", sizeof(L"curve25519"), 0) == STATUS_SUCCESS &&
                BCryptGenerateKeyPair(c255, &ck255, 255, 0) == STATUS_SUCCESS &&
                BCryptFinalizeKeyPair(ck255, 0) == STATUS_SUCCESS) {
                cb = 0;
                sf_gle_arm();
                BOOL ok_c = g_api.pExpSpkiBc(ck255, X509_ASN_ENCODING, NULL, 0, NULL, NULL, &cb);
                gle = sf_gle_read();
                sf_log_step(cfg, P, 0, step++, "spki_bc_c25519", (int64_t)ok_c, gle, "");
                BCryptDestroyKey(ck255);
            }
            BCryptCloseAlgorithmProvider(c255, 0);
        }
    }
}

static void cng_pq_stage2(sf_config_t *cfg) {
    const char *P = "cng_pq";
    BCRYPT_ALG_HANDLE aes_alg = NULL, rsa_alg = NULL, ecc_alg = NULL, mlk_alg = NULL;
    NCRYPT_PROV_HANDLE ksp = 0;
    BCryptOpenAlgorithmProvider(&aes_alg, BCRYPT_AES_ALGORITHM, NULL, 0);
    if (aes_alg) BCryptSetProperty(aes_alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
    BCryptOpenAlgorithmProvider(&rsa_alg, BCRYPT_RSA_ALGORITHM, NULL, 0);
    BCryptOpenAlgorithmProvider(&ecc_alg, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0);
    BCryptOpenAlgorithmProvider(&mlk_alg, L"ML-KEM", NULL, 0);
    if (g_api.pNcOpenProv) g_api.pNcOpenProv(&ksp, MS_KEY_STORAGE_PROVIDER, 0);

    NCRYPT_KEY_HANDLE nc_wrap = 0, nc_wrong = 0;
    if (ksp && g_api.pNcImport) {
        g_api.pNcImport(ksp, 0, BCRYPT_RSAPRIVATE_BLOB, NULL, &nc_wrap, (PBYTE)kRsa1024PrivBlob, sizeof(kRsa1024PrivBlob), 0);
        if (g_api.pNcCreateKey && g_api.pNcFinalize &&
            g_api.pNcCreateKey(ksp, &nc_wrong, BCRYPT_RSA_ALGORITHM, NULL, 0, 0) == ERROR_SUCCESS)
            g_api.pNcFinalize(nc_wrong, 0);
    }

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0xC1169A01ULL);
        cfg->total_seeds++;

        BCRYPT_KEY_HANDLE bc_keks[2] = { NULL, NULL };
        BCRYPT_KEY_HANDLE bc_asym[4] = { NULL, NULL, NULL, NULL };
        int bc_kind[4] = { 0, 0, 0, 0 };
        NCRYPT_KEY_HANDLE nc_keys[4] = { 0, 0, 0, 0 };
        int nc_kind[4] = { 0, 0, 0, 0 };
        BYTE wrapped_bc[2048]; ULONG wrapped_bc_len = 0; int wrapped_bc_kind = 0;
        BYTE wrapped_nc[2048]; DWORD wrapped_nc_len = 0; int wrapped_nc_kind = 0;
        BYTE pkcs8_buf[2048];  DWORD pkcs8_len = 0;

        if (aes_alg) {
            BYTE kb[32];
            for (int k = 0; k < 2; k++) {
                for (int i = 0; i < 32; i++) kb[i] = (BYTE)(sf_rng_u32(&r) & 0xFFu);
                BCryptGenerateSymmetricKey(aes_alg, &bc_keks[k], NULL, 0, kb, sizeof(kb), 0);
            }
        }
        if (rsa_alg && BCryptImportKeyPair(rsa_alg, NULL, BCRYPT_RSAPRIVATE_BLOB, &bc_asym[0],
                                           (PUCHAR)kRsa1024PrivBlob, sizeof(kRsa1024PrivBlob), 0) == STATUS_SUCCESS)
            bc_kind[0] = 1;
        if (ecc_alg && BCryptImportKeyPair(ecc_alg, NULL, BCRYPT_ECCPRIVATE_BLOB, &bc_asym[1],
                                           (PUCHAR)kEccP256PrivBlob, sizeof(kEccP256PrivBlob), 0) == STATUS_SUCCESS)
            bc_kind[1] = 2;
        if (ksp && g_api.pNcCreateKey && g_api.pNcSetProp && g_api.pNcFinalize &&
            g_api.pNcCreateKey(ksp, &nc_keys[0], BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0) == ERROR_SUCCESS) {
            DWORD pol = NCRYPT_ALLOW_EXPORT_FLAG;
            g_api.pNcSetProp(nc_keys[0], NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&pol, sizeof(pol), 0);
            if (g_api.pNcFinalize(nc_keys[0], 0) == ERROR_SUCCESS) nc_kind[0] = 2;
            else { g_api.pNcFreeObj(nc_keys[0]); nc_keys[0] = 0; }
        }

        for (uint32_t step = 0; step < cfg->steps; step++) {
            uint32_t op = sf_rng_u32(&r) % 9u;
            uint32_t slot = sf_rng_u32(&r) % 4u;
            sf_set_ctx(cfg, P, seed, step, "stage2");

            if (op == 0) {
                if (bc_asym[slot]) { BCryptDestroyKey(bc_asym[slot]); bc_asym[slot] = NULL; bc_kind[slot] = 0; }
                uint32_t kind = sf_rng_u32(&r) % 3u;
                NTSTATUS st = STATUS_NOT_SUPPORTED;
                DWORD gle = SF_GLE_SENTINEL;
                if (kind == 0 && rsa_alg) {
                    sf_gle_arm();
                    st = BCryptImportKeyPair(rsa_alg, NULL, BCRYPT_RSAPRIVATE_BLOB, &bc_asym[slot],
                                             (PUCHAR)kRsa1024PrivBlob, sizeof(kRsa1024PrivBlob), 0);
                    gle = sf_gle_read();
                    if (st == STATUS_SUCCESS) bc_kind[slot] = 1;
                } else if (kind == 1 && ecc_alg) {
                    sf_gle_arm();
                    st = BCryptImportKeyPair(ecc_alg, NULL, BCRYPT_ECCPRIVATE_BLOB, &bc_asym[slot],
                                             (PUCHAR)kEccP256PrivBlob, sizeof(kEccP256PrivBlob), 0);
                    gle = sf_gle_read();
                    if (st == STATUS_SUCCESS) bc_kind[slot] = 2;
                } else if (mlk_alg) {
                    static const WCHAR *const kPs[3] = { L"512", L"768", L"1024" };
                    const WCHAR *ps = kPs[sf_rng_u32(&r) % 3u];
                    sf_gle_arm();
                    st = BCryptGenerateKeyPair(mlk_alg, &bc_asym[slot], 0, 0);
                    if (st == STATUS_SUCCESS) {
                        st = BCryptSetProperty(bc_asym[slot], L"ParameterSetName", (PUCHAR)ps,
                                               (ULONG)((wcslen(ps) + 1) * sizeof(WCHAR)), 0);
                        if (st == STATUS_SUCCESS) st = BCryptFinalizeKeyPair(bc_asym[slot], 0);
                    }
                    gle = sf_gle_read();
                    if (st == STATUS_SUCCESS) bc_kind[slot] = 3;
                    else if (bc_asym[slot]) { BCryptDestroyKey(bc_asym[slot]); bc_asym[slot] = NULL; }
                }
                sf_log_step(cfg, P, seed, step, "bc_new", (int64_t)(uint32_t)st, gle, "s=%u,k=%d", slot, bc_kind[slot]);
            } else if (op == 1) {
                BCRYPT_KEY_HANDLE k = bc_asym[slot];
                BCRYPT_KEY_HANDLE kek = bc_keks[0];
                if (k && kek && (bc_kind[slot] == 1 || bc_kind[slot] == 2)) {
                    LPCWSTR btype = (bc_kind[slot] == 1) ? BCRYPT_RSAPRIVATE_BLOB : BCRYPT_ECCPRIVATE_BLOB;
                    ULONG outl = 0;
                    sf_gle_arm();
                    NTSTATUS st = BCryptExportKey(k, kek, btype, wrapped_bc, sizeof(wrapped_bc), &outl, 0);
                    DWORD gle = sf_gle_read();
                    if (st == STATUS_SUCCESS) { wrapped_bc_len = outl; wrapped_bc_kind = bc_kind[slot]; }
                    sf_log_step(cfg, P, seed, step, "bc_wrap_exp", (int64_t)(uint32_t)st, gle, "k=%d,ok=%d", bc_kind[slot], outl > 0);
                } else {
                    sf_log_step(cfg, P, seed, step, "bc_wrap_exp_skip", 0, 0, "s=%u", slot);
                }
            } else if (op == 2) {
                if (wrapped_bc_len > 0 && bc_keks[0] && bc_keks[1]) {
                    BCRYPT_ALG_HANDLE a = (wrapped_bc_kind == 1) ? rsa_alg : ecc_alg;
                    LPCWSTR btype = (wrapped_bc_kind == 1) ? BCRYPT_RSAPRIVATE_BLOB : BCRYPT_ECCPRIVATE_BLOB;
                    BCRYPT_KEY_HANDLE badk = NULL, goodk = NULL;
                    NTSTATUS st_bad = BCryptImportKeyPair(a, bc_keks[1], btype, &badk, wrapped_bc, wrapped_bc_len, 0);
                    if (badk) BCryptDestroyKey(badk);
                    sf_gle_arm();
                    NTSTATUS st_ok = BCryptImportKeyPair(a, bc_keks[0], btype, &goodk, wrapped_bc, wrapped_bc_len, 0);
                    DWORD gle = sf_gle_read();
                    int sv = 0;
                    if (st_ok == STATUS_SUCCESS && goodk) {
                        BYTE h32[32]; memset(h32, (int)(step & 0xFF), sizeof(h32));
                        BYTE sig[256]; ULONG sl = 0;
                        BCRYPT_PKCS1_PADDING_INFO pi = { BCRYPT_SHA256_ALGORITHM };
                        void *pad = (wrapped_bc_kind == 1) ? (void *)&pi : NULL;
                        ULONG fl  = (wrapped_bc_kind == 1) ? BCRYPT_PAD_PKCS1 : 0;
                        if (BCryptSignHash(goodk, pad, h32, sizeof(h32), sig, sizeof(sig), &sl, fl) == STATUS_SUCCESS &&
                            BCryptVerifySignature(goodk, pad, h32, sizeof(h32), sig, sl, fl) == STATUS_SUCCESS)
                            sv = 1;
                        BCryptDestroyKey(goodk);
                    }
                    sf_log_step(cfg, P, seed, step, "bc_wrap_imp", (int64_t)(uint32_t)st_ok, gle,
                                "bad=%d,sv=%d", st_bad != STATUS_SUCCESS, sv);
                } else {
                    sf_log_step(cfg, P, seed, step, "bc_wrap_imp_skip", 0, 0, "");
                }
            } else if (op == 3) {
                if (ksp && g_api.pNcCreateKey && g_api.pNcImport && g_api.pNcSetProp && g_api.pNcFinalize && g_api.pNcFreeObj) {
                    if (nc_keys[slot]) { g_api.pNcFreeObj(nc_keys[slot]); nc_keys[slot] = 0; nc_kind[slot] = 0; }
                    int is_rsa = (int)(sf_rng_u32(&r) & 1u);
                    SECURITY_STATUS st;
                    DWORD pol = NCRYPT_ALLOW_EXPORT_FLAG, gle;
                    if (is_rsa) {
                        sf_gle_arm();
                        st = g_api.pNcImport(ksp, 0, BCRYPT_RSAPRIVATE_BLOB, NULL, &nc_keys[slot],
                                             (PBYTE)kRsa1024PrivBlob, sizeof(kRsa1024PrivBlob), 0);
                        gle = sf_gle_read();
                        if (st == ERROR_SUCCESS) {
                            g_api.pNcSetProp(nc_keys[slot], NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&pol, sizeof(pol), 0);
                            nc_kind[slot] = 1;
                        }
                    } else {
                        sf_gle_arm();
                        st = g_api.pNcCreateKey(ksp, &nc_keys[slot], BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0);
                        if (st == ERROR_SUCCESS) {
                            g_api.pNcSetProp(nc_keys[slot], NCRYPT_EXPORT_POLICY_PROPERTY, (BYTE *)&pol, sizeof(pol), 0);
                            st = g_api.pNcFinalize(nc_keys[slot], 0);
                        }
                        gle = sf_gle_read();
                        if (st == ERROR_SUCCESS) nc_kind[slot] = 2;
                        else if (nc_keys[slot]) { g_api.pNcFreeObj(nc_keys[slot]); nc_keys[slot] = 0; }
                    }
                    sf_log_step(cfg, P, seed, step, "nc_new", (int64_t)(uint32_t)st, gle, "s=%u,k=%d", slot, nc_kind[slot]);
                } else {
                    sf_log_step(cfg, P, seed, step, "nc_new_skip", 0, 0, "");
                }
            } else if (op == 4) {
                if (nc_keys[slot] && nc_wrap && g_api.pNcExport) {
                    LPCWSTR btype = (nc_kind[slot] == 1) ? BCRYPT_RSAPRIVATE_BLOB : BCRYPT_ECCPRIVATE_BLOB;
                    DWORD cb = 0, blk_cb = 0;
                    SECURITY_STATUS blk = g_api.pNcExport(nc_keys[slot], 0, btype, NULL, NULL, 0, &blk_cb, 0);
                    sf_gle_arm();
                    SECURITY_STATUS st = g_api.pNcExport(nc_keys[slot], nc_wrap, btype, NULL, wrapped_nc, sizeof(wrapped_nc), &cb, 0);
                    DWORD gle = sf_gle_read();
                    if (st == ERROR_SUCCESS) { wrapped_nc_len = cb; wrapped_nc_kind = nc_kind[slot]; }
                    sf_log_step(cfg, P, seed, step, "nc_wrap_exp", (int64_t)(uint32_t)st, gle,
                                "blk=%lx,ok=%d", (unsigned long)(uint32_t)blk, cb > 0);
                } else {
                    sf_log_step(cfg, P, seed, step, "nc_wrap_exp_skip", 0, 0, "");
                }
            } else if (op == 5) {
                if (ksp && wrapped_nc_len > 0 && nc_wrap && nc_wrong && g_api.pNcImport && g_api.pNcSign && g_api.pNcVerify) {
                    LPCWSTR btype = (wrapped_nc_kind == 1) ? BCRYPT_RSAPRIVATE_BLOB : BCRYPT_ECCPRIVATE_BLOB;
                    NCRYPT_KEY_HANDLE bk = 0, gk = 0;
                    SECURITY_STATUS st_bad = g_api.pNcImport(ksp, nc_wrong, btype, NULL, &bk, wrapped_nc, wrapped_nc_len, 0);
                    if (bk) g_api.pNcFreeObj(bk);
                    sf_gle_arm();
                    SECURITY_STATUS st_ok = g_api.pNcImport(ksp, nc_wrap, btype, NULL, &gk, wrapped_nc, wrapped_nc_len, 0);
                    DWORD gle = sf_gle_read();
                    int sv = 0;
                    if (st_ok == ERROR_SUCCESS && gk) {
                        BYTE h32[32]; memset(h32, 0x42, sizeof(h32));
                        BYTE sig[256]; DWORD sl = 0;
                        BCRYPT_PKCS1_PADDING_INFO pi = { BCRYPT_SHA256_ALGORITHM };
                        void *pad = (wrapped_nc_kind == 1) ? (void *)&pi : NULL;
                        DWORD fl  = (wrapped_nc_kind == 1) ? BCRYPT_PAD_PKCS1 : 0;
                        if (g_api.pNcSign(gk, pad, h32, sizeof(h32), sig, sizeof(sig), &sl, fl) == ERROR_SUCCESS &&
                            g_api.pNcVerify(gk, pad, h32, sizeof(h32), sig, sl, fl) == ERROR_SUCCESS)
                            sv = 1;
                        g_api.pNcFreeObj(gk);
                    }
                    sf_log_step(cfg, P, seed, step, "nc_wrap_imp", (int64_t)(uint32_t)st_ok, gle,
                                "bad=%d,sv=%d", st_bad != ERROR_SUCCESS, sv);
                } else {
                    sf_log_step(cfg, P, seed, step, "nc_wrap_imp_skip", 0, 0, "");
                }
            } else if (op == 6) {
                if (ksp && nc_keys[slot] && g_api.pNcExport && g_api.pNcImport) {
                    static WCHAR pw[] = L"p8s2_pass!";
                    static WCHAR badpw[] = L"wrong_pw!";
                    static char oid3des[] = "1.2.840.113549.1.12.1.3";
                    struct { int iters; ULONG cbSalt; BYTE salt[8]; } pbe = { 100, 8, { 1, 2, 3, 4, 5, 6, 7, 8 } };
                    NCryptBuffer bufs[3] = {
                        { sizeof(pw),      NCRYPTBUFFER_PKCS_SECRET,    pw },
                        { sizeof(oid3des), NCRYPTBUFFER_PKCS_ALG_OID,   oid3des },
                        { sizeof(pbe),     NCRYPTBUFFER_PKCS_ALG_PARAM, &pbe }
                    };
                    NCryptBufferDesc desc = { NCRYPTBUFFER_VERSION, 3, bufs };
                    DWORD cb = 0;
                    sf_gle_arm();
                    SECURITY_STATUS ex = g_api.pNcExport(nc_keys[slot], 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &desc, pkcs8_buf, sizeof(pkcs8_buf), &cb, 0);
                    DWORD gle = sf_gle_read();
                    int imp_ok = 0, bad_rej = 0, null_rej = 0;
                    if (ex == ERROR_SUCCESS && cb > 32) {
                        pkcs8_len = cb;
                        NCryptBufferDesc d1 = { NCRYPTBUFFER_VERSION, 1, bufs };
                        NCRYPT_KEY_HANDLE k2 = 0;
                        if (g_api.pNcImport(ksp, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &d1, &k2, pkcs8_buf, pkcs8_len, 0) == ERROR_SUCCESS && k2) {
                            imp_ok = 1;
                            g_api.pNcFreeObj(k2);
                        }
                        NCryptBuffer wb = { sizeof(badpw), NCRYPTBUFFER_PKCS_SECRET, badpw };
                        NCryptBufferDesc wd = { NCRYPTBUFFER_VERSION, 1, &wb };
                        k2 = 0;
                        if (g_api.pNcImport(ksp, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &wd, &k2, pkcs8_buf, pkcs8_len, 0) != ERROR_SUCCESS)
                            bad_rej = 1;
                        if (k2) g_api.pNcFreeObj(k2);
                        k2 = 0;
                        if (g_api.pNcImport(ksp, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, &k2, pkcs8_buf, pkcs8_len, 0) != ERROR_SUCCESS)
                            null_rej = 1;
                        if (k2) g_api.pNcFreeObj(k2);
                    }
                    sf_log_step(cfg, P, seed, step, "nc_pkcs8_rt", (int64_t)(uint32_t)ex, gle,
                                "ok=%d,br=%d,nr=%d", imp_ok, bad_rej, null_rej);
                } else {
                    sf_log_step(cfg, P, seed, step, "nc_pkcs8_skip", 0, 0, "");
                }
            } else if (op == 7) {
                BCRYPT_KEY_HANDLE k = bc_asym[slot];
                if (k && bc_kind[slot] == 3 && g_api.pBcEncap && g_api.pBcDecap) {
                    BYTE ss1[32], ss2[32], ct[2048]; ULONG cbs = 0, cbc = 0;
                    NTSTATUS e = g_api.pBcEncap(k, NULL, 0, &cbs, NULL, 0, &cbc, 0);
                    if (e == STATUS_SUCCESS && cbs == sizeof(ss1) && cbc > 0 && cbc <= sizeof(ct))
                        e = g_api.pBcEncap(k, ss1, cbs, &cbs, ct, cbc, &cbc, 0);
                    int m = (e == STATUS_SUCCESS && g_api.pBcDecap(k, ct, cbc, ss2, sizeof(ss2), &cbs, 0) == STATUS_SUCCESS &&
                             cbs == 32 && memcmp(ss1, ss2, 32) == 0);
                    sf_log_step(cfg, P, seed, step, "bc_mlkem_step", (int64_t)(uint32_t)e, 0, "ct=%lu,m=%d", (unsigned long)cbc, m);
                } else if (k && (bc_kind[slot] == 1 || bc_kind[slot] == 2) && g_api.pExpSpkiBc) {
                    DWORD cb = 0;
                    sf_gle_arm();
                    BOOL ok = g_api.pExpSpkiBc(k, X509_ASN_ENCODING, NULL, 0, NULL, NULL, &cb);
                    DWORD gle = sf_gle_read();
                    sf_log_step(cfg, P, seed, step, "bc_spki_step", (int64_t)ok, gle, "ok=%d", cb > 0);
                } else {
                    sf_log_step(cfg, P, seed, step, "bc_op7_skip", 0, 0, "");
                }
            } else {
                int closed = 0;
                if (bc_asym[slot]) { BCryptDestroyKey(bc_asym[slot]); bc_asym[slot] = NULL; bc_kind[slot] = 0; closed |= 1; }
                if (nc_keys[slot] && g_api.pNcFreeObj) { g_api.pNcFreeObj(nc_keys[slot]); nc_keys[slot] = 0; nc_kind[slot] = 0; closed |= 2; }
                sf_log_step(cfg, P, seed, step, "slot_close", closed, 0, "s=%u", slot);
            }
        }

        for (int i = 0; i < 2; i++) if (bc_keks[i]) BCryptDestroyKey(bc_keks[i]);
        for (int i = 0; i < 4; i++) {
            if (bc_asym[i]) BCryptDestroyKey(bc_asym[i]);
            if (nc_keys[i] && g_api.pNcFreeObj) g_api.pNcFreeObj(nc_keys[i]);
        }
    }

    if (nc_wrap && g_api.pNcFreeObj) g_api.pNcFreeObj(nc_wrap);
    if (nc_wrong && g_api.pNcFreeObj) g_api.pNcFreeObj(nc_wrong);
    if (ksp && g_api.pNcFreeObj) g_api.pNcFreeObj(ksp);
    if (aes_alg) BCryptCloseAlgorithmProvider(aes_alg, 0);
    if (rsa_alg) BCryptCloseAlgorithmProvider(rsa_alg, 0);
    if (ecc_alg) BCryptCloseAlgorithmProvider(ecc_alg, 0);
    if (mlk_alg) BCryptCloseAlgorithmProvider(mlk_alg, 0);
}

static void cng_pq_stage3a(sf_config_t *cfg) {
    const char *P = "cng_pq";
    BCRYPT_ALG_HANDLE ecc_alg = NULL, mlk_alg = NULL;
    NCRYPT_PROV_HANDLE ksp = 0;
    BCryptOpenAlgorithmProvider(&ecc_alg, BCRYPT_ECDSA_ALGORITHM, NULL, 0);
    BCryptOpenAlgorithmProvider(&mlk_alg, L"ML-KEM", NULL, 0);
    if (g_api.pNcOpenProv) g_api.pNcOpenProv(&ksp, MS_KEY_STORAGE_PROVIDER, 0);

    BYTE ecc_seed[512];
    ULONG ecc_seed_len = build_explicit_ecc_blob(ecc_seed, BCRYPT_ECDSA_PRIVATE_GENERIC_MAGIC, 5);
    static const BYTE kPkcs8Seed[] = {
        0x30, 0x24, 0x02, 0x01, 0x00, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48,
        0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00, 0x04, 0x10,
        0x30, 0x0E, 0x02, 0x01, 0x00, 0x02, 0x01, 0x05, 0x02, 0x01, 0x03, 0x02, 0x01, 0x03, 0x02, 0x01, 0x02
    };
    static const BYTE kSpkiSeed[] = {
        0x30, 0x22, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
        0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x11, 0x00, 0x30, 0x0E, 0x02, 0x09,
        0x00, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x02, 0x01, 0x03
    };
    BYTE mlk_seed[96];
    memset(mlk_seed, 0, sizeof(mlk_seed));
    {
        P8_MLKEM_HDR *mh = (P8_MLKEM_HDR *)mlk_seed;
        mh->dwMagic = 0x534B4C4Du;
        mh->cbParameterSet = 8;
        mh->cbKey = 64;
        memcpy(mlk_seed + sizeof(*mh), L"512", 8);
        for (int i = 0; i < 64; i++) mlk_seed[sizeof(*mh) + 8 + i] = (BYTE)(i + 1);
    }

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A01C116ULL);
        uint32_t step = 5000;
        DWORD gle;

        if (g_api.pRsaToFull) {
            BYTE buf[384], out[1024];
            memcpy(buf, kRsa1024PrivBlob, sizeof(kRsa1024PrivBlob));
            size_t len = sf_mutate_blob(&r, buf, sizeof(kRsa1024PrivBlob), sizeof(buf));
            ULONG out_cb = 0;
            sf_gle_arm();
            NTSTATUS st = g_api.pRsaToFull(buf, (ULONG)len, out, sizeof(out), &out_cb);
            gle = sf_gle_read();
            sf_log_step(cfg, P, seed, step++, "mut_rsa2", (int64_t)(uint32_t)st, gle, "l=%u", (unsigned)len);
        }
        if (ecc_alg) {
            BYTE buf[512];
            memcpy(buf, ecc_seed, ecc_seed_len);
            size_t len = sf_mutate_blob(&r, buf, ecc_seed_len, sizeof(buf));
            BCRYPT_KEY_HANDLE k = NULL;
            sf_gle_arm();
            NTSTATUS st = BCryptImportKeyPair(ecc_alg, NULL, BCRYPT_ECCFULLPRIVATE_BLOB, &k, buf, (ULONG)len, 0);
            gle = sf_gle_read();
            if (k) BCryptDestroyKey(k);
            sf_log_step(cfg, P, seed, step++, "mut_ecc_full", (int64_t)(uint32_t)st, gle, "l=%u", (unsigned)len);
        }
        if (mlk_alg) {
            BYTE buf[160];
            memcpy(buf, mlk_seed, sizeof(P8_MLKEM_HDR) + 72);
            size_t len = sf_mutate_blob(&r, buf, sizeof(P8_MLKEM_HDR) + 72, sizeof(buf));
            BCRYPT_KEY_HANDLE k = NULL;
            sf_gle_arm();
            NTSTATUS st = BCryptImportKeyPair(mlk_alg, NULL, L"MLKEMPRIVATESEEDBLOB", &k, buf, (ULONG)len, 0);
            gle = sf_gle_read();
            if (k) BCryptDestroyKey(k);
            sf_log_step(cfg, P, seed, step++, "mut_mlkem_seed", (int64_t)(uint32_t)st, gle, "l=%u", (unsigned)len);
        }
        if (ksp && g_api.pNcImport) {
            BYTE buf[128];
            memcpy(buf, kPkcs8Seed, sizeof(kPkcs8Seed));
            size_t len = sf_mutate_blob(&r, buf, sizeof(kPkcs8Seed), sizeof(buf));
            NCRYPT_KEY_HANDLE nk = 0;
            sf_gle_arm();
            SECURITY_STATUS st = g_api.pNcImport(ksp, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, NULL, &nk, buf, (DWORD)len, 0);
            gle = sf_gle_read();
            if (nk && g_api.pNcFreeObj) g_api.pNcFreeObj(nk);
            sf_log_step(cfg, P, seed, step++, "mut_pkcs8", (int64_t)(uint32_t)st, gle, "l=%u", (unsigned)len);
        }
        {
            BYTE buf[128];
            memcpy(buf, kSpkiSeed, sizeof(kSpkiSeed));
            size_t len = sf_mutate_blob(&r, buf, sizeof(kSpkiSeed), sizeof(buf));
            void *dec = NULL; DWORD dec_cb = 0;
            sf_gle_arm();
            BOOL ok = CryptDecodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, buf, (DWORD)len,
                                          CRYPT_DECODE_ALLOC_FLAG, NULL, &dec, &dec_cb);
            gle = sf_gle_read();
            if (dec) LocalFree(dec);
            sf_log_step(cfg, P, seed, step++, "mut_spki", (int64_t)ok, gle, "l=%u", (unsigned)len);
        }
    }

    if (ksp && g_api.pNcFreeObj) g_api.pNcFreeObj(ksp);
    if (ecc_alg) BCryptCloseAlgorithmProvider(ecc_alg, 0);
    if (mlk_alg) BCryptCloseAlgorithmProvider(mlk_alg, 0);
}

typedef struct {
    BCRYPT_ALG_HANDLE  rsa_alg;
    BCRYPT_ALG_HANDLE  ecc_alg;
    BCRYPT_ALG_HANDLE  mlk_alg;
    NCRYPT_PROV_HANDLE ksp;
    volatile LONG      stop;
    LONG               iters;
} CngMtCtx;

static DWORD WINAPI cng_mt_worker(LPVOID arg) {
    CngMtCtx *c = (CngMtCtx *)arg;
    BYTE full[1024];
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (g_api.pRsaToFull) {
            ULONG cb = 0;
            g_api.pRsaToFull(kRsa1024PrivBlob, sizeof(kRsa1024PrivBlob), full, sizeof(full), &cb);
        }
        if (c->ecc_alg) {
            BCRYPT_KEY_HANDLE k = NULL;
            if (BCryptImportKeyPair(c->ecc_alg, NULL, BCRYPT_ECCPRIVATE_BLOB, &k,
                                    (PUCHAR)kEccP256PrivBlob, sizeof(kEccP256PrivBlob), 0) == STATUS_SUCCESS && k) {
                if (g_api.pExpSpkiBc) {
                    DWORD cb = 0;
                    g_api.pExpSpkiBc(k, X509_ASN_ENCODING, NULL, 0, NULL, NULL, &cb);
                }
                BCryptDestroyKey(k);
            }
        }
        if (c->mlk_alg && g_api.pBcEncap && g_api.pBcDecap) {
            BCRYPT_KEY_HANDLE k = NULL;
            if (BCryptGenerateKeyPair(c->mlk_alg, &k, 0, 0) == STATUS_SUCCESS && k) {
                if (BCryptSetProperty(k, L"ParameterSetName", (PUCHAR)L"512", sizeof(L"512"), 0) == STATUS_SUCCESS &&
                    BCryptFinalizeKeyPair(k, 0) == STATUS_SUCCESS) {
                    BYTE ss1[32], ss2[32], ct[768]; ULONG cbs = 0, cbc = 0;
                    if (g_api.pBcEncap(k, ss1, sizeof(ss1), &cbs, ct, sizeof(ct), &cbc, 0) == STATUS_SUCCESS)
                        g_api.pBcDecap(k, ct, cbc, ss2, sizeof(ss2), &cbs, 0);
                }
                BCryptDestroyKey(k);
            }
        }
        if (c->ksp && g_api.pNcCreateKey && g_api.pNcFinalize && g_api.pNcFreeObj) {
            NCRYPT_KEY_HANDLE nk = 0;
            if (g_api.pNcCreateKey(c->ksp, &nk, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0) == ERROR_SUCCESS && nk) {
                g_api.pNcFinalize(nk, 0);
                g_api.pNcFreeObj(nk);
            }
        }
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static void cng_pq_stage3b(sf_config_t *cfg) {
    const char *P = "cng_pq";
    sf_set_ctx(cfg, P, 0, 9999, "mt_stress");
    CngMtCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    BCryptOpenAlgorithmProvider(&ctx.rsa_alg, BCRYPT_RSA_ALGORITHM, NULL, 0);
    BCryptOpenAlgorithmProvider(&ctx.ecc_alg, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0);
    BCryptOpenAlgorithmProvider(&ctx.mlk_alg, L"ML-KEM", NULL, 0);
    if (g_api.pNcOpenProv) g_api.pNcOpenProv(&ctx.ksp, MS_KEY_STORAGE_PROVIDER, 0);

    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, cng_mt_worker, &ctx, 0, NULL);
    Sleep(150);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) if (th[i]) { WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]); }

    if (ctx.ksp && g_api.pNcFreeObj) g_api.pNcFreeObj(ctx.ksp);
    if (ctx.rsa_alg) BCryptCloseAlgorithmProvider(ctx.rsa_alg, 0);
    if (ctx.ecc_alg) BCryptCloseAlgorithmProvider(ctx.ecc_alg, 0);
    if (ctx.mlk_alg) BCryptCloseAlgorithmProvider(ctx.mlk_alg, 0);
    sf_log_step(cfg, P, 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* ============================================================================
 * POOL 2: cert_trust (CertStore, VerifyEx, SIP, IRI, CTL, WinTrust, PFX, MSI, CryptUI)
 * ============================================================================ */

static void cert_trust_stage1(sf_config_t *cfg, PCCERT_CONTEXT cert, const WCHAR *pe_path) {
    const char *P = "cert_trust";
    uint32_t step = 0;
    DWORD gle;

    /* 2a. CertOpenStore(CERT_SYSTEM_STORE_RELOCATE_FLAG) */
    {
        sf_gle_arm();
        HCERTSTORE hnull = CertOpenStore(CERT_STORE_PROV_SYSTEM_REGISTRY_W, 0, 0,
                                         CERT_SYSTEM_STORE_CURRENT_USER | CERT_SYSTEM_STORE_RELOCATE_FLAG, NULL);
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "store_reloc_null", hnull != NULL, gle, "");
        if (hnull) CertCloseStore(hnull, 0);

        WCHAR reg_sub[96];
        _snwprintf(reg_sub, 96, L"Software\\TitaniaFuzzP8S2_%lu", (unsigned long)GetCurrentProcessId());
        HKEY hBase = NULL;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, reg_sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hBase, NULL) == ERROR_SUCCESS && hBase) {
            CERT_SYSTEM_STORE_RELOCATE_PARA rp;
            rp.hKeyBase = hBase;
            rp.pwszSystemStore = L"RelocP8S2";
            sf_gle_arm();
            HCERTSTORE hs = CertOpenStore(CERT_STORE_PROV_SYSTEM_REGISTRY_W, 0, 0,
                                          CERT_SYSTEM_STORE_CURRENT_USER | CERT_SYSTEM_STORE_RELOCATE_FLAG, &rp);
            gle = sf_gle_read();
            int added = 0, found = 0;
            if (hs && cert) {
                if (CertAddCertificateContextToStore(hs, cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL))
                    added = 1;
                PCCERT_CONTEXT c2 = CertEnumCertificatesInStore(hs, NULL);
                if (c2) { found = 1; CertFreeCertificateContext(c2); }
            }
            sf_log_step(cfg, P, 0, step++, "store_reloc_ok", hs != NULL, gle, "a=%d,f=%d", added, found);
            if (hs) CertCloseStore(hs, 0);
            RegCloseKey(hBase);
            RegDeleteTreeW(HKEY_CURRENT_USER, reg_sub);
        }
    }

    /* 2b. CryptVerifyCertificateSignatureEx(ISSUER_CHAIN) */
    if (g_api.pVerifyCertEx && cert) {
        volatile BOOL ok_null = FALSE;
        DWORD exc_vc = 0;
        sf_gle_arm();
        SF_TRY {
            ok_null = g_api.pVerifyCertEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT,
                                          NULL, CRYPT_VERIFY_CERT_SIGN_ISSUER_CHAIN, NULL, 0, NULL);
        } SF_CATCH(exc_vc) { ok_null = (BOOL)exc_vc; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "vcert_null", (int64_t)(uint32_t)ok_null, gle, "");

        CERT_CHAIN_PARA cp;
        memset(&cp, 0, sizeof(cp));
        cp.cbSize = sizeof(cp);
        PCCERT_CHAIN_CONTEXT chain = NULL;
        if (CertGetCertificateChain(NULL, cert, NULL, NULL, &cp, 0, NULL, &chain) && chain) {
            sf_gle_arm();
            BOOL ok_v = g_api.pVerifyCertEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT,
                                            (void *)cert, CRYPT_VERIFY_CERT_SIGN_ISSUER_CHAIN, (void *)chain, 0, NULL);
            gle = sf_gle_read();
            sf_log_step(cfg, P, 0, step++, "vcert_chain_ok", (int64_t)ok_v, gle, "");

            BYTE *copy = (BYTE *)malloc(cert->cbCertEncoded);
            if (copy) {
                memcpy(copy, cert->pbCertEncoded, cert->cbCertEncoded);
                copy[cert->cbCertEncoded - 1] ^= 0x01;
                CRYPT_DATA_BLOB tb = { cert->cbCertEncoded, copy };
                sf_gle_arm();
                BOOL ok_t = g_api.pVerifyCertEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_BLOB,
                                                &tb, CRYPT_VERIFY_CERT_SIGN_ISSUER_CHAIN, (void *)chain, 0, NULL);
                gle = sf_gle_read();
                free(copy);
                sf_log_step(cfg, P, 0, step++, "vcert_chain_tamp", (int64_t)ok_t, gle, "");
            }
            CertFreeCertificateChain(chain);
        }
    }

    /* 2c. CryptSIPGetSealedDigest */
    if (g_api.pSipSealed) {
        BYTE payload[64];
        for (int i = 0; i < 64; i++) payload[i] = (BYTE)(i + 1);
        P8_ADDINFO_BLOB blob;
        memset(&blob, 0, sizeof(blob));
        blob.cbStruct = sizeof(blob);
        blob.cbMemObject = sizeof(payload);
        blob.pbMemObject = payload;

        P8_SIP_SUBJECTINFO si;
        memset(&si, 0, sizeof(si));
        si.cbSize = sizeof(si);
        si.pgSubjectType = (GUID *)&kGuidFlatSip;
        si.DigestAlgorithm.pszObjId = (char *)szOID_NIST_sha256;
        si.dwUnionChoice = 3u; /* MSSIP_ADDINFO_BLOB */
        si.psUnion = &blob;

        static const BYTE sig1[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        BYTE d1[64]; DWORD cb = 0;
        volatile BOOL ok_null = FALSE;
        DWORD exc_sip = 0;
        sf_gle_arm();
        SF_TRY { ok_null = g_api.pSipSealed(NULL, sig1, sizeof(sig1), d1, &cb); } SF_CATCH(exc_sip) { ok_null = (BOOL)exc_sip; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "sip_sealed_null", (int64_t)(uint32_t)ok_null, gle, "");

        cb = 0;
        sf_gle_arm();
        BOOL ok_sz = g_api.pSipSealed(&si, sig1, sizeof(sig1), NULL, &cb);
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "sip_sealed_sz", (int64_t)ok_sz, gle, "cb=%lu", (unsigned long)cb);

        cb = 16;
        sf_gle_arm();
        BOOL ok_sm = g_api.pSipSealed(&si, sig1, sizeof(sig1), d1, &cb);
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "sip_sealed_small", (int64_t)ok_sm, gle, "cb=%lu", (unsigned long)cb);

        cb = sizeof(d1);
        sf_gle_arm();
        BOOL ok_fl = g_api.pSipSealed(&si, sig1, sizeof(sig1), d1, &cb);
        gle = sf_gle_read();
        uint64_t dh = (ok_fl && cb <= sizeof(d1)) ? sf_hash_bytes(d1, cb) : 0;
        sf_log_step(cfg, P, 0, step++, "sip_sealed_fill", (int64_t)ok_fl, gle,
                    "cb=%lu,h=%016llx", (unsigned long)cb, (unsigned long long)dh);
    }

    /* 2d. I_CryptConvertIriToAsciiOrUnicodeWithFlags */
    if (g_api.pIriFlags) {
        WCHAR buf[128];
        DWORD cch = 0;
        const WCHAR url_in[]   = L"https://example.com/a";
        const WCHAR host_uni[] = L"m\u00fcnchen.de";
        const WCHAR host_asc[] = L"xn--mnchen-3ya.de";

        sf_gle_arm();
        BOOL r0 = g_api.pIriFlags(0, url_in, &cch, NULL);
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "iri_fl0_sz", (int64_t)r0, gle, "cch=%lu", (unsigned long)cch);

        memset(buf, 0, sizeof(buf));
        cch = 128;
        sf_gle_arm();
        BOOL r1 = g_api.pIriFlags(0, url_in, &cch, buf);
        gle = sf_gle_read();
        buf[127] = 0;
        uint64_t h1 = r1 ? sf_hash_bytes(buf, wcslen(buf) * sizeof(WCHAR)) : 0;
        sf_log_step(cfg, P, 0, step++, "iri_fl0_cp", (int64_t)r1, gle,
                    "cch=%lu,h=%016llx", (unsigned long)cch, (unsigned long long)h1);

        memset(buf, 0, sizeof(buf));
        cch = 128;
        sf_gle_arm();
        BOOL r2 = g_api.pIriFlags(0x02000000u, host_uni, &cch, buf);
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "iri_nonascii", (int64_t)r2, gle, "cch=%lu", (unsigned long)cch);

        memset(buf, 0, sizeof(buf));
        cch = 128;
        sf_gle_arm();
        BOOL r3 = g_api.pIriFlags(0x00020000u, host_asc, &cch, buf);
        gle = sf_gle_read();
        buf[127] = 0;
        uint64_t h3 = r3 ? sf_hash_bytes(buf, wcslen(buf) * sizeof(WCHAR)) : 0;
        sf_log_step(cfg, P, 0, step++, "iri_punycode", (int64_t)r3, gle,
                    "cch=%lu,h=%016llx", (unsigned long)cch, (unsigned long long)h3);

        memset(buf, 0, sizeof(buf));
        cch = 128;
        sf_gle_arm();
        BOOL r4 = g_api.pIriFlags(0x02000000u, L"", &cch, buf);
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "iri_empty", (int64_t)r4, gle, "cch=%lu", (unsigned long)cch);

        DWORD seh = 0;
        BOOL r5 = FALSE;
        cch = 128;
        sf_gle_arm();
        SF_TRY {
            r5 = g_api.pIriFlags(0x02000000u, NULL, &cch, buf);
        } SF_CATCH(seh) {
            r5 = FALSE;
        } SF_TRY_END;
        gle = seh ? 0 : sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "iri_null_in", (int64_t)r5, gle, "seh=%08lx", (unsigned long)seh);
    }

    /* 2e. WTHelperIsChainedToMicrosoft*, TrustOpenStores, TrustDecode, ComputeFirstPageHash, WTHelperGetAgencyInfo */
    if (g_api.pWtChainedMs) {
        sf_gle_arm();
        BOOL m0 = g_api.pWtChainedMs(NULL, NULL, FALSE);
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "wt_ms_null", (int64_t)m0, gle, "");
        if (cert) {
            sf_gle_arm();
            BOOL m1 = g_api.pWtChainedMs(cert, NULL, FALSE);
            gle = sf_gle_read();
            sf_log_step(cfg, P, 0, step++, "wt_ms_self", (int64_t)m1, gle, "");
        }
    }
    if (g_api.pWtChainedSd) {
        volatile BOOL ms0 = FALSE;
        DWORD exc_wt = 0;
        sf_gle_arm();
        SF_TRY { ms0 = g_api.pWtChainedSd(NULL, FALSE); } SF_CATCH(exc_wt) { ms0 = (BOOL)exc_wt; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "wt_mssd_null", (int64_t)(uint32_t)ms0, gle, "");
    }
    if (g_api.pTrustOpenStores) {
        DWORD nstores = 0;
        sf_gle_arm();
        BOOL ok = g_api.pTrustOpenStores(NULL, &nstores, NULL, 0);
        gle = sf_gle_read();
        int opened = 0;
        if (ok && nstores > 0 && nstores <= 32) {
            HCERTSTORE stores[32];
            memset(stores, 0, sizeof(stores));
            DWORD got = nstores;
            if (g_api.pTrustOpenStores(NULL, &got, stores, 0) && got == nstores && stores[0]) opened = 1;
            for (DWORD i = 0; i < got && i < 32; i++) if (stores[i]) CertCloseStore(stores[i], 0);
        }
        sf_log_step(cfg, P, 0, step++, "trust_open_stores", (int64_t)ok, gle, "gt0=%d,op=%d", nstores > 0, opened);
    }
    if (g_api.pTrustDecode && g_api.pTrustFreeDecode) {
        static const BYTE bc_der[] = { 0x30, 0x03, 0x01, 0x01, 0xFF };
        void *dec = NULL; DWORD dcb = 0;
        volatile BOOL ok = FALSE;
        DWORD exc_td = 0;
        sf_gle_arm();
        SF_TRY {
            ok = g_api.pTrustDecode(NULL, X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, bc_der, sizeof(bc_der), 0, &dec, &dcb, 0);
        } SF_CATCH(exc_td) { ok = (BOOL)exc_td; dec = NULL; } SF_TRY_END;
        gle = exc_td ? 0 : sf_gle_read();
        int fca = 0;
        if (!exc_td && ok && dec) {
            fca = ((CERT_BASIC_CONSTRAINTS2_INFO *)dec)->fCA ? 1 : 0;
            SF_TRY { g_api.pTrustFreeDecode(NULL, dec); } SF_CATCH(exc_td) { (void)exc_td; } SF_TRY_END;
        }
        sf_log_step(cfg, P, 0, step++, "trust_decode_bc2", (int64_t)(uint32_t)ok, gle, "ca=%d", fca);
    }
    if (g_api.pFirstPageHash && pe_path) {
        DWORD hcb = 0;
        sf_gle_arm();
        BOOL rsz = g_api.pFirstPageHash(L"SHA256", pe_path, NULL, &hcb);
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "fph_sz", (int64_t)rsz, gle, "cb=%lu", (unsigned long)hcb);

        BYTE hbuf[32]; memset(hbuf, 0, sizeof(hbuf));
        hcb = sizeof(hbuf);
        sf_gle_arm();
        BOOL rok = g_api.pFirstPageHash(L"SHA256", pe_path, hbuf, &hcb);
        gle = sf_gle_read();
        uint64_t hh = (rok && hcb <= sizeof(hbuf)) ? sf_hash_bytes(hbuf, hcb) : 0;
        sf_log_step(cfg, P, 0, step++, "fph_sha256", (int64_t)rok, gle,
                    "cb=%lu,h=%016llx", (unsigned long)hcb, (unsigned long long)hh);

        WCHAR miss_pe[MAX_PATH];
        _snwprintf(miss_pe, MAX_PATH, L"%ls\\nonexistent_p8s2_file.exe", g_tmp_dir);
        hcb = sizeof(hbuf);
        sf_gle_arm();
        BOOL rmiss = g_api.pFirstPageHash(L"SHA256", miss_pe, hbuf, &hcb);
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "fph_missing", (int64_t)rmiss, gle, "");
    }
    if (g_api.pAgencyInfo) {
        DWORD acb = 0, exc_ag = 0;
        volatile BOOL a0 = FALSE;
        sf_gle_arm();
        SF_TRY { a0 = g_api.pAgencyInfo(NULL, &acb, NULL); } SF_CATCH(exc_ag) { a0 = (BOOL)exc_ag; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "agency_null", (int64_t)(uint32_t)a0, gle, "");
        if (cert) {
            acb = 0;
            sf_gle_arm();
            BOOL a1 = g_api.pAgencyInfo(cert, &acb, NULL);
            gle = sf_gle_read();
            sf_log_step(cfg, P, 0, step++, "agency_none", (int64_t)a1, gle, "cb=%lu", (unsigned long)acb);

            static const BYTE ag_der[] = {
                0x30, 0x16, 0xA0, 0x14, 0x80, 0x12,
                'h','t','t','p','s',':','/','/','p','8','s','2','.','t','e','s','t','/'
            };
            CERT_EXTENSION ext;
            memset(&ext, 0, sizeof(ext));
            ext.pszObjId = (LPSTR)"1.3.6.1.4.1.311.2.1.10";
            ext.Value.cbData = sizeof(ag_der);
            ext.Value.pbData = (BYTE *)ag_der;
            CERT_INFO ci = *cert->pCertInfo;
            ci.cExtension = 1;
            ci.rgExtension = &ext;
            CERT_CONTEXT cc = *cert;
            cc.pCertInfo = &ci;
            acb = 0;
            sf_gle_arm();
            BOOL a2 = g_api.pAgencyInfo(&cc, &acb, NULL);
            gle = sf_gle_read();
            sf_log_step(cfg, P, 0, step++, "agency_ext_sz", (int64_t)a2, gle, "gt0=%d", acb > 0);
        }
    }
    if (g_api.pMsiCreate) {
        P8_SIP_SUBJECTINFO empty_si;
        memset(&empty_si, 0, sizeof(empty_si));
        empty_si.cbSize = sizeof(empty_si);
        DWORD cb = 0;
        sf_gle_arm();
        BOOL m0 = g_api.pMsiCreate(&empty_si, &cb, NULL);
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "msisip_empty_si", (int64_t)m0, gle, "");
    }
    if (g_api.pCryptUiImp) {
        volatile BOOL c0 = FALSE;
        DWORD exc_cu = 0;
        sf_gle_arm();
        SF_TRY { c0 = g_api.pCryptUiImp(CRYPTUI_WIZ_NO_UI, NULL, NULL, NULL, NULL); } SF_CATCH(exc_cu) { (void)exc_cu; c0 = FALSE; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "cryptui_imp_null", (int64_t)c0, gle, "");
    }
}

static void cert_trust_stage2(sf_config_t *cfg, PCCERT_CONTEXT cert, const WCHAR *pe_path) {
    const char *P = "cert_trust";
    if (!cert) return;

    BYTE *ctl_buf = NULL;
    DWORD cb_ctl = 0;
    LPSTR ctl_oid = (LPSTR)"1.3.6.1.5.5.7.3.1";
    {
        BYTE hash[20]; DWORD hlen = sizeof(hash);
        if (CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, hash, &hlen) && hlen == 20) {
            CTL_ENTRY entry; memset(&entry, 0, sizeof(entry));
            entry.SubjectIdentifier.cbData = hlen;
            entry.SubjectIdentifier.pbData = hash;
            CTL_INFO ci; memset(&ci, 0, sizeof(ci));
            ci.dwVersion = CTL_V1;
            ci.SubjectUsage.cUsageIdentifier = 1;
            ci.SubjectUsage.rgpszUsageIdentifier = &ctl_oid;
            ci.SubjectAlgorithm.pszObjId = (LPSTR)szOID_OIWSEC_sha1;
            ci.cCTLEntry = 1;
            ci.rgCTLEntry = &entry;
            HCRYPTPROV_OR_NCRYPT_KEY_HANDLE hk = 0; DWORD ks = 0; BOOL fk = FALSE;
            if (CryptAcquireCertificatePrivateKey(cert, 0, NULL, &hk, &ks, &fk)) {
                CMSG_SIGNER_ENCODE_INFO si; memset(&si, 0, sizeof(si));
                si.cbSize = sizeof(si);
                si.pCertInfo = cert->pCertInfo;
                si.hCryptProv = hk;
                si.dwKeySpec = ks;
                si.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
                CERT_BLOB cblob = { cert->cbCertEncoded, cert->pbCertEncoded };
                CMSG_SIGNED_ENCODE_INFO sinfo; memset(&sinfo, 0, sizeof(sinfo));
                sinfo.cbSize = sizeof(sinfo);
                sinfo.cSigners = 1; sinfo.rgSigners = &si;
                sinfo.cCertEncoded = 1; sinfo.rgCertEncoded = &cblob;
                if (CryptMsgEncodeAndSignCTL(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &ci, &sinfo, 0, NULL, &cb_ctl) && cb_ctl > 0) {
                    ctl_buf = (BYTE *)malloc(cb_ctl);
                    if (ctl_buf && !CryptMsgEncodeAndSignCTL(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &ci, &sinfo, 0, ctl_buf, &cb_ctl)) {
                        free(ctl_buf); ctl_buf = NULL; cb_ctl = 0;
                    }
                }
                if (fk && hk) CryptReleaseContext(hk, 0);
            }
        }
    }

    WCHAR cer_path[MAX_PATH], exp_path[MAX_PATH], msi_path[MAX_PATH];
    _snwprintf(cer_path, MAX_PATH, L"%ls\\s2_cert.cer", g_tmp_dir);
    _snwprintf(exp_path, MAX_PATH, L"%ls\\s2_exp.cer", g_tmp_dir);
    _snwprintf(msi_path, MAX_PATH, L"%ls\\s2_test.msi", g_tmp_dir);
    write_file_bytes(cer_path, cert->pbCertEncoded, cert->cbCertEncoded);

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0xCE277202ULL);
        cfg->total_seeds++;

        HCERTSTORE stores[3] = { NULL, NULL, NULL };
        stores[0] = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        if (stores[0]) CertAddCertificateContextToStore(stores[0], cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL);
        BYTE *pfx_data = NULL; DWORD pfx_len = 0;
        int msi_ready = 0;

        for (uint32_t step = 0; step < cfg->steps; step++) {
            uint32_t op = sf_rng_u32(&r) % 8u;
            uint32_t slot = sf_rng_u32(&r) % 3u;
            sf_set_ctx(cfg, P, seed, step, "stage2");

            if (op == 0) {
                if (stores[slot]) CertCloseStore(stores[slot], 0);
                sf_gle_arm();
                stores[slot] = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
                DWORD gle = sf_gle_read();
                int added = 0;
                if (stores[slot]) added = CertAddCertificateContextToStore(stores[slot], cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL) ? 1 : 0;
                sf_log_step(cfg, P, seed, step, "store_open_add", stores[slot] != NULL, gle, "s=%u,a=%d", slot, added);
            } else if (op == 1) {
                if (stores[slot] && g_api.pPfxExportEx && g_api.pPfxVerify && g_api.pPfxImport) {
                    CRYPT_DATA_BLOB pfx = { 0, NULL };
                    const WCHAR *pwd = L"PfxPass#1440";
                    sf_gle_arm();
                    BOOL ex_sz = g_api.pPfxExportEx(stores[slot], &pfx, pwd, NULL, 0);
                    DWORD gle = sf_gle_read();
                    int v_ok = 0, v_bad = 0, v_nomac_bad = 0, imp_ok = 0;
                    if (ex_sz && pfx.cbData > 0 && pfx.cbData < 32768) {
                        free(pfx_data);
                        pfx_data = (BYTE *)malloc(pfx.cbData);
                        pfx.pbData = pfx_data;
                        if (pfx_data && g_api.pPfxExportEx(stores[slot], &pfx, pwd, NULL, 0)) {
                            pfx_len = pfx.cbData;
                            v_ok  = g_api.pPfxVerify(&pfx, pwd, 0) ? 1 : 0;
                            v_bad = g_api.pPfxVerify(&pfx, L"WrongPass!", 0) ? 1 : 0;
                            BYTE *stripped = (BYTE *)malloc(pfx_len + 16);
                            DWORD slen = 0;
                            if (stripped && strip_pfx_mac(pfx_data, pfx_len, stripped, &slen)) {
                                CRYPT_DATA_BLOB sp = { slen, stripped };
                                v_nomac_bad = g_api.pPfxVerify(&sp, L"WrongPass!", 0) ? 1 : 0;
                            }
                            free(stripped);
                            HCERTSTORE imp_s = g_api.pPfxImport(&pfx, pwd, 0);
                            if (imp_s) {
                                PCCERT_CONTEXT ic = CertEnumCertificatesInStore(imp_s, NULL);
                                if (ic) { imp_ok = 1; CertFreeCertificateContext(ic); }
                                CertCloseStore(imp_s, 0);
                            }
                        }
                    }
                    sf_log_step(cfg, P, seed, step, "pfx_rt", (int64_t)ex_sz, gle,
                                "vo=%d,vb=%d,vnb=%d,im=%d", v_ok, v_bad, v_nomac_bad, imp_ok);
                } else {
                    sf_log_step(cfg, P, seed, step, "pfx_rt_skip", 0, 0, "");
                }
            } else if (op == 2) {
                if (g_api.pIPfxDecrypt) {
                    static const BYTE k16[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
                    static const BYTE iv16[16] = { 16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1 };
                    const char *plain = "P8S2-PFX-Payload";
                    BYTE ivc[16]; memcpy(ivc, iv16, 16);
                    BYTE ct[64]; ULONG ctl = 0;
                    BCRYPT_ALG_HANDLE aes = NULL; BCRYPT_KEY_HANDLE ak = NULL;
                    if (BCryptOpenAlgorithmProvider(&aes, BCRYPT_AES_ALGORITHM, NULL, 0) == STATUS_SUCCESS) {
                        BCryptSetProperty(aes, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
                        if (BCryptGenerateSymmetricKey(aes, &ak, NULL, 0, (PUCHAR)k16, 16, 0) == STATUS_SUCCESS) {
                            BCryptEncrypt(ak, (PUCHAR)plain, (ULONG)strlen(plain), NULL, ivc, 16, ct, sizeof(ct), &ctl, BCRYPT_BLOCK_PADDING);
                            BCryptDestroyKey(ak);
                        }
                        BCryptCloseAlgorithmProvider(aes, 0);
                    }
                    BYTE out[64]; DWORD ocb = sizeof(out);
                    DWORD seh = 0; BOOL ok = FALSE; int match = 0;
                    if (ctl > 0) {
                        SF_TRY {
                            ok = call_i_pfx_decrypt(k16, 16, iv16, 16, ct, ctl, out, &ocb);
                        } SF_CATCH(seh) {
                            ok = FALSE;
                        } SF_TRY_END;
                        if (ok && ocb == strlen(plain) && memcmp(out, plain, ocb) == 0) match = 1;
                    }
                    sf_log_step(cfg, P, seed, step, "i_pfx_dec", (int64_t)ok, 0, "m=%d,seh=%08lx", match, (unsigned long)seh);
                } else {
                    sf_log_step(cfg, P, seed, step, "i_pfx_dec_skip", 0, 0, "");
                }
            } else if (op == 3) {
                if (ctl_buf && cb_ctl > 0 && g_api.pVerifyCtl) {
                    HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
                    BOOL ok1 = FALSE, ok2 = FALSE;
                    DWORD err1 = 99, err2 = 0;
                    if (mem) {
                        CertAddEncodedCTLToStore(mem, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, ctl_buf, cb_ctl, CERT_STORE_ADD_ALWAYS, NULL);
                        CertAddCertificateContextToStore(mem, cert, CERT_STORE_ADD_ALWAYS, NULL);
                        CTL_USAGE want = { 1, &ctl_oid };
                        CTL_VERIFY_USAGE_PARA para; memset(&para, 0, sizeof(para));
                        para.cbSize = sizeof(para);
                        para.cCtlStore = 1; para.rghCtlStore = &mem;
                        para.cSignerStore = 1; para.rghSignerStore = &mem;
                        PCCTL_CONTEXT oc = NULL; PCCERT_CONTEXT os = NULL;
                        CTL_VERIFY_USAGE_STATUS st; memset(&st, 0, sizeof(st));
                        st.cbSize = sizeof(st); st.ppCtl = &oc; st.ppSigner = &os;
                        ok1 = g_api.pVerifyCtl(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, CTL_CERT_SUBJECT_TYPE,
                                               (void *)cert, &want, CERT_VERIFY_NO_TIME_CHECK_FLAG, &para, &st);
                        err1 = st.dwError;
                        if (oc) CertFreeCTLContext(oc);
                        if (os) CertFreeCertificateContext(os);

                        LPSTR bad_oid = (LPSTR)"1.3.6.1.5.5.7.3.99";
                        CTL_USAGE bwant = { 1, &bad_oid };
                        memset(&st, 0, sizeof(st)); st.cbSize = sizeof(st);
                        ok2 = g_api.pVerifyCtl(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, CTL_CERT_SUBJECT_TYPE,
                                               (void *)cert, &bwant, CERT_VERIFY_NO_TIME_CHECK_FLAG, &para, &st);
                        err2 = st.dwError;
                        CertCloseStore(mem, 0);
                    }
                    sf_log_step(cfg, P, seed, step, "ctl_verify", (int64_t)ok1, 0,
                                "e1=%lx,ok2=%d,e2=%d", (unsigned long)err1, (int)ok2, err2 != 0);
                } else {
                    sf_log_step(cfg, P, seed, step, "ctl_verify_skip", 0, 0, "");
                }
            } else if (op == 4) {
                if (g_api.pMsiIsMy && g_api.pMsiCreate && g_api.pMsiVerify && g_api.pMsiPut && g_api.pMsiGet && g_api.pMsiRem) {
                    if (!msi_ready) msi_ready = create_temp_msi(msi_path, "P8S2-MSI-Alpha", "P8S2-MSI-Beta");
                    if (msi_ready) {
                        GUID g = { 0 };
                        BOOL ismy = g_api.pMsiIsMy(msi_path, &g);
                        GUID sg = kGuidMsiSip;
                        P8_SIP_SUBJECTINFO si_m; memset(&si_m, 0, sizeof(si_m));
                        si_m.cbSize = sizeof(si_m);
                        si_m.pgSubjectType = &sg;
                        si_m.pwsFileName = msi_path;
                        si_m.DigestAlgorithm.pszObjId = (char *)szOID_NIST_sha256;
                        DWORD cb = 0;
                        BOOL ok_c = g_api.pMsiCreate(&si_m, &cb, NULL);
                        int v1 = 0, p_ok = 0, g_ok = 0, v2 = 0, r_ok = 0;
                        uint64_t dh = 0;
                        if (ok_c && cb > sizeof(P8_SIP_INDIRECT_DATA) && cb < 16384) {
                            BYTE *ib = (BYTE *)calloc(1, cb + 16);
                            P8_SIP_INDIRECT_DATA *ind = (P8_SIP_INDIRECT_DATA *)ib;
                            if (ind && g_api.pMsiCreate(&si_m, &cb, ind)) {
                                if (ind->Digest.pbData && ind->Digest.cbData)
                                    dh = sf_hash_bytes(ind->Digest.pbData, ind->Digest.cbData);
                                v1 = g_api.pMsiVerify(&si_m, ind) ? 1 : 0;
                                BYTE dsig[16] = { 0x30, 0x0E, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02, 0x05, 0x00, 0x00 };
                                DWORD idx = 0;
                                p_ok = g_api.pMsiPut(&si_m, 0x00010001u, &idx, sizeof(dsig), dsig) ? 1 : 0;
                                DWORD enc = 0, gcb = 32; BYTE gbuf[32];
                                if (p_ok && g_api.pMsiGet(&si_m, &enc, 0, &gcb, gbuf) && gcb == sizeof(dsig) && memcmp(gbuf, dsig, sizeof(dsig)) == 0)
                                    g_ok = 1;
                                v2 = g_api.pMsiVerify(&si_m, ind) ? 1 : 0;
                                r_ok = g_api.pMsiRem(&si_m, 0) ? 1 : 0;
                            }
                            free(ib);
                        }
                        sf_log_step(cfg, P, seed, step, "msisip_rt", (int64_t)ok_c, 0,
                                    "my=%d,v1=%d,p=%d,g=%d,v2=%d,r=%d,h=%016llx",
                                    (int)ismy, v1, p_ok, g_ok, v2, r_ok, (unsigned long long)dh);
                    } else {
                        sf_log_step(cfg, P, seed, step, "msisip_skip", 0, 0, "");
                    }
                } else {
                    sf_log_step(cfg, P, seed, step, "msisip_skip", 0, 0, "");
                }
            } else if (op == 5) {
                /* CryptUIWizExport(NO_UI) -> CryptUIWizImport(NO_UI) */
                if (g_api.pCryptUiImp) {
                    const WCHAR *imp_src_path = cer_path;
                    int exp_ok = 0;
                    if (g_api.pCryptUiExp) {
                        P8_CRYPTUI_EXPORT_INFO ei; memset(&ei, 0, sizeof(ei));
                        ei.dwSize = sizeof(ei);
                        ei.pwszExportFileName = exp_path;
                        ei.dwSubjectChoice = 1u;
                        ei.pCertContext = cert;
                        P8_CRYPTUI_EXPORT_CERT_INFO eci; memset(&eci, 0, sizeof(eci));
                        eci.dwSize = sizeof(eci);
                        eci.dwExportFormat = 1u; /* DER */
                        if (g_api.pCryptUiExp(CRYPTUI_WIZ_NO_UI, NULL, NULL, &ei, &eci)) {
                            exp_ok = 1;
                            imp_src_path = exp_path;
                        }
                    }
                    HCERTSTORE dst = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
                    P8_CRYPTUI_IMPORT_SRC isrc; memset(&isrc, 0, sizeof(isrc));
                    isrc.dwSize = sizeof(isrc);
                    isrc.dwSubjectChoice = 1u;
                    isrc.pwszFileName = imp_src_path;
                    sf_gle_arm();
                    BOOL ok = dst ? g_api.pCryptUiImp(CRYPTUI_WIZ_NO_UI, NULL, NULL, &isrc, dst) : FALSE;
                    DWORD gle = sf_gle_read();
                    int has_c = 0;
                    if (ok && dst) {
                        PCCERT_CONTEXT c = CertEnumCertificatesInStore(dst, NULL);
                        if (c) { has_c = 1; CertFreeCertificateContext(c); }
                    }
                    if (dst) CertCloseStore(dst, 0);
                    sf_log_step(cfg, P, seed, step, "cryptui_imp", (int64_t)ok, gle, "ex=%d,c=%d", exp_ok, has_c);
                } else {
                    sf_log_step(cfg, P, seed, step, "cryptui_imp_skip", 0, 0, "");
                }
            } else if (op == 6) {
                if (g_api.pFirstPageHash && pe_path) {
                    BYTE h[32] = { 0 }; DWORD hcb = sizeof(h);
                    sf_gle_arm();
                    BOOL ok = g_api.pFirstPageHash(L"SHA256", pe_path, h, &hcb);
                    DWORD gle = sf_gle_read();
                    uint64_t hh = (ok && hcb <= sizeof(h)) ? sf_hash_bytes(h, hcb) : 0;
                    sf_log_step(cfg, P, seed, step, "fph_step", (int64_t)ok, gle, "h=%016llx", (unsigned long long)hh);
                } else {
                    sf_log_step(cfg, P, seed, step, "fph_skip", 0, 0, "");
                }
            } else {
                int was = (stores[slot] != NULL);
                if (stores[slot]) { CertCloseStore(stores[slot], 0); stores[slot] = NULL; }
                sf_log_step(cfg, P, seed, step, "store_close", was, 0, "s=%u", slot);
            }
        }

        for (int i = 0; i < 3; i++) if (stores[i]) CertCloseStore(stores[i], 0);
        free(pfx_data);
    }

    DeleteFileW(cer_path);
    DeleteFileW(exp_path);
    DeleteFileW(msi_path);
    free(ctl_buf);
}

static void cert_trust_stage3a(sf_config_t *cfg) {
    const char *P = "cert_trust";
    static const BYTE kDerCertSeed[] = {
        0x30, 0x26, 0x30, 0x18, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01,
        0x30, 0x05, 0x06, 0x03, 0x2A, 0x03, 0x04, 0x30, 0x00, 0x30, 0x00, 0x30,
        0x00, 0x30, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2A, 0x03, 0x04, 0x03, 0x03, 0x00, 0xAA, 0xBB
    };
    static const BYTE kPfxSeed[] = {
        0x30, 0x1A, 0x02, 0x01, 0x03, 0x30, 0x15, 0x06, 0x09, 0x2A, 0x86, 0x48,
        0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01, 0xA0, 0x08, 0x04, 0x06, 0x30, 0x04, 0x05, 0x00, 0x05, 0x00
    };
    static const BYTE kOcspSeed[] = {
        0x30, 0x0C, 0x0A, 0x01, 0x00, 0xA0, 0x07, 0x30, 0x05, 0x06, 0x03, 0x2A, 0x03, 0x04
    };
    BYTE pe_seed[512];
    build_synthetic_pe(pe_seed, sizeof(pe_seed));
    WCHAR mut_pe[MAX_PATH], mut_msi[MAX_PATH];
    _snwprintf(mut_pe,  MAX_PATH, L"%ls\\mut_pe.exe",  g_tmp_dir);
    _snwprintf(mut_msi, MAX_PATH, L"%ls\\mut_msi.msi", g_tmp_dir);

    BYTE msi_seed_buf[1536];
    build_synthetic_msi(msi_seed_buf);

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A02CE27ULL);
        uint32_t step = 5000;
        DWORD gle;

        /* Mutated DER cert -> CertCreateCertificateContext + TrustDecode */
        {
            BYTE buf[128]; memcpy(buf, kDerCertSeed, sizeof(kDerCertSeed));
            size_t len = sf_mutate_blob(&r, buf, sizeof(kDerCertSeed), sizeof(buf));
            sf_gle_arm();
            PCCERT_CONTEXT c = CertCreateCertificateContext(X509_ASN_ENCODING, buf, (DWORD)len);
            gle = sf_gle_read();
            if (c) CertFreeCertificateContext(c);
            sf_log_step(cfg, P, seed, step++, "mut_cert_der", c != NULL, gle, "l=%u", (unsigned)len);
            if (g_api.pTrustDecode && g_api.pTrustFreeDecode) {
                void *dec = NULL; DWORD dcb = 0;
                volatile BOOL ok = FALSE;
                DWORD exc_td = 0;
                sf_gle_arm();
                SF_TRY {
                    ok = g_api.pTrustDecode(NULL, X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, buf, (DWORD)len, 0, &dec, &dcb, 0);
                } SF_CATCH(exc_td) { ok = (BOOL)exc_td; dec = NULL; } SF_TRY_END;
                gle = exc_td ? 0 : sf_gle_read();
                if (!exc_td && dec) {
                    SF_TRY { g_api.pTrustFreeDecode(NULL, dec); } SF_CATCH(exc_td) { (void)exc_td; } SF_TRY_END;
                }
                sf_log_step(cfg, P, seed, step++, "mut_trust_dec", (int64_t)(uint32_t)ok, gle, "l=%u", (unsigned)len);
            }
        }
        /* Mutated PFX blob -> PFXIsPFXBlob + PFXVerifyPassword */
        {
            BYTE buf[128]; memcpy(buf, kPfxSeed, sizeof(kPfxSeed));
            size_t len = sf_mutate_blob(&r, buf, sizeof(kPfxSeed), sizeof(buf));
            CRYPT_DATA_BLOB b = { (DWORD)len, buf };
            sf_gle_arm();
            BOOL is_p = PFXIsPFXBlob(&b);
            gle = sf_gle_read();
            BOOL ver  = (g_api.pPfxVerify && is_p) ? g_api.pPfxVerify(&b, L"pw", 0) : FALSE;
            sf_log_step(cfg, P, seed, step++, "mut_pfx", (int64_t)is_p, gle, "v=%d,l=%u", (int)ver, (unsigned)len);
        }
        /* Mutated CTL & OCSP DER blobs */
        {
            BYTE buf[128]; memcpy(buf, kOcspSeed, sizeof(kOcspSeed));
            size_t len = sf_mutate_blob(&r, buf, sizeof(kOcspSeed), sizeof(buf));
            sf_gle_arm();
            PCCTL_CONTEXT ctl = CertCreateCTLContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, buf, (DWORD)len);
            gle = sf_gle_read();
            if (ctl) CertFreeCTLContext(ctl);
            sf_log_step(cfg, P, seed, step++, "mut_ctl", ctl != NULL, gle, "l=%u", (unsigned)len);
            void *dec = NULL; DWORD dcb = 0;
            sf_gle_arm();
            BOOL ok = CryptDecodeObjectEx(X509_ASN_ENCODING, (LPCSTR)66, buf, (DWORD)len,
                                          CRYPT_DECODE_ALLOC_FLAG, NULL, &dec, &dcb);
            gle = sf_gle_read();
            if (dec) LocalFree(dec);
            sf_log_step(cfg, P, seed, step++, "mut_ocsp", (int64_t)ok, gle, "l=%u", (unsigned)len);
        }
        /* Mutated IRI string */
        if (g_api.pIriFlags) {
            BYTE raw[64];
            memcpy(raw, "https://xn--mnchen-3ya.de/p", 27);
            size_t len = sf_mutate_blob(&r, raw, 27, 48);
            WCHAR wuri[64], wout[128];
            for (size_t i = 0; i < len && i < 63; i++) wuri[i] = (WCHAR)(raw[i] ? raw[i] : 'a');
            wuri[len < 63 ? len : 63] = 0;
            DWORD cch = 128;
            DWORD fl = (sf_rng_u32(&r) & 1u) ? 0x02000000u : 0x00020000u;
            sf_gle_arm();
            BOOL ok = g_api.pIriFlags(fl, wuri, &cch, wout);
            gle = sf_gle_read();
            sf_log_step(cfg, P, seed, step++, "mut_iri", (int64_t)ok, gle, "fl=%lx,l=%u", (unsigned long)fl, (unsigned)len);
        }
        /* Mutated PE file -> ComputeFirstPageHash */
        {
            BYTE buf[576]; memcpy(buf, pe_seed, sizeof(pe_seed));
            size_t len = sf_mutate_blob(&r, buf, sizeof(pe_seed), sizeof(buf));
            if (write_file_bytes(mut_pe, buf, (DWORD)len) && g_api.pFirstPageHash) {
                BYTE h[32] = { 0 }; DWORD hcb = sizeof(h);
                sf_gle_arm();
                BOOL ok = g_api.pFirstPageHash(L"SHA256", mut_pe, h, &hcb);
                gle = sf_gle_read();
                sf_log_step(cfg, P, seed, step++, "mut_pe_fph", (int64_t)ok, gle, "l=%u", (unsigned)len);
            }
        }
        /* Mutated MSI CFB file -> MsiSIPIsMyTypeOfFile + MsiSIPCreateIndirectData */
        if (g_api.pMsiIsMy && g_api.pMsiCreate) {
            BYTE buf[1600]; memcpy(buf, msi_seed_buf, sizeof(msi_seed_buf));
            size_t len = sf_mutate_blob(&r, buf, sizeof(msi_seed_buf), sizeof(buf));
            if (write_file_bytes(mut_msi, buf, (DWORD)len)) {
                GUID g = { 0 };
                sf_gle_arm();
                BOOL my = g_api.pMsiIsMy(mut_msi, &g);
                gle = sf_gle_read();
                DWORD cb = 0;
                GUID sg = kGuidMsiSip;
                P8_SIP_SUBJECTINFO si_m; memset(&si_m, 0, sizeof(si_m));
                si_m.cbSize = sizeof(si_m);
                si_m.pgSubjectType = &sg;
                si_m.pwsFileName = mut_msi;
                si_m.DigestAlgorithm.pszObjId = (char *)szOID_NIST_sha256;
                BOOL cr = my ? g_api.pMsiCreate(&si_m, &cb, NULL) : FALSE;
                sf_log_step(cfg, P, seed, step++, "mut_msi_sip", (int64_t)my, gle, "cr=%d,l=%u", (int)cr, (unsigned)len);
            }
        }
    }
    DeleteFileW(mut_pe);
    DeleteFileW(mut_msi);
}

typedef struct {
    HCERTSTORE     store;
    PCCERT_CONTEXT cert;
    volatile LONG  stop;
    LONG           iters;
} CertMtCtx;

static DWORD WINAPI cert_mt_worker(LPVOID arg) {
    CertMtCtx *c = (CertMtCtx *)arg;
    static const BYTE bc_der[] = { 0x30, 0x03, 0x01, 0x01, 0xFF };
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (c->store && c->cert) {
            CertAddCertificateContextToStore(c->store, c->cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL);
            PCCERT_CONTEXT e = CertEnumCertificatesInStore(c->store, NULL);
            if (e) CertFreeCertificateContext(e);
        }
        if (g_api.pIriFlags) {
            WCHAR out[64]; DWORD cch = 64;
            g_api.pIriFlags(0, L"https://example.com/mt", &cch, out);
        }
        if (g_api.pTrustDecode && g_api.pTrustFreeDecode) {
            void * volatile dec = NULL; DWORD dcb = 0;
            volatile BOOL td_ok = FALSE;
            DWORD exc_mt = 0;
            SF_TRY {
                void *tmp = NULL;
                td_ok = g_api.pTrustDecode(NULL, X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, bc_der, sizeof(bc_der), 0, &tmp, &dcb, 0);
                dec = tmp;
            } SF_CATCH(exc_mt) { td_ok = FALSE; dec = NULL; } SF_TRY_END;
            if (!exc_mt && td_ok && dec) {
                SF_TRY { g_api.pTrustFreeDecode(NULL, dec); } SF_CATCH(exc_mt) { (void)exc_mt; } SF_TRY_END;
            }
        }
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static void cert_trust_stage3b(sf_config_t *cfg, PCCERT_CONTEXT cert) {
    const char *P = "cert_trust";
    sf_set_ctx(cfg, P, 0, 9999, "mt_stress");
    CertMtCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    ctx.cert = cert;

    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, cert_mt_worker, &ctx, 0, NULL);
    Sleep(150);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) if (th[i]) { WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]); }
    if (ctx.store) CertCloseStore(ctx.store, 0);
    sf_log_step(cfg, P, 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* ============================================================================
 * POOL 3: sspi_cred (CredUI, SDDL Cond, NTLM, Schannel, CredBackup, WebAuthN, WinSCard)
 * ============================================================================ */

static void sspi_cred_stage1(sf_config_t *cfg) {
    const char *P = "sspi_cred";
    uint32_t step = 0;
    DWORD gle;

    /* 3a. Sspi*CredUIContext & SspiIsPromptingNeeded */
    if (g_api.pUnmarshalCui && g_api.pUpdateCred && g_api.pGetCui) {
        P8_CREDUI_CONTEXT *ctx = NULL;
        volatile LONG st0 = 0;
        DWORD exc_cui = 0;
        sf_gle_arm();
        SF_TRY { st0 = g_api.pUnmarshalCui(NULL, 0, &ctx); } SF_CATCH(exc_cui) { st0 = (LONG)exc_cui; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "cui_unm_null", (int64_t)(uint32_t)st0, gle, "");

        const BYTE payload[] = "user_p8s2:pass_p8s2";
        BYTE marsh[192]; memset(marsh, 0, sizeof(marsh));
        P8_CREDUIWIN_MARSHALED_CONTEXT *mc = (P8_CREDUIWIN_MARSHALED_CONTEXT *)marsh;
        mc->StructureType = kCredTypePwd;
        mc->cbHeaderLength = sizeof(*mc);
        mc->MarshaledDataType = kCredTypePwd;
        mc->MarshaledDataOffset = sizeof(*mc);
        mc->MarshaledDataLength = (USHORT)sizeof(payload);
        memcpy(marsh + sizeof(*mc), payload, sizeof(payload));

        sf_gle_arm();
        LONG st1 = g_api.pUnmarshalCui(marsh, (ULONG)(sizeof(*mc) + sizeof(payload)), &ctx);
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "cui_unm_ok", (int64_t)(uint32_t)st1, gle, "ok=%d", ctx != NULL);
        if (st1 == 0 && ctx) {
            const BYTE upd[] = "user_p8s2:newpass_p8s2";
            sf_gle_arm();
            LONG stu = g_api.pUpdateCred(ctx->CredUIContextHandle, (GUID *)&kCredTypePwd, (ULONG)sizeof(upd), (PUCHAR)upd);
            gle = sf_gle_read();
            sf_log_step(cfg, P, 0, step++, "cui_update", (int64_t)(uint32_t)stu, gle, "");

            P8_CREDUI_CONTEXT_VECTOR *vec = NULL;
            HANDLE tok = NULL;
            sf_gle_arm();
            LONG stg = g_api.pGetCui(ctx->CredUIContextHandle, (GUID *)&kCredTypePwd, NULL, &vec, &tok);
            gle = sf_gle_read();
            uint64_t vh = 0;
            if (stg == 0 && vec && vec->CredUIContextCount >= 1) {
                P8_BYTE_VECTOR *bv = (P8_BYTE_VECTOR *)((BYTE *)vec + vec->CredUIContextArrayOffset);
                vh = sf_hash_bytes((BYTE *)vec + bv->ByteArrayOffset, bv->ByteArrayLength);
            }
            if (vec) LocalFree(vec);
            if (tok) CloseHandle(tok);
            sf_log_step(cfg, P, 0, step++, "cui_get", (int64_t)(uint32_t)stg, gle, "h=%016llx", (unsigned long long)vh);

            vec = NULL;
            volatile LONG stunk = 0;
            sf_gle_arm();
            SF_TRY { stunk = g_api.pGetCui(ctx->CredUIContextHandle, (GUID *)&kCredTypeUnk, NULL, &vec, NULL); } SF_CATCH(exc_cui) { stunk = (LONG)exc_cui; } SF_TRY_END;
            gle = sf_gle_read();
            if (vec) LocalFree(vec);
            sf_log_step(cfg, P, 0, step++, "cui_get_unk", (int64_t)(uint32_t)stunk, gle, "");
            LocalFree(ctx);
        } else {
            sf_log_step(cfg, P, 0, step++, "cui_update", 0, 0, "skip=1");
            sf_log_step(cfg, P, 0, step++, "cui_get", 0, 0, "skip=1");
            sf_log_step(cfg, P, 0, step++, "cui_get_unk", 0, 0, "skip=1");
        }
        {
            volatile LONG stub = 0;
            sf_gle_arm();
            SF_TRY { stub = g_api.pUpdateCred(NULL, (GUID *)&kCredTypePwd, (ULONG)sizeof(payload), (PUCHAR)payload); } SF_CATCH(exc_cui) { stub = (LONG)exc_cui; } SF_TRY_END;
            gle = sf_gle_read();
            sf_log_step(cfg, P, 0, step++, "cui_upd_null", (int64_t)(uint32_t)stub, gle, "");
        }
    }
    if (g_api.pNeedPrompt) {
        static const ULONG kCodes[4] = { 0u, 0x8009030Cu, 0x8009030Eu, (ULONG)ERROR_LOGON_FAILURE };
        for (int i = 0; i < 4; i++) {
            sf_gle_arm();
            BOOLEAN np = g_api.pNeedPrompt(kCodes[i]);
            gle = sf_gle_read();
            sf_log_step(cfg, P, 0, step++, "cui_need_prompt", (int64_t)np, gle, "i=%d", i);
        }
    }

    /* 3b. LocalGetConditionForString (@36) / LocalGetStringForCondition (@28) */
    if (g_api.pCondFromStr && g_api.pStrFromCond) {
        static const WCHAR *const kConds[3] = {
            L"(@USER.Role == \"Admin\")",
            L"(@RESOURCE.Dept == \"Sec\")",
            L"((@USER.Role == \"Admin\") && (@DEVICE.Managed == 1))"
        };
        for (int i = 0; i < 3; i++) {
            BYTE *bin = NULL; ULONG blen = 0; LPCWSTR endp = NULL;
            DWORD r1 = ERROR_INVALID_PARAMETER, r2 = ERROR_INVALID_PARAMETER, seh1 = 0, seh2 = 0;
            uint64_t bh = 0, sh = 0;
            sf_gle_arm();
            SF_TRY {
                r1 = call_cond_from_str(kConds[i], 0, &endp, &bin, &blen);
            } SF_CATCH(seh1) {
                r1 = ERROR_INVALID_PARAMETER;
            } SF_TRY_END;
            gle = seh1 ? 0 : sf_gle_read();
            if (seh1 == 0 && r1 == 0 && bin) {
                bh = sf_hash_bytes(bin, blen);
                LPWSTR out_s = NULL; ULONG olen = 0;
                SF_TRY {
                    r2 = call_str_from_cond(bin, blen, 0, &out_s, &olen);
                } SF_CATCH(seh2) {
                    r2 = ERROR_INVALID_PARAMETER;
                } SF_TRY_END;
                if (seh2 == 0 && r2 == 0 && out_s)
                    sh = sf_hash_bytes(out_s, wcslen(out_s) * sizeof(WCHAR));
                if (out_s) LocalFree(out_s);
            }
            if (bin) LocalFree(bin);
            sf_log_step(cfg, P, 0, step++, "cond_rt", (int64_t)r1, gle,
                        "i=%d,r2=%lu,bh=%016llx,sh=%016llx,s1=%08lx,s2=%08lx",
                        i, (unsigned long)r2, (unsigned long long)bh, (unsigned long long)sh,
                        (unsigned long)seh1, (unsigned long)seh2);
        }
        BYTE *bin = NULL; ULONG blen = 0; DWORD rbad = ERROR_INVALID_PARAMETER, seh = 0;
        sf_gle_arm();
        SF_TRY {
            rbad = call_cond_from_str(L"", 0, NULL, &bin, &blen);
        } SF_CATCH(seh) {
            rbad = ERROR_INVALID_PARAMETER;
        } SF_TRY_END;
        gle = seh ? 0 : sf_gle_read();
        if (bin) LocalFree(bin);
        sf_log_step(cfg, P, 0, step++, "cond_empty", (int64_t)rbad, gle, "seh=%08lx", (unsigned long)seh);

        LPWSTR out_s = NULL; ULONG olen = 0; DWORD rovf = ERROR_INVALID_PARAMETER; seh = 0;
        sf_gle_arm();
        SF_TRY {
            rovf = call_str_from_cond((const BYTE *)"artx", 0xFFFFFFFDu, 0, &out_s, &olen);
        } SF_CATCH(seh) {
            rovf = ERROR_INVALID_PARAMETER;
        } SF_TRY_END;
        gle = seh ? 0 : sf_gle_read();
        if (out_s) LocalFree(out_s);
        sf_log_step(cfg, P, 0, step++, "cond_ovf", (int64_t)rovf, gle, "seh=%08lx", (unsigned long)seh);
    }

    /* 3c. SetContextAttributesW/A & SetCredentialsAttributesW/A (canonical invalid SecHandle) */
    {
        P8_SECH badh = { (ULONG_PTR)-1, (ULONG_PTR)-1 };
        BYTE kdc[32]; memset(kdc, 0, sizeof(kdc));
        wr16_le(kdc + 8, 16); wr16_le(kdc + 10, 8); memcpy(kdc + 16, L"kdc1", 8);
        if (g_api.pSetCredW) {
            DWORD seh = 0; LONG sb = 0;
            sf_gle_arm();
            SF_TRY { sb = g_api.pSetCredW(&badh, 3, kdc, sizeof(kdc)); } SF_CATCH(seh) { sb = 0; } SF_TRY_END;
            gle = seh ? 0 : sf_gle_read();
            sf_log_step(cfg, P, 0, step++, "setcred_w_badh", (int64_t)(uint32_t)sb, gle, "seh=%08lx", (unsigned long)seh);
        }
        if (g_api.pSetCredA) {
            DWORD seh = 0; LONG sb = 0;
            sf_gle_arm();
            SF_TRY { sb = g_api.pSetCredA(&badh, 3, kdc, sizeof(kdc)); } SF_CATCH(seh) { sb = 0; } SF_TRY_END;
            gle = seh ? 0 : sf_gle_read();
            sf_log_step(cfg, P, 0, step++, "setcred_a_badh", (int64_t)(uint32_t)sb, gle, "seh=%08lx", (unsigned long)seh);
        }
        if (g_api.pSetCtxW) {
            WORD mtu = 1350; DWORD seh = 0; LONG scb = 0;
            sf_gle_arm();
            SF_TRY { scb = g_api.pSetCtxW(&badh, 0x6Bu, &mtu, sizeof(mtu)); } SF_CATCH(seh) { scb = 0; } SF_TRY_END;
            gle = seh ? 0 : sf_gle_read();
            sf_log_step(cfg, P, 0, step++, "setctx_w_badh", (int64_t)(uint32_t)scb, gle, "seh=%08lx", (unsigned long)seh);
        }
        if (g_api.pSetCtxA) {
            WORD mtu = 1350; DWORD seh = 0; LONG scb = 0;
            sf_gle_arm();
            SF_TRY { scb = g_api.pSetCtxA(&badh, 0x6Bu, &mtu, sizeof(mtu)); } SF_CATCH(seh) { scb = 0; } SF_TRY_END;
            gle = seh ? 0 : sf_gle_read();
            sf_log_step(cfg, P, 0, step++, "setctx_a_badh", (int64_t)(uint32_t)scb, gle, "seh=%08lx", (unsigned long)seh);
        }
    }

    /* 3d. CredBackupCredentials / CredRestoreCredentials boundary sweeps */
    if (g_api.pCredBackup && g_api.pCredRestore) {
        BYTE key[16]; memset(key, 0x22, sizeof(key));
        WCHAR bak[MAX_PATH], miss_bak[MAX_PATH];
        _snwprintf(bak,      MAX_PATH, L"%ls\\s1_cred.bak",           g_tmp_dir);
        _snwprintf(miss_bak, MAX_PATH, L"%ls\\no_such_p8s2_credbak.bin", g_tmp_dir);
        volatile BOOL b0 = FALSE;
        DWORD exc_cb = 0;
        sf_gle_arm();
        SF_TRY { b0 = g_api.pCredBackup(NULL, bak, key, sizeof(key), 0); } SF_CATCH(exc_cb) { b0 = (BOOL)exc_cb; } SF_TRY_END;
        gle = sf_gle_read();
        DeleteFileW(bak);
        sf_log_step(cfg, P, 0, step++, "credbak_nulltok", (int64_t)(uint32_t)b0, gle, "");

        HANDLE hTok = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_DUPLICATE, &hTok) && hTok) {
#ifdef _WIN64
            /* Win11 x64 sechost!CredBackupCredentials(hTok, NULL, ...) triggers an uncatchable 0xC0000374 heap fastfail. */
            sf_log_step(cfg, P, 0, step++, "credbak_nullpath", 0, 0, "skip=1");
#else
            volatile BOOL b1 = FALSE;
            sf_gle_arm();
            SF_TRY { b1 = g_api.pCredBackup(hTok, NULL, key, sizeof(key), 0); } SF_CATCH(exc_cb) { b1 = (BOOL)exc_cb; } SF_TRY_END;
            gle = sf_gle_read();
            sf_log_step(cfg, P, 0, step++, "credbak_nullpath", (int64_t)(uint32_t)b1, gle, "");
#endif

            sf_gle_arm();
            BOOL b2 = g_api.pCredBackup(hTok, L"", key, sizeof(key), 0);
            gle = sf_gle_read();
            sf_log_step(cfg, P, 0, step++, "credbak_emptypath", (int64_t)b2, gle, "");
            CloseHandle(hTok);
        } else {
            sf_log_step(cfg, P, 0, step++, "credbak_nullpath", 0, 0, "skip=1");
            sf_log_step(cfg, P, 0, step++, "credbak_emptypath", 0, 0, "skip=1");
        }
        sf_gle_arm();
        BOOL r0 = g_api.pCredRestore(miss_bak, key, sizeof(key), 0);
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "credres_missing", (int64_t)r0, gle, "");
    }

    /* 3e. WebAuthN COSE -7/-35/-36/-257/-8 validation (fresh cancelled GUID per call -> zero modal UI!) */
    if (g_api.pWaVer && g_api.pWaUvpa && g_api.pWaErrName && g_api.pWaDomErr &&
        g_api.pWaGetCancel && g_api.pWaCancel && g_api.pWaMake) {
        sf_gle_arm();
        DWORD ver = g_api.pWaVer();
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "wa_ver", ver >= 1, gle, "");

        sf_gle_arm();
        volatile HRESULT hu0 = E_FAIL;
        DWORD exc_wa = 0;
        SF_TRY { hu0 = g_api.pWaUvpa(NULL); } SF_CATCH(exc_wa) { hu0 = (HRESULT)exc_wa; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "wa_uvpa_null", (int64_t)(uint32_t)hu0, gle, "");

        static const HRESULT kHrs[3] = { (HRESULT)0x80090029u, (HRESULT)0x80090036u, (HRESULT)0x80070057u };
        for (int i = 0; i < 3; i++) {
            const WCHAR *en = g_api.pWaErrName(kHrs[i]);
            uint64_t eh = en ? sf_hash_bytes(en, wcslen(en) * sizeof(WCHAR)) : 0;
            HRESULT de = g_api.pWaDomErr(kHrs[i]);
            sf_log_step(cfg, P, 0, step++, "wa_err_map", (int64_t)(uint32_t)de, 0, "i=%d,h=%016llx", i, (unsigned long long)eh);
        }

        const char *cjson = "{\"type\":\"webauthn.create\",\"challenge\":\"dGVzdA\",\"origin\":\"https://p8s2.test\"}";
        P8_WA_CLIENT_DATA ccd = { 1, (DWORD)strlen(cjson), (BYTE *)cjson, L"SHA-256" };
        BYTE uid[4] = { 1, 2, 3, 4 };
        P8_WA_RP rp = { 1, L"p8s2.test", L"P8S2", NULL };
        P8_WA_USER us = { 1, sizeof(uid), uid, L"u", NULL, L"U" };
        P8_WA_MAKE_OPTS_V2 opts; memset(&opts, 0, sizeof(opts));
        opts.dwVersion = 2;
        opts.dwTimeoutMilliseconds = 100;

        static const LONG kAlgs[6] = { -7, -35, -36, -257, -8, -999 };
        for (int i = 0; i < 6; i++) {
            GUID cid; memset(&cid, 0, sizeof(cid));
            if (kAlgs[i] != -999) {
                g_api.pWaGetCancel(&cid);
                g_api.pWaCancel(&cid);
                opts.pCancellationId = &cid;
            } else {
                opts.pCancellationId = NULL;
            }
            P8_WA_COSE_PARAM cp = { 1, L"public-key", kAlgs[i] };
            P8_WA_COSE_PARAMS cps = { 1, &cp };
            void *att = NULL;
            HRESULT hr = g_api.pWaMake(NULL, &rp, &us, &cps, &ccd, &opts, &att);
            if (att && g_api.pWaFreeAtt) g_api.pWaFreeAtt(att);
            sf_log_step(cfg, P, 0, step++, "wa_cose_val", (int64_t)(uint32_t)hr, 0, "alg=%ld", (long)kAlgs[i]);
        }
        GUID cid_n; memset(&cid_n, 0, sizeof(cid_n));
        g_api.pWaGetCancel(&cid_n); g_api.pWaCancel(&cid_n);
        opts.pCancellationId = &cid_n;
        P8_WA_COSE_PARAM cp0 = { 1, L"public-key", -7 };
        P8_WA_COSE_PARAMS cps0 = { 1, &cp0 };
        volatile HRESULT hr_null = E_FAIL;
        SF_TRY { hr_null = g_api.pWaMake(NULL, &rp, &us, &cps0, &ccd, &opts, NULL); } SF_CATCH(exc_wa) { hr_null = (HRESULT)exc_wa; } SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "wa_make_null", (int64_t)(uint32_t)hr_null, 0, "");
    }

    /* 3f. WinSCard SCardGetReaderDeviceInstanceIdW/A & SCardControl */
    if (g_api.pScEst && g_api.pScRel && g_api.pScIntroW && g_api.pScForgetW &&
        g_api.pScDevW && g_api.pScConnW && g_api.pScDisc && g_api.pScSetAttr && g_api.pScCtrl) {
        ULONG_PTR sc_ctx = 0;
        volatile LONG rc_null = 0;
        DWORD exc_sc = 0;
        sf_gle_arm();
        SF_TRY { rc_null = g_api.pScEst(0, NULL, NULL, NULL); } SF_CATCH(exc_sc) { rc_null = (LONG)exc_sc; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "sc_est_null", (int64_t)(uint32_t)rc_null, gle, "");

        sf_gle_arm();
        LONG rc = g_api.pScEst(0, NULL, NULL, &sc_ctx);
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "sc_est", (int64_t)(uint32_t)rc, gle, "ok=%d", sc_ctx != 0);
        if (rc == 0 && sc_ctx) {
            WCHAR rname[64];
            char  rname_a[64];
            DWORD pid = GetCurrentProcessId();
            _snwprintf(rname, 64, L"TitaniaP8S2Rdr_%lu", (unsigned long)pid);
            snprintf(rname_a, sizeof(rname_a), "TitaniaP8S2Rdr_%lu", (unsigned long)pid);
            const WCHAR *devid = L"USB\\VID_1234&PID_5678\\0";
            g_api.pScForgetW(sc_ctx, rname);
            LONG ri = g_api.pScIntroW(sc_ctx, rname, devid);

            WCHAR got_dev[128]; DWORD cch = 128;
            memset(got_dev, 0, sizeof(got_dev));
            LONG rd = (ri == 0) ? g_api.pScDevW(sc_ctx, rname, got_dev, &cch) : ri;
            got_dev[127] = 0;
            uint64_t dh = (rd == 0) ? sf_hash_bytes(got_dev, wcslen(got_dev) * sizeof(WCHAR)) : 0;
            sf_log_step(cfg, P, 0, step++, "sc_devid_w", (int64_t)(uint32_t)rd, 0, "h=%016llx", (unsigned long long)dh);

            if (g_api.pScDevA) {
                char got_a[128]; DWORD acch = 128;
                memset(got_a, 0, sizeof(got_a));
                LONG rda = (ri == 0) ? g_api.pScDevA(sc_ctx, rname_a, got_a, &acch) : ri;
                got_a[127] = 0;
                uint64_t dha = (rda == 0) ? sf_hash_bytes(got_a, strlen(got_a)) : 0;
                sf_log_step(cfg, P, 0, step++, "sc_devid_a", (int64_t)(uint32_t)rda, 0, "h=%016llx", (unsigned long long)dha);
            } else {
                sf_log_step(cfg, P, 0, step++, "sc_devid_a", 0, 0, "skip=1");
            }

            int ctrl_logged = 0;
            if (ri == 0) {
                ULONG_PTR card = 0; DWORD proto = 0;
                LONG rcon = g_api.pScConnW(sc_ctx, rname, 3, 0, &card, &proto);
                if (rcon == 0 && card) {
                    BYTE out[64]; DWORD retl = 0;
                    LONG rfeat = g_api.pScCtrl(card, 0x00313520u, NULL, 0, out, sizeof(out), &retl);
                    sf_log_step(cfg, P, 0, step++, "sc_ctrl_feat", (int64_t)(uint32_t)rfeat, 0, "n=%lu", (unsigned long)retl);

                    DWORD aid = 0x00010100u;
                    g_api.pScSetAttr(card, aid, (const BYTE *)"PCSC", 4);
                    retl = 0; memset(out, 0, sizeof(out));
                    LONG rattr = g_api.pScCtrl(card, 0x00310008u, &aid, sizeof(aid), out, sizeof(out), &retl);
                    uint64_t ah = (rattr == 0 && retl <= sizeof(out)) ? sf_hash_bytes(out, retl) : 0;
                    sf_log_step(cfg, P, 0, step++, "sc_ctrl_attr", (int64_t)(uint32_t)rattr, 0,
                                "n=%lu,h=%016llx", (unsigned long)retl, (unsigned long long)ah);

                    retl = 0;
                    LONG runk = g_api.pScCtrl(card, 0x00319999u, NULL, 0, out, sizeof(out), &retl);
                    sf_log_step(cfg, P, 0, step++, "sc_ctrl_unk", (int64_t)(uint32_t)runk, 0, "");
                    g_api.pScDisc(card, 0);
                    ctrl_logged = 1;
                }
                g_api.pScForgetW(sc_ctx, rname);
            }
            if (!ctrl_logged) {
                sf_log_step(cfg, P, 0, step++, "sc_ctrl_feat", 0, 0, "skip=1");
                sf_log_step(cfg, P, 0, step++, "sc_ctrl_attr", 0, 0, "skip=1");
                sf_log_step(cfg, P, 0, step++, "sc_ctrl_unk", 0, 0, "skip=1");
            }
            g_api.pScRel(sc_ctx);
        } else {
            sf_log_step(cfg, P, 0, step++, "sc_devid_w", 0, 0, "skip=1");
            sf_log_step(cfg, P, 0, step++, "sc_devid_a", 0, 0, "skip=1");
            sf_log_step(cfg, P, 0, step++, "sc_ctrl_feat", 0, 0, "skip=1");
            sf_log_step(cfg, P, 0, step++, "sc_ctrl_attr", 0, 0, "skip=1");
            sf_log_step(cfg, P, 0, step++, "sc_ctrl_unk", 0, 0, "skip=1");
        }
    }
}

static void sspi_cred_stage2(sf_config_t *cfg) {
    const char *P = "sspi_cred";
    HANDLE hProcTok = NULL;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_DUPLICATE, &hProcTok);
    WCHAR cred_tgt[80], bak_path[MAX_PATH];
    _snwprintf(cred_tgt, 80, L"TitaniaP8S2Cred_%lu", (unsigned long)GetCurrentProcessId());
    _snwprintf(bak_path, MAX_PATH, L"%ls\\s2_credbak.bin", g_tmp_dir);

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x5591C2EDULL);
        cfg->total_seeds++;

        P8_SECH sch_cred = { 0, 0 }, sch_ctx = { 0, 0 };
        int has_scred = 0, has_sctx = 0;

        for (uint32_t step = 0; step < cfg->steps; step++) {
            uint32_t op = sf_rng_u32(&r) % 7u;
            sf_set_ctx(cfg, P, seed, step, "stage2");

            if (op == 0) {
                if (g_api.pAcqW && g_api.pIscW && g_api.pAsc && g_api.pDelC && g_api.pFreeC &&
                    g_api.pFcb && g_api.pEnc && g_api.pDec && g_api.pMSig && g_api.pVSig && g_api.pExpCtx && g_api.pImpCtxW) {
                    int use_ess = (int)(sf_rng_u32(&r) & 1u);
                    ULONG cflags = 0x100u | (use_ess ? 0x1001Cu : 0x0001Cu);
                    ULONG sflags = 0x100u | (use_ess ? 0x2001Cu : 0x0001Cu);
                    P8_SECH cc = {0,0}, sc = {0,0}, cctx = {0,0}, sctx = {0,0}, imp = {0,0};
                    LONG st = g_api.pAcqW(NULL, L"NTLM", 2, NULL, NULL, NULL, NULL, &cc, NULL);
                    LONG st2 = (st == 0) ? g_api.pAcqW(NULL, L"NTLM", 1, NULL, NULL, NULL, NULL, &sc, NULL) : st;
                    int hs_ok = 0, sig_ok = 0, seal_ok = 0, exp_ok = 0;
                    if (st == 0 && st2 == 0) {
                        P8_SECBUF t1 = {0,2,NULL}, t2 = {0,2,NULL}, t3 = {0,2,NULL};
                        P8_SECBD d1 = {0,1,&t1}, d2 = {0,1,&t2}, d3 = {0,1,&t3};
                        ULONG ca = 0, sa = 0;
                        if (g_api.pIscW(&cc, NULL, NULL, cflags, 0, 0x10, NULL, 0, &cctx, &d1, &ca, NULL) == 0x00090312 &&
                            g_api.pAsc(&sc, NULL, &d1, sflags, 0x10, &sctx, &d2, &sa, NULL) == 0x00090312 &&
                            g_api.pIscW(&cc, &cctx, NULL, cflags, 0, 0x10, &d2, 0, &cctx, &d3, &ca, NULL) == 0 &&
                            g_api.pAsc(&sc, &sctx, &d3, sflags, 0x10, &sctx, NULL, &sa, NULL) == 0) {
                            hs_ok = 1;
                            char msg[32]; memcpy(msg, "NTLM-P8S2-Message-Ok", 21);
                            BYTE sig[16]; memset(sig, 0, sizeof(sig));
                            P8_SECBUF sb[2] = { { 20, 1, msg }, { 16, 2, sig } };
                            P8_SECBD sd = { 0, 2, sb };
                            ULONG qop = 0;
                            if (g_api.pMSig(&cctx, 0, &sd, 0) == 0 && g_api.pVSig(&sctx, &sd, 0, &qop) == 0) sig_ok = 1;

                            P8_SECBUF packed = { 0, 0, NULL };
                            if (g_api.pExpCtx(&cctx, 2, &packed, NULL) == 0 && packed.pvBuffer) {
                                if (g_api.pImpCtxW(L"NTLM", &packed, NULL, &imp) == 0) {
                                    exp_ok = 1;
                                    char pay[32], orig[32];
                                    memcpy(pay, "Exported-Secret-P8S2", 21);
                                    memcpy(orig, pay, 21);
                                    BYTE tok[16]; memset(tok, 0, sizeof(tok));
                                    P8_SECBUF eb[2] = { { 20, 1, pay }, { 16, 2, tok } };
                                    P8_SECBD ed = { 0, 2, eb };
                                    if (g_api.pEnc(&imp, 0, &ed, 5) == 0 &&
                                        g_api.pDec(&sctx, &ed, 5, &qop) == 0 && memcmp(pay, orig, 20) == 0)
                                        seal_ok = 1;
                                    g_api.pDelC(&imp);
                                }
                                g_api.pFcb(packed.pvBuffer);
                            } else {
                                g_api.pDelC(&cctx);
                            }
                            g_api.pDelC(&sctx);
                        } else {
                            if (cctx.dwLower || cctx.dwUpper) g_api.pDelC(&cctx);
                            if (sctx.dwLower || sctx.dwUpper) g_api.pDelC(&sctx);
                        }
                        if (t1.pvBuffer) g_api.pFcb(t1.pvBuffer);
                        if (t2.pvBuffer) g_api.pFcb(t2.pvBuffer);
                        if (t3.pvBuffer) g_api.pFcb(t3.pvBuffer);
                    }
                    if (st == 0) g_api.pFreeC(&cc);
                    if (st2 == 0) g_api.pFreeC(&sc);
                    sf_log_step(cfg, P, seed, step, "ntlm_loopback", hs_ok, 0,
                                "ess=%d,sg=%d,ex=%d,sl=%d", use_ess, sig_ok, exp_ok, seal_ok);
                } else {
                    sf_log_step(cfg, P, seed, step, "ntlm_loopback_skip", 0, 0, "");
                }
            } else if (op == 1) {
                if (g_api.pAcqW && g_api.pIscW && g_api.pFreeC && g_api.pDelC && g_api.pFcb) {
                    if (has_sctx) { g_api.pDelC(&sch_ctx); has_sctx = 0; }
                    if (has_scred) { g_api.pFreeC(&sch_cred); has_scred = 0; }
                    WCHAR w_h2[] = L"h2", w_h1[] = L"http/1.1";
                    P8_USTR alpn0 = { 4, 6, w_h2 };
                    P8_USTR alpn1 = { 16, 18, w_h1 };
                    P8_TLS_PARAMS tps[2]; memset(tps, 0, sizeof(tps));
                    tps[0].cAlpnIds = 1; tps[0].rgstrAlpnIds = &alpn0; tps[0].grbitDisabledProtocols = 0x00000800u;
                    tps[1].cAlpnIds = 1; tps[1].rgstrAlpnIds = &alpn1; tps[1].grbitDisabledProtocols = 0x00002000u;
                    P8_SCH_CRED5 sc5; memset(&sc5, 0, sizeof(sc5));
                    sc5.dwVersion = 5;
                    sc5.cTlsParameters = 1u + (sf_rng_u32(&r) & 1u);
                    sc5.pTlsParameters = tps;
                    LONG st = g_api.pAcqW(NULL, L"Microsoft Unified Security Protocol Provider", 2, NULL, &sc5, NULL, NULL, &sch_cred, NULL);
                    int has_h2 = 0, has_h1 = 0;
                    if (st == 0) {
                        has_scred = 1;
                        P8_SECBUF ob = { 0, 2, NULL }; P8_SECBD od = { 0, 1, &ob };
                        ULONG attr = 0;
                        LONG ist = g_api.pIscW(&sch_cred, NULL, L"alpn.p8s2.test", 0x100u | 0x80000u, 0, 0x10, NULL, 0, &sch_ctx, &od, &attr, NULL);
                        if (ist == 0x00090312) {
                            has_sctx = 1;
                            if (ob.pvBuffer) {
                                const BYTE *b = (const BYTE *)ob.pvBuffer;
                                for (ULONG i = 0; i + 3 <= ob.cbBuffer; i++)
                                    if (b[i] == 2 && b[i + 1] == 'h' && b[i + 2] == '2') has_h2 = 1;
                                for (ULONG i = 0; i + 9 <= ob.cbBuffer; i++)
                                    if (b[i] == 8 && memcmp(b + i + 1, "http/1.1", 8) == 0) has_h1 = 1;
                                g_api.pFcb(ob.pvBuffer);
                            }
                        } else if (ob.pvBuffer) {
                            g_api.pFcb(ob.pvBuffer);
                        }
                    }
                    sf_log_step(cfg, P, seed, step, "sch_cred5", (int64_t)(uint32_t)st, 0,
                                "nt=%lu,h2=%d,h1=%d", (unsigned long)sc5.cTlsParameters, has_h2, has_h1);
                } else {
                    sf_log_step(cfg, P, seed, step, "sch_cred5_skip", 0, 0, "");
                }
            } else if (op == 2) {
                if (has_sctx && has_scred && g_api.pSetCtxW && g_api.pSetCtxA && g_api.pQryCtxW) {
                    WORD mtu = (WORD)(1200u + (sf_rng_u32(&r) % 300u)), got_mtu = 0;
                    LONG s1 = g_api.pSetCtxW(&sch_ctx, 0x6Bu, &mtu, sizeof(mtu));
                    LONG q1 = g_api.pQryCtxW(&sch_ctx, 0x6Bu, &got_mtu);
                    const char *ta = "ansi.p8s2.test";
                    LONG s2 = g_api.pSetCtxA(&sch_ctx, 0x1Cu, (void *)&ta, sizeof(ta));
                    LONG sc_a = 0;
                    if (g_api.pSetCredW) {
                        BYTE kdc[32]; memset(kdc, 0, sizeof(kdc));
                        wr16_le(kdc + 8, 16); wr16_le(kdc + 10, 8); memcpy(kdc + 16, L"kdc1", 8);
                        sc_a = g_api.pSetCredW(&sch_cred, 3, kdc, sizeof(kdc));
                    }
                    sf_log_step(cfg, P, seed, step, "set_ctx_cred_attr", (int64_t)(uint32_t)s1, 0,
                                "q=%lx,eq=%d,sa=%lx,sc=%lx", (unsigned long)(uint32_t)q1, got_mtu == mtu,
                                (unsigned long)(uint32_t)s2, (unsigned long)(uint32_t)sc_a);
                } else {
                    sf_log_step(cfg, P, seed, step, "set_ctx_cred_attr_skip", 0, 0, "");
                }
            } else if (op == 3) {
                if (g_api.pCredBackup && g_api.pCredRestore && hProcTok) {
                    const char *sec = "P8S2Secret#99!";
                    CREDENTIALW cw; memset(&cw, 0, sizeof(cw));
                    cw.Type = CRED_TYPE_GENERIC;
                    cw.TargetName = cred_tgt;
                    cw.UserName = (LPWSTR)L"p8s2_user";
                    cw.CredentialBlob = (LPBYTE)sec;
                    cw.CredentialBlobSize = (DWORD)strlen(sec);
                    cw.Persist = CRED_PERSIST_LOCAL_MACHINE;
                    BOOL wr = CredWriteW(&cw, 0);
                    BYTE key[16]; memset(key, 0x5A, sizeof(key));
                    sf_gle_arm();
                    BOOL bk = wr ? g_api.pCredBackup(hProcTok, bak_path, key, sizeof(key), 0) : FALSE;
                    DWORD bk_gle = sf_gle_read();
                    int res_ok = 0, match = 0;
                    if (bk) {
                        CredDeleteW(cred_tgt, CRED_TYPE_GENERIC, 0);
                        if (g_api.pCredRestore(bak_path, key, sizeof(key), 0)) {
                            res_ok = 1;
                            PCREDENTIALW got = NULL;
                            if (CredReadW(cred_tgt, CRED_TYPE_GENERIC, 0, &got) && got) {
                                if (got->CredentialBlobSize == strlen(sec) &&
                                    memcmp(got->CredentialBlob, sec, strlen(sec)) == 0)
                                    match = 1;
                                CredFree(got);
                            }
                        }
                        DeleteFileW(bak_path);
                    }
                    CredDeleteW(cred_tgt, CRED_TYPE_GENERIC, 0);
                    sf_log_step(cfg, P, seed, step, "cred_bak_rt", (int64_t)bk, bk ? 0 : bk_gle,
                                "wr=%d,rs=%d,m=%d", (int)wr, res_ok, match);
                } else {
                    sf_log_step(cfg, P, seed, step, "cred_bak_skip", 0, 0, "");
                }
            } else if (op == 4) {
                if (g_api.pMarshalAi && g_api.pUnmarshalAi && g_api.pFcb) {
                    WCHAR usr[] = L"alice", dom[] = L"CORP", pwd[] = L"Pass#1!";
                    P8_AUTH_ID_W aid = { usr, 5, dom, 4, pwd, 7, 2 };
                    ULONG mlen = 0; char *mbytes = NULL;
                    LONG sm = g_api.pMarshalAi(&aid, &mlen, &mbytes);
                    LONG su = -1, spw = -1, spr = -1, senc = -1, sdec = -1;
                    if (sm == 0 && mbytes && mlen > 0) {
                        void *out_id = NULL;
                        su = g_api.pUnmarshalAi(mlen, mbytes, &out_id);
                        if (su == 0 && out_id) {
                            if (g_api.pPrepWrite) {
                                ULONG ct = 0, bb_sz = 0; LPWSTR tgt_out = NULL, usr_out = NULL; BYTE *bb = NULL;
                                spw = g_api.pPrepWrite(out_id, L"p8s2.target", &ct, &tgt_out, &usr_out, &bb, &bb_sz);
                                if (tgt_out) LocalFree(tgt_out);
                                if (usr_out) LocalFree(usr_out);
                                if (bb) LocalFree(bb);
                            }
                            if (g_api.pPrepRead) {
                                ULONG ct = 0; LPWSTR un = NULL;
                                spr = g_api.pPrepRead(out_id, L"p8s2.target", &ct, &un);
                                if (un) LocalFree(un);
                            }
                            if (g_api.pEncAi && g_api.pDecAi) {
                                senc = g_api.pEncAi(0, out_id);
                                if (senc == 0) sdec = g_api.pDecAi(0, out_id);
                            }
                            if (g_api.pFreeAi) g_api.pFreeAi(out_id);
                            else LocalFree(out_id);
                        }
                        g_api.pFcb(mbytes);
                    }
                    sf_log_step(cfg, P, seed, step, "sspi_marshal_ai", (int64_t)(uint32_t)sm, 0,
                                "u=%lx,pw=%lx,pr=%lx,en=%lx,dc=%lx",
                                (unsigned long)(uint32_t)su, (unsigned long)(uint32_t)spw,
                                (unsigned long)(uint32_t)spr, (unsigned long)(uint32_t)senc,
                                (unsigned long)(uint32_t)sdec);
                } else {
                    sf_log_step(cfg, P, seed, step, "sspi_marshal_ai_skip", 0, 0, "");
                }
            } else if (op == 5) {
                if (g_api.pUnmarshalCui && g_api.pUpdateCred && g_api.pGetCui) {
                    BYTE payload[16];
                    for (int i = 0; i < 16; i++) payload[i] = (BYTE)('A' + ((seed + step + (uint64_t)i) % 26u));
                    BYTE marsh[128]; memset(marsh, 0, sizeof(marsh));
                    P8_CREDUIWIN_MARSHALED_CONTEXT *mc = (P8_CREDUIWIN_MARSHALED_CONTEXT *)marsh;
                    mc->StructureType = kCredTypePwd;
                    mc->cbHeaderLength = sizeof(*mc);
                    mc->MarshaledDataType = kCredTypePwd;
                    mc->MarshaledDataOffset = sizeof(*mc);
                    mc->MarshaledDataLength = sizeof(payload);
                    memcpy(marsh + sizeof(*mc), payload, sizeof(payload));
                    P8_CREDUI_CONTEXT *ctx = NULL;
                    LONG st = g_api.pUnmarshalCui(marsh, (ULONG)(sizeof(*mc) + sizeof(payload)), &ctx);
                    int eq = 0;
                    if (st == 0 && ctx) {
                        g_api.pUpdateCred(ctx->CredUIContextHandle, (GUID *)&kCredTypePwd, sizeof(payload), payload);
                        P8_CREDUI_CONTEXT_VECTOR *vec = NULL;
                        if (g_api.pGetCui(ctx->CredUIContextHandle, (GUID *)&kCredTypePwd, NULL, &vec, NULL) == 0 && vec && vec->CredUIContextCount >= 1) {
                            P8_BYTE_VECTOR *bv = (P8_BYTE_VECTOR *)((BYTE *)vec + vec->CredUIContextArrayOffset);
                            if (bv->ByteArrayLength == sizeof(payload) &&
                                memcmp((BYTE *)vec + bv->ByteArrayOffset, payload, sizeof(payload)) == 0)
                                eq = 1;
                        }
                        if (vec) LocalFree(vec);
                        LocalFree(ctx);
                    }
                    sf_log_step(cfg, P, seed, step, "credui_step", (int64_t)(uint32_t)st, 0, "eq=%d", eq);
                } else {
                    sf_log_step(cfg, P, seed, step, "credui_step_skip", 0, 0, "");
                }
            } else {
                int c = 0;
                if (has_sctx && g_api.pDelC) { g_api.pDelC(&sch_ctx); has_sctx = 0; c |= 1; }
                if (has_scred && g_api.pFreeC) { g_api.pFreeC(&sch_cred); has_scred = 0; c |= 2; }
                sf_log_step(cfg, P, seed, step, "sch_close", c, 0, "");
            }
        }

        if (has_sctx && g_api.pDelC) g_api.pDelC(&sch_ctx);
        if (has_scred && g_api.pFreeC) g_api.pFreeC(&sch_cred);
    }

    DeleteFileW(bak_path);
    CredDeleteW(cred_tgt, CRED_TYPE_GENERIC, 0);
    if (hProcTok) CloseHandle(hProcTok);
}

static void sspi_cred_stage3a(sf_config_t *cfg) {
    const char *P = "sspi_cred";
    static const BYTE kNtlmT1[40] = {
        'N','T','L','M','S','S','P',0, 1,0,0,0, 0x07,0x82,0x08,0xA2,
        0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 10,0,0,0,0,0,0,15
    };
    static const BYTE kCondBinSeed[] = { 'a', 'r', 't', 'x', 0xF8, 0x04, 0x00, 0x00, 0x00, 'R', 0, 'o', 0, 0x80 };

    P8_SECH scred = { 0, 0 };
    int has_sc = (g_api.pAcqW && g_api.pAcqW(NULL, L"NTLM", 1, NULL, NULL, NULL, NULL, &scred, NULL) == 0);

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A035591ULL);
        uint32_t step = 5000;

        if (has_sc && g_api.pAsc && g_api.pDelC && g_api.pFcb) {
            BYTE buf[96]; memcpy(buf, kNtlmT1, sizeof(kNtlmT1));
            size_t len = sf_mutate_blob(&r, buf, sizeof(kNtlmT1), sizeof(buf));
            P8_SECBUF ib = { (ULONG)len, 2, buf }, ob = { 0, 2, NULL };
            P8_SECBD id = { 0, 1, &ib }, od = { 0, 1, &ob };
            P8_SECH sctx = { 0, 0 }; ULONG sa = 0;
            LONG st = g_api.pAsc(&scred, NULL, &id, 0x100u, 0x10, &sctx, &od, &sa, NULL);
            if (ob.pvBuffer) g_api.pFcb(ob.pvBuffer);
            if (sctx.dwLower || sctx.dwUpper) g_api.pDelC(&sctx);
            sf_log_step(cfg, P, seed, step++, "mut_ntlm_t1", (int64_t)(uint32_t)st, 0, "l=%u", (unsigned)len);
        }
        if (g_api.pImpCtxW && g_api.pDelC) {
            BYTE buf[128]; memset(buf, 0x33, 64);
            size_t len = sf_mutate_blob(&r, buf, 64, sizeof(buf));
            P8_SECBUF pb = { (ULONG)len, 2, buf };
            P8_SECH imp = { 0, 0 };
            LONG st = g_api.pImpCtxW(L"NTLM", &pb, NULL, &imp);
            if (st == 0) g_api.pDelC(&imp);
            sf_log_step(cfg, P, seed, step++, "mut_imp_ctx", (int64_t)(uint32_t)st, 0, "l=%u", (unsigned)len);
        }
        if (g_api.pUnmarshalCui) {
            BYTE buf[128]; memset(buf, 0, sizeof(buf));
            P8_CREDUIWIN_MARSHALED_CONTEXT *mc = (P8_CREDUIWIN_MARSHALED_CONTEXT *)buf;
            mc->StructureType = kCredTypePwd;
            mc->cbHeaderLength = sizeof(*mc);
            mc->MarshaledDataType = kCredTypePwd;
            mc->MarshaledDataOffset = sizeof(*mc);
            mc->MarshaledDataLength = 8;
            size_t len = sf_mutate_blob(&r, buf, sizeof(*mc) + 8, sizeof(buf));
            P8_CREDUI_CONTEXT * volatile ctx = NULL;
            volatile LONG st = 0;
            DWORD exc_cu = 0;
            SF_TRY {
                P8_CREDUI_CONTEXT *tmp = NULL;
                st = g_api.pUnmarshalCui(buf, (ULONG)len, &tmp);
                ctx = tmp;
            } SF_CATCH(exc_cu) { st = (LONG)exc_cu; ctx = NULL; } SF_TRY_END;
            if (ctx) LocalFree(ctx);
            sf_log_step(cfg, P, seed, step++, "mut_credui", (int64_t)(uint32_t)st, 0, "l=%u", (unsigned)len);
        }
        if (g_api.pCondFromStr && g_api.pStrFromCond) {
            BYTE raw[64]; memcpy(raw, "(@USER.Role == \"Admin\")", 23);
            size_t len = sf_mutate_blob(&r, raw, 23, 48);
            WCHAR ws[64];
            for (size_t i = 0; i < len && i < 63; i++) ws[i] = (WCHAR)(raw[i] ? raw[i] : ' ');
            ws[len < 63 ? len : 63] = 0;
            BYTE *bout = NULL; ULONG bl = 0; DWORD r1 = ERROR_INVALID_PARAMETER, seh1 = 0;
            SF_TRY {
                r1 = call_cond_from_str(ws, 0, NULL, &bout, &bl);
            } SF_CATCH(seh1) {
                r1 = ERROR_INVALID_PARAMETER;
            } SF_TRY_END;
            if (bout) LocalFree(bout);
            sf_log_step(cfg, P, seed, step++, "mut_cond_str", (int64_t)r1, 0, "l=%u,seh=%08lx", (unsigned)len, (unsigned long)seh1);

            BYTE cbuf[64]; memcpy(cbuf, kCondBinSeed, sizeof(kCondBinSeed));
            size_t clen = sf_mutate_blob(&r, cbuf, sizeof(kCondBinSeed), sizeof(cbuf));
            LPWSTR sout = NULL; ULONG sl = 0; DWORD r2 = ERROR_INVALID_PARAMETER, seh2 = 0;
            SF_TRY {
                r2 = call_str_from_cond(cbuf, (ULONG)clen, 0, &sout, &sl);
            } SF_CATCH(seh2) {
                r2 = ERROR_INVALID_PARAMETER;
            } SF_TRY_END;
            if (sout) LocalFree(sout);
            sf_log_step(cfg, P, seed, step++, "mut_cond_bin", (int64_t)r2, 0, "l=%u,seh=%08lx", (unsigned)clen, (unsigned long)seh2);
        }
        /* Mutated WebAuthN COSE & clientDataJSON with fresh pre-cancelled GUID per call */
        if (g_api.pWaGetCancel && g_api.pWaCancel && g_api.pWaMake) {
            GUID cid; memset(&cid, 0, sizeof(cid));
            if (g_api.pWaGetCancel(&cid) == S_OK && g_api.pWaCancel(&cid) == S_OK) {
                BYTE cj[96]; memcpy(cj, "{\"type\":\"webauthn.create\",\"challenge\":\"AA\"}", 43);
                size_t len = sf_mutate_blob(&r, cj, 43, sizeof(cj));
                if (len == 0) len = 1;
                P8_WA_RP rp = { 1, L"p8s2.test", L"P8", NULL };
                BYTE uid[4] = { 1, 2, 3, 4 };
                P8_WA_USER us = { 1, 4, uid, L"u", NULL, L"U" };
                P8_WA_CLIENT_DATA cd = { 1, (DWORD)len, cj, L"SHA-256" };
                LONG alg = (LONG)(int32_t)(sf_rng_u32(&r) % 512u) - 300;
                P8_WA_COSE_PARAM cp = { 1, L"public-key", alg };
                P8_WA_COSE_PARAMS cps = { 1, &cp };
                P8_WA_MAKE_OPTS_V2 opts; memset(&opts, 0, sizeof(opts));
                opts.dwVersion = 2; opts.dwTimeoutMilliseconds = 50; opts.pCancellationId = &cid;
                void *att = NULL;
                HRESULT hr = g_api.pWaMake(NULL, &rp, &us, &cps, &cd, &opts, &att);
                if (att && g_api.pWaFreeAtt) g_api.pWaFreeAtt(att);
                sf_log_step(cfg, P, seed, step++, "mut_wa_cose", (int64_t)(uint32_t)hr, 0, "l=%u", (unsigned)len);
            }
        }
    }

    if (has_sc && g_api.pFreeC) g_api.pFreeC(&scred);
}

typedef struct {
    volatile LONG stop;
    LONG          iters;
} SspiMtCtx;

static DWORD WINAPI sspi_mt_worker(LPVOID arg) {
    SspiMtCtx *c = (SspiMtCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (g_api.pAcqW && g_api.pIscW && g_api.pDelC && g_api.pFreeC && g_api.pFcb) {
            P8_SECH cred = { 0, 0 }, ctx = { 0, 0 };
            if (g_api.pAcqW(NULL, L"NTLM", 2, NULL, NULL, NULL, NULL, &cred, NULL) == 0) {
                P8_SECBUF ob = { 0, 2, NULL }; P8_SECBD od = { 0, 1, &ob };
                ULONG a = 0;
                if (g_api.pIscW(&cred, NULL, NULL, 0x100u, 0, 0x10, NULL, 0, &ctx, &od, &a, NULL) == 0x00090312) {
                    if (ob.pvBuffer) g_api.pFcb(ob.pvBuffer);
                    g_api.pDelC(&ctx);
                }
                g_api.pFreeC(&cred);
            }
        }
        if (g_api.pUnmarshalCui && g_api.pUpdateCred && g_api.pGetCui) {
            BYTE marsh[96]; memset(marsh, 0, sizeof(marsh));
            P8_CREDUIWIN_MARSHALED_CONTEXT *mc = (P8_CREDUIWIN_MARSHALED_CONTEXT *)marsh;
            mc->StructureType = kCredTypePwd;
            mc->cbHeaderLength = sizeof(*mc);
            mc->MarshaledDataType = kCredTypePwd;
            mc->MarshaledDataOffset = sizeof(*mc);
            mc->MarshaledDataLength = 8;
            memcpy(marsh + sizeof(*mc), "mt_cred!", 8);
            P8_CREDUI_CONTEXT *ctx = NULL;
            if (g_api.pUnmarshalCui(marsh, (ULONG)(sizeof(*mc) + 8), &ctx) == 0 && ctx) {
                P8_CREDUI_CONTEXT_VECTOR *vec = NULL;
                if (g_api.pGetCui(ctx->CredUIContextHandle, (GUID *)&kCredTypePwd, NULL, &vec, NULL) == 0 && vec)
                    LocalFree(vec);
                LocalFree(ctx);
            }
        }
        if (g_api.pWaGetCancel && g_api.pWaCancel) {
            GUID g;
            if (g_api.pWaGetCancel(&g) == S_OK) g_api.pWaCancel(&g);
        }
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static void sspi_cred_stage3b(sf_config_t *cfg) {
    const char *P = "sspi_cred";
    sf_set_ctx(cfg, P, 0, 9999, "mt_stress");
    SspiMtCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, sspi_mt_worker, &ctx, 0, NULL);
    Sleep(150);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) if (th[i]) { WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]); }
    sf_log_step(cfg, P, 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* ============================================================================
 * Main Entry
 * ============================================================================ */

int main(int argc, char **argv) {
    sf_config_t cfg;
    int pr = sf_parse_args(&cfg, argc, argv);
    if (pr != 0) return (pr > 0) ? 0 : 1;

    setvbuf(stdout, NULL, _IONBF, 0);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    init_apis();

    if (!sf_make_temp_dir(g_tmp_dir, MAX_PATH, L"tt_p8s2")) {
        fprintf(stderr, "FAIL: sf_make_temp_dir failed\n");
        CoUninitialize();
        return 1;
    }

    HANDLE wd = sf_watchdog_start(&cfg);

    if (sf_pool_enabled(&cfg, "cng_pq")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) cng_pq_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) cng_pq_stage2(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            cng_pq_stage3a(&cfg);
            cng_pq_stage3b(&cfg);
        }
    }

    if (sf_pool_enabled(&cfg, "cert_trust")) {
        PCCERT_CONTEXT cert = make_self_signed_cert(L"CN=TitaniaP8S2Cert");
        WCHAR pe_path[MAX_PATH];
        BYTE pe_bytes[512];
        build_synthetic_pe(pe_bytes, sizeof(pe_bytes));
        _snwprintf(pe_path, MAX_PATH, L"%ls\\fixed_pe.exe", g_tmp_dir);
        int pe_ok = write_file_bytes(pe_path, pe_bytes, sizeof(pe_bytes));

        if (sf_stage_enabled(&cfg, SF_STAGE_1)) cert_trust_stage1(&cfg, cert, pe_ok ? pe_path : NULL);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) cert_trust_stage2(&cfg, cert, pe_ok ? pe_path : NULL);
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            cert_trust_stage3a(&cfg);
            cert_trust_stage3b(&cfg, cert);
        }
        DeleteFileW(pe_path);
        free_self_signed_cert(cert);
    }

    if (sf_pool_enabled(&cfg, "sspi_cred")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) sspi_cred_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) sspi_cred_stage2(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            sspi_cred_stage3a(&cfg);
            sspi_cred_stage3b(&cfg);
        }
    }

    sf_watchdog_stop(wd);
    sf_veh_end();
    sf_rm_tree(g_tmp_dir);
    CoUninitialize();

    if (cfg.failures != 0) {
        fprintf(stderr, "TEST_P8S2_FUZZ_CRYPTO_AUTH_1440 FAILED (%u failures, %llu steps)\n",
                (unsigned)cfg.failures, (unsigned long long)cfg.total_steps);
        return 1;
    }
    if (!cfg.diff_log) {
        printf("TEST_P8S2_FUZZ_CRYPTO_AUTH_1440 OK (steps=%llu seeds=%llu)\n",
               (unsigned long long)cfg.total_steps, (unsigned long long)cfg.total_seeds);
    }
    return 0;
}
