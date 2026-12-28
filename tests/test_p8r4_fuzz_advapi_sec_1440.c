/*
 * Pass 2 Differential Fuzzer Suite 4 (p8r4):
 * 3-Stage Win11 26100 vs Titania Differential Fuzzer for Advapi32 / Security /
 * ACL / SD / EventLog / SAM / Licensing / Crypto ASN.1 / CMSG / Chain /
 * CryptDlg / CryptXML / DSSENH / MSASN1 / MSSIGN32.
 *
 * Pools:
 *   adv_audit : advapi32_etw_elf_reg (OperationStart/End, ElfCloseEventLog),
 *               advapi32_ext (A_SHA*, MD4*, Safer*, AuditQuerySystemPolicy, LsaQuery*),
 *               advapi32_lsa_efs_safer (SaferGetLevelInformation, LsaOpenPolicySce,
 *                 LsaLookupPrivilegeValue, EFS QueryUsers/RecoveryAgents/Status),
 *               advapi32_sec_audit_ext (AuditLookupCategory*, AuditEnumerate*, CveEventWrite),
 *               eventlog (OpenEventLogW/CloseEventLog/GetNumberOfEventLogRecords/
 *                 GetOldestEventLogRecord/ReadEventLogW/RegisterEventSourceW/
 *                 DeregisterEventSource/ReportEventW safe probes),
 *               samlib (SamConnect/CloseHandle/FreeMemory/GetCompatibilityMode/
 *                 EnumerateDomainsInSamServer safe read-only/boundary probes),
 *               licensing (SLOpen/Close/SLGetWindowsInformation*, AmsiInitialize/
 *                 OpenSession/ScanBuffer/ScanString/CloseSession/Uninitialize,
 *                 WldpQueryDynamicCodeTrust/Lockdown/DynamicCodePolicy, Wsc*).
 *   sec_acl   : security_access (AccessCheck, AccessCheckByType, AccessCheckByTypeResultList,
 *                 PrivilegeCheck, MapGenericMask, AreAllAccessesGranted, AreAnyAccessesGranted),
 *               security_aclapi (SetEntriesInAclW, GetExplicitEntriesFromAclW,
 *                 BuildExplicitAccessWithNameW, GetEffectiveRightsFromAclW,
 *                 GetAuditedPermissionsFromAclW, MakeSelfRelativeSD, MakeAbsoluteSD,
 *                 ConvertSecurityDescriptorToStringSecurityDescriptorW, GetAclInformation),
 *               security_objects (GetSecurityInfo, SetSecurityInfo, GetNamedSecurityInfoW,
 *                 SetNamedSecurityInfoW, Create/Get/DestroyPrivateObjectSecurity),
 *               security_sd (InitializeSecurityDescriptor, IsValidSecurityDescriptor,
 *                 GetSecurityDescriptorLength, MakeAbsoluteSD2, IsValidRelativeSD,
 *                 Get/SetSecurityDescriptorRMControl, Query/SetSecurityAccessMask,
 *                 InitializeAcl, Add/Get/DeleteAce, ConvertStringSDToSDW + mutated SD/ACL/SDDL).
 *   crypt_asn : crypt_asn1 (CryptEncodeObjectEx/CryptDecodeObjectEx, CryptFindOIDInfo,
 *                 CertStrToNameW/CertNameToStrW + mutated DER),
 *               crypt_chain (CertCreate/FreeCertificateChainEngine, CertGet/Duplicate/
 *                 FreeCertificateChain, CertVerifyCertificateChainPolicy),
 *               crypt_cmsg_encode/param/msg/message (CryptMsgOpenToEncode/Decode/Update/
 *                 GetParam/Control/Duplicate/Close/CalculateEncodedLength, CryptBinaryToStringW/
 *                 CryptStringToBinaryW, CryptHashMessage/VerifyMessageHash, CryptSignMessage/
 *                 VerifyMessageSignature, CryptEncryptMessage/DecryptMessage),
 *               crypt_keys (CryptImportPublicKeyInfoEx2, CryptExportPublicKeyInfoEx,
 *                 CertCreateSelfSignCertificate),
 *               cryptdlg (CertSelectCertificateW/CertViewPropertiesW non-UI NULL/bad-size only,
 *                 GetFriendlyNameOfCertW/A, CertTrustInit),
 *               cryptxml (CryptXmlOpenToDecode/Encode/Close/GetDocContext/GetSignature/
 *                 GetStatus/GetTransforms/FindAlgorithmInfo/CreateReference/DigestReference/
 *                 SetHMACSecret/Encode + mutated XML-DSig),
 *               dssenh (PROV_DSS_DH CryptAcquireContextW keygen/export/import/sign/verify),
 *               msasn1 (ASN1_CreateModule/Encoder/Decoder/Encode/Decode/Free/Close + mutated BER),
 *               mssign32 (SignError, SignerSignEx invalid/non-UI boundary, SignerFreeSignerContext,
 *                 PvkPrivateKeySaveToMemory/LoadFromMemory in-memory roundtrip).
 *
 * Stages:
 *   Stage 1 (seed=0)            : Deterministic parameter & boundary sweeps (SF_TRY guarded)
 *   Stage 2 (seeds=16,steps=24) : Stateful multi-step lifecycles + post-close/double-close
 *   Stage 3A (seeds=16)         : Mutated DER/ASN.1, CMS, XML-DSig, SD/ACL/SDDL, BER blobs
 *   Stage 3B (step=9999, 150ms) : Short MT concurrency burst (single mt_stress ok=1 line)
 */

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WINVER
#define WINVER 0x0A00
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

#include <aclapi.h>
#include <bcrypt.h>
#include <msasn1.h>
#include <msber.h>
#include <sddl.h>
#include <wincrypt.h>
#include <winsafer.h>
#include <wchar.h>

#ifndef SAFER_SCOPEID_MACHINE
#define SAFER_SCOPEID_MACHINE 1u
#endif
#ifndef SAFER_SCOPEID_USER
#define SAFER_SCOPEID_USER 2u
#endif
#ifndef SAFER_LEVELID_DISALLOWED
#define SAFER_LEVELID_DISALLOWED 0x00000u
#endif
#ifndef SAFER_LEVELID_UNTRUSTED
#define SAFER_LEVELID_UNTRUSTED 0x01000u
#endif
#ifndef SAFER_LEVELID_CONSTRAINED
#define SAFER_LEVELID_CONSTRAINED 0x10000u
#endif
#ifndef SAFER_LEVELID_NORMALUSER
#define SAFER_LEVELID_NORMALUSER 0x20000u
#endif
#ifndef SAFER_LEVELID_FULLYTRUSTED
#define SAFER_LEVELID_FULLYTRUSTED 0x40000u
#endif
#ifndef SAFER_LEVEL_OPEN
#define SAFER_LEVEL_OPEN 1u
#endif
#ifndef POLICY_VIEW_LOCAL_INFORMATION
#define POLICY_VIEW_LOCAL_INFORMATION 0x00000001u
#endif
#ifndef POLICY_VIEW_AUDIT_INFORMATION
#define POLICY_VIEW_AUDIT_INFORMATION 0x00000002u
#endif
#ifndef POLICY_LOOKUP_NAMES
#define POLICY_LOOKUP_NAMES 0x00000800u
#endif
#ifndef CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL
#define CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL 0x00000004u
#endif
#ifndef CERT_CHAIN_POLICY_BASE
#define CERT_CHAIN_POLICY_BASE ((LPCSTR)1)
#endif
#ifndef CRYPT_STRING_BASE64
#define CRYPT_STRING_BASE64 0x00000001u
#endif
#ifndef CRYPT_STRING_HEXRAW
#define CRYPT_STRING_HEXRAW 0x0000000Cu
#endif
#ifndef CRYPT_STRING_NOCRLF
#define CRYPT_STRING_NOCRLF 0x40000000u
#endif
#ifndef CRYPT_ASN_ENCODING
#define CRYPT_ASN_ENCODING 0x00000001u
#endif
#ifndef X509_ASN_ENCODING
#define X509_ASN_ENCODING 0x00000001u
#endif
#ifndef PKCS_7_ASN_ENCODING
#define PKCS_7_ASN_ENCODING 0x00010000u
#endif
#ifndef PROV_DSS_DH
#define PROV_DSS_DH 13u
#endif
#ifndef MS_ENH_DSS_DH_PROV_W
#define MS_ENH_DSS_DH_PROV_W L"Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider"
#endif

/* ============================================================================
 * Portable Struct Definitions (x64 & i386 ABI-exact)
 * ============================================================================ */

typedef struct {
    ULONG Version;
    ULONG OperationId;
    ULONG Flags;
} P8_OP_PARAMS;

typedef struct {
    ULONG Unknown[6];
    ULONG State[5];
    ULONG Count[2];
    BYTE  Buffer[64];
} P8_SHA_CTX;

typedef struct {
    ULONG buf[4];
    ULONG i[2];
    BYTE  in[64];
    BYTE  digest[16];
} P8_MD4_CTX;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} P8_USTR;

typedef struct {
    ULONG  Length;
    HANDLE RootDirectory;
    PVOID  ObjectName;
    ULONG  Attributes;
    PVOID  SecurityDescriptor;
    PVOID  SecurityQualityOfService;
} P8_LSA_OA;

typedef struct {
    GUID  AuditSubCategoryGuid;
    ULONG AuditingInformation;
    GUID  AuditCategoryGuid;
} P8_AUDIT_POLICY;

/* CryptXML ABI structs (verified against Windows 11 26100 SDK / src/cryptxml.cpp) */
typedef struct {
    DWORD dwCharset;
    ULONG cbData;
    BYTE *pbData;
} P8_CXML_BLOB;

typedef struct {
    ULONG cbData;
    BYTE *pbData;
} P8_CXML_DATA_BLOB;

typedef struct {
    ULONG        cbSize;
    LPCWSTR      wszAlgorithm;
    P8_CXML_BLOB Encoded;
} P8_CXML_ALG;

typedef struct {
    ULONG cbSize;
    DWORD dwErrorStatus;
    DWORD dwInfoStatus;
} P8_CXML_STATUS;

typedef struct {
    ULONG         cbSize;
    void         *hDocCtxt;
    const void   *pTransformsConfig;
    ULONG         cSignature;
    void        **rgpSignature;
} P8_CXML_DOC_CTXT;

typedef struct {
    ULONG             cbSize;
    void             *hReference;
    LPCWSTR           wszId;
    LPCWSTR           wszUri;
    LPCWSTR           wszType;
    P8_CXML_ALG       DigestMethod;
    P8_CXML_DATA_BLOB DigestValue;
    ULONG             cTransform;
    P8_CXML_ALG      *rgTransform;
} P8_CXML_REF;

typedef struct {
    ULONG         cbSize;
    LPCWSTR       wszId;
    P8_CXML_ALG   Canonicalization;
    P8_CXML_ALG   SignatureMethod;
    ULONG         cReference;
    P8_CXML_REF **rgpReference;
    P8_CXML_BLOB  Encoded;
} P8_CXML_SIGNED_INFO;

typedef struct {
    ULONG               cbSize;
    void               *hSignature;
    LPCWSTR             wszId;
    P8_CXML_SIGNED_INFO SignedInfo;
    P8_CXML_DATA_BLOB   SignatureValue;
    void               *pKeyInfo;
    ULONG               cObject;
    void              **rgpObject;
} P8_CXML_SIG;

typedef HRESULT (WINAPI *P8_CXML_WRITE_CB)(void *, const BYTE *, ULONG);
typedef HRESULT (WINAPI *P8_CXML_DP_READ)(void *, BYTE *, ULONG, ULONG *);
typedef HRESULT (WINAPI *P8_CXML_DP_CLOSE)(void *);

typedef struct {
    void             *pvCallbackState;
    ULONG             cbBufferSize;
    P8_CXML_DP_READ   pfnRead;
    P8_CXML_DP_CLOSE  pfnClose;
} P8_CXML_DP;

/* MSSIGN32 structs */
#pragma pack(push, 8)
typedef struct { DWORD cbSize; DWORD cbBlob; BYTE *pbBlob; } P8_SIGNER_CTX;
typedef struct { DWORD cbSize; LPCWSTR pwszFileName; HANDLE hFile; } P8_SIGNER_FILE_INFO;
typedef struct {
    DWORD cbSize; DWORD *pdwIndex; DWORD dwSubjectChoice;
    union { P8_SIGNER_FILE_INFO *pSignerFileInfo; void *pSignerBlobInfo; };
} P8_SIGNER_SUBJECT_INFO;
typedef struct { DWORD cbSize; PCCERT_CONTEXT pSigningCert; DWORD dwCertPolicy; HCERTSTORE hCertStore; } P8_SIGNER_CERT_STORE_INFO;
typedef struct {
    DWORD cbSize; DWORD dwCertChoice;
    union { LPCWSTR pwszSpcFile; P8_SIGNER_CERT_STORE_INFO *pCertStoreInfo; void *pSpcChainInfo; };
    HWND hwnd;
} P8_SIGNER_CERT;
typedef struct {
    DWORD cbSize; ALG_ID algidHash; DWORD dwAttrChoice;
    union { void *pAttrAuthcode; };
    PCRYPT_ATTRIBUTES psAuthenticated;
    PCRYPT_ATTRIBUTES psUnauthenticated;
} P8_SIGNER_SIG_INFO;
#pragma pack(pop)

/* ============================================================================
 * Dynamic API Table (Every field verified against windows-26100-i386-pops.tsv
 * and used — ZERO unused fields!)
 * ============================================================================ */

typedef BOOL     (WINAPI *fn_op_start)(P8_OP_PARAMS *);
typedef BOOL     (WINAPI *fn_op_end)(P8_OP_PARAMS *);
typedef void     (WINAPI *fn_sha_init)(P8_SHA_CTX *);
typedef void     (WINAPI *fn_sha_upd)(P8_SHA_CTX *, const BYTE *, DWORD);
typedef void     (WINAPI *fn_sha_fin)(P8_SHA_CTX *, BYTE *);
typedef void     (WINAPI *fn_md4_init)(P8_MD4_CTX *);
typedef void     (WINAPI *fn_md4_upd)(P8_MD4_CTX *, const BYTE *, DWORD);
typedef void     (WINAPI *fn_md4_fin)(P8_MD4_CTX *);
typedef BOOL     (WINAPI *fn_safer_create)(DWORD, DWORD, DWORD, void **, void *);
typedef BOOL     (WINAPI *fn_safer_ident)(DWORD, void *, void **, void *);
typedef BOOL     (WINAPI *fn_safer_getinfo)(void *, DWORD, void *, DWORD, DWORD *);
typedef BOOL     (WINAPI *fn_safer_close)(void *);
typedef BOOL     (WINAPI *fn_safer_getpol)(DWORD, DWORD, DWORD, void *, DWORD *, void *);
typedef LONG     (WINAPI *fn_lsa_open)(P8_USTR *, P8_LSA_OA *, DWORD, void **);
typedef LONG     (WINAPI *fn_lsa_query)(void *, DWORD, void **);
typedef LONG     (WINAPI *fn_lsa_close)(void *);
typedef LONG     (WINAPI *fn_lsa_free)(void *);
typedef ULONG    (WINAPI *fn_lsa_to_winerr)(LONG);
typedef LONG     (WINAPI *fn_lsa_lookup_priv)(void *, P8_USTR *, LUID *);
typedef DWORD    (WINAPI *fn_efs_query)(LPCWSTR, void **);
typedef void     (WINAPI *fn_efs_free)(void *);
typedef BOOL     (WINAPI *fn_efs_status)(LPCWSTR, DWORD *);
typedef BOOLEAN  (WINAPI *fn_audit_qry_sys)(const GUID *, ULONG, P8_AUDIT_POLICY **);
typedef BOOLEAN  (WINAPI *fn_audit_enum_cat)(GUID **, ULONG *);
typedef BOOLEAN  (WINAPI *fn_audit_enum_sub)(const GUID *, BOOLEAN, GUID **, ULONG *);
typedef BOOLEAN  (WINAPI *fn_audit_guid_from_id)(DWORD, GUID *);
typedef BOOLEAN  (WINAPI *fn_audit_id_from_guid)(const GUID *, DWORD *);
typedef BOOLEAN  (WINAPI *fn_audit_cat_name_a)(const GUID *, LPSTR *);
typedef void     (WINAPI *fn_audit_free)(void *);
typedef LONG     (WINAPI *fn_cve_write)(LPCWSTR, LPCWSTR);
typedef LONG     (WINAPI *fn_elf_close)(HANDLE);

typedef LONG     (WINAPI *fn_sam_connect)(P8_USTR *, HANDLE *, DWORD, void *);
typedef LONG     (WINAPI *fn_sam_close)(HANDLE);
typedef LONG     (WINAPI *fn_sam_free)(void *);
typedef LONG     (WINAPI *fn_sam_compat)(HANDLE, ULONG *);
typedef LONG     (WINAPI *fn_sam_enum_dom)(HANDLE, ULONG *, void **, ULONG, ULONG *);

typedef HRESULT  (WINAPI *fn_sl_open)(void **);
typedef HRESULT  (WINAPI *fn_sl_close)(void *);
typedef HRESULT  (WINAPI *fn_sl_get_dword)(LPCWSTR, DWORD *);
typedef HRESULT  (WINAPI *fn_sl_get_info)(LPCWSTR, DWORD *, UINT *, BYTE **);
typedef HRESULT  (WINAPI *fn_amsi_init)(LPCWSTR, void **);
typedef void     (WINAPI *fn_amsi_uninit)(void *);
typedef HRESULT  (WINAPI *fn_amsi_open)(void *, void **);
typedef void     (WINAPI *fn_amsi_close)(void *, void *);
typedef HRESULT  (WINAPI *fn_amsi_scan_buf)(void *, void *, ULONG, LPCWSTR, void *, DWORD *);
typedef HRESULT  (WINAPI *fn_amsi_scan_str)(void *, LPCWSTR, LPCWSTR, void *, DWORD *);
typedef HRESULT  (WINAPI *fn_wldp_trust)(HANDLE, void *, ULONG);
typedef HRESULT  (WINAPI *fn_wldp_lockdown)(DWORD *);
typedef HRESULT  (WINAPI *fn_wldp_dynpol)(BOOL *);
typedef HRESULT  (WINAPI *fn_wsc_health)(DWORD, DWORD *);

typedef BOOL     (WINAPI *fn_valid_rel_sd)(PSECURITY_DESCRIPTOR, ULONG, SECURITY_INFORMATION);
typedef BOOL     (WINAPI *fn_make_abs_sd2)(PSECURITY_DESCRIPTOR, LPDWORD);
typedef DWORD    (WINAPI *fn_get_sd_rm)(PSECURITY_DESCRIPTOR, PUCHAR);
typedef DWORD    (WINAPI *fn_set_sd_rm)(PSECURITY_DESCRIPTOR, PUCHAR);
typedef void     (WINAPI *fn_sec_acc_mask)(SECURITY_INFORMATION, LPDWORD);

typedef BOOL     (WINAPI *fn_imp_spki_ex2)(DWORD, PCERT_PUBLIC_KEY_INFO, DWORD, void *, BCRYPT_KEY_HANDLE *);
typedef BOOL     (WINAPI *fn_exp_spki_ex)(ULONG_PTR, DWORD, DWORD, LPCSTR, DWORD, void *, PCERT_PUBLIC_KEY_INFO, DWORD *);
typedef BOOL     (WINAPI *fn_cert_sel_w)(void *);
typedef BOOL     (WINAPI *fn_cert_view_w)(void *);
typedef DWORD    (WINAPI *fn_friendly_w)(PCCERT_CONTEXT, LPWSTR, DWORD);
typedef DWORD    (WINAPI *fn_friendly_a)(PCCERT_CONTEXT, LPSTR, DWORD);
typedef LONG     (WINAPI *fn_cert_trust_init)(void *);

typedef HRESULT  (WINAPI *fn_cxml_open_dec)(const void *, DWORD, const void *, ULONG, const P8_CXML_BLOB *, void **);
typedef HRESULT  (WINAPI *fn_cxml_open_enc)(const void *, DWORD, LPCWSTR, const void *, ULONG, const P8_CXML_BLOB *, void **);
typedef HRESULT  (WINAPI *fn_cxml_close)(void *);
typedef HRESULT  (WINAPI *fn_cxml_get_doc)(void *, const P8_CXML_DOC_CTXT **);
typedef HRESULT  (WINAPI *fn_cxml_get_sig)(void *, const P8_CXML_SIG **);
typedef HRESULT  (WINAPI *fn_cxml_get_status)(void *, P8_CXML_STATUS *);
typedef HRESULT  (WINAPI *fn_cxml_get_xforms)(const void **);
typedef const void *(WINAPI *fn_cxml_find_alg)(DWORD, const void *, DWORD, DWORD);
typedef HRESULT  (WINAPI *fn_cxml_create_ref)(void *, DWORD, LPCWSTR, LPCWSTR, LPCWSTR, const P8_CXML_ALG *, ULONG, const P8_CXML_ALG *, void **);
typedef HRESULT  (WINAPI *fn_cxml_digest_ref)(void *, DWORD, P8_CXML_DP *);
typedef HRESULT  (WINAPI *fn_cxml_set_hmac)(void *, const BYTE *, ULONG);
typedef HRESULT  (WINAPI *fn_cxml_encode)(void *, DWORD, const void *, ULONG, void *, P8_CXML_WRITE_CB);

typedef ASN1module_t (WINAPI *fn_asn1_create_mod)(ASN1uint32_t, ASN1encodingrule_e, ASN1uint32_t, ASN1uint32_t,
                                                  const ASN1GenericFun_t[], const ASN1GenericFun_t[],
                                                  const ASN1FreeFun_t[], const ASN1uint32_t[], ASN1magic_t);
typedef void         (WINAPI *fn_asn1_close_mod)(ASN1module_t);
typedef ASN1error_e  (WINAPI *fn_asn1_create_enc)(ASN1module_t, ASN1encoding_t *, ASN1octet_t *, ASN1uint32_t, ASN1encoding_t);
typedef void         (WINAPI *fn_asn1_close_enc)(ASN1encoding_t);
typedef ASN1error_e  (WINAPI *fn_asn1_create_dec)(ASN1module_t, ASN1decoding_t *, ASN1octet_t *, ASN1uint32_t, ASN1decoding_t);
typedef void         (WINAPI *fn_asn1_close_dec)(ASN1decoding_t);
typedef ASN1error_e  (WINAPI *fn_asn1_encode)(ASN1encoding_t, void *, ASN1uint32_t, ASN1uint32_t, ASN1octet_t *, ASN1uint32_t);
typedef ASN1error_e  (WINAPI *fn_asn1_decode)(ASN1decoding_t, void **, ASN1uint32_t, ASN1uint32_t, ASN1octet_t *, ASN1uint32_t);
typedef void         (WINAPI *fn_asn1_free_enc)(ASN1encoding_t, void *);
typedef void         (WINAPI *fn_asn1_free_dec)(ASN1decoding_t, void *, ASN1uint32_t);
typedef int          (WINAPI *fn_asn1_enc_exptag)(ASN1encoding_t, ASN1uint32_t, ASN1uint32_t *);
typedef int          (WINAPI *fn_asn1_enc_eoc)(ASN1encoding_t, ASN1uint32_t);
typedef int          (WINAPI *fn_asn1_enc_s32)(ASN1encoding_t, ASN1uint32_t, ASN1int32_t);
typedef int          (WINAPI *fn_asn1_enc_oct)(ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, ASN1octet_t *);
typedef int          (WINAPI *fn_asn1_dec_exptag)(ASN1decoding_t, ASN1uint32_t, ASN1decoding_t *, ASN1octet_t **);
typedef int          (WINAPI *fn_asn1_dec_eoc)(ASN1decoding_t, ASN1decoding_t, ASN1octet_t *);
typedef int          (WINAPI *fn_asn1_dec_s32)(ASN1decoding_t, ASN1uint32_t, ASN1int32_t *);
typedef int          (WINAPI *fn_asn1_dec_oct)(ASN1decoding_t, ASN1uint32_t, ASN1octetstring_t *);
typedef int          (WINAPI *fn_asn1_dec_peek)(ASN1decoding_t, ASN1uint32_t *);
typedef void         (WINAPI *fn_asn1_oct_free)(ASN1octetstring_t *);

typedef HRESULT (WINAPI *fn_sign_error)(void);
typedef HRESULT (WINAPI *fn_signer_sign_ex)(DWORD, P8_SIGNER_SUBJECT_INFO *, P8_SIGNER_CERT *,
                                            P8_SIGNER_SIG_INFO *, void *, LPCWSTR,
                                            PCRYPT_ATTRIBUTES, void *, P8_SIGNER_CTX **);
typedef HRESULT (WINAPI *fn_signer_free_ctx)(P8_SIGNER_CTX *);
typedef BOOL    (WINAPI *fn_pvk_save_mem)(HCRYPTPROV, DWORD, HWND, LPCWSTR, DWORD, BYTE *, DWORD *);
typedef BOOL    (WINAPI *fn_pvk_load_mem)(HCRYPTPROV, BYTE *, DWORD, HWND, LPCWSTR, DWORD, DWORD *);

typedef struct {
    HMODULE hAdv, hSech, hSam, hSlc, hAmsi, hWldp, hWsc, hC32, hCdlg, hCxml, hAsn1, hSign;
    fn_op_start           pOpStart;
    fn_op_end             pOpEnd;
    fn_sha_init           pShaInit;
    fn_sha_upd            pShaUpd;
    fn_sha_fin            pShaFin;
    fn_md4_init           pMd4Init;
    fn_md4_upd            pMd4Upd;
    fn_md4_fin            pMd4Fin;
    fn_safer_create       pSaferCreate;
    fn_safer_ident        pSaferIdent;
    fn_safer_getinfo      pSaferGetInfo;
    fn_safer_close        pSaferClose;
    fn_safer_getpol       pSaferGetPol;
    fn_lsa_open           pLsaOpen;
    fn_lsa_open           pLsaOpenSce;
    fn_lsa_query          pLsaQuery;
    fn_lsa_close          pLsaClose;
    fn_lsa_free           pLsaFree;
    fn_lsa_to_winerr      pLsaToWinErr;
    fn_lsa_lookup_priv    pLsaLookupPriv;
    fn_efs_query          pEfsUsers;
    fn_efs_query          pEfsRecovery;
    fn_efs_free           pEfsFree;
    fn_efs_status         pEfsStatus;
    fn_audit_qry_sys      pAuditQrySys;
    fn_audit_enum_cat     pAuditEnumCat;
    fn_audit_enum_sub     pAuditEnumSub;
    fn_audit_guid_from_id pAuditGuidFromId;
    fn_audit_id_from_guid pAuditIdFromGuid;
    fn_audit_cat_name_a   pAuditCatNameA;
    fn_audit_free         pAuditFree;
    fn_cve_write          pCveWrite;
    fn_elf_close          pElfClose;
    fn_sam_connect        pSamConnect;
    fn_sam_close          pSamClose;
    fn_sam_free           pSamFree;
    fn_sam_compat         pSamCompat;
    fn_sam_enum_dom       pSamEnumDom;
    fn_sl_open            pSlOpen;
    fn_sl_close           pSlClose;
    fn_sl_get_dword       pSlGetDword;
    fn_sl_get_info        pSlGetInfo;
    fn_amsi_init          pAmsiInit;
    fn_amsi_uninit        pAmsiUninit;
    fn_amsi_open          pAmsiOpen;
    fn_amsi_close         pAmsiClose;
    fn_amsi_scan_buf      pAmsiScanBuf;
    fn_amsi_scan_str      pAmsiScanStr;
    fn_wldp_trust         pWldpTrust;
    fn_wldp_lockdown      pWldpLockdown;
    fn_wldp_dynpol        pWldpDynPol;
    fn_wsc_health         pWscHealth;
    fn_valid_rel_sd       pValidRelSd;
    fn_make_abs_sd2       pMakeAbsSd2;
    fn_get_sd_rm          pGetSdRm;
    fn_set_sd_rm          pSetSdRm;
    fn_sec_acc_mask       pQuerySecMask;
    fn_sec_acc_mask       pSetSecMask;
    fn_imp_spki_ex2       pImpSpkiEx2;
    fn_exp_spki_ex        pExpSpkiEx;
    fn_cert_sel_w         pCertSelW;
    fn_cert_view_w        pCertViewW;
    fn_friendly_w         pFriendlyW;
    fn_friendly_a         pFriendlyA;
    fn_cert_trust_init    pCertTrustInit;
    fn_cxml_open_dec      pCxmlOpenDec;
    fn_cxml_open_enc      pCxmlOpenEnc;
    fn_cxml_close         pCxmlClose;
    fn_cxml_get_doc       pCxmlGetDoc;
    fn_cxml_get_sig       pCxmlGetSig;
    fn_cxml_get_status    pCxmlGetStatus;
    fn_cxml_get_xforms    pCxmlGetXforms;
    fn_cxml_find_alg      pCxmlFindAlg;
    fn_cxml_create_ref    pCxmlCreateRef;
    fn_cxml_digest_ref    pCxmlDigestRef;
    fn_cxml_set_hmac      pCxmlSetHmac;
    fn_cxml_encode        pCxmlEncode;
    fn_asn1_create_mod    pAsn1CreateMod;
    fn_asn1_close_mod     pAsn1CloseMod;
    fn_asn1_create_enc    pAsn1CreateEnc;
    fn_asn1_close_enc     pAsn1CloseEnc;
    fn_asn1_create_dec    pAsn1CreateDec;
    fn_asn1_close_dec     pAsn1CloseDec;
    fn_asn1_encode        pAsn1Encode;
    fn_asn1_decode        pAsn1Decode;
    fn_asn1_free_enc      pAsn1FreeEnc;
    fn_asn1_free_dec      pAsn1FreeDec;
    fn_asn1_enc_exptag    pAsn1EncExpTag;
    fn_asn1_enc_eoc       pAsn1EncEoc;
    fn_asn1_enc_s32       pAsn1EncS32;
    fn_asn1_enc_oct       pAsn1EncOct;
    fn_asn1_dec_exptag    pAsn1DecExpTag;
    fn_asn1_dec_eoc       pAsn1DecEoc;
    fn_asn1_dec_s32       pAsn1DecS32;
    fn_asn1_dec_oct       pAsn1DecOct;
    fn_asn1_dec_peek      pAsn1DecPeek;
    fn_asn1_oct_free      pAsn1OctFree;
    fn_sign_error         pSignError;
    fn_signer_sign_ex     pSignerSignEx;
    fn_signer_free_ctx    pSignerFreeCtx;
    fn_pvk_save_mem       pPvkSaveMem;
    fn_pvk_load_mem       pPvkLoadMem;
} P8Api;

static P8Api g_api;
static WCHAR g_tmp_dir[MAX_PATH];

#define LOAD_FN(mod, field, type, name) \
    do { g_api.field = (mod) ? (type)(void *)GetProcAddress((mod), (name)) : NULL; } while (0)

static void init_apis(void) {
    memset(&g_api, 0, sizeof(g_api));
    g_api.hAdv  = LoadLibraryA("advapi32.dll");
    g_api.hSech = LoadLibraryA("sechost.dll");
    g_api.hSam  = LoadLibraryA("samlib.dll");
    g_api.hSlc  = LoadLibraryA("slc.dll");
    g_api.hAmsi = LoadLibraryA("amsi.dll");
    g_api.hWldp = LoadLibraryA("wldp.dll");
    g_api.hWsc  = LoadLibraryA("wscapi.dll");
    g_api.hC32  = LoadLibraryA("crypt32.dll");
    g_api.hCdlg = LoadLibraryA("cryptdlg.dll");
    g_api.hCxml = LoadLibraryA("cryptxml.dll");
    g_api.hAsn1 = LoadLibraryA("msasn1.dll");
    g_api.hSign = LoadLibraryA("mssign32.dll");

    LOAD_FN(g_api.hAdv, pOpStart,         fn_op_start,          "OperationStart");
    LOAD_FN(g_api.hAdv, pOpEnd,           fn_op_end,            "OperationEnd");
    LOAD_FN(g_api.hAdv, pShaInit,         fn_sha_init,          "A_SHAInit");
    LOAD_FN(g_api.hAdv, pShaUpd,          fn_sha_upd,           "A_SHAUpdate");
    LOAD_FN(g_api.hAdv, pShaFin,          fn_sha_fin,           "A_SHAFinal");
    LOAD_FN(g_api.hAdv, pMd4Init,         fn_md4_init,          "MD4Init");
    LOAD_FN(g_api.hAdv, pMd4Upd,          fn_md4_upd,           "MD4Update");
    LOAD_FN(g_api.hAdv, pMd4Fin,          fn_md4_fin,           "MD4Final");
    LOAD_FN(g_api.hAdv, pSaferCreate,     fn_safer_create,      "SaferCreateLevel");
    LOAD_FN(g_api.hAdv, pSaferIdent,      fn_safer_ident,       "SaferIdentifyLevel");
    LOAD_FN(g_api.hAdv, pSaferGetInfo,    fn_safer_getinfo,     "SaferGetLevelInformation");
    LOAD_FN(g_api.hAdv, pSaferClose,      fn_safer_close,       "SaferCloseLevel");
    LOAD_FN(g_api.hAdv, pSaferGetPol,     fn_safer_getpol,      "SaferGetPolicyInformation");
    LOAD_FN(g_api.hAdv, pLsaOpen,         fn_lsa_open,          "LsaOpenPolicy");
    LOAD_FN(g_api.hAdv, pLsaOpenSce,      fn_lsa_open,          "LsaOpenPolicySce");
    LOAD_FN(g_api.hAdv, pLsaQuery,        fn_lsa_query,         "LsaQueryInformationPolicy");
    LOAD_FN(g_api.hAdv, pLsaClose,        fn_lsa_close,         "LsaClose");
    LOAD_FN(g_api.hAdv, pLsaFree,         fn_lsa_free,          "LsaFreeMemory");
    LOAD_FN(g_api.hAdv, pLsaToWinErr,     fn_lsa_to_winerr,     "LsaNtStatusToWinError");
    LOAD_FN(g_api.hAdv, pLsaLookupPriv,   fn_lsa_lookup_priv,   "LsaLookupPrivilegeValue");
    LOAD_FN(g_api.hAdv, pEfsUsers,        fn_efs_query,         "QueryUsersOnEncryptedFile");
    LOAD_FN(g_api.hAdv, pEfsRecovery,     fn_efs_query,         "QueryRecoveryAgentsOnEncryptedFile");
    LOAD_FN(g_api.hAdv, pEfsFree,         fn_efs_free,          "FreeEncryptionCertificateHashList");
    LOAD_FN(g_api.hAdv, pEfsStatus,       fn_efs_status,        "FileEncryptionStatusW");
    LOAD_FN(g_api.hAdv, pAuditQrySys,     fn_audit_qry_sys,     "AuditQuerySystemPolicy");
    if (!g_api.pAuditQrySys) LOAD_FN(g_api.hSech, pAuditQrySys, fn_audit_qry_sys, "AuditQuerySystemPolicy");
    LOAD_FN(g_api.hAdv, pAuditEnumCat,    fn_audit_enum_cat,    "AuditEnumerateCategories");
    if (!g_api.pAuditEnumCat) LOAD_FN(g_api.hSech, pAuditEnumCat, fn_audit_enum_cat, "AuditEnumerateCategories");
    LOAD_FN(g_api.hAdv, pAuditEnumSub,    fn_audit_enum_sub,    "AuditEnumerateSubCategories");
    if (!g_api.pAuditEnumSub) LOAD_FN(g_api.hSech, pAuditEnumSub, fn_audit_enum_sub, "AuditEnumerateSubCategories");
    LOAD_FN(g_api.hAdv, pAuditGuidFromId, fn_audit_guid_from_id,"AuditLookupCategoryGuidFromCategoryId");
    LOAD_FN(g_api.hAdv, pAuditIdFromGuid, fn_audit_id_from_guid,"AuditLookupCategoryIdFromCategoryGuid");
    LOAD_FN(g_api.hAdv, pAuditCatNameA,   fn_audit_cat_name_a,  "AuditLookupCategoryNameA");
    LOAD_FN(g_api.hAdv, pAuditFree,       fn_audit_free,        "AuditFree");
    if (!g_api.pAuditFree) LOAD_FN(g_api.hSech, pAuditFree, fn_audit_free, "AuditFree");
    LOAD_FN(g_api.hAdv, pCveWrite,        fn_cve_write,         "CveEventWrite");
    LOAD_FN(g_api.hAdv, pElfClose,        fn_elf_close,         "ElfCloseEventLog");

    LOAD_FN(g_api.hSam, pSamConnect,      fn_sam_connect,       "SamConnect");
    LOAD_FN(g_api.hSam, pSamClose,        fn_sam_close,         "SamCloseHandle");
    LOAD_FN(g_api.hSam, pSamFree,         fn_sam_free,          "SamFreeMemory");
    LOAD_FN(g_api.hSam, pSamCompat,       fn_sam_compat,        "SamGetCompatibilityMode");
    LOAD_FN(g_api.hSam, pSamEnumDom,      fn_sam_enum_dom,      "SamEnumerateDomainsInSamServer");

    LOAD_FN(g_api.hSlc,  pSlOpen,         fn_sl_open,           "SLOpen");
    LOAD_FN(g_api.hSlc,  pSlClose,        fn_sl_close,          "SLClose");
    LOAD_FN(g_api.hSlc,  pSlGetDword,     fn_sl_get_dword,      "SLGetWindowsInformationDWORD");
    LOAD_FN(g_api.hSlc,  pSlGetInfo,      fn_sl_get_info,       "SLGetWindowsInformation");
    LOAD_FN(g_api.hAmsi, pAmsiInit,       fn_amsi_init,         "AmsiInitialize");
    LOAD_FN(g_api.hAmsi, pAmsiUninit,     fn_amsi_uninit,       "AmsiUninitialize");
    LOAD_FN(g_api.hAmsi, pAmsiOpen,       fn_amsi_open,         "AmsiOpenSession");
    LOAD_FN(g_api.hAmsi, pAmsiClose,      fn_amsi_close,        "AmsiCloseSession");
    LOAD_FN(g_api.hAmsi, pAmsiScanBuf,    fn_amsi_scan_buf,     "AmsiScanBuffer");
    LOAD_FN(g_api.hAmsi, pAmsiScanStr,    fn_amsi_scan_str,     "AmsiScanString");
    LOAD_FN(g_api.hWldp, pWldpTrust,      fn_wldp_trust,        "WldpQueryDynamicCodeTrust");
    LOAD_FN(g_api.hWldp, pWldpLockdown,   fn_wldp_lockdown,     "WldpQueryWindowsLockdownMode");
    LOAD_FN(g_api.hWldp, pWldpDynPol,     fn_wldp_dynpol,       "WldpIsDynamicCodePolicyEnabled");
    LOAD_FN(g_api.hWsc,  pWscHealth,      fn_wsc_health,        "WscGetSecurityProviderHealth");

    LOAD_FN(g_api.hAdv, pValidRelSd,      fn_valid_rel_sd,      "IsValidRelativeSecurityDescriptor");
    LOAD_FN(g_api.hAdv, pMakeAbsSd2,      fn_make_abs_sd2,      "MakeAbsoluteSD2");
    LOAD_FN(g_api.hAdv, pGetSdRm,         fn_get_sd_rm,         "GetSecurityDescriptorRMControl");
    LOAD_FN(g_api.hAdv, pSetSdRm,         fn_set_sd_rm,         "SetSecurityDescriptorRMControl");
    LOAD_FN(g_api.hAdv, pQuerySecMask,    fn_sec_acc_mask,      "QuerySecurityAccessMask");
    LOAD_FN(g_api.hAdv, pSetSecMask,      fn_sec_acc_mask,      "SetSecurityAccessMask");

    LOAD_FN(g_api.hC32,  pImpSpkiEx2,     fn_imp_spki_ex2,      "CryptImportPublicKeyInfoEx2");
    LOAD_FN(g_api.hC32,  pExpSpkiEx,      fn_exp_spki_ex,       "CryptExportPublicKeyInfoEx");
    LOAD_FN(g_api.hCdlg, pCertSelW,       fn_cert_sel_w,        "CertSelectCertificateW");
    LOAD_FN(g_api.hCdlg, pCertViewW,      fn_cert_view_w,       "CertViewPropertiesW");
    LOAD_FN(g_api.hCdlg, pFriendlyW,      fn_friendly_w,        "GetFriendlyNameOfCertW");
    LOAD_FN(g_api.hCdlg, pFriendlyA,      fn_friendly_a,        "GetFriendlyNameOfCertA");
    LOAD_FN(g_api.hCdlg, pCertTrustInit,  fn_cert_trust_init,   "CertTrustInit");

    LOAD_FN(g_api.hCxml, pCxmlOpenDec,    fn_cxml_open_dec,     "CryptXmlOpenToDecode");
    LOAD_FN(g_api.hCxml, pCxmlOpenEnc,    fn_cxml_open_enc,     "CryptXmlOpenToEncode");
    LOAD_FN(g_api.hCxml, pCxmlClose,      fn_cxml_close,        "CryptXmlClose");
    LOAD_FN(g_api.hCxml, pCxmlGetDoc,     fn_cxml_get_doc,      "CryptXmlGetDocContext");
    LOAD_FN(g_api.hCxml, pCxmlGetSig,     fn_cxml_get_sig,      "CryptXmlGetSignature");
    LOAD_FN(g_api.hCxml, pCxmlGetStatus,  fn_cxml_get_status,   "CryptXmlGetStatus");
    LOAD_FN(g_api.hCxml, pCxmlGetXforms,  fn_cxml_get_xforms,   "CryptXmlGetTransforms");
    LOAD_FN(g_api.hCxml, pCxmlFindAlg,    fn_cxml_find_alg,     "CryptXmlFindAlgorithmInfo");
    LOAD_FN(g_api.hCxml, pCxmlCreateRef,  fn_cxml_create_ref,   "CryptXmlCreateReference");
    LOAD_FN(g_api.hCxml, pCxmlDigestRef,  fn_cxml_digest_ref,   "CryptXmlDigestReference");
    LOAD_FN(g_api.hCxml, pCxmlSetHmac,    fn_cxml_set_hmac,     "CryptXmlSetHMACSecret");
    LOAD_FN(g_api.hCxml, pCxmlEncode,     fn_cxml_encode,       "CryptXmlEncode");

    LOAD_FN(g_api.hAsn1, pAsn1CreateMod,  fn_asn1_create_mod,   "ASN1_CreateModule");
    LOAD_FN(g_api.hAsn1, pAsn1CloseMod,   fn_asn1_close_mod,    "ASN1_CloseModule");
    LOAD_FN(g_api.hAsn1, pAsn1CreateEnc,  fn_asn1_create_enc,   "ASN1_CreateEncoder");
    LOAD_FN(g_api.hAsn1, pAsn1CloseEnc,   fn_asn1_close_enc,    "ASN1_CloseEncoder");
    LOAD_FN(g_api.hAsn1, pAsn1CreateDec,  fn_asn1_create_dec,   "ASN1_CreateDecoder");
    LOAD_FN(g_api.hAsn1, pAsn1CloseDec,   fn_asn1_close_dec,    "ASN1_CloseDecoder");
    LOAD_FN(g_api.hAsn1, pAsn1Encode,     fn_asn1_encode,       "ASN1_Encode");
    LOAD_FN(g_api.hAsn1, pAsn1Decode,     fn_asn1_decode,       "ASN1_Decode");
    LOAD_FN(g_api.hAsn1, pAsn1FreeEnc,    fn_asn1_free_enc,     "ASN1_FreeEncoded");
    LOAD_FN(g_api.hAsn1, pAsn1FreeDec,    fn_asn1_free_dec,     "ASN1_FreeDecoded");
    LOAD_FN(g_api.hAsn1, pAsn1EncExpTag,  fn_asn1_enc_exptag,   "ASN1BEREncExplicitTag");
    LOAD_FN(g_api.hAsn1, pAsn1EncEoc,     fn_asn1_enc_eoc,      "ASN1BEREncEndOfContents");
    LOAD_FN(g_api.hAsn1, pAsn1EncS32,     fn_asn1_enc_s32,      "ASN1BEREncS32");
    LOAD_FN(g_api.hAsn1, pAsn1EncOct,     fn_asn1_enc_oct,      "ASN1BEREncOctetString");
    LOAD_FN(g_api.hAsn1, pAsn1DecExpTag,  fn_asn1_dec_exptag,   "ASN1BERDecExplicitTag");
    LOAD_FN(g_api.hAsn1, pAsn1DecEoc,     fn_asn1_dec_eoc,      "ASN1BERDecEndOfContents");
    LOAD_FN(g_api.hAsn1, pAsn1DecS32,     fn_asn1_dec_s32,      "ASN1BERDecS32Val");
    LOAD_FN(g_api.hAsn1, pAsn1DecOct,     fn_asn1_dec_oct,      "ASN1BERDecOctetString");
    LOAD_FN(g_api.hAsn1, pAsn1DecPeek,    fn_asn1_dec_peek,     "ASN1BERDecPeekTag");
    LOAD_FN(g_api.hAsn1, pAsn1OctFree,    fn_asn1_oct_free,     "ASN1octetstring_free");

    LOAD_FN(g_api.hSign, pSignError,      fn_sign_error,        "SignError");
    LOAD_FN(g_api.hSign, pSignerSignEx,   fn_signer_sign_ex,    "SignerSignEx");
    LOAD_FN(g_api.hSign, pSignerFreeCtx,  fn_signer_free_ctx,   "SignerFreeSignerContext");
    LOAD_FN(g_api.hSign, pPvkSaveMem,     fn_pvk_save_mem,      "PvkPrivateKeySaveToMemory");
    LOAD_FN(g_api.hSign, pPvkLoadMem,     fn_pvk_load_mem,      "PvkPrivateKeyLoadFromMemory");
}

static void init_ustr(P8_USTR *u, WCHAR *s) {
    size_t n = s ? wcslen(s) : 0;
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = s;
}

static int write_file_bytes(const WCHAR *path, const BYTE *data, DWORD len) {
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, data, len, &wr, NULL) && wr == len;
    CloseHandle(hf);
    return ok ? 1 : 0;
}

static PCCERT_CONTEXT make_self_signed_cert(const WCHAR *dn) {
    BYTE subj_der[128];
    DWORD subj_len = sizeof(subj_der);
    if (!CertStrToNameW(X509_ASN_ENCODING, dn, CERT_X500_NAME_STR, NULL, subj_der, &subj_len, NULL))
        return NULL;
    CERT_NAME_BLOB subj = { subj_len, subj_der };
    return CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
}

static void free_self_signed_cert(PCCERT_CONTEXT cert) {
    if (!cert) return;
    DWORD cb = 0;
    if (CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, NULL, &cb) &&
        cb >= sizeof(CRYPT_KEY_PROV_INFO)) {
        CRYPT_KEY_PROV_INFO *kpi = (CRYPT_KEY_PROV_INFO *)calloc(1, cb);
        if (kpi) {
            if (CertGetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, kpi, &cb) &&
                kpi->pwszContainerName) {
                HCRYPTPROV hProv = 0;
                CryptAcquireContextW(&hProv, kpi->pwszContainerName, kpi->pwszProvName,
                                     kpi->dwProvType, CRYPT_DELETEKEYSET | CRYPT_SILENT);
            }
            free(kpi);
        }
    }
    CertFreeCertificateContext(cert);
}

/* Fixed Audit_System_SecurityStateChange subcategory GUID */
static const GUID kAuditSubSecState = {
    0x0CCE9210, 0x69AE, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 }
};

/* ============================================================================
 * POOL 1: adv_audit
 * ============================================================================ */

static void adv_audit_stage1(sf_config_t *cfg, const WCHAR *plain_file) {
    const char *P = "adv_audit";
    uint32_t step = 0;
    DWORD gle;
    volatile DWORD exc;

    /* 1a. OperationStart / OperationEnd (advapi32_etw_elf_reg) */
    if (g_api.pOpStart && g_api.pOpEnd) {
        volatile BOOL r1 = 0, r2 = 0, r3 = 0, r4 = 0;
        exc = 0; sf_gle_arm();
        SF_TRY { r1 = g_api.pOpStart(NULL); } SF_CATCH(exc) { r1 = 0; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "op_start_null", r1 ? 1 : 0, gle, "seh=%08lx", (unsigned long)exc);

        P8_OP_PARAMS op = { 1, 0x101u, 0 };
        exc = 0; sf_gle_arm();
        SF_TRY { r2 = g_api.pOpStart(&op); } SF_CATCH(exc) { r2 = 0; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "op_start_ok", r2 ? 1 : 0, gle, "seh=%08lx", (unsigned long)exc);

        exc = 0; sf_gle_arm();
        SF_TRY { r3 = g_api.pOpEnd(&op); } SF_CATCH(exc) { r3 = 0; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "op_end_ok", r3 ? 1 : 0, gle, "seh=%08lx", (unsigned long)exc);

        P8_OP_PARAMS bad = { 99, 0x101u, 0 };
        exc = 0; sf_gle_arm();
        SF_TRY { r4 = g_api.pOpStart(&bad); } SF_CATCH(exc) { r4 = 0; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "op_start_badver", r4 ? 1 : 0, gle, "seh=%08lx", (unsigned long)exc);
    } else {
        for (int i = 0; i < 4; i++) sf_log_step(cfg, P, 0, step++, "op_skip", 0, 0, "skip=1");
    }

    /* 1b. A_SHA* / MD4* (advapi32_ext) */
    if (g_api.pShaInit && g_api.pShaUpd && g_api.pShaFin &&
        g_api.pMd4Init && g_api.pMd4Upd && g_api.pMd4Fin) {
        static const BYTE kMsg[] = "TitaniaP8R4HashVector0123456789";
        P8_SHA_CTX sctx; BYTE sdig[20];
        memset(&sctx, 0, sizeof(sctx)); memset(sdig, 0, sizeof(sdig));
        g_api.pShaInit(&sctx);
        g_api.pShaUpd(&sctx, kMsg, 12);
        g_api.pShaUpd(&sctx, kMsg + 12, (DWORD)(sizeof(kMsg) - 13));
        g_api.pShaFin(&sctx, sdig);
        sf_log_step(cfg, P, 0, step++, "a_sha_vec", 1, 0, "h=%016llx",
                    (unsigned long long)sf_hash_bytes(sdig, sizeof(sdig)));

        P8_MD4_CTX mctx; memset(&mctx, 0, sizeof(mctx));
        g_api.pMd4Init(&mctx);
        g_api.pMd4Upd(&mctx, kMsg, (DWORD)(sizeof(kMsg) - 1));
        g_api.pMd4Fin(&mctx);
        sf_log_step(cfg, P, 0, step++, "md4_vec", 1, 0, "h=%016llx",
                    (unsigned long long)sf_hash_bytes(mctx.digest, sizeof(mctx.digest)));
    } else {
        for (int i = 0; i < 2; i++) sf_log_step(cfg, P, 0, step++, "hash_skip", 0, 0, "skip=1");
    }

    /* 1c. SaferCreateLevel / IdentifyLevel / GetLevelInformation / GetPolicyInformation / CloseLevel */
    if (g_api.pSaferCreate && g_api.pSaferIdent && g_api.pSaferGetInfo &&
        g_api.pSaferClose && g_api.pSaferGetPol) {
        void *hLvl = NULL;
        volatile BOOL ok = 0;
        exc = 0; sf_gle_arm();
        SF_TRY { ok = g_api.pSaferCreate(99, SAFER_LEVELID_NORMALUSER, SAFER_LEVEL_OPEN, &hLvl, NULL); }
        SF_CATCH(exc) { ok = 0; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "safer_create_badscope", ok ? 1 : 0, gle, "seh=%08lx", (unsigned long)exc);

        exc = 0; sf_gle_arm();
        SF_TRY { ok = g_api.pSaferCreate(SAFER_SCOPEID_MACHINE, SAFER_LEVELID_NORMALUSER, SAFER_LEVEL_OPEN, &hLvl, NULL); }
        SF_CATCH(exc) { ok = 0; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "safer_create_norm", (ok && hLvl) ? 1 : 0, gle, "seh=%08lx", (unsigned long)exc);

        DWORD lid = 0, need = 0;
        exc = 0; sf_gle_arm();
        SF_TRY { ok = hLvl ? g_api.pSaferGetInfo(hLvl, 1 /* SaferObjectLevelId */, &lid, sizeof(lid), &need) : FALSE; }
        SF_CATCH(exc) { ok = 0; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "safer_getinfo_lid", ok ? 1 : 0, gle, "id=%lx,n=%lu,seh=%08lx",
                    (unsigned long)lid, (unsigned long)need, (unsigned long)exc);

        exc = 0; sf_gle_arm();
        SF_TRY { ok = g_api.pSaferClose(hLvl); } SF_CATCH(exc) { ok = 0; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "safer_close_ok", ok ? 1 : 0, gle, "seh=%08lx", (unsigned long)exc);

        exc = 0; sf_gle_arm();
        SF_TRY { ok = g_api.pSaferClose(NULL); } SF_CATCH(exc) { ok = 0; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "safer_close_null", ok ? 1 : 0, gle, "seh=%08lx", (unsigned long)exc);

        void *hId = NULL;
        exc = 0; sf_gle_arm();
        SF_TRY { ok = g_api.pSaferIdent(0, NULL, &hId, NULL); } SF_CATCH(exc) { ok = 0; } SF_TRY_END;
        gle = sf_gle_read();
        if (ok && hId) g_api.pSaferClose(hId);
        sf_log_step(cfg, P, 0, step++, "safer_ident_zero", ok ? 1 : 0, gle, "seh=%08lx", (unsigned long)exc);

        DWORD pol_buf[8]; DWORD pol_need = 0;
        memset(pol_buf, 0, sizeof(pol_buf));
        exc = 0; sf_gle_arm();
        SF_TRY { ok = g_api.pSaferGetPol(SAFER_SCOPEID_MACHINE, 1 /* SaferPolicyLevelList */, sizeof(pol_buf), pol_buf, &pol_need, NULL); }
        SF_CATCH(exc) { ok = 0; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "safer_getpol_list", ok ? 1 : 0, gle, "n=%u,seh=%08lx",
                    (unsigned)(pol_need > 0 ? 1 : 0), (unsigned long)exc);
    } else {
        for (int i = 0; i < 7; i++) sf_log_step(cfg, P, 0, step++, "safer_skip", 0, 0, "skip=1");
    }

    /* 1d. LSA safe read-only policy queries & privilege lookup */
    if (g_api.pLsaOpen && g_api.pLsaQuery && g_api.pLsaClose &&
        g_api.pLsaFree && g_api.pLsaToWinErr) {
        P8_LSA_OA oa; memset(&oa, 0, sizeof(oa)); oa.Length = sizeof(oa);
        void *hPol = NULL;
        volatile LONG st = 0;
        exc = 0;
        SF_TRY { st = g_api.pLsaOpen(NULL, &oa, POLICY_VIEW_LOCAL_INFORMATION, NULL); }
        SF_CATCH(exc) { st = (LONG)exc; } SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "lsa_open_nullout", (int64_t)(uint32_t)st, 0, "seh=%08lx", (unsigned long)exc);

        exc = 0;
        SF_TRY { st = g_api.pLsaOpen(NULL, &oa, POLICY_VIEW_LOCAL_INFORMATION | POLICY_VIEW_AUDIT_INFORMATION | POLICY_LOOKUP_NAMES, &hPol); }
        SF_CATCH(exc) { st = (LONG)exc; } SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "lsa_open_ro", (int64_t)(uint32_t)st, 0, "h=%d,seh=%08lx",
                    hPol ? 1 : 0, (unsigned long)exc);

        void *qbuf = NULL;
        exc = 0;
        SF_TRY { st = hPol ? g_api.pLsaQuery(hPol, 3 /* PolicyPrimaryDomainInformation */, &qbuf) : (LONG)0xC0000008L; }
        SF_CATCH(exc) { st = (LONG)exc; } SF_TRY_END;
        if (qbuf) { g_api.pLsaFree(qbuf); qbuf = NULL; }
        sf_log_step(cfg, P, 0, step++, "lsa_query_pdom", (int64_t)(uint32_t)st, 0, "seh=%08lx", (unsigned long)exc);

        if (g_api.pLsaLookupPriv && hPol) {
            WCHAR pname[] = L"SeSecurityPrivilege";
            P8_USTR pu; init_ustr(&pu, pname);
            LUID luid = { 0, 0 };
            exc = 0;
            SF_TRY { st = g_api.pLsaLookupPriv(hPol, &pu, &luid); }
            SF_CATCH(exc) { st = (LONG)exc; } SF_TRY_END;
            sf_log_step(cfg, P, 0, step++, "lsa_lookup_priv", (int64_t)(uint32_t)st, 0, "lo=%lu,seh=%08lx",
                        (unsigned long)(st == 0 ? luid.LowPart : 0u), (unsigned long)exc);
        } else {
            sf_log_step(cfg, P, 0, step++, "lsa_lookup_priv_skip", 0, 0, "skip=1");
        }

        ULONG werr = g_api.pLsaToWinErr((LONG)0xC0000022L);
        sf_log_step(cfg, P, 0, step++, "lsa_to_winerr", (int64_t)werr, 0, "");

        if (hPol) {
            st = g_api.pLsaClose(hPol);
            sf_log_step(cfg, P, 0, step++, "lsa_close_ok", (int64_t)(uint32_t)st, 0, "");
        } else {
            sf_log_step(cfg, P, 0, step++, "lsa_close_skip", 0, 0, "skip=1");
        }

        if (g_api.pLsaOpenSce) {
            void *hSce = NULL;
            exc = 0;
            SF_TRY { st = g_api.pLsaOpenSce(NULL, &oa, POLICY_VIEW_LOCAL_INFORMATION, &hSce); }
            SF_CATCH(exc) { st = (LONG)exc; } SF_TRY_END;
            if (hSce) g_api.pLsaClose(hSce);
            sf_log_step(cfg, P, 0, step++, "lsa_open_sce", (int64_t)(uint32_t)st, 0, "seh=%08lx", (unsigned long)exc);
        } else {
            sf_log_step(cfg, P, 0, step++, "lsa_open_sce_skip", 0, 0, "skip=1");
        }
    } else {
        for (int i = 0; i < 7; i++) sf_log_step(cfg, P, 0, step++, "lsa_skip", 0, 0, "skip=1");
    }

    /* 1e. EFS boundary probes (read-only on plain temp file + NULL + missing) */
    if (g_api.pEfsStatus && g_api.pEfsUsers && g_api.pEfsRecovery && g_api.pEfsFree) {
        DWORD st_val = 0xDEADBEEFu;
        volatile BOOL ok = 0;
        exc = 0; sf_gle_arm();
        SF_TRY { ok = g_api.pEfsStatus(NULL, &st_val); } SF_CATCH(exc) { ok = 0; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "efs_status_null", ok ? 1 : 0, gle, "seh=%08lx", (unsigned long)exc);

        exc = 0; sf_gle_arm();
        SF_TRY { ok = plain_file ? g_api.pEfsStatus(plain_file, &st_val) : FALSE; } SF_CATCH(exc) { ok = 0; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "efs_status_plain", ok ? 1 : 0, gle, "st=%lu,seh=%08lx",
                    (unsigned long)(ok ? st_val : 0u), (unsigned long)exc);

        void *ul = NULL; volatile DWORD r = 0;
        exc = 0;
        SF_TRY { r = g_api.pEfsUsers(NULL, &ul); } SF_CATCH(exc) { r = exc; } SF_TRY_END;
        if (ul) { g_api.pEfsFree(ul); ul = NULL; }
        sf_log_step(cfg, P, 0, step++, "efs_users_null", (int64_t)r, 0, "seh=%08lx", (unsigned long)exc);

        exc = 0;
        SF_TRY { r = plain_file ? g_api.pEfsRecovery(plain_file, &ul) : ERROR_INVALID_PARAMETER; }
        SF_CATCH(exc) { r = exc; } SF_TRY_END;
        if (ul) { g_api.pEfsFree(ul); ul = NULL; }
        sf_log_step(cfg, P, 0, step++, "efs_recov_plain", (int64_t)r, 0, "seh=%08lx", (unsigned long)exc);
    } else {
        for (int i = 0; i < 4; i++) sf_log_step(cfg, P, 0, step++, "efs_skip", 0, 0, "skip=1");
    }

    /* 1f. Audit Policy & Categories (advapi32_sec_audit_ext + advapi32_ext) */
    if (g_api.pAuditEnumCat && g_api.pAuditEnumSub && g_api.pAuditQrySys && g_api.pAuditFree) {
        GUID *cats = NULL; ULONG ncat = 0;
        volatile BOOLEAN ok = 0;
        exc = 0; sf_gle_arm();
        SF_TRY { ok = g_api.pAuditEnumCat(NULL, &ncat); } SF_CATCH(exc) { ok = 0; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "audit_cat_null", ok ? 1 : 0, gle, "seh=%08lx", (unsigned long)exc);

        exc = 0; sf_gle_arm();
        SF_TRY { ok = g_api.pAuditEnumCat(&cats, &ncat); } SF_CATCH(exc) { ok = 0; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "audit_cat_ok", ok ? 1 : 0, gle, "has=%d,seh=%08lx",
                    (ok && ncat > 0) ? 1 : 0, (unsigned long)exc);

        GUID *subs = NULL; ULONG nsub = 0;
        exc = 0; sf_gle_arm();
        SF_TRY { ok = g_api.pAuditEnumSub(NULL, TRUE, &subs, &nsub); } SF_CATCH(exc) { ok = 0; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "audit_sub_all", ok ? 1 : 0, gle, "has=%d,seh=%08lx",
                    (ok && nsub > 0) ? 1 : 0, (unsigned long)exc);
        if (subs) g_api.pAuditFree(subs);
        if (cats) g_api.pAuditFree(cats);

        P8_AUDIT_POLICY *pol = NULL;
        exc = 0; sf_gle_arm();
        SF_TRY { ok = g_api.pAuditQrySys(&kAuditSubSecState, 1, &pol); } SF_CATCH(exc) { ok = 0; } SF_TRY_END;
        gle = sf_gle_read();
        if (pol) g_api.pAuditFree(pol);
        sf_log_step(cfg, P, 0, step++, "audit_qry_sys", ok ? 1 : 0, gle, "seh=%08lx", (unsigned long)exc);
    } else {
        for (int i = 0; i < 4; i++) sf_log_step(cfg, P, 0, step++, "audit_skip", 0, 0, "skip=1");
    }

    if (g_api.pAuditGuidFromId && g_api.pAuditIdFromGuid && g_api.pAuditCatNameA && g_api.pAuditFree) {
        GUID g; memset(&g, 0, sizeof(g));
        DWORD cid = 99; LPSTR cname = NULL;
        BOOLEAN r1 = g_api.pAuditGuidFromId(0 /* AuditCategorySystem */, &g);
        BOOLEAN r2 = r1 ? g_api.pAuditIdFromGuid(&g, &cid) : FALSE;
        BOOLEAN r3 = r1 ? g_api.pAuditCatNameA(&g, &cname) : FALSE;
        int has_name = (r3 && cname && cname[0] != 0) ? 1 : 0;
        if (cname) g_api.pAuditFree(cname);
        sf_log_step(cfg, P, 0, step++, "audit_lookup_rt", (r1 && r2 && cid == 0) ? 1 : 0, 0, "nm=%d", has_name);
    } else {
        sf_log_step(cfg, P, 0, step++, "audit_lookup_skip", 0, 0, "skip=1");
    }

    if (g_api.pCveWrite) {
        volatile LONG r = 0;
        exc = 0;
        SF_TRY { r = g_api.pCveWrite(NULL, NULL); } SF_CATCH(exc) { r = (LONG)exc; } SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "cve_write_null", (int64_t)r, 0, "seh=%08lx", (unsigned long)exc);
    } else {
        sf_log_step(cfg, P, 0, step++, "cve_write_skip", 0, 0, "skip=1");
    }

    /* 1g. EventLog safe boundary probes (never clear or mutate Application log!) */
    {
        HANDLE h = NULL;
        DWORD nrec = 0, oldest = 0, rd = 0, need = 0;
        BYTE ebuf[64];
        sf_gle_arm(); h = OpenEventLogW(NULL, NULL); gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "evlog_open_null", h ? 1 : 0, gle, "");

        sf_gle_arm(); BOOL c1 = CloseEventLog(NULL); gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "evlog_close_null", c1 ? 1 : 0, gle, "");

        sf_gle_arm(); BOOL g1 = GetNumberOfEventLogRecords(NULL, &nrec); gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "evlog_nrec_null", g1 ? 1 : 0, gle, "");

        sf_gle_arm(); BOOL g2 = GetOldestEventLogRecord(NULL, &oldest); gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "evlog_oldest_null", g2 ? 1 : 0, gle, "");

        sf_gle_arm(); BOOL r1 = ReadEventLogW(NULL, 0, 0, ebuf, sizeof(ebuf), &rd, &need); gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "evlog_read_null", r1 ? 1 : 0, gle, "");

        sf_gle_arm(); HANDLE hs = RegisterEventSourceW(NULL, NULL); gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "evlog_regsrc_null", hs ? 1 : 0, gle, "");

        sf_gle_arm(); BOOL d1 = DeregisterEventSource(NULL); gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "evlog_dereg_null", d1 ? 1 : 0, gle, "");

        sf_gle_arm(); BOOL rep = ReportEventW(NULL, EVENTLOG_INFORMATION_TYPE, 0, 1, NULL, 0, 0, NULL, NULL); gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "evlog_report_null", rep ? 1 : 0, gle, "");

        /* Open local Application read-only; log ok bit only (never volatile record count!) */
        h = OpenEventLogW(NULL, L"Application");
        BOOL qn = h ? GetNumberOfEventLogRecords(h, &nrec) : FALSE;
        sf_gle_arm();
        BOOL badr = h ? ReadEventLogW(h, 0, 0, ebuf, sizeof(ebuf), &rd, &need) : FALSE;
        DWORD badr_gle = sf_gle_read();
        BOOL cl = h ? CloseEventLog(h) : FALSE;
        sf_log_step(cfg, P, 0, step++, "evlog_app_ro", (h && qn && !badr && cl) ? 1 : 0, badr_gle, "");

        if (g_api.pElfClose) {
            LONG es = g_api.pElfClose(NULL);
            sf_log_step(cfg, P, 0, step++, "elf_close_null", (int64_t)(uint32_t)es, 0, "");
        } else {
            sf_log_step(cfg, P, 0, step++, "elf_close_skip", 0, 0, "skip=1");
        }
    }

    /* 1h. SAMLIB read-only / boundary probes */
    if (g_api.pSamConnect && g_api.pSamClose && g_api.pSamFree && g_api.pSamCompat && g_api.pSamEnumDom) {
        volatile LONG st = 0;
        exc = 0;
        SF_TRY { st = g_api.pSamConnect(NULL, NULL, 0, NULL); } SF_CATCH(exc) { st = (LONG)exc; } SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "sam_conn_null", (int64_t)(uint32_t)st, 0, "seh=%08lx", (unsigned long)exc);

        st = g_api.pSamClose(NULL);
        sf_log_step(cfg, P, 0, step++, "sam_close_null", (int64_t)(uint32_t)st, 0, "");

        st = g_api.pSamFree(NULL);
        sf_log_step(cfg, P, 0, step++, "sam_free_null", (int64_t)(uint32_t)st, 0, "");

        HANDLE hSrv = NULL;
        st = g_api.pSamConnect(NULL, &hSrv, 0x00000030u /* ENUMERATE|LOOKUP */, NULL);
        ULONG mode = 0, ctx = 0, cnt = 0; void *buf = NULL;
        LONG stc = hSrv ? g_api.pSamCompat(hSrv, &mode) : (LONG)0xC0000008L;
        LONG ste = hSrv ? g_api.pSamEnumDom(hSrv, &ctx, &buf, 1024, &cnt) : (LONG)0xC0000008L;
        if (buf) g_api.pSamFree(buf);
        LONG stcl = hSrv ? g_api.pSamClose(hSrv) : (LONG)0xC0000008L;
        sf_log_step(cfg, P, 0, step++, "sam_ro_probe", (int64_t)(uint32_t)st, 0,
                    "cm=%lx,en=%lx,cl=%lx,has=%d",
                    (unsigned long)(uint32_t)stc, (unsigned long)(uint32_t)ste,
                    (unsigned long)(uint32_t)stcl, (cnt > 0) ? 1 : 0);
    } else {
        for (int i = 0; i < 4; i++) sf_log_step(cfg, P, 0, step++, "sam_skip", 0, 0, "skip=1");
    }

    /* 1i. Licensing (SLC) / AMSI / WLDP / WSCAPI */
    if (g_api.pSlOpen && g_api.pSlClose && g_api.pSlGetDword && g_api.pSlGetInfo) {
        void *hSl = NULL;
        HRESULT hr1 = g_api.pSlOpen(NULL);
        HRESULT hr2 = g_api.pSlClose(NULL);
        HRESULT hr3 = g_api.pSlOpen(&hSl);
        HRESULT hr4 = hSl ? g_api.pSlClose(hSl) : E_HANDLE;
        sf_log_step(cfg, P, 0, step++, "sl_open_close", (int64_t)(uint32_t)hr3, 0,
                    "n=%lx,cn=%lx,c=%lx", (unsigned long)(uint32_t)hr1,
                    (unsigned long)(uint32_t)hr2, (unsigned long)(uint32_t)hr4);

        DWORD dv = 0;
        HRESULT hr5 = g_api.pSlGetDword(NULL, &dv);
        HRESULT hr6 = g_api.pSlGetDword(L"Titania-NoSuch-Policy-P8R4", &dv);
        DWORD dt = 0; UINT cb = 0; BYTE *pb = NULL;
        HRESULT hr7 = g_api.pSlGetInfo(L"Titania-NoSuch-Policy-P8R4", &dt, &cb, &pb);
        if (pb) LocalFree(pb);
        sf_log_step(cfg, P, 0, step++, "sl_get_info", (int64_t)(uint32_t)hr6, 0,
                    "n=%lx,gi=%lx", (unsigned long)(uint32_t)hr5, (unsigned long)(uint32_t)hr7);
    } else {
        for (int i = 0; i < 2; i++) sf_log_step(cfg, P, 0, step++, "sl_skip", 0, 0, "skip=1");
    }

    if (g_api.pAmsiInit && g_api.pAmsiUninit && g_api.pAmsiOpen &&
        g_api.pAmsiClose && g_api.pAmsiScanBuf && g_api.pAmsiScanStr) {
        void *hCtx = NULL, *hSes = NULL;
        HRESULT h0 = g_api.pAmsiInit(NULL, &hCtx);
        HRESULT h1 = g_api.pAmsiInit(L"TitaniaP8R4", &hCtx);
        HRESULT h2 = hCtx ? g_api.pAmsiOpen(hCtx, &hSes) : E_INVALIDARG;
        BYTE payload[24] = "p8r4_benign_test_buffer";
        DWORD rbuf = 0, rstr = 0;
        HRESULT h3 = (hCtx && hSes) ? g_api.pAmsiScanBuf(hCtx, payload, sizeof(payload), L"p8r4.bin", hSes, &rbuf) : E_INVALIDARG;
        HRESULT h4 = (hCtx && hSes) ? g_api.pAmsiScanStr(hCtx, L"p8r4_benign_text", L"p8r4.txt", hSes, &rstr) : E_INVALIDARG;
        HRESULT h5 = hCtx ? g_api.pAmsiScanBuf(hCtx, NULL, 0, NULL, hSes, &rbuf) : E_INVALIDARG;
        if (hCtx && hSes) g_api.pAmsiClose(hCtx, hSes);
        if (hCtx) g_api.pAmsiUninit(hCtx);
        sf_log_step(cfg, P, 0, step++, "amsi_flow", (int64_t)(uint32_t)h1, 0,
                    "n=%lx,o=%lx,b=%lx,s=%lx,bn=%lx,cl=%d",
                    (unsigned long)(uint32_t)h0, (unsigned long)(uint32_t)h2,
                    (unsigned long)(uint32_t)h3, (unsigned long)(uint32_t)h4,
                    (unsigned long)(uint32_t)h5, (rbuf < 0x8000u && rstr < 0x8000u) ? 1 : 0);
    } else {
        sf_log_step(cfg, P, 0, step++, "amsi_skip", 0, 0, "skip=1");
    }

    if (g_api.pWldpTrust && g_api.pWldpLockdown && g_api.pWldpDynPol) {
        DWORD lm = 0; BOOL dp = FALSE;
        BYTE img[64]; memset(img, 0x90, sizeof(img));
        HRESULT w0 = g_api.pWldpTrust(NULL, NULL, 0);
        HRESULT w1 = g_api.pWldpTrust(NULL, img, sizeof(img));
        HRESULT w2 = g_api.pWldpLockdown(&lm);
        HRESULT w3 = g_api.pWldpDynPol(&dp);
        sf_log_step(cfg, P, 0, step++, "wldp_probes", (int64_t)(uint32_t)w0, 0,
                    "m=%lx,l=%lx,d=%lx", (unsigned long)(uint32_t)w1,
                    (unsigned long)(uint32_t)w2, (unsigned long)(uint32_t)w3);
    } else {
        sf_log_step(cfg, P, 0, step++, "wldp_skip", 0, 0, "skip=1");
    }

    if (g_api.pWscHealth) {
        DWORD hval = 0;
        HRESULT hr = g_api.pWscHealth(0, &hval);
        sf_log_step(cfg, P, 0, step++, "wsc_health_zero", (int64_t)(uint32_t)hr, 0, "");
    } else {
        sf_log_step(cfg, P, 0, step++, "wsc_skip", 0, 0, "skip=1");
    }
}

static void adv_audit_stage2(sf_config_t *cfg, const WCHAR *plain_file) {
    const char *P = "adv_audit";
    static const DWORD kLevels[4] = {
        SAFER_LEVELID_DISALLOWED, SAFER_LEVELID_UNTRUSTED,
        SAFER_LEVELID_CONSTRAINED, SAFER_LEVELID_NORMALUSER
    };

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        cfg->total_seeds++;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0xA4170001ULL);

        void *safer[4] = { NULL, NULL, NULL, NULL };
        void *lsa[2] = { NULL, NULL };
        HANDLE evlog[2] = { NULL, NULL };
        void *amsi_ctx[2] = { NULL, NULL };
        void *amsi_ses[2] = { NULL, NULL };
        void *slc[2] = { NULL, NULL };

        for (uint32_t step = 0; step < cfg->steps; step++) {
            uint32_t op = sf_rng_u32(&r) % 8u;
            sf_set_ctx(cfg, P, seed, step, "adv_s2");

            if (op == 0) {
                uint32_t idx = sf_rng_u32(&r) & 3u;
                uint32_t li = sf_rng_u32(&r) & 3u;
                DWORD scope = (sf_rng_u32(&r) & 1u) ? SAFER_SCOPEID_MACHINE : SAFER_SCOPEID_USER;
                if (g_api.pSaferCreate && g_api.pSaferGetInfo && g_api.pSaferClose) {
                    if (safer[idx]) {
                        BOOL cl = g_api.pSaferClose(safer[idx]);
                        safer[idx] = NULL;
                        sf_log_step(cfg, P, seed, step, "safer_close", cl ? 1 : 0, 0, "");
                    } else {
                        BOOL ok = g_api.pSaferCreate(scope, kLevels[li], SAFER_LEVEL_OPEN, &safer[idx], NULL);
                        DWORD lid = 0, need = 0;
                        BOOL gi = (ok && safer[idx]) ? g_api.pSaferGetInfo(safer[idx], 1, &lid, sizeof(lid), &need) : FALSE;
                        sf_log_step(cfg, P, seed, step, "safer_open", ok ? 1 : 0, 0, "gi=%d,id=%lx",
                                    gi ? 1 : 0, (unsigned long)(gi ? lid : 0u));
                    }
                } else {
                    sf_log_step(cfg, P, seed, step, "safer_s2_skip", 0, 0, "skip=1");
                }
            } else if (op == 1) {
                uint32_t idx = sf_rng_u32(&r) & 1u;
                if (g_api.pLsaOpen && g_api.pLsaQuery && g_api.pLsaClose && g_api.pLsaFree) {
                    if (lsa[idx]) {
                        LONG st = g_api.pLsaClose(lsa[idx]);
                        lsa[idx] = NULL;
                        sf_log_step(cfg, P, seed, step, "lsa_close", (int64_t)(uint32_t)st, 0, "");
                    } else {
                        P8_LSA_OA oa; memset(&oa, 0, sizeof(oa)); oa.Length = sizeof(oa);
                        LONG st = g_api.pLsaOpen(NULL, &oa, POLICY_VIEW_LOCAL_INFORMATION, &lsa[idx]);
                        void *qb = NULL;
                        LONG qs = (st == 0 && lsa[idx]) ? g_api.pLsaQuery(lsa[idx], 3, &qb) : (LONG)0xC0000008L;
                        if (qb) g_api.pLsaFree(qb);
                        sf_log_step(cfg, P, seed, step, "lsa_open", (int64_t)(uint32_t)st, 0, "q=%lx",
                                    (unsigned long)(uint32_t)qs);
                    }
                } else {
                    sf_log_step(cfg, P, seed, step, "lsa_s2_skip", 0, 0, "skip=1");
                }
            } else if (op == 2) {
                uint32_t idx = sf_rng_u32(&r) & 1u;
                if (evlog[idx]) {
                    BOOL cl = CloseEventLog(evlog[idx]);
                    evlog[idx] = NULL;
                    sf_log_step(cfg, P, seed, step, "evlog_close", cl ? 1 : 0, 0, "");
                } else {
                    evlog[idx] = OpenEventLogW(NULL, L"Application");
                    DWORD n = 0;
                    BOOL q = evlog[idx] ? GetNumberOfEventLogRecords(evlog[idx], &n) : FALSE;
                    sf_log_step(cfg, P, seed, step, "evlog_open", evlog[idx] ? 1 : 0, 0, "q=%d", q ? 1 : 0);
                }
            } else if (op == 3) {
                uint32_t idx = sf_rng_u32(&r) & 1u;
                uint32_t sub = sf_rng_u32(&r) % 3u;
                if (g_api.pAmsiInit && g_api.pAmsiOpen && g_api.pAmsiScanBuf &&
                    g_api.pAmsiClose && g_api.pAmsiUninit) {
                    if (!amsi_ctx[idx]) {
                        HRESULT hr = g_api.pAmsiInit(L"P8R4App", &amsi_ctx[idx]);
                        sf_log_step(cfg, P, seed, step, "amsi_init", (int64_t)(uint32_t)hr, 0, "");
                    } else if (sub == 0 && !amsi_ses[idx]) {
                        HRESULT hr = g_api.pAmsiOpen(amsi_ctx[idx], &amsi_ses[idx]);
                        sf_log_step(cfg, P, seed, step, "amsi_open", (int64_t)(uint32_t)hr, 0, "");
                    } else if (sub == 1 && amsi_ses[idx]) {
                        BYTE pay[32];
                        for (int i = 0; i < 32; i++) pay[i] = (BYTE)('a' + ((seed + step + (uint32_t)i) % 26u));
                        DWORD res = 0;
                        HRESULT hr = g_api.pAmsiScanBuf(amsi_ctx[idx], pay, sizeof(pay), L"s2.dat", amsi_ses[idx], &res);
                        sf_log_step(cfg, P, seed, step, "amsi_scan", (int64_t)(uint32_t)hr, 0, "cl=%d",
                                    (res < 0x8000u) ? 1 : 0);
                    } else {
                        if (amsi_ses[idx]) { g_api.pAmsiClose(amsi_ctx[idx], amsi_ses[idx]); amsi_ses[idx] = NULL; }
                        g_api.pAmsiUninit(amsi_ctx[idx]); amsi_ctx[idx] = NULL;
                        sf_log_step(cfg, P, seed, step, "amsi_close", 1, 0, "");
                    }
                } else {
                    sf_log_step(cfg, P, seed, step, "amsi_s2_skip", 0, 0, "skip=1");
                }
            } else if (op == 4) {
                uint32_t idx = sf_rng_u32(&r) & 1u;
                if (g_api.pSlOpen && g_api.pSlClose) {
                    if (slc[idx]) {
                        HRESULT hr = g_api.pSlClose(slc[idx]);
                        slc[idx] = NULL;
                        sf_log_step(cfg, P, seed, step, "sl_close", (int64_t)(uint32_t)hr, 0, "");
                    } else {
                        HRESULT hr = g_api.pSlOpen(&slc[idx]);
                        sf_log_step(cfg, P, seed, step, "sl_open", (int64_t)(uint32_t)hr, 0, "");
                    }
                } else {
                    sf_log_step(cfg, P, seed, step, "sl_s2_skip", 0, 0, "skip=1");
                }
            } else if (op == 5) {
                uint32_t len = sf_rng_range(&r, 0, 96);
                BYTE buf[96];
                for (uint32_t i = 0; i < len; i++) buf[i] = (BYTE)(sf_rng_u32(&r) & 0xFFu);
                if (g_api.pShaInit && g_api.pShaUpd && g_api.pShaFin &&
                    g_api.pMd4Init && g_api.pMd4Upd && g_api.pMd4Fin) {
                    P8_SHA_CTX sc; BYTE sd[20]; memset(&sc, 0, sizeof(sc));
                    g_api.pShaInit(&sc);
                    g_api.pShaUpd(&sc, buf, len / 2);
                    g_api.pShaUpd(&sc, buf + len / 2, len - len / 2);
                    g_api.pShaFin(&sc, sd);
                    P8_MD4_CTX mc; memset(&mc, 0, sizeof(mc));
                    g_api.pMd4Init(&mc); g_api.pMd4Upd(&mc, buf, len); g_api.pMd4Fin(&mc);
                    sf_log_step(cfg, P, seed, step, "sha_md4_step", 1, 0, "s=%016llx,m=%016llx",
                                (unsigned long long)sf_hash_bytes(sd, 20),
                                (unsigned long long)sf_hash_bytes(mc.digest, 16));
                } else {
                    sf_log_step(cfg, P, seed, step, "sha_md4_skip", 0, 0, "skip=1");
                }
            } else if (op == 6) {
                DWORD cat_id = sf_rng_u32(&r) % 10u;
                if (g_api.pAuditGuidFromId && g_api.pAuditIdFromGuid) {
                    GUID g; memset(&g, 0, sizeof(g)); DWORD out_id = 99;
                    BOOLEAN r1 = g_api.pAuditGuidFromId(cat_id, &g);
                    BOOLEAN r2 = r1 ? g_api.pAuditIdFromGuid(&g, &out_id) : FALSE;
                    sf_log_step(cfg, P, seed, step, "audit_cat_id", r1 ? 1 : 0, 0,
                                "rt=%d,eq=%d", r2 ? 1 : 0, (r2 && out_id == cat_id) ? 1 : 0);
                } else {
                    sf_log_step(cfg, P, seed, step, "audit_cat_id_skip", 0, 0, "skip=1");
                }
            } else {
                DWORD est = 0;
                if (g_api.pEfsStatus && plain_file) {
                    BOOL ok = g_api.pEfsStatus(plain_file, &est);
                    sf_log_step(cfg, P, seed, step, "efs_step", ok ? 1 : 0, 0, "st=%lu",
                                (unsigned long)(ok ? est : 0u));
                } else {
                    sf_log_step(cfg, P, seed, step, "efs_step_skip", 0, 0, "skip=1");
                }
            }
        }

        for (int i = 0; i < 4; i++) if (safer[i] && g_api.pSaferClose) g_api.pSaferClose(safer[i]);
        for (int i = 0; i < 2; i++) {
            if (lsa[i] && g_api.pLsaClose) g_api.pLsaClose(lsa[i]);
            if (evlog[i]) CloseEventLog(evlog[i]);
            if (amsi_ctx[i] && amsi_ses[i] && g_api.pAmsiClose) g_api.pAmsiClose(amsi_ctx[i], amsi_ses[i]);
            if (amsi_ctx[i] && g_api.pAmsiUninit) g_api.pAmsiUninit(amsi_ctx[i]);
            if (slc[i] && g_api.pSlClose) g_api.pSlClose(slc[i]);
        }
    }
}

static void adv_audit_stage3a(sf_config_t *cfg) {
    const char *P = "adv_audit";
    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A110001ULL);
        uint32_t step = 5000;

        /* Mutated buffer -> A_SHA + MD4 + AMSI (guaranteed non-EICAR) */
        BYTE buf[128];
        memset(buf, 0, sizeof(buf));
        memcpy(buf, "p8r4_safe_seed_blob_data_0123456", 32);
        size_t len = sf_mutate_blob(&r, buf, 32, sizeof(buf));
        if (len > 0 && (buf[0] == 'X' || buf[0] == 'x')) buf[0] = 'P';

        if (g_api.pShaInit && g_api.pShaUpd && g_api.pShaFin) {
            P8_SHA_CTX sc; BYTE sd[20]; memset(&sc, 0, sizeof(sc));
            g_api.pShaInit(&sc); g_api.pShaUpd(&sc, buf, (DWORD)len); g_api.pShaFin(&sc, sd);
            sf_log_step(cfg, P, seed, step++, "mut_sha", 1, 0, "l=%u,h=%016llx",
                        (unsigned)len, (unsigned long long)sf_hash_bytes(sd, 20));
        } else {
            sf_log_step(cfg, P, seed, step++, "mut_sha_skip", 0, 0, "skip=1");
        }

        /* Mutated SAFER_CODE_PROPERTIES struct (draw all 4 RNG inputs unconditionally) */
        {
            uint32_t r_use_sz = sf_rng_u32(&r);
            uint32_t r_bad_sz = sf_rng_u32(&r);
            uint32_t r_flags  = sf_rng_u32(&r);
            uint32_t r_zone   = sf_rng_u32(&r);
            if (g_api.pSaferIdent && g_api.pSaferClose) {
                SAFER_CODE_PROPERTIES cp;
                memset(&cp, 0, sizeof(cp));
                cp.cbSize = (r_use_sz & 1u) ? (DWORD)sizeof(cp) : (r_bad_sz & 0xFFu);
                cp.dwCheckFlags = r_flags & 0x3Fu;
                cp.UrlZoneId = r_zone % 6u;
                void *hId = NULL;
                volatile BOOL ok = 0; DWORD exc = 0;
                SF_TRY { ok = g_api.pSaferIdent(1, &cp, &hId, NULL); } SF_CATCH(exc) { ok = 0; } SF_TRY_END;
                if (ok && hId) g_api.pSaferClose(hId);
                sf_log_step(cfg, P, seed, step++, "mut_safer_props", ok ? 1 : 0, 0, "seh=%08lx", (unsigned long)exc);
            } else {
                sf_log_step(cfg, P, seed, step++, "mut_safer_skip", 0, 0, "skip=1");
            }
        }

        /* Mutated SL policy wide name */
        if (g_api.pSlGetDword) {
            BYTE raw[48]; memcpy(raw, "Titania-Mut-Policy-Name", 23);
            size_t rl = sf_mutate_blob(&r, raw, 23, 40);
            WCHAR wn[48];
            for (size_t i = 0; i < rl && i < 47; i++) wn[i] = (WCHAR)(raw[i] ? (raw[i] & 0x7Fu) : 'A');
            wn[rl < 47 ? rl : 47] = 0;
            DWORD dv = 0;
            HRESULT hr = g_api.pSlGetDword(wn, &dv);
            sf_log_step(cfg, P, seed, step++, "mut_sl_name", (int64_t)(uint32_t)hr, 0, "l=%u", (unsigned)rl);
        } else {
            BYTE dummy[48]; memset(dummy, 0, sizeof(dummy));
            (void)sf_mutate_blob(&r, dummy, 23, 40);
            sf_log_step(cfg, P, seed, step++, "mut_sl_skip", 0, 0, "skip=1");
        }
    }
}

typedef struct { volatile LONG stop; LONG iters; } P8MtCtx;

static DWORD WINAPI adv_mt_worker(LPVOID arg) {
    P8MtCtx *c = (P8MtCtx *)arg;
    /* Keep mt_stress fast and in-process: SLOpen/Amsi/SaferCreateLevel deadlock or block on Win11. */
    for (int it = 0; it < 64 && !InterlockedCompareExchange(&c->stop, 0, 0); it++) {
        if (g_api.pShaInit && g_api.pShaUpd && g_api.pShaFin) {
            P8_SHA_CTX sc; BYTE sd[20]; memset(&sc, 0, sizeof(sc));
            g_api.pShaInit(&sc); g_api.pShaUpd(&sc, (const BYTE *)"mt_sha", 6); g_api.pShaFin(&sc, sd);
        }
        if (g_api.pMd4Init && g_api.pMd4Upd && g_api.pMd4Fin) {
            P8_MD4_CTX mc; memset(&mc, 0, sizeof(mc));
            g_api.pMd4Init(&mc); g_api.pMd4Upd(&mc, (const BYTE *)"mt_md4", 6); g_api.pMd4Fin(&mc);
        }
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static void adv_audit_stage3b(sf_config_t *cfg) {
    const char *P = "adv_audit";
    sf_set_ctx(cfg, P, 0, 9999, "mt_stress");
    P8MtCtx ctx = { 0, 0 };
    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, adv_mt_worker, &ctx, 0, NULL);
    Sleep(50);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) if (th[i]) { WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]); }
    sf_log_step(cfg, P, 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* ============================================================================
 * POOL 2: sec_acl (security_access, security_aclapi, security_objects, security_sd)
 * ============================================================================ */

static HANDLE make_imp_token(void) {
    HANDLE hProc = NULL, hImp = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &hProc))
        return NULL;
    if (!DuplicateToken(hProc, SecurityImpersonation, &hImp))
        hImp = NULL;
    CloseHandle(hProc);
    return hImp;
}

static void sec_acl_stage1(sf_config_t *cfg, const WCHAR *sec_file, HANDLE hImpTok) {
    const char *P = "sec_acl";
    uint32_t step = 0;
    DWORD gle;
    volatile DWORD exc;

    /* 2a. MapGenericMask, AreAll/AnyAccessesGranted, Query/SetSecurityAccessMask */
    {
        GENERIC_MAPPING gm = { 0x00120089u, 0x00120116u, 0x001200A0u, 0x001F01FFu };
        DWORD m1 = GENERIC_READ | GENERIC_WRITE;
        MapGenericMask(&m1, &gm);
        BOOL a1 = AreAllAccessesGranted(0x7u, 0x5u);
        BOOL a2 = AreAllAccessesGranted(0x5u, 0x7u);
        BOOL a3 = AreAnyAccessesGranted(0x4u, 0x5u);
        BOOL a4 = AreAnyAccessesGranted(0x8u, 0x5u);
        sf_log_step(cfg, P, 0, step++, "sec_masks", (int64_t)m1, 0, "a=%d%d%d%d",
                    a1 ? 1 : 0, a2 ? 1 : 0, a3 ? 1 : 0, a4 ? 1 : 0);

        if (g_api.pQuerySecMask && g_api.pSetSecMask) {
            DWORD qm = 0, sm = 0;
            g_api.pQuerySecMask(OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION, &qm);
            g_api.pSetSecMask(OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION, &sm);
            sf_log_step(cfg, P, 0, step++, "sec_access_mask", (int64_t)qm, 0, "s=%lx", (unsigned long)sm);
        } else {
            sf_log_step(cfg, P, 0, step++, "sec_access_mask_skip", 0, 0, "skip=1");
        }
    }

    /* 2b. SDDL <-> SD, MakeSelfRelativeSD, MakeAbsoluteSD, MakeAbsoluteSD2, RMControl */
    {
        PSECURITY_DESCRIPTOR pSd = NULL;
        ULONG sdLen = 0;
        volatile BOOL ok = 0;
        exc = 0; sf_gle_arm();
        SF_TRY { ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(NULL, SDDL_REVISION_1, &pSd, &sdLen); }
        SF_CATCH(exc) { ok = 0; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "sddl_to_sd_null", ok ? 1 : 0, gle, "seh=%08lx", (unsigned long)exc);

        /* Fixed well-known SIDs only -> 100% byte-deterministic across machines! */
        static const WCHAR kSddl[] = L"O:SYG:SYD:(D;;0x00000002;;;WD)(A;;0x00000001;;;WD)";
        sf_gle_arm();
        ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(kSddl, SDDL_REVISION_1, &pSd, &sdLen);
        gle = sf_gle_read();
        BOOL v1 = (ok && pSd) ? IsValidSecurityDescriptor(pSd) : FALSE;
        DWORD gl = (ok && pSd) ? GetSecurityDescriptorLength(pSd) : 0;
        uint64_t sdh = (ok && pSd) ? sf_hash_bytes(pSd, gl) : 0;
        sf_log_step(cfg, P, 0, step++, "sddl_to_sd_ok", (ok && v1) ? 1 : 0, gle, "l=%lu,h=%016llx",
                    (unsigned long)gl, (unsigned long long)sdh);

        LPWSTR outStr = NULL; ULONG outStrLen = 0;
        sf_gle_arm();
        ok = pSd ? ConvertSecurityDescriptorToStringSecurityDescriptorW(
            pSd, SDDL_REVISION_1, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &outStr, &outStrLen) : FALSE;
        gle = sf_gle_read();
        uint64_t strh = (ok && outStr) ? sf_hash_bytes(outStr, wcslen(outStr) * sizeof(WCHAR)) : 0;
        if (outStr) LocalFree(outStr);
        sf_log_step(cfg, P, 0, step++, "sd_to_sddl_rt", ok ? 1 : 0, gle, "h=%016llx", (unsigned long long)strh);

        if (g_api.pValidRelSd && pSd) {
            BOOL vr = g_api.pValidRelSd(pSd, sdLen, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION);
            BOOL vr_short = g_api.pValidRelSd(pSd, 8, DACL_SECURITY_INFORMATION);
            sf_log_step(cfg, P, 0, step++, "valid_rel_sd", vr ? 1 : 0, 0, "sh=%d", vr_short ? 1 : 0);
        } else {
            sf_log_step(cfg, P, 0, step++, "valid_rel_sd_skip", 0, 0, "skip=1");
        }

        /* MakeAbsoluteSD + MakeSelfRelativeSD roundtrip */
        if (pSd) {
            BYTE absBuf[256], daclBuf[256], saclBuf[64], ownBuf[64], grpBuf[64];
            DWORD absSz = sizeof(absBuf), daclSz = sizeof(daclBuf), saclSz = sizeof(saclBuf),
                  ownSz = sizeof(ownBuf), grpSz = sizeof(grpBuf);
            sf_gle_arm();
            BOOL ma = MakeAbsoluteSD(pSd, absBuf, &absSz, (PACL)daclBuf, &daclSz,
                                     (PACL)saclBuf, &saclSz, (PSID)ownBuf, &ownSz, (PSID)grpBuf, &grpSz);
            gle = sf_gle_read();
            BYTE relBuf[256]; DWORD relSz = sizeof(relBuf);
            BOOL mr = ma ? MakeSelfRelativeSD(absBuf, relBuf, &relSz) : FALSE;
            int eq = (mr && relSz == gl && memcmp(relBuf, pSd, gl) == 0) ? 1 : 0;
            sf_log_step(cfg, P, 0, step++, "abs_rel_rt", (ma && mr) ? 1 : 0, gle, "eq=%d", eq);

            if (g_api.pGetSdRm && g_api.pSetSdRm) {
                UCHAR rm = 0x5Au, rm_out = 0;
                DWORD sr = g_api.pSetSdRm(absBuf, &rm);
                DWORD gr = g_api.pGetSdRm(absBuf, &rm_out);
                sf_log_step(cfg, P, 0, step++, "sd_rm_ctrl", (int64_t)sr, 0, "g=%lu,v=%02x",
                            (unsigned long)gr, (unsigned)rm_out);
            } else {
                sf_log_step(cfg, P, 0, step++, "sd_rm_ctrl_skip", 0, 0, "skip=1");
            }
        } else {
            for (int i = 0; i < 2; i++) sf_log_step(cfg, P, 0, step++, "abs_rel_skip", 0, 0, "skip=1");
        }

        if (g_api.pMakeAbsSd2 && pSd && sdLen <= 256) {
            BYTE copy[256]; memcpy(copy, pSd, sdLen);
            DWORD csz = sizeof(copy);
            BOOL m2 = g_api.pMakeAbsSd2(copy, &csz);
            sf_log_step(cfg, P, 0, step++, "make_abs_sd2", m2 ? 1 : 0, 0, "v=%d",
                        m2 ? (IsValidSecurityDescriptor(copy) ? 1 : 0) : 0);
        } else {
            sf_log_step(cfg, P, 0, step++, "make_abs_sd2_skip", 0, 0, "skip=1");
        }

        /* 2c. AccessCheck / AccessCheckByType / AccessCheckByTypeResultList / PrivilegeCheck */
        if (pSd && hImpTok) {
            GENERIC_MAPPING gm = { 1u, 2u, 4u, 7u };
            PRIVILEGE_SET ps; DWORD psLen = sizeof(ps);
            DWORD granted = 0; BOOL status = FALSE;
            sf_gle_arm();
            BOOL ac_r = AccessCheck(pSd, hImpTok, 0x1u, &gm, &ps, &psLen, &granted, &status);
            gle = sf_gle_read();
            sf_log_step(cfg, P, 0, step++, "ac_allow", ac_r ? 1 : 0, gle, "st=%d,g=%lx",
                        status ? 1 : 0, (unsigned long)granted);

            psLen = sizeof(ps); granted = 0; status = FALSE;
            sf_gle_arm();
            BOOL ac_d = AccessCheck(pSd, hImpTok, 0x2u, &gm, &ps, &psLen, &granted, &status);
            gle = sf_gle_read();
            sf_log_step(cfg, P, 0, step++, "ac_deny", ac_d ? 1 : 0, gle, "st=%d,g=%lx",
                        status ? 1 : 0, (unsigned long)granted);

            psLen = sizeof(ps); granted = 0; status = FALSE;
            sf_gle_arm();
            BOOL abt = AccessCheckByType(pSd, NULL, hImpTok, 0x1u, NULL, 0, &gm, &ps, &psLen, &granted, &status);
            gle = sf_gle_read();
            sf_log_step(cfg, P, 0, step++, "ac_bytype", abt ? 1 : 0, gle, "st=%d,g=%lx",
                        status ? 1 : 0, (unsigned long)granted);

            psLen = sizeof(ps);
            GUID objGuid = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };
            OBJECT_TYPE_LIST otl = { ACCESS_OBJECT_GUID, 0, &objGuid };
            DWORD gr_list[1] = { 0 }, st_list[1] = { 99 };
            sf_gle_arm();
            BOOL abrl = AccessCheckByTypeResultList(pSd, NULL, hImpTok, 0x1u, &otl, 1, &gm, &ps, &psLen, gr_list, st_list);
            gle = sf_gle_read();
            sf_log_step(cfg, P, 0, step++, "ac_bytype_rl", abrl ? 1 : 0, gle, "st=%lu,g=%lx",
                        (unsigned long)st_list[0], (unsigned long)gr_list[0]);

            PRIVILEGE_SET chk; memset(&chk, 0, sizeof(chk));
            chk.PrivilegeCount = 1; chk.Control = PRIVILEGE_SET_ALL_NECESSARY;
            chk.Privilege[0].Luid.LowPart = 0x7FFFu;
            BOOL priv_res = TRUE;
            sf_gle_arm();
            BOOL pc = PrivilegeCheck(hImpTok, &chk, &priv_res);
            gle = sf_gle_read();
            sf_log_step(cfg, P, 0, step++, "priv_check", pc ? 1 : 0, gle, "r=%d", priv_res ? 1 : 0);
        } else {
            for (int i = 0; i < 5; i++) sf_log_step(cfg, P, 0, step++, "ac_skip", 0, 0, "skip=1");
        }

        if (pSd) LocalFree(pSd);
    }

    /* 2d. ACL API: SetEntriesInAclW / GetExplicitEntriesFromAclW / BuildExplicitAccessWithNameW /
     *     GetEffectiveRightsFromAclW / GetAuditedPermissionsFromAclW */
    {
        PSID wdSid = NULL;
        ConvertStringSidToSidW(L"S-1-1-0", &wdSid);
        EXPLICIT_ACCESS_W ea;
        memset(&ea, 0, sizeof(ea));
        BuildExplicitAccessWithNameW(&ea, (LPWSTR)L"EVERYONE", GENERIC_READ, GRANT_ACCESS, NO_INHERITANCE);
        if (wdSid) {
            ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
            ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
            ea.Trustee.ptstrName = (LPWSTR)wdSid;
        }
        PACL pAcl = NULL;
        DWORD r1 = SetEntriesInAclW(1, &ea, NULL, &pAcl);
        ULONG nExp = 0; PEXPLICIT_ACCESS_W pExp = NULL;
        DWORD r2 = (r1 == ERROR_SUCCESS && pAcl) ? GetExplicitEntriesFromAclW(pAcl, &nExp, &pExp) : ERROR_INVALID_PARAMETER;
        ACCESS_MASK eff = 0, aud_s = 0, aud_f = 0;
        DWORD r3 = (r1 == ERROR_SUCCESS && pAcl) ? GetEffectiveRightsFromAclW(pAcl, &ea.Trustee, &eff) : ERROR_INVALID_PARAMETER;
        DWORD r4 = (r1 == ERROR_SUCCESS && pAcl) ? GetAuditedPermissionsFromAclW(pAcl, &ea.Trustee, &aud_s, &aud_f) : ERROR_INVALID_PARAMETER;
        if (pExp) LocalFree(pExp);
        if (pAcl) LocalFree(pAcl);
        if (wdSid) LocalFree(wdSid);
        sf_log_step(cfg, P, 0, step++, "aclapi_flow", (int64_t)r1, 0, "ge=%lu,n=%lu,ef=%lu,au=%lu",
                    (unsigned long)r2, (unsigned long)nExp, (unsigned long)r3, (unsigned long)r4);
    }

    /* 2e. GetSecurityInfo / SetSecurityInfo on temp event handle & temp file + PrivateObjectSecurity */
    {
        HANDLE hEv = CreateEventW(NULL, TRUE, FALSE, NULL);
        PSID wdSid = NULL; ConvertStringSidToSidW(L"S-1-1-0", &wdSid);
        BYTE aclBuf[128];
        PACL dacl = (PACL)aclBuf;
        InitializeAcl(dacl, sizeof(aclBuf), ACL_REVISION);
        if (wdSid) AddAccessAllowedAce(dacl, ACL_REVISION, EVENT_ALL_ACCESS, wdSid);

        DWORD s1 = hEv ? SetSecurityInfo(hEv, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, dacl, NULL) : ERROR_INVALID_HANDLE;
        PACL gotDacl = NULL; PSECURITY_DESCRIPTOR gotSd = NULL;
        DWORD g1 = hEv ? GetSecurityInfo(hEv, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &gotDacl, NULL, &gotSd) : ERROR_INVALID_HANDLE;
        ACL_SIZE_INFORMATION asi; memset(&asi, 0, sizeof(asi));
        BOOL ai = (g1 == ERROR_SUCCESS && gotDacl) ? GetAclInformation(gotDacl, &asi, sizeof(asi), AclSizeInformation) : FALSE;
        if (gotSd) LocalFree(gotSd);
        if (hEv) CloseHandle(hEv);
        sf_log_step(cfg, P, 0, step++, "secinfo_event", (int64_t)s1, 0, "g=%lu,aces=%lu",
                    (unsigned long)g1, (unsigned long)(ai ? asi.AceCount : 0u));

        if (sec_file) {
            HANDLE hf = CreateFileW(sec_file, READ_CONTROL | WRITE_DAC, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            BYTE faclBuf[128]; PACL fdacl = (PACL)faclBuf;
            InitializeAcl(fdacl, sizeof(faclBuf), ACL_REVISION);
            if (wdSid) AddAccessAllowedAce(fdacl, ACL_REVISION, FILE_ALL_ACCESS, wdSid);
            DWORD sf1 = (hf != INVALID_HANDLE_VALUE)
                ? SetSecurityInfo(hf, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, fdacl, NULL)
                : ERROR_INVALID_HANDLE;
            PSECURITY_DESCRIPTOR fsd = NULL; PACL fg = NULL;
            DWORD gf1 = (hf != INVALID_HANDLE_VALUE)
                ? GetSecurityInfo(hf, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &fg, NULL, &fsd)
                : ERROR_INVALID_HANDLE;
            if (fsd) LocalFree(fsd);
            if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
            sf_log_step(cfg, P, 0, step++, "secinfo_file", (int64_t)sf1, 0, "g=%lu,has=%d",
                        (unsigned long)gf1, fg ? 1 : 0);
        } else {
            sf_log_step(cfg, P, 0, step++, "secinfo_file_skip", 0, 0, "skip=1");
        }

        /* PrivateObjectSecurity */
        GENERIC_MAPPING gm = { 1u, 2u, 4u, 7u };
        PSECURITY_DESCRIPTOR pObj = NULL;
        sf_gle_arm();
        BOOL cpo = hImpTok ? CreatePrivateObjectSecurity(NULL, NULL, &pObj, FALSE, hImpTok, &gm) : FALSE;
        gle = sf_gle_read();
        BYTE qbuf[256]; DWORD qneed = 0;
        BOOL gpo = (cpo && pObj) ? GetPrivateObjectSecurity(pObj, DACL_SECURITY_INFORMATION, qbuf, sizeof(qbuf), &qneed) : FALSE;
        BOOL dpo = pObj ? DestroyPrivateObjectSecurity(&pObj) : FALSE;
        sf_log_step(cfg, P, 0, step++, "priv_obj_sec", cpo ? 1 : 0, gle, "g=%d,d=%d", gpo ? 1 : 0, dpo ? 1 : 0);

        if (wdSid) LocalFree(wdSid);
    }
}

static void sec_acl_stage2(sf_config_t *cfg, HANDLE hImpTok) {
    const char *P = "sec_acl";
    static const WCHAR *const kSids[3] = { L"S-1-1-0", L"S-1-5-32-545", L"S-1-5-18" };
    PSID sids[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) ConvertStringSidToSidW(kSids[i], &sids[i]);

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        cfg->total_seeds++;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x5ECAC102ULL);

        PACL acls[4] = { NULL, NULL, NULL, NULL };
        PSECURITY_DESCRIPTOR sds[4] = { NULL, NULL, NULL, NULL };
        HANDLE evs[2] = { NULL, NULL };

        for (uint32_t step = 0; step < cfg->steps; step++) {
            uint32_t op = sf_rng_u32(&r) % 6u;
            sf_set_ctx(cfg, P, seed, step, "sec_s2");

            if (op == 0) {
                uint32_t idx = sf_rng_u32(&r) & 3u;
                uint32_t sid_i = sf_rng_u32(&r) % 3u;
                ACCESS_MODE mode = (sf_rng_u32(&r) & 1u) ? GRANT_ACCESS : DENY_ACCESS;
                DWORD mask = 1u << (sf_rng_u32(&r) & 3u);
                EXPLICIT_ACCESS_W ea; memset(&ea, 0, sizeof(ea));
                ea.grfAccessPermissions = mask;
                ea.grfAccessMode = mode;
                ea.grfInheritance = NO_INHERITANCE;
                ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
                ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
                ea.Trustee.ptstrName = (LPWSTR)sids[sid_i];
                PACL next = NULL;
                DWORD rc = SetEntriesInAclW(1, &ea, acls[idx], &next);
                if (rc == ERROR_SUCCESS && next) {
                    if (acls[idx]) LocalFree(acls[idx]);
                    acls[idx] = next;
                }
                ACL_SIZE_INFORMATION asi; memset(&asi, 0, sizeof(asi));
                BOOL ok = acls[idx] ? GetAclInformation(acls[idx], &asi, sizeof(asi), AclSizeInformation) : FALSE;
                sf_log_step(cfg, P, seed, step, "acl_set_entry", (int64_t)rc, 0, "aces=%lu",
                            (unsigned long)(ok ? asi.AceCount : 0u));
            } else if (op == 1) {
                uint32_t idx = sf_rng_u32(&r) & 3u;
                if (acls[idx]) {
                    ULONG cnt = 0; PEXPLICIT_ACCESS_W arr = NULL;
                    DWORD rc = GetExplicitEntriesFromAclW(acls[idx], &cnt, &arr);
                    if (arr) LocalFree(arr);
                    sf_log_step(cfg, P, seed, step, "acl_get_entries", (int64_t)rc, 0, "n=%lu", (unsigned long)cnt);
                } else {
                    sf_log_step(cfg, P, seed, step, "acl_get_empty", 0, 0, "");
                }
            } else if (op == 2) {
                uint32_t aidx = sf_rng_u32(&r) & 3u;
                uint32_t sidx = sf_rng_u32(&r) & 3u;
                SECURITY_DESCRIPTOR absSd;
                InitializeSecurityDescriptor(&absSd, SECURITY_DESCRIPTOR_REVISION);
                SetSecurityDescriptorOwner(&absSd, sids[2], FALSE);
                SetSecurityDescriptorGroup(&absSd, sids[2], FALSE);
                SetSecurityDescriptorDacl(&absSd, TRUE, acls[aidx], FALSE);
                DWORD need = 0;
                MakeSelfRelativeSD(&absSd, NULL, &need);
                PSECURITY_DESCRIPTOR nsd = (need > 0 && need < 4096) ? (PSECURITY_DESCRIPTOR)LocalAlloc(LPTR, need) : NULL;
                BOOL ok = nsd ? MakeSelfRelativeSD(&absSd, nsd, &need) : FALSE;
                if (ok) {
                    if (sds[sidx]) LocalFree(sds[sidx]);
                    sds[sidx] = nsd;
                } else if (nsd) {
                    LocalFree(nsd);
                }
                sf_log_step(cfg, P, seed, step, "sd_make_rel", ok ? 1 : 0, 0, "l=%lu", (unsigned long)(ok ? need : 0u));
            } else if (op == 3) {
                uint32_t sidx = sf_rng_u32(&r) & 3u;
                DWORD want = 1u << (sf_rng_u32(&r) & 3u);
                if (sds[sidx] && hImpTok) {
                    GENERIC_MAPPING gm = { 1u, 2u, 4u, 15u };
                    PRIVILEGE_SET ps; DWORD psl = sizeof(ps), gr = 0; BOOL st = FALSE;
                    BOOL ok = AccessCheck(sds[sidx], hImpTok, want, &gm, &ps, &psl, &gr, &st);
                    sf_log_step(cfg, P, seed, step, "sd_access_chk", ok ? 1 : 0, 0, "st=%d,g=%lx",
                                st ? 1 : 0, (unsigned long)gr);
                } else {
                    sf_log_step(cfg, P, seed, step, "sd_access_empty", 0, 0, "");
                }
            } else if (op == 4) {
                uint32_t sidx = sf_rng_u32(&r) & 3u;
                if (sds[sidx]) {
                    LPWSTR str = NULL;
                    BOOL ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
                        sds[sidx], SDDL_REVISION_1,
                        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &str, NULL);
                    PSECURITY_DESCRIPTOR rt = NULL; ULONG rtl = 0;
                    BOOL ok2 = (ok && str) ? ConvertStringSecurityDescriptorToSecurityDescriptorW(str, SDDL_REVISION_1, &rt, &rtl) : FALSE;
                    if (str) LocalFree(str);
                    if (rt) LocalFree(rt);
                    sf_log_step(cfg, P, seed, step, "sd_sddl_rt", (ok && ok2) ? 1 : 0, 0, "l=%lu",
                                (unsigned long)(ok2 ? rtl : 0u));
                } else {
                    sf_log_step(cfg, P, seed, step, "sd_sddl_empty", 0, 0, "");
                }
            } else {
                uint32_t eidx = sf_rng_u32(&r) & 1u;
                uint32_t aidx = sf_rng_u32(&r) & 3u;
                if (!evs[eidx]) evs[eidx] = CreateEventW(NULL, TRUE, FALSE, NULL);
                if (evs[eidx] && acls[aidx]) {
                    DWORD rc = SetSecurityInfo(evs[eidx], SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                                               NULL, NULL, acls[aidx], NULL);
                    PSECURITY_DESCRIPTOR gsd = NULL; PACL gd = NULL;
                    DWORD rc2 = GetSecurityInfo(evs[eidx], SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                                                NULL, NULL, &gd, NULL, &gsd);
                    if (gsd) LocalFree(gsd);
                    sf_log_step(cfg, P, seed, step, "ev_secinfo", (int64_t)rc, 0, "g=%lu", (unsigned long)rc2);
                } else {
                    if (evs[eidx]) { CloseHandle(evs[eidx]); evs[eidx] = NULL; }
                    sf_log_step(cfg, P, seed, step, "ev_sec_close", 1, 0, "");
                }
            }
        }

        for (int i = 0; i < 4; i++) {
            if (acls[i]) LocalFree(acls[i]);
            if (sds[i]) LocalFree(sds[i]);
        }
        for (int i = 0; i < 2; i++) if (evs[i]) CloseHandle(evs[i]);
    }

    for (int i = 0; i < 3; i++) if (sids[i]) LocalFree(sids[i]);
}

static void sec_acl_stage3a(sf_config_t *cfg) {
    const char *P = "sec_acl";
    /* Build a valid deterministic self-relative SD seed blob once */
    PSECURITY_DESCRIPTOR seedSd = NULL;
    ULONG seedSdLen = 0;
    ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"O:SYG:SYD:(A;;GRGW;;;WD)", SDDL_REVISION_1, &seedSd, &seedSdLen);
    if (!seedSd || seedSdLen > 200) {
        if (seedSd) LocalFree(seedSd);
        return;
    }

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A220002ULL);
        uint32_t step = 5000;

        /* Mutated self-relative SD blob (zero-padded tail + clamped length) */
        BYTE sdBuf[256];
        memset(sdBuf, 0, sizeof(sdBuf));
        memcpy(sdBuf, seedSd, seedSdLen);
        size_t len = sf_mutate_blob(&r, sdBuf, seedSdLen, 224);
        memset(sdBuf + len, 0, sizeof(sdBuf) - len);

        volatile BOOL v1 = 0, v2 = 0, s2s = 0;
        volatile DWORD exc = 0;
        SF_TRY {
            if (g_api.pValidRelSd)
                v1 = g_api.pValidRelSd(sdBuf, (ULONG)len, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION);
            if (v1) {
                v2 = IsValidSecurityDescriptor(sdBuf);
                if (v2) {
                    LPWSTR str = NULL;
                    s2s = ConvertSecurityDescriptorToStringSecurityDescriptorW(
                        sdBuf, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &str, NULL);
                    if (str) LocalFree(str);
                }
            }
        } SF_CATCH(exc) {
            v1 = 0; v2 = 0; s2s = 0;
        } SF_TRY_END;
        sf_log_step(cfg, P, seed, step++, "mut_rel_sd", v1 ? 1 : 0, 0, "l=%u,v2=%d,s=%d,seh=%08lx",
                    (unsigned)len, v2 ? 1 : 0, s2s ? 1 : 0, (unsigned long)exc);

        /* Mutated ACL blob (clamp AclSize <= sizeof(aclBuf) to prevent stack OOB reads) */
        BYTE aclBuf[128];
        memset(aclBuf, 0, sizeof(aclBuf));
        InitializeAcl((PACL)aclBuf, 64, ACL_REVISION);
        PSID wd = NULL; ConvertStringSidToSidW(L"S-1-1-0", &wd);
        if (wd) { AddAccessAllowedAce((PACL)aclBuf, ACL_REVISION, 0x1u, wd); LocalFree(wd); }
        size_t alen = sf_mutate_blob(&r, aclBuf, 64, 96);
        memset(aclBuf + alen, 0, sizeof(aclBuf) - alen);
        if (((PACL)aclBuf)->AclSize > sizeof(aclBuf))
            ((PACL)aclBuf)->AclSize = (WORD)sizeof(aclBuf);
        volatile BOOL av = 0; volatile DWORD aex = 0;
        SF_TRY { av = IsValidAcl((PACL)aclBuf); } SF_CATCH(aex) { av = 0; } SF_TRY_END;
        sf_log_step(cfg, P, seed, step++, "mut_acl", av ? 1 : 0, 0, "l=%u,seh=%08lx",
                    (unsigned)alen, (unsigned long)aex);

        /* Mutated SDDL string (always NUL-terminated) */
        BYTE sraw[80];
        memcpy(sraw, "O:SYG:SYD:(A;;GRGW;;;WD)", 24);
        size_t slen = sf_mutate_blob(&r, sraw, 24, 64);
        WCHAR wsddl[80];
        for (size_t i = 0; i < slen && i < 79; i++) wsddl[i] = (WCHAR)(sraw[i] ? (sraw[i] & 0x7Fu) : ' ');
        wsddl[slen < 79 ? slen : 79] = 0;
        PSECURITY_DESCRIPTOR volatile msd = NULL; ULONG mlen = 0;
        volatile BOOL mok = 0; volatile DWORD sexc = 0;
        SF_TRY {
            PSECURITY_DESCRIPTOR lmsd = NULL;
            mok = ConvertStringSecurityDescriptorToSecurityDescriptorW(wsddl, SDDL_REVISION_1, &lmsd, &mlen);
            msd = lmsd;
        } SF_CATCH(sexc) { mok = 0; } SF_TRY_END;
        if (msd) LocalFree(msd);
        sf_log_step(cfg, P, seed, step++, "mut_sddl", mok ? 1 : 0, 0, "l=%u,seh=%08lx",
                    (unsigned)slen, (unsigned long)sexc);
    }

    LocalFree(seedSd);
}

static DWORD WINAPI sec_mt_worker(LPVOID arg) {
    P8MtCtx *c = (P8MtCtx *)arg;
    PSID wd = NULL;
    ConvertStringSidToSidW(L"S-1-1-0", &wd);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        PSECURITY_DESCRIPTOR sd = NULL; ULONG sl = 0;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:SYG:SYD:(A;;GR;;;WD)", SDDL_REVISION_1, &sd, &sl) && sd) {
            LPWSTR str = NULL;
            if (ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &str, NULL) && str)
                LocalFree(str);
            LocalFree(sd);
        }
        if (wd) {
            EXPLICIT_ACCESS_W ea; memset(&ea, 0, sizeof(ea));
            ea.grfAccessPermissions = GENERIC_READ;
            ea.grfAccessMode = GRANT_ACCESS;
            ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
            ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
            ea.Trustee.ptstrName = (LPWSTR)wd;
            PACL acl = NULL;
            if (SetEntriesInAclW(1, &ea, NULL, &acl) == ERROR_SUCCESS && acl) {
                HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                if (ev) {
                    SetSecurityInfo(ev, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL);
                    PSECURITY_DESCRIPTOR gsd = NULL;
                    if (GetSecurityInfo(ev, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &gsd) == ERROR_SUCCESS && gsd)
                        LocalFree(gsd);
                    CloseHandle(ev);
                }
                LocalFree(acl);
            }
        }
        InterlockedIncrement(&c->iters);
    }
    if (wd) LocalFree(wd);
    return 0;
}

static void sec_acl_stage3b(sf_config_t *cfg) {
    const char *P = "sec_acl";
    sf_set_ctx(cfg, P, 0, 9999, "mt_stress");
    P8MtCtx ctx = { 0, 0 };
    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, sec_mt_worker, &ctx, 0, NULL);
    Sleep(120);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) if (th[i]) { WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]); }
    sf_log_step(cfg, P, 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* ============================================================================
 * POOL 3: crypt_asn (crypt_asn1, crypt_chain, crypt_cmsg_*, crypt_msg,
 *                    crypt_message, crypt_keys, cryptdlg, cryptxml,
 *                    dssenh, msasn1, mssign32)
 * ============================================================================ */

/* MSASN1 test PDU callbacks */
typedef struct {
    ASN1int32_t       num;
    ASN1octetstring_t bytes;
} P8Asn1Pdu;

static ASN1int32_t WINAPI p8_asn1_enc_pdu(ASN1encoding_t enc, ASN1uint32_t tag, void *data) {
    P8Asn1Pdu *p = (P8Asn1Pdu *)data;
    ASN1uint32_t off = 0;
    if (!g_api.pAsn1EncExpTag(enc, tag ? tag : 0x10u, &off)) return 0;
    if (!g_api.pAsn1EncS32(enc, 0x02u, p->num)) return 0;
    if (!g_api.pAsn1EncOct(enc, 0x04u, p->bytes.length, p->bytes.value)) return 0;
    return g_api.pAsn1EncEoc(enc, off);
}

static ASN1int32_t WINAPI p8_asn1_dec_pdu(ASN1decoding_t dec, ASN1uint32_t tag, void *data) {
    P8Asn1Pdu *p = (P8Asn1Pdu *)data;
    ASN1decoding_t dd = NULL;
    ASN1octet_t *di = NULL;
    if (!g_api.pAsn1DecExpTag(dec, tag ? tag : 0x10u, &dd, &di)) return 0;
    if (!g_api.pAsn1DecS32(dd, 0x02u, &p->num)) return 0;
    if (!g_api.pAsn1DecOct(dd, 0x04u, &p->bytes)) return 0;
    return g_api.pAsn1DecEoc(dec, dd, di);
}

static void WINAPI p8_asn1_free_pdu(void *data) {
    P8Asn1Pdu *p = (P8Asn1Pdu *)data;
    if (g_api.pAsn1OctFree) g_api.pAsn1OctFree(&p->bytes);
}

static ASN1module_t make_asn1_module(void) {
    if (!g_api.pAsn1CreateMod) return NULL;
    static const ASN1GenericFun_t enc_tbl[1] = { (ASN1GenericFun_t)(void *)p8_asn1_enc_pdu };
    static const ASN1GenericFun_t dec_tbl[1] = { (ASN1GenericFun_t)(void *)p8_asn1_dec_pdu };
    static const ASN1FreeFun_t    free_tbl[1] = { p8_asn1_free_pdu };
    static const ASN1uint32_t     sz_tbl[1] = { (ASN1uint32_t)sizeof(P8Asn1Pdu) };
    return g_api.pAsn1CreateMod(0x00010000u, ASN1_BER_RULE_DER, 0, 1,
                                enc_tbl, dec_tbl, free_tbl, sz_tbl, 0x50385234u);
}

/* CryptXML callbacks */
typedef struct { const BYTE *data; ULONG len; ULONG pos; } P8XmlReadSt;
static HRESULT WINAPI p8_xml_dp_read(void *st, BYTE *buf, ULONG cb, ULONG *pcbRead) {
    P8XmlReadSt *s = (P8XmlReadSt *)st;
    if (!s || !pcbRead) return E_INVALIDARG;
    ULONG rem = (s->pos < s->len) ? (s->len - s->pos) : 0;
    ULONG take = (cb < rem) ? cb : rem;
    if (take > 0) { memcpy(buf, s->data + s->pos, take); s->pos += take; }
    *pcbRead = take;
    return S_OK;
}

typedef struct { BYTE buf[2048]; ULONG len; } P8XmlWriteSt;
static HRESULT WINAPI p8_xml_write_cb(void *st, const BYTE *pb, ULONG cb) {
    P8XmlWriteSt *w = (P8XmlWriteSt *)st;
    if (!w) return E_INVALIDARG;
    ULONG take = (w->len + cb <= sizeof(w->buf)) ? cb : (sizeof(w->buf) - w->len);
    if (take > 0) { memcpy(w->buf + w->len, pb, take); w->len += take; }
    return S_OK;
}

static const char kXmlDsigSeed[] =
    "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"
    "<SignedInfo>"
    "<CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/>"
    "<SignatureMethod Algorithm=\"http://www.w3.org/2000/09/xmldsig#hmac-sha1\"/>"
    "<Reference URI=\"#obj1\">"
    "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>"
    "<DigestValue>47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=</DigestValue>"
    "</Reference></SignedInfo>"
    "<SignatureValue>AAAAAAAAAAAAAAAAAAAAAAAAAAA=</SignatureValue>"
    "<Object Id=\"obj1\">hello</Object></Signature>";

static void crypt_asn_stage1(sf_config_t *cfg, PCCERT_CONTEXT cert) {
    const char *P = "crypt_asn";
    uint32_t step = 0;
    DWORD gle;
    volatile DWORD exc;

    /* 3a. crypt_asn1: CryptEncodeObjectEx / CryptDecodeObjectEx / CryptFindOIDInfo / CertStrToNameW */
    {
        CERT_BASIC_CONSTRAINTS2_INFO bc = { TRUE, TRUE, 2 };
        BYTE *der = NULL; DWORD derLen = 0;
        sf_gle_arm();
        BOOL e1 = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc,
                                      CRYPT_ENCODE_ALLOC_FLAG, NULL, &der, &derLen);
        gle = sf_gle_read();
        uint64_t dh = (e1 && der) ? sf_hash_bytes(der, derLen) : 0;
        sf_log_step(cfg, P, 0, step++, "asn1_enc_bc2", e1 ? 1 : 0, gle, "l=%lu,h=%016llx",
                    (unsigned long)derLen, (unsigned long long)dh);

        CERT_BASIC_CONSTRAINTS2_INFO *dec = NULL; DWORD decLen = 0;
        sf_gle_arm();
        BOOL d1 = (e1 && der) ? CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2,
                                                    der, derLen, CRYPT_DECODE_ALLOC_FLAG, NULL, &dec, &decLen) : FALSE;
        gle = sf_gle_read();
        int eq = (d1 && dec && dec->fCA == TRUE && dec->fPathLenConstraint == TRUE && dec->dwPathLenConstraint == 2) ? 1 : 0;
        if (dec) LocalFree(dec);
        if (der) LocalFree(der);
        sf_log_step(cfg, P, 0, step++, "asn1_dec_bc2", d1 ? 1 : 0, gle, "eq=%d", eq);

        /* CryptBinaryToStringW / CryptStringToBinaryW (crypt_msg) */
        static const BYTE kBin[16] = { 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15 };
        WCHAR b64[64]; DWORD b64Len = 64;
        BOOL bt = CryptBinaryToStringW(kBin, sizeof(kBin), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, b64, &b64Len);
        BYTE back[32]; DWORD backLen = sizeof(back);
        BOOL st = bt ? CryptStringToBinaryW(b64, 0, CRYPT_STRING_BASE64, back, &backLen, NULL, NULL) : FALSE;
        sf_log_step(cfg, P, 0, step++, "bin_b64_rt", (bt && st && backLen == 16 && memcmp(back, kBin, 16) == 0) ? 1 : 0,
                    0, "h=%016llx", (unsigned long long)(bt ? sf_hash_bytes(b64, b64Len * sizeof(WCHAR)) : 0ULL));

        PCCRYPT_OID_INFO oi = CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, (void *)szOID_NIST_sha256, 0);
        WCHAR dnOut[128]; BYTE dnDer[128]; DWORD dnDerLen = sizeof(dnDer);
        BOOL s2n = CertStrToNameW(X509_ASN_ENCODING, L"CN=P8R4,O=Titania", CERT_X500_NAME_STR, NULL, dnDer, &dnDerLen, NULL);
        CERT_NAME_BLOB nb = { dnDerLen, dnDer };
        DWORD n2s = s2n ? CertNameToStrW(X509_ASN_ENCODING, &nb, CERT_X500_NAME_STR, dnOut, 128) : 0;
        sf_log_step(cfg, P, 0, step++, "oid_dn_rt", (oi != NULL && s2n && n2s > 1) ? 1 : 0, 0,
                    "h=%016llx", (unsigned long long)(s2n ? sf_hash_bytes(dnDer, dnDerLen) : 0ULL));
    }

    /* 3b. crypt_chain: CertCreateCertificateChainEngine / CertGetCertificateChain / VerifyPolicy */
    if (cert) {
        CERT_CHAIN_ENGINE_CONFIG ecfg; memset(&ecfg, 0, sizeof(ecfg)); ecfg.cbSize = sizeof(ecfg);
        HCERTCHAINENGINE hEng = NULL;
        BOOL ce = CertCreateCertificateChainEngine(&ecfg, &hEng);
        CERT_CHAIN_PARA cpara; memset(&cpara, 0, sizeof(cpara)); cpara.cbSize = sizeof(cpara);
        PCCERT_CHAIN_CONTEXT chain = NULL;
        sf_gle_arm();
        BOOL gc = CertGetCertificateChain(hEng, cert, NULL, NULL, &cpara,
                                          CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, NULL, &chain);
        gle = sf_gle_read();
        PCCERT_CHAIN_CONTEXT dup = chain ? CertDuplicateCertificateChain(chain) : NULL;
        CERT_CHAIN_POLICY_PARA ppara; memset(&ppara, 0, sizeof(ppara)); ppara.cbSize = sizeof(ppara);
        CERT_CHAIN_POLICY_STATUS pstat; memset(&pstat, 0, sizeof(pstat)); pstat.cbSize = sizeof(pstat);
        BOOL vp = chain ? CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_BASE, chain, &ppara, &pstat) : FALSE;
        if (dup) CertFreeCertificateChain(dup);
        if (chain) CertFreeCertificateChain(chain);
        if (hEng) CertFreeCertificateChainEngine(hEng);
        sf_log_step(cfg, P, 0, step++, "cert_chain_self", (ce && gc && vp) ? 1 : 0, gle,
                    "err=%lx", (unsigned long)pstat.dwError);
    } else {
        sf_log_step(cfg, P, 0, step++, "cert_chain_skip", 0, 0, "skip=1");
    }

    /* 3c. crypt_cmsg_encode / param: CMSG_DATA + CMSG_HASHED encode -> decode roundtrip */
    {
        static const BYTE kPayload[] = "TitaniaP8R4CmsgPayload";
        DWORD calcLen = CryptMsgCalculateEncodedLength(PKCS_7_ASN_ENCODING, 0, CMSG_DATA, NULL, NULL, sizeof(kPayload) - 1);
        HCRYPTMSG hEnc = CryptMsgOpenToEncode(PKCS_7_ASN_ENCODING, 0, CMSG_DATA, NULL, NULL, NULL);
        BOOL u1 = hEnc ? CryptMsgUpdate(hEnc, kPayload, sizeof(kPayload) - 1, TRUE) : FALSE;
        BYTE cms[256]; DWORD cmsLen = sizeof(cms);
        BOOL gp = (hEnc && u1) ? CryptMsgGetParam(hEnc, CMSG_CONTENT_PARAM, 0, cms, &cmsLen) : FALSE;
        HCRYPTMSG hDup = hEnc ? CryptMsgDuplicate(hEnc) : NULL;
        if (hDup) CryptMsgClose(hDup);
        if (hEnc) CryptMsgClose(hEnc);

        HCRYPTMSG hDec = gp ? CryptMsgOpenToDecode(PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, NULL) : NULL;
        BOOL u2 = hDec ? CryptMsgUpdate(hDec, cms, cmsLen, TRUE) : FALSE;
        BYTE decOut[64]; DWORD decOutLen = sizeof(decOut);
        BOOL gp2 = (hDec && u2) ? CryptMsgGetParam(hDec, CMSG_CONTENT_PARAM, 0, decOut, &decOutLen) : FALSE;
        DWORD mtype = 0, mtypeLen = sizeof(mtype);
        BOOL gp3 = (hDec && u2) ? CryptMsgGetParam(hDec, CMSG_TYPE_PARAM, 0, &mtype, &mtypeLen) : FALSE;
        if (hDec) CryptMsgClose(hDec);

        sf_log_step(cfg, P, 0, step++, "cmsg_data_rt", (gp && gp2 && gp3) ? 1 : 0, 0,
                    "cl=%lu,ty=%lu,eq=%d,h=%016llx",
                    (unsigned long)calcLen, (unsigned long)mtype,
                    (gp2 && decOutLen == sizeof(kPayload) - 1 && memcmp(decOut, kPayload, decOutLen) == 0) ? 1 : 0,
                    (unsigned long long)(gp ? sf_hash_bytes(cms, cmsLen) : 0ULL));
    }

    /* 3d. crypt_message: CryptHashMessage / CryptVerifyMessageHash + CryptSignMessage / Verify */
    {
        static const BYTE kMsg[] = "TitaniaP8R4HashSignMsg";
        const BYTE *rgpb[1] = { kMsg };
        DWORD rgcb[1] = { (DWORD)(sizeof(kMsg) - 1) };
        CRYPT_HASH_MESSAGE_PARA hp; memset(&hp, 0, sizeof(hp));
        hp.cbSize = sizeof(hp);
        hp.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
        hp.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
        BYTE hblob[256]; DWORD hblen = sizeof(hblob);
        BOOL hm = CryptHashMessage(&hp, FALSE, 1, rgpb, rgcb, hblob, &hblen, NULL, NULL);
        BYTE dec[64]; DWORD decLen = sizeof(dec);
        BOOL vh = hm ? CryptVerifyMessageHash(&hp, hblob, hblen, dec, &decLen, NULL, NULL) : FALSE;
        sf_log_step(cfg, P, 0, step++, "msg_hash_rt", (hm && vh) ? 1 : 0, 0, "eq=%d,h=%016llx",
                    (vh && decLen == rgcb[0] && memcmp(dec, kMsg, decLen) == 0) ? 1 : 0,
                    (unsigned long long)(hm ? sf_hash_bytes(hblob, hblen) : 0ULL));

        if (cert) {
            CRYPT_SIGN_MESSAGE_PARA sp; memset(&sp, 0, sizeof(sp));
            sp.cbSize = sizeof(sp);
            sp.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
            sp.pSigningCert = cert;
            sp.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
            sp.cMsgCert = 1; sp.rgpMsgCert = &cert;
            DWORD sblen = 0;
            BOOL s1 = CryptSignMessage(&sp, FALSE, 1, rgpb, rgcb, NULL, &sblen);
            BYTE *sblob = (s1 && sblen > 0 && sblen < 16384) ? (BYTE *)malloc(sblen) : NULL;
            BOOL s2 = sblob ? CryptSignMessage(&sp, FALSE, 1, rgpb, rgcb, sblob, &sblen) : FALSE;
            CRYPT_VERIFY_MESSAGE_PARA vp; memset(&vp, 0, sizeof(vp));
            vp.cbSize = sizeof(vp);
            vp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
            BYTE vout[64]; DWORD voutLen = sizeof(vout);
            PCCERT_CONTEXT signer = NULL;
            BOOL v1 = s2 ? CryptVerifyMessageSignature(&vp, 0, sblob, sblen, vout, &voutLen, &signer) : FALSE;
            if (signer) CertFreeCertificateContext(signer);
            if (sblob) free(sblob);
            sf_log_step(cfg, P, 0, step++, "msg_sign_rt", (s2 && v1) ? 1 : 0, 0, "eq=%d",
                        (v1 && voutLen == rgcb[0] && memcmp(vout, kMsg, voutLen) == 0) ? 1 : 0);

            /* CryptEncryptMessage / CryptDecryptMessage boundary + roundtrip */
            HCERTSTORE hStore = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
            if (hStore) CertAddCertificateContextToStore(hStore, cert, CERT_STORE_ADD_ALWAYS, NULL);
            CRYPT_ENCRYPT_MESSAGE_PARA ep; memset(&ep, 0, sizeof(ep));
            ep.cbSize = sizeof(ep);
            ep.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
            ep.ContentEncryptionAlgorithm.pszObjId = (LPSTR)szOID_NIST_AES128_CBC;
            DWORD eblen = 0;
            BOOL e1 = CryptEncryptMessage(&ep, 1, &cert, kMsg, rgcb[0], NULL, &eblen);
            BYTE *eblob = (e1 && eblen > 0 && eblen < 16384) ? (BYTE *)malloc(eblen) : NULL;
            BOOL e2 = eblob ? CryptEncryptMessage(&ep, 1, &cert, kMsg, rgcb[0], eblob, &eblen) : FALSE;
            CRYPT_DECRYPT_MESSAGE_PARA dp; memset(&dp, 0, sizeof(dp));
            dp.cbSize = sizeof(dp);
            dp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
            dp.cCertStore = hStore ? 1 : 0; dp.rghCertStore = hStore ? &hStore : NULL;
            BYTE dout[64]; DWORD doutLen = sizeof(dout);
            BOOL d2 = (e2 && hStore) ? CryptDecryptMessage(&dp, eblob, eblen, dout, &doutLen, NULL) : FALSE;
            if (eblob) free(eblob);
            if (hStore) CertCloseStore(hStore, 0);
            sf_log_step(cfg, P, 0, step++, "msg_enc_rt", (e2 && d2) ? 1 : 0, 0, "eq=%d",
                        (d2 && doutLen == rgcb[0] && memcmp(dout, kMsg, doutLen) == 0) ? 1 : 0);
        } else {
            for (int i = 0; i < 2; i++) sf_log_step(cfg, P, 0, step++, "msg_cert_skip", 0, 0, "skip=1");
        }
    }

    /* 3e. crypt_keys: CryptExportPublicKeyInfoEx / CryptImportPublicKeyInfoEx2 */
    if (g_api.pExpSpkiEx && g_api.pImpSpkiEx2) {
        HCRYPTPROV hRsa = 0; HCRYPTKEY hKey = 0;
        BOOL ok = CryptAcquireContextW(&hRsa, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
        BOOL gk = ok ? CryptGenKey(hRsa, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &hKey) : FALSE;
        DWORD spkiLen = 0;
        BOOL e1 = gk ? g_api.pExpSpkiEx(hRsa, AT_SIGNATURE, X509_ASN_ENCODING, NULL, 0, NULL, NULL, &spkiLen) : FALSE;
        PCERT_PUBLIC_KEY_INFO spki = (e1 && spkiLen > 0 && spkiLen < 4096) ? (PCERT_PUBLIC_KEY_INFO)malloc(spkiLen) : NULL;
        BOOL e2 = spki ? g_api.pExpSpkiEx(hRsa, AT_SIGNATURE, X509_ASN_ENCODING, NULL, 0, NULL, spki, &spkiLen) : FALSE;
        BCRYPT_KEY_HANDLE hBcKey = NULL;
        BOOL imp = e2 ? g_api.pImpSpkiEx2(X509_ASN_ENCODING, spki, 0, NULL, &hBcKey) : FALSE;
        if (hBcKey) BCryptDestroyKey(hBcKey);
        if (spki) free(spki);
        if (hKey) CryptDestroyKey(hKey);
        if (hRsa) CryptReleaseContext(hRsa, 0);
        sf_log_step(cfg, P, 0, step++, "spki_exp_imp2", (e2 && imp) ? 1 : 0, 0, "");
    } else {
        sf_log_step(cfg, P, 0, step++, "spki_skip", 0, 0, "skip=1");
    }

    /* 3f. cryptdlg: STRICTLY non-UI/NULL/bad-size probes ONLY (NEVER modal UI!) */
    if (g_api.pCertSelW && g_api.pCertViewW && g_api.pFriendlyW && g_api.pFriendlyA && g_api.pCertTrustInit) {
        volatile BOOL r1 = 0, r2 = 0;
        exc = 0; sf_gle_arm();
        SF_TRY { r1 = g_api.pCertSelW(NULL); } SF_CATCH(exc) { r1 = 0; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "cdlg_sel_null", r1 ? 1 : 0, gle, "seh=%08lx", (unsigned long)exc);

        DWORD badSz[4] = { 0, 0, 0, 0 };
        exc = 0; sf_gle_arm();
        SF_TRY { r2 = g_api.pCertViewW(badSz); } SF_CATCH(exc) { r2 = 0; } SF_TRY_END;
        gle = sf_gle_read();
        sf_log_step(cfg, P, 0, step++, "cdlg_view_bad", r2 ? 1 : 0, gle, "seh=%08lx", (unsigned long)exc);

        WCHAR fnw[128] = { 0 }; char fna[128] = { 0 };
        DWORD nw = cert ? g_api.pFriendlyW(cert, fnw, 128) : 0;
        DWORD na = cert ? g_api.pFriendlyA(cert, fna, 128) : 0;
        volatile LONG ti = 0; volatile DWORD ti_exc = 0;
        SF_TRY { ti = g_api.pCertTrustInit(NULL); } SF_CATCH(ti_exc) { ti = (LONG)ti_exc; } SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "cdlg_friendly", (nw > 0 && na > 0) ? 1 : 0, 0,
                    "ti=%lx,hw=%016llx,ha=%016llx", (unsigned long)(uint32_t)ti,
                    (unsigned long long)sf_hash_bytes(fnw, wcslen(fnw) * sizeof(WCHAR)),
                    (unsigned long long)sf_hash_bytes(fna, strlen(fna)));
    } else {
        for (int i = 0; i < 3; i++) sf_log_step(cfg, P, 0, step++, "cdlg_skip", 0, 0, "skip=1");
    }

    /* 3g. cryptxml: OpenToDecode / GetDocContext / GetStatus / GetTransforms / FindAlg /
     *     OpenToEncode / CreateReference / DigestReference / SetHMACSecret / Encode / Close */
    if (g_api.pCxmlOpenDec && g_api.pCxmlOpenEnc && g_api.pCxmlClose &&
        g_api.pCxmlGetDoc && g_api.pCxmlGetSig && g_api.pCxmlGetStatus &&
        g_api.pCxmlGetXforms && g_api.pCxmlFindAlg && g_api.pCxmlCreateRef &&
        g_api.pCxmlDigestRef && g_api.pCxmlSetHmac && g_api.pCxmlEncode) {
        void *volatile hDoc = NULL;
        volatile HRESULT h0 = E_FAIL, h1 = E_FAIL, h2 = E_HANDLE, h3 = E_HANDLE, h4 = E_HANDLE;
        volatile ULONG cSig = 0u;
        volatile DWORD cxml_exc = 0;
        SF_TRY {
            void *lh = NULL;
            h0 = g_api.pCxmlOpenDec(NULL, 0, NULL, 0, NULL, &lh);
            if (lh) { g_api.pCxmlClose(lh); lh = NULL; }
            P8_CXML_BLOB xb = { 1 /* UTF8 */, (ULONG)(sizeof(kXmlDsigSeed) - 1), (BYTE *)kXmlDsigSeed };
            h1 = g_api.pCxmlOpenDec(NULL, 0, NULL, 0, &xb, &lh);
            hDoc = lh;
            const P8_CXML_DOC_CTXT *doc = NULL;
            h2 = (h1 == S_OK && lh) ? g_api.pCxmlGetDoc(lh, &doc) : E_HANDLE;
            const P8_CXML_SIG *sig = NULL;
            h3 = (h2 == S_OK && doc && doc->cSignature > 0 && doc->rgpSignature && doc->rgpSignature[0])
                ? g_api.pCxmlGetSig(((P8_CXML_SIG *)doc->rgpSignature[0])->hSignature, &sig) : E_HANDLE;
            P8_CXML_STATUS st; memset(&st, 0, sizeof(st)); st.cbSize = sizeof(st);
            h4 = (h1 == S_OK && lh) ? g_api.pCxmlGetStatus(lh, &st) : E_HANDLE;
            cSig = (h2 == S_OK && doc) ? doc->cSignature : 0u;
        } SF_CATCH(cxml_exc) {
            h1 = (HRESULT)cxml_exc;
        } SF_TRY_END;
        HRESULT hcl = hDoc ? g_api.pCxmlClose(hDoc) : E_HANDLE;
        sf_log_step(cfg, P, 0, step++, "cxml_decode", (int64_t)(uint32_t)h1, 0,
                    "n=%lx,d=%lx,s=%lx,st=%lx,cl=%lx,cs=%lu,seh=%08lx",
                    (unsigned long)(uint32_t)h0, (unsigned long)(uint32_t)h2,
                    (unsigned long)(uint32_t)h3, (unsigned long)(uint32_t)h4,
                    (unsigned long)(uint32_t)hcl, (unsigned long)cSig, (unsigned long)cxml_exc);

        const void *xf = NULL;
        HRESULT hx = g_api.pCxmlGetXforms(&xf);
        const void *ai = g_api.pCxmlFindAlg(1 /* URI */, L"http://www.w3.org/2001/04/xmlenc#sha256", 1, 0);
        void *hEnc = NULL, *hRef = NULL;
        HRESULT he1 = g_api.pCxmlOpenEnc(NULL, 0, L"sig1", NULL, 0, NULL, &hEnc);
        P8_CXML_ALG dalg; memset(&dalg, 0, sizeof(dalg));
        dalg.cbSize = sizeof(dalg); dalg.wszAlgorithm = L"http://www.w3.org/2001/04/xmlenc#sha256";
        HRESULT he2 = (he1 == S_OK && hEnc) ? g_api.pCxmlCreateRef(hEnc, 0, L"r1", L"#d1", NULL, &dalg, 0, NULL, &hRef) : E_HANDLE;
        static const BYTE kRefData[] = "p8r4_xml_ref_body";
        P8XmlReadSt rst = { kRefData, (ULONG)(sizeof(kRefData) - 1), 0 };
        P8_CXML_DP dp = { &rst, 64, p8_xml_dp_read, NULL };
        HRESULT he3 = (he2 == S_OK && hRef) ? g_api.pCxmlDigestRef(hRef, 0, &dp) : E_HANDLE;
        BYTE hkey[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        HRESULT he4 = (he1 == S_OK && hEnc) ? g_api.pCxmlSetHmac(hEnc, hkey, sizeof(hkey)) : E_HANDLE;
        P8XmlWriteSt wst; memset(&wst, 0, sizeof(wst));
        HRESULT he5 = (he1 == S_OK && hEnc) ? g_api.pCxmlEncode(hEnc, 1, NULL, 0, &wst, p8_xml_write_cb) : E_HANDLE;
        if (hEnc) g_api.pCxmlClose(hEnc);
        sf_log_step(cfg, P, 0, step++, "cxml_encode", (int64_t)(uint32_t)he1, 0,
                    "xf=%lx,ai=%d,cr=%lx,dg=%lx,hm=%lx,en=%lx",
                    (unsigned long)(uint32_t)hx, ai ? 1 : 0,
                    (unsigned long)(uint32_t)he2, (unsigned long)(uint32_t)he3,
                    (unsigned long)(uint32_t)he4, (unsigned long)(uint32_t)he5);
    } else {
        for (int i = 0; i < 2; i++) sf_log_step(cfg, P, 0, step++, "cxml_skip", 0, 0, "skip=1");
    }

    /* 3h. dssenh: CryptAcquireContextW(PROV_DSS_DH) keygen / export / import / sign / verify */
    {
        HCRYPTPROV hDss = 0; HCRYPTKEY hKey = 0, hPub = 0; HCRYPTHASH hH1 = 0, hH2 = 0;
        BOOL acq = CryptAcquireContextW(&hDss, NULL, MS_ENH_DSS_DH_PROV_W, PROV_DSS_DH, CRYPT_VERIFYCONTEXT);
        BOOL gk = acq ? CryptGenKey(hDss, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &hKey) : FALSE;
        DWORD pubLen = 0;
        BOOL ex1 = gk ? CryptExportKey(hKey, 0, PUBLICKEYBLOB, 0, NULL, &pubLen) : FALSE;
        BYTE *pub = (ex1 && pubLen > 0 && pubLen < 4096) ? (BYTE *)malloc(pubLen) : NULL;
        BOOL ex2 = pub ? CryptExportKey(hKey, 0, PUBLICKEYBLOB, 0, pub, &pubLen) : FALSE;
        BOOL im = ex2 ? CryptImportKey(hDss, pub, pubLen, 0, 0, &hPub) : FALSE;
        static const BYTE kDsaMsg[] = "TitaniaP8R4DssSign";
        BOOL ch1 = gk ? CryptCreateHash(hDss, CALG_SHA1, 0, 0, &hH1) : FALSE;
        BOOL hd1 = ch1 ? CryptHashData(hH1, kDsaMsg, (DWORD)(sizeof(kDsaMsg) - 1), 0) : FALSE;
        BYTE sig[64]; DWORD sigLen = sizeof(sig);
        BOOL sg = hd1 ? CryptSignHashW(hH1, AT_SIGNATURE, NULL, 0, sig, &sigLen) : FALSE;
        BOOL ch2 = (sg && im) ? CryptCreateHash(hDss, CALG_SHA1, 0, 0, &hH2) : FALSE;
        BOOL hd2 = ch2 ? CryptHashData(hH2, kDsaMsg, (DWORD)(sizeof(kDsaMsg) - 1), 0) : FALSE;
        BOOL vr = hd2 ? CryptVerifySignatureW(hH2, sig, sigLen, hPub, NULL, 0) : FALSE;
        if (sg && sigLen > 0) sig[0] ^= 0x01;
        BOOL vr_bad = hd2 ? CryptVerifySignatureW(hH2, sig, sigLen, hPub, NULL, 0) : TRUE;
        if (hH2) CryptDestroyHash(hH2);
        if (hH1) CryptDestroyHash(hH1);
        if (hPub) CryptDestroyKey(hPub);
        if (hKey) CryptDestroyKey(hKey);
        if (pub) free(pub);
        if (hDss) CryptReleaseContext(hDss, 0);
        sf_log_step(cfg, P, 0, step++, "dssenh_sign_vfy", (acq && gk && sg && vr && !vr_bad) ? 1 : 0, 0,
                    "sl=%lu", (unsigned long)(sg ? sigLen : 0u));
    }

    /* 3i. msasn1: ASN1_CreateModule / Encoder / Decoder / Encode / Decode / Free / Close */
    if (g_api.pAsn1CreateMod && g_api.pAsn1CloseMod && g_api.pAsn1CreateEnc && g_api.pAsn1CloseEnc &&
        g_api.pAsn1CreateDec && g_api.pAsn1CloseDec && g_api.pAsn1Encode && g_api.pAsn1Decode &&
        g_api.pAsn1FreeEnc && g_api.pAsn1FreeDec && g_api.pAsn1DecPeek) {
        ASN1module_t mod = make_asn1_module();
        ASN1encoding_t enc = NULL; ASN1decoding_t dec = NULL;
        ASN1error_e e1 = mod ? g_api.pAsn1CreateEnc(mod, &enc, NULL, 0, NULL) : ASN1_ERR_BADARGS;
        BYTE oct[6] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x11 };
        P8Asn1Pdu inPdu = { 123456, { 6, oct } };
        ASN1error_e e2 = (e1 == ASN1_SUCCESS && enc) ? g_api.pAsn1Encode(enc, &inPdu, 0, ASN1ENCODE_ALLOCATEBUFFER, NULL, 0) : ASN1_ERR_BADARGS;
        uint64_t eh = (e2 == ASN1_SUCCESS && enc && enc->buf) ? sf_hash_bytes(enc->buf, enc->len) : 0;
        ASN1error_e d1 = (e2 == ASN1_SUCCESS && mod) ? g_api.pAsn1CreateDec(mod, &dec, NULL, 0, NULL) : ASN1_ERR_BADARGS;
        void *outPtr = NULL;
        ASN1error_e d2 = (d1 == ASN1_SUCCESS && dec) ? g_api.pAsn1Decode(dec, &outPtr, 0, ASN1DECODE_SETBUFFER, enc->buf, enc->len) : ASN1_ERR_BADARGS;
        int eq = 0;
        if (d2 == ASN1_SUCCESS && outPtr) {
            P8Asn1Pdu *op = (P8Asn1Pdu *)outPtr;
            if (op->num == 123456 && op->bytes.length == 6 && op->bytes.value && memcmp(op->bytes.value, oct, 6) == 0)
                eq = 1;
            g_api.pAsn1FreeDec(dec, outPtr, 0);
        }
        if (e2 == ASN1_SUCCESS && enc && enc->buf) g_api.pAsn1FreeEnc(enc, enc->buf);
        if (dec) g_api.pAsn1CloseDec(dec);
        if (enc) g_api.pAsn1CloseEnc(enc);
        if (mod) g_api.pAsn1CloseMod(mod);
        sf_log_step(cfg, P, 0, step++, "msasn1_rt", (e2 == ASN1_SUCCESS && d2 == ASN1_SUCCESS) ? 1 : 0, 0,
                    "eq=%d,h=%016llx", eq, (unsigned long long)eh);
    } else {
        sf_log_step(cfg, P, 0, step++, "msasn1_skip", 0, 0, "skip=1");
    }

    /* 3j. mssign32: SignError + SignerSignEx invalid/non-UI boundary + PVK memory roundtrip */
    if (g_api.pSignError && g_api.pSignerSignEx && g_api.pSignerFreeCtx &&
        g_api.pPvkSaveMem && g_api.pPvkLoadMem) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        HRESULT se = g_api.pSignError();
        P8_SIGNER_CTX *sctx = NULL;
        volatile HRESULT ss = E_FAIL, sf = E_FAIL;
        volatile DWORD ms_exc = 0, sf_exc = 0;
        SF_TRY { ss = g_api.pSignerSignEx(0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, &sctx); }
        SF_CATCH(ms_exc) { ss = (HRESULT)ms_exc; } SF_TRY_END;
        SF_TRY { sf = g_api.pSignerFreeCtx(NULL); }
        SF_CATCH(sf_exc) { sf = (HRESULT)sf_exc; } SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "mssign_boundary", (int64_t)(uint32_t)ss, 0,
                    "se=%lx,sf=%lx,seh=%08lx", (unsigned long)(uint32_t)se,
                    (unsigned long)(uint32_t)sf, (unsigned long)ms_exc);

        /* Zero-UI PVK boundary + unencrypted PVK header build -> PvkPrivateKeyLoadFromMemory roundtrip
         * (PvkPrivateKeySaveToMemory with valid hProv pops a modal password dialog on Win11!) */
        volatile BOOL sv_null = 0; volatile DWORD sv_exc = 0;
        SF_TRY { sv_null = g_api.pPvkSaveMem(0, AT_SIGNATURE, NULL, NULL, 0, NULL, NULL); }
        SF_CATCH(sv_exc) { sv_null = 0; } SF_TRY_END;

        HCRYPTPROV hP1 = 0, hP2 = 0; HCRYPTKEY hK1 = 0;
        BOOL a1 = CryptAcquireContextW(&hP1, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
        BOOL a2 = CryptAcquireContextW(&hP2, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
        BOOL gk = a1 ? CryptGenKey(hP1, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &hK1) : FALSE;
        DWORD blobLen = 0;
        BOOL e1 = gk ? CryptExportKey(hK1, 0, PRIVATEKEYBLOB, 0, NULL, &blobLen) : FALSE;
        BYTE *pvk = (e1 && blobLen > 0 && blobLen < 8192) ? (BYTE *)malloc(24u + blobLen) : NULL;
        BOOL e2 = pvk ? CryptExportKey(hK1, 0, PRIVATEKEYBLOB, 0, pvk + 24, &blobLen) : FALSE;
        DWORD spec = 0;
        BOOL l1 = FALSE;
        if (e2 && a2) {
            DWORD hdr[6] = { 0xB0B5F11Eu, 0u, AT_SIGNATURE, 0u, 0u, blobLen };
            memcpy(pvk, hdr, sizeof(hdr));
            l1 = g_api.pPvkLoadMem(hP2, pvk, 24u + blobLen, NULL, NULL, 0, &spec);
        }
        if (pvk) free(pvk);
        if (hK1) CryptDestroyKey(hK1);
        if (hP2) CryptReleaseContext(hP2, 0);
        if (hP1) CryptReleaseContext(hP1, 0);
        sf_log_step(cfg, P, 0, step++, "mssign_pvk_rt", (!sv_null && e2 && l1 && spec == AT_SIGNATURE) ? 1 : 0, 0,
                    "seh=%08lx", (unsigned long)sv_exc);
    } else {
        for (int i = 0; i < 2; i++) sf_log_step(cfg, P, 0, step++, "mssign_skip", 0, 0, "skip=1");
    }
}

static void crypt_asn_stage2(sf_config_t *cfg, PCCERT_CONTEXT cert) {
    const char *P = "crypt_asn";
    ASN1module_t mod = make_asn1_module();
    HCRYPTPROV hDss = 0; HCRYPTKEY hDssKey = 0;
    if (CryptAcquireContextW(&hDss, NULL, MS_ENH_DSS_DH_PROV_W, PROV_DSS_DH, CRYPT_VERIFYCONTEXT)) {
        if (!CryptGenKey(hDss, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &hDssKey)) {
            CryptReleaseContext(hDss, 0); hDss = 0;
        }
    }

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        cfg->total_seeds++;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0xC891A503ULL);

        HCRYPTMSG msgs[4] = { NULL, NULL, NULL, NULL };
        void *cxmls[2] = { NULL, NULL };
        ASN1encoding_t aenc = NULL;
        ASN1decoding_t adec = NULL;

        for (uint32_t step = 0; step < cfg->steps; step++) {
            uint32_t op = sf_rng_u32(&r) % 7u;
            sf_set_ctx(cfg, P, seed, step, "crypt_s2");

            if (op == 0) {
                uint32_t idx = sf_rng_u32(&r) & 3u;
                if (msgs[idx]) {
                    BOOL cl = CryptMsgClose(msgs[idx]);
                    msgs[idx] = NULL;
                    sf_log_step(cfg, P, seed, step, "cmsg_close", cl ? 1 : 0, 0, "");
                } else {
                    msgs[idx] = CryptMsgOpenToEncode(PKCS_7_ASN_ENCODING, 0, CMSG_DATA, NULL, NULL, NULL);
                    BYTE d[16];
                    for (int i = 0; i < 16; i++) d[i] = (BYTE)(sf_rng_u32(&r) & 0xFFu);
                    BOOL u = msgs[idx] ? CryptMsgUpdate(msgs[idx], d, 16, TRUE) : FALSE;
                    BYTE out[128]; DWORD ol = sizeof(out);
                    BOOL gp = (msgs[idx] && u) ? CryptMsgGetParam(msgs[idx], CMSG_CONTENT_PARAM, 0, out, &ol) : FALSE;
                    sf_log_step(cfg, P, seed, step, "cmsg_enc", (msgs[idx] && gp) ? 1 : 0, 0,
                                "h=%016llx", (unsigned long long)(gp ? sf_hash_bytes(out, ol) : 0ULL));
                }
            } else if (op == 1) {
                uint32_t idx = sf_rng_u32(&r) & 3u;
                if (msgs[idx]) {
                    DWORD mtype = 0, ml = sizeof(mtype);
                    BOOL gp = CryptMsgGetParam(msgs[idx], CMSG_TYPE_PARAM, 0, &mtype, &ml);
                    BOOL ctl = CryptMsgControl(msgs[idx], 0, 999 /* invalid ctrl */, NULL);
                    sf_log_step(cfg, P, seed, step, "cmsg_param", gp ? 1 : 0, 0, "ty=%lu,ct=%d",
                                (unsigned long)mtype, ctl ? 1 : 0);
                } else {
                    sf_log_step(cfg, P, seed, step, "cmsg_param_empty", 0, 0, "");
                }
            } else if (op == 2) {
                DWORD pl = sf_rng_range(&r, 0, 10);
                CERT_BASIC_CONSTRAINTS2_INFO bc = { (sf_rng_u32(&r) & 1u) ? TRUE : FALSE, TRUE, pl };
                BYTE *der = NULL; DWORD dl = 0;
                BOOL ok = CryptEncodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc,
                                              CRYPT_ENCODE_ALLOC_FLAG, NULL, &der, &dl);
                CERT_BASIC_CONSTRAINTS2_INFO *dec = NULL; DWORD decl = 0;
                BOOL ok2 = (ok && der) ? CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2,
                                                             der, dl, CRYPT_DECODE_ALLOC_FLAG, NULL, &dec, &decl) : FALSE;
                uint64_t h = (ok && der) ? sf_hash_bytes(der, dl) : 0;
                if (dec) LocalFree(dec);
                if (der) LocalFree(der);
                sf_log_step(cfg, P, seed, step, "asn1_bc2_step", (ok && ok2) ? 1 : 0, 0,
                            "h=%016llx", (unsigned long long)h);
            } else if (op == 3) {
                uint32_t idx = sf_rng_u32(&r) & 1u;
                if (g_api.pCxmlOpenDec && g_api.pCxmlGetStatus && g_api.pCxmlClose) {
                    if (cxmls[idx]) {
                        HRESULT hr = g_api.pCxmlClose(cxmls[idx]);
                        cxmls[idx] = NULL;
                        sf_log_step(cfg, P, seed, step, "cxml_close", (int64_t)(uint32_t)hr, 0, "");
                    } else {
                        P8_CXML_BLOB xb = { 1, (ULONG)(sizeof(kXmlDsigSeed) - 1), (BYTE *)kXmlDsigSeed };
                        HRESULT hr = g_api.pCxmlOpenDec(NULL, 0, NULL, 0, &xb, &cxmls[idx]);
                        P8_CXML_STATUS st; memset(&st, 0, sizeof(st)); st.cbSize = sizeof(st);
                        HRESULT hs = (hr == S_OK && cxmls[idx]) ? g_api.pCxmlGetStatus(cxmls[idx], &st) : E_HANDLE;
                        sf_log_step(cfg, P, seed, step, "cxml_open", (int64_t)(uint32_t)hr, 0, "st=%lx",
                                    (unsigned long)(uint32_t)hs);
                    }
                } else {
                    sf_log_step(cfg, P, seed, step, "cxml_s2_skip", 0, 0, "skip=1");
                }
            } else if (op == 4) {
                int32_t val = (int32_t)(sf_rng_u32(&r) % 100000u) - 50000;
                BYTE pay[8];
                for (int i = 0; i < 8; i++) pay[i] = (BYTE)(sf_rng_u32(&r) & 0xFFu);
                if (mod && g_api.pAsn1CreateEnc && g_api.pAsn1CreateDec && g_api.pAsn1Encode &&
                    g_api.pAsn1Decode && g_api.pAsn1FreeEnc && g_api.pAsn1FreeDec) {
                    if (!aenc) g_api.pAsn1CreateEnc(mod, &aenc, NULL, 0, NULL);
                    if (!adec) g_api.pAsn1CreateDec(mod, &adec, NULL, 0, NULL);
                    P8Asn1Pdu inP = { val, { 8, pay } };
                    ASN1error_e e = aenc ? g_api.pAsn1Encode(aenc, &inP, 0, ASN1ENCODE_ALLOCATEBUFFER, NULL, 0) : ASN1_ERR_BADARGS;
                    void *optr = NULL;
                    ASN1error_e d = (e == ASN1_SUCCESS && adec) ? g_api.pAsn1Decode(adec, &optr, 0, ASN1DECODE_SETBUFFER, aenc->buf, aenc->len) : ASN1_ERR_BADARGS;
                    int eq = (d == ASN1_SUCCESS && optr && ((P8Asn1Pdu *)optr)->num == val) ? 1 : 0;
                    uint64_t h = (e == ASN1_SUCCESS && aenc->buf) ? sf_hash_bytes(aenc->buf, aenc->len) : 0;
                    if (optr) g_api.pAsn1FreeDec(adec, optr, 0);
                    if (e == ASN1_SUCCESS && aenc->buf) g_api.pAsn1FreeEnc(aenc, aenc->buf);
                    sf_log_step(cfg, P, seed, step, "msasn1_step", (e == ASN1_SUCCESS && d == ASN1_SUCCESS) ? 1 : 0, 0,
                                "eq=%d,h=%016llx", eq, (unsigned long long)h);
                } else {
                    sf_log_step(cfg, P, seed, step, "msasn1_s2_skip", 0, 0, "skip=1");
                }
            } else if (op == 5) {
                BYTE msg[16];
                for (int i = 0; i < 16; i++) msg[i] = (BYTE)(sf_rng_u32(&r) & 0xFFu);
                if (hDss && hDssKey) {
                    HCRYPTHASH hh = 0, hv = 0;
                    BOOL ok = CryptCreateHash(hDss, CALG_SHA1, 0, 0, &hh) && CryptHashData(hh, msg, 16, 0);
                    BYTE sig[64]; DWORD sl = sizeof(sig);
                    BOOL sg = ok ? CryptSignHashW(hh, AT_SIGNATURE, NULL, 0, sig, &sl) : FALSE;
                    BOOL vr = (sg && CryptCreateHash(hDss, CALG_SHA1, 0, 0, &hv) && CryptHashData(hv, msg, 16, 0))
                        ? CryptVerifySignatureW(hv, sig, sl, hDssKey, NULL, 0) : FALSE;
                    if (hv) CryptDestroyHash(hv);
                    if (hh) CryptDestroyHash(hh);
                    sf_log_step(cfg, P, seed, step, "dss_step", (sg && vr) ? 1 : 0, 0, "sl=%lu", (unsigned long)(sg ? sl : 0u));
                } else {
                    sf_log_step(cfg, P, seed, step, "dss_step_skip", 0, 0, "skip=1");
                }
            } else {
                if (cert) {
                    CERT_CHAIN_PARA cp; memset(&cp, 0, sizeof(cp)); cp.cbSize = sizeof(cp);
                    PCCERT_CHAIN_CONTEXT ch = NULL;
                    BOOL gc = CertGetCertificateChain(NULL, cert, NULL, NULL, &cp,
                                                      CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, NULL, &ch);
                    if (ch) CertFreeCertificateChain(ch);
                    sf_log_step(cfg, P, seed, step, "chain_step", gc ? 1 : 0, 0, "");
                } else {
                    sf_log_step(cfg, P, seed, step, "chain_step_skip", 0, 0, "skip=1");
                }
            }
        }

        for (int i = 0; i < 4; i++) if (msgs[i]) CryptMsgClose(msgs[i]);
        for (int i = 0; i < 2; i++) if (cxmls[i] && g_api.pCxmlClose) g_api.pCxmlClose(cxmls[i]);
        if (adec && g_api.pAsn1CloseDec) g_api.pAsn1CloseDec(adec);
        if (aenc && g_api.pAsn1CloseEnc) g_api.pAsn1CloseEnc(aenc);
    }

    if (hDssKey) CryptDestroyKey(hDssKey);
    if (hDss) CryptReleaseContext(hDss, 0);
    if (mod && g_api.pAsn1CloseMod) g_api.pAsn1CloseMod(mod);
}

static void crypt_asn_stage3a(sf_config_t *cfg) {
    const char *P = "crypt_asn";
    static const BYTE kDerSeed[] = { 0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x02 };
    static const BYTE kCmsSeed[] = {
        0x30, 0x16, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
        0xA0, 0x09, 0x04, 0x07, 'p','a','y','l','o','a','d'
    };
    static const BYTE kBerSeed[] = { 0x30, 0x09, 0x02, 0x01, 0x2A, 0x04, 0x04, 1, 2, 3, 4 };
    ASN1module_t mod = make_asn1_module();

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A330003ULL);
        uint32_t step = 5000;

        /* Mutated DER -> CryptDecodeObjectEx */
        {
            BYTE buf[96]; memset(buf, 0, sizeof(buf));
            memcpy(buf, kDerSeed, sizeof(kDerSeed));
            size_t len = sf_mutate_blob(&r, buf, sizeof(kDerSeed), 64);
            memset(buf + len, 0, sizeof(buf) - len);
            void *volatile out = NULL; DWORD ol = 0;
            volatile BOOL ok = 0; volatile DWORD exc = 0;
            SF_TRY {
                void *lout = NULL;
                ok = CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2,
                                         buf, (DWORD)len, CRYPT_DECODE_ALLOC_FLAG, NULL, &lout, &ol);
                out = lout;
            } SF_CATCH(exc) { ok = 0; } SF_TRY_END;
            if (out) LocalFree(out);
            sf_log_step(cfg, P, seed, step++, "mut_der_bc2", ok ? 1 : 0, 0,
                        "l=%u,seh=%08lx", (unsigned)len, (unsigned long)exc);
        }

        /* Mutated CMS -> CryptMsgOpenToDecode + Update */
        {
            BYTE buf[128]; memset(buf, 0, sizeof(buf));
            memcpy(buf, kCmsSeed, sizeof(kCmsSeed));
            size_t len = sf_mutate_blob(&r, buf, sizeof(kCmsSeed), 96);
            memset(buf + len, 0, sizeof(buf) - len);
            HCRYPTMSG hm = CryptMsgOpenToDecode(PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, NULL);
            volatile BOOL u = 0; volatile DWORD exc = 0;
            SF_TRY { u = hm ? CryptMsgUpdate(hm, buf, (DWORD)len, TRUE) : FALSE; }
            SF_CATCH(exc) { u = 0; } SF_TRY_END;
            if (hm) CryptMsgClose(hm);
            sf_log_step(cfg, P, seed, step++, "mut_cms", u ? 1 : 0, 0,
                        "l=%u,seh=%08lx", (unsigned)len, (unsigned long)exc);
        }

        /* Mutated XML-DSig -> CryptXmlOpenToDecode */
        {
            BYTE buf[640]; memset(buf, 0, sizeof(buf));
            size_t slen = sizeof(kXmlDsigSeed) - 1;
            memcpy(buf, kXmlDsigSeed, slen);
            size_t len = sf_mutate_blob(&r, buf, slen, 608);
            memset(buf + len, 0, sizeof(buf) - len);
            if (g_api.pCxmlOpenDec && g_api.pCxmlClose) {
                P8_CXML_BLOB xb = { 1, (ULONG)len, buf };
                void *volatile hd = NULL;
                volatile HRESULT hr = E_FAIL; volatile DWORD exc = 0;
                SF_TRY {
                    void *lhd = NULL;
                    hr = g_api.pCxmlOpenDec(NULL, 0, NULL, 0, &xb, &lhd);
                    hd = lhd;
                } SF_CATCH(exc) { hr = (HRESULT)exc; } SF_TRY_END;
                if (hd) g_api.pCxmlClose(hd);
                sf_log_step(cfg, P, seed, step++, "mut_xmldsig", (int64_t)(uint32_t)hr, 0,
                            "l=%u,seh=%08lx", (unsigned)len, (unsigned long)exc);
            } else {
                sf_log_step(cfg, P, seed, step++, "mut_xmldsig_skip", 0, 0, "skip=1");
            }
        }

        /* Mutated BER -> MSASN1 ASN1_Decode + ASN1BERDecPeekTag */
        {
            BYTE buf[96]; memset(buf, 0, sizeof(buf));
            memcpy(buf, kBerSeed, sizeof(kBerSeed));
            size_t len = sf_mutate_blob(&r, buf, sizeof(kBerSeed), 64);
            memset(buf + len, 0, sizeof(buf) - len);
            if (mod && g_api.pAsn1CreateDec && g_api.pAsn1Decode && g_api.pAsn1FreeDec &&
                g_api.pAsn1CloseDec && g_api.pAsn1DecPeek) {
                ASN1decoding_t volatile dec = NULL;
                volatile ASN1error_e d1 = ASN1_ERR_BADARGS, d2 = ASN1_ERR_BADARGS;
                volatile int pk = 0;
                void *volatile op = NULL;
                volatile DWORD exc = 0;
                SF_TRY {
                    ASN1decoding_t ldec = NULL;
                    void *lop = NULL;
                    d1 = g_api.pAsn1CreateDec(mod, &ldec, buf, (ASN1uint32_t)len, NULL);
                    dec = ldec;
                    ASN1uint32_t tag = 0;
                    pk = (d1 == ASN1_SUCCESS && ldec) ? g_api.pAsn1DecPeek(ldec, &tag) : 0;
                    d2 = (d1 == ASN1_SUCCESS && ldec)
                        ? g_api.pAsn1Decode(ldec, &lop, 0, ASN1DECODE_SETBUFFER, buf, (ASN1uint32_t)len)
                        : ASN1_ERR_BADARGS;
                    op = lop;
                } SF_CATCH(exc) {
                    d2 = ASN1_ERR_BADARGS;
                } SF_TRY_END;
                if (op && dec) g_api.pAsn1FreeDec(dec, op, 0);
                if (dec) g_api.pAsn1CloseDec(dec);
                sf_log_step(cfg, P, seed, step++, "mut_ber_asn1", (int64_t)d2, 0,
                            "l=%u,pk=%d,seh=%08lx", (unsigned)len, pk ? 1 : 0, (unsigned long)exc);
            } else {
                sf_log_step(cfg, P, seed, step++, "mut_ber_skip", 0, 0, "skip=1");
            }
        }
    }

    if (mod && g_api.pAsn1CloseMod) g_api.pAsn1CloseMod(mod);
}

static DWORD WINAPI crypt_mt_worker(LPVOID arg) {
    P8MtCtx *c = (P8MtCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        CERT_BASIC_CONSTRAINTS2_INFO bc = { TRUE, TRUE, 1 };
        BYTE *der = NULL; DWORD dl = 0;
        if (CryptEncodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc,
                                CRYPT_ENCODE_ALLOC_FLAG, NULL, &der, &dl) && der) {
            void *out = NULL; DWORD ol = 0;
            if (CryptDecodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, der, dl,
                                    CRYPT_DECODE_ALLOC_FLAG, NULL, &out, &ol) && out)
                LocalFree(out);
            LocalFree(der);
        }
        HCRYPTMSG hm = CryptMsgOpenToEncode(PKCS_7_ASN_ENCODING, 0, CMSG_DATA, NULL, NULL, NULL);
        if (hm) {
            CryptMsgUpdate(hm, (const BYTE *)"mt_cmsg", 7, TRUE);
            CryptMsgClose(hm);
        }
        if (g_api.pCxmlOpenDec && g_api.pCxmlClose) {
            P8_CXML_BLOB xb = { 1, (ULONG)(sizeof(kXmlDsigSeed) - 1), (BYTE *)kXmlDsigSeed };
            void *hd = NULL;
            if (g_api.pCxmlOpenDec(NULL, 0, NULL, 0, &xb, &hd) == S_OK && hd)
                g_api.pCxmlClose(hd);
        }
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static void crypt_asn_stage3b(sf_config_t *cfg) {
    const char *P = "crypt_asn";
    sf_set_ctx(cfg, P, 0, 9999, "mt_stress");
    P8MtCtx ctx = { 0, 0 };
    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, crypt_mt_worker, &ctx, 0, NULL);
    Sleep(120);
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
    init_apis();

    if (!sf_make_temp_dir(g_tmp_dir, MAX_PATH, L"tt_p8r4")) {
        fprintf(stderr, "FAIL: sf_make_temp_dir failed\n");
        return 1;
    }

    WCHAR tmp_file[MAX_PATH];
    _snwprintf(tmp_file, MAX_PATH, L"%ls\\plain.bin", g_tmp_dir);
    static const BYTE kPlain[16] = "TitaniaP8R4File";
    int file_ok = write_file_bytes(tmp_file, kPlain, sizeof(kPlain));

    HANDLE wd = sf_watchdog_start(&cfg);

    if (sf_pool_enabled(&cfg, "adv_audit")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) adv_audit_stage1(&cfg, file_ok ? tmp_file : NULL);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) adv_audit_stage2(&cfg, file_ok ? tmp_file : NULL);
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            adv_audit_stage3a(&cfg);
            adv_audit_stage3b(&cfg);
        }
    }

    if (sf_pool_enabled(&cfg, "sec_acl")) {
        HANDLE hImp = make_imp_token();
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) sec_acl_stage1(&cfg, file_ok ? tmp_file : NULL, hImp);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) sec_acl_stage2(&cfg, hImp);
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            sec_acl_stage3a(&cfg);
            sec_acl_stage3b(&cfg);
        }
        if (hImp) CloseHandle(hImp);
    }

    if (sf_pool_enabled(&cfg, "crypt_asn")) {
        PCCERT_CONTEXT cert = make_self_signed_cert(L"CN=TitaniaP8R4Cert");
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) crypt_asn_stage1(&cfg, cert);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) crypt_asn_stage2(&cfg, cert);
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            crypt_asn_stage3a(&cfg);
            crypt_asn_stage3b(&cfg);
        }
        free_self_signed_cert(cert);
    }

    sf_watchdog_stop(wd);
    sf_veh_end();
    DeleteFileW(tmp_file);
    sf_rm_tree(g_tmp_dir);

    if (cfg.failures != 0) {
        fprintf(stderr, "TEST_P8R4_FUZZ_ADVAPI_SEC_1440 FAILED (%u failures, %llu steps)\n",
                (unsigned)cfg.failures, (unsigned long long)cfg.total_steps);
        return 1;
    }
    if (!cfg.diff_log) {
        printf("TEST_P8R4_FUZZ_ADVAPI_SEC_1440 OK (steps=%llu seeds=%llu)\n",
               (unsigned long long)cfg.total_steps, (unsigned long long)cfg.total_seeds);
    }
    return 0;
}
