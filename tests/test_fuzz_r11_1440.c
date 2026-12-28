/*
 * Regression test for Pass-2 Wave R11 Win11 10.0.26100 parity fixes (Bugs #58-#61):
 *   #58 (src/wnf.cpp):               NtCreateWnfStateName 2-phase SeCaptureSecurityDescriptor
 *                                    validation + WnfTemporaryStateName/WnfDataScopeProcess check
 *   #59 (src/kernelbase_nls_ext.cpp): CreateIoRing flags.Required checked before version
 *   #60 (src/ntdll_ktm_syscalls.cpp): NtCreateTransaction / TransactionBindInformation require
 *                                    recovered TransactionManager (KKtmOnline)
 *   #61 (src/ntdll_prof_enclave.cpp): NtQueryAuxiliaryCounterFrequency & NtCreateEnclave ->
 *                                    STATUS_NOT_SUPPORTED; NtCreateProfile(Ex) buf_size==0 ->
 *                                    STATUS_INVALID_PARAMETER_7 before handle lookup
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_;

#define ST_SUCCESS                 ((NTSTATUS_)0x00000000L)
#define ST_GUARD_PAGE_VIOLATION    ((NTSTATUS_)0x80000001L)
#define ST_DATATYPE_MISALIGNMENT   ((NTSTATUS_)0x80000002L)
#define ST_UNSUCCESSFUL            ((NTSTATUS_)0xC0000001L)
#define ST_ACCESS_VIOLATION        ((NTSTATUS_)0xC0000005L)
#define ST_INVALID_HANDLE          ((NTSTATUS_)0xC0000008L)
#define ST_INVALID_PARAMETER       ((NTSTATUS_)0xC000000DL)
#define ST_BUFFER_TOO_SMALL        ((NTSTATUS_)0xC0000023L)
#define ST_OBJECT_TYPE_MISMATCH    ((NTSTATUS_)0xC0000024L)
#define ST_UNKNOWN_REVISION        ((NTSTATUS_)0xC0000058L)
#define ST_INVALID_ACL             ((NTSTATUS_)0xC0000077L)
#define ST_INVALID_SID             ((NTSTATUS_)0xC0000078L)
#define ST_PROFILING_NOT_STARTED   ((NTSTATUS_)0xC00000B7L)
#define ST_PROFILING_NOT_STOPPED   ((NTSTATUS_)0xC00000B8L)
#define ST_NOT_SUPPORTED           ((NTSTATUS_)0xC00000BBL)
#define ST_INVALID_PARAMETER_7     ((NTSTATUS_)0xC00000F5L)
#define ST_TX_ALREADY_ABORTED      ((NTSTATUS_)0xC0190015L)
#define ST_TX_ALREADY_COMMITTED    ((NTSTATUS_)0xC0190016L)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} US_;

typedef struct {
    ULONG  Length;
    HANDLE RootDirectory;
    US_   *ObjectName;
    ULONG  Attributes;
    PVOID  SecurityDescriptor;
    PVOID  SecurityQualityOfService;
} OA_;

typedef struct {
    GUID  TransactionId;
    ULONG State;
    ULONG Outcome;
} TX_BASIC_INFO_;

typedef struct {
    DWORD Required;
    DWORD Advisory;
} IOR_FLAGS_;

typedef struct {
    DWORD  IoRingVersion;
    IOR_FLAGS_ Flags;
    UINT32 SubmissionQueueSize;
    UINT32 CompletionQueueSize;
} IOR_INFO_;

typedef struct {
    DWORD MaxVersion;
    DWORD MaxSubmissionQueueSize;
    DWORD MaxCompletionQueueSize;
    DWORD FeatureFlags;
} IOR_CAPS_;

typedef struct {
    DWORD Kind;
    union { HANDLE Handle; UINT32 Index; } Handle;
} IOR_HREF_;

typedef struct {
    DWORD Kind;
    union { void *Address; struct { UINT32 Index; UINT32 Offset; } IndexAndOffset; } Buffer;
} IOR_BREF_;

typedef struct {
    UINT_PTR  UserData;
    HRESULT   ResultCode;
    ULONG_PTR Information;
} IOR_CQE_;

typedef struct {
    ULONG_PTR Mask;
    USHORT    Group;
    USHORT    Reserved[3];
} GRP_AFF_;

static void init_us(US_ *us, const WCHAR *s)
{
    us->Buffer = (PWSTR)(uintptr_t)s;
    us->Length = (USHORT)(wcslen(s) * sizeof(WCHAR));
    us->MaximumLength = (USHORT)(us->Length + sizeof(WCHAR));
}

static void init_oa(OA_ *oa)
{
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
}

/* ---- #58: NtCreateWnfStateName SD validation & scope/lifetime ---- */
static void test_bug58_wnf(HMODULE nt)
{
    typedef NTSTATUS_ (WINAPI *pCr_t)(ULONG64 *, ULONG, ULONG, BOOLEAN, const void *, ULONG, const void *);
    typedef NTSTATUS_ (WINAPI *pUp_t)(const ULONG64 *, const void *, ULONG, const void *, const void *, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *pQr_t)(const ULONG64 *, const void *, const void *, ULONG *, void *, ULONG *);
    typedef NTSTATUS_ (WINAPI *pQi_t)(const ULONG64 *, ULONG, const void *, void *, ULONG);
    typedef NTSTATUS_ (WINAPI *pDd_t)(const ULONG64 *, const void *);
    typedef NTSTATUS_ (WINAPI *pDn_t)(const ULONG64 *);

    pCr_t pCr = (pCr_t)(void *)GetProcAddress(nt, "NtCreateWnfStateName");
    pUp_t pUp = (pUp_t)(void *)GetProcAddress(nt, "NtUpdateWnfStateData");
    pQr_t pQr = (pQr_t)(void *)GetProcAddress(nt, "NtQueryWnfStateData");
    pQi_t pQi = (pQi_t)(void *)GetProcAddress(nt, "NtQueryWnfStateNameInformation");
    pDd_t pDd = (pDd_t)(void *)GetProcAddress(nt, "NtDeleteWnfStateData");
    pDn_t pDn = (pDn_t)(void *)GetProcAddress(nt, "NtDeleteWnfStateName");
    CHECK(pCr && pUp && pQr && pQi && pDd && pDn, "WNF exports present");
    if (!pCr || !pUp || !pQr || !pQi || !pDd || !pDn) return;

    ULONG64 sn = 0;

    /* 1) Safe NULL SD guardrail (Titania returns STATUS_INVALID_PARAMETER, no AV) */
    CHECK(pCr(&sn, 3, 0, FALSE, NULL, 128, NULL) == ST_INVALID_PARAMETER, "WNF NULL SD");

    /* 2) Unaligned SD pointer -> STATUS_DATATYPE_MISALIGNMENT */
    ULONG sd_words[32];
    memset(sd_words, 0, sizeof(sd_words));
    BYTE *unaligned_sd = (BYTE *)sd_words + 1;
    unaligned_sd[0] = 1;
    unaligned_sd[3] = 0x80;
    CHECK(pCr(&sn, 3, 3, FALSE, NULL, 128, unaligned_sd) == ST_DATATYPE_MISALIGNMENT, "WNF unaligned SD");

    /* 3) Unknown revision -> STATUS_UNKNOWN_REVISION (0xC0000058) */
    memset(sd_words, 0, sizeof(sd_words));
    BYTE *sd = (BYTE *)sd_words;
    sd[0] = 0; sd[2] = 0x04; sd[3] = 0x80;
    CHECK(pCr(&sn, 3, 3, FALSE, NULL, 128, sd) == ST_UNKNOWN_REVISION, "WNF rev=0 -> UNKNOWN_REVISION");

    /* 4) DACL with AclSize < 8 at misaligned offset (even with bad Owner/Group) -> STATUS_INVALID_ACL */
    memset(sd_words, 0, sizeof(sd_words));
    sd[0] = 1; sd[2] = 0x04; sd[3] = 0x80;
    sd_words[1] = 20; /* Owner rev=0 */
    sd_words[2] = 51; /* Group misaligned */
    sd_words[4] = 51; /* DACL misaligned, AclSize=0 < 8 */
    CHECK(pCr(&sn, 3, 3, FALSE, NULL, 128, sd) == ST_INVALID_ACL, "WNF DACL sz<8 -> INVALID_ACL");

    /* 5) DACL with AclSize >= 8 at misaligned offset -> STATUS_DATATYPE_MISALIGNMENT */
    memset(sd_words, 0, sizeof(sd_words));
    sd[0] = 1; sd[2] = 0x04; sd[3] = 0x80;
    sd_words[4] = 47; /* misaligned */
    sd[47] = 2; sd[47 + 2] = 16; /* AclSize = 16 >= 8 */
    CHECK(pCr(&sn, 3, 3, FALSE, NULL, 128, sd) == ST_DATATYPE_MISALIGNMENT, "WNF misaligned DACL sz>=8");

    /* 6) Aligned DACL with invalid ACL revision/contents -> STATUS_INVALID_ACL */
    memset(sd_words, 0, sizeof(sd_words));
    sd[0] = 1; sd[2] = 0x04; sd[3] = 0x80;
    sd_words[4] = 24;
    sd[24] = 99; sd[26] = 16; /* bad revision, AclSize=16 */
    CHECK(pCr(&sn, 3, 3, FALSE, NULL, 128, sd) == ST_INVALID_ACL, "WNF bad DACL rev -> INVALID_ACL");

    /* 7) 2-phase SeCaptureSecurityDescriptor order: Owner bad rev + Group misaligned -> DATATYPE_MISALIGNMENT */
    memset(sd_words, 0, sizeof(sd_words));
    sd[0] = 1; sd[2] = 0x04; sd[3] = 0x80;
    sd_words[1] = 20; /* Owner aligned, rev=0 */
    sd_words[2] = 51; /* Group misaligned */
    CHECK(pCr(&sn, 3, 3, FALSE, NULL, 128, sd) == ST_DATATYPE_MISALIGNMENT, "WNF 2-phase Owner+misaligned Group");

    /* 8) Aligned bad Owner SID -> STATUS_INVALID_SID */
    memset(sd_words, 0, sizeof(sd_words));
    sd[0] = 1; sd[2] = 0x04; sd[3] = 0x80;
    sd_words[1] = 20; /* Owner rev=0 */
    CHECK(pCr(&sn, 3, 3, FALSE, NULL, 128, sd) == ST_INVALID_SID, "WNF bad Owner SID -> INVALID_SID");

    /* 8b) R2 review regression (i386/x64): high/wrapping Owner offset must not preempt DACL or alignment checks */
    memset(sd_words, 0, sizeof(sd_words));
    sd[0] = 1; sd[2] = 0x04; sd[3] = 0x80;
    sd_words[1] = 0xFFFF0000u; /* wrapping/OOB Owner */
    sd_words[4] = 24u;         /* DACL AclSize = 0 < 8 */
    CHECK(pCr(&sn, 3, 3, FALSE, NULL, 128, sd) == ST_INVALID_ACL, "WNF OOB Owner + bad DACL -> INVALID_ACL");

    memset(sd_words, 0, sizeof(sd_words));
    sd[0] = 1; sd[2] = 0x00; sd[3] = 0x80; /* no DACL/SACL */
    sd_words[1] = 0xFFFF0001u; /* misaligned + wrapping/OOB Owner */
    CHECK(pCr(&sn, 3, 3, FALSE, NULL, 128, sd) == ST_DATATYPE_MISALIGNMENT,
          "WNF misaligned OOB Owner -> DATATYPE_MISALIGNMENT");

    memset(sd_words, 0, sizeof(sd_words));
    sd[0] = 1; sd[2] = 0x00; sd[3] = 0x80; /* no DACL/SACL */
    sd_words[1] = 0xFFFF0000u; /* aligned + wrapping/OOB Owner */
    CHECK(pCr(&sn, 3, 3, FALSE, NULL, 128, sd) == ST_ACCESS_VIOLATION,
          "WNF aligned OOB Owner -> ACCESS_VIOLATION");

    /* 9) Valid self-relative SD with WnfTemporaryStateName (3) + WnfDataScopeProcess (3) -> INVALID_PARAMETER */
    memset(sd_words, 0, sizeof(sd_words));
    sd[0] = 1; sd[2] = 0x04; sd[3] = 0x80; /* SE_SELF_RELATIVE | SE_DACL_PRESENT, NULL DACL */
    CHECK(pCr(&sn, 3, 3, FALSE, NULL, 256, sd) == ST_INVALID_PARAMETER, "WNF Temp+Process -> INVALID_PARAMETER");

    /* 10) End-to-end happy path: valid self-relative SD with Owner + Group + explicit ACL DACL on Temp+System */
    static const BYTE kWorldSid[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    BYTE acl_buf[64];
    memset(acl_buf, 0, sizeof(acl_buf));
    CHECK(InitializeAcl((PACL)acl_buf, sizeof(acl_buf), ACL_REVISION), "InitializeAcl");
    CHECK(AddAccessAllowedAce((PACL)acl_buf, ACL_REVISION, GENERIC_ALL, (PSID)(void *)kWorldSid), "AddAccessAllowedAce");

    SECURITY_DESCRIPTOR abs_sd;
    CHECK(InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION), "InitSD");
    CHECK(SetSecurityDescriptorOwner(&abs_sd, (PSID)(void *)kWorldSid, FALSE), "SetOwner");
    CHECK(SetSecurityDescriptorGroup(&abs_sd, (PSID)(void *)kWorldSid, FALSE), "SetGroup");
    CHECK(SetSecurityDescriptorDacl(&abs_sd, TRUE, (PACL)acl_buf, FALSE), "SetDacl");

    BYTE rel_sd[256];
    DWORD rel_sz = sizeof(rel_sd);
    CHECK(MakeSelfRelativeSD(&abs_sd, rel_sd, &rel_sz), "MakeSelfRelativeSD");

    /* Absolute SD works too */
    ULONG64 sn_abs = 0;
    CHECK(pCr(&sn_abs, 3, 0, FALSE, NULL, 128, &abs_sd) == ST_SUCCESS && sn_abs != 0, "WNF create absolute SD");
    CHECK(pDn(&sn_abs) == ST_SUCCESS, "WNF delete absolute SD state");

    /* Self-relative SD full pub/sub lifecycle */
    sn = 0;
    CHECK(pCr(&sn, 3, 0, FALSE, NULL, 256, rel_sd) == ST_SUCCESS && sn != 0, "WNF create self-rel SD");
    ULONG exists = 0;
    CHECK(pQi(&sn, 0, NULL, &exists, sizeof(exists)) == ST_SUCCESS && exists == 1, "WNF exists=1");
    const char payload[] = "R11_WNF_DATA";
    CHECK(pUp(&sn, payload, (ULONG)sizeof(payload), NULL, NULL, 99, 1) == ST_UNSUCCESSFUL, "WNF stamp mismatch");
    CHECK(pUp(&sn, payload, (ULONG)sizeof(payload), NULL, NULL, 0, 1) == ST_SUCCESS, "WNF stamp match update");
    BYTE qbuf[64];
    memset(qbuf, 0, sizeof(qbuf));
    ULONG stamp = 0, qsz = sizeof(qbuf);
    CHECK(pQr(&sn, NULL, NULL, &stamp, qbuf, &qsz) == ST_SUCCESS &&
          stamp == 1 && qsz == sizeof(payload) && memcmp(qbuf, payload, sizeof(payload)) == 0,
          "WNF query roundtrip");
    CHECK(pDd(&sn, NULL) == ST_SUCCESS, "WNF delete data");
    qsz = sizeof(qbuf);
    CHECK(pQr(&sn, NULL, NULL, &stamp, qbuf, &qsz) == ST_SUCCESS && qsz == 0, "WNF empty after delete data");
    CHECK(pDn(&sn) == ST_SUCCESS, "WNF delete name");
    exists = 99;
    CHECK(pQi(&sn, 0, NULL, &exists, sizeof(exists)) == ST_SUCCESS && exists == 0, "WNF exists=0 after delete");
}

/* ---- #59: CreateIoRing flags.Required before version + full IoRing lifecycle ---- */
static void test_bug59_ioring(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL, "kernelbase loaded");
    if (!kb) return;

    typedef HRESULT (WINAPI *pCaps_t)(IOR_CAPS_ *);
    typedef HRESULT (WINAPI *pCr_t)(DWORD, IOR_FLAGS_, UINT32, UINT32, HANDLE *);
    typedef HRESULT (WINAPI *pCl_t)(HANDLE);
    typedef HRESULT (WINAPI *pInfo_t)(HANDLE, IOR_INFO_ *);
    typedef BOOL    (WINAPI *pSup_t)(HANDLE, int);
    typedef HRESULT (WINAPI *pRd_t)(HANDLE, IOR_HREF_, IOR_BREF_, UINT32, UINT64, UINT_PTR, DWORD);
    typedef HRESULT (WINAPI *pSub_t)(HANDLE, UINT32, UINT32, UINT32 *);
    typedef HRESULT (WINAPI *pPop_t)(HANDLE, IOR_CQE_ *);

    pCaps_t pCaps = (pCaps_t)(void *)GetProcAddress(kb, "QueryIoRingCapabilities");
    pCr_t   pCr   = (pCr_t)(void *)GetProcAddress(kb, "CreateIoRing");
    pCl_t   pCl   = (pCl_t)(void *)GetProcAddress(kb, "CloseIoRing");
    pInfo_t pInfo = (pInfo_t)(void *)GetProcAddress(kb, "GetIoRingInfo");
    pSup_t  pSup  = (pSup_t)(void *)GetProcAddress(kb, "IsIoRingOpSupported");
    pRd_t   pRd   = (pRd_t)(void *)GetProcAddress(kb, "BuildIoRingReadFile");
    pSub_t  pSub  = (pSub_t)(void *)GetProcAddress(kb, "SubmitIoRing");
    pPop_t  pPop  = (pPop_t)(void *)GetProcAddress(kb, "PopIoRingCompletion");
    CHECK(pCaps && pCr && pCl && pInfo && pSup && pRd && pSub && pPop, "IoRing exports present");
    if (!pCaps || !pCr || !pCl || !pInfo || !pSup || !pRd || !pSub || !pPop) return;

    const HRESULT HR_REQ_FLAG = (HRESULT)0x80460001L;
    const HRESULT HR_BAD_VER  = (HRESULT)0x80460003L;

    /* 1) Narrow Bug #59: Required != 0 takes precedence over invalid version */
    HANDLE r = (HANDLE)(uintptr_t)0xDEAD;
    IOR_FLAGS_ bad_req = { 0x000000FFu, 0 };
    CHECK(pCr(0xFFFFFF2Cu, bad_req, 8, 16, &r) == HR_REQ_FLAG && r == NULL, "IoRing bad ver + bad req -> REQ_FLAG");
    CHECK(pCr(9999u, bad_req, 8, 16, &r) == HR_REQ_FLAG && r == NULL, "IoRing ver 9999 + bad req -> REQ_FLAG");
    CHECK(pCr(0u, (IOR_FLAGS_){ 1u, 0xFFFFu }, 8, 16, &r) == HR_REQ_FLAG, "IoRing ver 0 + bad req -> REQ_FLAG");

    /* 2) Required == 0 + invalid version -> VERSION_NOT_SUPPORTED */
    CHECK(pCr(0u, (IOR_FLAGS_){ 0, 0 }, 8, 16, &r) == HR_BAD_VER, "IoRing ver 0 -> BAD_VER");
    CHECK(pCr(302u, (IOR_FLAGS_){ 0, 0x8000u }, 8, 16, &r) == HR_BAD_VER, "IoRing ver 302 -> BAD_VER");
    CHECK(pCr(300u, (IOR_FLAGS_){ 0, 0 }, 8, 16, NULL) == E_INVALIDARG, "IoRing NULL out -> E_INVALIDARG");

    /* 3) Required == 0 + arbitrary Advisory flags + valid versions -> S_OK */
    static const DWORD good_vers[] = { 1u, 2u, 3u, 300u };
    for (size_t i = 0; i < sizeof(good_vers) / sizeof(good_vers[0]); i++) {
        HANDLE h = NULL;
        CHECK(pCr(good_vers[i], (IOR_FLAGS_){ 0, 0xFFFFFFFFu }, 8, 16, &h) == S_OK && h != NULL,
              "IoRing ver=%lu advisory=ALL", (unsigned long)good_vers[i]);
        if (h) CHECK(pCl(h) == S_OK, "IoRing close ver=%lu", (unsigned long)good_vers[i]);
    }

    /* 4) End-to-end IoRing read roundtrip */
    IOR_CAPS_ caps;
    memset(&caps, 0, sizeof(caps));
    CHECK(pCaps(&caps) == S_OK && caps.MaxVersion >= 3u, "QueryIoRingCapabilities");

    HANDLE ring = NULL;
    CHECK(pCr(300u, (IOR_FLAGS_){ 0, 0x0204u }, 16, 32, &ring) == S_OK && ring != NULL, "CreateIoRing e2e");
    if (ring) {
        IOR_INFO_ info;
        memset(&info, 0, sizeof(info));
        CHECK(pInfo(ring, &info) == S_OK && info.IoRingVersion == 300u && info.Flags.Advisory == 0x0204u, "GetIoRingInfo");
        CHECK(pSup(ring, 1) == TRUE, "IsIoRingOpSupported(READ)");

        WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tdir);
        GetTempFileNameW(tdir, L"r11", 0, tfile);
        const char msg[] = "IORING_R11_PAYLOAD_0123456789";
        HANDLE wf = CreateFileW(tfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(wf != INVALID_HANDLE_VALUE, "create temp file");
        if (wf != INVALID_HANDLE_VALUE) {
            DWORD nw = 0;
            CHECK(WriteFile(wf, msg, (DWORD)sizeof(msg), &nw, NULL) && nw == sizeof(msg), "write temp file");
            CloseHandle(wf);
        }
        HANDLE rf = CreateFileW(tfile, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(rf != INVALID_HANDLE_VALUE, "open temp file");
        if (rf != INVALID_HANDLE_VALUE) {
            char rbuf[64];
            memset(rbuf, 0, sizeof(rbuf));
            IOR_HREF_ href; memset(&href, 0, sizeof(href)); href.Kind = 0; href.Handle.Handle = rf;
            IOR_BREF_ bref; memset(&bref, 0, sizeof(bref)); bref.Kind = 0; bref.Buffer.Address = rbuf;
            CHECK(pRd(ring, href, bref, (UINT32)sizeof(msg), 0, (UINT_PTR)0xCAFEu, 0) == S_OK, "BuildIoRingReadFile");
            UINT32 sub = 0;
            CHECK(pSub(ring, 1, 2000, &sub) == S_OK && sub == 1, "SubmitIoRing");
            IOR_CQE_ cqe;
            memset(&cqe, 0, sizeof(cqe));
            CHECK(pPop(ring, &cqe) == S_OK && cqe.ResultCode == S_OK &&
                  cqe.UserData == (UINT_PTR)0xCAFEu && cqe.Information == sizeof(msg) &&
                  memcmp(rbuf, msg, sizeof(msg)) == 0, "PopIoRingCompletion data match");
            CloseHandle(rf);
        }
        DeleteFileW(tfile);
        CHECK(pCl(ring) == S_OK, "CloseIoRing");
        CHECK(pCl(ring) == E_HANDLE, "CloseIoRing double-close -> E_HANDLE");
    }
}

/* ---- #60: NtCreateTransaction requires recovered TM + full KTM lifecycle ---- */
static void test_bug60_ktm(HMODULE nt)
{
    typedef NTSTATUS_ (WINAPI *pCrTM_t)(HANDLE *, ACCESS_MASK, const OA_ *, const US_ *, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *pRecTM_t)(HANDLE);
    typedef NTSTATUS_ (WINAPI *pCrTx_t)(HANDLE *, ACCESS_MASK, const OA_ *, const GUID *, HANDLE, ULONG, ULONG, ULONG, const LARGE_INTEGER *, const US_ *);
    typedef NTSTATUS_ (WINAPI *pQryTx_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS_ (WINAPI *pSetTx_t)(HANDLE, ULONG, const void *, ULONG);
    typedef NTSTATUS_ (WINAPI *pCmTx_t)(HANDLE, BOOLEAN);
    typedef NTSTATUS_ (WINAPI *pRbTx_t)(HANDLE, BOOLEAN);

    pCrTM_t  pCrTM  = (pCrTM_t)(void *)GetProcAddress(nt, "NtCreateTransactionManager");
    pRecTM_t pRecTM = (pRecTM_t)(void *)GetProcAddress(nt, "NtRecoverTransactionManager");
    pCrTx_t  pCrTx  = (pCrTx_t)(void *)GetProcAddress(nt, "NtCreateTransaction");
    pQryTx_t pQryTx = (pQryTx_t)(void *)GetProcAddress(nt, "NtQueryInformationTransaction");
    pSetTx_t pSetTx = (pSetTx_t)(void *)GetProcAddress(nt, "NtSetInformationTransaction");
    pCmTx_t  pCmTx  = (pCmTx_t)(void *)GetProcAddress(nt, "NtCommitTransaction");
    pRbTx_t  pRbTx  = (pRbTx_t)(void *)GetProcAddress(nt, "NtRollbackTransaction");
    CHECK(pCrTM && pRecTM && pCrTx && pQryTx && pSetTx && pCmTx && pRbTx, "KTM exports present");
    if (!pCrTM || !pRecTM || !pCrTx || !pQryTx || !pSetTx || !pCmTx || !pRbTx) return;

    OA_ oa;
    init_oa(&oa);
    HANDLE htm = NULL;
    CHECK(pCrTM(&htm, 0x000F003Fu, &oa, NULL, 1 /* VOLATILE */, 0) == ST_SUCCESS && htm != NULL, "CreateTM volatile");
    if (!htm) return;

    /* 1) Narrow Bug #60: unrecovered TM rejected by NtCreateTransaction with STATUS_INVALID_PARAMETER */
    US_ desc;
    init_us(&desc, L"nt_tx_1");
    HANDLE htx = NULL;
    CHECK(pCrTx(&htx, 0x0012003Fu, &oa, NULL, htm, 0, 0, 0, NULL, &desc) == ST_INVALID_PARAMETER && htx == NULL,
          "NtCreateTransaction on unrecovered volatile TM -> INVALID_PARAMETER");

    /* Sibling: TransactionBindInformation onto unrecovered TM also rejected */
    HANDLE htx_def = NULL;
    CHECK(pCrTx(&htx_def, 0x001F003Fu, NULL, NULL, NULL, 0, 0, 0, NULL, NULL) == ST_SUCCESS && htx_def != NULL,
          "NtCreateTransaction default TM (NULL)");
    if (htx_def) {
        CHECK(pSetTx(htx_def, 4 /* TransactionBindInformation */, &htm, sizeof(htm)) == ST_INVALID_PARAMETER,
              "TransactionBindInformation unrecovered TM -> INVALID_PARAMETER");
    }

    /* 2) After NtRecoverTransactionManager, both NtCreateTransaction and Bind succeed */
    CHECK(pRecTM(htm) == ST_SUCCESS, "NtRecoverTransactionManager");
    if (htx_def) {
        CHECK(pSetTx(htx_def, 4, &htm, sizeof(htm)) == ST_SUCCESS, "TransactionBindInformation recovered TM");
        CloseHandle(htx_def);
    }

    CHECK(pCrTx(&htx, 0x0012003Fu, &oa, NULL, htm, 0, 0, 0, NULL, &desc) == ST_SUCCESS && htx != NULL,
          "NtCreateTransaction on recovered volatile TM");
    if (htx) {
        TX_BASIC_INFO_ bi;
        memset(&bi, 0, sizeof(bi));
        ULONG rl = 0;
        CHECK(pQryTx(htx, 0, &bi, sizeof(bi), &rl) == ST_SUCCESS && bi.State == 1 && bi.Outcome == 1,
              "TX Basic active/undetermined");
        CHECK(pRbTx(htx, TRUE) == ST_SUCCESS, "NtRollbackTransaction");
        CHECK(pCmTx(htx, TRUE) == ST_TX_ALREADY_ABORTED, "NtCommitTransaction after rollback -> ALREADY_ABORTED");
        CHECK(pQryTx(htx, 0, &bi, sizeof(bi), &rl) == ST_SUCCESS && bi.Outcome == 3, "TX Outcome aborted=3");
        CloseHandle(htx);
    }

    /* Commit lifecycle on recovered TM */
    HANDLE htx2 = NULL;
    CHECK(pCrTx(&htx2, 0x001F003Fu, &oa, NULL, htm, 0, 0, 0, NULL, NULL) == ST_SUCCESS && htx2 != NULL, "TX2 create");
    if (htx2) {
        CHECK(pCmTx(htx2, TRUE) == ST_SUCCESS, "TX2 commit");
        CHECK(pRbTx(htx2, TRUE) == ST_TX_ALREADY_COMMITTED, "TX2 rollback after commit -> ALREADY_COMMITTED");
        CloseHandle(htx2);
    }
    CloseHandle(htm);
}

/* ---- #61: NtQueryAuxiliaryCounterFrequency, NtCreateEnclave, NtCreateProfile(Ex) ---- */
static void test_bug61_prof_enclave(HMODULE nt)
{
    typedef NTSTATUS_ (WINAPI *pAux_t)(ULONG64 *);
    typedef NTSTATUS_ (WINAPI *pEn_t)(HANDLE, void **, ULONG_PTR, SIZE_T, SIZE_T, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS_ (WINAPI *pCP_t)(HANDLE *, HANDLE, void *, SIZE_T, ULONG, ULONG *, ULONG, ULONG, ULONG_PTR);
    typedef NTSTATUS_ (WINAPI *pCPEx_t)(HANDLE *, HANDLE, void *, SIZE_T, ULONG, ULONG *, ULONG, ULONG, USHORT, GRP_AFF_ *);
    typedef NTSTATUS_ (WINAPI *pP1_t)(HANDLE);

    pAux_t  pAux  = (pAux_t)(void *)GetProcAddress(nt, "NtQueryAuxiliaryCounterFrequency");
    pEn_t   pEn   = (pEn_t)(void *)GetProcAddress(nt, "NtCreateEnclave");
    pCP_t   pCP   = (pCP_t)(void *)GetProcAddress(nt, "NtCreateProfile");
    pCPEx_t pCPEx = (pCPEx_t)(void *)GetProcAddress(nt, "NtCreateProfileEx");
    pP1_t   pSt   = (pP1_t)(void *)GetProcAddress(nt, "NtStartProfile");
    pP1_t   pSp   = (pP1_t)(void *)GetProcAddress(nt, "NtStopProfile");
    CHECK(pAux && pEn && pCP && pCPEx && pSt && pSp, "prof/enclave exports present");
    if (!pAux || !pEn || !pCP || !pCPEx || !pSt || !pSp) return;

    BYTE *gp = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(gp != NULL, "alloc guard page");

    /* 1) NtQueryAuxiliaryCounterFrequency: probe writable, then STATUS_NOT_SUPPORTED */
    ULONG64 freq = 0x1122334455667788ULL;
    CHECK(pAux(&freq) == ST_NOT_SUPPORTED, "NtQueryAuxiliaryCounterFrequency -> NOT_SUPPORTED");
    CHECK(pAux(NULL) == ST_ACCESS_VIOLATION, "NtQueryAuxiliaryCounterFrequency(NULL) -> AV");
    if (gp) {
        DWORD oldp = 0;
        VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
        CHECK(pAux((ULONG64 *)gp) == ST_GUARD_PAGE_VIOLATION, "NtQueryAuxiliaryCounterFrequency(guard) -> GUARD");
    }

    /* 2) NtCreateEnclave: probes & proc handle check preserved, then STATUS_NOT_SUPPORTED even for bad type/size=0 */
    void *ebase = NULL;
    ULONG eerr = 77;
    CHECK(pEn(GetCurrentProcess(), &ebase, 0, 0, 0, 0x9999u, NULL, 0, &eerr) == ST_NOT_SUPPORTED && eerr == 0,
          "NtCreateEnclave(type=0x9999, size=0) -> NOT_SUPPORTED");
    CHECK(pEn((HANDLE)(uintptr_t)0x7FF0, &ebase, 0, 0, 0, 0x9999u, NULL, 0, &eerr) == ST_INVALID_HANDLE,
          "NtCreateEnclave(bad handle) -> INVALID_HANDLE");
    CHECK(pEn((HANDLE)(LONG_PTR)-2, &ebase, 0, 0, 0, 0x10u, NULL, 0, &eerr) == ST_OBJECT_TYPE_MISMATCH,
          "NtCreateEnclave(thread pseudo-handle) -> TYPE_MISMATCH");
    CHECK(pEn(GetCurrentProcess(), NULL, 0, 0, 0, 0x10u, NULL, 0, &eerr) == ST_ACCESS_VIOLATION,
          "NtCreateEnclave(NULL base) -> AV");

    /* 3) NtCreateProfile / NtCreateProfileEx: buf_size == 0 -> STATUS_INVALID_PARAMETER_7 before handle lookup */
    HANDLE hpr = NULL;
    CHECK(pCP(&hpr, (HANDLE)(uintptr_t)0x7FF0, NULL, 0, 0, NULL, 0, 0, 0) == ST_INVALID_PARAMETER_7,
          "NtCreateProfile(bad proc, buf_size=0) -> INVALID_PARAMETER_7");
    GRP_AFF_ ga = { 1, 0, { 0, 0, 0 } };
    CHECK(pCPEx(&hpr, (HANDLE)(uintptr_t)0x7FF0, NULL, 0, 0, NULL, 0, 0, 1, &ga) == ST_INVALID_PARAMETER_7,
          "NtCreateProfileEx(bad proc, buf_size=0) -> INVALID_PARAMETER_7");
    /* Non-zero buf_size with bad proc still returns STATUS_INVALID_HANDLE */
    ULONG buckets[64];
    memset(buckets, 0, sizeof(buckets));
    CHECK(pCP(&hpr, (HANDLE)(uintptr_t)0x7FF0, (void *)0x10000, 4096, 6, buckets, sizeof(buckets), 0, 1) == ST_INVALID_HANDLE,
          "NtCreateProfile(bad proc, buf_size>0) -> INVALID_HANDLE");

    /* 4) General end-to-end Profile lifecycle */
    CHECK(pCP(&hpr, GetCurrentProcess(), (void *)0x10000, 4096, 6, buckets, 16, 0, 1) == ST_BUFFER_TOO_SMALL,
          "NtCreateProfile small non-zero buf -> BUFFER_TOO_SMALL");
    hpr = NULL;
    CHECK(pCP(&hpr, GetCurrentProcess(), (void *)0x10000, 4096, 6, buckets, sizeof(buckets), 0, 1) == ST_SUCCESS && hpr != NULL,
          "NtCreateProfile happy path");
    if (hpr) {
        CHECK(pSp(hpr) == ST_PROFILING_NOT_STARTED, "NtStopProfile before start");
        CHECK(pSt(hpr) == ST_SUCCESS, "NtStartProfile");
        CHECK(pSt(hpr) == ST_PROFILING_NOT_STOPPED, "NtStartProfile twice");
        CHECK(pSp(hpr) == ST_SUCCESS, "NtStopProfile");
        CloseHandle(hpr);
    }
    HANDLE hpr2 = NULL;
    CHECK(pCPEx(&hpr2, GetCurrentProcess(), (void *)0x10000, 4096, 6, buckets, sizeof(buckets), 0, 1, &ga) == ST_SUCCESS && hpr2 != NULL,
          "NtCreateProfileEx happy path");
    if (hpr2) CloseHandle(hpr2);
    CHECK(pSt((HANDLE)(uintptr_t)0x7FF0) == ST_INVALID_HANDLE, "NtStartProfile bad handle");
    CHECK(pSp((HANDLE)(uintptr_t)0x7FF0) == ST_INVALID_HANDLE, "NtStopProfile bad handle");

    if (gp) VirtualFree(gp, 0, MEM_RELEASE);
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll handle");
    if (nt) {
        test_bug58_wnf(nt);
        test_bug59_ioring();
        test_bug60_ktm(nt);
        test_bug61_prof_enclave(nt);
    }
    if (g_fails == 0) {
        printf("TEST_FUZZ_R11_1440 OK\n");
        return 0;
    }
    printf("TEST_FUZZ_R11_1440 FAILED (%d)\n", g_fails);
    return 1;
}
