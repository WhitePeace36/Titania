/*
 * Regression tests for Pass-1 Win11 26100 Waves F20 + F22 parity fixes:
 *   - Wave F20 (#82): ntdll i386 WoW64 ALPC parity
 *       * AlpcMaxAllowedMessageLength(): 65535 (x64) vs 65519 (i386 WoW64)
 *       * NtAlpcSetInformation(ALPC_PORT_MESSAGE_ZONE_INFO /* 5 * /): short/wrong
 *         length returns 0xC000000D (x64) vs 0xC0000004 (i386 WoW64)
 *       * NtAlpcSendWaitReceivePort: WoW64 thunks 24-byte PORT_MESSAGE32 using
 *         DataLength alone (ignoring 32-bit TotalLength) and rejects oversized
 *         DataLength with STATUS_PORT_MESSAGE_TOO_LONG (0xC000002F) before
 *         MessageId validation; x64 rejects TotalLength != hdr + DataLength with
 *         0xC000000D and TotalLength > MaxMessageLength with 0xC000002F; plus
 *         end-to-end ALPC request/reply round-trip at boundary payload size.
 *   - Wave F22 (#88-#89): webauthn.dll Win11 26100 parity
 *       * #88: WebAuthNGetErrorName & WebAuthNGetW3CExceptionDOMError exact W3C
 *         DOMException names and 0x8070xxxx HRESULTs
 *       * #89: WebAuthNAuthenticatorMakeCredential & WebAuthNAuthenticatorGetAssertion
 *         HWND validation (NULL / bogus / destroyed HWND -> NTE_INVALID_PARAMETER
 *         before cancellation & COSE checks; valid HWND full end-to-end flow).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* =========================================================================
 * Wave F20 (#82): ntdll ALPC x64 + i386 WoW64 parity
 * ========================================================================= */
typedef LONG NTSTATUS_;
#define ST_OK                   ((NTSTATUS_)0x00000000L)
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS_)0xC0000004L)
#define ST_INVALID_PARAMETER    ((NTSTATUS_)0xC000000DL)
#define ST_PORT_MESSAGE_TOO_LONG ((NTSTATUS_)0xC000002FL)
#define ST_OBJECTID_NOT_FOUND   ((NTSTATUS_)0xC00002F0L)
#define ST_INVALID_MESSAGE      ((NTSTATUS_)0xC0000702L)

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } F20_USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; F20_USTR *ObjectName; ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQos; } F20_OA;
typedef struct { HANDLE UniqueProcess; HANDLE UniqueThread; } F20_CID;

typedef struct {
    union {
        struct { USHORT DataLength; USHORT TotalLength; } s1;
        ULONG Length;
    } u1;
    union {
        struct { USHORT Type; USHORT DataInfoOffset; } s2;
        ULONG ZeroInit;
    } u2;
    F20_CID ClientId;
    ULONG   MessageId;
    union {
        SIZE_T ClientViewSize;
        ULONG  CallbackId;
    } u3;
} F20_PORT_MSG;

typedef struct {
    ULONG Flags;
    SECURITY_QUALITY_OF_SERVICE SecurityQos;
    SIZE_T MaxMessageLength;
    SIZE_T MemoryBandwidth;
    SIZE_T MaxPoolUsage;
    SIZE_T MaxSectionSize;
    SIZE_T MaxViewSize;
    SIZE_T MaxTotalSectionSize;
    ULONG  DupObjectTypes;
#ifdef _WIN64
    ULONG  Reserved;
#endif
} F20_ALPC_ATTR;

typedef struct {
    PVOID Buffer;
    ULONG Size;
} F20_ALPC_ZONE;

typedef SIZE_T    (WINAPI *pAlpcMax_t)(void);
typedef NTSTATUS_ (WINAPI *pAlpcCreate_t)(HANDLE *, F20_OA *, F20_ALPC_ATTR *);
typedef NTSTATUS_ (WINAPI *pAlpcConnect_t)(HANDLE *, F20_USTR *, F20_OA *, F20_ALPC_ATTR *, ULONG, PSID, F20_PORT_MSG *, SIZE_T *, PVOID, PVOID, LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *pAlpcAccept_t)(HANDLE *, HANDLE, ULONG, F20_OA *, F20_ALPC_ATTR *, PVOID, F20_PORT_MSG *, PVOID, BOOLEAN);
typedef NTSTATUS_ (WINAPI *pAlpcSWR_t)(HANDLE, ULONG, F20_PORT_MSG *, PVOID, F20_PORT_MSG *, SIZE_T *, PVOID, LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *pAlpcSetInfo_t)(HANDLE, ULONG, PVOID, ULONG);

typedef struct {
    pAlpcConnect_t pConnect;
    WCHAR          name[96];
    SIZE_T         max_msg;
    HANDLE         cli_port;
    NTSTATUS_      st;
} f20_cli_ctx;

static DWORD WINAPI f20_alpc_cli_thread(void *arg)
{
    f20_cli_ctx *c = (f20_cli_ctx *)arg;
    F20_USTR us = { (USHORT)(wcslen(c->name) * 2u), (USHORT)((wcslen(c->name) + 1u) * 2u), c->name };
    F20_ALPC_ATTR pa;
    memset(&pa, 0, sizeof(pa));
    pa.MaxMessageLength = c->max_msg;
    LARGE_INTEGER to;
    to.QuadPart = -30000000LL;
    c->st = c->pConnect(&c->cli_port, &us, NULL, &pa, 0, NULL, NULL, NULL, NULL, NULL, &to);
    return 0;
}

static int f20_make_alpc_pair(HMODULE nt, int tag, SIZE_T max_msg, HANDLE *out_l, HANDLE *out_s, HANDLE *out_c)
{
    *out_l = *out_s = *out_c = NULL;
    pAlpcCreate_t  pCreate  = (pAlpcCreate_t)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    pAlpcConnect_t pConnect = (pAlpcConnect_t)(void *)GetProcAddress(nt, "NtAlpcConnectPort");
    pAlpcAccept_t  pAccept  = (pAlpcAccept_t)(void *)GetProcAddress(nt, "NtAlpcAcceptConnectPort");
    pAlpcSWR_t     pSWR     = (pAlpcSWR_t)(void *)GetProcAddress(nt, "NtAlpcSendWaitReceivePort");
    if (!pCreate || !pConnect || !pAccept || !pSWR) return 0;

    f20_cli_ctx c;
    memset(&c, 0, sizeof(c));
    c.pConnect = pConnect;
    c.max_msg = max_msg;
    _snwprintf(c.name, 96, L"\\RPC Control\\tt_f20_%lu_%d", (unsigned long)GetCurrentProcessId(), tag);

    F20_USTR us = { (USHORT)(wcslen(c.name) * 2u), (USHORT)((wcslen(c.name) + 1u) * 2u), c.name };
    F20_OA oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.ObjectName = &us;
    F20_ALPC_ATTR pa;
    memset(&pa, 0, sizeof(pa));
    pa.MaxMessageLength = max_msg;

    HANDLE hl = NULL;
    if (pCreate(&hl, &oa, &pa) != ST_OK || !hl) return 0;

    HANDLE th = CreateThread(NULL, 0, f20_alpc_cli_thread, &c, 0, NULL);
    if (!th) { CloseHandle(hl); return 0; }

    struct { F20_PORT_MSG hdr; BYTE pad[64]; } rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    SIZE_T rsz = sizeof(rmsg);
    LARGE_INTEGER to;
    to.QuadPart = -30000000LL;
    NTSTATUS_ st = pSWR(hl, 0, NULL, NULL, &rmsg.hdr, &rsz, NULL, &to);
    HANDLE hs = NULL;
    if (st == ST_OK)
        st = pAccept(&hs, hl, 0, NULL, &pa, NULL, &rmsg.hdr, NULL, TRUE);
    if (st != ST_OK || !hs) {
        if (hs) CloseHandle(hs);
        CloseHandle(hl);
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
        if (c.cli_port) CloseHandle(c.cli_port);
        return 0;
    }
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    if (c.st != ST_OK || !c.cli_port) {
        CloseHandle(hs);
        CloseHandle(hl);
        if (c.cli_port) CloseHandle(c.cli_port);
        return 0;
    }
    *out_l = hl;
    *out_s = hs;
    *out_c = c.cli_port;
    return 1;
}

typedef struct {
    pAlpcSWR_t pSWR;
    HANDLE     hl;
    SIZE_T     expect_len;
    NTSTATUS_  recv_st;
    NTSTATUS_  reply_st;
    int        payload_ok;
} f20_echo_ctx;

static DWORD WINAPI f20_alpc_echo_thread(void *arg)
{
    f20_echo_ctx *c = (f20_echo_ctx *)arg;
    struct { F20_PORT_MSG hdr; BYTE body[512]; } rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    SIZE_T rsz = sizeof(rmsg);
    LARGE_INTEGER to;
    to.QuadPart = -30000000LL;
    c->recv_st = c->pSWR(c->hl, 0, NULL, NULL, &rmsg.hdr, &rsz, NULL, &to);
    if (c->recv_st == ST_OK) {
        c->payload_ok = (rmsg.hdr.u1.s1.DataLength == c->expect_len &&
                         rmsg.hdr.u1.s1.TotalLength == (USHORT)(sizeof(F20_PORT_MSG) + c->expect_len) &&
                         rmsg.body[0] == 0x5Au && rmsg.body[c->expect_len - 1] == 0xA5u);
        rmsg.body[0] = 0x3Cu;
        rmsg.hdr.u2.s2.DataInfoOffset = 0;
        c->reply_st = c->pSWR(c->hl, 0, &rmsg.hdr, NULL, NULL, NULL, NULL, NULL);
    }
    return 0;
}

static void test_wave_f20_alpc_wow64(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pAlpcMax_t     pMax     = (pAlpcMax_t)(void *)GetProcAddress(nt, "AlpcMaxAllowedMessageLength");
    pAlpcSetInfo_t pSetInfo = (pAlpcSetInfo_t)(void *)GetProcAddress(nt, "NtAlpcSetInformation");
    pAlpcSWR_t     pSWR     = (pAlpcSWR_t)(void *)GetProcAddress(nt, "NtAlpcSendWaitReceivePort");
    CHECK(pMax && pSetInfo && pSWR, "F20 ntdll ALPC exports present");
    if (!pMax || !pSetInfo || !pSWR) return;

    /* 1. AlpcMaxAllowedMessageLength(): 65535 on x64, 65519 (0xFFEF) on i386 WoW64 */
#ifdef _WIN64
    const SIZE_T want_max = 65535u;
    const NTSTATUS_ want_zone_badlen = ST_INVALID_PARAMETER;
#else
    const SIZE_T want_max = 65519u;
    const NTSTATUS_ want_zone_badlen = ST_INFO_LENGTH_MISMATCH;
#endif
    CHECK(pMax() == want_max, "AlpcMaxAllowedMessageLength == %lu (want %lu)",
          (unsigned long)pMax(), (unsigned long)want_max);

    HANDLE hl = NULL, hs = NULL, hc = NULL;
    CHECK(f20_make_alpc_pair(nt, 82, 512, &hl, &hs, &hc), "create ALPC pair (max=512)");
    if (!hl) return;

    /* 2. NtAlpcSetInformation(ALPC_PORT_MESSAGE_ZONE_INFO = 5) length parity */
    BYTE zbuf[1024];
    memset(zbuf, 0, sizeof(zbuf));
    F20_ALPC_ZONE zi = { zbuf, sizeof(zbuf) };
    CHECK(pSetInfo(hl, 5, &zi, sizeof(zi)) == ST_OK, "zone exact len == 0");
    CHECK(pSetInfo(hl, 5, &zi, 2) == want_zone_badlen,
          "zone short len=2 -> 0x%08lx (want 0x%08lx)",
          (unsigned long)pSetInfo(hl, 5, &zi, 2), (unsigned long)want_zone_badlen);
    BYTE bigz[32];
    memset(bigz, 0, sizeof(bigz));
    memcpy(bigz, &zi, sizeof(zi));
    CHECK(pSetInfo(hl, 5, bigz, sizeof(zi) + 4) == want_zone_badlen,
          "zone oversized len -> 0x%08lx", (unsigned long)want_zone_badlen);
    F20_ALPC_ZONE zi_bad = { NULL, 1024 };
    CHECK(pSetInfo(hl, 5, &zi_bad, sizeof(zi_bad)) == ST_INVALID_PARAMETER,
          "zone NULL buffer with exact len -> 0xC000000D");

    /* 3. NtAlpcSendWaitReceivePort PORT_MESSAGE header & WoW64 thunk validation */
    LARGE_INTEGER zto;
    zto.QuadPart = 0;
    struct { F20_PORT_MSG hdr; BYTE body[512]; } m, r;

    /* Exact MaxMessageLength boundary payload succeeds; +1 returns STATUS_PORT_MESSAGE_TOO_LONG */
    const USHORT max_payload = (USHORT)(512u - sizeof(F20_PORT_MSG));
    memset(&m, 0, sizeof(m));
    m.hdr.u1.s1.DataLength = max_payload;
    m.hdr.u1.s1.TotalLength = 512u;
    m.body[0] = 0x5Au;
    m.body[max_payload - 1] = 0xA5u;

    f20_echo_ctx ectx;
    memset(&ectx, 0, sizeof(ectx));
    ectx.pSWR = pSWR;
    ectx.hl = hl;
    ectx.expect_len = max_payload;
    HANDLE eth = CreateThread(NULL, 0, f20_alpc_echo_thread, &ectx, 0, NULL);
    CHECK(eth != NULL, "create echo thread");
    if (eth) {
        memset(&r, 0, sizeof(r));
        SIZE_T rsz = sizeof(r);
        LARGE_INTEGER to;
        to.QuadPart = -30000000LL;
        NTSTATUS_ st = pSWR(hc, 0x20000u /* ALPC_MSGFLG_SYNC_REQUEST */, &m.hdr, NULL, &r.hdr, &rsz, NULL, &to);
        WaitForSingleObject(eth, 3000);
        CloseHandle(eth);
        CHECK(st == ST_OK && ectx.recv_st == ST_OK && ectx.reply_st == ST_OK && ectx.payload_ok,
              "ALPC boundary-size sync roundtrip st=0x%08lx ok=%d", (unsigned long)st, ectx.payload_ok);
        CHECK(r.hdr.u1.s1.DataLength == max_payload && r.body[0] == 0x3Cu && r.body[max_payload - 1] == 0xA5u,
              "ALPC boundary-size reply data intact");
    }

    /* Payload +1 past MaxMessageLength -> STATUS_PORT_MESSAGE_TOO_LONG (0xC000002F) on BOTH arches */
    memset(&m, 0, sizeof(m));
    m.hdr.u1.s1.DataLength = (USHORT)(max_payload + 1u);
    m.hdr.u1.s1.TotalLength = 513u;
    CHECK(pSWR(hc, 0, &m.hdr, NULL, NULL, NULL, NULL, &zto) == ST_PORT_MESSAGE_TOO_LONG,
          "oversized TotalLength==hdr+DataLength > MaxMessageLength -> 0xC000002F");

    /* Mismatched 32-bit TotalLength cases from Win11 26100 p8s1 mut_alpc_msg */
    static const USHORT kBadTotals[5] = { 0, 1, 36, 40, 128 };
    for (int i = 0; i < 5; i++) {
        memset(&m, 0, sizeof(m));
        m.hdr.u1.s1.DataLength = 8;
        m.hdr.u1.s1.TotalLength = kBadTotals[i];
        memcpy(m.body, "WOW64OK!", 8);
        NTSTATUS_ st = pSWR(hc, 0, &m.hdr, NULL, NULL, NULL, NULL, &zto);
#ifdef _WIN64
        CHECK(st == ST_INVALID_PARAMETER, "x64 dlen=8 tlen=%u -> 0xC000000D (got 0x%08lx)",
              (unsigned)kBadTotals[i], (unsigned long)st);
#else
        CHECK(st == ST_OK, "i386 WoW64 dlen=8 tlen=%u -> 0 (got 0x%08lx)",
              (unsigned)kBadTotals[i], (unsigned long)st);
        if (st == ST_OK) {
            memset(&r, 0, sizeof(r));
            SIZE_T dsz = sizeof(r);
            NTSTATUS_ dst = pSWR(hl, 0, NULL, NULL, &r.hdr, &dsz, NULL, &zto);
            CHECK(dst == ST_OK && r.hdr.u1.s1.DataLength == 8 &&
                  r.hdr.u1.s1.TotalLength == sizeof(F20_PORT_MSG) + 8 &&
                  memcmp(r.body, "WOW64OK!", 8) == 0,
                  "i386 WoW64 normalized TotalLength and preserved payload (tlen=%u)", (unsigned)kBadTotals[i]);
        }
#endif
    }

    /* Huge DataLength (32767 / 32768 / 41736 / 65288) on small stack buffer:
     * i386 WoW64 returns 0xC000002F (before MessageId check & without over-reading);
     * x64 rejects mismatched TotalLength with 0xC000000D. */
    {
        static const struct { USHORT dlen, tlen; ULONG mid; } kHuge[] = {
            { 65288, 127, 0u },
            { 32767,  32, 0xFF000000u },
            { 32768,   0, 0x00008000u },
            { 41736,  32, 0u },
            { 32776,  32, 0u },
        };
        for (size_t i = 0; i < sizeof(kHuge) / sizeof(kHuge[0]); i++) {
            BYTE small_buf[128];
            memset(small_buf, 0, sizeof(small_buf));
            F20_PORT_MSG *pm = (F20_PORT_MSG *)small_buf;
            pm->u1.s1.DataLength = kHuge[i].dlen;
            pm->u1.s1.TotalLength = kHuge[i].tlen;
            pm->MessageId = kHuge[i].mid;
            NTSTATUS_ st = pSWR(hc, 0, pm, NULL, NULL, NULL, NULL, &zto);
#ifdef _WIN64
            CHECK(st == ST_INVALID_PARAMETER, "x64 huge dlen=%u tlen=%u -> 0xC000000D (got 0x%08lx)",
                  (unsigned)kHuge[i].dlen, (unsigned)kHuge[i].tlen, (unsigned long)st);
#else
            CHECK(st == ST_PORT_MESSAGE_TOO_LONG, "i386 huge dlen=%u tlen=%u mid=0x%lx -> 0xC000002F (got 0x%08lx)",
                  (unsigned)kHuge[i].dlen, (unsigned)kHuge[i].tlen, (unsigned long)kHuge[i].mid, (unsigned long)st);
#endif
        }
    }

    /* DataInfoOffset != 0 still returns 0xC000000D even when TotalLength == 0 on i386 */
    memset(&m, 0, sizeof(m));
    m.hdr.u1.s1.DataLength = 8;
    m.hdr.u1.s1.TotalLength = 0;
    m.hdr.u2.s2.DataInfoOffset = 0x0010;
    CHECK(pSWR(hc, 0, &m.hdr, NULL, NULL, NULL, NULL, &zto) == ST_INVALID_PARAMETER,
          "DataInfoOffset=0x10 with tlen=0 -> 0xC000000D");

    /* ClientId / unknown MessageId checks still fire when DataLength is valid */
    memset(&m, 0, sizeof(m));
    m.hdr.u1.s1.DataLength = 8;
    m.hdr.u1.s1.TotalLength = (USHORT)(sizeof(F20_PORT_MSG) + 8);
    m.hdr.ClientId.UniqueProcess = (HANDLE)(uintptr_t)4u;
    CHECK(pSWR(hc, 0, &m.hdr, NULL, NULL, NULL, NULL, &zto) == ST_INVALID_MESSAGE,
          "non-zero ClientId -> 0xC0000702");

    m.hdr.ClientId.UniqueProcess = NULL;
    m.hdr.MessageId = 0x80000001u;
    CHECK(pSWR(hc, 0, &m.hdr, NULL, NULL, NULL, NULL, &zto) == ST_OBJECTID_NOT_FOUND,
          "unknown mid bit31=1 -> 0xC00002F0");

    CloseHandle(hc);
    CloseHandle(hs);
    CloseHandle(hl);
}

/* =========================================================================
 * Wave F22 (#88-#89): webauthn.dll DOM error mapping & HWND validation
 * ========================================================================= */
typedef struct { DWORD dwVersion; LPCWSTR pwszId; LPCWSTR pwszName; LPCWSTR pwszIcon; } F22_WA_RP;
typedef struct { DWORD dwVersion; DWORD cbId; PBYTE pbId; LPCWSTR pwszName; LPCWSTR pwszIcon; LPCWSTR pwszDisplayName; } F22_WA_USER;
typedef struct { DWORD dwVersion; DWORD cbClientDataJSON; PBYTE pbClientDataJSON; LPCWSTR pwszHashAlgId; } F22_WA_CD;
typedef struct { DWORD dwVersion; LPCWSTR pwszCredentialType; LONG lAlg; } F22_WA_CP;
typedef struct { DWORD cCredentialParameters; F22_WA_CP *pCredentialParameters; } F22_WA_CPS;
typedef struct { DWORD dwVersion; DWORD cbId; PBYTE pbId; LPCWSTR pwszCredentialType; } F22_WA_CRED;
typedef struct { DWORD cCredentials; F22_WA_CRED *pCredentials; } F22_WA_CREDS;
typedef struct { DWORD cExtensions; PVOID pExtensions; } F22_WA_EXTS;

typedef struct {
    DWORD        dwVersion;
    DWORD        dwTimeoutMilliseconds;
    F22_WA_CREDS CredentialList;
    F22_WA_EXTS  Extensions;
    DWORD        dwAuthenticatorAttachment;
    BOOL         bRequireResidentKey;
    DWORD        dwUserVerificationRequirement;
    DWORD        dwAttestationConveyancePreference;
    DWORD        dwFlags;
    GUID        *pCancellationId;
} F22_WA_MAKE_V2;

typedef struct {
    DWORD        dwVersion;
    DWORD        dwTimeoutMilliseconds;
    F22_WA_CREDS CredentialList;
    F22_WA_EXTS  Extensions;
    DWORD        dwAuthenticatorAttachment;
    DWORD        dwUserVerificationRequirement;
    DWORD        dwFlags;
    LPCWSTR      pwszU2fAppId;
    BOOL        *pbU2fAppId;
    GUID        *pCancellationId;
} F22_WA_ASSERT_V3;

typedef struct {
    DWORD dwVersion;
    LPCWSTR pwszFormatType;
    DWORD cbAuthenticatorData;
    PBYTE pbAuthenticatorData;
    DWORD cbAttestation;
    PBYTE pbAttestation;
    DWORD dwAttestationDecodeType;
    PVOID pvAttestationDecode;
    DWORD cbAttestationObject;
    PBYTE pbAttestationObject;
    DWORD cbCredentialId;
    PBYTE pbCredentialId;
} F22_WA_ATTEST;

typedef struct {
    DWORD dwVersion;
    DWORD cbAuthenticatorData;
    PBYTE pbAuthenticatorData;
    DWORD cbSignature;
    PBYTE pbSignature;
    F22_WA_CRED Credential;
    PBYTE pbUserId;
    DWORD cbUserId;
} F22_WA_ASSERT;

typedef const WCHAR *(WINAPI *fn_wa_errname)(HRESULT);
typedef HRESULT      (WINAPI *fn_wa_domerr)(HRESULT);
typedef HRESULT      (WINAPI *fn_wa_getcancel)(GUID *);
typedef HRESULT      (WINAPI *fn_wa_cancel)(const GUID *);
typedef HRESULT      (WINAPI *fn_wa_make)(HWND, const F22_WA_RP *, const F22_WA_USER *, const F22_WA_CPS *, const F22_WA_CD *, const void *, F22_WA_ATTEST **);
typedef HRESULT      (WINAPI *fn_wa_assert)(HWND, LPCWSTR, const F22_WA_CD *, const void *, F22_WA_ASSERT **);
typedef void         (WINAPI *fn_wa_free_att)(F22_WA_ATTEST *);
typedef void         (WINAPI *fn_wa_free_as)(F22_WA_ASSERT *);
typedef HRESULT      (WINAPI *fn_wa_del)(DWORD, const BYTE *);

static void test_wave_f22_webauthn(void)
{
    HMODULE hwa = LoadLibraryW(L"webauthn.dll");
    CHECK(hwa != NULL, "LoadLibraryW(webauthn.dll)");
    if (!hwa) return;

    fn_wa_errname   pErrName   = (fn_wa_errname)(void *)GetProcAddress(hwa, "WebAuthNGetErrorName");
    fn_wa_domerr    pDomErr    = (fn_wa_domerr)(void *)GetProcAddress(hwa, "WebAuthNGetW3CExceptionDOMError");
    fn_wa_getcancel pGetCancel = (fn_wa_getcancel)(void *)GetProcAddress(hwa, "WebAuthNGetCancellationId");
    fn_wa_cancel    pCancel    = (fn_wa_cancel)(void *)GetProcAddress(hwa, "WebAuthNCancelCurrentOperation");
    fn_wa_make      pMake      = (fn_wa_make)(void *)GetProcAddress(hwa, "WebAuthNAuthenticatorMakeCredential");
    fn_wa_assert    pAssert    = (fn_wa_assert)(void *)GetProcAddress(hwa, "WebAuthNAuthenticatorGetAssertion");
    fn_wa_free_att  pFreeAtt   = (fn_wa_free_att)(void *)GetProcAddress(hwa, "WebAuthNFreeCredentialAttestation");
    fn_wa_free_as   pFreeAs    = (fn_wa_free_as)(void *)GetProcAddress(hwa, "WebAuthNFreeAssertion");
    fn_wa_del       pDel       = (fn_wa_del)(void *)GetProcAddress(hwa, "WebAuthNDeletePlatformCredential");
    CHECK(pErrName && pDomErr && pGetCancel && pCancel && pMake && pAssert && pFreeAtt && pFreeAs && pDel,
          "F22 webauthn exports present");
    if (!pErrName || !pDomErr || !pGetCancel || !pCancel || !pMake || !pAssert || !pFreeAtt || !pFreeAs || !pDel) {
        FreeLibrary(hwa);
        return;
    }

    /* Bug #88: exact Win11 26100 WebAuthNGetErrorName + WebAuthNGetW3CExceptionDOMError (0x8070xxxx) */
    static const struct { HRESULT in_hr; const WCHAR *want_name; HRESULT want_dom; } kErrMap[] = {
        { S_OK,                    L"Success",           S_OK },
        { (HRESULT)0x8009000Fu,    L"InvalidStateError", (HRESULT)0x8070000Bu }, /* NTE_EXISTS */
        { (HRESULT)0x80090029u,    L"ConstraintError",   (HRESULT)0x8070001Au }, /* NTE_NOT_SUPPORTED */
        { (HRESULT)0x80070032u,    L"ConstraintError",   (HRESULT)0x8070001Au }, /* ERROR_NOT_SUPPORTED */
        { (HRESULT)0x80090023u,    L"ConstraintError",   (HRESULT)0x8070001Au }, /* NTE_TOKEN_KEYSET_STORAGE_FULL */
        { (HRESULT)0x80090027u,    L"NotSupportedError", (HRESULT)0x80700009u }, /* NTE_INVALID_PARAMETER */
        { (HRESULT)0x80090036u,    L"NotAllowedError",   (HRESULT)0x80700023u }, /* NTE_USER_CANCELLED */
        { (HRESULT)0x800704C7u,    L"NotAllowedError",   (HRESULT)0x80700023u }, /* ERROR_CANCELLED */
        { (HRESULT)0x80090011u,    L"NotAllowedError",   (HRESULT)0x80700023u }, /* NTE_NOT_FOUND */
        { (HRESULT)0x80090035u,    L"NotAllowedError",   (HRESULT)0x80700023u }, /* NTE_DEVICE_NOT_FOUND */
        { (HRESULT)0x8009002Au,    L"NotAllowedError",   (HRESULT)0x80700023u }, /* NTE_NO_MORE_ITEMS */
        { (HRESULT)0x800705B4u,    L"NotAllowedError",   (HRESULT)0x80700023u }, /* ERROR_TIMEOUT */
        { (HRESULT)0x80070057u,    L"UnknownError",      (HRESULT)0x80700000u }, /* E_INVALIDARG */
        { (HRESULT)0x80004005u,    L"UnknownError",      (HRESULT)0x80700000u }, /* E_FAIL */
        { (HRESULT)0x80123456u,    L"UnknownError",      (HRESULT)0x80700000u }, /* unknown */
    };
    for (size_t i = 0; i < sizeof(kErrMap) / sizeof(kErrMap[0]); i++) {
        const WCHAR *got_name = pErrName(kErrMap[i].in_hr);
        HRESULT got_dom = pDomErr(kErrMap[i].in_hr);
        CHECK(got_name != NULL && wcscmp(got_name, kErrMap[i].want_name) == 0,
              "WebAuthNGetErrorName(0x%08lx) got '%ls' want '%ls'",
              (unsigned long)kErrMap[i].in_hr, got_name ? got_name : L"(null)", kErrMap[i].want_name);
        CHECK(got_dom == kErrMap[i].want_dom,
              "WebAuthNGetW3CExceptionDOMError(0x%08lx) got 0x%08lx want 0x%08lx",
              (unsigned long)kErrMap[i].in_hr, (unsigned long)got_dom, (unsigned long)kErrMap[i].want_dom);
    }

    /* Bug #89: HWND validation in MakeCredential & GetAssertion */
    GUID cid;
    memset(&cid, 0, sizeof(cid));
    CHECK(pGetCancel(&cid) == S_OK && pCancel(&cid) == S_OK, "pre-cancel GUID");

    const char *cjson = "{\"type\":\"webauthn.create\",\"challenge\":\"dGVzdA\",\"origin\":\"https://f22.test\"}";
    const char *ajson = "{\"type\":\"webauthn.get\",\"challenge\":\"dGVzdA\",\"origin\":\"https://f22.test\"}";
    F22_WA_CD ccd = { 1, (DWORD)strlen(cjson), (BYTE *)cjson, L"SHA-256" };
    F22_WA_CD acd = { 1, (DWORD)strlen(ajson), (BYTE *)ajson, L"SHA-256" };
    BYTE uid[4] = { 1, 2, 3, 4 };
    F22_WA_RP rp = { 1, L"f22.test", L"F22", NULL };
    F22_WA_USER us = { 1, sizeof(uid), uid, L"u", NULL, L"U" };
    F22_WA_CP cp_ok = { 1, L"public-key", -7 };
    F22_WA_CP cp_bad = { 1, L"public-key", -999 };
    F22_WA_CPS cps_ok = { 1, &cp_ok };
    F22_WA_CPS cps_bad = { 1, &cp_bad };

    F22_WA_MAKE_V2 mopts;
    memset(&mopts, 0, sizeof(mopts));
    mopts.dwVersion = 2;
    mopts.dwTimeoutMilliseconds = 100;
    mopts.pCancellationId = &cid;

    F22_WA_ASSERT_V3 aopts;
    memset(&aopts, 0, sizeof(aopts));
    aopts.dwVersion = 3;
    aopts.dwTimeoutMilliseconds = 100;
    aopts.pCancellationId = &cid;

    F22_WA_ATTEST *att = (F22_WA_ATTEST *)(uintptr_t)0xdead;
    F22_WA_ASSERT *as  = (F22_WA_ASSERT *)(uintptr_t)0xdead;

    /* NULL & bogus HWND rejected with NTE_INVALID_PARAMETER (0x80090027) BEFORE cancellation & COSE checks */
    CHECK(pMake(NULL, &rp, &us, &cps_ok, &ccd, &mopts, &att) == (HRESULT)0x80090027u && att == NULL,
          "MakeCredential(NULL, cancelled) -> 0x80090027");
    CHECK(pMake(NULL, &rp, &us, &cps_bad, &ccd, NULL, &att) == (HRESULT)0x80090027u && att == NULL,
          "MakeCredential(NULL, alg=-999) -> 0x80090027");
    CHECK(pMake((HWND)(uintptr_t)0xDEADBEEFu, &rp, &us, &cps_ok, &ccd, &mopts, &att) == (HRESULT)0x80090027u && att == NULL,
          "MakeCredential(bogus HWND) -> 0x80090027");

    CHECK(pAssert(NULL, L"f22.test", &acd, &aopts, &as) == (HRESULT)0x80090027u && as == NULL,
          "GetAssertion(NULL, cancelled) -> 0x80090027");
    CHECK(pAssert((HWND)(uintptr_t)0xDEADBEEFu, L"f22.test", &acd, &aopts, &as) == (HRESULT)0x80090027u && as == NULL,
          "GetAssertion(bogus HWND) -> 0x80090027");

    /* Destroyed real HWND also rejected with NTE_INVALID_PARAMETER; live HWND proceeds to cancellation/COSE/platform */
    HWND htmp = CreateWindowExW(0, L"STATIC", L"f22", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(htmp != NULL && IsWindow(htmp), "CreateWindowExW message-only HWND");
    if (htmp) {
        CHECK(pMake(htmp, &rp, &us, &cps_ok, &ccd, &mopts, &att) == (HRESULT)0x80090036u && att == NULL,
              "MakeCredential(live HWND, cancelled) -> NTE_USER_CANCELLED");
        CHECK(pMake(htmp, &rp, &us, &cps_bad, &ccd, NULL, &att) == (HRESULT)0x80090029u && att == NULL,
              "MakeCredential(live HWND, alg=-999) -> NTE_NOT_SUPPORTED");
        CHECK(pAssert(htmp, L"f22.test", &acd, &aopts, &as) == (HRESULT)0x80090036u && as == NULL,
              "GetAssertion(live HWND, cancelled) -> NTE_USER_CANCELLED");

        /* End-to-end platform passkey MakeCredential -> GetAssertion -> Delete with live HWND */
        SetEnvironmentVariableW(L"TITANIA_WEBAUTHN_PLATFORM", L"1");
        att = NULL;
        HRESULT hr = pMake(htmp, &rp, &us, &cps_ok, &ccd, NULL, &att);
        CHECK(hr == S_OK && att != NULL && att->cbCredentialId == 32,
              "platform MakeCredential(live HWND) hr=0x%08lx", (unsigned long)hr);
        if (att) {
            BYTE cred_id[32];
            memcpy(cred_id, att->pbCredentialId, 32);
            F22_WA_CRED allow = { 1, 32, cred_id, L"public-key" };
            F22_WA_ASSERT_V3 aok;
            memset(&aok, 0, sizeof(aok));
            aok.dwVersion = 3;
            aok.CredentialList.cCredentials = 1;
            aok.CredentialList.pCredentials = &allow;

            as = NULL;
            hr = pAssert(htmp, L"f22.test", &acd, &aok, &as);
            CHECK(hr == S_OK && as != NULL && as->cbAuthenticatorData == 37 && as->cbSignature >= 64,
                  "platform GetAssertion(live HWND) hr=0x%08lx", (unsigned long)hr);
            if (as) {
                DWORD sc = ((DWORD)as->pbAuthenticatorData[33] << 24) | ((DWORD)as->pbAuthenticatorData[34] << 16) |
                           ((DWORD)as->pbAuthenticatorData[35] << 8)  | (DWORD)as->pbAuthenticatorData[36];
                CHECK(sc == 1, "signCount == 1 (got %lu)", (unsigned long)sc);
                pFreeAs(as);
            }
            CHECK(pDel(32, cred_id) == S_OK, "DeletePlatformCredential cleanup");
            pFreeAtt(att);
        }
        SetEnvironmentVariableW(L"TITANIA_WEBAUTHN_PLATFORM", NULL);

        DestroyWindow(htmp);
        CHECK(!IsWindow(htmp), "destroyed HWND no longer valid");
        CHECK(pMake(htmp, &rp, &us, &cps_ok, &ccd, &mopts, &att) == (HRESULT)0x80090027u && att == NULL,
              "MakeCredential(destroyed HWND) -> 0x80090027");
        CHECK(pAssert(htmp, L"f22.test", &acd, &aopts, &as) == (HRESULT)0x80090027u && as == NULL,
              "GetAssertion(destroyed HWND) -> 0x80090027");
    }

    FreeLibrary(hwa);
}

int main(void)
{
    test_wave_f20_alpc_wow64();
    test_wave_f22_webauthn();
    if (g_fails) {
        fprintf(stderr, "TEST_FUZZ_F20_F22_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_FUZZ_F20_F22_1440 OK\n");
    return 0;
}
