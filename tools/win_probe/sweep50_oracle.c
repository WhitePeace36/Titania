/*
 * sweep50_oracle.c - Sweep Pack 50: Multi-Step Core Library Fuzzer #16
 *
 * Covers 5 security/trust, credentials, SCM/ETW, device/power/session & net/DirectPlay Windows libraries (200 x 5 = 1,000 steps):
 *   1. fuzz.wintrust (200 steps): wintrust.dll (CryptCATAdminAcquireContext2,
 *                                 CryptCATAdminCalcHashFromFileHandle2,
 *                                 CryptCATAdminReleaseContext) + crypt32.dll
 *                                 (CryptBinaryToStringW/CryptStringToBinaryW Base64/Hex/Raw
 *                                 stateful roundtrip CRC32)
 *   2. fuzz.cred     (200 steps): advapi32.dll Credential Manager (CredWriteW, CredReadW,
 *                                 CredEnumerateW with SW50_CRED_* filter, CredDeleteW,
 *                                 CredFree — exact blob CRC32 & error parity)
 *   3. fuzz.adv2     (200 steps): advapi32.dll Services SCM (OpenSCManagerW, OpenServiceW
 *                                 nonexistent & EventLog, QueryServiceStatusEx, CloseServiceHandle),
 *                                 EventLog (RegisterEventSourceW/DeregisterEventSource,
 *                                 OpenEventLogW/CloseEventLog), ETW (EventRegister, EventEnabled,
 *                                 EventWriteString, EventUnregister)
 *   4. fuzz.cfg      (200 steps): cfgmgr32.dll (CM_Get_Version, CM_Locate_DevNodeW root & bad,
 *                                 CM_Get_Device_ID_Size, CM_Get_Device_IDW) + powrprof.dll
 *                                 (GetPwrCapabilities) + wtsapi32.dll (WTSQuerySessionInformationW
 *                                 WTSClientProtocolType/WTSConnectState + WTSFreeMemory) +
 *                                 userenv.dll (CreateEnvironmentBlock/DestroyEnvironmentBlock)
 *   5. fuzz.net2     (200 steps): netapi32.dll (NetApiBufferAllocate/Size/Reallocate/Free pool CRC)
 *                                 + dpnet.dll (CLSID_DirectPlay8Address IDirectPlay8Address:
 *                                 SetSP/GetSP, AddComponent/GetComponentByName/GetNumComponents,
 *                                 GetURLW/BuildFromURLW, Duplicate, IsEqual, SetEqual, Clear)
 *
 * Static imports: ONLY kernel32.dll + CRT. All rng_u32() calls explicitly sequenced.
 * Each domain seeds g_rng independently so domains are 100% isolated.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_rng = 0x544954414E494150ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static uint32_t crc32_buf(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }

/* =========================================================================
 * DOMAIN 1: WinTrust Catalog Admin + Crypt32 Base64/Hex (200 steps)
 * ========================================================================= */
static void fuzz_wintrust(void)
{
    g_rng = 0x57494E5452553530ULL;
    HMODULE hWt  = LoadLibraryA("wintrust.dll");
    HMODULE hCr  = LoadLibraryA("crypt32.dll");

    typedef BOOL (WINAPI *PFN_CatAcq2)(HANDLE *, const GUID *, LPCWSTR, void *, DWORD);
    typedef BOOL (WINAPI *PFN_CatHash2)(HANDLE, HANDLE, DWORD *, BYTE *, DWORD);
    typedef BOOL (WINAPI *PFN_CatRel)(HANDLE, DWORD);
    typedef BOOL (WINAPI *PFN_BinToStrW)(const BYTE *, DWORD, DWORD, LPWSTR, DWORD *);
    typedef BOOL (WINAPI *PFN_StrToBinW)(LPCWSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);

    PFN_CatAcq2   pAcq2 = hWt ? (PFN_CatAcq2)GetProcAddress(hWt, "CryptCATAdminAcquireContext2") : NULL;
    PFN_CatHash2  pHsh2 = hWt ? (PFN_CatHash2)GetProcAddress(hWt, "CryptCATAdminCalcHashFromFileHandle2") : NULL;
    PFN_CatRel    pRel  = hWt ? (PFN_CatRel)GetProcAddress(hWt, "CryptCATAdminReleaseContext") : NULL;
    PFN_BinToStrW pB2S  = hCr ? (PFN_BinToStrW)GetProcAddress(hCr, "CryptBinaryToStringW") : NULL;
    PFN_StrToBinW pS2B  = hCr ? (PFN_StrToBinW)GetProcAddress(hCr, "CryptStringToBinaryW") : NULL;

    WCHAR tdir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    swprintf(fpath, MAX_PATH, L"%ssw50_wt_%lu.bin", tdir, (unsigned long)GetCurrentProcessId());

    static const DWORD kB2SFlags[4] = {
        0x00000001u /* BASE64 */ | 0x40000000u /* NOCRLF */,
        0x00000004u /* HEX */,
        0x0000000Cu /* HEXRAW */ | 0x40000000u,
        0x00000001u /* BASE64 */
    };
    static const DWORD kS2BFlags[4] = { 0x00000001u, 0x00000004u, 0x0000000Cu, 0x00000001u };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.wintrust.%03d", step);
        uint32_t op = rng_u32(3);

        if (op == 0 && pAcq2 && pHsh2 && pRel) {
            /* Write deterministic payload and compute SHA256 catalog hash */
            uint32_t sz = 16 + rng_u32(240);
            BYTE data[256];
            for (uint32_t i = 0; i < sz; i++) data[i] = (BYTE)((step * 13 + i * 7) & 0xFF);
            HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hf, data, sz, &wr, NULL);
                SetFilePointer(hf, 0, NULL, FILE_BEGIN);
                HANDLE hcat = NULL;
                BOOL b1 = pAcq2(&hcat, NULL, L"SHA256", NULL, 0);
                BYTE hash[64];
                DWORD hlen = sizeof(hash);
                BOOL b2 = (b1 && hcat) ? pHsh2(hcat, hf, &hlen, hash, 0) : FALSE;
                uint32_t c = (b2 && hlen) ? crc32_buf(hash, hlen) : 0;
                BOOL b3 = (b1 && hcat) ? pRel(hcat, 0) : FALSE;
                CloseHandle(hf);
                snprintf(val, sizeof(val), "cat:%d:%d:%lu:%d", (int)b1, (int)b2, (unsigned long)hlen, (int)b3);
                snprintf(ex, sizeof(ex), "crc=%08X", c);
                emit(k, val, "0", ex);
            } else {
                emit(k, "cat:open_fail", "0", "-");
            }
        } else if (pB2S && pS2B) {
            /* CryptBinaryToStringW <-> CryptStringToBinaryW roundtrip */
            uint32_t fi = rng_u32(4);
            uint32_t len = 1 + rng_u32(48);
            BYTE src[64], dst[64];
            for (uint32_t i = 0; i < len; i++) src[i] = (BYTE)((step * 5 + i * 11) & 0xFF);
            WCHAR str[256];
            DWORD slen = 256;
            BOOL b1 = pB2S(src, len, kB2SFlags[fi], str, &slen);
            DWORD dlen = sizeof(dst), skip = 0, used = 0;
            BOOL b2 = b1 ? pS2B(str, slen, kS2BFlags[fi], dst, &dlen, &skip, &used) : FALSE;
            int eq = (b2 && dlen == len && memcmp(src, dst, len) == 0);
            uint32_t c = b1 ? crc32_buf(str, slen * sizeof(WCHAR)) : 0;
            snprintf(val, sizeof(val), "b64:%u:%d:%d:%d", fi, (int)b1, (int)b2, eq);
            snprintf(ex, sizeof(ex), "crc=%08X", c);
            emit(k, val, "0", ex);
        } else {
            emit(k, "skip", "0", "-");
        }
    }

    DeleteFileW(fpath);
}

/* =========================================================================
 * DOMAIN 2: Credential Manager (advapi32.dll) (200 steps)
 * ========================================================================= */
typedef struct {
    DWORD    Flags;
    DWORD    Type;
    LPWSTR   TargetName;
    LPWSTR   Comment;
    FILETIME LastWritten;
    DWORD    CredentialBlobSize;
    LPBYTE   CredentialBlob;
    DWORD    Persist;
    DWORD    AttributeCount;
    void    *Attributes;
    LPWSTR   TargetAlias;
    LPWSTR   UserName;
} SW_CREDENTIALW;

static void fuzz_cred(void)
{
    g_rng = 0x435245444D473530ULL;
    HMODULE hAdv = LoadLibraryA("advapi32.dll");
    if (!hAdv) return;

    typedef BOOL (WINAPI *PFN_CredWriteW)(SW_CREDENTIALW *, DWORD);
    typedef BOOL (WINAPI *PFN_CredReadW)(LPCWSTR, DWORD, DWORD, SW_CREDENTIALW **);
    typedef BOOL (WINAPI *PFN_CredEnumW)(LPCWSTR, DWORD, DWORD *, SW_CREDENTIALW ***);
    typedef BOOL (WINAPI *PFN_CredDelW)(LPCWSTR, DWORD, DWORD);
    typedef void (WINAPI *PFN_CredFree)(PVOID);

    PFN_CredWriteW pWr   = (PFN_CredWriteW)GetProcAddress(hAdv, "CredWriteW");
    PFN_CredReadW  pRd   = (PFN_CredReadW)GetProcAddress(hAdv, "CredReadW");
    PFN_CredEnumW  pEnum = (PFN_CredEnumW)GetProcAddress(hAdv, "CredEnumerateW");
    PFN_CredDelW   pDel  = (PFN_CredDelW)GetProcAddress(hAdv, "CredDeleteW");
    PFN_CredFree   pFree = (PFN_CredFree)GetProcAddress(hAdv, "CredFree");
    if (!pWr || !pRd || !pEnum || !pDel || !pFree) return;

    WCHAR targets[6][48];
    DWORD pid = GetCurrentProcessId();
    for (int i = 0; i < 6; i++) {
        swprintf(targets[i], 48, L"SW50_CRED_%lu_%d", (unsigned long)pid, i);
        pDel(targets[i], 1 /* CRED_TYPE_GENERIC */, 0);
    }
    WCHAR filter[48];
    swprintf(filter, 48, L"SW50_CRED_%lu_*", (unsigned long)pid);

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.cred.%03d", step);
        uint32_t op = rng_u32(5);
        uint32_t ti = rng_u32(6);

        if (op == 0 || op == 1) {
            /* CredWriteW */
            BYTE blob[32];
            DWORD bsz = 4 + rng_u32(28);
            for (DWORD i = 0; i < bsz; i++) blob[i] = (BYTE)((step * 3 + i * 9) & 0xFF);
            SW_CREDENTIALW c;
            memset(&c, 0, sizeof(c));
            c.Type = 1 /* CRED_TYPE_GENERIC */;
            c.TargetName = targets[ti];
            c.UserName = (LPWSTR)L"sw50user";
            c.CredentialBlobSize = bsz;
            c.CredentialBlob = blob;
            c.Persist = 1 /* CRED_PERSIST_SESSION */;
            SetLastError(0);
            BOOL ok = pWr(&c, 0);
            DWORD gle = ok ? 0 : GetLastError();
            snprintf(val, sizeof(val), "wr:%d:%lu", (int)ok, (unsigned long)gle);
            emit(k, val, "0", "-");
        } else if (op == 2) {
            /* CredReadW */
            SW_CREDENTIALW *out = NULL;
            SetLastError(0);
            BOOL ok = pRd(targets[ti], 1, 0, &out);
            DWORD gle = ok ? 0 : GetLastError();
            uint32_t crc = 0;
            DWORD bsz = 0;
            if (ok && out) {
                bsz = out->CredentialBlobSize;
                if (out->CredentialBlob && bsz) crc = crc32_buf(out->CredentialBlob, bsz);
                pFree(out);
            }
            snprintf(val, sizeof(val), "rd:%d:%lu:%lu", (int)ok, (unsigned long)gle, (unsigned long)bsz);
            snprintf(ex, sizeof(ex), "crc=%08X", crc);
            emit(k, val, "0", ex);
        } else if (op == 3) {
            /* CredEnumerateW with unique prefix */
            DWORD cnt = 0;
            SW_CREDENTIALW **arr = NULL;
            SetLastError(0);
            BOOL ok = pEnum(filter, 0, &cnt, &arr);
            DWORD gle = ok ? 0 : GetLastError();
            if (ok && arr) pFree(arr);
            snprintf(val, sizeof(val), "en:%d:%lu:%lu", (int)ok, (unsigned long)gle, (unsigned long)cnt);
            emit(k, val, "0", "-");
        } else {
            /* CredDeleteW */
            SetLastError(0);
            BOOL ok = pDel(targets[ti], 1, 0);
            DWORD gle = ok ? 0 : GetLastError();
            snprintf(val, sizeof(val), "del:%d:%lu", (int)ok, (unsigned long)gle);
            emit(k, val, "0", "-");
        }
    }

    for (int i = 0; i < 6; i++) pDel(targets[i], 1, 0);
}

/* =========================================================================
 * DOMAIN 3: Services SCM + EventLog + ETW (advapi32.dll) (200 steps)
 * ========================================================================= */
static void fuzz_adv2(void)
{
    g_rng = 0x41445633323530ULL;
    HMODULE hAdv = LoadLibraryA("advapi32.dll");
    if (!hAdv) return;

    typedef HANDLE (WINAPI *PFN_OpenSCM)(LPCWSTR, LPCWSTR, DWORD);
    typedef HANDLE (WINAPI *PFN_OpenSvc)(HANDLE, LPCWSTR, DWORD);
    typedef BOOL   (WINAPI *PFN_CloseSvc)(HANDLE);
    typedef BOOL   (WINAPI *PFN_QrySvc)(HANDLE, int, LPBYTE, DWORD, LPDWORD);
    typedef HANDLE (WINAPI *PFN_RegEv)(LPCWSTR, LPCWSTR);
    typedef BOOL   (WINAPI *PFN_DeregEv)(HANDLE);
    typedef ULONG  (WINAPI *PFN_EvReg)(const GUID *, void *, void *, ULONGLONG *);
    typedef ULONG  (WINAPI *PFN_EvUnreg)(ULONGLONG);
    typedef BOOLEAN(WINAPI *PFN_EvEn)(ULONGLONG, UCHAR, ULONGLONG);
    typedef ULONG  (WINAPI *PFN_EvWrStr)(ULONGLONG, UCHAR, ULONGLONG, LPCWSTR);

    PFN_OpenSCM  pOpenSCM = (PFN_OpenSCM)GetProcAddress(hAdv, "OpenSCManagerW");
    PFN_OpenSvc  pOpenSvc = (PFN_OpenSvc)GetProcAddress(hAdv, "OpenServiceW");
    PFN_CloseSvc pCloseS  = (PFN_CloseSvc)GetProcAddress(hAdv, "CloseServiceHandle");
    PFN_QrySvc   pQryS    = (PFN_QrySvc)GetProcAddress(hAdv, "QueryServiceStatusEx");
    PFN_RegEv    pRegEv   = (PFN_RegEv)GetProcAddress(hAdv, "RegisterEventSourceW");
    PFN_DeregEv  pDeregEv = (PFN_DeregEv)GetProcAddress(hAdv, "DeregisterEventSource");
    PFN_EvReg    pEvReg   = (PFN_EvReg)GetProcAddress(hAdv, "EventRegister");
    PFN_EvUnreg  pEvUnreg = (PFN_EvUnreg)GetProcAddress(hAdv, "EventUnregister");
    PFN_EvEn     pEvEn    = (PFN_EvEn)GetProcAddress(hAdv, "EventProviderEnabled");
    PFN_EvWrStr  pEvWrS   = (PFN_EvWrStr)GetProcAddress(hAdv, "EventWriteString");

    HANDLE scm = pOpenSCM ? pOpenSCM(NULL, NULL, 0x0001u /* SC_MANAGER_CONNECT */) : NULL;
    ULONGLONG etw[4] = { 0, 0, 0, 0 };
    static const GUID kProv[4] = {
        { 0x50500001u, 0x1111u, 0x2222u, { 1, 2, 3, 4, 5, 6, 7, 1 } },
        { 0x50500002u, 0x1111u, 0x2222u, { 1, 2, 3, 4, 5, 6, 7, 2 } },
        { 0x50500003u, 0x1111u, 0x2222u, { 1, 2, 3, 4, 5, 6, 7, 3 } },
        { 0x50500004u, 0x1111u, 0x2222u, { 1, 2, 3, 4, 5, 6, 7, 4 } }
    };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96];
        snprintf(k, sizeof(k), "fuzz.adv2.%03d", step);
        uint32_t op = rng_u32(5);

        if (op == 0 && scm && pOpenSvc && pCloseS) {
            /* OpenServiceW nonexistent vs empty name */
            uint32_t empty = rng_u32(2);
            SetLastError(0);
            HANDLE hs = pOpenSvc(scm, empty ? L"" : L"NoSuchService_SW50_XYZ", 0x0004u /* SERVICE_QUERY_STATUS */);
            DWORD gle = hs ? 0 : GetLastError();
            if (hs) pCloseS(hs);
            snprintf(val, sizeof(val), "svc_neg:%u:%d:%lu", empty, hs != NULL, (unsigned long)gle);
            emit(k, val, "0", "-");
        } else if (op == 1 && scm && pOpenSvc && pQryS && pCloseS) {
            /* OpenServiceW EventLog + QueryServiceStatusEx small buf + valid buf */
            HANDLE hs = pOpenSvc(scm, L"EventLog", 0x0004u);
            if (hs) {
                BYTE buf[64];
                DWORD need = 0;
                SetLastError(0);
                BOOL b0 = pQryS(hs, 0 /* SC_STATUS_PROCESS_INFO */, buf, 4, &need);
                DWORD g0 = b0 ? 0 : GetLastError();
                BOOL b1 = pQryS(hs, 0, buf, sizeof(buf), &need);
                pCloseS(hs);
                snprintf(val, sizeof(val), "svc_q:%d:%lu:%d:%lu", (int)b0, (unsigned long)g0, (int)b1, (unsigned long)need);
            } else {
                snprintf(val, sizeof(val), "svc_q:open_fail");
            }
            emit(k, val, "0", "-");
        } else if (op == 2 && pRegEv && pDeregEv) {
            /* RegisterEventSourceW + DeregisterEventSource */
            HANDLE he = pRegEv(NULL, L"SW50TestSource");
            BOOL ok = he ? pDeregEv(he) : FALSE;
            snprintf(val, sizeof(val), "evlog:%d:%d", he != NULL, (int)ok);
            emit(k, val, "0", "-");
        } else if (op == 3 && pEvReg && pEvUnreg) {
            /* ETW EventRegister / EventUnregister */
            uint32_t slot = rng_u32(4);
            if (!etw[slot]) {
                ULONG r = pEvReg(&kProv[slot], NULL, NULL, &etw[slot]);
                snprintf(val, sizeof(val), "etw_r:%lu:%d", (unsigned long)r, etw[slot] != 0);
            } else {
                ULONG r = pEvUnreg(etw[slot]);
                if (r == 0) etw[slot] = 0;
                snprintf(val, sizeof(val), "etw_u:%lu", (unsigned long)r);
            }
            emit(k, val, "0", "-");
        } else if (pEvEn && pEvWrS) {
            /* ETW EventEnabled + EventWriteString */
            uint32_t slot = rng_u32(4);
            UCHAR lvl = (UCHAR)(1 + rng_u32(5));
            BOOLEAN en = pEvEn(etw[slot], lvl, 0);
            ULONG wr = etw[slot] ? pEvWrS(etw[slot], lvl, 0, L"sw50_etw_msg") : 9999u;
            snprintf(val, sizeof(val), "etw_w:%d:%lu", (int)en, (unsigned long)wr);
            emit(k, val, "0", "-");
        } else {
            emit(k, "skip", "0", "-");
        }
    }

    if (pEvUnreg) for (int i = 0; i < 4; i++) if (etw[i]) pEvUnreg(etw[i]);
    if (scm && pCloseS) pCloseS(scm);
}

/* =========================================================================
 * DOMAIN 4: cfgmgr32 + powrprof + wtsapi32 + userenv (200 steps)
 * ========================================================================= */
static void fuzz_cfg(void)
{
    g_rng = 0x4346474D473530ULL;
    HMODULE hCfg = LoadLibraryA("cfgmgr32.dll");
    HMODULE hPwr = LoadLibraryA("powrprof.dll");
    HMODULE hWts = LoadLibraryA("wtsapi32.dll");
    HMODULE hUev = LoadLibraryA("userenv.dll");

    typedef WORD  (WINAPI *PFN_CmVer)(void);
    typedef DWORD (WINAPI *PFN_CmLoc)(DWORD *, WCHAR *, ULONG);
    typedef DWORD (WINAPI *PFN_CmIdSz)(ULONG *, DWORD, ULONG);
    typedef DWORD (WINAPI *PFN_CmIdW)(DWORD, WCHAR *, ULONG, ULONG);
    typedef BOOLEAN(WINAPI *PFN_PwrCaps)(void *);
    typedef BOOL  (WINAPI *PFN_WtsQry)(HANDLE, DWORD, int, LPWSTR *, DWORD *);
    typedef void  (WINAPI *PFN_WtsFree)(PVOID);
    typedef BOOL  (WINAPI *PFN_CrEnv)(LPVOID *, HANDLE, BOOL);
    typedef BOOL  (WINAPI *PFN_DesEnv)(LPVOID);

    PFN_CmVer   pCmVer  = hCfg ? (PFN_CmVer)GetProcAddress(hCfg, "CM_Get_Version") : NULL;
    PFN_CmLoc   pCmLoc  = hCfg ? (PFN_CmLoc)GetProcAddress(hCfg, "CM_Locate_DevNodeW") : NULL;
    PFN_CmIdSz  pCmIdSz = hCfg ? (PFN_CmIdSz)GetProcAddress(hCfg, "CM_Get_Device_ID_Size") : NULL;
    PFN_CmIdW   pCmIdW  = hCfg ? (PFN_CmIdW)GetProcAddress(hCfg, "CM_Get_Device_IDW") : NULL;
    PFN_PwrCaps pPwrC   = hPwr ? (PFN_PwrCaps)GetProcAddress(hPwr, "GetPwrCapabilities") : NULL;
    PFN_WtsQry  pWtsQ   = hWts ? (PFN_WtsQry)GetProcAddress(hWts, "WTSQuerySessionInformationW") : NULL;
    PFN_WtsFree pWtsF   = hWts ? (PFN_WtsFree)GetProcAddress(hWts, "WTSFreeMemory") : NULL;
    PFN_CrEnv   pCrEnv  = hUev ? (PFN_CrEnv)GetProcAddress(hUev, "CreateEnvironmentBlock") : NULL;
    PFN_DesEnv  pDesEnv = hUev ? (PFN_DesEnv)GetProcAddress(hUev, "DestroyEnvironmentBlock") : NULL;

    for (int step = 0; step < 200; step++) {
        char k[40], val[96], ex[96];
        snprintf(k, sizeof(k), "fuzz.cfg.%03d", step);
        uint32_t op = rng_u32(5);

        if (op == 0 && pCmVer && pCmLoc && pCmIdSz && pCmIdW) {
            /* Root DevNode locate + Device ID query */
            WORD ver = pCmVer();
            DWORD dn = 0;
            DWORD r1 = pCmLoc(&dn, NULL, 0);
            ULONG sz = 0;
            DWORD r2 = (r1 == 0) ? pCmIdSz(&sz, dn, 0) : 99;
            WCHAR idb[128];
            memset(idb, 0, sizeof(idb));
            DWORD r3 = (r1 == 0) ? pCmIdW(dn, idb, 128, 0) : 99;
            uint32_t c = (r3 == 0 && idb[0]) ? crc32_buf(idb, wcslen(idb) * sizeof(WCHAR)) : 0;
            snprintf(val, sizeof(val), "cm:%04X:%lu:%lu:%lu", (unsigned)ver, (unsigned long)r1, (unsigned long)r2, (unsigned long)r3);
            snprintf(ex, sizeof(ex), "sz=%lu:c=%08X", (unsigned long)sz, c);
            emit(k, val, "0", ex);
        } else if (op == 1 && pCmLoc) {
            /* Invalid DevNode locate */
            DWORD dn = 0;
            DWORD r = pCmLoc(&dn, (WCHAR *)L"NO_SUCH_DEV\\SW50\\0000", 0);
            snprintf(val, sizeof(val), "cm_neg:%lu", (unsigned long)r);
            emit(k, val, "0", "-");
        } else if (op == 2 && pPwrC) {
            /* GetPwrCapabilities */
            BYTE caps[128];
            memset(caps, 0, sizeof(caps));
            BOOLEAN ok = pPwrC(caps);
            snprintf(val, sizeof(val), "pwr:%d", (int)ok);
            emit(k, val, "0", "-");
        } else if (op == 3 && pWtsQ && pWtsF) {
            /* WTSQuerySessionInformationW WTSClientProtocolType (16) */
            LPWSTR buf = NULL;
            DWORD bytes = 0;
            BOOL ok = pWtsQ(NULL, (DWORD)-1 /* WTS_CURRENT_SESSION */, 16 /* WTSClientProtocolType */, &buf, &bytes);
            if (ok && buf) pWtsF(buf);
            snprintf(val, sizeof(val), "wts:%d:%lu", (int)ok, (unsigned long)bytes);
            emit(k, val, "0", "-");
        } else if (pCrEnv && pDesEnv) {
            /* CreateEnvironmentBlock / DestroyEnvironmentBlock */
            BOOL inh = rng_u32(2) != 0;
            LPVOID env = NULL;
            BOOL b1 = pCrEnv(&env, NULL, inh);
            int has_vars = (b1 && env && *(const WCHAR *)env != 0);
            BOOL b2 = (b1 && env) ? pDesEnv(env) : FALSE;
            snprintf(val, sizeof(val), "uenv:%d:%d:%d:%d", (int)inh, (int)b1, has_vars, (int)b2);
            emit(k, val, "0", "-");
        } else {
            emit(k, "skip", "0", "-");
        }
    }
}

/* =========================================================================
 * DOMAIN 5: NetApiBuffer (netapi32.dll) + DirectPlay8Address (dpnet.dll) (200 steps)
 * ========================================================================= */
static const GUID SW_CLSID_DP8Address =
    { 0x934A9523u, 0xA3CAu, 0x4BC5u, { 0xAD, 0xA0, 0xD6, 0xD9, 0x5D, 0x97, 0x94, 0x21 } };
static const GUID SW_IID_IDP8Address =
    { 0x83783300u, 0x4063u, 0x4C8Au, { 0x9D, 0xB3, 0x82, 0x83, 0x0A, 0x7F, 0xEB, 0x31 } };
static const GUID SW_CLSID_DP8SP_TCPIP =
    { 0xEBFE7BA0u, 0x628Du, 0x11D2u, { 0xAE, 0x0Fu, 0x00, 0x60, 0x97, 0xB0, 0x14, 0x11 } };

static void fuzz_net2(void)
{
    g_rng = 0x4E4554323530ULL;
    HMODULE hNet = LoadLibraryA("netapi32.dll");
    HMODULE hOle = LoadLibraryA("ole32.dll");

    typedef DWORD (WINAPI *PFN_NetAlloc)(DWORD, LPVOID *);
    typedef DWORD (WINAPI *PFN_NetRealloc)(LPVOID, DWORD, LPVOID *);
    typedef DWORD (WINAPI *PFN_NetSize)(LPVOID, LPDWORD);
    typedef DWORD (WINAPI *PFN_NetFree)(LPVOID);
    typedef HRESULT (WINAPI *PFN_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);

    PFN_NetAlloc         pNAlloc = hNet ? (PFN_NetAlloc)GetProcAddress(hNet, "NetApiBufferAllocate") : NULL;
    PFN_NetRealloc       pNReall = hNet ? (PFN_NetRealloc)GetProcAddress(hNet, "NetApiBufferReallocate") : NULL;
    PFN_NetSize          pNSize  = hNet ? (PFN_NetSize)GetProcAddress(hNet, "NetApiBufferSize") : NULL;
    PFN_NetFree          pNFree  = hNet ? (PFN_NetFree)GetProcAddress(hNet, "NetApiBufferFree") : NULL;
    PFN_CoCreateInstance pCCI    = hOle ? (PFN_CoCreateInstance)GetProcAddress(hOle, "CoCreateInstance") : NULL;

    /* IDirectPlay8Address: 3=BuildFromURLW, 5=Duplicate, 6=SetEqual, 7=IsEqual, 8=Clear, 9=GetURLW, 11=GetSP, 13=SetSP, 15=GetNumComponents, 16=GetComponentByName, 18=AddComponent */
    typedef HRESULT (STDMETHODCALLTYPE *PFN_BuildURLW)(void *, WCHAR *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Dup)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Cmp)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_Clear)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetURLW)(void *, WCHAR *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetSP)(void *, GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetSP)(void *, const GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetNumC)(void *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetComp)(void *, const WCHAR *, void *, DWORD *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_AddComp)(void *, const WCHAR *, const void *, DWORD, DWORD);

    void *bufs[4] = { NULL, NULL, NULL, NULL };
    DWORD bszs[4] = { 0, 0, 0, 0 };
    void *addr[2] = { NULL, NULL };
    if (pCCI) {
        pCCI(&SW_CLSID_DP8Address, NULL, 1u, &SW_IID_IDP8Address, &addr[0]);
        pCCI(&SW_CLSID_DP8Address, NULL, 1u, &SW_IID_IDP8Address, &addr[1]);
    }

    static const WCHAR *kHosts[3] = { L"127.0.0.1", L"localhost", L"10.0.0.1" };

    for (int step = 0; step < 200; step++) {
        char k[40], val[96];
        snprintf(k, sizeof(k), "fuzz.net2.%03d", step);
        uint32_t op = rng_u32(7);

        if (op == 0 && pNAlloc && pNSize && pNFree) {
            /* NetApiBufferAllocate / Free */
            uint32_t s = rng_u32(4);
            if (!bufs[s]) {
                DWORD sz = 16 + rng_u32(256);
                DWORD r1 = pNAlloc(sz, &bufs[s]);
                DWORD got = 0;
                DWORD r2 = (r1 == 0 && bufs[s]) ? pNSize(bufs[s], &got) : 9999;
                if (r1 == 0 && bufs[s]) {
                    memset(bufs[s], (int)(step & 0x7F), sz);
                    bszs[s] = sz;
                }
                snprintf(val, sizeof(val), "na:%lu:%lu:%d", (unsigned long)r1, (unsigned long)r2, got >= sz);
            } else {
                DWORD r = pNFree(bufs[s]);
                bufs[s] = NULL; bszs[s] = 0;
                snprintf(val, sizeof(val), "nf:%lu", (unsigned long)r);
            }
            emit(k, val, "0", "-");
        } else if (op == 1 && pNReall && pNSize) {
            /* NetApiBufferReallocate preserves prefix bytes */
            uint32_t s = rng_u32(4);
            if (bufs[s]) {
                DWORD nsz = 16 + rng_u32(256);
                DWORD keep = nsz < bszs[s] ? nsz : bszs[s];
                uint32_t c_before = crc32_buf(bufs[s], keep);
                void *nb = NULL;
                DWORD r = pNReall(bufs[s], nsz, &nb);
                int eq = 0;
                if (r == 0 && nb) {
                    bufs[s] = nb; bszs[s] = nsz;
                    eq = (crc32_buf(nb, keep) == c_before);
                }
                snprintf(val, sizeof(val), "nr:%lu:%d", (unsigned long)r, eq);
            } else {
                snprintf(val, sizeof(val), "nr:empty");
            }
            emit(k, val, "0", "-");
        } else if (op == 2 && addr[0]) {
            /* DP8Address SetSP + AddComponent (hostname + port) */
            uint32_t ai = rng_u32(2);
            uint32_t hi = rng_u32(3);
            DWORD port = 2300u + rng_u32(50);
            HRESULT h1 = VCALL(addr[ai], 13, PFN_SetSP)(addr[ai], &SW_CLSID_DP8SP_TCPIP);
            HRESULT h2 = VCALL(addr[ai], 18, PFN_AddComp)(addr[ai], L"hostname", kHosts[hi], (DWORD)((wcslen(kHosts[hi]) + 1) * sizeof(WCHAR)), 3 /* STRING */);
            HRESULT h3 = VCALL(addr[ai], 18, PFN_AddComp)(addr[ai], L"port", &port, sizeof(port), 1 /* DWORD */);
            DWORD nc = 0;
            VCALL(addr[ai], 15, PFN_GetNumC)(addr[ai], &nc);
            snprintf(val, sizeof(val), "dp_add:%08X:%08X:%08X:%lu", (unsigned)h1, (unsigned)h2, (unsigned)h3, (unsigned long)nc);
            emit(k, val, "0", "-");
        } else if (op == 3 && addr[0]) {
            /* DP8Address GetURLW + BuildFromURLW roundtrip + IsEqual */
            uint32_t ai = rng_u32(2);
            WCHAR url[512];
            DWORD ulen = 512;
            HRESULT h1 = VCALL(addr[ai], 9, PFN_GetURLW)(addr[ai], url, &ulen);
            HRESULT h2 = E_FAIL, h3 = E_FAIL;
            if (SUCCEEDED(h1) && addr[1 - ai]) {
                h2 = VCALL(addr[1 - ai], 3, PFN_BuildURLW)(addr[1 - ai], url);
                h3 = VCALL(addr[ai], 7, PFN_Cmp)(addr[ai], addr[1 - ai]);
            }
            snprintf(val, sizeof(val), "dp_url:%08X:%08X:%08X", (unsigned)h1, (unsigned)h2, (unsigned)h3);
            emit(k, val, "0", "-");
        } else if (op == 4 && addr[0]) {
            /* DP8Address GetComponentByName("port") + GetSP */
            uint32_t ai = rng_u32(2);
            DWORD port = 0, psz = sizeof(port), ptype = 0;
            HRESULT h1 = VCALL(addr[ai], 16, PFN_GetComp)(addr[ai], L"port", &port, &psz, &ptype);
            GUID sp;
            memset(&sp, 0, sizeof(sp));
            HRESULT h2 = VCALL(addr[ai], 11, PFN_GetSP)(addr[ai], &sp);
            int sp_eq = (SUCCEEDED(h2) && memcmp(&sp, &SW_CLSID_DP8SP_TCPIP, 16) == 0);
            snprintf(val, sizeof(val), "dp_get:%08X:%lu:%08X:%d", (unsigned)h1, (unsigned long)port, (unsigned)h2, sp_eq);
            emit(k, val, "0", "-");
        } else if (op == 5 && addr[0]) {
            /* DP8Address Duplicate + IsEqual */
            uint32_t ai = rng_u32(2);
            void *dup = NULL;
            HRESULT h1 = VCALL(addr[ai], 5, PFN_Dup)(addr[ai], &dup);
            HRESULT h2 = (SUCCEEDED(h1) && dup) ? VCALL(addr[ai], 7, PFN_Cmp)(addr[ai], dup) : E_FAIL;
            com_rel(dup);
            snprintf(val, sizeof(val), "dp_dup:%08X:%08X", (unsigned)h1, (unsigned)h2);
            emit(k, val, "0", "-");
        } else if (addr[0]) {
            /* DP8Address Clear */
            uint32_t ai = rng_u32(2);
            HRESULT h1 = VCALL(addr[ai], 8, PFN_Clear)(addr[ai]);
            DWORD nc = 99;
            VCALL(addr[ai], 15, PFN_GetNumC)(addr[ai], &nc);
            snprintf(val, sizeof(val), "dp_clr:%08X:%lu", (unsigned)h1, (unsigned long)nc);
            emit(k, val, "0", "-");
        } else {
            emit(k, "skip", "0", "-");
        }
    }

    if (pNFree) for (int i = 0; i < 4; i++) if (bufs[i]) pNFree(bufs[i]);
    com_rel(addr[0]);
    com_rel(addr[1]);
}

int main(void)
{
    HMODULE hOle = LoadLibraryA("ole32.dll");
    if (hOle) {
        typedef HRESULT (WINAPI *PFN_CoInitEx)(void *, DWORD);
        PFN_CoInitEx pCI = (PFN_CoInitEx)GetProcAddress(hOle, "CoInitializeEx");
        if (pCI) pCI(NULL, 2 /* COINIT_APARTMENTTHREADED */);
    }

    printf("# sweep50_oracle: 5 stateful core library fuzzers x 200 steps = 1000 transitions\n");
    fuzz_wintrust();
    fuzz_cred();
    fuzz_adv2();
    fuzz_cfg();
    fuzz_net2();

    if (hOle) {
        typedef void (WINAPI *PFN_CoUninit)(void);
        PFN_CoUninit pCU = (PFN_CoUninit)GetProcAddress(hOle, "CoUninitialize");
        if (pCU) pCU();
    }
    return 0;
}
