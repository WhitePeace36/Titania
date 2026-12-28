/* Bug Hunt 20 Slice 1 Final P2 (H20-S1-27, 28, 29, 31, 32, 33, 34, 35, 36, 37, 38):
 * Verify removal of artificial limits + OOM/overflow/TOCTOU safety across 11 core/NT/CRT files. */
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef LONG NTSTATUS;
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} T_UNICODE_STRING;

typedef struct {
    BYTE *Buffer;
    BYTE *StaticBuffer;
    SIZE_T Size;
    SIZE_T StaticSize;
    SIZE_T ReservedForAllocatedSize;
    void *ReservedForIMalloc;
} T_RTL_BUFFER;

typedef struct {
    T_UNICODE_STRING String;
    T_RTL_BUFFER ByteBuffer;
    WCHAR MinimumStaticBufferForTerminalNul;
} T_RTL_UNICODE_STRING_BUFFER;

typedef struct {
    void *Sid;
    DWORD Attributes;
} T_SID_ATTR;

typedef struct {
    BYTE AceType;
    BYTE InheritFlags;
    BYTE AceFlags;
    BYTE Pad;
    DWORD Mask;
    void **Sid;
} T_RTL_ACE_DATA;

typedef struct {
    void *pValue;
    DWORD ValueLength;
} T_CLAIM_OCTET;

typedef struct {
    WCHAR *Name;
    WORD   ValueType;
    WORD   Reserved;
    DWORD  Flags;
    DWORD  ValueCount;
    union {
        int64_t       *pInt64;
        uint64_t      *pUint64;
        WCHAR        **ppString;
        T_CLAIM_OCTET *pOctetString;
    } Values;
} T_CLAIM_ATTR_V1;

typedef struct {
    WORD  Version;
    WORD  Reserved;
    DWORD AttributeCount;
    T_CLAIM_ATTR_V1 *pAttributeV1;
} T_CLAIM_ATTRS_INFO;

typedef struct {
    void  *AppContainerSid;
    T_SID_ATTR *Capabilities;
    DWORD  CapabilityCount;
    DWORD  Reserved;
} T_SECURITY_CAPABILITIES;

typedef struct {
    void *Key;
    ULONG Notification;
    LARGE_INTEGER VirtualClock;
    ULONG ArgumentLength;
} T_TX_NOTIF;

typedef struct {
    HANDLE hTx;
    NTSTATUS (WINAPI *pCommit)(HANDLE, BOOLEAN);
} KtmCommitCtx;

static DWORD WINAPI ktm_commit_thread(void *arg)
{
    KtmCommitCtx *c = (KtmCommitCtx *)arg;
    Sleep(20);
    c->pCommit(c->hTx, TRUE);
    return 0;
}

static FARPROC k32_or_kb(const char *name)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    FARPROC p = k32 ? GetProcAddress(k32, name) : NULL;
    if (!p) {
        HMODULE kb = GetModuleHandleA("kernelbase.dll");
        p = kb ? GetProcAddress(kb, name) : NULL;
    }
    return p;
}

static void *cdecl_alloc(size_t n) { return malloc(n); }
static void  cdecl_free(void *p)   { free(p); }

static void build_sid_1_sub(BYTE out[12], BYTE auth5, DWORD sub0)
{
    memset(out, 0, 12);
    out[0] = 1; /* Revision */
    out[1] = 1; /* SubAuthorityCount */
    out[7] = auth5;
    memcpy(out + 8, &sub0, 4);
}

static void build_sid_appcontainer(BYTE out[40], DWORD unique_last)
{
    /* S-1-15-2-1-2-3-4-5-6-<unique_last> (8 subauthorities) */
    memset(out, 0, 40);
    out[0] = 1;
    out[1] = 8;
    out[7] = 15; /* SECURITY_APP_PACKAGE_AUTHORITY */
    DWORD subs[8] = { 2, 1, 2, 3, 4, 5, 6, unique_last };
    memcpy(out + 8, subs, sizeof subs);
}

static void build_sid_capability(BYTE out[20], DWORD id)
{
    /* S-1-15-3-1-<id> (3 subauthorities) */
    memset(out, 0, 20);
    out[0] = 1;
    out[1] = 3;
    out[7] = 15;
    DWORD subs[3] = { 3, 1, id };
    memcpy(out + 8, subs, sizeof subs);
}

/* ---- H20-S1-27: src/kernel32_console_vdm_ext.cpp ---- */
static void test_h20_s1_27_console_vdm(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(k32 != NULL, "kernel32 handle");
    if (!k32) return;

    /* 1. SetVDMCurrentDirectories / GetVDMCurrentDirectories > 65536 bytes */
    typedef BOOL  (WINAPI *pSetVdm_t)(DWORD, const char *);
    typedef DWORD (WINAPI *pGetVdm_t)(DWORD, char *);
    pSetVdm_t pSetVdm = (pSetVdm_t)(void *)GetProcAddress(k32, "SetVDMCurrentDirectories");
    pGetVdm_t pGetVdm = (pGetVdm_t)(void *)GetProcAddress(k32, "GetVDMCurrentDirectories");
    CHECK(pSetVdm && pGetVdm, "Set/GetVDMCurrentDirectories exports");
    if (pSetVdm && pGetVdm) {
        const DWORD big_len = 70000u;
        char *buf = (char *)malloc(big_len);
        char *out = (char *)malloc(big_len);
        CHECK(buf && out, "malloc vdm");
        if (buf && out) {
            memset(buf, 'A', big_len - 1);
            buf[0] = 'C'; buf[1] = ':'; buf[2] = '\\';
            buf[big_len - 2] = 'Z';
            buf[big_len - 1] = '\0';
            BOOL ok = pSetVdm(big_len, buf);
            CHECK(ok, "SetVDMCurrentDirectories(70000) gle=%lu", GetLastError());
            DWORD need = pGetVdm(0, NULL);
            CHECK(need == big_len, "GetVDMCurrentDirectories size=%lu want=%lu", (unsigned long)need, (unsigned long)big_len);
            if (need == big_len) {
                memset(out, 0, big_len);
                DWORD got = pGetVdm(big_len, out);
                CHECK(got == big_len && memcmp(out, buf, big_len) == 0, "GetVDMCurrentDirectories roundtrip");
            }
            pSetVdm(0, NULL);
        }
        free(buf);
        free(out);
    }

    /* 2. AllocLSCallback / FreeLSCallback / IsLSCallback > 4096 live */
    typedef void *(WINAPI *pAllocLS_t)(void *, void *);
    typedef void  (WINAPI *pFreeLS_t)(void *);
    typedef BOOL  (WINAPI *pIsLS_t)(void *);
    pAllocLS_t pAllocLS = (pAllocLS_t)(void *)k32_or_kb("AllocLSCallback");
    pFreeLS_t  pFreeLS  = (pFreeLS_t)(void *)k32_or_kb("FreeLSCallback");
    pIsLS_t    pIsLS    = (pIsLS_t)(void *)k32_or_kb("IsLSCallback");
    CHECK(pAllocLS && pFreeLS && pIsLS, "LS callback exports");
    if (pAllocLS && pFreeLS && pIsLS) {
        const int N = 4100;
        void **cbs = (void **)calloc((size_t)N, sizeof(void *));
        int ok_cnt = 0;
        for (int i = 0; i < N; i++) {
            cbs[i] = pAllocLS((void *)(uintptr_t)(0x10000 + i), NULL);
            if (cbs[i]) ok_cnt++;
        }
        CHECK(ok_cnt == N, "AllocLSCallback >4096: got %d/%d", ok_cnt, N);
        if (ok_cnt == N) CHECK(pIsLS(cbs[N - 1]) == TRUE, "IsLSCallback(4099)");
        for (int i = 0; i < N; i++) if (cbs[i]) pFreeLS(cbs[i]);
        free(cbs);
    }

    /* 3. BasepAllocateActivationContextActivationBlock > 4096 live */
    typedef NTSTATUS (WINAPI *pAllocAct_t)(DWORD, void *, void *, void **);
    typedef void     (WINAPI *pFreeAct_t)(void *);
    pAllocAct_t pAllocAct = (pAllocAct_t)(void *)GetProcAddress(k32, "BasepAllocateActivationContextActivationBlock");
    pFreeAct_t  pFreeAct  = (pFreeAct_t)(void *)GetProcAddress(k32, "BasepFreeActivationContextActivationBlock");
    CHECK(pAllocAct && pFreeAct, "BasepAllocateActivationContextActivationBlock exports");
    if (pAllocAct && pFreeAct) {
        const int N = 4100;
        void **blks = (void **)calloc((size_t)N, sizeof(void *));
        int ok_cnt = 0;
        for (int i = 0; i < N; i++) {
            if (pAllocAct(0, NULL, NULL, &blks[i]) == STATUS_SUCCESS && blks[i]) ok_cnt++;
        }
        CHECK(ok_cnt == N, "BasepAllocateActivationContextActivationBlock >4096: got %d/%d", ok_cnt, N);
        for (int i = 0; i < N; i++) if (blks[i]) pFreeAct(blks[i]);
        free(blks);
    }

    /* 4. WerpNotifyLoadStringResourceEx > 256 without eviction */
    typedef void    (WINAPI *pWerCln_t)(void);
    typedef HRESULT (WINAPI *pWerNtf_t)(HMODULE, LPCWSTR, HANDLE, DWORD, void *);
    typedef HRESULT (WINAPI *pWerLkp_t)(void *, void *);
    pWerCln_t pWerCln = (pWerCln_t)(void *)k32_or_kb("WerpCleanupMessageMapping");
    pWerNtf_t pWerNtf = (pWerNtf_t)(void *)k32_or_kb("WerpNotifyLoadStringResourceEx");
    pWerLkp_t pWerLkp = (pWerLkp_t)(void *)k32_or_kb("WerpStringLookup");
    CHECK(pWerCln && pWerNtf && pWerLkp, "Werp* exports");
    if (pWerCln && pWerNtf && pWerLkp) {
        pWerCln();
        static WCHAR wstrs[265][8];
        int ok_cnt = 0;
        for (int i = 0; i < 265; i++) {
            wstrs[i][0] = L'W'; wstrs[i][1] = 0;
            if (pWerNtf((HMODULE)(uintptr_t)(0x3000 + i), wstrs[i], NULL, 0, NULL) == S_OK) ok_cnt++;
        }
        CHECK(ok_cnt == 265, "WerpNotify 265: %d", ok_cnt);
        HMODULE got0 = NULL, got1 = NULL, got264 = NULL;
        CHECK(pWerLkp(wstrs[0], &got0) == S_OK && got0 == (HMODULE)(uintptr_t)0x3000, "Werp kept #0 past 256");
        CHECK(pWerLkp(wstrs[1], &got1) == S_OK && got1 == (HMODULE)(uintptr_t)0x3001, "Werp kept #1 past 256");
        CHECK(pWerLkp(wstrs[264], &got264) == S_OK && got264 == (HMODULE)(uintptr_t)(0x3000 + 264), "Werp kept #264");
        pWerCln();
    }

    /* 5. SetConsoleNumberOfCommandsW > 256 */
    typedef BOOL (WINAPI *pSetNum_t)(DWORD, LPCWSTR);
    pSetNum_t pSetNum = (pSetNum_t)(void *)GetProcAddress(k32, "SetConsoleNumberOfCommandsW");
    CHECK(pSetNum != NULL, "SetConsoleNumberOfCommandsW export");
    if (pSetNum) {
        int ok_cnt = 0;
        WCHAR exe[32];
        for (int i = 0; i < 270; i++) {
            wsprintfW(exe, L"h20_cmd_%d.exe", i);
            if (pSetNum((DWORD)(i + 1), exe)) ok_cnt++;
        }
        CHECK(ok_cnt == 270, "SetConsoleNumberOfCommandsW >256: %d", ok_cnt);
    }

    /* 6. SetConsoleLocalEUDC > 256 (when screen buffer available) */
    typedef BOOL (WINAPI *pSetEudc_t)(HANDLE, WORD, COORD, const char *);
    pSetEudc_t pSetEudc = (pSetEudc_t)(void *)GetProcAddress(k32, "SetConsoleLocalEUDC");
    if (pSetEudc) {
        HANDLE hCon = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
        if (hCon && hCon != INVALID_HANDLE_VALUE) {
            BYTE glyph[16];
            memset(glyph, 0xAA, sizeof glyph);
            COORD sz = { 8, 16 };
            int ok_cnt = 0;
            for (WORD cp = 0xE000u; cp < 0xE000u + 270u; cp++) {
                if (pSetEudc(hCon, cp, sz, (const char *)glyph)) ok_cnt++;
            }
            CHECK(ok_cnt == 270, "SetConsoleLocalEUDC >256: %d", ok_cnt);
            CloseHandle(hCon);
        }
    }
}

/* ---- H20-S1-28: src/kernel32_nls_cal_ext.cpp ---- */
static void test_h20_s1_28_nls_cal(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (!k32) return;

    /* 1. kernel32!SortGetHandle > 4096 live */
    typedef HANDLE (WINAPI *pSortGet_t)(LPCWSTR, DWORD, void *);
    typedef BOOL   (WINAPI *pSortClose_t)(HANDLE);
    pSortGet_t   pSortGet   = (pSortGet_t)(void *)GetProcAddress(k32, "SortGetHandle");
    pSortClose_t pSortClose = (pSortClose_t)(void *)GetProcAddress(k32, "SortCloseHandle");
    CHECK(pSortGet && pSortClose, "kernel32 SortGetHandle/SortCloseHandle");
    if (pSortGet && pSortClose) {
        const int N = 4100;
        HANDLE *hs = (HANDLE *)calloc((size_t)N, sizeof(HANDLE));
        int ok_cnt = 0;
        for (int i = 0; i < N; i++) {
            hs[i] = pSortGet(L"en-US", 0, NULL);
            if (hs[i]) ok_cnt++;
        }
        CHECK(ok_cnt == N, "kernel32 SortGetHandle >4096: got %d/%d", ok_cnt, N);
        int close_cnt = 0;
        for (int i = 0; i < N; i++) {
            if (hs[i] && pSortClose(hs[i])) close_cnt++;
        }
        CHECK(close_cnt == ok_cnt, "kernel32 SortCloseHandle %d/%d", close_cnt, ok_cnt);
        free(hs);
    }

    /* 2. AddLocalAlternateComputerNameW > 64 */
    typedef DWORD (WINAPI *pAddAlt_t)(LPCWSTR, ULONG);
    typedef DWORD (WINAPI *pRemAlt_t)(LPCWSTR, ULONG);
    pAddAlt_t pAddAlt = (pAddAlt_t)(void *)GetProcAddress(k32, "AddLocalAlternateComputerNameW");
    pRemAlt_t pRemAlt = (pRemAlt_t)(void *)GetProcAddress(k32, "RemoveLocalAlternateComputerNameW");
    CHECK(pAddAlt && pRemAlt, "Add/RemoveLocalAlternateComputerNameW");
    if (pAddAlt && pRemAlt) {
        const int N = 70;
        int ok_cnt = 0;
        WCHAR nm[64];
        for (int i = 0; i < N; i++) {
            wsprintfW(nm, L"h20alt%d.local", i);
            if (pAddAlt(nm, 0) == ERROR_SUCCESS) ok_cnt++;
        }
        CHECK(ok_cnt == N, "AddLocalAlternateComputerNameW >64: got %d/%d", ok_cnt, N);
        for (int i = 0; i < N; i++) {
            wsprintfW(nm, L"h20alt%d.local", i);
            pRemAlt(nm, 0);
        }
    }

    /* 3. HeapCreateTagsW: >64 tagged heaps AND >256 tags on one heap (up to Win32 14-bit 0x3FFF) */
    typedef DWORD  (WINAPI *pHeapCreateTags_t)(HANDLE, DWORD, LPCWSTR, LPCWSTR);
    typedef WCHAR *(WINAPI *pHeapQueryTag_t)(HANDLE, DWORD, WORD, BOOL, void *);
    pHeapCreateTags_t pCreateTags = (pHeapCreateTags_t)(void *)k32_or_kb("HeapCreateTagsW");
    pHeapQueryTag_t   pQueryTag   = (pHeapQueryTag_t)(void *)k32_or_kb("HeapQueryTagW");
    CHECK(pCreateTags && pQueryTag, "HeapCreateTagsW/HeapQueryTagW");
    if (pCreateTags && pQueryTag) {
        /* 3a: 70 distinct heaps (> 64) */
        const int NH = 70;
        HANDLE heaps[70];
        int ok_h = 0;
        for (int i = 0; i < NH; i++) {
            heaps[i] = HeapCreate(0, 4096, 0);
            if (heaps[i] && pCreateTags(heaps[i], 0, L"H_", L"T1\0\0") != 0) ok_h++;
        }
        CHECK(ok_h == NH, "HeapCreateTagsW >64 heaps: got %d/%d", ok_h, NH);
        for (int i = 0; i < NH; i++) if (heaps[i]) HeapDestroy(heaps[i]);

        /* 3b: 300 tags on a single heap (> 256) */
        HANDLE h1 = HeapCreate(0, 4096, 0);
        CHECK(h1 != NULL, "HeapCreate single");
        if (h1) {
            int ok_t = 0;
            DWORD last_tag = 0;
            for (int i = 0; i < 300; i++) {
                WCHAR tname[16];
                wsprintfW(tname, L"T%d", i);
                tname[wcslen(tname) + 1] = 0;
                DWORD t = pCreateTags(h1, 0, L"", tname);
                if (t != 0) { ok_t++; last_tag = t; }
            }
            CHECK(ok_t == 300, "HeapCreateTagsW >256 tags/heap: got %d/300", ok_t);
            if (ok_t == 300) {
                WORD idx = (WORD)(last_tag >> 18);
                WCHAR *q = pQueryTag(h1, 0, idx, FALSE, NULL);
                CHECK(q != NULL && wcscmp(q, L"T299") == 0, "HeapQueryTagW(300) got %ls", q ? q : L"(null)");
            }
            HeapDestroy(h1);
        }
    }

    /* 4. SetConsoleNlsMode / GetConsoleNlsMode > 1024 consoles without eviction */
    typedef BOOL (WINAPI *pSetNls_t)(HANDLE, DWORD);
    typedef BOOL (WINAPI *pGetNls_t)(HANDLE, DWORD *);
    pSetNls_t pSetNls = (pSetNls_t)(void *)GetProcAddress(k32, "SetConsoleNlsMode");
    pGetNls_t pGetNls = (pGetNls_t)(void *)GetProcAddress(k32, "GetConsoleNlsMode");
    if (pSetNls && pGetNls) {
        const int NC = 1030;
        HANDLE *sbs = (HANDLE *)calloc((size_t)NC, sizeof(HANDLE));
        int ok_sb = 0;
        for (int i = 0; i < NC; i++) {
            sbs[i] = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
            if (sbs[i] && sbs[i] != INVALID_HANDLE_VALUE) {
                if (pSetNls(sbs[i], (DWORD)((i & 0xFF) | 1u))) ok_sb++;
            } else {
                sbs[i] = NULL;
                break;
            }
        }
        if (ok_sb == NC) {
            DWORD m0 = 0, mlast = 0;
            CHECK(pGetNls(sbs[0], &m0) && m0 == 1u, "ConsoleNlsMode kept sb[0] past 1024 (got %lu)", (unsigned long)m0);
            CHECK(pGetNls(sbs[NC - 1], &mlast) && mlast == (DWORD)(((NC - 1) & 0xFF) | 1u), "ConsoleNlsMode sb[1029]");
        }
        for (int i = 0; i < NC; i++) if (sbs[i]) CloseHandle(sbs[i]);
        free(sbs);
    }
}

/* ---- H20-S1-29: src/kernelbase_internal_ext.cpp ---- */
static void test_h20_s1_29_appcompat_cache(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    typedef BOOL (WINAPI *pUpd_t)(LPCWSTR, HANDLE, BOOL);
    typedef BOOL (WINAPI *pChk_t)(LPCWSTR, HANDLE, LPCWSTR, ULONG *);
    typedef BOOL (WINAPI *pCln_t)(void *);
    pUpd_t pUpd = kb ? (pUpd_t)(void *)GetProcAddress(kb, "BaseUpdateAppcompatCache") : NULL;
    pChk_t pChk = kb ? (pChk_t)(void *)GetProcAddress(kb, "BaseCheckAppcompatCache") : NULL;
    pCln_t pCln = kb ? (pCln_t)(void *)GetProcAddress(kb, "BaseCleanupAppcompatCacheSupport") : NULL;
    CHECK(pUpd && pChk && pCln, "AppCompatCache exports");
    if (!pUpd || !pChk || !pCln) return;

    pCln(NULL);
    WCHAR nm[64];
    for (int i = 0; i < 600; i++) {
        wsprintfW(nm, L"C:\\h20ac\\app_%d.exe", i);
        CHECK(pUpd(nm, NULL, FALSE), "BaseUpdateAppcompatCache %d", i);
    }
    ULONG reason = 0;
    CHECK(pChk(L"C:\\h20ac\\app_0.exe", NULL, NULL, &reason), "AppCompatCache preserved entry #0 past 512");
    CHECK(pChk(L"C:\\h20ac\\app_599.exe", NULL, NULL, &reason), "AppCompatCache preserved entry #599");
    pCln(NULL);
}

/* ---- H20-S1-31: src/kernelbase_appmodel_ext.cpp ---- */
static void test_h20_s1_31_appcontainer_caps(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    typedef BOOL (WINAPI *pCreateAC_t)(HANDLE, const T_SECURITY_CAPABILITIES *, HANDLE *);
    pCreateAC_t pCreateAC = kb ? (pCreateAC_t)(void *)GetProcAddress(kb, "CreateAppContainerToken") : NULL;
    CHECK(pCreateAC != NULL, "CreateAppContainerToken export");
    if (!pCreateAC) return;

    BYTE ac_sid[40];
    build_sid_appcontainer(ac_sid, 0x1440u);

    const DWORD NC = 4100u;
    BYTE *cap_sids = (BYTE *)malloc((size_t)NC * 20u);
    T_SID_ATTR *attrs = (T_SID_ATTR *)calloc(NC, sizeof(T_SID_ATTR));
    CHECK(cap_sids && attrs, "malloc cap sids");
    if (cap_sids && attrs) {
        for (DWORD i = 0; i < NC; i++) {
            build_sid_capability(cap_sids + (size_t)i * 20u, i + 1u);
            attrs[i].Sid = cap_sids + (size_t)i * 20u;
            attrs[i].Attributes = 4u; /* SE_GROUP_ENABLED */
        }
        T_SECURITY_CAPABILITIES sc;
        memset(&sc, 0, sizeof sc);
        sc.AppContainerSid = ac_sid;
        sc.Capabilities = attrs;
        sc.CapabilityCount = NC;

        HANDLE hTok = NULL;
        BOOL ok = pCreateAC(NULL, &sc, &hTok);
        CHECK(ok && hTok != NULL, "CreateAppContainerToken(4100 caps) gle=%lu", GetLastError());
        if (hTok) CloseHandle(hTok);

        /* Overflow guard: CapabilityCount = 0xFFFFFFFFu fails cleanly without crash */
        sc.CapabilityCount = 0xFFFFFFFFu;
        hTok = NULL;
        SetLastError(0);
        BOOL ov = pCreateAC(NULL, &sc, &hTok);
        DWORD gle = GetLastError();
        CHECK(!ov && hTok == NULL && (gle == ERROR_INVALID_PARAMETER || gle == ERROR_NOACCESS || gle == ERROR_NOT_ENOUGH_MEMORY),
              "CreateAppContainerToken overflow ov=%d gle=%lu", (int)ov, (unsigned long)gle);
    }
    free(attrs);
    free(cap_sids);
}

/* ---- H20-S1-32: src/kernelbase_win10_sec.cpp ---- */
static void test_h20_s1_32_resource_attr_ace(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    typedef BOOL (WINAPI *pAddResAce_t)(PACL, DWORD, DWORD, DWORD, PSID, const T_CLAIM_ATTRS_INFO *, DWORD *);
    pAddResAce_t pAdd = kb ? (pAddResAce_t)(void *)GetProcAddress(kb, "AddResourceAttributeAce") : NULL;
    CHECK(pAdd != NULL, "AddResourceAttributeAce export");
    if (!pAdd) return;

    BYTE sid[12];
    build_sid_1_sub(sid, 1, 0); /* S-1-1-0 Everyone */

    const DWORD acl_sz = 0xFFF8u;
    PACL acl = (PACL)malloc(acl_sz);
    CHECK(acl != NULL, "malloc acl");
    if (!acl) return;

    /* 1. ValueCount = 1030 (> old 1024 cap), UINT64 -> ~12.4 KiB < 0xFF00 */
    {
        CHECK(InitializeAcl(acl, acl_sz, ACL_REVISION), "InitAcl 1");
        uint64_t *vals = (uint64_t *)calloc(1030, sizeof(uint64_t));
        for (DWORD i = 0; i < 1030; i++) vals[i] = i + 1;
        T_CLAIM_ATTR_V1 attr;
        memset(&attr, 0, sizeof attr);
        attr.Name = L"H20Attr";
        attr.ValueType = 2u; /* UINT64 */
        attr.ValueCount = 1030u;
        attr.Values.pUint64 = vals;
        T_CLAIM_ATTRS_INFO info = { 1u, 0u, 1u, &attr };
        DWORD ret_len = 0;
        BOOL ok = pAdd(acl, ACL_REVISION, 0, 0, sid, &info, &ret_len);
        CHECK(ok && ret_len > 12000u, "AddResourceAttributeAce(ValueCount=1030) gle=%lu len=%lu", GetLastError(), (unsigned long)ret_len);
        free(vals);
    }

    /* 2. OCTET_STRING ValueLength = 20000 (> old 16384 cap) */
    {
        CHECK(InitializeAcl(acl, acl_sz, ACL_REVISION), "InitAcl 2");
        BYTE *oct = (BYTE *)malloc(20000);
        memset(oct, 0x5A, 20000);
        T_CLAIM_OCTET ov = { oct, 20000u };
        T_CLAIM_ATTR_V1 attr;
        memset(&attr, 0, sizeof attr);
        attr.Name = L"H20Octet";
        attr.ValueType = 0x10u; /* OCTET_STRING */
        attr.ValueCount = 1u;
        attr.Values.pOctetString = &ov;
        T_CLAIM_ATTRS_INFO info = { 1u, 0u, 1u, &attr };
        DWORD ret_len = 0;
        BOOL ok = pAdd(acl, ACL_REVISION, 0, 0, sid, &info, &ret_len);
        CHECK(ok && ret_len > 20000u, "AddResourceAttributeAce(Octet=20000) gle=%lu len=%lu", GetLastError(), (unsigned long)ret_len);
        free(oct);
    }

    /* 3. STRING value 5000 WCHARs (> old 4096 cap) + Name 2100 WCHARs (> old 2048 cap) */
    {
        CHECK(InitializeAcl(acl, acl_sz, ACL_REVISION), "InitAcl 3");
        WCHAR *long_name = (WCHAR *)malloc(2101 * sizeof(WCHAR));
        WCHAR *long_val  = (WCHAR *)malloc(5001 * sizeof(WCHAR));
        for (int i = 0; i < 2100; i++) long_name[i] = L'N';
        long_name[2100] = 0;
        for (int i = 0; i < 5000; i++) long_val[i] = L'V';
        long_val[5000] = 0;
        WCHAR *sptr = long_val;
        T_CLAIM_ATTR_V1 attr;
        memset(&attr, 0, sizeof attr);
        attr.Name = long_name;
        attr.ValueType = 3u; /* STRING */
        attr.ValueCount = 1u;
        attr.Values.ppString = &sptr;
        T_CLAIM_ATTRS_INFO info = { 1u, 0u, 1u, &attr };
        DWORD ret_len = 0;
        BOOL ok = pAdd(acl, ACL_REVISION, 0, 0, sid, &info, &ret_len);
        CHECK(ok && ret_len > 14000u, "AddResourceAttributeAce(Name=2100,Str=5000) gle=%lu len=%lu", GetLastError(), (unsigned long)ret_len);
        free(long_name);
        free(long_val);
    }

    /* 4. Genuine 64 KiB ACE wire limit still enforced cleanly */
    {
        CHECK(InitializeAcl(acl, acl_sz, ACL_REVISION), "InitAcl 4");
        BYTE *huge = (BYTE *)calloc(1, 0xFF00u);
        T_CLAIM_OCTET ov = { huge, 0xFF00u };
        T_CLAIM_ATTR_V1 attr;
        memset(&attr, 0, sizeof attr);
        attr.Name = L"TooBig";
        attr.ValueType = 0x10u;
        attr.ValueCount = 1u;
        attr.Values.pOctetString = &ov;
        T_CLAIM_ATTRS_INFO info = { 1u, 0u, 1u, &attr };
        DWORD ret_len = 0;
        SetLastError(0);
        BOOL ok = pAdd(acl, ACL_REVISION, 0, 0, sid, &info, &ret_len);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "AddResourceAttributeAce(>0xFF00 wire limit) ok=%d gle=%lu", (int)ok, GetLastError());
        free(huge);
    }

    free(acl);
}

/* ---- H20-S1-33: src/ntdll_rtl_str_ext.cpp ---- */
static void test_h20_s1_33_multi_append(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *pMulti_t)(T_RTL_UNICODE_STRING_BUFFER *, ULONG, const T_UNICODE_STRING *);
    pMulti_t pMulti = nt ? (pMulti_t)(void *)GetProcAddress(nt, "RtlMultiAppendUnicodeStringBuffer") : NULL;
    CHECK(pMulti != NULL, "RtlMultiAppendUnicodeStringBuffer export");
    if (!pMulti) return;

    const ULONG N = 65540u;
    T_UNICODE_STRING *srcs = (T_UNICODE_STRING *)calloc(N, sizeof(T_UNICODE_STRING));
    CHECK(srcs != NULL, "calloc srcs");
    if (!srcs) return;
    WCHAR wA[2] = L"A", wB[2] = L"B";
    srcs[0].Length = 2; srcs[0].MaximumLength = 4; srcs[0].Buffer = wA;
    srcs[N - 1].Length = 2; srcs[N - 1].MaximumLength = 4; srcs[N - 1].Buffer = wB;

    WCHAR sbuf[16];
    memset(sbuf, 0, sizeof sbuf);
    T_RTL_UNICODE_STRING_BUFFER dst;
    memset(&dst, 0, sizeof dst);
    dst.String.Buffer = sbuf;
    dst.String.Length = 0;
    dst.String.MaximumLength = sizeof sbuf;
    dst.ByteBuffer.Buffer = (BYTE *)sbuf;
    dst.ByteBuffer.StaticBuffer = (BYTE *)sbuf;
    dst.ByteBuffer.Size = sizeof sbuf;
    dst.ByteBuffer.StaticSize = sizeof sbuf;

    NTSTATUS st = pMulti(&dst, N, srcs);
    CHECK(st == STATUS_SUCCESS && dst.String.Length == 4 &&
          dst.String.Buffer[0] == L'A' && dst.String.Buffer[1] == L'B' && dst.String.Buffer[2] == 0,
          "RtlMultiAppendUnicodeStringBuffer(65540) st=0x%08lx len=%u", (unsigned long)st, (unsigned)dst.String.Length);
    free(srcs);
}

/* ---- H20-S1-34: src/ntdll_sec_ext.cpp ---- */
static void test_h20_s1_34_ntdll_sec(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *pCopySidArr_t)(ULONG, const T_SID_ATTR *, ULONG, T_SID_ATTR *, void *, void **, ULONG *);
    typedef NTSTATUS (WINAPI *pCreateSD_t)(const T_RTL_ACE_DATA *, ULONG, void *, void *, void **);
    pCopySidArr_t pCopySidArr = nt ? (pCopySidArr_t)(void *)GetProcAddress(nt, "RtlCopySidAndAttributesArray") : NULL;
    pCreateSD_t   pCreateSD   = nt ? (pCreateSD_t)(void *)GetProcAddress(nt, "RtlCreateAndSetSD") : NULL;
    CHECK(pCopySidArr && pCreateSD, "RtlCopySidAndAttributesArray/RtlCreateAndSetSD exports");

    /* 1. RtlCopySidAndAttributesArray with count = 65540 (> 65536) */
    if (pCopySidArr) {
        BYTE sid8[8] = { 1, 0, 0, 0, 0, 0, 0, 1 }; /* valid 0-subauth SID, 8 bytes */
        const ULONG N = 65540u;
        const ULONG target_sz = N * 8u;
        T_SID_ATTR *src = (T_SID_ATTR *)malloc(N * sizeof(T_SID_ATTR));
        T_SID_ATTR *dst = (T_SID_ATTR *)calloc(N, sizeof(T_SID_ATTR));
        BYTE *area = (BYTE *)malloc(target_sz);
        CHECK(src && dst && area, "malloc CopySidArr");
        if (src && dst && area) {
            for (ULONG i = 0; i < N; i++) {
                src[i].Sid = sid8;
                src[i].Attributes = i & 7u;
            }
            void *rem_area = NULL;
            ULONG rem_size = 0xDEADBEEFu;
            NTSTATUS st = pCopySidArr(N, src, target_sz, dst, area, &rem_area, &rem_size);
            CHECK(st == STATUS_SUCCESS && rem_size == 0 && rem_area == area + target_sz &&
                  dst[N - 1].Attributes == ((N - 1) & 7u) && memcmp(dst[N - 1].Sid, sid8, 8) == 0,
                  "RtlCopySidAndAttributesArray(65540) st=0x%08lx rem=%lu", (unsigned long)st, (unsigned long)rem_size);
        }
        free(area);
        free(dst);
        free(src);
    }

    /* 2. RtlCreateAndSetSD with ace_count = 4100 (> 4096): 2050 DACL + 2050 SACL */
    if (pCreateSD) {
        BYTE sid8[8] = { 1, 0, 0, 0, 0, 0, 0, 1 };
        void *sid_ptr = sid8;
        const ULONG N = 4100u;
        T_RTL_ACE_DATA *aces = (T_RTL_ACE_DATA *)calloc(N, sizeof(T_RTL_ACE_DATA));
        CHECK(aces != NULL, "calloc aces");
        if (aces) {
            for (ULONG i = 0; i < N; i++) {
                aces[i].AceType = (i < 2050u) ? 0 /* ACCESS_ALLOWED */ : 2 /* SYSTEM_AUDIT */;
                aces[i].Mask = 0x00100000u;
                aces[i].Sid = &sid_ptr;
            }
            void *sd = NULL;
            NTSTATUS st = pCreateSD(aces, N, NULL, NULL, &sd);
            CHECK(st == STATUS_SUCCESS && sd != NULL, "RtlCreateAndSetSD(4100) st=0x%08lx sd=%p", (unsigned long)st, sd);
            if (sd) HeapFree(GetProcessHeap(), 0, sd);
            free(aces);
        }
    }
}

/* ---- H20-S1-35: src/ntdll_sysadmin_syscalls.cpp ---- */
static void test_h20_s1_35_sysadmin(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *pCompact_t)(ULONG, const HANDLE *);
    typedef NTSTATUS (WINAPI *pSetOrder_t)(const ULONG *, ULONG);
    pCompact_t  pCompact  = nt ? (pCompact_t)(void *)GetProcAddress(nt, "NtCompactKeys") : NULL;
    pSetOrder_t pSetOrder = nt ? (pSetOrder_t)(void *)GetProcAddress(nt, "NtSetBootEntryOrder") : NULL;
    CHECK(pCompact && pSetOrder, "NtCompactKeys/NtSetBootEntryOrder exports");

    const ULONG N = 65540u;
    if (pCompact) {
        HANDLE htok = NULL;
        TOKEN_PRIVILEGES tp = { 0 };
        BOOL priv_ok = FALSE;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &htok)) {
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Luid.LowPart = 17; /* SeBackupPrivilege */
            tp.Privileges[0].Luid.HighPart = 0;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            priv_ok = AdjustTokenPrivileges(htok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS;
        }
        HKEY hk = NULL;
        LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaH20S1CoreD", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
        CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW rc=%ld", rc);
        if (hk) {
            HANDLE *keys = (HANDLE *)malloc(N * sizeof(HANDLE));
            if (keys) {
                for (ULONG i = 0; i < N; i++) keys[i] = (HANDLE)hk;
                NTSTATUS st = pCompact(N, keys);
                CHECK(priv_ok ? (st == STATUS_SUCCESS) : (st == (NTSTATUS)0xC0000061),
                      "NtCompactKeys(65540) priv=%d st=0x%08lx", priv_ok, (unsigned long)st);
                free(keys);
            }
            RegCloseKey(hk);
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaH20S1CoreD");
        }
        if (htok) {
            if (priv_ok) {
                tp.Privileges[0].Attributes = 0;
                AdjustTokenPrivileges(htok, FALSE, &tp, 0, NULL, NULL);
            }
            CloseHandle(htok);
        }
    }

    if (pSetOrder) {
        ULONG *ids = (ULONG *)calloc(N, sizeof(ULONG));
        if (ids) {
            for (ULONG i = 0; i < N; i++) ids[i] = 1u;
            NTSTATUS st = pSetOrder(ids, N);
            CHECK(st != STATUS_INVALID_PARAMETER, "NtSetBootEntryOrder(65540) hit old cap: st=0x%08lx", (unsigned long)st);
            free(ids);
        }
    }
}

/* ---- H20-S1-36: src/ntdll_trace_ext.cpp ---- */
static void test_h20_s1_36_trace_db(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef void    *(WINAPI *pCr_t)(ULONG, SIZE_T, ULONG, ULONG, void *);
    typedef BOOLEAN  (WINAPI *pDs_t)(void *);
    typedef BOOLEAN  (WINAPI *pAdd_t)(void *, ULONG, void **, void **);
    typedef BOOLEAN  (WINAPI *pFnd_t)(void *, ULONG, void **, void **);
    typedef BOOLEAN  (WINAPI *pVal_t)(void *);
    pCr_t  pCr  = nt ? (pCr_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseCreate") : NULL;
    pDs_t  pDs  = nt ? (pDs_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseDestroy") : NULL;
    pAdd_t pAdd = nt ? (pAdd_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseAdd") : NULL;
    pFnd_t pFnd = nt ? (pFnd_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseFind") : NULL;
    pVal_t pVal = nt ? (pVal_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseValidate") : NULL;
    CHECK(pCr && pDs && pAdd && pFnd && pVal, "RtlTraceDatabase* exports");
    if (!pCr || !pDs || !pAdd || !pFnd || !pVal) return;

    /* 1. buckets > (1 << 20) */
    void *big_db = pCr((1u << 20) + 16u, 0, 0, 0, NULL);
    CHECK(big_db != NULL, "RtlTraceDatabaseCreate(buckets=1048592)");
    if (big_db) CHECK(pDs(big_db) == TRUE, "RtlTraceDatabaseDestroy(big_db)");

    /* 2. trace count = 65540 (> 65536) */
    void *db = pCr(16u, 0, 0, 0, NULL);
    CHECK(db != NULL, "RtlTraceDatabaseCreate(16)");
    if (db) {
        const ULONG N = 65540u;
        void **frames = (void **)malloc(N * sizeof(void *));
        CHECK(frames != NULL, "malloc trace frames");
        if (frames) {
            for (ULONG i = 0; i < N; i++) frames[i] = (void *)(uintptr_t)(0x100000u + i * 4u);
            void *blk = NULL, *fblk = NULL;
            CHECK(pAdd(db, N, frames, &blk) == TRUE && blk != NULL, "RtlTraceDatabaseAdd(65540)");
            CHECK(pFnd(db, N, frames, &fblk) == TRUE && fblk == blk, "RtlTraceDatabaseFind(65540)");
            CHECK(pVal(db) == TRUE, "RtlTraceDatabaseValidate(65540)");
            free(frames);
        }
        pDs(db);
    }
}

/* ---- H20-S1-37: src/ntdll_ktm_syscalls.cpp ---- */
static void test_h20_s1_37_ktm_timeout(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *pCrTM_t)(HANDLE *, ACCESS_MASK, void *, void *, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *pRecTM_t)(HANDLE);
    typedef NTSTATUS (WINAPI *pCrRM_t)(HANDLE *, ACCESS_MASK, HANDLE, const GUID *, void *, ULONG, void *);
    typedef NTSTATUS (WINAPI *pCrTx_t)(HANDLE *, ACCESS_MASK, void *, void *, HANDLE, ULONG, ULONG, ULONG, LARGE_INTEGER *, void *);
    typedef NTSTATUS (WINAPI *pCrEn_t)(HANDLE *, ACCESS_MASK, HANDLE, HANDLE, void *, ULONG, ULONG, void *);
    typedef NTSTATUS (WINAPI *pGetN_t)(HANDLE, void *, ULONG, LARGE_INTEGER *, ULONG *, ULONG, ULONG_PTR);
    typedef NTSTATUS (WINAPI *pComTx_t)(HANDLE, BOOLEAN);
    pCrTM_t  pCrTM  = nt ? (pCrTM_t)(void *)GetProcAddress(nt, "NtCreateTransactionManager") : NULL;
    pRecTM_t pRecTM = nt ? (pRecTM_t)(void *)GetProcAddress(nt, "NtRecoverTransactionManager") : NULL;
    pCrRM_t  pCrRM  = nt ? (pCrRM_t)(void *)GetProcAddress(nt, "NtCreateResourceManager") : NULL;
    pCrTx_t  pCrTx  = nt ? (pCrTx_t)(void *)GetProcAddress(nt, "NtCreateTransaction") : NULL;
    pCrEn_t  pCrEn  = nt ? (pCrEn_t)(void *)GetProcAddress(nt, "NtCreateEnlistment") : NULL;
    pGetN_t  pGetN  = nt ? (pGetN_t)(void *)GetProcAddress(nt, "NtGetNotificationResourceManager") : NULL;
    pComTx_t pComTx = nt ? (pComTx_t)(void *)GetProcAddress(nt, "NtCommitTransaction") : NULL;
    CHECK(pCrTM && pRecTM && pCrRM && pCrTx && pCrEn && pGetN && pComTx, "KTM exports");
    if (!pCrTM || !pRecTM || !pCrRM || !pCrTx || !pCrEn || !pGetN || !pComTx) return;

    HANDLE hTM = NULL, hRM = NULL;
    CHECK(pCrTM(&hTM, 0x001F003Fu, NULL, NULL, 1u /* VOLATILE */, 0) == STATUS_SUCCESS && hTM, "CreateTM");
    if (hTM) CHECK(pRecTM(hTM) == STATUS_SUCCESS, "RecoverTM");
    CHECK(pCrRM(&hRM, 0x001F007Fu, hTM, NULL, NULL, 1u /* VOLATILE */, NULL) == STATUS_SUCCESS && hRM, "CreateRM");
    if (hTM && hRM) {
        /* Test two >1-year timeouts: 2-year relative AND INT64_MIN (forever) */
        const int64_t timeouts[2] = {
            -2LL * 365LL * 86400LL * 10000000LL,
            (int64_t)0x8000000000000000ULL
        };
        for (int t = 0; t < 2; t++) {
            HANDLE hTx = NULL, hEn = NULL;
            CHECK(pCrTx(&hTx, 0x001F003Fu, NULL, NULL, hTM, 0, 0, 0, NULL, NULL) == STATUS_SUCCESS && hTx, "CreateTx %d", t);
            CHECK(pCrEn(&hEn, 0x001F001Fu, hRM, hTx, NULL, 0, 0x04u /* COMMIT */, (void *)(uintptr_t)(0x4200 + t)) == STATUS_SUCCESS && hEn, "CreateEn %d", t);
            if (hTx && hEn) {
                KtmCommitCtx ctx = { hTx, pComTx };
                HANDLE th = CreateThread(NULL, 0, ktm_commit_thread, &ctx, 0, NULL);
                LARGE_INTEGER to;
                to.QuadPart = timeouts[t];
                T_TX_NOTIF notif;
                memset(&notif, 0, sizeof notif);
                ULONG rlen = 0;
                NTSTATUS st = pGetN(hRM, &notif, sizeof notif, &to, &rlen, 0, 0);
                CHECK(st == STATUS_SUCCESS && notif.Key == (void *)(uintptr_t)(0x4200 + t),
                      "NtGetNotificationResourceManager(>1yr #%d) st=0x%08lx", t, (unsigned long)st);
                if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            }
            if (hEn) CloseHandle(hEn);
            if (hTx) CloseHandle(hTx);
        }
    }
    if (hRM) CloseHandle(hRM);
    if (hTM) CloseHandle(hTM);
}

/* ---- H20-S1-38: src/vcruntime.cpp ---- */
static void test_h20_s1_38_undname(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    typedef char *(__cdecl *pUnDName_t)(char *, const char *, int, void *(__cdecl *)(size_t), void (__cdecl *)(void *), unsigned short);
    pUnDName_t pUnDName = crt ? (pUnDName_t)(void *)GetProcAddress(crt, "__unDName") : NULL;
    CHECK(pUnDName != NULL, "__unDName export");
    if (!pUnDName) return;

    /* 1 struct param (cached as type backref '0') + 3500 backref '0' args -> ~98 KB output (> 65536) */
    const size_t nrep = 3500;
    const char *hdr = "?bigfn@@YAXUAAAAAAAAAAAAAAAAAAAA@@";
    size_t hdr_len = strlen(hdr);
    char *mangled = (char *)malloc(hdr_len + nrep + 4);
    CHECK(mangled != NULL, "malloc mangled");
    if (mangled) {
        memcpy(mangled, hdr, hdr_len);
        memset(mangled + hdr_len, '0', nrep);
        mangled[hdr_len + nrep] = '@';
        mangled[hdr_len + nrep + 1] = 'Z';
        mangled[hdr_len + nrep + 2] = '\0';

        char *dem = pUnDName(NULL, mangled, 0, cdecl_alloc, cdecl_free, 0);
        size_t dlen = dem ? strlen(dem) : 0;
        CHECK(dem != NULL && dlen > 70000u && strncmp(dem, "void __cdecl bigfn(struct AAAAAAAAAAAAAAAAAAAA,", 47) == 0,
              "__unDName >64KiB dlen=%lu prefix=%.32s", (unsigned long)dlen, dem ? dem : "(null)");
        free(dem);
        free(mangled);
    }

    /* R1 OOM safety: exponential P6 backref expansion must fail cleanly without bad_alloc abort
     * or committing gigabytes. Level 0: ~24B, 1 (50x '0'): ~1.2KB, 2 (50x '1'): ~62KB,
     * 3 (50x '2'): ~3.1MB, 4 (300,000x '3'): ~930 GB -> immediate OOM/overflow fallback. */
    {
        const char *pfx =
            "?f@@YAXP6AXHH@Z"
            "P6AX00000000000000000000000000000000000000000000000000@Z"
            "P6AX11111111111111111111111111111111111111111111111111@Z"
            "P6AX22222222222222222222222222222222222222222222222222@Z"
            "P6AX";
        const size_t pfx_len = strlen(pfx);
        const size_t huge_rep = 300000u;
        char *bomb = (char *)malloc(pfx_len + huge_rep + 8u);
        CHECK(bomb != NULL, "malloc bomb");
        if (bomb) {
            memcpy(bomb, pfx, pfx_len);
            memset(bomb + pfx_len, '3', huge_rep);
            memcpy(bomb + pfx_len + huge_rep, "@Z@Z", 5u);
            char *res = pUnDName(NULL, bomb, 0, cdecl_alloc, cdecl_free, 0);
            /* Must return fallback mangled string (or NULL on OOM), never abort */
            CHECK(res == NULL || (strlen(res) == pfx_len + huge_rep + 4u && strncmp(res, pfx, pfx_len) == 0),
                  "__unDName 930GB backref bomb clean fallback");
            free(res);
            free(bomb);
        }
    }
#ifndef _WIN64
    /* Short 32-bit nested P6 backref bomb (~1.5 GB at level 4) -> immediate VA OOM fallback, no bad_alloc abort */
    {
        char bomb32[800];
        const char *hdr32 =
            "?f@@YAXP6AXHH@Z"
            "P6AX00000000000000000000000000000000000000000000000000@Z"
            "P6AX11111111111111111111111111111111111111111111111111@Z"
            "P6AX22222222222222222222222222222222222222222222222222@Z"
            "P6AX";
        size_t hl = strlen(hdr32);
        memcpy(bomb32, hdr32, hl);
        memset(bomb32 + hl, '3', 500u);
        memcpy(bomb32 + hl + 500u, "@Z@Z", 5u);
        char *res = pUnDName(NULL, bomb32, 0, cdecl_alloc, cdecl_free, 0);
        CHECK(res != NULL && strcmp(res, bomb32) == 0, "__unDName i386 nested P6 clean fallback");
        free(res);
    }
#endif
}

int main(void)
{
    test_h20_s1_27_console_vdm();
    test_h20_s1_28_nls_cal();
    test_h20_s1_29_appcompat_cache();
    test_h20_s1_31_appcontainer_caps();
    test_h20_s1_32_resource_attr_ace();
    test_h20_s1_33_multi_append();
    test_h20_s1_34_ntdll_sec();
    test_h20_s1_35_sysadmin();
    test_h20_s1_36_trace_db();
    test_h20_s1_37_ktm_timeout();
    test_h20_s1_38_undname();

    if (g_fail) {
        fprintf(stderr, "TEST_H20_S1_CORE_D_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H20_S1_CORE_D_1440 OK (%d checks)\n", g_pass);
    return 0;
}
