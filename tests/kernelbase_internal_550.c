/*
 * Topic 550 (KB-5) regression test: FINAL 78 kernelbase.dll exports
 * (67 kernelbase-only + 11 shared with kernel32.dll).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "abi32.h"

static int fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " #cond " (le=%lu) ", __LINE__, (unsigned long)GetLastError()); \
        printf("" __VA_ARGS__); \
        printf("\n"); \
        fails++; \
    } \
} while (0)

#define SENTINEL_LE               0x13572468u
#define ERR_INVALID_TX_           6700u
#define ERR_TX_NOT_ACTIVE_        6701u
#define ST_SUCCESS_               ((LONG)0x00000000L)
#define ST_NO_MORE_ENTRIES_       ((LONG)0x8000001AL)
#define ST_ACCESS_VIOLATION_      ((LONG)0xC0000005L)
#define ST_INVALID_HANDLE_        ((LONG)0xC0000008L)
#define ST_INVALID_PARAMETER_     ((LONG)0xC000000DL)
#define ST_BUFFER_TOO_SMALL_      ((LONG)0xC0000023L)
#define ST_OBJECT_NAME_NOT_FOUND_ ((LONG)0xC0000034L)
#define ST_OBJECT_NAME_COLLISION_ ((LONG)0xC0000035L)
#define ST_NOT_FOUND_             ((LONG)0xC0000225L)
#define HR_NOACCESS_              ((HRESULT)0x800703E6L)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} US_T;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    US_T *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_T;

static US_T make_us(const WCHAR *s)
{
    US_T u;
    size_t n = wcslen(s);
    u.Length = (USHORT)(n * sizeof(WCHAR));
    u.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u.Buffer = (WCHAR *)s;
    return u;
}

static int in_module_image(HMODULE mod, FARPROC p)
{
    if (!mod || !p) return 0;
    const BYTE *b = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    uintptr_t lo = (uintptr_t)b;
    uintptr_t hi = lo + nt->OptionalHeader.SizeOfImage;
    uintptr_t a = (uintptr_t)p;
    return a >= lo && a < hi;
}

static const char *const kShared11[] = {
    "BaseCheckAppcompatCache",
    "BaseCheckAppcompatCacheEx",
    "BaseCleanupAppcompatCacheSupport",
    "BaseDumpAppcompatCache",
    "BaseFormatObjectAttributes",
    "BaseInitAppcompatCacheSupport",
    "BaseIsAppcompatInfrastructureDisabled",
    "BaseUpdateAppcompatCache",
    "GetNamedPipeAttribute",
    "NotifyMountMgr",
    "PrivCopyFileExW"
};

static const char *const kKbOnly67[] = {
    /* Documented & Ds NGC (4) */
    "DsBindWithSpnExW", "DsFreeNgcKey", "DsReadNgcKeyW", "DsWriteNgcKeyW",
    /* Pcw* (17) */
    "PcwAddQueryItem", "PcwClearCounterSetSecurity", "PcwCollectData",
    "PcwCompleteNotification", "PcwCreateNotifier", "PcwCreateQuery",
    "PcwDisconnectCounterSet", "PcwEnumerateInstances", "PcwIsNotifierAlive",
    "PcwQueryCounterSetSecurity", "PcwReadNotificationData", "PcwRegisterCounterSet",
    "PcwRemoveQueryItem", "PcwSendNotification", "PcwSendStatelessNotification",
    "PcwSetCounterSetSecurity", "PcwSetQueryItemUserData",
    /* RegKrn* & Registry Internal (20) */
    "CLOSE_LOCAL_HANDLE_INTERNAL", "GetHivePath", "GetRegistryExtensionFlags",
    "MapPredefinedHandleInternal", "OpenRegKey", "PoolPerAppKeyStateInternal",
    "RegCreateKeyExInternalA", "RegCreateKeyExInternalW",
    "RegDeleteKeyExInternalA", "RegDeleteKeyExInternalW",
    "RegKrnGetAppKeyEventAddressInternal", "RegKrnGetAppKeyLoaded",
    "RegKrnGetClassesEnumTableAddressInternal", "RegKrnGetHKEY_ClassesRootAddress",
    "RegKrnGetTermsrvRegistryExtensionFlags", "RegKrnResetAppKeyLoaded",
    "RegKrnSetDllHasThreadStateGlobal", "RegKrnSetTermsrvRegistryExtensionFlags",
    "RegOpenKeyExInternalA", "RegOpenKeyExInternalW",
    /* Base* / File / Pipe / CRT-3 (24) */
    "BaseDllFreeResourceId", "BaseDllMapResourceIdW",
    "BaseFreeAppCompatDataForProcess", "BaseGetProcessDllPath",
    "BaseGetProcessExePath", "BaseInvalidateDllSearchPathCache",
    "BaseInvalidateProcessSearchPathCache", "BaseMarkFileForDelete",
    "BaseReadAppCompatDataForProcess", "BaseReleaseProcessDllPath",
    "BaseReleaseProcessExePath", "BasepAdjustObjectAttributesForPrivateNamespace",
    "BasepCopyFileCallback", "BasepCopyFileExW", "BasepNotifyTrackingService",
    "GetAdjustObjectAttributesForPrivateNamespaceRoutine",
    "GetSerializedAtomBytes", "MoveFileWithProgressTransactedW",
    "NamedPipeEventEnum", "NamedPipeEventSelect", "ReplaceFileExInternal",
    "__dllonexit3", "hgets", "hwprintf",
    /* recorded, q1440_exports_x64/x86.tsv */
    "WerpNotifyLoadStringResource", "WerpNotifyUseStringResource"
};

/* ---- Function pointer typedefs ---- */
typedef DWORD   (WINAPI *PFN_DsBindWithSpnExW)(LPCWSTR, LPCWSTR, void *, LPCWSTR, DWORD, HANDLE *);
typedef void    (WINAPI *PFN_DsFreeNgcKey)(void *);
typedef DWORD   (WINAPI *PFN_DsReadNgcKeyW)(LPCWSTR, LPCWSTR, DWORD *, BYTE **);
typedef DWORD   (WINAPI *PFN_DsWriteNgcKeyW)(LPCWSTR, LPCWSTR, DWORD, const BYTE *);

typedef LONG    (WINAPI *PFN_PcwRegisterCounterSet)(HANDLE *, const US_T *, const void *);
typedef LONG    (WINAPI *PFN_PcwDisconnectCounterSet)(HANDLE, ULONG);
typedef LONG    (WINAPI *PFN_PcwCreateQuery)(HANDLE *, const void *);
typedef LONG    (WINAPI *PFN_PcwAddQueryItem)(HANDLE, ULONG, const US_T *, const US_T *, const US_T *, ULONG, const void *, ULONG, ULONG);
typedef LONG    (WINAPI *PFN_PcwRemoveQueryItem)(HANDLE, ULONG);
typedef LONG    (WINAPI *PFN_PcwSetQueryItemUserData)(HANDLE, ULONG, ULONG_PTR);
typedef LONG    (WINAPI *PFN_PcwCollectData)(HANDLE, void *, ULONG, ULONG *);
typedef LONG    (WINAPI *PFN_PcwEnumerateInstances)(const US_T *, const US_T *, const US_T *, void *, ULONG, ULONG *);
typedef LONG    (WINAPI *PFN_PcwCreateNotifier)(HANDLE *, const US_T *);
typedef LONG    (WINAPI *PFN_PcwIsNotifierAlive)(HANDLE, BOOLEAN *, ULONG);
typedef LONG    (WINAPI *PFN_PcwSendNotification)(HANDLE, ULONG, const void *, ULONG, void *, ULONG, ULONG *, void *);
typedef LONG    (WINAPI *PFN_PcwSendStatelessNotification)(const US_T *, ULONG, const void *, ULONG, void *, ULONG, ULONG *, void *);
typedef LONG    (WINAPI *PFN_PcwReadNotificationData)(HANDLE, void *, ULONG, ULONG *);
typedef LONG    (WINAPI *PFN_PcwCompleteNotification)(HANDLE, ULONG, LONG, const void *, ULONG);
typedef LONG    (WINAPI *PFN_PcwSetCounterSetSecurity)(const US_T *, ULONG, const void *);
typedef LONG    (WINAPI *PFN_PcwQueryCounterSetSecurity)(const US_T *, ULONG, void *, ULONG, ULONG *);
typedef LONG    (WINAPI *PFN_PcwClearCounterSetSecurity)(const US_T *);

typedef LONG    (WINAPI *PFN_CloseLocalHandle)(HKEY, ULONG_PTR);
typedef LONG    (WINAPI *PFN_GetHivePath)(HKEY, WCHAR *, DWORD *, DWORD);
typedef DWORD   (WINAPI *PFN_GetRegExtFlags)(DWORD);
typedef LONG    (WINAPI *PFN_MapPredefInternal)(HKEY, HKEY *, HKEY *, void *);
typedef LONG    (WINAPI *PFN_OpenRegKey)(HKEY *, LPCWSTR, DWORD, DWORD, void *);
typedef LONG    (WINAPI *PFN_PoolPerAppKey)(void *);
typedef LONG    (WINAPI *PFN_RegCreateIntW)(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, void *, HKEY *, DWORD *, void *);
typedef LONG    (WINAPI *PFN_RegCreateIntA)(HKEY, LPCSTR, DWORD, LPSTR, DWORD, DWORD, void *, HKEY *, DWORD *, void *);
typedef LONG    (WINAPI *PFN_RegOpenIntW)(HKEY, LPCWSTR, DWORD, DWORD, HKEY *, void *);
typedef LONG    (WINAPI *PFN_RegOpenIntA)(HKEY, LPCSTR, DWORD, DWORD, HKEY *, void *);
typedef LONG    (WINAPI *PFN_RegDeleteIntW)(HKEY, LPCWSTR, DWORD, DWORD, void *);
typedef LONG    (WINAPI *PFN_RegDeleteIntA)(HKEY, LPCSTR, DWORD, DWORD, void *);
typedef void *  (WINAPI *PFN_RegKrnGetPtr)(void);
typedef HKEY *  (WINAPI *PFN_RegKrnGetHKCR)(void);
typedef DWORD   (WINAPI *PFN_RegKrnGetDw)(void);
typedef void    (WINAPI *PFN_RegKrnVoid)(void);
typedef void    (WINAPI *PFN_RegKrnSetDw)(DWORD);

typedef BOOL    (WINAPI *PFN_BaseInitAC)(void);
typedef BOOL    (WINAPI *PFN_BaseCleanupAC)(void *);
typedef BOOL    (WINAPI *PFN_BaseIsACDisabled)(void);
typedef BOOL    (WINAPI *PFN_BaseCheckAC)(LPCWSTR, HANDLE, LPCWSTR, ULONG *);
typedef BOOL    (WINAPI *PFN_BaseCheckACEx)(LPCWSTR, HANDLE, LPCWSTR, USHORT, ULONG *, ULONG, void *, DWORD *, void *);
typedef BOOL    (WINAPI *PFN_BaseUpdateAC)(LPCWSTR, HANDLE, BOOL);
typedef BOOL    (WINAPI *PFN_BaseDumpAC)(void);
typedef LONG    (WINAPI *PFN_BaseReadAC)(HANDLE, void **, DWORD *);
typedef void    (WINAPI *PFN_BaseFreeAC)(void *);
typedef ULONG_PTR (WINAPI *PFN_BaseDllMapResW)(LPCWSTR);
typedef void    (WINAPI *PFN_BaseDllFreeRes)(ULONG_PTR);
typedef WCHAR * (WINAPI *PFN_BaseGetDllPath)(LPCWSTR, const void *);
typedef void    (WINAPI *PFN_BaseRelPath)(WCHAR *);
typedef WCHAR * (WINAPI *PFN_BaseGetExePath)(LPCWSTR);
typedef void    (WINAPI *PFN_BaseInvCache)(void);
typedef LONG    (WINAPI *PFN_BaseFormatOA)(OA_T *, SECURITY_ATTRIBUTES *, US_T *, OA_T **);
typedef void    (WINAPI *PFN_BasepAdjustOA)(OA_T *);
typedef void *  (WINAPI *PFN_GetAdjustOARoutine)(void);
typedef void    (WINAPI *PFN_BaseMarkForDel)(HANDLE, ULONG);
typedef DWORD   (WINAPI *PFN_BasepCopyCb)(void *, void *);
typedef BOOL    (WINAPI *PFN_BasepCopyExW)(LPCWSTR, LPCWSTR, void *, void *, BOOL *, DWORD, DWORD, HANDLE *, HANDLE *, void *, void *, void *, void *, void *, void *, void *);
typedef LONG    (WINAPI *PFN_BasepNotifyTrk)(HANDLE *, const OA_T *, HANDLE, const US_T *);
typedef BOOL    (WINAPI *PFN_PrivCopyExW)(LPCWSTR, LPCWSTR, void *, void *, BOOL *, DWORD);
typedef BOOL    (WINAPI *PFN_MoveTxW)(LPCWSTR, LPCWSTR, void *, void *, DWORD, HANDLE);
typedef BOOL    (WINAPI *PFN_ReplaceInt)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, void *, void *, void *, void *);
typedef BOOL    (WINAPI *PFN_NotifyMountMgr)(LPCWSTR, LPCWSTR, BOOL);
typedef BOOL    (WINAPI *PFN_GetPipeAttr)(HANDLE, DWORD, LPSTR, void *, SIZE_T *);
typedef BOOL    (WINAPI *PFN_SetPipeAttr)(HANDLE, DWORD, LPSTR, void *, SIZE_T);
typedef BOOL    (WINAPI *PFN_PipeEvSelect)(HANDLE, DWORD, HANDLE);
typedef BOOL    (WINAPI *PFN_PipeEvEnum)(HANDLE, DWORD *, HANDLE);
typedef BOOL    (WINAPI *PFN_GetSerAtom)(WORD, void *, DWORD *);
typedef HRESULT (WINAPI *PFN_WerpLoadStr)(HMODULE, LPCWSTR, HANDLE, DWORD);
typedef HRESULT (WINAPI *PFN_WerpUseStr)(LPCWSTR);
typedef void    (__cdecl *ONEXIT_T)(void);
typedef ONEXIT_T (__cdecl *PFN_DllOnExit3)(ONEXIT_T, ONEXIT_T **, ONEXIT_T **);
typedef WCHAR * (__cdecl *PFN_hgets)(WCHAR *, int, HANDLE);
typedef int     (__cdecl *PFN_hwprintf)(HANDLE, const WCHAR *, ...);

typedef LONG (WINAPI *PFN_NtCreateTx)(HANDLE *, DWORD, void *, void *, HANDLE, ULONG, ULONG, ULONG, void *, void *);
typedef LONG (WINAPI *PFN_NtCommitTx)(HANDLE, BOOLEAN);

static void __cdecl dummy_onexit_a(void) {}
static void __cdecl dummy_onexit_b(void) {}

static void test_exports(HMODULE kb, HMODULE k32)
{
    size_t n11 = sizeof(kShared11) / sizeof(kShared11[0]);
    size_t n67 = sizeof(kKbOnly67) / sizeof(kKbOnly67[0]);
    CHECK(n11 == 11 && n67 == 67, "count mismatch %u + %u", (unsigned)n11, (unsigned)n67);

    for (size_t i = 0; i < n11; i++) {
        FARPROC pkb = GetProcAddress(kb, kShared11[i]);
        FARPROC pk32 = GetProcAddress(k32, kShared11[i]);
        CHECK(pkb != NULL, "missing shared %s on kernelbase", kShared11[i]);
        CHECK(pk32 != NULL, "missing shared %s on kernel32", kShared11[i]);
        if (pkb) CHECK(in_module_image(kb, pkb), "%s not in kernelbase image", kShared11[i]);
        if (pk32) CHECK(in_module_image(k32, pk32) || in_module_image(kb, pk32),
                        "%s not in k32/kb image", kShared11[i]);
    }
    for (size_t i = 0; i < n67; i++) {
        FARPROC pkb = GetProcAddress(kb, kKbOnly67[i]);
        FARPROC pk32 = GetProcAddress(k32, kKbOnly67[i]);
        CHECK(pkb != NULL, "missing kb-only %s on kernelbase", kKbOnly67[i]);
        CHECK(pk32 == NULL, "kb-only %s leaked onto kernel32!", kKbOnly67[i]);
        if (pkb) CHECK(in_module_image(kb, pkb), "%s not in kernelbase image", kKbOnly67[i]);
    }
}

static void test_ds_ngc(HMODULE kb)
{
    PFN_DsBindWithSpnExW pBind = (PFN_DsBindWithSpnExW)GetProcAddress(kb, "DsBindWithSpnExW");
    PFN_DsFreeNgcKey     pFree = (PFN_DsFreeNgcKey)GetProcAddress(kb, "DsFreeNgcKey");
    PFN_DsReadNgcKeyW    pRead = (PFN_DsReadNgcKeyW)GetProcAddress(kb, "DsReadNgcKeyW");
    PFN_DsWriteNgcKeyW   pWrite = (PFN_DsWriteNgcKeyW)GetProcAddress(kb, "DsWriteNgcKeyW");

    HANDLE hds = (HANDLE)(uintptr_t)0x1234;
    SetLastError(SENTINEL_LE);
    DWORD r = pBind(L"dc.example.local", L"example.local", NULL, L"ldap/dc", 0, &hds);
    CHECK(r == ERROR_NO_SUCH_DOMAIN && hds == NULL && GetLastError() == SENTINEL_LE, "r=%lu", (unsigned long)r);

    SetLastError(SENTINEL_LE);
    CHECK(pBind(NULL, NULL, NULL, NULL, 0, NULL) == ERROR_INVALID_PARAMETER && GetLastError() == SENTINEL_LE);
    CHECK(pBind((LPCWSTR)(uintptr_t)0xDEAD, NULL, NULL, NULL, 0, &hds) == ERROR_NOACCESS && GetLastError() == SENTINEL_LE);
    CHECK(pBind(NULL, NULL, NULL, NULL, 0, (HANDLE *)(uintptr_t)0xDEAD) == ERROR_NOACCESS && GetLastError() == SENTINEL_LE);

    DWORD cb = 99;
    BYTE *pb = (BYTE *)(uintptr_t)0x1234;
    SetLastError(SENTINEL_LE);
    CHECK(pRead(NULL, L"user@example.local", &cb, &pb) == ERROR_NO_SUCH_DOMAIN && cb == 0 && pb == NULL && GetLastError() == SENTINEL_LE);
    CHECK(pRead(NULL, NULL, &cb, &pb) == ERROR_INVALID_PARAMETER && GetLastError() == SENTINEL_LE);
    CHECK(pRead(NULL, (LPCWSTR)(uintptr_t)0xDEAD, &cb, &pb) == ERROR_NOACCESS && GetLastError() == SENTINEL_LE);

    BYTE keydata[4] = { 1, 2, 3, 4 };
    SetLastError(SENTINEL_LE);
    CHECK(pWrite(NULL, L"user@example.local", 4, keydata) == ERROR_NO_SUCH_DOMAIN && GetLastError() == SENTINEL_LE);
    CHECK(pWrite(NULL, L"user@example.local", 4, (const BYTE *)(uintptr_t)0xDEAD) == ERROR_NOACCESS && GetLastError() == SENTINEL_LE);
    CHECK(pWrite(NULL, NULL, 4, keydata) == ERROR_INVALID_PARAMETER && GetLastError() == SENTINEL_LE);

    SetLastError(SENTINEL_LE);
    pFree(NULL);
    pFree((void *)(uintptr_t)0x1234);
    CHECK(GetLastError() == SENTINEL_LE);
}

static void test_pcw(HMODULE kb)
{
    PFN_PcwRegisterCounterSet        pReg      = (PFN_PcwRegisterCounterSet)GetProcAddress(kb, "PcwRegisterCounterSet");
    PFN_PcwDisconnectCounterSet      pDisconn  = (PFN_PcwDisconnectCounterSet)GetProcAddress(kb, "PcwDisconnectCounterSet");
    PFN_PcwCreateQuery               pCrQ      = (PFN_PcwCreateQuery)GetProcAddress(kb, "PcwCreateQuery");
    PFN_PcwAddQueryItem              pAddQ     = (PFN_PcwAddQueryItem)GetProcAddress(kb, "PcwAddQueryItem");
    PFN_PcwRemoveQueryItem           pRemQ     = (PFN_PcwRemoveQueryItem)GetProcAddress(kb, "PcwRemoveQueryItem");
    PFN_PcwSetQueryItemUserData      pSetUD    = (PFN_PcwSetQueryItemUserData)GetProcAddress(kb, "PcwSetQueryItemUserData");
    PFN_PcwCollectData               pCollect  = (PFN_PcwCollectData)GetProcAddress(kb, "PcwCollectData");
    PFN_PcwEnumerateInstances        pEnumInst = (PFN_PcwEnumerateInstances)GetProcAddress(kb, "PcwEnumerateInstances");
    PFN_PcwCreateNotifier            pCrNotif  = (PFN_PcwCreateNotifier)GetProcAddress(kb, "PcwCreateNotifier");
    PFN_PcwIsNotifierAlive           pAlive    = (PFN_PcwIsNotifierAlive)GetProcAddress(kb, "PcwIsNotifierAlive");
    PFN_PcwSendNotification          pSendN    = (PFN_PcwSendNotification)GetProcAddress(kb, "PcwSendNotification");
    PFN_PcwSendStatelessNotification pSendSL   = (PFN_PcwSendStatelessNotification)GetProcAddress(kb, "PcwSendStatelessNotification");
    PFN_PcwReadNotificationData      pReadN    = (PFN_PcwReadNotificationData)GetProcAddress(kb, "PcwReadNotificationData");
    PFN_PcwCompleteNotification      pCompN    = (PFN_PcwCompleteNotification)GetProcAddress(kb, "PcwCompleteNotification");
    PFN_PcwSetCounterSetSecurity     pSetSec   = (PFN_PcwSetCounterSetSecurity)GetProcAddress(kb, "PcwSetCounterSetSecurity");
    PFN_PcwQueryCounterSetSecurity   pQrySec   = (PFN_PcwQueryCounterSetSecurity)GetProcAddress(kb, "PcwQueryCounterSetSecurity");
    PFN_PcwClearCounterSetSecurity   pClrSec   = (PFN_PcwClearCounterSetSecurity)GetProcAddress(kb, "PcwClearCounterSetSecurity");

    US_T cs = make_us(L"TitaniaTestCounterSet550");
    US_T missing = make_us(L"NoSuchCounterSet550");
    US_T odd = cs;
    odd.Length = 3;

    HANDLE hReg = NULL, hRegDup = NULL;
    SetLastError(SENTINEL_LE);
    CHECK(pReg(&hReg, &cs, NULL) == ST_SUCCESS_ && hReg != NULL && GetLastError() == SENTINEL_LE);
    /* Handle must be opaque kernel handle, not raw host pointer */
    CHECK(((uintptr_t)hReg & 0xFFFF00000000ULL) == 0, "hReg=%p", hReg);
    CHECK(pReg(&hRegDup, &cs, NULL) == ST_OBJECT_NAME_COLLISION_ && GetLastError() == SENTINEL_LE);
    CHECK(pReg(&hRegDup, &odd, NULL) == ST_INVALID_PARAMETER_ && GetLastError() == SENTINEL_LE);
    CHECK(pReg((HANDLE *)(uintptr_t)0xDEAD, &cs, NULL) == ST_ACCESS_VIOLATION_ && GetLastError() == SENTINEL_LE);

    /* Security descriptor set / query (two-call) / clear (M3: self-relative + absolute + bad SD) */
    BYTE sd_rel[20] = {0};
    sd_rel[0] = 1; /* Revision */
    sd_rel[2] = 0x00; sd_rel[3] = 0x80; /* SE_SELF_RELATIVE (0x8000) */
    BYTE sd_out[64] = {0};
    ULONG needed = 0;
    CHECK(pSetSec(&cs, 4, NULL) == ST_INVALID_PARAMETER_ && GetLastError() == SENTINEL_LE);
    CHECK(pSetSec(&cs, 4, (const void *)(uintptr_t)0xDEAD) == ST_ACCESS_VIOLATION_ && GetLastError() == SENTINEL_LE);
    BYTE bad_sd[20] = {0}; bad_sd[0] = 99; /* bad revision */
    CHECK(pSetSec(&cs, 4, bad_sd) == ST_INVALID_PARAMETER_ && GetLastError() == SENTINEL_LE);
    CHECK(pSetSec(&cs, 4, sd_rel) == ST_SUCCESS_ && GetLastError() == SENTINEL_LE);
    CHECK(pQrySec(&cs, 4, sd_out, 4, &needed) == ST_BUFFER_TOO_SMALL_ && needed == sizeof(sd_rel) && GetLastError() == SENTINEL_LE);
    CHECK(pQrySec(&cs, 4, sd_out, sizeof(sd_out), &needed) == ST_SUCCESS_ && needed == sizeof(sd_rel) && memcmp(sd_rel, sd_out, sizeof(sd_rel)) == 0);
    /* Absolute SECURITY_DESCRIPTOR packing + M3-R2 stale Sacl/Dacl when SE_*_PRESENT is clear */
    SECURITY_DESCRIPTOR abs_sd;
    InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION);
    abs_sd.Control = 0;
    abs_sd.Sacl = (PACL)(uintptr_t)0xDEAD;
    abs_sd.Dacl = (PACL)(uintptr_t)0xBEEF;
    CHECK(pSetSec(&cs, 4, &abs_sd) == ST_SUCCESS_ && GetLastError() == SENTINEL_LE);
    needed = 0;
    CHECK(pQrySec(&cs, 4, sd_out, sizeof(sd_out), &needed) == ST_SUCCESS_ && needed == 20u && sd_out[0] == 1 && (sd_out[3] & 0x80));
    /* Self-relative SD with Control=SE_SELF_RELATIVE (no SE_*_PRESENT) and bogus Sacl/Dacl offsets */
    BYTE sd_rel_stale[20] = {0};
    sd_rel_stale[0] = 1; sd_rel_stale[3] = 0x80;
    sd_rel_stale[12] = 0xFF; sd_rel_stale[16] = 0xFF;
    CHECK(pSetSec(&cs, 4, sd_rel_stale) == ST_SUCCESS_ && GetLastError() == SENTINEL_LE);
    CHECK(pClrSec(&cs) == ST_SUCCESS_ && GetLastError() == SENTINEL_LE);
    CHECK(pQrySec(&cs, 4, sd_out, sizeof(sd_out), &needed) == ST_NOT_FOUND_ && GetLastError() == SENTINEL_LE);

    /* EnumerateInstances & StatelessNotification */
    ULONG inst_buf = 0xFFFFFFFFu, ret = 0;
    CHECK(pEnumInst(NULL, &cs, NULL, NULL, 0, &ret) == ST_BUFFER_TOO_SMALL_ && ret == sizeof(ULONG));
    CHECK(pEnumInst(NULL, &cs, NULL, &inst_buf, sizeof(inst_buf), &ret) == ST_SUCCESS_ && ret == sizeof(ULONG) && inst_buf == 0);
    CHECK(pEnumInst(NULL, &missing, NULL, &inst_buf, sizeof(inst_buf), &ret) == ST_OBJECT_NAME_NOT_FOUND_);
    CHECK(pSendSL(&cs, 7, sd_rel, 8, NULL, 0, &ret, NULL) == ST_SUCCESS_ && GetLastError() == SENTINEL_LE);
    CHECK(pSendSL(&missing, 7, sd_rel, 8, NULL, 0, &ret, NULL) == ST_OBJECT_NAME_NOT_FOUND_);

    /* Query lifecycle */
    HANDLE hQ = NULL;
    CHECK(pCrQ(&hQ, NULL) == ST_SUCCESS_ && hQ != NULL && GetLastError() == SENTINEL_LE);
    CHECK(pAddQ(hQ, 10, NULL, &cs, NULL, 3, (const void *)(uintptr_t)0x55, 0, 0) == ST_SUCCESS_);
    CHECK(pAddQ(hQ, 10, NULL, &cs, NULL, 3, NULL, 0, 0) == ST_OBJECT_NAME_COLLISION_);
    CHECK(pSetUD(hQ, 10, 0x77) == ST_SUCCESS_);
    CHECK(pSetUD(hQ, 999, 0x77) == ST_NOT_FOUND_);

    ULONG qbuf[8] = {0};
    ret = 0;
    CHECK(pCollect(hQ, NULL, 0, &ret) == ST_BUFFER_TOO_SMALL_ && ret == 3 * sizeof(ULONG));
    CHECK(pCollect(hQ, qbuf, sizeof(qbuf), &ret) == ST_SUCCESS_ && ret == 3 * sizeof(ULONG));
    CHECK(qbuf[0] == 1 && qbuf[1] == 10 && qbuf[2] == 3);
    CHECK(pRemQ(hQ, 10) == ST_SUCCESS_);
    CHECK(pRemQ(hQ, 10) == ST_NOT_FOUND_);
    CHECK(CloseHandle(hQ));

    /* Notifier lifecycle */
    HANDLE hN = NULL;
    BOOLEAN alive = 0;
    CHECK(pCrNotif(&hN, &cs) == ST_SUCCESS_ && hN != NULL && GetLastError() == SENTINEL_LE);
    CHECK(pAlive(hN, &alive, 0) == ST_SUCCESS_ && alive == 1);
    CHECK(pAlive((HANDLE)(uintptr_t)0xBEEF, &alive, 0) == ST_INVALID_HANDLE_);

    BYTE nbuf[32] = {0};
    ret = 0;
    CHECK(pReadN(hN, nbuf, sizeof(nbuf), &ret) == ST_NO_MORE_ENTRIES_ && ret == 0);
    const char msg[] = "PCW-MSG-550";
    CHECK(pSendN(hN, 42, msg, (ULONG)sizeof(msg), NULL, 0, &ret, NULL) == ST_SUCCESS_);
    CHECK(pReadN(hN, nbuf, 4, &ret) == ST_BUFFER_TOO_SMALL_ && ret == sizeof(ULONG) + sizeof(msg));
    CHECK(pReadN(hN, nbuf, sizeof(nbuf), &ret) == ST_SUCCESS_ && ret == sizeof(ULONG) + sizeof(msg));
    ULONG got_id = 0;
    memcpy(&got_id, nbuf, sizeof(ULONG));
    CHECK(got_id == 42 && memcmp(nbuf + sizeof(ULONG), msg, sizeof(msg)) == 0);
    CHECK(pCompN(hN, 42, ST_SUCCESS_, NULL, 0) == ST_SUCCESS_ && GetLastError() == SENTINEL_LE);
    CHECK(CloseHandle(hN));

    /* Disconnect counter set & close */
    CHECK(pDisconn(hReg, 0) == ST_SUCCESS_ && GetLastError() == SENTINEL_LE);
    CHECK(pEnumInst(NULL, &cs, NULL, &inst_buf, sizeof(inst_buf), &ret) == ST_OBJECT_NAME_NOT_FOUND_);
    CHECK(CloseHandle(hReg));
}

static void test_regkrn(HMODULE kb)
{
    PFN_CloseLocalHandle pClose    = (PFN_CloseLocalHandle)GetProcAddress(kb, "CLOSE_LOCAL_HANDLE_INTERNAL");
    PFN_GetHivePath      pHive     = (PFN_GetHivePath)GetProcAddress(kb, "GetHivePath");
    PFN_GetRegExtFlags   pGetExt   = (PFN_GetRegExtFlags)GetProcAddress(kb, "GetRegistryExtensionFlags");
    PFN_MapPredefInternal pMapPre  = (PFN_MapPredefInternal)GetProcAddress(kb, "MapPredefinedHandleInternal");
    PFN_OpenRegKey       pOpenNt   = (PFN_OpenRegKey)GetProcAddress(kb, "OpenRegKey");
    PFN_PoolPerAppKey    pPool     = (PFN_PoolPerAppKey)GetProcAddress(kb, "PoolPerAppKeyStateInternal");
    PFN_RegCreateIntW    pCrW      = (PFN_RegCreateIntW)GetProcAddress(kb, "RegCreateKeyExInternalW");
    PFN_RegCreateIntA    pCrA      = (PFN_RegCreateIntA)GetProcAddress(kb, "RegCreateKeyExInternalA");
    PFN_RegOpenIntW      pOpW      = (PFN_RegOpenIntW)GetProcAddress(kb, "RegOpenKeyExInternalW");
    PFN_RegOpenIntA      pOpA      = (PFN_RegOpenIntA)GetProcAddress(kb, "RegOpenKeyExInternalA");
    PFN_RegDeleteIntW    pDelW     = (PFN_RegDeleteIntW)GetProcAddress(kb, "RegDeleteKeyExInternalW");
    PFN_RegDeleteIntA    pDelA     = (PFN_RegDeleteIntA)GetProcAddress(kb, "RegDeleteKeyExInternalA");
    PFN_RegKrnGetPtr     pAppEv    = (PFN_RegKrnGetPtr)GetProcAddress(kb, "RegKrnGetAppKeyEventAddressInternal");
    PFN_RegKrnGetDw      pAppLd    = (PFN_RegKrnGetDw)GetProcAddress(kb, "RegKrnGetAppKeyLoaded");
    PFN_RegKrnGetPtr     pClsTbl   = (PFN_RegKrnGetPtr)GetProcAddress(kb, "RegKrnGetClassesEnumTableAddressInternal");
    PFN_RegKrnGetHKCR    pHkcr     = (PFN_RegKrnGetHKCR)GetProcAddress(kb, "RegKrnGetHKEY_ClassesRootAddress");
    PFN_RegKrnGetDw      pGetTs    = (PFN_RegKrnGetDw)GetProcAddress(kb, "RegKrnGetTermsrvRegistryExtensionFlags");
    PFN_RegKrnVoid       pRstLd    = (PFN_RegKrnVoid)GetProcAddress(kb, "RegKrnResetAppKeyLoaded");
    PFN_RegKrnSetDw      pSetDll   = (PFN_RegKrnSetDw)GetProcAddress(kb, "RegKrnSetDllHasThreadStateGlobal");
    PFN_RegKrnSetDw      pSetTs    = (PFN_RegKrnSetDw)GetProcAddress(kb, "RegKrnSetTermsrvRegistryExtensionFlags");

    /* Wide create / open / close / delete */
    HKEY hk = NULL, hk2 = NULL;
    DWORD disp = 0;
    SetLastError(SENTINEL_LE);
    LONG r = pCrW(HKEY_CURRENT_USER, L"Software\\TitaniaKB5TestW", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, &disp, NULL);
    CHECK(r == ERROR_SUCCESS && hk != NULL && GetLastError() == SENTINEL_LE, "r=%ld", r);
    CHECK(pOpW(HKEY_CURRENT_USER, L"Software\\TitaniaKB5TestW", 0, KEY_READ, &hk2, NULL) == ERROR_SUCCESS && hk2 != NULL);
    CHECK(pClose(hk2, 0) == ERROR_SUCCESS && pClose(hk, 0) == ERROR_SUCCESS && GetLastError() == SENTINEL_LE);
    CHECK(pDelW(HKEY_CURRENT_USER, L"Software\\TitaniaKB5TestW", 0, 0, NULL) == ERROR_SUCCESS);

    /* ANSI create / open / close / delete */
    hk = NULL; hk2 = NULL; disp = 0;
    CHECK(pCrA(HKEY_CURRENT_USER, "Software\\TitaniaKB5TestA", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, &disp, NULL) == ERROR_SUCCESS && hk != NULL);
    CHECK(pOpA(HKEY_CURRENT_USER, "Software\\TitaniaKB5TestA", 0, KEY_READ, &hk2, NULL) == ERROR_SUCCESS && hk2 != NULL);
    CHECK(pClose(hk2, 0) == ERROR_SUCCESS && pClose(hk, 0) == ERROR_SUCCESS);
    CHECK(pDelA(HKEY_CURRENT_USER, "Software\\TitaniaKB5TestA", 0, 0, NULL) == ERROR_SUCCESS);

    /* M1 regression: CLOSE_LOCAL_HANDLE_INTERNAL and RegCloseKey must reject non-key handles without closing them */
    HANDLE non_key_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(non_key_ev != NULL);
    if (non_key_ev) {
        SetLastError(SENTINEL_LE);
        CHECK(pClose((HKEY)non_key_ev, 0) == ERROR_INVALID_HANDLE && GetLastError() == SENTINEL_LE);
        CHECK(RegCloseKey((HKEY)non_key_ev) == ERROR_INVALID_HANDLE);
        CHECK(SetEvent(non_key_ev) == TRUE);
        CHECK(CloseHandle(non_key_ev) == TRUE);
    }

    /* Bad pointers & Reserved */
    CHECK(pCrW(HKEY_CURRENT_USER, L"Software\\Bad", 1, NULL, 0, KEY_READ, NULL, &hk, NULL, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pCrW(HKEY_CURRENT_USER, (LPCWSTR)(uintptr_t)0xDEAD, 0, NULL, 0, KEY_READ, NULL, &hk, NULL, NULL) == ERROR_NOACCESS);
    CHECK(pOpA(HKEY_CURRENT_USER, (LPCSTR)(uintptr_t)0xDEAD, 0, KEY_READ, &hk, NULL) == ERROR_NOACCESS);
    CHECK(pDelW(HKEY_CURRENT_USER, (LPCWSTR)(uintptr_t)0xDEAD, 0, 0, NULL) == ERROR_NOACCESS);
    CHECK(GetLastError() == SENTINEL_LE);

    /* OpenRegKey */
    HKEY nt_k = NULL;
    CHECK(pOpenNt(&nt_k, L"\\Registry\\Machine\\SOFTWARE", KEY_READ, 0, NULL) == ST_SUCCESS_ && nt_k != NULL && GetLastError() == SENTINEL_LE);
    CHECK(pClose(nt_k, 0) == ERROR_SUCCESS);
    CHECK(pOpenNt(&nt_k, (LPCWSTR)(uintptr_t)0xDEAD, KEY_READ, 0, NULL) == ST_ACCESS_VIOLATION_ && GetLastError() == SENTINEL_LE);

    /* MapPredefinedHandleInternal */
    HKEY mapped = NULL, to_close = (HKEY)(uintptr_t)0x55;
    CHECK(pMapPre(HKEY_CURRENT_USER, &mapped, &to_close, NULL) == ERROR_SUCCESS && mapped == HKEY_CURRENT_USER && to_close == NULL);
    CHECK(pMapPre((HKEY)(uintptr_t)0x123456, &mapped, NULL, NULL) == ERROR_INVALID_HANDLE);

    /* GetHivePath (two-call) */
    WCHAR hbuf[128] = {0};
    DWORD hlen = 0;
    CHECK(pHive(HKEY_LOCAL_MACHINE, NULL, &hlen, 0) == ERROR_INSUFFICIENT_BUFFER && hlen > 5);
    CHECK(pHive(HKEY_LOCAL_MACHINE, hbuf, &hlen, 0) == ERROR_SUCCESS && wcsstr(hbuf, L"SYSTEM") != NULL);
    CHECK(pHive((HKEY)(uintptr_t)0x123456, hbuf, &hlen, 0) == ERROR_INVALID_HANDLE);

    /* RegKrn flags & guest-visible address getters */
    SetLastError(SENTINEL_LE);
    pSetTs(0x1234u);
    CHECK(pGetTs() == 0x1234u && pGetExt(0) == 0x1234u);
    pSetTs(0u);
    CHECK(pGetTs() == 0u && pGetExt(0) == 0u);
    CHECK(pPool(NULL) == ERROR_SUCCESS);
    pRstLd();
    CHECK(pAppLd() == 0u);
    pSetDll(1u);
    pSetDll(0u);

    void *ev_addr = pAppEv();
    void *cls_addr = pClsTbl();
    HKEY *hkcr_addr = pHkcr();
    CHECK(ev_addr != NULL && cls_addr != NULL && hkcr_addr != NULL);
    /* Verify guest-readable and NOT raw host .bss (on x64 host ELF is high >= 0x55... or 0x7f...) */
    if (hkcr_addr) CHECK(*hkcr_addr == HKEY_CLASSES_ROOT, "hkcr=%p", *hkcr_addr);
    if (ev_addr) CHECK(*(HANDLE *)ev_addr == NULL);
    CHECK(GetLastError() == SENTINEL_LE);
}

static void test_base_misc(HMODULE kb, HMODULE k32)
{
    /* AppCompat cache */
    PFN_BaseInitAC       pInitAC   = (PFN_BaseInitAC)GetProcAddress(k32, "BaseInitAppcompatCacheSupport");
    PFN_BaseCleanupAC    pCleanAC  = (PFN_BaseCleanupAC)GetProcAddress(k32, "BaseCleanupAppcompatCacheSupport");
    PFN_BaseIsACDisabled pDisAC    = (PFN_BaseIsACDisabled)GetProcAddress(k32, "BaseIsAppcompatInfrastructureDisabled");
    PFN_BaseCheckAC      pChkAC    = (PFN_BaseCheckAC)GetProcAddress(k32, "BaseCheckAppcompatCache");
    PFN_BaseCheckACEx    pChkACEx  = (PFN_BaseCheckACEx)GetProcAddress(k32, "BaseCheckAppcompatCacheEx");
    PFN_BaseUpdateAC     pUpdAC    = (PFN_BaseUpdateAC)GetProcAddress(k32, "BaseUpdateAppcompatCache");
    PFN_BaseDumpAC       pDumpAC   = (PFN_BaseDumpAC)GetProcAddress(k32, "BaseDumpAppcompatCache");
    PFN_BaseReadAC       pReadAC   = (PFN_BaseReadAC)GetProcAddress(kb, "BaseReadAppCompatDataForProcess");
    PFN_BaseFreeAC       pFreeAC   = (PFN_BaseFreeAC)GetProcAddress(kb, "BaseFreeAppCompatDataForProcess");

    ULONG reason = 99;
    CHECK(pInitAC() == TRUE && pDisAC() == FALSE);
    CHECK(pChkAC(L"C:\\test550.exe", NULL, NULL, &reason) == FALSE && reason == 0);
    CHECK(pUpdAC(L"C:\\test550.exe", NULL, FALSE) == TRUE);
    CHECK(pChkAC(L"C:\\TEST550.EXE", NULL, NULL, &reason) == TRUE && reason == 1);
    reason = 0;
    CHECK(pChkACEx(L"C:\\test550.exe", NULL, NULL, 0, &reason, 0, NULL, NULL, NULL) == TRUE && reason == 1);
    CHECK(pUpdAC(L"C:\\test550.exe", NULL, TRUE) == TRUE);
    CHECK(pChkAC(L"C:\\test550.exe", NULL, NULL, &reason) == FALSE && reason == 0);
    CHECK(pDumpAC() == TRUE && pCleanAC(NULL) == TRUE);

    void *ac_data = (void *)(uintptr_t)0x1234;
    DWORD ac_sz = 99;
    SetLastError(SENTINEL_LE);
    CHECK(pReadAC(GetCurrentProcess(), &ac_data, &ac_sz) == ST_SUCCESS_ && ac_data == NULL && ac_sz == 0 && GetLastError() == SENTINEL_LE);
    CHECK(pReadAC((HANDLE)(uintptr_t)0xBEEF, &ac_data, &ac_sz) == ST_INVALID_HANDLE_ && GetLastError() == SENTINEL_LE);
    pFreeAC(NULL);
    CHECK(GetLastError() == SENTINEL_LE);

    /* Resource ID mapping & process paths */
    PFN_BaseDllMapResW   pMapRes   = (PFN_BaseDllMapResW)GetProcAddress(kb, "BaseDllMapResourceIdW");
    PFN_BaseDllFreeRes   pFreeRes  = (PFN_BaseDllFreeRes)GetProcAddress(kb, "BaseDllFreeResourceId");
    PFN_BaseGetDllPath   pGetDll   = (PFN_BaseGetDllPath)GetProcAddress(kb, "BaseGetProcessDllPath");
    PFN_BaseRelPath      pRelDll   = (PFN_BaseRelPath)GetProcAddress(kb, "BaseReleaseProcessDllPath");
    PFN_BaseGetExePath   pGetExe   = (PFN_BaseGetExePath)GetProcAddress(kb, "BaseGetProcessExePath");
    PFN_BaseRelPath      pRelExe   = (PFN_BaseRelPath)GetProcAddress(kb, "BaseReleaseProcessExePath");
    PFN_BaseInvCache     pInvDll   = (PFN_BaseInvCache)GetProcAddress(kb, "BaseInvalidateDllSearchPathCache");
    PFN_BaseInvCache     pInvProc  = (PFN_BaseInvCache)GetProcAddress(kb, "BaseInvalidateProcessSearchPathCache");

    CHECK(pMapRes((LPCWSTR)(uintptr_t)42) == 42u);
    CHECK(pMapRes(L"#123") == 123u);
    ULONG_PTR mapped_str = pMapRes(L"myResName");
    CHECK(mapped_str >= 0x10000u && mapped_str != (ULONG_PTR)-1 && wcscmp((const WCHAR *)mapped_str, L"MYRESNAME") == 0);
    pFreeRes(mapped_str);
    pFreeRes(42u);

    WCHAR *dll_path = pGetDll(NULL, NULL);
    CHECK(dll_path != NULL && wcsstr(dll_path, L"System32") != NULL);
    pRelDll(dll_path);
    WCHAR *exe_path = pGetExe(NULL);
    CHECK(exe_path != NULL && exe_path[0] != 0);
    pRelExe(exe_path);
    CHECK(pGetExe((LPCWSTR)(uintptr_t)0xDEAD) == NULL && GetLastError() == ERROR_NOACCESS);
    SetLastError(SENTINEL_LE);
    pInvDll();
    pInvProc();
    CHECK(GetLastError() == SENTINEL_LE);

    /* BaseFormatObjectAttributes + GetAdjustObjectAttributesForPrivateNamespaceRoutine */
    PFN_BaseFormatOA     pFmtOA    = (PFN_BaseFormatOA)GetProcAddress(k32, "BaseFormatObjectAttributes");
    PFN_BasepAdjustOA    pAdjOA    = (PFN_BasepAdjustOA)GetProcAddress(kb, "BasepAdjustObjectAttributesForPrivateNamespace");
    PFN_GetAdjustOARoutine pGetAdj = (PFN_GetAdjustOARoutine)GetProcAddress(kb, "GetAdjustObjectAttributesForPrivateNamespaceRoutine");

    OA_T oa;
    OA_T *res_oa = (OA_T *)(uintptr_t)0x1234;
    memset(&oa, 0xCC, sizeof(oa));
    SetLastError(SENTINEL_LE);
    CHECK(pFmtOA(&oa, NULL, NULL, &res_oa) == ST_SUCCESS_ && res_oa == NULL && GetLastError() == SENTINEL_LE);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), (void *)(uintptr_t)0x1000, TRUE };
    US_T obj_name = make_us(L"TestObj550");
    CHECK(pFmtOA(&oa, &sa, &obj_name, &res_oa) == ST_SUCCESS_ && res_oa == &oa &&
          oa.Length == sizeof(oa) && oa.ObjectName == &obj_name &&
          oa.Attributes == 0x2u && oa.SecurityDescriptor == sa.lpSecurityDescriptor &&
          GetLastError() == SENTINEL_LE);
    CHECK(pFmtOA((OA_T *)(uintptr_t)0xDEAD, &sa, &obj_name, &res_oa) == ST_ACCESS_VIOLATION_ && GetLastError() == SENTINEL_LE);
    CHECK(pFmtOA(&oa, &sa, &obj_name, NULL) == ST_INVALID_PARAMETER_ && GetLastError() == SENTINEL_LE);

    void *guest_adj = pGetAdj();
    CHECK(guest_adj != NULL && in_module_image(kb, (FARPROC)guest_adj), "guest_adj=%p", guest_adj);
    CHECK(guest_adj == (void *)pAdjOA, "guest_adj=%p pAdjOA=%p", guest_adj, (void *)pAdjOA);
    /* Actually call the returned guest-callable routine! */
    oa.RootDirectory = (HANDLE)(uintptr_t)0x40;
    oa.Attributes = 0x12u; /* OBJ_PERMANENT | OBJ_INHERIT */
    ((PFN_BasepAdjustOA)guest_adj)(&oa);
    CHECK(oa.Attributes == 0x02u, "attrs=0x%lx", (unsigned long)oa.Attributes);

    /* File APIs: PrivCopyFileExW, BasepCopyFileExW, BasepCopyFileCallback, BasepNotifyTrackingService,
     * ReplaceFileExInternal, BaseMarkFileForDelete, MoveFileWithProgressTransactedW, NotifyMountMgr */
    PFN_BaseMarkForDel   pMarkDel  = (PFN_BaseMarkForDel)GetProcAddress(kb, "BaseMarkFileForDelete");
    PFN_BasepCopyCb      pCopyCb   = (PFN_BasepCopyCb)GetProcAddress(kb, "BasepCopyFileCallback");
    PFN_BasepCopyExW     pBaseCopy = (PFN_BasepCopyExW)GetProcAddress(kb, "BasepCopyFileExW");
    PFN_BasepNotifyTrk   pTrk      = (PFN_BasepNotifyTrk)GetProcAddress(kb, "BasepNotifyTrackingService");
    PFN_PrivCopyExW      pPrivCopy = (PFN_PrivCopyExW)GetProcAddress(k32, "PrivCopyFileExW");
    PFN_MoveTxW          pMoveTx   = (PFN_MoveTxW)GetProcAddress(kb, "MoveFileWithProgressTransactedW");
    PFN_ReplaceInt       pReplInt  = (PFN_ReplaceInt)GetProcAddress(kb, "ReplaceFileExInternal");
    PFN_NotifyMountMgr   pMount    = (PFN_NotifyMountMgr)GetProcAddress(k32, "NotifyMountMgr");

    SetLastError(SENTINEL_LE);
    CHECK(pCopyCb(NULL, NULL) == 0u && GetLastError() == SENTINEL_LE);
    HANDLE trk_h = NULL;
    US_T trk_path = make_us(L"\\??\\C:\\b");
    CHECK(pTrk(&trk_h, &oa, (HANDLE)(uintptr_t)0x44, &trk_path) == ST_SUCCESS_ && GetLastError() == SENTINEL_LE);
    CHECK(pTrk((HANDLE *)(uintptr_t)0xDEAD, NULL, (HANDLE)(uintptr_t)0x44, NULL) == ST_ACCESS_VIOLATION_ && GetLastError() == SENTINEL_LE);
    CHECK(pTrk(NULL, NULL, (HANDLE)(uintptr_t)0x44, (const US_T *)(uintptr_t)0xDEAD) == ST_ACCESS_VIOLATION_ && GetLastError() == SENTINEL_LE);

    CHECK(pMount(L"C:\\", L"\\\\?\\Volume{0}\\", TRUE) == TRUE);
    CHECK(pMount(NULL, NULL, FALSE) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(pMount((LPCWSTR)(uintptr_t)0xDEAD, NULL, FALSE) == FALSE && GetLastError() == ERROR_NOACCESS);

    WCHAR tmpdir[MAX_PATH], f_src[MAX_PATH], f_cp1[MAX_PATH], f_cp2[MAX_PATH], f_bak[MAX_PATH], f_mv[MAX_PATH], f_del[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    DWORD pid = GetCurrentProcessId();
    swprintf(f_src, MAX_PATH, L"%skb5_%lu_src.txt", tmpdir, (unsigned long)pid);
    swprintf(f_cp1, MAX_PATH, L"%skb5_%lu_cp1.txt", tmpdir, (unsigned long)pid);
    swprintf(f_cp2, MAX_PATH, L"%skb5_%lu_cp2.txt", tmpdir, (unsigned long)pid);
    swprintf(f_bak, MAX_PATH, L"%skb5_%lu_bak.txt", tmpdir, (unsigned long)pid);
    swprintf(f_mv,  MAX_PATH, L"%skb5_%lu_mv.txt",  tmpdir, (unsigned long)pid);
    swprintf(f_del, MAX_PATH, L"%skb5_%lu_del.txt", tmpdir, (unsigned long)pid);

    HANDLE hf = CreateFileW(f_src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    DWORD wr = 0;
    WriteFile(hf, "SRC-550", 7, &wr, NULL);
    CloseHandle(hf);

    CHECK(pPrivCopy(f_src, f_cp1, NULL, NULL, NULL, 0) == TRUE);
    HANDLE hEx = NULL, hNew = NULL;
    CHECK(pBaseCopy(f_src, f_cp2, NULL, NULL, NULL, 0, 0, &hEx, &hNew, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == TRUE);
    CHECK(pPrivCopy((LPCWSTR)(uintptr_t)0xDEAD, f_cp1, NULL, NULL, NULL, 0) == FALSE && GetLastError() == ERROR_NOACCESS);

    /* ReplaceFileExInternal */
    DeleteFileW(f_bak);
    CHECK(pReplInt(f_cp1, f_cp2, f_bak, 0, NULL, NULL, NULL, NULL) == TRUE);
    CHECK(GetFileAttributesW(f_bak) != INVALID_FILE_ATTRIBUTES);

    /* BaseMarkFileForDelete (m4: also clears FILE_ATTRIBUTE_READONLY) */
    hf = CreateFileW(f_del, GENERIC_WRITE | DELETE | FILE_WRITE_ATTRIBUTES, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_READONLY, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    pMarkDel(hf, FILE_ATTRIBUTE_READONLY);
    CloseHandle(hf);
    CHECK(GetFileAttributesW(f_del) == INVALID_FILE_ATTRIBUTES);

    /* MoveFileWithProgressTransactedW */
    CHECK(pMoveTx(f_cp1, f_mv, NULL, NULL, MOVEFILE_REPLACE_EXISTING, NULL) == FALSE && GetLastError() == ERR_INVALID_TX_);
    CHECK(pMoveTx(f_cp1, f_mv, NULL, NULL, MOVEFILE_REPLACE_EXISTING, INVALID_HANDLE_VALUE) == FALSE && GetLastError() == ERR_INVALID_TX_);
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    PFN_NtCreateTx pNtCrTx = (PFN_NtCreateTx)GetProcAddress(ntdll, "NtCreateTransaction");
    PFN_NtCommitTx pNtCmTx = (PFN_NtCommitTx)GetProcAddress(ntdll, "NtCommitTransaction");
    if (pNtCrTx && pNtCmTx) {
        HANDLE tx = NULL;
        CHECK(pNtCrTx(&tx, 0x12003F, NULL, NULL, NULL, 0, 0, 0, NULL, NULL) == ST_SUCCESS_ && tx != NULL);
        CHECK(pMoveTx(f_cp1, f_mv, NULL, NULL, MOVEFILE_REPLACE_EXISTING, tx) == TRUE);
        /* Win11 26100 (run16/p12_sweep193_win26100_x64.tsv:391): isolated until commit */
        CHECK(GetFileAttributesW(f_mv) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND);
        CHECK(pNtCmTx(tx, TRUE) == ST_SUCCESS_);
        CHECK(GetFileAttributesW(f_mv) != INVALID_FILE_ATTRIBUTES);
        CHECK(pMoveTx(f_mv, f_cp1, NULL, NULL, MOVEFILE_REPLACE_EXISTING, tx) == FALSE && GetLastError() == ERR_TX_NOT_ACTIVE_);
        CloseHandle(tx);
    }
    DeleteFileW(f_src); DeleteFileW(f_cp1); DeleteFileW(f_cp2); DeleteFileW(f_bak); DeleteFileW(f_mv);

    /* Named Pipe: GetNamedPipeAttribute round-trip with K32-1 SetNamedPipeAttribute + NamedPipeEventSelect/Enum */
    PFN_GetPipeAttr  pGetPipeA = (PFN_GetPipeAttr)GetProcAddress(k32, "GetNamedPipeAttribute");
    PFN_SetPipeAttr  pSetPipeA = (PFN_SetPipeAttr)GetProcAddress(k32, "SetNamedPipeAttribute");
    PFN_PipeEvSelect pPipeSel  = (PFN_PipeEvSelect)GetProcAddress(kb, "NamedPipeEventSelect");
    PFN_PipeEvEnum   pPipeEnm  = (PFN_PipeEvEnum)GetProcAddress(kb, "NamedPipeEventEnum");

    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\titania_kb5_550_%lu", (unsigned long)pid);
    HANDLE hp = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_NOWAIT, 1, 512, 512, 0, NULL);
    CHECK(hp != INVALID_HANDLE_VALUE);
    if (hp != INVALID_HANDLE_VALUE) {
        const char pval[] = "PIPE-ATTR-VAL-550";
        CHECK(pSetPipeA(hp, 0, (LPSTR)"Key550", (void *)pval, sizeof(pval)) == TRUE);

        char gout[64] = {0};
        SIZE_T glen = 4;
        CHECK(pGetPipeA(hp, 0, (LPSTR)"Key550", gout, &glen) == FALSE &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && glen == sizeof(pval));
        glen = sizeof(gout);
        CHECK(pGetPipeA(hp, 0, (LPSTR)"Key550", gout, &glen) == TRUE &&
              glen == sizeof(pval) && memcmp(gout, pval, sizeof(pval)) == 0);
        CHECK(pGetPipeA(hp, 0, (LPSTR)"NoSuchKey", gout, &glen) == FALSE && GetLastError() == ERROR_NOT_FOUND);
        CHECK(pGetPipeA((HANDLE)(uintptr_t)0xBEEF, 0, (LPSTR)"Key550", gout, &glen) == FALSE && GetLastError() == ERROR_INVALID_HANDLE);
        CHECK(pGetPipeA(hp, 0, (LPSTR)(uintptr_t)0xDEAD, gout, &glen) == FALSE && GetLastError() == ERROR_NOACCESS);

        HANDLE hev = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD emask = 0;
        CHECK(pPipeSel(hp, 0x05u, hev) == TRUE);
        CHECK(pPipeEnm(hp, &emask, hev) == TRUE && emask == 0x05u);
        CHECK(pPipeSel(hp, 0u, NULL) == TRUE);
        CHECK(pPipeEnm(hp, &emask, NULL) == TRUE && emask == 0u);
        CloseHandle(hev);
        CloseHandle(hp);
    }

    /* GetSerializedAtomBytes */
    PFN_GetSerAtom pSerAtom = (PFN_GetSerAtom)GetProcAddress(kb, "GetSerializedAtomBytes");
    ATOM at = AddAtomW(L"TitaniaAtom550");
    CHECK(at != 0);
    if (at) {
        WCHAR abuf[64] = {0};
        DWORD asz = 0;
        CHECK(pSerAtom(at, NULL, &asz) == FALSE && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
              asz == (wcslen(L"TitaniaAtom550") + 1) * sizeof(WCHAR));
        asz = sizeof(abuf);
        CHECK(pSerAtom(at, abuf, &asz) == TRUE && wcscmp(abuf, L"TitaniaAtom550") == 0);
        DeleteAtom(at);
    }

    /* WER */
    PFN_WerpLoadStr pWerLoad = (PFN_WerpLoadStr)GetProcAddress(kb, "WerpNotifyLoadStringResource");
    PFN_WerpUseStr  pWerUse  = (PFN_WerpUseStr)GetProcAddress(kb, "WerpNotifyUseStringResource");
    SetLastError(SENTINEL_LE);
    CHECK(pWerLoad(NULL, L"hello", NULL, 0) == S_OK && GetLastError() == SENTINEL_LE);
    CHECK(pWerUse(L"hello") == S_OK && GetLastError() == SENTINEL_LE);
    CHECK(pWerLoad(NULL, (LPCWSTR)(uintptr_t)0xDEAD, NULL, 0) == HR_NOACCESS_ && GetLastError() == SENTINEL_LE);
    CHECK(pWerUse((LPCWSTR)(uintptr_t)0xDEAD) == HR_NOACCESS_ && GetLastError() == SENTINEL_LE);

    /* CRT-3: __dllonexit3, hwprintf (cdecl varargs!), hgets */
    PFN_DllOnExit3 pOnExit3 = (PFN_DllOnExit3)GetProcAddress(kb, "__dllonexit3");
    PFN_hwprintf   pHwpr    = (PFN_hwprintf)GetProcAddress(kb, "hwprintf");
    PFN_hgets      pHgets   = (PFN_hgets)GetProcAddress(kb, "hgets");

    ONEXIT_T *beg = NULL, *end = NULL;
    SetLastError(SENTINEL_LE);
    CHECK(pOnExit3(dummy_onexit_a, &beg, &end) == dummy_onexit_a);
    CHECK(pOnExit3(dummy_onexit_b, &beg, &end) == dummy_onexit_b);
    CHECK(beg != NULL && end == beg + 2 && beg[0] == dummy_onexit_a && beg[1] == dummy_onexit_b && GetLastError() == SENTINEL_LE);
    if (beg) HeapFree(GetProcessHeap(), 0, beg);

    WCHAR f_io[MAX_PATH];
    swprintf(f_io, MAX_PATH, L"%skb5_%lu_io.txt", tmpdir, (unsigned long)pid);
    HANDLE hio = CreateFileW(f_io, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hio != INVALID_HANDLE_VALUE);
    if (hio != INVALID_HANDLE_VALUE) {
        SetLastError(SENTINEL_LE);
        int nw = pHwpr(hio, L"KB5-%ls-%d\n", L"OK\x00DC", 550);
        CHECK(nw == 12 && GetLastError() == SENTINEL_LE, "nw=%d", nw);
        SetFilePointer(hio, 0, NULL, FILE_BEGIN);
        WCHAR line[64];
        line[0] = L'Z';
        CHECK(pHgets(line, 1, hio) == line && line[0] == 0);
        WCHAR *got = pHgets(line, 64, hio);
        CHECK(got == line && wcscmp(line, L"KB5-OK\x00DC-550\n") == 0, "got=%p", got);
        CloseHandle(hio);
        DeleteFileW(f_io);
    }
}

#if defined(__i386__)
static void test_i386_abi(HMODULE kb, HMODULE k32)
{
    HANDLE hds = NULL;
    unsigned a6[6] = { 0, 0, 0, 0, 0, (unsigned)(uintptr_t)&hds };
    CHECK(abi32_esp_drift(GetProcAddress(kb, "DsBindWithSpnExW"), a6, 6, 0, NULL) == 0);
    unsigned a1[1] = { 0 };
    CHECK(abi32_esp_drift(GetProcAddress(kb, "DsFreeNgcKey"), a1, 1, 0, NULL) == 0);

    /* All fixed stdcall functions aligned to Win11 26100 pops */
    ULONG ac_reason = 0;
    unsigned a_acex[9] = { 0, 0, 0, 0, (unsigned)(uintptr_t)&ac_reason, 0, 0, 0, 0 };
    CHECK(abi32_esp_drift(GetProcAddress(k32, "BaseCheckAppcompatCacheEx"), a_acex, 9, 0, NULL) == 0);
    OA_T oa;
    OA_T *ret_oa = NULL;
    unsigned a_foa[4] = { (unsigned)(uintptr_t)&oa, 0, 0, (unsigned)(uintptr_t)&ret_oa };
    CHECK(abi32_esp_drift(GetProcAddress(k32, "BaseFormatObjectAttributes"), a_foa, 4, 0, NULL) == 0);

    HANDLE hreg = NULL;
    unsigned a_preg[3] = { (unsigned)(uintptr_t)&hreg, 0, 0 };
    CHECK(abi32_esp_drift(GetProcAddress(kb, "PcwRegisterCounterSet"), a_preg, 3, 0, NULL) == 0);
    unsigned a_pdis[2] = { 0, 0 };
    CHECK(abi32_esp_drift(GetProcAddress(kb, "PcwDisconnectCounterSet"), a_pdis, 2, 0, NULL) == 0);
    unsigned a_padd[9] = { 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    CHECK(abi32_esp_drift(GetProcAddress(kb, "PcwAddQueryItem"), a_padd, 9, 0, NULL) == 0);
    HANDLE hnot = NULL;
    unsigned a_pcrn[2] = { (unsigned)(uintptr_t)&hnot, 0 };
    CHECK(abi32_esp_drift(GetProcAddress(kb, "PcwCreateNotifier"), a_pcrn, 2, 0, NULL) == 0);
    if (hnot) CloseHandle(hnot);
    BOOLEAN alive = 0;
    unsigned a_palv[3] = { 0, (unsigned)(uintptr_t)&alive, 0 };
    CHECK(abi32_esp_drift(GetProcAddress(kb, "PcwIsNotifierAlive"), a_palv, 3, 0, NULL) == 0);
    unsigned a_psnd[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
    CHECK(abi32_esp_drift(GetProcAddress(kb, "PcwSendNotification"), a_psnd, 8, 0, NULL) == 0);
    CHECK(abi32_esp_drift(GetProcAddress(kb, "PcwSendStatelessNotification"), a_psnd, 8, 0, NULL) == 0);
    unsigned a_psec[3] = { 0, 0, 0 };
    CHECK(abi32_esp_drift(GetProcAddress(kb, "PcwSetCounterSetSecurity"), a_psec, 3, 0, NULL) == 0);

    unsigned a_cb8[2] = { 0, 0 };
    CHECK(abi32_esp_drift(GetProcAddress(kb, "BasepCopyFileCallback"), a_cb8, 2, 0, NULL) == 0);

    HANDLE hq = NULL;
    unsigned a2[2] = { (unsigned)(uintptr_t)&hq, 0 };
    CHECK(abi32_esp_drift(GetProcAddress(kb, "PcwCreateQuery"), a2, 2, 0, NULL) == 0);
    if (hq) CloseHandle(hq);
    CHECK(abi32_esp_drift(GetProcAddress(kb, "RegKrnGetTermsrvRegistryExtensionFlags"), NULL, 0, 0, NULL) == 0);
    CHECK(abi32_esp_drift(GetProcAddress(kb, "RegKrnSetTermsrvRegistryExtensionFlags"), a1, 1, 0, NULL) == 0);
    CHECK(abi32_esp_drift(GetProcAddress(kb, "GetAdjustObjectAttributesForPrivateNamespaceRoutine"), NULL, 0, 0, NULL) == 0);
    unsigned a4[4] = { 0, 0, 0, 0 };
    CHECK(abi32_esp_drift(GetProcAddress(kb, "WerpNotifyLoadStringResource"), a4, 4, 0, NULL) == 0);
    CHECK(abi32_esp_drift(GetProcAddress(kb, "WerpNotifyUseStringResource"), a1, 1, 0, NULL) == 0);
    /* cdecl calls: verify caller_pops == n * 4 (callee does NOT pop caller args) */
    unsigned a_hw[3] = { (unsigned)(uintptr_t)INVALID_HANDLE_VALUE, (unsigned)(uintptr_t)L"bad %d", 1 };
    CHECK(abi32_esp_drift(GetProcAddress(kb, "hwprintf"), a_hw, 3, 12, NULL) == 0);
    unsigned a_hg[3] = { 0, 0, 0 };
    CHECK(abi32_esp_drift(GetProcAddress(kb, "hgets"), a_hg, 3, 12, NULL) == 0);
    CHECK(abi32_esp_drift(GetProcAddress(kb, "__dllonexit3"), a_hg, 3, 12, NULL) == 0);
}
#endif

int main(void)
{
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(kb != NULL && k32 != NULL);
    if (kb && k32) {
        test_exports(kb, k32);
        test_ds_ngc(kb);
        test_pcw(kb);
        test_regkrn(kb);
        test_base_misc(kb, k32);
#if defined(__i386__)
        test_i386_abi(kb, k32);
#endif
    }
    if (fails) {
        printf("KERNELBASE_INTERNAL_550 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("KERNELBASE_INTERNAL_550 OK\n");
    return 0;
}
