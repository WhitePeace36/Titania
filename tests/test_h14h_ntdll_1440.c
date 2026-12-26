/*
 * Regression tests for Hunt-14 Priority #4B core ntdll / pipe / rtl findings:
 * H14H-1, H14H-2, H14H-3, H14H-4, H14H-5, H14H-6, H14H-11, H14H-12,
 * H14H-18, H14H-19, H14H-20, H14H-21, H14H-22, H14H-23, H14H-30, H14H-31,
 * H14H-34, H14H-35, H14H-36, H14H-37, H14H-38, H14H-41.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

typedef LONG NTSTATUS;
typedef struct _TT_USTR { USHORT Length, MaximumLength; WCHAR *Buffer; } TT_USTR;
typedef struct _TT_OA {
    ULONG Length;
    HANDLE RootDirectory;
    TT_USTR *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} TT_OA;
typedef struct _TT_CLIENT_ID { HANDLE UniqueProcess, UniqueThread; } TT_CLIENT_ID;
typedef struct _TT_PORT_MSG {
    union { struct { USHORT DataLength, TotalLength; } s1; ULONG Length; } u1;
    union { struct { USHORT Type, DataInfoOffset; } s2; ULONG ZeroInit; } u2;
    TT_CLIENT_ID ClientId;
    ULONG MessageId;
    union { SIZE_T ClientViewSize; ULONG CallbackId; } u3;
} TT_PORT_MSG;

typedef NTSTATUS (WINAPI *pfn_QRegCB)(const WCHAR *ValueName, ULONG ValueType, void *ValueData,
                                      ULONG ValueLength, void *Context, void *EntryContext);
typedef struct _TT_RTL_QREG_TABLE {
    pfn_QRegCB QueryRoutine;
    ULONG Flags;
    const WCHAR *Name;
    void *EntryContext;
    ULONG DefaultType;
    void *DefaultData;
    ULONG DefaultLength;
} TT_RTL_QREG_TABLE;

#pragma pack(push, 4)
typedef struct _TT_CM_PART_RES {
    UCHAR Type;
    UCHAR ShareDisposition;
    USHORT Flags;
    ULONG64 Start;
    ULONG Length;
} TT_CM_PART_RES;
#pragma pack(pop)

typedef struct _TT_RTL_USER_PROC_EXT {
    USHORT Version;
    USHORT NodeNumber;
    void *ProcessSecurityDescriptor;
    void *ThreadSecurityDescriptor;
    HANDLE ParentProcess;
    HANDLE DebugPort;
    HANDLE TokenHandle;
    HANDLE JobHandle;
} TT_RTL_USER_PROC_EXT;

typedef struct _TT_RTL_USER_PROC_INFO {
    ULONG Length;
    HANDLE Process;
    HANDLE Thread;
    TT_CLIENT_ID ClientId;
    BYTE ImageInfo[64];
} TT_RTL_USER_PROC_INFO;

#define ST_SUCCESS               ((NTSTATUS)0x00000000)
#define ST_UNSUCCESSFUL          ((NTSTATUS)0xC0000001)
#define ST_INFO_LENGTH_MISMATCH  ((NTSTATUS)0xC0000004)
#define ST_ACCESS_VIOLATION      ((NTSTATUS)0xC0000005)
#define ST_INVALID_PARAMETER     ((NTSTATUS)0xC000000D)
#define ST_ACCESS_DENIED         ((NTSTATUS)0xC0000022)
#define ST_BUFFER_TOO_SMALL      ((NTSTATUS)0xC0000023)
#define ST_PRIVILEGE_NOT_HELD    ((NTSTATUS)0xC0000061)

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static jmp_buf g_jmp;
static volatile DWORD g_exc_code = 0;
static volatile int g_jmp_armed = 0;

static LONG CALLBACK veh_catch(EXCEPTION_POINTERS *ep)
{
    if (g_jmp_armed) {
        g_exc_code = ep->ExceptionRecord->ExceptionCode;
        g_jmp_armed = 0;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *g_ro_page = NULL;
static void *g_rw_page = NULL;
static HMODULE g_nt = NULL;
static HMODULE g_k32 = NULL;

static void init_ustr(TT_USTR *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (WCHAR *)s;
}

/* ---- H14H-12 & H14H-5: RtlCheckRegistryKey & RtlQueryRegistryValues ---- */
struct qreg_cb_state {
    int count;
    int bad_addr;
    int expand_ok;
    int msz_one;
    int msz_two;
};

static NTSTATUS WINAPI qreg_cb(const WCHAR *name, ULONG type, void *data, ULONG len, void *ctx, void *ectx)
{
    struct qreg_cb_state *st = (struct qreg_cb_state *)ctx;
    (void)name; (void)ectx;
    st->count++;
#ifndef _WIN64
    if (data && (uintptr_t)data >= 0x7FFF0000u) st->bad_addr++;
#endif
    if (type == REG_SZ && data && len >= 2) {
        const WCHAR *w = (const WCHAR *)data;
        if (wcscmp(w, L"ExpandedVal\\sub") == 0) st->expand_ok++;
        else if (wcscmp(w, L"one") == 0) st->msz_one++;
        else if (wcscmp(w, L"two") == 0) st->msz_two++;
    }
    return ST_SUCCESS;
}

static void test_h14h_5_and_12(void)
{
    typedef NTSTATUS (WINAPI *pfn_Check)(ULONG, WCHAR *);
    typedef NTSTATUS (WINAPI *pfn_Query)(ULONG, const WCHAR *, TT_RTL_QREG_TABLE *, void *, void *);
    typedef void (WINAPI *pfn_FreeUstr)(TT_USTR *);
    pfn_Check pCheck = (pfn_Check)(void *)GetProcAddress(g_nt, "RtlCheckRegistryKey");
    pfn_Query pQuery = (pfn_Query)(void *)GetProcAddress(g_nt, "RtlQueryRegistryValues");
    pfn_FreeUstr pFreeU = (pfn_FreeUstr)(void *)GetProcAddress(g_nt, "RtlFreeUnicodeString");
    CHECK(pCheck && pQuery && pFreeU, "H14H-5/12 exports");
    if (!pCheck || !pQuery || !pFreeU) return;

    const WCHAR *sub = L"Software\\TitaniaTest_H14H_1440";
    const WCHAR *ro_sub = L"Software\\TitaniaTest_H14H_1440\\ReadOnlySub";
    HKEY hk = NULL, hk_ro = NULL;
    RegDeleteKeyW(HKEY_CURRENT_USER, ro_sub);
    RegDeleteKeyW(HKEY_CURRENT_USER, sub);
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0, "create hk");
    if (!hk) return;

    SetEnvironmentVariableW(L"TITANIA_H14H_VAR", L"ExpandedVal");
    const WCHAR *exp_v = L"%TITANIA_H14H_VAR%\\sub";
    const WCHAR msz_v[] = L"one\0two\0";
    const WCHAR *sz_v = L"hello";
    RegSetValueExW(hk, L"ExpVal", 0, REG_EXPAND_SZ, (const BYTE *)exp_v, (DWORD)((wcslen(exp_v) + 1) * 2));
    RegSetValueExW(hk, L"MszVal", 0, REG_MULTI_SZ, (const BYTE *)msz_v, sizeof(msz_v));
    RegSetValueExW(hk, L"SzVal", 0, REG_SZ, (const BYTE *)sz_v, (DWORD)((wcslen(sz_v) + 1) * 2));

    /* H14H-5: DIRECT expand */
    TT_USTR out_u = { 0, 0, NULL };
    TT_RTL_QREG_TABLE tbl_dir[2];
    memset(tbl_dir, 0, sizeof(tbl_dir));
    tbl_dir[0].Flags = 0x20 /* DIRECT */;
    tbl_dir[0].Name = L"ExpVal";
    tbl_dir[0].EntryContext = &out_u;
    NTSTATUS st = pQuery(5 /* RTL_REGISTRY_USER */, sub, tbl_dir, NULL, NULL);
    CHECK(st == ST_SUCCESS && out_u.Buffer && wcscmp(out_u.Buffer, L"ExpandedVal\\sub") == 0,
          "H14H-5 DIRECT expand st=0x%lx", (unsigned long)st);
    if (out_u.Buffer) pFreeU(&out_u);

    /* H14H-5: DIRECT expand with too-small buffer leaves buffer untouched; RO buffer propagates AV */
    WCHAR tiny[2] = { 0x5555, 0x5555 };
    TT_USTR tiny_u = { 0, sizeof(tiny), tiny };
    tbl_dir[0].EntryContext = &tiny_u;
    st = pQuery(5, sub, tbl_dir, NULL, NULL);
    CHECK(st == ST_SUCCESS && tiny_u.Length == 0 && tiny[0] == 0x5555,
          "H14H-5 DIRECT tiny st=0x%lx len=%u", (unsigned long)st, (unsigned)tiny_u.Length);

    TT_USTR ro_u = { 0, 256, (WCHAR *)g_ro_page };
    tbl_dir[0].EntryContext = &ro_u;
    st = pQuery(5, sub, tbl_dir, NULL, NULL);
    CHECK(st == ST_ACCESS_VIOLATION && ro_u.Length == 0,
          "H14H-5 DIRECT RO dst st=0x%lx len=%u", (unsigned long)st, (unsigned)ro_u.Length);

    /* H14H-5: Callback expand + REG_MULTI_SZ + REG_SZ guest pointer check */
    struct qreg_cb_state cbs = { 0, 0, 0, 0, 0 };
    TT_RTL_QREG_TABLE tbl_cb[4];
    memset(tbl_cb, 0, sizeof(tbl_cb));
    tbl_cb[0].QueryRoutine = qreg_cb; tbl_cb[0].Name = L"ExpVal";
    tbl_cb[1].QueryRoutine = qreg_cb; tbl_cb[1].Name = L"MszVal";
    tbl_cb[2].QueryRoutine = qreg_cb; tbl_cb[2].Name = L"SzVal";
    st = pQuery(5, sub, tbl_cb, &cbs, NULL);
    CHECK(st == ST_SUCCESS && cbs.expand_ok == 1 && cbs.msz_one == 1 && cbs.msz_two == 1 && cbs.bad_addr == 0,
          "H14H-5 cb st=0x%lx exp=%d m1=%d m2=%d bad=%d",
          (unsigned long)st, cbs.expand_ok, cbs.msz_one, cbs.msz_two, cbs.bad_addr);

    /* H14H-5: Non-executable QueryRoutine -> STATUS_ACCESS_VIOLATION */
    TT_RTL_QREG_TABLE tbl_nx[2];
    memset(tbl_nx, 0, sizeof(tbl_nx));
    tbl_nx[0].QueryRoutine = (pfn_QRegCB)g_rw_page;
    tbl_nx[0].Name = L"SzVal";
    st = pQuery(5, sub, tbl_nx, NULL, NULL);
    CHECK(st == ST_ACCESS_VIOLATION, "H14H-5 NX cb st=0x%lx", (unsigned long)st);

    /* H14H-12: Read-only DACL key succeeds for RtlCheckRegistryKey & RtlQueryRegistryValues */
    if (RegCreateKeyExW(HKEY_CURRENT_USER, ro_sub, 0, NULL, 0, KEY_ALL_ACCESS | WRITE_DAC, NULL, &hk_ro, NULL) == 0) {
        RegSetValueExW(hk_ro, L"V", 0, REG_SZ, (const BYTE *)sz_v, (DWORD)((wcslen(sz_v) + 1) * 2));
        SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
        PSID world_sid = NULL;
        if (AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid)) {
            BYTE acl_buf[128];
            PACL pacl = (PACL)acl_buf;
            if (InitializeAcl(pacl, sizeof(acl_buf), ACL_REVISION) &&
                AddAccessAllowedAce(pacl, ACL_REVISION, KEY_READ | READ_CONTROL | WRITE_DAC | DELETE, world_sid)) {
                SECURITY_DESCRIPTOR sd;
                if (InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) &&
                    SetSecurityDescriptorDacl(&sd, TRUE, pacl, FALSE)) {
                    if (RegSetKeySecurity(hk_ro, DACL_SECURITY_INFORMATION, &sd) == 0) {
                        WCHAR ro_path[128];
                        wcscpy(ro_path, ro_sub);
                        st = pCheck(5, ro_path);
                        CHECK(st == ST_SUCCESS, "H14H-12 RtlCheckRegistryKey RO st=0x%lx", (unsigned long)st);

                        TT_USTR ro_out = { 0, 0, NULL };
                        TT_RTL_QREG_TABLE ro_tbl[2];
                        memset(ro_tbl, 0, sizeof(ro_tbl));
                        ro_tbl[0].Flags = 0x20 /* DIRECT */;
                        ro_tbl[0].Name = L"V";
                        ro_tbl[0].EntryContext = &ro_out;
                        st = pQuery(5, ro_sub, ro_tbl, NULL, NULL);
                        CHECK(st == ST_SUCCESS && ro_out.Buffer && wcscmp(ro_out.Buffer, L"hello") == 0,
                              "H14H-12 RtlQueryRegistryValues RO st=0x%lx", (unsigned long)st);
                        if (ro_out.Buffer) pFreeU(&ro_out);
                    }
                    /* Restore full access for cleanup */
                    SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE);
                    RegSetKeySecurity(hk_ro, DACL_SECURITY_INFORMATION, &sd);
                }
            }
            FreeSid(world_sid);
        }
        RegCloseKey(hk_ro);
    }
    RegCloseKey(hk);
    RegDeleteKeyW(HKEY_CURRENT_USER, ro_sub);
    RegDeleteKeyW(HKEY_CURRENT_USER, sub);
}

/* ---- H14H-6: RtlpApplyLengthFunction ---- */
typedef NTSTATUS (WINAPI *pfn_LenFn)(ULONG, const TT_USTR *, ULONG *);
static NTSTATUS WINAPI seh_throwing_len_fn(ULONG flags, const TT_USTR *u, ULONG *out)
{
    (void)flags; (void)u; (void)out;
    RaiseException(0xE0001440u, 0, 0, NULL);
    return ST_SUCCESS;
}

static void test_h14h_6(void)
{
    typedef NTSTATUS (WINAPI *pfn_Apply)(ULONG, ULONG, void *, pfn_LenFn);
    pfn_Apply pApply = (pfn_Apply)(void *)GetProcAddress(g_nt, "RtlpApplyLengthFunction");
    pfn_LenFn pStrip = (pfn_LenFn)(void *)GetProcAddress(g_nt, "RtlGetLengthWithoutTrailingPathSeperators");
    CHECK(pApply && pStrip, "H14H-6 exports");
    if (!pApply || !pStrip) return;

    WCHAR buf[32];
    wcscpy(buf, L"C:\\foo\\\\");
    TT_USTR u = { (USHORT)(wcslen(buf) * 2), sizeof(buf), buf };
    NTSTATUS st = pApply(0, sizeof(TT_USTR), &u, pStrip);
    CHECK(st == ST_SUCCESS && u.Length == 6 * 2 && wcscmp(buf, L"C:\\foo") == 0,
          "H14H-6 apply st=0x%lx len=%u", (unsigned long)st, (unsigned)u.Length);

    st = pApply(0, sizeof(TT_USTR), &u, (pfn_LenFn)g_rw_page);
    CHECK(st == ST_ACCESS_VIOLATION, "H14H-6 NX fn st=0x%lx", (unsigned long)st);

    g_exc_code = 0;
    if (setjmp(g_jmp) == 0) {
        g_jmp_armed = 1;
        pApply(0, sizeof(TT_USTR), &u, seh_throwing_len_fn);
        g_jmp_armed = 0;
    }
    CHECK(g_exc_code == 0xE0001440u, "H14H-6 SEH unwind code=0x%lx", (unsigned long)g_exc_code);
}

/* ---- H14H-4: i386 non-LAA sysinfo & RtlQueryModuleInformation ---- */
static void test_h14h_4(void)
{
    typedef BOOL (WINAPI *pfn_EnumDrv)(void **, DWORD, DWORD *);
    typedef NTSTATUS (WINAPI *pfn_QMI)(ULONG *, ULONG, void *);
    typedef NTSTATUS (WINAPI *pfn_QSI)(int, void *, ULONG, ULONG *);
    pfn_EnumDrv pEnumDrv = (pfn_EnumDrv)(void *)GetProcAddress(g_k32, "K32EnumDeviceDrivers");
    pfn_QMI pQMI = (pfn_QMI)(void *)GetProcAddress(g_nt, "RtlQueryModuleInformation");
    pfn_QSI pQSI = (pfn_QSI)(void *)GetProcAddress(g_nt, "NtQuerySystemInformation");
    CHECK(pEnumDrv && pQMI && pQSI, "H14H-4 exports");
    if (!pEnumDrv || !pQMI || !pQSI) return;

    void *drvs[64];
    DWORD needed = 0;
    BOOL ok = pEnumDrv(drvs, sizeof(drvs), &needed);
    CHECK(ok && needed > 0, "H14H-4 K32EnumDeviceDrivers ok=%d needed=%lu", (int)ok, (unsigned long)needed);

    ULONG mlen = 0;
    NTSTATUS st = pQMI(&mlen, sizeof(void *), NULL);
    CHECK(st == ST_SUCCESS && mlen > 0, "H14H-4 RtlQueryModuleInformation size st=0x%lx len=%lu",
          (unsigned long)st, (unsigned long)mlen);
    if (st == ST_SUCCESS && mlen > 0 && mlen <= 65536) {
        void *mbuf = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, mlen);
        st = pQMI(&mlen, sizeof(void *), mbuf);
        CHECK(st == ST_SUCCESS, "H14H-4 RtlQueryModuleInformation fill st=0x%lx", (unsigned long)st);
        HeapFree(GetProcessHeap(), 0, mbuf);
    }

    BYTE small77[4];
    ULONG ret77 = 0;
    st = pQSI(77, small77, sizeof(small77), &ret77);
    CHECK(st == ST_INFO_LENGTH_MISMATCH && ret77 > 0, "H14H-4 QSI(77) st=0x%lx ret=%lu",
          (unsigned long)st, (unsigned long)ret77);
}

/* ---- H14H-11: ntdll_rtl_range allocators return guest-heap pointers ---- */
static void test_h14h_11(void)
{
    typedef BOOLEAN (WINAPI *pfn_CrHT)(void **, ULONG, ULONG);
    typedef BOOLEAN (WINAPI *pfn_ExHT)(void *);
    typedef void (WINAPI *pfn_DelHT)(void *);
    typedef NTSTATUS (WINAPI *pfn_CrMLA)(void **, ULONG, ULONG, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *pfn_AlMLA)(void *, ULONG, void **);
    typedef NTSTATUS (WINAPI *pfn_FrMLA)(void *, void *);
    typedef NTSTATUS (WINAPI *pfn_DsMLA)(void *);
    typedef NTSTATUS (WINAPI *pfn_CrMZ)(void **, SIZE_T, ULONG);
    typedef NTSTATUS (WINAPI *pfn_AlMZ)(void *, SIZE_T, void **);
    typedef NTSTATUS (WINAPI *pfn_DsMZ)(void *);

    pfn_CrHT pCrHT = (pfn_CrHT)(void *)GetProcAddress(g_nt, "RtlCreateHashTable");
    pfn_ExHT pExHT = (pfn_ExHT)(void *)GetProcAddress(g_nt, "RtlExpandHashTable");
    pfn_DelHT pDelHT = (pfn_DelHT)(void *)GetProcAddress(g_nt, "RtlDeleteHashTable");
    pfn_CrMLA pCrMLA = (pfn_CrMLA)(void *)GetProcAddress(g_nt, "RtlCreateMemoryBlockLookaside");
    pfn_AlMLA pAlMLA = (pfn_AlMLA)(void *)GetProcAddress(g_nt, "RtlAllocateMemoryBlockLookaside");
    pfn_FrMLA pFrMLA = (pfn_FrMLA)(void *)GetProcAddress(g_nt, "RtlFreeMemoryBlockLookaside");
    pfn_DsMLA pDsMLA = (pfn_DsMLA)(void *)GetProcAddress(g_nt, "RtlDestroyMemoryBlockLookaside");
    pfn_CrMZ pCrMZ = (pfn_CrMZ)(void *)GetProcAddress(g_nt, "RtlCreateMemoryZone");
    pfn_AlMZ pAlMZ = (pfn_AlMZ)(void *)GetProcAddress(g_nt, "RtlAllocateMemoryZone");
    pfn_DsMZ pDsMZ = (pfn_DsMZ)(void *)GetProcAddress(g_nt, "RtlDestroyMemoryZone");

    void *ht = NULL;
    CHECK(pCrHT && pCrHT(&ht, 0, 0) && ht != NULL, "H14H-11 RtlCreateHashTable");
#ifndef _WIN64
    CHECK((uintptr_t)ht < 0x7FFF0000u, "H14H-11 ht ptr 0x%lx >= 2G", (unsigned long)(uintptr_t)ht);
    void *dir0 = *(void **)((BYTE *)ht + 32);
    CHECK((uintptr_t)dir0 < 0x7FFF0000u, "H14H-11 dir0 ptr 0x%lx >= 2G", (unsigned long)(uintptr_t)dir0);
#endif
    CHECK(pExHT && pExHT(ht), "H14H-11 RtlExpandHashTable");
#ifndef _WIN64
    void *dir1 = *(void **)((BYTE *)ht + 32);
    CHECK((uintptr_t)dir1 < 0x7FFF0000u, "H14H-11 dir1 ptr 0x%lx >= 2G", (unsigned long)(uintptr_t)dir1);
#endif
    pDelHT(ht);

    void *mla = NULL, *blk = NULL;
    CHECK(pCrMLA(&mla, 0, 4096, 32, 128) == ST_SUCCESS && mla, "H14H-11 CrMLA");
    CHECK(pAlMLA(mla, 64, &blk) == ST_SUCCESS && blk, "H14H-11 AlMLA");
#ifndef _WIN64
    CHECK((uintptr_t)blk < 0x7FFF0000u, "H14H-11 mla blk 0x%lx >= 2G", (unsigned long)(uintptr_t)blk);
#endif
    pFrMLA(mla, blk);
    pDsMLA(mla);

    void *mz = NULL, *zblk = NULL;
    CHECK(pCrMZ(&mz, 4096, 0) == ST_SUCCESS && mz, "H14H-11 CrMZ");
    CHECK(pAlMZ(mz, 64, &zblk) == ST_SUCCESS && zblk, "H14H-11 AlMZ");
#ifndef _WIN64
    CHECK((uintptr_t)zblk < 0x7FFF0000u, "H14H-11 mz blk 0x%lx >= 2G", (unsigned long)(uintptr_t)zblk);
#endif
    pDsMZ(mz);
}

/* ---- H14H-18: NtCreateTimer2 OBJ_PERMANENT requires SeCreatePermanentPrivilege ---- */
static void test_h14h_18(void)
{
    typedef NTSTATUS (WINAPI *pfn_AdjPriv)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *);
    typedef NTSTATUS (WINAPI *pfn_CrT2)(HANDLE *, void *, const TT_OA *, ULONG, ACCESS_MASK);
    pfn_AdjPriv pAdj = (pfn_AdjPriv)(void *)GetProcAddress(g_nt, "RtlAdjustPrivilege");
    pfn_CrT2 pCrT2 = (pfn_CrT2)(void *)GetProcAddress(g_nt, "NtCreateTimer2");
    CHECK(pAdj && pCrT2, "H14H-18 exports");
    if (!pAdj || !pCrT2) return;

    BOOLEAN prev = FALSE;
    pAdj(16 /* SeCreatePermanentPrivilege */, FALSE, FALSE, &prev);
    TT_OA oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.Attributes = 0x10 /* OBJ_PERMANENT */;
    HANDLE h = NULL;
    NTSTATUS st = pCrT2(&h, NULL, &oa, 0, TIMER_ALL_ACCESS);
    CHECK(st == ST_PRIVILEGE_NOT_HELD && !h, "H14H-18 NtCreateTimer2 OBJ_PERMANENT st=0x%lx", (unsigned long)st);
    if (h) CloseHandle(h);
}

/* ---- H14H-19 & H14H-38 (ALPC/LPC): preserve message on STATUS_BUFFER_TOO_SMALL + cap max_conn_info ---- */
typedef NTSTATUS (WINAPI *pfn_AlpcCreatePort)(HANDLE *, const TT_OA *, void *);
typedef NTSTATUS (WINAPI *pfn_AlpcConnectPort)(HANDLE *, const TT_USTR *, const TT_OA *, void *, DWORD,
                                               void *, TT_PORT_MSG *, SIZE_T *, void *, void *, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pfn_AlpcAccept)(HANDLE *, HANDLE, DWORD, const TT_OA *, void *, void *, TT_PORT_MSG *, void *, BOOLEAN);
typedef NTSTATUS (WINAPI *pfn_AlpcSWR)(HANDLE, DWORD, TT_PORT_MSG *, void *, TT_PORT_MSG *, SIZE_T *, void *, const LARGE_INTEGER *);

struct alpc_cli_arg {
    const WCHAR *name;
    HANDLE cli_port;
    HANDLE done_ev;
    int sync_ok;
};

static DWORD WINAPI alpc_client_thread(void *p)
{
    struct alpc_cli_arg *a = (struct alpc_cli_arg *)p;
    pfn_AlpcConnectPort pConn = (pfn_AlpcConnectPort)(void *)GetProcAddress(g_nt, "NtAlpcConnectPort");
    pfn_AlpcSWR pSWR = (pfn_AlpcSWR)(void *)GetProcAddress(g_nt, "NtAlpcSendWaitReceivePort");
    TT_USTR pn;
    init_ustr(&pn, a->name);
    NTSTATUS st = pConn(&a->cli_port, &pn, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL);
    if (st != ST_SUCCESS) { SetEvent(a->done_ev); return 1; }

    /* Send 64-byte async datagram for server's two-call receive test */
    BYTE sbuf[sizeof(TT_PORT_MSG) + 64];
    memset(sbuf, 0, sizeof(sbuf));
    TT_PORT_MSG *sm = (TT_PORT_MSG *)sbuf;
    sm->u1.s1.DataLength = 64;
    sm->u1.s1.TotalLength = (USHORT)(sizeof(TT_PORT_MSG) + 64);
    memset(sbuf + sizeof(TT_PORT_MSG), 0x5A, 64);
    pSWR(a->cli_port, 0, sm, NULL, NULL, NULL, NULL, NULL);

    /* Now send SYNC request expecting 64-byte reply; probe with too-small buffer first */
    memset(sbuf + sizeof(TT_PORT_MSG), 0xA5, 64);
    BYTE rbuf[sizeof(TT_PORT_MSG) + 64];
    memset(rbuf, 0, sizeof(rbuf));
    SIZE_T rsz = sizeof(TT_PORT_MSG); /* too small for 64-byte reply */
    LARGE_INTEGER to;
    to.QuadPart = -20000000LL; /* 2s */
    st = pSWR(a->cli_port, 0x20000 /* ALPC_MSGFLG_SYNC_REQUEST */, sm, NULL, (TT_PORT_MSG *)rbuf, &rsz, NULL, &to);
    if (st == ST_BUFFER_TOO_SMALL && rsz == sizeof(TT_PORT_MSG) + 64) {
        st = pSWR(a->cli_port, 0, NULL, NULL, (TT_PORT_MSG *)rbuf, &rsz, NULL, &to);
        if (st == ST_SUCCESS && rbuf[sizeof(TT_PORT_MSG)] == 0x77) a->sync_ok = 1;
    }
    SetEvent(a->done_ev);
    return 0;
}

static void test_h14h_19_and_38_lpc(void)
{
    pfn_AlpcCreatePort pCreate = (pfn_AlpcCreatePort)(void *)GetProcAddress(g_nt, "NtAlpcCreatePort");
    pfn_AlpcAccept pAccept = (pfn_AlpcAccept)(void *)GetProcAddress(g_nt, "NtAlpcAcceptConnectPort");
    pfn_AlpcSWR pSWR = (pfn_AlpcSWR)(void *)GetProcAddress(g_nt, "NtAlpcSendWaitReceivePort");
    CHECK(pCreate && pAccept && pSWR, "H14H-19 exports");
    if (!pCreate || !pAccept || !pSWR) return;

    WCHAR pname[64];
    wsprintfW(pname, L"\\RPC Control\\tt_h14h_alpc_%lu", (unsigned long)GetCurrentProcessId());
    TT_USTR u;
    init_ustr(&u, pname);
    TT_OA oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.ObjectName = &u;
    HANDLE srv = NULL;
    CHECK(pCreate(&srv, &oa, NULL) == ST_SUCCESS && srv, "H14H-19 NtAlpcCreatePort");
    if (!srv) return;

    struct alpc_cli_arg ca = { pname, NULL, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE th = CreateThread(NULL, 0, alpc_client_thread, &ca, 0, NULL);

    BYTE buf[sizeof(TT_PORT_MSG) + 128];
    SIZE_T sz = sizeof(buf);
    LARGE_INTEGER to;
    to.QuadPart = -20000000LL;
    NTSTATUS st = pSWR(srv, 0, NULL, NULL, (TT_PORT_MSG *)buf, &sz, NULL, &to);
    HANDLE comm = NULL;
    CHECK(st == ST_SUCCESS, "H14H-19 receive connect st=0x%lx", (unsigned long)st);
    if (st == ST_SUCCESS) {
        st = pAccept(&comm, srv, 0, NULL, NULL, NULL, (TT_PORT_MSG *)buf, NULL, TRUE);
        CHECK(st == ST_SUCCESS && comm, "H14H-19 accept st=0x%lx", (unsigned long)st);
    }

    /* Two-call receive on inbox message */
    SIZE_T small_sz = sizeof(TT_PORT_MSG);
    st = pSWR(srv, 0, NULL, NULL, (TT_PORT_MSG *)buf, &small_sz, NULL, &to);
    CHECK(st == ST_BUFFER_TOO_SMALL && small_sz == sizeof(TT_PORT_MSG) + 64,
          "H14H-19 inbox small st=0x%lx sz=%lu", (unsigned long)st, (unsigned long)small_sz);
    st = pSWR(srv, 0, NULL, NULL, (TT_PORT_MSG *)buf, &small_sz, NULL, &to);
    CHECK(st == ST_SUCCESS && buf[sizeof(TT_PORT_MSG)] == 0x5A,
          "H14H-19 inbox retry st=0x%lx b0=0x%x", (unsigned long)st, (unsigned)buf[sizeof(TT_PORT_MSG)]);

    /* Receive sync request and send 64-byte reply */
    sz = sizeof(buf);
    st = pSWR(srv, 0, NULL, NULL, (TT_PORT_MSG *)buf, &sz, NULL, &to);
    CHECK(st == ST_SUCCESS, "H14H-19 recv sync req st=0x%lx", (unsigned long)st);
    if (st == ST_SUCCESS && comm) {
        TT_PORT_MSG *rm = (TT_PORT_MSG *)buf;
        rm->u1.s1.DataLength = 64;
        rm->u1.s1.TotalLength = (USHORT)(sizeof(TT_PORT_MSG) + 64);
        memset(buf + sizeof(TT_PORT_MSG), 0x77, 64);
        pSWR(comm, 0, rm, NULL, NULL, NULL, NULL, NULL);
    }

    WaitForSingleObject(ca.done_ev, 3000);
    CHECK(ca.sync_ok == 1, "H14H-19 sync reply two-call retry failed");
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
    CloseHandle(ca.done_ev);
    if (ca.cli_port) CloseHandle(ca.cli_port);
    if (comm) CloseHandle(comm);
    CloseHandle(srv);

    /* H14H-38: NtCreatePort with max_conn_info > 0xFFFF must cap without USHORT wrap */
    typedef NTSTATUS (WINAPI *pfn_CreatePort)(HANDLE *, const TT_OA *, ULONG, ULONG, ULONG);
    pfn_CreatePort pCP = (pfn_CreatePort)(void *)GetProcAddress(g_nt, "NtCreatePort");
    if (pCP) {
        WCHAR lpname[64];
        wsprintfW(lpname, L"\\RPC Control\\tt_h14h_lpc_%lu", (unsigned long)GetCurrentProcessId());
        TT_USTR lu; init_ustr(&lu, lpname);
        TT_OA loa; memset(&loa, 0, sizeof(loa)); loa.Length = sizeof(loa); loa.ObjectName = &lu;
        HANDLE lhp = NULL;
        CHECK(pCP(&lhp, &loa, 0x20000, 0x20000, 0) == ST_SUCCESS && lhp, "H14H-38 NtCreatePort");
        if (lhp) CloseHandle(lhp);
    }
}

/* ---- H14H-20: ThreadBreakOnTermination & RtlSetThreadIsCritical ---- */
static void test_h14h_20(void)
{
    typedef NTSTATUS (WINAPI *pfn_AdjPriv)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *);
    typedef NTSTATUS (WINAPI *pfn_SIT)(HANDLE, ULONG, const void *, ULONG);
    typedef NTSTATUS (WINAPI *pfn_QIT)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *pfn_SetCrit)(BOOLEAN, BOOLEAN *, BOOLEAN);
    pfn_AdjPriv pAdj = (pfn_AdjPriv)(void *)GetProcAddress(g_nt, "RtlAdjustPrivilege");
    pfn_SIT pSIT = (pfn_SIT)(void *)GetProcAddress(g_nt, "NtSetInformationThread");
    pfn_QIT pQIT = (pfn_QIT)(void *)GetProcAddress(g_nt, "NtQueryInformationThread");
    pfn_SetCrit pSetCrit = (pfn_SetCrit)(void *)GetProcAddress(g_nt, "RtlSetThreadIsCritical");
    CHECK(pAdj && pSIT && pQIT && pSetCrit, "H14H-20 exports");
    if (!pAdj || !pSIT || !pQIT || !pSetCrit) return;

    BOOLEAN prev_p = FALSE;
    if (pAdj(20 /* SeDebugPrivilege */, TRUE, FALSE, &prev_p) == ST_SUCCESS) {
        ULONG one = 1, qv = 99, rlen = 0;
        CHECK(pSIT(GetCurrentThread(), 18, &one, sizeof(one)) == ST_SUCCESS, "H14H-20 SIT(18)=1");
        CHECK(pQIT(GetCurrentThread(), 18, &qv, sizeof(qv), &rlen) == ST_SUCCESS && qv == 1 && rlen == 4,
              "H14H-20 QIT(18) qv=%lu rlen=%lu", (unsigned long)qv, (unsigned long)rlen);
        BOOLEAN old_c = FALSE;
        CHECK(pSetCrit(FALSE, &old_c, FALSE) == ST_SUCCESS && old_c == TRUE,
              "H14H-20 RtlSetThreadIsCritical old=%d", (int)old_c);
        qv = 99;
        CHECK(pQIT(GetCurrentThread(), 18, &qv, sizeof(qv), &rlen) == ST_SUCCESS && qv == 0,
              "H14H-20 QIT(18) after clear qv=%lu", (unsigned long)qv);
        pAdj(20, prev_p, FALSE, &prev_p);
    }
}

/* ---- H14H-21: RtlCheckTokenMembershipEx ---- */
static void test_h14h_21(void)
{
    typedef NTSTATUS (WINAPI *pfn_CTME)(HANDLE, const void *, ULONG, BOOLEAN *);
    pfn_CTME pCTME = (pfn_CTME)(void *)GetProcAddress(g_nt, "RtlCheckTokenMembershipEx");
    CHECK(pCTME != NULL, "H14H-21 export");
    if (!pCTME) return;

    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid), "alloc sid");
    if (!world_sid) return;

    BOOLEAN mem = FALSE;
    SetLastError(0x13572468u);
    NTSTATUS st = pCTME(NULL, world_sid, 0x100 /* invalid flag */, &mem);
    CHECK(st == ST_INVALID_PARAMETER && GetLastError() == 0x13572468u,
          "H14H-21 bad flags st=0x%lx le=0x%lx", (unsigned long)st, (unsigned long)GetLastError());

    SetLastError(0x13572468u);
    st = pCTME(NULL, world_sid, 0, &mem);
    CHECK(st == ST_SUCCESS && mem == TRUE && GetLastError() == 0x13572468u,
          "H14H-21 valid st=0x%lx mem=%d le=0x%lx", (unsigned long)st, (int)mem, (unsigned long)GetLastError());

    SetLastError(0x13572468u);
    st = pCTME((HANDLE)(ULONG_PTR)0xDEAD, world_sid, 0, &mem);
    CHECK(st != ST_SUCCESS && GetLastError() == 0x13572468u,
          "H14H-21 bad handle st=0x%lx le=0x%lx", (unsigned long)st, (unsigned long)GetLastError());

    FreeSid(world_sid);
}

/* ---- H14H-3 & H14H-22: RtlRemoteCall & RtlCreateUserProcessEx ---- */
static DWORD WINAPI dummy_thr(void *p) { (void)p; Sleep(5000); return 0; }
static void WINAPI dummy_call_site(void) {}

static void test_h14h_3_and_22(const WCHAR *self_exe)
{
    typedef NTSTATUS (WINAPI *pfn_RC)(HANDLE, HANDLE, void *, ULONG, ULONG_PTR *, BOOLEAN, BOOLEAN);
    typedef NTSTATUS (WINAPI *pfn_CUPE)(const TT_USTR *, void *, BOOLEAN, const TT_RTL_USER_PROC_EXT *, TT_RTL_USER_PROC_INFO *);
    pfn_RC pRC = (pfn_RC)(void *)GetProcAddress(g_nt, "RtlRemoteCall");
    pfn_CUPE pCUPE = (pfn_CUPE)(void *)GetProcAddress(g_nt, "RtlCreateUserProcessEx");
    CHECK(pRC && pCUPE, "H14H-3/22 exports");
    if (!pRC || !pCUPE) return;

    /* H14H-3 part 1: process handle without PROCESS_VM_WRITE -> STATUS_ACCESS_DENIED */
    HANDLE ro_proc = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    HANDLE loc_thr = CreateThread(NULL, 0, dummy_thr, NULL, CREATE_SUSPENDED, NULL);
    CHECK(ro_proc && loc_thr, "H14H-3 setup");
    if (ro_proc && loc_thr) {
        NTSTATUS st = pRC(ro_proc, loc_thr, (void *)dummy_call_site, 0, NULL, FALSE, TRUE);
        CHECK(st == ST_ACCESS_DENIED, "H14H-3 missing VM_WRITE st=0x%lx", (unsigned long)st);
    }
    if (loc_thr) { TerminateThread(loc_thr, 0); CloseHandle(loc_thr); }
    if (ro_proc) CloseHandle(ro_proc);

    /* H14H-3 part 2: GetCurrentProcess() + child process's thread -> STATUS_INVALID_PARAMETER */
    WCHAR cmd[MAX_PATH + 32];
    wsprintfW(cmd, L"\"%s\" --child", self_exe);
    STARTUPINFOW si; memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    PROCESS_INFORMATION pi; memset(&pi, 0, sizeof(pi));
    if (CreateProcessW(self_exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        NTSTATUS st = pRC(GetCurrentProcess(), pi.hThread, (void *)dummy_call_site, 0, NULL, FALSE, TRUE);
        CHECK(st == ST_INVALID_PARAMETER, "H14H-3 self+remote_thread st=0x%lx", (unsigned long)st);
        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 2000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        CHECK(0, "H14H-3 CreateProcessW failed err=%lu", (unsigned long)GetLastError());
    }

    /* H14H-22: RtlCreateUserProcessEx validates ext_params.Version == 1 */
    WCHAR nt_img[MAX_PATH + 8];
    wsprintfW(nt_img, L"\\??\\%s", self_exe);
    TT_USTR iu; init_ustr(&iu, nt_img);
    TT_RTL_USER_PROC_EXT bad_ext;
    memset(&bad_ext, 0, sizeof(bad_ext));
    bad_ext.Version = 2; /* invalid */
    TT_RTL_USER_PROC_INFO pinfo;
    memset(&pinfo, 0, sizeof(pinfo));
    NTSTATUS st = pCUPE(&iu, NULL, FALSE, &bad_ext, &pinfo);
    CHECK(st == ST_INVALID_PARAMETER, "H14H-22 bad ext Version=2 st=0x%lx", (unsigned long)st);
    if (pinfo.Process) { TerminateProcess(pinfo.Process, 0); CloseHandle(pinfo.Process); }
    if (pinfo.Thread) CloseHandle(pinfo.Thread);
}

/* ---- H14H-23: KeepLastError in ntdll exports ---- */
static void test_h14h_23(void)
{
    typedef NTSTATUS (WINAPI *pfn_QVM)(HANDLE, void *, int, void *, SIZE_T, SIZE_T *);
    typedef NTSTATUS (WINAPI *pfn_SaveKey)(HANDLE, HANDLE);
    typedef NTSTATUS (WINAPI *pfn_RestKey)(HANDLE, HANDLE, ULONG);
    typedef NTSTATUS (WINAPI *pfn_CrPP)(void **, const TT_USTR *, const TT_USTR *, const TT_USTR *,
                                        const TT_USTR *, void *, const TT_USTR *, const TT_USTR *,
                                        const TT_USTR *, const TT_USTR *);
    typedef NTSTATUS (WINAPI *pfn_DsPP)(void *);
    typedef void *(WINAPI *pfn_CrDbg)(ULONG, BOOLEAN);
    typedef NTSTATUS (WINAPI *pfn_DsDbg)(void *);
    typedef NTSTATUS (WINAPI *pfn_CrUms)(void **);
    typedef NTSTATUS (WINAPI *pfn_DsUms)(void *);
    typedef BOOLEAN (WINAPI *pfn_DoesExist)(const WCHAR *);
    typedef BOOLEAN (WINAPI *pfn_Dos2Nt)(const WCHAR *, TT_USTR *, WCHAR **, void *);
    typedef NTSTATUS (WINAPI *pfn_SetCwd)(const TT_USTR *);

    const DWORD S = 0x2468ACE1u;

    pfn_QVM pQVM = (pfn_QVM)(void *)GetProcAddress(g_nt, "NtQueryVirtualMemory");
    if (pQVM) {
        ULONG_PTR wse[2] = { (ULONG_PTR)g_rw_page, 0 };
        SIZE_T rl = 0;
        SetLastError(S);
        pQVM(GetCurrentProcess(), NULL, 4, wse, sizeof(wse), &rl);
        CHECK(GetLastError() == S, "H14H-23 QVM(4) le=0x%lx", (unsigned long)GetLastError());
    }

    pfn_SaveKey pSK = (pfn_SaveKey)(void *)GetProcAddress(g_nt, "NtSaveKey");
    pfn_RestKey pRK = (pfn_RestKey)(void *)GetProcAddress(g_nt, "NtRestoreKey");
    if (pSK && pRK) {
        WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        GetTempFileNameW(tmpdir, L"h14", 0, tmpfile);
        HANDLE hf = CreateFileW(tmpfile, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        HKEY hk = NULL;
        RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &hk);
        if (hf != INVALID_HANDLE_VALUE && hk) {
            SetLastError(S);
            pSK(hk, hf);
            CHECK(GetLastError() == S, "H14H-23 NtSaveKey le=0x%lx", (unsigned long)GetLastError());
            SetLastError(S);
            pRK(hk, hf, 0);
            CHECK(GetLastError() == S, "H14H-23 NtRestoreKey le=0x%lx", (unsigned long)GetLastError());
        }
        if (hk) RegCloseKey(hk);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        DeleteFileW(tmpfile);
    }

    pfn_CrPP pCrPP = (pfn_CrPP)(void *)GetProcAddress(g_nt, "RtlCreateProcessParameters");
    pfn_DsPP pDsPP = (pfn_DsPP)(void *)GetProcAddress(g_nt, "RtlDestroyProcessParameters");
    if (pCrPP && pDsPP) {
        TT_USTR img; init_ustr(&img, L"C:\\dummy.exe");
        void *pp = NULL;
        SetLastError(S);
        if (pCrPP(&pp, &img, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == ST_SUCCESS && pp)
            pDsPP(pp);
        CHECK(GetLastError() == S, "H14H-23 RtlCreateProcessParameters le=0x%lx", (unsigned long)GetLastError());
    }

    pfn_CrDbg pCrDbg = (pfn_CrDbg)(void *)GetProcAddress(g_nt, "RtlCreateQueryDebugBuffer");
    pfn_DsDbg pDsDbg = (pfn_DsDbg)(void *)GetProcAddress(g_nt, "RtlDestroyQueryDebugBuffer");
    if (pCrDbg && pDsDbg) {
        SetLastError(S);
        void *db = pCrDbg(0, FALSE);
        CHECK(GetLastError() == S, "H14H-23 RtlCreateQueryDebugBuffer le=0x%lx", (unsigned long)GetLastError());
        if (db) {
            SetLastError(S);
            pDsDbg(db);
            CHECK(GetLastError() == S, "H14H-23 RtlDestroyQueryDebugBuffer le=0x%lx", (unsigned long)GetLastError());
        }
    }

    pfn_CrUms pCrUms = (pfn_CrUms)(void *)GetProcAddress(g_nt, "RtlCreateUmsCompletionList");
    pfn_DsUms pDsUms = (pfn_DsUms)(void *)GetProcAddress(g_nt, "RtlDeleteUmsCompletionList");
    if (pCrUms && pDsUms) {
        void *ul = NULL;
        SetLastError(S);
        pCrUms(&ul);
        CHECK(GetLastError() == S, "H14H-23 RtlCreateUmsCompletionList le=0x%lx", (unsigned long)GetLastError());
        if (ul) {
            SetLastError(S);
            pDsUms(ul);
            CHECK(GetLastError() == S, "H14H-23 RtlDeleteUmsCompletionList le=0x%lx", (unsigned long)GetLastError());
        }
    }

    pfn_DoesExist pDE = (pfn_DoesExist)(void *)GetProcAddress(g_nt, "RtlDoesFileExists_U");
    if (pDE) {
        SetLastError(S);
        pDE(L"C:\\nonexistent_h14h_1440_file");
        CHECK(GetLastError() == S, "H14H-23 RtlDoesFileExists_U le=0x%lx", (unsigned long)GetLastError());
    }

    pfn_Dos2Nt pD2N = (pfn_Dos2Nt)(void *)GetProcAddress(g_nt, "RtlDosPathNameToNtPathName_U");
    if (pD2N) {
        TT_USTR ntu = { 0, 0, NULL };
        SetLastError(S);
        pD2N(L"C:\\nonexistent_h14h_1440_dir\\nul", &ntu, NULL, NULL);
        CHECK(GetLastError() == S, "H14H-23 dos_to_nt le=0x%lx", (unsigned long)GetLastError());
    }

    pfn_SetCwd pSC = (pfn_SetCwd)(void *)GetProcAddress(g_nt, "RtlSetCurrentDirectory_U");
    if (pSC) {
        TT_USTR bd; init_ustr(&bd, L"C:\\nonexistent_h14h_1440_dir");
        SetLastError(S);
        pSC(&bd);
        CHECK(GetLastError() == S, "H14H-23 RtlSetCurrentDirectory_U le=0x%lx", (unsigned long)GetLastError());
    }
}

/* ---- H14H-30: RtlCharToInteger, RtlUnicodeStringToInteger, RtlDuplicateUnicodeString ---- */
static void test_h14h_30(void)
{
    typedef NTSTATUS (WINAPI *pfn_C2I)(const char *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *pfn_U2I)(const TT_USTR *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *pfn_Dup)(ULONG, const TT_USTR *, TT_USTR *);
    pfn_C2I pC2I = (pfn_C2I)(void *)GetProcAddress(g_nt, "RtlCharToInteger");
    pfn_U2I pU2I = (pfn_U2I)(void *)GetProcAddress(g_nt, "RtlUnicodeStringToInteger");
    pfn_Dup pDup = (pfn_Dup)(void *)GetProcAddress(g_nt, "RtlDuplicateUnicodeString");
    CHECK(pC2I && pU2I && pDup, "H14H-30 exports");
    if (!pC2I || !pU2I || !pDup) return;

    ULONG v = 0;
    CHECK(pC2I((const char *)(uintptr_t)0x1000, 10, &v) == ST_ACCESS_VIOLATION, "H14H-30 C2I bad src");
    CHECK(pC2I("123", 10, (ULONG *)g_ro_page) == ST_ACCESS_VIOLATION, "H14H-30 C2I RO out");
    CHECK(pC2I("123", 10, &v) == ST_SUCCESS && v == 123, "H14H-30 C2I ok");

    CHECK(pU2I((const TT_USTR *)(uintptr_t)0x1000, 10, &v) == ST_ACCESS_VIOLATION, "H14H-30 U2I bad src");
    TT_USTR u_num; init_ustr(&u_num, L"456");
    CHECK(pU2I(&u_num, 99 /* bad base */, (ULONG *)g_ro_page) == ST_ACCESS_VIOLATION, "H14H-30 U2I bad base RO out");
    CHECK(pU2I(&u_num, 10, &v) == ST_SUCCESS && v == 456, "H14H-30 U2I ok");

    TT_USTR dst = { 0, 0, NULL };
    CHECK(pDup(0, (const TT_USTR *)(uintptr_t)0x1000, &dst) == ST_ACCESS_VIOLATION, "H14H-30 Dup bad src");
    TT_USTR empty_u = { 0, 0, NULL };
    CHECK(pDup(0, &empty_u, (TT_USTR *)g_ro_page) == ST_ACCESS_VIOLATION, "H14H-30 Dup empty RO dst");
    WCHAR odd_buf[4] = { 'A', 'B', 0, 0 };
    TT_USTR odd_u = { 3, 4, odd_buf };
    CHECK(pDup(1, &odd_u, &dst) == ST_INVALID_PARAMETER, "H14H-30 Dup odd Length");
}

/* ---- H14H-31: SEH-caught faults do not crash / leak ---- */
static void test_h14h_31(void)
{
    typedef NTSTATUS (WINAPI *pfn_Case)(TT_USTR *, const TT_USTR *, BOOLEAN);
    typedef NTSTATUS (WINAPI *pfn_Guid)(const GUID *, TT_USTR *);
    typedef ULONG (WINAPI *pfn_GetCwd)(ULONG, WCHAR *);
    typedef NTSTATUS (WINAPI *pfn_SetCwd)(const TT_USTR *);
    pfn_Case pUp = (pfn_Case)(void *)GetProcAddress(g_nt, "RtlUpcaseUnicodeString");
    pfn_Case pDn = (pfn_Case)(void *)GetProcAddress(g_nt, "RtlDowncaseUnicodeString");
    pfn_Guid pGuid = (pfn_Guid)(void *)GetProcAddress(g_nt, "RtlStringFromGUID");
    pfn_GetCwd pGCwd = (pfn_GetCwd)(void *)GetProcAddress(g_nt, "RtlGetCurrentDirectory_U");
    pfn_SetCwd pSCwd = (pfn_SetCwd)(void *)GetProcAddress(g_nt, "RtlSetCurrentDirectory_U");

    TT_USTR src; init_ustr(&src, L"abc");
    if (pUp) {
        g_exc_code = 0;
        if (setjmp(g_jmp) == 0) { g_jmp_armed = 1; pUp((TT_USTR *)g_ro_page, &src, TRUE); g_jmp_armed = 0; }
        CHECK(g_exc_code == EXCEPTION_ACCESS_VIOLATION, "H14H-31 Upcase SEH code=0x%lx", (unsigned long)g_exc_code);
    }
    if (pDn) {
        g_exc_code = 0;
        if (setjmp(g_jmp) == 0) { g_jmp_armed = 1; pDn((TT_USTR *)g_ro_page, &src, TRUE); g_jmp_armed = 0; }
        CHECK(g_exc_code == EXCEPTION_ACCESS_VIOLATION, "H14H-31 Downcase SEH code=0x%lx", (unsigned long)g_exc_code);
    }
    if (pGuid) {
        GUID g = { 1, 2, 3, { 4, 5, 6, 7, 8, 9, 10, 11 } };
        g_exc_code = 0;
        if (setjmp(g_jmp) == 0) { g_jmp_armed = 1; pGuid(&g, (TT_USTR *)g_ro_page); g_jmp_armed = 0; }
        CHECK(g_exc_code == EXCEPTION_ACCESS_VIOLATION, "H14H-31 StringFromGUID SEH code=0x%lx", (unsigned long)g_exc_code);
    }
    if (pGCwd) {
        g_exc_code = 0;
        if (setjmp(g_jmp) == 0) { g_jmp_armed = 1; pGCwd(4096, (WCHAR *)g_ro_page); g_jmp_armed = 0; }
        CHECK(g_exc_code == EXCEPTION_ACCESS_VIOLATION, "H14H-31 GetCwd SEH code=0x%lx", (unsigned long)g_exc_code);
    }
    if (pSCwd) {
        TT_USTR bad_s = { 16, 16, (WCHAR *)(uintptr_t)0x1000 };
        g_exc_code = 0;
        if (setjmp(g_jmp) == 0) { g_jmp_armed = 1; pSCwd(&bad_s); g_jmp_armed = 0; }
        CHECK(g_exc_code == EXCEPTION_ACCESS_VIOLATION, "H14H-31 SetCwd SEH code=0x%lx", (unsigned long)g_exc_code);
    }
}

/* ---- H14H-34, H14H-35, H14H-36, H14H-37, H14H-38, H14H-41 ---- */
static void test_h14h_misc(void)
{
    /* H14H-34: RtlRetrieveNtUserPfn returns guest addresses (< 2 GiB on non-LAA i386) */
    typedef NTSTATUS (WINAPI *pfn_RetPfn)(const void **, const void **, const void **);
    pfn_RetPfn pRetPfn = (pfn_RetPfn)(void *)GetProcAddress(g_nt, "RtlRetrieveNtUserPfn");
    if (pRetPfn) {
        const void *a = NULL, *w = NULL, *wk = NULL;
        NTSTATUS st = pRetPfn(&a, &w, &wk);
        CHECK(st == ST_SUCCESS && a && (uintptr_t)w == (uintptr_t)a + 0xC0 && (uintptr_t)wk == (uintptr_t)w + 0xC0,
              "H14H-34 RtlRetrieveNtUserPfn layout st=0x%lx", (unsigned long)st);
#ifndef _WIN64
        CHECK((uintptr_t)a < 0x7FFF0000u, "H14H-34 NtUserPfn ptr 0x%lx >= 2G", (unsigned long)(uintptr_t)a);
#endif
    }

    /* H14H-35: RtlCmEncodeMemIoResource no-mutate on error, type check, writability check */
    typedef NTSTATUS (WINAPI *pfn_CmEnc)(TT_CM_PART_RES *, UCHAR, ULONG64, ULONG64);
    pfn_CmEnc pCmEnc = (pfn_CmEnc)(void *)GetProcAddress(g_nt, "RtlCmEncodeMemIoResource");
    if (pCmEnc) {
        TT_CM_PART_RES d;
        d.Type = 0xAA; d.ShareDisposition = 0x55; d.Flags = 0x1234;
        d.Start = 0x1122334455667788ULL; d.Length = 0xDEADBEEFu;
        TT_CM_PART_RES orig = d;
        CHECK(pCmEnc(&d, 7, 0x100000001ULL, 0x2000) == ST_UNSUCCESSFUL && memcmp(&d, &orig, sizeof(d)) == 0,
              "H14H-35 CmEncode unencodable mutated desc");
        CHECK(pCmEnc(&d, 99, 0x1000, 0x2000) == ST_INVALID_PARAMETER && memcmp(&d, &orig, sizeof(d)) == 0,
              "H14H-35 CmEncode bad type");
        CHECK(pCmEnc((TT_CM_PART_RES *)g_ro_page, 3, 0x1000, 0x2000) == ST_ACCESS_VIOLATION,
              "H14H-35 CmEncode RO desc");
        CHECK(pCmEnc(&d, 3, 0x1000, 0x2000) == ST_SUCCESS && d.Type == 3 && d.Length == 0x1000 && d.Start == 0x2000,
              "H14H-35 CmEncode valid");
    }

    /* H14H-36: RtlGetNtProductType(NULL) -> FALSE */
    typedef BOOLEAN (WINAPI *pfn_ProdType)(DWORD *);
    pfn_ProdType pPT = (pfn_ProdType)(void *)GetProcAddress(g_nt, "RtlGetNtProductType");
    if (pPT) {
        CHECK(pPT(NULL) == FALSE, "H14H-36 RtlGetNtProductType(NULL) must be FALSE");
        DWORD pt = 0;
        CHECK(pPT(&pt) == TRUE && pt >= 1, "H14H-36 RtlGetNtProductType valid");
    }

    /* H14H-37: GetProcessWorkingSetSizeEx RO pointer -> FALSE + ERROR_NOACCESS */
    SIZE_T mn = 0, mx = 0;
    DWORD fl = 0;
    SetLastError(0);
    BOOL ws_ok = GetProcessWorkingSetSizeEx(GetCurrentProcess(), (SIZE_T *)g_ro_page, &mx, &fl);
    CHECK(!ws_ok && GetLastError() == ERROR_NOACCESS,
          "H14H-37 GetProcessWorkingSetSizeEx RO ok=%d le=%lu", (int)ws_ok, (unsigned long)GetLastError());
    CHECK(GetProcessWorkingSetSizeEx(GetCurrentProcess(), &mn, &mx, &fl) && mx >= mn,
          "H14H-37 GetProcessWorkingSetSizeEx valid");

    /* H14H-38: RtlSetEnvironmentVar rejects > 0x7FFE without USHORT wrap */
    typedef NTSTATUS (WINAPI *pfn_SEV)(void **, const WCHAR *, SIZE_T, const WCHAR *, SIZE_T);
    pfn_SEV pSEV = (pfn_SEV)(void *)GetProcAddress(g_nt, "RtlSetEnvironmentVar");
    if (pSEV) {
        CHECK(pSEV(NULL, L"X", 0x8001, L"Y", 1) == ST_INVALID_PARAMETER, "H14H-38 RtlSetEnvironmentVar name wrap");
        CHECK(pSEV(NULL, L"TITANIA_H14H_38", 15, L"OK", 2) == ST_SUCCESS, "H14H-38 RtlSetEnvironmentVar valid");
        /* R1 review: unreadable *env raises AV via RtlSetEnvironmentVariable and unwinds cleanly without leaking GuestScratch */
        void *bad_env = (void *)(uintptr_t)0x1000;
        g_exc_code = 0;
        if (setjmp(g_jmp) == 0) {
            g_jmp_armed = 1;
            pSEV(&bad_env, L"TITANIA_H14H_BAD", 16, L"X", 1);
            g_jmp_armed = 0;
        }
        CHECK(g_exc_code == EXCEPTION_ACCESS_VIOLATION, "H14H-38 RtlSetEnvironmentVar bad_env SEH code=0x%lx",
              (unsigned long)g_exc_code);
    }

    /* H14H-41: RtlCreateSystemVolumeInformationFolder basic sanity */
    typedef NTSTATUS (WINAPI *pfn_CSVI)(const TT_USTR *);
    pfn_CSVI pCSVI = (pfn_CSVI)(void *)GetProcAddress(g_nt, "RtlCreateSystemVolumeInformationFolder");
    if (pCSVI) {
        WCHAR tmp[MAX_PATH], dir[MAX_PATH], svi[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        wsprintfW(dir, L"%sh14h_svi_%lu", tmp, (unsigned long)GetCurrentProcessId());
        CreateDirectoryW(dir, NULL);
        TT_USTR du; init_ustr(&du, dir);
        CHECK(pCSVI(&du) == ST_SUCCESS, "H14H-41 RtlCreateSystemVolumeInformationFolder");
        wsprintfW(svi, L"%s\\System Volume Information", dir);
        RemoveDirectoryW(svi);
        RemoveDirectoryW(dir);
    }
}

/* ---- H14H-2: NtQuerySystemInformation(88) on RO buffer (i386 crash on golden) ---- */
static void test_h14h_2(void)
{
    typedef NTSTATUS (WINAPI *pfn_QSI)(int, void *, ULONG, ULONG *);
    pfn_QSI pQSI = (pfn_QSI)(void *)GetProcAddress(g_nt, "NtQuerySystemInformation");
    if (!pQSI) return;

    struct { HANDLE pid; TT_USTR img; } *pii = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    WCHAR wbuf[260];
    CHECK(pii != NULL, "H14H-2 alloc");
    if (!pii) return;
    pii->pid = (HANDLE)(ULONG_PTR)GetCurrentProcessId();
    pii->img.Length = 0;
    pii->img.MaximumLength = sizeof(wbuf);
    pii->img.Buffer = wbuf;
    DWORD oldp = 0;
    VirtualProtect(pii, 4096, PAGE_READONLY, &oldp);
    ULONG ret = 0;
    NTSTATUS st = pQSI(88, pii, 0, &ret);
#ifdef _WIN64
    CHECK(st == ST_INFO_LENGTH_MISMATCH, "H14H-2 x64 len=0 st=0x%lx", (unsigned long)st);
    st = pQSI(88, pii, sizeof(*pii), &ret);
    CHECK(st == ST_ACCESS_VIOLATION, "H14H-2 x64 RO st=0x%lx", (unsigned long)st);
#else
    CHECK(st == ST_ACCESS_VIOLATION, "H14H-2 i386 len=0 RO st=0x%lx", (unsigned long)st);
#endif
    VirtualFree(pii, 0, MEM_RELEASE);
}

/* ---- H14H-1: GetNamedPipeHandleStateW writes *cur off-lock ---- */
static void test_h14h_1(void)
{
    WCHAR pname[64];
    wsprintfW(pname, L"\\\\.\\pipe\\tt_h14h_1_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hp = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 4, 4096, 4096, 0, NULL);
    CHECK(hp != INVALID_HANDLE_VALUE, "H14H-1 CreateNamedPipeW");
    if (hp == INVALID_HANDLE_VALUE) return;

    g_exc_code = 0;
    if (setjmp(g_jmp) == 0) {
        g_jmp_armed = 1;
        GetNamedPipeHandleStateW(hp, NULL, (DWORD *)g_ro_page, NULL, NULL, NULL, 0);
        g_jmp_armed = 0;
    }
    CHECK(g_exc_code == EXCEPTION_ACCESS_VIOLATION, "H14H-1 RO cur exc=0x%lx", (unsigned long)g_exc_code);

    /* If p->n->lock was stranded by fault under guard(p->n), this next call deadlocks! */
    DWORD cur = 0;
    CHECK(GetNamedPipeHandleStateW(hp, NULL, &cur, NULL, NULL, NULL, 0) && cur == 1,
          "H14H-1 post-fault query cur=%lu", (unsigned long)cur);
    CloseHandle(hp);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child") == 0) return 0;

    g_nt = GetModuleHandleW(L"ntdll.dll");
    g_k32 = GetModuleHandleW(L"kernel32.dll");
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    g_rw_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    void *vh = AddVectoredExceptionHandler(1, veh_catch);

    WCHAR self_exe[MAX_PATH];
    GetModuleFileNameW(NULL, self_exe, MAX_PATH);

    test_h14h_5_and_12();
    test_h14h_6();
    test_h14h_4();
    test_h14h_11();
    test_h14h_18();
    test_h14h_19_and_38_lpc();
    test_h14h_20();
    test_h14h_21();
    test_h14h_3_and_22(self_exe);
    test_h14h_23();
    test_h14h_30();
    test_h14h_31();
    test_h14h_misc();
    test_h14h_2();
    test_h14h_1();

    RemoveVectoredExceptionHandler(vh);
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_rw_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H14H_NTDLL_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H14H_NTDLL_1440 OK\n");
    return 0;
}
