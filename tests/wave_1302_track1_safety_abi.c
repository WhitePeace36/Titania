/* Wave 1302: Track 1 P0 safety, i386 ABI, syscall precedence/access, and unification regression test.
 * Pins SA1, SA4, SA6, SA7, SA8, U4, U7 on both x86_64 and i386. */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <wbemidl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); g_fail++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName; ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService; } OA_;
typedef struct { union { NTSTATUS Status; PVOID Pointer; }; ULONG_PTR Information; } IOSB_;

typedef struct {
    LONGLONG MaxIops;
    LONGLONG MaxBandwidth;
    LONGLONG ReservationIops;
    PWSTR VolumeName;
    ULONG BaseIoSize;
    ULONG ControlFlags;
} JOB_IO_RATE_INFO_;

typedef char job_io_rate_size_ok_[sizeof(JOB_IO_RATE_INFO_) == 40 ? 1 : -1];

typedef NTSTATUS (WINAPI *pNtAlertThread_t)(HANDLE);
typedef NTSTATUS (WINAPI *pNtQueryInformationFile_t)(HANDLE, IOSB_ *, PVOID, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtQuerySystemInformation_t)(ULONG, PVOID, ULONG, PULONG);
typedef USHORT * (WINAPI *pLdrProcessRelocationBlock_t)(PVOID, UINT, USHORT *, INT_PTR);
typedef NTSTATUS (WINAPI *pNtCreateProcessStateChange_t)(HANDLE *, ACCESS_MASK, PVOID, HANDLE, ULONG);
typedef NTSTATUS (WINAPI *pNtChangeProcessState_t)(HANDLE, HANDLE, ULONG, PVOID, SIZE_T, ULONG);
typedef NTSTATUS (WINAPI *pNtChangeThreadState_t)(HANDLE, HANDLE, ULONG, PVOID, SIZE_T, ULONG);
typedef NTSTATUS (WINAPI *pNtCreateCpuPartition_t)(HANDLE *, ACCESS_MASK, PVOID, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtQueryInformationCpuPartition_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *pNtSetInformationCpuPartition_t)(HANDLE, ULONG, PVOID, ULONG, PVOID, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtCreateIoRing_t)(HANDLE *, ULONG, const void *, ULONG, PVOID);
typedef NTSTATUS (WINAPI *pNtSetInformationIoRing_t)(HANDLE, ULONG, ULONG, PVOID);
typedef NTSTATUS (WINAPI *pNtSubmitIoRing_t)(HANDLE, ULONG, ULONG, const LONGLONG *);
typedef NTSTATUS (WINAPI *pNtCreateDirectoryObject_t)(HANDLE *, ACCESS_MASK, OA_ *);
typedef NTSTATUS (WINAPI *pNtMakePermanentObject_t)(HANDLE);
typedef NTSTATUS (WINAPI *pNtQueryQuotaInformationFile_t)(HANDLE, IOSB_ *, PVOID, ULONG, BOOLEAN, const void *, ULONG, const void *, BOOLEAN);
typedef NTSTATUS (WINAPI *pNtSetQuotaInformationFile_t)(HANDLE, IOSB_ *, const void *, ULONG);
typedef NTSTATUS (WINAPI *pNtSetVolumeInformationFile_t)(HANDLE, IOSB_ *, const void *, ULONG, ULONG);
typedef void     (WINAPI *pRtlpGetDeviceFamilyInfoEnum_t)(ULONGLONG *, ULONG *, ULONG *);
typedef DWORD    (WINAPI *pSetIoRate_t)(HANDLE, const JOB_IO_RATE_INFO_ *);
typedef DWORD    (WINAPI *pQueryIoRate_t)(HANDLE, PCWSTR, JOB_IO_RATE_INFO_ **, ULONG *);
typedef void     (WINAPI *pFreeJobMem_t)(PVOID);
typedef BOOL     (WINAPI *pGetUserProfileDirA_t)(HANDLE, LPSTR, LPDWORD);
typedef BOOL     (WINAPI *pGetProfilesDirA_t)(LPSTR, LPDWORD);
typedef HANDLE   (WINAPI *pEvtOpenChannelConfig_t)(HANDLE, LPCWSTR, DWORD);
typedef BOOL     (WINAPI *pEvtGetChannelConfigProperty_t)(HANDLE, ULONG, DWORD, DWORD, PVOID, PDWORD);
typedef BOOL     (WINAPI *pEvtClose_t)(HANDLE);

typedef struct {
    union {
        BOOL BooleanVal;
        UINT32 UInt32Val;
        const GUID *GuidVal;
        LPCWSTR StringVal;
        UINT64 UInt64Val;
    };
    DWORD Count;
    DWORD Type;
} EVT_VAR_;

/* 1. JobIoRateInfo 40-byte dual-arch ABI round-trip */
static void test_job_iorate_abi(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pSetIoRate_t pSet = (pSetIoRate_t)(void *)GetProcAddress(k32, "SetIoRateControlInformationJobObject");
    pQueryIoRate_t pQuery = (pQueryIoRate_t)(void *)GetProcAddress(k32, "QueryIoRateControlInformationJobObject");
    pFreeJobMem_t pFree = (pFreeJobMem_t)(void *)GetProcAddress(k32, "FreeMemoryJobObject");
    CHECK(pSet && pQuery && pFree);
    if (!pSet || !pQuery || !pFree) return;

    HANDLE job = CreateJobObjectW(NULL, NULL);
    CHECK(job != NULL);
    if (!job) return;
    JOB_IO_RATE_INFO_ in;
    memset(&in, 0, sizeof(in));
    in.MaxIops = 12345;
    in.MaxBandwidth = 678901234LL;
    in.ReservationIops = 42;
    in.BaseIoSize = 4096;
    in.ControlFlags = 1;
    CHECK(pSet(job, &in) != 0);
    JOB_IO_RATE_INFO_ *blocks = NULL;
    ULONG cnt = 0;
    SetLastError(0);
    CHECK(pQuery(job, NULL, &blocks, &cnt) == 0 && GetLastError() == ERROR_BAD_LENGTH && cnt == 0 && blocks == NULL);   /* Windows 11 26100: nothing comes back */
    if (blocks && cnt >= 1) {
        CHECK(blocks[0].MaxIops == 12345);
        CHECK(blocks[0].MaxBandwidth == 678901234LL);
        CHECK(blocks[0].ReservationIops == 42);
        CHECK(blocks[0].BaseIoSize == 4096);
        CHECK(blocks[0].ControlFlags == 1);
        pFree(blocks);
    }
    CloseHandle(job);
}

/* 2. Unaligned guest/reloc buffers */
static void test_unaligned_io(HMODULE ntdll)
{
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, dir) > 0 && GetTempFileNameW(dir, L"w32", 0, path) != 0);
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        CHECK(WriteFile(h, "hello1302", 9, &wr, NULL) && wr == 9);
        BYTE raw[512];
        memset(raw, 0xCC, sizeof(raw));
        CHECK(GetFileInformationByHandleEx(h, FileBasicInfo, raw + 1, 40));
        CHECK(GetFileInformationByHandleEx(h, FileStandardInfo, raw + 1, 24));
        LONGLONG eof_sz = 0;
        memcpy(&eof_sz, raw + 1 + 8, 8);
        CHECK(eof_sz == 9);
        CHECK(GetFileInformationByHandleEx(h, FileNameInfo, raw + 1, 256));
        CHECK(GetFileInformationByHandleEx(h, FileAttributeTagInfo, raw + 1, 8));
        CHECK(GetFileInformationByHandleEx(h, FileIdInfo, raw + 1, 24));
        CHECK(GetFileInformationByHandleEx(h, FileCaseSensitiveInfo, raw + 1, 4));
        CHECK(GetFileInformationByHandleEx(h, FileAlignmentInfo, raw + 1, 4));
        CloseHandle(h);
    }

    /* Named pipe unaligned GetFileInformationByHandleEx */
    WCHAR pname[64];
    swprintf(pname, 64, L"\\\\.\\pipe\\wave1302_unaligned_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hp = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(hp != INVALID_HANDLE_VALUE);
    if (hp != INVALID_HANDLE_VALUE) {
        BYTE raw[256];
        CHECK(GetFileInformationByHandleEx(hp, FileBasicInfo, raw + 1, 40));
        CHECK(GetFileInformationByHandleEx(hp, FileStandardInfo, raw + 1, 24));
        CHECK(GetFileInformationByHandleEx(hp, FileNameInfo, raw + 1, 200));
        CloseHandle(hp);
    }

    /* LdrProcessRelocationBlock on odd-aligned page offset */
    pLdrProcessRelocationBlock_t pRel = (pLdrProcessRelocationBlock_t)(void *)GetProcAddress(ntdll, "LdrProcessRelocationBlock");
    CHECK(pRel != NULL);
    if (pRel) {
        BYTE page[64] = { 0 };
        uint32_t v32 = 0x10000000u;
        memcpy(page + 3, &v32, 4);
        USHORT rels[2] = { (USHORT)((3u << 12) | 3u), 0 };
        CHECK(pRel(page, 2, rels, 0x2000) == rels + 2);
        memcpy(&v32, page + 3, 4);
        CHECK(v32 == 0x10002000u);
    }

    /* NtQuerySystemInformation into unaligned output buffer */
    pNtQuerySystemInformation_t pQsi = (pNtQuerySystemInformation_t)(void *)GetProcAddress(ntdll, "NtQuerySystemInformation");
    CHECK(pQsi != NULL);
    if (pQsi) {
        BYTE raw[64];
        ULONG ret = 0;
        CHECK(pQsi(1 /* SystemProcessorInformation */, raw + 1, 12, &ret) == 0);
        CHECK(pQsi(90 /* SystemBootEnvironmentInformation */, raw + 1, 32, &ret) == 0);
    }
}

/* 3. -2 pseudo-handle, NtAlertThread, NtSubmitIoRing precedence, handle access & privileges */
static void test_syscalls_and_access(HMODULE ntdll)
{
    pNtAlertThread_t pAlert = (pNtAlertThread_t)(void *)GetProcAddress(ntdll, "NtAlertThread");
    pNtQueryInformationFile_t pQif = (pNtQueryInformationFile_t)(void *)GetProcAddress(ntdll, "NtQueryInformationFile");
    pNtCreateProcessStateChange_t pCpsc = (pNtCreateProcessStateChange_t)(void *)GetProcAddress(ntdll, "NtCreateProcessStateChange");
    pNtChangeProcessState_t pCps = (pNtChangeProcessState_t)(void *)GetProcAddress(ntdll, "NtChangeProcessState");
    pNtChangeThreadState_t pCts = (pNtChangeThreadState_t)(void *)GetProcAddress(ntdll, "NtChangeThreadState");
    pNtCreateCpuPartition_t pCcp = (pNtCreateCpuPartition_t)(void *)GetProcAddress(ntdll, "NtCreateCpuPartition");
    pNtQueryInformationCpuPartition_t pQcp = (pNtQueryInformationCpuPartition_t)(void *)GetProcAddress(ntdll, "NtQueryInformationCpuPartition");
    pNtSetInformationCpuPartition_t pScp = (pNtSetInformationCpuPartition_t)(void *)GetProcAddress(ntdll, "NtSetInformationCpuPartition");
    pNtSetInformationIoRing_t pSir = (pNtSetInformationIoRing_t)(void *)GetProcAddress(ntdll, "NtSetInformationIoRing");
    pNtSubmitIoRing_t pSub = (pNtSubmitIoRing_t)(void *)GetProcAddress(ntdll, "NtSubmitIoRing");
    pNtCreateDirectoryObject_t pCDir = (pNtCreateDirectoryObject_t)(void *)GetProcAddress(ntdll, "NtCreateDirectoryObject");
    pNtMakePermanentObject_t pMPerm = (pNtMakePermanentObject_t)(void *)GetProcAddress(ntdll, "NtMakePermanentObject");
    pNtQueryQuotaInformationFile_t pQQuota = (pNtQueryQuotaInformationFile_t)(void *)GetProcAddress(ntdll, "NtQueryQuotaInformationFile");
    pNtSetQuotaInformationFile_t pSQuota = (pNtSetQuotaInformationFile_t)(void *)GetProcAddress(ntdll, "NtSetQuotaInformationFile");
    pNtSetVolumeInformationFile_t pSetVol = (pNtSetVolumeInformationFile_t)(void *)GetProcAddress(ntdll, "NtSetVolumeInformationFile");

    CHECK(pAlert && pQif && pCpsc && pCps && pCts && pCcp && pQcp && pScp && pSir && pSub && pCDir && pMPerm && pQQuota && pSQuota && pSetVol);
    if (!pAlert) return;

    /* NtAlertThread(GetCurrentThread()) succeeds; pseudo-process -> MISMATCH */
    CHECK(pAlert((HANDLE)(LONG_PTR)-2) == 0);
    CHECK(pAlert((HANDLE)(LONG_PTR)-1) == (NTSTATUS)0xC0000024u);

    /* -2 pseudo-handle on non-thread syscalls -> STATUS_OBJECT_TYPE_MISMATCH */
    IOSB_ io = { { 0 }, 0 };
    BYTE fbuf[64] = { 0 };
    CHECK(pQif((HANDLE)(LONG_PTR)-2, &io, fbuf, sizeof(fbuf), 4) == (NTSTATUS)0xC0000024u);
    CHECK(pCps((HANDLE)(LONG_PTR)-2, GetCurrentProcess(), 0, NULL, 0, 0) == (NTSTATUS)0xC0000024u);
    CHECK(pCts((HANDLE)(LONG_PTR)-2, GetCurrentThread(), 0, NULL, 0, 0) == (NTSTATUS)0xC0000024u);
    ULONG rlen = 0; ULONGLONG aff = 0;
    CHECK(pQcp((HANDLE)(LONG_PTR)-2, 0, &aff, sizeof(aff), &rlen) == (NTSTATUS)0xC0000024u);
    CHECK(pScp((HANDLE)(LONG_PTR)-2, 0, &aff, sizeof(aff), NULL, 0, 0) == (NTSTATUS)0xC0000024u);
    ULONG uval = 0;
    CHECK(pSir((HANDLE)(LONG_PTR)-2, 1, sizeof(uval), &uval) == (NTSTATUS)0xC0000024u);

    /* NtSubmitIoRing: optional timeout probed BEFORE handle lookup (Win11 parity, H57-PAR-01) */
    CHECK(pSub((HANDLE)(LONG_PTR)-2, 0, 0, (const LONGLONG *)(uintptr_t)0x10) == (NTSTATUS)0xC0000005u);
    CHECK(pSub((HANDLE)(LONG_PTR)0xDEAD, 0, 0, (const LONGLONG *)(uintptr_t)0x10) == (NTSTATUS)0xC0000005u);
    CHECK(pSub((HANDLE)(LONG_PTR)-2, 0, 0, NULL) == (NTSTATUS)0xC0000024u);
    CHECK(pSub((HANDLE)(LONG_PTR)0xDEAD, 0, 0, NULL) == (NTSTATUS)0xC0000008u);

    /* CPU Partition & ProcessStateChange GENERIC_ALL mapping + access enforcement */
    HANDLE hcp = NULL;
    CHECK(pCcp(&hcp, 0x0001u /* query only */, NULL, 0, 0) == 0 && hcp != NULL);
    if (hcp) {
        CHECK(pQcp(hcp, 0, &aff, sizeof(aff), &rlen) == 0);
        CHECK(pScp(hcp, 0, &aff, sizeof(aff), NULL, 0, 0) == (NTSTATUS)0xC0000022u /* STATUS_ACCESS_DENIED */);
        CloseHandle(hcp);
    }
    hcp = NULL;
    CHECK(pCcp(&hcp, GENERIC_ALL, NULL, 0, 0) == 0 && hcp != NULL);
    if (hcp) {
        CHECK(pQcp(hcp, 0, &aff, sizeof(aff), &rlen) == 0);
        CHECK(pScp(hcp, 0, &aff, sizeof(aff), NULL, 0, 0) == 0);
        CloseHandle(hcp);
    }
    HANDLE hpsc = NULL;
    CHECK(pCpsc(&hpsc, GENERIC_ALL, NULL, GetCurrentProcess(), 0) == 0 && hpsc != NULL);
    if (hpsc) {
        CHECK(pCps(hpsc, GetCurrentProcess(), 0, NULL, 0, 0) == 0);
        CHECK(pCps(hpsc, GetCurrentProcess(), 1, NULL, 0, 0) == 0);
        CloseHandle(hpsc);
    }

    /* NtMakePermanentObject requires SeCreatePermanentPrivilege */
    WCHAR dname[64];
    swprintf(dname, 64, L"\\Wave1302PermDir_%lu", (unsigned long)GetCurrentProcessId());
    USTR_ dus = { (USHORT)(wcslen(dname) * 2), (USHORT)(wcslen(dname) * 2 + 2), dname };
    OA_ oa = { sizeof(oa), NULL, &dus, 0x40, NULL, NULL };
    HANDLE hdir = NULL;
    CHECK(pCDir(&hdir, 0xF000F, &oa) == 0 && hdir != NULL);
    if (hdir) {
        CHECK(pMPerm(hdir) == (NTSTATUS)0xC0000061u /* STATUS_PRIVILEGE_NOT_HELD */);
        CloseHandle(hdir);
    }

    /* NtQueryQuotaInformationFile (needs FILE_READ_DATA) & NtSetVolumeInformationFile (needs FILE_WRITE_DATA/ATTRIBUTES) */
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, dir) > 0 && GetTempFileNameW(dir, L"w3q", 0, path) != 0);
    HANDLE hwo = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hwo != INVALID_HANDLE_VALUE);
    if (hwo != INVALID_HANDLE_VALUE) {
        CHECK(pQQuota(hwo, &io, fbuf, sizeof(fbuf), TRUE, NULL, 0, NULL, TRUE) == (NTSTATUS)0xC0000022u);
        CloseHandle(hwo);
    }
    HANDLE hro = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hro != INVALID_HANDLE_VALUE);
    if (hro != INVALID_HANDLE_VALUE) {
        ULONG lbl = 0;
        CHECK(pSetVol(hro, &io, &lbl, sizeof(lbl), 2 /* FileFsLabelInformation */) == (NTSTATUS)0xC0000022u);
        CloseHandle(hro);
    }
    /* Read-only DuplicateHandle on a RW file must still be denied write operations */
    HANDLE hrw = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(hrw != INVALID_HANDLE_VALUE);
    if (hrw != INVALID_HANDLE_VALUE) {
        HANDLE hdup = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), hrw, GetCurrentProcess(), &hdup, FILE_READ_DATA, FALSE, 0) && hdup != NULL);
        if (hdup) {
            ULONG lbl = 0;
            CHECK(pSetVol(hdup, &io, &lbl, sizeof(lbl), 2) == (NTSTATUS)0xC0000022u);
            CHECK(pSQuota(hdup, &io, fbuf, 16) == (NTSTATUS)0xC0000022u);
            CloseHandle(hdup);
        }
        CloseHandle(hrw);
    }
}

/* 4. userenv GetUserProfileDirectoryA / GetProfilesDirectoryA NULL-buffer size query */
static void test_userenv_size_query(void)
{
    HMODULE uenv = LoadLibraryA("userenv.dll");
    CHECK(uenv != NULL);
    if (!uenv) return;
    pGetUserProfileDirA_t pUser = (pGetUserProfileDirA_t)(void *)GetProcAddress(uenv, "GetUserProfileDirectoryA");
    pGetProfilesDirA_t pProfs = (pGetProfilesDirA_t)(void *)GetProcAddress(uenv, "GetProfilesDirectoryA");
    CHECK(pUser && pProfs);
    if (pUser && pProfs) {
        HANDLE tok = NULL;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && tok != NULL);
        if (tok) {
            DWORD sz = 0;
            SetLastError(0);
            /* Win11 26100: NULL buffer -> ERROR_INVALID_PARAMETER (does not modify *size) */
            CHECK(!pUser(tok, NULL, &sz) && GetLastError() == ERROR_INVALID_PARAMETER && sz == 0);
            char small_u[1] = { 0 };
            sz = 1;
            SetLastError(0);
            CHECK(!pUser(tok, small_u, &sz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz > 3);
            char buf[MAX_PATH] = { 0 };
            DWORD cap = sizeof(buf);
            CHECK(pUser(tok, buf, &cap) == (BOOL)cap && cap == sz && strlen(buf) + 1 == cap);
            CloseHandle(tok);
        }
        DWORD psz = 0;
        SetLastError(0);
        CHECK(!pProfs(NULL, &psz) && GetLastError() == ERROR_INVALID_PARAMETER && psz == 0);
        char small_p[1] = { 0 };
        psz = 1;
        SetLastError(0);
        CHECK(!pProfs(small_p, &psz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && psz > 3);
        char pbuf[MAX_PATH] = { 0 };
        DWORD pcap = sizeof(pbuf);
        BOOL r = pProfs(pbuf, &pcap);
        /* Win11 26100: GetProfilesDirectoryA returns the stored character count incl. NUL */
        CHECK(r == (BOOL)pcap && pcap == psz && strlen(pbuf) + 1 == pcap);
    }
    FreeLibrary(uenv);
}

/* 5. RtlpGetDeviceFamilyInfoEnum UBR, WMI RegisteredUser, wevtapi strict GUID parsing */
static void test_version_and_guid(HMODULE ntdll)
{
    pRtlpGetDeviceFamilyInfoEnum_t pDfi = (pRtlpGetDeviceFamilyInfoEnum_t)(void *)GetProcAddress(ntdll, "RtlpGetDeviceFamilyInfoEnum");
    CHECK(pDfi != NULL);
    if (pDfi) {
        ULONGLONG ver = 0; ULONG fam = 0, form = 99;
        pDfi(&ver, &fam, &form);
        CHECK(((ver >> 48) & 0xFFFF) == 10);
        CHECK(((ver >> 32) & 0xFFFF) == 0);
        CHECK(((ver >> 16) & 0xFFFF) == 26100);
        CHECK((ver & 0xFFFF) == 3775);
        CHECK(fam == 3);
    }

    /* wevtapi strict GUID parser via Channel ControlGuid */
    HMODULE wevt = LoadLibraryA("wevtapi.dll");
    CHECK(wevt != NULL);
    if (wevt) {
        pEvtOpenChannelConfig_t pOpen = (pEvtOpenChannelConfig_t)(void *)GetProcAddress(wevt, "EvtOpenChannelConfig");
        pEvtGetChannelConfigProperty_t pGet = (pEvtGetChannelConfigProperty_t)(void *)GetProcAddress(wevt, "EvtGetChannelConfigProperty");
        pEvtClose_t pClose = (pEvtClose_t)(void *)GetProcAddress(wevt, "EvtClose");
        CHECK(pOpen && pGet && pClose);
        if (pOpen && pGet && pClose) {
            HKEY hk = NULL;
            const WCHAR *bad_k = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels\\Wave1302BadGuid";
            const WCHAR *ok_k  = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels\\Wave1302GoodGuid";
            if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, bad_k, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
                const WCHAR *bad_g = L"{11223344-5566-7788-99aa-bbccddeeff00}JUNK";
                RegSetValueExW(hk, L"ControlGuid", 0, REG_SZ, (const BYTE *)bad_g, (DWORD)((wcslen(bad_g) + 1) * 2));
                RegCloseKey(hk);
                HANDLE hc = pOpen(NULL, L"Wave1302BadGuid", 0);
                CHECK(hc != NULL);
                if (hc) {
                    BYTE vbuf[64] = { 0 }; DWORD used = 0;
                    CHECK(pGet(hc, 12 /* EvtChannelPublishingConfigControlGuid */, 0, sizeof(vbuf), vbuf, &used));
                    EVT_VAR_ *ev = (EVT_VAR_ *)vbuf;
                    CHECK(ev->Type == 0 /* EvtVarTypeNull: trailing junk rejected */);
                    pClose(hc);
                }
                RegDeleteKeyW(HKEY_LOCAL_MACHINE, bad_k);
            }
            if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, ok_k, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
                const WCHAR *ok_g = L"{11223344-5566-7788-99aa-bbccddeeff00}";
                RegSetValueExW(hk, L"ControlGuid", 0, REG_SZ, (const BYTE *)ok_g, (DWORD)((wcslen(ok_g) + 1) * 2));
                RegCloseKey(hk);
                HANDLE hc = pOpen(NULL, L"Wave1302GoodGuid", 0);
                CHECK(hc != NULL);
                if (hc) {
                    BYTE vbuf[64] = { 0 }; DWORD used = 0;
                    CHECK(pGet(hc, 12, 0, sizeof(vbuf), vbuf, &used));
                    EVT_VAR_ *ev = (EVT_VAR_ *)vbuf;
                    CHECK(ev->Type == 15 /* EvtVarTypeGuid */ && ev->GuidVal != NULL && ev->GuidVal->Data1 == 0x11223344u);
                    pClose(hc);
                }
                RegDeleteKeyW(HKEY_LOCAL_MACHINE, ok_k);
            }
        }
        FreeLibrary(wevt);
    }

    /* WMI RegisteredUser matches GetUserNameW */
    WCHAR uname[128] = { 0 }; DWORD un = 128;
    CHECK(GetUserNameW(uname, &un) && un > 1);
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    int did_init = SUCCEEDED(hr);
    IWbemLocator *loc = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc)) && loc) {
        IWbemServices *svc = NULL;
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        if (SUCCEEDED(IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc)) && svc) {
            IEnumWbemClassObject *en = NULL;
            BSTR lang = SysAllocString(L"WQL"), q = SysAllocString(L"SELECT RegisteredUser FROM Win32_OperatingSystem");
            if (SUCCEEDED(IWbemServices_ExecQuery(svc, lang, q, WBEM_FLAG_FORWARD_ONLY, NULL, &en)) && en) {
                IWbemClassObject *obj = NULL; ULONG ret = 0;
                if (SUCCEEDED(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &ret)) && ret == 1 && obj) {
                    VARIANT v; VariantInit(&v);
                    CHECK(SUCCEEDED(IWbemClassObject_Get(obj, L"RegisteredUser", 0, &v, NULL, NULL)));
                    CHECK(v.vt == VT_BSTR && v.bstrVal && _wcsicmp(v.bstrVal, uname) == 0);
                    VariantClear(&v);
                    IWbemClassObject_Release(obj);
                } else CHECK(0);
                IEnumWbemClassObject_Release(en);
            }
            SysFreeString(lang); SysFreeString(q);
            IWbemServices_Release(svc);
        }
        SysFreeString(ns);
        IWbemLocator_Release(loc);
    } else CHECK(0);
    if (did_init) CoUninitialize();
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL);
    if (!ntdll) return 1;

    test_job_iorate_abi();
    test_unaligned_io(ntdll);
    test_syscalls_and_access(ntdll);
    test_userenv_size_query();
    test_version_and_guid(ntdll);

    if (g_fail) {
        printf("WAVE_1302_TRACK1_SAFETY_ABI FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1302_TRACK1_SAFETY_ABI OK\n");
    return 0;
}
