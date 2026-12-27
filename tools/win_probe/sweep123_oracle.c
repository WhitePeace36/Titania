/*
 * sweep123_oracle.c - Sweep 123 Windows 11 26100 Leniency & Real-OSS Oracle (120 probes)
 *
 *   S123-NFP-01..60: NT File/ObjMgr, Proc/Thread/SysInfo, Registry, Pipes/Handles,
 *                    CmdLine/Path/FormatMsg/Version/Loader, Mapping/Locks/Sparse/FS.
 *   S123-CMS-01..60: Shell32/PIDLs/Shlwapi/Urlmon/Propsys, COM/OLE/Streams/Monikers/ROT,
 *                    SafeArray/Variant/BSTR, WinMM/MF, D3DCompiler/DbgHelp/ImageHlp/Crypt32,
 *                    EMF/FontData/Clipboard/Atoms.
 *
 * Strict C11 compatibility for BOTH MSVC VS 2026 (cl /std:c11) and MinGW GCC (-std=c11 -Wall -Wextra -Werror).
 */
#include "q1440.h"
#include <objbase.h>
#include <propidl.h>
#include <oleauto.h>

#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "uuid.lib")
#endif

/* ==== Common Constants & Helpers ==== */
#define S123_SENTINEL 0x12345678u

static const char *fmt_err(DWORD e, char buf[16])
{
    if (e == S123_SENTINEL || e == SEED) return "kept";
    snprintf(buf, 16, "%lu", (unsigned long)e);
    return buf;
}

static void **vtbl_of(void *obj) { return *(void ***)obj; }

static ULONG com_rel(void *obj)
{
    typedef ULONG (STDMETHODCALLTYPE *fn_t)(void *);
    return obj ? ((fn_t)vtbl_of(obj)[2])(obj) : 0;
}

static void init_ustr(UStr *u, const WCHAR *s)
{
    size_t len = s ? wcslen(s) : 0;
    u->Length = (USHORT)(len * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((len + 1) * sizeof(WCHAR));
    u->Buffer = (WCHAR *)s;
}

static void init_oa(OAttr *oa, HANDLE root, UStr *name, ULONG attrs)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->RootDirectory = root;
    oa->ObjectName = name;
    oa->Attributes = attrs;
}

static void pipe_name(WCHAR out[128], const WCHAR *tag)
{
    _snwprintf(out, 128, L"\\\\.\\pipe\\TitaniaS123_%lu_%ls",
               (unsigned long)GetCurrentProcessId(), tag);
    out[127] = 0;
}

static void reg_base_path(WCHAR out[128])
{
    _snwprintf(out, 128, L"Software\\TitaniaS123_%lu", (unsigned long)GetCurrentProcessId());
    out[127] = 0;
}

static int write_all_file(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD nw = 0;
    BOOL ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = len ? WriteFile(h, data, len, &nw, NULL) : TRUE;
    CloseHandle(h);
    return ok && nw == len;
}

static void w_to_ascii(const WCHAR *ws, char *dst, int cap)
{
    int i = 0;
    if (!ws) { dst[0] = 0; return; }
    while (ws[i] && i < cap - 1) {
        WCHAR c = ws[i];
        dst[i] = (c >= 0x20 && c < 0x7F && c != '\t' && c != '\r' && c != '\n') ? (char)c : '?';
        i++;
    }
    dst[i] = 0;
}

static void a_to_safe(const char *s, char *dst, int cap)
{
    int i = 0;
    if (!s) { dst[0] = 0; return; }
    while (s[i] && i < cap - 1) {
        unsigned char c = (unsigned char)s[i];
        dst[i] = (c >= 0x20 && c < 0x7F && c != '\t' && c != '\r' && c != '\n') ? (char)c : '?';
        i++;
    }
    dst[i] = 0;
}

/* ==== NT Function Pointer Typedefs ==== */
typedef NTS (NTAPI *fn_NtCreateFile)(HANDLE *, ACCESS_MASK, OAttr *, Iosb *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef NTS (NTAPI *fn_NtOpenFile)(HANDLE *, ACCESS_MASK, OAttr *, Iosb *, ULONG, ULONG);
typedef NTS (NTAPI *fn_NtSetInformationFile)(HANDLE, Iosb *, void *, ULONG, ULONG);
typedef NTS (NTAPI *fn_NtQueryInformationFile)(HANDLE, Iosb *, void *, ULONG, ULONG);
typedef NTS (NTAPI *fn_NtQueryAttributesFile)(OAttr *, void *);
typedef NTS (NTAPI *fn_NtQueryFullAttributesFile)(OAttr *, void *);
typedef NTS (NTAPI *fn_NtQueryInformationByName)(OAttr *, Iosb *, void *, ULONG, ULONG);
typedef NTS (NTAPI *fn_NtDeleteFile)(OAttr *);
typedef NTS (NTAPI *fn_NtQueryDirectoryFile)(HANDLE, HANDLE, void *, void *, Iosb *, void *, ULONG, ULONG, BOOLEAN, UStr *, BOOLEAN);
typedef NTS (NTAPI *fn_NtQueryDirectoryFileEx)(HANDLE, HANDLE, void *, void *, Iosb *, void *, ULONG, ULONG, ULONG, UStr *);
typedef NTS (NTAPI *fn_NtQueryVolumeInformationFile)(HANDLE, Iosb *, void *, ULONG, ULONG);
typedef BOOLEAN (NTAPI *fn_RtlIsNameInExpression)(UStr *, UStr *, BOOLEAN, WCHAR *);
typedef BOOLEAN (NTAPI *fn_RtlDoesNameContainWildCards)(UStr *);
typedef NTS (NTAPI *fn_NtQuerySystemInformation)(ULONG, void *, ULONG, ULONG *);
typedef NTS (NTAPI *fn_NtQueryInformationProcess)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTS (NTAPI *fn_NtQueryInformationThread)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTS (NTAPI *fn_NtSetInformationThread)(HANDLE, ULONG, void *, ULONG);
typedef NTS (NTAPI *fn_NtQueryObject)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTS (NTAPI *fn_NtSetInformationObject)(HANDLE, ULONG, void *, ULONG);
typedef NTS (NTAPI *fn_NtCompareObjects)(HANDLE, HANDLE);
typedef NTS (NTAPI *fn_NtCreateKey)(HANDLE *, ACCESS_MASK, OAttr *, ULONG, UStr *, ULONG, ULONG *);
typedef NTS (NTAPI *fn_NtOpenKey)(HANDLE *, ACCESS_MASK, OAttr *);
typedef NTS (NTAPI *fn_NtOpenKeyEx)(HANDLE *, ACCESS_MASK, OAttr *, ULONG);
typedef NTS (NTAPI *fn_NtDeleteKey)(HANDLE);
typedef NTS (NTAPI *fn_NtSetValueKey)(HANDLE, UStr *, ULONG, ULONG, void *, ULONG);
typedef NTS (NTAPI *fn_NtQueryValueKey)(HANDLE, UStr *, ULONG, void *, ULONG, ULONG *);
typedef NTS (NTAPI *fn_NtQueryKey)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTS (NTAPI *fn_NtEnumerateKey)(HANDLE, ULONG, ULONG, void *, ULONG, ULONG *);
typedef NTS (NTAPI *fn_NtEnumerateValueKey)(HANDLE, ULONG, ULONG, void *, ULONG, ULONG *);
typedef NTS (NTAPI *fn_NtLockFile)(HANDLE, HANDLE, void *, void *, Iosb *, LARGE_INTEGER *, LARGE_INTEGER *, ULONG, BOOLEAN, BOOLEAN);
typedef NTS (NTAPI *fn_NtUnlockFile)(HANDLE, Iosb *, LARGE_INTEGER *, LARGE_INTEGER *, ULONG);
typedef ULONG (NTAPI *fn_RtlDetermineDosPathNameType_U)(const WCHAR *);
typedef ULONG (NTAPI *fn_RtlIsDosDeviceName_U)(const WCHAR *);
typedef NTS (NTAPI *fn_RtlDosPathNameToNtPathName_U_WithStatus)(const WCHAR *, UStr *, WCHAR **, void *);
typedef void (NTAPI *fn_RtlFreeUnicodeString)(UStr *);
typedef NTS (NTAPI *fn_RtlGetFullPathName_UEx)(const WCHAR *, ULONG, WCHAR *, WCHAR **, ULONG *);

/* ==== NT Structs ==== */
typedef struct {
    LARGE_INTEGER CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    ULONG FileAttributes;
    ULONG Pad;
} S123_FILE_BASIC_INFO;

typedef struct {
    LARGE_INTEGER AllocationSize, EndOfFile;
    ULONG NumberOfLinks;
    BOOLEAN DeletePending, Directory;
    USHORT Pad;
} S123_FILE_STD_INFO;

typedef struct {
    LARGE_INTEGER CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    LARGE_INTEGER AllocationSize, EndOfFile;
    ULONG FileAttributes;
    ULONG Pad;
} S123_FILE_NET_OPEN_INFO;

typedef struct {
    ULONG NextEntryOffset;
    ULONG FileIndex;
    ULONG FileNameLength;
    WCHAR FileName[1];
} S123_FILE_NAMES_INFO;

typedef struct {
    BOOLEAN ReplaceIfExists;
    HANDLE RootDirectory;
    ULONG FileNameLength;
    WCHAR FileName[1];
} S123_FILE_RENAME_INFO;

typedef struct {
    ULONG DeviceType;
    ULONG Characteristics;
} S123_FS_DEV_INFO;

typedef struct {
    ULONG FileSystemAttributes;
    LONG MaximumComponentNameLength;
    ULONG FileSystemNameLength;
    WCHAR FileSystemName[1];
} S123_FS_ATTR_INFO;

typedef struct {
    NTS ExitStatus;
    void *PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} S123_PBI;

typedef struct {
    NTS ExitStatus;
    void *TebBaseAddress;
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
    ULONG_PTR AffinityMask;
    LONG Priority;
    LONG BasePriority;
} S123_TBI;

typedef struct {
    LARGE_INTEGER CreateTime, ExitTime, KernelTime, UserTime;
} S123_KUT;

typedef struct {
    ULONG DriveMap;
    BYTE DriveType[32];
} S123_DEV_MAP;

typedef struct {
    LARGE_INTEGER KernelTime, UserTime, CreateTime;
    ULONG WaitTime;
    void *StartAddress;
    HANDLE UniqueProcess, UniqueThread;
    LONG Priority, BasePriority;
    ULONG ContextSwitches, ThreadState, WaitReason, Reserved;
} S123_SYS_THREAD_INFO;

typedef struct {
    S123_SYS_THREAD_INFO ThreadInfo;
    void *StackBase, *StackLimit, *Win32StartAddress, *TebBase;
    ULONG_PTR Reserved2, Reserved3, Reserved4;
} S123_SYS_EXT_THREAD_INFO;

typedef struct {
    ULONG NextEntryOffset, NumberOfThreads;
    LONGLONG WorkingSetPrivateSize;
    ULONG HardFaultCount, NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LONGLONG CreateTime, UserTime, KernelTime;
    UStr ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId, InheritedFromUniqueProcessId;
    ULONG HandleCount, SessionId;
    ULONG_PTR UniqueProcessKey;
    SIZE_T VmCounters[12];
    ULONGLONG IoCounters[6];
} S123_SYS_PROC_INFO;

static DWORD WINAPI s123_ret42_worker(LPVOID lp)
{
    (void)lp;
    return 42;
}

/* ============================================================================
 * Group 1: nfp_ntfile (S123-NFP-01 .. S123-NFP-10)
 * ============================================================================ */
static void grp_nfp_ntfile(int arg)
{
    fn_NtCreateFile pNtCreateFile = (fn_NtCreateFile)GET(g_nt, "NtCreateFile");
    fn_NtOpenFile pNtOpenFile = (fn_NtOpenFile)GET(g_nt, "NtOpenFile");
    fn_NtSetInformationFile pNtSetInfo = (fn_NtSetInformationFile)GET(g_nt, "NtSetInformationFile");
    fn_NtQueryInformationFile pNtQueryInfo = (fn_NtQueryInformationFile)GET(g_nt, "NtQueryInformationFile");
    fn_NtQueryAttributesFile pNtQueryAttr = (fn_NtQueryAttributesFile)GET(g_nt, "NtQueryAttributesFile");
    fn_NtQueryFullAttributesFile pNtQueryFull = (fn_NtQueryFullAttributesFile)GET(g_nt, "NtQueryFullAttributesFile");
    fn_NtQueryInformationByName pNtQueryByName = (fn_NtQueryInformationByName)GET(g_nt, "NtQueryInformationByName");
    fn_NtDeleteFile pNtDeleteFile = (fn_NtDeleteFile)GET(g_nt, "NtDeleteFile");
    fn_NtQueryDirectoryFile pNtQueryDir = (fn_NtQueryDirectoryFile)GET(g_nt, "NtQueryDirectoryFile");
    fn_NtQueryDirectoryFileEx pNtQueryDirEx = (fn_NtQueryDirectoryFileEx)GET(g_nt, "NtQueryDirectoryFileEx");
    fn_NtQueryVolumeInformationFile pNtQueryVol = (fn_NtQueryVolumeInformationFile)GET(g_nt, "NtQueryVolumeInformationFile");
    fn_RtlIsNameInExpression pRtlInExpr = (fn_RtlIsNameInExpression)GET(g_nt, "RtlIsNameInExpression");
    fn_RtlIsNameInExpression pRtlInUnup = (fn_RtlIsNameInExpression)GET(g_nt, "RtlIsNameInUnUpcasedExpression");
    fn_RtlDoesNameContainWildCards pRtlWild = (fn_RtlDoesNameContainWildCards)GET(g_nt, "RtlDoesNameContainWildCards");
    (void)arg;

    if (CASE("S123-NFP-01.ntcreatefile_prefixes_dispositions")) {
        WCHAR dir[MAX_PATH], p1[MAX_PATH + 32], p2[MAX_PATH + 32], p3[MAX_PATH + 32], pdir[MAX_PATH + 32];
        UStr u1, u2, u3, ud, ur1, ur2;
        OAttr oa;
        Iosb io1 = { {0}, 0 }, io2 = { {0}, 0 }, io3 = { {0}, 0 }, ior = { {0}, 0 }, iod = { {0}, 0 };
        HANDLE h1 = NULL, h2 = NULL, h3 = NULL, hdir = NULL, hr = NULL;
        NTS st1 = -1, st_dup = -1, st2 = -1, st3 = -1, st_rel = -1, st_badrel = -1;
        DWORD nw = 0;
        path_in(dir, L"nt01");
        CreateDirectoryW(dir, NULL);
        _snwprintf(p1, MAX_PATH + 32, L"\\??\\%ls\\f1.txt", dir);
        _snwprintf(p2, MAX_PATH + 32, L"\\DosDevices\\%ls\\f1.txt", dir);
        _snwprintf(p3, MAX_PATH + 32, L"\\GLOBAL??\\%ls\\f1.txt", dir);
        _snwprintf(pdir, MAX_PATH + 32, L"\\??\\%ls", dir);
        init_ustr(&u1, p1); init_ustr(&u2, p2); init_ustr(&u3, p3); init_ustr(&ud, pdir);
        init_ustr(&ur1, L"f1.txt"); init_ustr(&ur2, L"\\f1.txt");

        init_oa(&oa, NULL, &u1, 0x40);
        st1 = pNtCreateFile(&h1, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &io1, NULL,
                            FILE_ATTRIBUTE_NORMAL, 7, 2 /* FILE_CREATE */, 0x20 /* SYNCHRONOUS_IO_NONALERT */, NULL, 0);
        if (st1 == 0 && h1) WriteFile(h1, "AB", 2, &nw, NULL);

        {
            HANDLE hd = NULL;
            Iosb iox = { {0}, 0 };
            st_dup = pNtCreateFile(&hd, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &iox, NULL,
                                   FILE_ATTRIBUTE_NORMAL, 7, 2, 0x20, NULL, 0);
            if (hd) CloseHandle(hd);
        }

        init_oa(&oa, NULL, &u2, 0x40);
        st2 = pNtOpenFile(&h2, FILE_READ_DATA | SYNCHRONIZE, &oa, &io2, 7, 0x20);
        if (h2) CloseHandle(h2);

        init_oa(&oa, NULL, &u3, 0x40);
        st3 = pNtCreateFile(&h3, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &io3, NULL,
                            0, 7, 5 /* FILE_OVERWRITE_IF */, 0x20, NULL, 0);
        if (h3) CloseHandle(h3);
        if (h1) CloseHandle(h1);

        init_oa(&oa, NULL, &ud, 0x40);
        if (pNtOpenFile(&hdir, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &iod, 7, 0x21 /* DIR|SYNC */) == 0 && hdir) {
            init_oa(&oa, hdir, &ur1, 0x40);
            st_rel = pNtOpenFile(&hr, FILE_READ_DATA | SYNCHRONIZE, &oa, &ior, 7, 0x20);
            if (hr) { CloseHandle(hr); hr = NULL; }
            init_oa(&oa, hdir, &ur2, 0x40);
            {
                Iosb iob = { {0}, 0 };
                st_badrel = pNtOpenFile(&hr, FILE_READ_DATA | SYNCHRONIZE, &oa, &iob, 7, 0x20);
                if (hr) CloseHandle(hr);
            }
            CloseHandle(hdir);
        }
        rmtree(dir);
        g_ret = 1; g_err = 0;
        ROW("c1=%08lX/%lu dup=%08lX dos=%08lX/%lu glb=%08lX/%lu rel=%08lX/%lu badrel=%08lX",
            (unsigned long)st1, (unsigned long)io1.Information,
            (unsigned long)st_dup,
            (unsigned long)st2, (unsigned long)io2.Information,
            (unsigned long)st3, (unsigned long)io3.Information,
            (unsigned long)st_rel, (unsigned long)ior.Information,
            (unsigned long)st_badrel);
    }

    if (CASE("S123-NFP-02.file_disposition_undelete_vs_delete_on_close")) {
        WCHAR f1[MAX_PATH], f2[MAX_PATH], f3[MAX_PATH], p2[MAX_PATH + 32];
        HANDLE h1, h2 = NULL, h3;
        Iosb io = { {0}, 0 };
        S123_FILE_STD_INFO si;
        BYTE d1 = 1, d0 = 0;
        NTS st_d1 = -1, st_u1 = -1, st_doc_u = -1, st_noacc = -1;
        int dp0 = -1, dp1 = -1, dp2 = -1, nl1 = -1, nl2 = -1, surv1 = -1;
        int dp_doc0 = -1, dp_doc1 = -1, surv2 = -1;
        path_in(f1, L"nt02_1.txt");
        path_in(f2, L"nt02_2.txt");
        path_in(f3, L"nt02_3.txt");
        write_all_file(f1, "A", 1);
        write_all_file(f3, "C", 1);

        h1 = CreateFileW(f1, DELETE | FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h1 != INVALID_HANDLE_VALUE) {
            memset(&si, 0, sizeof si);
            if (pNtQueryInfo(h1, &io, &si, sizeof si, 5) == 0) dp0 = si.DeletePending;
            st_d1 = pNtSetInfo(h1, &io, &d1, 1, 13);
            memset(&si, 0, sizeof si);
            if (pNtQueryInfo(h1, &io, &si, sizeof si, 5) == 0) { dp1 = si.DeletePending; nl1 = (int)si.NumberOfLinks; }
            st_u1 = pNtSetInfo(h1, &io, &d0, 1, 13);
            memset(&si, 0, sizeof si);
            if (pNtQueryInfo(h1, &io, &si, sizeof si, 5) == 0) { dp2 = si.DeletePending; nl2 = (int)si.NumberOfLinks; }
            CloseHandle(h1);
        }
        surv1 = (GetFileAttributesW(f1) != INVALID_FILE_ATTRIBUTES);
        DeleteFileW(f1);

        {
            UStr u2;
            OAttr oa;
            _snwprintf(p2, MAX_PATH + 32, L"\\??\\%ls", f2);
            init_ustr(&u2, p2);
            init_oa(&oa, NULL, &u2, 0x40);
            if (pNtCreateFile(&h2, GENERIC_READ | GENERIC_WRITE | DELETE | SYNCHRONIZE, &oa, &io, NULL,
                              FILE_ATTRIBUTE_NORMAL, 7, 5, 0x1020 /* FILE_DELETE_ON_CLOSE | SYNC */, NULL, 0) == 0 && h2) {
                memset(&si, 0, sizeof si);
                if (pNtQueryInfo(h2, &io, &si, sizeof si, 5) == 0) dp_doc0 = si.DeletePending;
                st_doc_u = pNtSetInfo(h2, &io, &d0, 1, 13);
                memset(&si, 0, sizeof si);
                if (pNtQueryInfo(h2, &io, &si, sizeof si, 5) == 0) dp_doc1 = si.DeletePending;
                CloseHandle(h2);
            }
        }
        surv2 = (GetFileAttributesW(f2) != INVALID_FILE_ATTRIBUTES);
        if (surv2) DeleteFileW(f2);

        h3 = CreateFileW(f3, FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h3 != INVALID_HANDLE_VALUE) {
            st_noacc = pNtSetInfo(h3, &io, &d1, 1, 13);
            CloseHandle(h3);
        }
        DeleteFileW(f3);
        g_ret = 1; g_err = 0;
        ROW("d=%08lX/%d/%d/%d u=%08lX/%d/%d/%d doc=%d/%08lX/%d/%d noacc=%08lX",
            (unsigned long)st_d1, dp0, dp1, nl1,
            (unsigned long)st_u1, dp2, nl2, surv1,
            dp_doc0, (unsigned long)st_doc_u, dp_doc1, surv2,
            (unsigned long)st_noacc);
    }

    if (CASE("S123-NFP-03.ntsetinfo_filebasic_freeze_unfreeze")) {
        WCHAR f[MAX_PATH];
        HANDLE h;
        Iosb io = { {0}, 0 };
        S123_FILE_BASIC_INFO bi, q;
        const LONGLONG PAST = 132223104000000000LL;
        DWORD nw = 0;
        NTS st_set = -1, st_m1 = -1, st_m2 = -1, st_m3 = -1, st_z = -1;
        int eq_past = 0, frozen = 0, unfrozen = 0, z_kept = 0;
        LONGLONG wt2 = 0;
        path_in(f, L"nt03.txt");
        h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE | FILE_WRITE_ATTRIBUTES, 7, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            WriteFile(h, "A", 1, &nw, NULL);
            memset(&bi, 0, sizeof bi);
            bi.LastWriteTime.QuadPart = PAST;
            st_set = pNtSetInfo(h, &io, &bi, sizeof bi, 4);
            memset(&q, 0, sizeof q);
            if (pNtQueryInfo(h, &io, &q, sizeof q, 4) == 0) eq_past = (q.LastWriteTime.QuadPart == PAST);

            memset(&bi, 0, sizeof bi);
            bi.LastWriteTime.QuadPart = -1LL;
            st_m1 = pNtSetInfo(h, &io, &bi, sizeof bi, 4);
            WriteFile(h, "B", 1, &nw, NULL);
            memset(&q, 0, sizeof q);
            if (pNtQueryInfo(h, &io, &q, sizeof q, 4) == 0) frozen = (q.LastWriteTime.QuadPart == PAST);

            memset(&bi, 0, sizeof bi);
            bi.LastWriteTime.QuadPart = -2LL;
            st_m2 = pNtSetInfo(h, &io, &bi, sizeof bi, 4);
            WriteFile(h, "C", 1, &nw, NULL);
            memset(&q, 0, sizeof q);
            if (pNtQueryInfo(h, &io, &q, sizeof q, 4) == 0) {
                wt2 = q.LastWriteTime.QuadPart;
                unfrozen = (wt2 > PAST);
            }

            memset(&bi, 0, sizeof bi);
            bi.LastWriteTime.QuadPart = -3LL;
            st_m3 = pNtSetInfo(h, &io, &bi, sizeof bi, 4);

            memset(&bi, 0, sizeof bi);
            st_z = pNtSetInfo(h, &io, &bi, sizeof bi, 4);
            memset(&q, 0, sizeof q);
            if (pNtQueryInfo(h, &io, &q, sizeof q, 4) == 0) z_kept = (q.LastWriteTime.QuadPart == wt2);
            CloseHandle(h);
        }
        DeleteFileW(f);
        g_ret = 1; g_err = 0;
        ROW("set=%08lX/%d m1=%08lX/%d m2=%08lX/%d m3=%08lX z=%08lX/%d",
            (unsigned long)st_set, eq_past,
            (unsigned long)st_m1, frozen,
            (unsigned long)st_m2, unfrozen,
            (unsigned long)st_m3,
            (unsigned long)st_z, z_kept);
    }

    if (CASE("S123-NFP-04.ntsetinfo_filerename_replace_self_root")) {
        WCHAR dir[MAX_PATH], fa[MAX_PATH], fb[MAX_PATH], fc[MAX_PATH];
        WCHAR ntb[MAX_PATH + 32], ntB[MAX_PATH + 32], pdir[MAX_PATH + 32];
        BYTE rbuf[1024];
        S123_FILE_RENAME_INFO *ri = (S123_FILE_RENAME_INFO *)rbuf;
        HANDLE ha, hdir = NULL;
        Iosb io = { {0}, 0 };
        NTS st_nr = -1, st_rp = -1, st_self0 = -1, st_case0 = -1, st_root = -1, st_odd = -1;
        int aa_ok = 0, c_ok = 0;
        path_in(dir, L"rn04");
        CreateDirectoryW(dir, NULL);
        _snwprintf(fa, MAX_PATH, L"%ls\\a.txt", dir);
        _snwprintf(fb, MAX_PATH, L"%ls\\b.txt", dir);
        _snwprintf(fc, MAX_PATH, L"%ls\\c.txt", dir);
        write_all_file(fa, "AA", 2);
        write_all_file(fb, "BB", 2);
        _snwprintf(ntb, MAX_PATH + 32, L"\\??\\%ls\\b.txt", dir);
        _snwprintf(ntB, MAX_PATH + 32, L"\\??\\%ls\\B.TXT", dir);
        _snwprintf(pdir, MAX_PATH + 32, L"\\??\\%ls", dir);

        ha = CreateFileW(fa, DELETE | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (ha != INVALID_HANDLE_VALUE) {
            size_t nb = wcslen(ntb) * sizeof(WCHAR);
            memset(rbuf, 0, sizeof rbuf);
            ri->ReplaceIfExists = 0;
            ri->RootDirectory = NULL;
            ri->FileNameLength = (ULONG)nb;
            memcpy(ri->FileName, ntb, nb);
            st_nr = pNtSetInfo(ha, &io, ri, (ULONG)(offsetof(S123_FILE_RENAME_INFO, FileName) + nb), 10);

            ri->ReplaceIfExists = 1;
            st_rp = pNtSetInfo(ha, &io, ri, (ULONG)(offsetof(S123_FILE_RENAME_INFO, FileName) + nb), 10);
            {
                HANDLE hr = CreateFileW(fb, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hr != INVALID_HANDLE_VALUE) {
                    char tmp[4] = {0};
                    DWORD nr = 0;
                    if (ReadFile(hr, tmp, 2, &nr, NULL) && nr == 2 && tmp[0] == 'A' && tmp[1] == 'A') aa_ok = 1;
                    CloseHandle(hr);
                }
            }

            ri->ReplaceIfExists = 0;
            st_self0 = pNtSetInfo(ha, &io, ri, (ULONG)(offsetof(S123_FILE_RENAME_INFO, FileName) + nb), 10);

            memcpy(ri->FileName, ntB, wcslen(ntB) * sizeof(WCHAR));
            ri->FileNameLength = (ULONG)(wcslen(ntB) * sizeof(WCHAR));
            st_case0 = pNtSetInfo(ha, &io, ri, (ULONG)(offsetof(S123_FILE_RENAME_INFO, FileName) + ri->FileNameLength), 10);

            {
                UStr ud;
                OAttr oa;
                init_ustr(&ud, pdir);
                init_oa(&oa, NULL, &ud, 0x40);
                if (pNtOpenFile(&hdir, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &io, 7, 0x21) == 0 && hdir) {
                    const WCHAR *rel = L"c.txt";
                    ULONG rlen = (ULONG)(wcslen(rel) * sizeof(WCHAR));
                    memset(rbuf, 0, sizeof rbuf);
                    ri->ReplaceIfExists = 0;
                    ri->RootDirectory = hdir;
                    ri->FileNameLength = rlen;
                    memcpy(ri->FileName, rel, rlen);
                    st_root = pNtSetInfo(ha, &io, ri, (ULONG)(offsetof(S123_FILE_RENAME_INFO, FileName) + rlen), 10);
                    c_ok = (GetFileAttributesW(fc) != INVALID_FILE_ATTRIBUTES);
                    CloseHandle(hdir);
                }
            }

            memset(rbuf, 0, sizeof rbuf);
            ri->ReplaceIfExists = 0;
            ri->RootDirectory = NULL;
            ri->FileNameLength = 3;
            memcpy(ri->FileName, L"x.t", 4);
            st_odd = pNtSetInfo(ha, &io, ri, (ULONG)(offsetof(S123_FILE_RENAME_INFO, FileName) + 4), 10);
            CloseHandle(ha);
        }
        rmtree(dir);
        g_ret = 1; g_err = 0;
        ROW("nr=%08lX rp=%08lX/%d self=%08lX case=%08lX root=%08lX/%d odd=%08lX",
            (unsigned long)st_nr, (unsigned long)st_rp, aa_ok,
            (unsigned long)st_self0, (unsigned long)st_case0,
            (unsigned long)st_root, c_ok, (unsigned long)st_odd);
    }

    if (CASE("S123-NFP-05.ntsetinfo_eof_alloc_position")) {
        WCHAR f[MAX_PATH];
        HANDLE h;
        Iosb io = { {0}, 0 };
        LARGE_INTEGER val;
        S123_FILE_STD_INFO si;
        DWORD nw = 0, nr = 0;
        NTS st_ext = -1, st_acut = -1, st_aup = -1, st_ne = -1, st_na = -1, st_p1 = -1, st_pn = -1;
        LONGLONG sz1 = -1, sz2 = -1, sz3 = -1;
        int z_ok = 0;
        char ch = '?';
        path_in(f, L"nt05.bin");
        h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            WriteFile(h, "ABCD", 4, &nw, NULL);
            val.QuadPart = 8192;
            st_ext = pNtSetInfo(h, &io, &val, sizeof val, 20 /* FileEndOfFileInformation */);
            if (pNtQueryInfo(h, &io, &si, sizeof si, 5) == 0) sz1 = si.EndOfFile.QuadPart;
            {
                BYTE zb[8] = {1,1,1,1,1,1,1,1};
                int i, all0 = 1;
                SetFilePointer(h, 4, NULL, FILE_BEGIN);
                if (ReadFile(h, zb, 8, &nr, NULL) && nr == 8) {
                    for (i = 0; i < 8; i++) if (zb[i] != 0) all0 = 0;
                    z_ok = all0;
                }
            }
            val.QuadPart = 2;
            st_acut = pNtSetInfo(h, &io, &val, sizeof val, 19 /* FileAllocationInformation */);
            if (pNtQueryInfo(h, &io, &si, sizeof si, 5) == 0) sz2 = si.EndOfFile.QuadPart;

            val.QuadPart = 16384;
            st_aup = pNtSetInfo(h, &io, &val, sizeof val, 19);
            if (pNtQueryInfo(h, &io, &si, sizeof si, 5) == 0) sz3 = si.EndOfFile.QuadPart;

            val.QuadPart = -1;
            st_ne = pNtSetInfo(h, &io, &val, sizeof val, 20);
            st_na = pNtSetInfo(h, &io, &val, sizeof val, 19);

            val.QuadPart = 1;
            st_p1 = pNtSetInfo(h, &io, &val, sizeof val, 14 /* FilePositionInformation */);
            ReadFile(h, &ch, 1, &nr, NULL);
            val.QuadPart = -1;
            st_pn = pNtSetInfo(h, &io, &val, sizeof val, 14);
            CloseHandle(h);
        }
        DeleteFileW(f);
        g_ret = 1; g_err = 0;
        ROW("ext=%08lX/%lld/%d acut=%08lX/%lld aup=%08lX/%lld neg=%08lX/%08lX pos=%08lX/%c/%08lX",
            (unsigned long)st_ext, (long long)sz1, z_ok,
            (unsigned long)st_acut, (long long)sz2,
            (unsigned long)st_aup, (long long)sz3,
            (unsigned long)st_ne, (unsigned long)st_na,
            (unsigned long)st_p1, (ch >= 0x20 && ch < 0x7F) ? ch : '?', (unsigned long)st_pn);
    }

    if (CASE("S123-NFP-06.ntqueryinfo_fileall_filename_overflow")) {
        WCHAR dir[MAX_PATH], f[MAX_PATH];
        HANDLE h;
        BYTE buf[1024];
        Iosb io2 = { {0}, 0 }, io4 = { {0}, 0 }, io8 = { {0}, 0 }, iof = { {0}, 0 };
        Iosb ia96 = { {0}, 0 }, ia104 = { {0}, 0 }, ib = { {0}, 0 }, is = { {0}, 0 };
        NTS st2 = -1, st4 = -1, st8 = -1, stf = -1, sa96 = -1, sa104 = -1, sb39 = -1, ss23 = -1;
        ULONG nl8 = 0, nl_full = 0;
        int p8_ok = 0, eq_f = 0, eof_ok = 0;
        path_in(dir, L"nt06");
        CreateDirectoryW(dir, NULL);
        _snwprintf(f, MAX_PATH, L"%ls\\abcdefghij.txt", dir);
        write_all_file(f, "12345", 5);
        h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            memset(buf, 0xCC, sizeof buf);
            st2 = pNtQueryInfo(h, &io2, buf, 2, 9);
            memset(buf, 0xCC, sizeof buf);
            st4 = pNtQueryInfo(h, &io4, buf, 4, 9);
            memset(buf, 0xCC, sizeof buf);
            st8 = pNtQueryInfo(h, &io8, buf, 8, 9);
            memcpy(&nl8, buf, 4);
            {
                WCHAR first2[2];
                memcpy(first2, buf + 4, 4);
                p8_ok = (first2[0] == L'\\' && first2[1] != 0xCCCC);
            }
            memset(buf, 0, sizeof buf);
            stf = pNtQueryInfo(h, &iof, buf, 512, 9);
            memcpy(&nl_full, buf, 4);
            eq_f = (iof.Information == (ULONG_PTR)(4 + nl_full) && nl8 == nl_full);

            memset(buf, 0, sizeof buf);
            sa96 = pNtQueryInfo(h, &ia96, buf, 96, 18);
            memset(buf, 0, sizeof buf);
            sa104 = pNtQueryInfo(h, &ia104, buf, 104, 18);
            {
                /* FileAllInformation: Basic(40) + Standard(24): EndOfFile at offset 40+8=48 */
                LONGLONG eof = 0;
                memcpy(&eof, buf + 48, 8);
                eof_ok = (eof == 5);
            }
            sb39 = pNtQueryInfo(h, &ib, buf, 39, 4);
            ss23 = pNtQueryInfo(h, &is, buf, 23, 5);
            CloseHandle(h);
        }
        rmtree(dir);
        g_ret = 1; g_err = 0;
        ROW("fn2=%08lX fn4=%08lX/%lu fn8=%08lX/%lu/%d/%d fnf=%08lX/%d all96=%08lX all104=%08lX/%lu/%d b39=%08lX s23=%08lX",
            (unsigned long)st2,
            (unsigned long)st4, (unsigned long)io4.Information,
            (unsigned long)st8, (unsigned long)io8.Information, nl8 > 0, p8_ok,
            (unsigned long)stf, eq_f,
            (unsigned long)sa96,
            (unsigned long)sa104, (unsigned long)ia104.Information, eof_ok,
            (unsigned long)sb39, (unsigned long)ss23);
    }

    if (CASE("S123-NFP-07.ntqueryattributes_byname_ntdeletefile")) {
        WCHAR dir[MAX_PATH], f[MAX_PATH];
        WCHAR pf[MAX_PATH + 32], pft[MAX_PATH + 32], pm[MAX_PATH + 32], pd[MAX_PATH + 32];
        UStr uf, uft, um, ud, uroot;
        OAttr oa;
        S123_FILE_BASIC_INFO bi;
        S123_FILE_NET_OPEN_INFO noi;
        BYTE statb[128];
        Iosb io68 = { {0}, 0 }, iosm = { {0}, 0 };
        NTS sqa = -1, sqatr = -1, sqam = -1, sqfa = -1, sqfad = -1;
        NTS sqbn68 = -1, sqbnsm = -1, sqadp = -1, sdel = -1, sdelm = -1, sdelr = -1;
        int a_ok = 0, eof5 = 0, deof0 = 0, gone = 0;
        path_in(dir, L"nt07");
        CreateDirectoryW(dir, NULL);
        _snwprintf(f, MAX_PATH, L"%ls\\f.txt", dir);
        write_all_file(f, "HELLO", 5);
        _snwprintf(pf, MAX_PATH + 32, L"\\??\\%ls", f);
        _snwprintf(pft, MAX_PATH + 32, L"\\??\\%ls\\", f);
        _snwprintf(pm, MAX_PATH + 32, L"\\??\\%ls\\nope", dir);
        _snwprintf(pd, MAX_PATH + 32, L"\\??\\%ls", dir);
        init_ustr(&uf, pf); init_ustr(&uft, pft); init_ustr(&um, pm); init_ustr(&ud, pd);
        init_ustr(&uroot, L"\\??\\C:\\");

        init_oa(&oa, NULL, &uf, 0x40);
        memset(&bi, 0, sizeof bi);
        sqa = pNtQueryAttr(&oa, &bi);
        a_ok = (bi.FileAttributes != 0);

        init_oa(&oa, NULL, &uft, 0x40);
        sqatr = pNtQueryAttr(&oa, &bi);
        init_oa(&oa, NULL, &um, 0x40);
        sqam = pNtQueryAttr(&oa, &bi);

        init_oa(&oa, NULL, &uf, 0x40);
        memset(&noi, 0, sizeof noi);
        sqfa = pNtQueryFull(&oa, &noi);
        eof5 = (noi.EndOfFile.QuadPart == 5);

        init_oa(&oa, NULL, &ud, 0x40);
        memset(&noi, 0, sizeof noi);
        sqfad = pNtQueryFull(&oa, &noi);
        deof0 = (noi.EndOfFile.QuadPart == 0);

        if (pNtQueryByName) {
            init_oa(&oa, NULL, &uf, 0x40);
            memset(statb, 0, sizeof statb);
            sqbn68 = pNtQueryByName(&oa, &io68, statb, 72, 68);
            sqbnsm = pNtQueryByName(&oa, &iosm, statb, 40, 68);
        }

        {
            HANDLE hd = CreateFileW(f, DELETE, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hd != INVALID_HANDLE_VALUE) {
                BYTE d1 = 1, d0 = 0;
                Iosb iod = { {0}, 0 };
                pNtSetInfo(hd, &iod, &d1, 1, 13);
                init_oa(&oa, NULL, &uf, 0x40);
                sqadp = pNtQueryAttr(&oa, &bi);
                pNtSetInfo(hd, &iod, &d0, 1, 13);
                CloseHandle(hd);
            }
        }

        init_oa(&oa, NULL, &uf, 0x40);
        sdel = pNtDeleteFile(&oa);
        gone = (GetFileAttributesW(f) == INVALID_FILE_ATTRIBUTES);
        init_oa(&oa, NULL, &um, 0x40);
        sdelm = pNtDeleteFile(&oa);
        init_oa(&oa, NULL, &uroot, 0x40);
        sdelr = pNtDeleteFile(&oa);
        rmtree(dir);
        g_ret = 1; g_err = 0;
        ROW("qa=%08lX/%d qatr=%08lX qam=%08lX qfa=%08lX/%d/%08lX/%d qbn=%08lX/%lu/%08lX dp=%08lX del=%08lX/%d/%08lX/%08lX",
            (unsigned long)sqa, a_ok, (unsigned long)sqatr, (unsigned long)sqam,
            (unsigned long)sqfa, eof5, (unsigned long)sqfad, deof0,
            (unsigned long)sqbn68, (unsigned long)io68.Information, (unsigned long)sqbnsm,
            (unsigned long)sqadp,
            (unsigned long)sdel, gone, (unsigned long)sdelm, (unsigned long)sdelr);
    }

    if (CASE("S123-NFP-08.ntquerydir_sticky_mask_dos_wildcards")) {
        WCHAR dir[MAX_PATH], f[MAX_PATH];
        HANDLE hd;
        BYTE buf[512];
        Iosb io = { {0}, 0 }, io_ovf = { {0}, 0 };
        UStr m_txt, m_log, m_star, m_lt, m_gt, m_qt;
        NTS st1 = -1, st2 = -1, st3 = -1, st_ovf = -1;
        int n1_a = 0, n3_a = 0, n3_b = 0;
        int c_star = 0, c_lt = 0, c_gt = 0, c_qt = 0;
        path_in(dir, L"qd08");
        CreateDirectoryW(dir, NULL);
        _snwprintf(f, MAX_PATH, L"%ls\\a.txt", dir); write_all_file(f, "1", 1);
        _snwprintf(f, MAX_PATH, L"%ls\\b.log", dir); write_all_file(f, "2", 1);
        _snwprintf(f, MAX_PATH, L"%ls\\noext", dir); write_all_file(f, "3", 1);
        init_ustr(&m_txt, L"*.txt");
        init_ustr(&m_log, L"*.log");
        init_ustr(&m_star, L"*.*");
        init_ustr(&m_lt, L"a<");
        init_ustr(&m_gt, L"a>txt");
        init_ustr(&m_qt, L"noext\"");

        hd = CreateFileW(dir, FILE_LIST_DIRECTORY | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (hd != INVALID_HANDLE_VALUE) {
            S123_FILE_NAMES_INFO *ni = (S123_FILE_NAMES_INFO *)buf;
            memset(buf, 0, sizeof buf);
            st1 = pNtQueryDir(hd, NULL, NULL, NULL, &io, buf, sizeof buf, 12, TRUE, &m_txt, FALSE);
            if (st1 == 0 && ni->FileNameLength == 10 && _wcsnicmp(ni->FileName, L"a.txt", 5) == 0) n1_a = 1;
            st2 = pNtQueryDir(hd, NULL, NULL, NULL, &io, buf, sizeof buf, 12, TRUE, NULL, FALSE);
            memset(buf, 0, sizeof buf);
            st3 = pNtQueryDir(hd, NULL, NULL, NULL, &io, buf, sizeof buf, 12, TRUE, &m_log, TRUE);
            if (st3 == 0) {
                if (ni->FileNameLength == 10 && _wcsnicmp(ni->FileName, L"a.txt", 5) == 0) n3_a = 1;
                if (ni->FileNameLength == 10 && _wcsnicmp(ni->FileName, L"b.log", 5) == 0) n3_b = 1;
            }
            CloseHandle(hd);
        }

        /* Count non-dot entries matching each wildcard on a fresh handle */
        {
            UStr *masks[4] = { &m_star, &m_lt, &m_gt, &m_qt };
            int *cnts[4] = { &c_star, &c_lt, &c_gt, &c_qt };
            int i;
            for (i = 0; i < 4; i++) {
                HANDLE h2 = CreateFileW(dir, FILE_LIST_DIRECTORY | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
                if (h2 != INVALID_HANDLE_VALUE) {
                    BOOLEAN first = TRUE;
                    int safety = 0;
                    while (safety++ < 32) {
                        S123_FILE_NAMES_INFO *ni = (S123_FILE_NAMES_INFO *)buf;
                        NTS st = pNtQueryDir(h2, NULL, NULL, NULL, &io, buf, sizeof buf, 12, TRUE, first ? masks[i] : NULL, FALSE);
                        first = FALSE;
                        if (st != 0) break;
                        if (!((ni->FileNameLength == 2 && ni->FileName[0] == L'.') ||
                              (ni->FileNameLength == 4 && ni->FileName[0] == L'.' && ni->FileName[1] == L'.')))
                            (*cnts[i])++;
                    }
                    CloseHandle(h2);
                }
            }
        }

        {
            HANDLE h6 = CreateFileW(dir, FILE_LIST_DIRECTORY | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
            if (h6 != INVALID_HANDLE_VALUE) {
                UStr m_ne;
                init_ustr(&m_ne, L"noext");
                st_ovf = pNtQueryDir(h6, NULL, NULL, NULL, &io_ovf, buf, 16, 12, TRUE, &m_ne, FALSE);
                CloseHandle(h6);
            }
        }
        rmtree(dir);
        g_ret = 1; g_err = 0;
        ROW("s1=%08lX/%d s2=%08lX rmask=%08lX/%d/%d w=%d/%d/%d/%d ovf=%08lX/%lu",
            (unsigned long)st1, n1_a, (unsigned long)st2,
            (unsigned long)st3, n3_a, n3_b,
            c_star, c_lt, c_gt, c_qt,
            (unsigned long)st_ovf, (unsigned long)io_ovf.Information);
    }

    if (CASE("S123-NFP-09.ntquerydirex_no_cursor_update_flags")) {
        WCHAR dir[MAX_PATH], f[MAX_PATH], n1[64] = {0}, n2[64] = {0}, n3[64] = {0};
        HANDLE hd, hf;
        BYTE buf[512];
        Iosb io = { {0}, 0 };
        NTS st1 = -1, st2 = -1, st3 = -1, st_bad = -1, st_reg = -1;
        int same12 = 0, diff23 = 0;
        path_in(dir, L"qdex");
        CreateDirectoryW(dir, NULL);
        _snwprintf(f, MAX_PATH, L"%ls\\a.txt", dir); write_all_file(f, "1", 1);
        _snwprintf(f, MAX_PATH, L"%ls\\b.txt", dir); write_all_file(f, "2", 1);
        _snwprintf(f, MAX_PATH, L"%ls\\c.txt", dir); write_all_file(f, "3", 1);

        hd = CreateFileW(dir, FILE_LIST_DIRECTORY | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (hd != INVALID_HANDLE_VALUE && pNtQueryDirEx) {
            S123_FILE_NAMES_INFO *ni = (S123_FILE_NAMES_INFO *)buf;
            memset(buf, 0, sizeof buf);
            st1 = pNtQueryDirEx(hd, NULL, NULL, NULL, &io, buf, sizeof buf, 12, 0x02 | 0x10, NULL);
            if (st1 == 0) {
                size_t ch = ni->FileNameLength / 2; if (ch > 63) ch = 63;
                memcpy(n1, ni->FileName, ch * 2); n1[ch] = 0;
            }
            memset(buf, 0, sizeof buf);
            st2 = pNtQueryDirEx(hd, NULL, NULL, NULL, &io, buf, sizeof buf, 12, 0x02, NULL);
            if (st2 == 0) {
                size_t ch = ni->FileNameLength / 2; if (ch > 63) ch = 63;
                memcpy(n2, ni->FileName, ch * 2); n2[ch] = 0;
            }
            memset(buf, 0, sizeof buf);
            st3 = pNtQueryDirEx(hd, NULL, NULL, NULL, &io, buf, sizeof buf, 12, 0x02, NULL);
            if (st3 == 0) {
                size_t ch = ni->FileNameLength / 2; if (ch > 63) ch = 63;
                memcpy(n3, ni->FileName, ch * 2); n3[ch] = 0;
            }
            same12 = (st1 == 0 && st2 == 0 && wcscmp(n1, n2) == 0);
            diff23 = (st2 == 0 && st3 == 0 && wcscmp(n2, n3) != 0);
            st_bad = pNtQueryDirEx(hd, NULL, NULL, NULL, &io, buf, sizeof buf, 12, 0x80000000u, NULL);
            CloseHandle(hd);
        }
        _snwprintf(f, MAX_PATH, L"%ls\\a.txt", dir);
        hf = CreateFileW(f, FILE_READ_DATA | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            st_reg = pNtQueryDir(hf, NULL, NULL, NULL, &io, buf, sizeof buf, 12, TRUE, NULL, FALSE);
            CloseHandle(hf);
        }
        rmtree(dir);
        g_ret = 1; g_err = 0;
        ROW("ncu=%08lX/%08lX/%d/%08lX/%d badfl=%08lX regf=%08lX",
            (unsigned long)st1, (unsigned long)st2, same12,
            (unsigned long)st3, diff23,
            (unsigned long)st_bad, (unsigned long)st_reg);
    }

    if (CASE("S123-NFP-10.rtlisnameinexpression_and_volume_info")) {
        UStr e_up, e_lo, n_lo, n_up, n_cs, w1, w2, w3, w4;
        int r_up = -1, r_lo = -1, r_unup = -1, r_cs1 = -1, r_cs0 = -1;
        int wc1 = -1, wc2 = -1, wc3 = -1, wc4 = -1;
        WCHAR f[MAX_PATH];
        HANDLE hf, ar = NULL, aw = NULL;
        Iosb io = { {0}, 0 }, io14 = { {0}, 0 };
        S123_FS_DEV_INFO df = {0, 0}, dp = {0, 0};
        BYTE vbuf[128];
        NTS st_att14 = -1, st_att = -1, st_v16 = -1, st_vol = -1;
        int is_ntfs = 0;
        init_ustr(&e_up, L"FOO*.TXT");
        init_ustr(&e_lo, L"foo*.txt");
        init_ustr(&n_lo, L"foobar.txt");
        init_ustr(&n_up, L"FOOBAR.TXT");
        init_ustr(&n_cs, L"foo.txt");
        if (pRtlInExpr) {
            r_up = pRtlInExpr(&e_up, &n_lo, TRUE, NULL) != 0;
            r_lo = pRtlInExpr(&e_lo, &n_up, TRUE, NULL) != 0;
            r_cs1 = pRtlInExpr(&e_lo, &n_cs, FALSE, NULL) != 0;
            r_cs0 = pRtlInExpr(&e_lo, &n_up, FALSE, NULL) != 0;
        }
        if (pRtlInUnup) r_unup = pRtlInUnup(&e_lo, &n_up, TRUE, NULL) != 0;
        init_ustr(&w1, L"a*b"); init_ustr(&w2, L"a<b"); init_ustr(&w3, L"a\"b"); init_ustr(&w4, L"abc");
        if (pRtlWild) {
            wc1 = pRtlWild(&w1) != 0; wc2 = pRtlWild(&w2) != 0;
            wc3 = pRtlWild(&w3) != 0; wc4 = pRtlWild(&w4) != 0;
        }
        path_in(f, L"nt10.txt");
        write_all_file(f, "X", 1);
        hf = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            pNtQueryVol(hf, &io, &df, sizeof df, 4);
            st_att14 = pNtQueryVol(hf, &io14, vbuf, 14, 5);
            memset(vbuf, 0, sizeof vbuf);
            st_att = pNtQueryVol(hf, &io, vbuf, sizeof vbuf, 5);
            if (st_att == 0) {
                S123_FS_ATTR_INFO *fa = (S123_FS_ATTR_INFO *)vbuf;
                is_ntfs = (fa->FileSystemNameLength == 8 && _wcsnicmp(fa->FileSystemName, L"NTFS", 4) == 0);
            }
            st_v16 = pNtQueryVol(hf, &io, vbuf, 16, 1);
            st_vol = pNtQueryVol(hf, &io, vbuf, sizeof vbuf, 1);
            CloseHandle(hf);
        }
        if (CreatePipe(&ar, &aw, NULL, 0)) {
            pNtQueryVol(ar, &io, &dp, sizeof dp, 4);
            CloseHandle(ar); CloseHandle(aw);
        }
        DeleteFileW(f);
        g_ret = 1; g_err = 0;
        ROW("expr=%d/%d/%d/%d/%d wc=%d%d%d%d dev=%lu/%lu fsa=%08lX/%lu/%08lX/%d fsv=%08lX/%08lX",
            r_up, r_lo, r_unup, r_cs1, r_cs0,
            wc1, wc2, wc3, wc4,
            (unsigned long)df.DeviceType, (unsigned long)dp.DeviceType,
            (unsigned long)st_att14, (unsigned long)io14.Information, (unsigned long)st_att, is_ntfs,
            (unsigned long)st_v16, (unsigned long)st_vol);
    }
}

/* ============================================================================
 * Group 2: nfp_proc (S123-NFP-11 .. S123-NFP-20)
 * ============================================================================ */
static void grp_nfp_proc(int arg)
{
    fn_NtQuerySystemInformation pNtQSI = (fn_NtQuerySystemInformation)GET(g_nt, "NtQuerySystemInformation");
    fn_NtQueryInformationProcess pNtQIP = (fn_NtQueryInformationProcess)GET(g_nt, "NtQueryInformationProcess");
    fn_NtQueryInformationThread pNtQIT = (fn_NtQueryInformationThread)GET(g_nt, "NtQueryInformationThread");
    fn_NtSetInformationThread pNtSIT = (fn_NtSetInformationThread)GET(g_nt, "NtSetInformationThread");
    fn_NtQueryObject pNtQO = (fn_NtQueryObject)GET(g_nt, "NtQueryObject");
    fn_NtSetInformationObject pNtSIO = (fn_NtSetInformationObject)GET(g_nt, "NtSetInformationObject");
    (void)arg;

    if (CASE("S123-NFP-11.ntqsi_0byte_undersized_matrix")) {
        ULONG cls[7] = { 0, 1, 2, 3, 5, 8, 35 };
        NTS st0[7], st4[7];
        ULONG rl0[7], rl4[7];
        BYTE b4[4] = {0};
        ULONG ci[2] = {0, 0}, rl103 = 0;
        NTS st103_0, st103_8, st103_4;
        int i;
        for (i = 0; i < 7; i++) {
            rl0[i] = 0; rl4[i] = 0;
            st0[i] = pNtQSI(cls[i], NULL, 0, &rl0[i]);
            st4[i] = pNtQSI(cls[i], b4, 4, &rl4[i]);
        }
        st103_0 = pNtQSI(103, ci, sizeof ci, &rl103);
        ci[0] = 8; ci[1] = 0;
        st103_8 = pNtQSI(103, ci, sizeof ci, &rl103);
        st103_4 = pNtQSI(103, ci, 4, &rl103);
        g_ret = 1; g_err = 0;
        ROW("c0=%08lX/%lu/%08lX c1=%08lX/%08lX c2=%08lX/%08lX c3=%08lX/%08lX c5=%08lX/%d/%08lX c8=%08lX/%08lX c35=%08lX/%lu/%08lX c103=%08lX/%08lX/%08lX",
            (unsigned long)st0[0], (unsigned long)rl0[0], (unsigned long)st4[0],
            (unsigned long)st0[1], (unsigned long)st4[1],
            (unsigned long)st0[2], (unsigned long)st4[2],
            (unsigned long)st0[3], (unsigned long)st4[3],
            (unsigned long)st0[4], rl0[4] > 0, (unsigned long)st4[4],
            (unsigned long)st0[5], (unsigned long)st4[5],
            (unsigned long)st0[6], (unsigned long)rl0[6], (unsigned long)st4[6],
            (unsigned long)st103_0, (unsigned long)st103_8, (unsigned long)st103_4);
    }

    if (CASE("S123-NFP-12.ntqsi_sysproc_and_extended_self_walk")) {
        ULONG cap = 262144, rl = 0;
        BYTE *buf = NULL;
        NTS st5 = -1, st57 = -1;
        int first_idle = 0, found5 = 0, nthr_ok = 0, img_ok = 0, hcnt_ok = 0;
        int found57 = 0, teb_ok = 0, w32s_ok = 0;
        DWORD mypid = GetCurrentProcessId(), mytid = GetCurrentThreadId();
        int tries;
        for (tries = 0; tries < 6; tries++) {
            buf = (BYTE *)malloc(cap);
            if (!buf) break;
            st5 = pNtQSI(5, buf, cap, &rl);
            if (st5 == (NTS)0xC0000004) {
                free(buf); buf = NULL;
                cap = (rl > cap ? rl : cap * 2) + 65536;
                continue;
            }
            break;
        }
        if (st5 == 0 && buf) {
            BYTE *cur = buf;
            S123_SYS_PROC_INFO *p = (S123_SYS_PROC_INFO *)cur;
            first_idle = (p->UniqueProcessId == NULL);
            for (;;) {
                p = (S123_SYS_PROC_INFO *)cur;
                if ((DWORD)(ULONG_PTR)p->UniqueProcessId == mypid) {
                    found5 = 1;
                    nthr_ok = (p->NumberOfThreads >= 1);
                    img_ok = (p->ImageName.Length > 0 && p->ImageName.Buffer != NULL);
                    hcnt_ok = (p->HandleCount > 0);
                    break;
                }
                if (p->NextEntryOffset == 0) break;
                cur += p->NextEntryOffset;
            }
        }
        free(buf); buf = NULL;

        cap = 262144;
        for (tries = 0; tries < 6; tries++) {
            buf = (BYTE *)malloc(cap);
            if (!buf) break;
            st57 = pNtQSI(57, buf, cap, &rl);
            if (st57 == (NTS)0xC0000004) {
                free(buf); buf = NULL;
                cap = (rl > cap ? rl : cap * 2) + 65536;
                continue;
            }
            break;
        }
        if (st57 == 0 && buf) {
            BYTE *cur = buf;
            for (;;) {
                S123_SYS_PROC_INFO *p = (S123_SYS_PROC_INFO *)cur;
                if ((DWORD)(ULONG_PTR)p->UniqueProcessId == mypid) {
                    S123_SYS_EXT_THREAD_INFO *th = (S123_SYS_EXT_THREAD_INFO *)(cur + sizeof(S123_SYS_PROC_INFO));
                    ULONG t;
                    found57 = 1;
                    for (t = 0; t < p->NumberOfThreads; t++) {
                        if ((DWORD)(ULONG_PTR)th[t].ThreadInfo.UniqueThread == mytid) {
                            teb_ok = (th[t].TebBase != NULL);
                            w32s_ok = (th[t].Win32StartAddress != NULL);
                            break;
                        }
                    }
                    break;
                }
                if (p->NextEntryOffset == 0) break;
                cur += p->NextEntryOffset;
            }
        }
        free(buf);
        g_ret = 1; g_err = 0;
        ROW("c5=%08lX/%d/%d/%d/%d/%d c57=%08lX/%d/%d/%d",
            (unsigned long)st5, first_idle, found5, nthr_ok, img_ok, hcnt_ok,
            (unsigned long)st57, found57, teb_ok, w32s_ok);
    }

    if (CASE("S123-NFP-13.ntqip_fixed_size_matrix")) {
        HANDLE self = GetCurrentProcess();
        BYTE tmp[128];
        S123_PBI pbi;
        ULONG_PTR dport = 99, wow = 0;
        ULONG dflags = 0, ses = 0, hem = 0, rl0 = 0, rl = 0;
        NTS s0_0, ssm_0, slg_0, sok_0, s0_7, sok_7, sok_26, sok_31, sok_24, sok_12;
        int pid_ok = 0, dp0 = 0, wow_ok = 0, df1 = 0;
        s0_0 = pNtQIP(self, 0, NULL, 0, &rl0);
        ssm_0 = pNtQIP(self, 0, tmp, (ULONG)(sizeof(pbi) - 1), &rl);
        slg_0 = pNtQIP(self, 0, tmp, (ULONG)(sizeof(pbi) + 4), &rl);
        memset(&pbi, 0, sizeof pbi);
        sok_0 = pNtQIP(self, 0, &pbi, sizeof pbi, &rl);
        pid_ok = (pbi.UniqueProcessId == GetCurrentProcessId() && pbi.PebBaseAddress != NULL);

        s0_7 = pNtQIP(self, 7, NULL, 0, &rl);
        sok_7 = pNtQIP(self, 7, &dport, sizeof dport, &rl);
        dp0 = (dport == 0);
        sok_26 = pNtQIP(self, 26, &wow, sizeof wow, &rl);
        wow_ok = (sizeof(void *) == 4) ? (wow != 0) : (wow == 0);
        sok_31 = pNtQIP(self, 31, &dflags, 4, &rl);
        df1 = (dflags == 1);
        sok_24 = pNtQIP(self, 24, &ses, 4, &rl);
        sok_12 = pNtQIP(self, 12, &hem, 4, &rl);
        g_ret = 1; g_err = 0;
        ROW("pbi=%08lX/%08lX/%08lX/%08lX/%lu/%d dp=%08lX/%08lX/%d wow=%08lX/%d df=%08lX/%d ses=%08lX hem=%08lX",
            (unsigned long)s0_0, (unsigned long)ssm_0, (unsigned long)slg_0, (unsigned long)sok_0, (unsigned long)rl0, pid_ok,
            (unsigned long)s0_7, (unsigned long)sok_7, dp0,
            (unsigned long)sok_26, wow_ok,
            (unsigned long)sok_31, df1,
            (unsigned long)sok_24, (unsigned long)sok_12);
    }

    if (CASE("S123-NFP-14.ntqip_string_classes_27_43_60")) {
        HANDLE self = GetCurrentProcess();
        ULONG cls[3] = { 27, 43, 60 };
        NTS st0[3], sth[3], stm2[3], stok[3];
        int gap[3] = {-1, -1, -1}, nt[3] = {0, 0, 0};
        BYTE buf[4096];
        int i;
        for (i = 0; i < 3; i++) {
            ULONG rl0 = 0, rlh = 0, rlm = 0, rlo = 0;
            st0[i] = pNtQIP(self, cls[i], NULL, 0, &rl0);
            sth[i] = pNtQIP(self, cls[i], buf, sizeof(UStr), &rlh);
            stm2[i] = (rl0 >= 2) ? pNtQIP(self, cls[i], buf, rl0 - 2, &rlm) : (NTS)-1;
            memset(buf, 0xCC, sizeof buf);
            stok[i] = (rl0 > 0 && rl0 <= sizeof buf) ? pNtQIP(self, cls[i], buf, rl0, &rlo) : (NTS)-1;
            if (stok[i] == 0) {
                UStr *us = (UStr *)buf;
                gap[i] = (int)us->MaximumLength - (int)us->Length;
                if (us->Buffer && us->MaximumLength >= us->Length + 2)
                    nt[i] = (us->Buffer[us->Length / 2] == 0);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("c27=%08lX/%08lX/%08lX/%08lX/%d/%d c43=%08lX/%08lX/%08lX/%08lX/%d/%d c60=%08lX/%08lX/%08lX/%08lX/%d/%d",
            (unsigned long)st0[0], (unsigned long)sth[0], (unsigned long)stm2[0], (unsigned long)stok[0], gap[0], nt[0],
            (unsigned long)st0[1], (unsigned long)sth[1], (unsigned long)stm2[1], (unsigned long)stok[1], gap[1], nt[1],
            (unsigned long)st0[2], (unsigned long)sth[2], (unsigned long)stm2[2], (unsigned long)stok[2], gap[2], nt[2]);
    }

    if (CASE("S123-NFP-15.process_handle_count_times_devmap")) {
        HANDLE self = GetCurrentProcess();
        DWORD c1 = 0, c2 = 0, c3 = 0;
        HANDLE e1 = CreateEventW(NULL, FALSE, FALSE, NULL);
        HANDLE e2 = CreateEventW(NULL, FALSE, FALSE, NULL);
        ULONG u4 = 0, u8[2] = { 0xAAAAAAAAu, 0xBBBBBBBBu }, rl4 = 0, rl8 = 0, rl12 = 0, rlt = 0, rldm = 0;
        BYTE b12[12] = {0};
        S123_KUT kut;
        S123_DEV_MAP dm;
        NTS st4, st8, st12, stt, stdm;
        int dup_ok, ddn_ok, u8_chg, u8_eq0;
        GetProcessHandleCount(self, &c1);
        {
            HANDLE e3 = CreateEventW(NULL, FALSE, FALSE, NULL);
            HANDLE e4 = CreateEventW(NULL, FALSE, FALSE, NULL);
            GetProcessHandleCount(self, &c2);
            CloseHandle(e3); CloseHandle(e4);
            GetProcessHandleCount(self, &c3);
        }
        CloseHandle(e1); CloseHandle(e2);
        dup_ok = (c2 >= c1 + 2);
        ddn_ok = (c3 < c2);

        st4 = pNtQIP(self, 20, &u4, 4, &rl4);
        st8 = pNtQIP(self, 20, u8, 8, &rl8);
        u8_chg = (u8[1] != 0xBBBBBBBBu);
        u8_eq0 = (u8[1] == u8[0]);
        st12 = pNtQIP(self, 20, b12, 12, &rl12);

        memset(&kut, 0, sizeof kut);
        stt = pNtQIP(self, 4, &kut, sizeof kut, &rlt);
        memset(&dm, 0, sizeof dm);
        stdm = pNtQIP(self, 23, &dm, sizeof dm, &rldm);
        g_ret = 1; g_err = 0;
        ROW("gphc=%d/%d c20_4=%08lX/%lu c20_8=%08lX/%lu/%d/%d c20_12=%08lX pt=%08lX/%d/%d dm=%08lX/%lu/%d",
            dup_ok, ddn_ok,
            (unsigned long)st4, (unsigned long)rl4,
            (unsigned long)st8, (unsigned long)rl8, u8_chg, u8_eq0,
            (unsigned long)st12,
            (unsigned long)stt, kut.CreateTime.QuadPart > 0, kut.ExitTime.QuadPart == 0,
            (unsigned long)stdm, (unsigned long)rldm, (dm.DriveMap & (1u << 2)) != 0);
    }

    if (CASE("S123-NFP-16.queryfullprocessimagename_and_k32get")) {
        typedef DWORD (WINAPI *fn_K32GPIFNW)(HANDLE, LPWSTR, DWORD);
        fn_K32GPIFNW pK32 = (fn_K32GPIFNW)GET(g_k32, "K32GetProcessImageFileNameW");
        HANDLE self = GetCurrentProcess();
        WCHAR buf[512];
        DWORD sz, e2, en0, en10, esm, ek0 = 0, ek5 = 0, ekex = 0;
        BOOL ok0, ok1, ok2, okn0, okn10, oksm;
        int has_drv = 0, is_dev = 0, sz_sm_unch = 0, k_dev = 0, k5_tr = 0;
        DWORD kn = 0, k0 = 0, k5 = 0, kex = 0;

        sz = 512; ok0 = QueryFullProcessImageNameW(self, 0, buf, &sz);
        has_drv = (ok0 && sz >= 3 && buf[1] == L':');
        sz = 512; ok1 = QueryFullProcessImageNameW(self, PROCESS_NAME_NATIVE, buf, &sz);
        is_dev = (ok1 && _wcsnicmp(buf, L"\\Device\\", 8) == 0);

        SetLastError(S123_SENTINEL); sz = 512; ok2 = QueryFullProcessImageNameW(self, 2, buf, &sz); e2 = GetLastError();
        SetLastError(S123_SENTINEL); sz = 0; okn0 = QueryFullProcessImageNameW(self, 0, NULL, &sz); en0 = GetLastError();
        SetLastError(S123_SENTINEL); sz = 10; okn10 = QueryFullProcessImageNameW(self, 0, NULL, &sz); en10 = GetLastError();
        SetLastError(S123_SENTINEL); sz = 4; oksm = QueryFullProcessImageNameW(self, 0, buf, &sz); esm = GetLastError();
        sz_sm_unch = (sz == 4);

        if (pK32) {
            memset(buf, 0, sizeof buf);
            kn = pK32(self, buf, 512);
            k_dev = (kn > 8 && _wcsnicmp(buf, L"\\Device\\", 8) == 0);
            SetLastError(S123_SENTINEL); k0 = pK32(self, buf, 0); ek0 = GetLastError();
            memset(buf, 0xCC, 32);
            SetLastError(S123_SENTINEL); k5 = pK32(self, buf, 5); ek5 = GetLastError();
            k5_tr = (k5 == 4 && buf[4] == 0);
            SetLastError(S123_SENTINEL); kex = (kn > 0) ? pK32(self, buf, kn) : 0; ekex = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("q0=%d/%d q1=%d/%d q2=%d/%lu qn=%d/%lu/%d/%lu qsm=%d/%lu/%d k=%d/%d k0=%lu/%lu k5=%lu/%lu/%d kex=%d/%lu",
            ok0 != 0, has_drv, ok1 != 0, is_dev,
            ok2 != 0, (unsigned long)e2,
            okn0 != 0, (unsigned long)en0, okn10 != 0, (unsigned long)en10,
            oksm != 0, (unsigned long)esm, sz_sm_unch,
            kn > 0, k_dev,
            (unsigned long)k0, (unsigned long)ek0,
            (unsigned long)k5, (unsigned long)ek5, k5_tr,
            (kex == kn - 1 || kex == kn), (unsigned long)ekex);
    }

    if (CASE("S123-NFP-17.ntqit_classes_live_and_exited_worker")) {
        HANDLE cur = GetCurrentThread();
        S123_TBI tbi, tbi_ex;
        BYTE tmp[64];
        void *sa = NULL, *sa_w = NULL;
        BYTE hid = 9;
        ULONG term0 = 9, term1 = 9, sc0 = 9, sc_susp = 9, rl = 0;
        S123_KUT kut;
        NTS s0_0, ssm_0, sok_0, st9, st17, st20, st35;
        HANDLE th;
        DWORD exit_st = 0;
        int sa_match = 0, et_gt0 = 0;

        s0_0 = pNtQIT(cur, 0, NULL, 0, &rl);
        ssm_0 = pNtQIT(cur, 0, tmp, (ULONG)(sizeof(tbi) - 1), &rl);
        memset(&tbi, 0, sizeof tbi);
        sok_0 = pNtQIT(cur, 0, &tbi, sizeof tbi, &rl);
        st9 = pNtQIT(cur, 9, &sa, sizeof sa, &rl);
        st17 = pNtQIT(cur, 17, &hid, 1, &rl);
        st20 = pNtQIT(cur, 20, &term0, 4, &rl);
        st35 = pNtQIT(cur, 35, &sc0, 4, &rl);

        th = CreateThread(NULL, 0, s123_ret42_worker, NULL, CREATE_SUSPENDED, NULL);
        if (th) {
            pNtQIT(th, 35, &sc_susp, 4, &rl);
            if (pNtQIT(th, 9, &sa_w, sizeof sa_w, &rl) == 0)
                sa_match = (sa_w == (void *)(ULONG_PTR)s123_ret42_worker);
            ResumeThread(th);
            WaitForSingleObject(th, 500);
            pNtQIT(th, 20, &term1, 4, &rl);
            memset(&tbi_ex, 0, sizeof tbi_ex);
            if (pNtQIT(th, 0, &tbi_ex, sizeof tbi_ex, &rl) == 0) exit_st = (DWORD)tbi_ex.ExitStatus;
            memset(&kut, 0, sizeof kut);
            if (pNtQIT(th, 1, &kut, sizeof kut, &rl) == 0) et_gt0 = (kut.ExitTime.QuadPart > 0);
            CloseHandle(th);
        }
        g_ret = 1; g_err = 0;
        ROW("tbi=%08lX/%08lX/%08lX/%d/%d/%d s9=%08lX/%d s17=%08lX/%u s20=%08lX/%lu/%lu s35=%08lX/%lu/%lu ex=%lu/%d",
            (unsigned long)s0_0, (unsigned long)ssm_0, (unsigned long)sok_0,
            tbi.TebBaseAddress != NULL,
            (DWORD)(ULONG_PTR)tbi.UniqueThread == GetCurrentThreadId(),
            tbi.ExitStatus == (NTS)0x103,
            (unsigned long)st9, sa_match,
            (unsigned long)st17, (unsigned)hid,
            (unsigned long)st20, (unsigned long)term0, (unsigned long)term1,
            (unsigned long)st35, (unsigned long)sc0, (unsigned long)sc_susp,
            (unsigned long)exit_st, et_gt0);
    }

    if (CASE("S123-NFP-18.ntsit_zerotls_priority_ideal_startaddr")) {
        HANDLE cur = GetCurrentThread();
        DWORD idx = TlsAlloc();
        NTS st10 = -1, st_bp_bad, st_bp_ok, st_pp0, st_pp6, st_ip, st9_l;
        int zeroed = 0;
        LONG bp;
        ULONG pp, ip = MAXIMUM_PROCESSORS;
        BYTE one = 0;
        if (idx != TLS_OUT_OF_INDEXES) {
            TlsSetValue(idx, (void *)(ULONG_PTR)0x1234);
            st10 = pNtSIT(cur, 10, &idx, sizeof idx);
            zeroed = (TlsGetValue(idx) == NULL);
            TlsFree(idx);
        }
        bp = 3; st_bp_bad = pNtSIT(cur, 3, &bp, sizeof bp);
        bp = 0; st_bp_ok = pNtSIT(cur, 3, &bp, sizeof bp);
        pp = 0; st_pp0 = pNtSIT(cur, 24, &pp, sizeof pp);
        pp = 6; st_pp6 = pNtSIT(cur, 24, &pp, sizeof pp);
        st_ip = pNtSIT(cur, 13, &ip, sizeof ip);
        st9_l = pNtSIT(cur, 9, &one, 1);
        g_ret = 1; g_err = 0;
        ROW("ztls=%08lX/%d bp=%08lX/%08lX pp=%08lX/%08lX ip=%d s9l=%08lX",
            (unsigned long)st10, zeroed,
            (unsigned long)st_bp_bad, (unsigned long)st_bp_ok,
            (unsigned long)st_pp0, (unsigned long)st_pp6,
            st_ip >= 0, (unsigned long)st9_l);
    }

    if (CASE("S123-NFP-19.thread_description_and_cls38")) {
        typedef HRESULT (WINAPI *fn_STD)(HANDLE, PCWSTR);
        typedef HRESULT (WINAPI *fn_GTD)(HANDLE, PWSTR *);
        HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
        fn_STD pSTD = kb ? (fn_STD)GET(kb, "SetThreadDescription") : NULL;
        fn_GTD pGTD = kb ? (fn_GTD)GET(kb, "GetThreadDescription") : NULL;
        HANDLE cur = GetCurrentThread();
        BYTE buf[2048];
        ULONG rl0 = 0, rle = 0, rlh = 0, rlf = 0, rlm = 0;
        NTS st0, ste, sth, stf, st_emb;
        int e_len = -1, e_max = -1, e_null = -1;
        HRESULT hr1 = E_NOTIMPL, hr2 = E_NOTIMPL, hr_null = E_NOTIMPL, hr_emp = E_NOTIMPL, hr_lng = E_NOTIMPL;
        int match = 0, f_len = -1, f_gap = -1, f_nul = 0, emb_len = -1, after_null_emp = 0, lng_ok = 0;
        SIZE_T lsz = 0;
        if (!pSTD) pSTD = (fn_STD)GET(g_k32, "SetThreadDescription");
        if (!pGTD) pGTD = (fn_GTD)GET(g_k32, "GetThreadDescription");

        st0 = pNtQIT(cur, 38, NULL, 0, &rl0);
        memset(buf, 0xCC, 64);
        ste = pNtQIT(cur, 38, buf, 64, &rle);
        if (ste == 0) {
            UStr *us = (UStr *)buf;
            e_len = us->Length; e_max = us->MaximumLength; e_null = (us->Buffer == NULL);
        }

        if (pSTD && pGTD) {
            PWSTR desc = NULL;
            hr1 = pSTD(cur, L"TitaniaS123");
            hr2 = pGTD(cur, &desc);
            if (SUCCEEDED(hr2) && desc) {
                match = (wcscmp(desc, L"TitaniaS123") == 0);
                lsz = LocalSize(desc);
                LocalFree(desc);
            }
        }
        sth = pNtQIT(cur, 38, buf, sizeof(UStr), &rlh);
        memset(buf, 0xCC, 256);
        stf = pNtQIT(cur, 38, buf, 256, &rlf);
        if (stf == 0) {
            UStr *us = (UStr *)buf;
            f_len = us->Length;
            f_gap = (int)us->MaximumLength - (int)us->Length;
            if (us->Buffer && us->MaximumLength >= us->Length + 2)
                f_nul = (us->Buffer[us->Length / 2] == 0);
        }

        {
            WCHAR ew[4] = { L'A', 0, L'B', 0 };
            UStr uemb = { 6, 8, ew };
            st_emb = pNtSIT(cur, 38, &uemb, sizeof uemb);
            memset(buf, 0, 256);
            if (pNtQIT(cur, 38, buf, 256, &rlm) == 0) {
                UStr *us = (UStr *)buf;
                emb_len = us->Length;
            }
        }

        if (pSTD && pGTD) {
            PWSTR desc = NULL;
            WCHAR big[513];
            int i;
            hr_null = pSTD(cur, NULL);
            if (SUCCEEDED(pGTD(cur, &desc)) && desc) {
                after_null_emp = (desc[0] == 0);
                LocalFree(desc); desc = NULL;
            }
            hr_emp = pSTD(cur, L"");
            for (i = 0; i < 512; i++) big[i] = L'X';
            big[512] = 0;
            hr_lng = pSTD(cur, big);
            if (SUCCEEDED(pGTD(cur, &desc)) && desc) {
                lng_ok = (wcslen(desc) == 512);
                LocalFree(desc);
            }
            pSTD(cur, L"");
        }
        g_ret = 1; g_err = 0;
        ROW("emp=%08lX/%lu/%08lX/%d/%d/%d api=%08lX/%08lX/%d/%lu hdr=%08lX/%lu full=%08lX/%lu/%d/%d/%d emb=%08lX/%d clr=%08lX/%d/%08lX lng=%08lX/%d",
            (unsigned long)st0, (unsigned long)rl0, (unsigned long)ste, e_len, e_max, e_null,
            (unsigned long)hr1, (unsigned long)hr2, match, (unsigned long)lsz,
            (unsigned long)sth, (unsigned long)rlh,
            (unsigned long)stf, (unsigned long)rlf, f_len, f_gap, f_nul,
            (unsigned long)st_emb, emb_len,
            (unsigned long)hr_null, after_null_emp, (unsigned long)hr_emp,
            (unsigned long)hr_lng, lng_ok);
    }

    if (CASE("S123-NFP-20.ntqueryobject_and_setinfoobject")) {
        WCHAR evn[64], f[MAX_PATH];
        HANDLE ev_u, ev_n, hf;
        BYTE buf[1024];
        ULONG rlu0 = 0, rlu = 0, rl = 0;
        NTS su0, su, snh, snok, sfh, sfok, st20, st2ok, sset4;
        int u_null = -1, n_has = 0, f_dev = 0, is_ev = 0;
        BYTE hf0[2] = {9, 9}, hf1[2] = {9, 9}, hset[2] = {1, 0}, hclr[2] = {0, 0};

        _snwprintf(evn, 64, L"Local\\S123_NFP20_%lu", (unsigned long)GetCurrentProcessId());
        ev_u = CreateEventW(NULL, FALSE, FALSE, NULL);
        ev_n = CreateEventW(NULL, FALSE, FALSE, evn);
        path_in(f, L"nt20.txt");
        write_all_file(f, "1", 1);
        hf = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

        su0 = pNtQO(ev_u, 1, NULL, 0, &rlu0);
        memset(buf, 0xCC, 64);
        su = pNtQO(ev_u, 1, buf, 64, &rlu);
        if (su == 0) u_null = (((UStr *)buf)->Buffer == NULL);

        snh = pNtQO(ev_n, 1, buf, sizeof(UStr), &rl);
        memset(buf, 0, sizeof buf);
        snok = pNtQO(ev_n, 1, buf, 512, &rl);
        if (snok == 0) {
            UStr *us = (UStr *)buf;
            n_has = (us->Length > 0 && us->Buffer && wcsstr(us->Buffer, L"S123_NFP20_") != NULL);
        }

        sfh = pNtQO(hf, 1, buf, sizeof(UStr), &rl);
        memset(buf, 0, sizeof buf);
        sfok = pNtQO(hf, 1, buf, 512, &rl);
        if (sfok == 0) {
            UStr *us = (UStr *)buf;
            f_dev = (us->Length >= 16 && us->Buffer && _wcsnicmp(us->Buffer, L"\\Device\\", 8) == 0);
        }

        st20 = pNtQO(ev_u, 2, NULL, 0, &rl);
        memset(buf, 0, sizeof buf);
        st2ok = pNtQO(ev_u, 2, buf, 512, &rl);
        if (st2ok == 0) {
            UStr *us = (UStr *)buf;
            is_ev = (us->Length == 10 && us->Buffer && _wcsnicmp(us->Buffer, L"Event", 5) == 0);
        }

        pNtQO(ev_u, 4, hf0, 2, &rl);
        sset4 = pNtSIO(ev_u, 4, hset, 2);
        pNtQO(ev_u, 4, hf1, 2, &rl);
        pNtSIO(ev_u, 4, hclr, 2);

        CloseHandle(hf);
        CloseHandle(ev_n);
        CloseHandle(ev_u);
        DeleteFileW(f);
        g_ret = 1; g_err = 0;
        ROW("un=%08lX/%lu/%08lX/%lu/%d nm=%08lX/%08lX/%d fl=%08lX/%08lX/%d tp=%08lX/%08lX/%d flg=%u%u/%08lX/%u%u",
            (unsigned long)su0, (unsigned long)rlu0, (unsigned long)su, (unsigned long)rlu, u_null,
            (unsigned long)snh, (unsigned long)snok, n_has,
            (unsigned long)sfh, (unsigned long)sfok, f_dev,
            (unsigned long)st20, (unsigned long)st2ok, is_ev,
            (unsigned)hf0[0], (unsigned)hf0[1], (unsigned long)sset4, (unsigned)hf1[0], (unsigned)hf1[1]);
    }
}

/* ============================================================================
 * Group 3: nfp_reg (S123-NFP-21 .. S123-NFP-30)
 * ============================================================================ */
static void grp_nfp_reg(int arg)
{
    HMODULE adv = GetModuleHandleW(L"advapi32.dll");
    typedef LONG (WINAPI *fn_RegDeleteTreeW)(HKEY, LPCWSTR);
    typedef LONG (WINAPI *fn_RegCopyTreeW)(HKEY, LPCWSTR, HKEY);
    typedef LONG (WINAPI *fn_RegRenameKey)(HKEY, LPCWSTR, LPCWSTR);
    typedef LONG (WINAPI *fn_RegSetKeyValueW)(HKEY, LPCWSTR, LPCWSTR, DWORD, LPCVOID, DWORD);
    typedef LONG (WINAPI *fn_RegDeleteKeyValueW)(HKEY, LPCWSTR, LPCWSTR);
    typedef LONG (WINAPI *fn_RegDisableRef)(HKEY);
    typedef LONG (WINAPI *fn_RegEnableRef)(HKEY);
    typedef LONG (WINAPI *fn_RegQueryRef)(HKEY, BOOL *);
    fn_RegDeleteTreeW pRegDelTree = adv ? (fn_RegDeleteTreeW)GET(adv, "RegDeleteTreeW") : NULL;
    fn_RegCopyTreeW pRegCopyTree = adv ? (fn_RegCopyTreeW)GET(adv, "RegCopyTreeW") : NULL;
    fn_RegRenameKey pRegRenameKey = adv ? (fn_RegRenameKey)GET(adv, "RegRenameKey") : NULL;
    fn_RegSetKeyValueW pRegSetKV = adv ? (fn_RegSetKeyValueW)GET(adv, "RegSetKeyValueW") : NULL;
    fn_RegDeleteKeyValueW pRegDelKV = adv ? (fn_RegDeleteKeyValueW)GET(adv, "RegDeleteKeyValueW") : NULL;
    fn_RegDisableRef pRegDisRef = adv ? (fn_RegDisableRef)GET(adv, "RegDisableReflectionKey") : NULL;
    fn_RegEnableRef pRegEnRef = adv ? (fn_RegEnableRef)GET(adv, "RegEnableReflectionKey") : NULL;
    fn_RegQueryRef pRegQRef = adv ? (fn_RegQueryRef)GET(adv, "RegQueryReflectionKey") : NULL;
    fn_NtCreateKey pNtCreateKey = (fn_NtCreateKey)GET(g_nt, "NtCreateKey");
    fn_NtOpenKey pNtOpenKey = (fn_NtOpenKey)GET(g_nt, "NtOpenKey");
    fn_NtOpenKeyEx pNtOpenKeyEx = (fn_NtOpenKeyEx)GET(g_nt, "NtOpenKeyEx");
    fn_NtDeleteKey pNtDeleteKey = (fn_NtDeleteKey)GET(g_nt, "NtDeleteKey");
    fn_NtSetValueKey pNtSetValueKey = (fn_NtSetValueKey)GET(g_nt, "NtSetValueKey");
    fn_NtQueryValueKey pNtQueryValueKey = (fn_NtQueryValueKey)GET(g_nt, "NtQueryValueKey");
    fn_NtQueryKey pNtQueryKey = (fn_NtQueryKey)GET(g_nt, "NtQueryKey");
    fn_NtEnumerateKey pNtEnumKey = (fn_NtEnumerateKey)GET(g_nt, "NtEnumerateKey");
    fn_NtEnumerateValueKey pNtEnumVal = (fn_NtEnumerateValueKey)GET(g_nt, "NtEnumerateValueKey");
    WCHAR base_path[128];
    (void)arg;
    reg_base_path(base_path);

    if (CASE("S123-NFP-21.reggetvalue_type_filter_noexpand")) {
        WCHAR kp[160];
        HKEY hk = NULL;
        BYTE b2[2] = {1, 2}, b4[4] = {1, 2, 3, 4}, b8[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        WCHAR wbuf[64];
        DWORD cb, t1 = 0, t2 = 0, t3 = 0, t4 = 0, t5 = 0, t6 = 0, tb4 = 0;
        LONG r1, r2, r3, r4, r5, r6, rb2, rb4, rb8, rq8, rq4, rmix, rf0;
        int eq1 = 0, raw5 = 0, eq6 = 0;

        SetEnvironmentVariableW(L"S123_EXP", L"OKVAL");
        _snwprintf(kp, 160, L"%ls\\r21", base_path);
        RegCreateKeyExW(HKEY_CURRENT_USER, kp, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
        RegSetValueExW(hk, L"v_exp", 0, REG_EXPAND_SZ, (const BYTE *)L"%S123_EXP%", 11 * sizeof(WCHAR));
        RegSetValueExW(hk, L"v_sz", 0, REG_SZ, (const BYTE *)L"hi", 3 * sizeof(WCHAR));
        RegSetValueExW(hk, L"v_b2", 0, REG_BINARY, b2, 2);
        RegSetValueExW(hk, L"v_b4", 0, REG_BINARY, b4, 4);
        RegSetValueExW(hk, L"v_b8", 0, REG_BINARY, b8, 8);

        cb = sizeof wbuf; memset(wbuf, 0, sizeof wbuf);
        r1 = RegGetValueW(hk, NULL, L"v_exp", RRF_RT_REG_SZ, &t1, wbuf, &cb);
        eq1 = (r1 == 0 && wcscmp(wbuf, L"OKVAL") == 0);

        cb = sizeof wbuf;
        r2 = RegGetValueW(hk, NULL, L"v_exp", RRF_RT_REG_SZ | RRF_NOEXPAND, &t2, wbuf, &cb);

        cb = sizeof wbuf;
        r3 = RegGetValueW(hk, NULL, L"v_exp", RRF_RT_REG_EXPAND_SZ, &t3, wbuf, &cb);

        cb = sizeof wbuf;
        r4 = RegGetValueW(hk, NULL, L"v_sz", RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, &t4, wbuf, &cb);

        cb = sizeof wbuf; memset(wbuf, 0, sizeof wbuf);
        r5 = RegGetValueW(hk, NULL, L"v_exp", RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, &t5, wbuf, &cb);
        raw5 = (r5 == 0 && wcscmp(wbuf, L"%S123_EXP%") == 0);

        cb = sizeof wbuf; memset(wbuf, 0, sizeof wbuf);
        r6 = RegGetValueW(hk, NULL, L"v_exp", RRF_RT_ANY, &t6, wbuf, &cb);
        eq6 = (r6 == 0 && wcscmp(wbuf, L"OKVAL") == 0);

        cb = sizeof wbuf; rb2 = RegGetValueW(hk, NULL, L"v_b2", RRF_RT_DWORD, NULL, wbuf, &cb);
        cb = sizeof wbuf; rb4 = RegGetValueW(hk, NULL, L"v_b4", RRF_RT_DWORD, &tb4, wbuf, &cb);
        cb = sizeof wbuf; rb8 = RegGetValueW(hk, NULL, L"v_b8", RRF_RT_DWORD, NULL, wbuf, &cb);
        cb = sizeof wbuf; rq8 = RegGetValueW(hk, NULL, L"v_b8", RRF_RT_QWORD, NULL, wbuf, &cb);
        cb = sizeof wbuf; rq4 = RegGetValueW(hk, NULL, L"v_b4", RRF_RT_QWORD, NULL, wbuf, &cb);
        cb = sizeof wbuf; rmix = RegGetValueW(hk, NULL, L"v_b2", RRF_RT_DWORD | RRF_RT_REG_SZ, NULL, wbuf, &cb);
        cb = sizeof wbuf; rf0 = RegGetValueW(hk, NULL, L"v_sz", 0, NULL, wbuf, &cb);

        RegCloseKey(hk);
        if (pRegDelTree) pRegDelTree(HKEY_CURRENT_USER, kp);
        SetEnvironmentVariableW(L"S123_EXP", NULL);
        g_ret = 1; g_err = 0;
        ROW("exp_sz=%ld/%lu/%d noexp=%ld/%lu bad_exp=%ld/%ld ok_exp=%ld/%lu/%d any=%ld/%lu/%d dw=%ld/%ld/%lu/%ld qw=%ld/%ld mix=%ld f0=%ld",
            (long)r1, (unsigned long)t1, eq1,
            (long)r2, (unsigned long)t2,
            (long)r3, (long)r4,
            (long)r5, (unsigned long)t5, raw5,
            (long)r6, (unsigned long)t6, eq6,
            (long)rb2, (long)rb4, (unsigned long)tb4, (long)rb8,
            (long)rq8, (long)rq4, (long)rmix, (long)rf0);
    }

    if (CASE("S123-NFP-22.reggetvalue_zeroonfailure_multisz")) {
        WCHAR kp[160];
        HKEY hk = NULL;
        DWORD dw = 42, cb;
        BYTE zbuf[16];
        WCHAR wbuf[32];
        int z_miss, z_type, z_sub, z_more, i, all0;
        LONG r0n, r0, r1n, r1, r2, r3, rm6;
        DWORD cb0n = 0, cb0 = 64, cb1n = 0, cb1 = 64, cb2 = 64, cb3 = 64, cbm6 = 6;
        int dn1 = 0, dn2 = 0, dn3 = 0;
        WCHAR m1_raw[2] = { L'a', L'b' };
        WCHAR m2_raw[3] = { L'a', 0, L'b' };
        WCHAR m3_raw[2] = { L'a', 0 };

        _snwprintf(kp, 160, L"%ls\\r22", base_path);
        RegCreateKeyExW(HKEY_CURRENT_USER, kp, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
        RegSetValueExW(hk, L"v_dw", 0, REG_DWORD, (const BYTE *)&dw, 4);
        RegSetValueExW(hk, L"m_0", 0, REG_MULTI_SZ, (const BYTE *)L"", 0);
        RegSetValueExW(hk, L"m_1", 0, REG_MULTI_SZ, (const BYTE *)m1_raw, 4);
        RegSetValueExW(hk, L"m_2", 0, REG_MULTI_SZ, (const BYTE *)m2_raw, 6);
        RegSetValueExW(hk, L"m_3", 0, REG_MULTI_SZ, (const BYTE *)m3_raw, 4);

        memset(zbuf, 0xCC, sizeof zbuf); cb = 16;
        RegGetValueW(hk, NULL, L"no_such", RRF_RT_ANY | RRF_ZEROONFAILURE, NULL, zbuf, &cb);
        for (all0 = 1, i = 0; i < 16; i++) if (zbuf[i] != 0) all0 = 0;
        z_miss = all0;

        memset(zbuf, 0xCC, sizeof zbuf); cb = 16;
        RegGetValueW(hk, NULL, L"v_dw", RRF_RT_REG_SZ | RRF_ZEROONFAILURE, NULL, zbuf, &cb);
        for (all0 = 1, i = 0; i < 16; i++) if (zbuf[i] != 0) all0 = 0;
        z_type = all0;

        memset(zbuf, 0xCC, sizeof zbuf); cb = 16;
        RegGetValueW(hk, L"no_sub", L"v_dw", RRF_RT_ANY | RRF_ZEROONFAILURE, NULL, zbuf, &cb);
        for (all0 = 1, i = 0; i < 16; i++) if (zbuf[i] != 0) all0 = 0;
        z_sub = all0;

        memset(zbuf, 0xCC, sizeof zbuf); cb = 2;
        RegGetValueW(hk, NULL, L"v_dw", RRF_RT_ANY | RRF_ZEROONFAILURE, NULL, zbuf, &cb);
        z_more = (zbuf[0] == 0 && zbuf[1] == 0 && zbuf[2] == 0xCC);

        r0n = RegGetValueW(hk, NULL, L"m_0", RRF_RT_REG_MULTI_SZ, NULL, NULL, &cb0n);
        memset(wbuf, 0xCC, sizeof wbuf);
        r0 = RegGetValueW(hk, NULL, L"m_0", RRF_RT_REG_MULTI_SZ, NULL, wbuf, &cb0);

        r1n = RegGetValueW(hk, NULL, L"m_1", RRF_RT_REG_MULTI_SZ, NULL, NULL, &cb1n);
        memset(wbuf, 0xCC, sizeof wbuf);
        r1 = RegGetValueW(hk, NULL, L"m_1", RRF_RT_REG_MULTI_SZ, NULL, wbuf, &cb1);
        if (r1 == 0 && cb1 >= 4) dn1 = (wbuf[cb1 / 2 - 2] == 0 && wbuf[cb1 / 2 - 1] == 0);

        memset(wbuf, 0xCC, sizeof wbuf);
        r2 = RegGetValueW(hk, NULL, L"m_2", RRF_RT_REG_MULTI_SZ, NULL, wbuf, &cb2);
        if (r2 == 0 && cb2 >= 4) dn2 = (wbuf[cb2 / 2 - 2] == 0 && wbuf[cb2 / 2 - 1] == 0);

        memset(wbuf, 0xCC, sizeof wbuf);
        r3 = RegGetValueW(hk, NULL, L"m_3", RRF_RT_REG_MULTI_SZ, NULL, wbuf, &cb3);
        if (r3 == 0 && cb3 >= 4) dn3 = (wbuf[cb3 / 2 - 2] == 0 && wbuf[cb3 / 2 - 1] == 0);

        rm6 = RegGetValueW(hk, NULL, L"m_1", RRF_RT_REG_MULTI_SZ, NULL, wbuf, &cbm6);

        RegCloseKey(hk);
        if (pRegDelTree) pRegDelTree(HKEY_CURRENT_USER, kp);
        g_ret = 1; g_err = 0;
        ROW("z=%d/%d/%d/%d m0=%ld/%lu/%ld/%lu m1=%ld/%lu/%ld/%lu/%d m2=%ld/%lu/%d m3=%ld/%lu/%d m1_6=%ld/%lu",
            z_miss, z_type, z_sub, z_more,
            (long)r0n, (unsigned long)cb0n, (long)r0, (unsigned long)cb0,
            (long)r1n, (unsigned long)cb1n, (long)r1, (unsigned long)cb1, dn1,
            (long)r2, (unsigned long)cb2, dn2,
            (long)r3, (unsigned long)cb3, dn3,
            (long)rm6, (unsigned long)cbm6);
    }

    if (CASE("S123-NFP-23.regqueryvalueex_w_a_validation")) {
        WCHAR kp[160], wbuf[32];
        char abuf[32];
        HKEY hk = NULL;
        DWORD dw = 7, t = 0, ta = 0, cb = 0, cbsm = 12, cbex = 14, cbz0 = 0, cbzn = 0;
        DWORD cbm = 99, cbmn = 99, cba = 0, cbasm = 6;
        LONG rn, rsm, rex, rz0, rzn, rm, rmn, rres, rnocb, rboth, ran, rasm;
        int still_raw = 0;

        _snwprintf(kp, 160, L"%ls\\r23", base_path);
        RegCreateKeyExW(HKEY_CURRENT_USER, kp, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
        RegSetValueExW(hk, L"v_exp", 0, REG_EXPAND_SZ, (const BYTE *)L"%TEMP%", 7 * sizeof(WCHAR));
        RegSetValueExW(hk, L"v_none", 0, REG_NONE, (const BYTE *)"", 0);
        RegSetValueExW(hk, L"v_dw", 0, REG_DWORD, (const BYTE *)&dw, 4);

        rn = RegQueryValueExW(hk, L"v_exp", NULL, &t, NULL, &cb);
        rsm = RegQueryValueExW(hk, L"v_exp", NULL, NULL, (BYTE *)wbuf, &cbsm);
        memset(wbuf, 0, sizeof wbuf);
        rex = RegQueryValueExW(hk, L"v_exp", NULL, NULL, (BYTE *)wbuf, &cbex);
        still_raw = (rex == 0 && wcscmp(wbuf, L"%TEMP%") == 0);

        rz0 = RegQueryValueExW(hk, L"v_none", NULL, NULL, (BYTE *)wbuf, &cbz0);
        rzn = RegQueryValueExW(hk, L"v_none", NULL, NULL, NULL, &cbzn);

        rm = RegQueryValueExW(hk, L"no_such", NULL, NULL, (BYTE *)wbuf, &cbm);
        rmn = RegQueryValueExW(hk, L"no_such", NULL, NULL, NULL, &cbmn);

        rres = RegQueryValueExW(hk, L"v_dw", (LPDWORD)(ULONG_PTR)1, NULL, NULL, NULL);
        rnocb = RegQueryValueExW(hk, L"v_dw", NULL, NULL, (BYTE *)wbuf, NULL);
        rboth = RegQueryValueExW(hk, L"v_dw", NULL, NULL, NULL, NULL);

        ran = RegQueryValueExA(hk, "v_exp", NULL, &ta, NULL, &cba);
        rasm = RegQueryValueExA(hk, "v_exp", NULL, NULL, (BYTE *)abuf, &cbasm);

        RegCloseKey(hk);
        if (pRegDelTree) pRegDelTree(HKEY_CURRENT_USER, kp);
        g_ret = 1; g_err = 0;
        ROW("qn=%ld/%lu/%lu sm=%ld/%lu ex=%ld/%lu/%d z=%ld/%lu/%ld miss=%ld/%lu/%ld/%lu val=%ld/%ld/%ld a=%ld/%lu/%ld/%lu",
            (long)rn, (unsigned long)t, (unsigned long)cb,
            (long)rsm, (unsigned long)cbsm,
            (long)rex, (unsigned long)cbex, still_raw,
            (long)rz0, (unsigned long)cbz0, (long)rzn,
            (long)rm, (unsigned long)cbm, (long)rmn, (unsigned long)cbmn,
            (long)rres, (long)rnocb, (long)rboth,
            (long)ran, (unsigned long)cba, (long)rasm, (unsigned long)cbasm);
    }

    if (CASE("S123-NFP-24.regcreatekeyex_slashes_queryinfokey_class")) {
        WCHAR kp[160], cls[16];
        char acls[16];
        HKEY hbase = NULL, k1 = NULL, k2 = NULL, k3 = NULL, k4 = NULL;
        DWORD d1 = 0, d2 = 0, d3 = 0, d4 = 0, cl0 = 0, cl4 = 4, cl5 = 5, cl6 = 6, cla5 = 5;
        LONG r1, r2, r3, r4, qi0, qi4, qi5, qi6, qia5;
        int cls_ok = 0, trunc_ok = 0;

        _snwprintf(kp, 160, L"%ls\\r24", base_path);
        RegCreateKeyExW(HKEY_CURRENT_USER, kp, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hbase, NULL);
        r1 = RegCreateKeyExW(hbase, L"SubA\\SubB\\", 0, (LPWSTR)L"MyCls", 0, KEY_ALL_ACCESS, NULL, &k1, &d1);
        r2 = RegCreateKeyExW(hbase, L"SubA\\SubB", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k2, &d2);
        r3 = RegCreateKeyExW(hbase, L"SubC\\\\SubD", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k3, &d3);
        r4 = RegCreateKeyExW(hbase, L"\\LeadSlash", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k4, &d4);

        qi0 = RegQueryInfoKeyW(k1, cls, &cl0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
        qi4 = RegQueryInfoKeyW(k1, cls, &cl4, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
        qi5 = RegQueryInfoKeyW(k1, cls, &cl5, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
        memset(cls, 0, sizeof cls);
        qi6 = RegQueryInfoKeyW(k1, cls, &cl6, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
        cls_ok = (qi6 == 0 && wcscmp(cls, L"MyCls") == 0);

        memset(acls, 'Z', sizeof acls);
        qia5 = RegQueryInfoKeyA(k1, acls, &cla5, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
        trunc_ok = (strncmp(acls, "MyCl", 4) == 0 && acls[4] == 0);

        if (k1) RegCloseKey(k1);
        if (k2) RegCloseKey(k2);
        if (k3) RegCloseKey(k3);
        if (k4) RegCloseKey(k4);
        RegCloseKey(hbase);
        if (pRegDelTree) pRegDelTree(HKEY_CURRENT_USER, kp);
        g_ret = 1; g_err = 0;
        ROW("tr=%ld/%lu dup=%ld/%lu dbl=%ld/%lu lead=%ld qiw=%ld/%lu/%ld/%lu/%ld/%lu/%ld/%lu/%d qia5=%ld/%lu/%d",
            (long)r1, (unsigned long)d1, (long)r2, (unsigned long)d2,
            (long)r3, (unsigned long)d3, (long)r4,
            (long)qi0, (unsigned long)cl0, (long)qi4, (unsigned long)cl4,
            (long)qi5, (unsigned long)cl5, (long)qi6, (unsigned long)cl6, cls_ok,
            (long)qia5, (unsigned long)cla5, trunc_ok);
    }

    if (CASE("S123-NFP-25.regqueryvalue_setvalue_setkeyvalue")) {
        WCHAR kp[160], buf[64];
        HKEY hbase = NULL, hsub = NULL;
        LONG cb_emp = sizeof buf, cb_sm = 1, cb_miss = sizeof buf, cb_q = sizeof buf;
        LONG r_emp, r_sm, r_miss, r_sv, r_badt, r_skv = -1, r_dkv = -1, r_dkv2 = -1;
        int is_nul = 0, sv_ok = 0;
        DWORD dw = 123;

        _snwprintf(kp, 160, L"%ls\\r25", base_path);
        RegCreateKeyExW(HKEY_CURRENT_USER, kp, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hbase, NULL);
        RegCreateKeyExW(hbase, L"EmptySub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hsub, NULL);
        if (hsub) RegCloseKey(hsub);

        buf[0] = L'X';
        r_emp = RegQueryValueW(hbase, L"EmptySub", buf, &cb_emp);
        is_nul = (r_emp == 0 && buf[0] == 0);
        r_sm = RegQueryValueW(hbase, L"EmptySub", buf, &cb_sm);
        r_miss = RegQueryValueW(hbase, L"NoSuchSub", buf, &cb_miss);

        r_sv = RegSetValueW(hbase, L"SetSub", REG_SZ, L"Hello", 0);
        memset(buf, 0, sizeof buf);
        if (RegQueryValueW(hbase, L"SetSub", buf, &cb_q) == 0) sv_ok = (wcscmp(buf, L"Hello") == 0);
        r_badt = RegSetValueW(hbase, L"SetSub", REG_DWORD, L"AB", 4);

        if (pRegSetKV && pRegDelKV) {
            r_skv = pRegSetKV(hbase, L"AutoSub", L"Val", REG_DWORD, &dw, 4);
            r_dkv = pRegDelKV(hbase, L"AutoSub", L"Val");
            r_dkv2 = pRegDelKV(hbase, L"AutoSub", L"Val");
        }
        RegCloseKey(hbase);
        if (pRegDelTree) pRegDelTree(HKEY_CURRENT_USER, kp);
        g_ret = 1; g_err = 0;
        ROW("emp=%ld/%ld/%d sm=%ld/%ld miss=%ld sv=%ld/%d/%ld kv=%ld/%ld/%ld",
            (long)r_emp, (long)cb_emp, is_nul,
            (long)r_sm, (long)cb_sm,
            (long)r_miss,
            (long)r_sv, sv_ok, (long)r_badt,
            (long)r_skv, (long)r_dkv, (long)r_dkv2);
    }

    if (CASE("S123-NFP-26.regdelete_copytree_rename_keydeleted")) {
        WCHAR kp[160];
        HKEY hbase = NULL, hchild = NULL, hdst = NULL, hex = NULL, hopen = NULL;
        DWORD dw = 1, qv = 0, cb = 4;
        LONG r_ne, r_cp = -1, r_rn_ex = -1, r_rn_ok = -1, r_del_o, r_dset, r_dqry, r_dt = -1, r_dtm = -1;
        int cp_ok = 0, rn_ok = 0;

        _snwprintf(kp, 160, L"%ls\\r26", base_path);
        RegCreateKeyExW(HKEY_CURRENT_USER, kp, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hbase, NULL);
        RegCreateKeyExW(hbase, L"Src\\Child", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hchild, NULL);
        RegSetValueExW(hchild, L"V", 0, REG_DWORD, (const BYTE *)&dw, 4);
        RegCloseKey(hchild);
        RegCreateKeyExW(hbase, L"Dst", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hdst, NULL);
        RegCreateKeyExW(hbase, L"Existing", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hex, NULL);
        RegCloseKey(hex);

        r_ne = RegDeleteKeyExW(hbase, L"Src", 0, 0);
        if (pRegCopyTree) {
            r_cp = pRegCopyTree(hbase, L"Src", hdst);
            cb = 4; qv = 0;
            if (RegGetValueW(hdst, L"Child", L"V", RRF_RT_REG_DWORD, NULL, &qv, &cb) == 0 && qv == 1) cp_ok = 1;
        }
        RegCloseKey(hdst);

        if (pRegRenameKey) {
            r_rn_ex = pRegRenameKey(hbase, L"Src", L"Existing");
            r_rn_ok = pRegRenameKey(hbase, L"Src", L"Renamed");
            cb = 4; qv = 0;
            if (RegGetValueW(hbase, L"Renamed\\Child", L"V", RRF_RT_REG_DWORD, NULL, &qv, &cb) == 0 && qv == 1) rn_ok = 1;
        }

        RegOpenKeyExW(hbase, L"Renamed\\Child", 0, KEY_ALL_ACCESS, &hopen);
        r_del_o = RegDeleteKeyExW(hbase, L"Renamed\\Child", 0, 0);
        r_dset = RegSetValueExW(hopen, L"X", 0, REG_DWORD, (const BYTE *)&dw, 4);
        cb = 4;
        r_dqry = RegQueryValueExW(hopen, L"V", NULL, NULL, (BYTE *)&qv, &cb);
        if (hopen) RegCloseKey(hopen);

        if (pRegDelTree) {
            r_dt = pRegDelTree(hbase, L"Renamed");
            r_dtm = pRegDelTree(hbase, L"Renamed");
        }
        RegCloseKey(hbase);
        if (pRegDelTree) pRegDelTree(HKEY_CURRENT_USER, kp);
        g_ret = 1; g_err = 0;
        ROW("ne=%ld cp=%ld/%d rn=%ld/%ld/%d dead=%ld/%ld/%ld dt=%ld/%ld",
            (long)r_ne, (long)r_cp, cp_ok,
            (long)r_rn_ex, (long)r_rn_ok, rn_ok,
            (long)r_del_o, (long)r_dset, (long)r_dqry,
            (long)r_dt, (long)r_dtm);
    }

    if (CASE("S123-NFP-27.regquerymultiplevalues_alignment_size")) {
        WCHAR kp[160];
        HKEY hk = NULL;
        BYTE v1 = 0x5A;
        DWORD v2 = 0x11223344u;
        VALENTW vals[3], vmiss[2];
        BYTE buf[128];
        DWORD tot = 0, sm = 0, cap = sizeof buf, totz = 0, capm = sizeof buf;
        LONG rn, rsm, rok, rz, rmiss;
        LONG_PTR off1 = -1, off2 = -1;
        int data_ok = 0;

        _snwprintf(kp, 160, L"%ls\\r27", base_path);
        RegCreateKeyExW(HKEY_CURRENT_USER, kp, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
        RegSetValueExW(hk, L"v1", 0, REG_BINARY, &v1, 1);
        RegSetValueExW(hk, L"v2", 0, REG_DWORD, (const BYTE *)&v2, 4);
        RegSetValueExW(hk, L"v3", 0, REG_SZ, (const BYTE *)L"Hi", 6);

        memset(vals, 0, sizeof vals);
        vals[0].ve_valuename = (LPWSTR)L"v1";
        vals[1].ve_valuename = (LPWSTR)L"v2";
        vals[2].ve_valuename = (LPWSTR)L"v3";
        rn = RegQueryMultipleValuesW(hk, vals, 3, NULL, &tot);
        sm = (tot > 0) ? tot - 1 : 0;
        rsm = RegQueryMultipleValuesW(hk, vals, 3, (LPWSTR)buf, &sm);
        memset(buf, 0, sizeof buf);
        rok = RegQueryMultipleValuesW(hk, vals, 3, (LPWSTR)buf, &cap);
        if (rok == 0) {
            DWORD rd2 = 0;
            off1 = (LONG_PTR)(vals[1].ve_valueptr - vals[0].ve_valueptr);
            off2 = (LONG_PTR)(vals[2].ve_valueptr - vals[0].ve_valueptr);
            memcpy(&rd2, (const void *)vals[1].ve_valueptr, 4);
            data_ok = (*(const BYTE *)vals[0].ve_valueptr == 0x5A &&
                       rd2 == 0x11223344u &&
                       wcscmp((const WCHAR *)vals[2].ve_valueptr, L"Hi") == 0);
        }
        rz = RegQueryMultipleValuesW(hk, vals, 0, NULL, &totz);
        memset(vmiss, 0, sizeof vmiss);
        vmiss[0].ve_valuename = (LPWSTR)L"v1";
        vmiss[1].ve_valuename = (LPWSTR)L"NO_SUCH";
        rmiss = RegQueryMultipleValuesW(hk, vmiss, 2, (LPWSTR)buf, &capm);

        RegCloseKey(hk);
        if (pRegDelTree) pRegDelTree(HKEY_CURRENT_USER, kp);
        g_ret = 1; g_err = 0;
        ROW("qn=%ld/%lu sm=%ld/%lu ok=%ld/%lu/%lld/%lld/%d z=%ld/%lu miss=%ld",
            (long)rn, (unsigned long)tot,
            (long)rsm, (unsigned long)sm,
            (long)rok, (unsigned long)cap, (long long)off1, (long long)off2, data_ok,
            (long)rz, (unsigned long)totz, (long)rmiss);
    }

    if (CASE("S123-NFP-28.ntcreatekey_openkey_deletekey_setvalue")) {
        HKEY hbase = NULL;
        HANDLE hk1 = NULL, hk2 = NULL, hkz = NULL, hke = NULL, hsub = NULL;
        UStr u28, unope, uraw, usub;
        OAttr oa;
        ULONG disp1 = 0, disp2 = 0, disp3 = 0;
        NTS st1, st2, st_zex, st_zms, st_opt = -1, st_sv, st_del_ne, st_del_sub, st_del_ag, st_del1;

        RegCreateKeyExW(HKEY_CURRENT_USER, base_path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hbase, NULL);
        init_ustr(&u28, L"nt28");
        init_ustr(&unope, L"nope_nt28");
        init_ustr(&uraw, L"raw");
        init_ustr(&usub, L"sub");

        init_oa(&oa, hbase, &u28, 0x40);
        st1 = pNtCreateKey(&hk1, KEY_ALL_ACCESS, &oa, 0, NULL, 0, &disp1);
        st2 = pNtCreateKey(&hk2, KEY_ALL_ACCESS, &oa, 0, NULL, 0, &disp2);
        if (hk2) CloseHandle(hk2);

        st_zex = pNtOpenKey(&hkz, 0, &oa);
        if (hkz) { CloseHandle(hkz); hkz = NULL; }
        init_oa(&oa, hbase, &unope, 0x40);
        st_zms = pNtOpenKey(&hkz, 0, &oa);
        if (hkz) { CloseHandle(hkz); hkz = NULL; }

        init_oa(&oa, hbase, &u28, 0x40);
        if (pNtOpenKeyEx) {
            st_opt = pNtOpenKeyEx(&hke, KEY_READ, &oa, 0x8000);
            if (hke) CloseHandle(hke);
        }

        st_sv = pNtSetValueKey(hk1, &uraw, 0, REG_SZ, (void *)L"AB", 4);

        init_oa(&oa, hk1, &usub, 0x40);
        pNtCreateKey(&hsub, KEY_ALL_ACCESS, &oa, 0, NULL, 0, &disp3);
        st_del_ne = pNtDeleteKey(hk1);
        st_del_sub = pNtDeleteKey(hsub);
        st_del_ag = pNtDeleteKey(hsub);
        if (hsub) CloseHandle(hsub);
        st_del1 = pNtDeleteKey(hk1);
        if (hk1) CloseHandle(hk1);

        RegCloseKey(hbase);
        if (pRegDelTree) pRegDelTree(HKEY_CURRENT_USER, base_path);
        g_ret = 1; g_err = 0;
        ROW("c=%08lX/%lu/%08lX/%lu acc0=%08lX/%08lX opt=%08lX sv=%08lX del=%08lX/%08lX/%08lX/%08lX",
            (unsigned long)st1, (unsigned long)disp1, (unsigned long)st2, (unsigned long)disp2,
            (unsigned long)st_zex, (unsigned long)st_zms, (unsigned long)st_opt, (unsigned long)st_sv,
            (unsigned long)st_del_ne, (unsigned long)st_del_sub, (unsigned long)st_del_ag, (unsigned long)st_del1);
    }

    if (CASE("S123-NFP-29.ntqueryvaluekey_4classes_querykey_enum")) {
        WCHAR kp[160];
        HKEY hk = NULL, hsub = NULL;
        UStr uv;
        BYTE buf[512];
        ULONG rlp0 = 0, rl = 0, doff = 0;
        NTS sp0, sp11, sp14, sp26, sf24, sff, sb16, sbf, sp64_8, sp64_f, st_kn, ek0, ek1, ev0, ev1;
        int p14_a = 0, starts_reg = 0;

        _snwprintf(kp, 160, L"%ls\\r29", base_path);
        RegCreateKeyExW(HKEY_CURRENT_USER, kp, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
        RegCreateKeyExW(hk, L"Sub1", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hsub, NULL);
        if (hsub) RegCloseKey(hsub);
        RegSetValueExW(hk, L"ValName", 0, REG_SZ, (const BYTE *)L"ABCDEF", 14);
        init_ustr(&uv, L"ValName");

        sp0 = pNtQueryValueKey(hk, &uv, 2, NULL, 0, &rlp0);
        sp11 = pNtQueryValueKey(hk, &uv, 2, buf, 11, &rl);
        memset(buf, 0xCC, 32);
        sp14 = pNtQueryValueKey(hk, &uv, 2, buf, 14, &rl);
        p14_a = (buf[12] == 'A' && buf[13] == 0);
        sp26 = pNtQueryValueKey(hk, &uv, 2, buf, 26, &rl);

        sf24 = pNtQueryValueKey(hk, &uv, 1, buf, 24, &rl);
        memset(buf, 0, sizeof buf);
        sff = pNtQueryValueKey(hk, &uv, 1, buf, 128, &rl);
        if (sff == 0) memcpy(&doff, buf + 8, 4); /* KEY_VALUE_FULL_INFORMATION.DataOffset at +8 */

        sb16 = pNtQueryValueKey(hk, &uv, 0, buf, 16, &rl);
        sbf = pNtQueryValueKey(hk, &uv, 0, buf, 128, &rl);

        sp64_8 = pNtQueryValueKey(hk, &uv, 4, buf, 8, &rl);
        sp64_f = pNtQueryValueKey(hk, &uv, 4, buf, 64, &rl);

        memset(buf, 0, sizeof buf);
        st_kn = pNtQueryKey(hk, 3, buf, 512, &rl);
        if (st_kn == 0) {
            ULONG nlen = 0;
            memcpy(&nlen, buf, 4);
            starts_reg = (nlen >= 20 && _wcsnicmp((const WCHAR *)(buf + 4), L"\\REGISTRY\\", 10) == 0);
        }

        ek0 = pNtEnumKey(hk, 0, 0, buf, 128, &rl);
        ek1 = pNtEnumKey(hk, 1, 0, buf, 128, &rl);
        ev0 = pNtEnumVal(hk, 0, 2, buf, 128, &rl);
        ev1 = pNtEnumVal(hk, 1, 2, buf, 128, &rl);

        RegCloseKey(hk);
        if (pRegDelTree) pRegDelTree(HKEY_CURRENT_USER, kp);
        g_ret = 1; g_err = 0;
        ROW("p=%08lX/%lu/%08lX/%08lX/%d/%08lX f=%08lX/%08lX/%lu b=%08lX/%08lX p64=%08lX/%08lX kn=%08lX/%d en=%08lX/%08lX/%08lX/%08lX",
            (unsigned long)sp0, (unsigned long)rlp0, (unsigned long)sp11, (unsigned long)sp14, p14_a, (unsigned long)sp26,
            (unsigned long)sf24, (unsigned long)sff, (unsigned long)doff,
            (unsigned long)sb16, (unsigned long)sbf,
            (unsigned long)sp64_8, (unsigned long)sp64_f,
            (unsigned long)st_kn, starts_reg,
            (unsigned long)ek0, (unsigned long)ek1, (unsigned long)ev0, (unsigned long)ev1);
    }

    if (CASE("S123-NFP-30.regopenuserclassesroot_and_reflection")) {
        WCHAR kp[160];
        HANDLE tok = NULL;
        HKEY hk1 = NULL, hk2 = NULL, hk3 = NULL, hk4 = NULL, hr30 = NULL;
        LONG r_tok = -1, r_opt = -1, r_null = -1, r_ptok = -1, r_clp;
        LONG rq_ok = -1, rd_inv = -1, re_inv = -1, rq_inv = -1;
        BOOL dis = 9;

        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
            r_tok = RegOpenUserClassesRoot(tok, 0, KEY_READ, &hk1);
            if (r_tok == 0 && hk1) RegCloseKey(hk1);
            r_opt = RegOpenUserClassesRoot(tok, 1, KEY_READ, &hk2);
            if (r_opt == 0 && hk2) RegCloseKey(hk2);
            CloseHandle(tok);
        }
        r_null = RegOpenUserClassesRoot(NULL, 0, KEY_READ, &hk3);
        if (r_null == 0 && hk3) RegCloseKey(hk3);
        r_ptok = RegOpenUserClassesRoot((HANDLE)(LONG_PTR)-4, 0, KEY_READ, &hk4);
        if (r_ptok == 0 && hk4) RegCloseKey(hk4);

        r_clp = RegCloseKey(HKEY_CURRENT_USER);

        _snwprintf(kp, 160, L"%ls\\r30", base_path);
        RegCreateKeyExW(HKEY_CURRENT_USER, kp, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hr30, NULL);
        if (pRegQRef && pRegDisRef && pRegEnRef) {
            rq_ok = pRegQRef(hr30, &dis);
            rd_inv = pRegDisRef((HKEY)INVALID_HANDLE_VALUE);
            re_inv = pRegEnRef((HKEY)INVALID_HANDLE_VALUE);
            {
                BOOL dummy = FALSE;
                rq_inv = pRegQRef((HKEY)INVALID_HANDLE_VALUE, &dummy);
            }
        }
        if (hr30) RegCloseKey(hr30);
        if (pRegDelTree) pRegDelTree(HKEY_CURRENT_USER, base_path);
        g_ret = 1; g_err = 0;
        ROW("uc=%ld/%ld/%ld/%ld clp=%ld ref=%ld/%d/%ld/%ld/%ld",
            (long)r_tok, (long)r_opt, (long)r_null, (long)r_ptok,
            (long)r_clp,
            (long)rq_ok, dis != 0, (long)rd_inv, (long)re_inv, (long)rq_inv);
    }
}

/* ============================================================================
 * Group 4: nfp_pipe (S123-NFP-31 .. S123-NFP-40)
 * ============================================================================ */
typedef struct {
    WCHAR name[128];
    HANDLE ready_ev;
} S123_Pipe33Args;

static DWORD WINAPI s123_pipe33_server(LPVOID lp)
{
    S123_Pipe33Args *a = (S123_Pipe33Args *)lp;
    HANDLE hs = CreateNamedPipeW(a->name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                 PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                 1, 4096, 4096, 50, NULL);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    int conn;
    SetEvent(a->ready_ev);
    if (hs == INVALID_HANDLE_VALUE || !ev) {
        if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
        if (ev) CloseHandle(ev);
        return 1;
    }
    for (conn = 0; conn < 2; conn++) {
        OVERLAPPED ov;
        char inb[32] = {0};
        DWORD got = 0, nw = 0;
        const char *resp = (conn == 0) ? "RESPONSE_1234" : "OK2";
        DWORD rlen = (DWORD)strlen(resp);
        memset(&ov, 0, sizeof ov); ov.hEvent = ev; ResetEvent(ev);
        if (!ConnectNamedPipe(hs, &ov)) {
            DWORD e = GetLastError();
            if (e == ERROR_IO_PENDING) {
                if (WaitForSingleObject(ev, 250) != WAIT_OBJECT_0) { CancelIo(hs); break; }
                GetOverlappedResult(hs, &ov, &got, FALSE);
            } else if (e != ERROR_PIPE_CONNECTED) {
                break;
            }
        }
        memset(&ov, 0, sizeof ov); ov.hEvent = ev; ResetEvent(ev);
        if (!ReadFile(hs, inb, sizeof inb, &got, &ov)) {
            if (GetLastError() == ERROR_IO_PENDING) {
                if (WaitForSingleObject(ev, 250) != WAIT_OBJECT_0) { CancelIo(hs); DisconnectNamedPipe(hs); break; }
                GetOverlappedResult(hs, &ov, &got, FALSE);
            }
        }
        memset(&ov, 0, sizeof ov); ov.hEvent = ev; ResetEvent(ev);
        if (!WriteFile(hs, resp, rlen, &nw, &ov)) {
            if (GetLastError() == ERROR_IO_PENDING) {
                if (WaitForSingleObject(ev, 250) == WAIT_OBJECT_0) GetOverlappedResult(hs, &ov, &nw, FALSE);
                else CancelIo(hs);
            }
        }
        if (conn == 0) {
            /* Wait briefly for client to drain and close before disconnecting */
            DWORD t0 = GetTickCount();
            while (GetTickCount() - t0 < 200) {
                DWORD av = 0;
                if (!PeekNamedPipe(hs, NULL, 0, NULL, &av, NULL)) break;
                Sleep(5);
            }
        } else {
            FlushFileBuffers(hs);
        }
        DisconnectNamedPipe(hs);
    }
    CloseHandle(ev);
    CloseHandle(hs);
    return 0;
}

static void grp_nfp_pipe(int arg)
{
    fn_NtCompareObjects pNtCmpObj = (fn_NtCompareObjects)GET(g_nt, "NtCompareObjects");
    (void)arg;

    if (CASE("S123-NFP-31.pipe_message_partial_read_peek")) {
        WCHAR nm[128];
        HANDLE hs, hc;
        DWORD mode = PIPE_READMODE_MESSAGE, nw = 0;
        char pbuf[8] = {0}, buf[32] = {0};
        DWORD pr = 0, tav = 0, blm = 0, got1 = 0, e1 = 0, tav2 = 0, blm2 = 0, got2 = 0, got3 = 0;
        BOOL pk1 = 0, r1 = 0, r2 = 0, r3 = 0;
        int abc_ok = 0, defgh_ok = 0, m2_ok = 0;
        pipe_name(nm, L"p31");
        hs = CreateNamedPipeW(nm, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 50, NULL);
        hc = CreateFileW(nm, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (hs != INVALID_HANDLE_VALUE && hc != INVALID_HANDLE_VALUE) {
            SetNamedPipeHandleState(hc, &mode, NULL, NULL);
            WriteFile(hs, "ABCDEFGH", 8, &nw, NULL);
            WriteFile(hs, "1234", 4, &nw, NULL);
            pk1 = PeekNamedPipe(hc, pbuf, 3, &pr, &tav, &blm);
            SetLastError(0);
            r1 = ReadFile(hc, buf, 3, &got1, NULL);
            e1 = GetLastError();
            abc_ok = (got1 == 3 && memcmp(buf, "ABC", 3) == 0);
            PeekNamedPipe(hc, NULL, 0, NULL, &tav2, &blm2);
            memset(buf, 0, sizeof buf);
            r2 = ReadFile(hc, buf, 16, &got2, NULL);
            defgh_ok = (r2 && got2 == 5 && memcmp(buf, "DEFGH", 5) == 0);
            memset(buf, 0, sizeof buf);
            r3 = ReadFile(hc, buf, 16, &got3, NULL);
            m2_ok = (r3 && got3 == 4 && memcmp(buf, "1234", 4) == 0);
        }
        if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
        if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
        g_ret = 1; g_err = 0;
        ROW("pk1=%d/%lu/%lu/%lu rd1=%d/%lu/%lu/%d pk2=%lu/%lu rd2=%d/%lu/%d rd3=%d/%lu/%d",
            pk1 != 0, (unsigned long)pr, (unsigned long)tav, (unsigned long)blm,
            r1 != 0, (unsigned long)e1, (unsigned long)got1, abc_ok,
            (unsigned long)tav2, (unsigned long)blm2,
            r2 != 0, (unsigned long)got2, defgh_ok,
            r3 != 0, (unsigned long)got3, m2_ok);
    }

    if (CASE("S123-NFP-32.setnamedpipehandlestate_transitions")) {
        WCHAR nm_m[128], nm_b[128], f[MAX_PATH];
        HANDLE hsm, hcm, hsb, hcb, hf;
        DWORD st_init = 99, nw = 0, got_bm = 0, got_mm = 0;
        DWORD msg_m = PIPE_READMODE_MESSAGE, byte_m = PIPE_READMODE_BYTE, mc = 10, bad_m = 4, m0 = 0;
        BOOL r_bm = 0, ok_m = 0, r_mm = 0, ok_b = 0, ok_b2m = 0, ok_mc = 0, ok_bad = 0, ok_an = 0, ok_f = 0;
        DWORD e_b2m = 0, e_mc = 0, e_bad = 0, e_an = 0, e_f = 0;
        char buf[16];
        pipe_name(nm_m, L"p32m");
        pipe_name(nm_b, L"p32b");
        hsm = CreateNamedPipeW(nm_m, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 50, NULL);
        hcm = CreateFileW(nm_m, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (hsm != INVALID_HANDLE_VALUE && hcm != INVALID_HANDLE_VALUE) {
            GetNamedPipeHandleStateW(hcm, &st_init, NULL, NULL, NULL, NULL, 0);
            WriteFile(hsm, "ABCDEF", 6, &nw, NULL);
            r_bm = ReadFile(hcm, buf, 2, &got_bm, NULL);
            ok_m = SetNamedPipeHandleState(hcm, &msg_m, NULL, NULL);
            r_mm = ReadFile(hcm, buf, 16, &got_mm, NULL);
            ok_b = SetNamedPipeHandleState(hcm, &byte_m, NULL, NULL);
            SetLastError(0); ok_mc = SetNamedPipeHandleState(hcm, NULL, &mc, NULL); e_mc = GetLastError();
            SetLastError(0); ok_bad = SetNamedPipeHandleState(hcm, &bad_m, NULL, NULL); e_bad = GetLastError();
        }
        hsb = CreateNamedPipeW(nm_b, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 50, NULL);
        hcb = CreateFileW(nm_b, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (hcb != INVALID_HANDLE_VALUE) {
            SetLastError(0); ok_b2m = SetNamedPipeHandleState(hcb, &msg_m, NULL, NULL); e_b2m = GetLastError();
        }
        SetLastError(S123_SENTINEL); ok_an = SetNamedPipeHandleState(INVALID_HANDLE_VALUE, NULL, NULL, NULL); e_an = GetLastError();
        path_in(f, L"p32.txt"); write_all_file(f, "X", 1);
        hf = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            SetLastError(0); ok_f = SetNamedPipeHandleState(hf, &m0, NULL, NULL); e_f = GetLastError();
            CloseHandle(hf);
        }
        if (hcb != INVALID_HANDLE_VALUE) CloseHandle(hcb);
        if (hsb != INVALID_HANDLE_VALUE) CloseHandle(hsb);
        if (hcm != INVALID_HANDLE_VALUE) CloseHandle(hcm);
        if (hsm != INVALID_HANDLE_VALUE) CloseHandle(hsm);
        DeleteFileW(f);
        {
            char ean_s[16];
            g_ret = 1; g_err = 0;
            ROW("init=%lu bm=%d/%lu sw=%d/%d/%lu/%d b2m=%d/%lu mc=%d/%lu bad=%d/%lu an=%d/%s f=%d/%lu",
                (unsigned long)st_init, r_bm != 0, (unsigned long)got_bm,
                ok_m != 0, r_mm != 0, (unsigned long)got_mm, ok_b != 0,
                ok_b2m != 0, (unsigned long)e_b2m,
                ok_mc != 0, (unsigned long)e_mc,
                ok_bad != 0, (unsigned long)e_bad,
                ok_an != 0, fmt_err(e_an, ean_s),
                ok_f != 0, (unsigned long)e_f);
        }
    }

    if (CASE("S123-NFP-33.transactnamedpipe_and_callnamedpipe")) {
        S123_Pipe33Args args;
        HANDLE th, hc;
        char out1[16] = {0}, rest[32] = {0}, out2[16] = {0};
        DWORD got1 = 0, got_r = 0, got2 = 0, e_bm = 0, e_tr1 = 0, e_miss = 0, mode = PIPE_READMODE_MESSAGE;
        BOOL r_bm = 0, r_tr1 = 0, r_rest = 0, r_call = 0, r_miss = 0;
        int resp_ok = 0, ok2 = 0;
        memset(&args, 0, sizeof args);
        pipe_name(args.name, L"p33");
        args.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        th = CreateThread(NULL, 0, s123_pipe33_server, &args, 0, NULL);
        WaitForSingleObject(args.ready_ev, 500);

        hc = CreateFileW(args.name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (hc != INVALID_HANDLE_VALUE) {
            SetLastError(0);
            r_bm = TransactNamedPipe(hc, (void *)"REQ1", 4, out1, 4, &got1, NULL);
            e_bm = GetLastError();
            SetNamedPipeHandleState(hc, &mode, NULL, NULL);
            SetLastError(0);
            r_tr1 = TransactNamedPipe(hc, (void *)"REQ1", 4, out1, 4, &got1, NULL);
            e_tr1 = GetLastError();
            resp_ok = (got1 == 4 && memcmp(out1, "RESP", 4) == 0);
            r_rest = ReadFile(hc, rest, sizeof rest, &got_r, NULL);
            CloseHandle(hc);
        }
        Sleep(15);
        r_call = CallNamedPipeW(args.name, (void *)"REQ2", 4, out2, sizeof out2, &got2, 200);
        ok2 = (r_call && got2 == 3 && memcmp(out2, "OK2", 3) == 0);

        SetLastError(0);
        r_miss = CallNamedPipeW(L"\\\\.\\pipe\\S123_NO_SUCH_33", (void *)"X", 1, out2, sizeof out2, &got2, 50);
        e_miss = GetLastError();

        if (th) { WaitForSingleObject(th, 500); CloseHandle(th); }
        CloseHandle(args.ready_ev);
        g_ret = 1; g_err = 0;
        ROW("bm=%d/%lu tr=%d/%lu/%lu/%d rest=%d/%lu call=%d/%lu/%d miss=%d/%lu",
            r_bm != 0, (unsigned long)e_bm,
            r_tr1 != 0, (unsigned long)e_tr1, (unsigned long)got1, resp_ok,
            r_rest != 0, (unsigned long)got_r,
            r_call != 0, (unsigned long)got2, ok2,
            r_miss != 0, (unsigned long)e_miss);
    }

    if (CASE("S123-NFP-34.getnamedpipeinfo_and_handlestate")) {
        WCHAR nm[128], user[128], f[MAX_PATH];
        HANDLE hs, hc, ar = NULL, aw = NULL, hf;
        DWORD fls = 0, os = 0, is = 0, mi = 0, flc = 0, st = 0, cur = 0;
        DWORD flar = 99, flaw = 99, flf = 0;
        DWORD eu1 = 0, ecu = 0, ean = 0, ef = 0;
        BOOL oks = 0, okc = 0, okhs = 0, oku1 = 0, okcu = 0, okan = 0, okf = 0;
        int u_ne = 0;
        pipe_name(nm, L"p34");
        hs = CreateNamedPipeW(nm, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 3, 4096, 4096, 50, NULL);
        hc = CreateFileW(nm, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (hs != INVALID_HANDLE_VALUE && hc != INVALID_HANDLE_VALUE) {
            oks = GetNamedPipeInfo(hs, &fls, &os, &is, &mi);
            okc = GetNamedPipeInfo(hc, &flc, NULL, NULL, NULL);
            memset(user, 0, sizeof user);
            okhs = GetNamedPipeHandleStateW(hs, &st, &cur, NULL, NULL, user, 128);
            u_ne = (okhs && user[0] != 0);
            SetLastError(0); oku1 = GetNamedPipeHandleStateW(hs, NULL, NULL, NULL, NULL, user, 1); eu1 = GetLastError();
            SetLastError(0); okcu = GetNamedPipeHandleStateW(hc, NULL, NULL, NULL, NULL, user, 128); ecu = GetLastError();
        }
        SetLastError(S123_SENTINEL); okan = GetNamedPipeHandleStateW(INVALID_HANDLE_VALUE, NULL, NULL, NULL, NULL, NULL, 0); ean = GetLastError();
        if (CreatePipe(&ar, &aw, NULL, 0)) {
            GetNamedPipeInfo(ar, &flar, NULL, NULL, NULL);
            GetNamedPipeInfo(aw, &flaw, NULL, NULL, NULL);
            CloseHandle(ar); CloseHandle(aw);
        }
        path_in(f, L"p34.txt"); write_all_file(f, "1", 1);
        hf = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            SetLastError(0); okf = GetNamedPipeInfo(hf, &flf, NULL, NULL, NULL); ef = GetLastError();
            CloseHandle(hf);
        }
        if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
        if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
        DeleteFileW(f);
        {
            char ean_s[16];
            g_ret = 1; g_err = 0;
            ROW("info=%d/%lu/%lu/%d/%lu hs=%d/%lu/%lu/%d u1=%d/%lu cu=%d/%lu an=%d/%s anon=%lu/%lu file=%d/%lu",
                oks != 0, (unsigned long)fls, (unsigned long)mi, okc != 0, (unsigned long)flc,
                okhs != 0, (unsigned long)st, (unsigned long)cur, u_ne,
                oku1 != 0, (unsigned long)eu1, okcu != 0, (unsigned long)ecu,
                okan != 0, fmt_err(ean, ean_s),
                (unsigned long)flar, (unsigned long)flaw,
                okf != 0, (unsigned long)ef);
        }
    }

    if (CASE("S123-NFP-35.waitnamedpipe_state_matrix")) {
        WCHAR nm[128];
        HANDLE hs, hc = INVALID_HANDLE_VALUE;
        BOOL rb, rm, rl = 0, rbu = 0, rdf = 0, rg = 0;
        DWORD eb, em, ebu = 0, edf = 0, eg = 0;
        pipe_name(nm, L"p35");
        SetLastError(0); rb = WaitNamedPipeW(L"C:\\notapipe", 10); eb = GetLastError();
        SetLastError(0); rm = WaitNamedPipeW(L"\\\\.\\pipe\\S123_MISS_35", 10); em = GetLastError();
        hs = CreateNamedPipeW(nm, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 30, NULL);
        if (hs != INVALID_HANDLE_VALUE) {
            rl = WaitNamedPipeW(nm, 20);
            hc = CreateFileW(nm, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            SetLastError(0); rbu = WaitNamedPipeW(nm, 20); ebu = GetLastError();
            SetLastError(0); rdf = WaitNamedPipeW(nm, NMPWAIT_USE_DEFAULT_WAIT); edf = GetLastError();
            if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
            CloseHandle(hs);
            SetLastError(0); rg = WaitNamedPipeW(nm, 20); eg = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("bad=%d/%lu miss=%d/%lu list=%d busy=%d/%lu def=%d/%lu gone=%d/%lu",
            rb != 0, (unsigned long)eb, rm != 0, (unsigned long)em, rl != 0,
            rbu != 0, (unsigned long)ebu, rdf != 0, (unsigned long)edf, rg != 0, (unsigned long)eg);
    }

    if (CASE("S123-NFP-36.createpipe_0byte_eof_direction_seek")) {
        HANDLE ar = NULL, aw = NULL, ar2 = NULL, aw2 = NULL;
        DWORD nw0 = 99, nr = 0, nw = 0, erwr = 0, ewrd = 0, efp = 0, fpr = 0;
        DWORD goth = 0, gote = 99, eeof = 0, er0 = 0, ewbrk = 0, ew0b = 0;
        BOOL w0 = 0, rwr = 0, wrd = 0, rdhi = 0, rdeof = 0, r0eof = 0, wbrk = 0, w0brk = 0;
        char buf[8];
        if (CreatePipe(&ar, &aw, NULL, 0)) {
            w0 = WriteFile(aw, "", 0, &nw0, NULL);
            SetLastError(0); rwr = ReadFile(aw, buf, 4, &nr, NULL); erwr = GetLastError();
            SetLastError(0); wrd = WriteFile(ar, "A", 1, &nw, NULL); ewrd = GetLastError();
            SetLastError(0); fpr = SetFilePointer(ar, 0, NULL, FILE_CURRENT); efp = GetLastError();
            WriteFile(aw, "HI", 2, &nw, NULL);
            CloseHandle(aw);
            rdhi = ReadFile(ar, buf, 2, &goth, NULL);
            SetLastError(0); rdeof = ReadFile(ar, buf, 2, &gote, NULL); eeof = GetLastError();
            SetLastError(0); r0eof = ReadFile(ar, buf, 0, &nr, NULL); er0 = GetLastError();
            CloseHandle(ar);
        }
        if (CreatePipe(&ar2, &aw2, NULL, 0)) {
            CloseHandle(ar2);
            SetLastError(0); wbrk = WriteFile(aw2, "X", 1, &nw, NULL); ewbrk = GetLastError();
            SetLastError(0); w0brk = WriteFile(aw2, "", 0, &nw, NULL); ew0b = GetLastError();
            CloseHandle(aw2);
        }
        g_ret = 1; g_err = 0;
        ROW("w0=%d/%lu dir=%d/%lu/%d/%lu fp=%d/%lu eof=%d/%lu/%d/%lu/%lu/%d/%lu wbrk=%d/%lu/%d/%lu",
            w0 != 0, (unsigned long)nw0,
            rwr != 0, (unsigned long)erwr, wrd != 0, (unsigned long)ewrd,
            fpr == INVALID_SET_FILE_POINTER, (unsigned long)efp,
            rdhi != 0, (unsigned long)goth, rdeof != 0, (unsigned long)eeof, (unsigned long)gote,
            r0eof != 0, (unsigned long)er0,
            wbrk != 0, (unsigned long)ewbrk, w0brk != 0, (unsigned long)ew0b);
    }

    if (CASE("S123-NFP-37.pipe_disconnect_reconnect_0byte_msg_ov")) {
        WCHAR nm[128];
        HANDLE hs, hc1 = INVALID_HANDLE_VALUE, hc2 = INVALID_HANDLE_VALUE, ev;
        DWORD mode = PIPE_READMODE_MESSAGE, nw = 0, got0 = 99, gotp = 0, rp_err = 0, edisc2 = 0, nr = 0;
        BOOL w0m = 0, r0m = 0, rpok = 0, okd1 = 0, okd2 = 0, okrec = 0;
        OVERLAPPED ov;
        char buf[16];
        pipe_name(nm, L"p37");
        ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        hs = CreateNamedPipeW(nm, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                              PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 50, NULL);
        hc1 = CreateFileW(nm, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (hs != INVALID_HANDLE_VALUE && hc1 != INVALID_HANDLE_VALUE && ev) {
            SetNamedPipeHandleState(hc1, &mode, NULL, NULL);
            w0m = WriteFile(hc1, "", 0, &nw, NULL);
            memset(&ov, 0, sizeof ov); ov.hEvent = ev; ResetEvent(ev);
            r0m = ReadFile(hs, buf, sizeof buf, &got0, &ov);
            if (!r0m && GetLastError() == ERROR_IO_PENDING) {
                if (WaitForSingleObject(ev, 250) == WAIT_OBJECT_0) r0m = GetOverlappedResult(hs, &ov, &got0, FALSE);
                else CancelIo(hs);
            }
            WriteFile(hc1, "123456", 6, &nw, NULL);
            memset(&ov, 0, sizeof ov); ov.hEvent = ev; ResetEvent(ev);
            SetLastError(0);
            rpok = ReadFile(hs, buf, 3, &gotp, &ov);
            rp_err = GetLastError();
            if (!rpok && rp_err == ERROR_IO_PENDING) {
                if (WaitForSingleObject(ev, 250) == WAIT_OBJECT_0) {
                    SetLastError(0);
                    rpok = GetOverlappedResult(hs, &ov, &gotp, FALSE);
                    rp_err = GetLastError();
                } else {
                    CancelIo(hs);
                }
            }
            /* Drain remaining 3 bytes */
            memset(&ov, 0, sizeof ov); ov.hEvent = ev; ResetEvent(ev);
            if (!ReadFile(hs, buf, sizeof buf, &nr, &ov) && GetLastError() == ERROR_IO_PENDING) {
                if (WaitForSingleObject(ev, 250) == WAIT_OBJECT_0) GetOverlappedResult(hs, &ov, &nr, FALSE);
                else CancelIo(hs);
            }
            CloseHandle(hc1); hc1 = INVALID_HANDLE_VALUE;
            okd1 = DisconnectNamedPipe(hs);
            SetLastError(0); okd2 = DisconnectNamedPipe(hs); edisc2 = GetLastError();

            memset(&ov, 0, sizeof ov); ov.hEvent = ev; ResetEvent(ev);
            ConnectNamedPipe(hs, &ov);
            hc2 = CreateFileW(nm, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (hc2 != INVALID_HANDLE_VALUE) {
                WaitForSingleObject(ev, 250);
                WriteFile(hc2, "OK", 2, &nw, NULL);
                memset(&ov, 0, sizeof ov); ov.hEvent = ev; ResetEvent(ev);
                nr = 0;
                if (!ReadFile(hs, buf, sizeof buf, &nr, &ov) && GetLastError() == ERROR_IO_PENDING) {
                    if (WaitForSingleObject(ev, 250) == WAIT_OBJECT_0) GetOverlappedResult(hs, &ov, &nr, FALSE);
                    else CancelIo(hs);
                }
                okrec = (nr == 2 && buf[0] == 'O' && buf[1] == 'K');
                CloseHandle(hc2);
            }
        }
        if (hc1 != INVALID_HANDLE_VALUE) CloseHandle(hc1);
        if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
        if (ev) CloseHandle(ev);
        g_ret = 1; g_err = 0;
        ROW("m0=%d/%d/%lu ovp=%d/%lu/%lu disc=%d/%d/%lu reconn=%d",
            w0m != 0, r0m != 0, (unsigned long)got0,
            rpok != 0, (unsigned long)rp_err, (unsigned long)gotp,
            okd1 != 0, okd2 != 0, (unsigned long)edisc2, okrec);
    }

    if (CASE("S123-NFP-38.duplicatehandle_pseudo_closesrc_options")) {
        HANDLE self = GetCurrentProcess();
        HANDLE hp = NULL, ht = NULL, hp2 = NULL, ev1, hf, hfro = NULL, h4 = NULL, h80 = NULL;
        WCHAR f[MAX_PATH];
        BOOL okp, okt, okpcs, okcso, okro = 0, wro = 0, ok4 = 0, ok80 = 0;
        int pid_ok = 0, tid_ok = 0, closed1 = 0;
        DWORD ewro = 0, e4 = 0, e80 = 0, nw = 0;

        okp = DuplicateHandle(self, self, self, &hp, 0, FALSE, DUPLICATE_SAME_ACCESS);
        if (okp && hp) { pid_ok = (GetProcessId(hp) == GetCurrentProcessId()); CloseHandle(hp); }
        okt = DuplicateHandle(self, GetCurrentThread(), self, &ht, 0, FALSE, DUPLICATE_SAME_ACCESS);
        if (okt && ht) { tid_ok = (GetThreadId(ht) == GetCurrentThreadId()); CloseHandle(ht); }
        okpcs = DuplicateHandle(self, self, self, &hp2, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
        if (okpcs && hp2) CloseHandle(hp2);

        ev1 = CreateEventW(NULL, FALSE, FALSE, NULL);
        okcso = DuplicateHandle(self, ev1, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
        {
            BOOL cl = FALSE; DWORD ecl = 0;
            g_exc = 0;
            TRY SetLastError(0); cl = CloseHandle(ev1); ecl = GetLastError(); CATCH
            closed1 = (!cl && (ecl == ERROR_INVALID_HANDLE || g_exc != 0));
        }

        path_in(f, L"p38.txt");
        hf = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            okro = DuplicateHandle(self, hf, self, &hfro, FILE_READ_DATA, FALSE, 0);
            if (okro && hfro) {
                SetLastError(0); wro = WriteFile(hfro, "A", 1, &nw, NULL); ewro = GetLastError();
                CloseHandle(hfro);
            }
            SetLastError(0); ok4 = DuplicateHandle(self, hf, self, &h4, 0, FALSE, DUPLICATE_SAME_ACCESS | 0x4); e4 = GetLastError();
            if (ok4 && h4) CloseHandle(h4);
            SetLastError(0); ok80 = DuplicateHandle(self, hf, self, &h80, 0, FALSE, 0x80); e80 = GetLastError();
            if (ok80 && h80) CloseHandle(h80);
            CloseHandle(hf);
        }
        DeleteFileW(f);
        g_ret = 1; g_err = 0;
        ROW("ph=%d/%d/%d/%d pcs=%d cso=%d/%d ro=%d/%d/%lu opts=%d/%lu/%d/%lu",
            okp != 0, pid_ok, okt != 0, tid_ok,
            okpcs != 0, okcso != 0, closed1,
            okro != 0, wro != 0, (unsigned long)ewro,
            ok4 != 0, (unsigned long)e4, ok80 != 0, (unsigned long)e80);
    }

    if (CASE("S123-NFP-39.sethandleinformation_protect_from_close_seh")) {
        HANDLE self = GetCurrentProcess();
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL), ev2 = NULL;
        DWORD fl0 = 99, fl1 = 99, fl_unk = 99, flp = 99;
        DWORD e_unk = 0, e_sp0 = 0, e_sp1 = 0, e_cl = 0, exc_cl = 0, e_dupp = 0, e_csp = 0;
        BOOL ok0, ok_unk, ok_gp, ok_sp0, ok_sp1, r_cl = 0, ok_dupp = 0, ok_csp = 0;

        ok0 = GetHandleInformation(ev, &fl0);
        SetHandleInformation(ev, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        GetHandleInformation(ev, &fl1);

        SetLastError(0); ok_unk = SetHandleInformation(ev, 0xFFFF, 0x0004); e_unk = GetLastError();
        GetHandleInformation(ev, &fl_unk);

        ok_gp = GetHandleInformation(self, &flp);
        SetLastError(0); ok_sp0 = SetHandleInformation(self, 0, 0); e_sp0 = GetLastError();
        SetLastError(0); ok_sp1 = SetHandleInformation(self, 1, 1); e_sp1 = GetLastError();

        SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE);
        g_exc = 0;
        TRY
            SetLastError(0);
            r_cl = CloseHandle(ev);
            e_cl = GetLastError();
        CATCH
        exc_cl = g_exc;

        g_exc = 0;
        TRY
            SetLastError(0);
            ok_dupp = DuplicateHandle(self, ev, self, &ev2, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
            e_dupp = GetLastError();
        CATCH

        g_exc = 0;
        TRY
            SetLastError(0);
            ok_csp = DuplicateHandle(self, ev, NULL, NULL, 0, FALSE, DUPLICATE_CLOSE_SOURCE);
            e_csp = GetLastError();
        CATCH

        SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
        CloseHandle(ev);
        if (ev2) {
            SetHandleInformation(ev2, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
            CloseHandle(ev2);
        }
        g_ret = 1; g_err = 0;
        ROW("h0=%d/%lu/%lu unk=%d/%lu/%lu ps=%d/%lu/%d/%lu/%d/%lu prot=%d/%lu/%08lX dup=%d/%lu/%d/%lu",
            ok0 != 0, (unsigned long)fl0, (unsigned long)fl1,
            ok_unk != 0, (unsigned long)e_unk, (unsigned long)fl_unk,
            ok_gp != 0, (unsigned long)flp, ok_sp0 != 0, (unsigned long)e_sp0, ok_sp1 != 0, (unsigned long)e_sp1,
            r_cl != 0, (unsigned long)e_cl, (unsigned long)exc_cl,
            ok_dupp != 0, (unsigned long)e_dupp, ok_csp != 0, (unsigned long)e_csp);
    }

    if (CASE("S123-NFP-40.compareobjecthandles_and_getfiletype")) {
        typedef BOOL (WINAPI *fn_COH)(HANDLE, HANDLE);
        HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
        fn_COH pCOH = kb ? (fn_COH)GET(kb, "CompareObjectHandles") : NULL;
        HANDLE self = GetCurrentProcess();
        HANDLE e1, e2 = NULL, e3, f1, f2, hp, ar = NULL, aw = NULL;
        WCHAR f[MAX_PATH];
        int c_self = -1, c_dup = -1, c_diff = -1, c_2o = -1, c_proc = -1, c_inv = -1;
        DWORD einv = 0, tf, ef, tp = 0, ep = 0, tev, eev, tbad, ebad, tproc, eproc;
        NTS st_diff = -1;
        char sf[16], sp[16], sev[16], sinv[16];
        if (!pCOH) pCOH = (fn_COH)GET(g_k32, "CompareObjectHandles");

        e1 = CreateEventW(NULL, FALSE, FALSE, NULL);
        DuplicateHandle(self, e1, self, &e2, 0, FALSE, DUPLICATE_SAME_ACCESS);
        e3 = CreateEventW(NULL, FALSE, FALSE, NULL);
        path_in(f, L"p40.txt"); write_all_file(f, "1", 1);
        f1 = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        f2 = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        CreatePipe(&ar, &aw, NULL, 0);

        if (pCOH) {
            c_self = pCOH(e1, e1) != 0;
            c_dup = pCOH(e1, e2) != 0;
            c_diff = pCOH(e1, e3) != 0;
            c_2o = pCOH(f1, f2) != 0;
            c_proc = hp ? (pCOH(self, hp) != 0) : -1;
            SetLastError(S123_SENTINEL);
            c_inv = pCOH(INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE) != 0;
            einv = GetLastError();
        }
        if (pNtCmpObj) st_diff = pNtCmpObj(e1, e3);

        SetLastError(S123_SENTINEL); tf = GetFileType(f1); ef = GetLastError();
        if (ar) { SetLastError(S123_SENTINEL); tp = GetFileType(ar); ep = GetLastError(); }
        SetLastError(S123_SENTINEL); tev = GetFileType(e1); eev = GetLastError();
        SetLastError(S123_SENTINEL); tbad = GetFileType(INVALID_HANDLE_VALUE); ebad = GetLastError();
        SetLastError(S123_SENTINEL); tproc = GetFileType(self); eproc = GetLastError();

        if (ar) CloseHandle(ar);
        if (aw) CloseHandle(aw);
        if (hp) CloseHandle(hp);
        CloseHandle(f2); CloseHandle(f1);
        CloseHandle(e3); CloseHandle(e2); CloseHandle(e1);
        DeleteFileW(f);
        g_ret = 1; g_err = 0;
        ROW("cmp=%d%d%d%d%d inv=%d/%s/%08lX gft=d:%lu/%s p:%lu/%s ev:%lu/%s bad:%lu/%lu/%lu/%lu",
            c_self, c_dup, c_diff, c_2o, c_proc,
            c_inv, fmt_err(einv, sinv), (unsigned long)st_diff,
            (unsigned long)tf, fmt_err(ef, sf),
            (unsigned long)tp, fmt_err(ep, sp),
            (unsigned long)tev, fmt_err(eev, sev),
            (unsigned long)tbad, (unsigned long)ebad,
            (unsigned long)tproc, (unsigned long)eproc);
    }
}

/* ============================================================================
 * Group 5: nfp_path (S123-NFP-41 .. S123-NFP-50)
 * ============================================================================ */
static void grp_nfp_path(int arg)
{
    fn_RtlDetermineDosPathNameType_U pRtlType = (fn_RtlDetermineDosPathNameType_U)GET(g_nt, "RtlDetermineDosPathNameType_U");
    fn_RtlIsDosDeviceName_U pRtlIsDev = (fn_RtlIsDosDeviceName_U)GET(g_nt, "RtlIsDosDeviceName_U");
    fn_RtlDosPathNameToNtPathName_U_WithStatus pRtlDos2Nt = (fn_RtlDosPathNameToNtPathName_U_WithStatus)GET(g_nt, "RtlDosPathNameToNtPathName_U_WithStatus");
    fn_RtlFreeUnicodeString pRtlFreeU = (fn_RtlFreeUnicodeString)GET(g_nt, "RtlFreeUnicodeString");
    fn_RtlGetFullPathName_UEx pRtlFullEx = (fn_RtlGetFullPathName_UEx)GET(g_nt, "RtlGetFullPathName_UEx");
    (void)arg;

    if (CASE("S123-NFP-41.commandlinetoargvw_quoting_edge_matrix")) {
        typedef LPWSTR *(WINAPI *fn_CLTA)(LPCWSTR, int *);
        HMODULE sh32 = LoadLibraryW(L"shell32.dll");
        fn_CLTA pCLTA = sh32 ? (fn_CLTA)GET(sh32, "CommandLineToArgvW") : NULL;
        WCHAR exe[MAX_PATH];
        LPWSTR *av;
        int n_emp = 0, eq_exe = 0, n_sp = 0, a0_emp = 0, a1_foo = 0, n_tab = 0, t0_emp = 0;
        int n_mq = 0, n_bq = 0, bq0_eq = 0;
        int bs1 = 0, bs2 = 0, bs3 = 0, n_dq = 0, dq1_eq = 0, dq2_eq = 0;
        int n_tq = 0, n_4q = 0, q4_eq = 0, n_unc = 0, unc1_eq = 0;
        char mq0_s[16] = {0}, tq1_s[16] = {0};
        int np_null = 0;
        DWORD e_null = 0;

        GetModuleFileNameW(NULL, exe, MAX_PATH);
        if (pCLTA) {
            av = pCLTA(L"", &n_emp);
            if (av) { eq_exe = (n_emp == 1 && _wcsicmp(av[0], exe) == 0); LocalFree(av); }

            av = pCLTA(L"  foo bar", &n_sp);
            if (av) { a0_emp = (n_sp >= 1 && av[0][0] == 0); a1_foo = (n_sp >= 2 && wcscmp(av[1], L"foo") == 0); LocalFree(av); }

            av = pCLTA(L"\tfoo", &n_tab);
            if (av) { t0_emp = (n_tab >= 1 && av[0][0] == 0); LocalFree(av); }

            av = pCLTA(L"a\"b c", &n_mq);
            if (av) { if (n_mq >= 1) w_to_ascii(av[0], mq0_s, sizeof mq0_s); LocalFree(av); }

            av = pCLTA(L"\"a\\\"b\" c", &n_bq);
            if (av) { bq0_eq = (n_bq >= 1 && wcscmp(av[0], L"a\\") == 0); LocalFree(av); }

            {
                int n = 0;
                av = pCLTA(L"p \\\"a", &n);
                if (av) { bs1 = (n == 2 && wcscmp(av[1], L"\"a") == 0); LocalFree(av); }
                av = pCLTA(L"p \\\\\"a b\"", &n);
                if (av) { bs2 = (n == 2 && wcscmp(av[1], L"\\a b") == 0); LocalFree(av); }
                av = pCLTA(L"p \\\\\\\"a", &n);
                if (av) { bs3 = (n == 2 && wcscmp(av[1], L"\\\"a") == 0); LocalFree(av); }
            }

            av = pCLTA(L"p \"a\"\"b c\"", &n_dq);
            if (av) {
                dq1_eq = (n_dq >= 2 && wcscmp(av[1], L"a\"b") == 0);
                dq2_eq = (n_dq >= 3 && wcscmp(av[2], L"c") == 0);
                LocalFree(av);
            }

            av = pCLTA(L"p \"\"\"a\" b", &n_tq);
            if (av) { if (n_tq >= 2) w_to_ascii(av[1], tq1_s, sizeof tq1_s); LocalFree(av); }

            av = pCLTA(L"p \"\"\"\"", &n_4q);
            if (av) { q4_eq = (n_4q >= 2 && wcscmp(av[1], L"\"") == 0); LocalFree(av); }

            av = pCLTA(L"p \"unclosed arg", &n_unc);
            if (av) { unc1_eq = (n_unc >= 2 && wcscmp(av[1], L"unclosed arg") == 0); LocalFree(av); }

            SetLastError(0);
            av = pCLTA(L"a", NULL);
            e_null = GetLastError();
            np_null = (av == NULL);
            if (av) LocalFree(av);
        }
        g_ret = 1; g_err = 0;
        ROW("emp=%d/%d sp=%d/%d/%d tb=%d/%d a0=%d/%s/%d/%d bs=%d/%d/%d dq=%d/%d/%d tq=%d/%s q4=%d/%d unc=%d/%d np=%d/%lu",
            n_emp, eq_exe, n_sp, a0_emp, a1_foo, n_tab, t0_emp,
            n_mq, mq0_s[0] ? mq0_s : "-", n_bq, bq0_eq, bs1, bs2, bs3,
            n_dq, dq1_eq, dq2_eq, n_tq, tq1_s[0] ? tq1_s : "-", n_4q, q4_eq, n_unc, unc1_eq,
            np_null, (unsigned long)e_null);
    }

    if (CASE("S123-NFP-42.getfullpathname_drive_rel_win11_devices")) {
        WCHAR b[256], *fp = NULL;
        int eq_q = 0, fp_f = 0, eq_q0 = 0;
        int d_nul, d_con, d_prn, d_aux, d_com1, d_cin;
        int is_nultxt, is_dirnul, is_dircon, v_nul, ldev_ok;
        DWORD r_emp, e_emp, r_sp, e_sp, r_sm;
        int z0;

        SetEnvironmentVariableW(L"=Q:", L"Q:\\my\\dir");
        if (GetFullPathNameW(L"Q:sub\\f.txt", 256, b, &fp) > 0) {
            eq_q = (_wcsicmp(b, L"Q:\\my\\dir\\sub\\f.txt") == 0);
            fp_f = (fp && _wcsicmp(fp, L"f.txt") == 0);
        }
        SetEnvironmentVariableW(L"=Q:", NULL);
        if (GetFullPathNameW(L"Q:f.txt", 256, b, NULL) > 0) eq_q0 = (_wcsicmp(b, L"Q:\\f.txt") == 0);

        GetFullPathNameW(L"NUL", 256, b, NULL); d_nul = (_wcsicmp(b, L"\\\\.\\NUL") == 0);
        GetFullPathNameW(L"CON", 256, b, NULL); d_con = (_wcsicmp(b, L"\\\\.\\CON") == 0);
        GetFullPathNameW(L"PRN", 256, b, NULL); d_prn = (_wcsicmp(b, L"\\\\.\\PRN") == 0);
        GetFullPathNameW(L"AUX", 256, b, NULL); d_aux = (_wcsicmp(b, L"\\\\.\\AUX") == 0);
        GetFullPathNameW(L"COM1", 256, b, NULL); d_com1 = (_wcsicmp(b, L"\\\\.\\COM1") == 0);
        GetFullPathNameW(L"CONIN$", 256, b, NULL); d_cin = (_wcsicmp(b, L"\\\\.\\CONIN$") == 0);

        GetFullPathNameW(L"NUL.txt", 256, b, NULL); is_nultxt = (_wcsnicmp(b, L"\\\\.\\", 4) == 0);
        GetFullPathNameW(L"C:\\Windows\\NUL", 256, b, NULL); is_dirnul = (_wcsicmp(b, L"\\\\.\\NUL") == 0);
        GetFullPathNameW(L"C:\\Windows\\CON", 256, b, NULL); is_dircon = (_wcsicmp(b, L"\\\\.\\CON") == 0);
        GetFullPathNameW(L"\\\\?\\C:\\dir\\NUL", 256, b, NULL); v_nul = (_wcsicmp(b, L"\\\\?\\C:\\dir\\NUL") == 0);
        b[0] = 0; GetFullPathNameW(L"\\\\.\\", 256, b, NULL); ldev_ok = (wcscmp(b, L"\\\\.\\") == 0);

        SetLastError(0); r_emp = GetFullPathNameW(L"", 256, b, NULL); e_emp = GetLastError();
        SetLastError(0); r_sp = GetFullPathNameW(L"   ", 256, b, NULL); e_sp = GetLastError();

        wcscpy(b, L"ZZZZ");
        r_sm = GetFullPathNameW(L"C:\\abcdef.txt", 4, b, NULL);
        z0 = (b[0] == 0);

        g_ret = 1; g_err = 0;
        ROW("drv=%d/%d/%d dev=%d%d%d%d%d%d w11=%d/%d/%d/%d/%d err=%lu/%lu/%lu/%lu sm=%lu/%d",
            eq_q, fp_f, eq_q0,
            d_nul, d_con, d_prn, d_aux, d_com1, d_cin,
            is_nultxt, is_dirnul, is_dircon, v_nul, ldev_ok,
            (unsigned long)r_emp, (unsigned long)e_emp, (unsigned long)r_sp, (unsigned long)e_sp,
            (unsigned long)r_sm, z0);
    }

    if (CASE("S123-NFP-43.rtl_path_type_dosdev_dos2nt_fulluex")) {
        ULONG t1 = 0, t2 = 0, t3 = 0, t4 = 0, t5 = 0, t6 = 0, t7 = 0;
        ULONG d1 = 0, d2 = 0, d3 = 0, d4 = 0, d5 = 0;
        NTS st1 = -1, st2 = -1, st3 = -1, st4 = -1, st5 = -1, st_uex = -1;
        int eq1 = 0, eq2 = 0, eq3 = 0, eq4 = 0;
        ULONG need = 0;
        WCHAR buf[16];
        if (pRtlType) {
            t1 = pRtlType(L"\\\\srv\\sh");
            t2 = pRtlType(L"C:\\a");
            t3 = pRtlType(L"C:a");
            t4 = pRtlType(L"\\a");
            t5 = pRtlType(L"a");
            t6 = pRtlType(L"\\\\.\\a");
            t7 = pRtlType(L"\\\\.");
        }
        if (pRtlIsDev) {
            d1 = pRtlIsDev(L"NUL");
            d2 = pRtlIsDev(L"NUL.txt");
            d3 = pRtlIsDev(L"C:\\Windows\\NUL");
            d4 = pRtlIsDev(L"C:\\Windows\\CON");
            d5 = pRtlIsDev(L"\\\\.\\NUL");
        }
        if (pRtlDos2Nt && pRtlFreeU) {
            UStr nt = {0, 0, NULL};
            st1 = pRtlDos2Nt(L"C:\\a\\.\\b\\..\\c", &nt, NULL, NULL);
            if (st1 == 0 && nt.Buffer) { eq1 = (nt.Length == 20 && _wcsnicmp(nt.Buffer, L"\\??\\C:\\a\\c", 10) == 0); pRtlFreeU(&nt); }
            memset(&nt, 0, sizeof nt);
            st2 = pRtlDos2Nt(L"\\\\?\\C:\\a\\.\\b", &nt, NULL, NULL);
            if (st2 == 0 && nt.Buffer) { eq2 = (nt.Length == 24 && _wcsnicmp(nt.Buffer, L"\\??\\C:\\a\\.\\b", 12) == 0); pRtlFreeU(&nt); }
            memset(&nt, 0, sizeof nt);
            st3 = pRtlDos2Nt(L"\\\\srv\\sh\\f", &nt, NULL, NULL);
            if (st3 == 0 && nt.Buffer) { eq3 = (nt.Length == 32 && _wcsnicmp(nt.Buffer, L"\\??\\UNC\\srv\\sh\\f", 16) == 0); pRtlFreeU(&nt); }
            memset(&nt, 0, sizeof nt);
            st4 = pRtlDos2Nt(L"\\\\?\\UNC\\srv\\sh\\f", &nt, NULL, NULL);
            if (st4 == 0 && nt.Buffer) { eq4 = (nt.Length == 32 && _wcsnicmp(nt.Buffer, L"\\??\\UNC\\srv\\sh\\f", 16) == 0); pRtlFreeU(&nt); }
            memset(&nt, 0, sizeof nt);
            st5 = pRtlDos2Nt(L"", &nt, NULL, NULL);
            if (st5 == 0 && nt.Buffer) pRtlFreeU(&nt);
        }
        if (pRtlFullEx) {
            st_uex = pRtlFullEx(L"C:\\abcdef.txt", 8, buf, NULL, &need);
        }
        g_ret = 1; g_err = 0;
        ROW("pt=%lu%lu%lu%lu%lu%lu%lu dev=%lX/%lX/%lX/%lX/%lX d2n=%08lX/%d/%08lX/%d/%08lX/%d/%08lX/%d/%08lX uex=%08lX/%lu",
            (unsigned long)t1, (unsigned long)t2, (unsigned long)t3, (unsigned long)t4,
            (unsigned long)t5, (unsigned long)t6, (unsigned long)t7,
            (unsigned long)d1, (unsigned long)d2, (unsigned long)d3, (unsigned long)d4, (unsigned long)d5,
            (unsigned long)st1, eq1, (unsigned long)st2, eq2,
            (unsigned long)st3, eq3, (unsigned long)st4, eq4, (unsigned long)st5,
            (unsigned long)st_uex, (unsigned long)need);
    }

    if (CASE("S123-NFP-44.searchpath_ext_empty_dir_matrix")) {
        WCHAR base[MAX_PATH], s1[MAX_PATH], s2[MAX_PATH], dsub[MAX_PATH], f[MAX_PATH], mp[MAX_PATH * 2 + 4], buf[256];
        WCHAR *fp = NULL;
        DWORD r1, rsm, esm, rnd, end_, ree, eee, rdir, edir, rep, eep, rnp, rsp, esp, rml;
        int fp_ok;
        char esm_s[16];
        path_in(base, L"sp44");
        CreateDirectoryW(base, NULL);
        _snwprintf(s1, MAX_PATH, L"%ls\\sub1", base); CreateDirectoryW(s1, NULL);
        _snwprintf(s2, MAX_PATH, L"%ls\\sub2", base); CreateDirectoryW(s2, NULL);
        _snwprintf(dsub, MAX_PATH, L"%ls\\mydir", s1); CreateDirectoryW(dsub, NULL);
        _snwprintf(f, MAX_PATH, L"%ls\\tool.exe", s1); write_all_file(f, "MZ", 2);
        _snwprintf(f, MAX_PATH, L"%ls\\foo.txt", s2); write_all_file(f, "1", 1);
        _snwprintf(f, MAX_PATH, L"%ls\\footxt", s2); write_all_file(f, "2", 1);
        _snwprintf(mp, MAX_PATH * 2 + 4, L"%ls;%ls", s1, s2);

        r1 = SearchPathW(s1, L"tool", L".exe", 256, buf, &fp);
        fp_ok = (r1 > 0 && fp && _wcsicmp(fp, L"tool.exe") == 0);
        SetLastError(S123_SENTINEL); rsm = SearchPathW(s1, L"tool", L".exe", 4, buf, NULL); esm = GetLastError();
        SetLastError(0); rnd = SearchPathW(s2, L"foo", L"txt", 256, buf, NULL); end_ = GetLastError();
        SetLastError(0); ree = SearchPathW(s2, L"foo.txt", L"", 256, buf, NULL); eee = GetLastError();
        SetLastError(0); rdir = SearchPathW(s1, L"mydir", NULL, 256, buf, NULL); edir = GetLastError();
        SetLastError(0); rep = SearchPathW(L"", L"kernel32.dll", NULL, 256, buf, NULL); eep = GetLastError();
        rnp = SearchPathW(NULL, L"kernel32.dll", NULL, 256, buf, NULL);
        SetLastError(0); rsp = SearchPathW(s1, L"   ", NULL, 256, buf, NULL); esp = GetLastError();
        rml = SearchPathW(mp, L"foo.txt", NULL, 256, buf, NULL);

        rmtree(base);
        g_ret = 1; g_err = 0;
        ROW("ok=%d/%d sm=%d/%s nodot=%d/%lu eext=%d/%lu dir=%d/%lu ep=%d/%lu np=%d sp=%lu/%lu ml=%d",
            r1 > 0, fp_ok, rsm == r1 + 1, fmt_err(esm, esm_s),
            rnd > 0, (unsigned long)end_,
            ree > 0, (unsigned long)eee,
            rdir > 0, (unsigned long)edir,
            rep > 0, (unsigned long)eep,
            rnp > 0, (unsigned long)rsp, (unsigned long)esp, rml > 0);
    }

    if (CASE("S123-NFP-45.needcurrentdirectoryforexepath")) {
        typedef BOOL (WINAPI *fn_NCDW)(LPCWSTR);
        typedef BOOL (WINAPI *fn_NCDA)(LPCSTR);
        fn_NCDW pW = (fn_NCDW)GET(g_k32, "NeedCurrentDirectoryForExePathW");
        fn_NCDA pA = (fn_NCDA)GET(g_k32, "NeedCurrentDirectoryForExePathA");
        BOOL r1 = 0, r2 = 0, r3 = 0, r4 = 0, r5 = 0, ra = 0;
        DWORD e1 = S123_SENTINEL;
        char e1_s[16];
        SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", NULL);
        if (pW) {
            SetLastError(S123_SENTINEL);
            r1 = pW(L"foo.exe");
            e1 = GetLastError();
            SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", L"1");
            r2 = pW(L"foo.exe");
            r3 = pW(L"a\\foo.exe");
            r4 = pW(L"a/foo.exe");
            SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", L"");
            r5 = pW(L"foo.exe");
            SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", NULL);
        }
        if (pA) ra = pA("a\\b");
        g_ret = 1; g_err = 0;
        ROW("unset=%d/%s set1=%d/%d/%d setemp=%d a=%d",
            r1 != 0, fmt_err(e1, e1_s), r2 != 0, r3 != 0, r4 != 0, r5 != 0, ra != 0);
    }

    if (CASE("S123-NFP-46.formatmessage_escapes_percent_b_width")) {
        WCHAR out[128];
        DWORD nb, nb_ign, ru, eu;
        int b_sp = 0, b_lit = 0, bi_sp = 0, esc_ok = 0, z0_ok = 0, mw_ok = 0, arr_ok = 0, ign_s = 0, ign_u = 0;
        DWORD_PTR args[2];
        memset(out, 0, sizeof out);
        nb = FormatMessageW(FORMAT_MESSAGE_FROM_STRING, L"a%bc", 0, 0, out, 128, NULL);
        b_sp = (wcscmp(out, L"a c") == 0);
        b_lit = (wcscmp(out, L"abc") == 0);

        memset(out, 0, sizeof out);
        nb_ign = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, L"a%bc", 0, 0, out, 128, NULL);
        bi_sp = (wcscmp(out, L"a c") == 0);

        memset(out, 0, sizeof out);
        FormatMessageW(FORMAT_MESSAGE_FROM_STRING, L"x%ny%rz%t%.%!%%", 0, 0, out, 128, NULL);
        esc_ok = (wcscmp(out, L"x\r\ny\rz\t.!%") == 0);

        memset(out, 0, sizeof out);
        FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, L"hi%0ignored\r\n", 0, 0, out, 128, NULL);
        z0_ok = (wcscmp(out, L"hi") == 0);

        memset(out, 0, sizeof out);
        FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_MAX_WIDTH_MASK, L"line1\r\nline2", 0, 0, out, 128, NULL);
        mw_ok = (wcscmp(out, L"line1 line2") == 0);

        args[0] = (DWORD_PTR)L"Hi"; args[1] = 42;
        memset(out, 0, sizeof out);
        FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ARGUMENT_ARRAY, L"%1!s!=%2!04d!", 0, 0, out, 128, (va_list *)args);
        arr_ok = (wcscmp(out, L"Hi=0042") == 0);

        memset(out, 0, sizeof out);
        FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, L"%1!s! %2!u!", 0, 0, out, 128, NULL);
        ign_s = (wcsstr(out, L"!s!") == NULL);
        ign_u = (wcsstr(out, L"!u!") != NULL);

        SetLastError(0);
        ru = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, L"%1!", 0, 0, out, 128, NULL);
        eu = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("pb=%lu/%d/%d pbi=%lu/%d esc=%d z0=%d mw=%d arr=%d ign=%d/%d uncl=%lu/%lu",
            (unsigned long)nb, b_sp, b_lit, (unsigned long)nb_ign, bi_sp,
            esc_ok, z0_ok, mw_ok, arr_ok, ign_s, ign_u,
            (unsigned long)ru, (unsigned long)eu);
    }

    if (CASE("S123-NFP-47.formatmessage_sys_alloc_shortbuf")) {
        WCHAR wbuf[256], *wp = NULL;
        char abuf[256];
        DWORD n0, n2, nbad, ebad, rwan, ewan, raan, eaan, nal, rsm, esm, rasm, easm, rns, ens;
        SIZE_T lsz = 0;
        int wtr = 0, atr = 0;

        n0 = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, 0, 0, wbuf, 256, NULL);
        n2 = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, 2, 0, wbuf, 256, NULL);
        SetLastError(0);
        nbad = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, 0xDEADBEEFu, 0, wbuf, 256, NULL);
        ebad = GetLastError();

        SetLastError(0);
        rwan = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_IGNORE_INSERTS, L"Hi", 0, 0, NULL, 0, NULL);
        ewan = GetLastError();
        SetLastError(0);
        raan = FormatMessageA(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_IGNORE_INSERTS, "Hi", 0, 0, NULL, 0, NULL);
        eaan = GetLastError();

        nal = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_IGNORE_INSERTS, L"Hi", 0, 0, (LPWSTR)&wp, 64, NULL);
        if (wp) { lsz = LocalSize(wp); LocalFree(wp); }

        wcscpy(wbuf, L"ZZZZ");
        SetLastError(0);
        rsm = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, L"ABCDEF", 0, 0, wbuf, 4, NULL);
        esm = GetLastError();
        wtr = (wcscmp(wbuf, L"ABC") == 0);

        strcpy(abuf, "ZZZZ");
        SetLastError(0);
        rasm = FormatMessageA(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, "ABCDEF", 0, 0, abuf, 4, NULL);
        easm = GetLastError();
        atr = (strcmp(abuf, "ABC") == 0);

        SetLastError(0);
        rns = FormatMessageW(0, NULL, 0, 0, wbuf, 256, NULL);
        ens = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("sys=%d/%d/%lu/%lu aln=w:%lu/%lu,a:%lu/%lu al64=%lu/%d sm=w:%lu/%lu/%d,a:%lu/%lu/%d nosrc=%lu/%lu",
            n0 > 0, n2 > 0, (unsigned long)nbad, (unsigned long)ebad,
            (unsigned long)rwan, (unsigned long)ewan, (unsigned long)raan, (unsigned long)eaan,
            (unsigned long)nal, lsz >= 128,
            (unsigned long)rsm, (unsigned long)esm, wtr,
            (unsigned long)rasm, (unsigned long)easm, atr,
            (unsigned long)rns, (unsigned long)ens);
    }

    if (CASE("S123-NFP-48.getfileversioninfosizeex_flags_verquery")) {
        typedef DWORD (WINAPI *fn_GFVISW)(LPCWSTR, LPDWORD);
        typedef DWORD (WINAPI *fn_GFVISEXW)(DWORD, LPCWSTR, LPDWORD);
        typedef BOOL (WINAPI *fn_GFVIW)(LPCWSTR, DWORD, DWORD, LPVOID);
        typedef BOOL (WINAPI *fn_VQV)(LPCVOID, LPCWSTR, LPVOID *, PUINT);
        HMODULE ver = LoadLibraryW(L"version.dll");
        fn_GFVISW pSz = ver ? (fn_GFVISW)GET(ver, "GetFileVersionInfoSizeW") : NULL;
        fn_GFVISEXW pSzEx = ver ? (fn_GFVISEXW)GET(ver, "GetFileVersionInfoSizeExW") : NULL;
        fn_GFVIW pInfo = ver ? (fn_GFVIW)GET(ver, "GetFileVersionInfoW") : NULL;
        fn_VQV pVQV = ver ? (fn_VQV)GET(ver, "VerQueryValueW") : NULL;
        WCHAR sys[MAX_PATH], k32[MAX_PATH];
        DWORD hnd = 0xDEADBEEFu, sz = 0, szex = 0, szbad = 0, ebad = 0, sz0 = 0, e0 = 0;
        BOOL okv = 0, okr = 0, oktr = 0, okfd = 0, okbog = 0;
        UINT lfix = 0, ltr = 0, lfd = 0, lbog = 99;
        DWORD ebog = 0;
        int sig_ok = 0, p_unch = 0, l_zero = 0;

        GetSystemDirectoryW(sys, MAX_PATH - 16);
        _snwprintf(k32, MAX_PATH, L"%ls\\kernel32.dll", sys);
        if (pSz && pSzEx && pInfo && pVQV) {
            sz = pSz(k32, &hnd);
            { DWORD h2 = 1; szex = pSzEx(0x02 /* FILE_VER_GET_NEUTRAL */, k32, &h2); }
            { DWORD h3 = 1; SetLastError(0); szbad = pSzEx(0xDEAD, k32, &h3); ebad = GetLastError(); }
            { DWORD h4 = 1; SetLastError(0); sz0 = pSzEx(0, k32, &h4); e0 = GetLastError(); }
            if (sz > 0) {
                BYTE *blk = (BYTE *)malloc(sz);
                if (blk) {
                    void *pfix = NULL, *ptr = NULL, *pfd = NULL;
                    void *pbog = (void *)(ULONG_PTR)0x1234;
                    okv = pInfo(k32, 0, sz, blk);
                    if (okv) {
                        okr = pVQV(blk, L"\\", &pfix, &lfix);
                        if (okr && pfix && lfix >= 4) sig_ok = (*(const DWORD *)pfix == 0xFEEF04BDu);
                        oktr = pVQV(blk, L"\\VarFileInfo\\Translation", &ptr, &ltr);
                        if (oktr && ptr && ltr >= 4) {
                            const WORD *tr = (const WORD *)ptr;
                            WCHAR sub[96];
                            _snwprintf(sub, 96, L"\\StringFileInfo\\%04x%04x\\FileDescription", tr[0], tr[1]);
                            okfd = pVQV(blk, sub, &pfd, &lfd);
                        }
                        SetLastError(0);
                        okbog = pVQV(blk, L"\\NoSuchSubBlock", &pbog, &lbog);
                        ebog = GetLastError();
                        p_unch = (pbog == (void *)(ULONG_PTR)0x1234);
                        l_zero = (lbog == 0);
                    }
                    free(blk);
                }
            }
        }
        g_ret = 1; g_err = 0;
        ROW("sz=%d/%d ex=%d badfl=%d/%lu fl0=%d/%lu vq=%d/%d/%u/%d/%d/%d bog=%d/%lu/%d/%d",
            sz > 0, hnd == 0, szex > 0,
            szbad > 0, (unsigned long)ebad,
            sz0 > 0, (unsigned long)e0,
            okv != 0, okr != 0, lfix, sig_ok, oktr != 0, okfd != 0,
            okbog != 0, (unsigned long)ebog, p_unch, l_zero);
    }

    if (CASE("S123-NFP-49.getfileversioninfo_trunc_wlength_nonpe")) {
        typedef DWORD (WINAPI *fn_GFVISW)(LPCWSTR, LPDWORD);
        typedef BOOL (WINAPI *fn_GFVIW)(LPCWSTR, DWORD, DWORD, LPVOID);
        typedef BOOL (WINAPI *fn_VQVA)(LPCVOID, LPCSTR, LPVOID *, PUINT);
        HMODULE ver = LoadLibraryW(L"version.dll");
        fn_GFVISW pSz = ver ? (fn_GFVISW)GET(ver, "GetFileVersionInfoSizeW") : NULL;
        fn_GFVIW pInfo = ver ? (fn_GFVIW)GET(ver, "GetFileVersionInfoW") : NULL;
        fn_VQVA pVQVA = ver ? (fn_VQVA)GET(ver, "VerQueryValueA") : NULL;
        WCHAR sys[MAX_PATH], k32[MAX_PATH], fmiss[MAX_PATH], ftxt[MAX_PATH];
        DWORD h = 0, szm = 0, em = 0, szt = 0, et = 0, sz = 0;
        DWORD e92 = 0, e64 = 0, eraw = 0;
        BOOL ok92 = 0, ok64 = 0, okraw = 0, okva = 0;
        int cl92 = 0, kr92 = 0, has_fe2x = 0;
        UINT la = 0;

        GetSystemDirectoryW(sys, MAX_PATH - 16);
        _snwprintf(k32, MAX_PATH, L"%ls\\kernel32.dll", sys);
        path_in(fmiss, L"no_such_49.dll");
        path_in(ftxt, L"plain49.txt");
        write_all_file(ftxt, "hello world", 11);

        if (pSz && pInfo && pVQVA) {
            SetLastError(0); szm = pSz(fmiss, &h); em = GetLastError();
            SetLastError(0); szt = pSz(ftxt, &h); et = GetLastError();
            sz = pSz(k32, &h);
            if (sz > 92) {
                BYTE *blk = (BYTE *)malloc(sz);
                if (blk && pInfo(k32, 0, sz, blk)) {
                    WORD raw = *(const WORD *)blk;
                    BYTE b92[92], b64[64];
                    void *pa = NULL;
                    memset(b92, 0, sizeof b92);
                    SetLastError(0); ok92 = pInfo(k32, 0, 92, b92); e92 = GetLastError();
                    if (ok92) {
                        WORD w92 = *(const WORD *)b92;
                        cl92 = (w92 == 92);
                        kr92 = (w92 == raw);
                    }
                    memset(b64, 0, sizeof b64);
                    SetLastError(0); ok64 = pInfo(k32, 0, 64, b64); e64 = GetLastError();
                    if (raw > 0 && raw <= sz) {
                        BYTE *braw = (BYTE *)malloc(raw);
                        if (braw) {
                            SetLastError(0); okraw = pInfo(k32, 0, raw, braw); eraw = GetLastError();
                            free(braw);
                        }
                        if ((DWORD)raw + 4 <= sz)
                            has_fe2x = (memcmp(blk + raw, "FE2X", 4) == 0);
                    }
                    okva = pVQVA(blk, "\\", &pa, &la);
                }
                free(blk);
            }
        }
        DeleteFileW(ftxt);
        g_ret = 1; g_err = 0;
        ROW("miss=%lu/%lu txt=%lu/%lu t92=%d/%lu/%d/%d t64=%d/%lu raw=%d/%lu fe2x=%d va=%d/%u",
            (unsigned long)szm, (unsigned long)em,
            (unsigned long)szt, (unsigned long)et,
            ok92 != 0, (unsigned long)e92, cl92, kr92,
            ok64 != 0, (unsigned long)e64,
            okraw != 0, (unsigned long)eraw,
            has_fe2x, okva != 0, la);
    }

    if (CASE("S123-NFP-50.loadlibraryex_datafile_getmodulehandleex")) {
        HMODULE hm1 = NULL, hm2 = NULL, hm3 = NULL, hm4 = NULL, hdf = NULL, hir = NULL;
        WCHAR buf[260];
        BOOL ok1, okc, okb, oku;
        DWORD ec, eb, eu, gmf_df = 0, egmf = 0;
        ULONG_PTR low_df = 0, low_ir = 0;

        ok1 = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                 (LPCWSTR)(ULONG_PTR)grp_nfp_path, &hm1);
        SetLastError(0); okc = GetModuleHandleExW(3, L"kernel32.dll", &hm2); ec = GetLastError();
        SetLastError(0); okb = GetModuleHandleExW(0x10, L"kernel32.dll", &hm3); eb = GetLastError();
        SetLastError(0); oku = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                                  (LPCWSTR)(ULONG_PTR)0x1000, &hm4); eu = GetLastError();

        hdf = LoadLibraryExW(L"version.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
        if (hdf) {
            low_df = (ULONG_PTR)hdf & 3u;
            SetLastError(0);
            gmf_df = GetModuleFileNameW(hdf, buf, 260);
            egmf = GetLastError();
            FreeLibrary(hdf);
        }
        hir = LoadLibraryExW(L"version.dll", NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        if (hir) {
            low_ir = (ULONG_PTR)hir & 3u;
            FreeLibrary(hir);
        }
        g_ret = 1; g_err = 0;
        ROW("fa=%d/%d conf=%d/%lu badfl=%d/%lu unm=%d/%lu df=%d/%lu/%d/%lu ir=%d/%lu",
            ok1 != 0, hm1 == GetModuleHandleW(NULL),
            okc != 0, (unsigned long)ec,
            okb != 0, (unsigned long)eb,
            oku != 0, (unsigned long)eu,
            hdf != NULL, (unsigned long)low_df, gmf_df > 0, (unsigned long)egmf,
            hir != NULL, (unsigned long)low_ir);
    }
}

/* ============================================================================
 * Group 6: nfp_fs (S123-NFP-51 .. S123-NFP-60)
 * ============================================================================ */
typedef struct {
    ULONG NextEntryOffset;
    ULONG FileIndex;
    LARGE_INTEGER CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    LARGE_INTEGER EndOfFile, AllocationSize;
    ULONG FileAttributes, FileNameLength, EaSize;
    WCHAR FileName[1];
} S123_FULL_DIR_INFO;

typedef struct {
    ULONG NextEntryOffset;
    ULONG FileIndex;
    LARGE_INTEGER CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    LARGE_INTEGER EndOfFile, AllocationSize;
    ULONG FileAttributes, FileNameLength, EaSize;
    CCHAR ShortNameLength;
    WCHAR ShortName[12];
    LARGE_INTEGER FileId;
    WCHAR FileName[1];
} S123_ID_BOTH_DIR_INFO;

typedef struct {
    ULONG NextEntryOffset;
    ULONG FileIndex;
    LARGE_INTEGER CreationTime, LastAccessTime, LastWriteTime, ChangeTime;
    LARGE_INTEGER EndOfFile, AllocationSize;
    ULONG FileAttributes, FileNameLength, EaSize, ReparsePointTag;
    BYTE FileId[16];
    WCHAR FileName[1];
} S123_ID_EXTD_DIR_INFO;

static void grp_nfp_fs(int arg)
{
    fn_NtLockFile pNtLock = (fn_NtLockFile)GET(g_nt, "NtLockFile");
    fn_NtUnlockFile pNtUnlock = (fn_NtUnlockFile)GET(g_nt, "NtUnlockFile");
    (void)arg;

    if (CASE("S123-NFP-51.lockfileex_shared_excl_partial_autoclose")) {
        WCHAR f[MAX_PATH];
        HANDLE h1, h2;
        OVERLAPPED ov;
        BOOL s1 = 0, s2 = 0, exc = 0, pu = 0, un = 0, rres = 0, rfl = 0, acl = 0;
        DWORD eexc = 0, epu = 0, eun = 0, eres = 0, efl = 0;
        path_in(f, L"fs51.bin");
        write_all_file(f, "0123456789", 10);
        h1 = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        h2 = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE) {
            memset(&ov, 0, sizeof ov);
            s1 = LockFileEx(h1, LOCKFILE_FAIL_IMMEDIATELY, 0, 100, 0, &ov);
            ov.Offset = 50;
            s2 = LockFileEx(h2, LOCKFILE_FAIL_IMMEDIATELY, 0, 100, 0, &ov);
            ov.Offset = 75;
            SetLastError(0); exc = LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 5, 0, &ov); eexc = GetLastError();
            ov.Offset = 0;
            SetLastError(0); pu = UnlockFileEx(h1, 0, 50, 0, &ov); epu = GetLastError();
            ov.Offset = 500;
            SetLastError(0); un = UnlockFileEx(h1, 0, 100, 0, &ov); eun = GetLastError();
            ov.Offset = 0;
            SetLastError(0); rres = LockFileEx(h1, LOCKFILE_FAIL_IMMEDIATELY, 1, 10, 0, &ov); eres = GetLastError();
            SetLastError(0); rfl = LockFileEx(h1, 4, 0, 10, 0, &ov); efl = GetLastError();
            CloseHandle(h1); h1 = INVALID_HANDLE_VALUE;
            ov.Offset = 50; UnlockFileEx(h2, 0, 100, 0, &ov);
            ov.Offset = 0;
            acl = LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 100, 0, &ov);
            if (acl) UnlockFileEx(h2, 0, 100, 0, &ov);
        }
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        DeleteFileW(f);
        g_ret = 1; g_err = 0;
        ROW("sh=%d/%d exc=%d/%lu pu=%d/%lu un=%d/%lu inv=%d/%lu/%d/%lu acl=%d",
            s1 != 0, s2 != 0, exc != 0, (unsigned long)eexc,
            pu != 0, (unsigned long)epu, un != 0, (unsigned long)eun,
            rres != 0, (unsigned long)eres, rfl != 0, (unsigned long)efl, acl != 0);
    }

    if (CASE("S123-NFP-52.ntlockfile_key_isolation")) {
        WCHAR f[MAX_PATH];
        HANDLE h1, h2;
        Iosb io = { {0}, 0 };
        LARGE_INTEGER off, len;
        NTS l1 = -1, l2 = -1, ub = -1, uo = -1, lh2 = -1;
        off.QuadPart = 0; len.QuadPart = 10;
        path_in(f, L"fs52.bin");
        write_all_file(f, "0123456789", 10);
        h1 = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        h2 = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE && pNtLock && pNtUnlock) {
            l1 = pNtLock(h1, NULL, NULL, NULL, &io, &off, &len, 0x1111, TRUE, TRUE);
            l2 = pNtLock(h1, NULL, NULL, NULL, &io, &off, &len, 0x2222, TRUE, TRUE);
            ub = pNtUnlock(h1, &io, &off, &len, 0x2222);
            uo = pNtUnlock(h1, &io, &off, &len, 0x1111);
            lh2 = pNtLock(h2, NULL, NULL, NULL, &io, &off, &len, 0, TRUE, TRUE);
            if (lh2 == 0) pNtUnlock(h2, &io, &off, &len, 0);
        }
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        DeleteFileW(f);
        g_ret = 1; g_err = 0;
        ROW("l1=%08lX l2=%08lX ub=%08lX uo=%08lX h2=%08lX",
            (unsigned long)l1, (unsigned long)l2, (unsigned long)ub,
            (unsigned long)uo, (unsigned long)lh2);
    }

    if (CASE("S123-NFP-53.createfilemapping_grow_case_alignment")) {
        WCHAR f[MAX_PATH], nm1[96], nm2[96];
        HANDLE hf, hm = NULL, ho = NULL;
        LARGE_INTEGER gsz;
        void *pw = NULL, *pr = NULL, *hint = NULL, *pmis = NULL;
        DWORD epw = 0, emis = 0;
        int data_ok = 0, z_ok = 0;
        gsz.QuadPart = 0;
        path_in(f, L"fs53.bin");
        write_all_file(f, "0123456789", 10);
        _snwprintf(nm1, 96, L"Local\\TitaniaS123_Map53_%lu", (unsigned long)GetCurrentProcessId());
        _snwprintf(nm2, 96, L"Local\\titanias123_map53_%lu", (unsigned long)GetCurrentProcessId());
        hf = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            hm = CreateFileMappingW(hf, NULL, PAGE_READWRITE, 0, 8192, nm1);
            GetFileSizeEx(hf, &gsz);
            ho = OpenFileMappingW(FILE_MAP_READ, FALSE, nm2);
            if (!ho) {
                /* Fallback to exact case so access escalation, read, and alignment still run */
                HANDLE ho_ex = OpenFileMappingW(FILE_MAP_READ, FALSE, nm1);
                if (ho_ex) {
                    SetLastError(0); pw = MapViewOfFile(ho_ex, FILE_MAP_WRITE, 0, 0, 0); epw = GetLastError();
                    if (pw) UnmapViewOfFile(pw);
                    pr = MapViewOfFile(ho_ex, FILE_MAP_READ, 0, 0, 0);
                    if (pr) {
                        const BYTE *p = (const BYTE *)pr;
                        data_ok = (memcmp(p, "0123456789", 10) == 0);
                        z_ok = (p[4096] == 0);
                        UnmapViewOfFile(pr);
                    }
                    hint = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
                    if (hint) {
                        void *bad_addr = (void *)((ULONG_PTR)hint + 4096);
                        VirtualFree(hint, 0, MEM_RELEASE);
                        SetLastError(0);
                        pmis = MapViewOfFileEx(ho_ex, FILE_MAP_READ, 0, 0, 0, bad_addr);
                        emis = GetLastError();
                        if (pmis) UnmapViewOfFile(pmis);
                    }
                    CloseHandle(ho_ex);
                }
            }
            if (ho) {
                SetLastError(0); pw = MapViewOfFile(ho, FILE_MAP_WRITE, 0, 0, 0); epw = GetLastError();
                if (pw) UnmapViewOfFile(pw);
                pr = MapViewOfFile(ho, FILE_MAP_READ, 0, 0, 0);
                if (pr) {
                    const BYTE *p = (const BYTE *)pr;
                    data_ok = (memcmp(p, "0123456789", 10) == 0);
                    z_ok = (p[4096] == 0);
                    UnmapViewOfFile(pr);
                }
                hint = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
                if (hint) {
                    void *bad_addr = (void *)((ULONG_PTR)hint + 4096);
                    VirtualFree(hint, 0, MEM_RELEASE);
                    SetLastError(0);
                    pmis = MapViewOfFileEx(ho, FILE_MAP_READ, 0, 0, 0, bad_addr);
                    emis = GetLastError();
                    if (pmis) UnmapViewOfFile(pmis);
                }
                CloseHandle(ho);
            }
            if (hm) CloseHandle(hm);
            CloseHandle(hf);
        }
        DeleteFileW(f);
        g_ret = 1; g_err = 0;
        ROW("grow=%d/%lld ci=%d esc=%d/%lu rd=%d/%d/%d mis=%d/%lu",
            hm != NULL, (long long)gsz.QuadPart, ho != NULL,
            pw == NULL, (unsigned long)epw,
            pr != NULL, data_ok, z_ok,
            pmis == NULL, (unsigned long)emis);
    }

    if (CASE("S123-NFP-54.sec_reserve_lazy_commit_unmapex")) {
        typedef BOOL (WINAPI *fn_UVOFE)(PVOID, ULONG);
        HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
        fn_UVOFE pUnmapEx = kb ? (fn_UVOFE)GET(kb, "UnmapViewOfFileEx") : NULL;
        HANDLE hm;
        void *p = NULL, *pc = NULL;
        MEMORY_BASIC_INFORMATION m1, m2;
        int val_ok = 0;
        BOOL ok_bad = 0, ok_u = 0;
        DWORD e_bad = 0;
        if (!pUnmapEx) pUnmapEx = (fn_UVOFE)GET(g_k32, "UnmapViewOfFileEx");
        memset(&m1, 0, sizeof m1); memset(&m2, 0, sizeof m2);
        hm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 65536, NULL);
        if (hm) {
            p = MapViewOfFile(hm, FILE_MAP_ALL_ACCESS, 0, 0, 65536);
            if (p) {
                VirtualQuery(p, &m1, sizeof m1);
                pc = VirtualAlloc(p, 4096, MEM_COMMIT, PAGE_READWRITE);
                if (pc) {
                    *(DWORD *)pc = 0xCAFEBABEu;
                    val_ok = (*(DWORD *)pc == 0xCAFEBABEu);
                }
                VirtualQuery(p, &m2, sizeof m2);
                if (pUnmapEx) {
                    SetLastError(0); ok_bad = pUnmapEx(p, 0x4); e_bad = GetLastError();
                    ok_u = pUnmapEx(p, 0);
                } else {
                    ok_u = UnmapViewOfFile(p);
                }
            }
            CloseHandle(hm);
        }
        g_ret = 1; g_err = 0;
        ROW("sec=%d/%d q1=%08lX/%08lX cm=%d/%08lX/%d uex=%d/%lu/%d",
            hm != NULL, p != NULL,
            (unsigned long)m1.State, (unsigned long)m1.Type,
            pc != NULL, (unsigned long)m2.State, val_ok,
            ok_bad != 0, (unsigned long)e_bad, ok_u != 0);
    }

    if (CASE("S123-NFP-55.getfileinformationbyhandle_hardlink_types")) {
        WCHAR dir[MAX_PATH], fa[MAX_PATH], fb[MAX_PATH];
        HANDLE h1, h2 = INVALID_HANDLE_VALUE, hd, ar = NULL, aw = NULL;
        BY_HANDLE_FILE_INFORMATION i1, i2, i3, id, ip;
        BOOL ok1 = 0, okhl = 0, okda = 0, okd = 0, okp = 0, okinv = 0;
        DWORD ep = 0, einv = 0;
        int same_id = 0;
        memset(&i1, 0, sizeof i1); memset(&i2, 0, sizeof i2);
        memset(&i3, 0, sizeof i3); memset(&id, 0, sizeof id);
        path_in(dir, L"fs55"); CreateDirectoryW(dir, NULL);
        _snwprintf(fa, MAX_PATH, L"%ls\\a.txt", dir);
        _snwprintf(fb, MAX_PATH, L"%ls\\b.txt", dir);
        write_all_file(fa, "HELLO", 5);
        h1 = CreateFileW(fa, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h1 != INVALID_HANDLE_VALUE) {
            ok1 = GetFileInformationByHandle(h1, &i1);
            okhl = CreateHardLinkW(fb, fa, NULL);
            h2 = CreateFileW(fb, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h2 != INVALID_HANDLE_VALUE) {
                GetFileInformationByHandle(h2, &i2);
                same_id = (i1.dwVolumeSerialNumber == i2.dwVolumeSerialNumber &&
                           i1.nFileIndexHigh == i2.nFileIndexHigh &&
                           i1.nFileIndexLow == i2.nFileIndexLow);
            }
            CloseHandle(h1);
            okda = DeleteFileW(fa);
            if (h2 != INVALID_HANDLE_VALUE) {
                GetFileInformationByHandle(h2, &i3);
                CloseHandle(h2);
            }
        }
        hd = CreateFileW(dir, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (hd != INVALID_HANDLE_VALUE) {
            okd = GetFileInformationByHandle(hd, &id);
            CloseHandle(hd);
        }
        if (CreatePipe(&ar, &aw, NULL, 0)) {
            SetLastError(0); okp = GetFileInformationByHandle(ar, &ip); ep = GetLastError();
            CloseHandle(ar); CloseHandle(aw);
        }
        SetLastError(0); okinv = GetFileInformationByHandle(INVALID_HANDLE_VALUE, &ip); einv = GetLastError();
        rmtree(dir);
        g_ret = 1; g_err = 0;
        ROW("f=%d/%lu/%lu hl=%d/%lu/%d del=%d/%lu dir=%d/%d/%d p=%d/%lu inv=%d/%lu",
            ok1 != 0, (unsigned long)i1.nNumberOfLinks, (unsigned long)i1.nFileSizeLow,
            okhl != 0, (unsigned long)i2.nNumberOfLinks, same_id,
            okda != 0, (unsigned long)i3.nNumberOfLinks,
            okd != 0, (id.nFileSizeLow == 0 && id.nFileSizeHigh == 0), id.nNumberOfLinks >= 1,
            okp != 0, (unsigned long)ep, okinv != 0, (unsigned long)einv);
    }

    if (CASE("S123-NFP-56.getfileinfobyhandleex_metadata_matrix")) {
        WCHAR dir[MAX_PATH], f[MAX_PATH];
        HANDLE hf, hd;
        BYTE buf[512];
        BOOL ok0 = 0, ok1 = 0, oks = 0, okssm = 0, oksd = 0, ok8 = 0, ok9 = 0, ok16 = 0, ok17 = 0, ok13 = 0, okso = 0, okbl = 0;
        DWORD essm = 0, esd = 0, e13 = 0, eso = 0, ebl = 0;
        int eof4 = 0, has_ds = 0, fmt0 = 0, tag0 = 0;
        path_in(dir, L"fs56"); CreateDirectoryW(dir, NULL);
        _snwprintf(f, MAX_PATH, L"%ls\\f56.txt", dir);
        write_all_file(f, "ABCD", 4);
        hf = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        hd = CreateFileW(dir, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (hf != INVALID_HANDLE_VALUE && hd != INVALID_HANDLE_VALUE) {
            S123_FILE_BASIC_INFO bi;
            S123_FILE_STD_INFO si;
            ok0 = GetFileInformationByHandleEx(hf, FileBasicInfo, &bi, sizeof bi);
            ok1 = GetFileInformationByHandleEx(hf, FileStandardInfo, &si, sizeof si);
            eof4 = (ok1 && si.EndOfFile.QuadPart == 4 && si.Directory == 0);

            memset(buf, 0, sizeof buf);
            oks = GetFileInformationByHandleEx(hf, FileStreamInfo, buf, 256);
            if (oks) {
                ULONG nlen = 0;
                memcpy(&nlen, buf + 4, 4);
                has_ds = (nlen >= 14 && wcsstr((const WCHAR *)(buf + 24), L"::$DATA") != NULL);
            }
            SetLastError(0); okssm = GetFileInformationByHandleEx(hf, FileStreamInfo, buf, 32); essm = GetLastError();
            SetLastError(0); oksd = GetFileInformationByHandleEx(hd, FileStreamInfo, buf, 256); esd = GetLastError();

            memset(buf, 0, sizeof buf);
            ok8 = GetFileInformationByHandleEx(hf, FileCompressionInfo, buf, 16);
            fmt0 = (ok8 && *(WORD *)(buf + 8) == 0);
            memset(buf, 0, sizeof buf);
            ok9 = GetFileInformationByHandleEx(hf, FileAttributeTagInfo, buf, 8);
            tag0 = (ok9 && *(DWORD *)(buf + 4) == 0);
            ok16 = GetFileInformationByHandleEx(hf, (FILE_INFO_BY_HANDLE_CLASS)16, buf, 28);
            ok17 = GetFileInformationByHandleEx(hf, (FILE_INFO_BY_HANDLE_CLASS)17, buf, 4);

            SetLastError(0); ok13 = GetFileInformationByHandleEx(hf, (FILE_INFO_BY_HANDLE_CLASS)13, buf, 116); e13 = GetLastError();
            SetLastError(0); okso = GetFileInformationByHandleEx(hf, FileDispositionInfo, buf, 4); eso = GetLastError();
            SetLastError(0); okbl = GetFileInformationByHandleEx(hf, FileBasicInfo, buf, 4); ebl = GetLastError();
        }
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);
        rmtree(dir);
        g_ret = 1; g_err = 0;
        ROW("b=%d/%d/%d st=%d/%d/%d/%lu/%d/%lu ext=%d/%d/%d/%d/%d/%d rem=%d/%lu err=%d/%lu/%d/%lu",
            ok0 != 0, ok1 != 0, eof4,
            oks != 0, has_ds, okssm != 0, (unsigned long)essm, oksd != 0, (unsigned long)esd,
            ok8 != 0, fmt0, ok9 != 0, tag0, ok16 != 0, ok17 != 0,
            ok13 != 0, (unsigned long)e13,
            okso != 0, (unsigned long)eso, okbl != 0, (unsigned long)ebl);
    }

    if (CASE("S123-NFP-57.setfiletime_freeze_and_filebasicinfo")) {
        WCHAR f[MAX_PATH];
        HANDLE h, hrd;
        FILETIME past = { 0x62800000u, 0x01D5C02Cu }, frz = { 0xFFFFFFFFu, 0xFFFFFFFFu }, wt = {0, 0};
        DWORD nw = 0, enoa = 0;
        BOOL okp = 0, okfrz = 0, okro = 0, oknorm = 0, oknoa = 0;
        int eqp = 0, frz_ok = 0, is_ro = 0, wt_kept = 0, ro_clr = 0;
        path_in(f, L"fs57.txt");
        h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            S123_FILE_BASIC_INFO bi;
            WriteFile(h, "A", 1, &nw, NULL);
            okp = SetFileTime(h, NULL, NULL, &past);
            GetFileTime(h, NULL, NULL, &wt);
            eqp = (wt.dwLowDateTime == past.dwLowDateTime && wt.dwHighDateTime == past.dwHighDateTime);

            okfrz = SetFileTime(h, NULL, NULL, &frz);
            WriteFile(h, "B", 1, &nw, NULL);
            GetFileTime(h, NULL, NULL, &wt);
            frz_ok = (wt.dwLowDateTime == past.dwLowDateTime && wt.dwHighDateTime == past.dwHighDateTime);

            memset(&bi, 0, sizeof bi);
            bi.FileAttributes = FILE_ATTRIBUTE_READONLY;
            okro = SetFileInformationByHandle(h, FileBasicInfo, &bi, sizeof bi);
            is_ro = ((GetFileAttributesW(f) & FILE_ATTRIBUTE_READONLY) != 0);
            GetFileTime(h, NULL, NULL, &wt);
            wt_kept = (wt.dwLowDateTime == past.dwLowDateTime && wt.dwHighDateTime == past.dwHighDateTime);

            memset(&bi, 0, sizeof bi);
            bi.FileAttributes = FILE_ATTRIBUTE_NORMAL;
            oknorm = SetFileInformationByHandle(h, FileBasicInfo, &bi, sizeof bi);
            ro_clr = ((GetFileAttributesW(f) & FILE_ATTRIBUTE_READONLY) == 0);
            CloseHandle(h);
        }
        hrd = CreateFileW(f, FILE_READ_DATA, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hrd != INVALID_HANDLE_VALUE) {
            SetLastError(0); oknoa = SetFileTime(hrd, NULL, NULL, &past); enoa = GetLastError();
            CloseHandle(hrd);
        }
        SetFileAttributesW(f, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(f);
        g_ret = 1; g_err = 0;
        ROW("past=%d/%d frz=%d/%d ro=%d/%d/%d norm=%d/%d noa=%d/%lu",
            okp != 0, eqp, okfrz != 0, frz_ok,
            okro != 0, is_ro, wt_kept, oknorm != 0, ro_clr,
            oknoa != 0, (unsigned long)enoa);
    }

    if (CASE("S123-NFP-58.setfileinfobyhandle_rename_rootdir_prio")) {
        WCHAR dir[MAX_PATH], fa[MAX_PATH], fb[MAX_PATH];
        HANDLE ha, hdir;
        BYTE rbuf[1024];
        S123_FILE_RENAME_INFO *ri = (S123_FILE_RENAME_INFO *)rbuf;
        BOOL okd1 = 0, okd0 = 0, okeof = 0, okal = 0, okp2 = 0, okp1 = 0, okp3 = 0;
        BOOL okrn0 = 0, okrn1 = 0, okrr = 0, okc99 = 0;
        DWORD ep3 = 0, ern0 = 0, err = 0, ec99 = 0;
        int sz4096 = 0, sz2 = 0;
        path_in(dir, L"fs58"); CreateDirectoryW(dir, NULL);
        _snwprintf(fa, MAX_PATH, L"%ls\\a.txt", dir);
        _snwprintf(fb, MAX_PATH, L"%ls\\b.txt", dir);
        write_all_file(fa, "AAAA", 4);
        write_all_file(fb, "BBBB", 4);
        ha = CreateFileW(fa, GENERIC_READ | GENERIC_WRITE | DELETE, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        hdir = CreateFileW(dir, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (ha != INVALID_HANDLE_VALUE) {
            BYTE d1 = 1, d0 = 0;
            LARGE_INTEGER szv, qsz;
            ULONG pr;
            okd1 = SetFileInformationByHandle(ha, FileDispositionInfo, &d1, 1);
            okd0 = SetFileInformationByHandle(ha, FileDispositionInfo, &d0, 1);

            szv.QuadPart = 4096;
            okeof = SetFileInformationByHandle(ha, FileEndOfFileInfo, &szv, sizeof szv);
            GetFileSizeEx(ha, &qsz); sz4096 = (qsz.QuadPart == 4096);
            szv.QuadPart = 2;
            okal = SetFileInformationByHandle(ha, FileAllocationInfo, &szv, sizeof szv);
            GetFileSizeEx(ha, &qsz); sz2 = (qsz.QuadPart == 2);

            pr = 2; okp2 = SetFileInformationByHandle(ha, FileIoPriorityHintInfo, &pr, 4);
            pr = 1; okp1 = SetFileInformationByHandle(ha, FileIoPriorityHintInfo, &pr, 4);
            pr = 3; SetLastError(0); okp3 = SetFileInformationByHandle(ha, FileIoPriorityHintInfo, &pr, 4); ep3 = GetLastError();

            {
                ULONG blen = (ULONG)(wcslen(fb) * sizeof(WCHAR));
                memset(rbuf, 0, sizeof rbuf);
                ri->ReplaceIfExists = 0;
                ri->RootDirectory = NULL;
                ri->FileNameLength = blen;
                memcpy(ri->FileName, fb, blen);
                SetLastError(0);
                okrn0 = SetFileInformationByHandle(ha, FileRenameInfo, ri, (DWORD)(offsetof(S123_FILE_RENAME_INFO, FileName) + blen));
                ern0 = GetLastError();

                ri->ReplaceIfExists = 1;
                okrn1 = SetFileInformationByHandle(ha, FileRenameInfo, ri, (DWORD)(offsetof(S123_FILE_RENAME_INFO, FileName) + blen));
            }
            if (hdir != INVALID_HANDLE_VALUE) {
                const WCHAR *rel = L"c.txt";
                ULONG rlen = (ULONG)(wcslen(rel) * sizeof(WCHAR));
                memset(rbuf, 0, sizeof rbuf);
                ri->ReplaceIfExists = 0;
                ri->RootDirectory = hdir;
                ri->FileNameLength = rlen;
                memcpy(ri->FileName, rel, rlen);
                SetLastError(0);
                okrr = SetFileInformationByHandle(ha, FileRenameInfo, ri, (DWORD)(offsetof(S123_FILE_RENAME_INFO, FileName) + rlen));
                err = GetLastError();
            }
            SetLastError(0); okc99 = SetFileInformationByHandle(ha, (FILE_INFO_BY_HANDLE_CLASS)99, &pr, 4); ec99 = GetLastError();
            CloseHandle(ha);
        }
        if (hdir != INVALID_HANDLE_VALUE) CloseHandle(hdir);
        rmtree(dir);
        g_ret = 1; g_err = 0;
        ROW("disp=%d/%d sz=%d/%d/%d/%d prio=%d/%d/%d/%lu rn=%d/%lu/%d rroot=%d/%lu c99=%d/%lu",
            okd1 != 0, okd0 != 0,
            okeof != 0, sz4096, okal != 0, sz2,
            okp2 != 0, okp1 != 0, okp3 != 0, (unsigned long)ep3,
            okrn0 != 0, (unsigned long)ern0, okrn1 != 0,
            okrr != 0, (unsigned long)err,
            okc99 != 0, (unsigned long)ec99);
    }

    if (CASE("S123-NFP-59.getfileinfobyhandleex_dir_enum_classes")) {
        WCHAR dir[MAX_PATH], f[MAX_PATH];
        HANDLE hd, hd2, hf;
        BYTE buf[4096];
        int cnt14 = 0, id10_nz = 0, id19_nz = 0;
        DWORD e_end14 = 0, esm = 0, ereg = 0;
        BOOL ok_rst = 0, ok10 = 0, ok19 = 0, oksm = 0, okreg = 0;
        path_in(dir, L"de59"); CreateDirectoryW(dir, NULL);
        _snwprintf(f, MAX_PATH, L"%ls\\x.txt", dir); write_all_file(f, "1", 1);
        _snwprintf(f, MAX_PATH, L"%ls\\y.txt", dir); write_all_file(f, "2", 1);
        _snwprintf(f, MAX_PATH, L"%ls\\very_long_filename_1234567890.txt", dir); write_all_file(f, "3", 1);

        hd = CreateFileW(dir, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (hd != INVALID_HANDLE_VALUE) {
            int safety = 0;
            while (safety++ < 32) {
                SetLastError(0);
                if (!GetFileInformationByHandleEx(hd, (FILE_INFO_BY_HANDLE_CLASS)14, buf, sizeof buf)) {
                    e_end14 = GetLastError();
                    break;
                }
                {
                    BYTE *cur = buf;
                    for (;;) {
                        S123_FULL_DIR_INFO *e = (S123_FULL_DIR_INFO *)cur;
                        cnt14++;
                        if (e->NextEntryOffset == 0) break;
                        cur += e->NextEntryOffset;
                    }
                }
            }
            ok_rst = GetFileInformationByHandleEx(hd, (FILE_INFO_BY_HANDLE_CLASS)15, buf, sizeof buf);
            CloseHandle(hd);
        }

        hd = CreateFileW(dir, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (hd != INVALID_HANDLE_VALUE) {
            ok10 = GetFileInformationByHandleEx(hd, FileIdBothDirectoryInfo, buf, sizeof buf);
            if (ok10) {
                BYTE *cur = buf;
                for (;;) {
                    S123_ID_BOTH_DIR_INFO *e = (S123_ID_BOTH_DIR_INFO *)cur;
                    if (e->FileNameLength == 10 && _wcsnicmp(e->FileName, L"x.txt", 5) == 0 && e->FileId.QuadPart != 0)
                        id10_nz = 1;
                    if (e->NextEntryOffset == 0) break;
                    cur += e->NextEntryOffset;
                }
            }
            CloseHandle(hd);
        }

        hd = CreateFileW(dir, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (hd != INVALID_HANDLE_VALUE) {
            ok19 = GetFileInformationByHandleEx(hd, (FILE_INFO_BY_HANDLE_CLASS)19, buf, sizeof buf);
            if (ok19) {
                BYTE *cur = buf;
                for (;;) {
                    S123_ID_EXTD_DIR_INFO *e = (S123_ID_EXTD_DIR_INFO *)cur;
                    if (e->FileNameLength == 10 && _wcsnicmp(e->FileName, L"x.txt", 5) == 0) {
                        int k;
                        for (k = 0; k < 16; k++) if (e->FileId[k] != 0) { id19_nz = 1; break; }
                    }
                    if (e->NextEntryOffset == 0) break;
                    cur += e->NextEntryOffset;
                }
            }
            CloseHandle(hd);
        }

        hd2 = CreateFileW(dir, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (hd2 != INVALID_HANDLE_VALUE) {
            /* Exhaust . and .. and short names if needed; test tiny 72B buffer right on first non-fit */
            int safety = 0;
            while (safety++ < 16) {
                SetLastError(0);
                oksm = GetFileInformationByHandleEx(hd2, (FILE_INFO_BY_HANDLE_CLASS)14, buf, 72);
                esm = GetLastError();
                if (!oksm) break;
            }
            CloseHandle(hd2);
        }

        _snwprintf(f, MAX_PATH, L"%ls\\x.txt", dir);
        hf = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            SetLastError(0);
            okreg = GetFileInformationByHandleEx(hf, (FILE_INFO_BY_HANDLE_CLASS)14, buf, sizeof buf);
            ereg = GetLastError();
            CloseHandle(hf);
        }
        rmtree(dir);
        g_ret = 1; g_err = 0;
        ROW("f14=%d/%lu rst=%d idb=%d/%d ide=%d/%d sm=%d/%lu reg=%d/%lu",
            cnt14 >= 5, (unsigned long)e_end14, ok_rst != 0,
            ok10 != 0, id10_nz, ok19 != 0, id19_nz,
            oksm != 0, (unsigned long)esm, okreg != 0, (unsigned long)ereg);
    }

    if (CASE("S123-NFP-60.sparse_fsctl_and_createhardlink_errors")) {
        WCHAR dir[MAX_PATH], f[MAX_PATH], fl1[MAX_PATH], fl2[MAX_PATH], fmiss[MAX_PATH];
        HANDLE h;
        BYTE *chunk;
        DWORD br = 0, br_sm = 0, ezb = 0, eqr_sm = 0, eunsp = 0, emiss = 0, edir = 0, eex = 0;
        BOOL ok_sp = 0, ok_zd = 0, ok_zdb = 0, ok_qr = 0, ok_qr_sm = 0, ok_unsp = 0;
        BOOL hl_miss = 0, hl_dir = 0, hl_ex = 0;
        int is_sp = 0, z_read = 0, n_ranges = 0;
        path_in(dir, L"sp60"); CreateDirectoryW(dir, NULL);
        _snwprintf(f, MAX_PATH, L"%ls\\sp60.bin", dir);
        _snwprintf(fl1, MAX_PATH, L"%ls\\link1.bin", dir);
        _snwprintf(fl2, MAX_PATH, L"%ls\\link2.bin", dir);
        _snwprintf(fmiss, MAX_PATH, L"%ls\\no_such.bin", dir);

        h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            chunk = (BYTE *)malloc(262144);
            if (chunk) {
                DWORD nw = 0;
                memset(chunk, 0x55, 262144);
                WriteFile(h, chunk, 262144, &nw, NULL);
                free(chunk);
            }
            ok_sp = DeviceIoControl(h, 0x000900C4u /* FSCTL_SET_SPARSE */, NULL, 0, NULL, 0, &br, NULL);
            is_sp = ((GetFileAttributesW(f) & FILE_ATTRIBUTE_SPARSE_FILE) != 0);

            {
                struct { LARGE_INTEGER FileOffset; LARGE_INTEGER BeyondFinalZero; } zd;
                BYTE b = 0x55;
                DWORD nr = 0;
                zd.FileOffset.QuadPart = 65536;
                zd.BeyondFinalZero.QuadPart = 196608;
                ok_zd = DeviceIoControl(h, 0x000980C8u /* FSCTL_SET_ZERO_DATA */, &zd, sizeof zd, NULL, 0, &br, NULL);
                SetFilePointer(h, 65536, NULL, FILE_BEGIN);
                if (ReadFile(h, &b, 1, &nr, NULL) && nr == 1) z_read = (b == 0);

                zd.FileOffset.QuadPart = 100;
                zd.BeyondFinalZero.QuadPart = 50;
                SetLastError(0);
                ok_zdb = DeviceIoControl(h, 0x000980C8u, &zd, sizeof zd, NULL, 0, &br, NULL);
                ezb = GetLastError();
            }
            {
                struct { LARGE_INTEGER FileOffset; LARGE_INTEGER Length; } qry, out[8];
                qry.FileOffset.QuadPart = 0; qry.Length.QuadPart = 262144;
                memset(out, 0, sizeof out);
                ok_qr = DeviceIoControl(h, 0x000940CFu /* FSCTL_QUERY_ALLOCATED_RANGES */, &qry, sizeof qry, out, sizeof out, &br, NULL);
                n_ranges = (int)(br / sizeof(out[0]));
                SetLastError(0);
                ok_qr_sm = DeviceIoControl(h, 0x000940CFu, &qry, sizeof qry, out, sizeof(out[0]), &br_sm, NULL);
                eqr_sm = GetLastError();
            }
            {
                BYTE set_false = 0;
                SetLastError(0);
                ok_unsp = DeviceIoControl(h, 0x000900C4u, &set_false, 1, NULL, 0, &br, NULL);
                eunsp = GetLastError();
            }
            CloseHandle(h);
        }
        SetLastError(0); hl_miss = CreateHardLinkW(fl1, fmiss, NULL); emiss = GetLastError();
        SetLastError(0); hl_dir = CreateHardLinkW(fl1, dir, NULL); edir = GetLastError();
        write_all_file(fl2, "X", 1);
        SetLastError(0); hl_ex = CreateHardLinkW(fl2, f, NULL); eex = GetLastError();
        rmtree(dir);
        g_ret = 1; g_err = 0;
        ROW("sp=%d/%d zd=%d/%d/%d/%lu qr=%d/%d/%d/%lu/%lu unsp=%d/%lu hl=%d/%lu/%d/%lu/%d/%lu",
            ok_sp != 0, is_sp,
            ok_zd != 0, z_read, ok_zdb != 0, (unsigned long)ezb,
            ok_qr != 0, n_ranges >= 2, ok_qr_sm != 0, (unsigned long)eqr_sm, (unsigned long)br_sm,
            ok_unsp != 0, (unsigned long)eunsp,
            hl_miss != 0, (unsigned long)emiss,
            hl_dir != 0, (unsigned long)edir,
            hl_ex != 0, (unsigned long)eex);
    }
}

/* ==== Local GUIDs (no uuid.lib drift across MSVC / MinGW) ==== */
static const GUID S123_IID_IUnknown          = { 0x00000000u, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID S123_FOLDERID_LocalAppData = { 0xF1B32785u, 0x6FBA, 0x4FCF, { 0x9D,0x55,0x7B,0x8E,0x7F,0x15,0x70,0x91 } };
static const GUID S123_FOLDERID_Computer     = { 0x0AC0837Cu, 0xBBF8, 0x452A, { 0x85,0x0D,0x79,0xD0,0x8E,0x66,0x7C,0xA7 } };
static const GUID S123_FOLDERID_Desktop      = { 0xB4BFCC3Au, 0xDB2C, 0x424C, { 0xB0,0x29,0x7F,0xE9,0x9A,0x87,0xC6,0x41 } };
static const GUID S123_BOGUS_GUID            = { 0xDEADBEEFu, 0x1234, 0x5678, { 0x9A,0xBC,0xDE,0xF0,0x11,0x22,0x33,0x44 } };
static const GUID S123_IID_IShellItem        = { 0x43826D1Eu, 0xE718, 0x42EE, { 0xBC,0x55,0xA1,0xE2,0x61,0xC3,0x7B,0xFE } };
static const GUID S123_IID_IPropertyStore    = { 0x886D8EEBu, 0x8CF2, 0x4446, { 0x8D,0x02,0xCD,0xBA,0x1D,0xBD,0xCF,0x99 } };
static const GUID S123_IID_IComThreadingInfo = { 0x000001CEu, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID S123_IID_IContextCallback  = { 0x000001DAu, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID S123_IID_IObjContext       = { 0x000001C6u, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID S123_IID_ID3D10Blob        = { 0x8BA5FB08u, 0x5195, 0x40E2, { 0xAC,0x58,0x0D,0x98,0x9C,0x3A,0x01,0x02 } };
static const GUID S123_IID_ID3D11ShaderRefl  = { 0x8D536CA1u, 0x0CCA, 0x4956, { 0xA8,0x37,0x78,0x69,0x63,0x75,0x55,0x84 } };
static const GUID S123_MF_MT_MAJOR_TYPE      = { 0x48EBA18Eu, 0xF8C9, 0x4687, { 0xBF,0x11,0x0A,0x74,0xC9,0xF9,0x6A,0x8F } };
static const GUID S123_MF_MT_SUBTYPE         = { 0xF7E34C9Au, 0x42E8, 0x4714, { 0xB7,0x4B,0xCB,0x29,0xD7,0x2C,0x35,0xE5 } };
static const GUID S123_MF_MT_FRAME_SIZE      = { 0x1652C33Du, 0xD6B2, 0x4012, { 0xB8,0x34,0x72,0x03,0x08,0x49,0xA3,0x7D } };
static const GUID S123_MF_MT_FRAME_RATE      = { 0xC459A2E8u, 0x3D2C, 0x4E44, { 0xB1,0x32,0xFE,0xE5,0x15,0x6C,0x7B,0xB0 } };
static const GUID S123_MF_MT_ALL_SAMPLES_IND = { 0xC9173739u, 0x5E56, 0x461C, { 0xB7,0x13,0x46,0xFB,0x99,0x5C,0xB9,0x5F } };
static const GUID S123_MFMediaType_Video     = { 0x73646976u, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };
static const GUID S123_MFVideoFormat_NV12    = { 0x3231564Eu, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x38,0x9B,0x71 } };

typedef struct { GUID fmtid; DWORD pid; } S123_PROPKEY;

/* ============================================================================
 * Group 7: cms_shell (S123-CMS-01 .. S123-CMS-10)
 * ============================================================================ */
static HRESULT si_get_parent(void *si, void **par)
{
    typedef HRESULT (STDMETHODCALLTYPE *fn_t)(void *, void **);
    return ((fn_t)vtbl_of(si)[4])(si, par);
}
static HRESULT si_get_display_name(void *si, DWORD sigdn, LPWSTR *out)
{
    typedef HRESULT (STDMETHODCALLTYPE *fn_t)(void *, DWORD, LPWSTR *);
    return ((fn_t)vtbl_of(si)[5])(si, sigdn, out);
}
static HRESULT si_get_attributes(void *si, DWORD mask, DWORD *out)
{
    typedef HRESULT (STDMETHODCALLTYPE *fn_t)(void *, DWORD, DWORD *);
    return ((fn_t)vtbl_of(si)[6])(si, mask, out);
}
static HRESULT si_compare(void *si, void *other, DWORD hint, int *order)
{
    typedef HRESULT (STDMETHODCALLTYPE *fn_t)(void *, void *, DWORD, int *);
    return ((fn_t)vtbl_of(si)[7])(si, other, hint, order);
}

static void grp_cms_shell(int arg)
{
    HMODULE sh32 = LoadLibraryW(L"shell32.dll");
    HMODULE shlw = LoadLibraryW(L"shlwapi.dll");
    HMODULE urlm = LoadLibraryW(L"urlmon.dll");
    HMODULE psys = LoadLibraryW(L"propsys.dll");
    (void)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    if (CASE("S123-CMS-01.shgetknownfolderpath_and_shgetfolderpath")) {
        typedef HRESULT (WINAPI *fn_GKFP)(const GUID *, DWORD, HANDLE, PWSTR *);
        typedef HRESULT (WINAPI *fn_GFP)(HWND, int, HANDLE, DWORD, LPWSTR);
        fn_GKFP pGKFP = sh32 ? (fn_GKFP)GET(sh32, "SHGetKnownFolderPath") : NULL;
        fn_GFP pGFP = sh32 ? (fn_GFP)GET(sh32, "SHGetFolderPathW") : NULL;
        PWSTR p = (PWSTR)(ULONG_PTR)0x1234;
        HRESULT hr_ok = E_NOTIMPL, hr_virt = E_NOTIMPL, hr_bog = E_NOTIMPL;
        HRESULT hr_cur = E_NOTIMPL, hr_def = E_NOTIMPL, hr_bad = E_NOTIMPL;
        int len_gt0 = 0, trail_bs = 0, v_null = 0, b_null = 0, eq = 0, fp_tr = 0;
        WCHAR b1[MAX_PATH] = {0}, b2[MAX_PATH] = {0};

        if (pGKFP) {
            p = NULL;
            hr_ok = pGKFP(&S123_FOLDERID_LocalAppData, 0, NULL, &p);
            if (SUCCEEDED(hr_ok) && p) {
                size_t l = wcslen(p);
                len_gt0 = (l > 0);
                trail_bs = (l > 0 && p[l - 1] == L'\\');
                CoTaskMemFree(p);
            }
            p = (PWSTR)(ULONG_PTR)0x1234;
            hr_virt = pGKFP(&S123_FOLDERID_Computer, 0, NULL, &p);
            v_null = (p == NULL);
            if (SUCCEEDED(hr_virt) && p) CoTaskMemFree(p);

            p = (PWSTR)(ULONG_PTR)0x1234;
            hr_bog = pGKFP(&S123_BOGUS_GUID, 0, NULL, &p);
            b_null = (p == NULL);
            if (SUCCEEDED(hr_bog) && p) CoTaskMemFree(p);
        }
        if (pGFP) {
            hr_cur = pGFP(NULL, 0x001A /* CSIDL_APPDATA */, NULL, 0, b1);
            hr_def = pGFP(NULL, 0x001A, NULL, 1, b2);
            eq = (SUCCEEDED(hr_cur) && SUCCEEDED(hr_def) && _wcsicmp(b1, b2) == 0);
            if (b1[0]) fp_tr = (b1[wcslen(b1) - 1] == L'\\');
            hr_bad = pGFP(NULL, 0x7FFF, NULL, 0, b1);
        }
        g_ret = 1; g_err = 0;
        ROW("ok=%08lX/%d/%d virt=%08lX/%d bogus=%08lX/%d fp=%08lX/%08lX/%d/%d bad=%08lX",
            (unsigned long)hr_ok, len_gt0, trail_bs,
            (unsigned long)hr_virt, v_null,
            (unsigned long)hr_bog, b_null,
            (unsigned long)hr_cur, (unsigned long)hr_def, eq, fp_tr,
            (unsigned long)hr_bad);
    }

    if (CASE("S123-CMS-02.shcreateitemfromparsingname_getdisplayname_parent")) {
        typedef HRESULT (WINAPI *fn_SCIFPN)(PCWSTR, IBindCtx *, const GUID *, void **);
        typedef HRESULT (WINAPI *fn_SGKFI)(const GUID *, DWORD, HANDLE, const GUID *, void **);
        fn_SCIFPN pCreate = sh32 ? (fn_SCIFPN)GET(sh32, "SHCreateItemFromParsingName") : NULL;
        fn_SGKFI pDeskItem = sh32 ? (fn_SGKFI)GET(sh32, "SHGetKnownFolderItem") : NULL;
        WCHAR dir[MAX_PATH], f[MAX_PATH];
        void *si = NULL, *par = NULL, *si2 = NULL, *desk = NULL, *dp = NULL;
        HRESULT hr_f = E_NOTIMPL, hr_badsig = E_NOTIMPL, hr_p = E_NOTIMPL, hr_miss = E_NOTIMPL, hr_dp = E_NOTIMPL;
        int fs_eq = 0, norm_eq = 0, url_ok = 0, par_eq = 0;
        path_in(dir, L"cms02"); CreateDirectoryW(dir, NULL);
        _snwprintf(f, MAX_PATH, L"%ls\\s123_item.txt", dir);
        write_all_file(f, "hi", 2);

        if (pCreate) {
            hr_f = pCreate(f, NULL, &S123_IID_IShellItem, &si);
            if (SUCCEEDED(hr_f) && si) {
                LPWSTR s = NULL;
                if (SUCCEEDED(si_get_display_name(si, 0x80058000u /* FILESYSPATH */, &s)) && s) {
                    fs_eq = (_wcsicmp(s, f) == 0);
                    CoTaskMemFree(s); s = NULL;
                }
                if (SUCCEEDED(si_get_display_name(si, 0 /* NORMALDISPLAY */, &s)) && s) {
                    norm_eq = (_wcsicmp(s, L"s123_item.txt") == 0);
                    CoTaskMemFree(s); s = NULL;
                }
                if (SUCCEEDED(si_get_display_name(si, 0x80068000u /* URL */, &s)) && s) {
                    size_t l = wcslen(s);
                    url_ok = (_wcsnicmp(s, L"file:///", 8) == 0 && l >= 13 && _wcsicmp(s + l - 13, L"s123_item.txt") == 0);
                    CoTaskMemFree(s); s = NULL;
                }
                hr_badsig = si_get_display_name(si, 0x12345678u, &s);
                if (SUCCEEDED(hr_badsig) && s) CoTaskMemFree(s);

                hr_p = si_get_parent(si, &par);
                if (SUCCEEDED(hr_p) && par) {
                    if (SUCCEEDED(si_get_display_name(par, 0x80058000u, &s)) && s) {
                        par_eq = (_wcsicmp(s, dir) == 0);
                        CoTaskMemFree(s);
                    }
                    com_rel(par);
                }
                com_rel(si);
            }
            hr_miss = pCreate(L"C:\\__s123_no_such_file_9999__.txt", NULL, &S123_IID_IShellItem, &si2);
            if (si2) com_rel(si2);

            if (pDeskItem && SUCCEEDED(pDeskItem(&S123_FOLDERID_Desktop, 0, NULL, &S123_IID_IShellItem, &desk)) && desk) {
                hr_dp = si_get_parent(desk, &dp);
                if (dp) com_rel(dp);
                com_rel(desk);
            } else if (SUCCEEDED(pCreate(L"", NULL, &S123_IID_IShellItem, &desk)) && desk) {
                hr_dp = si_get_parent(desk, &dp);
                if (dp) com_rel(dp);
                com_rel(desk);
            }
        }
        rmtree(dir);
        g_ret = 1; g_err = 0;
        ROW("f=%08lX dn=%d/%d/%d/%08lX par=%08lX/%d miss=%08lX deskp=%08lX",
            (unsigned long)hr_f, fs_eq, norm_eq, url_ok, (unsigned long)hr_badsig,
            (unsigned long)hr_p, par_eq, (unsigned long)hr_miss, (unsigned long)hr_dp);
    }

    if (CASE("S123-CMS-03.ishellitem_compare_and_getattributes")) {
        typedef HRESULT (WINAPI *fn_SCIFPN)(PCWSTR, IBindCtx *, const GUID *, void **);
        fn_SCIFPN pCreate = sh32 ? (fn_SCIFPN)GET(sh32, "SHCreateItemFromParsingName") : NULL;
        WCHAR dir[MAX_PATH], fa[MAX_PATH], fA[MAX_PATH], fb[MAX_PATH];
        void *sA = NULL, *sA2 = NULL, *sB = NULL, *sD = NULL;
        HRESULT hr1 = -1, hr2 = -1, hr3 = -1, hrab = -1, hrba = -1, hrn = -1, hra1 = -1, hra2 = -1;
        int o1 = 99, o2 = 99, o3 = 99, oab = 0, oba = 0;
        DWORD att1 = 0, att2 = 0;
        const DWORD MASK = 0x40000000u | 0x20000000u; /* SFGAO_FILESYSTEM | SFGAO_FOLDER */
        path_in(dir, L"cms03"); CreateDirectoryW(dir, NULL);
        _snwprintf(fa, MAX_PATH, L"%ls\\a.txt", dir);
        _snwprintf(fA, MAX_PATH, L"%ls\\A.TXT", dir);
        _snwprintf(fb, MAX_PATH, L"%ls\\b.txt", dir);
        write_all_file(fa, "a", 1);
        write_all_file(fb, "b", 1);

        if (pCreate) {
            pCreate(fa, NULL, &S123_IID_IShellItem, &sA);
            pCreate(fA, NULL, &S123_IID_IShellItem, &sA2);
            pCreate(fb, NULL, &S123_IID_IShellItem, &sB);
            pCreate(dir, NULL, &S123_IID_IShellItem, &sD);
            if (sA && sA2 && sB && sD) {
                hr1 = si_compare(sA, sA2, 0 /* SICHINT_DISPLAY */, &o1);
                hr2 = si_compare(sA, sA2, 0x10000000u /* SICHINT_CANONICAL */, &o2);
                hr3 = si_compare(sA, sA2, 0x80000000u /* SICHINT_ALLFIELDS */, &o3);
                hrab = si_compare(sA, sB, 0, &oab);
                hrba = si_compare(sB, sA, 0, &oba);
                hrn = si_compare(sA, NULL, 0, &o1);
                hra1 = si_get_attributes(sA, MASK, &att1);
                hra2 = si_get_attributes(sD, MASK, &att2);
            }
            if (sA) com_rel(sA);
            if (sA2) com_rel(sA2);
            if (sB) com_rel(sB);
            if (sD) com_rel(sD);
        }
        rmtree(dir);
        g_ret = 1; g_err = 0;
        ROW("eq=%08lX/%d,%08lX/%d,%08lX/%d ab=%08lX/%d ba=%08lX/%d null=%08lX attr=%08lX/%08lX,%08lX/%08lX",
            (unsigned long)hr1, o1, (unsigned long)hr2, o2, (unsigned long)hr3, o3,
            (unsigned long)hrab, (oab < 0) ? -1 : (oab > 0 ? 1 : 0),
            (unsigned long)hrba, (oba < 0) ? -1 : (oba > 0 ? 1 : 0),
            (unsigned long)hrn,
            (unsigned long)hra1, (unsigned long)att1,
            (unsigned long)hra2, (unsigned long)att2);
    }

    if (CASE("S123-CMS-04.pidl_apis_and_shgetpathfromidlistex")) {
        typedef void *(WINAPI *fn_ILCreate)(PCWSTR);
        typedef void *(WINAPI *fn_ILClone)(const void *);
        typedef void *(WINAPI *fn_ILCombine)(const void *, const void *);
        typedef BOOL (WINAPI *fn_ILIsEqual)(const void *, const void *);
        typedef UINT (WINAPI *fn_ILGetSize)(const void *);
        typedef void *(WINAPI *fn_ILFindLast)(const void *);
        typedef BOOL (WINAPI *fn_ILIsParent)(const void *, const void *, BOOL);
        typedef void (WINAPI *fn_ILFree)(void *);
        typedef BOOL (WINAPI *fn_GP)(const void *, LPWSTR);
        typedef BOOL (WINAPI *fn_GPEx)(const void *, PWSTR, DWORD, DWORD);
        fn_ILCreate pCr = sh32 ? (fn_ILCreate)GET(sh32, "ILCreateFromPathW") : NULL;
        fn_ILClone pCl = sh32 ? (fn_ILClone)GET(sh32, "ILClone") : NULL;
        fn_ILCombine pCb = sh32 ? (fn_ILCombine)GET(sh32, "ILCombine") : NULL;
        fn_ILIsEqual pEq = sh32 ? (fn_ILIsEqual)GET(sh32, "ILIsEqual") : NULL;
        fn_ILGetSize pSz = sh32 ? (fn_ILGetSize)GET(sh32, "ILGetSize") : NULL;
        fn_ILFindLast pLast = sh32 ? (fn_ILFindLast)GET(sh32, "ILFindLastID") : NULL;
        fn_ILIsParent pPar = sh32 ? (fn_ILIsParent)GET(sh32, "ILIsParent") : NULL;
        fn_ILFree pFree = sh32 ? (fn_ILFree)GET(sh32, "ILFree") : NULL;
        fn_GP pGP = sh32 ? (fn_GP)GET(sh32, "SHGetPathFromIDListW") : NULL;
        fn_GPEx pGPEx = sh32 ? (fn_GPEx)GET(sh32, "SHGetPathFromIDListEx") : NULL;
        WCHAR dir[MAX_PATH], f[MAX_PATH], fdd[MAX_PATH], fmiss[MAX_PATH], full[MAX_PATH] = {0}, tiny[16];
        void *pD = NULL, *pF = NULL, *pDD = NULL, *pM = NULL, *pDesk = NULL;
        void *pClone = NULL, *pCnn = NULL, *pCnp = NULL, *pCdf = NULL;
        UINT sz0 = 99, szDesk = 99;
        int eq_cl = 0, eq_nn = 0, eq_np = 0, eq_cnp = 0, eq_cdf = 0;
        int par_imm = 0, par_self = 0, par_any = 0, ok_full = 0, full_eq = 0, ok_sh = 0, tiny_len = -1;

        path_in(dir, L"cms04"); CreateDirectoryW(dir, NULL);
        _snwprintf(f, MAX_PATH, L"%ls\\p.txt", dir);
        _snwprintf(fdd, MAX_PATH, L"%ls\\..\\p.txt", dir);
        _snwprintf(fmiss, MAX_PATH, L"%ls\\__no__", dir);
        write_all_file(f, "p", 1);

        if (pCr && pCl && pCb && pEq && pSz && pLast && pPar && pFree && pGP) {
            pD = pCr(dir);
            pF = pCr(f);
            pDD = pCr(fdd);
            pM = pCr(fmiss);
            pDesk = pCr(L"");
            sz0 = pSz(NULL);
            szDesk = pDesk ? pSz(pDesk) : 0;
            if (pF) pClone = pCl(pF);
            eq_cl = (pF && pClone) ? (pEq(pF, pClone) != 0) : 0;
            eq_nn = (pEq(NULL, NULL) != 0);
            eq_np = pF ? (pEq(NULL, pF) != 0) : 0;

            pCnn = pCb(NULL, NULL);
            if (pD) { pCnp = pCb(NULL, pD); eq_cnp = (pCnp && pEq(pCnp, pD) != 0); }
            if (pD && pF) {
                void *last = pLast(pF);
                pCdf = pCb(pD, last);
                eq_cdf = (pCdf && pEq(pCdf, pF) != 0);
                par_imm = (pPar(pD, pF, TRUE) != 0);
                par_self = (pPar(pF, pF, TRUE) != 0);
                par_any = (pPar(pF, pF, FALSE) != 0);
            }
            if (pF) {
                ok_full = (pGP(pF, full) != 0);
                full_eq = (ok_full && _wcsicmp(full, f) == 0);
                if (pGPEx) {
                    memset(tiny, 0, sizeof tiny);
                    ok_sh = (pGPEx(pF, tiny, 5, 0) != 0);
                    tiny_len = (int)wcslen(tiny);
                }
            }
            if (pD) pFree(pD);
            if (pF) pFree(pF);
            if (pDD) pFree(pDD);
            if (pM) pFree(pM);
            if (pDesk) pFree(pDesk);
            if (pClone) pFree(pClone);
            if (pCnn) pFree(pCnn);
            if (pCnp) pFree(pCnp);
            if (pCdf) pFree(pCdf);
        }
        rmtree(dir);
        g_ret = 1; g_err = 0;
        ROW("cr=%d/%d/%d/%d/%u sz0=%u eq=%d/%d/%d comb=%d/%d/%d par=%d/%d/%d gp=%d/%d/%d/%d",
            pD != NULL, pF != NULL, pDD == NULL, pM == NULL, szDesk, sz0,
            eq_cl, eq_nn, eq_np,
            pCnn == NULL, eq_cnp, eq_cdf,
            par_imm, par_self, par_any,
            ok_full, full_eq, ok_sh, tiny_len);
    }

    if (CASE("S123-CMS-05.shfileoperation_copy_move_rename_delete")) {
        typedef int (WINAPI *fn_SHFO)(SHFILEOPSTRUCTW *);
        typedef void (WINAPI *fn_SHFNM)(HANDLE);
        fn_SHFO pFO = sh32 ? (fn_SHFO)GET(sh32, "SHFileOperationW") : NULL;
        fn_SHFNM pFNM = sh32 ? (fn_SHFNM)GET(sh32, "SHFreeNameMappings") : NULL;
        WCHAR base[MAX_PATH], d1[MAX_PATH], d2[MAX_PATH], fa[MAX_PATH], fb[MAX_PATH];
        WCHAR from[MAX_PATH * 3], to[MAX_PATH * 2];
        SHFILEOPSTRUCTW op;
        const FILEOP_FLAGS F = FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI;
        int r_mcp = -1, ab = 0, r_mdel = -1, r_mul = -1, ex_a = 0, ex_b = 0;
        int r_ren = -1, has_map = 0, r_diff = -1, r_mv = -1, r_deld = -1, r_badf = -1;

        path_in(base, L"cms05"); CreateDirectoryW(base, NULL);
        _snwprintf(d1, MAX_PATH, L"%ls\\d1", base); CreateDirectoryW(d1, NULL);
        _snwprintf(d2, MAX_PATH, L"%ls\\d2", base); CreateDirectoryW(d2, NULL);
        _snwprintf(fa, MAX_PATH, L"%ls\\a.txt", d1); write_all_file(fa, "A", 1);
        _snwprintf(fb, MAX_PATH, L"%ls\\b.txt", d1); write_all_file(fb, "B", 1);

        if (pFO) {
            memset(from, 0, sizeof from); memset(to, 0, sizeof to);
            _snwprintf(from, MAX_PATH, L"%ls\\missing.txt", d1);
            wcscpy(to, d2);
            memset(&op, 0, sizeof op); op.wFunc = FO_COPY; op.pFrom = from; op.pTo = to; op.fFlags = F;
            r_mcp = pFO(&op); ab = (op.fAnyOperationsAborted != 0);

            memset(&op, 0, sizeof op); op.wFunc = FO_DELETE; op.pFrom = from; op.fFlags = F;
            r_mdel = pFO(&op);

            memset(from, 0, sizeof from);
            {
                size_t l1 = wcslen(fa);
                memcpy(from, fa, (l1 + 1) * sizeof(WCHAR));
                wcscpy(from + l1 + 1, fb);
            }
            memset(&op, 0, sizeof op); op.wFunc = FO_COPY; op.pFrom = from; op.pTo = to; op.fFlags = F;
            r_mul = pFO(&op);
            {
                WCHAR ca[MAX_PATH], cb[MAX_PATH];
                _snwprintf(ca, MAX_PATH, L"%ls\\a.txt", d2);
                _snwprintf(cb, MAX_PATH, L"%ls\\b.txt", d2);
                ex_a = (GetFileAttributesW(ca) != INVALID_FILE_ATTRIBUTES);
                ex_b = (GetFileAttributesW(cb) != INVALID_FILE_ATTRIBUTES);
            }

            memset(from, 0, sizeof from); wcscpy(from, fa);
            memset(to, 0, sizeof to); wcscpy(to, fa);
            memset(&op, 0, sizeof op); op.wFunc = FO_COPY; op.pFrom = from; op.pTo = to;
            op.fFlags = (FILEOP_FLAGS)(F | FOF_RENAMEONCOLLISION | FOF_WANTMAPPINGHANDLE);
            r_ren = pFO(&op); has_map = (op.hNameMappings != NULL);
            if (op.hNameMappings && pFNM) pFNM(op.hNameMappings);

            memset(to, 0, sizeof to); _snwprintf(to, MAX_PATH, L"%ls\\x.txt", d2);
            memset(&op, 0, sizeof op); op.wFunc = FO_RENAME; op.pFrom = from; op.pTo = to; op.fFlags = F;
            r_diff = pFO(&op);

            memset(from, 0, sizeof from); wcscpy(from, fb);
            memset(to, 0, sizeof to); _snwprintf(to, MAX_PATH, L"%ls\\moved.txt", d2);
            memset(&op, 0, sizeof op); op.wFunc = FO_MOVE; op.pFrom = from; op.pTo = to; op.fFlags = F;
            r_mv = pFO(&op);

            memset(from, 0, sizeof from); wcscpy(from, d2);
            memset(&op, 0, sizeof op); op.wFunc = FO_DELETE; op.pFrom = from; op.fFlags = F;
            r_deld = pFO(&op);

            memset(from, 0, sizeof from); wcscpy(from, fa);
            memset(&op, 0, sizeof op); op.wFunc = 99; op.pFrom = from; op.fFlags = F;
            r_badf = pFO(&op);
        }
        rmtree(base);
        g_ret = 1; g_err = 0;
        ROW("miss=%d/%d/%d multi=%d/%d/%d ren=%d/%d diff=%d mv=%d/%d badf=%d",
            r_mcp, ab, r_mdel, r_mul, ex_a, ex_b, r_ren, has_map, r_diff, r_mv, r_deld, r_badf);
    }

    if (CASE("S123-CMS-06.assocquerystring_executable_ignoreunknown")) {
        typedef HRESULT (WINAPI *fn_AQS)(DWORD, DWORD, LPCWSTR, LPCWSTR, LPWSTR, DWORD *);
        fn_AQS pAQS = shlw ? (fn_AQS)GET(shlw, "AssocQueryStringW") : NULL;
        WCHAR buf[260];
        DWORD cch = 0, cch2 = 2, cch3 = 260, cch4 = 260, cch5 = 260;
        HRESULT hrq = E_NOTIMPL, hrs = E_NOTIMPL, hrok = E_NOTIMPL, hru0 = E_NOTIMPL, hru1 = E_NOTIMPL, hrn = E_NOTIMPL;
        if (pAQS) {
            hrq = pAQS(0, 2 /* ASSOCSTR_EXECUTABLE */, L".txt", NULL, NULL, &cch);
            hrs = pAQS(0, 2, L".txt", NULL, buf, &cch2);
            hrok = pAQS(0, 2, L".txt", NULL, buf, &cch3);
            hru0 = pAQS(0, 2, L".s123_noext_xyz", NULL, buf, &cch4);
            hru1 = pAQS(0x400 /* ASSOCF_INIT_IGNOREUNKNOWN */, 2, L".s123_noext_xyz", NULL, buf, &cch5);
            hrn = pAQS(0, 2, L".txt", NULL, buf, NULL);
        }
        g_ret = 1; g_err = 0;
        ROW("q=%08lX/%d s=%08lX/%d ok=%08lX/%d unk=%08lX/%08lX null=%08lX",
            (unsigned long)hrq, cch > 0,
            (unsigned long)hrs, cch2 == cch,
            (unsigned long)hrok, cch3 == cch,
            (unsigned long)hru0, (unsigned long)hru1,
            (unsigned long)hrn);
    }

    if (CASE("S123-CMS-07.pathmatchspec_and_pathmatchspecex")) {
        typedef BOOL (WINAPI *fn_PMS)(LPCWSTR, LPCWSTR);
        typedef HRESULT (WINAPI *fn_PMSEx)(LPCWSTR, LPCWSTR, DWORD);
        fn_PMS pPMS = shlw ? (fn_PMS)GET(shlw, "PathMatchSpecW") : NULL;
        fn_PMSEx pEx = shlw ? (fn_PMSEx)GET(shlw, "PathMatchSpecExW") : NULL;
        int m1 = -1, m2 = -1, m3 = -1, m4 = -1, m5 = -1, m6 = -1, m7 = -1, m8 = -1;
        HRESULT exn = -1, exm = -1, exsp = -1, exe = -1, exnn = -1;
        if (pPMS) {
            m1 = pPMS(L"foo", L"*.*") != 0;
            m2 = pPMS(L"foo", L"*") != 0;
            m3 = pPMS(L"foo.", L"foo") != 0;
            m4 = pPMS(L"foo", L"foo.") != 0;
            m5 = pPMS(L"a.txt", L"*.c;*.txt") != 0;
            m6 = pPMS(L"a.txt", L"*.txt ;*.c") != 0;
            m7 = pPMS(L"foo", L"*.* ;*.c") != 0;
            m8 = pPMS(L"a.txt", L"*.txt ") != 0;
        }
        if (pEx) {
            exn = pEx(L"a.txt", L"*.c;*.txt", 0);
            exm = pEx(L"a.txt", L"*.c;*.txt", 1 /* PMSF_MULTIPLE */);
            exsp = pEx(L"a.txt", L" *.txt", 0x00010000u /* PMSF_DONT_STRIP_SPACES */);
            exe = pEx(L"a.txt", L"", 0);
            exnn = pEx(NULL, NULL, 0);
        }
        g_ret = 1; g_err = 0;
        ROW("w=%d,%d,%d,%d,%d,%d,%d,%d ex=%08lX/%08lX/%08lX/%08lX/%08lX",
            m1, m2, m3, m4, m5, m6, m7, m8,
            (unsigned long)exn, (unsigned long)exm, (unsigned long)exsp,
            (unsigned long)exe, (unsigned long)exnn);
    }

    if (CASE("S123-CMS-08.urlcreatefrompath_and_pathcreatefromurl")) {
        typedef HRESULT (WINAPI *fn_UCFP)(PCWSTR, PWSTR, DWORD *, DWORD);
        typedef HRESULT (WINAPI *fn_PCFU)(PCWSTR, PWSTR, DWORD *, DWORD);
        typedef HRESULT (WINAPI *fn_PCFUA)(PCWSTR, PWSTR *, DWORD);
        fn_UCFP pUCFP = shlw ? (fn_UCFP)GET(shlw, "UrlCreateFromPathW") : NULL;
        fn_PCFU pPCFU = shlw ? (fn_PCFU)GET(shlw, "PathCreateFromUrlW") : NULL;
        fn_PCFUA pPCFUA = shlw ? (fn_PCFUA)GET(shlw, "PathCreateFromUrlAlloc") : NULL;
        WCHAR u1[128] = {0}, p1[128] = {0}, u2[128] = {0}, u3[128] = {0}, p2[128] = {0};
        char s_u1[96] = {0}, s_u2[96] = {0};
        DWORD n1 = 128, m1 = 128, n2 = 128, n3 = 128, m2 = 128, n0 = 0, n4 = 4;
        HRESULT hr1 = -1, hr2 = -1, hr3 = -1, hr4 = -1, hra = -1, hrh = -1, hrz = -1, hrsh = -1;
        int p1_eq = 0, eq_unc = 0;
        if (pUCFP && pPCFU && pPCFUA) {
            PWSTR ap = NULL;
            hr1 = pUCFP(L"C:\\a b#1?2.txt", u1, &n1, 0);
            w_to_ascii(u1, s_u1, sizeof s_u1);
            hr2 = pPCFU(u1, p1, &m1, 0);
            p1_eq = (SUCCEEDED(hr2) && wcscmp(p1, L"C:\\a b#1?2.txt") == 0);

            hr3 = pUCFP(L"\\\\srv\\share\\f.txt", u2, &n2, 0);
            w_to_ascii(u2, s_u2, sizeof s_u2);
            hr4 = pPCFUA(u2, &ap, 0);
            if (SUCCEEDED(hr4) && ap) {
                eq_unc = (wcscmp(ap, L"\\\\srv\\share\\f.txt") == 0);
                LocalFree(ap);
            }
            hra = pUCFP(L"file:///C:/x", u3, &n3, 0);
            hrh = pPCFU(L"http://example.com/a", p2, &m2, 0);
            hrz = pUCFP(L"C:\\x", u3, &n0, 0);
            hrsh = pUCFP(L"C:\\x", u3, &n4, 0);
        }
        g_ret = 1; g_err = 0;
        ROW("rt=%08lX/%s/%08lX/%d unc=%08lX/%s/%08lX/%d dup=%08lX http=%08lX err=%08lX/%08lX/%lu",
            (unsigned long)hr1, s_u1[0] ? s_u1 : "-", (unsigned long)hr2, p1_eq,
            (unsigned long)hr3, s_u2[0] ? s_u2 : "-", (unsigned long)hr4, eq_unc,
            (unsigned long)hra, (unsigned long)hrh,
            (unsigned long)hrz, (unsigned long)hrsh, (unsigned long)n4);
    }

    if (CASE("S123-CMS-09.urlcanonicalize_combine_cointernetparseurl")) {
        typedef HRESULT (WINAPI *fn_UC)(PCWSTR, PWSTR, DWORD *, DWORD);
        typedef HRESULT (WINAPI *fn_UCMB)(PCWSTR, PCWSTR, PWSTR, DWORD *, DWORD);
        typedef HRESULT (WINAPI *fn_CIPU)(LPCWSTR, DWORD, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
        fn_UC pCan = shlw ? (fn_UC)GET(shlw, "UrlCanonicalizeW") : NULL;
        fn_UCMB pCmb = shlw ? (fn_UCMB)GET(shlw, "UrlCombineW") : NULL;
        fn_CIPU pParse = urlm ? (fn_CIPU)GET(urlm, "CoInternetParseUrl") : NULL;
        WCHAR out[256] = {0};
        char sc[96] = {0}, scmb[96] = {0}, sdom[64] = {0}, sroot[64] = {0};
        DWORD n = 256, nq = 0, got_d = 0, got_r = 0, got_a = 99, got_sh = 99;
        HRESULT hrc = -1, hrq = -1, hrcb = -1, hrd = -1, hrr = -1, hra = -1, hrsh = -1;
        if (pCan && pCmb) {
            hrc = pCan(L"http://h/x/y/../a b?c d#e f", out, &n, 0x04000000u | 0x02000000u);
            w_to_ascii(out, sc, sizeof sc);
            hrq = pCmb(L"http://h/a/b/c", L"../d?q=1", NULL, &nq, 0);
            n = 256; memset(out, 0, sizeof out);
            hrcb = pCmb(L"http://h/a/b/c", L"../d?q=1", out, &n, 0);
            w_to_ascii(out, scmb, sizeof scmb);
        }
        if (pParse) {
            memset(out, 0, sizeof out);
            hrd = pParse(L"https://Example.COM:8443/p?q=1#top", 15 /* PARSE_DOMAIN */, 0, out, 256, &got_d, 0);
            w_to_ascii(out, sdom, sizeof sdom);
            memset(out, 0, sizeof out);
            hrr = pParse(L"https://Example.COM:8443/p?q=1#top", 10 /* PARSE_ROOTDOCUMENT */, 0, out, 256, &got_r, 0);
            w_to_ascii(out, sroot, sizeof sroot);
            hra = pParse(L"https://Example.COM:8443/p?q=1#top", 11 /* PARSE_ANCHOR */, 0, out, 256, &got_a, 0);
            hrsh = pParse(L"http://h/a%20b", 7 /* PARSE_UNESCAPE */, 0, out, 4, &got_sh, 0);
        }
        g_ret = 1; g_err = 0;
        ROW("can=%08lX/%s cmb=%08lX/%lu/%08lX/%s dom=%08lX/%s root=%08lX/%s anc=%08lX/%lu sh=%08lX/%lu",
            (unsigned long)hrc, sc[0] ? sc : "-",
            (unsigned long)hrq, (unsigned long)nq, (unsigned long)hrcb, scmb[0] ? scmb : "-",
            (unsigned long)hrd, sdom[0] ? sdom : "-",
            (unsigned long)hrr, sroot[0] ? sroot : "-",
            (unsigned long)hra, (unsigned long)got_a,
            (unsigned long)hrsh, (unsigned long)got_sh);
    }

    if (CASE("S123-CMS-10.propsys_memorystore_propvariant_helpers")) {
        typedef HRESULT (WINAPI *fn_PSCMPS)(const GUID *, void **);
        typedef HRESULT (WINAPI *fn_PV2SA)(const PROPVARIANT *, PWSTR *);
        typedef HRESULT (WINAPI *fn_PV2S)(const PROPVARIANT *, PWSTR, UINT);
        typedef HRESULT (WINAPI *fn_IPVFS)(PCWSTR, PROPVARIANT *);
        typedef HRESULT (WINAPI *fn_IPVFSV)(PCWSTR const *, ULONG, PROPVARIANT *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetCount)(void *, DWORD *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetAt)(void *, DWORD, S123_PROPKEY *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetVal)(void *, const S123_PROPKEY *, PROPVARIANT *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SetVal)(void *, const S123_PROPKEY *, const PROPVARIANT *);
        fn_PSCMPS pCreate = psys ? (fn_PSCMPS)GET(psys, "PSCreateMemoryPropertyStore") : NULL;
        fn_PV2SA p2SA = psys ? (fn_PV2SA)GET(psys, "PropVariantToStringAlloc") : NULL;
        fn_PV2S p2S = psys ? (fn_PV2S)GET(psys, "PropVariantToString") : NULL;
        fn_IPVFS pInitS = psys ? (fn_IPVFS)GET(psys, "InitPropVariantFromString") : NULL;
        fn_IPVFSV pInitSV = psys ? (fn_IPVFSV)GET(psys, "InitPropVariantFromStringVector") : NULL;
        void *ps = NULL;
        HRESULT hrcr = E_NOTIMPL, hroob = -1, hrpe = -1, hrpn = -1, hrpv = -1, hrsh = -1;
        DWORD c1 = 99, c2 = 99;
        int elen = -1, nlen = -1;
        char svec[32] = {0}, ssh[16] = {0};

        if (pCreate && p2SA && p2S) {
            hrcr = pCreate(&S123_IID_IPropertyStore, &ps);
            if (SUCCEEDED(hrcr) && ps) {
                S123_PROPKEY pk1 = { S123_BOGUS_GUID, 2 }, pkt;
                PROPVARIANT pv1, pvo, pve, pvn, pvv;
                PWSTR s = NULL;
                WCHAR shb[8] = {0};
                memset(&pv1, 0, sizeof pv1); memset(&pvo, 0, sizeof pvo);
                memset(&pve, 0, sizeof pve); memset(&pvn, 0, sizeof pvn);
                memset(&pvv, 0, sizeof pvv);
                if (pInitS) pInitS(L"hello", &pv1);
                else { pv1.vt = VT_LPWSTR; pv1.pwszVal = (LPWSTR)CoTaskMemAlloc(12); wcscpy(pv1.pwszVal, L"hello"); }
                ((fn_SetVal)vtbl_of(ps)[6])(ps, &pk1, &pv1);
                ((fn_GetCount)vtbl_of(ps)[3])(ps, &c1);
                ((fn_GetVal)vtbl_of(ps)[5])(ps, &pk1, &pvo);
                PropVariantClear(&pvo);
                hroob = ((fn_GetAt)vtbl_of(ps)[4])(ps, 99, &pkt);
                ((fn_SetVal)vtbl_of(ps)[6])(ps, &pk1, &pve);
                ((fn_GetCount)vtbl_of(ps)[3])(ps, &c2);

                hrpe = p2SA(&pve, &s);
                if (SUCCEEDED(hrpe) && s) { elen = (int)wcslen(s); CoTaskMemFree(s); s = NULL; }
                pvn.vt = VT_NULL;
                hrpn = p2SA(&pvn, &s);
                if (SUCCEEDED(hrpn) && s) { nlen = (int)wcslen(s); CoTaskMemFree(s); s = NULL; }

                if (pInitSV) {
                    PCWSTR arr[2] = { L"one", L"two" };
                    if (SUCCEEDED(pInitSV(arr, 2, &pvv))) {
                        hrpv = p2SA(&pvv, &s);
                        if (SUCCEEDED(hrpv) && s) { w_to_ascii(s, svec, sizeof svec); CoTaskMemFree(s); s = NULL; }
                        PropVariantClear(&pvv);
                    }
                }
                hrsh = p2S(&pv1, shb, 3);
                w_to_ascii(shb, ssh, sizeof ssh);
                PropVariantClear(&pv1);
                com_rel(ps);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("cr=%08lX c=%lu/%lu oob=%08lX emp=%08lX/%d nul=%08lX/%d vec=%08lX/%s sh=%08lX/%s",
            (unsigned long)hrcr, (unsigned long)c1, (unsigned long)c2, (unsigned long)hroob,
            (unsigned long)hrpe, elen, (unsigned long)hrpn, nlen,
            (unsigned long)hrpv, svec[0] ? svec : "-",
            (unsigned long)hrsh, ssh[0] ? ssh : "-");
    }
    CoUninitialize();
}

/* ============================================================================
 * Group 8: cms_com (S123-CMS-11 .. S123-CMS-20)
 * ============================================================================ */
typedef struct {
    HRESULT hr0, hr1, hr2, hrmis, hr3, hr4;
    int t0, q0, t1, q1, t3, q3;
} S123_Cms11Out;

static DWORD WINAPI s123_cms11_worker(LPVOID lp)
{
    typedef HRESULT (WINAPI *fn_CGAT)(int *, int *);
    HMODULE o32 = GetModuleHandleW(L"ole32.dll");
    fn_CGAT pCGAT = o32 ? (fn_CGAT)GET(o32, "CoGetApartmentType") : NULL;
    S123_Cms11Out *o = (S123_Cms11Out *)lp;
    o->t0 = -99; o->q0 = -99; o->t1 = -99; o->q1 = -99; o->t3 = -99; o->q3 = -99;
    o->hr0 = pCGAT ? pCGAT(&o->t0, &o->q0) : E_NOTIMPL;
    o->hr1 = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (pCGAT) pCGAT(&o->t1, &o->q1);
    o->hr2 = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    o->hrmis = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CoUninitialize();
    CoUninitialize();
    o->hr3 = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (pCGAT) pCGAT(&o->t3, &o->q3);
    CoUninitialize();
    o->hr4 = pCGAT ? pCGAT(&o->t0, &o->q0) : E_NOTIMPL;
    return 0;
}

typedef struct {
    HRESULT hr_pre, hr_ti, hr_cc, hr_oc, hr_unk, hr_np, hr_tok;
    int at_s, tt_s, ltid_nz, at_m, tt_m;
} S123_Cms12Out;

static DWORD WINAPI s123_cms12_worker(LPVOID lp)
{
    typedef HRESULT (WINAPI *fn_CGOC)(const GUID *, void **);
    typedef HRESULT (WINAPI *fn_CGCT)(ULONG_PTR *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_GetApt)(void *, int *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_GetThd)(void *, int *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_GetLtid)(void *, GUID *);
    HMODULE o32 = GetModuleHandleW(L"ole32.dll");
    fn_CGOC pCGOC = o32 ? (fn_CGOC)GET(o32, "CoGetObjectContext") : NULL;
    fn_CGCT pCGCT = o32 ? (fn_CGCT)GET(o32, "CoGetContextToken") : NULL;
    S123_Cms12Out *o = (S123_Cms12Out *)lp;
    void *p = NULL;
    ULONG_PTR tok = 0;
    o->at_s = -1; o->tt_s = -1; o->at_m = -1; o->tt_m = -1;
    if (!pCGOC) { o->hr_pre = E_NOTIMPL; return 0; }
    o->hr_pre = pCGOC(&S123_IID_IComThreadingInfo, &p);
    if (p) { com_rel(p); p = NULL; }

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    o->hr_ti = pCGOC(&S123_IID_IComThreadingInfo, &p);
    if (SUCCEEDED(o->hr_ti) && p) {
        GUID ltid;
        memset(&ltid, 0, sizeof ltid);
        ((fn_GetApt)vtbl_of(p)[3])(p, &o->at_s);
        ((fn_GetThd)vtbl_of(p)[4])(p, &o->tt_s);
        if (SUCCEEDED(((fn_GetLtid)vtbl_of(p)[5])(p, &ltid))) {
            GUID zero;
            memset(&zero, 0, sizeof zero);
            o->ltid_nz = (memcmp(&ltid, &zero, sizeof zero) != 0);
        }
        com_rel(p); p = NULL;
    }
    o->hr_cc = pCGOC(&S123_IID_IContextCallback, &p); if (p) { com_rel(p); p = NULL; }
    o->hr_oc = pCGOC(&S123_IID_IObjContext, &p); if (p) { com_rel(p); p = NULL; }
    o->hr_unk = pCGOC(&S123_BOGUS_GUID, &p); if (p) { com_rel(p); p = NULL; }
    o->hr_np = pCGOC(&S123_IID_IComThreadingInfo, NULL);
    o->hr_tok = pCGCT ? pCGCT(&tok) : E_NOTIMPL;
    CoUninitialize();

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (SUCCEEDED(pCGOC(&S123_IID_IComThreadingInfo, &p)) && p) {
        ((fn_GetApt)vtbl_of(p)[3])(p, &o->at_m);
        ((fn_GetThd)vtbl_of(p)[4])(p, &o->tt_m);
        com_rel(p);
    }
    CoUninitialize();
    return 0;
}

static void grp_cms_com(int arg)
{
    HMODULE shlw = LoadLibraryW(L"shlwapi.dll");
    (void)arg;

    if (CASE("S123-CMS-11.coinitializeex_nested_and_apartmenttype")) {
        S123_Cms11Out o;
        HANDLE th;
        memset(&o, 0, sizeof o);
        th = CreateThread(NULL, 0, s123_cms11_worker, &o, 0, NULL);
        if (th) { WaitForSingleObject(th, 500); CloseHandle(th); }
        g_ret = 1; g_err = 0;
        ROW("un=%08lX/%d/%d sta=%08lX/%d/%d/%08lX/%08lX mta=%08lX/%d/%d end=%08lX",
            (unsigned long)o.hr0, o.t0, o.q0,
            (unsigned long)o.hr1, o.t1, o.q1, (unsigned long)o.hr2, (unsigned long)o.hrmis,
            (unsigned long)o.hr3, o.t3, o.q3, (unsigned long)o.hr4);
    }

    if (CASE("S123-CMS-12.cogetobjectcontext_threadinginfo_token")) {
        S123_Cms12Out o;
        HANDLE th;
        memset(&o, 0, sizeof o);
        th = CreateThread(NULL, 0, s123_cms12_worker, &o, 0, NULL);
        if (th) { WaitForSingleObject(th, 500); CloseHandle(th); }
        g_ret = 1; g_err = 0;
        ROW("pre=%08lX sta=%08lX/%d/%d/%d/%08lX/%08lX/%08lX/%08lX/%08lX mta=%d/%d",
            (unsigned long)o.hr_pre, (unsigned long)o.hr_ti,
            o.at_s, o.tt_s, o.ltid_nz,
            (unsigned long)o.hr_cc, (unsigned long)o.hr_oc,
            (unsigned long)o.hr_unk, (unsigned long)o.hr_np, (unsigned long)o.hr_tok,
            o.at_m, o.tt_m);
    }

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    if (CASE("S123-CMS-13.cotaskmemrealloc_and_cogetmalloc")) {
        IMalloc *m_bad = (IMalloc *)(ULONG_PTR)0x1234, *m = NULL;
        HRESULT hr_bad = CoGetMalloc(2, &m_bad);
        HRESULT hr_ok = CoGetMalloc(1, &m);
        void *p = CoTaskMemRealloc(NULL, 32);
        SIZE_T sz = 0;
        int dap = -9, dan = -9, das = -9, stk = 0;
        void *q = NULL;
        if (SUCCEEDED(hr_ok) && m) {
            if (p) {
                sz = m->lpVtbl->GetSize(m, p);
                dap = m->lpVtbl->DidAlloc(m, p);
            }
            dan = m->lpVtbl->DidAlloc(m, NULL);
            das = m->lpVtbl->DidAlloc(m, &stk);
            m->lpVtbl->Release(m);
        }
        q = CoTaskMemRealloc(p, 0);
        CoTaskMemFree(NULL);
        g_ret = 1; g_err = 0;
        ROW("gm=%08lX/%08lX rnull=%d/%d/%d/%d/%d r0=%d",
            (unsigned long)hr_bad, (unsigned long)hr_ok,
            p != NULL, sz >= 32, dap, dan, das, q == NULL);
    }

    if (CASE("S123-CMS-14.clsidfromstring_iidfromstring_progid")) {
        CLSID g1, g2, g3, g4, gl, gu, gnb, ginb, gbh;
        HRESULT hr_lo = CLSIDFromString(L"{0d43fe01-f093-11cf-8940-00a0c9054228}", &gl);
        HRESULT hr_up = CLSIDFromString(L"{0D43FE01-F093-11CF-8940-00A0C9054228}", &gu);
        HRESULT hr_nb = CLSIDFromString(L"0D43FE01-F093-11CF-8940-00A0C9054228", &gnb);
        HRESULT hr_inb = IIDFromString(L"0D43FE01-F093-11CF-8940-00A0C9054228", &ginb);
        HRESULT hr_bh = CLSIDFromString(L"{ZZZZFE01-F093-11CF-8940-00A0C9054228}", &gbh);
        HRESULT hr_cp = CLSIDFromProgID(L"Scripting.FileSystemObject", &g3);
        HRESULT hr_cs = CLSIDFromString(L"Scripting.FileSystemObject", &g1);
        HRESULT hr_is = IIDFromString(L"Scripting.FileSystemObject", &g2);
        int eq_g = (SUCCEEDED(hr_cp) && SUCCEEDED(hr_cs) && memcmp(&g1, &g3, sizeof g1) == 0);
        LPOLESTR pid = NULL;
        HRESULT hr_p2c = SUCCEEDED(hr_cp) ? ProgIDFromCLSID(&g3, &pid) : E_FAIL;
        if (pid) CoTaskMemFree(pid);
        HRESULT hr_miss = CLSIDFromProgID(L"NoSuch.ProgID.S123", &g4);
        g_ret = 1; g_err = 0;
        ROW("lo=%08lX up=%08lX nobr=%08lX/%08lX badh=%08lX prog=%08lX/%08lX/%08lX/%d/%08lX miss=%08lX",
            (unsigned long)hr_lo, (unsigned long)hr_up,
            (unsigned long)hr_nb, (unsigned long)hr_inb, (unsigned long)hr_bh,
            (unsigned long)hr_cp, (unsigned long)hr_cs, (unsigned long)hr_is, eq_g, (unsigned long)hr_p2c,
            (unsigned long)hr_miss);
    }

    if (CASE("S123-CMS-15.createstreamonhglobal_seek_setsize_clone")) {
        IStream *s = NULL, *cl = NULL, *s2 = NULL;
        HRESULT hr_sk = -1, hr_neg = -1, hr_org = -1, hr_hi = -1, hr_cl = -1, hr_hg = -1;
        LARGE_INTEGER d;
        ULARGE_INTEGER np = { {0, 0} }, sz = { {0, 0} }, rd = { {0, 0} }, wr = { {0, 0} };
        STATSTG st1, st2;
        BYTE buf[16];
        ULONG nw = 0, nr = 0;
        int z_ok = 0, end_ok = 0, alive = 0;
        HGLOBAL hg = NULL;
        memset(&st1, 0, sizeof st1); memset(&st2, 0, sizeof st2);

        if (SUCCEEDED(CreateStreamOnHGlobal(NULL, FALSE, &s)) && s) {
            s->lpVtbl->Write(s, "ABC", 3, &nw);
            d.QuadPart = 10;
            hr_sk = s->lpVtbl->Seek(s, d, STREAM_SEEK_SET, &np);
            s->lpVtbl->Write(s, "Z", 1, &nw);
            s->lpVtbl->Stat(s, &st1, STATFLAG_NONAME);
            d.QuadPart = 0;
            s->lpVtbl->Seek(s, d, STREAM_SEEK_SET, NULL);
            memset(buf, 0xCC, sizeof buf);
            s->lpVtbl->Read(s, buf, 11, &nr);
            {
                int i, all0 = (nr == 11);
                for (i = 3; i < 10; i++) if (buf[i] != 0) all0 = 0;
                z_ok = all0;
                end_ok = (nr == 11 && buf[10] == 'Z');
            }
            d.QuadPart = 0; s->lpVtbl->Seek(s, d, STREAM_SEEK_SET, NULL);
            d.QuadPart = -5; hr_neg = s->lpVtbl->Seek(s, d, STREAM_SEEK_CUR, NULL);
            d.QuadPart = 0; hr_org = s->lpVtbl->Seek(s, d, 3, NULL);

            sz.QuadPart = 0x100000005ULL;
            hr_hi = s->lpVtbl->SetSize(s, sz);
            s->lpVtbl->Stat(s, &st2, STATFLAG_NONAME);

            hr_cl = s->lpVtbl->Clone(s, &cl);
            if (SUCCEEDED(hr_cl) && cl) {
                d.QuadPart = 0; cl->lpVtbl->Seek(cl, d, STREAM_SEEK_SET, NULL);
                if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &s2)) && s2) {
                    ULARGE_INTEGER cb; cb.QuadPart = 5;
                    cl->lpVtbl->CopyTo(cl, s2, cb, &rd, &wr);
                    s2->lpVtbl->Release(s2);
                }
                cl->lpVtbl->Release(cl);
            }
            hr_hg = GetHGlobalFromStream(s, &hg);
            s->lpVtbl->Release(s);
            if (SUCCEEDED(hr_hg) && hg) {
                alive = (GlobalSize(hg) >= 5);
                GlobalFree(hg);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("eof=%08lX/%llu/%llu/%d/%d neg=%08lX/%08lX hi=%08lX/%llu cl=%08lX/%llu hg=%08lX/%d",
            (unsigned long)hr_sk, (unsigned long long)np.QuadPart, (unsigned long long)st1.cbSize.QuadPart, z_ok, end_ok,
            (unsigned long)hr_neg, (unsigned long)hr_org,
            (unsigned long)hr_hi, (unsigned long long)st2.cbSize.QuadPart,
            (unsigned long)hr_cl, (unsigned long long)rd.QuadPart,
            (unsigned long)hr_hg, alive);
    }

    if (CASE("S123-CMS-16.shcreatememstream_null16_seek_revert_stat")) {
        typedef IStream *(WINAPI *fn_SHCMS)(const BYTE *, UINT);
        fn_SHCMS pCMS = shlw ? (fn_SHCMS)GET(shlw, "SHCreateMemStream") : NULL;
        IStream *s0 = NULL, *s16 = NULL;
        STATSTG st0, st16, st_after;
        HRESULT hr_eof = -1, hr_neg = -1, hr_org = -1, hr_rev = -1, hr_hg = -1;
        HGLOBAL hg = NULL;
        memset(&st0, 0, sizeof st0); memset(&st16, 0, sizeof st16); memset(&st_after, 0, sizeof st_after);
        if (pCMS) {
            s0 = pCMS(NULL, 0);
            s16 = pCMS(NULL, 16);
            if (s16) {
                s16->lpVtbl->Stat(s16, &st16, STATFLAG_NONAME);
                s16->lpVtbl->Release(s16);
            }
            if (s0) {
                LARGE_INTEGER d;
                ULONG nw = 0;
                s0->lpVtbl->Stat(s0, &st0, STATFLAG_NONAME);
                s0->lpVtbl->Write(s0, "Hello", 5, &nw);
                d.QuadPart = 10;
                hr_eof = s0->lpVtbl->Seek(s0, d, STREAM_SEEK_SET, NULL);
                s0->lpVtbl->Write(s0, "!", 1, &nw);
                s0->lpVtbl->Stat(s0, &st_after, STATFLAG_NONAME);
                d.QuadPart = -20;
                hr_neg = s0->lpVtbl->Seek(s0, d, STREAM_SEEK_CUR, NULL);
                d.QuadPart = 0;
                hr_org = s0->lpVtbl->Seek(s0, d, 3, NULL);
                hr_rev = s0->lpVtbl->Revert(s0);
                hr_hg = GetHGlobalFromStream(s0, &hg);
                s0->lpVtbl->Release(s0);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("s0=%llu/%lu/%lu s16=%llu eof=%08lX/%llu sk=%08lX/%08lX rev=%08lX hg=%08lX",
            (unsigned long long)st0.cbSize.QuadPart, (unsigned long)st0.grfMode, (unsigned long)st0.type,
            (unsigned long long)st16.cbSize.QuadPart,
            (unsigned long)hr_eof, (unsigned long long)st_after.cbSize.QuadPart,
            (unsigned long)hr_neg, (unsigned long)hr_org,
            (unsigned long)hr_rev, (unsigned long)hr_hg);
    }

    if (CASE("S123-CMS-17.createbindctx_opts_objectparam_enum")) {
        IBindCtx *bc = NULL, *bc1 = NULL, *bc2 = NULL;
        HRESULT hr0 = CreateBindCtx(0, &bc);
        HRESULT hr1 = CreateBindCtx(1, &bc1);
        HRESULT hr2 = CreateBindCtx(2, &bc2);
        HRESULT hr_bo16 = -1, hr_bo4 = -1, hr_set = -1, hr_reg = -1, hr_get = -1;
        HRESULT hr_miss = -1, hr_enum = -1, hr_rev1 = -1, hr_rev2 = -1, hr_rot = -1;
        DWORD mode_rt = 0;
        int same = 0;
        if (bc1) bc1->lpVtbl->Release(bc1);
        if (bc2) bc2->lpVtbl->Release(bc2);
        if (SUCCEEDED(hr0) && bc) {
            BIND_OPTS bo;
            IStream *obj1 = NULL;
            IUnknown *got = NULL, *miss = NULL;
            IEnumString *en = NULL;
            IRunningObjectTable *rot = NULL;
            memset(&bo, 0, sizeof bo); bo.cbStruct = sizeof(BIND_OPTS);
            hr_bo16 = bc->lpVtbl->GetBindOptions(bc, &bo);
            bo.cbStruct = 4;
            hr_bo4 = bc->lpVtbl->GetBindOptions(bc, &bo);
            memset(&bo, 0, sizeof bo); bo.cbStruct = sizeof(BIND_OPTS); bo.grfMode = STGM_READWRITE;
            hr_set = bc->lpVtbl->SetBindOptions(bc, &bo);
            memset(&bo, 0, sizeof bo); bo.cbStruct = sizeof(BIND_OPTS);
            if (SUCCEEDED(bc->lpVtbl->GetBindOptions(bc, &bo))) mode_rt = bo.grfMode;

            CreateStreamOnHGlobal(NULL, TRUE, &obj1);
            hr_reg = bc->lpVtbl->RegisterObjectParam(bc, (LPOLESTR)L"K1", (IUnknown *)obj1);
            hr_get = bc->lpVtbl->GetObjectParam(bc, (LPOLESTR)L"K1", &got);
            same = (SUCCEEDED(hr_get) && got == (IUnknown *)obj1);
            if (got) got->lpVtbl->Release(got);
            hr_miss = bc->lpVtbl->GetObjectParam(bc, (LPOLESTR)L"NoSuch", &miss);
            if (miss) miss->lpVtbl->Release(miss);
            hr_enum = bc->lpVtbl->EnumObjectParam(bc, &en);
            if (en) en->lpVtbl->Release(en);
            hr_rev1 = bc->lpVtbl->RevokeObjectParam(bc, (LPOLESTR)L"K1");
            hr_rev2 = bc->lpVtbl->RevokeObjectParam(bc, (LPOLESTR)L"K1");
            hr_rot = bc->lpVtbl->GetRunningObjectTable(bc, &rot);
            if (rot) rot->lpVtbl->Release(rot);
            if (obj1) obj1->lpVtbl->Release(obj1);
            bc->lpVtbl->Release(bc);
        }
        g_ret = 1; g_err = 0;
        ROW("cr=%08lX/%08lX/%08lX opts=%08lX/%08lX/%08lX/%lu param=%08lX/%08lX/%d/%08lX/%08lX/%08lX/%08lX rot=%08lX",
            (unsigned long)hr0, (unsigned long)hr1, (unsigned long)hr2,
            (unsigned long)hr_bo16, (unsigned long)hr_bo4, (unsigned long)hr_set, (unsigned long)mode_rt,
            (unsigned long)hr_reg, (unsigned long)hr_get, same, (unsigned long)hr_miss,
            (unsigned long)hr_enum, (unsigned long)hr_rev1, (unsigned long)hr_rev2,
            (unsigned long)hr_rot);
    }

    if (CASE("S123-CMS-18.file_item_anti_monikers")) {
        IBindCtx *bc = NULL;
        IMoniker *m = NULL, *m0 = NULL, *mf = NULL, *mf2 = NULL, *mpref = NULL, *mrel = NULL;
        IMoniker *mi = NULL, *mi2 = NULL, *mi3 = NULL, *ma = NULL;
        HRESULT hr_fn, hr_fe, hr_f, hr_cp = -1, hr_rp = -1, hr_i, hr_idn, hr_iin, hr_a;
        DWORD sys_f = 0, sys_i = 0, sys_a = 0;
        int fe_len = -1;
        char dn_f[64] = {0}, dn_cp[64] = {0}, dn_rp[64] = {0}, dn_i[32] = {0}, dn_a[32] = {0};
        LPOLESTR dn = NULL;

        CreateBindCtx(0, &bc);
        hr_fn = CreateFileMoniker(NULL, &m); if (m) m->lpVtbl->Release(m);
        hr_fe = CreateFileMoniker(L"", &m0);
        if (SUCCEEDED(hr_fe) && m0) {
            if (SUCCEEDED(m0->lpVtbl->GetDisplayName(m0, bc, NULL, &dn)) && dn) {
                fe_len = (int)wcslen(dn); CoTaskMemFree(dn); dn = NULL;
            }
            m0->lpVtbl->Release(m0);
        }
        hr_f = CreateFileMoniker(L"C:\\dir\\sub\\..\\file.txt", &mf);
        if (SUCCEEDED(hr_f) && mf) {
            mf->lpVtbl->IsSystemMoniker(mf, &sys_f);
            if (SUCCEEDED(mf->lpVtbl->GetDisplayName(mf, bc, NULL, &dn)) && dn) {
                w_to_ascii(dn, dn_f, sizeof dn_f); CoTaskMemFree(dn); dn = NULL;
            }
            if (SUCCEEDED(CreateFileMoniker(L"C:\\dir\\other.txt", &mf2)) && mf2) {
                hr_cp = mf->lpVtbl->CommonPrefixWith(mf, mf2, &mpref);
                if (SUCCEEDED(hr_cp) && mpref) {
                    if (SUCCEEDED(mpref->lpVtbl->GetDisplayName(mpref, bc, NULL, &dn)) && dn) {
                        w_to_ascii(dn, dn_cp, sizeof dn_cp); CoTaskMemFree(dn); dn = NULL;
                    }
                    mpref->lpVtbl->Release(mpref);
                }
                hr_rp = mf->lpVtbl->RelativePathTo(mf, mf2, &mrel);
                if (SUCCEEDED(hr_rp) && mrel) {
                    if (SUCCEEDED(mrel->lpVtbl->GetDisplayName(mrel, bc, NULL, &dn)) && dn) {
                        w_to_ascii(dn, dn_rp, sizeof dn_rp); CoTaskMemFree(dn); dn = NULL;
                    }
                    mrel->lpVtbl->Release(mrel);
                }
                mf2->lpVtbl->Release(mf2);
            }
            mf->lpVtbl->Release(mf);
        }

        hr_i = CreateItemMoniker(L"!", L"Sheet1", &mi);
        if (SUCCEEDED(hr_i) && mi) {
            mi->lpVtbl->IsSystemMoniker(mi, &sys_i);
            if (SUCCEEDED(mi->lpVtbl->GetDisplayName(mi, bc, NULL, &dn)) && dn) {
                w_to_ascii(dn, dn_i, sizeof dn_i); CoTaskMemFree(dn); dn = NULL;
            }
            mi->lpVtbl->Release(mi);
        }
        hr_idn = CreateItemMoniker(NULL, L"Sheet1", &mi2); if (mi2) mi2->lpVtbl->Release(mi2);
        hr_iin = CreateItemMoniker(L"!", NULL, &mi3); if (mi3) mi3->lpVtbl->Release(mi3);

        hr_a = CreateAntiMoniker(&ma);
        if (SUCCEEDED(hr_a) && ma) {
            ma->lpVtbl->IsSystemMoniker(ma, &sys_a);
            if (SUCCEEDED(ma->lpVtbl->GetDisplayName(ma, bc, NULL, &dn)) && dn) {
                w_to_ascii(dn, dn_a, sizeof dn_a); CoTaskMemFree(dn); dn = NULL;
            }
            ma->lpVtbl->Release(ma);
        }
        if (bc) bc->lpVtbl->Release(bc);
        g_ret = 1; g_err = 0;
        ROW("fm=%08lX/%08lX/%d/%08lX/%lu/%s cp=%08lX/%s rp=%08lX/%s im=%08lX/%lu/%s/%08lX/%08lX am=%08lX/%lu/%s",
            (unsigned long)hr_fn, (unsigned long)hr_fe, fe_len, (unsigned long)hr_f, (unsigned long)sys_f, dn_f[0] ? dn_f : "-",
            (unsigned long)hr_cp, dn_cp[0] ? dn_cp : "-",
            (unsigned long)hr_rp, dn_rp[0] ? dn_rp : "-",
            (unsigned long)hr_i, (unsigned long)sys_i, dn_i[0] ? dn_i : "-",
            (unsigned long)hr_idn, (unsigned long)hr_iin,
            (unsigned long)hr_a, (unsigned long)sys_a, dn_a[0] ? dn_a : "-");
    }

    if (CASE("S123-CMS-19.pointer_moniker_and_generic_composite")) {
        IBindCtx *bc = NULL;
        IMoniker *pm0 = NULL, *pm1 = NULL, *mf = NULL, *mi = NULL, *ma = NULL;
        IMoniker *gc0 = (IMoniker *)(ULONG_PTR)1, *gc1 = NULL, *gc2 = NULL, *gc3 = NULL;
        IStream *obj = NULL;
        void *u = NULL;
        HRESULT hr_p0, hr_r0 = -1, hr_b0 = -1, hr_r1 = -1, hr_b1 = -1, hr_dn1 = -1;
        HRESULT hr_gc0, hr_gc1 = -1, hr_gc2 = -1;
        DWORD sys_p = 0, sys_gc = 0;
        int same_id = 0, ecnt = 0, anti_eq = 0;

        CreateBindCtx(0, &bc);
        hr_p0 = CreatePointerMoniker(NULL, &pm0);
        if (SUCCEEDED(hr_p0) && pm0) {
            hr_r0 = pm0->lpVtbl->IsRunning(pm0, bc, NULL, NULL);
            hr_b0 = pm0->lpVtbl->BindToObject(pm0, bc, NULL, &S123_IID_IUnknown, &u);
            if (u) { com_rel(u); u = NULL; }
            pm0->lpVtbl->Release(pm0);
        }

        CreateStreamOnHGlobal(NULL, TRUE, &obj);
        if (SUCCEEDED(CreatePointerMoniker((IUnknown *)obj, &pm1)) && pm1) {
            LPOLESTR dn = NULL;
            hr_r1 = pm1->lpVtbl->IsRunning(pm1, bc, NULL, NULL);
            hr_b1 = pm1->lpVtbl->BindToObject(pm1, bc, NULL, &S123_IID_IUnknown, &u);
            if (SUCCEEDED(hr_b1) && u) {
                IUnknown *u0 = NULL;
                obj->lpVtbl->QueryInterface(obj, &S123_IID_IUnknown, (void **)&u0);
                same_id = (u == (void *)u0);
                if (u0) u0->lpVtbl->Release(u0);
                com_rel(u); u = NULL;
            }
            hr_dn1 = pm1->lpVtbl->GetDisplayName(pm1, bc, NULL, &dn);
            if (dn) CoTaskMemFree(dn);
            pm1->lpVtbl->IsSystemMoniker(pm1, &sys_p);
            pm1->lpVtbl->Release(pm1);
        }
        if (obj) obj->lpVtbl->Release(obj);

        CreateFileMoniker(L"C:\\dir\\a.txt", &mf);
        CreateItemMoniker(L"!", L"Item", &mi);
        CreateAntiMoniker(&ma);
        hr_gc0 = CreateGenericComposite(NULL, NULL, &gc0);
        if (mf) {
            hr_gc1 = CreateGenericComposite(mf, NULL, &gc1);
            if (mi) {
                hr_gc2 = CreateGenericComposite(mf, mi, &gc2);
                if (SUCCEEDED(hr_gc2) && gc2) {
                    IEnumMoniker *em = NULL;
                    gc2->lpVtbl->IsSystemMoniker(gc2, &sys_gc);
                    if (SUCCEEDED(gc2->lpVtbl->Enum(gc2, TRUE, &em)) && em) {
                        IMoniker *it = NULL;
                        while (em->lpVtbl->Next(em, 1, &it, NULL) == S_OK && ecnt < 10) {
                            ecnt++;
                            it->lpVtbl->Release(it);
                        }
                        em->lpVtbl->Release(em);
                    }
                    if (ma && SUCCEEDED(gc2->lpVtbl->ComposeWith(gc2, ma, FALSE, &gc3)) && gc3) {
                        anti_eq = (gc3->lpVtbl->IsEqual(gc3, mf) == S_OK);
                        gc3->lpVtbl->Release(gc3);
                    }
                    gc2->lpVtbl->Release(gc2);
                }
            }
        }
        if (gc1) gc1->lpVtbl->Release(gc1);
        if (gc0) gc0->lpVtbl->Release(gc0);
        if (ma) ma->lpVtbl->Release(ma);
        if (mi) mi->lpVtbl->Release(mi);
        if (mf) mf->lpVtbl->Release(mf);
        if (bc) bc->lpVtbl->Release(bc);
        g_ret = 1; g_err = 0;
        ROW("pm0=%08lX/%08lX/%08lX pm1=%08lX/%08lX/%d/%08lX/%lu gc=%08lX/%d/%08lX/%d/%08lX/%lu/%d/%d",
            (unsigned long)hr_p0, (unsigned long)hr_r0, (unsigned long)hr_b0,
            (unsigned long)hr_r1, (unsigned long)hr_b1, same_id, (unsigned long)hr_dn1, (unsigned long)sys_p,
            (unsigned long)hr_gc0, gc0 == NULL, (unsigned long)hr_gc1, gc1 == mf,
            (unsigned long)hr_gc2, (unsigned long)sys_gc, ecnt, anti_eq);
    }

    if (CASE("S123-CMS-20.running_object_table_lifecycle")) {
        IRunningObjectTable *rot = NULL, *r1 = NULL, *r2 = NULL;
        HRESULT hr0 = GetRunningObjectTable(0, &rot);
        HRESULT hr1 = GetRunningObjectTable(1, &r1);
        HRESULT hr2 = GetRunningObjectTable(2, &r2);
        HRESULT hr_r1 = -1, hr_dup = -1, hr_any = -1, hr_is1 = -1, hr_go = -1, hr_en = -1, hr_rv1 = -1, hr_rv2 = -1, hr_is2 = -1;
        DWORD ck1 = 0, ck2 = 0, ck3 = 0;
        int ft_eq = 0;
        if (r1) r1->lpVtbl->Release(r1);
        if (r2) r2->lpVtbl->Release(r2);
        if (SUCCEEDED(hr0) && rot) {
            IStream *obj = NULL;
            IMoniker *mk = NULL;
            IUnknown *got = NULL;
            IEnumMoniker *em = NULL;
            WCHAR mname[64];
            FILETIME ft_in = { 0x11223344u, 0x01D50000u }, ft_out = {0, 0};
            _snwprintf(mname, 64, L"S123_ROT_%lu", (unsigned long)GetCurrentProcessId());
            CreateStreamOnHGlobal(NULL, TRUE, &obj);
            CreateItemMoniker(L"!", mname, &mk);
            if (obj && mk) {
                hr_r1 = rot->lpVtbl->Register(rot, ROTFLAGS_REGISTRATIONKEEPSALIVE, (IUnknown *)obj, mk, &ck1);
                hr_dup = rot->lpVtbl->Register(rot, ROTFLAGS_REGISTRATIONKEEPSALIVE, (IUnknown *)obj, mk, &ck2);
                hr_any = rot->lpVtbl->Register(rot, ROTFLAGS_ALLOWANYCLIENT, (IUnknown *)obj, mk, &ck3);
                if (SUCCEEDED(hr_any) && ck3) rot->lpVtbl->Revoke(rot, ck3);
                hr_is1 = rot->lpVtbl->IsRunning(rot, mk);
                hr_go = rot->lpVtbl->GetObject(rot, mk, &got);
                if (got) got->lpVtbl->Release(got);
                rot->lpVtbl->NoteChangeTime(rot, ck1, &ft_in);
                if (SUCCEEDED(rot->lpVtbl->GetTimeOfLastChange(rot, mk, &ft_out)))
                    ft_eq = (ft_out.dwLowDateTime == ft_in.dwLowDateTime && ft_out.dwHighDateTime == ft_in.dwHighDateTime);
                hr_en = rot->lpVtbl->EnumRunning(rot, &em);
                if (em) em->lpVtbl->Release(em);
                if (SUCCEEDED(hr_dup) && ck2) rot->lpVtbl->Revoke(rot, ck2);
                hr_rv1 = rot->lpVtbl->Revoke(rot, ck1);
                hr_rv2 = rot->lpVtbl->Revoke(rot, ck1);
                hr_is2 = rot->lpVtbl->IsRunning(rot, mk);
            }
            if (mk) mk->lpVtbl->Release(mk);
            if (obj) obj->lpVtbl->Release(obj);
            rot->lpVtbl->Release(rot);
        }
        g_ret = 1; g_err = 0;
        ROW("grot=%08lX/%08lX/%08lX reg=%08lX/%d/%08lX/%08lX run=%08lX/%08lX/%d/%08lX rev=%08lX/%08lX/%08lX",
            (unsigned long)hr0, (unsigned long)hr1, (unsigned long)hr2,
            (unsigned long)hr_r1, ck1 != 0, (unsigned long)hr_dup, (unsigned long)hr_any,
            (unsigned long)hr_is1, (unsigned long)hr_go, ft_eq, (unsigned long)hr_en,
            (unsigned long)hr_rv1, (unsigned long)hr_rv2, (unsigned long)hr_is2);
    }
    CoUninitialize();
}

/* ============================================================================
 * Group 9: cms_oleaut (S123-CMS-21 .. S123-CMS-30)
 * ============================================================================ */
typedef struct S123_RefUnk {
    const void *lpVtbl;
    LONG refs;
} S123_RefUnk;

static HRESULT STDMETHODCALLTYPE refunk_qi(S123_RefUnk *self, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (memcmp(riid, &S123_IID_IUnknown, sizeof(GUID)) == 0) {
        self->refs++;
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE refunk_addref(S123_RefUnk *self) { return (ULONG)(++self->refs); }
static ULONG STDMETHODCALLTYPE refunk_release(S123_RefUnk *self) { return (ULONG)(--self->refs); }
static const void * const g_refunk_vtbl[3] = {
    (const void *)(ULONG_PTR)refunk_qi,
    (const void *)(ULONG_PTR)refunk_addref,
    (const void *)(ULONG_PTR)refunk_release
};

static void grp_cms_oleaut(int arg)
{
    (void)arg;

    if (CASE("S123-CMS-21.safearray_vector_2d_colmajor_vartype")) {
        SAFEARRAY *sa0 = SafeArrayCreateVector(VT_I4, 0, 0);
        SAFEARRAY *san = SafeArrayCreateVector(VT_BSTR, -5, 3);
        SAFEARRAYBOUND b2[2] = { { 4, 0 }, { 3, 0 } };
        SAFEARRAY *sa2 = SafeArrayCreate(VT_I4, 2, b2);
        UINT dim = 0, es = 0;
        LONG lb0 = 99, ub0 = 99, lbn = 99, ubn = 99, lb1 = 99, ub1 = 99, lb2 = 99, ub2 = 99;
        VARTYPE vt0 = 0, vtn = 0;
        int off = -1;

        if (sa0) {
            dim = SafeArrayGetDim(sa0);
            es = SafeArrayGetElemsize(sa0);
            SafeArrayGetLBound(sa0, 1, &lb0);
            SafeArrayGetUBound(sa0, 1, &ub0);
            SafeArrayGetVartype(sa0, &vt0);
            SafeArrayDestroy(sa0);
        }
        if (san) {
            SafeArrayGetLBound(san, 1, &lbn);
            SafeArrayGetUBound(san, 1, &ubn);
            SafeArrayGetVartype(san, &vtn);
            SafeArrayDestroy(san);
        }
        if (sa2) {
            LONG idx[2] = { 1, 2 };
            LONG *p = NULL, *base = NULL;
            SafeArrayGetLBound(sa2, 1, &lb1); SafeArrayGetUBound(sa2, 1, &ub1);
            SafeArrayGetLBound(sa2, 2, &lb2); SafeArrayGetUBound(sa2, 2, &ub2);
            if (SUCCEEDED(SafeArrayPtrOfIndex(sa2, idx, (void **)&p)) && p) *p = 777;
            if (SUCCEEDED(SafeArrayAccessData(sa2, (void **)&base)) && base) {
                int i;
                for (i = 0; i < 12; i++) if (base[i] == 777) { off = i; break; }
                SafeArrayUnaccessData(sa2);
            }
            SafeArrayDestroy(sa2);
        }
        g_ret = 1; g_err = 0;
        ROW("v0=%u/%u/%ld/%ld/%u vn=%ld/%ld/%u d2=%ld..%ld,%ld..%ld/%d",
            dim, es, (long)lb0, (long)ub0, (unsigned)vt0,
            (long)lbn, (long)ubn, (unsigned)vtn,
            (long)lb1, (long)ub1, (long)lb2, (long)ub2, off);
    }

    if (CASE("S123-CMS-22.safearray_lock_nesting_redim")) {
        SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, 0, 3);
        SAFEARRAYBOUND nb5 = { 5, 0 }, nb2 = { 2, 0 };
        HRESULT hr_u0 = -1, hr_d1 = -1, hr_r1 = -1, hr_d2 = -1, hr_grow = -1, hr_shr = -1, hr_fin = -1;
        LONG v0 = -1, v2 = -1, v4 = -1, ub = -1, v1 = -1;
        if (sa) {
            LONG *d = NULL, i0 = 0, i1 = 1, i2 = 2, i4 = 4;
            if (SUCCEEDED(SafeArrayAccessData(sa, (void **)&d)) && d) {
                d[0] = 10; d[1] = 20; d[2] = 30;
                SafeArrayUnaccessData(sa);
            }
            hr_u0 = SafeArrayUnlock(sa);
            SafeArrayLock(sa);
            SafeArrayLock(sa);
            hr_d1 = SafeArrayDestroy(sa);
            hr_r1 = SafeArrayRedim(sa, &nb5);
            SafeArrayUnlock(sa);
            hr_d2 = SafeArrayDestroy(sa);
            SafeArrayUnlock(sa);
            hr_grow = SafeArrayRedim(sa, &nb5);
            SafeArrayGetElement(sa, &i0, &v0);
            SafeArrayGetElement(sa, &i2, &v2);
            SafeArrayGetElement(sa, &i4, &v4);
            hr_shr = SafeArrayRedim(sa, &nb2);
            SafeArrayGetUBound(sa, 1, &ub);
            SafeArrayGetElement(sa, &i1, &v1);
            hr_fin = SafeArrayDestroy(sa);
        }
        g_ret = 1; g_err = 0;
        ROW("u0=%08lX lk=%08lX/%08lX/%08lX redim=%08lX/%ld,%ld,%ld/%08lX/%ld/%ld fin=%08lX",
            (unsigned long)hr_u0, (unsigned long)hr_d1, (unsigned long)hr_r1, (unsigned long)hr_d2,
            (unsigned long)hr_grow, (long)v0, (long)v2, (long)v4,
            (unsigned long)hr_shr, (long)ub, (long)v1, (unsigned long)hr_fin);
    }

    if (CASE("S123-CMS-23.safearray_copy_and_copydata")) {
        SAFEARRAY *out = (SAFEARRAY *)(ULONG_PTR)1;
        HRESULT hr_cn = SafeArrayCopy(NULL, &out);
        SAFEARRAY *sa1 = SafeArrayCreateVector(VT_I4, 0, 3);
        SAFEARRAY *sa2 = SafeArrayCreateVector(VT_I4, 10, 3);
        SAFEARRAY *sa3 = SafeArrayCreateVector(VT_I4, 0, 4);
        SAFEARRAY *sa4 = SafeArrayCreateVector(VT_I2, 0, 3);
        SAFEARRAY *sb = SafeArrayCreateVector(VT_BSTR, 0, 1), *sb2 = NULL;
        HRESULT hr_dlb = -1, hr_len = -1, hr_cb = -1, hr_self = -1, hr_bc = -1;
        LONG v0 = -1, v2 = -1, sv0 = -1;
        int indep = 0;

        if (sa1 && sa2 && sa3 && sa4) {
            LONG *d = NULL, i10 = 10, i12 = 12, i0 = 0;
            if (SUCCEEDED(SafeArrayAccessData(sa1, (void **)&d)) && d) {
                d[0] = 1; d[1] = 2; d[2] = 3;
                SafeArrayUnaccessData(sa1);
            }
            hr_dlb = SafeArrayCopyData(sa1, sa2);
            SafeArrayGetElement(sa2, &i10, &v0);
            SafeArrayGetElement(sa2, &i12, &v2);
            hr_len = SafeArrayCopyData(sa1, sa3);
            hr_cb = SafeArrayCopyData(sa1, sa4);
            hr_self = SafeArrayCopyData(sa1, sa1);
            SafeArrayGetElement(sa1, &i0, &sv0);
        }
        if (sb) {
            LONG i0 = 0;
            BSTR b_hi = SysAllocString(L"hi"), b_bye = SysAllocString(L"bye"), b_out = NULL;
            SafeArrayPutElement(sb, &i0, b_hi);
            hr_bc = SafeArrayCopy(sb, &sb2);
            SafeArrayPutElement(sb, &i0, b_bye);
            if (SUCCEEDED(hr_bc) && sb2) {
                if (SUCCEEDED(SafeArrayGetElement(sb2, &i0, &b_out)) && b_out) {
                    indep = (wcscmp(b_out, L"hi") == 0);
                    SysFreeString(b_out);
                }
                SafeArrayDestroy(sb2);
            }
            SysFreeString(b_hi); SysFreeString(b_bye);
            SafeArrayDestroy(sb);
        }
        if (sa1) SafeArrayDestroy(sa1);
        if (sa2) SafeArrayDestroy(sa2);
        if (sa3) SafeArrayDestroy(sa3);
        if (sa4) SafeArrayDestroy(sa4);
        g_ret = 1; g_err = 0;
        ROW("cn=%08lX/%d dlb=%08lX/%ld,%ld mis=%08lX/%08lX self=%08lX/%ld bstr=%08lX/%d",
            (unsigned long)hr_cn, out == NULL,
            (unsigned long)hr_dlb, (long)v0, (long)v2,
            (unsigned long)hr_len, (unsigned long)hr_cb,
            (unsigned long)hr_self, (long)sv0,
            (unsigned long)hr_bc, indep);
    }

    if (CASE("S123-CMS-24.safearray_put_get_bstr_variant_unknown")) {
        SAFEARRAY *sb = SafeArrayCreateVector(VT_BSTR, 0, 2);
        SAFEARRAY *sv = SafeArrayCreateVector(VT_VARIANT, 0, 1);
        SAFEARRAY *su = SafeArrayCreateVector(VT_UNKNOWN, 0, 1);
        LONG i0 = 0, i99 = 99;
        BSTR b0 = NULL, orig = SysAllocString(L"abc"), b2 = NULL;
        HRESULT hr_g0 = -1, hr_vp = -1, hr_vg = -1, hr_oob = -1;
        UINT len0 = 99;
        int b2_eq = 0, b2_diff = 0, v_eq = 0;
        LONG r1 = -1, r2 = -1, r3 = -1, r4 = -1;
        S123_RefUnk unk;
        unk.lpVtbl = g_refunk_vtbl;
        unk.refs = 1;

        if (sb) {
            hr_g0 = SafeArrayGetElement(sb, &i0, &b0);
            if (b0) { len0 = SysStringLen(b0); SysFreeString(b0); }
            SafeArrayPutElement(sb, &i0, orig);
            if (SUCCEEDED(SafeArrayGetElement(sb, &i0, &b2)) && b2) {
                b2_eq = (wcscmp(b2, L"abc") == 0);
                b2_diff = (b2 != orig);
                SysFreeString(b2);
            }
            hr_oob = SafeArrayGetElement(sb, &i99, &b2);
            SafeArrayDestroy(sb);
        }
        SysFreeString(orig);

        if (sv) {
            VARIANT vin, vout;
            VariantInit(&vin); VariantInit(&vout);
            V_VT(&vin) = VT_BSTR; V_BSTR(&vin) = SysAllocString(L"vtxt");
            hr_vp = SafeArrayPutElement(sv, &i0, &vin);
            hr_vg = SafeArrayGetElement(sv, &i0, &vout);
            if (SUCCEEDED(hr_vg) && V_VT(&vout) == VT_BSTR && V_BSTR(&vout))
                v_eq = (wcscmp(V_BSTR(&vout), L"vtxt") == 0);
            VariantClear(&vin); VariantClear(&vout);
            SafeArrayDestroy(sv);
        }

        if (su) {
            IUnknown *u2 = NULL;
            SafeArrayPutElement(su, &i0, &unk); r1 = unk.refs;
            SafeArrayGetElement(su, &i0, &u2); r2 = unk.refs;
            SafeArrayPutElement(su, &i0, NULL); r3 = unk.refs;
            if (u2) u2->lpVtbl->Release(u2);
            SafeArrayDestroy(su);
            r4 = unk.refs;
        }
        g_ret = 1; g_err = 0;
        ROW("bstr=%08lX/%d/%u/%d/%d var=%08lX/%08lX/%d unk=%ld,%ld,%ld,%ld oob=%08lX",
            (unsigned long)hr_g0, b0 != NULL, len0, b2_eq, b2_diff,
            (unsigned long)hr_vp, (unsigned long)hr_vg, v_eq,
            (long)r1, (long)r2, (long)r3, (long)r4, (unsigned long)hr_oob);
    }

    if (CASE("S123-CMS-25.vctex_ui8_decimal_64bit_precision")) {
        VARIANT vu, vd, vs, vi, vdec, vdeci, vneg, vout;
        DECIMAL d1, d_u64, d_i64;
        HRESULT hr1, hr2, hr3, hr4, hr5, hr6;
        char str[64] = {0};
        ULONGLONG u_out = 0;
        LONGLONG i_out = 0;

        VariantInit(&vu); V_VT(&vu) = VT_UI8; V_UI8(&vu) = 0xFFFFFFFFFFFFFFFFULL;
        VariantInit(&vd); hr1 = VariantChangeTypeEx(&vd, &vu, 0x0409, 0, VT_DECIMAL);
        memset(&d1, 0, sizeof d1);
        if (SUCCEEDED(hr1)) d1 = V_DECIMAL(&vd);
        VariantClear(&vd);

        VariantInit(&vs); hr2 = VariantChangeTypeEx(&vs, &vu, 0x0409, 0, VT_BSTR);
        if (SUCCEEDED(hr2) && V_BSTR(&vs)) w_to_ascii(V_BSTR(&vs), str, sizeof str);
        VariantClear(&vs);

        VariantInit(&vi); hr3 = VariantChangeTypeEx(&vi, &vu, 0x0409, 0, VT_I8);
        VariantClear(&vi);

        memset(&d_u64, 0, sizeof d_u64); d_u64.Lo64 = 0xFFFFFFFFFFFFFFFFULL;
        VariantInit(&vdec); V_DECIMAL(&vdec) = d_u64; V_VT(&vdec) = VT_DECIMAL;
        VariantInit(&vout); hr4 = VariantChangeTypeEx(&vout, &vdec, 0x0409, 0, VT_UI8);
        if (SUCCEEDED(hr4)) u_out = V_UI8(&vout);
        VariantClear(&vout);

        memset(&d_i64, 0, sizeof d_i64); d_i64.Lo64 = 0x7FFFFFFFFFFFFFFFULL;
        VariantInit(&vdeci); V_DECIMAL(&vdeci) = d_i64; V_VT(&vdeci) = VT_DECIMAL;
        VariantInit(&vout); hr5 = VariantChangeTypeEx(&vout, &vdeci, 0x0409, 0, VT_I8);
        if (SUCCEEDED(hr5)) i_out = V_I8(&vout);
        VariantClear(&vout);

        VariantInit(&vneg); V_VT(&vneg) = VT_I8; V_I8(&vneg) = -1;
        VariantInit(&vout); hr6 = VariantChangeTypeEx(&vout, &vneg, 0x0409, 0, VT_UI8);
        VariantClear(&vout);

        g_ret = 1; g_err = 0;
        ROW("u2d=%08lX/%lu/%016llX/%u u2s=%08lX/%s u2i=%08lX d2u=%08lX/%016llX d2i=%08lX/%016llX n2u=%08lX",
            (unsigned long)hr1, (unsigned long)d1.Hi32, (unsigned long long)d1.Lo64, (unsigned)d1.scale,
            (unsigned long)hr2, str[0] ? str : "-",
            (unsigned long)hr3,
            (unsigned long)hr4, (unsigned long long)u_out,
            (unsigned long)hr5, (unsigned long long)i_out,
            (unsigned long)hr6);
    }

    if (CASE("S123-CMS-26.vctex_vtbool_alphabool_localbool_hash")) {
        VARIANT vt, vb1, dst;
        LONG t_i4 = 0, b1_i4 = 0;
        ULONG t_u4 = 0;
        ULONGLONG t_u8 = 0;
        HRESULT hr_u8;
        char s0[16] = {0}, sa[16] = {0}, sde[16] = {0}, b1s0[16] = {0}, b1sa[16] = {0};
        const WCHAR *strs[6] = { L"#TRUE#", L"#FALSE#", L"#true#", L"True", L"42", L"0" };
        HRESULT hrs[6];
        int vals[6] = {0, 0, 0, 0, 0, 0};
        int i;

        VariantInit(&vt); V_VT(&vt) = VT_BOOL; V_BOOL(&vt) = VARIANT_TRUE;
        VariantInit(&dst); VariantChangeTypeEx(&dst, &vt, 0x0409, 0, VT_I4); t_i4 = V_I4(&dst);
        VariantInit(&dst); VariantChangeTypeEx(&dst, &vt, 0x0409, 0, VT_UI4); t_u4 = V_UI4(&dst);
        VariantInit(&dst); hr_u8 = VariantChangeTypeEx(&dst, &vt, 0x0409, 0, VT_UI8);
        if (SUCCEEDED(hr_u8)) t_u8 = V_UI8(&dst);
        VariantInit(&dst); if (SUCCEEDED(VariantChangeTypeEx(&dst, &vt, 0x0409, 0, VT_BSTR))) w_to_ascii(V_BSTR(&dst), s0, sizeof s0); VariantClear(&dst);
        VariantInit(&dst); if (SUCCEEDED(VariantChangeTypeEx(&dst, &vt, 0x0409, VARIANT_ALPHABOOL, VT_BSTR))) w_to_ascii(V_BSTR(&dst), sa, sizeof sa); VariantClear(&dst);
        VariantInit(&dst); if (SUCCEEDED(VariantChangeTypeEx(&dst, &vt, 0x0407, VARIANT_LOCALBOOL, VT_BSTR))) w_to_ascii(V_BSTR(&dst), sde, sizeof sde); VariantClear(&dst);

        VariantInit(&vb1); V_VT(&vb1) = VT_BOOL; V_BOOL(&vb1) = 1;
        VariantInit(&dst); VariantChangeTypeEx(&dst, &vb1, 0x0409, 0, VT_I4); b1_i4 = V_I4(&dst);
        VariantInit(&dst); if (SUCCEEDED(VariantChangeTypeEx(&dst, &vb1, 0x0409, 0, VT_BSTR))) w_to_ascii(V_BSTR(&dst), b1s0, sizeof b1s0); VariantClear(&dst);
        VariantInit(&dst); if (SUCCEEDED(VariantChangeTypeEx(&dst, &vb1, 0x0409, VARIANT_ALPHABOOL, VT_BSTR))) w_to_ascii(V_BSTR(&dst), b1sa, sizeof b1sa); VariantClear(&dst);

        for (i = 0; i < 6; i++) {
            VARIANT vs;
            VariantInit(&vs); V_VT(&vs) = VT_BSTR; V_BSTR(&vs) = SysAllocString(strs[i]);
            VariantInit(&dst);
            hrs[i] = VariantChangeTypeEx(&dst, &vs, 0x0409, 0, VT_BOOL);
            if (SUCCEEDED(hrs[i])) vals[i] = (int)V_BOOL(&dst);
            VariantClear(&vs); VariantClear(&dst);
        }
        g_ret = 1; g_err = 0;
        ROW("t=%ld/%08lX/%08lX/%08lX/%s/%s/%s b1=%ld/%s/%s s2b=%08lX/%d,%08lX/%d,%08lX,%08lX,%08lX,%08lX",
            (long)t_i4, (unsigned long)t_u4, (unsigned long)hr_u8, (unsigned long)(t_u8 >> 32),
            s0[0] ? s0 : "-", sa[0] ? sa : "-", sde[0] ? sde : "-",
            (long)b1_i4, b1s0[0] ? b1s0 : "-", b1sa[0] ? b1sa : "-",
            (unsigned long)hrs[0], vals[0], (unsigned long)hrs[1], vals[1],
            (unsigned long)hrs[2], (unsigned long)hrs[3], (unsigned long)hrs[4], (unsigned long)hrs[5]);
    }

    if (CASE("S123-CMS-27.vctex_vtdate_and_vtcy_coercions")) {
        DATE d1 = 0, d2 = 0, d3 = 0, d4 = 0;
        HRESULT hr1 = VarDateFromStr(L"2024-02-29", 0x0409, 0, &d1);
        HRESULT hr2 = VarDateFromStr(L"2024-02-30", 0x0409, 0, &d2);
        HRESULT hr3 = VarDateFromStr(L"13:00 AM", 0x0409, 0, &d3);
        HRESULT hr4 = VarDateFromStr(L"Jan 5, 2024", 0x0409, 0, &d4);
        VARIANT vd, vc, vi, dst;
        HRESULT hr_ds, hr_iok, hr_iov, hr_c2i;
        int d3_ok = (SUCCEEDED(hr3) && d3 > 0.54 && d3 < 0.542);
        int ds_ok = 0, r8_ok = 0;
        char cys[32] = {0};
        BYTE dec_sc = 99;
        ULONGLONG dec_lo = 0;
        LONGLONG c2i_val = 0;

        VariantInit(&vd); V_VT(&vd) = VT_DATE; V_DATE(&vd) = 45351.5;
        VariantInit(&dst); hr_ds = VariantChangeTypeEx(&dst, &vd, 0x0409, 0, VT_BSTR);
        if (SUCCEEDED(hr_ds) && V_BSTR(&dst)) ds_ok = (wcsstr(V_BSTR(&dst), L"2024") != NULL);
        VariantClear(&dst);

        VariantInit(&vc); V_VT(&vc) = VT_CY; V_CY(&vc).int64 = 123456;
        VariantInit(&dst);
        if (SUCCEEDED(VariantChangeTypeEx(&dst, &vc, 0x0409, 0, VT_R8)))
            r8_ok = (V_R8(&dst) > 12.3455 && V_R8(&dst) < 12.3457);
        VariantInit(&dst);
        if (SUCCEEDED(VariantChangeTypeEx(&dst, &vc, 0x0409, 0, VT_BSTR)) && V_BSTR(&dst))
            w_to_ascii(V_BSTR(&dst), cys, sizeof cys);
        VariantClear(&dst);
        VariantInit(&dst);
        if (SUCCEEDED(VariantChangeTypeEx(&dst, &vc, 0x0409, 0, VT_DECIMAL))) {
            dec_sc = V_DECIMAL(&dst).scale;
            dec_lo = V_DECIMAL(&dst).Lo64;
        }
        VariantClear(&dst);

        VariantInit(&vi); V_VT(&vi) = VT_I8; V_I8(&vi) = 922337203685476LL;
        VariantInit(&dst); hr_iok = VariantChangeTypeEx(&dst, &vi, 0x0409, 0, VT_CY);
        V_I8(&vi) = 922337203685477LL;
        VariantInit(&dst); hr_iov = VariantChangeTypeEx(&dst, &vi, 0x0409, 0, VT_CY);

        V_CY(&vc).int64 = 0x7FFFFFFFFFFFFFFFLL;
        VariantInit(&dst); hr_c2i = VariantChangeTypeEx(&dst, &vc, 0x0409, 0, VT_I8);
        if (SUCCEEDED(hr_c2i)) c2i_val = V_I8(&dst);

        g_ret = 1; g_err = 0;
        ROW("dstr=%08lX/%ld,%08lX,%08lX/%d,%08lX/%ld d2s=%08lX/%d cy=%d/%s/%u/%llu i2cy=%08lX/%08lX cy2i=%08lX/%lld",
            (unsigned long)hr1, (long)d1, (unsigned long)hr2,
            (unsigned long)hr3, d3_ok, (unsigned long)hr4, (long)d4,
            (unsigned long)hr_ds, ds_ok,
            r8_ok, cys[0] ? cys : "-", (unsigned)dec_sc, (unsigned long long)dec_lo,
            (unsigned long)hr_iok, (unsigned long)hr_iov,
            (unsigned long)hr_c2i, (long long)c2i_val);
    }

    if (CASE("S123-CMS-28.vardecfromstr_varcyfromstr_vbhex_rounding")) {
        DECIMAL d1, dbad, d25, d35, d3b;
        CY c1, c2;
        BSTR s1 = NULL, sbad = NULL;
        char cs1[16] = {0};
        HRESULT hr1, hrc1, hrc2, hrh, hr0x, hrbs, hri4, hrov;
        LONG vh = 0, r25 = -1, r35 = -1, dummy = 0;
        VARIANT vs, dst;

        memset(&d1, 0, sizeof d1);
        hr1 = VarDecFromStr(L"1.20", 0x0409, 0, &d1);
        if (SUCCEEDED(hr1) && SUCCEEDED(VarBstrFromDec(&d1, 0x0409, 0, &s1)) && s1) {
            w_to_ascii(s1, cs1, sizeof cs1); SysFreeString(s1);
        }
        c1.int64 = 0; c2.int64 = 0;
        hrc1 = VarCyFromStr(L"$1,234.56", 0x0409, 0, &c1);
        hrc2 = VarCyFromStr(L"(50.25)", 0x0409, 0, &c2);

        VariantInit(&vs); V_VT(&vs) = VT_BSTR; V_BSTR(&vs) = SysAllocString(L"&HFF");
        VariantInit(&dst); hrh = VariantChangeTypeEx(&dst, &vs, 0x0409, 0, VT_I4);
        if (SUCCEEDED(hrh)) vh = V_I4(&dst);
        VariantClear(&vs);

        VariantInit(&vs); V_VT(&vs) = VT_BSTR; V_BSTR(&vs) = SysAllocString(L"0x10");
        VariantInit(&dst); hr0x = VariantChangeTypeEx(&dst, &vs, 0x0409, 0, VT_I4);
        VariantClear(&vs);

        memset(&dbad, 0, sizeof dbad); dbad.scale = 29; dbad.Lo64 = 1;
        hrbs = VarBstrFromDec(&dbad, 0x0409, 0, &sbad); if (sbad) SysFreeString(sbad);
        hri4 = VarI4FromDec(&dbad, &dummy);

        memset(&d25, 0, sizeof d25); d25.scale = 1; d25.Lo64 = 25; VarI4FromDec(&d25, &r25);
        memset(&d35, 0, sizeof d35); d35.scale = 1; d35.Lo64 = 35; VarI4FromDec(&d35, &r35);
        memset(&d3b, 0, sizeof d3b); d3b.Lo64 = 3000000000ULL; hrov = VarI4FromDec(&d3b, &dummy);

        g_ret = 1; g_err = 0;
        ROW("d1=%08lX/%u/%llu/%s cy=%08lX/%lld/%08lX/%lld hex=%08lX/%ld/%08lX bad=%08lX/%08lX rnd=%ld,%ld/%08lX",
            (unsigned long)hr1, (unsigned)d1.scale, (unsigned long long)d1.Lo64, cs1[0] ? cs1 : "-",
            (unsigned long)hrc1, (long long)c1.int64, (unsigned long)hrc2, (long long)c2.int64,
            (unsigned long)hrh, (long)vh, (unsigned long)hr0x,
            (unsigned long)hrbs, (unsigned long)hri4,
            (long)r25, (long)r35, (unsigned long)hrov);
    }

    if (CASE("S123-CMS-29.vctex_array_bstr_null_empty_error_byref")) {
        VARIANT vb, va, vb2, vn, ve, verr, vref, dst;
        HRESULT hr_b2a, hr_a2b = -1, hr_nn, hr_ns, hr_ni, hr_ne, hr_ed, hr_ec, hr_em, hr_es, hr_ei, hr_ee, hr_ref;
        LONG alen = -1;
        unsigned b0 = 0, b2 = 0;
        int eq_ab = 0, s_nn = 0;
        char ref_s[16] = {0};
        LONG x = 77;

        VariantInit(&vb); V_VT(&vb) = VT_BSTR; V_BSTR(&vb) = SysAllocString(L"AB");
        VariantInit(&va); hr_b2a = VariantChangeTypeEx(&va, &vb, 0x0409, 0, VT_ARRAY | VT_UI1);
        if (SUCCEEDED(hr_b2a) && V_VT(&va) == (VT_ARRAY | VT_UI1) && V_ARRAY(&va)) {
            LONG lb = 0, ub = -1;
            BYTE *p = NULL;
            SafeArrayGetLBound(V_ARRAY(&va), 1, &lb);
            SafeArrayGetUBound(V_ARRAY(&va), 1, &ub);
            alen = ub - lb + 1;
            if (SUCCEEDED(SafeArrayAccessData(V_ARRAY(&va), (void **)&p)) && p && alen >= 4) {
                b0 = p[0]; b2 = p[2];
                SafeArrayUnaccessData(V_ARRAY(&va));
            }
            VariantInit(&vb2);
            hr_a2b = VariantChangeTypeEx(&vb2, &va, 0x0409, 0, VT_BSTR);
            if (SUCCEEDED(hr_a2b) && V_BSTR(&vb2)) eq_ab = (wcscmp(V_BSTR(&vb2), L"AB") == 0);
            VariantClear(&vb2);
        }
        VariantClear(&vb); VariantClear(&va);

        VariantInit(&vn); V_VT(&vn) = VT_NULL;
        VariantInit(&dst); hr_nn = VariantChangeTypeEx(&dst, &vn, 0x0409, 0, VT_NULL); VariantClear(&dst);
        VariantInit(&dst); hr_ns = VariantChangeTypeEx(&dst, &vn, 0x0409, 0, VT_BSTR); VariantClear(&dst);
        VariantInit(&dst); hr_ni = VariantChangeTypeEx(&dst, &vn, 0x0409, 0, VT_I4); VariantClear(&dst);
        VariantInit(&dst); hr_ne = VariantChangeTypeEx(&dst, &vn, 0x0409, 0, VT_EMPTY); VariantClear(&dst);

        VariantInit(&ve);
        VariantInit(&dst); hr_ed = VariantChangeTypeEx(&dst, &ve, 0x0409, 0, VT_DATE); VariantClear(&dst);
        VariantInit(&dst); hr_ec = VariantChangeTypeEx(&dst, &ve, 0x0409, 0, VT_CY); VariantClear(&dst);
        VariantInit(&dst); hr_em = VariantChangeTypeEx(&dst, &ve, 0x0409, 0, VT_DECIMAL); VariantClear(&dst);
        VariantInit(&dst); hr_es = VariantChangeTypeEx(&dst, &ve, 0x0409, 0, VT_BSTR);
        s_nn = (SUCCEEDED(hr_es) && V_BSTR(&dst) != NULL); VariantClear(&dst);

        VariantInit(&verr); V_VT(&verr) = VT_ERROR; V_ERROR(&verr) = E_FAIL;
        VariantInit(&dst); hr_ei = VariantChangeTypeEx(&dst, &verr, 0x0409, 0, VT_I4); VariantClear(&dst);
        VariantInit(&dst); hr_ee = VariantChangeTypeEx(&dst, &verr, 0x0409, 0, VT_EMPTY); VariantClear(&dst);

        VariantInit(&vref); V_VT(&vref) = VT_BYREF | VT_I4; V_I4REF(&vref) = &x;
        VariantInit(&dst); hr_ref = VariantChangeTypeEx(&dst, &vref, 0x0409, 0, VT_BSTR);
        if (SUCCEEDED(hr_ref) && V_BSTR(&dst)) w_to_ascii(V_BSTR(&dst), ref_s, sizeof ref_s);
        VariantClear(&dst);

        g_ret = 1; g_err = 0;
        ROW("arr=%08lX/%ld/%02X,%02X/%08lX/%d nul=%08lX/%08lX/%08lX/%08lX emp=%08lX/%08lX/%08lX/%08lX/%d err=%08lX/%08lX ref=%08lX/%s",
            (unsigned long)hr_b2a, (long)alen, b0, b2, (unsigned long)hr_a2b, eq_ab,
            (unsigned long)hr_nn, (unsigned long)hr_ns, (unsigned long)hr_ni, (unsigned long)hr_ne,
            (unsigned long)hr_ed, (unsigned long)hr_ec, (unsigned long)hr_em, (unsigned long)hr_es, s_nn,
            (unsigned long)hr_ei, (unsigned long)hr_ee,
            (unsigned long)hr_ref, ref_s[0] ? ref_s : "-");
    }

    if (CASE("S123-CMS-30.bstr_odd_byte_overlapping_realloc_cat")) {
        BSTR b1 = SysAllocStringLen(NULL, 5);
        BSTR b2 = SysAllocStringByteLen("abc", 3);
        BSTR b3 = SysAllocString(L"ABCDE");
        BSTR c1 = NULL, c2 = NULL, c3 = NULL;
        UINT l1 = b1 ? SysStringLen(b1) : 0, bl1 = b1 ? SysStringByteLen(b1) : 0;
        int z1 = (b1 && b1[5] == 0);
        UINT bl2 = b2 ? SysStringByteLen(b2) : 0, l2 = b2 ? SysStringLen(b2) : 0;
        int z2 = (b2 && ((BYTE *)b2)[3] == 0);
        INT r3 = SysReAllocStringLen(&b3, b3 + 1, 3);
        char sb3[16] = {0}, sb3s[16] = {0}, sc2[16] = {0}, sc3[16] = {0};
        UINT l3 = b3 ? SysStringLen(b3) : 0, l4, cl1 = 99;
        INT r4;
        HRESULT hc1, hc2, hc3;

        if (b3) w_to_ascii(b3, sb3, sizeof sb3);
        r4 = SysReAllocStringLen(&b3, NULL, 2);
        l4 = b3 ? SysStringLen(b3) : 0;
        if (b3) w_to_ascii(b3, sb3s, sizeof sb3s);

        hc1 = VarBstrCat(NULL, NULL, &c1);
        if (c1) { cl1 = SysStringLen(c1); }
        hc2 = VarBstrCat(NULL, b3, &c2);
        if (c2) w_to_ascii(c2, sc2, sizeof sc2);
        hc3 = VarBstrCat(b3, NULL, &c3);
        if (c3) w_to_ascii(c3, sc3, sizeof sc3);

        SysFreeString(b1); SysFreeString(b2); SysFreeString(b3);
        SysFreeString(c1); SysFreeString(c2); SysFreeString(c3);
        g_ret = 1; g_err = 0;
        ROW("ln=%u/%u/%d odd=%u/%u/%d ovl=%d/%s/%u shr=%d/%s/%u cat=%08lX/%d/%u,%08lX/%s,%08lX/%s",
            l1, bl1, z1, bl2, l2, z2,
            r3 != 0, sb3[0] ? sb3 : "-", l3,
            r4 != 0, sb3s[0] ? sb3s : "-", l4,
            (unsigned long)hc1, c1 != NULL, cl1,
            (unsigned long)hc2, sc2[0] ? sc2 : "-",
            (unsigned long)hc3, sc3[0] ? sc3 : "-");
    }
}

/* ============================================================================
 * Group 10: cms_media (S123-CMS-31 .. S123-CMS-40)
 * ============================================================================ */
static void grp_cms_media(int arg)
{
    HMODULE wmm = LoadLibraryW(L"winmm.dll");
    HMODULE mfp = LoadLibraryW(L"mfplat.dll");
    typedef HMMIO (WINAPI *fn_mmioOpenW)(LPWSTR, LPMMIOINFO, DWORD);
    typedef LONG (WINAPI *fn_mmioRead)(HMMIO, HPSTR, LONG);
    typedef LONG (WINAPI *fn_mmioWrite)(HMMIO, const char *, LONG);
    typedef LONG (WINAPI *fn_mmioSeek)(HMMIO, LONG, int);
    typedef MMRESULT (WINAPI *fn_mmioClose)(HMMIO, UINT);
    typedef FOURCC (WINAPI *fn_mmioStr2FCC)(LPCWSTR, UINT);
    typedef MMRESULT (WINAPI *fn_mmioCreateChunk)(HMMIO, LPMMCKINFO, UINT);
    typedef MMRESULT (WINAPI *fn_mmioAscend)(HMMIO, LPMMCKINFO, UINT);
    typedef MMRESULT (WINAPI *fn_mmioDescend)(HMMIO, LPMMCKINFO, const MMCKINFO *, UINT);
    typedef MMRESULT (WINAPI *fn_mmioGetInfo)(HMMIO, LPMMIOINFO, UINT);
    typedef MMRESULT (WINAPI *fn_mmioSetInfo)(HMMIO, LPCMMIOINFO, UINT);
    typedef MMRESULT (WINAPI *fn_mmioAdvance)(HMMIO, LPMMIOINFO, UINT);
    fn_mmioOpenW pMOpen = wmm ? (fn_mmioOpenW)GET(wmm, "mmioOpenW") : NULL;
    fn_mmioRead pMRead = wmm ? (fn_mmioRead)GET(wmm, "mmioRead") : NULL;
    fn_mmioWrite pMWrite = wmm ? (fn_mmioWrite)GET(wmm, "mmioWrite") : NULL;
    fn_mmioSeek pMSeek = wmm ? (fn_mmioSeek)GET(wmm, "mmioSeek") : NULL;
    fn_mmioClose pMClose = wmm ? (fn_mmioClose)GET(wmm, "mmioClose") : NULL;
    fn_mmioStr2FCC pMStr2FCC = wmm ? (fn_mmioStr2FCC)GET(wmm, "mmioStringToFOURCCW") : NULL;
    fn_mmioCreateChunk pMCreate = wmm ? (fn_mmioCreateChunk)GET(wmm, "mmioCreateChunk") : NULL;
    fn_mmioAscend pMAsc = wmm ? (fn_mmioAscend)GET(wmm, "mmioAscend") : NULL;
    fn_mmioDescend pMDesc = wmm ? (fn_mmioDescend)GET(wmm, "mmioDescend") : NULL;
    fn_mmioGetInfo pMGetInfo = wmm ? (fn_mmioGetInfo)GET(wmm, "mmioGetInfo") : NULL;
    fn_mmioSetInfo pMSetInfo = wmm ? (fn_mmioSetInfo)GET(wmm, "mmioSetInfo") : NULL;
    fn_mmioAdvance pMAdv = wmm ? (fn_mmioAdvance)GET(wmm, "mmioAdvance") : NULL;

    typedef HRESULT (WINAPI *fn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *fn_MFShutdown)(void);
    typedef HRESULT (WINAPI *fn_MFCreateAttributes)(void **, UINT32);
    typedef HRESULT (WINAPI *fn_MFCreateMediaType)(void **);
    typedef HRESULT (WINAPI *fn_MFCreateMemoryBuffer)(DWORD, void **);
    typedef HRESULT (WINAPI *fn_MFCreateSample)(void **);
    fn_MFStartup pMFStart = mfp ? (fn_MFStartup)GET(mfp, "MFStartup") : NULL;
    fn_MFShutdown pMFShut = mfp ? (fn_MFShutdown)GET(mfp, "MFShutdown") : NULL;
    fn_MFCreateAttributes pMFAttr = mfp ? (fn_MFCreateAttributes)GET(mfp, "MFCreateAttributes") : NULL;
    fn_MFCreateMediaType pMFMT = mfp ? (fn_MFCreateMediaType)GET(mfp, "MFCreateMediaType") : NULL;
    fn_MFCreateMemoryBuffer pMFBuf = mfp ? (fn_MFCreateMemoryBuffer)GET(mfp, "MFCreateMemoryBuffer") : NULL;
    fn_MFCreateSample pMFSmp = mfp ? (fn_MFCreateSample)GET(mfp, "MFCreateSample") : NULL;
    (void)arg;

    if (CASE("S123-CMS-31.mmio_mem_read_write_seek_fourcc")) {
        char buf[16], out[8] = {0};
        MMIOINFO mi;
        HMMIO h = NULL;
        LONG r1 = -1, pcur = -9, pend = -9, poob = -9, pbad = -9, w1 = -1;
        MMRESULT cl = 99;
        FOURCC f1 = 0, f2 = 0;
        int xy_ok = 0;
        memcpy(buf, "0123456789ABCDEF", 16);
        memset(&mi, 0, sizeof mi);
        mi.fccIOProc = FOURCC_MEM; mi.pchBuffer = buf; mi.cchBuffer = 16;
        if (pMOpen && pMRead && pMWrite && pMSeek && pMClose && pMStr2FCC) {
            h = pMOpen(NULL, &mi, MMIO_READWRITE);
            if (h) {
                r1 = pMRead(h, out, 4);
                pcur = pMSeek(h, 2, SEEK_CUR);
                pend = pMSeek(h, 4, SEEK_END);
                poob = pMSeek(h, 20, SEEK_SET);
                pbad = pMSeek(h, 0, 99);
                w1 = pMWrite(h, "XY", 2);
                xy_ok = (buf[0] == 'X' && buf[1] == 'Y');
                cl = pMClose(h, 0);
            }
            f1 = pMStr2FCC(L"ab", 0);
            f2 = pMStr2FCC(L"ab", MMIO_TOUPPER);
        }
        g_ret = 1; g_err = 0;
        ROW("rd=%ld/%s sk=%ld/%ld/%ld/%ld wr=%ld/%d/%u fcc=%08lX/%08lX",
            (long)r1, out[0] ? out : "-",
            (long)pcur, (long)pend, (long)poob, (long)pbad,
            (long)w1, xy_ok, (unsigned)cl,
            (unsigned long)f1, (unsigned long)f2);
    }

    if (CASE("S123-CMS-32.mmio_riff_wav_build_and_parse")) {
        MMIOINFO mi;
        HMMIO h = NULL;
        MMRESULT r_cr = 99, r_f = 99, r_af = 99, r_d = 99, r_ad = 99, r_ar = 99;
        MMRESULT r_dr = 99, r_dd = 99, r_miss = 99;
        DWORD riff_sz = 0, data_sz = 0;
        int data_eq = 0;
        memset(&mi, 0, sizeof mi);
        mi.fccIOProc = FOURCC_MEM; mi.cchBuffer = 32; mi.adwInfo[0] = 64;
        if (pMOpen && pMCreate && pMAsc && pMDesc && pMWrite && pMRead && pMSeek && pMClose) {
            h = pMOpen(NULL, &mi, MMIO_CREATE | MMIO_READWRITE);
            if (h) {
                MMCKINFO riff, fmt, dat, r2, d2, mz;
                BYTE fbytes[16] = {0};
                char rdbuf[8] = {0};
                memset(&riff, 0, sizeof riff); riff.fccType = mmioFOURCC('W','A','V','E');
                r_cr = pMCreate(h, &riff, MMIO_CREATERIFF);
                memset(&fmt, 0, sizeof fmt); fmt.ckid = mmioFOURCC('f','m','t',' ');
                r_f = pMCreate(h, &fmt, 0);
                pMWrite(h, (const char *)fbytes, 16);
                r_af = pMAsc(h, &fmt, 0);
                memset(&dat, 0, sizeof dat); dat.ckid = mmioFOURCC('d','a','t','a');
                r_d = pMCreate(h, &dat, 0);
                pMWrite(h, "HELLO", 5);
                r_ad = pMAsc(h, &dat, 0);
                r_ar = pMAsc(h, &riff, 0);

                pMSeek(h, 0, SEEK_SET);
                memset(&r2, 0, sizeof r2); r2.fccType = mmioFOURCC('W','A','V','E');
                r_dr = pMDesc(h, &r2, NULL, MMIO_FINDRIFF);
                riff_sz = r2.cksize;
                memset(&d2, 0, sizeof d2); d2.ckid = mmioFOURCC('d','a','t','a');
                r_dd = pMDesc(h, &d2, &r2, MMIO_FINDCHUNK);
                data_sz = d2.cksize;
                if (r_dd == 0 && pMRead(h, rdbuf, 5) == 5 && memcmp(rdbuf, "HELLO", 5) == 0) data_eq = 1;
                memset(&mz, 0, sizeof mz); mz.ckid = mmioFOURCC('Z','Z','Z','Z');
                r_miss = pMDesc(h, &mz, &r2, MMIO_FINDCHUNK);
                pMClose(h, 0);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("mk=%u/%u/%u/%u/%u/%u ps=%u/%lu/%u/%lu/%d/%u",
            (unsigned)r_cr, (unsigned)r_f, (unsigned)r_af, (unsigned)r_d, (unsigned)r_ad, (unsigned)r_ar,
            (unsigned)r_dr, (unsigned long)riff_sz, (unsigned)r_dd, (unsigned long)data_sz, data_eq, (unsigned)r_miss);
    }

    if (CASE("S123-CMS-33.mmio_getinfo_advance_doubleclose_missing")) {
        char buf[8] = {0};
        MMIOINFO mi, mi2;
        HMMIO h = NULL, h2 = NULL;
        MMRESULT r_gi = 99, r_si = 99, r_adv = 99, r_c1 = 99, r_c2 = 99, r_gi2 = 99;
        memset(&mi, 0, sizeof mi);
        mi.fccIOProc = FOURCC_MEM; mi.pchBuffer = buf; mi.cchBuffer = 8;
        if (pMOpen && pMGetInfo && pMSetInfo && pMAdv && pMClose) {
            h = pMOpen(NULL, &mi, MMIO_READWRITE);
            if (h) {
                memset(&mi, 0, sizeof mi);
                r_gi = pMGetInfo(h, &mi, 0);
                mi.pchNext = mi.pchBuffer + 8;
                mi.dwFlags |= MMIO_DIRTY;
                r_si = pMSetInfo(h, &mi, 0);
                r_adv = pMAdv(h, &mi, MMIO_WRITE);
                r_c1 = pMClose(h, 0);
                r_c2 = pMClose(h, 0);
                r_gi2 = pMGetInfo(h, &mi, 0);
            }
            memset(&mi2, 0, sizeof mi2);
            h2 = pMOpen((LPWSTR)L"C:\\__s123_no_such_wav__.wav", &mi2, MMIO_READ);
            if (h2) pMClose(h2, 0);
        }
        g_ret = 1; g_err = 0;
        ROW("info=%u/%u/%u cl=%u/%u/%u miss=%d/%u",
            (unsigned)r_gi, (unsigned)r_si, (unsigned)r_adv,
            (unsigned)r_c1, (unsigned)r_c2, (unsigned)r_gi2,
            h2 == NULL, (unsigned)mi2.wErrorRet);
    }

    if (CASE("S123-CMS-34.timegetdevcaps_timebeginendperiod")) {
        typedef MMRESULT (WINAPI *fn_TGDC)(LPTIMECAPS, UINT);
        typedef MMRESULT (WINAPI *fn_TBP)(UINT);
        fn_TGDC pCaps = wmm ? (fn_TGDC)GET(wmm, "timeGetDevCaps") : NULL;
        fn_TBP pBeg = wmm ? (fn_TBP)GET(wmm, "timeBeginPeriod") : NULL;
        fn_TBP pEnd = wmm ? (fn_TBP)GET(wmm, "timeEndPeriod") : NULL;
        TIMECAPS tc = {0, 0};
        MMRESULT rok = 99, rsh = 99, rnull = 99, rb0 = 99, rbmax = 99, runm = 99;
        MMRESULT b1 = 99, b2 = 99, e1 = 99, e2 = 99, e3 = 99;
        if (pCaps && pBeg && pEnd) {
            rok = pCaps(&tc, sizeof tc);
            rsh = pCaps(&tc, 4);
            rnull = pCaps(NULL, sizeof tc);
            rb0 = pBeg(0);
            rbmax = pBeg(0xFFFFFFFFu);
            runm = pEnd(7);
            b1 = pBeg(5); b2 = pBeg(5);
            e1 = pEnd(5); e2 = pEnd(5); e3 = pEnd(5);
        }
        g_ret = 1; g_err = 0;
        ROW("caps=%u/%d/%d/%u/%u per=%u/%u/%u nest=%u,%u,%u,%u,%u",
            (unsigned)rok, tc.wPeriodMin >= 1, tc.wPeriodMax >= 1000000u,
            (unsigned)rsh, (unsigned)rnull,
            (unsigned)rb0, (unsigned)rbmax, (unsigned)runm,
            (unsigned)b1, (unsigned)b2, (unsigned)e1, (unsigned)e2, (unsigned)e3);
    }

    if (CASE("S123-CMS-35.waveout_wavein_midiout_caps_query")) {
        typedef UINT (WINAPI *fn_WOND)(void);
        typedef MMRESULT (WINAPI *fn_WOC)(UINT_PTR, LPWAVEOUTCAPSW, UINT);
        typedef MMRESULT (WINAPI *fn_WIC)(UINT_PTR, LPWAVEINCAPSW, UINT);
        typedef MMRESULT (WINAPI *fn_MOC)(UINT_PTR, LPMIDIOUTCAPSW, UINT);
        typedef MMRESULT (WINAPI *fn_WOO)(LPHWAVEOUT, UINT, LPCWAVEFORMATEX, DWORD_PTR, DWORD_PTR, DWORD);
        fn_WOND pND = wmm ? (fn_WOND)GET(wmm, "waveOutGetNumDevs") : NULL;
        fn_WOC pWOC = wmm ? (fn_WOC)GET(wmm, "waveOutGetDevCapsW") : NULL;
        fn_WIC pWIC = wmm ? (fn_WIC)GET(wmm, "waveInGetDevCapsW") : NULL;
        fn_MOC pMOC = wmm ? (fn_MOC)GET(wmm, "midiOutGetDevCapsW") : NULL;
        fn_WOO pWOO = wmm ? (fn_WOO)GET(wmm, "waveOutOpen") : NULL;
        WAVEOUTCAPSW wc; WAVEINCAPSW wic; MIDIOUTCAPSW moc;
        WAVEFORMATEX bad_wfx;
        MMRESULT rz0 = 99, rnull = 99, rbad = 99, rmap = 99, rwi = 99, rmo = 99, rqn = 99, rqb = 99;
        UINT nd = 0;
        memset(&wc, 0, sizeof wc); memset(&wic, 0, sizeof wic); memset(&moc, 0, sizeof moc);
        memset(&bad_wfx, 0, sizeof bad_wfx);
        bad_wfx.wFormatTag = WAVE_FORMAT_PCM; bad_wfx.nChannels = 0; bad_wfx.nSamplesPerSec = 44100;
        if (pND && pWOC && pWIC && pMOC && pWOO) {
            nd = pND();
            rz0 = pWOC(0, NULL, 0);
            rnull = pWOC(0, NULL, sizeof wc);
            rbad = pWOC(9999, &wc, sizeof wc);
            rmap = pWOC(WAVE_MAPPER, &wc, sizeof wc);
            rwi = pWIC(9999, &wic, sizeof wic);
            rmo = pMOC(9999, &moc, sizeof moc);
            rqn = pWOO(NULL, WAVE_MAPPER, NULL, 0, 0, WAVE_FORMAT_QUERY);
            rqb = pWOO(NULL, WAVE_MAPPER, &bad_wfx, 0, 0, WAVE_FORMAT_QUERY);
        }
        g_ret = 1; g_err = 0;
        ROW("wo=%u/%u/%u map=%d/%u wi=%u mo=%u q=%u/%u",
            (unsigned)rz0, (unsigned)rnull, (unsigned)rbad,
            nd > 0, (unsigned)rmap, (unsigned)rwi, (unsigned)rmo,
            (unsigned)rqn, (unsigned)rqb);
    }

    if (CASE("S123-CMS-36.mfstartup_mfshutdown_validation_refcount")) {
        HRESULT hv0 = E_NOTIMPL, hv3 = E_NOTIMPL, hbad = E_NOTIMPL;
        HRESULT hok1 = E_NOTIMPL, hok2 = E_NOTIMPL, hsd1 = E_NOTIMPL, hsd2 = E_NOTIMPL, hsd3 = E_NOTIMPL;
        if (pMFStart && pMFShut) {
            hv0 = pMFStart(0, 0); if (SUCCEEDED(hv0)) pMFShut();
            hv3 = pMFStart(0x00030070u, 0); if (SUCCEEDED(hv3)) pMFShut();
            hbad = pMFStart(0x00020070u, 0x1234); if (SUCCEEDED(hbad)) pMFShut();
            hok1 = pMFStart(0x00020070u, 1 /* MFSTARTUP_LITE */);
            hok2 = pMFStart(0x00020070u, 1);
            hsd1 = pMFShut();
            hsd2 = pMFShut();
            hsd3 = pMFShut();
        }
        g_ret = 1; g_err = 0;
        ROW("v0=%08lX v3=%08lX badf=%08lX pair=%08lX/%08lX/%08lX/%08lX/%08lX",
            (unsigned long)hv0, (unsigned long)hv3, (unsigned long)hbad,
            (unsigned long)hok1, (unsigned long)hok2,
            (unsigned long)hsd1, (unsigned long)hsd2, (unsigned long)hsd3);
    }

    if (pMFStart) pMFStart(0x00020070u, 1);

    if (CASE("S123-CMS-37.mfcreateattributes_crud_null_shortbuf")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetU32)(void *, const GUID *, UINT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetU64)(void *, const GUID *, UINT64 *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetSLen)(void *, const GUID *, UINT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetStr)(void *, const GUID *, LPWSTR, UINT32, UINT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetBSz)(void *, const GUID *, UINT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetBlob)(void *, const GUID *, UINT8 *, UINT32, UINT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_Del)(void *, const GUID *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_DelAll)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SetU32)(void *, const GUID *, UINT32);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SetStr)(void *, const GUID *, LPCWSTR);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SetBlob)(void *, const GUID *, const UINT8 *, UINT32);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetCnt)(void *, UINT32 *);
        static const GUID K1 = { 0x11111111u, 1, 1, {1,2,3,4,5,6,7,8} };
        static const GUID K2 = { 0x22222222u, 2, 2, {1,2,3,4,5,6,7,8} };
        static const GUID K3 = { 0x33333333u, 3, 3, {1,2,3,4,5,6,7,8} };
        static const GUID KM = { 0x44444444u, 4, 4, {1,2,3,4,5,6,7,8} };
        void *a = NULL;
        HRESULT hrcr = E_NOTIMPL, hrun = -1, hrmiss = -1, hrtype = -1, hrsln = -1, hrsh = -1, hrbsn = -1, hrbsh = -1;
        UINT32 uval = 0, slen = 0, got = 99, got2 = 0, bsz = 0, bgot = 0, c3 = 99, c2 = 99, c0 = 99;
        UINT64 u64 = 0;
        int eq = 0;

        if (pMFAttr) {
            hrcr = pMFAttr(&a, 4);
            if (SUCCEEDED(hrcr) && a) {
                WCHAR shb[8] = {0}, fb[16] = {0};
                UINT8 bb[4] = {0}, srcb[3] = { 0x11, 0x22, 0x33 };
                ((fn_SetU32)vtbl_of(a)[21])(a, &K1, 42);
                ((fn_GetU32)vtbl_of(a)[7])(a, &K1, &uval);
                hrun = ((fn_GetU32)vtbl_of(a)[7])(a, &K1, NULL);
                hrmiss = ((fn_GetU32)vtbl_of(a)[7])(a, &KM, &uval);
                hrtype = ((fn_GetU64)vtbl_of(a)[8])(a, &K1, &u64);

                ((fn_SetStr)vtbl_of(a)[25])(a, &K2, L"hello");
                ((fn_GetSLen)vtbl_of(a)[11])(a, &K2, &slen);
                hrsln = ((fn_GetSLen)vtbl_of(a)[11])(a, &K2, NULL);
                hrsh = ((fn_GetStr)vtbl_of(a)[12])(a, &K2, shb, 3, &got);
                if (SUCCEEDED(((fn_GetStr)vtbl_of(a)[12])(a, &K2, fb, 16, &got2)))
                    eq = (got2 == 5 && wcscmp(fb, L"hello") == 0);

                ((fn_SetBlob)vtbl_of(a)[26])(a, &K3, srcb, 3);
                ((fn_GetBSz)vtbl_of(a)[14])(a, &K3, &bsz);
                hrbsn = ((fn_GetBSz)vtbl_of(a)[14])(a, &K3, NULL);
                hrbsh = ((fn_GetBlob)vtbl_of(a)[15])(a, &K3, bb, 2, &bgot);

                ((fn_GetCnt)vtbl_of(a)[30])(a, &c3);
                ((fn_Del)vtbl_of(a)[19])(a, &K1);
                ((fn_GetCnt)vtbl_of(a)[30])(a, &c2);
                ((fn_DelAll)vtbl_of(a)[20])(a);
                ((fn_GetCnt)vtbl_of(a)[30])(a, &c0);
                com_rel(a);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("cr=%08lX u32=%lu/%08lX/%08lX/%08lX str=%lu/%08lX/%08lX/%lu/%d blob=%lu/%08lX/%08lX cnt=%lu,%lu,%lu",
            (unsigned long)hrcr, (unsigned long)uval, (unsigned long)hrun, (unsigned long)hrmiss, (unsigned long)hrtype,
            (unsigned long)slen, (unsigned long)hrsln, (unsigned long)hrsh, (unsigned long)got, eq,
            (unsigned long)bsz, (unsigned long)hrbsn, (unsigned long)hrbsh,
            (unsigned long)c3, (unsigned long)c2, (unsigned long)c0);
    }

    if (CASE("S123-CMS-38.imfattributes_compare_and_copyallitems")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_Cmp)(void *, void *, int, BOOL *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SetU32)(void *, const GUID *, UINT32);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetU32)(void *, const GUID *, UINT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetCnt)(void *, UINT32 *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_CopyAll)(void *, void *);
        static const GUID K1 = { 0x11111111u, 1, 1, {1,2,3,4,5,6,7,8} };
        static const GUID K2 = { 0x22222222u, 2, 2, {1,2,3,4,5,6,7,8} };
        static const GUID K3 = { 0x33333333u, 3, 3, {1,2,3,4,5,6,7,8} };
        void *a = NULL, *b = NULL, *c = NULL;
        BOOL r[5] = {0, 0, 0, 0, 0}, rdisj = 0, dummy = 0;
        HRESULT hrbad = -1, hrcp = -1, hrk3 = -1;
        UINT32 cnt = 99, v1 = 0, v3 = 0;

        if (pMFAttr && SUCCEEDED(pMFAttr(&a, 2)) && SUCCEEDED(pMFAttr(&b, 2)) && SUCCEEDED(pMFAttr(&c, 2))) {
            int i;
            ((fn_SetU32)vtbl_of(a)[21])(a, &K1, 1);
            ((fn_SetU32)vtbl_of(b)[21])(b, &K1, 1);
            ((fn_SetU32)vtbl_of(b)[21])(b, &K2, 2);
            ((fn_SetU32)vtbl_of(c)[21])(c, &K3, 3);
            for (i = 0; i < 5; i++) ((fn_Cmp)vtbl_of(a)[6])(a, b, i, &r[i]);
            ((fn_Cmp)vtbl_of(a)[6])(a, c, 3, &rdisj);
            hrbad = ((fn_Cmp)vtbl_of(a)[6])(a, b, 5, &dummy);
            hrcp = ((fn_CopyAll)vtbl_of(a)[32])(a, c);
            ((fn_GetCnt)vtbl_of(c)[30])(c, &cnt);
            ((fn_GetU32)vtbl_of(c)[7])(c, &K1, &v1);
            hrk3 = ((fn_GetU32)vtbl_of(c)[7])(c, &K3, &v3);
        }
        if (a) com_rel(a);
        if (b) com_rel(b);
        if (c) com_rel(c);
        g_ret = 1; g_err = 0;
        ROW("ab=%d,%d,%d,%d,%d disj=%d bad=%08lX cp=%08lX/%lu/%lu/%08lX",
            r[0] != 0, r[1] != 0, r[2] != 0, r[3] != 0, r[4] != 0,
            rdisj != 0, (unsigned long)hrbad,
            (unsigned long)hrcp, (unsigned long)cnt, (unsigned long)v1, (unsigned long)hrk3);
    }

    if (CASE("S123-CMS-39.mfcreatemediatype_size_ratio_compressed_isequal")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_SetU32)(void *, const GUID *, UINT32);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SetU64)(void *, const GUID *, UINT64);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetU64)(void *, const GUID *, UINT64 *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SetGUID)(void *, const GUID *, const GUID *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetMaj)(void *, GUID *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_IsComp)(void *, BOOL *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_IsEq)(void *, void *, DWORD *);
        void *mt1 = NULL, *mt2 = NULL;
        HRESULT hrmj = -1, hre0 = -1, hren = -1, hreq = -1;
        DWORD f0 = 0, feq = 0;
        UINT64 fs = 0, fr = 0;
        BOOL c0 = 9, c1 = 9;
        if (pMFMT && SUCCEEDED(pMFMT(&mt1)) && SUCCEEDED(pMFMT(&mt2))) {
            GUID g;
            hrmj = ((fn_GetMaj)vtbl_of(mt1)[33])(mt1, &g);
            hre0 = ((fn_IsEq)vtbl_of(mt1)[35])(mt1, mt2, &f0);
            hren = ((fn_IsEq)vtbl_of(mt1)[35])(mt1, NULL, &f0);

            ((fn_SetGUID)vtbl_of(mt1)[24])(mt1, &S123_MF_MT_MAJOR_TYPE, &S123_MFMediaType_Video);
            ((fn_SetGUID)vtbl_of(mt1)[24])(mt1, &S123_MF_MT_SUBTYPE, &S123_MFVideoFormat_NV12);
            ((fn_SetU64)vtbl_of(mt1)[22])(mt1, &S123_MF_MT_FRAME_SIZE, (((UINT64)1920) << 32) | 1080u);
            ((fn_SetU64)vtbl_of(mt1)[22])(mt1, &S123_MF_MT_FRAME_RATE, (((UINT64)60000) << 32) | 1001u);

            ((fn_SetGUID)vtbl_of(mt2)[24])(mt2, &S123_MF_MT_MAJOR_TYPE, &S123_MFMediaType_Video);
            ((fn_SetGUID)vtbl_of(mt2)[24])(mt2, &S123_MF_MT_SUBTYPE, &S123_MFVideoFormat_NV12);
            ((fn_SetU64)vtbl_of(mt2)[22])(mt2, &S123_MF_MT_FRAME_SIZE, (((UINT64)1920) << 32) | 1080u);
            ((fn_SetU64)vtbl_of(mt2)[22])(mt2, &S123_MF_MT_FRAME_RATE, (((UINT64)60000) << 32) | 1001u);

            ((fn_GetU64)vtbl_of(mt1)[8])(mt1, &S123_MF_MT_FRAME_SIZE, &fs);
            ((fn_GetU64)vtbl_of(mt1)[8])(mt1, &S123_MF_MT_FRAME_RATE, &fr);
            ((fn_IsComp)vtbl_of(mt1)[34])(mt1, &c0);
            ((fn_SetU32)vtbl_of(mt1)[21])(mt1, &S123_MF_MT_ALL_SAMPLES_IND, 1);
            ((fn_SetU32)vtbl_of(mt2)[21])(mt2, &S123_MF_MT_ALL_SAMPLES_IND, 1);
            ((fn_IsComp)vtbl_of(mt1)[34])(mt1, &c1);
            hreq = ((fn_IsEq)vtbl_of(mt1)[35])(mt1, mt2, &feq);
        }
        if (mt1) com_rel(mt1);
        if (mt2) com_rel(mt2);
        g_ret = 1; g_err = 0;
        ROW("pre=%08lX/%08lX/%08lX sz=%lux%lu/%lu/%lu cmp=%d,%d eq=%08lX/%08lX",
            (unsigned long)hrmj, (unsigned long)hre0, (unsigned long)hren,
            (unsigned long)(fs >> 32), (unsigned long)(fs & 0xFFFFFFFFu),
            (unsigned long)(fr >> 32), (unsigned long)(fr & 0xFFFFFFFFu),
            c0 != 0, c1 != 0, (unsigned long)hreq, (unsigned long)feq);
    }

    if (CASE("S123-CMS-40.mfcreatememorybuffer_and_mfcreatesample")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_Lock)(void *, BYTE **, DWORD *, DWORD *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_Unlock)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SetCur)(void *, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetSF)(void *, DWORD *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetST)(void *, LONGLONG *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SetST)(void *, LONGLONG);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetBC)(void *, DWORD *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetBIdx)(void *, DWORD, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_Conv)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_AddB)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetTL)(void *, DWORD *);
        void *b0 = NULL, *b1 = NULL, *b2 = NULL, *smp = NULL, *bx = NULL, *cb0 = NULL, *cb2 = NULL;
        HRESULT hrb0 = -1, hru0 = -1, hrov = -1, hrnot = -1, hrtn = -1, hrfn = -1;
        HRESULT hroob = -1, hrc0 = -1, hrc1n = -1, hrc2 = -1;
        DWORD mx = 0, cur = 99, tl0 = 99, tl2 = 0, cnt_after = 99;
        LONGLONG t_rt = 0;
        int eq7 = 0;

        if (pMFBuf && pMFSmp) {
            BYTE *p = NULL;
            hrb0 = pMFBuf(0, &b0); if (b0) com_rel(b0);
            if (SUCCEEDED(pMFBuf(16, &b1)) && b1) {
                hru0 = ((fn_Unlock)vtbl_of(b1)[4])(b1);
                if (SUCCEEDED(((fn_Lock)vtbl_of(b1)[3])(b1, &p, &mx, &cur)) && p) {
                    memcpy(p, "ABCD", 4);
                    ((fn_Unlock)vtbl_of(b1)[4])(b1);
                }
                ((fn_SetCur)vtbl_of(b1)[6])(b1, 4);
                hrov = ((fn_SetCur)vtbl_of(b1)[6])(b1, 17);
            }
            if (SUCCEEDED(pMFBuf(16, &b2)) && b2) {
                if (SUCCEEDED(((fn_Lock)vtbl_of(b2)[3])(b2, &p, NULL, NULL)) && p) {
                    memcpy(p, "EFG", 3);
                    ((fn_Unlock)vtbl_of(b2)[4])(b2);
                }
                ((fn_SetCur)vtbl_of(b2)[6])(b2, 3);
            }
            if (SUCCEEDED(pMFSmp(&smp)) && smp) {
                LONGLONG t = 0;
                hrnot = ((fn_GetST)vtbl_of(smp)[35])(smp, &t);
                hrtn = ((fn_GetST)vtbl_of(smp)[35])(smp, NULL);
                hrfn = ((fn_GetSF)vtbl_of(smp)[33])(smp, NULL);
                ((fn_SetST)vtbl_of(smp)[36])(smp, 123456);
                ((fn_GetST)vtbl_of(smp)[35])(smp, &t_rt);

                ((fn_GetTL)vtbl_of(smp)[45])(smp, &tl0);
                hroob = ((fn_GetBIdx)vtbl_of(smp)[40])(smp, 0, &bx); if (bx) com_rel(bx);
                hrc0 = ((fn_Conv)vtbl_of(smp)[41])(smp, &cb0); if (cb0) com_rel(cb0);

                if (b1) ((fn_AddB)vtbl_of(smp)[42])(smp, b1);
                hrc1n = ((fn_Conv)vtbl_of(smp)[41])(smp, NULL);

                if (b2) ((fn_AddB)vtbl_of(smp)[42])(smp, b2);
                ((fn_GetTL)vtbl_of(smp)[45])(smp, &tl2);
                hrc2 = ((fn_Conv)vtbl_of(smp)[41])(smp, &cb2);
                ((fn_GetBC)vtbl_of(smp)[39])(smp, &cnt_after);
                if (SUCCEEDED(hrc2) && cb2) {
                    DWORD cmx = 0, ccur = 0;
                    if (SUCCEEDED(((fn_Lock)vtbl_of(cb2)[3])(cb2, &p, &cmx, &ccur)) && p) {
                        eq7 = (ccur == 7 && memcmp(p, "ABCDEFG", 7) == 0);
                        ((fn_Unlock)vtbl_of(cb2)[4])(cb2);
                    }
                    com_rel(cb2);
                }
                com_rel(smp);
            }
            if (b1) com_rel(b1);
            if (b2) com_rel(b2);
        }
        g_ret = 1; g_err = 0;
        ROW("buf=%08lX/%08lX/%lu,%lu/%08lX ts=%08lX/%08lX/%08lX/%lld s0=%lu/%08lX/%08lX s1=%08lX s2=%lu/%08lX/%lu/%d",
            (unsigned long)hrb0, (unsigned long)hru0, (unsigned long)mx, (unsigned long)cur, (unsigned long)hrov,
            (unsigned long)hrnot, (unsigned long)hrtn, (unsigned long)hrfn, (long long)t_rt,
            (unsigned long)tl0, (unsigned long)hroob, (unsigned long)hrc0,
            (unsigned long)hrc1n,
            (unsigned long)tl2, (unsigned long)hrc2, (unsigned long)cnt_after, eq7);
    }

    if (pMFShut) pMFShut();
}

/* ============================================================================
 * Group 11: cms_compdbg (S123-CMS-41 .. S123-CMS-50)
 * ============================================================================ */
typedef struct {
    const char *Name;
    const char *Definition;
} S123_D3D_MACRO;

typedef struct {
    UINT Version;
    const char *Creator;
    UINT Flags;
    UINT ConstantBuffers;
    UINT BoundResources;
    UINT InputParameters;
    UINT OutputParameters;
    UINT InstructionCount;
    UINT TempRegisterCount;
    UINT TempArrayCount;
    UINT DefCount;
    UINT DclCount;
    UINT TextureNormalInstructions;
    UINT TextureLoadInstructions;
    UINT TextureCompInstructions;
    UINT TextureBiasInstructions;
    UINT TextureGradientInstructions;
    UINT FloatInstructionCount;
    UINT IntInstructionCount;
    UINT UintInstructionCount;
    UINT StaticFlowControlCount;
    UINT DynamicFlowControlCount;
    UINT MacroInstructionCount;
    UINT ArrayInstructionCount;
    UINT CutInstructionCount;
    UINT EmitInstructionCount;
    UINT GSOutputTopology;
    UINT GSMaxOutputVertexCount;
    UINT InputPrimitive;
    UINT PatchConstantParameters;
    UINT cGSInstanceCount;
    UINT cControlPoints;
    UINT HSOutputPrimitive;
    UINT HSPartitioning;
    UINT TessellatorDomain;
    UINT cBarrierInstructions;
    UINT cInterlockedInstructions;
    UINT cTextureStoreInstructions;
} S123_D3D11_SHADER_DESC;

static void *d3d_blob_ptr(void *b)
{
    typedef void *(STDMETHODCALLTYPE *fn_t)(void *);
    return ((fn_t)vtbl_of(b)[3])(b);
}
static SIZE_T d3d_blob_sz(void *b)
{
    typedef SIZE_T (STDMETHODCALLTYPE *fn_t)(void *);
    return ((fn_t)vtbl_of(b)[4])(b);
}

static void build_syn_pe32(BYTE buf[512], DWORD stored_csum)
{
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)buf;
    IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(buf + 0x40);
    IMAGE_SECTION_HEADER *sec = (IMAGE_SECTION_HEADER *)(buf + 0x40 + sizeof(IMAGE_NT_HEADERS32));
    memset(buf, 0, 512);
    dos->e_magic = 0x5A4Du;
    dos->e_lfanew = 0x40;
    nt->Signature = 0x00004550u;
    nt->FileHeader.Machine = 0x014Cu;
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER32);
    nt->FileHeader.Characteristics = 0x0102u;
    nt->OptionalHeader.Magic = 0x010Bu;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.SizeOfImage = 0x2000;
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.CheckSum = stored_csum;
    memcpy(sec->Name, ".text\0\0\0", 8);
    sec->Misc.VirtualSize = 0x100;
    sec->VirtualAddress = 0x1000;
    sec->SizeOfRawData = 0x200;
    sec->PointerToRawData = 0x200;
}

static void grp_cms_compdbg(int arg)
{
    HMODULE d3dc = LoadLibraryW(L"d3dcompiler_47.dll");
    HMODULE dbgh = LoadLibraryW(L"dbghelp.dll");
    HMODULE imgh = LoadLibraryW(L"imagehlp.dll");
    HMODULE cr32 = LoadLibraryW(L"crypt32.dll");
    typedef HRESULT (WINAPI *fn_D3DCreateBlob)(SIZE_T, void **);
    typedef HRESULT (WINAPI *fn_D3DCompile)(const void *, SIZE_T, const char *, const S123_D3D_MACRO *, void *,
                                            const char *, const char *, UINT, UINT, void **, void **);
    typedef HRESULT (WINAPI *fn_D3DReflect)(const void *, SIZE_T, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_D3DDisasm)(const void *, SIZE_T, UINT, const char *, void **);
    typedef HRESULT (WINAPI *fn_D3DSetPart)(const void *, SIZE_T, UINT, UINT, const void *, SIZE_T, void **);
    typedef HRESULT (WINAPI *fn_D3DGetPart)(const void *, SIZE_T, UINT, UINT, void **);
    fn_D3DCreateBlob pCreateBlob = d3dc ? (fn_D3DCreateBlob)GET(d3dc, "D3DCreateBlob") : NULL;
    fn_D3DCompile pCompile = d3dc ? (fn_D3DCompile)GET(d3dc, "D3DCompile") : NULL;
    fn_D3DReflect pReflect = d3dc ? (fn_D3DReflect)GET(d3dc, "D3DReflect") : NULL;
    fn_D3DDisasm pDisasm = d3dc ? (fn_D3DDisasm)GET(d3dc, "D3DDisassemble") : NULL;
    fn_D3DSetPart pSetPart = d3dc ? (fn_D3DSetPart)GET(d3dc, "D3DSetBlobPart") : NULL;
    fn_D3DGetPart pGetPart = d3dc ? (fn_D3DGetPart)GET(d3dc, "D3DGetBlobPart") : NULL;
    (void)arg;

    if (CASE("S123-CMS-41.d3dcreateblob_zero_init_null_qi")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_QI)(void *, const GUID *, void **);
        void *b0 = NULL, *b64 = NULL, *p1 = NULL, *p2 = NULL, *p3 = NULL;
        HRESULT hr0 = E_NOTIMPL, hr64 = E_NOTIMPL, hrn = E_NOTIMPL, hq1 = -1, hq2 = -1, hq3 = -1;
        int p0_nn = 0, all0 = 0;
        SIZE_T sz0 = 99, sz64 = 0;
        if (pCreateBlob) {
            hr0 = pCreateBlob(0, &b0);
            if (SUCCEEDED(hr0) && b0) {
                p0_nn = (d3d_blob_ptr(b0) != NULL);
                sz0 = d3d_blob_sz(b0);
                com_rel(b0);
            }
            hr64 = pCreateBlob(64, &b64);
            if (SUCCEEDED(hr64) && b64) {
                const BYTE *p = (const BYTE *)d3d_blob_ptr(b64);
                SIZE_T i;
                sz64 = d3d_blob_sz(b64);
                all0 = (p != NULL && sz64 == 64);
                if (all0) for (i = 0; i < 64; i++) if (p[i] != 0) all0 = 0;
                hq1 = ((fn_QI)vtbl_of(b64)[0])(b64, &S123_IID_ID3D10Blob, &p1); if (p1) com_rel(p1);
                hq2 = ((fn_QI)vtbl_of(b64)[0])(b64, &S123_IID_IUnknown, &p2); if (p2) com_rel(p2);
                hq3 = ((fn_QI)vtbl_of(b64)[0])(b64, &S123_BOGUS_GUID, &p3); if (p3) com_rel(p3);
                com_rel(b64);
            }
            hrn = pCreateBlob(16, NULL);
        }
        g_ret = 1; g_err = 0;
        ROW("b0=%08lX/%d/%lu b64=%08lX/%lu/%d null=%08lX qi=%08lX/%08lX/%08lX",
            (unsigned long)hr0, p0_nn, (unsigned long)sz0,
            (unsigned long)hr64, (unsigned long)sz64, all0,
            (unsigned long)hrn,
            (unsigned long)hq1, (unsigned long)hq2, (unsigned long)hq3);
    }

    if (CASE("S123-CMS-42.d3dcompile_vs_ps_macro_error_null")) {
        static const char vs_src[] = "float4 main(float4 p:POSITION):SV_POSITION{return p*MUL_VAL;}";
        static const char ps_src[] = "float4 main():SV_TARGET{return float4(1,0,0,1);}";
        static const char bad_src[] = "float4 main():SV_TARGET{ @@@ }";
        S123_D3D_MACRO mac[2] = { { "MUL_VAL", "2.0" }, { NULL, NULL } };
        void *sv = NULL, *sp = NULL, *sb = NULL, *eb = NULL, *sn = NULL, *en = NULL;
        HRESULT hr_vs = E_NOTIMPL, hr_ps = E_NOTIMPL, hr_err = E_NOTIMPL, hr_n0 = E_NOTIMPL, hr_n10 = E_NOTIMPL;
        int dxbc_v = 0, sz_v_ok = 0, dxbc_p = 0, s_null = 0, e_nz = 0;
        if (pCompile) {
            hr_vs = pCompile(vs_src, strlen(vs_src), NULL, mac, NULL, "main", "vs_4_0", 0, 0, &sv, NULL);
            if (SUCCEEDED(hr_vs) && sv) {
                SIZE_T sz = d3d_blob_sz(sv);
                const char *p = (const char *)d3d_blob_ptr(sv);
                sz_v_ok = (sz > 32);
                dxbc_v = (sz >= 4 && memcmp(p, "DXBC", 4) == 0);
                com_rel(sv);
            }
            hr_ps = pCompile(ps_src, strlen(ps_src), NULL, NULL, NULL, "main", "ps_4_0", 0, 0, &sp, NULL);
            if (SUCCEEDED(hr_ps) && sp) {
                dxbc_p = (d3d_blob_sz(sp) >= 4 && memcmp(d3d_blob_ptr(sp), "DXBC", 4) == 0);
                com_rel(sp);
            }
            hr_err = pCompile(bad_src, strlen(bad_src), NULL, NULL, NULL, "main", "ps_4_0", 0, 0, &sb, &eb);
            s_null = (sb == NULL);
            e_nz = (eb != NULL && d3d_blob_sz(eb) > 0);
            if (sb) com_rel(sb);
            if (eb) com_rel(eb);

            hr_n0 = pCompile(NULL, 0, NULL, NULL, NULL, "main", "ps_4_0", 0, 0, &sn, &en);
            if (sn) { com_rel(sn); sn = NULL; } if (en) { com_rel(en); en = NULL; }
            hr_n10 = pCompile(NULL, 10, NULL, NULL, NULL, "main", "ps_4_0", 0, 0, &sn, &en);
            if (sn) com_rel(sn);
            if (en) com_rel(en);
        }
        g_ret = 1; g_err = 0;
        ROW("vs=%08lX/%d/%d ps=%08lX/%d err=%08lX/%d/%d null=%08lX/%08lX",
            (unsigned long)hr_vs, dxbc_v, sz_v_ok,
            (unsigned long)hr_ps, dxbc_p,
            (unsigned long)hr_err, s_null, e_nz,
            (unsigned long)hr_n0, (unsigned long)hr_n10);
    }

    if (CASE("S123-CMS-43.d3dreflect_disassemble_blobpart")) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetDesc)(void *, S123_D3D11_SHADER_DESC *);
        static const char vs_src[] = "float4 main(float4 p:POSITION):SV_POSITION{return p*2.0;}";
        void *sv = NULL, *rf = NULL, *u = NULL, *asm_b = NULL, *wp = NULL, *gp = NULL;
        HRESULT hr_rf = E_NOTIMPL, hr_bi = -1, hr_bd = -1, hr_dis = -1, hr_set = -1, hr_get = -1;
        UINT inp = 0, outp = 0, inst = 0;
        int has_vs40 = 0, priv_eq = 0;
        if (pCompile && pReflect && pDisasm && pSetPart && pGetPart) {
            if (SUCCEEDED(pCompile(vs_src, strlen(vs_src), NULL, NULL, NULL, "main", "vs_4_0", 0, 0, &sv, NULL)) && sv) {
                const void *code = d3d_blob_ptr(sv);
                SIZE_T sz = d3d_blob_sz(sv);
                hr_rf = pReflect(code, sz, &S123_IID_ID3D11ShaderRefl, &rf);
                if (SUCCEEDED(hr_rf) && rf) {
                    S123_D3D11_SHADER_DESC desc;
                    memset(&desc, 0, sizeof desc);
                    if (SUCCEEDED(((fn_GetDesc)vtbl_of(rf)[3])(rf, &desc))) {
                        inp = desc.InputParameters;
                        outp = desc.OutputParameters;
                        inst = desc.InstructionCount;
                    }
                    com_rel(rf);
                }
                hr_bi = pReflect(code, sz, &S123_IID_IUnknown, &u); if (u) { com_rel(u); u = NULL; }
                hr_bd = pReflect("NOT_DXBC_DATA_123456789012345678", 32, &S123_IID_ID3D11ShaderRefl, &u); if (u) { com_rel(u); u = NULL; }

                hr_dis = pDisasm(code, sz, 0, "//hdr", &asm_b);
                if (SUCCEEDED(hr_dis) && asm_b) {
                    const char *t = (const char *)d3d_blob_ptr(asm_b);
                    has_vs40 = (t != NULL && strstr(t, "vs_4_0") != NULL);
                    com_rel(asm_b);
                }
                hr_set = pSetPart(code, sz, 9 /* D3D_BLOB_PRIVATE_DATA */, 0, "S123PRIV", 8, &wp);
                if (SUCCEEDED(hr_set) && wp) {
                    hr_get = pGetPart(d3d_blob_ptr(wp), d3d_blob_sz(wp), 9, 0, &gp);
                    if (SUCCEEDED(hr_get) && gp) {
                        priv_eq = (d3d_blob_sz(gp) == 8 && memcmp(d3d_blob_ptr(gp), "S123PRIV", 8) == 0);
                        com_rel(gp);
                    }
                    com_rel(wp);
                }
                com_rel(sv);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("rf=%08lX/%u/%u/%d bad=%08lX/%08lX dis=%08lX/%d priv=%08lX/%08lX/%d",
            (unsigned long)hr_rf, inp, outp, inst > 0,
            (unsigned long)hr_bi, (unsigned long)hr_bd,
            (unsigned long)hr_dis, has_vs40,
            (unsigned long)hr_set, (unsigned long)hr_get, priv_eq);
    }

    if (CASE("S123-CMS-44.undecoratesymbolname_flags_and_edge")) {
        typedef DWORD (WINAPI *fn_UDS)(PCSTR, PSTR, DWORD, DWORD);
        fn_UDS pUDS = dbgh ? (fn_UDS)GET(dbgh, "UnDecorateSymbolName") : NULL;
        char b[8][128];
        DWORD r[8] = {0};
        int i;
        for (i = 0; i < 8; i++) b[i][0] = 0;
        if (pUDS) {
            r[0] = pUDS("?foo@@YAHH@Z", b[0], 128, 0);
            r[1] = pUDS("?foo@@YAHH@Z", b[1], 128, 0x1000);
            r[2] = pUDS("?foo@@YAHH@Z", b[2], 128, 0x0002);
            r[3] = pUDS("?bar@Cls@@QAE_NH@Z", b[3], 128, 0);
            r[4] = pUDS("?bar@Cls@@QAE_NH@Z", b[4], 128, 0x1000);
            r[5] = pUDS("plain_c_sym", b[5], 128, 0);
            r[6] = pUDS("", b[6], 128, 0);
            r[7] = pUDS("?lonely", b[7], 128, 0);
        }
        g_ret = 1; g_err = 0;
        ROW("f=%lu/%s|%lu/%s|%lu/%s m=%lu/%s|%lu/%s pl=%lu/%s emp=%lu/%s tr=%lu/%s",
            (unsigned long)r[0], b[0], (unsigned long)r[1], b[1], (unsigned long)r[2], b[2],
            (unsigned long)r[3], b[3], (unsigned long)r[4], b[4],
            (unsigned long)r[5], b[5], (unsigned long)r[6], b[6], (unsigned long)r[7], b[7]);
    }

    if (CASE("S123-CMS-45.undecoratesymbolname_tiny_and_null")) {
        typedef DWORD (WINAPI *fn_UDSA)(PCSTR, PSTR, DWORD, DWORD);
        typedef DWORD (WINAPI *fn_UDSW)(PCWSTR, PWSTR, DWORD, DWORD);
        fn_UDSA pA = dbgh ? (fn_UDSA)GET(dbgh, "UnDecorateSymbolName") : NULL;
        fn_UDSW pW = dbgh ? (fn_UDSW)GET(dbgh, "UnDecorateSymbolNameW") : NULL;
        char buf[64], s2[16] = {0}, s6[16] = {0};
        WCHAR wbuf[64];
        DWORD r0 = 0, e0 = 0, r1 = 0, e1 = 0, r2 = 0, e2 = 0, r6 = 0, e6 = 0;
        DWORD rn = 0, en = 0, ro = 0, eo = 0, rwo = 0, ewo = 0, rwn = 0, ewn = 0, rw1 = 0, ew1 = 0;
        char se0[16], se1[16], se2[16], se6[16], sen[16], seo[16], sewo[16], sewn[16], sew1[16];
        if (pA) {
            SetLastError(S123_SENTINEL); r0 = pA("?foo@@YAHH@Z", buf, 0, 0); e0 = GetLastError();
            SetLastError(S123_SENTINEL); r1 = pA("?foo@@YAHH@Z", buf, 1, 0); e1 = GetLastError();
            memset(buf, 0, sizeof buf);
            SetLastError(S123_SENTINEL); r2 = pA("?foo@@YAHH@Z", buf, 2, 0); e2 = GetLastError();
            a_to_safe(buf, s2, sizeof s2);
            memset(buf, 0, sizeof buf);
            SetLastError(S123_SENTINEL); r6 = pA("?foo@@YAHH@Z", buf, 6, 0); e6 = GetLastError();
            a_to_safe(buf, s6, sizeof s6);
            SetLastError(S123_SENTINEL); rn = pA(NULL, buf, 64, 0); en = GetLastError();
            SetLastError(S123_SENTINEL); ro = pA("?foo@@YAHH@Z", NULL, 64, 0); eo = GetLastError();
        }
        if (pW) {
            SetLastError(S123_SENTINEL); rwo = pW(L"?foo@@YAHH@Z", NULL, 64, 0); ewo = GetLastError();
            SetLastError(S123_SENTINEL); rwn = pW(NULL, wbuf, 64, 0); ewn = GetLastError();
            SetLastError(S123_SENTINEL); rw1 = pW(L"?foo@@YAHH@Z", wbuf, 1, 0); ew1 = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("a=%lu/%s,%lu/%s,%lu/%s/%s,%lu/%s/%s an=%lu/%s,%lu/%s w=%lu/%s,%lu/%s,%lu/%s",
            (unsigned long)r0, fmt_err(e0, se0),
            (unsigned long)r1, fmt_err(e1, se1),
            (unsigned long)r2, fmt_err(e2, se2), s2[0] ? s2 : "-",
            (unsigned long)r6, fmt_err(e6, se6), s6[0] ? s6 : "-",
            (unsigned long)rn, fmt_err(en, sen),
            (unsigned long)ro, fmt_err(eo, seo),
            (unsigned long)rwo, fmt_err(ewo, sewo),
            (unsigned long)rwn, fmt_err(ewn, sewn),
            (unsigned long)rw1, fmt_err(ew1, sew1));
    }

    if (CASE("S123-CMS-46.imagentheader_and_imagervatova")) {
        typedef IMAGE_NT_HEADERS *(WINAPI *fn_INH)(PVOID);
        typedef PVOID (WINAPI *fn_IR2V)(void *, PVOID, ULONG, IMAGE_SECTION_HEADER **);
        fn_INH pINH = imgh ? (fn_INH)GET(imgh, "ImageNtHeader") : NULL;
        fn_IR2V pR2V = imgh ? (fn_IR2V)GET(imgh, "ImageRvaToVa") : NULL;
        BYTE syn[512], nonpe[128];
        int ok_live = 0, ok_syn = 0, bad_null = 0, last_ok = 0, hdr_null = 0, l2_kept = 0, oob_null = 0;
        DWORD e_bad = 0, e_hdr = 0, e_oob = 0;
        ULONG_PTR off = 0;
        char ehdr_s[16], eoob_s[16];

        build_syn_pe32(syn, 0);
        memset(nonpe, 'X', sizeof nonpe);
        if (pINH && pR2V) {
            IMAGE_NT_HEADERS *nt_live = pINH(GetModuleHandleW(NULL));
            IMAGE_NT_HEADERS *nt_bad;
            void *nt_syn;
            ok_live = (nt_live != NULL && nt_live->Signature == 0x00004550u);
            SetLastError(0); nt_bad = pINH(nonpe); e_bad = GetLastError();
            bad_null = (nt_bad == NULL);

            nt_syn = pINH(syn);
            ok_syn = (nt_syn == (void *)(syn + 0x40));
            if (nt_syn) {
                IMAGE_SECTION_HEADER *last = NULL, *last2 = (IMAGE_SECTION_HEADER *)(ULONG_PTR)0x1234, *last3 = NULL;
                void *va1 = pR2V(nt_syn, syn, 0x1010, &last);
                void *va_h, *va_o;
                if (va1) off = (ULONG_PTR)((BYTE *)va1 - syn);
                last_ok = (last != NULL);
                SetLastError(S123_SENTINEL); va_h = pR2V(nt_syn, syn, 0x10, &last2); e_hdr = GetLastError();
                hdr_null = (va_h == NULL);
                l2_kept = (last2 == (IMAGE_SECTION_HEADER *)(ULONG_PTR)0x1234);
                SetLastError(S123_SENTINEL); va_o = pR2V(nt_syn, syn, 0x7FFFFFFFu, &last3); e_oob = GetLastError();
                oob_null = (va_o == NULL);
            }
        }
        g_ret = 1; g_err = 0;
        ROW("nt=%d/%d/%d/%lu rva=%lX/%d hdr=%d/%s/%d oob=%d/%s",
            ok_live, ok_syn, bad_null, (unsigned long)e_bad,
            (unsigned long)off, last_ok,
            hdr_null, fmt_err(e_hdr, ehdr_s), l2_kept,
            oob_null, fmt_err(e_oob, eoob_s));
    }

    if (CASE("S123-CMS-47.checksummappedfile_pe_raw_odd_zero")) {
        typedef void *(WINAPI *fn_CSMF)(PVOID, DWORD, PDWORD, PDWORD);
        fn_CSMF pCSMF = imgh ? (fn_CSMF)GET(imgh, "CheckSumMappedFile") : NULL;
        BYTE pe[512], raw4[4] = {1, 2, 3, 4}, raw5[5] = {1, 2, 3, 4, 5};
        DWORD hs1 = 99, cs1 = 0, hs2 = 99, cs2 = 0, hs3 = 99, cs3 = 0, hs4 = 99, cs4 = 0, hs5 = 99, cs5 = 0;
        DWORD e3 = 0, e5 = 0;
        void *nt1 = NULL, *nt2 = NULL, *nt3 = (void *)1, *nt4 = (void *)1, *nt5 = (void *)1;
        char se3[16], se5[16];
        if (pCSMF) {
            build_syn_pe32(pe, 0);
            nt1 = pCSMF(pe, 512, &hs1, &cs1);
            build_syn_pe32(pe, 0x12345678u);
            nt2 = pCSMF(pe, 512, &hs2, &cs2);
            SetLastError(S123_SENTINEL); nt3 = pCSMF(raw4, 4, &hs3, &cs3); e3 = GetLastError();
            nt4 = pCSMF(raw5, 5, &hs4, &cs4);
            SetLastError(S123_SENTINEL); nt5 = pCSMF(pe, 0, &hs5, &cs5); e5 = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("pe=%d/%lu/%08lX/%08lX/%d raw=%d/%lu/%08lX/%s odd=%d/%08lX z=%d/%s",
            nt1 == (void *)(pe + 0x40) && nt2 == (void *)(pe + 0x40),
            (unsigned long)hs1, (unsigned long)cs1, (unsigned long)hs2, cs1 == cs2,
            nt3 == NULL, (unsigned long)hs3, (unsigned long)cs3, fmt_err(e3, se3),
            nt4 == NULL, (unsigned long)cs4,
            nt5 == NULL, fmt_err(e5, se5));
    }

    if (CASE("S123-CMS-48.cryptbinarytostring_formats_cb0")) {
        typedef BOOL (WINAPI *fn_CB2SW)(const BYTE *, DWORD, DWORD, LPWSTR, DWORD *);
        fn_CB2SW pCB2S = cr32 ? (fn_CB2SW)GET(cr32, "CryptBinaryToStringW") : NULL;
        BYTE data[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        WCHAR buf[64];
        char s2[32] = {0}, s4[32] = {0}, s5[32] = {0};
        DWORD q1 = 0, w1 = 64, q2 = 0, w2 = 64, q3 = 0, w3 = 64, q4 = 0, w4 = 64, q5 = 0, w5 = 64, q6 = 0, w6 = 64, q0 = 0;
        BOOL ok0 = 0;
        DWORD e0 = 0;
        int lf_only = 0;
        if (pCB2S) {
            pCB2S(data, 4, 1 /* BASE64 */, NULL, &q1);
            pCB2S(data, 4, 1, buf, &w1);

            pCB2S(data, 4, 1 | 0x40000000u /* NOCRLF */, NULL, &q2);
            memset(buf, 0, sizeof buf); pCB2S(data, 4, 1 | 0x40000000u, buf, &w2);
            w_to_ascii(buf, s2, sizeof s2);

            pCB2S(data, 4, 1 | 0x80000000u /* NOCR */, NULL, &q3);
            memset(buf, 0, sizeof buf); pCB2S(data, 4, 1 | 0x80000000u, buf, &w3);
            lf_only = (w3 >= 2 && buf[w3 - 1] == L'\n' && buf[w3 - 2] != L'\r');

            pCB2S(data, 4, 12 | 0x40000000u /* HEXRAW|NOCRLF */, NULL, &q4);
            memset(buf, 0, sizeof buf); pCB2S(data, 4, 12 | 0x40000000u, buf, &w4);
            w_to_ascii(buf, s4, sizeof s4);

            pCB2S(data, 4, 4 | 0x40000000u /* HEX|NOCRLF */, NULL, &q5);
            memset(buf, 0, sizeof buf); pCB2S(data, 4, 4 | 0x40000000u, buf, &w5);
            w_to_ascii(buf, s5, sizeof s5);

            pCB2S(data, 4, 2 /* BINARY */, NULL, &q6);
            pCB2S(data, 4, 2, buf, &w6);

            SetLastError(0); ok0 = pCB2S(data, 0, 1, NULL, &q0); e0 = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("b64=%lu/%lu nc=%lu/%lu/%s ncr=%lu/%lu/%d hraw=%lu/%lu/%s hex=%lu/%lu/%s bin=%lu/%lu z=%d/%lu",
            (unsigned long)q1, (unsigned long)w1,
            (unsigned long)q2, (unsigned long)w2, s2[0] ? s2 : "-",
            (unsigned long)q3, (unsigned long)w3, lf_only,
            (unsigned long)q4, (unsigned long)w4, s4[0] ? s4 : "-",
            (unsigned long)q5, (unsigned long)w5, s5[0] ? s5 : "-",
            (unsigned long)q6, (unsigned long)w6,
            ok0 != 0, (unsigned long)e0);
    }

    if (CASE("S123-CMS-49.cryptbinarytostring_shortbuf_pcch_matrix")) {
        typedef BOOL (WINAPI *fn_CB2SW)(const BYTE *, DWORD, DWORD, LPWSTR, DWORD *);
        fn_CB2SW pCB2S = cr32 ? (fn_CB2SW)GET(cr32, "CryptBinaryToStringW") : NULL;
        BYTE data[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        WCHAR buf[32];
        DWORD c0 = 0, cb1 = 8, cb2 = 7, ch1 = 8, cbin = 3;
        DWORD e0 = 0, eb1 = 0, eb2 = 0, eh1 = 0, ebin = 0;
        BOOL ok0 = 0, okb1 = 0, okb2 = 0, okh1 = 0, okbin = 0;
        if (pCB2S) {
            SetLastError(0); ok0 = pCB2S(data, 4, 1 | 0x40000000u, buf, &c0); e0 = GetLastError();
            SetLastError(0); okb1 = pCB2S(data, 4, 1 | 0x40000000u, buf, &cb1); eb1 = GetLastError();
            SetLastError(0); okb2 = pCB2S(data, 4, 1 | 0x40000000u, buf, &cb2); eb2 = GetLastError();
            SetLastError(0); okh1 = pCB2S(data, 4, 12 | 0x40000000u, buf, &ch1); eh1 = GetLastError();
            SetLastError(0); okbin = pCB2S(data, 4, 2, buf, &cbin); ebin = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("z0=%d/%lu/%lu b1=%d/%lu/%lu b2=%d/%lu/%lu h1=%d/%lu/%lu bin=%d/%lu/%lu",
            ok0 != 0, (unsigned long)e0, (unsigned long)c0,
            okb1 != 0, (unsigned long)eb1, (unsigned long)cb1,
            okb2 != 0, (unsigned long)eb2, (unsigned long)cb2,
            okh1 != 0, (unsigned long)eh1, (unsigned long)ch1,
            okbin != 0, (unsigned long)ebin, (unsigned long)cbin);
    }

    if (CASE("S123-CMS-50.cryptstringtobinary_w_vs_a_skip_flags")) {
        typedef BOOL (WINAPI *fn_CS2BW)(LPCWSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);
        typedef BOOL (WINAPI *fn_CS2BA)(LPCSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);
        fn_CS2BW pW = cr32 ? (fn_CS2BW)GET(cr32, "CryptStringToBinaryW") : NULL;
        fn_CS2BA pA = cr32 ? (fn_CS2BA)GET(cr32, "CryptStringToBinaryA") : NULL;
        static const WCHAR pem[] = L"JUNK\r\n-----BEGIN CERTIFICATE-----\r\n3q2+7w==\r\n-----END CERTIFICATE-----\r\n";
        static const BYTE expect[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        BYTE out[32];
        DWORD cb1 = 32, sk1 = 99, fl1 = 99, cb2 = 32, sk2 = 99, fl2 = 99, cb3 = 32, fl3 = 99;
        DWORD cbw = 32, ew = 0, cba = 32, fla = 99, cbe = 32, ee = 0, cbsh = 2, esh = 0;
        BOOL ok1 = 0, ok2 = 0, ok3 = 0, okw = 0, oka = 0, oke = 0, oksh = 0;
        int eq1 = 0;
        if (pW && pA) {
            memset(out, 0, sizeof out);
            ok1 = pW(pem, 0, 6 /* BASE64_ANY */, out, &cb1, &sk1, &fl1);
            eq1 = (ok1 && cb1 == 4 && memcmp(out, expect, 4) == 0);
            ok2 = pW(L"3q2+7w==", 0, 6, out, &cb2, &sk2, &fl2);
            ok3 = pW(L"de ad be ef", 0, 8 /* HEX_ANY */, out, &cb3, NULL, &fl3);
            SetLastError(0); okw = pW(L"!!!not_b64!!!", 0, 7 /* ANY */, out, &cbw, NULL, NULL); ew = GetLastError();
            oka = pA("!!!not_b64!!!", 0, 7, out, &cba, NULL, &fla);
            SetLastError(0); oke = pW(L"", 0, 1, out, &cbe, NULL, NULL); ee = GetLastError();
            SetLastError(0); oksh = pW(L"deadbeef", 0, 12 /* HEXRAW */, out, &cbsh, NULL, NULL); esh = GetLastError();
        }
        g_ret = 1; g_err = 0;
        ROW("pem=%d/%lu/%lu/%lu/%d b64=%d/%lu/%lu hex=%d/%lu/%lu any=%d/%lu,%d/%lu err=%d/%lu,%d/%lu",
            ok1 != 0, (unsigned long)cb1, (unsigned long)sk1, (unsigned long)fl1, eq1,
            ok2 != 0, (unsigned long)sk2, (unsigned long)fl2,
            ok3 != 0, (unsigned long)cb3, (unsigned long)fl3,
            okw != 0, (unsigned long)ew, oka != 0, (unsigned long)fla,
            oke != 0, (unsigned long)ee, oksh != 0, (unsigned long)esh);
    }
}

/* ============================================================================
 * Group 12: cms_gdiatom (S123-CMS-51 .. S123-CMS-60)
 * ============================================================================ */
typedef struct {
    int count;
    DWORD first_t;
    DWORD last_t;
    int stop_at_1;
} S123_EmfEnumCtx;

static int CALLBACK s123_emf_enum_cb(HDC hdc, HANDLETABLE *ht, const ENHMETARECORD *rec, int nobj, LPARAM lp)
{
    S123_EmfEnumCtx *ctx = (S123_EmfEnumCtx *)lp;
    (void)hdc; (void)ht; (void)nobj;
    if (ctx->count == 0) ctx->first_t = rec->iType;
    ctx->last_t = rec->iType;
    ctx->count++;
    return ctx->stop_at_1 ? 0 : 1;
}

static HFONT s123_create_tt_font(HDC dc)
{
    static const WCHAR *names[4] = { L"Arial", L"Segoe UI", L"Tahoma", L"Liberation Sans" };
    int i;
    for (i = 0; i < 4; i++) {
        HFONT hf = CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET,
                               0, 0, 0, 0, names[i]);
        if (hf) {
            HGDIOBJ old = SelectObject(dc, hf);
            if (GetFontData(dc, 0x64616568u, 0, NULL, 0) != GDI_ERROR) {
                SelectObject(dc, old);
                return hf;
            }
            SelectObject(dc, old);
            DeleteObject(hf);
        }
    }
    return CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
}

static void grp_cms_gdiatom(int arg)
{
    (void)arg;

    if (CASE("S123-CMS-51.emf_create_header_description")) {
        static const WCHAR desc[11] = { L'A',L'p',L'p',0,L'T',L'i',L't',L'l',L'e',0,0 };
        HDC dc0 = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
        HENHMETAFILE h0 = dc0 ? CloseEnhMetaFile(dc0) : NULL;
        ENHMETAHEADER hdr0, hdr1;
        UINT nd0 = 99, hsz = 0, nd1 = 0;
        int desc_ok = 0;
        RECT frame = { 0, 0, 2000, 2000 };
        HDC dc1;
        HENHMETAFILE h1;
        memset(&hdr0, 0, sizeof hdr0); memset(&hdr1, 0, sizeof hdr1);
        if (h0) {
            GetEnhMetaFileHeader(h0, sizeof hdr0, &hdr0);
            nd0 = GetEnhMetaFileDescriptionW(h0, 0, NULL);
            DeleteEnhMetaFile(h0);
        }
        dc1 = CreateEnhMetaFileW(NULL, NULL, &frame, desc);
        if (dc1) {
            Rectangle(dc1, 0, 0, 20, 20);
            TextOutW(dc1, 2, 2, L"Hi", 2);
        }
        h1 = dc1 ? CloseEnhMetaFile(dc1) : NULL;
        if (h1) {
            WCHAR dbuf[32];
            hsz = GetEnhMetaFileHeader(h1, 0, NULL);
            GetEnhMetaFileHeader(h1, sizeof hdr1, &hdr1);
            nd1 = GetEnhMetaFileDescriptionW(h1, 0, NULL);
            memset(dbuf, 0xCC, sizeof dbuf);
            if (GetEnhMetaFileDescriptionW(h1, 32, dbuf) == 11)
                desc_ok = (memcmp(dbuf, desc, sizeof desc) == 0);
            DeleteEnhMetaFile(h1);
        }
        g_ret = 1; g_err = 0;
        ROW("emp=%lu/%d/%lu/%u drw=%d/%d/%d/%u/%d",
            (unsigned long)hdr0.iType, hdr0.dSignature == 0x464D4520u, (unsigned long)hdr0.nRecords, nd0,
            hsz >= 88, hdr1.nRecords >= 3, hdr1.nBytes > 88, nd1, desc_ok);
    }

    if (CASE("S123-CMS-52.emf_bits_roundtrip_play_validation")) {
        RECT rc = { 0, 0, 32, 32 };
        HDC edc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
        HENHMETAFILE h1 = NULL, h2 = NULL, htr = NULL, hsig = NULL;
        UINT sz = 0;
        BYTE *bits = NULL;
        BOOL ok_play = 0, ok_ndc = 0, ok_nrc = 0;
        DWORD e_tr = 0, e_sig = 0, e_ndc = 0, e_nrc = 0;
        int is_red = 0;

        if (edc) {
            HBRUSH br = CreateSolidBrush(RGB(255, 0, 0));
            FillRect(edc, &rc, br);
            DeleteObject(br);
            h1 = CloseEnhMetaFile(edc);
        }
        if (h1) {
            sz = GetEnhMetaFileBits(h1, 0, NULL);
            bits = (BYTE *)malloc(sz > 0 ? sz : 1);
            if (bits && sz > 0) {
                GetEnhMetaFileBits(h1, sz, bits);
                h2 = SetEnhMetaFileBits(sz, bits);
                SetLastError(0); htr = SetEnhMetaFileBits(10, bits); e_tr = GetLastError();
                if (htr) DeleteEnhMetaFile(htr);
                if (sz >= 44) {
                    BYTE *bad = (BYTE *)malloc(sz);
                    if (bad) {
                        memcpy(bad, bits, sz);
                        bad[40] ^= 0xFF;
                        SetLastError(0); hsig = SetEnhMetaFileBits(sz, bad); e_sig = GetLastError();
                        if (hsig) DeleteEnhMetaFile(hsig);
                        free(bad);
                    }
                }
            }
            DeleteEnhMetaFile(h1);
        }
        if (h2) {
            HDC mdc = CreateCompatibleDC(NULL);
            BITMAPINFO bmi;
            void *pxbits = NULL;
            HBITMAP hbm;
            memset(&bmi, 0, sizeof bmi);
            bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bmi.bmiHeader.biWidth = 32; bmi.bmiHeader.biHeight = -32;
            bmi.bmiHeader.biPlanes = 1; bmi.bmiHeader.biBitCount = 32;
            hbm = CreateDIBSection(mdc, &bmi, DIB_RGB_COLORS, &pxbits, NULL, 0);
            if (mdc && hbm) {
                HGDIOBJ old = SelectObject(mdc, hbm);
                ok_play = PlayEnhMetaFile(mdc, h2, &rc);
                if (pxbits) {
                    DWORD px = ((const DWORD *)pxbits)[16 * 32 + 16];
                    int r = (int)((px >> 16) & 0xFF), g = (int)((px >> 8) & 0xFF), b = (int)(px & 0xFF);
                    is_red = (r > 240 && g < 15 && b < 15);
                }
                SetLastError(0); ok_ndc = PlayEnhMetaFile(NULL, h2, &rc); e_ndc = GetLastError();
                SetLastError(0); ok_nrc = PlayEnhMetaFile(mdc, h2, NULL); e_nrc = GetLastError();
                SelectObject(mdc, old);
                DeleteObject(hbm);
            }
            if (mdc) DeleteDC(mdc);
            DeleteEnhMetaFile(h2);
        }
        free(bits);
        g_ret = 1; g_err = 0;
        ROW("rt=%d/%d/%d/%d bad=%d/%lu,%d/%lu play=%d/%lu,%d/%lu",
            sz > 88, h2 != NULL, ok_play != 0, is_red,
            htr == NULL, (unsigned long)e_tr,
            hsig == NULL, (unsigned long)e_sig,
            ok_ndc != 0, (unsigned long)e_ndc,
            ok_nrc != 0, (unsigned long)e_nrc);
    }

    if (CASE("S123-CMS-53.emf_short_buffer_and_zero_len")) {
        static const WCHAR desc[11] = { L'A',L'p',L'p',0,L'T',L'i',L't',L'l',L'e',0,0 };
        RECT frame = { 0, 0, 2000, 2000 };
        HDC dc = CreateEnhMetaFileW(NULL, NULL, &frame, desc);
        HENHMETAFILE h = NULL;
        BYTE buf[32];
        WCHAR wbuf[16];
        UINT b0 = 0, b16 = 0, h0 = 0, h16 = 0, d3 = 0, bi = 0, hi = 0, di = 0;
        DWORD eb0 = 0, eb16 = 0, eh0 = 0, eh16 = 0, ed3 = 0, ebi = 0, ehi = 0, edi = 0;
        char sb0[16], sb16[16], sh0[16], sh16[16], sd3[16], sbi[16], shi[16], sdi[16];
        if (dc) { Rectangle(dc, 0, 0, 20, 20); h = CloseEnhMetaFile(dc); }
        if (h) {
            SetLastError(S123_SENTINEL); b0 = GetEnhMetaFileBits(h, 0, buf); eb0 = GetLastError();
            SetLastError(S123_SENTINEL); b16 = GetEnhMetaFileBits(h, 16, buf); eb16 = GetLastError();
            SetLastError(S123_SENTINEL); h0 = GetEnhMetaFileHeader(h, 0, (ENHMETAHEADER *)buf); eh0 = GetLastError();
            SetLastError(S123_SENTINEL); h16 = GetEnhMetaFileHeader(h, 16, (ENHMETAHEADER *)buf); eh16 = GetLastError();
            SetLastError(S123_SENTINEL); d3 = GetEnhMetaFileDescriptionW(h, 3, wbuf); ed3 = GetLastError();
            DeleteEnhMetaFile(h);
        }
        SetLastError(S123_SENTINEL); bi = GetEnhMetaFileBits(NULL, 0, NULL); ebi = GetLastError();
        SetLastError(S123_SENTINEL); hi = GetEnhMetaFileHeader(NULL, 0, NULL); ehi = GetLastError();
        SetLastError(S123_SENTINEL); di = GetEnhMetaFileDescriptionW(NULL, 0, NULL); edi = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("bits=%u/%s,%u/%s hdr=%u/%s,%u/%s desc=%u/%s inv=%u/%s,%u/%s,%08X/%s",
            b0, fmt_err(eb0, sb0), b16, fmt_err(eb16, sb16),
            h0, fmt_err(eh0, sh0), h16, fmt_err(eh16, sh16),
            d3, fmt_err(ed3, sd3),
            bi, fmt_err(ebi, sbi), hi, fmt_err(ehi, shi), di, fmt_err(edi, sdi));
    }

    if (CASE("S123-CMS-54.enumenhmetafile_order_stop_validation")) {
        RECT frame = { 0, 0, 2000, 2000 };
        HDC dc = CreateEnhMetaFileW(NULL, NULL, &frame, NULL);
        HDC mdc = CreateCompatibleDC(NULL);
        HENHMETAFILE h = NULL;
        ENHMETAHEADER hdr;
        S123_EmfEnumCtx c_all = {0, 0, 0, 0}, c_stp = {0, 0, 0, 1}, c_nr = {0, 0, 0, 0};
        BOOL ok_all = 0, ok_stp = 0, ok_nr = 0, ok_ncb = 0;
        DWORD e_nr = 0, e_ncb = 0;
        memset(&hdr, 0, sizeof hdr);
        if (dc) { Rectangle(dc, 0, 0, 20, 20); TextOutW(dc, 2, 2, L"Hi", 2); h = CloseEnhMetaFile(dc); }
        if (h) {
            GetEnhMetaFileHeader(h, sizeof hdr, &hdr);
            ok_all = EnumEnhMetaFile(NULL, h, s123_emf_enum_cb, &c_all, NULL);
            ok_stp = EnumEnhMetaFile(NULL, h, s123_emf_enum_cb, &c_stp, NULL);
            SetLastError(0); ok_nr = EnumEnhMetaFile(mdc, h, s123_emf_enum_cb, &c_nr, NULL); e_nr = GetLastError();
            SetLastError(0); ok_ncb = EnumEnhMetaFile(NULL, h, NULL, NULL, NULL); e_ncb = GetLastError();
            DeleteEnhMetaFile(h);
        }
        if (mdc) DeleteDC(mdc);
        g_ret = 1; g_err = 0;
        ROW("all=%d/%lu/%lu/%d stop=%d/%d err=%d/%lu,%d/%lu",
            ok_all != 0, (unsigned long)c_all.first_t, (unsigned long)c_all.last_t, c_all.count == (int)hdr.nRecords,
            ok_stp != 0, c_stp.count,
            ok_nr != 0, (unsigned long)e_nr, ok_ncb != 0, (unsigned long)e_ncb);
    }

    if (CASE("S123-CMS-55.getfontdata_sfnt_tables_magic_eof")) {
        HDC dc = CreateCompatibleDC(NULL);
        HFONT hf = s123_create_tt_font(dc);
        HGDIOBJ old = SelectObject(dc, hf);
        DWORD sz_all = GetFontData(dc, 0, 0, NULL, 0);
        DWORD sz_head = GetFontData(dc, 0x64616568u, 0, NULL, 0);
        BYTE m[4] = {0};
        int magic_ok = 0;
        DWORD sz_cmap = GetFontData(dc, 0x70616d63u, 0, NULL, 0);
        DWORD sz_name = GetFontData(dc, 0x656d616eu, 0, NULL, 0);
        DWORD sz_os2 = GetFontData(dc, 0x322f534fu, 0, NULL, 0);
        DWORD r_miss = GetFontData(dc, 0x5A5A5A5Au, 0, NULL, 0);
        DWORD r_eof = GetFontData(dc, 0x64616568u, 54, NULL, 0);
        if (GetFontData(dc, 0x64616568u, 12, m, 4) == 4)
            magic_ok = (m[0] == 0x5F && m[1] == 0x0F && m[2] == 0x3C && m[3] == 0xF5);
        SelectObject(dc, old);
        DeleteObject(hf);
        DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("all=%d head=%lu/%d tbl=%d/%d/%d err=%08lX/%08lX",
            sz_all != GDI_ERROR && sz_all > 1000,
            (unsigned long)sz_head, magic_ok,
            sz_cmap != GDI_ERROR && sz_cmap > 0,
            sz_name != GDI_ERROR && sz_name > 0,
            sz_os2 != GDI_ERROR && sz_os2 >= 78,
            (unsigned long)r_miss, (unsigned long)r_eof);
    }

    if (CASE("S123-CMS-56.getfontdata_cb0_nonnull_and_system_font")) {
        HDC dc = CreateCompatibleDC(NULL);
        HFONT hf = s123_create_tt_font(dc);
        HGDIOBJ old = SelectObject(dc, hf);
        BYTE buf[64];
        DWORD r_n0 = GetFontData(dc, 0x64616568u, 0, NULL, 0);
        DWORD r_b0 = GetFontData(dc, 0x64616568u, 0, buf, 0);
        DWORD r_sys, e_sys, r_ndc, e_ndc;
        char ses[16], sendc[16];
        SelectObject(dc, GetStockObject(SYSTEM_FONT));
        SetLastError(S123_SENTINEL); r_sys = GetFontData(dc, 0x64616568u, 0, NULL, 0); e_sys = GetLastError();
        SetLastError(S123_SENTINEL); r_ndc = GetFontData(NULL, 0x64616568u, 0, NULL, 0); e_ndc = GetLastError();
        SelectObject(dc, old);
        DeleteObject(hf);
        DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("tt=%lu/%lu sys=%08lX/%s ndc=%08lX/%s",
            (unsigned long)r_n0, (unsigned long)r_b0,
            (unsigned long)r_sys, fmt_err(e_sys, ses),
            (unsigned long)r_ndc, fmt_err(e_ndc, sendc));
    }

    if (CASE("S123-CMS-57.getoutlinetextmetrics_cb0_16_exact_full")) {
        HDC dc = CreateCompatibleDC(NULL);
        HFONT hf = s123_create_tt_font(dc);
        HGDIOBJ old = SelectObject(dc, hf);
        OUTLINETEXTMETRICW otm;
        UINT need = GetOutlineTextMetricsW(dc, 0, NULL);
        UINT rz = GetOutlineTextMetricsW(dc, 0, &otm);
        UINT r16 = GetOutlineTextMetricsW(dc, 16, &otm);
        UINT rst, rfull = 0, rsys;
        int fam_null = 0, em_nz = 0, fam_ok = 0;
        memset(&otm, 0xCC, sizeof otm);
        rst = GetOutlineTextMetricsW(dc, sizeof otm, &otm);
        fam_null = (otm.otmpFamilyName == NULL);
        em_nz = (otm.otmEMSquare > 0);
        if (need >= sizeof(otm)) {
            BYTE *fb = (BYTE *)malloc(need);
            if (fb) {
                memset(fb, 0, need);
                rfull = GetOutlineTextMetricsW(dc, need, (OUTLINETEXTMETRICW *)fb);
                if (rfull == need) {
                    const OUTLINETEXTMETRICW *po = (const OUTLINETEXTMETRICW *)fb;
                    ULONG_PTR off = (ULONG_PTR)po->otmpFamilyName;
                    fam_ok = (off >= sizeof(OUTLINETEXTMETRICW) && off + 2 <= need && *(const WCHAR *)(fb + off) != 0);
                }
                free(fb);
            }
        }
        SelectObject(dc, GetStockObject(SYSTEM_FONT));
        rsys = GetOutlineTextMetricsW(dc, 0, NULL);
        SelectObject(dc, old);
        DeleteObject(hf);
        DeleteDC(dc);
        g_ret = 1; g_err = 0;
        ROW("q=%d z=%u s16=%u st=%d/%d/%d full=%d/%d sys=%u",
            need > sizeof(otm), rz, r16,
            rst == sizeof(otm), fam_null, em_nz,
            rfull == need, fam_ok, rsys);
    }

    if (CASE("S123-CMS-58.registerclipboardformat_case_empty_len_int")) {
        UINT f1 = RegisterClipboardFormatW(L"S123_Clip_Test");
        UINT f2 = RegisterClipboardFormatW(L"s123_clip_test");
        UINT f3 = RegisterClipboardFormatA("S123_CLIP_TEST");
        UINT fe, fn, f255, f256, fh, fi;
        DWORD ee, en, e256, eh, ei;
        WCHAR s255[256], s256[257];
        char see[16], sen[16], se256[16], seh[16], sei[16];
        int i;
        for (i = 0; i < 255; i++) { s255[i] = L'A'; s256[i] = L'A'; }
        s255[255] = 0; s256[255] = L'A'; s256[256] = 0;

        SetLastError(S123_SENTINEL); fe = RegisterClipboardFormatW(L""); ee = GetLastError();
        SetLastError(S123_SENTINEL); fn = RegisterClipboardFormatW(NULL); en = GetLastError();
        f255 = RegisterClipboardFormatW(s255);
        SetLastError(S123_SENTINEL); f256 = RegisterClipboardFormatW(s256); e256 = GetLastError();
        SetLastError(S123_SENTINEL); fh = RegisterClipboardFormatW(L"#42"); eh = GetLastError();
        SetLastError(S123_SENTINEL); fi = RegisterClipboardFormatW((LPCWSTR)(ULONG_PTR)42); ei = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("dedup=%d/%d/%d emp=%u/%s null=%u/%s len=%d/%u/%s int=%u/%s,%u/%s",
            (f1 >= 0xC000u && f1 <= 0xFFFFu), f1 == f2, f1 == f3,
            fe, fmt_err(ee, see), fn, fmt_err(en, sen),
            f255 != 0, f256, fmt_err(e256, se256),
            fh >= 0xC000u ? 0xC000u : fh, fmt_err(eh, seh),
            fi >= 0xC000u ? 0xC000u : fi, fmt_err(ei, sei));
    }

    if (CASE("S123-CMS-59.getclipboardformatname_cf_unk_n0_n1_n4_null")) {
        UINT f = RegisterClipboardFormatW(L"S123_Name_Fmt");
        WCHAR buf[64];
        char s4[16] = {0};
        int rok, rcf, run, r0, r1, r4, rnb, eq = 0;
        DWORD ecf, eun, e0, e1, e4, enb;
        unsigned b0_1;
        char secf[16], seun[16], se0[16], se1[16], se4[16], senb[16];

        memset(buf, 0, sizeof buf);
        rok = GetClipboardFormatNameW(f, buf, 64);
        eq = (rok == 13 && wcscmp(buf, L"S123_Name_Fmt") == 0);

        SetLastError(S123_SENTINEL); rcf = GetClipboardFormatNameW(CF_TEXT, buf, 64); ecf = GetLastError();
        SetLastError(S123_SENTINEL); run = GetClipboardFormatNameW(0xCF99, buf, 64); eun = GetLastError();
        SetLastError(S123_SENTINEL); r0 = GetClipboardFormatNameW(f, buf, 0); e0 = GetLastError();
        buf[0] = L'X';
        SetLastError(S123_SENTINEL); r1 = GetClipboardFormatNameW(f, buf, 1); e1 = GetLastError();
        b0_1 = (unsigned)buf[0];
        memset(buf, 0, sizeof buf);
        SetLastError(S123_SENTINEL); r4 = GetClipboardFormatNameW(f, buf, 4); e4 = GetLastError();
        w_to_ascii(buf, s4, sizeof s4);
        SetLastError(S123_SENTINEL); rnb = GetClipboardFormatNameW(f, NULL, 16); enb = GetLastError();
        g_ret = 1; g_err = 0;
        ROW("ok=%d/%d cf=%d/%s un=%d/%s n0=%d/%s n1=%d/%s/%u n4=%d/%s/%s nb=%d/%s",
            rok, eq,
            rcf, fmt_err(ecf, secf),
            run, fmt_err(eun, seun),
            r0, fmt_err(e0, se0),
            r1, fmt_err(e1, se1), b0_1,
            r4, fmt_err(e4, se4), s4[0] ? s4 : "-",
            rnb, fmt_err(enb, senb));
    }

    if (CASE("S123-CMS-60.globalatom_hash_int_boundary_wraparound")) {
        ATOM a0, a42, a042, f42, a49151, a49152, a65578, d42, f42_a;
        DWORD e0, e49152, e65578;
        WCHAR buf[16] = {0};
        char n42[16] = {0}, se0[16], se49[16], se65[16];
        UINT g42;

        SetLastError(S123_SENTINEL); a0 = GlobalAddAtomW(L"#0"); e0 = GetLastError();
        a42 = GlobalAddAtomW(L"#42");
        a042 = GlobalAddAtomW(L"#00042");
        f42 = GlobalFindAtomW(L"#42");
        g42 = GlobalGetAtomNameW(42, buf, 16);
        w_to_ascii(buf, n42, sizeof n42);
        a49151 = GlobalAddAtomW(L"#49151");
        SetLastError(S123_SENTINEL); a49152 = GlobalAddAtomW(L"#49152"); e49152 = GetLastError();
        if (a49152 >= 0xC000u) GlobalDeleteAtom(a49152);
        SetLastError(S123_SENTINEL); a65578 = GlobalAddAtomW(L"#65578"); e65578 = GetLastError();
        if (a65578 >= 0xC000u) GlobalDeleteAtom(a65578);
        d42 = GlobalDeleteAtom(42);
        f42_a = GlobalFindAtomW(L"#42");
        g_ret = 1; g_err = 0;
        ROW("z=%u/%s i42=%u/%u/%u/%u:%s bnd=%u/%u/%s wrap=%u/%s del=%u/%u",
            (unsigned)a0, fmt_err(e0, se0),
            (unsigned)a42, (unsigned)a042, (unsigned)f42, g42, n42[0] ? n42 : "-",
            (unsigned)a49151, a49152 >= 0xC000u ? 0xC000u : (unsigned)a49152, fmt_err(e49152, se49),
            a65578 >= 0xC000u ? 0xC000u : (unsigned)a65578, fmt_err(e65578, se65),
            (unsigned)d42, (unsigned)f42_a);
    }
}

static const Group groups[] = {
    { "nfp_ntfile",  grp_nfp_ntfile,  0, 0, 15000 },
    { "nfp_proc",    grp_nfp_proc,    0, 0, 15000 },
    { "nfp_reg",     grp_nfp_reg,     0, 0, 15000 },
    { "nfp_pipe",    grp_nfp_pipe,    0, 0, 15000 },
    { "nfp_path",    grp_nfp_path,    0, 0, 15000 },
    { "nfp_fs",      grp_nfp_fs,      0, 0, 15000 },
    { "cms_shell",   grp_cms_shell,   0, 0, 15000 },
    { "cms_com",     grp_cms_com,     0, 0, 15000 },
    { "cms_oleaut",  grp_cms_oleaut,  0, 0, 15000 },
    { "cms_media",   grp_cms_media,   0, 0, 15000 },
    { "cms_compdbg", grp_cms_compdbg, 0, 0, 15000 },
    { "cms_gdiatom", grp_cms_gdiatom, 0, 0, 15000 },
};

int main(int argc, char **argv)
{
    (void)ROWST;
    (void)SKIPROW;
    (void)INFO;
    return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "s123");
}
