/*
 * Regression tests for P1 Unimplemented Stubs Wave 10 (S12 P1 #9-#11, #14, #27b, #28-#29, #32):
 *  1. ADS stream enumeration via GetFileInformationByHandleEx(FileStreamInfo=7) &
 *     NtQueryInformationFile(FileStreamInformation=22) on files, dirs, and stream handles
 *  2. CreateDirectoryExW/A template directory validation + DOS attribute/xattr copy
 *  3. ntdll_proc_rtl: RtlCreateProcessParametersWithTemplate, RtlCreateEnvironmentEx,
 *     RtlGetSystemGlobalData (live KUSER_SHARED_DATA), RtlIsPartialPlaceholderFileInfo
 *  4. D3DKMT: GetDisplayModeList, QueryAdapterInfo (CURRENTDISPLAYMODE, MODELIST,
 *     NODEPERFDATA, ADAPTERPERFDATA, ADAPTERPERFDATA_CAPS, GPUVERSION, WDDM_2_4..2_6_CAPS),
 *     Signal/WaitForSynchronizationObject(2), QueryAllocationResidency, GetMultisampleMethodList,
 *     GetDWMVerticalBlankEvent, GetProcessList, EnumProcesses
 *  5. WIC: WICGetMetadataContentSize, WICMatchMetadataContent, WICSerializeMetadataContent,
 *     CreateFastMetadataEncoderFrom{Decoder,FrameDecode}, ICC profiles (PNG/JPEG/TIFF),
 *     thumbnails (JPEG/TIFF), BMP BI_JPEG/BI_PNG decoding
 *  6. GDI+: GdipGetEncoderParameterList[Size] for TIFF (Compression, ColorDepth, SaveFlag, ImageItems),
 *     BMP/GIF NotImplemented parity, GdipCreateStreamOnFile stays NotImplemented (6)
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <wincodec.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;

typedef struct _UNICODE_STRING_T {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_T;

typedef struct _IO_STATUS_BLOCK_T {
    union { NTSTATUS Status; PVOID Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_T;

typedef struct _FILE_STREAM_INFO_T {
    DWORD NextEntryOffset;
    DWORD StreamNameLength;
    LARGE_INTEGER StreamSize;
    LARGE_INTEGER StreamAllocationSize;
    WCHAR StreamName[1];
} FILE_STREAM_INFO_T;

/* ===================================================================== 1. ADS streams */
static void test_ads_streams(const WCHAR *root)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *pfn_NtQueryInfoFile)(HANDLE, IO_STATUS_BLOCK_T *, PVOID, ULONG, ULONG);
    pfn_NtQueryInfoFile pNtQIF = (pfn_NtQueryInfoFile)(void *)GetProcAddress(ntdll, "NtQueryInformationFile");
    CHECK(pNtQIF != NULL, "NtQueryInformationFile lookup");
    if (!pNtQIF) return;

    WCHAR dir[MAX_PATH], dir_empty[MAX_PATH], fpath[MAX_PATH], s1[MAX_PATH], s2[MAX_PATH], ds[MAX_PATH];
    swprintf(dir, MAX_PATH, L"%ls\\ads_dir", root);
    swprintf(dir_empty, MAX_PATH, L"%ls\\ads_empty", root);
    swprintf(fpath, MAX_PATH, L"%ls\\ads_file.txt", root);
    swprintf(s1, MAX_PATH, L"%ls:alpha", fpath);
    swprintf(s2, MAX_PATH, L"%ls:beta:$DATA", fpath);
    swprintf(ds, MAX_PATH, L"%ls:dirads", dir);

    CHECK(CreateDirectoryW(dir, NULL), "mkdir ads_dir");
    CHECK(CreateDirectoryW(dir_empty, NULL), "mkdir ads_empty");

    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create ads_file.txt");
    DWORD bw = 0;
    CHECK(WriteFile(hf, "hello world", 11, &bw, NULL) && bw == 11, "write main stream");
    CloseHandle(hf);

    HANDLE hs1 = CreateFileW(s1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hs1 != INVALID_HANDLE_VALUE, "create :alpha");
    CHECK(WriteFile(hs1, "12345", 5, &bw, NULL) && bw == 5, "write :alpha");
    CloseHandle(hs1);

    HANDLE hs2 = CreateFileW(s2, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hs2 != INVALID_HANDLE_VALUE, "create :beta");
    CHECK(WriteFile(hs2, "abcdefghi", 9, &bw, NULL) && bw == 9, "write :beta");
    CloseHandle(hs2);

    HANDLE hds = CreateFileW(ds, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hds != INVALID_HANDLE_VALUE, "create dir:dirads");
    CHECK(WriteFile(hds, "dirdata", 7, &bw, NULL) && bw == 7, "write dir:dirads");
    CloseHandle(hds);

    /* Query regular file via GetFileInformationByHandleEx(FileStreamInfo = 7) */
    hf = CreateFileW(fpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "reopen ads_file.txt");
    BYTE buf[1024];
    memset(buf, 0xCC, sizeof(buf));
    BOOL ok = GetFileInformationByHandleEx(hf, FileStreamInfo, buf, sizeof(buf));
    CHECK(ok, "FileStreamInfo on file gle=%lu", GetLastError());
    if (ok) {
        int count = 0;
        int saw_main = 0, saw_alpha = 0, saw_beta = 0;
        size_t off = 0;
        for (;;) {
            FILE_STREAM_INFO_T *e = (FILE_STREAM_INFO_T *)(buf + off);
            CHECK((off & 7) == 0, "entry %d offset %zu 8-byte aligned", count, off);
            count++;
            if (e->StreamNameLength == 14 && memcmp(e->StreamName, L"::$DATA", 14) == 0) {
                saw_main = 1;
                CHECK(e->StreamSize.QuadPart == 11, "::$DATA size=%lld", (long long)e->StreamSize.QuadPart);
            } else if (e->StreamNameLength == 24 && memcmp(e->StreamName, L":alpha:$DATA", 24) == 0) {
                saw_alpha = 1;
                CHECK(e->StreamSize.QuadPart == 5, ":alpha size=%lld", (long long)e->StreamSize.QuadPart);
            } else if (e->StreamNameLength == 22 && memcmp(e->StreamName, L":beta:$DATA", 22) == 0) {
                saw_beta = 1;
                CHECK(e->StreamSize.QuadPart == 9, ":beta size=%lld", (long long)e->StreamSize.QuadPart);
            }
            if (!e->NextEntryOffset) break;
            CHECK((e->NextEntryOffset & 7) == 0, "NextEntryOffset %lu 8-byte aligned", (unsigned long)e->NextEntryOffset);
            off += e->NextEntryOffset;
            if (off >= sizeof(buf) || count > 16) break;
        }
        CHECK(count == 3 && saw_main && saw_alpha && saw_beta,
              "FileStreamInfo file count=%d main=%d alpha=%d beta=%d", count, saw_main, saw_alpha, saw_beta);
    }

    /* Truncation -> ERROR_MORE_DATA (234) */
    SetLastError(0);
    ok = GetFileInformationByHandleEx(hf, FileStreamInfo, buf, 48);
    CHECK(!ok && GetLastError() == ERROR_MORE_DATA, "FileStreamInfo small buf ok=%d gle=%lu", ok, GetLastError());

    /* NtQueryInformationFile(FileStreamInformation = 22) */
    IO_STATUS_BLOCK_T io = { 0 };
    memset(buf, 0xCC, sizeof(buf));
    NTSTATUS st = pNtQIF(hf, &io, buf, sizeof(buf), 22);
    CHECK(st == 0 && io.Information > 40, "NtQIF(22) file st=%#lx info=%lu", (unsigned long)st, (unsigned long)io.Information);
    if (st == 0) {
        int count = 0;
        size_t off = 0;
        for (;;) {
            FILE_STREAM_INFO_T *e = (FILE_STREAM_INFO_T *)(buf + off);
            count++;
            if (!e->NextEntryOffset) break;
            CHECK((e->NextEntryOffset & 7) == 0, "NtQIF NextEntryOffset aligned");
            off += e->NextEntryOffset;
            if (off >= sizeof(buf) || count > 16) break;
        }
        CHECK(count == 3, "NtQIF(22) file count=%d (want 3)", count);
    }
    /* NtQIF(22) overflow */
    io.Status = 0; io.Information = 0;
    st = pNtQIF(hf, &io, buf, 48, 22);
    CHECK(st == (NTSTATUS)0x80000005u && io.Information > 0, "NtQIF(22) overflow st=%#lx info=%lu",
          (unsigned long)st, (unsigned long)io.Information);
    CloseHandle(hf);

    /* Query via named ADS handle returns all 3 streams of base file */
    hs1 = CreateFileW(s1, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hs1 != INVALID_HANDLE_VALUE, "reopen :alpha");
    if (hs1 != INVALID_HANDLE_VALUE) {
        memset(buf, 0, sizeof(buf));
        ok = GetFileInformationByHandleEx(hs1, FileStreamInfo, buf, sizeof(buf));
        CHECK(ok, "FileStreamInfo via ADS handle gle=%lu", GetLastError());
        if (ok) {
            int count = 0; size_t off = 0;
            for (;;) {
                FILE_STREAM_INFO_T *e = (FILE_STREAM_INFO_T *)(buf + off);
                count++;
                if (!e->NextEntryOffset) break;
                off += e->NextEntryOffset;
                if (off >= sizeof(buf) || count > 16) break;
            }
            CHECK(count == 3, "FileStreamInfo via ADS handle count=%d (want 3)", count);
        }
        CloseHandle(hs1);
    }

    /* Directory WITH named ADS */
    HANDLE hd = CreateFileW(dir, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "open ads_dir");
    if (hd != INVALID_HANDLE_VALUE) {
        memset(buf, 0, sizeof(buf));
        ok = GetFileInformationByHandleEx(hd, FileStreamInfo, buf, sizeof(buf));
        CHECK(ok, "FileStreamInfo on dir with ADS gle=%lu", GetLastError());
        if (ok) {
            FILE_STREAM_INFO_T *e = (FILE_STREAM_INFO_T *)buf;
            CHECK(e->NextEntryOffset == 0 && e->StreamNameLength == 26 &&
                  memcmp(e->StreamName, L":dirads:$DATA", 26) == 0 && e->StreamSize.QuadPart == 7,
                  "dir ADS entry len=%lu sz=%lld", (unsigned long)e->StreamNameLength, (long long)e->StreamSize.QuadPart);
        }
        io.Status = 0; io.Information = 0;
        memset(buf, 0, sizeof(buf));
        st = pNtQIF(hd, &io, buf, sizeof(buf), 22);
        CHECK(st == 0 && io.Information == 24 + 26, "NtQIF(22) dir with ADS st=%#lx info=%lu",
              (unsigned long)st, (unsigned long)io.Information);
        CloseHandle(hd);
    }

    /* Directory WITHOUT any ADS -> ERROR_HANDLE_EOF / io.Information == 0 */
    HANDLE hde = CreateFileW(dir_empty, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hde != INVALID_HANDLE_VALUE, "open ads_empty");
    if (hde != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        ok = GetFileInformationByHandleEx(hde, FileStreamInfo, buf, sizeof(buf));
        CHECK(!ok && GetLastError() == ERROR_HANDLE_EOF, "FileStreamInfo empty dir ok=%d gle=%lu", ok, GetLastError());
        io.Status = 123; io.Information = 999;
        st = pNtQIF(hde, &io, buf, sizeof(buf), 22);
        CHECK(st == 0 && io.Information == 0, "NtQIF(22) empty dir st=%#lx info=%lu",
              (unsigned long)st, (unsigned long)io.Information);
        CloseHandle(hde);
    }

    DeleteFileW(s1); DeleteFileW(s2); DeleteFileW(fpath);
    DeleteFileW(ds); RemoveDirectoryW(dir); RemoveDirectoryW(dir_empty);
}

/* ===================================================================== 2. CreateDirectoryExW/A */
static void test_create_directory_ex(const WCHAR *root)
{
    WCHAR missing[MAX_PATH], regf[MAX_PATH], tmpl[MAX_PATH], dstW[MAX_PATH], dstFail[MAX_PATH], dstNull[MAX_PATH];
    swprintf(missing, MAX_PATH, L"%ls\\no_such_tmpl", root);
    swprintf(regf, MAX_PATH, L"%ls\\not_a_dir.txt", root);
    swprintf(tmpl, MAX_PATH, L"%ls\\tmpl_dir", root);
    swprintf(dstW, MAX_PATH, L"%ls\\ex_dstW", root);
    swprintf(dstFail, MAX_PATH, L"%ls\\ex_should_not_exist", root);
    swprintf(dstNull, MAX_PATH, L"%ls\\ex_null_tmpl", root);

    HANDLE hf = CreateFileW(regf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create not_a_dir.txt");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    /* Missing template -> error, target NOT created */
    SetLastError(0);
    BOOL ok = CreateDirectoryExW(missing, dstFail, NULL);
    DWORD gle = GetLastError();
    CHECK(!ok && (gle == ERROR_FILE_NOT_FOUND || gle == ERROR_PATH_NOT_FOUND),
          "CreateDirectoryExW missing tmpl ok=%d gle=%lu", ok, gle);
    CHECK(GetFileAttributesW(dstFail) == INVALID_FILE_ATTRIBUTES, "dstFail must not exist after missing tmpl");

    /* Template is regular file -> ERROR_DIRECTORY, target NOT created */
    SetLastError(0);
    ok = CreateDirectoryExW(regf, dstFail, NULL);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_DIRECTORY, "CreateDirectoryExW file tmpl ok=%d gle=%lu", ok, gle);
    CHECK(GetFileAttributesW(dstFail) == INVALID_FILE_ATTRIBUTES, "dstFail must not exist after file tmpl");

    /* Valid template directory with attributes -> copied to new dir */
    CHECK(CreateDirectoryW(tmpl, NULL), "mkdir tmpl_dir");
    CHECK(SetFileAttributesW(tmpl, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED), "set tmpl attrs");
    ok = CreateDirectoryExW(tmpl, dstW, NULL);
    CHECK(ok, "CreateDirectoryExW valid tmpl gle=%lu", GetLastError());
    DWORD attrs = GetFileAttributesW(dstW);
    CHECK(attrs != INVALID_FILE_ATTRIBUTES &&
          (attrs & FILE_ATTRIBUTE_DIRECTORY) &&
          (attrs & FILE_ATTRIBUTE_HIDDEN) &&
          (attrs & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED),
          "CreateDirectoryExW copied attrs=%#lx", attrs);

    /* ANSI CreateDirectoryExA */
    char rootA[MAX_PATH], missingA[MAX_PATH], regfA[MAX_PATH], tmplA[MAX_PATH], dstA[MAX_PATH], dstFailA[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, root, -1, rootA, MAX_PATH, NULL, NULL);
    snprintf(missingA, MAX_PATH, "%s\\no_such_tmpl", rootA);
    snprintf(regfA, MAX_PATH, "%s\\not_a_dir.txt", rootA);
    snprintf(tmplA, MAX_PATH, "%s\\tmpl_dir", rootA);
    snprintf(dstA, MAX_PATH, "%s\\ex_dstA", rootA);
    snprintf(dstFailA, MAX_PATH, "%s\\ex_failA", rootA);

    SetLastError(0);
    ok = CreateDirectoryExA(missingA, dstFailA, NULL);
    gle = GetLastError();
    CHECK(!ok && (gle == ERROR_FILE_NOT_FOUND || gle == ERROR_PATH_NOT_FOUND),
          "CreateDirectoryExA missing tmpl ok=%d gle=%lu", ok, gle);
    SetLastError(0);
    ok = CreateDirectoryExA(regfA, dstFailA, NULL);
    gle = GetLastError();
    CHECK(!ok && gle == ERROR_DIRECTORY, "CreateDirectoryExA file tmpl ok=%d gle=%lu", ok, gle);
    ok = CreateDirectoryExA(tmplA, dstA, NULL);
    CHECK(ok, "CreateDirectoryExA valid tmpl gle=%lu", GetLastError());
    attrs = GetFileAttributesA(dstA);
    CHECK(attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_HIDDEN),
          "CreateDirectoryExA copied attrs=%#lx", attrs);

    /* NULL template still allowed (export_parity.c) */
    CHECK(CreateDirectoryExW(NULL, dstNull, NULL), "CreateDirectoryExW(NULL, dstNull) gle=%lu", GetLastError());

    SetFileAttributesW(dstW, FILE_ATTRIBUTE_NORMAL);
    SetFileAttributesA(dstA, FILE_ATTRIBUTE_NORMAL);
    SetFileAttributesW(tmpl, FILE_ATTRIBUTE_NORMAL);
    RemoveDirectoryW(dstW);
    RemoveDirectoryA(dstA);
    RemoveDirectoryW(dstNull);
    RemoveDirectoryW(tmpl);
    DeleteFileW(regf);
}

/* ===================================================================== 3. ntdll_proc_rtl */
typedef struct _RUPP_T {
    ULONG MaximumLength;
    ULONG Length;
    ULONG Flags;
    ULONG DebugFlags;
    HANDLE ConsoleHandle;
    ULONG ConsoleFlags;
#ifdef _WIN64
    ULONG _pad0;
#endif
    HANDLE StandardInput;
    HANDLE StandardOutput;
    HANDLE StandardError;
    UNICODE_STRING_T CurrentDirectoryDosPath;
    HANDLE CurrentDirectoryHandle;
    UNICODE_STRING_T DllPath;
    UNICODE_STRING_T ImagePathName;
    UNICODE_STRING_T CommandLine;
    PVOID Environment;
    ULONG StartingX;
    ULONG StartingY;
    ULONG CountX;
    ULONG CountY;
    ULONG CountCharsX;
    ULONG CountCharsY;
    ULONG FillAttribute;
    ULONG WindowFlags;
    ULONG ShowWindowFlags;
#ifdef _WIN64
    ULONG _pad1;
#endif
    UNICODE_STRING_T WindowTitle;
    UNICODE_STRING_T DesktopInfo;
    UNICODE_STRING_T ShellInfo;
    UNICODE_STRING_T RuntimeData;
} RUPP_T;

static void init_ustr(UNICODE_STRING_T *u, WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = s;
}

static void test_ntdll_proc_rtl(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *pfn_CreatePPEx)(void **, const UNICODE_STRING_T *, const UNICODE_STRING_T *,
        const UNICODE_STRING_T *, const UNICODE_STRING_T *, void *, const UNICODE_STRING_T *,
        const UNICODE_STRING_T *, const UNICODE_STRING_T *, const UNICODE_STRING_T *, ULONG);
    typedef NTSTATUS (WINAPI *pfn_CreatePPWithTmpl)(void **, const void *, ULONG);
    typedef NTSTATUS (WINAPI *pfn_DestroyPP)(void *);
    typedef void *(WINAPI *pfn_NormPP)(void *);
    typedef NTSTATUS (WINAPI *pfn_CreateEnvEx)(void *, void **, ULONG);
    typedef NTSTATUS (WINAPI *pfn_DestroyEnv)(void *);
    typedef NTSTATUS (WINAPI *pfn_QueryEnvU)(const WCHAR *, const UNICODE_STRING_T *, UNICODE_STRING_T *);
    typedef NTSTATUS (WINAPI *pfn_GetSysGlobalData)(ULONG, void *, ULONG);
    typedef NTSTATUS (WINAPI *pfn_IsPartialFileInfo)(const void *, ULONG, BOOLEAN *);

    pfn_CreatePPEx pCreatePPEx = (pfn_CreatePPEx)(void *)GetProcAddress(nt, "RtlCreateProcessParametersEx");
    pfn_CreatePPWithTmpl pWithTmpl = (pfn_CreatePPWithTmpl)(void *)GetProcAddress(nt, "RtlCreateProcessParametersWithTemplate");
    pfn_DestroyPP pDestroyPP = (pfn_DestroyPP)(void *)GetProcAddress(nt, "RtlDestroyProcessParameters");
    pfn_NormPP pNormPP = (pfn_NormPP)(void *)GetProcAddress(nt, "RtlNormalizeProcessParams");
    pfn_CreateEnvEx pCreateEnvEx = (pfn_CreateEnvEx)(void *)GetProcAddress(nt, "RtlCreateEnvironmentEx");
    pfn_DestroyEnv pDestroyEnv = (pfn_DestroyEnv)(void *)GetProcAddress(nt, "RtlDestroyEnvironment");
    pfn_QueryEnvU pQueryEnvU = (pfn_QueryEnvU)(void *)GetProcAddress(nt, "RtlQueryEnvironmentVariable_U");
    pfn_GetSysGlobalData pGetSysGlob = (pfn_GetSysGlobalData)(void *)GetProcAddress(nt, "RtlGetSystemGlobalData");
    pfn_IsPartialFileInfo pIsPartialInfo = (pfn_IsPartialFileInfo)(void *)GetProcAddress(nt, "RtlIsPartialPlaceholderFileInfo");

    CHECK(pCreatePPEx && pWithTmpl && pDestroyPP && pNormPP && pCreateEnvEx && pDestroyEnv &&
          pQueryEnvU && pGetSysGlob && pIsPartialInfo, "ntdll_proc_rtl exports");
    if (!pCreatePPEx || !pWithTmpl || !pDestroyPP || !pNormPP || !pCreateEnvEx || !pDestroyEnv ||
        !pQueryEnvU || !pGetSysGlob || !pIsPartialInfo) return;

    /* 3a. RtlCreateProcessParametersWithTemplate */
    UNICODE_STRING_T img, cmd, title, desk;
    init_ustr(&img, L"C:\\Windows\\notepad.exe");
    init_ustr(&cmd, L"notepad.exe test.txt");
    init_ustr(&title, L"MyTitle");
    init_ustr(&desk, L"WinSta0\\Default");
    static WCHAR tmpl_env[] = L"TMPL_K=TMPL_V\0\0";
    void *tmpl = NULL, *cloned = NULL, *denorm = NULL, *cloned2 = NULL;
    NTSTATUS st = pCreatePPEx(&tmpl, &img, NULL, NULL, &cmd, tmpl_env, &title, &desk, NULL, NULL, 1 /* NORMALIZED */);
    CHECK(st == 0 && tmpl != NULL, "CreatePPEx tmpl st=%#lx", (unsigned long)st);
    if (st == 0 && tmpl) {
        RUPP_T *tp = (RUPP_T *)tmpl;
        tp->DebugFlags = 0x1234;
        tp->StartingX = 111;
        tp->StartingY = 222;
        tp->WindowFlags = 0x55;
        tp->ShowWindowFlags = 3;

        st = pWithTmpl(&cloned, tmpl, 1 /* NORMALIZED */);
        CHECK(st == 0 && cloned != NULL && cloned != tmpl, "WithTmpl normalized st=%#lx", (unsigned long)st);
        if (st == 0 && cloned) {
            RUPP_T *cp = (RUPP_T *)cloned;
            CHECK((cp->Flags & 1) != 0, "cloned normalized flag");
            CHECK(cp->DebugFlags == 0x1234 && cp->StartingX == 111 && cp->StartingY == 222 &&
                  cp->WindowFlags == 0x55 && cp->ShowWindowFlags == 3,
                  "cloned scalars dbg=%lx x=%lu y=%lu", cp->DebugFlags, cp->StartingX, cp->StartingY);
            CHECK(cp->ImagePathName.Length == img.Length &&
                  memcmp(cp->ImagePathName.Buffer, img.Buffer, img.Length) == 0, "cloned ImagePathName");
            CHECK(cp->CommandLine.Length == cmd.Length &&
                  memcmp(cp->CommandLine.Buffer, cmd.Buffer, cmd.Length) == 0, "cloned CommandLine");
            CHECK(cp->WindowTitle.Length == title.Length &&
                  memcmp(cp->WindowTitle.Buffer, title.Buffer, title.Length) == 0, "cloned WindowTitle");
            CHECK(cp->Environment != NULL, "cloned Environment non-NULL");
            if (cp->Environment) {
                UNICODE_STRING_T k, v;
                WCHAR vbuf[64] = { 0 };
                init_ustr(&k, L"TMPL_K");
                v.Length = 0; v.MaximumLength = sizeof(vbuf); v.Buffer = vbuf;
                CHECK(pQueryEnvU((const WCHAR *)cp->Environment, &k, &v) == 0 &&
                      v.Length == 12 && memcmp(vbuf, L"TMPL_V", 12) == 0, "cloned env TMPL_K");
            }
            pDestroyPP(cloned);
        }

        /* Denormalized template -> denormalized clone */
        st = pCreatePPEx(&denorm, &img, NULL, NULL, &cmd, tmpl_env, &title, &desk, NULL, NULL, 0);
        CHECK(st == 0 && denorm != NULL, "CreatePPEx denorm");
        if (st == 0 && denorm) {
            st = pWithTmpl(&cloned2, denorm, 0);
            CHECK(st == 0 && cloned2 != NULL && (((RUPP_T *)cloned2)->Flags & 1) == 0,
                  "WithTmpl denorm st=%#lx", (unsigned long)st);
            if (st == 0 && cloned2) {
                pNormPP(cloned2);
                RUPP_T *cp2 = (RUPP_T *)cloned2;
                CHECK(cp2->ImagePathName.Length == img.Length &&
                      memcmp(cp2->ImagePathName.Buffer, img.Buffer, img.Length) == 0, "denorm clone ImagePathName");
                pDestroyPP(cloned2);
            }
            pDestroyPP(denorm);
        }
        pDestroyPP(tmpl);
    }
    CHECK(pWithTmpl(NULL, tmpl, 1) == (NTSTATUS)0xC000000Du, "WithTmpl NULL out");
    void *dummy_out = (void *)1;
    CHECK(pWithTmpl(&dummy_out, NULL, 1) == (NTSTATUS)0xC000000Du && dummy_out == NULL, "WithTmpl NULL tmpl");

    /* 3b. RtlCreateEnvironmentEx */
    void *env = NULL;
    /* EMPTY (0x04) */
    st = pCreateEnvEx(NULL, &env, 0x04);
    CHECK(st == 0 && env != NULL, "CreateEnvEx EMPTY st=%#lx", (unsigned long)st);
    if (env) {
        WCHAR *we = (WCHAR *)env;
        CHECK(we[0] == 0 && we[1] == 0, "CreateEnvEx EMPTY double-NUL");
        pDestroyEnv(env); env = NULL;
    }
    /* Copy explicit UTF-16 src_env (NOT current process env) */
    static WCHAR wsrc[] = L"W10_A=alpha\0W10_B=beta\0\0";
    st = pCreateEnvEx(wsrc, &env, 0);
    CHECK(st == 0 && env != NULL && env != wsrc, "CreateEnvEx UTF16 src st=%#lx", (unsigned long)st);
    if (env) {
        UNICODE_STRING_T k, v; WCHAR vbuf[64] = { 0 };
        init_ustr(&k, L"W10_B"); v.Length = 0; v.MaximumLength = sizeof(vbuf); v.Buffer = vbuf;
        CHECK(pQueryEnvU((const WCHAR *)env, &k, &v) == 0 && v.Length == 8 && memcmp(vbuf, L"beta", 8) == 0,
              "CreateEnvEx UTF16 query W10_B");
        init_ustr(&k, L"PATH"); v.Length = 0;
        CHECK(pQueryEnvU((const WCHAR *)env, &k, &v) == (NTSTATUS)0xC0000100u,
              "CreateEnvEx UTF16 must not inherit PATH");
        pDestroyEnv(env); env = NULL;
    }
    /* Translate ANSI src_env (0x01) */
    static char asrc[] = "ANSI_K=hello\0ANSI_2=world\0\0";
    st = pCreateEnvEx(asrc, &env, 0x01);
    CHECK(st == 0 && env != NULL, "CreateEnvEx TRANSLATE ANSI st=%#lx", (unsigned long)st);
    if (env) {
        UNICODE_STRING_T k, v; WCHAR vbuf[64] = { 0 };
        init_ustr(&k, L"ANSI_K"); v.Length = 0; v.MaximumLength = sizeof(vbuf); v.Buffer = vbuf;
        CHECK(pQueryEnvU((const WCHAR *)env, &k, &v) == 0 && v.Length == 10 && memcmp(vbuf, L"hello", 10) == 0,
              "CreateEnvEx ANSI query ANSI_K");
        pDestroyEnv(env); env = NULL;
    }
    /* Translate OEM src_env: flag 0x02 alone -> STATUS_INVALID_PARAMETER_3 (0xC00000F1, Win11 26100 S142-RP-06);
     * flag 0x03 (TRANSLATE | FROM_OEM) succeeds; unknown flag 0x08 -> 0xC00000F1 */
    static char osrc[] = "OEM_K=42\0\0";
    CHECK(pCreateEnvEx(osrc, &env, 0x02) == (NTSTATUS)0xC00000F1u, "CreateEnvEx FROM_OEM alone -> C00000F1");
    CHECK(pCreateEnvEx(NULL, &env, 0x02) == (NTSTATUS)0xC00000F1u, "CreateEnvEx NULL+0x02 -> C00000F1");
    CHECK(pCreateEnvEx(osrc, &env, 0x08) == (NTSTATUS)0xC00000F1u, "CreateEnvEx unknown flag -> C00000F1");
    st = pCreateEnvEx(osrc, &env, 0x03);
    CHECK(st == 0 && env != NULL, "CreateEnvEx TRANSLATE|FROM_OEM st=%#lx", (unsigned long)st);
    if (env) {
        UNICODE_STRING_T k, v; WCHAR vbuf[64] = { 0 };
        init_ustr(&k, L"OEM_K"); v.Length = 0; v.MaximumLength = sizeof(vbuf); v.Buffer = vbuf;
        CHECK(pQueryEnvU((const WCHAR *)env, &k, &v) == 0 && v.Length == 4 && memcmp(vbuf, L"42", 4) == 0,
              "CreateEnvEx OEM query OEM_K");
        pDestroyEnv(env); env = NULL;
    }
    /* Clone current process env when src_env == NULL and flags == 0 */
    SetEnvironmentVariableW(L"TT_W10_CLONE_VAR", L"PRESENT");
    st = pCreateEnvEx(NULL, &env, 0);
    CHECK(st == 0 && env != NULL, "CreateEnvEx clone current st=%#lx", (unsigned long)st);
    if (env) {
        UNICODE_STRING_T k, v; WCHAR vbuf[64] = { 0 };
        init_ustr(&k, L"TT_W10_CLONE_VAR"); v.Length = 0; v.MaximumLength = sizeof(vbuf); v.Buffer = vbuf;
        CHECK(pQueryEnvU((const WCHAR *)env, &k, &v) == 0 && v.Length == 14 && memcmp(vbuf, L"PRESENT", 14) == 0,
              "CreateEnvEx clone current query");
        pDestroyEnv(env); env = NULL;
    }
    SetEnvironmentVariableW(L"TT_W10_CLONE_VAR", NULL);

    /* 3c. RtlGetSystemGlobalData (live KUSER_SHARED_DATA) */
    ULONGLONG rng_ver = 0, itime = 0;
    ULONG major = 0, minor = 99, console_id = 0;
    USHORT img_lo = 0, cyc = 0;
    WCHAR sysroot[260] = { 0 };
    WCHAR sysdrive = 0;
    CHECK(pGetSysGlob(1 /* RngSeedVersion */, &rng_ver, sizeof(rng_ver)) == 0 && rng_ver >= 1,
          "GlobalDataIdRngSeedVersion=%llu", (unsigned long long)rng_ver);
    CHECK(pGetSysGlob(2 /* InterruptTime */, &itime, sizeof(itime)) == 0 && itime > 0,
          "GlobalDataIdInterruptTime=%llu", (unsigned long long)itime);
    CHECK(pGetSysGlob(4 /* ImageNumberLow */, &img_lo, sizeof(img_lo)) == 0 && img_lo == 0x8664,
          "GlobalDataIdImageNumberLow=%#x", img_lo);
    CHECK(pGetSysGlob(7 /* NtMajorVersion */, &major, sizeof(major)) == 0 && major == 10,
          "GlobalDataIdNtMajorVersion=%lu", major);
    CHECK(pGetSysGlob(8 /* NtMinorVersion */, &minor, sizeof(minor)) == 0 && minor == 0,
          "GlobalDataIdNtMinorVersion=%lu", minor);
    CHECK(pGetSysGlob(11 /* CyclesPerYield */, &cyc, sizeof(cyc)) == 0 && cyc == 1,
          "GlobalDataIdCyclesPerYield=%u", cyc);
    CHECK(pGetSysGlob(15 /* NtSystemRootDrive/Root */, &sysdrive, sizeof(sysdrive)) == 0 && sysdrive == L'C',
          "GlobalDataIdNtSystemRootDrive=%c", (char)sysdrive);
    CHECK(pGetSysGlob(15, sysroot, sizeof(sysroot)) == 0 && wcsncmp(sysroot, L"C:\\Windows", 10) == 0,
          "GlobalDataIdNtSystemRoot");
    CHECK(pGetSysGlob(19 /* ConsoleSessionId */, &console_id, sizeof(console_id)) == 0 && console_id == 1,
          "GlobalDataIdConsoleSessionId=%lu", console_id);
    CHECK(pGetSysGlob(0, &major, sizeof(major)) == (NTSTATUS)0xC000000Du, "GlobalDataIdUnknown rejected");
    CHECK(pGetSysGlob(99, &major, sizeof(major)) == (NTSTATUS)0xC000000Du, "GlobalDataId 99 rejected");
    CHECK(pGetSysGlob(7, &major, 0) == (NTSTATUS)0xC0000206u, "GlobalDataIdNtMajorVersion size 0 -> INVALID_BUFFER_SIZE");
    CHECK(pGetSysGlob(7, &major, 1) == (NTSTATUS)0xC0000206u, "GlobalDataIdNtMajorVersion short buf -> INVALID_BUFFER_SIZE");
    CHECK(pGetSysGlob(13, sysroot, sizeof(sysroot)) == (NTSTATUS)0xC0000206u, "GlobalDataId 13 wrong size -> INVALID_BUFFER_SIZE");
    CHECK(pGetSysGlob(16, &major, 4) == (NTSTATUS)0xC0000206u, "GlobalDataId 16 wrong size -> INVALID_BUFFER_SIZE");

    /* 3d. RtlIsPartialPlaceholderFileInfo */
    BYTE finfo[128];
    BOOLEAN is_p = FALSE;
    memset(finfo, 0, sizeof(finfo));
    *(DWORD *)(finfo + 32) = 0x00400000u; /* FileBasicInformation (4) FileAttributes = RECALL_ON_DATA_ACCESS */
    CHECK(pIsPartialInfo(finfo, 4, &is_p) == 0 && is_p == TRUE, "PartialPlaceholder FileBasicInfo recall -> TRUE");
    *(DWORD *)(finfo + 32) = FILE_ATTRIBUTE_NORMAL;
    CHECK(pIsPartialInfo(finfo, 4, &is_p) == 0 && is_p == FALSE, "PartialPlaceholder FileBasicInfo normal -> FALSE");

    memset(finfo, 0, sizeof(finfo));
    *(DWORD *)(finfo + 0) = 0x00040000u; /* FileAttributeTagInformation (35) RECALL_ON_OPEN */
    CHECK(pIsPartialInfo(finfo, 35, &is_p) == 0 && is_p == TRUE, "PartialPlaceholder FileAttributeTagInfo -> TRUE");

    memset(finfo, 0, sizeof(finfo));
    *(DWORD *)(finfo + 56) = 0x00400000u; /* FileBothDirectoryInformation (3) */
    CHECK(pIsPartialInfo(finfo, 3, &is_p) == 0 && is_p == TRUE, "PartialPlaceholder FileBothDirInfo -> TRUE");

    memset(finfo, 0, sizeof(finfo));
    *(DWORD *)(finfo + 48) = 0x00400000u; /* FileNetworkOpenInformation (34) */
    CHECK(pIsPartialInfo(finfo, 34, &is_p) == 0 && is_p == TRUE, "PartialPlaceholder FileNetworkOpenInfo -> TRUE");

    CHECK(pIsPartialInfo(finfo, 0, &is_p) == (NTSTATUS)0xC00000BBu, "PartialPlaceholder cls=0 -> NOT_SUPPORTED");
    CHECK(pIsPartialInfo(finfo, 999, &is_p) == (NTSTATUS)0xC0000003u, "PartialPlaceholder out-of-range cls -> INVALID_INFO_CLASS");
    CHECK(pIsPartialInfo(NULL, 4, &is_p) == (NTSTATUS)0xC000000Du, "PartialPlaceholder NULL info");
}

/* ===================================================================== 4. D3DKMT */
typedef struct { UINT hAdapter; LUID AdapterLuid; UINT NumOfSources; BOOL bPresentMoveRegionsPreferred; } KMT_ADAPTERINFO_T;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO_T *pAdapters; } KMT_ENUMADAPTERS2_T;
typedef struct { union { UINT hAdapter; void *pAdapter; }; UINT Flags; UINT hDevice; void *pCommandBuffer; UINT CommandBufferSize; void *pAllocationList; UINT AllocationListSize; void *pPatchLocationList; UINT PatchLocationListSize; } KMT_CREATEDEVICE_T;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE_T;
typedef struct { UINT hDevice; UINT NodeOrdinal; UINT EngineAffinity; UINT Flags; void *pPrivateDriverData; UINT PrivateDriverDataSize; UINT ClientHint; UINT hContext; void *pCommandBuffer; UINT CommandBufferSize; void *pAllocationList; UINT AllocationListSize; void *pPatchLocationList; UINT PatchLocationListSize; UINT64 CommandBufferOffset; } KMT_CREATECONTEXT_T;
typedef struct { UINT hContext; } KMT_DESTROYCONTEXT_T;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER_T;
typedef struct { UINT hAdapter; UINT Type; void *pPrivateDriverData; UINT PrivateDriverDataSize; } KMT_QAI_T;
typedef struct { UINT Width; UINT Height; UINT Format; UINT IntegerRefreshRate; UINT RefreshRateNum; UINT RefreshRateDen; UINT ScanLineOrdering; UINT DisplayOrientation; UINT DisplayFixedOutput; UINT Flags; } KMT_DISPMODE_T;
typedef struct { UINT hAdapter; UINT VidPnSourceId; KMT_DISPMODE_T *pModeList; UINT ModeCount; } KMT_GETDISPMODELIST_T;
typedef struct { UINT VidPnSourceId; KMT_DISPMODE_T DisplayMode; } KMT_CURDISPMODE_T;
typedef struct { UINT32 NodeOrdinal; UINT32 PhysicalAdapterIndex; UINT64 Frequency; UINT64 MaxFrequency; UINT64 MaxFrequencyOC; UINT32 Voltage; UINT32 VoltageMax; UINT32 VoltageMaxOC; UINT32 _pad; UINT64 MaxTransitionLatency; } KMT_NODEPERF_T;
typedef struct { UINT32 PhysicalAdapterIndex; UINT32 _pad0; UINT64 MemoryFrequency; UINT64 MaxMemoryFrequency; UINT64 MaxMemoryFrequencyOC; UINT64 MemoryBandwidth; UINT64 PCIEBandwidth; UINT32 FanRPM; UINT32 Power; UINT32 Temperature; BYTE PowerStateOverride; BYTE _pad1[3]; } KMT_ADAPTERPERF_T;
typedef struct { UINT32 PhysicalAdapterIndex; UINT32 _pad0; UINT64 MaxMemoryBandwidth; UINT64 MaxPCIEBandwidth; UINT32 MaxFanRPM; UINT32 TemperatureMax; UINT32 TemperatureWarning; UINT32 _pad1; } KMT_ADAPTERPERFCAPS_T;
typedef struct { UINT32 PhysicalAdapterIndex; WCHAR BiosVersion[32]; WCHAR GpuArchitecture[32]; } KMT_GPUVER_T;
typedef struct { UINT hDevice; UINT hResource; const UINT *phAllocationList; UINT AllocationCount; UINT *pResidencyStatus; } KMT_QUERYRESIDENCY_T;
typedef struct { UINT NumSamples; UINT NumQualityLevels; UINT Reserved; } KMT_MSMETHOD_T;
typedef struct { UINT hAdapter; UINT VidPnSourceId; UINT Width; UINT Height; UINT Format; KMT_MSMETHOD_T *pMethodList; UINT MethodCount; } KMT_GETMSLIST_T;
typedef struct { UINT hAdapter; UINT hDevice; UINT VidPnSourceId; HANDLE *phEvent; } KMT_DWMVBLANK_T;
typedef struct { LUID AdapterLuid; void *pBuffer; ULONGLONG BufferCount; } KMT_ENUMPROCS_T;
typedef struct { LUID AdapterLuid; UINT Flags; HANDLE *pProcessList; UINT ProcessCount; } KMT_GETPROCLIST_T;
typedef struct {
    UINT Type;
    UINT Flags;
    union {
        struct { BOOL InitialState; } SynchronizationMutex;
        struct { UINT MaxCount; UINT InitialCount; } Semaphore;
        struct { UINT64 FenceValue; } Fence;
        struct { HANDLE Event; } CPUNotification;
        struct { UINT64 InitialFenceValue; void *FenceValueCPUVirtualAddress; UINT64 FenceValueGPUVirtualAddress; UINT EngineAffinity; } MonitoredFence;
        UINT64 Reserved[8];
    };
    UINT SharedHandle;
} KMT_SYNCINFO2_T;
typedef struct { UINT hDevice; KMT_SYNCINFO2_T Info; UINT hSyncObject; } KMT_CREATESYNC2_T;
typedef struct { UINT hSyncObject; } KMT_DESTROYSYNC_T;
typedef struct { UINT hContext; UINT ObjectCount; UINT ObjectHandleArray[32]; UINT Flags; } KMT_SIG1_T;
typedef struct { UINT hContext; UINT ObjectCount; UINT ObjectHandleArray[32]; UINT Flags; UINT BroadcastContextCount; UINT BroadcastContext[64]; union { UINT64 FenceValue; HANDLE CpuEventHandle; UINT64 Reserved[8]; }; } KMT_SIG2_T;
typedef struct { UINT hContext; UINT ObjectCount; UINT ObjectHandleArray[32]; } KMT_WAIT1_T;
typedef struct { UINT hContext; UINT ObjectCount; UINT ObjectHandleArray[32]; union { struct { UINT64 FenceValue; } Fence; UINT64 Reserved[8]; }; } KMT_WAIT2_T;

typedef NTSTATUS (WINAPI *kmt_fn)(void *);
typedef struct { kmt_fn pSig2; UINT hContext; UINT hSync; UINT64 target; } KMT_SIG_THREAD_T;
static DWORD WINAPI kmt_delayed_signal_thread(LPVOID arg)
{
    KMT_SIG_THREAD_T *a = (KMT_SIG_THREAD_T *)arg;
    Sleep(20);
    KMT_SIG2_T s2 = { 0 };
    s2.hContext = a->hContext; s2.ObjectCount = 1; s2.ObjectHandleArray[0] = a->hSync; s2.FenceValue = a->target;
    a->pSig2(&s2);
    return 0;
}

static void test_d3dkmt(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    kmt_fn pEnum2 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTEnumAdapters2");
    kmt_fn pCloseAd = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    kmt_fn pCreateDev = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateDevice");
    kmt_fn pDestroyDev = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    kmt_fn pCreateCtx = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateContext");
    kmt_fn pDestroyCtx = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroyContext");
    kmt_fn pQAI = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTQueryAdapterInfo");
    kmt_fn pGetModes = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTGetDisplayModeList");
    kmt_fn pCreateSync2 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
    kmt_fn pDestroySync = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    kmt_fn pSig1 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTSignalSynchronizationObject");
    kmt_fn pSig2 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTSignalSynchronizationObject2");
    kmt_fn pWait1 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObject");
    kmt_fn pWait2 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObject2");
    kmt_fn pResidency = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTQueryAllocationResidency");
    kmt_fn pMsList = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTGetMultisampleMethodList");
    kmt_fn pVblank = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTGetDWMVerticalBlankEvent");
    kmt_fn pEnumProcs = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTEnumProcesses");
    kmt_fn pGetProcList = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTGetProcessList");

    CHECK(pEnum2 && pQAI && pGetModes && pCreateSync2 && pSig1 && pSig2 && pWait1 && pWait2 &&
          pResidency && pMsList && pVblank && pEnumProcs && pGetProcList, "D3DKMT exports");
    if (!pEnum2 || !pQAI || !pGetModes) return;

    KMT_ADAPTERINFO_T ads[16];
    KMT_ENUMADAPTERS2_T ea = { 16, ads };
    NTSTATUS st = pEnum2(&ea);
    CHECK(st == 0 && ea.NumAdapters >= 1, "D3DKMTEnumAdapters2 st=%#lx n=%lu", (unsigned long)st, ea.NumAdapters);
    if (st != 0 || ea.NumAdapters < 1) return;

    UINT hAdapter = ads[0].hAdapter;
    LUID luid = ads[0].AdapterLuid;

    /* 4a. D3DKMTGetDisplayModeList */
    KMT_GETDISPMODELIST_T ml = { hAdapter, 0, NULL, 0 };
    st = pGetModes(&ml);
    CHECK(st == 0 && ml.ModeCount >= 1, "GetDisplayModeList count st=%#lx cnt=%u", (unsigned long)st, ml.ModeCount);
    if (st == 0 && ml.ModeCount >= 1) {
        KMT_DISPMODE_T *modes = (KMT_DISPMODE_T *)calloc(ml.ModeCount, sizeof(KMT_DISPMODE_T));
        KMT_GETDISPMODELIST_T ml_small = { hAdapter, 0, modes, 0 };
        CHECK(pGetModes(&ml_small) == (NTSTATUS)0xC0000023u, "GetDisplayModeList too small -> BUFFER_TOO_SMALL");
        ml.pModeList = modes;
        st = pGetModes(&ml);
        CHECK(st == 0 && modes[0].Width > 0 && modes[0].Height > 0 && modes[0].IntegerRefreshRate > 0,
              "GetDisplayModeList fill st=%#lx %ux%u@%u", (unsigned long)st,
              modes[0].Width, modes[0].Height, modes[0].IntegerRefreshRate);
        free(modes);
    }

    /* 4b. D3DKMTQueryAdapterInfo: 9, 10, 45, 46, 61, 62, 63, 64, 68 */
    KMT_CURDISPMODE_T cdm = { 0 };
    KMT_QAI_T qai = { hAdapter, 9, &cdm, sizeof(cdm) };
    st = pQAI(&qai);
    CHECK(st == 0 && cdm.DisplayMode.Width > 0 && cdm.DisplayMode.Height > 0,
          "QAI CURRENTDISPLAYMODE st=%#lx %ux%u", (unsigned long)st, cdm.DisplayMode.Width, cdm.DisplayMode.Height);

    KMT_DISPMODE_T qmodes[4];
    memset(qmodes, 0, sizeof(qmodes));
    qai.Type = 10; qai.pPrivateDriverData = qmodes; qai.PrivateDriverDataSize = sizeof(qmodes);
    st = pQAI(&qai);
    CHECK(st == 0 && qmodes[0].Width > 0 && qmodes[0].Height > 0,
          "QAI MODELIST st=%#lx %ux%u", (unsigned long)st, qmodes[0].Width, qmodes[0].Height);

    UINT wcaps = 0xDEADBEEF;
    UINT wtypes[3] = { 45, 46, 68 };
    for (int i = 0; i < 3; i++) {
        wcaps = 0xDEADBEEF;
        qai.Type = wtypes[i]; qai.pPrivateDriverData = &wcaps; qai.PrivateDriverDataSize = sizeof(wcaps);
        CHECK(pQAI(&qai) == 0 && wcaps != 0xDEADBEEF, "QAI WDDM caps type=%u", wtypes[i]);
    }

    KMT_NODEPERF_T np = { 0 };
    qai.Type = 61; qai.pPrivateDriverData = &np; qai.PrivateDriverDataSize = sizeof(np);
    st = pQAI(&qai);
    CHECK(st == 0 && np.MaxFrequency > 0, "QAI NODEPERFDATA st=%#lx maxfreq=%llu", (unsigned long)st, (unsigned long long)np.MaxFrequency);

    KMT_ADAPTERPERF_T ap = { 0 };
    qai.Type = 62; qai.pPrivateDriverData = &ap; qai.PrivateDriverDataSize = sizeof(ap);
    st = pQAI(&qai);
    CHECK(st == 0 && ap.MaxMemoryFrequency > 0, "QAI ADAPTERPERFDATA st=%#lx memfreq=%llu", (unsigned long)st, (unsigned long long)ap.MaxMemoryFrequency);

    KMT_ADAPTERPERFCAPS_T apc = { 0 };
    qai.Type = 63; qai.pPrivateDriverData = &apc; qai.PrivateDriverDataSize = sizeof(apc);
    st = pQAI(&qai);
    CHECK(st == 0 && apc.MaxMemoryBandwidth > 0 && apc.TemperatureMax > 0,
          "QAI ADAPTERPERFDATA_CAPS st=%#lx bw=%llu tmax=%u", (unsigned long)st,
          (unsigned long long)apc.MaxMemoryBandwidth, apc.TemperatureMax);

    KMT_GPUVER_T gv = { 0 };
    qai.Type = 64; qai.pPrivateDriverData = &gv; qai.PrivateDriverDataSize = sizeof(gv);
    st = pQAI(&qai);
    CHECK(st == 0 && gv.BiosVersion[0] != 0 && gv.GpuArchitecture[0] != 0,
          "QAI GPUVERSION st=%#lx", (unsigned long)st);

    /* 4c. Device + Context + Sync(1/2) + Residency */
    KMT_CREATEDEVICE_T cd = { 0 }; cd.hAdapter = hAdapter;
    CHECK(pCreateDev(&cd) == 0 && cd.hDevice != 0, "CreateDevice");
    KMT_CREATECONTEXT_T cc = { 0 }; cc.hDevice = cd.hDevice;
    CHECK(pCreateCtx(&cc) == 0 && cc.hContext != 0, "CreateContext");

    KMT_CREATESYNC2_T cs = { 0 };
    cs.hDevice = cd.hDevice;
    cs.Info.Type = 5; /* D3DDDI_MONITORED_FENCE */
    cs.Info.MonitoredFence.InitialFenceValue = 10;
    st = pCreateSync2(&cs);
    CHECK(st == 0 && cs.hSyncObject != 0 && cs.Info.MonitoredFence.FenceValueCPUVirtualAddress != NULL,
          "CreateSync2 monitored fence st=%#lx", (unsigned long)st);
    if (st == 0 && cs.hSyncObject) {
        volatile UINT64 *fv = (volatile UINT64 *)cs.Info.MonitoredFence.FenceValueCPUVirtualAddress;
        CHECK(*fv == 10, "initial fence value=%llu", (unsigned long long)*fv);

        KMT_SIG2_T s2 = { 0 };
        s2.hContext = cc.hContext; s2.ObjectCount = 1; s2.ObjectHandleArray[0] = cs.hSyncObject; s2.FenceValue = 42;
        CHECK(pSig2(&s2) == 0, "SignalSync2");
        CHECK(*fv == 42, "SignalSync2 updated fence to %llu (want 42)", (unsigned long long)*fv);

        KMT_WAIT2_T w2 = { 0 };
        w2.hContext = cc.hContext; w2.ObjectCount = 1; w2.ObjectHandleArray[0] = cs.hSyncObject; w2.Fence.FenceValue = 42;
        CHECK(pWait2(&w2) == 0, "WaitSync2 reached fence");

        /* Review #2: EnqueueCpuEvent with ObjectCount == 0, with ObjectCount == 1 (must not jump fence to cpu_ev), and invalid handle */
        HANDLE cpu_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(cpu_ev != NULL, "CreateEvent for EnqueueCpuEvent");
        if (cpu_ev) {
            KMT_SIG2_T sev = { 0 };
            sev.hContext = cc.hContext; sev.ObjectCount = 0; sev.Flags = 2u /* EnqueueCpuEvent */; sev.CpuEventHandle = cpu_ev;
            CHECK(pSig2(&sev) == 0, "SignalSync2 EnqueueCpuEvent count=0");
            CHECK(WaitForSingleObject(cpu_ev, 500) == WAIT_OBJECT_0, "EnqueueCpuEvent count=0 signaled event");

            ResetEvent(cpu_ev);
            sev.ObjectCount = 1; sev.ObjectHandleArray[0] = cs.hSyncObject;
            CHECK(pSig2(&sev) == 0, "SignalSync2 EnqueueCpuEvent count=1");
            CHECK(*fv == 43, "EnqueueCpuEvent count=1 incremented fence to %llu (want 43, not cpu_ev)", (unsigned long long)*fv);
            CHECK(WaitForSingleObject(cpu_ev, 500) == WAIT_OBJECT_0, "EnqueueCpuEvent count=1 signaled event");

            sev.ObjectCount = 0; sev.CpuEventHandle = (HANDLE)(uintptr_t)-1;
            CHECK(pSig2(&sev) == (NTSTATUS)0xC0000008u, "EnqueueCpuEvent pseudo-handle rejected");
            sev.CpuEventHandle = (HANDLE)(uintptr_t)0x123456;
            CHECK(pSig2(&sev) == (NTSTATUS)0xC0000008u, "EnqueueCpuEvent invalid handle rejected");
            CloseHandle(cpu_ev);
        }

        /* Review #3: WaitSync2 blocking until another thread signals the fence */
        KMT_SIG_THREAD_T st_arg = { pSig2, cc.hContext, cs.hSyncObject, 100 };
        HANDLE th = CreateThread(NULL, 0, kmt_delayed_signal_thread, &st_arg, 0, NULL);
        if (th) {
            w2.Fence.FenceValue = 100;
            CHECK(pWait2(&w2) == 0 && *fv >= 100, "WaitSync2 cross-thread wakeup fv=%llu", (unsigned long long)*fv);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
        }

        /* SignalSync1 / WaitSync1 valid vs bogus handle */
        KMT_SIG1_T s1 = { 0 };
        s1.hContext = cc.hContext; s1.ObjectCount = 1; s1.ObjectHandleArray[0] = cs.hSyncObject;
        CHECK(pSig1(&s1) == 0, "SignalSync1 valid");
        s1.ObjectHandleArray[0] = 0xDEADBEEF;
        CHECK(pSig1(&s1) == (NTSTATUS)0xC000000Du, "SignalSync1 bogus handle rejected");

        KMT_WAIT1_T w1 = { 0 };
        w1.hContext = cc.hContext; w1.ObjectCount = 1; w1.ObjectHandleArray[0] = cs.hSyncObject;
        CHECK(pWait1(&w1) == 0, "WaitSync1 valid");
        w1.ObjectHandleArray[0] = 0xDEADBEEF;
        CHECK(pWait1(&w1) == (NTSTATUS)0xC000000Du, "WaitSync1 bogus handle rejected");

        KMT_DESTROYSYNC_T ds = { cs.hSyncObject };
        pDestroySync(&ds);
    }

    /* 4d. D3DKMTQueryAllocationResidency */
    UINT allocs[2] = { 1, 2 }, res_status[2] = { 0, 0 };
    KMT_QUERYRESIDENCY_T qr = { cd.hDevice, 0, allocs, 2, res_status };
    CHECK(pResidency(&qr) == 0 && res_status[0] == 1 && res_status[1] == 1,
          "QueryAllocationResidency %u,%u", res_status[0], res_status[1]);
    qr.hDevice = 0xDEADBEEF;
    CHECK(pResidency(&qr) == (NTSTATUS)0xC000000Du, "QueryAllocationResidency invalid device rejected");

    /* 4e. D3DKMTGetMultisampleMethodList */
    KMT_GETMSLIST_T msl = { hAdapter, 0, 1920, 1080, 22, NULL, 0 };
    st = pMsList(&msl);
    CHECK(st == 0 && msl.MethodCount >= 1, "GetMultisampleMethodList count st=%#lx cnt=%u", (unsigned long)st, msl.MethodCount);
    if (st == 0 && msl.MethodCount >= 1) {
        KMT_MSMETHOD_T *ms = (KMT_MSMETHOD_T *)calloc(msl.MethodCount, sizeof(KMT_MSMETHOD_T));
        msl.pMethodList = ms;
        CHECK(pMsList(&msl) == 0 && ms[0].NumSamples >= 1, "GetMultisampleMethodList fill samples=%u", ms[0].NumSamples);
        free(ms);
    }

    /* 4f. D3DKMTGetDWMVerticalBlankEvent (Review #1: official WDK D3DKMT_GETVERTICALBLANKEVENT ABI) */
    HANDLE vb_ev = NULL;
    KMT_DWMVBLANK_T vb = { hAdapter, cd.hDevice, 0, &vb_ev };
    st = pVblank(&vb);
    CHECK(st == 0 && vb_ev != NULL, "GetDWMVerticalBlankEvent st=%#lx ev=%p", (unsigned long)st, vb_ev);
    if (vb_ev) {
        CHECK(WaitForSingleObject(vb_ev, 1000) == WAIT_OBJECT_0, "DWMVerticalBlankEvent waitable");
        CloseHandle(vb_ev);
    }
    KMT_DWMVBLANK_T vb_bad = { hAdapter, 0xDEADBEEF, 0, &vb_ev };
    CHECK(pVblank(&vb_bad) == (NTSTATUS)0xC000000Du, "GetDWMVerticalBlankEvent bad hDevice rejected");
    KMT_DWMVBLANK_T vb_null = { hAdapter, cd.hDevice, 0, NULL };
    CHECK(pVblank(&vb_null) == (NTSTATUS)0xC000000Du, "GetDWMVerticalBlankEvent NULL phEvent rejected");

    /* 4g. D3DKMTEnumProcesses & D3DKMTGetProcessList */
    KMT_ENUMPROCS_T ep = { luid, NULL, 0 };
    st = pEnumProcs(&ep);
    CHECK(st == 0 && ep.BufferCount >= 1, "EnumProcesses count st=%#lx cnt=%llu", (unsigned long)st, (unsigned long long)ep.BufferCount);
    if (st == 0 && ep.BufferCount >= 1) {
        ULONG pids[16] = { 0 };
        ep.pBuffer = pids; ep.BufferCount = 16;
        CHECK(pEnumProcs(&ep) == 0 && ep.BufferCount >= 1 && pids[0] == GetCurrentProcessId(),
              "EnumProcesses fill pid=%lu (self=%lu)", pids[0], GetCurrentProcessId());
    }
    KMT_GETPROCLIST_T pl = { luid, 0, NULL, 0 };
    st = pGetProcList(&pl);
    CHECK(st == 0 && pl.ProcessCount >= 1, "GetProcessList count st=%#lx cnt=%u", (unsigned long)st, pl.ProcessCount);
    if (st == 0 && pl.ProcessCount >= 1) {
        HANDLE phs[16] = { 0 };
        pl.pProcessList = phs; pl.ProcessCount = 16;
        st = pGetProcList(&pl);
        CHECK(st == 0 && pl.ProcessCount >= 1 && phs[0] != NULL, "GetProcessList fill st=%#lx cnt=%u", (unsigned long)st, pl.ProcessCount);
        for (UINT i = 0; i < pl.ProcessCount && i < 16; i++) if (phs[i]) CloseHandle(phs[i]);
    }

    KMT_DESTROYCONTEXT_T dc = { cc.hContext }; pDestroyCtx(&dc);
    KMT_DESTROYDEVICE_T dd = { cd.hDevice }; pDestroyDev(&dd);
    for (ULONG i = 0; i < ea.NumAdapters; i++) { KMT_CLOSEADAPTER_T ca = { ads[i].hAdapter }; pCloseAd(&ca); }
}

/* ===================================================================== 5. WIC */
static IStream *make_mem_stream(const void *data, size_t len)
{
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len ? len : 1);
    if (!hg) return NULL;
    if (len && data) {
        void *p = GlobalLock(hg);
        memcpy(p, data, len);
        GlobalUnlock(hg);
    }
    IStream *s = NULL;
    if (FAILED(CreateStreamOnHGlobal(hg, TRUE, &s))) { GlobalFree(hg); return NULL; }
    if (!len) { ULARGE_INTEGER z = { { 0, 0 } }; IStream_SetSize(s, z); }
    return s;
}

static BYTE *stream_to_bytes(IStream *s, size_t *out_len)
{
    STATSTG st = { 0 };
    if (FAILED(IStream_Stat(s, &st, STATFLAG_NONAME))) return NULL;
    size_t n = (size_t)st.cbSize.QuadPart;
    BYTE *b = (BYTE *)malloc(n ? n : 1);
    if (!b) return NULL;
    LARGE_INTEGER z = { { 0, 0 } };
    IStream_Seek(s, z, STREAM_SEEK_SET, NULL);
    ULONG got = 0;
    if (n) IStream_Read(s, b, (ULONG)n, &got);
    *out_len = got;
    return b;
}

/* Minimal guest IWICPersistStream mock to verify WICGetMetadataContentSize & WICSerializeMetadataContent vtable calls */
typedef struct MockPersist {
    const void *lpVtbl;
    LONG refs;
    int got_size_max;
    int got_save_ex;
    DWORD last_opts;
} MockPersist;

static const GUID IID_IWICPersistStream_T = { 0x00675040, 0x6908, 0x45f8, { 0x86, 0xa3, 0x49, 0xc7, 0xdf, 0xd6, 0xd9, 0xad } };

static HRESULT WINAPI mp_QI(MockPersist *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IWICPersistStream_T)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mp_AddRef(MockPersist *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI mp_Release(MockPersist *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI mp_GetClassID(MockPersist *self, CLSID *c) { (void)self; memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI mp_IsDirty(MockPersist *self) { (void)self; return S_FALSE; }
static HRESULT WINAPI mp_Load(MockPersist *self, IStream *s) { (void)self; (void)s; return S_OK; }
static HRESULT WINAPI mp_Save(MockPersist *self, IStream *s, BOOL c) { (void)self; (void)s; (void)c; return S_OK; }
static HRESULT WINAPI mp_GetSizeMax(MockPersist *self, ULARGE_INTEGER *sz) { self->got_size_max++; sz->QuadPart = 123; return S_OK; }
static HRESULT WINAPI mp_LoadEx(MockPersist *self, IStream *s, const GUID *v, DWORD o) { (void)self; (void)s; (void)v; (void)o; return S_OK; }
static HRESULT WINAPI mp_SaveEx(MockPersist *self, IStream *s, DWORD o, BOOL c)
{
    (void)c;
    self->got_save_ex++;
    self->last_opts = o;
    ULONG w = 0;
    return IStream_Write(s, "TESTMETA", 8, &w);
}
static const void *mp_vtbl[10] = {
    (void *)mp_QI, (void *)mp_AddRef, (void *)mp_Release, (void *)mp_GetClassID,
    (void *)mp_IsDirty, (void *)mp_Load, (void *)mp_Save, (void *)mp_GetSizeMax,
    (void *)mp_LoadEx, (void *)mp_SaveEx
};

/* Review #6: hostile IWICColorContext mock returning got > sz */
typedef struct BadColorCtx {
    const void *lpVtbl;
    LONG refs;
} BadColorCtx;
static HRESULT WINAPI bcc_QI(BadColorCtx *s, REFIID iid, void **out) { (void)s; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI bcc_AddRef(BadColorCtx *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI bcc_Release(BadColorCtx *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI bcc_InitFile(BadColorCtx *s, LPCWSTR f) { (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI bcc_InitMem(BadColorCtx *s, const BYTE *b, UINT n) { (void)s; (void)b; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI bcc_InitExif(BadColorCtx *s, UINT c) { (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI bcc_GetType(BadColorCtx *s, WICColorContextType *ty) { (void)s; *ty = WICColorContextProfile; return S_OK; }
static HRESULT WINAPI bcc_GetProfileBytes(BadColorCtx *s, UINT cb, BYTE *buf, UINT *actual)
{
    (void)s;
    if (!buf) { *actual = 16; return S_OK; }
    memset(buf, 0x41, cb);
    *actual = cb + 64; /* hostile: claims more bytes than allocated */
    return S_OK;
}
static HRESULT WINAPI bcc_GetExifColorSpace(BadColorCtx *s, UINT *v) { (void)s; *v = 0; return E_NOTIMPL; }
static const void *bcc_vtbl[9] = {
    (void *)bcc_QI, (void *)bcc_AddRef, (void *)bcc_Release, (void *)bcc_InitFile,
    (void *)bcc_InitMem, (void *)bcc_InitExif, (void *)bcc_GetType, (void *)bcc_GetProfileBytes,
    (void *)bcc_GetExifColorSpace
};

static void test_wic(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HMODULE hwic = LoadLibraryA("windowscodecs.dll");
    typedef HRESULT (WINAPI *pfn_GetMetaSize)(const GUID *, IUnknown *, ULARGE_INTEGER *);
    typedef HRESULT (WINAPI *pfn_MatchMeta)(const GUID *, const GUID *, IStream *, GUID *);
    typedef HRESULT (WINAPI *pfn_SerMeta)(const GUID *, IUnknown *, DWORD, IStream *);
    pfn_GetMetaSize pGetMetaSize = (pfn_GetMetaSize)(void *)GetProcAddress(hwic, "WICGetMetadataContentSize");
    pfn_MatchMeta pMatchMeta = (pfn_MatchMeta)(void *)GetProcAddress(hwic, "WICMatchMetadataContent");
    pfn_SerMeta pSerMeta = (pfn_SerMeta)(void *)GetProcAddress(hwic, "WICSerializeMetadataContent");
    CHECK(pGetMetaSize && pMatchMeta && pSerMeta, "WIC metadata exports");

    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance IWICImagingFactory hr=%#lx", (unsigned long)hr);
    if (!fac) { CoUninitialize(); return; }

    /* 5a. WICGetMetadataContentSize & WICSerializeMetadataContent via IWICPersistStream */
    MockPersist mp = { mp_vtbl, 1, 0, 0, 0 };
    ULARGE_INTEGER msz = { { 0, 0 } };
    hr = pGetMetaSize(&GUID_ContainerFormatJpeg, (IUnknown *)&mp, &msz);
    CHECK(hr == S_OK && msz.QuadPart == 123 && mp.got_size_max == 1,
          "WICGetMetadataContentSize hr=%#lx sz=%llu calls=%d", (unsigned long)hr, (unsigned long long)msz.QuadPart, mp.got_size_max);
    IStream *ms = make_mem_stream(NULL, 0);
    hr = pSerMeta(&GUID_ContainerFormatJpeg, (IUnknown *)&mp, 0x1234, ms);
    size_t ser_len = 0;
    BYTE *ser_bytes = stream_to_bytes(ms, &ser_len);
    CHECK(hr == S_OK && mp.got_save_ex == 1 && mp.last_opts == 0x1234 && ser_len == 8 && memcmp(ser_bytes, "TESTMETA", 8) == 0,
          "WICSerializeMetadataContent hr=%#lx len=%zu", (unsigned long)hr, ser_len);
    free(ser_bytes);
    IStream_Release(ms);

    /* 5b. WICMatchMetadataContent + S141-OPEN-7 CreateQueryWriter rejects container GUID */
    IWICMetadataQueryWriter *bad_qw = (IWICMetadataQueryWriter *)(uintptr_t)0x1;
    hr = IWICImagingFactory_CreateQueryWriter(fac, &GUID_ContainerFormatPng, NULL, &bad_qw);
    CHECK(hr == WINCODEC_ERR_COMPONENTNOTFOUND && bad_qw == NULL,
          "S141-OPEN-7 CreateQueryWriter(ContainerFormatPng) hr=%#lx qw=%p", (unsigned long)hr, bad_qw);
    static const GUID GUID_MetadataFormatApp1_T = { 0x8fd3dfc3, 0xf951, 0x492b, { 0x81, 0x7f, 0x69, 0xc2, 0xe6, 0xd9, 0xa5, 0xb0 } };
    static const BYTE app1_hdr[] = { 'E', 'x', 'i', 'f', 0, 0, 'I', 'I', 42, 0, 8, 0, 0, 0 };
    IStream *es = make_mem_stream(app1_hdr, sizeof(app1_hdr));
    GUID matched = { 0 };
    hr = pMatchMeta(&GUID_ContainerFormatJpeg, NULL, es, &matched);
    CHECK(hr == S_OK && IsEqualGUID(&matched, &GUID_MetadataFormatApp1_T),
          "WICMatchMetadataContent JPEG App1 hr=%#lx", (unsigned long)hr);
    IStream_Release(es);

    static const BYTE junk_hdr[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44 };
    IStream *js = make_mem_stream(junk_hdr, sizeof(junk_hdr));
    hr = pMatchMeta(&GUID_ContainerFormatJpeg, NULL, js, &matched);
    CHECK(hr == WINCODEC_ERR_COMPONENTNOTFOUND, "WICMatchMetadataContent junk hr=%#lx", (unsigned long)hr);
    IStream_Release(js);

    /* Synthetic 144-byte ICC profile with 'acsp' signature */
    BYTE icc[144];
    memset(icc, 0, sizeof(icc));
    icc[3] = 144;
    memcpy(icc + 36, "acsp", 4);
    for (int i = 64; i < 144; i++) icc[i] = (BYTE)(i ^ 0x5A);

    IWICColorContext *cc_in = NULL;
    CHECK(SUCCEEDED(IWICImagingFactory_CreateColorContext(fac, &cc_in)), "CreateColorContext");
    CHECK(SUCCEEDED(IWICColorContext_InitializeFromMemory(cc_in, icc, sizeof(icc))), "ColorContext InitFromMem");

    /* 4x4 BGR24 image (blue=0x10, green=0x80, red=0xE0) and 2x2 thumbnail */
    BYTE px[4 * 4 * 3];
    for (int i = 0; i < 16; i++) { px[i * 3 + 0] = 0x10; px[i * 3 + 1] = 0x80; px[i * 3 + 2] = 0xE0; }
    BYTE tpx[2 * 2 * 3];
    for (int i = 0; i < 4; i++) { tpx[i * 3 + 0] = 0x20; tpx[i * 3 + 1] = 0x90; tpx[i * 3 + 2] = 0xF0; }
    IWICBitmap *thumb_bmp = NULL;
    CHECK(SUCCEEDED(IWICImagingFactory_CreateBitmapFromMemory(fac, 2, 2, &GUID_WICPixelFormat24bppBGR, 6, sizeof(tpx), tpx, &thumb_bmp)), "thumb bmp");

    /* 5c. ICC round-trip for PNG, JPEG, TIFF + Thumbnail round-trip for JPEG, TIFF + FastMetadataEncoder */
    const GUID *fmts[3] = { &GUID_ContainerFormatPng, &GUID_ContainerFormatJpeg, &GUID_ContainerFormatTiff };
    const char *fnames[3] = { "PNG", "JPEG", "TIFF" };
    BYTE *encoded_png = NULL, *encoded_jpeg = NULL;
    size_t encoded_png_len = 0, encoded_jpeg_len = 0;

    for (int fi = 0; fi < 3; fi++) {
        IStream *os = make_mem_stream(NULL, 0);
        IWICBitmapEncoder *enc = NULL;
        IWICBitmapFrameEncode *fe = NULL;
        hr = IWICImagingFactory_CreateEncoder(fac, fmts[fi], NULL, &enc);
        CHECK(SUCCEEDED(hr), "CreateEncoder %s hr=%#lx", fnames[fi], (unsigned long)hr);
        hr = IWICBitmapEncoder_Initialize(enc, os, WICBitmapEncoderNoCache);
        CHECK(SUCCEEDED(hr), "Encoder::Init %s hr=%#lx", fnames[fi], (unsigned long)hr);
        /* Test Encoder::SetColorContexts on PNG, FrameEncode::SetColorContexts on JPEG/TIFF */
        if (fi == 0) {
            hr = IWICBitmapEncoder_SetColorContexts(enc, 1, &cc_in);
            CHECK(SUCCEEDED(hr), "Encoder::SetColorContexts %s hr=%#lx", fnames[fi], (unsigned long)hr);
        }
        hr = IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL);
        CHECK(SUCCEEDED(hr), "CreateNewFrame %s", fnames[fi]);
        hr = IWICBitmapFrameEncode_Initialize(fe, NULL);
        CHECK(SUCCEEDED(hr), "FrameEncode::Init %s", fnames[fi]);
        CHECK(SUCCEEDED(IWICBitmapFrameEncode_SetSize(fe, 4, 4)), "SetSize %s", fnames[fi]);
        WICPixelFormatGUID pf = GUID_WICPixelFormat24bppBGR;
        CHECK(SUCCEEDED(IWICBitmapFrameEncode_SetPixelFormat(fe, &pf)), "SetPixelFormat %s", fnames[fi]);
        if (fi != 0) {
            hr = IWICBitmapFrameEncode_SetColorContexts(fe, 1, &cc_in);
            CHECK(SUCCEEDED(hr), "FrameEncode::SetColorContexts %s hr=%#lx", fnames[fi], (unsigned long)hr);
            if (fi == 1) {
                /* Review #6: hostile ColorContext returning got > sz must be rejected */
                BadColorCtx bcc = { bcc_vtbl, 1 };
                IWICColorContext *bptr = (IWICColorContext *)&bcc;
                CHECK(IWICBitmapFrameEncode_SetColorContexts(fe, 1, &bptr) == WINCODEC_ERR_BADHEADER,
                      "Review #6 hostile ColorContext got > sz rejected");
                /* Restore valid ICC + add string metadata (Review #4) */
                CHECK(SUCCEEDED(IWICBitmapFrameEncode_SetColorContexts(fe, 1, &cc_in)), "restore valid ICC");
                IWICMetadataQueryWriter *fqw = NULL;
                if (SUCCEEDED(IWICBitmapFrameEncode_GetMetadataQueryWriter(fe, &fqw)) && fqw) {
                    PROPVARIANT pv;
                    pv.vt = VT_LPWSTR;
                    pv.pwszVal = (LPWSTR)L"Review4String";
                    (void)IWICMetadataQueryWriter_SetMetadataByName(fqw, L"/app1/ifd/{ushort=270}", &pv);
                    IWICMetadataQueryWriter_Release(fqw);
                }
                /* Test encoder-level SetThumbnail on JPEG */
                hr = IWICBitmapEncoder_SetThumbnail(enc, (IWICBitmapSource *)thumb_bmp);
                CHECK(SUCCEEDED(hr), "Encoder::SetThumbnail JPEG hr=%#lx", (unsigned long)hr);
            } else {
                hr = IWICBitmapFrameEncode_SetThumbnail(fe, (IWICBitmapSource *)thumb_bmp);
                CHECK(SUCCEEDED(hr), "FrameEncode::SetThumbnail %s hr=%#lx", fnames[fi], (unsigned long)hr);
            }
        }
        CHECK(SUCCEEDED(IWICBitmapFrameEncode_WritePixels(fe, 4, 12, sizeof(px), px)), "WritePixels %s", fnames[fi]);
        CHECK(SUCCEEDED(IWICBitmapFrameEncode_Commit(fe)), "FrameEncode::Commit %s", fnames[fi]);
        CHECK(SUCCEEDED(IWICBitmapEncoder_Commit(enc)), "Encoder::Commit %s", fnames[fi]);
        IWICBitmapFrameEncode_Release(fe);
        IWICBitmapEncoder_Release(enc);

        size_t elen = 0;
        BYTE *ebytes = stream_to_bytes(os, &elen);
        IStream_Release(os);
        CHECK(ebytes && elen > 16, "encoded %s len=%zu", fnames[fi], elen);

        if (fi == 0) { encoded_png = (BYTE *)malloc(elen); memcpy(encoded_png, ebytes, elen); encoded_png_len = elen; }
        if (fi == 1) { encoded_jpeg = (BYTE *)malloc(elen); memcpy(encoded_jpeg, ebytes, elen); encoded_jpeg_len = elen; }

        /* Decode and verify ICC (both Decoder::GetColorContexts and Frame::GetColorContexts) */
        IStream *is = make_mem_stream(ebytes, elen);
        IWICBitmapDecoder *dec = NULL;
        hr = IWICImagingFactory_CreateDecoderFromStream(fac, is, NULL, 0, &dec);
        CHECK(SUCCEEDED(hr) && dec, "CreateDecoderFromStream %s hr=%#lx", fnames[fi], (unsigned long)hr);
        if (dec) {
            UINT cnt = 0;
            IWICColorContext *cc_out = NULL;
            IWICImagingFactory_CreateColorContext(fac, &cc_out);
            hr = IWICBitmapDecoder_GetColorContexts(dec, 1, &cc_out, &cnt);
            CHECK(hr == S_OK && cnt == 1, "Decoder::GetColorContexts %s hr=%#lx cnt=%u", fnames[fi], (unsigned long)hr, cnt);
            if (hr == S_OK && cnt == 1) {
                BYTE got_icc[256] = { 0 }; UINT got_sz = 0;
                hr = IWICColorContext_GetProfileBytes(cc_out, sizeof(got_icc), got_icc, &got_sz);
                CHECK(hr == S_OK && got_sz == sizeof(icc) && memcmp(got_icc, icc, sizeof(icc)) == 0,
                      "Decoder ICC match %s sz=%u", fnames[fi], got_sz);
            }
            IWICColorContext_Release(cc_out);

            IWICBitmapFrameDecode *fr = NULL;
            hr = IWICBitmapDecoder_GetFrame(dec, 0, &fr);
            CHECK(SUCCEEDED(hr) && fr, "GetFrame %s", fnames[fi]);
            if (fr) {
                cnt = 0;
                IWICImagingFactory_CreateColorContext(fac, &cc_out);
                hr = IWICBitmapFrameDecode_GetColorContexts(fr, 1, &cc_out, &cnt);
                CHECK(hr == S_OK && cnt == 1, "Frame::GetColorContexts %s hr=%#lx cnt=%u", fnames[fi], (unsigned long)hr, cnt);
                if (hr == S_OK && cnt == 1) {
                    BYTE got_icc[256] = { 0 }; UINT got_sz = 0;
                    hr = IWICColorContext_GetProfileBytes(cc_out, sizeof(got_icc), got_icc, &got_sz);
                    CHECK(hr == S_OK && got_sz == sizeof(icc) && memcmp(got_icc, icc, sizeof(icc)) == 0,
                          "Frame ICC match %s sz=%u", fnames[fi], got_sz);
                }
                IWICColorContext_Release(cc_out);

                if (fi != 0) {
                    IWICBitmapSource *th = NULL;
                    hr = IWICBitmapFrameDecode_GetThumbnail(fr, &th);
                    CHECK(hr == S_OK && th != NULL, "Frame::GetThumbnail %s hr=%#lx", fnames[fi], (unsigned long)hr);
                    if (th) {
                        UINT tw = 0, thh = 0;
                        IWICBitmapSource_GetSize(th, &tw, &thh);
                        CHECK(tw == 2 && thh == 2, "Thumbnail %s size=%ux%u", fnames[fi], tw, thh);
                        IWICBitmapSource_Release(th);
                    }
                    /* Review #5: Decoder::GetThumbnail + NULL rejection */
                    CHECK(IWICBitmapDecoder_GetThumbnail(dec, NULL) == E_INVALIDARG, "Decoder::GetThumbnail NULL");
                    th = NULL;
                    hr = IWICBitmapDecoder_GetThumbnail(dec, &th);
                    CHECK(hr == S_OK && th != NULL, "Decoder::GetThumbnail %s hr=%#lx", fnames[fi], (unsigned long)hr);
                    if (th) IWICBitmapSource_Release(th);
                }

                /* CreateFastMetadataEncoderFromFrameDecode (Review #4: string metadata unchanged -> S_OK, modified -> error) */
                IWICFastMetadataEncoder *fme = NULL;
                hr = IWICImagingFactory_CreateFastMetadataEncoderFromFrameDecode(fac, fr, &fme);
                CHECK(hr == S_OK && fme != NULL, "CreateFastMetadataEncoderFromFrameDecode %s hr=%#lx", fnames[fi], (unsigned long)hr);
                if (fme) {
                    IWICMetadataQueryWriter *qw = NULL;
                    hr = IWICFastMetadataEncoder_GetMetadataQueryWriter(fme, &qw);
                    CHECK(hr == S_OK && qw != NULL, "FastMeta::GetMetadataQueryWriter %s hr=%#lx", fnames[fi], (unsigned long)hr);
                    hr = IWICFastMetadataEncoder_Commit(fme);
                    CHECK(hr == S_OK, "FastMeta::Commit unmodified %s hr=%#lx", fnames[fi], (unsigned long)hr);
                    if (qw) {
                        PROPVARIANT pv;
                        pv.vt = VT_LPWSTR;
                        pv.pwszVal = (LPWSTR)L"ChangedValue";
                        if (SUCCEEDED(IWICMetadataQueryWriter_SetMetadataByName(qw, L"/app1/ifd/{ushort=270}", &pv))) {
                            hr = IWICFastMetadataEncoder_Commit(fme);
                            CHECK(FAILED(hr), "FastMeta::Commit modified %s fails hr=%#lx", fnames[fi], (unsigned long)hr);
                        }
                        IWICMetadataQueryWriter_Release(qw);
                    }
                    IWICFastMetadataEncoder_Release(fme);
                }
                IWICBitmapFrameDecode_Release(fr);
            }
            IWICBitmapDecoder_Release(dec);
        }
        IStream_Release(is);
        free(ebytes);
    }

    /* 5d. BMP BI_PNG (5) and BI_JPEG (4) decoding */
    for (int mode = 0; mode < 2; mode++) {
        const BYTE *payload = mode == 0 ? encoded_png : encoded_jpeg;
        size_t plen = mode == 0 ? encoded_png_len : encoded_jpeg_len;
        if (!payload || !plen) continue;
        size_t total = 14 + 40 + plen;
        BYTE *bmp = (BYTE *)calloc(1, total);
        bmp[0] = 'B'; bmp[1] = 'M';
        *(uint32_t *)(bmp + 2) = (uint32_t)total;
        *(uint32_t *)(bmp + 10) = 54;
        *(uint32_t *)(bmp + 14) = 40;
        *(int32_t *)(bmp + 18) = 4;
        *(int32_t *)(bmp + 22) = 4;
        *(uint16_t *)(bmp + 26) = 1;
        *(uint16_t *)(bmp + 28) = 0;
        *(uint32_t *)(bmp + 30) = mode == 0 ? 5u /* BI_PNG */ : 4u /* BI_JPEG */;
        *(uint32_t *)(bmp + 34) = (uint32_t)plen;
        memcpy(bmp + 54, payload, plen);

        IStream *bs = make_mem_stream(bmp, total);
        IWICBitmapDecoder *dec = NULL;
        hr = IWICImagingFactory_CreateDecoderFromStream(fac, bs, NULL, 0, &dec);
        CHECK(hr == S_OK && dec != NULL, "BMP BI_%s decode hr=%#lx", mode == 0 ? "PNG" : "JPEG", (unsigned long)hr);
        if (dec) {
            IWICBitmapFrameDecode *fr = NULL;
            hr = IWICBitmapDecoder_GetFrame(dec, 0, &fr);
            CHECK(hr == S_OK && fr != NULL, "BMP BI_%s GetFrame", mode == 0 ? "PNG" : "JPEG");
            if (fr) {
                UINT bw = 0, bh = 0;
                IWICBitmapFrameDecode_GetSize(fr, &bw, &bh);
                CHECK(bw == 4 && bh == 4, "BMP BI_%s size=%ux%u", mode == 0 ? "PNG" : "JPEG", bw, bh);
                IWICFormatConverter *conv = NULL;
                IWICImagingFactory_CreateFormatConverter(fac, &conv);
                hr = IWICFormatConverter_Initialize(conv, (IWICBitmapSource *)fr, &GUID_WICPixelFormat24bppBGR,
                                                    WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom);
                BYTE out_px[4 * 4 * 3] = { 0 };
                CHECK(SUCCEEDED(hr) && SUCCEEDED(IWICFormatConverter_CopyPixels(conv, NULL, 12, sizeof(out_px), out_px)),
                      "BMP BI_%s CopyPixels", mode == 0 ? "PNG" : "JPEG");
                /* Red channel (index 2) ~0xE0, Blue (index 0) ~0x10 */
                CHECK(out_px[2] > 0xB0 && out_px[0] < 0x40, "BMP BI_%s pixel B=%#x G=%#x R=%#x",
                      mode == 0 ? "PNG" : "JPEG", out_px[0], out_px[1], out_px[2]);
                IWICFormatConverter_Release(conv);
                IWICBitmapFrameDecode_Release(fr);
            }
            IWICBitmapDecoder_Release(dec);
        }
        IStream_Release(bs);
        free(bmp);
    }

    free(encoded_png);
    free(encoded_jpeg);
    IWICBitmap_Release(thumb_bmp);
    IWICColorContext_Release(cc_in);
    IWICImagingFactory_Release(fac);
    CoUninitialize();
}

/* ===================================================================== 6. GDI+ Encoder Parameters */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GP_IN_T;
typedef struct { GUID Guid; ULONG NumberOfValues; ULONG Type; void *Value; } GP_ENCPARAM_T;
typedef struct { UINT Count; GP_ENCPARAM_T Parameter[1]; } GP_ENCPARAMS_T;

static void test_gdiplus_encoder_params(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    typedef int (WINAPI *pfn_Startup)(ULONG_PTR *, const GP_IN_T *, void *);
    typedef void (WINAPI *pfn_Shutdown)(ULONG_PTR);
    typedef int (WINAPI *pfn_CreateBmp)(INT, INT, INT, INT, BYTE *, void **);
    typedef int (WINAPI *pfn_DisposeImg)(void *);
    typedef int (WINAPI *pfn_GetSize)(void *, const GUID *, UINT *);
    typedef int (WINAPI *pfn_GetList)(void *, const GUID *, UINT, GP_ENCPARAMS_T *);
    typedef int (WINAPI *pfn_StreamOnFile)(const WCHAR *, UINT, void **);

    pfn_Startup pStart = (pfn_Startup)(void *)GetProcAddress(gp, "GdiplusStartup");
    pfn_Shutdown pStop = (pfn_Shutdown)(void *)GetProcAddress(gp, "GdiplusShutdown");
    pfn_CreateBmp pCreate = (pfn_CreateBmp)(void *)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    pfn_DisposeImg pDispose = (pfn_DisposeImg)(void *)GetProcAddress(gp, "GdipDisposeImage");
    pfn_GetSize pGetSize = (pfn_GetSize)(void *)GetProcAddress(gp, "GdipGetEncoderParameterListSize");
    pfn_GetList pGetList = (pfn_GetList)(void *)GetProcAddress(gp, "GdipGetEncoderParameterList");
    pfn_StreamOnFile pStrmFile = (pfn_StreamOnFile)(void *)GetProcAddress(gp, "GdipCreateStreamOnFile");

    CHECK(pStart && pStop && pCreate && pDispose && pGetSize && pGetList && pStrmFile, "gdiplus exports");
    if (!pStart || !pGetSize || !pGetList) return;

    ULONG_PTR tok = 0;
    GP_IN_T in = { 1, NULL, FALSE, FALSE };
    CHECK(pStart(&tok, &in, NULL) == 0, "GdiplusStartup");
    void *bmp = NULL;
    CHECK(pCreate(2, 2, 0, 0x26200A /* 32bppARGB */, NULL, &bmp) == 0 && bmp != NULL, "GdipCreateBitmapFromScan0");

    static const GUID CLSID_TIFF = { 0x557cf405, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
    static const GUID CLSID_JPEG = { 0x557cf401, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
    static const GUID CLSID_PNG  = { 0x557cf406, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
    static const GUID CLSID_BMP  = { 0x557cf400, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
    static const GUID CLSID_GIF  = { 0x557cf402, 0x1a04, 0x11d3, { 0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e } };
    static const GUID G_COMP     = { 0xe09d739d, 0xccd4, 0x44ee, { 0x8e, 0xba, 0x3f, 0xbf, 0x8b, 0xe4, 0xfc, 0x58 } };
    static const GUID G_DEPTH    = { 0x66087055, 0xad66, 0x4c7c, { 0x9a, 0x18, 0x38, 0xa2, 0x31, 0x0b, 0x83, 0x37 } };
    static const GUID G_SAVEFLAG = { 0x292266fc, 0xac40, 0x47bf, { 0x8c, 0xfc, 0xa8, 0x5b, 0x89, 0xa6, 0x55, 0xde } };
    static const GUID G_ITEMS    = { 0x63875e13, 0x1f1d, 0x45ab, { 0x91, 0x95, 0xa2, 0x9b, 0x60, 0x66, 0xa6, 0x50 } };

    /* Exact Win11 26100 sizes (S142-RP-05) on both x64 and x86 */
    UINT sz = 0;
    int st = pGetSize(bmp, &CLSID_TIFF, &sz);
    CHECK(st == 0 && sz == (sizeof(void *) == 8 ? 184u : 164u), "TIFF GetEncoderParameterListSize st=%d sz=%u", st, sz);
    if (st == 0 && sz) {
        GP_ENCPARAMS_T *ep = (GP_ENCPARAMS_T *)calloc(1, sz);
        CHECK(pGetList(bmp, &CLSID_TIFF, sz - 1, ep) == 2 /* InvalidParameter */, "TIFF short buf rejected");
        st = pGetList(bmp, &CLSID_TIFF, sz, ep);
        CHECK(st == 0 && ep->Count == 4, "TIFF GetEncoderParameterList st=%d cnt=%u", st, ep->Count);
        if (st == 0 && ep->Count == 4) {
            CHECK(IsEqualGUID(&ep->Parameter[0].Guid, &G_COMP) && ep->Parameter[0].NumberOfValues == 5 && ep->Parameter[0].Type == 4,
                  "TIFF param[0] Compression");
            CHECK(IsEqualGUID(&ep->Parameter[1].Guid, &G_DEPTH) && ep->Parameter[1].NumberOfValues == 5 && ep->Parameter[1].Type == 4,
                  "TIFF param[1] ColorDepth");
            CHECK(IsEqualGUID(&ep->Parameter[2].Guid, &G_SAVEFLAG) && ep->Parameter[2].NumberOfValues == 2 && ep->Parameter[2].Type == 4,
                  "TIFF param[2] SaveFlag");
            CHECK(IsEqualGUID(&ep->Parameter[3].Guid, &G_ITEMS) && ep->Parameter[3].NumberOfValues == 0 && ep->Parameter[3].Type == 9,
                  "TIFF param[3] ImageItems");
            ULONG *cvals = (ULONG *)ep->Parameter[0].Value;
            ULONG *dvals = (ULONG *)ep->Parameter[1].Value;
            ULONG *svals = (ULONG *)ep->Parameter[2].Value;
            CHECK(cvals && cvals[0] == 2 && cvals[4] == 6, "TIFF Compression values");
            CHECK(dvals && dvals[0] == 1 && dvals[4] == 32, "TIFF ColorDepth values");
            CHECK(svals && svals[0] == 18 && svals[1] == 20, "TIFF SaveFlag values");
        }
        free(ep);
    }

    /* GIF: Win11 26100 c=2, 80B x64 / 64B x86 */
    sz = 0;
    st = pGetSize(bmp, &CLSID_GIF, &sz);
    CHECK(st == 0 && sz == (sizeof(void *) == 8 ? 80u : 64u), "GIF GetEncoderParameterListSize st=%d sz=%u", st, sz);
    if (st == 0 && sz) {
        GP_ENCPARAMS_T *ep = (GP_ENCPARAMS_T *)calloc(1, sz);
        st = pGetList(bmp, &CLSID_GIF, sz, ep);
        CHECK(st == 0 && ep->Count == 2 && IsEqualGUID(&ep->Parameter[0].Guid, &G_SAVEFLAG) &&
              IsEqualGUID(&ep->Parameter[1].Guid, &G_ITEMS), "GIF GetEncoderParameterList st=%d cnt=%u", st, ep->Count);
        free(ep);
    }

    /* JPEG: Win11 26100 c=5, 200B x64 / 172B x86; PNG: c=1, 40B x64 / 32B x86 */
    sz = 0;
    st = pGetSize(bmp, &CLSID_JPEG, &sz);
    CHECK(st == 0 && sz == (sizeof(void *) == 8 ? 200u : 172u), "JPEG GetEncoderParameterListSize st=%d sz=%u", st, sz);
    sz = 0;
    st = pGetSize(bmp, &CLSID_PNG, &sz);
    CHECK(st == 0 && sz == (sizeof(void *) == 8 ? 40u : 32u), "PNG GetEncoderParameterListSize st=%d sz=%u", st, sz);

    /* BMP returns NotImplemented (6) AND sets *size = 0 (Win11 26100 S142-RP-05); GdipCreateStreamOnFile stays 6 */
    sz = 57005;
    CHECK(pGetSize(bmp, &CLSID_BMP, &sz) == 6 && sz == 0, "BMP GetEncoderParameterListSize -> NotImplemented + sz=0 (got %u)", sz);
    CHECK(pStrmFile(NULL, 0, NULL) == 6, "GdipCreateStreamOnFile stays NotImplemented (6)");

    pDispose(bmp);
    pStop(tok);
}

int main(void)
{
    WCHAR tmp[MAX_PATH], root[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(root, MAX_PATH, L"%ls\\tt_p1_w10_%lu", tmp, GetCurrentProcessId());
    CreateDirectoryW(root, NULL);

    test_ads_streams(root);
    test_create_directory_ex(root);
    test_ntdll_proc_rtl();
    test_d3dkmt();
    test_wic();
    test_gdiplus_encoder_params();

    RemoveDirectoryW(root);
    if (g_fails) {
        fprintf(stderr, "TEST_STUBS_P1_W10_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_STUBS_P1_W10_1440 OK\n");
    return 0;
}
