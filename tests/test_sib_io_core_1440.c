/* Regression test for core I/O (EINTR/FIFO/short-write), shell32_ui LT-C1-01 TOCTOU,
 * and winmm_midi LT-C2-05 NX callback guard (w1440-sib-iocore). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. LT-C1-01: SHGetSetFolderCustomSettings FCS_READ TOCTOU ---- */
typedef struct {
    DWORD  dwSize;
    DWORD  dwMask;
    GUID  *pvid;
    WCHAR *pszWebViewTemplate;
    DWORD  cchWebViewTemplate;
    WCHAR *pszWebViewTemplateVersion;
    WCHAR *pszInfoTip;
    DWORD  cchInfoTip;
    GUID  *pclsid;
    DWORD  dwFlags;
    WCHAR *pszIconFile;
    DWORD  cchIconFile;
    int    iIconIndex;
    WCHAR *pszLogo;
    DWORD  cchLogo;
} SHFOLDERCUSTOMSETTINGS_T;

typedef char assert_fcs_size[(sizeof(SHFOLDERCUSTOMSETTINGS_T) == (sizeof(void *) == 8 ? 104 : 60)) ? 1 : -1];

#define FCS_READ_       0x00000001u
#define FCS_FORCEWRITE_ 0x00000002u
#define FCSM_INFOTIP_   0x00000004u
#define FCSM_ICONFILE_  0x00000010u

typedef HRESULT (WINAPI *PFN_SHGetSetFolderCustomSettings)(SHFOLDERCUSTOMSETTINGS_T *, LPCWSTR, DWORD);

typedef struct {
    volatile SHFOLDERCUSTOMSETTINGS_T *fcs;
    WCHAR *icon_buf;
    WCHAR *tip_buf;
    volatile LONG stop;
    HANDLE ready_ev;
} FcsRaceCtx;

static DWORD WINAPI fcs_racer(void *arg)
{
    FcsRaceCtx *c = (FcsRaceCtx *)arg;
    SetEvent(c->ready_ev);
    unsigned i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (i & 1) {
            c->fcs->cchIconFile = 0;
            c->fcs->pszIconFile = (WCHAR *)(uintptr_t)0x1000;
            c->fcs->cchInfoTip = 0;
            c->fcs->pszInfoTip = (WCHAR *)(uintptr_t)0x1000;
        } else {
            c->fcs->pszIconFile = c->icon_buf;
            c->fcs->cchIconFile = 64;
            c->fcs->pszInfoTip = c->tip_buf;
            c->fcs->cchInfoTip = 64;
        }
        i++;
    }
    return 0;
}

static void test_shell32_fcs_toctou(void)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    CHECK(sh32 != NULL, "LoadLibrary(shell32)");
    if (!sh32) return;
    PFN_SHGetSetFolderCustomSettings fn =
        (PFN_SHGetSetFolderCustomSettings)GetProcAddress(sh32, "SHGetSetFolderCustomSettings");
    CHECK(fn != NULL, "GetProcAddress(SHGetSetFolderCustomSettings)");
    if (!fn) return;

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], ini[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    CHECK(tn > 0 && tn < MAX_PATH - 40, "GetTempPathW");
    swprintf(dir, MAX_PATH, L"%ssib1440_fcs_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    swprintf(ini, MAX_PATH, L"%s\\desktop.ini", dir);

    /* Invalid dwSize rejected */
    SHFOLDERCUSTOMSETTINGS_T bad = { 0 };
    bad.dwSize = 4;
    CHECK(fn(&bad, dir, FCS_READ_) == E_INVALIDARG, "FCS invalid dwSize");

    /* Normal write + read round-trip */
    WCHAR w_icon[] = L"C:\\sib1440\\folder.ico";
    WCHAR w_tip[]  = L"Sib1440FolderTip";
    SHFOLDERCUSTOMSETTINGS_T fcs = { 0 };
    fcs.dwSize = sizeof(fcs);
    fcs.dwMask = FCSM_ICONFILE_ | FCSM_INFOTIP_;
    fcs.pszIconFile = w_icon;
    fcs.iIconIndex = 7;
    fcs.pszInfoTip = w_tip;
    CHECK(fn(&fcs, dir, FCS_FORCEWRITE_) == S_OK, "FCS_FORCEWRITE");

    WCHAR icon_buf[64] = { 0 }, tip_buf[64] = { 0 };
    memset(&fcs, 0, sizeof(fcs));
    fcs.dwSize = sizeof(fcs);
    fcs.dwMask = FCSM_ICONFILE_ | FCSM_INFOTIP_;
    fcs.pszIconFile = icon_buf;
    fcs.cchIconFile = 64;
    fcs.pszInfoTip = tip_buf;
    fcs.cchInfoTip = 64;
    CHECK(fn(&fcs, dir, FCS_READ_) == S_OK, "FCS_READ round-trip");
    CHECK(wcscmp(icon_buf, L"C:\\sib1440\\folder.ico") == 0, "FCS_READ icon match");
    CHECK(fcs.iIconIndex == 7, "FCS_READ icon index match");
    CHECK(wcscmp(tip_buf, L"Sib1440FolderTip") == 0, "FCS_READ infotip match");

    /* cchIconFile == 1 edge case (only room for NUL terminator) */
    WCHAR tiny_icon[4] = { L'A', L'B', L'C', 0 };
    fcs.pszIconFile = tiny_icon;
    fcs.cchIconFile = 1;
    fcs.iIconIndex = -1;
    CHECK(fn(&fcs, dir, FCS_READ_) == S_OK, "FCS_READ cch=1");
    CHECK(tiny_icon[0] == 0 && tiny_icon[1] == L'B', "FCS_READ cch=1 NUL only");
    CHECK(fcs.iIconIndex == 7, "FCS_READ cch=1 icon index");

    /* Concurrent TOCTOU stress: shrink cchIconFile->0 & swap pszIconFile/pszInfoTip to 0x1000 */
    fcs.pszIconFile = icon_buf;
    fcs.cchIconFile = 64;
    fcs.pszInfoTip = tip_buf;
    fcs.cchInfoTip = 64;

    FcsRaceCtx ctx = { &fcs, icon_buf, tip_buf, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
    HANDLE th = CreateThread(NULL, 0, fcs_racer, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread fcs_racer");
    if (th) {
        WaitForSingleObject(ctx.ready_ev, 5000);
        for (int i = 0; i < 300; i++) {
            HRESULT hr = fn(&fcs, dir, FCS_READ_);
            if (hr != S_OK) {
                CHECK(hr == S_OK, "FCS_READ TOCTOU S_OK");
                break;
            }
        }
        InterlockedExchange(&ctx.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CloseHandle(ctx.ready_ev);

    DeleteFileW(ini);
    RemoveDirectoryW(dir);
}

/* ---- 2. LT-C2-05 + SIB-IO-11: winmm_midi NX callback & TITANIA_MIDI_DUMP ---- */
#define CALLBACK_FUNCTION_ 0x00030000u
#define MIDI_MAPPER_       ((UINT)-1)
typedef UINT (WINAPI *PFN_midiOutOpen)(HANDLE *, UINT, DWORD_PTR, DWORD_PTR, DWORD);
typedef UINT (WINAPI *PFN_midiOutShortMsg)(HANDLE, DWORD);
typedef UINT (WINAPI *PFN_midiOutClose)(HANDLE);

static void test_midi_nx_callback_and_dump(void)
{
    HMODULE wm = LoadLibraryA("winmm.dll");
    CHECK(wm != NULL, "LoadLibrary(winmm)");
    if (!wm) return;
    PFN_midiOutOpen pOpen = (PFN_midiOutOpen)GetProcAddress(wm, "midiOutOpen");
    PFN_midiOutShortMsg pShort = (PFN_midiOutShortMsg)GetProcAddress(wm, "midiOutShortMsg");
    PFN_midiOutClose pClose = (PFN_midiOutClose)GetProcAddress(wm, "midiOutClose");
    CHECK(pOpen && pShort && pClose, "winmm exports");
    if (!pOpen || !pShort || !pClose) return;

    unsigned char *nx_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx_page != NULL, "VirtualAlloc PAGE_READWRITE");
    if (!nx_page) return;
    nx_page[0] = 0xC3; /* ret - must NEVER be executed on PAGE_READWRITE */

    HANDLE hmo = NULL;
    UINT mr = pOpen(&hmo, MIDI_MAPPER_, (DWORD_PTR)nx_page, 0, CALLBACK_FUNCTION_);
    CHECK(mr == 0 && hmo != NULL, "midiOutOpen with NX CALLBACK_FUNCTION must not crash");
    if (mr == 0 && hmo) {
        pShort(hmo, 0x00403C90u); /* note on */
        pShort(hmo, 0x00003C80u); /* note off */
        CHECK(pClose(hmo) == 0, "midiOutClose with NX CALLBACK_FUNCTION");
    }
    VirtualFree(nx_page, 0, MEM_RELEASE);

    /* Verify TITANIA_MIDI_DUMP WAV header if configured */
    char dump_path[MAX_PATH] = { 0 };
    DWORD dn = GetEnvironmentVariableA("TITANIA_MIDI_DUMP", dump_path, sizeof(dump_path));
    if (dn > 0 && dn < sizeof(dump_path)) {
        char win_dump[MAX_PATH + 8];
        if (dump_path[0] == '/')
            snprintf(win_dump, sizeof(win_dump), "Z:%s", dump_path);
        else
            snprintf(win_dump, sizeof(win_dump), "%s", dump_path);
        HANDLE hf = CreateFileA(win_dump, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "open TITANIA_MIDI_DUMP");
        if (hf != INVALID_HANDLE_VALUE) {
            unsigned char hdr[44] = { 0 };
            DWORD got = 0;
            CHECK(ReadFile(hf, hdr, 44, &got, NULL) && got == 44, "MIDI dump 44-byte WAV header");
            CHECK(memcmp(hdr, "RIFF", 4) == 0 && memcmp(hdr + 8, "WAVE", 4) == 0, "MIDI dump RIFF/WAVE magic");
            CloseHandle(hf);
        }
    }
}

/* ---- 3. SIB-IO-9: ntdll_vm open_ci_in_dir FIFO non-blocking (\KnownDlls\*) ---- */
typedef LONG NTSTATUS_T;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_T;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_T *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA_T;

typedef NTSTATUS_T (WINAPI *PFN_NtOpenSection)(HANDLE *, DWORD, OA_T *);
typedef NTSTATUS_T (WINAPI *PFN_NtClose)(HANDLE);
typedef NTSTATUS_T (WINAPI *PFN_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);

static void test_knowndlls_fifo_and_secureboot(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle(ntdll)");
    if (!nt) return;
    PFN_NtOpenSection pOpenSec = (PFN_NtOpenSection)GetProcAddress(nt, "NtOpenSection");
    PFN_NtClose pClose = (PFN_NtClose)GetProcAddress(nt, "NtClose");
    PFN_NtQuerySystemInformation pQsi = (PFN_NtQuerySystemInformation)GetProcAddress(nt, "NtQuerySystemInformation");
    CHECK(pOpenSec && pClose && pQsi, "ntdll exports");
    if (!pOpenSec || !pClose || !pQsi) return;

    char envbuf[8] = { 0 };
    if (GetEnvironmentVariableA("SIB1440_FIFO_TEST", envbuf, sizeof(envbuf)) > 0 && envbuf[0] == '1') {
        const WCHAR *names[2] = { L"\\KnownDlls\\difxapi.dll", L"\\KnownDlls\\clbcatq.dll" };
        for (int i = 0; i < 2; i++) {
            USTR_T us;
            us.Buffer = (PWSTR)names[i];
            us.Length = (USHORT)(wcslen(names[i]) * sizeof(WCHAR));
            us.MaximumLength = us.Length + sizeof(WCHAR);
            OA_T oa = { sizeof(oa), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
            HANDLE hsec = NULL;
            NTSTATUS_T st = pOpenSec(&hsec, 0x0004 /* SECTION_MAP_READ */, &oa);
            CHECK(st == 0 && hsec != NULL, i == 0 ? "KnownDlls exact-case FIFO non-blocking" : "KnownDlls CI-readdir FIFO non-blocking");
            if (hsec) pClose(hsec);
        }
    }

    /* Exercise secureboot.h query path (SystemSecureBootInformation = 145) */
    struct { BOOLEAN Enabled; BOOLEAN Capable; } sb = { 0, 0 };
    ULONG retlen = 0;
    NTSTATUS_T qst = pQsi(145, &sb, sizeof(sb), &retlen);
    CHECK(qst == 0 && retlen == sizeof(sb), "NtQuerySystemInformation(145) SecureBoot");
}

/* ---- 4. SIB-IO-10: Core file/share/file_map/file_path EINTR stress under SuspendThread ---- */
typedef struct {
    WCHAR path[MAX_PATH];
    WCHAR dir[MAX_PATH];
    HANDLE ready_ev;
    volatile LONG done;
    volatile LONG errs;
} IoStressCtx;

static DWORD WINAPI io_eintr_worker(void *arg)
{
    IoStressCtx *c = (IoStressCtx *)arg;
    SetEvent(c->ready_ev);
    for (int i = 0; i < 60; i++) {
        DWORD fl = (i & 1) ? FILE_FLAG_WRITE_THROUGH : FILE_ATTRIBUTE_NORMAL;
        HANDLE hf = CreateFileW(c->path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, fl, NULL);
        if (hf == INVALID_HANDLE_VALUE) { InterlockedIncrement(&c->errs); continue; }
        LARGE_INTEGER pos;
        pos.QuadPart = 8192;
        if (!SetFilePointerEx(hf, pos, NULL, FILE_BEGIN) || !SetEndOfFile(hf))
            InterlockedIncrement(&c->errs);
        pos.QuadPart = 1024;
        if (!SetFilePointerEx(hf, pos, NULL, FILE_BEGIN) || !SetEndOfFile(hf))
            InterlockedIncrement(&c->errs);
        CloseHandle(hf);

        /* SEC_RESERVE -> hits ftruncate() branch in src/file_map.cpp:756 */
        HANDLE hm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 8u * 1024u * 1024u, NULL);
        if (!hm) InterlockedIncrement(&c->errs);
        else CloseHandle(hm);

        /* SetCurrentDirectoryW (file_path.cpp:1654) & GetDriveTypeW (file_path.cpp:2181) */
        if (!SetCurrentDirectoryW(c->dir))
            InterlockedIncrement(&c->errs);
        UINT dt = GetDriveTypeW(L"Z:\\");
        if (dt == DRIVE_UNKNOWN || dt == DRIVE_NO_ROOT_DIR)
            InterlockedIncrement(&c->errs);
    }
    InterlockedExchange(&c->done, 1);
    return 0;
}

static void test_core_io_eintr_stress(void)
{
    WCHAR tmp[MAX_PATH], saved_cwd[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    CHECK(tn > 0 && tn < MAX_PATH - 40, "GetTempPathW io stress");
    DWORD cw = GetCurrentDirectoryW(MAX_PATH, saved_cwd);
    IoStressCtx ctx = { 0 };
    swprintf(ctx.path, MAX_PATH, L"%ssib1440_io_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());
    wcscpy(ctx.dir, tmp);
    ctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, io_eintr_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread io_eintr_worker");
    if (th) {
        WaitForSingleObject(ctx.ready_ev, 5000);
        for (int s = 0; s < 80 && !InterlockedCompareExchange(&ctx.done, 0, 0); s++) {
            if (SuspendThread(th) != (DWORD)-1)
                ResumeThread(th);
            Sleep(1);
        }
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    if (cw > 0 && cw < MAX_PATH) SetCurrentDirectoryW(saved_cwd);
    CloseHandle(ctx.ready_ev);
    DeleteFileW(ctx.path);
    CHECK(ctx.errs == 0, "Core I/O CreateFile/SetEndOfFile/CreateFileMapping/SetCurrentDirectory/GetDriveType 0 EINTR errors");
}

/* ---- 5. SIB-IO-9: file_path.cpp ADS CopyFileExW regression ---- */
static void test_ads_copy(void)
{
    WCHAR tmp[MAX_PATH], src[MAX_PATH], src_ads[MAX_PATH], dst[MAX_PATH], dst_ads[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    if (!tn || tn >= MAX_PATH - 64) return;
    DWORD pid = GetCurrentProcessId();
    swprintf(src, MAX_PATH, L"%ssib1440_src_%lu.txt", tmp, (unsigned long)pid);
    swprintf(src_ads, MAX_PATH, L"%s:s1", src);
    swprintf(dst, MAX_PATH, L"%ssib1440_dst_%lu.txt", tmp, (unsigned long)pid);
    swprintf(dst_ads, MAX_PATH, L"%s:s1", dst);

    HANDLE h = CreateFileW(src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create ADS base file");
    if (h != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(h, "maindata", 8, &w, NULL);
        CloseHandle(h);
    }
    HANDLE ha = CreateFileW(src_ads, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (ha != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(ha, "adsdata1440", 11, &w, NULL);
        CloseHandle(ha);
        CHECK(CopyFileExW(src, dst, NULL, NULL, NULL, 0) != 0, "CopyFileExW with ADS stream");
        HANDLE hd = CreateFileW(dst_ads, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hd != INVALID_HANDLE_VALUE, "copied ADS stream exists");
        if (hd != INVALID_HANDLE_VALUE) {
            char buf[32] = { 0 };
            DWORD got = 0;
            CHECK(ReadFile(hd, buf, sizeof(buf) - 1, &got, NULL) && got == 11 && memcmp(buf, "adsdata1440", 11) == 0,
                  "copied ADS stream payload match");
            CloseHandle(hd);
        }
    }
    DeleteFileW(dst);
    DeleteFileW(src);
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : NULL;
    if (!only || strcmp(only, "fcs") == 0)  test_shell32_fcs_toctou();
    if (!only || strcmp(only, "midi") == 0) test_midi_nx_callback_and_dump();
    if (!only || strcmp(only, "fifo") == 0) test_knowndlls_fifo_and_secureboot();
    if (!only || strcmp(only, "io") == 0)   test_core_io_eintr_stress();
    if (!only || strcmp(only, "ads") == 0)  test_ads_copy();

    if (g_fail) {
        fprintf(stderr, "TEST_SIB_IO_CORE_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_IO_CORE_1440 OK\n");
    return 0;
}
