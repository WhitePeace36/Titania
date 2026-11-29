/*
 * Smaller builtin DLLs: gdi32 (incl. the D3DKMT entry points DXVK probes), shell32 known
 * folders, ole32, winmm, dwmapi, imm32, version, setupapi, dbghelp, and a
 * few kernel32/advapi32/msvcrt functions DXVK imports.
 */
#include "user.h"
#include "com.h"
#include <initializer_list>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <wctype.h>
#include <errno.h>

#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BB)

/* ------------------------------------------------------------------ gdi32 */

typedef struct { HDC hdc; BOOL fErase; RECT rcPaint; BOOL fRestore, fIncUpdate; BYTE rgbReserved[32]; } PAINTSTRUCT;
static WINAPI int tt_SetWindowRgn(HWND h, HANDLE r, BOOL b) { (void)h; (void)r; (void)b; return 1; }

/* D3DKMT: no kernel-mode display driver interface on Linux. DXVK treats failures as
 * "feature unavailable" (shared resources via KMT handles, keyed mutexes, scanline). */
#define KMT_UNSUPPORTED(name) static WINAPI NTSTATUS tt_##name(void *p) { (void)p; return STATUS_NOT_SUPPORTED; }
 KMT_UNSUPPORTED(D3DKMTCreateDCFromMemory)  KMT_UNSUPPORTED(D3DKMTCreateKeyedMutex2)
KMT_UNSUPPORTED(D3DKMTDestroyAllocation) KMT_UNSUPPORTED(D3DKMTDestroyDCFromMemory)  KMT_UNSUPPORTED(D3DKMTDestroyKeyedMutex)
KMT_UNSUPPORTED(D3DKMTDestroySynchronizationObject) KMT_UNSUPPORTED(D3DKMTEscape)  KMT_UNSUPPORTED(D3DKMTOpenKeyedMutex)
KMT_UNSUPPORTED(D3DKMTOpenResource2) KMT_UNSUPPORTED(D3DKMTOpenResourceFromNtHandle) KMT_UNSUPPORTED(D3DKMTOpenSyncObjectFromNtHandle)
KMT_UNSUPPORTED(D3DKMTOpenSynchronizationObject) KMT_UNSUPPORTED(D3DKMTQueryResourceInfo) KMT_UNSUPPORTED(D3DKMTQueryResourceInfoFromNtHandle)
KMT_UNSUPPORTED(D3DKMTShareObjects)
KMT_UNSUPPORTED(D3DKMTEnumAdapters2) KMT_UNSUPPORTED(D3DKMTQueryAdapterInfo)
  KMT_UNSUPPORTED(D3DKMTOpenAdapterFromDeviceName)
KMT_UNSUPPORTED(D3DKMTAcquireKeyedMutex) KMT_UNSUPPORTED(D3DKMTReleaseKeyedMutex)
/* the adapter-level calls every Windows display driver answers; wined3d (Wine's D3D on OpenGL)
 * needs them to set up its adapter. One adapter with a fixed LUID, one VidPn source per monitor.
 * Resource sharing and keyed mutexes above stay unsupported, as DXVK expects. */
struct LUID_ { DWORD LowPart; LONG HighPart; };
static const LUID_ kmt_luid = { 0x54540001, 0 };   /* "TT" */
static const UINT kmt_adapter = 0x40000001;
static WINAPI NTSTATUS tt_D3DKMTOpenAdapterFromGdiDisplayName(void *p)
{
    struct D { WCHAR DeviceName[32]; UINT hAdapter; LUID_ AdapterLuid; UINT VidPnSourceId; } *d = (D *)p;
    if (!d) return (NTSTATUS)0xC000000D;   /* STATUS_INVALID_PARAMETER */
    /* "\\.\DISPLAYn" */
    const WCHAR *n = d->DeviceName; int idx = 0;
    static const char pre[] = "\\\\.\\DISPLAY";
    for (int i = 0; pre[i]; i++) if (n[i] != (WCHAR)pre[i]) return (NTSTATUS)0xC0000034;   /* STATUS_OBJECT_NAME_NOT_FOUND */
    for (const WCHAR *c = n + 11; *c >= '0' && *c <= '9'; c++) idx = idx * 10 + (*c - '0');
    extern int tt_wl_monitor_count(void);
    if (idx < 1 || idx > tt_wl_monitor_count()) return (NTSTATUS)0xC0000034;
    d->hAdapter = kmt_adapter; d->AdapterLuid = kmt_luid; d->VidPnSourceId = (UINT)(idx - 1);
    return 0;
}
static WINAPI NTSTATUS tt_D3DKMTOpenAdapterFromHdc(void *p)
{
    struct D { HDC hDc; UINT hAdapter; LUID_ AdapterLuid; UINT VidPnSourceId; } *d = (D *)p;
    if (!d) return (NTSTATUS)0xC000000D;
    d->hAdapter = kmt_adapter; d->AdapterLuid = kmt_luid; d->VidPnSourceId = 0;
    return 0;
}
static WINAPI NTSTATUS tt_D3DKMTOpenAdapterFromLuid(void *p)
{
    struct D { LUID_ AdapterLuid; UINT hAdapter; } *d = (D *)p;
    if (!d) return (NTSTATUS)0xC000000D;
    if (d->AdapterLuid.LowPart != kmt_luid.LowPart || d->AdapterLuid.HighPart != kmt_luid.HighPart) return (NTSTATUS)0xC0000225;   /* STATUS_NOT_FOUND */
    d->hAdapter = kmt_adapter;
    return 0;
}
static WINAPI NTSTATUS tt_D3DKMTCloseAdapter(void *p) { return p && *(UINT *)p == kmt_adapter ? 0 : (NTSTATUS)0xC000000D; }
/* D3DKMT_CREATEDEVICE { union { hAdapter; pAdapter }; Flags; hDevice; ... }: a device handle for our adapter
 * (wined3d keeps one per output; DXVK's shared-resource calls on it stay unsupported) */
static WINAPI NTSTATUS tt_D3DKMTCreateDevice(void *p)
{
    struct D { union { UINT hAdapter; void *pAdapter; }; UINT Flags; UINT hDevice; } *d = (D *)p;
    if (!d || d->hAdapter != kmt_adapter) return (NTSTATUS)0xC000000D;
    static UINT next = 0x40000100;
    d->hDevice = __atomic_add_fetch(&next, 1, __ATOMIC_RELAXED);
    return 0;
}
static WINAPI NTSTATUS tt_D3DKMTDestroyDevice(void *p) { return p ? 0 : (NTSTATUS)0xC000000D; }
static WINAPI NTSTATUS tt_D3DKMTSetVidPnSourceOwner(void *p) { (void)p; return 0; }
static WINAPI NTSTATUS tt_D3DKMTCheckVidPnExclusiveOwnership(void *p) { (void)p; return 0; }
/* D3DKMT_QUERYVIDEOMEMORYINFO: { HANDLE hProcess; UINT hAdapter; MemorySegmentGroup; UINT64 Budget, CurrentUsage,
 * CurrentReservation, AvailableForReservation; UINT PhysicalAdapterIndex; } */
static WINAPI NTSTATUS tt_D3DKMTQueryVideoMemoryInfo(void *p)
{
    struct D { HANDLE hProcess; UINT hAdapter; UINT Group; ULONGLONG Budget, CurrentUsage, CurrentReservation, AvailableForReservation; UINT PhysicalAdapterIndex; } *d = (D *)p;
    if (!d || d->hAdapter != kmt_adapter) return (NTSTATUS)0xC000000D;
    static ULONGLONG vram;
    if (!vram) {   /* the first GPU's VRAM (amdgpu exposes it in sysfs), else 2 GiB */
        FILE *f = fopen("/sys/class/drm/card0/device/mem_info_vram_total", "re");
        if (!f) f = fopen("/sys/class/drm/card1/device/mem_info_vram_total", "re");
        unsigned long long v = 0;
        if (f) { if (fscanf(f, "%llu", &v) != 1) v = 0; fclose(f); }
        vram = v ? v : 2ull << 30;
    }
    d->Budget = d->Group == 0 ? vram : vram / 2; d->CurrentUsage = 0; d->CurrentReservation = 0;
    d->AvailableForReservation = d->Budget / 2;
    return 0;
}
static WINAPI NTSTATUS tt_D3DKMTGetScanLine(void *p)
{
    /* { D3DKMT_HANDLE hAdapter; VIDPN_SOURCE_ID; BOOLEAN InVerticalBlank; UINT ScanLine; } */
    uint8_t *b = ((uint8_t*)p); uint64_t t = tt_monotonic_100ns() % 166667;   /* ~60 Hz synthetic beam */
    b[8] = t > 160000; *(UINT *)(b + 12) = (UINT)(t * 1125 / 166667);
    return 0;
}

TT_EXPORTS("gdi32", gdi32, TT_X(SetWindowRgn),
    TT_X(D3DKMTCloseAdapter), TT_X(D3DKMTCreateDCFromMemory), TT_X(D3DKMTCreateDevice), TT_X(D3DKMTCreateKeyedMutex2), TT_X(D3DKMTDestroyAllocation),
    TT_X(D3DKMTDestroyDCFromMemory), TT_X(D3DKMTDestroyDevice), TT_X(D3DKMTDestroyKeyedMutex), TT_X(D3DKMTDestroySynchronizationObject),
    TT_X(D3DKMTEscape), TT_X(D3DKMTOpenAdapterFromLuid), TT_X(D3DKMTOpenKeyedMutex), TT_X(D3DKMTOpenResource2), TT_X(D3DKMTOpenResourceFromNtHandle),
    TT_X(D3DKMTOpenSyncObjectFromNtHandle), TT_X(D3DKMTOpenSynchronizationObject), TT_X(D3DKMTQueryResourceInfo),
    TT_X(D3DKMTQueryResourceInfoFromNtHandle), TT_X(D3DKMTShareObjects), TT_X(D3DKMTOpenAdapterFromHdc), TT_X(D3DKMTOpenAdapterFromGdiDisplayName),
    TT_X(D3DKMTEnumAdapters2), TT_X(D3DKMTQueryAdapterInfo), TT_X(D3DKMTCheckVidPnExclusiveOwnership), TT_X(D3DKMTSetVidPnSourceOwner),
    TT_X(D3DKMTQueryVideoMemoryInfo), TT_X(D3DKMTOpenAdapterFromDeviceName), TT_X(D3DKMTAcquireKeyedMutex), TT_X(D3DKMTReleaseKeyedMutex),
    TT_X(D3DKMTGetScanLine))

/* ------------------------------------------------------------------ shell32: known folders */

/* create a folder and its missing parents (CSIDL_FLAG_CREATE) */
static void ensure_dir(const char *winpath)
{
    char *u = tt_win_to_unix(winpath);
    if (!u) return;
    for (char *p = u + 1; *p; p++) if (*p == '/') { *p = 0; mkdir(u, 0755); *p = '/'; }
    mkdir(u, 0755);
    free(u);
}

/* CSIDL -> default Windows location; base: an environment variable (or a literal path) plus a suffix */
static bool folder_path(int csidl, char *out, size_t n)
{
    static const struct { int id; const char *base, *sub; } map[] = {
        { 0x00, "USERPROFILE", "\\Desktop" },                                       /* CSIDL_DESKTOP */
        { 0x10, "USERPROFILE", "\\Desktop" },                                       /* CSIDL_DESKTOPDIRECTORY */
        { 0x02, "APPDATA", "\\Microsoft\\Windows\\Start Menu\\Programs" },          /* CSIDL_PROGRAMS */
        { 0x05, "USERPROFILE", "\\Documents" },                                     /* CSIDL_PERSONAL */
        { 0x06, "USERPROFILE", "\\Favorites" },                                     /* CSIDL_FAVORITES */
        { 0x07, "APPDATA", "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup" }, /* CSIDL_STARTUP */
        { 0x08, "APPDATA", "\\Microsoft\\Windows\\Recent" },                        /* CSIDL_RECENT */
        { 0x09, "APPDATA", "\\Microsoft\\Windows\\SendTo" },                        /* CSIDL_SENDTO */
        { 0x0B, "APPDATA", "\\Microsoft\\Windows\\Start Menu" },                    /* CSIDL_STARTMENU */
        { 0x0D, "USERPROFILE", "\\Music" },                                         /* CSIDL_MYMUSIC */
        { 0x0E, "USERPROFILE", "\\Videos" },                                        /* CSIDL_MYVIDEO */
        { 0x13, "APPDATA", "\\Microsoft\\Windows\\Network Shortcuts" },             /* CSIDL_NETHOOD */
        { 0x14, "C:\\windows", "\\Fonts" },                                         /* CSIDL_FONTS */
        { 0x15, "APPDATA", "\\Microsoft\\Windows\\Templates" },                     /* CSIDL_TEMPLATES */
        { 0x16, "C:\\ProgramData", "\\Microsoft\\Windows\\Start Menu" },            /* CSIDL_COMMON_STARTMENU */
        { 0x17, "C:\\ProgramData", "\\Microsoft\\Windows\\Start Menu\\Programs" },  /* CSIDL_COMMON_PROGRAMS */
        { 0x18, "C:\\ProgramData", "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup" },   /* CSIDL_COMMON_STARTUP */
        { 0x19, "C:\\users\\Public", "\\Desktop" },                                /* CSIDL_COMMON_DESKTOPDIRECTORY */
        { 0x1A, "APPDATA", "" },                                                    /* CSIDL_APPDATA */
        { 0x1B, "APPDATA", "\\Microsoft\\Windows\\Printer Shortcuts" },             /* CSIDL_PRINTHOOD */
        { 0x1C, "LOCALAPPDATA", "" },                                               /* CSIDL_LOCAL_APPDATA */
        { 0x20, "LOCALAPPDATA", "\\Microsoft\\Windows\\INetCache" },                /* CSIDL_INTERNET_CACHE */
        { 0x21, "LOCALAPPDATA", "\\Microsoft\\Windows\\INetCookies" },              /* CSIDL_COOKIES */
        { 0x22, "LOCALAPPDATA", "\\Microsoft\\Windows\\History" },                  /* CSIDL_HISTORY */
        { 0x23, "C:\\ProgramData", "" },                                            /* CSIDL_COMMON_APPDATA */
        { 0x24, "C:\\windows", "" },                                                /* CSIDL_WINDOWS */
        { 0x25, "C:\\windows", "\\system32" },                                      /* CSIDL_SYSTEM */
        { 0x29, "C:\\windows", "\\system32" },                                      /* CSIDL_SYSTEMX86 */
        { 0x26, "C:\\Program Files", "" },                                          /* CSIDL_PROGRAM_FILES */
        { 0x2A, "C:\\Program Files", "" },                                          /* CSIDL_PROGRAM_FILESX86 */
        { 0x27, "USERPROFILE", "\\Pictures" },                                      /* CSIDL_MYPICTURES */
        { 0x28, "USERPROFILE", "" },                                                /* CSIDL_PROFILE */
        { 0x2B, "C:\\Program Files", "\\Common Files" },                            /* CSIDL_PROGRAM_FILES_COMMON */
        { 0x2C, "C:\\Program Files", "\\Common Files" },                            /* CSIDL_PROGRAM_FILES_COMMONX86 */
        { 0x2D, "C:\\ProgramData", "\\Microsoft\\Windows\\Templates" },             /* CSIDL_COMMON_TEMPLATES */
        { 0x2E, "C:\\users\\Public", "\\Documents" },                              /* CSIDL_COMMON_DOCUMENTS */
        { 0x2F, "C:\\ProgramData", "\\Microsoft\\Windows\\Start Menu\\Programs\\Administrative Tools" },   /* CSIDL_COMMON_ADMINTOOLS */
        { 0x30, "APPDATA", "\\Microsoft\\Windows\\Start Menu\\Programs\\Administrative Tools" },              /* CSIDL_ADMINTOOLS */
        { 0x35, "C:\\users\\Public", "\\Music" },                                  /* CSIDL_COMMON_MUSIC */
        { 0x36, "C:\\users\\Public", "\\Pictures" },                               /* CSIDL_COMMON_PICTURES */
        { 0x37, "C:\\users\\Public", "\\Videos" },                                 /* CSIDL_COMMON_VIDEO */
        { 0x38, "C:\\windows", "\\Resources" },                                     /* CSIDL_RESOURCES */
        { 0x3B, "LOCALAPPDATA", "\\Microsoft\\CD Burning" },                         /* CSIDL_CDBURN_AREA */
    };
    for (const auto &e : map) {
        if (e.id != (csidl & 0xFF)) continue;
        char *v = e.base[1] == ':' ? strdup(e.base) : tt_env_get(e.base);
        if (!v) return false;
        snprintf(out, n, "%s%s", v, e.sub);
        free(v);
        if (e.id == 0x00 || e.id == 0x05 || e.id == 0x10) ensure_dir(out);   /* Desktop and Documents always exist */
        return true;
    }
    return false;
}
static WINAPI LONG tt_SHGetFolderPathW(HWND h, int csidl, HANDLE tok, DWORD f, LPWSTR path)
{
    (void)h; (void)tok; (void)f; char p[MAX_PATH];
    if (!folder_path(csidl, p, sizeof p)) return E_FAIL;
    if (csidl & 0x8000) ensure_dir(p);
    tt_utf8_to_utf16(p, -1, path, MAX_PATH);
    return S_OK;
}
static WINAPI LONG tt_SHGetFolderPathA(HWND h, int csidl, HANDLE tok, DWORD f, LPSTR path)
{ (void)h; (void)tok; (void)f; if (!folder_path(csidl, path, MAX_PATH)) return E_FAIL; if (csidl & 0x8000) ensure_dir(path); return S_OK; }
static WINAPI BOOL tt_SHGetSpecialFolderPathW(HWND h, LPWSTR p, int csidl, BOOL c) { return tt_SHGetFolderPathW(h, csidl | (c ? 0x8000 : 0), NULL, 0, p) == S_OK; }
static WINAPI BOOL tt_SHGetSpecialFolderPathA(HWND h, LPSTR p, int csidl, BOOL c) { return tt_SHGetFolderPathA(h, csidl | (c ? 0x8000 : 0), NULL, 0, p) == S_OK; }
static WINAPI void *tt_CoTaskMemAlloc(SIZE_T n);
static WINAPI LONG tt_SHGetKnownFolderPath(const GUID *id, DWORD f, HANDLE tok, LPWSTR *out)
{
    (void)f; (void)tok; char p[MAX_PATH]; char *up = tt_env_get("USERPROFILE");
    switch (id->d1) {
    case 0x3EB685DB: folder_path(0x1A, p, sizeof p); break;                             /* RoamingAppData */
    case 0xF1B32785: folder_path(0x1C, p, sizeof p); break;                             /* LocalAppData */
    case 0xA520A1A4: snprintf(p, sizeof p, "%s\\AppData\\LocalLow", up); ensure_dir(p); break;
    case 0xFDD39AD0: snprintf(p, sizeof p, "%s\\Documents", up); ensure_dir(p); break;
    case 0x4C5C32FF: snprintf(p, sizeof p, "%s\\Saved Games", up); ensure_dir(p); break;
    case 0x62AB5D82: snprintf(p, sizeof p, "C:\\ProgramData"); break;
    case 0x5E6C858F: snprintf(p, sizeof p, "%s", up); break;
    case 0xB4BFCC3A: snprintf(p, sizeof p, "%s\\Desktop", up); ensure_dir(p); break;
    case 0x374DE290: snprintf(p, sizeof p, "%s\\Downloads", up); ensure_dir(p); break;
    case 0x905E63B6: snprintf(p, sizeof p, "C:\\Program Files"); break;
    case 0xF38BF404: snprintf(p, sizeof p, "C:\\windows"); break;
    case 0x1AC14E77: snprintf(p, sizeof p, "C:\\windows\\system32"); break;
    case 0x33E28130: snprintf(p, sizeof p, "%s\\Pictures", up); ensure_dir(p); break;
    case 0x4BD8D571: snprintf(p, sizeof p, "%s\\Music", up); ensure_dir(p); break;
    case 0x18989B1D: snprintf(p, sizeof p, "%s\\Videos", up); ensure_dir(p); break;
    default: {
        /* the rest through the CSIDL table: { d1, d2, d3, CSIDL or -1 with a fixed path } */
        static const struct { DWORD d1; WORD d2, d3; int csidl; const char *path; } kf[] = {
            { 0x5CD7AEE2, 0x2219, 0x4A67, -1, "LOCALAPPDATA\\Programs" },                 /* UserProgramFiles */
            { 0xBCBD3057, 0xCA5C, 0x4622, -1, "LOCALAPPDATA\\Programs\\Common" },        /* UserProgramFilesCommon */
            { 0x905E63B6, 0xC1BF, 0x494E, 0x26, NULL },   /* ProgramFiles */
            { 0x7C5A40EF, 0xA0FB, 0x4BFC, 0x2A, NULL },   /* ProgramFilesX86 */
            { 0x6D809377, 0x6AF0, 0x444B, 0x26, NULL },   /* ProgramFilesX64 */
            { 0xF7F1ED05, 0x9F6D, 0x47A2, 0x2B, NULL },   /* ProgramFilesCommon */
            { 0xDE974D24, 0xD9C6, 0x4D3E, 0x2C, NULL },   /* ProgramFilesCommonX86 */
            { 0x6365D5A7, 0x0F0D, 0x45E5, 0x2B, NULL },   /* ProgramFilesCommonX64 */
            { 0xF38BF404, 0x1D43, 0x42F2, 0x24, NULL },   /* Windows */
            { 0x1AC14E77, 0x02E7, 0x4E5D, 0x25, NULL },   /* System */
            { 0xD65231B0, 0xB2F1, 0x4857, -1, "C:\\windows\\SysWOW64" },              /* SystemX86 */
            { 0xFD228CB7, 0xAE11, 0x4AE3, 0x14, NULL },   /* Fonts */
            { 0xA77F5D77, 0x2E2B, 0x44C3, 0x02, NULL },   /* Programs */
            { 0x0139D44E, 0x6AFE, 0x49F2, 0x17, NULL },   /* CommonPrograms */
            { 0x625B53C3, 0xAB48, 0x4EC1, 0x0B, NULL },   /* StartMenu */
            { 0xA4115719, 0xD62E, 0x491D, 0x16, NULL },   /* CommonStartMenu */
            { 0xB97D20BB, 0xF46A, 0x4C97, 0x07, NULL },   /* Startup */
            { 0x82A5EA35, 0xD9CD, 0x47C5, 0x18, NULL },   /* CommonStartup */
            { 0xC4AA340D, 0xF20F, 0x4863, 0x19, NULL },   /* PublicDesktop */
            { 0xED4824AF, 0xDCE4, 0x45A8, 0x2E, NULL },   /* PublicDocuments */
            { 0xDFDF76A2, 0xC82A, 0x4D63, -1, "C:\\users\\Public" },                  /* Public */
            { 0x0762D272, 0xC50A, 0x4BB0, -1, "C:\\users" },                            /* UserProfiles */
            { 0x4BD8D571, 0x6D19, 0x48D3, 0x0D, NULL },   /* Music */
            { 0x33E28130, 0x4E1E, 0x4676, 0x27, NULL },   /* Pictures */
            { 0xA63293E8, 0x664E, 0x48DB, 0x15, NULL },   /* Templates */
            { 0xAE50C081, 0xEBD2, 0x438A, 0x08, NULL },   /* Recent */
            { 0x8983036C, 0x27C0, 0x404B, 0x09, NULL },   /* SendTo */
            { 0x1777F761, 0x68AD, 0x4D8A, 0x06, NULL },   /* Favorites */
            { 0x352481E8, 0x33BE, 0x4251, 0x20, NULL },   /* InternetCache */
            { 0x2B0F765D, 0xC0E9, 0x4171, 0x21, NULL },   /* Cookies */
            { 0xD9DC8A3B, 0xB784, 0x432E, 0x22, NULL },   /* History */
            { 0x724EF170, 0xA42D, 0x4FEF, 0x30, NULL },   /* AdminTools */
            { 0xD0384E7D, 0xBAC3, 0x4797, 0x2F, NULL },   /* CommonAdminTools */
            { 0xB94237E7, 0x57AC, 0x4347, 0x15, NULL },   /* CommonTemplates (approximation: user templates) */
        };
        bool found = false;
        for (const auto &k : kf) {
            if (k.d1 != id->d1 || k.d2 != id->d2 || k.d3 != id->d3) continue;
            if (k.csidl >= 0) found = folder_path(k.csidl, p, sizeof p);
            else if (!strncmp(k.path, "LOCALAPPDATA", 12)) { char *l = tt_env_get("LOCALAPPDATA"); snprintf(p, sizeof p, "%s%s", l ? l : "", k.path + 12); free(l); found = true; }
            else { snprintf(p, sizeof p, "%s", k.path); found = true; }
            break;
        }
        if (!found) { free(up); *out = NULL; return E_FAIL; }
        if (f & 0x8000 /* KF_FLAG_CREATE */) ensure_dir(p);
        break;
    }
    }
    free(up);
    WCHAR *w = tt_u2w(p, -1); size_t l = (tt_wcslen(w) + 1) * 2;
    *out = ((LPWSTR)tt_CoTaskMemAlloc(l)); memcpy(*out, w, l); free(w);
    return S_OK;
}
static WINAPI LONG tt_SHCreateDirectoryExW(HWND h, LPCWSTR p, void *sa)
{
    (void)h; (void)sa; char *a = tt_w2u(p, -1), *u = tt_win_to_unix(a); free(a);
    for (char *c = u + 1; *c; c++) if (*c == '/') { *c = 0; mkdir(u, 0755); *c = '/'; }
    int r = mkdir(u, 0755); free(u);
    return r == 0 ? 0 : (errno == EEXIST ? 183 : 3);
}
static WINAPI LONG tt_SHCreateDirectoryExA(HWND h, LPCSTR p, void *sa) { WCHAR *w = tt_u2w(p, -1); LONG r = tt_SHCreateDirectoryExW(h, w, sa); free(w); return r; }
static WINAPI LPWSTR *tt_CommandLineToArgvW(LPCWSTR cl, int *argc)
{
    /* Windows rules: backslashes before quotes, "" inside quotes */
    size_t n = tt_wcslen(cl);
    /* the caller frees the result with LocalFree */
    WCHAR **argv = (WCHAR **)tt_local_alloc(sizeof(WCHAR *) * (n / 2 + 2) + (n + 1) * 2 * 2, false);
    WCHAR *buf = (WCHAR *)(argv + n / 2 + 2), *o = buf;
    int c = 0; const WCHAR *p = cl;
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        argv[c++] = o;
        bool q = false;
        while (*p && (q || (*p != ' ' && *p != '\t'))) {
            int bs = 0; while (*p == '\\') { bs++; p++; }
            if (*p == '"') { for (int i = 0; i < bs / 2; i++) *o++ = '\\'; if (bs % 2) *o++ = *p++; else { if (q && p[1] == '"') { *o++ = '"'; p += 2; } else { q = !q; p++; } } }
            else { for (int i = 0; i < bs; i++) *o++ = '\\'; if (*p) *o++ = *p++; }
        }
        *o++ = 0;
    }
    argv[c] = NULL; *argc = c;
    return argv;
}
static WINAPI BOOL tt_IsUserAnAdmin(void) { return tt_elevated; }

TT_EXPORTS("shell32", shell32,
    TT_X(SHGetFolderPathW), TT_X(SHGetFolderPathA), TT_X(SHGetSpecialFolderPathW), TT_X(SHGetSpecialFolderPathA), TT_X(SHGetKnownFolderPath),
    TT_X(SHCreateDirectoryExW), TT_X(SHCreateDirectoryExA), TT_X(CommandLineToArgvW), TT_X(IsUserAnAdmin))

/* ------------------------------------------------------------------ ole32 */

/* Apartments: each thread joins the MTA or its own STA (COINIT_APARTMENTTHREADED); the first STA
 * is the main STA. Joining with the other model fails with RPC_E_CHANGED_MODE, as on Windows. */
enum { APT_STA = 0, APT_MTA = 1, APT_MAINSTA = 3 };
static __thread int com_init;
static __thread int com_apt = -1;
static int mta_users;           /* threads initialised into the MTA (implicit MTA for the others) */
static bool main_sta_taken;
static WINAPI LONG tt_CoInitializeEx(void *r, DWORD m)
{
    (void)r;
    int want = (m & 2 /* COINIT_APARTMENTTHREADED */) ? APT_STA : APT_MTA;
    if (com_init) {
        if ((com_apt == APT_MTA) != (want == APT_MTA)) return (LONG)0x80010106;   /* RPC_E_CHANGED_MODE */
        com_init++;
        return S_FALSE;
    }
    com_init = 1;
    if (want == APT_MTA) { com_apt = APT_MTA; __atomic_add_fetch(&mta_users, 1, __ATOMIC_ACQ_REL); }
    else com_apt = __atomic_exchange_n(&main_sta_taken, true, __ATOMIC_ACQ_REL) ? APT_STA : APT_MAINSTA;
    return S_OK;
}
static WINAPI LONG tt_CoInitialize(void *r) { return tt_CoInitializeEx(r, 2); }
void tt_com_revoke_apartment(long apt);                   /* com_runtime.cpp */
/* the calling thread's apartment for class registrations: its STA (the thread id), the MTA (0, also
 * implicitly while any thread keeps the MTA alive) or none (-1) */
long tt_com_apartment(void)
{
    if (com_init && com_apt != APT_MTA) return (long)syscall(SYS_gettid);
    return com_init || __atomic_load_n(&mta_users, __ATOMIC_ACQUIRE) ? 0 : -1;
}
static WINAPI void tt_CoUninitialize(void)
{
    if (!com_init || --com_init) return;
    if (com_apt == APT_MTA) { if (!__atomic_sub_fetch(&mta_users, 1, __ATOMIC_ACQ_REL)) tt_com_revoke_apartment(0); }
    else tt_com_revoke_apartment((long)syscall(SYS_gettid));
    com_apt = -1;
}
/* CoIncrementMTAUsage keeps the MTA alive for threads that never call CoInitializeEx */
struct mta_cookie { DWORD magic; };
static WINAPI LONG tt_CoIncrementMTAUsage(void **cookie)
{
    if (!cookie) return E_INVALIDARG;
    mta_cookie *c = (mta_cookie *)tt_heap_alloc(sizeof *c, false);
    if (!c) return E_OUTOFMEMORY;
    c->magic = 0x4d544143;
    __atomic_add_fetch(&mta_users, 1, __ATOMIC_ACQ_REL);
    *cookie = c;
    return S_OK;
}
static WINAPI LONG tt_CoDecrementMTAUsage(void *cookie)
{
    mta_cookie *c = (mta_cookie *)cookie;
    if (!c || c->magic != 0x4d544143) return E_INVALIDARG;
    c->magic = 0;
    tt_heap_free(c);
    if (!__atomic_sub_fetch(&mta_users, 1, __ATOMIC_ACQ_REL)) tt_com_revoke_apartment(0);
    return S_OK;
}
/* the calling thread's apartment; an uninitialised thread is in the implicit MTA when one exists */
static int current_apartment(bool *implicit)
{
    *implicit = false;
    if (com_init) return com_apt;
    if (__atomic_load_n(&mta_users, __ATOMIC_ACQUIRE)) { *implicit = true; return APT_MTA; }
    return -1;
}
static WINAPI LONG tt_CoGetApartmentType(int *type, int *qualifier)
{
    if (!type || !qualifier) return E_INVALIDARG;
    bool implicit; int a = current_apartment(&implicit);
    if (a < 0) { *type = -1; *qualifier = 0; return (LONG)0x800401F0; }   /* CO_E_NOTINITIALIZED */
    *type = a == APT_MAINSTA ? APT_MAINSTA : a;
    *qualifier = implicit ? 1 /* APTTYPEQUALIFIER_IMPLICIT_MTA */ : 0;
    return S_OK;
}

/* The context object behind CoGetContextToken/CoGetObjectContext: .NET and others query it for
 * IComThreadingInfo to learn the apartment. One object for the MTA, one per STA thread. */
namespace {
TT_GUID(IID_IComThreadingInfo_, 0x000001ce, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IUnknown_ctx, 0x00000000, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
struct IComThreadingInfo_ : tt::IUnknown {
    virtual HRESULT WINAPI GetCurrentApartmentType(int *type) = 0;
    virtual HRESULT WINAPI GetCurrentThreadType(int *type) = 0;
    virtual HRESULT WINAPI GetCurrentLogicalThreadId(GUID *id) = 0;
    virtual HRESULT WINAPI SetCurrentLogicalThreadId(const GUID &id) = 0;
};
struct ComContext final : IComThreadingInfo_ {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown_ctx || iid == IID_IComThreadingInfo_) { *out = this; return S_OK; }
        *out = NULL; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return 2; }    /* lives as long as its apartment: never freed */
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI GetCurrentApartmentType(int *type) override
    {
        if (!type) return E_POINTER;
        bool implicit; int a = current_apartment(&implicit);
        if (a < 0) return (HRESULT)0x800401F0;
        *type = a;
        return S_OK;
    }
    HRESULT WINAPI GetCurrentThreadType(int *type) override
    {
        if (!type) return E_POINTER;
        bool implicit; int a = current_apartment(&implicit);
        *type = a == APT_STA || a == APT_MAINSTA ? 1 /* THDTYPE_PROCESSMESSAGES */ : 0 /* THDTYPE_BLOCKMESSAGES */;
        return S_OK;
    }
    HRESULT WINAPI GetCurrentLogicalThreadId(GUID *id) override { if (!id) return E_POINTER; *id = logical_id(); return S_OK; }
    HRESULT WINAPI SetCurrentLogicalThreadId(const GUID &id) override { logical_id() = id; return S_OK; }
    static GUID &logical_id() { static thread_local GUID g; return g; }
};
ComContext mta_context;
thread_local ComContext *sta_context;
ComContext *current_context(void)
{
    bool implicit; int a = current_apartment(&implicit);
    if (a == APT_STA || a == APT_MAINSTA) { if (!sta_context) sta_context = new ComContext(); return sta_context; }
    return &mta_context;   /* the MTA (also the implicit one) */
}
}
static WINAPI LONG tt_CoGetContextToken(ULONG_PTR *token)
{
    if (!token) return E_POINTER;
    bool implicit;
    if (current_apartment(&implicit) < 0) { *token = 0; return (LONG)0x800401F0; }   /* CO_E_NOTINITIALIZED */
    *token = (ULONG_PTR)(tt::IUnknown *)current_context();
    return S_OK;
}
static WINAPI LONG tt_CoGetObjectContext(const GUID &iid, void **out)
{
    if (!out) return E_POINTER;
    bool implicit;
    if (current_apartment(&implicit) < 0) { *out = NULL; return (LONG)0x800401F0; }
    return current_context()->QueryInterface(iid, out);
}
/* COM's wait: in an STA it keeps dispatching window messages (so cross-apartment calls and UI
 * stay alive), in the MTA it is a plain wait. COWAIT_WAITALL 1, COWAIT_ALERTABLE 2,
 * COWAIT_INPUTAVAILABLE 4; a timeout is RPC_S_CALLPENDING. */
static WINAPI LONG tt_CoWaitForMultipleHandles(DWORD flags, DWORD ms, ULONG n, const HANDLE *hs, DWORD *index)
{
    if (!index) return E_INVALIDARG;
    *index = 0;
    if (!n || !hs) return (LONG)0x80010120;   /* RPC_E_NO_SYNC */
    typedef DWORD (WINAPI *wfmo_t)(DWORD, const HANDLE *, BOOL, DWORD, BOOL);
    typedef DWORD (WINAPI *mwfmo_t)(DWORD, const HANDLE *, DWORD, DWORD, DWORD);
    typedef BOOL (WINAPI *peek_t)(void *, HWND, UINT, UINT, UINT);
    typedef BOOL (WINAPI *tm_t)(const void *);
    typedef LRESULT (WINAPI *dm_t)(const void *);
    static wfmo_t wfmo = (wfmo_t)tt_builtin_lookup("kernel32", "WaitForMultipleObjectsEx");
    static mwfmo_t mwfmo = (mwfmo_t)tt_builtin_lookup("user32", "MsgWaitForMultipleObjectsEx");
    static peek_t peek = (peek_t)tt_builtin_lookup("user32", "PeekMessageW");
    static tm_t tmsg = (tm_t)tt_builtin_lookup("user32", "TranslateMessage");
    static dm_t dmsg = (dm_t)tt_builtin_lookup("user32", "DispatchMessageW");
    bool all = flags & 1, alertable = flags & 2;
    bool implicit; int apt = current_apartment(&implicit);
    bool pump = (apt == APT_STA || apt == APT_MAINSTA) && mwfmo && peek && n < 64;
    DWORD r;
    if (!pump) r = wfmo(n, hs, all, ms, alertable);
    else {
        uint64_t start = tt_monotonic_100ns();
        for (;;) {
            DWORD left = ms;
            if (ms != INFINITE) { uint64_t el = (tt_monotonic_100ns() - start) / 10000; left = el >= ms ? 0 : ms - (DWORD)el; }
            r = mwfmo(n, hs, left, 0x04FF /* QS_ALLINPUT */, (all ? 1 : 0) | (alertable ? 2 : 0) | 4 /* MWMO_INPUTAVAILABLE */);
            if (r != WAIT_OBJECT_0 + n) break;
            if (flags & 4) { r = WAIT_OBJECT_0 + n; break; }   /* COWAIT_INPUTAVAILABLE: return to the caller */
            MSG m;
            while (peek(&m, NULL, 0, 0, 1 /* PM_REMOVE */)) { tmsg(&m); dmsg(&m); }
        }
    }
    if (r == WAIT_TIMEOUT) return (LONG)0x80010115;          /* RPC_S_CALLPENDING */
    if (r == WAIT_IO_COMPLETION) { *index = WAIT_IO_COMPLETION; return S_OK; }
    if (r == WAIT_FAILED) { DWORD e = tt_get_last_error(); return e ? (LONG)(0x80070000u | (e & 0xFFFF)) : E_FAIL; }   /* HRESULT_FROM_WIN32 */
    if (r >= WAIT_ABANDONED_0 && r < WAIT_ABANDONED_0 + n) { *index = r; return S_OK; }   /* the wait value tells the caller it was abandoned */
    *index = r - WAIT_OBJECT_0;
    return S_OK;
}
/* CoWaitForMultipleObjects (Windows 8+): CWMO_DEFAULT 0, CWMO_DISPATCH_CALLS 1, CWMO_DISPATCH_WINDOW_MESSAGES 2 */
static WINAPI LONG tt_CoWaitForMultipleObjects(DWORD flags, DWORD ms, ULONG n, const HANDLE *hs, DWORD *index)
{
    (void)flags;
    return tt_CoWaitForMultipleHandles(0, ms, n, hs, index);
}
TT_EXPORTS("ole32", ole32_apartment, TT_X(CoGetApartmentType), TT_X(CoGetContextToken), TT_X(CoGetObjectContext),
    TT_X(CoWaitForMultipleHandles), TT_X(CoWaitForMultipleObjects))
static WINAPI LONG tt_OleInitialize(void *r) { return tt_CoInitializeEx(r, 2); }
static WINAPI void tt_OleUninitialize(void) { tt_CoUninitialize(); }
/* builtin COM classes register themselves with TT_COM_CLASS (com.h) */
static tt_com_class *com_classes;
void tt_com_register(tt_com_class *c) { c->next = com_classes; com_classes = c; }
static tt_com_class *com_find(const GUID &clsid)
{
    for (tt_com_class *c = com_classes; c; c = c->next) if (*c->clsid == clsid) return c;
    return nullptr;
}
HRESULT tt_com_create(const GUID &clsid, const GUID &iid, void **out)
{
    tt_com_class *c = com_find(clsid);
    if (!c) {
        TT_TRACE("CoCreateInstance({%08x-%04x-%04x-...}) -> class not registered\n", clsid.d1, clsid.d2, clsid.d3);
        *out = nullptr;
        return REGDB_E_CLASSNOTREG;
    }
    TT_TRACE("CoCreateInstance(%s)\n", c->name);
    return c->create(iid, out);
}

namespace {
struct IClassFactory : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};
class ClassFactory final : public tt::Com<ClassFactory, IClassFactory> {
    tt_com_class *cls_;
public:
    explicit ClassFactory(tt_com_class *c) : cls_(c) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IClassFactory }); }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (outer) { *out = nullptr; return CLASS_E_NOAGGREGATION; }
        return cls_->create(iid, out);
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};
}

/* the class factory of a builtin class; CoGetClassObject/CoCreateInstance live in com_runtime.cpp */
HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out)
{
    tt_com_class *cls = com_find(clsid);
    if (!cls) { *out = nullptr; return REGDB_E_CLASSNOTREG; }
    ClassFactory *f = new ClassFactory(cls);
    HRESULT hr = f->QueryInterface(iid, out);
    f->Release();
    return hr;
}
static WINAPI void *tt_CoTaskMemAlloc(SIZE_T n) { return tt_heap_alloc(n ? n : 1, false); }
static WINAPI void *tt_CoTaskMemRealloc(void *p, SIZE_T n) { return tt_heap_realloc(p, n ? n : 1, false); }
static WINAPI void tt_CoTaskMemFree(void *p) { tt_heap_free(p); }
static WINAPI LONG tt_CoCreateGuid(GUID *g) { syscall(SYS_getrandom, g, sizeof *g, 0); g->d3 = (WORD)((g->d3 & 0x0FFF) | 0x4000); g->d4[0] = (BYTE)((g->d4[0] & 0x3F) | 0x80); return S_OK; }
static WINAPI int tt_StringFromGUID2(const GUID *g, LPWSTR s, int n)
{
    char b[40]; snprintf(b, sizeof b, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", g->d1, g->d2, g->d3, g->d4[0], g->d4[1], g->d4[2], g->d4[3], g->d4[4], g->d4[5], g->d4[6], g->d4[7]);
    if (n < 39) return 0;
    tt_utf8_to_utf16(b, -1, s, n); return 39;
}
static WINAPI LONG tt_CLSIDFromString(LPCWSTR s, GUID *g)
{
    char *a = tt_w2u(s, -1); unsigned d4[8];
    int r = sscanf(a, "{%8x-%4hx-%4hx-%2x%2x-%2x%2x%2x%2x%2x%2x}", &g->d1, &g->d2, &g->d3, &d4[0], &d4[1], &d4[2], &d4[3], &d4[4], &d4[5], &d4[6], &d4[7]);
    free(a);
    for (int i = 0; i < 8; i++) g->d4[i] = (BYTE)d4[i];
    return r == 11 ? S_OK : (LONG)0x800401F3;
}
static WINAPI LONG tt_PropVariantClear(PROPVARIANT *p)
{
    if (!p) return S_OK;
    if (p->vt == VT_LPWSTR) free(p->pwszVal);
    else if (p->vt == VT_BLOB) free(p->blob.pBlobData);
    else if (p->vt == VT_CLSID) free(p->puuid);
    memset(p, 0, sizeof *p);
    return S_OK;
}

static WINAPI LONG tt_CoInitializeSecurity(void *a, LONG b, void *c, void *d, DWORD e, DWORD f, void *g, DWORD h, void *i) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i; return S_OK; }
static WINAPI LONG tt_CoSetProxyBlanket(void *a, DWORD b, DWORD c, void *d, DWORD e, DWORD f, void *g, DWORD h) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; return S_OK; }
static WINAPI LONG tt_CoRegisterMessageFilter(void *a, void **b) { (void)a; if (b) *b = NULL; return S_OK; }

TT_EXPORTS("ole32", ole32,
    TT_X(CoInitializeEx), TT_X(CoInitialize), TT_X(CoUninitialize), TT_X(OleInitialize), TT_X(OleUninitialize),
    TT_X(CoIncrementMTAUsage), TT_X(CoDecrementMTAUsage), TT_X(CoTaskMemAlloc), TT_X(CoTaskMemRealloc), TT_X(CoTaskMemFree), TT_X(CoCreateGuid),
    TT_X(StringFromGUID2), TT_X(CLSIDFromString), { "IIDFromString", (void *)tt_CLSIDFromString }, TT_X(PropVariantClear),
    TT_X(CoInitializeSecurity), TT_X(CoSetProxyBlanket), TT_X(CoRegisterMessageFilter))

/* ------------------------------------------------------------------ winmm, dwmapi, imm32, version, setupapi, dbghelp, hid */

/* the finest period any caller asked for drives the KUSER_SHARED_DATA clocks (kuser.cpp), as
 * timeBeginPeriod drives the clock interrupt on Windows */
static int period_refs[16];   /* periods 1..15 ms; coarser ones change nothing */
static pthread_mutex_t period_lock = PTHREAD_MUTEX_INITIALIZER;
static void period_apply_locked(void)
{
    extern void tt_kuser_set_period(UINT ms);
    UINT best = 0;
    for (UINT i = 1; i < 16 && !best; i++) if (period_refs[i]) best = i;
    tt_kuser_set_period(best);
}
static WINAPI UINT tt_timeBeginPeriod(UINT p)
{
    if (!p) return 97;   /* TIMERR_NOCANDO */
    if (p < 16) { pthread_mutex_lock(&period_lock); period_refs[p]++; period_apply_locked(); pthread_mutex_unlock(&period_lock); }
    return 0;
}
static WINAPI UINT tt_timeEndPeriod(UINT p)
{
    if (!p) return 97;
    if (p < 16) {
        pthread_mutex_lock(&period_lock);
        bool ok = period_refs[p] > 0;
        if (ok) { period_refs[p]--; period_apply_locked(); }
        pthread_mutex_unlock(&period_lock);
        if (!ok) return 97;
    }
    return 0;
}
static WINAPI UINT tt_timeGetDevCaps(UINT *c, UINT n) { if (n >= 8) { c[0] = 1; c[1] = 1000000; } return 0; }
static WINAPI DWORD tt_winmm_timeGetTime(void) { return (DWORD)(tt_monotonic_100ns() / 10000); }
static WINAPI UINT tt_midiOutGetNumDevs(void) { return 0; }
static WINAPI UINT tt_joyGetNumDevs(void) { return 0; }
static WINAPI UINT tt_joyGetPosEx(UINT i, void *p) { (void)i; (void)p; return 167; /* JOYERR_UNPLUGGED */ }
static WINAPI UINT tt_joyGetDevCapsW(UINT_PTR i, void *c, UINT n) { (void)i; (void)c; (void)n; return 167; }
static WINAPI BOOL tt_PlaySoundW(LPCWSTR s, HMODULE m, DWORD f) { (void)s; (void)m; (void)f; return TRUE; }
static WINAPI UINT tt_timeSetEvent(UINT d, UINT r, void *cb, DWORD_PTR u, UINT f) { (void)d; (void)r; (void)cb; (void)u; (void)f; TT_FIXME("timeSetEvent\n"); return 1; }
static WINAPI UINT tt_timeKillEvent(UINT id) { (void)id; return 0; }

static WINAPI LONG tt_DwmIsCompositionEnabled(BOOL *e) { *e = TRUE; return S_OK; }
static WINAPI LONG tt_DwmFlush(void) { struct timespec ts = { 0, 1000000 }; nanosleep(&ts, NULL); return S_OK; }
static WINAPI LONG tt_DwmGetWindowAttribute(HWND h, DWORD a, void *v, DWORD n)
{
    tt_window *w = tt_window_get(h);
    if (a == 9 /* DWMWA_EXTENDED_FRAME_BOUNDS */ && w && n >= 16) { memcpy(v, &w->rect, 16); return S_OK; }
    if (n >= 4) memset(v, 0, n);
    return S_OK;
}
static WINAPI LONG tt_DwmSetWindowAttribute(HWND h, DWORD a, const void *v, DWORD n) { (void)h; (void)a; (void)v; (void)n; return S_OK; }
static WINAPI LONG tt_DwmExtendFrameIntoClientArea(HWND h, const void *m) { (void)h; (void)m; return S_OK; }
static WINAPI LONG tt_DwmEnableMMCSS(BOOL e) { (void)e; return S_OK; }
static WINAPI LONG tt_DwmGetCompositionTimingInfo(HWND h, void *t)
{
    (void)h; uint8_t *b = ((uint8_t*)t); UINT sz = *(UINT *)b; memset(b + 4, 0, sz - 4);
    tt_monitor *m = tt_wl_monitor(0);
    *(UINT *)(b + 4) = (UINT)m->refresh_mhz; *(UINT *)(b + 8) = 1000;   /* rateRefresh */
    *(ULONGLONG *)(b + 12) = (ULONGLONG)(10000000000LL / (m->refresh_mhz ? m->refresh_mhz : 60000));   /* qpcRefreshPeriod */
    return S_OK;
}
static WINAPI LONG tt_DwmGetColorizationColor(DWORD *c, BOOL *o) { *c = 0xFF336699; *o = TRUE; return S_OK; }
static WINAPI LONG tt_DwmEnableBlurBehindWindow(HWND h, const void *b) { (void)h; (void)b; return S_OK; }

static WINAPI HANDLE tt_ImmGetContext(HWND h) { (void)h; return NULL; }
static WINAPI BOOL tt_ImmReleaseContext(HWND h, HANDLE c) { (void)h; (void)c; return TRUE; }
static WINAPI HANDLE tt_ImmAssociateContext(HWND h, HANDLE c) { (void)h; (void)c; return NULL; }
static WINAPI BOOL tt_ImmAssociateContextEx(HWND h, HANDLE c, DWORD f) { (void)h; (void)c; (void)f; return TRUE; }
static WINAPI BOOL tt_ImmDisableIME(DWORD t) { (void)t; return TRUE; }
static WINAPI LONG tt_ImmGetCompositionStringW(HANDLE c, DWORD i, void *b, DWORD n) { (void)c; (void)i; (void)b; (void)n; return 0; }
static WINAPI BOOL tt_ImmSetCompositionWindow(HANDLE c, void *f) { (void)c; (void)f; return TRUE; }
static WINAPI BOOL tt_ImmSetCandidateWindow(HANDLE c, void *f) { (void)c; (void)f; return TRUE; }
static WINAPI BOOL tt_ImmGetOpenStatus(HANDLE c) { (void)c; return FALSE; }
static WINAPI BOOL tt_ImmSetOpenStatus(HANDLE c, BOOL o) { (void)c; (void)o; return TRUE; }
static WINAPI BOOL tt_ImmNotifyIME(HANDLE c, DWORD a, DWORD i, DWORD v) { (void)c; (void)a; (void)i; (void)v; return TRUE; }
static WINAPI HWND tt_ImmGetDefaultIMEWnd(HWND h) { (void)h; return NULL; }
static WINAPI BOOL tt_ImmIsIME(HANDLE l) { (void)l; return FALSE; }


static WINAPI HANDLE tt_SetupDiGetClassDevsW(const GUID *g, LPCWSTR e, HWND p, DWORD f) { (void)g; (void)e; (void)p; (void)f; return INVALID_HANDLE_VALUE; }
static WINAPI HANDLE tt_SetupDiGetClassDevsA(const GUID *g, LPCSTR e, HWND p, DWORD f) { (void)e; return tt_SetupDiGetClassDevsW(g, NULL, p, f); }
static WINAPI BOOL tt_SetupDiEnumDeviceInterfaces(HANDLE s, void *d, const GUID *g, DWORD i, void *o) { (void)s; (void)d; (void)g; (void)i; (void)o; tt_set_last_error(ERROR_NO_MORE_ITEMS); return FALSE; }
static WINAPI BOOL tt_SetupDiGetDeviceInterfaceDetailW(HANDLE s, void *d, void *o, DWORD n, DWORD *r, void *i) { (void)s; (void)d; (void)o; (void)n; (void)r; (void)i; return FALSE; }
static WINAPI HANDLE tt_SetupDiOpenDevRegKey(HANDLE s, void *d, DWORD sc, DWORD p, DWORD t, DWORD a) { (void)s; (void)d; (void)sc; (void)p; (void)t; (void)a; return INVALID_HANDLE_VALUE; }
static WINAPI BOOL tt_SetupDiDestroyDeviceInfoList(HANDLE s) { (void)s; return TRUE; }
static WINAPI BOOL tt_SetupDiEnumDeviceInfo(HANDLE s, DWORD i, void *d) { (void)s; (void)i; (void)d; tt_set_last_error(ERROR_NO_MORE_ITEMS); return FALSE; }
static WINAPI BOOL tt_SetupDiGetDeviceRegistryPropertyW(HANDLE s, void *d, DWORD p, DWORD *t, BYTE *b, DWORD n, DWORD *r) { (void)s; (void)d; (void)p; (void)t; (void)b; (void)n; (void)r; return FALSE; }
/* the alias of a device interface in another interface class. No device set holds interfaces yet
 * (SetupDiGetClassDevs fails), so a set handle is never valid. */
static WINAPI BOOL tt_SetupDiGetDeviceInterfaceAlias(HANDLE set, void *iface, const GUID *alias_class, void *alias)
{
    (void)alias_class; (void)alias;
    if (!set || set == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!iface) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}
static WINAPI void tt_HidD_GetHidGuid(GUID *g) { memset(g, 0, sizeof *g); g->d1 = 0x4D1E55B2; g->d2 = 0xF16F; g->d3 = 0x11CF; }

static WINAPI BOOL tt_SymInitialize(HANDLE p, LPCSTR s, BOOL i) { (void)p; (void)s; (void)i; return TRUE; }
static WINAPI BOOL tt_SymCleanup(HANDLE p) { (void)p; return TRUE; }
static WINAPI DWORD tt_SymSetOptions(DWORD o) { return o; }
static WINAPI BOOL tt_SymFromAddr(HANDLE p, DWORD64 a, DWORD64 *d, void *s) { (void)p; (void)a; (void)d; (void)s; return FALSE; }
static WINAPI BOOL tt_MiniDumpWriteDump(HANDLE p, DWORD id, HANDLE f, int t, void *e, void *u, void *c) { (void)p; (void)id; (void)f; (void)t; (void)e; (void)u; (void)c; return FALSE; }
static WINAPI BOOL tt_StackWalk64(DWORD m, HANDLE p, HANDLE t, void *f, void *c, void *r, void *fa, void *mb, void *tr) { (void)m; (void)p; (void)t; (void)f; (void)c; (void)r; (void)fa; (void)mb; (void)tr; return FALSE; }

TT_EXPORTS("winmm", winmm,
    TT_X(timeBeginPeriod), TT_X(timeEndPeriod), TT_X(timeGetDevCaps), { "timeGetTime", (void *)tt_winmm_timeGetTime },
    TT_X(midiOutGetNumDevs), TT_X(joyGetNumDevs), TT_X(joyGetPosEx), TT_X(joyGetDevCapsW), TT_X(PlaySoundW), TT_X(timeSetEvent), TT_X(timeKillEvent))
TT_EXPORTS("dwmapi", dwmapi,
    TT_X(DwmIsCompositionEnabled), TT_X(DwmFlush), TT_X(DwmGetWindowAttribute), TT_X(DwmSetWindowAttribute), TT_X(DwmExtendFrameIntoClientArea),
    TT_X(DwmEnableMMCSS), TT_X(DwmGetCompositionTimingInfo), TT_X(DwmGetColorizationColor), TT_X(DwmEnableBlurBehindWindow))
TT_EXPORTS("imm32", imm32,
    TT_X(ImmGetContext), TT_X(ImmReleaseContext), TT_X(ImmAssociateContext), TT_X(ImmAssociateContextEx), TT_X(ImmDisableIME),
    TT_X(ImmGetCompositionStringW), TT_X(ImmSetCompositionWindow), TT_X(ImmSetCandidateWindow), TT_X(ImmGetOpenStatus), TT_X(ImmSetOpenStatus),
    TT_X(ImmNotifyIME), TT_X(ImmGetDefaultIMEWnd), TT_X(ImmIsIME))
TT_EXPORTS("setupapi", setupapi,
    TT_X(SetupDiGetClassDevsW), TT_X(SetupDiGetClassDevsA), TT_X(SetupDiEnumDeviceInterfaces), TT_X(SetupDiGetDeviceInterfaceDetailW), TT_X(SetupDiOpenDevRegKey),
    TT_X(SetupDiDestroyDeviceInfoList), TT_X(SetupDiEnumDeviceInfo), TT_X(SetupDiGetDeviceRegistryPropertyW), TT_X(SetupDiGetDeviceInterfaceAlias), TT_X(HidD_GetHidGuid))
TT_EXPORTS("dbghelp", dbghelp,
    TT_X(SymInitialize), TT_X(SymCleanup), TT_X(SymSetOptions), TT_X(SymFromAddr), TT_X(MiniDumpWriteDump), TT_X(StackWalk64))

/* ------------------------------------------------------------------ kernel32/advapi32/msvcrt extras DXVK imports */

static WINAPI BOOL tt_DeviceIoControl(HANDLE h, DWORD c, void *i, DWORD in, void *o, DWORD on, DWORD *r, void *ov) { (void)h; (void)c; (void)i; (void)in; (void)o; (void)on; (void)ov; if (r) *r = 0; tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
static WINAPI BOOL tt_GetThreadContext(HANDLE h, CONTEXT *c)
{
    if (h == (HANDLE)(LONG_PTR)-2) { void (WINAPI *cap)(CONTEXT *) = ((void (WINAPI *)(CONTEXT*))tt_builtin_lookup("kernel32", "RtlCaptureContext")); DWORD f = c->ContextFlags; cap(c); c->ContextFlags = f; return TRUE; }
    extern BOOL tt_thread_context(HANDLE h, CONTEXT *c, bool set);
    return tt_thread_context(h, c, false);
}
static WINAPI BOOL tt_SetThreadContext(HANDLE h, const CONTEXT *c) { extern BOOL tt_thread_context(HANDLE h, CONTEXT *c, bool set); return tt_thread_context(h, (CONTEXT *)c, true); }
static WINAPI HANDLE tt_OpenProcess(DWORD a, BOOL i, DWORD pid)
{
    (void)a;
    extern HANDLE tt_spawn_open(DWORD pid);
    HANDLE h = pid ? tt_spawn_open(pid) : NULL;   /* our own pid gets a real handle too, as on Windows */
    if (h && i) tt_handle_set_flags(h, 1, 1);
    if (!h) tt_set_last_error(ERROR_INVALID_PARAMETER);   /* what Windows returns for a process that does not exist */
    return h;
}
static WINAPI BOOL tt_ProcessIdToSessionId(DWORD pid, DWORD *s) { (void)pid; *s = 1; return TRUE; }
static WINAPI BOOL tt_AllocateLocallyUniqueId(void *luid) { static uint64_t next = 0x1000; uint64_t v = __atomic_add_fetch(&next, 1, __ATOMIC_RELAXED); memcpy(luid, &v, 8); return TRUE; }
static WINAPI LONG tt_RegNotifyChangeKeyValue(HANDLE k, BOOL s, DWORD f, HANDLE e, BOOL a) { (void)k; (void)s; (void)f; (void)e; (void)a; return 0; }
static WINAPI BOOL tt_GetModuleInformation(HANDLE p, HMODULE m, void *mi, DWORD n)
{
    (void)p; (void)n; tt_module *mod = tt_find_module_by_addr(m);
    if (!mod) return FALSE;
    struct MODULEINFO_ { void *lpBaseOfDll; DWORD SizeOfImage; void *EntryPoint; } *o = (MODULEINFO_ *)mi;
    if (n < sizeof *o) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    o->lpBaseOfDll = mod->base; o->SizeOfImage = (DWORD)mod->size; o->EntryPoint = mod->entry;
    return TRUE;
}
static WINAPI BOOL tt_K32EnumProcessModules(HANDLE p, HMODULE *mods, DWORD cb, DWORD *need)
{
    (void)p; DWORD n = 0;
    for (tt_module *m = tt_modules; m; m = m->next) { if ((n + 1) * 8 <= cb) mods[n] = m->base; n++; }
    *need = n * 8;
    return TRUE;
}
static WINAPI DWORD tt_K32GetModuleBaseNameW(HANDLE p, HMODULE m, LPWSTR b, DWORD n)
{
    (void)p; tt_module *mod = m ? tt_find_module_by_addr(m) : tt_main_module;
    if (!mod) return 0;
    return (DWORD)(tt_utf8_to_utf16(mod->name, -1, b, (int)n) - 1);
}
typedef struct { DWORD cb, PageFaultCount; SIZE_T PeakWorkingSetSize, WorkingSetSize, a, b, c, d, PagefileUsage, PeakPagefileUsage, PrivateUsage; } PMC;
static WINAPI BOOL tt_K32GetProcessMemoryInfo(HANDLE p, PMC *c, DWORD n)
{
    (void)p; memset((uint8_t *)c + 4, 0, n - 4);
    FILE *f = fopen("/proc/self/statm", "r"); unsigned long sz = 0, rss = 0;
    if (f) { if (fscanf(f, "%lu %lu", &sz, &rss) != 2) {} fclose(f); }
    c->WorkingSetSize = c->PeakWorkingSetSize = rss * 4096; c->PagefileUsage = c->PrivateUsage = c->PeakPagefileUsage = rss * 4096;
    return TRUE;
}
typedef unsigned (WINAPI *beginthread_fn)(void *);
static CDECL uintptr_t tt__beginthreadex(void *sec, unsigned stack, beginthread_fn fn, void *arg, unsigned flags, unsigned *tid)
{
    HANDLE (WINAPI *ct)(void *, SIZE_T, void *, void *, DWORD, DWORD *) = ((void* (WINAPI *)(void*, SIZE_T, void*, void*, DWORD, DWORD*))tt_builtin_lookup("kernel32", "CreateThread"));
    DWORD t = 0; HANDLE h = ct(sec, stack, (void *)fn, arg, flags, &t);
    if (tid) *tid = t;
    return (uintptr_t)h;
}
static CDECL void tt__endthreadex(unsigned code) { void (WINAPI *et)(DWORD) = ((void (WINAPI *)(DWORD))tt_builtin_lookup("kernel32", "ExitThread")); et(code); }
static CDECL uintptr_t tt__beginthread(void (WINAPI *fn)(void *), unsigned stack, void *arg) { return tt__beginthreadex(NULL, stack, (beginthread_fn)(void *)fn, arg, 0, NULL); }
static CDECL void tt__endthread(void) { tt__endthreadex(0); }
static CDECL void tt__assert(const char *m, const char *f, unsigned l) { tt_log("assertion failed: %s (%s:%u)\n", m, f, l); tt_exit_process(3); }
static CDECL void tt__wassert(const WCHAR *m, const WCHAR *f, unsigned l) { char *a = tt_w2u(m, -1), *b = tt_w2u(f, -1); tt__assert(a, b, l); }
static CDECL int64_t tt__filelengthi64(int fd) { struct stat st; return fstat(fd, &st) ? -1 : st.st_size; }
static CDECL LONG tt__filelength(int fd) { return (LONG)tt__filelengthi64(fd); }
static CDECL int tt_wcscoll(const WCHAR *a, const WCHAR *b) { while (*a && *a == *b) { a++; b++; } return *a - *b; }
static CDECL size_t tt_wcsxfrm(WCHAR *d, const WCHAR *s, size_t n) { size_t l = tt_wcslen(s); if (d && n) { size_t c = l < n ? l + 1 : n; memcpy(d, s, c * 2); } return l; }
extern void *tt_builtin_lookup(const char *, const char *);
static CDECL WCHAR tt_getwc(void *f) { WCHAR (CDECL *g)(void *) = ((WCHAR (CDECL *)(void*))tt_builtin_lookup("msvcrt", "fgetwc")); return g(f); }
static CDECL WCHAR tt_putwc(WCHAR c, void *f) { int (CDECL *p)(WCHAR, void *) = ((int (CDECL *)(WCHAR, void*))tt_builtin_lookup("msvcrt", "fputwc")); return (WCHAR)p(c, f); }
static CDECL WCHAR tt_ungetwc(WCHAR c, void *f) { int (CDECL *u)(int, void *) = ((int (CDECL *)(int, void*))tt_builtin_lookup("msvcrt", "ungetc")); return u(c, f) < 0 ? 0xFFFF : c; }

TT_EXPORTS("kernel32", k32extra,
    TT_X(DeviceIoControl), TT_X(GetThreadContext), TT_X(SetThreadContext), TT_X(OpenProcess), TT_X(ProcessIdToSessionId),
    TT_X(AllocateLocallyUniqueId), TT_X(RegNotifyChangeKeyValue), { "K32GetModuleInformation", (void *)tt_GetModuleInformation },
    { "GetModuleInformation", (void *)tt_GetModuleInformation }, TT_X(K32EnumProcessModules), { "EnumProcessModules", (void *)tt_K32EnumProcessModules },
    TT_X(K32GetModuleBaseNameW), TT_X(K32GetProcessMemoryInfo), { "GetProcessMemoryInfo", (void *)tt_K32GetProcessMemoryInfo })
TT_EXPORTS("msvcrt", crtextra,
    TT_X(_beginthreadex), TT_X(_endthreadex), TT_X(_beginthread), TT_X(_endthread), TT_X(_assert), TT_X(_wassert), TT_X(_filelengthi64),
    TT_X(_filelength), TT_X(wcscoll), TT_X(wcsxfrm), TT_X(getwc), TT_X(putwc), TT_X(ungetwc))

/* ---- ProgIDs: HKCR\<ProgID>\CLSID first (native COM servers), then the builtin classes ---- */
struct progid_entry { const char *progid; const GUID *clsid; progid_entry *next; };
static progid_entry *progids;
void tt_com_register_progid(const char *progid, const GUID *clsid)
{
    progid_entry *e = (progid_entry *)calloc(1, sizeof *e);
    e->progid = progid; e->clsid = clsid; e->next = progids; progids = e;
}
static WINAPI HRESULT tt_CLSIDFromProgID(LPCWSTR progid, GUID *out)
{
    if (!progid || !out) return E_INVALIDARG;
    typedef LONG (WINAPI *rgv_fn)(void *, LPCWSTR, LPCWSTR, DWORD, DWORD *, void *, DWORD *);
    static rgv_fn rgv = (rgv_fn)tt_builtin_lookup("advapi32", "RegGetValueW");
    if (rgv) {
        WCHAR key[300], val[64]; DWORD len = sizeof val;
        size_t n = tt_wcslen(progid);
        if (n < 280) {
            memcpy(key, progid, n * 2);
            const char *suffix = "\\CLSID"; for (size_t i = 0; i <= 6; i++) key[n + i] = (WCHAR)suffix[i];
            if (!rgv((void *)(ULONG_PTR)0x80000000 /* HKEY_CLASSES_ROOT */, key, NULL, 0x2 /* RRF_RT_REG_SZ */, NULL, val, &len) && !tt_CLSIDFromString(val, out))
                return S_OK;
        }
    }
    char *a = tt_w2u(progid, -1);
    for (progid_entry *e = progids; e; e = e->next)
        if (!strcasecmp(e->progid, a)) { free(a); *out = *e->clsid; return S_OK; }
    free(a);
    memset(out, 0, sizeof *out);
    return (HRESULT)0x800401F3;   /* CO_E_CLASSSTRING */
}
static WINAPI HRESULT tt_CLSIDFromProgIDEx(LPCWSTR progid, GUID *out) { return tt_CLSIDFromProgID(progid, out); }
static WINAPI HRESULT tt_ProgIDFromCLSID(const GUID *clsid, LPWSTR *out)
{
    if (!clsid || !out) return E_INVALIDARG;
    for (progid_entry *e = progids; e; e = e->next)
        if (*e->clsid == *clsid) {
            /* the most specific (longest) name registered for the class */
            const char *best = e->progid;
            for (progid_entry *f = e->next; f; f = f->next) if (*f->clsid == *clsid && strlen(f->progid) > strlen(best)) best = f->progid;
            size_t n = strlen(best);
            WCHAR *w = (WCHAR *)tt_heap_alloc((n + 1) * 2, false);   /* CoTaskMemFree */
            for (size_t i = 0; i <= n; i++) w[i] = (WCHAR)best[i];
            *out = w;
            return S_OK;
        }
    *out = NULL;
    return REGDB_E_CLASSNOTREG;
}
TT_EXPORTS("ole32", ole32_progid, TT_X(CLSIDFromProgID), TT_X(CLSIDFromProgIDEx), TT_X(ProgIDFromCLSID))
