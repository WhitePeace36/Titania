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

static WINAPI HDC tt_GetDC(HWND h) { (void)h; return (HDC)(uintptr_t)0xDC000; }
static WINAPI HDC tt_GetWindowDC(HWND h) { (void)h; return (HDC)(uintptr_t)0xDC000; }
static WINAPI HDC tt_GetDCEx(HWND h, void *r, DWORD f) { (void)h; (void)r; (void)f; return (HDC)(uintptr_t)0xDC000; }
static WINAPI int tt_ReleaseDC(HWND h, HDC dc) { (void)h; (void)dc; return 1; }
typedef struct { HDC hdc; BOOL fErase; RECT rcPaint; BOOL fRestore, fIncUpdate; BYTE rgbReserved[32]; } PAINTSTRUCT;
static WINAPI HDC tt_BeginPaint(HWND h, PAINTSTRUCT *ps)
{
    tt_window *w = tt_window_get(h);
    memset(ps, 0, sizeof *ps);
    ps->hdc = (HDC)(uintptr_t)0xDC000;
    if (w) { ps->rcPaint = (RECT){ 0, 0, w->client.right - w->client.left, w->client.bottom - w->client.top }; w->needs_paint = false; }
    return ps->hdc;
}
static WINAPI BOOL tt_EndPaint(HWND h, const PAINTSTRUCT *ps) { (void)h; (void)ps; return TRUE; }
static WINAPI int tt_FillRect(HDC dc, const RECT *r, HBRUSH b) { (void)dc; (void)r; (void)b; return 1; }
static WINAPI int tt_FrameRect(HDC dc, const RECT *r, HBRUSH b) { (void)dc; (void)r; (void)b; return 1; }
static WINAPI HDC tt_CreateCompatibleDC(HDC dc) { (void)dc; return (HDC)(uintptr_t)0xDC001; }
static WINAPI HDC tt_CreateDCW(LPCWSTR a, LPCWSTR b, LPCWSTR c, const void *d) { (void)a; (void)b; (void)c; (void)d; return (HDC)(uintptr_t)0xDC002; }
static WINAPI HDC tt_CreateDCA(LPCSTR a, LPCSTR b, LPCSTR c, const void *d) { (void)a; (void)b; (void)c; (void)d; return (HDC)(uintptr_t)0xDC002; }
static WINAPI BOOL tt_DeleteDC(HDC dc) { (void)dc; return TRUE; }
static WINAPI int tt_GetDeviceCaps(HDC dc, int idx)
{
    (void)dc;
    tt_monitor *m = tt_wl_monitor(0);
    switch (idx) {
    case 8: return m->emu_w ? m->emu_w : m->logical_w;     /* HORZRES */
    case 10: return m->emu_h ? m->emu_h : m->logical_h;    /* VERTRES */
    case 12: return 32;                                    /* BITSPIXEL */
    case 14: return 1;                                     /* PLANES */
    case 24: return -1;                                    /* NUMCOLORS */
    case 88: case 90: return 96;                           /* LOGPIXELSX/Y */
    case 116: return (m->refresh_mhz + 500) / 1000;        /* VREFRESH */
    case 117: return m->native_w;                          /* DESKTOPVERTRES (approx) */
    case 118: return m->native_w;                          /* DESKTOPHORZRES */
    case 4: return 527; case 6: return 296;                /* HORZSIZE/VERTSIZE (mm) */
    default: return 0;
    }
}
static WINAPI HANDLE tt_GetStockObject(int i) { return (HANDLE)(uintptr_t)(0x50000 + i); }
static WINAPI HBRUSH tt_CreateSolidBrush(DWORD c) { return (HBRUSH)(uintptr_t)(0x1000000 | (c & 0xFFFFFF)); }
static WINAPI BOOL tt_DeleteObject(HANDLE h) { (void)h; return TRUE; }
static WINAPI HANDLE tt_SelectObject(HDC dc, HANDLE h) { (void)dc; return h; }
static WINAPI int tt_GetObjectW(HANDLE h, int n, void *b) { (void)h; if (b && n > 0) memset(b, 0, n); return 0; }
static WINAPI DWORD tt_SetTextColor(HDC dc, DWORD c) { (void)dc; (void)c; return 0; }
static WINAPI DWORD tt_SetBkColor(HDC dc, DWORD c) { (void)dc; (void)c; return 0xFFFFFF; }
static WINAPI int tt_SetBkMode(HDC dc, int m) { (void)dc; (void)m; return 1; }
static WINAPI BOOL tt_TextOutW(HDC dc, int x, int y, LPCWSTR s, int n) { (void)dc; (void)x; (void)y; (void)s; (void)n; return TRUE; }
static WINAPI BOOL tt_TextOutA(HDC dc, int x, int y, LPCSTR s, int n) { (void)dc; (void)x; (void)y; (void)s; (void)n; return TRUE; }
static WINAPI int tt_DrawTextW(HDC dc, LPCWSTR s, int n, RECT *r, UINT f) { (void)dc; (void)s; (void)n; (void)r; (void)f; return 16; }
static WINAPI HANDLE tt_CreateFontIndirectW(const void *lf) { (void)lf; return (HANDLE)(uintptr_t)0x50010; }
static WINAPI HANDLE tt_CreateFontW(int a, int b, int c, int d, int e, DWORD f, DWORD g, DWORD h, DWORD i, DWORD j, DWORD k, DWORD l, DWORD m, LPCWSTR n) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i; (void)j; (void)k; (void)l; (void)m; (void)n; return (HANDLE)(uintptr_t)0x50010; }
static WINAPI BOOL tt_GetTextExtentPoint32W(HDC dc, LPCWSTR s, int n, SIZE *sz) { (void)dc; (void)s; sz->cx = n * 8; sz->cy = 16; return TRUE; }
static WINAPI BOOL tt_GetTextMetricsW(HDC dc, void *tm) { (void)dc; memset(tm, 0, 60); ((LONG *)tm)[0] = 16; return TRUE; }
static WINAPI int tt_ChoosePixelFormat(HDC dc, const void *pfd) { (void)dc; (void)pfd; TT_FIXME("OpenGL (WGL) is not implemented yet; use Vulkan/D3D via DXVK (roadmap: WGL on EGL/Wayland)\n"); return 0; }
static WINAPI BOOL tt_SetPixelFormat(HDC dc, int f, const void *pfd) { (void)dc; (void)f; (void)pfd; return FALSE; }
static WINAPI int tt_DescribePixelFormat(HDC dc, int f, UINT n, void *pfd) { (void)dc; (void)f; (void)n; (void)pfd; return 0; }
static WINAPI BOOL tt_SwapBuffers(HDC dc) { (void)dc; return FALSE; }
static WINAPI BOOL tt_GetDeviceGammaRamp(HDC dc, void *r) { (void)dc; WORD *w = ((WORD*)r); for (int c = 0; c < 3; c++) for (int i = 0; i < 256; i++) w[c * 256 + i] = (WORD)(i * 257); return TRUE; }
static WINAPI BOOL tt_SetDeviceGammaRamp(HDC dc, void *r) { (void)dc; (void)r; return TRUE; }
static WINAPI HANDLE tt_CreateDIBSection(HDC dc, const void *bmi, UINT u, void **bits, HANDLE s, DWORD o)
{
    (void)dc; (void)u; (void)s; (void)o;
    const LONG *h = ((const LONG*)bmi); LONG w = h[1], hh = h[2] < 0 ? -h[2] : h[2]; WORD bpp = ((const WORD *)bmi)[7];
    size_t sz = (size_t)((w * bpp + 31) / 32 * 4) * hh;
    *bits = calloc(1, sz ? sz : 4);
    return (HANDLE)*bits;
}
static WINAPI HANDLE tt_CreateBitmap(int w, int h, UINT p, UINT b, const void *bits) { (void)w; (void)h; (void)p; (void)b; (void)bits; return (HANDLE)(uintptr_t)0x50020; }
static WINAPI HANDLE tt_CreateCompatibleBitmap(HDC dc, int w, int h) { (void)dc; (void)w; (void)h; return (HANDLE)(uintptr_t)0x50020; }
static WINAPI BOOL tt_BitBlt(HDC a, int x, int y, int w, int h, HDC b, int x2, int y2, DWORD rop) { (void)a; (void)x; (void)y; (void)w; (void)h; (void)b; (void)x2; (void)y2; (void)rop; return TRUE; }
static WINAPI BOOL tt_StretchBlt(HDC a, int x, int y, int w, int h, HDC b, int x2, int y2, int w2, int h2, DWORD rop) { (void)a; (void)x; (void)y; (void)w; (void)h; (void)b; (void)x2; (void)y2; (void)w2; (void)h2; (void)rop; return TRUE; }
static WINAPI int tt_StretchDIBits(HDC a, int x, int y, int w, int h, int x2, int y2, int w2, int h2, const void *bits, const void *bmi, UINT u, DWORD rop) { (void)a; (void)x; (void)y; (void)w; (void)h; (void)x2; (void)y2; (void)w2; (void)h2; (void)bits; (void)bmi; (void)u; (void)rop; return h2; }
static WINAPI int tt_SetDIBitsToDevice(HDC a, int x, int y, DWORD w, DWORD h, int x2, int y2, UINT s, UINT n, const void *b, const void *bmi, UINT u) { (void)a; (void)x; (void)y; (void)w; (void)h; (void)x2; (void)y2; (void)s; (void)b; (void)bmi; (void)u; return (int)n; }
static WINAPI HANDLE tt_CreateRectRgn(int a, int b, int c, int d) { (void)a; (void)b; (void)c; (void)d; return (HANDLE)(uintptr_t)0x50030; }
static WINAPI int tt_CombineRgn(HANDLE a, HANDLE b, HANDLE c, int m) { (void)a; (void)b; (void)c; (void)m; return 2; }
static WINAPI int tt_SetWindowRgn(HWND h, HANDLE r, BOOL b) { (void)h; (void)r; (void)b; return 1; }
static WINAPI int tt_GetRegionData(HANDLE r, DWORD n, void *d) { (void)r; (void)n; (void)d; return 0; }
static WINAPI int tt_SaveDC(HDC dc) { (void)dc; return 1; }
static WINAPI BOOL tt_RestoreDC(HDC dc, int n) { (void)dc; (void)n; return TRUE; }
static WINAPI int tt_EnumFontFamiliesExW(HDC dc, void *lf, void *fn, LPARAM l, DWORD f) { (void)dc; (void)lf; (void)fn; (void)l; (void)f; return 1; }
static WINAPI int tt_AddFontResourceExW(LPCWSTR n, DWORD f, void *r) { (void)n; (void)f; (void)r; return 1; }

/* D3DKMT: no kernel-mode display driver interface on Linux. DXVK treats failures as
 * "feature unavailable" (shared resources via KMT handles, keyed mutexes, scanline). */
#define KMT_UNSUPPORTED(name) static WINAPI NTSTATUS tt_##name(void *p) { (void)p; return STATUS_NOT_SUPPORTED; }
KMT_UNSUPPORTED(D3DKMTCloseAdapter) KMT_UNSUPPORTED(D3DKMTCreateDCFromMemory) KMT_UNSUPPORTED(D3DKMTCreateDevice) KMT_UNSUPPORTED(D3DKMTCreateKeyedMutex2)
KMT_UNSUPPORTED(D3DKMTDestroyAllocation) KMT_UNSUPPORTED(D3DKMTDestroyDCFromMemory) KMT_UNSUPPORTED(D3DKMTDestroyDevice) KMT_UNSUPPORTED(D3DKMTDestroyKeyedMutex)
KMT_UNSUPPORTED(D3DKMTDestroySynchronizationObject) KMT_UNSUPPORTED(D3DKMTEscape) KMT_UNSUPPORTED(D3DKMTOpenAdapterFromLuid) KMT_UNSUPPORTED(D3DKMTOpenKeyedMutex)
KMT_UNSUPPORTED(D3DKMTOpenResource2) KMT_UNSUPPORTED(D3DKMTOpenResourceFromNtHandle) KMT_UNSUPPORTED(D3DKMTOpenSyncObjectFromNtHandle)
KMT_UNSUPPORTED(D3DKMTOpenSynchronizationObject) KMT_UNSUPPORTED(D3DKMTQueryResourceInfo) KMT_UNSUPPORTED(D3DKMTQueryResourceInfoFromNtHandle)
KMT_UNSUPPORTED(D3DKMTShareObjects) KMT_UNSUPPORTED(D3DKMTOpenAdapterFromHdc) KMT_UNSUPPORTED(D3DKMTOpenAdapterFromGdiDisplayName)
KMT_UNSUPPORTED(D3DKMTEnumAdapters2) KMT_UNSUPPORTED(D3DKMTQueryAdapterInfo) KMT_UNSUPPORTED(D3DKMTCheckVidPnExclusiveOwnership)
KMT_UNSUPPORTED(D3DKMTSetVidPnSourceOwner) KMT_UNSUPPORTED(D3DKMTQueryVideoMemoryInfo) KMT_UNSUPPORTED(D3DKMTOpenAdapterFromDeviceName)
KMT_UNSUPPORTED(D3DKMTAcquireKeyedMutex) KMT_UNSUPPORTED(D3DKMTReleaseKeyedMutex)
static WINAPI NTSTATUS tt_D3DKMTGetScanLine(void *p)
{
    /* { D3DKMT_HANDLE hAdapter; VIDPN_SOURCE_ID; BOOLEAN InVerticalBlank; UINT ScanLine; } */
    uint8_t *b = ((uint8_t*)p); uint64_t t = tt_monotonic_100ns() % 166667;   /* ~60 Hz synthetic beam */
    b[8] = t > 160000; *(UINT *)(b + 12) = (UINT)(t * 1125 / 166667);
    return 0;
}

TT_EXPORTS("gdi32", gdi32,
    TT_X(GetDC), TT_X(GetWindowDC), TT_X(GetDCEx), TT_X(ReleaseDC), TT_X(BeginPaint), TT_X(EndPaint), TT_X(FillRect), TT_X(FrameRect),
    TT_X(CreateCompatibleDC), TT_X(CreateDCW), TT_X(CreateDCA), TT_X(DeleteDC), TT_X(GetDeviceCaps), TT_X(GetStockObject), TT_X(CreateSolidBrush),
    TT_X(DeleteObject), TT_X(SelectObject), TT_X(GetObjectW), { "GetObjectA", (void *)tt_GetObjectW }, TT_X(SetTextColor), TT_X(SetBkColor),
    TT_X(SetBkMode), TT_X(TextOutW), TT_X(TextOutA), TT_X(DrawTextW), TT_X(CreateFontIndirectW), TT_X(CreateFontW), TT_X(GetTextExtentPoint32W),
    TT_X(GetTextMetricsW), TT_X(ChoosePixelFormat), TT_X(SetPixelFormat), TT_X(DescribePixelFormat), TT_X(SwapBuffers), TT_X(GetDeviceGammaRamp),
    TT_X(SetDeviceGammaRamp), TT_X(CreateDIBSection), TT_X(CreateBitmap), TT_X(CreateCompatibleBitmap), TT_X(BitBlt), TT_X(StretchBlt),
    TT_X(StretchDIBits), TT_X(SetDIBitsToDevice), TT_X(CreateRectRgn), TT_X(CombineRgn), TT_X(SetWindowRgn), TT_X(GetRegionData), TT_X(SaveDC),
    TT_X(RestoreDC), TT_X(EnumFontFamiliesExW), TT_X(AddFontResourceExW),
    TT_X(D3DKMTCloseAdapter), TT_X(D3DKMTCreateDCFromMemory), TT_X(D3DKMTCreateDevice), TT_X(D3DKMTCreateKeyedMutex2), TT_X(D3DKMTDestroyAllocation),
    TT_X(D3DKMTDestroyDCFromMemory), TT_X(D3DKMTDestroyDevice), TT_X(D3DKMTDestroyKeyedMutex), TT_X(D3DKMTDestroySynchronizationObject),
    TT_X(D3DKMTEscape), TT_X(D3DKMTOpenAdapterFromLuid), TT_X(D3DKMTOpenKeyedMutex), TT_X(D3DKMTOpenResource2), TT_X(D3DKMTOpenResourceFromNtHandle),
    TT_X(D3DKMTOpenSyncObjectFromNtHandle), TT_X(D3DKMTOpenSynchronizationObject), TT_X(D3DKMTQueryResourceInfo),
    TT_X(D3DKMTQueryResourceInfoFromNtHandle), TT_X(D3DKMTShareObjects), TT_X(D3DKMTOpenAdapterFromHdc), TT_X(D3DKMTOpenAdapterFromGdiDisplayName),
    TT_X(D3DKMTEnumAdapters2), TT_X(D3DKMTQueryAdapterInfo), TT_X(D3DKMTCheckVidPnExclusiveOwnership), TT_X(D3DKMTSetVidPnSourceOwner),
    TT_X(D3DKMTQueryVideoMemoryInfo), TT_X(D3DKMTOpenAdapterFromDeviceName), TT_X(D3DKMTAcquireKeyedMutex), TT_X(D3DKMTReleaseKeyedMutex),
    TT_X(D3DKMTGetScanLine))

/* ------------------------------------------------------------------ shell32: known folders */

static void ensure_dir(const char *winpath) { char *u = tt_win_to_unix(winpath); char cmd[8]; (void)cmd; mkdir(u, 0755); free(u); }

static bool folder_path(int csidl, char *out, size_t n)
{
    char *v = NULL;
    switch (csidl & 0xFF) {
    case 0x1A: v = tt_env_get("APPDATA"); break;                         /* CSIDL_APPDATA */
    case 0x1C: v = tt_env_get("LOCALAPPDATA"); break;                    /* CSIDL_LOCAL_APPDATA */
    case 0x23: v = strdup("C:\\ProgramData"); break;                     /* CSIDL_COMMON_APPDATA */
    case 0x28: v = tt_env_get("USERPROFILE"); break;                     /* CSIDL_PROFILE */
    case 0x24: v = strdup("C:\\windows"); break;
    case 0x25: case 0x29: v = strdup("C:\\windows\\system32"); break;
    case 0x26: case 0x2A: v = strdup("C:\\Program Files"); break;
    case 0x2B: v = strdup("C:\\Program Files\\Common Files"); break;
    case 0x14: v = strdup("C:\\windows\\Fonts"); break;
    case 0x05: case 0x2E: { char *p = tt_env_get("USERPROFILE"); snprintf(out, n, "%s\\Documents", p); free(p); ensure_dir(out); return true; }
    case 0x10: case 0x00: { char *p = tt_env_get("USERPROFILE"); snprintf(out, n, "%s\\Desktop", p); free(p); ensure_dir(out); return true; }
    case 0x0D: case 0x0E: case 0x27: { char *p = tt_env_get("USERPROFILE"); snprintf(out, n, "%s\\Documents", p); free(p); return true; }
    default: return false;
    }
    if (!v) return false;
    snprintf(out, n, "%s", v); free(v);
    return true;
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
    default: free(up); *out = NULL; return E_FAIL;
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
static WINAPI HINSTANCE tt_ShellExecuteW(HWND h, LPCWSTR op, LPCWSTR file, LPCWSTR par, LPCWSTR dir, int sh)
{ (void)h; (void)op; (void)par; (void)dir; (void)sh; char *f = tt_w2u(file ? file : (LPCWSTR)u"", -1); tt_log("ShellExecute(%s) not supported\n", f); free(f); return (HINSTANCE)(uintptr_t)2; }
static WINAPI HINSTANCE tt_ShellExecuteA(HWND h, LPCSTR op, LPCSTR file, LPCSTR par, LPCSTR dir, int sh) { (void)h; (void)op; (void)par; (void)dir; (void)sh; tt_log("ShellExecute(%s) not supported\n", file ? file : ""); return (HINSTANCE)(uintptr_t)2; }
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
static WINAPI BOOL tt_IsUserAnAdmin(void) { return FALSE; }

TT_EXPORTS("shell32", shell32,
    TT_X(SHGetFolderPathW), TT_X(SHGetFolderPathA), TT_X(SHGetSpecialFolderPathW), TT_X(SHGetSpecialFolderPathA), TT_X(SHGetKnownFolderPath),
    TT_X(SHCreateDirectoryExW), TT_X(SHCreateDirectoryExA), TT_X(ShellExecuteW), TT_X(ShellExecuteA), TT_X(CommandLineToArgvW), TT_X(IsUserAnAdmin))

/* ------------------------------------------------------------------ ole32 */

static __thread int com_init;
static WINAPI LONG tt_CoInitializeEx(void *r, DWORD m) { (void)r; (void)m; return com_init++ ? S_FALSE : S_OK; }
static WINAPI LONG tt_CoInitialize(void *r) { return tt_CoInitializeEx(r, 2); }
static WINAPI void tt_CoUninitialize(void) { if (com_init) com_init--; }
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

static WINAPI LONG tt_CoCreateInstance(const GUID *cls, void *outer, DWORD ctx, const GUID *iid, void **out)
{
    (void)ctx;
    if (!out) return E_POINTER;
    if (outer) { *out = nullptr; return CLASS_E_NOAGGREGATION; }
    return tt_com_create(*cls, *iid, out);
}
struct MULTI_QI { const GUID *iid; void *itf; HRESULT hr; };
static WINAPI LONG tt_CoCreateInstanceEx(const GUID *cls, void *outer, DWORD ctx, void *si, DWORD n, MULTI_QI *r)
{
    (void)ctx; (void)si;
    if (outer) return CLASS_E_NOAGGREGATION;
    if (!n || !r) return E_INVALIDARG;
    void *obj = nullptr;
    HRESULT hr = tt_com_create(*cls, IID_IUnknown, &obj);
    if (hr) { for (DWORD i = 0; i < n; i++) { r[i].itf = nullptr; r[i].hr = hr; } return hr; }
    DWORD got = 0;
    for (DWORD i = 0; i < n; i++) {
        r[i].hr = ((tt::IUnknown *)obj)->QueryInterface(*r[i].iid, &r[i].itf);
        if (!r[i].hr) got++;
    }
    ((tt::IUnknown *)obj)->Release();
    return got == n ? S_OK : got ? (HRESULT)0x00080012 /* CO_S_NOTALLINTERFACES */ : E_NOINTERFACE;
}
static WINAPI LONG tt_CoGetClassObject(const GUID *c, DWORD x, void *s, const GUID *i, void **o)
{
    (void)x; (void)s;
    tt_com_class *cls = com_find(*c);
    if (!cls) { *o = nullptr; return REGDB_E_CLASSNOTREG; }
    ClassFactory *f = new ClassFactory(cls);
    HRESULT hr = f->QueryInterface(*i, o);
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
    TT_X(CoInitializeEx), TT_X(CoInitialize), TT_X(CoUninitialize), TT_X(OleInitialize), TT_X(OleUninitialize), TT_X(CoCreateInstance),
    TT_X(CoCreateInstanceEx), TT_X(CoGetClassObject), TT_X(CoTaskMemAlloc), TT_X(CoTaskMemRealloc), TT_X(CoTaskMemFree), TT_X(CoCreateGuid),
    TT_X(StringFromGUID2), TT_X(CLSIDFromString), { "IIDFromString", (void *)tt_CLSIDFromString }, TT_X(PropVariantClear),
    TT_X(CoInitializeSecurity), TT_X(CoSetProxyBlanket), TT_X(CoRegisterMessageFilter))

/* ------------------------------------------------------------------ winmm, dwmapi, imm32, version, setupapi, dbghelp, hid */

static WINAPI UINT tt_timeBeginPeriod(UINT p) { (void)p; return 0; }
static WINAPI UINT tt_timeEndPeriod(UINT p) { (void)p; return 0; }
static WINAPI UINT tt_timeGetDevCaps(UINT *c, UINT n) { if (n >= 8) { c[0] = 1; c[1] = 1000000; } return 0; }
static WINAPI DWORD tt_winmm_timeGetTime(void) { return (DWORD)(tt_monotonic_100ns() / 10000); }
static WINAPI UINT tt_waveOutGetNumDevs(void) { return 0; }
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

static WINAPI DWORD tt_GetFileVersionInfoSizeW(LPCWSTR f, DWORD *h) { (void)f; if (h) *h = 0; tt_set_last_error(1813); return 0; }
static WINAPI DWORD tt_GetFileVersionInfoSizeA(LPCSTR f, DWORD *h) { (void)f; if (h) *h = 0; tt_set_last_error(1813); return 0; }
static WINAPI BOOL tt_GetFileVersionInfoW(LPCWSTR f, DWORD h, DWORD n, void *d) { (void)f; (void)h; (void)n; (void)d; return FALSE; }
static WINAPI BOOL tt_GetFileVersionInfoA(LPCSTR f, DWORD h, DWORD n, void *d) { (void)f; (void)h; (void)n; (void)d; return FALSE; }
static WINAPI BOOL tt_VerQueryValueW(const void *b, LPCWSTR s, void **p, UINT *n) { (void)b; (void)s; *p = NULL; *n = 0; return FALSE; }
static WINAPI BOOL tt_VerQueryValueA(const void *b, LPCSTR s, void **p, UINT *n) { (void)b; (void)s; *p = NULL; *n = 0; return FALSE; }
static WINAPI DWORD tt_GetFileVersionInfoSizeExW(DWORD fl, LPCWSTR f, DWORD *h) { (void)fl; return tt_GetFileVersionInfoSizeW(f, h); }
static WINAPI BOOL tt_GetFileVersionInfoExW(DWORD fl, LPCWSTR f, DWORD h, DWORD n, void *d) { (void)fl; return tt_GetFileVersionInfoW(f, h, n, d); }

static WINAPI HANDLE tt_SetupDiGetClassDevsW(const GUID *g, LPCWSTR e, HWND p, DWORD f) { (void)g; (void)e; (void)p; (void)f; return INVALID_HANDLE_VALUE; }
static WINAPI BOOL tt_SetupDiEnumDeviceInterfaces(HANDLE s, void *d, const GUID *g, DWORD i, void *o) { (void)s; (void)d; (void)g; (void)i; (void)o; tt_set_last_error(ERROR_NO_MORE_ITEMS); return FALSE; }
static WINAPI BOOL tt_SetupDiGetDeviceInterfaceDetailW(HANDLE s, void *d, void *o, DWORD n, DWORD *r, void *i) { (void)s; (void)d; (void)o; (void)n; (void)r; (void)i; return FALSE; }
static WINAPI HANDLE tt_SetupDiOpenDevRegKey(HANDLE s, void *d, DWORD sc, DWORD p, DWORD t, DWORD a) { (void)s; (void)d; (void)sc; (void)p; (void)t; (void)a; return INVALID_HANDLE_VALUE; }
static WINAPI BOOL tt_SetupDiDestroyDeviceInfoList(HANDLE s) { (void)s; return TRUE; }
static WINAPI BOOL tt_SetupDiEnumDeviceInfo(HANDLE s, DWORD i, void *d) { (void)s; (void)i; (void)d; tt_set_last_error(ERROR_NO_MORE_ITEMS); return FALSE; }
static WINAPI BOOL tt_SetupDiGetDeviceRegistryPropertyW(HANDLE s, void *d, DWORD p, DWORD *t, BYTE *b, DWORD n, DWORD *r) { (void)s; (void)d; (void)p; (void)t; (void)b; (void)n; (void)r; return FALSE; }
static WINAPI void tt_HidD_GetHidGuid(GUID *g) { memset(g, 0, sizeof *g); g->d1 = 0x4D1E55B2; g->d2 = 0xF16F; g->d3 = 0x11CF; }

static WINAPI BOOL tt_SymInitialize(HANDLE p, LPCSTR s, BOOL i) { (void)p; (void)s; (void)i; return TRUE; }
static WINAPI BOOL tt_SymCleanup(HANDLE p) { (void)p; return TRUE; }
static WINAPI DWORD tt_SymSetOptions(DWORD o) { return o; }
static WINAPI BOOL tt_SymFromAddr(HANDLE p, DWORD64 a, DWORD64 *d, void *s) { (void)p; (void)a; (void)d; (void)s; return FALSE; }
static WINAPI BOOL tt_MiniDumpWriteDump(HANDLE p, DWORD id, HANDLE f, int t, void *e, void *u, void *c) { (void)p; (void)id; (void)f; (void)t; (void)e; (void)u; (void)c; return FALSE; }
static WINAPI BOOL tt_StackWalk64(DWORD m, HANDLE p, HANDLE t, void *f, void *c, void *r, void *fa, void *mb, void *tr) { (void)m; (void)p; (void)t; (void)f; (void)c; (void)r; (void)fa; (void)mb; (void)tr; return FALSE; }

TT_EXPORTS("winmm", winmm,
    TT_X(timeBeginPeriod), TT_X(timeEndPeriod), TT_X(timeGetDevCaps), { "timeGetTime", (void *)tt_winmm_timeGetTime }, TT_X(waveOutGetNumDevs),
    TT_X(midiOutGetNumDevs), TT_X(joyGetNumDevs), TT_X(joyGetPosEx), TT_X(joyGetDevCapsW), TT_X(PlaySoundW), TT_X(timeSetEvent), TT_X(timeKillEvent))
TT_EXPORTS("dwmapi", dwmapi,
    TT_X(DwmIsCompositionEnabled), TT_X(DwmFlush), TT_X(DwmGetWindowAttribute), TT_X(DwmSetWindowAttribute), TT_X(DwmExtendFrameIntoClientArea),
    TT_X(DwmEnableMMCSS), TT_X(DwmGetCompositionTimingInfo), TT_X(DwmGetColorizationColor), TT_X(DwmEnableBlurBehindWindow))
TT_EXPORTS("imm32", imm32,
    TT_X(ImmGetContext), TT_X(ImmReleaseContext), TT_X(ImmAssociateContext), TT_X(ImmAssociateContextEx), TT_X(ImmDisableIME),
    TT_X(ImmGetCompositionStringW), TT_X(ImmSetCompositionWindow), TT_X(ImmSetCandidateWindow), TT_X(ImmGetOpenStatus), TT_X(ImmSetOpenStatus),
    TT_X(ImmNotifyIME), TT_X(ImmGetDefaultIMEWnd), TT_X(ImmIsIME))
TT_EXPORTS("version", version,
    TT_X(GetFileVersionInfoSizeW), TT_X(GetFileVersionInfoSizeA), TT_X(GetFileVersionInfoW), TT_X(GetFileVersionInfoA), TT_X(VerQueryValueW),
    TT_X(VerQueryValueA), TT_X(GetFileVersionInfoSizeExW), TT_X(GetFileVersionInfoExW))
TT_EXPORTS("setupapi", setupapi,
    TT_X(SetupDiGetClassDevsW), TT_X(SetupDiEnumDeviceInterfaces), TT_X(SetupDiGetDeviceInterfaceDetailW), TT_X(SetupDiOpenDevRegKey),
    TT_X(SetupDiDestroyDeviceInfoList), TT_X(SetupDiEnumDeviceInfo), TT_X(SetupDiGetDeviceRegistryPropertyW), TT_X(HidD_GetHidGuid))
TT_EXPORTS("dbghelp", dbghelp,
    TT_X(SymInitialize), TT_X(SymCleanup), TT_X(SymSetOptions), TT_X(SymFromAddr), TT_X(MiniDumpWriteDump), TT_X(StackWalk64))

/* ------------------------------------------------------------------ kernel32/advapi32/msvcrt extras DXVK imports */

static WINAPI BOOL tt_DeviceIoControl(HANDLE h, DWORD c, void *i, DWORD in, void *o, DWORD on, DWORD *r, void *ov) { (void)h; (void)c; (void)i; (void)in; (void)o; (void)on; (void)ov; if (r) *r = 0; tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
static WINAPI BOOL tt_GetThreadContext(HANDLE h, CONTEXT *c)
{
    if (h == (HANDLE)(LONG_PTR)-2) { void (WINAPI *cap)(CONTEXT *) = ((void (__attribute__((ms_abi)) *)(CONTEXT*))tt_builtin_lookup("kernel32", "RtlCaptureContext")); DWORD f = c->ContextFlags; cap(c); c->ContextFlags = f; return TRUE; }
    extern BOOL tt_thread_context(HANDLE h, CONTEXT *c, bool set);
    return tt_thread_context(h, c, false);
}
static WINAPI BOOL tt_SetThreadContext(HANDLE h, const CONTEXT *c) { extern BOOL tt_thread_context(HANDLE h, CONTEXT *c, bool set); return tt_thread_context(h, (CONTEXT *)c, true); }
static WINAPI HANDLE tt_OpenProcess(DWORD a, BOOL i, DWORD pid)
{
    (void)a; (void)i;
    extern HANDLE tt_spawn_open(DWORD pid);
    if (pid == (DWORD)getpid()) return (HANDLE)(LONG_PTR)-1;
    HANDLE h = pid ? tt_spawn_open(pid) : NULL;
    if (!h) tt_set_last_error(ERROR_INVALID_PARAMETER);   /* what Windows returns for a process that does not exist */
    return h;
}
static WINAPI BOOL tt_ProcessIdToSessionId(DWORD pid, DWORD *s) { (void)pid; *s = 1; return TRUE; }
static WINAPI BOOL tt_SetProcessAffinityMask(HANDLE h, DWORD_PTR m) { (void)h; (void)m; return TRUE; }
static WINAPI BOOL tt_AllocateLocallyUniqueId(void *luid) { static uint64_t next = 0x1000; uint64_t v = __atomic_add_fetch(&next, 1, __ATOMIC_RELAXED); memcpy(luid, &v, 8); return TRUE; }
static WINAPI LONG tt_RegNotifyChangeKeyValue(HANDLE k, BOOL s, DWORD f, HANDLE e, BOOL a) { (void)k; (void)s; (void)f; (void)e; (void)a; return 0; }
static WINAPI BOOL tt_GetModuleInformation(HANDLE p, HMODULE m, void *mi, DWORD n)
{
    (void)p; (void)n; tt_module *mod = tt_find_module_by_addr(m);
    if (!mod) return FALSE;
    uint8_t *b = ((uint8_t*)mi); *(void **)b = mod->base; *(DWORD *)(b + 8) = (DWORD)mod->size; *(void **)(b + 16) = mod->entry;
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
static WINAPI uintptr_t tt__beginthreadex(void *sec, unsigned stack, beginthread_fn fn, void *arg, unsigned flags, unsigned *tid)
{
    HANDLE (WINAPI *ct)(void *, SIZE_T, void *, void *, DWORD, DWORD *) = ((void* (__attribute__((ms_abi)) *)(void*, SIZE_T, void*, void*, DWORD, DWORD*))tt_builtin_lookup("kernel32", "CreateThread"));
    DWORD t = 0; HANDLE h = ct(sec, stack, (void *)fn, arg, flags, &t);
    if (tid) *tid = t;
    return (uintptr_t)h;
}
static WINAPI void tt__endthreadex(unsigned code) { void (WINAPI *et)(DWORD) = ((void (__attribute__((ms_abi)) *)(DWORD))tt_builtin_lookup("kernel32", "ExitThread")); et(code); }
static WINAPI uintptr_t tt__beginthread(void (WINAPI *fn)(void *), unsigned stack, void *arg) { return tt__beginthreadex(NULL, stack, (beginthread_fn)(void *)fn, arg, 0, NULL); }
static WINAPI void tt__endthread(void) { tt__endthreadex(0); }
static WINAPI void tt__assert(const char *m, const char *f, unsigned l) { tt_log("assertion failed: %s (%s:%u)\n", m, f, l); tt_exit_process(3); }
static WINAPI void tt__wassert(const WCHAR *m, const WCHAR *f, unsigned l) { char *a = tt_w2u(m, -1), *b = tt_w2u(f, -1); tt__assert(a, b, l); }
static WINAPI int64_t tt__filelengthi64(int fd) { struct stat st; return fstat(fd, &st) ? -1 : st.st_size; }
static WINAPI LONG tt__filelength(int fd) { return (LONG)tt__filelengthi64(fd); }
static WINAPI int tt_wcscoll(const WCHAR *a, const WCHAR *b) { while (*a && *a == *b) { a++; b++; } return *a - *b; }
static WINAPI size_t tt_wcsxfrm(WCHAR *d, const WCHAR *s, size_t n) { size_t l = tt_wcslen(s); if (d && n) { size_t c = l < n ? l + 1 : n; memcpy(d, s, c * 2); } return l; }
static WINAPI size_t tt_wcsftime(WCHAR *d, size_t n, const WCHAR *f, const struct tm *t)
{
    char *fa = tt_w2u(f, -1), buf[1024];
    size_t r = strftime(buf, sizeof buf, fa, t); free(fa);
    if (!r || r >= n) return 0;
    return (size_t)tt_utf8_to_utf16(buf, (int)r, d, (int)n);
}
extern void *tt_builtin_lookup(const char *, const char *);
static WINAPI WCHAR tt_getwc(void *f) { WCHAR (WINAPI *g)(void *) = ((WCHAR (__attribute__((ms_abi)) *)(void*))tt_builtin_lookup("msvcrt", "fgetwc")); return g(f); }
static WINAPI WCHAR tt_putwc(WCHAR c, void *f) { int (WINAPI *p)(WCHAR, void *) = ((int (__attribute__((ms_abi)) *)(WCHAR, void*))tt_builtin_lookup("msvcrt", "fputwc")); return (WCHAR)p(c, f); }
static WINAPI WCHAR tt_ungetwc(WCHAR c, void *f) { int (WINAPI *u)(int, void *) = ((int (__attribute__((ms_abi)) *)(int, void*))tt_builtin_lookup("msvcrt", "ungetc")); return u(c, f) < 0 ? 0xFFFF : c; }

TT_EXPORTS("kernel32", k32extra,
    TT_X(DeviceIoControl), TT_X(GetThreadContext), TT_X(SetThreadContext), TT_X(OpenProcess), TT_X(ProcessIdToSessionId),
    TT_X(SetProcessAffinityMask), TT_X(AllocateLocallyUniqueId), TT_X(RegNotifyChangeKeyValue), { "K32GetModuleInformation", (void *)tt_GetModuleInformation },
    { "GetModuleInformation", (void *)tt_GetModuleInformation }, TT_X(K32EnumProcessModules), { "EnumProcessModules", (void *)tt_K32EnumProcessModules },
    TT_X(K32GetModuleBaseNameW), TT_X(K32GetProcessMemoryInfo), { "GetProcessMemoryInfo", (void *)tt_K32GetProcessMemoryInfo })
TT_EXPORTS("msvcrt", crtextra,
    TT_X(_beginthreadex), TT_X(_endthreadex), TT_X(_beginthread), TT_X(_endthread), TT_X(_assert), TT_X(_wassert), TT_X(_filelengthi64),
    TT_X(_filelength), TT_X(wcscoll), TT_X(wcsxfrm), TT_X(wcsftime), TT_X(getwc), TT_X(putwc), TT_X(ungetwc))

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
