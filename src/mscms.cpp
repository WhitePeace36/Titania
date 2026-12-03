/*
 * Color management (mscms): enough for applications that ask for the display's profile (GIMP, image
 * viewers, browsers). The default profile is sRGB ("sRGB Color Space Profile.icm"), as on a Windows
 * install without calibration. Its file lives in C:\windows\system32\spool\drivers\color; when the
 * prefix has none, the host's sRGB profile (colord, ghostscript) is copied there on first use.
 * Profiles open from files or memory; color transforms (CreateColorTransform) are not implemented.
 */
#include "titania.h"
#include <sys/stat.h>
#include <string>
#include <vector>

#define PROFILE_FILENAME 1
#define PROFILE_MEMBUFFER 2
#define SRGB_NAME "sRGB Color Space Profile.icm"
#define COLOR_DIR "C:\\windows\\system32\\spool\\drivers\\color"

typedef struct { DWORD dwType; void *pProfileData; DWORD cbDataSize; } PROFILE_;
namespace { struct profile { DWORD magic; std::vector<BYTE> data; }; }
#define PROFILE_MAGIC 0x4D434D53u

static bool read_file(const char *path, std::vector<BYTE> &out)
{
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    bool ok = n > 128;
    if (ok) { out.resize((size_t)n); ok = fread(out.data(), 1, (size_t)n, f) == (size_t)n; }
    fclose(f);
    return ok;
}
/* the sRGB profile in the prefix, installed from the host if missing; returns its host path */
static char *srgb_path(void)
{
    char *dir = tt_win_to_unix(COLOR_DIR);
    if (!dir) return NULL;
    for (char *c = dir + 1; *c; c++) if (*c == '/') { *c = 0; mkdir(dir, 0755); *c = '/'; }
    mkdir(dir, 0755);
    std::string p = std::string(dir) + "/" SRGB_NAME;
    free(dir);
    struct stat st;
    if (stat(p.c_str(), &st)) {
        static const char *const host[] = { "/usr/share/color/icc/colord/sRGB.icc", "/usr/share/color/icc/sRGB.icc",
                                            "/usr/share/ghostscript/iccprofiles/srgb.icc", "/usr/share/color/icc/OpenICC/sRGB.icc", NULL };
        std::vector<BYTE> d;
        for (int i = 0; host[i] && d.empty(); i++) read_file(host[i], d);
        if (d.empty()) return NULL;
        FILE *f = fopen(p.c_str(), "wb");
        if (!f) return NULL;
        fwrite(d.data(), 1, d.size(), f);
        fclose(f);
    }
    return strdup(p.c_str());
}
static profile *get(HANDLE h) { profile *p = (profile *)h; return p && p->magic == PROFILE_MAGIC ? p : nullptr; }

static WINAPI HANDLE tt_OpenColorProfileW(const PROFILE_ *pr, DWORD access, DWORD share, DWORD create)
{
    (void)access; (void)share; (void)create;
    if (!pr || !pr->pProfileData) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    profile *p = new profile{ PROFILE_MAGIC, {} };
    if (pr->dwType == PROFILE_MEMBUFFER) p->data.assign((const BYTE *)pr->pProfileData, (const BYTE *)pr->pProfileData + pr->cbDataSize);
    else if (pr->dwType == PROFILE_FILENAME) {
        std::u16string name((const char16_t *)pr->pProfileData);
        if (name.find(u'\\') == std::u16string::npos && name.find(u'/') == std::u16string::npos) name = u"" COLOR_DIR "\\" + name;
        tt::U8 u((const WCHAR *)name.c_str());
        if (strstr(u.c_str(), SRGB_NAME)) free(srgb_path());   /* make sure it exists */
        char *path = tt_win_to_unix(u.c_str());
        bool ok = path && read_file(path, p->data);
        free(path);
        if (!ok) { delete p; tt_set_last_error(ERROR_FILE_NOT_FOUND); return NULL; }
    } else { delete p; tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    return (HANDLE)p;
}
static WINAPI HANDLE tt_OpenColorProfileA(const PROFILE_ *pr, DWORD access, DWORD share, DWORD create)
{
    if (!pr || pr->dwType != PROFILE_FILENAME) return tt_OpenColorProfileW(pr, access, share, create);
    WCHAR *w = tt_acp2w((const char *)pr->pProfileData, -1);
    PROFILE_ p2 = { PROFILE_FILENAME, w, (DWORD)(tt_wcslen(w) + 1) * 2 };
    HANDLE h = tt_OpenColorProfileW(&p2, access, share, create);
    free(w);
    return h;
}
static WINAPI BOOL tt_CloseColorProfile(HANDLE h) { profile *p = get(h); if (!p) return FALSE; tt::kill_magic(p->magic); delete p; return TRUE; }
static WINAPI BOOL tt_GetColorProfileFromHandle(HANDLE h, BYTE *buf, DWORD *size)
{
    profile *p = get(h);
    if (!p || !size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD n = (DWORD)p->data.size();
    if (!buf || *size < n) { *size = n; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(buf, p->data.data(), n);
    *size = n;
    return TRUE;
}
static WINAPI BOOL tt_IsColorProfileValid(HANDLE h, BOOL *valid)
{
    profile *p = get(h);
    if (!p || !valid) return FALSE;
    *valid = p->data.size() >= 132 && !memcmp(p->data.data() + 36, "acsp", 4);
    return TRUE;
}
/* the standard color space profile file (sRGB) */
static WINAPI BOOL tt_GetStandardColorSpaceProfileW(LPCWSTR machine, DWORD scs, LPWSTR buf, DWORD *size)
{
    (void)machine;
    if (!size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (scs != 0x73524742 /* LCS_sRGB 'sRGB' */ && scs != 0x57696E20 /* LCS_WINDOWS_COLOR_SPACE */) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    char *p = srgb_path();
    if (!p) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    free(p);
    static const char16_t full[] = u"" COLOR_DIR "\\" SRGB_NAME;
    DWORD need = (DWORD)sizeof full;   /* bytes, as on Windows */
    if (!buf || *size < need) { *size = need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(buf, full, need);
    *size = need;
    return TRUE;
}
static WINAPI BOOL tt_GetColorDirectoryW(LPCWSTR machine, LPWSTR buf, DWORD *size)
{
    (void)machine;
    static const char16_t dir[] = u"" COLOR_DIR;
    if (!size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!buf || *size < sizeof dir) { *size = sizeof dir; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(buf, dir, sizeof dir);
    *size = sizeof dir;
    return TRUE;
}
/* WCS defaults: system-wide sRGB, no per-user profiles */
static WINAPI BOOL tt_WcsGetUsePerUserProfiles(LPCWSTR device, DWORD cls, BOOL *use) { (void)device; (void)cls; if (!use) return FALSE; *use = FALSE; return TRUE; }
static WINAPI BOOL tt_WcsGetDefaultColorProfileSize(int scope, LPCWSTR device, int type, int sub, DWORD id, DWORD *size)
{
    (void)scope; (void)device; (void)type; (void)sub; (void)id;
    if (!size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *size = (DWORD)sizeof(u"" SRGB_NAME);
    return TRUE;
}
static WINAPI BOOL tt_WcsGetDefaultColorProfile(int scope, LPCWSTR device, int type, int sub, DWORD id, DWORD size, LPWSTR buf)
{
    (void)scope; (void)device; (void)type; (void)sub; (void)id;
    static const char16_t name[] = u"" SRGB_NAME;
    if (!buf || size < sizeof name) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    char *p = srgb_path(); free(p);
    memcpy(buf, name, sizeof name);
    return TRUE;
}
static WINAPI HANDLE tt_CreateColorTransformW(const void *lcs, HANDLE dest, HANDLE target, DWORD flags)
{ (void)lcs; (void)dest; (void)target; (void)flags; tt_set_last_error(50 /* ERROR_NOT_SUPPORTED */); return NULL; }
static WINAPI BOOL tt_DeleteColorTransform(HANDLE h) { (void)h; return FALSE; }

TT_EXPORTS("mscms", mscms,
    TT_X(OpenColorProfileW), TT_X(OpenColorProfileA), TT_X(CloseColorProfile), TT_X(GetColorProfileFromHandle), TT_X(IsColorProfileValid),
    TT_X(GetStandardColorSpaceProfileW), TT_X(GetColorDirectoryW), TT_X(WcsGetUsePerUserProfiles), TT_X(WcsGetDefaultColorProfileSize),
    TT_X(WcsGetDefaultColorProfile), TT_X(CreateColorTransformW), TT_X(DeleteColorTransform))
