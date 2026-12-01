/*
 * advpack.dll: the Advanced INF installer helpers that setup programs call directly.
 *   IsNTAdmin                 is the process token a member of Administrators (CheckTokenMembership:
 *                             a UAC-filtered token, where the group is deny-only, is not; as on Vista+)
 *   NeedRebootInit/NeedReboot the reboot check around an install: Titania never needs one
 *   GetVersionFromFile(Ex)    the file version (or language and code page) of a file; S_OK always,
 *                             zeros when the file has none
 * The DirectX End-User Runtime's DXSETUP.exe refuses to run when advpack.dll cannot be loaded.
 *
 * sfc.dll (Windows Resource Protection queries; setup programs ask before replacing system files):
 * Titania protects no file or key, so the answer is always "not protected" (FALSE with
 * ERROR_FILE_NOT_FOUND, as Windows says for an unprotected path), and there is no protected file to list.
 */
#include "titania.h"

namespace {

template <class F> F api(const char *dll, const char *name) { return (F)tt_builtin_lookup(dll, name); }

WINAPI BOOL tt_IsNTAdmin(DWORD reserved, DWORD *preserved)
{
    (void)reserved; (void)preserved;
    /* S-1-5-32-544 */
    struct { BYTE rev, count, auth[6]; DWORD sub[2]; } sid = { 1, 2, { 0, 0, 0, 0, 0, 5 }, { 32, 544 } };
    BOOL member = FALSE;
    if (!api<BOOL (WINAPI *)(HANDLE, const void *, BOOL *)>("advapi32", "CheckTokenMembership")(nullptr, &sid, &member)) return FALSE;
    return member;
}
WINAPI DWORD tt_NeedRebootInit(void) { return 0; }
WINAPI BOOL tt_NeedReboot(DWORD check) { (void)check; return FALSE; }

LONG version_from_file(const WCHAR *file, DWORD *ms, DWORD *ls, BOOL version)
{
    if (!ms || !ls) return (LONG)0x80070057;   /* E_INVALIDARG (Windows faults; Titania says so instead) */
    *ms = *ls = 0;
    if (!file) return 0;
    typedef DWORD (WINAPI *size_t_)(const WCHAR *, DWORD *);
    typedef BOOL (WINAPI *info_t)(const WCHAR *, DWORD, DWORD, void *);
    typedef BOOL (WINAPI *query_t)(const void *, const WCHAR *, void **, UINT *);
    DWORD h = 0, n = api<size_t_>("version", "GetFileVersionInfoSizeW")(file, &h);
    if (!n) return 0;
    void *b = malloc(n);
    if (!b) return 0;
    if (api<info_t>("version", "GetFileVersionInfoW")(file, h, n, b)) {
        void *p = nullptr;
        UINT l = 0;
        if (version) {
            static const char16_t root[] = u"\\";
            if (api<query_t>("version", "VerQueryValueW")(b, (const WCHAR *)root, &p, &l) && p && l >= 16) {
                const DWORD *fi = (const DWORD *)p;   /* VS_FIXEDFILEINFO: signature, struct version, FileVersionMS, FileVersionLS */
                *ms = fi[2]; *ls = fi[3];
            }
        } else {
            static const char16_t tr[] = u"\\VarFileInfo\\Translation";
            if (api<query_t>("version", "VerQueryValueW")(b, (const WCHAR *)tr, &p, &l) && p && l >= 4) {
                const WORD *lc = (const WORD *)p;
                *ms = lc[0]; *ls = lc[1];
            }
        }
    }
    free(b);
    return 0;
}
WINAPI LONG tt_GetVersionFromFileExW(const WCHAR *file, DWORD *ms, DWORD *ls, BOOL version) { return version_from_file(file, ms, ls, version); }
WINAPI LONG tt_GetVersionFromFileExA(const char *file, DWORD *ms, DWORD *ls, BOOL version)
{
    if (!file) return version_from_file(nullptr, ms, ls, version);
    int n = api<int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int)>("kernel32", "MultiByteToWideChar")(0, 0, file, -1, nullptr, 0);
    WCHAR *w = (WCHAR *)calloc((size_t)(n > 0 ? n : 1), sizeof(WCHAR));
    if (!w) return (LONG)0x8007000E;
    api<int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int)>("kernel32", "MultiByteToWideChar")(0, 0, file, -1, w, n);
    LONG r = version_from_file(w, ms, ls, version);
    free(w);
    return r;
}
WINAPI LONG tt_GetVersionFromFileW(const WCHAR *file, DWORD *ms, DWORD *ls, BOOL version) { return tt_GetVersionFromFileExW(file, ms, ls, version); }
WINAPI LONG tt_GetVersionFromFileA(const char *file, DWORD *ms, DWORD *ls, BOOL version) { return tt_GetVersionFromFileExA(file, ms, ls, version); }

WINAPI BOOL tt_SfcIsFileProtected(HANDLE rpc, const WCHAR *path)
{
    (void)rpc;
    tt_set_last_error(path ? 2 /* ERROR_FILE_NOT_FOUND */ : 87 /* ERROR_INVALID_PARAMETER */);
    return FALSE;
}
WINAPI BOOL tt_SfcIsKeyProtected(HANDLE key, const WCHAR *sub, DWORD sam)
{
    (void)key; (void)sub; (void)sam;
    tt_set_last_error(2);
    return FALSE;
}
WINAPI BOOL tt_SfcGetNextProtectedFile(HANDLE rpc, void *data)
{
    (void)rpc;
    tt_set_last_error(data ? 18 /* ERROR_NO_MORE_FILES */ : 87);
    return FALSE;
}

} // namespace

TT_EXPORTS("advpack", advpack,
    TT_X(IsNTAdmin), TT_X(NeedRebootInit), TT_X(NeedReboot), TT_X(GetVersionFromFileExW), TT_X(GetVersionFromFileExA),
    TT_X(GetVersionFromFileW), TT_X(GetVersionFromFileA), { "GetVersionFromFile", (void *)tt_GetVersionFromFileA },
    { "GetVersionFromFileEx", (void *)tt_GetVersionFromFileExA })
TT_EXPORTS("sfc", sfc, TT_X(SfcIsFileProtected), TT_X(SfcIsKeyProtected), TT_X(SfcGetNextProtectedFile))
