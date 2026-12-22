/* Topic 602: comctl32 Wine conformance crash/timeout regression tests */
#define COBJMACROS
#include <windows.h>
#include <commctrl.h>
#include <shlwapi.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <limits.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL [%d]: %s (gle=%lu)\n", __LINE__, msg, (unsigned long)GetLastError()); fails++; } \
} while (0)

typedef struct {
    DWORD cbSize;
    UINT uMax;
    UINT fFlags;
    HKEY hKey;
    LPCSTR lpszSubKey;
    int (CALLBACK *lpfnCompare)(LPCSTR, LPCSTR);
} MY_MRUINFOA;

typedef struct {
    DWORD cbSize;
    UINT uMax;
    UINT fFlags;
    HKEY hKey;
    LPCWSTR lpszSubKey;
    int (CALLBACK *lpfnCompare)(LPCWSTR, LPCWSTR);
} MY_MRUINFOW;

typedef struct {
    ULONG size;
    DWORD res;
    ULONG name_len;
    ULONG name_offset;
    ULONG module_len;
    ULONG module_offset;
} MY_WNDCLASS_REDIRECT;

static HRESULT CALLBACK dpa_save_cb(DPASTREAMINFO *info, IStream *stm, void *pv)
{
    if (pv != (void *)(ULONG_PTR)0x12345678u) return E_FAIL;
    HRESULT hr = IStream_Write(stm, &info->iPos, sizeof(int), NULL);
    if (FAILED(hr)) return hr;
    return IStream_Write(stm, &info->pvItem, sizeof(void *), NULL);
}

static HRESULT CALLBACK dpa_load_cb(DPASTREAMINFO *info, IStream *stm, void *pv)
{
    if (pv != (void *)(ULONG_PTR)0x12345678u) return E_FAIL;
    int pos = -1;
    HRESULT hr = IStream_Read(stm, &pos, sizeof(int), NULL);
    if (FAILED(hr) || pos != info->iPos) return E_FAIL;
    return IStream_Read(stm, &info->pvItem, sizeof(void *), NULL);
}

static int g_dpa_skip_seen[4];
static int g_dpa_skip_calls = 0;
static HRESULT CALLBACK dpa_load_skip_cb(DPASTREAMINFO *info, IStream *stm, void *pv)
{
    (void)pv;
    int pos = -1;
    void *val = NULL;
    if (FAILED(IStream_Read(stm, &pos, sizeof(int), NULL))) return E_FAIL;
    if (FAILED(IStream_Read(stm, &val, sizeof(void *), NULL))) return E_FAIL;
    if (g_dpa_skip_calls < 4) g_dpa_skip_seen[g_dpa_skip_calls] = info->iPos;
    g_dpa_skip_calls++;
    if (pos == 1) return S_FALSE;
    info->pvItem = val;
    return S_OK;
}

static void test_dpa(HMODULE hcc)
{
    typedef HDPA (WINAPI *f_create)(int);
    typedef HDPA (WINAPI *f_create_ex)(int, HANDLE);
    typedef BOOL (WINAPI *f_destroy)(HDPA);
    typedef BOOL (WINAPI *f_grow)(HDPA, int);
    typedef int (WINAPI *f_insert)(HDPA, int, void *);
    typedef void *(WINAPI *f_get)(HDPA, INT_PTR);
    typedef HRESULT (WINAPI *f_load)(HDPA *, PFNDPASTREAM, IStream *, void *);
    typedef HRESULT (WINAPI *f_save)(HDPA, PFNDPASTREAM, IStream *, void *);
    typedef BOOL (WINAPI *f_merge)(HDPA, HDPA, DWORD, PFNDPACOMPARE, PFNDPAMERGE, LPARAM);

    f_create pCreate = (f_create)(void *)GetProcAddress(hcc, (LPCSTR)328);
    f_create_ex pCreateEx = (f_create_ex)(void *)GetProcAddress(hcc, (LPCSTR)340);
    f_destroy pDestroy = (f_destroy)(void *)GetProcAddress(hcc, (LPCSTR)329);
    f_grow pGrow = (f_grow)(void *)GetProcAddress(hcc, (LPCSTR)330);
    f_insert pInsert = (f_insert)(void *)GetProcAddress(hcc, (LPCSTR)334);
    f_get pGet = (f_get)(void *)GetProcAddress(hcc, (LPCSTR)332);
    f_load pLoad = (f_load)(void *)GetProcAddress(hcc, (LPCSTR)9);
    f_save pSave = (f_save)(void *)GetProcAddress(hcc, (LPCSTR)10);
    f_merge pMerge = (f_merge)(void *)GetProcAddress(hcc, (LPCSTR)11);

    CHECK(pLoad != NULL, "DPA_LoadStream ordinal #9 exported");
    CHECK(pSave != NULL, "DPA_SaveStream ordinal #10 exported");
    CHECK(pMerge != NULL, "DPA_Merge ordinal #11 exported");
    if (!pLoad || !pSave || !pCreate || !pCreateEx || !pDestroy || !pGrow || !pInsert || !pGet) return;

    /* Fixed-size heap limit */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    HANDLE hHeap = HeapCreate(0, 1, 2);
    CHECK(hHeap != NULL, "HeapCreate(0,1,2)");
    if (hHeap) {
        HDPA d3 = pCreateEx(0, hHeap);
        CHECK(d3 != NULL, "DPA_CreateEx with fixed heap");
        if (d3) {
            SetLastError(0);
            BOOL gr = pGrow(d3, (int)si.dwPageSize + 1);
            CHECK(!gr && GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "DPA_Grow exceeds fixed heap with ERROR_NOT_ENOUGH_MEMORY");
            pDestroy(d3);
        }
        HeapDestroy(hHeap);
    }

    /* Invalid args & bad DPA pointer probe (L1) */
    CHECK(pLoad(NULL, dpa_load_cb, NULL, NULL) == E_INVALIDARG, "DPA_LoadStream NULL args -> E_INVALIDARG");
    CHECK(pSave(NULL, dpa_save_cb, NULL, NULL) == E_INVALIDARG, "DPA_SaveStream NULL args -> E_INVALIDARG");

    IStream *stm = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(hr == S_OK && stm != NULL, "CreateStreamOnHGlobal");
    if (!stm) return;
    CHECK(pSave((HDPA)(ULONG_PTR)0x1234, dpa_save_cb, stm, NULL) == E_INVALIDARG, "DPA_SaveStream bad HDPA -> E_INVALIDARG");

    /* Truncated header -> E_FAIL + seek reset */
    BYTE short_hdr[11] = { 0 };
    ULONG wr = 0;
    IStream_Write(stm, short_hdr, sizeof(short_hdr), &wr);
    LARGE_INTEGER z = {{ 0 }};
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    HDPA out = (HDPA)(ULONG_PTR)1;
    CHECK(pLoad(&out, dpa_load_cb, stm, (void *)(ULONG_PTR)0x12345678u) == E_FAIL, "DPA_LoadStream truncated -> E_FAIL");
    CHECK(out == NULL, "DPA_LoadStream resets *phdpa to NULL on failure");
    ULARGE_INTEGER cur; cur.QuadPart = 99;
    IStream_Seek(stm, z, STREAM_SEEK_CUR, &cur);
    CHECK(cur.QuadPart == 0, "DPA_LoadStream restores stream position on header failure");

    /* Bad version -> E_FAIL */
    DWORD bad_hdr[3] = { 12, 2, 0 };
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    IStream_Write(stm, bad_hdr, sizeof(bad_hdr), &wr);
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    CHECK(pLoad(&out, dpa_load_cb, stm, (void *)(ULONG_PTR)0x12345678u) == E_FAIL, "DPA_LoadStream bad version -> E_FAIL");

    /* Save + Load round-trip */
    HDPA d = pCreate(4);
    for (int i = 0; i < 5; i++) pInsert(d, i, (void *)(ULONG_PTR)(0x100 + i));
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    CHECK(pSave(d, dpa_save_cb, stm, (void *)(ULONG_PTR)0x12345678u) == S_OK, "DPA_SaveStream S_OK");
    pDestroy(d);

    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    out = NULL;
    CHECK(pLoad(&out, dpa_load_cb, stm, (void *)(ULONG_PTR)0x12345678u) == S_OK && out != NULL, "DPA_LoadStream round-trip S_OK");
    if (out) {
        for (int i = 0; i < 5; i++)
            CHECK(pGet(out, i) == (void *)(ULONG_PTR)(0x100 + i), "DPA_LoadStream item value matches");
        pDestroy(out);
    }

    /* S_FALSE skip keeps info.iPos equal to inserted DPA index d->count (L1) */
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    g_dpa_skip_calls = 0;
    memset(g_dpa_skip_seen, -1, sizeof(g_dpa_skip_seen));
    out = NULL;
    CHECK(pLoad(&out, dpa_load_skip_cb, stm, NULL) == S_FALSE && out != NULL, "DPA_LoadStream S_FALSE skip");
    CHECK(g_dpa_skip_seen[0] == 0 && g_dpa_skip_seen[1] == 1 && g_dpa_skip_seen[2] == 1 && g_dpa_skip_seen[3] == 2,
          "DPA_LoadStream info.iPos tracks d->count across S_FALSE skips");
    if (out) pDestroy(out);
    IStream_Release(stm);
}

static void test_static_32bpp_premult(void);

static void test_dll_get_version_and_actctx(HMODULE hcc)
{
    typedef HRESULT (WINAPI *f_dgv)(DLLVERSIONINFO *);
    f_dgv pDgv = (f_dgv)(void *)GetProcAddress(hcc, "DllGetVersion");
    CHECK(pDgv != NULL, "comctl32!DllGetVersion exported");
    if (!pDgv) return;

    DLLVERSIONINFO dvi = { 0 };
    CHECK(pDgv(&dvi) == E_INVALIDARG, "DllGetVersion cbSize=0 -> E_INVALIDARG");
    dvi.cbSize = sizeof(dvi);
    CHECK(pDgv(&dvi) == S_OK && dvi.dwMajorVersion == 5, "DllGetVersion v5 major==5");

    DLLVERSIONINFO2 dvi2;
    memset(&dvi2, 0, sizeof(dvi2));
    dvi2.info1.cbSize = sizeof(dvi2);
    CHECK(pDgv((DLLVERSIONINFO *)&dvi2) == S_OK && dvi2.info1.dwMajorVersion == 5 && dvi2.ullVersion != 0, "DllGetVersion v5 INFO2");

    /* Section 3 without v6 actctx must fail with ERROR_SXS_KEY_NOT_FOUND */
    ACTCTX_SECTION_KEYED_DATA kd;
    memset(&kd, 0, sizeof(kd));
    kd.cbSize = sizeof(kd);
    SetLastError(0);
    CHECK(!FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_WINDOW_CLASS_REDIRECTION, L"Button", &kd) &&
          GetLastError() == ERROR_SXS_KEY_NOT_FOUND, "Window class redirection absent without v6 manifest");

    /* Activate a comctl32 v6 manifest */
    static const char manifest[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "<assemblyIdentity type=\"win32\" name=\"Titania.Test602\" version=\"1.0.0.0\" processorArchitecture=\"*\" />\n"
        "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\" />"
        "</dependentAssembly></dependency></assembly>\n";
    char tmpdir[MAX_PATH], mpath[MAX_PATH + 32];
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(mpath, sizeof(mpath), "%s\\tt602_cc6.manifest", tmpdir);
    HANDLE fh = CreateFileA(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE, "Create temp v6 manifest");
    if (fh != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(fh, manifest, (DWORD)(sizeof(manifest) - 1), &wr, NULL);
        CloseHandle(fh);
    }

    ACTCTXA act; memset(&act, 0, sizeof(act)); act.cbSize = sizeof(act);
    act.lpSource = mpath;
    HANDLE hCtx = CreateActCtxA(&act);
    CHECK(hCtx != INVALID_HANDLE_VALUE, "CreateActCtxA v6");
    ULONG_PTR cookie = 0;
    if (hCtx != INVALID_HANDLE_VALUE && ActivateActCtx(hCtx, &cookie)) {
        HMODULE hcc6 = LoadLibraryA("comctl32.dll");
        f_dgv pDgv6 = hcc6 ? (f_dgv)(void *)GetProcAddress(hcc6, "DllGetVersion") : NULL;
        dvi.cbSize = sizeof(dvi);
        CHECK(pDgv(&dvi) == S_OK && dvi.dwMajorVersion == 5, "DllGetVersion v5 stays major==5 under v6 actctx");
        dvi.cbSize = sizeof(dvi);
        CHECK(pDgv6 != NULL && pDgv6(&dvi) == S_OK && dvi.dwMajorVersion == 6, "DllGetVersion v6 major==6");
        if (hcc6) FreeLibrary(hcc6);

        memset(&kd, 0, sizeof(kd));
        kd.cbSize = sizeof(kd);
        BOOL ok = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_WINDOW_CLASS_REDIRECTION, L"Button", &kd);
        CHECK(ok && kd.lpData != NULL, "FindActCtxSectionStringW section 3 Button");
        if (ok && kd.lpData) {
            MY_WNDCLASS_REDIRECT *rd = (MY_WNDCLASS_REDIRECT *)kd.lpData;
            const WCHAR *vname = (const WCHAR *)((const BYTE *)rd + rd->name_offset);
            CHECK(wcschr(vname, L'!') != NULL && wcsstr(vname, L"!Button") != NULL, "Versioned class name has !Button");
            WNDCLASSEXW w1, w2;
            memset(&w1, 0, sizeof(w1)); w1.cbSize = sizeof(w1);
            memset(&w2, 0, sizeof(w2)); w2.cbSize = sizeof(w2);
            CHECK(GetClassInfoExW(NULL, L"Button", &w1) && GetClassInfoExW(NULL, vname, &w2) &&
                  w1.lpfnWndProc == w2.lpfnWndProc, "GetClassInfoExW versioned Button matches");
            HWND hb = CreateWindowExW(0, vname, L"ok", BS_PUSHBUTTON, 0, 0, 40, 20, NULL, NULL, NULL, NULL);
            CHECK(hb != NULL, "CreateWindowExW with versioned Button");
            if (hb) {
                char cname[64] = "";
                GetClassNameA(hb, cname, sizeof(cname));
                CHECK(strcmp(cname, "Button") == 0, "GetClassNameA returns Button for versioned class");
                DestroyWindow(hb);
            }
        }
        memset(&kd, 0, sizeof(kd));
        kd.cbSize = sizeof(kd);
        CHECK(!FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_WINDOW_CLASS_REDIRECTION, L"NoSuchClass_602", &kd) &&
              GetLastError() == ERROR_SXS_KEY_NOT_FOUND, "Unknown class returns ERROR_SXS_KEY_NOT_FOUND");

        /* Also verify v6 multiline Edit EM_GETHANDLE returns UTF-16 */
        HWND he = CreateWindowExA(0, "Edit", "hello", WS_POPUP | ES_MULTILINE, 0, 0, 100, 50, NULL, NULL, NULL, NULL);
        CHECK(he != NULL, "Create v6 multiline Edit");
        if (he) {
            HLOCAL hl = (HLOCAL)SendMessageA(he, EM_GETHANDLE, 0, 0);
            CHECK(hl != NULL, "v6 multiline EM_GETHANDLE non-NULL");
            if (hl) {
                WCHAR *buf = (WCHAR *)LocalLock(hl);
                CHECK(buf != NULL && lstrcmpW(buf, L"hello") == 0, "v6 EM_GETHANDLE contains UTF-16 text");
                if (buf) LocalUnlock(hl);
                SendMessageA(he, EM_SETHANDLE, (WPARAM)hl, 0);
            }
            DestroyWindow(he);
        }

        test_static_32bpp_premult();
        DeactivateActCtx(0, cookie);
        ReleaseActCtx(hCtx);
    }
    DeleteFileA(mpath);
}

static void test_imagelist_colortable(HMODULE hcc)
{
    typedef int (WINAPI *f_sct)(HIMAGELIST, int, int, const RGBQUAD *);
    f_sct pByOrd = (f_sct)(void *)GetProcAddress(hcc, (LPCSTR)390);
    f_sct pByName = (f_sct)(void *)GetProcAddress(hcc, "ImageList_SetColorTable");
    CHECK(pByOrd != NULL && pByOrd == pByName, "ImageList_SetColorTable #390 == named");
    if (!pByOrd) return;

    RGBQUAD rgb[2] = {{ 0, 0, 0xcc, 0 }, { 0xcc, 0, 0, 0 }};
    CHECK(pByOrd(NULL, 0, 2, rgb) == 0, "ImageList_SetColorTable NULL himl -> 0");

    HIMAGELIST il8 = ImageList_Create(16, 16, ILC_COLOR8, 0, 2);
    CHECK(il8 != NULL, "ImageList_Create ILC_COLOR8");
    if (il8) {
        CHECK(pByOrd(il8, 0, 2, rgb) == 2, "ImageList_SetColorTable ILC_COLOR8 returns 2");
        CHECK(pByOrd(il8, -1, 2, rgb) == 0, "ImageList_SetColorTable negative start -> 0");
        CHECK(pByOrd(il8, 0, 0, rgb) == 0, "ImageList_SetColorTable len=0 -> 0");
        ImageList_Destroy(il8);
    }
    HIMAGELIST il32 = ImageList_Create(16, 16, ILC_COLOR32, 0, 2);
    if (il32) {
        CHECK(pByOrd(il32, 0, 2, rgb) == 0, "ImageList_SetColorTable ILC_COLOR32 -> 0");
        ImageList_Destroy(il32);
    }
}

static int g_mru_bin_null_seen = 0;
static int g_mru_bin_calls = 0;
static int CALLBACK mru_bin_nonnull_cmp(const void *a, const void *b, UINT cb)
{
    g_mru_bin_calls++;
    if (!a || !b) g_mru_bin_null_seen++;
    return cb ? memcmp(a, b, cb) : 0;
}

static HANDLE g_mru_reent_h = NULL;
static BOOL (WINAPI *g_mru_reent_del)(HANDLE, int) = NULL;
static int g_mru_reent_deleted = 0;
static int CALLBACK mru_reent_cmp(LPCSTR a, LPCSTR b)
{
    if (!g_mru_reent_deleted && g_mru_reent_h && g_mru_reent_del) {
        g_mru_reent_deleted = 1;
        g_mru_reent_del(g_mru_reent_h, 0);
    }
    return lstrcmpiA(a, b);
}

static void test_mru(HMODULE hcc)
{
    typedef HANDLE (WINAPI *f_createA)(MY_MRUINFOA *);
    typedef HANDLE (WINAPI *f_createW)(MY_MRUINFOW *);
    typedef HANDLE (WINAPI *f_createLazyA)(MY_MRUINFOA *, DWORD, DWORD, DWORD);
    typedef HANDLE (WINAPI *f_createLazyW)(MY_MRUINFOW *, DWORD, DWORD, DWORD);
    typedef void (WINAPI *f_free)(HANDLE);
    typedef int (WINAPI *f_addA)(HANDLE, LPCSTR);
    typedef int (WINAPI *f_enumA)(HANDLE, int, void *, UINT);
    typedef int (WINAPI *f_enumW)(HANDLE, int, void *, UINT);
    typedef int (WINAPI *f_findA)(HANDLE, LPCSTR, int *);
    typedef BOOL (WINAPI *f_del)(HANDLE, int);
    typedef int (WINAPI *f_addD)(HANDLE, const void *, UINT);
    typedef int (WINAPI *f_findD)(HANDLE, const void *, UINT, int *);

    f_createA pCreateA = (f_createA)(void *)GetProcAddress(hcc, (LPCSTR)151);
    f_free pFree = (f_free)(void *)GetProcAddress(hcc, (LPCSTR)152);
    f_addA pAddA = (f_addA)(void *)GetProcAddress(hcc, (LPCSTR)153);
    f_enumA pEnumA = (f_enumA)(void *)GetProcAddress(hcc, (LPCSTR)154);
    f_findA pFindA = (f_findA)(void *)GetProcAddress(hcc, (LPCSTR)155);
    f_del pDel = (f_del)(void *)GetProcAddress(hcc, (LPCSTR)156);
    f_createLazyA pLazyA = (f_createLazyA)(void *)GetProcAddress(hcc, (LPCSTR)157);
    f_addD pAddD = (f_addD)(void *)GetProcAddress(hcc, (LPCSTR)167);
    f_findD pFindD = (f_findD)(void *)GetProcAddress(hcc, (LPCSTR)169);
    f_createW pCreateW = (f_createW)(void *)GetProcAddress(hcc, (LPCSTR)400);
    f_enumW pEnumW = (f_enumW)(void *)GetProcAddress(hcc, (LPCSTR)403);
    f_createLazyW pLazyW = (f_createLazyW)(void *)GetProcAddress(hcc, (LPCSTR)404);

    CHECK(pCreateA && pFree && pAddA && pEnumA && pFindA && pDel && pLazyA && pAddD && pFindD && pCreateW && pEnumW && pLazyW, "All MRU ordinals exported (including #157/#404)");
    CHECK((void *)GetProcAddress(hcc, "CreateMRUListW") == (void *)pCreateW, "CreateMRUListW named == #400");
    CHECK(GetProcAddress(hcc, "CreateMRUListLazyA") == NULL, "CreateMRUListLazyA ordinal-only");
    CHECK(GetProcAddress(hcc, "CreateMRUListLazyW") == NULL, "CreateMRUListLazyW ordinal-only");
    if (!pCreateA || !pFree || !pAddA || !pEnumA || !pCreateW || !pEnumW) return;

    pFree(NULL);
    CHECK(pFindD(NULL, NULL, 0, NULL) == -1, "FindMRUData(NULL) == -1");
    CHECK(pAddD(NULL, NULL, 0) == -1, "AddMRUData(NULL) == -1");

    HKEY hk = NULL;
    RegCreateKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTest602MRU", &hk);
    CHECK(hk != NULL, "RegCreateKeyA for MRU");
    if (!hk) return;

    MY_MRUINFOA mi = { sizeof(mi), 2, 0, NULL, "SubA", NULL };
    SetLastError(0);
    CHECK(pCreateA(&mi) == NULL && GetLastError() == 0, "CreateMRUListA NULL hKey -> NULL, gle=0");

    mi.hKey = hk;
    HANDLE hm = pCreateA(&mi);
    CHECK(hm != NULL, "CreateMRUListA valid");
    if (hm) {
        CHECK(pAddA(hm, "Alpha") == 0, "AddMRUStringA Alpha -> slot 0");
        CHECK(pAddA(hm, "Beta") == 1, "AddMRUStringA Beta -> slot 1");
        CHECK(pAddA(hm, "Alpha") == 0, "Re-add Alpha keeps slot 0");
        CHECK(pEnumA(hm, -1, NULL, 0) == 2, "EnumMRUListA(-1) == 2");
        char buf[32] = "";
        CHECK(pEnumA(hm, 0, buf, sizeof(buf)) == 5 && strcmp(buf, "Alpha") == 0, "EnumMRUListA(0) == Alpha");
        buf[0] = 0; buf[1] = 'X'; buf[2] = 'Y';
        CHECK(pEnumA(hm, 0, buf, 2) == 5 && strcmp(buf, "A") == 0 && buf[2] == 'Y', "EnumMRUListA small buf returns full len");
        int reg = -1;
        CHECK(pFindA(hm, "Beta", &reg) == 1 && reg == 1, "FindMRUStringA Beta");
        CHECK(pDel(hm, 0) && pEnumA(hm, -1, NULL, 0) == 1, "DelMRUString removes entry");
        pFree(hm);
    }

    /* CreateMRUListW accepts cbSize = 0 */
    MY_MRUINFOW miw = { 0, 1, 0, hk, L"SubW", NULL };
    HANDLE hmw = pCreateW(&miw);
    CHECK(hmw != NULL, "CreateMRUListW cbSize=0 succeeds");
    if (hmw) pFree(hmw);

    /* H1: #157/#404 ordinal-only entry points are callable */
    if (pLazyA) {
        MY_MRUINFOA mil = { sizeof(mil), 2, 0, hk, "SubLazyA", NULL };
        HANDLE hl = pLazyA(&mil, 0, 0, 0);
        CHECK(hl != NULL, "CreateMRUListLazyA (#157) callable");
        if (hl) pFree(hl);
    }
    if (pLazyW) {
        MY_MRUINFOW milw = { sizeof(milw), 2, 0, hk, L"SubLazyW", NULL };
        HANDLE hlw = pLazyW(&milw, 0, 0, 0);
        CHECK(hlw != NULL, "CreateMRUListLazyW (#404) callable");
        if (hlw) pFree(hlw);
    }

    /* H3: Odd-sized REG_SZ MRU values in registry must not heap over-read */
    HKEY hodd = NULL;
    if (RegCreateKeyExW(hk, L"SubOdd", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hodd, NULL) == ERROR_SUCCESS) {
        const WCHAR ord[] = L"ab";
        const BYTE val_a[3] = { 'X', 0, 0 };
        const BYTE val_b[3] = { 'A', 0, 'B' };
        RegSetValueExW(hodd, L"MRUList", 0, REG_SZ, (const BYTE *)ord, sizeof(ord));
        RegSetValueExW(hodd, L"a", 0, REG_SZ, val_a, sizeof(val_a));
        RegSetValueExW(hodd, L"b", 0, REG_SZ, val_b, sizeof(val_b));
        RegCloseKey(hodd);

        MY_MRUINFOW mio = { sizeof(mio), 4, 0, hk, L"SubOdd", NULL };
        HANDLE hmo = pCreateW(&mio);
        CHECK(hmo != NULL, "CreateMRUListW loads odd-sized REG_SZ safely");
        if (hmo) {
            WCHAR wbuf[16] = { 0 };
            CHECK(pEnumW(hmo, -1, NULL, 0) == 2, "Odd REG_SZ MRU has 2 items");
            CHECK(pEnumW(hmo, 0, wbuf, 16) == 1 && wbuf[0] == L'X' && wbuf[1] == 0, "Odd REG_SZ {'X',0,0} reads as L\"X\"");
            CHECK(pEnumW(hmo, 1, wbuf, 16) == 2 && wbuf[0] == L'A' && wbuf[1] == L'B' && wbuf[2] == 0, "Odd REG_SZ {'A',0,'B'} padded & NUL-terminated");
            pFree(hmo);
        }
    }

    /* H2: Re-entrant comparator deleting matched slot during AddMRUStringA must not corrupt order */
    {
        MY_MRUINFOA mir = { sizeof(mir), 2, 0, hk, "SubReent", mru_reent_cmp };
        g_mru_reent_h = NULL;
        g_mru_reent_del = pDel;
        g_mru_reent_deleted = 0;
        HANDLE hmr = pCreateA(&mir);
        CHECK(hmr != NULL, "CreateMRUListA re-entrant test");
        if (hmr) {
            CHECK(pAddA(hmr, "First") == 0, "Re-entrant MRU add First");
            g_mru_reent_h = hmr;
            int s = pAddA(hmr, "First");
            g_mru_reent_h = NULL;
            char out[32] = "";
            CHECK(s >= 0 && g_mru_reent_deleted == 1, "Re-entrant comparator deleted slot 0 during Add");
            CHECK(pEnumA(hmr, -1, NULL, 0) == 1 && pEnumA(hmr, 0, out, sizeof(out)) == 5 && strcmp(out, "First") == 0,
                  "Re-entrant MRU remains consistent with 1 valid item");
            pFree(hmr);
        }
    }

    /* M3: Binary MRU huge cbData rejected cleanly & cbData==0 passes non-NULL pointers to comparator */
    {
        MY_MRUINFOA mib = { sizeof(mib), 4, 1 /* MRU_BINARY */, hk, "SubBin", (int (CALLBACK *)(LPCSTR, LPCSTR))(void *)mru_bin_nonnull_cmp };
        HANDLE hmb = pCreateA(&mib);
        CHECK(hmb != NULL, "CreateMRUListA binary");
        if (hmb) {
            BYTE dummy[4] = { 1, 2, 3, 4 };
            CHECK(pAddD(hmb, dummy, 0x7fffffffu) == -1, "AddMRUData rejects huge cbData without OOM abort");
            CHECK(pFindD(hmb, dummy, 0x7fffffffu, NULL) == -1, "FindMRUData rejects huge cbData without OOM abort");
            g_mru_bin_null_seen = 0;
            g_mru_bin_calls = 0;
            CHECK(pAddD(hmb, dummy, 0) == 0, "AddMRUData(cbData=0) succeeds");
            CHECK(pFindD(hmb, dummy, 0, NULL) == 0, "FindMRUData(cbData=0) matches");
            CHECK(g_mru_bin_calls > 0 && g_mru_bin_null_seen == 0, "Binary MRU comparator never receives NULL pointer when cbData==0");
            pFree(hmb);
        }
    }

    RegCloseKey(hk);
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTest602MRU\\SubA");
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTest602MRU\\SubW");
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTest602MRU\\SubLazyA");
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTest602MRU\\SubLazyW");
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTest602MRU\\SubOdd");
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTest602MRU\\SubReent");
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTest602MRU\\SubBin");
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTest602MRU");
}

static void test_edit_gethandle(void)
{
    /* Single-line edit -> NULL */
    HWND hs = CreateWindowExA(0, "Edit", "abc", WS_POPUP, 0, 0, 100, 30, NULL, NULL, NULL, NULL);
    CHECK(hs != NULL, "Create single-line Edit");
    if (hs) {
        CHECK(SendMessageA(hs, EM_GETHANDLE, 0, 0) == 0, "Single-line EM_GETHANDLE returns NULL");
        DestroyWindow(hs);
    }

    /* Multiline ANSI edit */
    HWND hm = CreateWindowExA(0, "Edit", "1234", WS_POPUP | ES_MULTILINE, 0, 0, 100, 50, NULL, NULL, NULL, NULL);
    CHECK(hm != NULL, "Create multiline Edit");
    if (!hm) return;
    HLOCAL h1 = (HLOCAL)SendMessageA(hm, EM_GETHANDLE, 0, 0);
    CHECK(h1 != NULL, "Multiline EM_GETHANDLE non-NULL");
    if (h1) {
        char *p = (char *)LocalLock(h1);
        CHECK(p != NULL && strcmp(p, "1234") == 0, "Multiline ANSI EM_GETHANDLE text");
        if (p) { p[0] = '9'; LocalUnlock(h1); }
        char out[32] = "";
        SendMessageA(hm, WM_GETTEXT, sizeof(out), (LPARAM)out);
        CHECK(strcmp(out, "9234") == 0, "Direct edit of LocalLock buffer reflected in WM_GETTEXT");
        LocalFree(h1);
        /* H5: Allocate another handle & send WM_GETTEXT before EM_SETHANDLE (must not UAF or double-free) */
        HLOCAL h_other = LocalAlloc(LMEM_MOVEABLE | LMEM_ZEROINIT, 32);
        CHECK(h_other != NULL, "LocalAlloc after freeing EM_GETHANDLE");
        out[0] = 0;
        SendMessageA(hm, WM_GETTEXT, sizeof(out), (LPARAM)out);
        CHECK(strcmp(out, "9234") == 0, "WM_GETTEXT after LocalFree(h1) stays safe");

        HLOCAL h2 = LocalAlloc(LMEM_MOVEABLE | LMEM_ZEROINIT, 32);
        char *p2 = (char *)LocalLock(h2);
        strcpy(p2, "replaced");
        LocalUnlock(h2);
        SendMessageA(hm, EM_SETHANDLE, (WPARAM)h2, 0);
        out[0] = 0;
        SendMessageA(hm, WM_GETTEXT, sizeof(out), (LPARAM)out);
        CHECK(strcmp(out, "replaced") == 0, "EM_SETHANDLE updates text");
        if (h_other) CHECK(LocalFree(h_other) == NULL, "EM_SETHANDLE did not double-free caller handle");
    }
    DestroyWindow(hm);

    /* H5: Read-only EM_GETHANDLE without EM_SETHANDLE must be freed on DestroyWindow (no leak) */
    HWND hro = CreateWindowExA(0, "Edit", "readonly", WS_POPUP | ES_MULTILINE, 0, 0, 100, 50, NULL, NULL, NULL, NULL);
    CHECK(hro != NULL, "Create read-only EM_GETHANDLE Edit");
    if (hro) {
        HLOCAL hr = (HLOCAL)SendMessageA(hro, EM_GETHANDLE, 0, 0);
        CHECK(hr != NULL && LocalSize(hr) > 0, "Read-only EM_GETHANDLE valid before destroy");
        DestroyWindow(hro);
        if (hr) CHECK(LocalSize(hr) == 0, "WM_NCDESTROY frees EM_GETHANDLE buffer (no leak)");
    }
}

static void test_static_32bpp_premult(void)
{
    HWND hs = CreateWindowExW(0, L"Static", NULL, WS_POPUP | SS_BITMAP, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
    CHECK(hs != NULL, "Create SS_BITMAP Static");
    if (!hs) return;

    BYTE px[4] = { 0x11, 0x22, 0x33, 0x44 };
    HBITMAP ddb = CreateBitmap(1, 1, 1, 32, px);
    CHECK(ddb != NULL, "CreateBitmap 1x1 32bpp");
    if (ddb) {
        HBITMAP prev = (HBITMAP)SendMessageW(hs, STM_SETIMAGE, IMAGE_BITMAP, (LPARAM)ddb);
        CHECK(prev == NULL, "First STM_SETIMAGE returns NULL");
        HBITMAP cur = (HBITMAP)SendMessageW(hs, STM_GETIMAGE, IMAGE_BITMAP, 0);
        CHECK(cur != NULL && cur != ddb, "STM_SETIMAGE premultiplies 32bpp alpha bitmap into new DIB");
        if (cur) {
            BITMAP bm = { 0 };
            GetObjectW(cur, sizeof(bm), &bm);
            CHECK(bm.bmBits != NULL, "Premultiplied bitmap is a DIB section (bmBits != NULL)");
            if (bm.bmBits) {
                const BYTE *b = (const BYTE *)bm.bmBits;
                CHECK(b[0] == 0x05 && b[1] == 0x09 && b[2] == 0x0e && b[3] == 0x44, "Premultiplied BGRA == 05 09 0e 44");
            }
            /* M1: Re-passing the same premultiplied HBITMAP to STM_SETIMAGE must not double-premultiply */
            HBITMAP prev2 = (HBITMAP)SendMessageW(hs, STM_SETIMAGE, IMAGE_BITMAP, (LPARAM)cur);
            HBITMAP cur2 = (HBITMAP)SendMessageW(hs, STM_GETIMAGE, IMAGE_BITMAP, 0);
            CHECK(prev2 == cur && cur2 == cur, "STM_SETIMAGE with same premultiplied HBITMAP short-circuits");
            if (bm.bmBits) {
                const BYTE *b = (const BYTE *)bm.bmBits;
                CHECK(b[0] == 0x05 && b[1] == 0x09 && b[2] == 0x0e && b[3] == 0x44, "Same-bitmap STM_SETIMAGE does not double-premultiply");
            }
        }
        DeleteObject(ddb);
    }

    /* Zero-alpha 32bpp DIB must be stored directly */
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 1; bi.bmiHeader.biHeight = 1; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    void *bits = NULL;
    HBITMAP noalpha = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (noalpha && bits) {
        BYTE *b = (BYTE *)bits;
        b[0] = 0x11; b[1] = 0x22; b[2] = 0x33; b[3] = 0x00;
        HBITMAP old = (HBITMAP)SendMessageW(hs, STM_SETIMAGE, IMAGE_BITMAP, (LPARAM)noalpha);
        if (old) DeleteObject(old);
        HBITMAP cur = (HBITMAP)SendMessageW(hs, STM_GETIMAGE, IMAGE_BITMAP, 0);
        CHECK(cur == noalpha, "Zero-alpha 32bpp bitmap stored directly");
    }
    DestroyWindow(hs);
    if (noalpha) {
        BITMAP bm = { 0 };
        CHECK(GetObjectW(noalpha, sizeof(bm), &bm) != 0, "DestroyWindow preserves caller-owned non-alpha bitmap");
        DeleteObject(noalpha);
    }
}

static DRAWITEMSTRUCT g_tab_di;
static LRESULT CALLBACK tab_parent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DRAWITEM && l) g_tab_di = *(const DRAWITEMSTRUCT *)l;
    return DefWindowProcA(h, m, w, l);
}

static void test_tab_ownerdraw_extra(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = tab_parent_proc;
    wc.lpszClassName = "TT602TabParent";
    RegisterClassA(&wc);
    HWND par = CreateWindowExA(0, "TT602TabParent", "", WS_POPUP | WS_VISIBLE, 0, 0, 300, 120, NULL, NULL, NULL, NULL);
    CHECK(par != NULL, "Create tab parent");
    if (!par) return;

    struct { TCITEMHEADERA h; BYTE extra[sizeof(LPARAM) + 1]; } item;
    memset(&item, 0, sizeof(item));
    item.h.mask = TCIF_PARAM;
    memset(item.extra, 0xde, sizeof(item.extra));

    /* Case 1: extra > sizeof(LPARAM) -> itemData is pointer */
    HWND ht = CreateWindowExA(0, WC_TABCONTROLA, "", WS_CHILD | WS_VISIBLE | TCS_OWNERDRAWFIXED | TCS_FIXEDWIDTH,
                              0, 0, 280, 100, par, NULL, NULL, NULL);
    CHECK(ht != NULL, "Create ownerdraw tab");
    if (ht) {
        CHECK(SendMessageA(ht, TCM_SETITEMEXTRA, sizeof(LPARAM) + 1, 0) == TRUE, "TCM_SETITEMEXTRA(sizeof+1)");
        CHECK(SendMessageA(ht, TCM_INSERTITEMA, 0, (LPARAM)&item) == 0, "TCM_INSERTITEMA");
        memset(&g_tab_di, 0, sizeof(g_tab_di));
        RedrawWindow(ht, NULL, NULL, RDW_INVALIDATE | RDW_UPDATENOW);
        CHECK(g_tab_di.itemData != 0, "WM_DRAWITEM itemData non-zero pointer");
        if (g_tab_di.itemData) {
            ULONG_PTR expect = 0;
            memset(&expect, 0xde, sizeof(expect));
            CHECK(*(ULONG_PTR *)g_tab_di.itemData == expect, "WM_DRAWITEM itemData dereferences to extra bytes");
        }
        DestroyWindow(ht);
    }

    /* Case 2: default extra -> itemData has 4 bytes 0xdededede */
    ht = CreateWindowExA(0, WC_TABCONTROLA, "", WS_CHILD | WS_VISIBLE | TCS_OWNERDRAWFIXED | TCS_FIXEDWIDTH,
                         0, 0, 280, 100, par, NULL, NULL, NULL);
    if (ht) {
        CHECK(SendMessageA(ht, TCM_INSERTITEMA, 0, (LPARAM)&item) == 0, "TCM_INSERTITEMA default extra");
        memset(&g_tab_di, 0, sizeof(g_tab_di));
        RedrawWindow(ht, NULL, NULL, RDW_INVALIDATE | RDW_UPDATENOW);
        CHECK(g_tab_di.itemData == 0xdedededeu, "Default extra itemData == 0xdededede");
        DestroyWindow(ht);
    }

    /* Case 3: extra == sizeof(LPARAM)-1 preserves high byte */
    ht = CreateWindowExA(0, WC_TABCONTROLA, "", WS_CHILD | TCS_FIXEDWIDTH, 0, 0, 200, 80, par, NULL, NULL, NULL);
    if (ht) {
        CHECK(SendMessageA(ht, TCM_SETITEMEXTRA, sizeof(LPARAM) - 1, 0) == TRUE, "TCM_SETITEMEXTRA(sizeof-1)");
        TCITEMA ti = { 0 };
        ti.mask = TCIF_PARAM;
        ti.lParam = ~(LPARAM)0;
        CHECK(SendMessageA(ht, TCM_INSERTITEMA, 0, (LPARAM)&ti) == 0, "TCM_INSERTITEMA");
        LPARAM lp = 0;
        memset(&lp, 0xaa, sizeof(lp));
        ti.lParam = lp;
        CHECK(SendMessageA(ht, TCM_GETITEMA, 0, (LPARAM)&ti) == TRUE, "TCM_GETITEMA");
        memset(&lp, 0xff, sizeof(lp) - 1);
        CHECK(ti.lParam == lp, "TCM_GETITEMA preserves high byte");
        DestroyWindow(ht);
    }

    /* Case 4 (H4): extra == 0 must not overwrite past TCITEMHEADER on out-of-range TCM_GETITEM */
    ht = CreateWindowExA(0, WC_TABCONTROLA, "", WS_CHILD | TCS_FIXEDWIDTH, 0, 0, 200, 80, par, NULL, NULL, NULL);
    if (ht) {
        CHECK(SendMessageA(ht, TCM_SETITEMEXTRA, 0, 0) == TRUE, "TCM_SETITEMEXTRA(0)");
        struct { TCITEMHEADERA h; DWORD guard; } hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.h.mask = TCIF_PARAM | TCIF_IMAGE;
        hdr.h.iImage = 7;
        hdr.guard = 0xCAFEBABEu;
        CHECK(SendMessageA(ht, TCM_GETITEMA, 99, (LPARAM)&hdr) == FALSE, "Out-of-range TCM_GETITEMA returns FALSE");
        CHECK(hdr.h.iImage == 0 && hdr.guard == 0xCAFEBABEu, "TCM_GETITEMA with extra==0 does not overwrite past TCITEMHEADER");
        CHECK(SendMessageA(ht, TCM_INSERTITEMA, 0, (LPARAM)0x1234) == -1, "TCM_INSERTITEMA probes invalid pointer");
        CHECK(SendMessageA(ht, TCM_GETITEMA, 0, (LPARAM)0x1234) == FALSE, "TCM_GETITEMA probes invalid pointer");
        CHECK(SendMessageA(ht, TCM_SETITEMA, 0, (LPARAM)0x1234) == FALSE, "TCM_SETITEMA probes invalid pointer");
        DestroyWindow(ht);
    }
    DestroyWindow(par);
}

static int g_mcn_selchange = 0, g_mcn_select = 0;
static LRESULT CALLBACK mc_parent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NOTIFY && l) {
        const NMHDR *nm = (const NMHDR *)l;
        if (nm->code == MCN_SELCHANGE) g_mcn_selchange++;
        if (nm->code == MCN_SELECT) g_mcn_select++;
    }
    return DefWindowProcA(h, m, w, l);
}

static void test_monthcal(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = mc_parent_proc;
    wc.lpszClassName = "TT602MCParent";
    RegisterClassA(&wc);
    HWND par = CreateWindowExA(0, "TT602MCParent", "", WS_POPUP, 0, 0, 400, 400, NULL, NULL, NULL, NULL);
    CHECK(par != NULL, "Create monthcal parent");
    if (!par) return;

    HWND hm = CreateWindowExA(0, MONTHCAL_CLASSA, "", WS_CHILD | WS_VISIBLE | MCS_DAYSTATE,
                              0, 0, 200, 200, par, (HMENU)101, NULL, NULL);
    CHECK(hm != NULL, "Create SysMonthCal32");
    if (!hm) { DestroyWindow(par); return; }

    RECT r = { 0 };
    CHECK(SendMessageA(hm, MCM_GETMINREQRECT, 0, (LPARAM)&r) == TRUE && r.right > 50 && r.bottom > 50,
          "MCM_GETMINREQRECT valid rect");
    MoveWindow(hm, 0, 0, r.right, r.bottom, FALSE);

    /* MCS_DAYSTATE cannot be toggled off */
    SetWindowLongA(hm, GWL_STYLE, GetWindowLongA(hm, GWL_STYLE) & ~MCS_DAYSTATE);
    CHECK((GetWindowLongA(hm, GWL_STYLE) & MCS_DAYSTATE) != 0, "MCS_DAYSTATE cannot be cleared");

    LRESULT mrange = SendMessageA(hm, MCM_GETMONTHRANGE, GMR_DAYSTATE, 0);
    CHECK(mrange == 3, "MCM_GETMONTHRANGE(GMR_DAYSTATE) == 3 for 1 visible month");
    MONTHDAYSTATE states[3] = { 1, 2, 4 };
    CHECK(SendMessageA(hm, MCM_SETDAYSTATE, 3, (LPARAM)states) == TRUE, "MCM_SETDAYSTATE succeeds with 3");
    CHECK(SendMessageA(hm, MCM_SETDAYSTATE, 2, (LPARAM)states) == FALSE, "MCM_SETDAYSTATE rejects wrong count");

    /* Find an unselected day via MCM_HITTEST and click it */
    SYSTEMTIME cur = { 0 };
    CHECK(SendMessageA(hm, MCM_GETCURSEL, 0, (LPARAM)&cur) == TRUE && cur.wYear >= 2000, "MCM_GETCURSEL");
    MCHITTESTINFO hi;
    memset(&hi, 0, sizeof(hi));
    hi.cbSize = MCHITTESTINFO_V1_SIZE;
    BOOL found = FALSE;
    for (int x = 0; x < r.right && !found; x += 3) {
        for (int y = 0; y < r.bottom && !found; y += 3) {
            hi.pt.x = x; hi.pt.y = y;
            if (SendMessageA(hm, MCM_HITTEST, 0, (LPARAM)&hi) == MCHT_CALENDARDATE && hi.st.wDay != cur.wDay)
                found = TRUE;
        }
    }
    CHECK(found, "MCM_HITTEST finds an unselected calendar day");
    if (found) {
        g_mcn_selchange = g_mcn_select = 0;
        SendMessageA(hm, WM_LBUTTONDOWN, 0, MAKELPARAM(hi.pt.x, hi.pt.y));
        CHECK(g_mcn_selchange == 0 && g_mcn_select == 0, "Single-select LBUTTONDOWN does not notify yet");
        SendMessageA(hm, WM_LBUTTONUP, 0, MAKELPARAM(hi.pt.x, hi.pt.y));
        CHECK(g_mcn_selchange == 1 && g_mcn_select == 1, "Single-select LBUTTONUP sends MCN_SELCHANGE + MCN_SELECT");
    }

    /* M2: Bad caller pointers across MCM_* must fail safely without crashing */
    CHECK(SendMessageA(hm, MCM_HITTEST, 0, (LPARAM)0x1234) == MCHT_NOWHERE, "MCM_HITTEST bad ptr -> MCHT_NOWHERE");
    CHECK(SendMessageA(hm, MCM_GETCURSEL, 0, (LPARAM)0x1234) == FALSE, "MCM_GETCURSEL bad ptr -> FALSE");
    CHECK(SendMessageA(hm, MCM_SETCURSEL, 0, (LPARAM)0x1234) == FALSE, "MCM_SETCURSEL bad ptr -> FALSE");
    CHECK(SendMessageA(hm, MCM_SETDAYSTATE, 3, (LPARAM)0x1234) == FALSE, "MCM_SETDAYSTATE bad ptr -> FALSE");
    CHECK(SendMessageA(hm, MCM_GETMINREQRECT, 0, (LPARAM)0x1234) == FALSE, "MCM_GETMINREQRECT bad ptr -> FALSE");
    CHECK(SendMessageA(hm, MCM_GETTODAY, 0, (LPARAM)0x1234) == FALSE, "MCM_GETTODAY bad ptr -> FALSE");
    CHECK(SendMessageA(hm, MCM_SETTODAY, 0, (LPARAM)0x1234) == 0, "MCM_SETTODAY bad ptr safe");
    CHECK(SendMessageA(hm, MCM_GETRANGE, 0, (LPARAM)0x1234) == 0, "MCM_GETRANGE bad ptr safe");
    CHECK(SendMessageA(hm, MCM_SETRANGE, GDTR_MIN, (LPARAM)0x1234) == FALSE, "MCM_SETRANGE bad ptr -> FALSE");
    CHECK(SendMessageA(hm, MCM_SIZERECTTOMIN, 0, (LPARAM)0x1234) == 0, "MCM_SIZERECTTOMIN bad ptr safe");
#ifdef _WIN64
    /* M2: 64-bit WPARAM must not truncate to (int)3 in MCM_SETDAYSTATE */
    CHECK(SendMessageA(hm, MCM_SETDAYSTATE, ((WPARAM)1 << 32) | 3u, (LPARAM)states) == FALSE,
          "MCM_SETDAYSTATE rejects 64-bit wp with high bits set");
#endif
    /* M2: MCM_SETFIRSTDAYOFWEEK must not 16-bit truncate 32768 to negative */
    SendMessageA(hm, MCM_SETFIRSTDAYOFWEEK, 0, 32768);
    LRESULT fdow = SendMessageA(hm, MCM_GETFIRSTDAYOFWEEK, 0, 0);
    CHECK(LOWORD(fdow) == 6 && HIWORD(fdow) == 1, "MCM_SETFIRSTDAYOFWEEK(32768) clamps >= 7 to 6");

    /* M2 + L3: Extreme month delta on title button navigation clamps cleanly without signed overflow */
    SendMessageA(hm, MCM_SETMONTHDELTA, (WPARAM)INT_MAX, 0);
    SendMessageA(hm, WM_LBUTTONDOWN, 0, MAKELPARAM(r.right - 8, 8));
    SYSTEMTIME mr[2] = { { 0 }, { 0 } };
    SendMessageA(hm, MCM_GETMONTHRANGE, GMR_VISIBLE, (LPARAM)mr);
    CHECK(mr[0].wYear == 9999 && mr[0].wMonth == 12, "add_months INT_MAX delta clamps to 9999-12");
    SendMessageA(hm, MCM_SETMONTHDELTA, (WPARAM)INT_MAX, 0);
    SendMessageA(hm, WM_LBUTTONDOWN, 0, MAKELPARAM(8, 8));
    SendMessageA(hm, MCM_GETMONTHRANGE, GMR_VISIBLE, (LPARAM)mr);
    CHECK(mr[0].wYear == 1601 && mr[0].wMonth == 1, "add_months -INT_MAX delta clamps to 1601-01");

    /* L3: MCM_SETRANGE enforced by MCM_SETCURSEL (except setting equal to current) */
    SYSTEMTIME sel_d = { 0 }; sel_d.wYear = 2026; sel_d.wMonth = 6; sel_d.wDay = 10;
    CHECK(SendMessageA(hm, MCM_SETCURSEL, 0, (LPARAM)&sel_d) == TRUE, "MCM_SETCURSEL 2026-06-10");
    SYSTEMTIME rng[2] = { { 0 }, { 0 } };
    rng[0].wYear = 2026; rng[0].wMonth = 6; rng[0].wDay = 15;
    CHECK(SendMessageA(hm, MCM_SETRANGE, GDTR_MIN, (LPARAM)rng) == TRUE, "MCM_SETRANGE GDTR_MIN=2026-06-15");
    CHECK(SendMessageA(hm, MCM_SETCURSEL, 0, (LPARAM)&sel_d) == TRUE, "MCM_SETCURSEL equal to current succeeds even below min");
    SYSTEMTIME earlier = { 0 }; earlier.wYear = 2026; earlier.wMonth = 6; earlier.wDay = 12;
    CHECK(SendMessageA(hm, MCM_SETCURSEL, 0, (LPARAM)&earlier) == FALSE, "MCM_SETCURSEL rejects new date below GDTR_MIN");

    DestroyWindow(hm);
    DestroyWindow(par);
}

static void test_propsheet_bad_class(void)
{
    /* Dialog template with a control of an unregistered class */
    #pragma pack(push, 2)
    struct {
        DLGTEMPLATE dlg;
        WORD menu, cls, title;
        WORD pad;
        DLGITEMTEMPLATE item;
        WCHAR item_cls[20];
        WORD item_title, item_extra;
    } bad_tmpl;
    #pragma pack(pop)
    memset(&bad_tmpl, 0, sizeof(bad_tmpl));
    bad_tmpl.dlg.style = WS_CHILD | DS_CONTROL;
    bad_tmpl.dlg.cdit = 1;
    bad_tmpl.dlg.cx = 100; bad_tmpl.dlg.cy = 60;
    bad_tmpl.item.style = WS_CHILD | WS_VISIBLE;
    bad_tmpl.item.cx = 40; bad_tmpl.item.cy = 14;
    bad_tmpl.item.id = 1001;
    wcscpy(bad_tmpl.item_cls, L"TT602NoSuchClass");

    PROPSHEETPAGEA psp;
    memset(&psp, 0, sizeof(psp));
    psp.dwSize = sizeof(psp);
    psp.dwFlags = PSP_DLGINDIRECT;
    psp.pResource = &bad_tmpl.dlg;

    HPROPSHEETPAGE hpsp = CreatePropertySheetPageA(&psp);
    CHECK(hpsp != NULL, "CreatePropertySheetPageA bad class");

    PROPSHEETHEADERA psh;
    memset(&psh, 0, sizeof(psh));
    psh.dwSize = PROPSHEETHEADERA_V1_SIZE;
    psh.nPages = 1;
    psh.hwndParent = GetDesktopWindow();
    psh.phpage = &hpsp;

    /* Modal must NOT hang — must return 0 immediately */
    INT_PTR ret = PropertySheetA(&psh);
    CHECK(ret == 0, "Modal PropertySheetA with bad page class returns 0 immediately");

    /* Modeless must return a valid HWND */
    hpsp = CreatePropertySheetPageA(&psp);
    psh.phpage = &hpsp;
    psh.dwFlags = PSH_MODELESS;
    ret = PropertySheetA(&psh);
    CHECK(ret != 0 && ret != -1 && IsWindow((HWND)ret), "Modeless PropertySheetA returns valid HWND");
    if (ret > 0) DestroyWindow((HWND)ret);

    /* Invalid HPROPSHEETPAGE must not crash */
    CHECK(!DestroyPropertySheetPage((HPROPSHEETPAGE)(ULONG_PTR)0x1234), "DestroyPropertySheetPage bogus handle -> FALSE");
}

int main(void)
{
    CoInitialize(NULL);
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_STANDARD_CLASSES | ICC_TAB_CLASSES | ICC_DATE_CLASSES | ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icc);
    HMODULE hcc = LoadLibraryA("comctl32.dll");
    CHECK(hcc != NULL, "LoadLibraryA comctl32.dll");
    if (hcc) {
        test_dpa(hcc);
        test_dll_get_version_and_actctx(hcc);
        test_imagelist_colortable(hcc);
        test_mru(hcc);
    }
    test_edit_gethandle();
    test_tab_ownerdraw_extra();
    test_monthcal();
    test_propsheet_bad_class();
    CoUninitialize();

    if (fails) { printf("COMCTL32_CONF_602 FAILED (%d)\n", fails); return 1; }
    printf("COMCTL32_CONF_602 OK\n");
    return 0;
}
