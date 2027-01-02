/* Regression test for Hunt 55:
 *   H55-PRF-10: O(1) swap-and-pop / single-pass compaction on locked vectors
 *               (hotkeys, rawinput, clipboard listeners/delayed, COM ROT, WS2 RnR)
 *   H55-AV-05:  post-writeback live guest *out re-reads fixed across
 *               oleaut32, gdiplus, wldap32, adsldpc, inetcomm, shelllink, shell_ext,
 *               msxml, wbemdisp, qmgr, upnp, p123_com_classes, shdocvw, p2_launcher.
 */
#define COBJMACROS
#include <winsock2.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <shobjidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static void *g_ro_page = NULL;

/* ================================================================== H55-PRF-10 */

static DWORD WINAPI hotkey_thread_fn(LPVOID param)
{
    (void)param;
    RegisterHotKey(NULL, 9001, MOD_ALT, 'J');
    RegisterHotKey(NULL, 9002, MOD_ALT, 'K');
    RegisterHotKey(NULL, 9003, MOD_ALT, 'L');
    return 0;
}

static void test_prf10_hotkeys(void)
{
    HWND w1 = CreateWindowExA(0, "STATIC", "hk1", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    HWND w2 = CreateWindowExA(0, "STATIC", "hk2", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(w1 != NULL && w2 != NULL, "CreateWindowExA for hotkeys");
    if (!w1 || !w2) return;

    /* Interleaved registrations on w1 and w2 */
    CHECK(RegisterHotKey(w1, 1, MOD_CONTROL | MOD_ALT, 'A'), "reg hk w1/1");
    CHECK(RegisterHotKey(w2, 2, MOD_CONTROL | MOD_ALT, 'B'), "reg hk w2/2");
    CHECK(RegisterHotKey(w1, 3, MOD_CONTROL | MOD_ALT, 'C'), "reg hk w1/3");
    CHECK(RegisterHotKey(w2, 4, MOD_CONTROL | MOD_ALT, 'D'), "reg hk w2/4");
    CHECK(RegisterHotKey(w1, 5, MOD_CONTROL | MOD_ALT, 'E'), "reg hk w1/5");

    /* Middle unregister (swap-and-pop) */
    CHECK(UnregisterHotKey(w1, 3), "unreg middle hk w1/3");
    CHECK(!UnregisterHotKey(w1, 3) && GetLastError() == ERROR_HOTKEY_NOT_REGISTERED, "double unreg hk w1/3");
    /* 'C' is free again; 'A' and 'E' still taken */
    CHECK(RegisterHotKey(w2, 30, MOD_CONTROL | MOD_ALT, 'C'), "re-reg 'C' on w2");
    CHECK(!RegisterHotKey(w2, 31, MOD_CONTROL | MOD_ALT, 'A') && GetLastError() == ERROR_HOTKEY_ALREADY_REGISTERED, "w1/1 'A' still taken");

    /* Destroy w1 -> single-pass compaction removes w1/1 and w1/5, preserves w2/* */
    DestroyWindow(w1);
    CHECK(RegisterHotKey(w2, 40, MOD_CONTROL | MOD_ALT, 'A'), "re-reg 'A' after w1 destroy");
    CHECK(RegisterHotKey(w2, 41, MOD_CONTROL | MOD_ALT, 'E'), "re-reg 'E' after w1 destroy");
    CHECK(!RegisterHotKey(w2, 42, MOD_CONTROL | MOD_ALT, 'B') && GetLastError() == ERROR_HOTKEY_ALREADY_REGISTERED, "w2/2 'B' survived");
    CHECK(!RegisterHotKey(w2, 43, MOD_CONTROL | MOD_ALT, 'D') && GetLastError() == ERROR_HOTKEY_ALREADY_REGISTERED, "w2/4 'D' survived");

    /* Dead thread pruning -> single-pass compaction in hotkeys_prune_locked */
    HANDLE th = CreateThread(NULL, 0, hotkey_thread_fn, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread hotkey");
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(RegisterHotKey(w2, 50, MOD_ALT, 'J'), "re-reg dead-thread 'J'");
        CHECK(RegisterHotKey(w2, 51, MOD_ALT, 'K'), "re-reg dead-thread 'K'");
        CHECK(RegisterHotKey(w2, 52, MOD_ALT, 'L'), "re-reg dead-thread 'L'");
    }
    DestroyWindow(w2);
}

static void test_prf10_rawinput(void)
{
    HWND w1 = CreateWindowExA(0, "STATIC", "ri1", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    HWND w2 = CreateWindowExA(0, "STATIC", "ri2", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(w1 != NULL && w2 != NULL, "CreateWindowExA for rawinput");
    if (!w1 || !w2) return;

    /* Interleaved usages targeting w1 and w2 to verify sorted compaction on destroy */
    RAWINPUTDEVICE devs[5] = {
        { 0x01, 0x04, RIDEV_INPUTSINK, w1 },
        { 0x01, 0x05, RIDEV_INPUTSINK, w2 },
        { 0x01, 0x08, RIDEV_INPUTSINK, w1 },
        { 0x0C, 0x01, RIDEV_INPUTSINK, w2 },
        { 0x0C, 0x02, RIDEV_INPUTSINK, w1 },
    };
    CHECK(RegisterRawInputDevices(devs, 5, sizeof(RAWINPUTDEVICE)), "RegisterRawInputDevices(5)");

    DestroyWindow(w1);

    UINT n = 0;
    CHECK(GetRegisteredRawInputDevices(NULL, &n, sizeof(RAWINPUTDEVICE)) == 0 && n == 2,
          "GetRegisteredRawInputDevices count=%u (expected 2)", (unsigned)n);
    RAWINPUTDEVICE out[8];
    UINT cap = 8;
    UINT got = GetRegisteredRawInputDevices(out, &cap, sizeof(RAWINPUTDEVICE));
    CHECK(got == 2, "GetRegisteredRawInputDevices got=%u", (unsigned)got);
    if (got == 2) {
        CHECK(out[0].usUsagePage == 0x01 && out[0].usUsage == 0x05 && out[0].hwndTarget == w2,
              "rawinput[0] sorted preserved");
        CHECK(out[1].usUsagePage == 0x0C && out[1].usUsage == 0x01 && out[1].hwndTarget == w2,
              "rawinput[1] sorted preserved");
    }
    DestroyWindow(w2);
}

static void test_prf10_clipboard(void)
{
    HWND w[6];
    for (int i = 0; i < 6; i++) {
        w[i] = CreateWindowExA(0, "STATIC", "cl", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(w[i] != NULL && AddClipboardFormatListener(w[i]), "AddClipboardFormatListener[%d]", i);
    }
    /* Remove middle (swap-and-pop in RemoveClipboardFormatListener) */
    CHECK(RemoveClipboardFormatListener(w[2]), "RemoveClipboardFormatListener[2]");
    CHECK(!RemoveClipboardFormatListener(w[2]) && GetLastError() == ERROR_INVALID_PARAMETER, "double RemoveClipboardFormatListener[2]");
    /* Destroy another middle window (swap-and-pop in tt_clip_window_destroyed) */
    DestroyWindow(w[1]);
    w[1] = NULL;
    /* Remaining listeners still removable cleanly */
    for (int i = 0; i < 6; i++) {
        if (!w[i] || i == 2) continue;
        CHECK(RemoveClipboardFormatListener(w[i]), "RemoveClipboardFormatListener[%d] remaining", i);
    }
    /* Delayed format compaction on owner destroy */
    HWND ow = CreateWindowExA(0, "STATIC", "clow", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    if (ow && OpenClipboard(ow)) {
        EmptyClipboard();
        SetClipboardData(CF_UNICODETEXT, NULL); /* delayed */
        HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, 8);
        if (h) {
            char *p = (char *)GlobalLock(h);
            if (p) { strcpy(p, "abc"); GlobalUnlock(h); }
            SetClipboardData(CF_TEXT, h);
        }
        CloseClipboard();
    }
    if (ow) DestroyWindow(ow);
    if (OpenClipboard(NULL)) {
        EmptyClipboard();
        CloseClipboard();
    }
    for (int i = 0; i < 6; i++) if (w[i]) DestroyWindow(w[i]);
}

static void test_prf10_rot(void)
{
    IRunningObjectTable *rot = NULL;
    HRESULT hr = GetRunningObjectTable(0, &rot);
    CHECK(SUCCEEDED(hr) && rot != NULL, "GetRunningObjectTable hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !rot) return;

    IMoniker *mk[4] = { NULL, NULL, NULL, NULL };
    DWORD ck[4] = { 0, 0, 0, 0 };
    const WCHAR *names[4] = { L"h55_item_0", L"h55_item_1", L"h55_item_2", L"h55_item_3" };
    for (int i = 0; i < 4; i++) {
        hr = CreateItemMoniker(L"!", names[i], &mk[i]);
        CHECK(SUCCEEDED(hr) && mk[i] != NULL, "CreateItemMoniker[%d]", i);
        if (mk[i]) {
            hr = IRunningObjectTable_Register(rot, 0, (IUnknown *)mk[i], mk[i], &ck[i]);
            CHECK(SUCCEEDED(hr) && ck[i] != 0, "ROT Register[%d]", i);
        }
    }
    /* Revoke middle entries (swap-and-pop in rot_by_comp & rot_by_moniker) */
    if (ck[1]) CHECK(IRunningObjectTable_Revoke(rot, ck[1]) == S_OK, "ROT Revoke[1]");
    if (ck[2]) CHECK(IRunningObjectTable_Revoke(rot, ck[2]) == S_OK, "ROT Revoke[2]");
    CHECK(IRunningObjectTable_IsRunning(rot, mk[1]) == S_FALSE, "ROT[1] gone");
    CHECK(IRunningObjectTable_IsRunning(rot, mk[2]) == S_FALSE, "ROT[2] gone");
    CHECK(IRunningObjectTable_IsRunning(rot, mk[0]) == S_OK, "ROT[0] still running");
    CHECK(IRunningObjectTable_IsRunning(rot, mk[3]) == S_OK, "ROT[3] still running");
    if (ck[0]) CHECK(IRunningObjectTable_Revoke(rot, ck[0]) == S_OK, "ROT Revoke[0]");
    if (ck[3]) CHECK(IRunningObjectTable_Revoke(rot, ck[3]) == S_OK, "ROT Revoke[3]");
    for (int i = 0; i < 4; i++) if (mk[i]) IMoniker_Release(mk[i]);
    IRunningObjectTable_Release(rot);
}

static void test_prf10_ws2_rnr(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    /* SVCID_INET_HOSTADDRBYNAME {0002A800-0000-0000-C000-000000000046} */
    GUID svc_guid = { 0x0002a800, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    HANDLE hs[4] = { NULL, NULL, NULL, NULL };
    for (int i = 0; i < 4; i++) {
        WSAQUERYSETW qs;
        memset(&qs, 0, sizeof(qs));
        qs.dwSize = sizeof(qs);
        qs.lpszServiceInstanceName = (LPWSTR)L"localhost";
        qs.lpServiceClassId = &svc_guid;
        qs.dwNameSpace = NS_DNS;
        int rc = WSALookupServiceBeginW(&qs, LUP_RETURN_ADDR, &hs[i]);
        CHECK(rc == 0 && hs[i] != NULL, "WSALookupServiceBeginW[%d] rc=%d err=%d", i, rc, WSAGetLastError());
    }
    /* Close middle first (swap-and-pop in rnr_live) */
    if (hs[1]) CHECK(WSALookupServiceEnd(hs[1]) == 0, "WSALookupServiceEnd[1]");
    if (hs[1]) CHECK(WSALookupServiceEnd(hs[1]) == SOCKET_ERROR && WSAGetLastError() == WSA_INVALID_HANDLE, "double WSALookupServiceEnd[1]");
    if (hs[2]) CHECK(WSALookupServiceEnd(hs[2]) == 0, "WSALookupServiceEnd[2]");
    if (hs[0]) CHECK(WSALookupServiceEnd(hs[0]) == 0, "WSALookupServiceEnd[0]");
    if (hs[3]) CHECK(WSALookupServiceEnd(hs[3]) == 0, "WSALookupServiceEnd[3]");
    WSACleanup();
}

/* ================================================================== H55-AV-05 */

static void test_av05_oleaut32(void)
{
    BSTR b = NULL;
    BSTR *ro = (BSTR *)g_ro_page;
    CHECK(VarBstrFromI1(-7, 0x0409, 0, &b) == S_OK && b && wcscmp(b, L"-7") == 0, "VarBstrFromI1 ok");
    if (b) { SysFreeString(b); b = NULL; }
    CHECK(VarBstrFromI1(-7, 0x0409, 0, ro) == E_POINTER, "VarBstrFromI1 RO");

    CHECK(VarBstrFromUI1(42, 0x0409, 0, &b) == S_OK && b && wcscmp(b, L"42") == 0, "VarBstrFromUI1 ok");
    if (b) { SysFreeString(b); b = NULL; }
    CHECK(VarBstrFromUI1(42, 0x0409, 0, ro) == E_POINTER, "VarBstrFromUI1 RO");

    CHECK(VarBstrFromI2(-1234, 0x0409, 0, &b) == S_OK && b && wcscmp(b, L"-1234") == 0, "VarBstrFromI2 ok");
    if (b) { SysFreeString(b); b = NULL; }
    CHECK(VarBstrFromI2(-1234, 0x0409, 0, ro) == E_POINTER, "VarBstrFromI2 RO");

    CHECK(VarBstrFromUI2(65535, 0x0409, 0, &b) == S_OK && b && wcscmp(b, L"65535") == 0, "VarBstrFromUI2 ok");
    if (b) { SysFreeString(b); b = NULL; }
    CHECK(VarBstrFromUI2(65535, 0x0409, 0, ro) == E_POINTER, "VarBstrFromUI2 RO");

    CHECK(VarBstrFromUI8(123456789012ULL, 0x0409, 0, &b) == S_OK && b && wcscmp(b, L"123456789012") == 0, "VarBstrFromUI8 ok");
    if (b) { SysFreeString(b); b = NULL; }
    CHECK(VarBstrFromUI8(123456789012ULL, 0x0409, 0, ro) == E_POINTER, "VarBstrFromUI8 RO");

    CHECK(VarBstrFromR4(0.0f, 0x0409, 0, &b) == S_OK && b && wcscmp(b, L"0") == 0, "VarBstrFromR4(0) ok");
    if (b) { SysFreeString(b); b = NULL; }
    CHECK(VarBstrFromR4(0.0f, 0x0409, 0, ro) == E_POINTER, "VarBstrFromR4(0) RO");
    CHECK(VarBstrFromR4(1.5f, 0x0409, 0, &b) == S_OK && b && wcscmp(b, L"1.5") == 0, "VarBstrFromR4(1.5) ok");
    if (b) { SysFreeString(b); b = NULL; }
    CHECK(VarBstrFromR4(1.5f, 0x0409, 0, ro) == E_POINTER, "VarBstrFromR4(1.5) RO");
}

static void test_av05_gdiplus(void)
{
    HMODULE hm = LoadLibraryA("gdiplus.dll");
    CHECK(hm != NULL, "LoadLibrary(gdiplus)");
    if (!hm) return;
    typedef int (WINAPI *pStartup)(ULONG_PTR *, const void *, void *);
    typedef void (WINAPI *pShutdown)(ULONG_PTR);
    typedef int (WINAPI *pGenFam)(void **);
    typedef int (WINAPI *pDelFam)(void *);
    typedef int (WINAPI *pCreateFam)(const WCHAR *, const void *, void **);
    pStartup fnStartup = (pStartup)GetProcAddress(hm, "GdiplusStartup");
    pShutdown fnShutdown = (pShutdown)GetProcAddress(hm, "GdiplusShutdown");
    pGenFam fnSans = (pGenFam)GetProcAddress(hm, "GdipGetGenericFontFamilySansSerif");
    pDelFam fnDel = (pDelFam)GetProcAddress(hm, "GdipDeleteFontFamily");
    pCreateFam fnCreate = (pCreateFam)GetProcAddress(hm, "GdipCreateFontFamilyFromName");
    CHECK(fnStartup && fnShutdown && fnSans && fnDel && fnCreate, "gdiplus exports");
    if (!fnStartup || !fnShutdown || !fnSans || !fnDel || !fnCreate) return;

    struct { UINT32 ver; void *cb; BOOL supBg; BOOL supExt; } si = { 1, NULL, FALSE, FALSE };
    ULONG_PTR tok = 0;
    CHECK(fnStartup(&tok, &si, NULL) == 0, "GdiplusStartup");
    void *fam = NULL;
    CHECK(fnSans(&fam) == 0 && fam != NULL, "GdipGetGenericFontFamilySansSerif ok");
    if (fam) fnDel(fam);
    /* InvalidParameter == 2 */
    CHECK(fnSans((void **)g_ro_page) == 2, "GdipGetGenericFontFamilySansSerif RO");
    CHECK(fnCreate(L"Arial", NULL, (void **)g_ro_page) == 2, "GdipCreateFontFamilyFromName RO");
    fnShutdown(tok);
}

static void test_av05_wldap32(void)
{
    HMODULE hm = LoadLibraryA("wldap32.dll");
    CHECK(hm != NULL, "LoadLibrary(wldap32)");
    if (!hm) return;
    typedef ULONG (__cdecl *pUfnA)(char *, char **);
    typedef ULONG (__cdecl *pUfnW)(WCHAR *, WCHAR **);
    typedef void (__cdecl *pFreeA)(char *);
    typedef void (__cdecl *pFreeW)(WCHAR *);
    pUfnA fnA = (pUfnA)GetProcAddress(hm, "ldap_ufn2dnA");
    pUfnW fnW = (pUfnW)GetProcAddress(hm, "ldap_ufn2dnW");
    pFreeA frA = (pFreeA)GetProcAddress(hm, "ldap_memfreeA");
    pFreeW frW = (pFreeW)GetProcAddress(hm, "ldap_memfreeW");
    CHECK(fnA && fnW && frA && frW, "wldap32 exports");
    if (!fnA || !fnW || !frA || !frW) return;

    char *dna = NULL;
    CHECK(fnA("alice,example.com", &dna) == 0 && dna != NULL, "ldap_ufn2dnA ok");
    if (dna) frA(dna);
    CHECK(fnA("alice,example.com", (char **)g_ro_page) != 0, "ldap_ufn2dnA RO");

    WCHAR *dnw = NULL;
    CHECK(fnW(L"alice,example.com", &dnw) == 0 && dnw != NULL, "ldap_ufn2dnW ok");
    if (dnw) frW(dnw);
    CHECK(fnW(L"alice,example.com", (WCHAR **)g_ro_page) != 0, "ldap_ufn2dnW RO");
}

static void test_av05_adsldpc_inetcomm_shell(void)
{
    /* p3_adsldpc */
    HMODULE hads = LoadLibraryA("adsldpc.dll");
    if (hads) {
        typedef HRESULT (WINAPI *pGetType)(DWORD, WCHAR **);
        typedef BOOL (WINAPI *pFreeMem)(void *);
        pGetType fnType = (pGetType)GetProcAddress(hads, "GetLDAPTypeName");
        pFreeMem fnFree = (pFreeMem)GetProcAddress(hads, "FreeADsMem");
        if (fnType) {
            WCHAR *nm = NULL;
            CHECK(fnType(1, &nm) == S_OK && nm != NULL, "GetLDAPTypeName ok");
            if (nm && fnFree) fnFree(nm);
            CHECK(fnType(1, (WCHAR **)g_ro_page) == E_POINTER, "GetLDAPTypeName RO");
        }
    }

    /* p4_tail_w4 (inetcomm) */
    HMODULE hinet = LoadLibraryA("inetcomm.dll");
    if (hinet) {
        typedef HRESULT (WINAPI *pExt)(LPCSTR, LPSTR *);
        pExt fnExt = (pExt)GetProcAddress(hinet, "MimeOleGetContentTypeExt");
        if (fnExt) {
            LPSTR ext = NULL;
            CHECK(fnExt("text/plain", &ext) == S_OK && ext != NULL, "MimeOleGetContentTypeExt ok");
            if (ext) CoTaskMemFree(ext);
            CHECK(fnExt("text/plain", (LPSTR *)g_ro_page) == E_POINTER, "MimeOleGetContentTypeExt RO");
        }
    }

    /* shelllink: IPersistFile::GetCurFile */
    IShellLinkW *sl = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl);
    CHECK(SUCCEEDED(hr) && sl != NULL, "CoCreateInstance(ShellLink) hr=0x%08lx", (unsigned long)hr);
    if (sl) {
        IPersistFile *pf = NULL;
        hr = IShellLinkW_QueryInterface(sl, &IID_IPersistFile, (void **)&pf);
        CHECK(SUCCEEDED(hr) && pf != NULL, "ShellLink QI IPersistFile");
        if (pf) {
            WCHAR *cur = NULL;
            CHECK(IPersistFile_GetCurFile(pf, &cur) == S_FALSE && cur == NULL, "PersistFile::GetCurFile empty");
            CHECK(IPersistFile_GetCurFile(pf, (WCHAR **)g_ro_page) == E_POINTER, "PersistFile::GetCurFile RO");
            IPersistFile_Release(pf);
        }
        IShellLinkW_Release(sl);
    }

    /* shell_ext: SHCreateCategoryEnum */
    HMODULE hsh = LoadLibraryA("shell32.dll");
    if (hsh) {
        typedef HRESULT (WINAPI *pCatEnum)(const void *, DWORD, const GUID *, void **, void *, void *, void *, void *, void *, void *, void *);
        pCatEnum fnCat = (pCatEnum)GetProcAddress(hsh, "SHCreateCategoryEnum");
        if (fnCat) {
            IUnknown *unk = NULL;
            CHECK(fnCat(NULL, 0, &IID_IUnknown, (void **)&unk, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == S_OK && unk != NULL, "SHCreateCategoryEnum ok");
            if (unk) IUnknown_Release(unk);
            CHECK(fnCat(NULL, 0, &IID_IUnknown, (void **)g_ro_page, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == E_POINTER, "SHCreateCategoryEnum RO");
        }
    }
}

/* Minimal COM vtables for msxml / wbemdisp / qmgr / p123_com_classes / shdocvw */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
} IDispVtblMin;

typedef struct {
    IDispVtblMin d;
    HRESULT (WINAPI *get_Path)(void *, BSTR *);
    HRESULT (WINAPI *put_Path)(void *, BSTR);
    HRESULT (WINAPI *get_RelPath)(void *, BSTR *);
    HRESULT (WINAPI *put_RelPath)(void *, BSTR);
    HRESULT (WINAPI *get_Server)(void *, BSTR *);
} ISWbemObjectPathVtblMin;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateJob)(void *, LPCWSTR, int, GUID *, void **);
    HRESULT (WINAPI *GetJob)(void *, REFGUID, void **);
    HRESULT (WINAPI *EnumJobs)(void *, DWORD, void **);
} IBcmVtblMin;

static void test_av05_com_subsystems(void)
{
    /* wbemdisp: CLSID_SWbemObjectPath {5791BC26-CE9C-11D1-97BF-0000F81E849C}
     *           IID_ISWbemObjectPath  {5791BC27-CE9C-11D1-97BF-0000F81E849C} */
    static const GUID kClsidObjPath = { 0x5791bc26, 0xce9c, 0x11d1, { 0x97, 0xbf, 0x00, 0x00, 0xf8, 0x1e, 0x84, 0x9c } };
    static const GUID kIidObjPath = { 0x5791bc27, 0xce9c, 0x11d1, { 0x97, 0xbf, 0x00, 0x00, 0xf8, 0x1e, 0x84, 0x9c } };
    struct { const ISWbemObjectPathVtblMin *lpVtbl; } *op = NULL;
    HRESULT hr = CoCreateInstance(&kClsidObjPath, NULL, CLSCTX_INPROC_SERVER, &kIidObjPath, (void **)&op);
    CHECK(SUCCEEDED(hr) && op != NULL, "CoCreateInstance(SWbemObjectPath) hr=0x%08lx", (unsigned long)hr);
    if (op) {
        BSTR b = NULL;
        CHECK(op->lpVtbl->get_Server(op, &b) == S_OK && b != NULL, "SWbemObjectPath::get_Server ok");
        if (b) SysFreeString(b);
        CHECK(op->lpVtbl->get_Server(op, (BSTR *)g_ro_page) == E_POINTER, "SWbemObjectPath::get_Server RO");
        CHECK(op->lpVtbl->get_Path(op, (BSTR *)g_ro_page) == E_POINTER, "SWbemObjectPath::get_Path RO");
        op->lpVtbl->d.Release(op);
    }

    /* qmgr: CLSID_BackgroundCopyManager {4991D34B-80A1-4291-83B6-3328366B9097}
     *       IID_IBackgroundCopyManager  {5CE34C0D-0DC9-4C1F-897C-DAA1B78CEE7C} */
    static const GUID kClsidBcm = { 0x4991d34b, 0x80a1, 0x4291, { 0x83, 0xb6, 0x33, 0x28, 0x36, 0x6b, 0x90, 0x97 } };
    static const GUID kIidBcm = { 0x5ce34c0d, 0x0dc9, 0x4c1f, { 0x89, 0x7c, 0xda, 0xa1, 0xb7, 0x8c, 0xee, 0x7c } };
    struct { const IBcmVtblMin *lpVtbl; } *bcm = NULL;
    hr = CoCreateInstance(&kClsidBcm, NULL, CLSCTX_ALL, &kIidBcm, (void **)&bcm);
    CHECK(SUCCEEDED(hr) && bcm != NULL, "CoCreateInstance(BackgroundCopyManager) hr=0x%08lx", (unsigned long)hr);
    if (bcm) {
        IUnknown *en = NULL;
        CHECK(bcm->lpVtbl->EnumJobs(bcm, 0, (void **)&en) == S_OK && en != NULL, "BCM::EnumJobs ok");
        if (en) IUnknown_Release(en);
        CHECK(bcm->lpVtbl->EnumJobs(bcm, 0, (void **)g_ro_page) == E_POINTER, "BCM::EnumJobs RO");
        bcm->lpVtbl->Release(bcm);
    }

    /* p123_com_classes: CLSID_ADSystemInfo {50B6327F-AFD1-4FA4-951B-49A148870838}
     *                   IID_IDispatch GetTypeInfo RO */
    static const GUID kClsidAdSys = { 0x50b6327f, 0xafd1, 0x4fa4, { 0x95, 0x1b, 0x49, 0xa1, 0x48, 0x87, 0x08, 0x38 } };
    IDispatch *ads = NULL;
    hr = CoCreateInstance(&kClsidAdSys, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&ads);
    if (SUCCEEDED(hr) && ads) {
        ITypeInfo *ti = NULL;
        CHECK(IDispatch_GetTypeInfo(ads, 0, 0, &ti) == S_OK && ti != NULL, "ADSystemInfo::GetTypeInfo ok");
        if (ti) ITypeInfo_Release(ti);
        CHECK(IDispatch_GetTypeInfo(ads, 0, 0, (ITypeInfo **)g_ro_page) == E_POINTER, "ADSystemInfo::GetTypeInfo RO");
        IDispatch_Release(ads);
    }

    /* shdocvw: CLSID_InternetShortcut {FBF23B40-E3F0-101B-8488-00AA003E56F8} -> IPersistFile::GetCurFile */
    static const GUID kClsidIsc = { 0xfbf23b40, 0xe3f0, 0x101b, { 0x84, 0x88, 0x00, 0xaa, 0x00, 0x3e, 0x56, 0xf8 } };
    IPersistFile *ispf = NULL;
    hr = CoCreateInstance(&kClsidIsc, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistFile, (void **)&ispf);
    CHECK(SUCCEEDED(hr) && ispf != NULL, "CoCreateInstance(InternetShortcut) hr=0x%08lx", (unsigned long)hr);
    if (ispf) {
        WCHAR *cur = NULL;
        CHECK(IPersistFile_GetCurFile(ispf, &cur) == S_FALSE && cur == NULL, "InternetShortcut::GetCurFile empty");
        CHECK(FAILED(IPersistFile_GetCurFile(ispf, (WCHAR **)g_ro_page)), "InternetShortcut::GetCurFile RO");
        IPersistFile_Release(ispf);
    }
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_ro_page != NULL, "VirtualAlloc PAGE_READONLY");
    if (!g_ro_page) return 1;

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    test_prf10_hotkeys();
    test_prf10_rawinput();
    test_prf10_clipboard();
    test_prf10_rot();
    test_prf10_ws2_rnr();

    test_av05_oleaut32();
    test_av05_gdiplus();
    test_av05_wldap32();
    test_av05_adsldpc_inetcomm_shell();
    test_av05_com_subsystems();

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);

    if (g_fail == 0) {
        printf("TEST_H55_P1_PRF10_AV5_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_H55_P1_PRF10_AV5_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
