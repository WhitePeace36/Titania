/* Wave 1338 regression test: Win11 10.0.26100 closure for win32u:d3dkmt, win32u:win32u,
 * W1332-W32U NtGdiMakeFontDir SFNT name extraction, and Marlett font metrics. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stddef.h>

static int fails = 0;
#define CHECK(cond) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: %s (gle=%lu)\n", __FILE__, __LINE__, #cond, (unsigned long)GetLastError()); \
        fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
#define ST_SUCCESS              ((NTSTATUS)0x00000000)
#define ST_TIMEOUT              ((NTSTATUS)0x00000102)
#define ST_UNSUCCESSFUL         ((NTSTATUS)0xC0000001)
#define ST_INVALID_HANDLE       ((NTSTATUS)0xC0000008)
#define ST_INVALID_PARAMETER    ((NTSTATUS)0xC000000D)
#define ST_NO_MEMORY            ((NTSTATUS)0xC0000017)
#define ST_ACCESS_DENIED        ((NTSTATUS)0xC0000022)
#define ST_OBJECT_TYPE_MISMATCH ((NTSTATUS)0xC0000024)

typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } W32_US;
typedef struct {
    ULONG Length; HANDLE RootDirectory; W32_US *ObjectName;
    ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService;
} W32_OA;

static W32_US make_us(WCHAR *s)
{
    W32_US u;
    size_t n = wcslen(s);
    u.Length = (USHORT)(n * sizeof(WCHAR));
    u.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u.Buffer = s;
    return u;
}

/* ---- 1. W1332-W32U: NtGdiMakeFontDir SFNT family/full/style extraction ---- */
static void test_make_font_dir(HMODULE w32u)
{
    typedef ULONG (WINAPI *fn_MakeFontDir)(ULONG, void *, ULONG, const WCHAR *, ULONG);
    fn_MakeFontDir pMakeFontDir = (fn_MakeFontDir)(void *)GetProcAddress(w32u, "NtGdiMakeFontDir");
    CHECK(pMakeFontDir != NULL);
    if (!pMakeFontDir) return;

    /* Locate any real TTF on the host (via Z:\usr\share\fonts or C:\windows\Fonts) */
    static const WCHAR *const dirs[] = {
        L"C:\\windows\\Fonts\\*.ttf",
        L"Z:\\usr\\share\\fonts\\TTF\\*.ttf",
        L"Z:\\usr\\share\\fonts\\truetype\\dejavu\\*.ttf",
        L"Z:\\usr\\share\\fonts\\liberation\\*.ttf",
        L"Z:\\usr\\share\\fonts\\noto\\*.ttf",
    };
    WCHAR ttf_path[MAX_PATH] = { 0 };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]) && !ttf_path[0]; i++) {
        WIN32_FIND_DATAW fd;
        HANDLE hf = FindFirstFileW(dirs[i], &fd);
        if (hf != INVALID_HANDLE_VALUE) {
            lstrcpynW(ttf_path, dirs[i], MAX_PATH);
            WCHAR *star = wcsrchr(ttf_path, L'*');
            if (star) lstrcpynW(star, fd.cFileName, (int)(MAX_PATH - (star - ttf_path)));
            FindClose(hf);
        }
    }
    if (!ttf_path[0]) return; /* no system TTF available in sandbox */

    WCHAR nt_path[MAX_PATH + 8];
    wsprintfW(nt_path, L"\\??\\%s", ttf_path);
    BYTE dir[512];
    memset(dir, 0xCC, sizeof dir);
    ULONG ret = pMakeFontDir(0, dir, sizeof dir, nt_path, (ULONG)((wcslen(nt_path) + 1) * sizeof(WCHAR)));
    CHECK(ret > 0x76u && ret < sizeof dir);
    if (ret > 0x76u && ret < sizeof dir) {
        const char *fam = (const char *)(dir + 0x76);
        size_t l1 = strlen(fam);
        const char *full = fam + l1 + 1;
        size_t l2 = strlen(full);
        const char *style = full + l2 + 1;
        size_t l3 = strlen(style);
        CHECK(l1 > 0 && l2 > 0 && l3 > 0);
        CHECK(ret == 0x76u + (ULONG)(l1 + 1 + l2 + 1 + l3 + 1));
    }
}

/* ---- 2. Marlett metrics (user32:combo:168 / comctl32:combo:872) ---- */
static void test_marlett_metrics(void)
{
    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL);
    if (!hdc) return;
    const int heights[2] = { 8, 10 };
    for (int i = 0; i < 2; i++) {
        LOGFONTW lf;
        memset(&lf, 0, sizeof lf);
        lf.lfHeight = -heights[i];
        lf.lfCharSet = SYMBOL_CHARSET;
        lstrcpyW(lf.lfFaceName, L"Marlett");
        HFONT hf = CreateFontIndirectW(&lf);
        CHECK(hf != NULL);
        HFONT old = (HFONT)SelectObject(hdc, hf);
        TEXTMETRICW tm;
        memset(&tm, 0, sizeof tm);
        CHECK(GetTextMetricsW(hdc, &tm));
        CHECK(tm.tmHeight == heights[i]);
        CHECK(tm.tmAscent == heights[i] && tm.tmDescent == 0 && tm.tmExternalLeading == 0);
        SelectObject(hdc, old);
        DeleteObject(hf);
    }
    DeleteDC(hdc);
}

/* ---- 3. win32u:win32u closure ---- */
static int g_alter_msgs = 0;
static LRESULT CALLBACK w1338_wndproc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_STYLECHANGING || msg == WM_STYLECHANGED) g_alter_msgs++;
    if (msg == WM_USER + 42) return 0x1234;
    return DefWindowProcW(hw, msg, wp, lp);
}

static void test_win32u_apis(HMODULE w32u)
{
    typedef NTSTATUS (WINAPI *fn_EnumDispDev)(W32_US *, DWORD, void *, DWORD);
    typedef INT (WINAPI *fn_GetClassName)(HWND, BOOL, W32_US *);
    typedef BOOL (WINAPI *fn_SetProp)(HWND, const WCHAR *, HANDLE);
    typedef HANDLE (WINAPI *fn_GetProp)(HWND, const WCHAR *);
    typedef HANDLE (WINAPI *fn_RemProp)(HWND, const WCHAR *);
    typedef ULONG (WINAPI *fn_AlterStyle)(HWND, UINT, UINT);
    typedef HANDLE (WINAPI *fn_CreateIMC)(UINT_PTR);
    typedef BOOL (WINAPI *fn_DestroyIMC)(HANDLE);
    typedef BOOL (WINAPI *fn_UpdateIMC)(HANDLE, UINT, UINT_PTR);
    typedef UINT_PTR (WINAPI *fn_QueryIMC)(HANDLE, UINT);
    typedef UINT (WINAPI *fn_AssocIMC)(HWND, HANDLE, ULONG);
    typedef NTSTATUS (WINAPI *fn_BuildHimc)(UINT, UINT, HANDLE *, UINT *);
    typedef NTSTATUS (WINAPI *fn_BuildHwnd)(HANDLE, HWND, BOOL, BOOL, DWORD, ULONG, HWND *, ULONG *);
    typedef BOOL (WINAPI *fn_GetIconInfo)(HANDLE, ICONINFO *, W32_US *, W32_US *, DWORD *, BOOL);
    typedef LRESULT (WINAPI *fn_MsgCall)(HWND, UINT, WPARAM, LPARAM, void *, DWORD, BOOL);
    typedef NTSTATUS (WINAPI *fn_DispCfgGet)(void *);
    typedef BOOL (WINAPI *fn_GetPtrInfoList)(UINT32, UINT32, UINT32, UINT32, SIZE_T, UINT32 *, UINT32 *, void *);
    typedef BOOL (WINAPI *fn_GetPtrDevRects)(HANDLE, RECT *, RECT *);
    typedef BOOL (WINAPI *fn_SetProcDpi)(ULONG_PTR, ULONG);
    typedef ULONG_PTR (WINAPI *fn_GetProcDpi)(HANDLE);
    typedef ATOM (WINAPI *fn_RegWinMsg)(W32_US *);

    fn_EnumDispDev pEnumDD     = (fn_EnumDispDev)(void *)GetProcAddress(w32u, "NtUserEnumDisplayDevices");
    fn_GetClassName pGetCls    = (fn_GetClassName)(void *)GetProcAddress(w32u, "NtUserGetClassName");
    fn_SetProp pSetProp        = (fn_SetProp)(void *)GetProcAddress(w32u, "NtUserSetProp");
    fn_GetProp pGetProp        = (fn_GetProp)(void *)GetProcAddress(w32u, "NtUserGetProp");
    fn_RemProp pRemProp        = (fn_RemProp)(void *)GetProcAddress(w32u, "NtUserRemoveProp");
    fn_AlterStyle pAlterStyle  = (fn_AlterStyle)(void *)GetProcAddress(w32u, "NtUserAlterWindowStyle");
    fn_CreateIMC pCreateIMC    = (fn_CreateIMC)(void *)GetProcAddress(w32u, "NtUserCreateInputContext");
    fn_DestroyIMC pDestroyIMC  = (fn_DestroyIMC)(void *)GetProcAddress(w32u, "NtUserDestroyInputContext");
    fn_UpdateIMC pUpdateIMC    = (fn_UpdateIMC)(void *)GetProcAddress(w32u, "NtUserUpdateInputContext");
    fn_QueryIMC pQueryIMC      = (fn_QueryIMC)(void *)GetProcAddress(w32u, "NtUserQueryInputContext");
    fn_AssocIMC pAssocIMC      = (fn_AssocIMC)(void *)GetProcAddress(w32u, "NtUserAssociateInputContext");
    fn_BuildHimc pBuildHimc    = (fn_BuildHimc)(void *)GetProcAddress(w32u, "NtUserBuildHimcList");
    fn_BuildHwnd pBuildHwnd    = (fn_BuildHwnd)(void *)GetProcAddress(w32u, "NtUserBuildHwndList");
    fn_GetIconInfo pGetIcon    = (fn_GetIconInfo)(void *)GetProcAddress(w32u, "NtUserGetIconInfo");
    fn_MsgCall pMsgCall        = (fn_MsgCall)(void *)GetProcAddress(w32u, "NtUserMessageCall");
    fn_DispCfgGet pDispCfgGet  = (fn_DispCfgGet)(void *)GetProcAddress(w32u, "NtUserDisplayConfigGetDeviceInfo");
    fn_GetPtrInfoList pPtrList = (fn_GetPtrInfoList)(void *)GetProcAddress(w32u, "NtUserGetPointerInfoList");
    fn_GetPtrDevRects pPtrRect = (fn_GetPtrDevRects)(void *)GetProcAddress(w32u, "NtUserGetPointerDeviceRects");
    fn_SetProcDpi pSetDpi      = (fn_SetProcDpi)(void *)GetProcAddress(w32u, "NtUserSetProcessDpiAwarenessContext");
    fn_GetProcDpi pGetDpi      = (fn_GetProcDpi)(void *)GetProcAddress(w32u, "NtUserGetProcessDpiAwarenessContext");
    fn_RegWinMsg pRegMsg       = (fn_RegWinMsg)(void *)GetProcAddress(w32u, "NtUserRegisterWindowMessage");

    CHECK(pEnumDD && pGetCls && pSetProp && pGetProp && pRemProp && pAlterStyle &&
          pCreateIMC && pDestroyIMC && pUpdateIMC && pQueryIMC && pAssocIMC && pBuildHimc &&
          pBuildHwnd && pGetIcon && pMsgCall && pDispCfgGet && pPtrList && pPtrRect &&
          pSetDpi && pGetDpi && pRegMsg);
    if (!pEnumDD || !pMsgCall) return;

    /* EnumDisplayDevices NULL info -> STATUS_UNSUCCESSFUL */
    CHECK(pEnumDD(NULL, 0, NULL, 0) == ST_UNSUCCESSFUL);

    /* RegisterWindowMessage(NULL) -> ERROR_INVALID_PARAMETER */
    SetLastError(0);
    CHECK(pRegMsg(NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = w1338_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1338TestClass";
    CHECK(RegisterClassW(&wc) != 0);

    HWND hw = CreateWindowExW(0, L"W1338TestClass", L"w1338", WS_OVERLAPPEDWINDOW,
                              0, 0, 120, 80, NULL, NULL, wc.hInstance, NULL);
    HWND hmsg = CreateWindowExW(0, L"W1338TestClass", L"msg", 0,
                                0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL && hmsg != NULL);

    /* NtUserGetClassName preserves UNICODE_STRING.Length */
    WCHAR cbuf[64] = { 0 };
    W32_US us_cls = { 0x1234, sizeof cbuf, cbuf };
    INT clen = pGetCls(hw, FALSE, &us_cls);
    CHECK(clen == 14 && wcscmp(cbuf, L"W1338TestClass") == 0 && us_cls.Length == 0x1234);

    /* NtUserSetProp/GetProp/RemoveProp atom-only + user32 interop */
    CHECK(!pSetProp(hw, L"W1338Prop", (HANDLE)(ULONG_PTR)0xCAFE));
    ATOM pa = GlobalAddAtomW(L"W1338Prop");
    CHECK(pa >= 0xC000);
    CHECK(pSetProp(hw, (const WCHAR *)(ULONG_PTR)pa, (HANDLE)(ULONG_PTR)0xCAFE));
    CHECK(GetPropW(hw, L"W1338Prop") == (HANDLE)(ULONG_PTR)0xCAFE);
    CHECK(pGetProp(hw, (const WCHAR *)(ULONG_PTR)pa) == (HANDLE)(ULONG_PTR)0xCAFE);
    CHECK(pRemProp(hw, (const WCHAR *)(ULONG_PTR)pa) == (HANDLE)(ULONG_PTR)0xCAFE);
    CHECK(GetPropW(hw, L"W1338Prop") == NULL);
    GlobalDeleteAtom(pa);

    /* NtUserAlterWindowStyle: allowed mask only, no messages, returns 1 */
    g_alter_msgs = 0;
    CHECK(pAlterStyle(hw, WS_DISABLED | WS_VSCROLL, WS_DISABLED | WS_VSCROLL) == 1);
    CHECK(g_alter_msgs == 0);
    CHECK((GetWindowLongW(hw, GWL_STYLE) & WS_DISABLED) == 0);
    CHECK((GetWindowLongW(hw, GWL_STYLE) & WS_VSCROLL) != 0);
    CHECK(pAlterStyle(hw, WS_VSCROLL, 0) == 1);
    CHECK((GetWindowLongW(hw, GWL_STYLE) & WS_VSCROLL) == 0);

    /* Input context lifecycle + BuildHimcList */
    SetLastError(0);
    CHECK(pCreateIMC(0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    HANDLE imc = pCreateIMC(0x1338);
    CHECK(imc != NULL);
    CHECK(pQueryIMC(imc, 0) == (UINT_PTR)GetCurrentProcessId());
    CHECK(pQueryIMC(imc, 1) == (UINT_PTR)GetCurrentThreadId());
    CHECK(pQueryIMC(imc, 2) == 0);
    CHECK(pQueryIMC(imc, 3) == (UINT_PTR)imc);
    SetLastError(0);
    CHECK(pQueryIMC(imc, 4) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!pUpdateIMC(imc, 0, 0x9999) && GetLastError() == 1247 /* ERROR_ALREADY_INITIALIZED */);
    CHECK(pUpdateIMC(imc, 1, 1));
    CHECK(pAssocIMC(hw, imc, 0) == 0);
    HANDLE himcs[16] = { 0 };
    UINT hcnt = 0;
    CHECK(pBuildHimc(0, 16, himcs, &hcnt) == ST_SUCCESS && hcnt >= 2);
    UINT hcnt_all = 0;
    CHECK(pBuildHimc((UINT)-1, 16, himcs, &hcnt_all) == ST_SUCCESS && hcnt_all >= hcnt);
    CHECK(pBuildHimc(GetCurrentProcessId(), 16, himcs, &hcnt) == ST_INVALID_PARAMETER);
    CHECK(pDestroyIMC(imc));
    SetLastError(0);
    CHECK(!pDestroyIMC(imc) && GetLastError() == ERROR_INVALID_HANDLE);

    /* NtUserBuildHwndList: EnumThreadWindows skips HWND_MESSAGE; msg_root sees hmsg */
    HWND hlist[64];
    ULONG cnt = 0;
    CHECK(pBuildHwnd(NULL, NULL, FALSE, FALSE, GetCurrentThreadId(), 64, hlist, &cnt) == ST_SUCCESS);
    int saw_hw = 0, saw_hmsg = 0;
    for (ULONG i = 0; i < cnt; i++) {
        if (hlist[i] == hw) saw_hw = 1;
        if (hlist[i] == hmsg) saw_hmsg = 1;
    }
    CHECK(saw_hw && !saw_hmsg);
    HWND msg_root = GetAncestor(hmsg, GA_PARENT);
    CHECK(msg_root != NULL);
    cnt = 0;
    CHECK(pBuildHwnd(NULL, msg_root, TRUE, FALSE, 0, 64, hlist, &cnt) == ST_SUCCESS);
    saw_hmsg = 0;
    for (ULONG i = 0; i < cnt; i++) if (hlist[i] == hmsg) saw_hmsg = 1;
    CHECK(saw_hmsg);

    /* NtUserGetIconInfo preserves buffer bytes when empty */
    HICON hico = LoadIconW(NULL, MAKEINTRESOURCEW(32512));
    CHECK(hico != NULL);
    ICONINFO ii;
    memset(&ii, 0, sizeof ii);
    WCHAR modbuf[32], resbuf[32];
    memset(modbuf, 0x5A, sizeof modbuf);
    memset(resbuf, 0x5A, sizeof resbuf);
    W32_US us_mod = { 0, sizeof modbuf, modbuf };
    W32_US us_res = { 0, sizeof resbuf, resbuf };
    CHECK(pGetIcon(hico, &ii, &us_mod, &us_res, NULL, FALSE));
    if (us_mod.Length == 0) CHECK(((BYTE *)modbuf)[0] == 0x5A);
    if (ii.hbmMask) DeleteObject(ii.hbmMask);
    if (ii.hbmColor) DeleteObject(ii.hbmColor);

    /* NtUserMessageCall(NtUserSendMessageTimeout): return = msg result, tp.result = ok */
    struct { UINT flags; UINT timeout; ULONG_PTR result; } tp = { SMTO_NORMAL, 1000, 0 };
    LRESULT mres = pMsgCall(hw, WM_USER + 42, 0, 0, &tp, 0x02b3 /* SendMessageTimeout */, FALSE);
    CHECK(mres == 0x1234 && tp.result == 1);

    /* NtUserDisplayConfigGetDeviceInfo bad header -> STATUS_UNSUCCESSFUL */
    DWORD bad_cfg[5] = { 999, sizeof bad_cfg, 0, 0, 0 };
    NTSTATUS dst = pDispCfgGet(bad_cfg);
    CHECK(dst == ST_UNSUCCESSFUL || dst == ST_INVALID_PARAMETER);

    /* NtUserGetPointerInfoList probes out counts with ERROR_NOACCESS */
    SetLastError(0);
    CHECK(!pPtrList(1, 1, 0, 0, 96, (UINT32 *)(ULONG_PTR)0x100, (UINT32 *)(ULONG_PTR)0x100, NULL));
    CHECK(GetLastError() == ERROR_NOACCESS);

    /* NtUserGetPointerDeviceRects(INVALID_HANDLE_VALUE) virtual mouse-in-pointer */
    RECT drc = { 0 }, disprc = { 0 };
    CHECK(pPtrRect(INVALID_HANDLE_VALUE, &drc, &disprc));
    CHECK(disprc.right > disprc.left && disprc.bottom > disprc.top);
    CHECK(drc.right > drc.left && drc.bottom > drc.top);

    /* NtUserSetProcessDpiAwarenessContext preserves raw 0x80000000 bit */
    ULONG_PTR raw_ctx = 0x80000000u | 0x12u;
    if (pSetDpi(raw_ctx, 0)) {
        CHECK((pGetDpi(GetCurrentProcess()) & 0x80000000u) != 0);
    }

    DestroyWindow(hmsg);
    DestroyWindow(hw);
    UnregisterClassW(L"W1338TestClass", wc.hInstance);
}

/* ---- 4. win32u:d3dkmt closure ---- */
typedef struct { DWORD LowPart; LONG HighPart; } KMT_LUID;
typedef struct { UINT hAdapter; KMT_LUID AdapterLuid; ULONG NumOfSources; BOOL bPrecise; } KMT_ADAPTERINFO;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO *pAdapters; } KMT_ENUMADAPTERS2;
typedef struct { WCHAR DeviceName[32]; UINT hAdapter; KMT_LUID Luid; UINT VidPnSourceId; } KMT_OPEN_GDI;
typedef struct { const WCHAR *pDeviceName; UINT hAdapter; KMT_LUID AdapterLuid; } KMT_OPEN_DEVNAME;
typedef struct { UINT hAdapter; } KMT_CLOSEAD;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCmd; UINT CmdSz; void *pAlloc; UINT AllocSz; void *pPatch; UINT PatchSz;
} KMT_CREATEDEV;
typedef struct { UINT hDevice; } KMT_DESTROYDEV;
typedef struct { HWND hWindow; } KMT_CHECKOCCL;
typedef struct {
    UINT hDevice;
    UINT Type;
    UINT Data[16];
    UINT hSyncObject;
} KMT_CREATESYNC;
typedef struct {
    UINT hDevice;
    UINT _pad;
    UINT Type;
    UINT Flags;
    UINT64 Data[8];
    UINT SharedHandle;
    UINT _pad2;
    UINT hSyncObject;
    UINT _pad3;
} KMT_CREATESYNC2;
typedef struct { UINT hSyncObject; } KMT_DESTROYSYNC;
typedef struct { UINT hSharedHandle; UINT hSyncObject; UINT64 Reserved[8]; } KMT_OPENSYNC;
typedef struct {
    HANDLE hNtHandle;
    UINT hDevice;
    UINT Flags;
    UINT hSyncObject;
    UINT64 Reserved[8];
} KMT_OPENSYNC_NT2;
typedef struct {
    UINT hDevice; UINT ObjectCount;
    const UINT *ObjectHandleArray; const UINT64 *FenceValueArray;
    UINT Flags;
} KMT_SIGCPU;
typedef struct {
    UINT hAllocation; const void *pSystemMem; void *pPrivateDriverData; UINT PrivateDriverDataSize;
    UINT VidPnSourceId; UINT Flags; UINT64 GpuVA; ULONG_PTR Priority; ULONG_PTR Reserved[5];
} KMT_ALLOC2;
typedef struct { UINT Type; UINT64 Size; } KMT_STDALLOC;
typedef struct {
    UINT hDevice, hResource, hGlobalShare;
    const void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize;
    const void *pPrivateDriverData; UINT PrivateDriverDataSize;
    UINT NumAllocations; KMT_ALLOC2 *pAllocationInfo2;
    UINT Flags; HANDLE hPrivateRuntimeResourceHandle;
} KMT_CREATEALLOC;
typedef struct { UINT hDevice, hResource; const UINT *List; UINT Count; UINT Flags; } KMT_DESTROYALLOC2;
typedef struct {
    UINT hDevice, hGlobalShare; void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize;
    UINT TotalPrivateDriverDataSize; UINT ResourcePrivateDriverDataSize; UINT NumAllocations;
} KMT_QUERYRES;
typedef struct {
    UINT hDevice; HANDLE hNtHandle; void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize;
    UINT TotalPrivateDriverDataSize; UINT ResourcePrivateDriverDataSize; UINT NumAllocations;
} KMT_QUERYRES_NT;
typedef struct { UINT hAllocation; const void *pPrivateDriverData; UINT PrivateDriverDataSize; UINT64 GpuVA; ULONG_PTR Reserved[6]; } KMT_OPENALLOC2;
typedef struct {
    UINT hDevice; HANDLE hNtHandle; UINT NumAllocations; KMT_OPENALLOC2 *pOpenAllocationInfo2;
    UINT PrivateRuntimeDataSize; void *pPrivateRuntimeData;
    UINT ResourcePrivateDriverDataSize; void *pResourcePrivateDriverData;
    UINT TotalPrivateDriverDataBufferSize; void *pTotalPrivateDriverDataBuffer;
    UINT hResource, hKeyedMutex; void *pKmRt; UINT KmRtSz; UINT hSyncObject;
} KMT_OPENRES_NT;
typedef struct {
    UINT64 InitialValue; UINT hSharedHandle, hKeyedMutex;
    void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize; UINT Flags;
} KMT_CREATEKM2;
typedef struct { UINT hKeyedMutex; } KMT_DESTROYKM;
typedef struct { HANDLE hNtHandle; UINT hKeyedMutex; void *pPrivateRuntimeData; UINT PrivateRuntimeDataSize; } KMT_OPENKM_NT;
typedef struct { UINT hKeyedMutex; UINT64 Key; const LARGE_INTEGER *pTimeout; UINT64 FenceValue; } KMT_ACQKM;
typedef struct { DWORD dwDesiredAccess; W32_OA *pObjAttrib; HANDLE hNtHandle; } KMT_OPEN_NAME;
typedef struct {
    UINT hAdapter, hDevice, Type, Flags;
    void *pPrivateDriverData; UINT PrivateDriverDataSize; UINT hContext;
} KMT_ESCAPE;

static void test_d3dkmt_apis(void)
{
    HMODULE g = LoadLibraryA("gdi32.dll");
    CHECK(g != NULL);
    if (!g) return;
    typedef NTSTATUS (WINAPI *kfn)(void *);
    typedef NTSTATUS (WINAPI *share_fn)(UINT, const UINT *, void *, DWORD, HANDLE *);
    kfn pEnum2       = (kfn)(void *)GetProcAddress(g, "D3DKMTEnumAdapters2");
    kfn pOpenGdi     = (kfn)(void *)GetProcAddress(g, "D3DKMTOpenAdapterFromGdiDisplayName");
    kfn pOpenDevName = (kfn)(void *)GetProcAddress(g, "D3DKMTOpenAdapterFromDeviceName");
    kfn pCloseAd     = (kfn)(void *)GetProcAddress(g, "D3DKMTCloseAdapter");
    kfn pCreateDev   = (kfn)(void *)GetProcAddress(g, "D3DKMTCreateDevice");
    kfn pDestroyDev  = (kfn)(void *)GetProcAddress(g, "D3DKMTDestroyDevice");
    kfn pCheckOccl   = (kfn)(void *)GetProcAddress(g, "D3DKMTCheckOcclusion");
    kfn pCreateSync  = (kfn)(void *)GetProcAddress(g, "D3DKMTCreateSynchronizationObject");
    kfn pCreateSync2 = (kfn)(void *)GetProcAddress(g, "D3DKMTCreateSynchronizationObject2");
    kfn pDestroySync = (kfn)(void *)GetProcAddress(g, "D3DKMTDestroySynchronizationObject");
    kfn pOpenSync    = (kfn)(void *)GetProcAddress(g, "D3DKMTOpenSynchronizationObject");
    kfn pOpenSyncNt2 = (kfn)(void *)GetProcAddress(g, "D3DKMTOpenSyncObjectFromNtHandle2");
    kfn pSigCpu      = (kfn)(void *)GetProcAddress(g, "D3DKMTSignalSynchronizationObjectFromCpu");
    kfn pCreateAlloc = (kfn)(void *)GetProcAddress(g, "D3DKMTCreateAllocation2");
    kfn pDestroyAll  = (kfn)(void *)GetProcAddress(g, "D3DKMTDestroyAllocation2");
    kfn pQueryRes    = (kfn)(void *)GetProcAddress(g, "D3DKMTQueryResourceInfo");
    kfn pQueryResNt  = (kfn)(void *)GetProcAddress(g, "D3DKMTQueryResourceInfoFromNtHandle");
    kfn pOpenResNt   = (kfn)(void *)GetProcAddress(g, "D3DKMTOpenResourceFromNtHandle");
    kfn pCreateKm2   = (kfn)(void *)GetProcAddress(g, "D3DKMTCreateKeyedMutex2");
    kfn pDestroyKm   = (kfn)(void *)GetProcAddress(g, "D3DKMTDestroyKeyedMutex");
    kfn pOpenKmNt    = (kfn)(void *)GetProcAddress(g, "D3DKMTOpenKeyedMutexFromNtHandle");
    kfn pAcqKm       = (kfn)(void *)GetProcAddress(g, "D3DKMTAcquireKeyedMutex");
    kfn pOpenName    = (kfn)(void *)GetProcAddress(g, "D3DKMTOpenNtHandleFromName");
    kfn pEscape      = (kfn)(void *)GetProcAddress(g, "D3DKMTEscape");
    share_fn pShare  = (share_fn)(void *)GetProcAddress(g, "D3DKMTShareObjects");

    CHECK(pEnum2 && pOpenGdi && pOpenDevName && pCloseAd && pCreateDev && pDestroyDev &&
          pCheckOccl && pCreateSync && pCreateSync2 && pDestroySync && pOpenSync && pOpenSyncNt2 &&
          pSigCpu && pCreateAlloc && pDestroyAll && pQueryRes && pQueryResNt && pOpenResNt &&
          pCreateKm2 && pDestroyKm && pOpenKmNt && pAcqKm && pOpenName && pEscape && pShare);
    if (!pEnum2 || !pShare) return;

    /* EnumAdapters2 with NULL pAdapters returns 34 on Win11 */
    KMT_ENUMADAPTERS2 e2 = { 0, NULL };
    CHECK(pEnum2(&e2) == ST_SUCCESS && e2.NumAdapters == 34);
    KMT_ADAPTERINFO ads[34];
    e2.pAdapters = ads;
    CHECK(pEnum2(&e2) == ST_SUCCESS && e2.NumAdapters >= 1);
    UINT hAd = ads[0].hAdapter;

    /* OpenAdapterFromGdiDisplayName bad names -> STATUS_UNSUCCESSFUL */
    CHECK(pOpenGdi(NULL) == ST_UNSUCCESSFUL);
    KMT_OPEN_GDI og;
    memset(&og, 0, sizeof og);
    lstrcpyW(og.DeviceName, L"\\\\.\\DISPLAY999");
    CHECK(pOpenGdi(&og) == ST_UNSUCCESSFUL);

    /* OpenAdapterFromDeviceName rejects GUID_DEVINTERFACE_DISPLAY_ADAPTER */
    KMT_OPEN_DEVNAME odn = { L"\\\\?\\PCI#VEN_10DE#{5b45201d-f2f2-4f3b-85bb-30ff1f953599}", 0, { 0, 0 } };
    CHECK(pOpenDevName(&odn) == ST_INVALID_PARAMETER);

    /* CheckOcclusion on hidden window -> STATUS_SUCCESS */
    HWND hhid = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    CHECK(hhid != NULL);
    ShowWindow(hhid, SW_HIDE);
    KMT_CHECKOCCL co = { hhid };
    CHECK(pCheckOccl(&co) == ST_SUCCESS);
    DestroyWindow(hhid);

    KMT_CREATEDEV cd;
    memset(&cd, 0, sizeof cd);
    cd.hAdapter = hAd;
    CHECK(pCreateDev(&cd) == ST_SUCCESS && cd.hDevice != 0);
    UINT hDev = cd.hDevice;

    /* Sync object: SEMAPHORE (0,0) allowed; OpenSynchronizationObject missing -> INVALID_PARAMETER */
    KMT_CREATESYNC cs;
    memset(&cs, 0, sizeof cs);
    cs.hDevice = hDev;
    cs.Type = 2; /* SEMAPHORE */
    CHECK(pCreateSync(&cs) == ST_SUCCESS && cs.hSyncObject != 0);
    KMT_DESTROYSYNC ds = { cs.hSyncObject };
    CHECK(pDestroySync(&ds) == ST_SUCCESS);

    KMT_OPENSYNC os;
    memset(&os, 0, sizeof os);
    os.hSharedHandle = 0x807FFFC2u;
    CHECK(pOpenSync(&os) == ST_INVALID_PARAMETER);

    /* OpenSyncObjectFromNtHandle2 validates hDevice before hNtHandle */
    KMT_OPENSYNC_NT2 osnt2;
    memset(&osnt2, 0, sizeof osnt2);
    osnt2.hDevice = 0;
    osnt2.hNtHandle = (HANDLE)(ULONG_PTR)0xDEAD;
    CHECK(pOpenSyncNt2(&osnt2) == ST_INVALID_PARAMETER);

    /* SignalSynchronizationObjectFromCpu: rejects plain FENCE & rewind without ALLOW_REWIND */
    KMT_CREATESYNC2 cs_fence;
    memset(&cs_fence, 0, sizeof cs_fence);
    cs_fence.hDevice = hDev;
    cs_fence.Type = 3; /* FENCE */
    CHECK(pCreateSync2(&cs_fence) == ST_SUCCESS && cs_fence.hSyncObject != 0);
    UINT64 fv = 5;
    KMT_SIGCPU sig = { hDev, 1, &cs_fence.hSyncObject, &fv, 0 };
    CHECK(pSigCpu(&sig) == ST_INVALID_PARAMETER);
    ds.hSyncObject = cs_fence.hSyncObject;
    CHECK(pDestroySync(&ds) == ST_SUCCESS);

    KMT_CREATESYNC2 cs_mf;
    memset(&cs_mf, 0, sizeof cs_mf);
    cs_mf.hDevice = hDev;
    cs_mf.Type = 5; /* MONITORED_FENCE */
    cs_mf.Data[0] = 10; /* InitialFenceValue */
    CHECK(pCreateSync2(&cs_mf) == ST_SUCCESS && cs_mf.hSyncObject != 0);
    fv = 5;
    sig.ObjectHandleArray = &cs_mf.hSyncObject;
    CHECK(pSigCpu(&sig) == ST_INVALID_PARAMETER); /* rewind rejected */
    fv = 15;
    CHECK(pSigCpu(&sig) == ST_SUCCESS);
    ds.hSyncObject = cs_mf.hSyncObject;
    CHECK(pDestroySync(&ds) == ST_SUCCESS);

    /* Local handles increment +0x40 strictly without bumping from global handles */
    KMT_CREATEKM2 km_a;
    memset(&km_a, 0, sizeof km_a);
    CHECK(pCreateKm2(&km_a) == ST_SUCCESS);
    KMT_CREATEKM2 km_b;
    memset(&km_b, 0, sizeof km_b);
    CHECK(pCreateKm2(&km_b) == ST_SUCCESS);
    CHECK(km_b.hKeyedMutex == km_a.hKeyedMutex + 0x40u);
    CHECK((km_a.hSharedHandle & 0x80000000u) != 0 && (km_b.hSharedHandle & 0x80000000u) != 0);

    /* AcquireKeyedMutex zeros FenceValue on STATUS_TIMEOUT */
    LARGE_INTEGER to0 = { 0 };
    KMT_ACQKM aq = { km_a.hKeyedMutex, 99 /* wrong key -> timeout */, &to0, 0xDEADBEEFULL };
    CHECK(pAcqKm(&aq) == ST_TIMEOUT && aq.FenceValue == 0);
    KMT_DESTROYKM dkm = { km_a.hKeyedMutex };
    CHECK(pDestroyKm(&dkm) == ST_SUCCESS);
    dkm.hKeyedMutex = km_b.hKeyedMutex;
    CHECK(pDestroyKm(&dkm) == ST_SUCCESS);

    /* CreateAllocation validation + QueryResourceInfo non-clobber + ShareObjects 1/3 order + CI open */
    char rt_in[16] = "W1338_RT_DATA!!";
    char drv_in[8] = "DRV1338";
    KMT_ALLOC2 ai2;
    memset(&ai2, 0, sizeof ai2);
    ai2.pPrivateDriverData = drv_in;
    ai2.PrivateDriverDataSize = sizeof drv_in;
    KMT_CREATEALLOC ca;
    memset(&ca, 0, sizeof ca);
    ca.hDevice = hDev;
    ca.hResource = 0x1EADBEEDu;
    ca.NumAllocations = 1;
    ca.pAllocationInfo2 = &ai2;
    CHECK(pCreateAlloc(&ca) == ST_INVALID_HANDLE);

    ca.hResource = 0;
    ca.pPrivateRuntimeData = rt_in;
    ca.PrivateRuntimeDataSize = sizeof rt_in;
    ca.Flags = 1u | 2u | 0x40u; /* CreateResource | CreateShared | NtSecuritySharing */
    CHECK(pCreateAlloc(&ca) == ST_SUCCESS && ca.hResource != 0);

    KMT_CREATEKM2 km_nt;
    memset(&km_nt, 0, sizeof km_nt);
    km_nt.Flags = 1u; /* NtSecuritySharing */
    CHECK(pCreateKm2(&km_nt) == ST_SUCCESS && km_nt.hKeyedMutex != 0);

    KMT_CREATESYNC2 sy_nt;
    memset(&sy_nt, 0, sizeof sy_nt);
    sy_nt.hDevice = hDev;
    sy_nt.Type = 1u; /* MUTEX */
    sy_nt.Flags = 1u | 2u; /* Shared | NtSecuritySharing */
    CHECK(pCreateSync2(&sy_nt) == ST_SUCCESS && sy_nt.hSyncObject != 0);

    /* ShareObjects: reject standalone km, count==2, and wrong order; accept [res, km, sync] */
    HANDLE hSh = NULL;
    CHECK(pShare(1, &km_nt.hKeyedMutex, NULL, GENERIC_ALL, &hSh) == ST_INVALID_PARAMETER);
    UINT two_objs[2] = { ca.hResource, km_nt.hKeyedMutex };
    CHECK(pShare(2, two_objs, NULL, GENERIC_ALL, &hSh) == ST_INVALID_PARAMETER);
    UINT bad_order[3] = { km_nt.hKeyedMutex, ca.hResource, sy_nt.hSyncObject };
    CHECK(pShare(3, bad_order, NULL, GENERIC_ALL, &hSh) == ST_INVALID_PARAMETER);

    WCHAR nm_orig[] = L"\\BaseNamedObjects\\W1338_Shared_Obj";
    W32_US us_orig = make_us(nm_orig);
    W32_OA oa_orig = { sizeof(W32_OA), NULL, &us_orig, 0, NULL, NULL };
    UINT good_order[3] = { ca.hResource, km_nt.hKeyedMutex, sy_nt.hSyncObject };
    CHECK(pShare(3, good_order, &oa_orig, GENERIC_ALL, &hSh) == ST_SUCCESS && hSh != NULL);

    /* Case-insensitive OpenNtHandleFromName + ACCESS_DENIED when dwDesiredAccess == 0 */
    WCHAR nm_ci[] = L"\\BaseNamedObjects\\w1338_SHARED_obj";
    W32_US us_ci = make_us(nm_ci);
    W32_OA oa_ci = { sizeof(W32_OA), NULL, &us_ci, 0, NULL, NULL };
    KMT_OPEN_NAME on = { 0, &oa_ci, NULL };
    CHECK(pOpenName(&on) == ST_ACCESS_DENIED);
    on.dwDesiredAccess = GENERIC_ALL;
    CHECK(pOpenName(&on) == ST_SUCCESS && on.hNtHandle != NULL);
    CloseHandle(on.hNtHandle);

    /* OpenKeyedMutexFromNtHandle rejects resource bundle */
    KMT_OPENKM_NT okm = { hSh, 0, NULL, 0 };
    CHECK(pOpenKmNt(&okm) == ST_OBJECT_TYPE_MISMATCH);

    /* QueryResourceInfoFromNtHandle never clobbers pPrivateRuntimeData */
    char rt_out[32];
    memset(rt_out, 0xCD, sizeof rt_out);
    KMT_QUERYRES_NT qr;
    memset(&qr, 0, sizeof qr);
    qr.hDevice = hDev;
    qr.hNtHandle = hSh;
    qr.pPrivateRuntimeData = rt_out;
    qr.PrivateRuntimeDataSize = sizeof rt_out;
    CHECK(pQueryResNt(&qr) == ST_SUCCESS);
    CHECK(qr.PrivateRuntimeDataSize == sizeof rt_in && qr.TotalPrivateDriverDataSize == sizeof drv_in);
    CHECK((unsigned char)rt_out[0] == 0xCD);

    /* OpenResourceFromNtHandle: exact rt_sz required; undersized tot_drv -> STATUS_NO_MEMORY */
    KMT_OPENALLOC2 oai;
    memset(&oai, 0, sizeof oai);
    char drv_out[16];
    KMT_OPENRES_NT orn;
    memset(&orn, 0, sizeof orn);
    orn.hDevice = hDev;
    orn.hNtHandle = hSh;
    orn.NumAllocations = 1;
    orn.pOpenAllocationInfo2 = &oai;
    orn.pPrivateRuntimeData = rt_out;
    orn.PrivateRuntimeDataSize = sizeof rt_in + 1;
    orn.pTotalPrivateDriverDataBuffer = drv_out;
    orn.TotalPrivateDriverDataBufferSize = sizeof drv_in;
    CHECK(pOpenResNt(&orn) == ST_INVALID_PARAMETER);

    orn.PrivateRuntimeDataSize = sizeof rt_in;
    orn.TotalPrivateDriverDataBufferSize = sizeof drv_in - 1;
    CHECK(pOpenResNt(&orn) == ST_NO_MEMORY);

    orn.TotalPrivateDriverDataBufferSize = sizeof drv_in;
    CHECK(pOpenResNt(&orn) == ST_SUCCESS && orn.hResource != 0 && orn.hKeyedMutex != 0 && orn.hSyncObject != 0);
    CHECK(memcmp(rt_out, rt_in, sizeof rt_in) == 0);

    /* D3DKMTEscape invalid hContext -> STATUS_INVALID_PARAMETER */
    KMT_ESCAPE esc;
    memset(&esc, 0, sizeof esc);
    esc.hAdapter = hAd;
    esc.hDevice = hDev;
    esc.Type = 0x80000001u; /* KMT_ESCAPE_UPDATE_RESOURCE_DATA */
    esc.hContext = 0;
    CHECK(pEscape(&esc) == ST_INVALID_PARAMETER);

    /* Cleanup */
    KMT_DESTROYALLOC2 da = { hDev, orn.hResource, NULL, 0, 0 };
    CHECK(pDestroyAll(&da) == ST_SUCCESS);
    dkm.hKeyedMutex = orn.hKeyedMutex; CHECK(pDestroyKm(&dkm) == ST_SUCCESS);
    ds.hSyncObject = orn.hSyncObject; CHECK(pDestroySync(&ds) == ST_SUCCESS);
    CloseHandle(hSh);
    da.hResource = ca.hResource; CHECK(pDestroyAll(&da) == ST_SUCCESS);
    dkm.hKeyedMutex = km_nt.hKeyedMutex; CHECK(pDestroyKm(&dkm) == ST_SUCCESS);
    ds.hSyncObject = sy_nt.hSyncObject; CHECK(pDestroySync(&ds) == ST_SUCCESS);
    KMT_DESTROYDEV dd = { hDev }; CHECK(pDestroyDev(&dd) == ST_SUCCESS);
    for (ULONG i = 0; i < e2.NumAdapters; i++) {
        KMT_CLOSEAD cl = { ads[i].hAdapter };
        CHECK(pCloseAd(&cl) == ST_SUCCESS);
    }
}

int main(void)
{
    HMODULE w32u = LoadLibraryA("win32u.dll");
    CHECK(w32u != NULL);
    if (w32u) {
        test_make_font_dir(w32u);
        test_marlett_metrics();
        test_win32u_apis(w32u);
    }
    test_d3dkmt_apis();

    if (fails) {
        printf("WAVE_1338_WIN32U_D3DKMT_CLOSURE FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_1338_WIN32U_D3DKMT_CLOSURE OK\n");
    return 0;
}
