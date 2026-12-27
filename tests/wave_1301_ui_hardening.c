/*
 * Wave 1301: Track 2 UI/GDI/D2D1/DWrite P0 deadlock, LUID/clock/unaligned safety,
 * hot-path 0-spill getter parity, RichEdit Win11 build, D2D1 surrogate UTF-8, and
 * notify_target routing regression test.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <richedit.h>
#include <dwrite_3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. DwmGetDxSharedSurface real adapter LUID ---- */
typedef BOOL (WINAPI *pDwmGetDxSharedSurface)(HWND, HANDLE *, LUID *, ULONG *, ULONG *, ULONGLONG *);

static void test_dwm_luid(HWND hw)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    pDwmGetDxSharedSurface fn = (pDwmGetDxSharedSurface)GetProcAddress(u32, "DwmGetDxSharedSurface");
    CHECK(fn != NULL, "DwmGetDxSharedSurface export");
    if (!fn) return;
    HANDLE surf = (HANDLE)(uintptr_t)0xdead;
    LUID luid = { 0, 0 };
    ULONG fmt = 0, pflags = 0;
    ULONGLONG uid = 0;
    BOOL ok = fn(hw, &surf, &luid, &fmt, &pflags, &uid);
    CHECK(ok && surf == NULL && fmt == 87 && uid > 0, "DwmGetDxSharedSurface ok=%d fmt=%lu", ok, (unsigned long)fmt);
    CHECK((luid.LowPart != 0 || luid.HighPart != 0) && !(luid.LowPart == 1 && luid.HighPart == 0),
          "DwmGetDxSharedSurface real LUID got {%lu,%ld}", (unsigned long)luid.LowPart, (long)luid.HighPart);
}

/* ---- 2 & 3. GetWindowThreadProcessId(desktop) + GetClassNameW(buf, 1) ---- */
static void test_desktop_tid_and_classname(HWND hw)
{
    HWND desk = GetDesktopWindow();
    CHECK(desk != NULL, "GetDesktopWindow");
    DWORD pid = 0;
    DWORD tid = GetWindowThreadProcessId(desk, &pid);
    CHECK(tid != 0 && pid != 0, "GetWindowThreadProcessId(desktop) tid=%lu pid=%lu", (unsigned long)tid, (unsigned long)pid);

    /* Win11 26100 (sweep121_win26100_{x64,x86}.tsv S121-LU-04): n==1 leaves buf[0] untouched; NULL sets ERROR_NOACCESS */
    WCHAR buf[8];
    for (int i = 0; i < 8; i++) buf[i] = 0xAAAA;
    SetLastError(0);
    int n = GetClassNameW(hw, buf, 1);
    CHECK(n == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && buf[0] == 0xAAAA && buf[1] == 0xAAAA,
          "GetClassNameW(hw, 1) n=%d err=%lu buf0=%#x buf1=%#x", n, (unsigned long)GetLastError(), buf[0], buf[1]);

    for (int i = 0; i < 8; i++) buf[i] = 0xBBBB;
    SetLastError(0);
    n = GetClassNameW(desk, buf, 1);
    CHECK(n == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && buf[0] == 0xBBBB && buf[1] == 0xBBBB,
          "GetClassNameW(desk, 1) n=%d err=%lu buf0=%#x buf1=%#x", n, (unsigned long)GetLastError(), buf[0], buf[1]);

    buf[0] = 0xCCCC;
    SetLastError(0);
    n = GetClassNameW(hw, buf, 0);
    CHECK(n == 0 && buf[0] == 0xCCCC, "GetClassNameW(hw, 0) untouched buf0=%#x", buf[0]);

    SetLastError(0);
    n = GetClassNameW(hw, NULL, 1);
    CHECK(n == 0 && GetLastError() == ERROR_NOACCESS,
          "GetClassNameW(hw, NULL, 1) n=%d err=%lu", n, (unsigned long)GetLastError());

    SetLastError(0);
    n = GetClassNameW(desk, NULL, 1);
    CHECK(n == 0 && GetLastError() == ERROR_NOACCESS,
          "GetClassNameW(desk, NULL, 1) n=%d err=%lu", n, (unsigned long)GetLastError());
}

/* ---- 4. Unaligned GetWindowInfo & GetTitleBarInfo ---- */
static void test_unaligned_wininfo(HWND hw)
{
    BYTE raw[128];
    memset(raw, 0xCC, sizeof raw);
    BYTE *p = raw + 1; /* intentionally odd address */
    DWORD cb = sizeof(WINDOWINFO);
    memcpy(p, &cb, 4);
    BOOL ok = GetWindowInfo(hw, (PWINDOWINFO)p);
    CHECK(ok, "GetWindowInfo(unaligned)");
    WINDOWINFO wi;
    memcpy(&wi, p, sizeof wi);
    CHECK(wi.cbSize == sizeof(WINDOWINFO) && wi.wCreatorVersion == 0x0400 && wi.atomWindowType != 0,
          "GetWindowInfo fields cb=%lu ver=%#x atom=%#x", (unsigned long)wi.cbSize, wi.wCreatorVersion, wi.atomWindowType);

    RECT wr;
    GetWindowRect(hw, &wr);
    CHECK(wi.rcWindow.left == wr.left && wi.rcWindow.top == wr.top &&
          wi.rcWindow.right == wr.right && wi.rcWindow.bottom == wr.bottom,
          "GetWindowInfo rcWindow matches GetWindowRect");

    memset(raw, 0xDD, sizeof raw);
    cb = sizeof(TITLEBARINFO);
    memcpy(p, &cb, 4);
    ok = GetTitleBarInfo(hw, (PTITLEBARINFO)p);
    CHECK(ok, "GetTitleBarInfo(unaligned)");

    SetLastError(0);
    CHECK(!GetWindowInfo(hw, (PWINDOWINFO)(uintptr_t)0x1) && GetLastError() == ERROR_NOACCESS,
          "GetWindowInfo(0x1) err=%lu", (unsigned long)GetLastError());
}

/* ---- 5. MSG.time / GetMessageTime unified GetTickCount domain ---- */
static void test_msg_time_domain(HWND hw)
{
    DWORD before = GetTickCount();
    CHECK(PostMessageW(hw, WM_USER + 1301, 0, 0), "PostMessageW");
    MSG msg;
    memset(&msg, 0, sizeof msg);
    BOOL got = PeekMessageW(&msg, hw, WM_USER + 1301, WM_USER + 1301, PM_REMOVE);
    DWORD after = GetTickCount();
    CHECK(got && msg.message == WM_USER + 1301, "PeekMessageW got=%d msg=%#x", got, msg.message);
    int32_t d1 = (int32_t)(msg.time - before);
    int32_t d2 = (int32_t)(after - msg.time);
    CHECK(d1 >= -50 && d2 >= -50 && d1 < 5000, "MSG.time domain before=%lu msg=%lu after=%lu",
          (unsigned long)before, (unsigned long)msg.time, (unsigned long)after);
    LONG mt = GetMessageTime();
    int32_t d3 = (int32_t)((DWORD)mt - msg.time);
    CHECK(d3 >= -50 && d3 <= 50, "GetMessageTime=%ld vs msg.time=%lu", (long)mt, (unsigned long)msg.time);
}

/* ---- 6. Hot-path 0-spill getters parity ---- */
typedef UINT (WINAPI *pGetDpiForWindow)(HWND);
typedef void *(WINAPI *pGetWindowDpiAwarenessContext)(HWND);
typedef int (WINAPI *pGetWindowDpiHostingBehavior)(HWND);
typedef int (WINAPI *pGetDialogDpiChangeBehavior)(HWND);
typedef int (WINAPI *pGetDialogControlDpiChangeBehavior)(HWND);
typedef BOOL (WINAPI *pScheduleDispatchNotification)(HWND);

static void test_hotpath_getters(HWND hw, HWND child)
{
    HGDIOBJ brush = GetStockObject(WHITE_BRUSH);
    HGDIOBJ font = GetStockObject(DEFAULT_GUI_FONT);
    CHECK(brush != NULL && font != NULL && GetStockObject(9999) == NULL, "GetStockObject");

    HWND desk = GetDesktopWindow();
    HWND bad = (HWND)(uintptr_t)0xDEAD1234;
    CHECK(IsWindow(hw) && IsWindow(child) && IsWindow(desk) && !IsWindow(bad), "IsWindow");
    CHECK(IsWindowUnicode(hw) && IsWindowUnicode(desk) && !IsWindowUnicode(bad), "IsWindowUnicode");
    CHECK(IsWindowEnabled(hw) && IsWindowEnabled(desk) && !IsWindowEnabled(bad), "IsWindowEnabled");
    CHECK(!IsWindowVisible(hw) && IsWindowVisible(desk) && !IsWindowVisible(bad), "IsWindowVisible");
    CHECK(!IsIconic(hw) && !IsIconic(desk) && !IsIconic(bad), "IsIconic");
    CHECK(!IsZoomed(hw) && !IsZoomed(desk) && !IsZoomed(bad), "IsZoomed");
    CHECK(GetParent(child) == hw && GetParent(hw) == NULL && GetParent(desk) == NULL, "GetParent");
    SetLastError(0);
    CHECK(GetParent(bad) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetParent(bad)");

    RECT wr = {0}, cr = {0};
    CHECK(GetWindowRect(hw, &wr) && wr.right > wr.left && wr.bottom > wr.top, "GetWindowRect(hw)");
    CHECK(GetClientRect(hw, &cr) && cr.left == 0 && cr.top == 0 && cr.right > 0, "GetClientRect(hw)");
    CHECK(GetWindowRect(desk, &wr) && wr.right > 0, "GetWindowRect(desk)");
    CHECK(GetClientRect(desk, &cr) && cr.right > 0, "GetClientRect(desk)");
    SetLastError(0);
    CHECK(!GetWindowRect(bad, &wr) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetWindowRect(bad)");
    SetLastError(0);
    CHECK(!GetClientRect(bad, &cr) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetClientRect(bad)");

    POINT pt = { 10, 20 }, orig = pt;
    CHECK(ClientToScreen(hw, &pt) && ScreenToClient(hw, &pt) && pt.x == orig.x && pt.y == orig.y, "ClientToScreen/ScreenToClient");
    SetLastError(0);
    CHECK(!ClientToScreen(bad, &pt) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "ClientToScreen(bad)");
    SetLastError(0);
    CHECK(!ScreenToClient(bad, &pt) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "ScreenToClient(bad)");

    HMODULE u32 = GetModuleHandleA("user32.dll");
    pGetDpiForWindow fn_dpi = (pGetDpiForWindow)GetProcAddress(u32, "GetDpiForWindow");
    pGetWindowDpiAwarenessContext fn_ctx = (pGetWindowDpiAwarenessContext)GetProcAddress(u32, "GetWindowDpiAwarenessContext");
    pGetWindowDpiHostingBehavior fn_host = (pGetWindowDpiHostingBehavior)GetProcAddress(u32, "GetWindowDpiHostingBehavior");
    pGetDialogDpiChangeBehavior fn_dlg = (pGetDialogDpiChangeBehavior)GetProcAddress(u32, "GetDialogDpiChangeBehavior");
    pGetDialogControlDpiChangeBehavior fn_ctl = (pGetDialogControlDpiChangeBehavior)GetProcAddress(u32, "GetDialogControlDpiChangeBehavior");
    pScheduleDispatchNotification fn_sdn = (pScheduleDispatchNotification)GetProcAddress(u32, "ScheduleDispatchNotification");
    if (fn_dpi) CHECK(fn_dpi(hw) >= 96 && fn_dpi(bad) == 0, "GetDpiForWindow");
    if (fn_ctx) CHECK(fn_ctx(hw) != NULL && fn_ctx(bad) == NULL, "GetWindowDpiAwarenessContext");
    if (fn_host) CHECK(fn_host(hw) >= 0 && fn_host(bad) == -1, "GetWindowDpiHostingBehavior");
    if (fn_dlg) CHECK(fn_dlg(hw) >= 0 && fn_dlg(bad) == 0, "GetDialogDpiChangeBehavior");
    if (fn_ctl) CHECK(fn_ctl(hw) >= 0 && fn_ctl(bad) == 0, "GetDialogControlDpiChangeBehavior");
    if (fn_sdn) CHECK(fn_sdn(hw) && !fn_sdn(bad), "ScheduleDispatchNotification");
}

/* ---- 7. RichEdit RTF generator build == 26100 (not 19041) ---- */
struct rtf_buf { char data[4096]; size_t len; };
static DWORD CALLBACK rtf_stream_cb(DWORD_PTR cookie, LPBYTE pb, LONG cb, LONG *pcb)
{
    struct rtf_buf *b = (struct rtf_buf *)cookie;
    if (cb > 0) {
        size_t take = (size_t)cb;
        if (b->len + take >= sizeof(b->data)) take = sizeof(b->data) - 1 - b->len;
        if (take) { memcpy(b->data + b->len, pb, take); b->len += take; b->data[b->len] = 0; }
    }
    if (pcb) *pcb = cb;
    return 0;
}
static void test_richedit_build(HWND parent)
{
    HMODULE re = LoadLibraryA("msftedit.dll");
    CHECK(re != NULL, "LoadLibrary msftedit.dll");
    if (!re) return;
    HWND ed = CreateWindowExW(0, L"RICHEDIT50W", L"Hello", WS_CHILD, 0, 0, 100, 30, parent, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(ed != NULL, "CreateWindowExW RICHEDIT50W");
    if (ed) {
        struct rtf_buf rb;
        memset(&rb, 0, sizeof rb);
        EDITSTREAM es = { (DWORD_PTR)&rb, 0, rtf_stream_cb };
        SendMessageW(ed, EM_STREAMOUT, SF_RTF, (LPARAM)&es);
        CHECK(strstr(rb.data, "Riched20 10.0.26100") != NULL && strstr(rb.data, "19041") == NULL,
              "RichEdit RTF generator got: %.160s", rb.data);
        DestroyWindow(ed);
    }
    FreeLibrary(re);
}

/* ---- 8. D2D1 MT factory + surrogate-pair UTF-8 roundtrip in RegisterEffectFromString ---- */
typedef struct D2D1PropVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    UINT32  (WINAPI *GetPropertyCount)(void *);
    HRESULT (WINAPI *GetPropertyName)(void *, UINT32, PWSTR, UINT32);
    UINT32  (WINAPI *GetPropertyNameLength)(void *, UINT32);
    UINT32  (WINAPI *GetType)(void *, UINT32);
    UINT32  (WINAPI *GetPropertyIndex)(void *, PCWSTR);
    HRESULT (WINAPI *SetValueByName)(void *, PCWSTR, UINT32, const BYTE *, UINT32);
    HRESULT (WINAPI *SetValue)(void *, UINT32, UINT32, const BYTE *, UINT32);
    HRESULT (WINAPI *GetValueByName)(void *, PCWSTR, UINT32, BYTE *, UINT32);
    HRESULT (WINAPI *GetValue)(void *, UINT32, UINT32, BYTE *, UINT32);
    UINT32  (WINAPI *GetValueSize)(void *, UINT32);
    HRESULT (WINAPI *GetSubProperties)(void *, UINT32, void **);
} D2D1PropVtbl;
typedef struct { const D2D1PropVtbl *v; } D2D1Prop;

typedef struct D2D1Factory1Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad[14]; /* ID2D1Factory methods 3..16 */
    HRESULT (WINAPI *CreateDevice)(void *, void *, void **);
    HRESULT (WINAPI *CreateStrokeStyle1)(void *, void *, void *, UINT32, void **);
    HRESULT (WINAPI *CreatePathGeometry1)(void *, void **);
    HRESULT (WINAPI *CreateDrawingStateBlock1)(void *, void *, void *, void **);
    HRESULT (WINAPI *CreateGdiMetafile)(void *, void *, void **);
    HRESULT (WINAPI *RegisterEffectFromStream)(void *, REFCLSID, void *, void *, UINT32, void *);
    HRESULT (WINAPI *RegisterEffectFromString)(void *, REFCLSID, PCWSTR, void *, UINT32, void *);
    HRESULT (WINAPI *UnregisterEffect)(void *, REFCLSID);
    HRESULT (WINAPI *GetRegisteredEffects)(void *, CLSID *, UINT32, UINT32 *, UINT32 *);
    HRESULT (WINAPI *GetEffectProperties)(void *, REFCLSID, void **);
} D2D1Factory1Vtbl;
typedef struct { const D2D1Factory1Vtbl *v; } D2D1Factory1;

typedef HRESULT (WINAPI *pD2D1CreateFactory)(UINT32, REFIID, const void *, void **);
static HRESULT WINAPI dummy_fx_factory(void **out) { (void)out; return E_NOTIMPL; }

static void test_d2d1_surrogate_and_mt(void)
{
    static const GUID IID_ID2D1Factory1_ = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
    static const GUID CLSID_SurrogateFx = { 0x1301cafe, 0x2026, 0x4130, { 0x99, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 } };

    HMODULE d2d = LoadLibraryA("d2d1.dll");
    CHECK(d2d != NULL, "LoadLibrary d2d1.dll");
    if (!d2d) return;
    pD2D1CreateFactory fn = (pD2D1CreateFactory)GetProcAddress(d2d, "D2D1CreateFactory");
    CHECK(fn != NULL, "D2D1CreateFactory");
    if (!fn) { FreeLibrary(d2d); return; }

    D2D1Factory1 *fac = NULL;
    HRESULT hr = fn(1 /* D2D1_FACTORY_TYPE_MULTI_THREADED */, &IID_ID2D1Factory1_, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory MT hr=%#lx", (unsigned long)hr);
    if (!fac) { FreeLibrary(d2d); return; }

    /* Surrogate pair U+1F600 (0xD83D 0xDE00) inside DisplayName attribute */
    const WCHAR xml[] = {
        '<','?','x','m','l',' ','v','e','r','s','i','o','n','=','\'','1','.','0','\'','?','>',
        '<','E','f','f','e','c','t','>',
        '<','P','r','o','p','e','r','t','y',' ','n','a','m','e','=','\'','D','i','s','p','l','a','y','N','a','m','e','\'',' ','t','y','p','e','=','\'','s','t','r','i','n','g','\'',' ','v','a','l','u','e','=','\'','A',0xD83D,0xDE00,'B','\'','/','>',
        '<','P','r','o','p','e','r','t','y',' ','n','a','m','e','=','\'','A','u','t','h','o','r','\'',' ','t','y','p','e','=','\'','s','t','r','i','n','g','\'',' ','v','a','l','u','e','=','\'','T','\'','/','>',
        '<','P','r','o','p','e','r','t','y',' ','n','a','m','e','=','\'','C','a','t','e','g','o','r','y','\'',' ','t','y','p','e','=','\'','s','t','r','i','n','g','\'',' ','v','a','l','u','e','=','\'','C','\'','/','>',
        '<','P','r','o','p','e','r','t','y',' ','n','a','m','e','=','\'','D','e','s','c','r','i','p','t','i','o','n','\'',' ','t','y','p','e','=','\'','s','t','r','i','n','g','\'',' ','v','a','l','u','e','=','\'','D','\'','/','>',
        '<','I','n','p','u','t','s','/','>',
        '<','/','E','f','f','e','c','t','>',0
    };
    hr = fac->v->RegisterEffectFromString(fac, &CLSID_SurrogateFx, xml, NULL, 0, (void *)dummy_fx_factory);
    CHECK(hr == S_OK, "RegisterEffectFromString surrogate hr=%#lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        D2D1Prop *props = NULL;
        hr = fac->v->GetEffectProperties(fac, &CLSID_SurrogateFx, (void **)&props);
        CHECK(hr == S_OK && props != NULL, "GetEffectProperties hr=%#lx", (unsigned long)hr);
        if (props) {
            /* D2D1_PROPERTY_DISPLAYNAME == 0x80000001 */
            UINT32 sz = props->v->GetValueSize(props, 0x80000001u);
            /* Expect 4 WCHARs ('A', 0xD83D, 0xDE00, 'B') + NUL = 5 WCHARs = 10 bytes */
            CHECK(sz == 10, "DisplayName GetValueSize=%u want 10", sz);
            WCHAR out[16];
            memset(out, 0xEE, sizeof out);
            hr = props->v->GetValue(props, 0x80000001u, 1 /* D2D1_PROPERTY_TYPE_STRING */, (BYTE *)out, sizeof out);
            CHECK(hr == S_OK && out[0] == 'A' && out[1] == 0xD83D && out[2] == 0xDE00 && out[3] == 'B' && out[4] == 0,
                  "DisplayName surrogate roundtrip hr=%#lx [%#x %#x %#x %#x %#x]",
                  (unsigned long)hr, out[0], out[1], out[2], out[3], out[4]);
            props->v->Release(props);
        }
        fac->v->UnregisterEffect(fac, &CLSID_SurrogateFx);
    }
    fac->v->Release(fac);
    FreeLibrary(d2d);
}

/* ---- 9. DWrite3 GetFontDownloadQueue ---- */
static void test_dwrite_download_queue(void)
{
    static const GUID IID_IDWriteFactory3_ = { 0x9a1b41c3, 0xd3bb, 0x466a, { 0x87, 0xfc, 0xfe, 0x67, 0x55, 0x6a, 0x3b, 0x65 } };
    IDWriteFactory3 *f = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory3_, (IUnknown **)&f);
    CHECK(hr == S_OK && f != NULL, "DWriteCreateFactory(Factory3) hr=%#lx", (unsigned long)hr);
    if (f) {
        IDWriteFontDownloadQueue *q1 = NULL, *q2 = NULL;
        hr = IDWriteFactory3_GetFontDownloadQueue(f, &q1);
        CHECK(hr == S_OK && q1 != NULL, "GetFontDownloadQueue #1 hr=%#lx", (unsigned long)hr);
        hr = IDWriteFactory3_GetFontDownloadQueue(f, &q2);
        CHECK(hr == S_OK && q2 == q1, "GetFontDownloadQueue #2 hr=%#lx", (unsigned long)hr);
        if (q2) IDWriteFontDownloadQueue_Release(q2);
        if (q1) IDWriteFontDownloadQueue_Release(q1);
        IDWriteFactory3_Release(f);
    }
}

/* ---- 10. Unaligned WMF META_STRETCHDIB (0x0F43) ---- */
static void test_unaligned_wmf_dib(void)
{
    /* Build a minimal 16-bit WMF where META_STRETCHDIB starts at byte offset 18 + 6 = 24?
     * Header is 18 bytes (2 mod 4!). A 4-word (8-byte) record keeps offset 26 (2 mod 4!).
     * So META_STRETCHDIB starts at offset 26 (not 4-byte aligned), and its BIH is at offset 26+28 = 54 (2 mod 4!). */
    uint16_t wmf[64];
    memset(wmf, 0, sizeof wmf);
    size_t pos = 9; /* 9 words = 18-byte METAHEADER */
    /* META_SETBKMODE (0x0102): 4 words (8 bytes) -> next record at word 13 (byte 26, 2 mod 4) */
    wmf[pos++] = 4; wmf[pos++] = 0; wmf[pos++] = 0x0102; wmf[pos++] = 1;
    /* META_STRETCHDIB (0x0F43):
     * header: 3 words (rdSize(2), rdFunc(1))
     * params: dwRop(2), wUsage(1), srcH(1), srcW(1), srcY(1), srcX(1), dstH(1), dstW(1), dstY(1), dstX(1) = 11 words
     * BITMAPINFOHEADER: 20 words (40 bytes)
     * 1x1 32bpp pixel (BGRA = 0x11, 0x22, 0x33, 0x00 -> COLORREF 0x00332211): 2 words (4 bytes)
     * Total record words = 3 + 11 + 20 + 2 = 36 words */
    size_t dib_start = pos;
    wmf[pos++] = 36; wmf[pos++] = 0; wmf[pos++] = 0x0F43;
    DWORD rop = SRCCOPY;
    memcpy(&wmf[pos], &rop, 4); pos += 2;
    wmf[pos++] = DIB_RGB_COLORS;
    wmf[pos++] = 1; wmf[pos++] = 1; wmf[pos++] = 0; wmf[pos++] = 0; /* srcH, srcW, srcY, srcX */
    wmf[pos++] = 4; wmf[pos++] = 4; wmf[pos++] = 0; wmf[pos++] = 0; /* dstH, dstW, dstY, dstX */
    BITMAPINFOHEADER bih;
    memset(&bih, 0, sizeof bih);
    bih.biSize = sizeof(BITMAPINFOHEADER);
    bih.biWidth = 1;
    bih.biHeight = 1;
    bih.biPlanes = 1;
    bih.biBitCount = 32;
    bih.biCompression = BI_RGB;
    bih.biSizeImage = 4;
    memcpy(&wmf[pos], &bih, sizeof bih); pos += sizeof(bih) / 2;
    BYTE bgra[4] = { 0x11, 0x22, 0x33, 0x00 };
    memcpy(&wmf[pos], bgra, 4); pos += 2;
    CHECK((dib_start * 2) % 4 == 2, "WMF STRETCHDIB intentionally 2-mod-4 aligned");
    /* EOF record: 3 words */
    wmf[pos++] = 3; wmf[pos++] = 0; wmf[pos++] = 0x0000;

    /* Fill METAHEADER (18 bytes) */
    wmf[0] = 1; /* mtType = memory */
    wmf[1] = 9; /* mtHeaderSize */
    wmf[2] = 0x0300; /* mtVersion */
    DWORD total_words = (DWORD)pos;
    memcpy(&wmf[3], &total_words, 4);
    wmf[5] = 0; /* mtNoObjects */
    DWORD max_rec = 36;
    memcpy(&wmf[6], &max_rec, 4);
    wmf[8] = 0;

    HMETAFILE hmf = SetMetaFileBitsEx((UINT)(pos * 2), (const BYTE *)wmf);
    CHECK(hmf != NULL, "SetMetaFileBitsEx");
    if (hmf) {
        HDC dc = CreateCompatibleDC(NULL);
        BITMAPINFO bi;
        memset(&bi, 0, sizeof bi);
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biWidth = 8;
        bi.bmiHeader.biHeight = -8;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        DWORD *bits = NULL;
        HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
        HGDIOBJ old = SelectObject(dc, bm);
        BOOL ok = PlayMetaFile(dc, hmf);
        COLORREF px = GetPixel(dc, 1, 1);
        CHECK(ok && px == RGB(0x33, 0x22, 0x11), "PlayMetaFile unaligned STRETCHDIB ok=%d px=%#lx", ok, (unsigned long)px);
        SelectObject(dc, old);
        DeleteObject(bm);
        DeleteDC(dc);
        DeleteMetaFile(hmf);
    }
}

/* ---- 11. S4 notify_target routing (owned WS_POPUP SysLink, StatusBar, ListView) ---- */
static int g_ctlcolor_hits = 0;
static int g_hdn_hits = 0;
static LRESULT CALLBACK owner_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CTLCOLORSTATIC) { g_ctlcolor_hits++; return (LRESULT)GetStockObject(WHITE_BRUSH); }
    if (m == WM_NOTIFY) {
        NMHDR *nh = (NMHDR *)lp;
        if (nh && nh->code == HDN_ITEMCHANGEDW) g_hdn_hits++;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_notify_target_owned_popups(void)
{
    /* SysLink is ComCtl32 v6-only on Win11 26100; activate a temporary v6 manifest. */
    static const char kV6Man[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" "
        "name=\"Microsoft.Windows.Common-Controls\" version=\"6.0.0.0\" "
        "processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
        "</dependentAssembly></dependency></assembly>\r\n";
    WCHAR tmp[MAX_PATH], mpath[MAX_PATH + 32];
    HANDLE hctx = INVALID_HANDLE_VALUE;
    ULONG_PTR act_cookie = 0;
    BOOL act_on = FALSE;
    mpath[0] = 0;
    if (GetTempPathW(MAX_PATH, tmp)) {
        swprintf(mpath, MAX_PATH + 32, L"%lsw1301_v6_%lu.manifest", tmp, (unsigned long)GetCurrentProcessId());
        HANDLE fh = CreateFileW(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (fh != INVALID_HANDLE_VALUE) {
            DWORD nw = 0;
            WriteFile(fh, kV6Man, (DWORD)(sizeof(kV6Man) - 1), &nw, NULL);
            CloseHandle(fh);
            ACTCTXW ac;
            memset(&ac, 0, sizeof ac);
            ac.cbSize = sizeof ac;
            ac.lpSource = mpath;
            hctx = CreateActCtxW(&ac);
            if (hctx != INVALID_HANDLE_VALUE) act_on = ActivateActCtx(hctx, &act_cookie);
        }
    }

    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_LINK_CLASS | ICC_BAR_CLASSES | ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icc);

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = owner_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Wave1301Owner";
    RegisterClassW(&wc);

    HWND owner = CreateWindowExW(0, L"Wave1301Owner", L"Owner", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(owner != NULL, "CreateWindowExW owner");
    if (!owner) return;

    /* Owned WS_POPUP SysLink -> WM_CTLCOLORSTATIC must reach owner via notify_target */
    HWND sl = CreateWindowExW(0, L"SysLink", L"<a>Link</a>", WS_POPUP, 0, 0, 100, 30, owner, NULL, wc.hInstance, NULL);
    CHECK(sl != NULL, "CreateWindowExW popup SysLink");
    if (sl) {
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bm = CreateCompatibleBitmap(dc, 100, 30);
        HGDIOBJ old = SelectObject(dc, bm);
        g_ctlcolor_hits = 0;
        SendMessageW(sl, WM_PRINTCLIENT, (WPARAM)dc, PRF_CLIENT);
        CHECK(g_ctlcolor_hits > 0, "SysLink popup WM_CTLCOLORSTATIC hits=%d", g_ctlcolor_hits);
        SelectObject(dc, old);
        DeleteObject(bm);
        DeleteDC(dc);
        DestroyWindow(sl);
    }

    /* Owned WS_POPUP StatusBar sees Unicode owner via notify_target, and ANSI-subclassed WM_GETTEXTA stays clean */
    HWND sb = CreateWindowExW(0, L"msctls_statusbar32", L"Status", WS_POPUP, 0, 0, 100, 24, owner, NULL, wc.hInstance, NULL);
    CHECK(sb != NULL, "CreateWindowExW popup StatusBar");
    if (sb) {
        LRESULT fmt = SendMessageW(sb, WM_NOTIFYFORMAT, (WPARAM)owner, NF_REQUERY);
        CHECK(fmt == NFR_UNICODE, "StatusBar popup WM_NOTIFYFORMAT got %ld want NFR_UNICODE(2)", (long)fmt);
        char abuf[32] = {0};
        int alen = GetWindowTextA(sb, abuf, sizeof abuf);
        CHECK(alen == 6 && strcmp(abuf, "Status") == 0, "StatusBar GetWindowTextA len=%d '%s'", alen, abuf);
        DestroyWindow(sb);
    }

    /* Owned WS_POPUP ListView -> forwarded header WM_NOTIFY must reach owner via notify_target */
    HWND lv = CreateWindowExW(0, L"SysListView32", L"", WS_POPUP | LVS_REPORT, 0, 0, 200, 100, owner, NULL, wc.hInstance, NULL);
    CHECK(lv != NULL, "CreateWindowExW popup ListView");
    if (lv) {
        LVCOLUMNW col;
        memset(&col, 0, sizeof col);
        col.mask = LVCF_TEXT | LVCF_WIDTH;
        col.cx = 80;
        col.pszText = L"Col0";
        SendMessageW(lv, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
        HWND hdr = (HWND)SendMessageW(lv, LVM_GETHEADER, 0, 0);
        if (hdr) {
            NMHEADERW nh;
            memset(&nh, 0, sizeof nh);
            nh.hdr.hwndFrom = hdr;
            nh.hdr.code = HDN_ITEMCHANGEDW;
            g_hdn_hits = 0;
            SendMessageW(lv, WM_NOTIFY, 0, (LPARAM)&nh);
            CHECK(g_hdn_hits > 0, "ListView popup header WM_NOTIFY hits=%d", g_hdn_hits);
        }
        DestroyWindow(lv);
    }

    DestroyWindow(owner);
    if (act_on) DeactivateActCtx(0, act_cookie);
    if (hctx != INVALID_HANDLE_VALUE) ReleaseActCtx(hctx);
    if (mpath[0]) DeleteFileW(mpath);
}

int main(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Wave1301TestWnd";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");

    HWND hw = CreateWindowExW(0, L"Wave1301TestWnd", L"W1301", WS_OVERLAPPEDWINDOW, 10, 20, 320, 240, NULL, NULL, wc.hInstance, NULL);
    HWND child = CreateWindowExW(0, L"STATIC", L"C", WS_CHILD, 5, 5, 40, 20, hw, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL && child != NULL, "CreateWindowExW");

    if (hw && child) {
        test_dwm_luid(hw);
        test_desktop_tid_and_classname(hw);
        test_unaligned_wininfo(hw);
        test_msg_time_domain(hw);
        test_hotpath_getters(hw, child);
        test_richedit_build(hw);
    }
    test_d2d1_surrogate_and_mt();
    test_dwrite_download_queue();
    test_unaligned_wmf_dib();
    test_notify_target_owned_popups();

    if (child) DestroyWindow(child);
    if (hw) DestroyWindow(hw);

    if (g_fail) {
        printf("WAVE_1301 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1301 OK\n");
    return 0;
}
