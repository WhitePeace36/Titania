/*
 * Wave 1357 regression test: Hunt-1 UI, GDI, Display, Clipboard/Portal, Metafile,
 * PropSheet & MSCMS perf/safety/locks (11 findings).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <prsht.h>
#include <shellapi.h>
#include <shlobj.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. H1B-3: Cached PID in GetWindowThreadProcessId & gdi_add ---- */
static void test_h1b3_cached_pid(void)
{
    HWND w = CreateWindowExW(0, L"STATIC", L"pid", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(w != NULL, "CreateWindowExW failed");
    DWORD my_pid = GetCurrentProcessId();
    DWORD my_tid = GetCurrentThreadId();
    for (int i = 0; i < 2000; i++) {
        DWORD pid = 0;
        DWORD tid = GetWindowThreadProcessId(w, &pid);
        if (tid != my_tid || pid != my_pid) {
            CHECK(0, "GetWindowThreadProcessId mismatch iter=%d tid=%lu pid=%lu", i, (unsigned long)tid, (unsigned long)pid);
            break;
        }
    }
    CHECK(GetWindowThreadProcessId(w, NULL) == my_tid, "GetWindowThreadProcessId(NULL pid)");
    DWORD dpid = 0;
    DWORD dtid = GetWindowThreadProcessId(GetDesktopWindow(), &dpid);
    CHECK(dtid == my_tid && dpid == my_pid, "desktop GetWindowThreadProcessId tid=%lu pid=%lu", (unsigned long)dtid, (unsigned long)dpid);
    SetLastError(0);
    DWORD bad_pid = 0xDEADBEEFu;
    CHECK(GetWindowThreadProcessId((HWND)(uintptr_t)0x123456, &bad_pid) == 0, "invalid HWND should return 0");
    CHECK(GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "invalid HWND last error=%lu", (unsigned long)GetLastError());
    DestroyWindow(w);

    /* GDI handle creation/deletion loop exercising cached PID in gdi_add */
    for (int i = 0; i < 200; i++) {
        HBRUSH b = CreateSolidBrush(RGB(i & 255, (i * 3) & 255, 0));
        CHECK(b != NULL, "CreateSolidBrush failed");
        if (b) CHECK(DeleteObject(b), "DeleteObject brush failed");
    }
}

/* ---- 2. H1B-6: GDI side-table atomic empty flags ---- */
static void test_h1b6_gdi_side_tables(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    CHECK(gdi != NULL, "GetModuleHandleA(gdi32)");
    typedef void *(WINAPI *pldc_get_t)(HDC);
    typedef void (WINAPI *pldc_set_t)(HDC, void *);
    typedef BOOL (WINAPI *gdi_set_attrs_t)(HDC);
    typedef HGDIOBJ (WINAPI *track_create_t)(HGDIOBJ);
    typedef BOOL (WINAPI *track_being_t)(HGDIOBJ);
    typedef BOOL (WINAPI *set_virt_res_t)(HDC, DWORD, DWORD, DWORD, DWORD);
    typedef BOOL (WINAPI *add_gls_bounds_t)(HDC, const RECT *);
    typedef BOOL (WINAPI *color_match_t)(HDC, HDC, DWORD);

    pldc_get_t pldcGet = (pldc_get_t)GetProcAddress(gdi, "pldcGet");
    pldc_set_t vSetPldc = (pldc_set_t)GetProcAddress(gdi, "vSetPldc");
    gdi_set_attrs_t GdiSetAttrs = (gdi_set_attrs_t)GetProcAddress(gdi, "GdiSetAttrs");
    track_create_t GdiTrackHCreate = (track_create_t)GetProcAddress(gdi, "GdiTrackHCreate");
    track_being_t GdiHandleBeingTracked = (track_being_t)GetProcAddress(gdi, "GdiHandleBeingTracked");
    set_virt_res_t SetVirtualResolution = (set_virt_res_t)GetProcAddress(gdi, "SetVirtualResolution");
    add_gls_bounds_t GdiAddGlsBounds = (add_gls_bounds_t)GetProcAddress(gdi, "GdiAddGlsBounds");
    color_match_t ColorMatchToTarget = (color_match_t)GetProcAddress(gdi, "ColorMatchToTarget");

    /* Fast path (empty side tables) */
    for (int i = 0; i < 64; i++) {
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bm = CreateCompatibleBitmap(dc, 8, 8);
        CHECK(dc && bm, "fast DC/bitmap create");
        DeleteObject(bm);
        DeleteDC(dc);
    }

    /* Populate side tables in all 4 modules, delete DC/object, verify clean erase & reset */
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 8, 8);
    CHECK(dc && bm, "side-table DC/bitmap create");
    if (vSetPldc && pldcGet) {
        void *tag = (void *)(uintptr_t)0x12340;
        vSetPldc(dc, tag);
        CHECK(pldcGet(dc) == tag, "pldcGet returned set value");
    }
    if (SetVirtualResolution) CHECK(SetVirtualResolution(dc, 1000, 1000, 100, 100), "SetVirtualResolution");
    if (GdiSetAttrs) CHECK(GdiSetAttrs(dc), "GdiSetAttrs");
    if (GdiAddGlsBounds) {
        RECT r = { 0, 0, 10, 10 };
        CHECK(GdiAddGlsBounds(dc, &r), "GdiAddGlsBounds");
    }
    if (ColorMatchToTarget) ColorMatchToTarget(dc, NULL, 1 /* CS_ENABLE */);
    if (GdiTrackHCreate && GdiHandleBeingTracked) {
        CHECK(GdiTrackHCreate(bm) == bm, "GdiTrackHCreate");
        CHECK(GdiHandleBeingTracked(bm), "GdiHandleBeingTracked true before delete");
    }
    DeleteObject(bm);
    DeleteDC(dc);
    if (pldcGet) CHECK(pldcGet(dc) == NULL, "pldcGet cleared after DeleteDC");
    if (GdiHandleBeingTracked) CHECK(!GdiHandleBeingTracked(bm), "GdiHandleBeingTracked false after DeleteObject");

    /* Re-run empty fast path after side tables drained back to empty */
    for (int i = 0; i < 32; i++) {
        HDC d2 = CreateCompatibleDC(NULL);
        HPEN p2 = CreatePen(PS_SOLID, 1, RGB(1, 2, 3));
        CHECK(d2 && p2, "post-drain DC/pen create");
        DeleteObject(p2);
        DeleteDC(d2);
    }
}

/* ---- 3. H1B-8: Intrusive z-order child/sibling links & MAX_WINDOWS loops ---- */
struct enum_ctx {
    HWND list[32];
    int count;
};
static BOOL CALLBACK enum_child_cb(HWND h, LPARAM lp)
{
    struct enum_ctx *c = (struct enum_ctx *)lp;
    if (c->count < 32) c->list[c->count++] = h;
    return TRUE;
}

static void check_chain(HWND parent, const HWND *expect, int n, const char *label)
{
    CHECK(GetTopWindow(parent) == (n ? expect[0] : NULL), "%s: GetTopWindow mismatch", label);
    CHECK(GetWindow(parent, GW_CHILD) == (n ? expect[0] : NULL), "%s: GW_CHILD mismatch", label);
    for (int i = 0; i < n; i++) {
        CHECK(GetWindow(expect[i], GW_HWNDFIRST) == expect[0], "%s[%d]: GW_HWNDFIRST", label, i);
        CHECK(GetWindow(expect[i], GW_HWNDLAST) == expect[n - 1], "%s[%d]: GW_HWNDLAST", label, i);
        HWND exp_next = (i + 1 < n) ? expect[i + 1] : NULL;
        HWND exp_prev = (i > 0) ? expect[i - 1] : NULL;
        CHECK(GetWindow(expect[i], GW_HWNDNEXT) == exp_next, "%s[%d]: GW_HWNDNEXT", label, i);
        CHECK(GetWindow(expect[i], GW_HWNDPREV) == exp_prev, "%s[%d]: GW_HWNDPREV", label, i);
    }
}

static void test_h1b8_zorder_and_gui_resources(void)
{
    DWORD base_user = GetGuiResources(GetCurrentProcess(), GR_USEROBJECTS);
    HWND p1 = CreateWindowExW(0, L"STATIC", L"p1", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    DWORD after_p1 = GetGuiResources(GetCurrentProcess(), GR_USEROBJECTS);
    HWND p2 = CreateWindowExW(0, L"STATIC", L"p2", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    CHECK(p1 && p2, "parents created");
    CHECK(after_p1 >= base_user + 1, "GR_USEROBJECTS grew after p1 (%lu -> %lu)", (unsigned long)base_user, (unsigned long)after_p1);
    CHECK(GetGuiResources(GetCurrentProcess(), GR_USEROBJECTS) == after_p1 + 1, "GR_USEROBJECTS +1 for p2");

    HWND c[4];
    for (int i = 0; i < 4; i++) {
        c[i] = CreateWindowExW(0, L"STATIC", L"c", WS_CHILD, 0, 0, 20, 20, p1, (HMENU)(uintptr_t)(100 + i), NULL, NULL);
        CHECK(c[i] != NULL, "child %d created", i);
    }
    CHECK(GetGuiResources(GetCurrentProcess(), GR_USEROBJECTS) == after_p1 + 5, "GR_USEROBJECTS +5 for p2+4 children");

    /* Creation order for children is top-to-bottom: c[0], c[1], c[2], c[3] */
    check_chain(p1, c, 4, "initial");

    /* Move c[3] to HWND_TOP -> c[3], c[0], c[1], c[2] */
    SetWindowPos(c[3], HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    HWND ord1[4] = { c[3], c[0], c[1], c[2] };
    check_chain(p1, ord1, 4, "after HWND_TOP");

    /* Move c[3] to HWND_BOTTOM -> c[0], c[1], c[2], c[3] */
    SetWindowPos(c[3], HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    check_chain(p1, c, 4, "after HWND_BOTTOM");

    /* Move c[0] after c[2] -> c[1], c[2], c[0], c[3] */
    SetWindowPos(c[0], c[2], 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    HWND ord2[4] = { c[1], c[2], c[0], c[3] };
    check_chain(p1, ord2, 4, "after insert_below");

    /* Grandchild + EnumChildWindows depth-first check */
    HWND gc = CreateWindowExW(0, L"STATIC", L"gc", WS_CHILD, 0, 0, 10, 10, c[2], NULL, NULL, NULL);
    CHECK(gc != NULL, "grandchild created");
    struct enum_ctx ec = {};
    EnumChildWindows(p1, enum_child_cb, (LPARAM)&ec);
    CHECK(ec.count == 5 && ec.list[0] == c[1] && ec.list[1] == c[2] && ec.list[2] == gc &&
          ec.list[3] == c[0] && ec.list[4] == c[3], "EnumChildWindows subtree order count=%d", ec.count);

    /* Reparent c[0] from p1 to p2 */
    CHECK(SetParent(c[0], p2) == p1, "SetParent c[0] -> p2");
    HWND ord_p1[3] = { c[1], c[2], c[3] };
    HWND ord_p2[1] = { c[0] };
    check_chain(p1, ord_p1, 3, "p1 after SetParent");
    check_chain(p2, ord_p2, 1, "p2 after SetParent");

    /* Destroy middle child c[2] (also destroys gc) */
    DestroyWindow(c[2]);
    HWND ord_p1_2[2] = { c[1], c[3] };
    check_chain(p1, ord_p1_2, 2, "p1 after destroy middle");

    /* ShowOwnedPopups exercising FOR_WINDOWS replacement */
    HWND owned = CreateWindowExW(0, L"STATIC", L"own", WS_POPUP | WS_VISIBLE, 0, 0, 50, 50, p1, NULL, NULL, NULL);
    CHECK(owned && IsWindowVisible(owned), "owned popup visible");
    CHECK(ShowOwnedPopups(p1, FALSE), "ShowOwnedPopups(FALSE)");
    CHECK(!IsWindowVisible(owned), "owned popup hidden");
    CHECK(ShowOwnedPopups(p1, TRUE), "ShowOwnedPopups(TRUE)");
    CHECK(IsWindowVisible(owned), "owned popup shown again");

    /* Topmost vs non-topmost band ordering */
    SetWindowPos(p2, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    SetWindowPos(p1, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    CHECK(GetWindow(p2, GW_HWNDNEXT) != NULL, "topmost p2 stays above non-topmost p1");
    /* Walk down from p2 to verify p1 appears below p2 */
    int found_p1_below_p2 = 0;
    for (HWND cur = GetWindow(p2, GW_HWNDNEXT); cur; cur = GetWindow(cur, GW_HWNDNEXT)) {
        if (cur == p1) { found_p1_below_p2 = 1; break; }
    }
    CHECK(found_p1_below_p2, "p1 must remain below topmost p2");
    SetWindowPos(p2, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);

    DestroyWindow(owned);
    DestroyWindow(p2);
    DestroyWindow(p1);
    CHECK(GetGuiResources(GetCurrentProcess(), GR_USEROBJECTS) == base_user, "GR_USEROBJECTS restored to %lu (got %lu)",
          (unsigned long)base_user, (unsigned long)GetGuiResources(GetCurrentProcess(), GR_USEROBJECTS));
}

/* ---- 4. H1B-9: Desktop fast path & custom-desktop slow path ---- */
struct desk_thread_arg {
    HDESK hdesk;
    HWND fg_result;
    UINT send_result;
    DWORD send_err;
    BOOL busy_ok;
};
static DWORD WINAPI custom_desktop_thread(LPVOID param)
{
    struct desk_thread_arg *a = (struct desk_thread_arg *)param;
    if (!SetThreadDesktop(a->hdesk)) return 1;
    a->fg_result = GetForegroundWindow();
    INPUT inp = {};
    inp.type = INPUT_KEYBOARD;
    inp.ki.wVk = VK_SHIFT;
    inp.ki.dwFlags = KEYEVENTF_KEYUP;
    SetLastError(0);
    a->send_result = SendInput(1, &inp, sizeof(inp));
    a->send_err = GetLastError();
    HWND w = CreateWindowExW(0, L"STATIC", L"cd", WS_OVERLAPPEDWINDOW, 0, 0, 40, 40, NULL, NULL, NULL, NULL);
    if (w) {
        HDESK def = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_SWITCHDESKTOP | DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS);
        if (def) {
            SetLastError(0);
            BOOL sw = SetThreadDesktop(def);
            a->busy_ok = (!sw && GetLastError() == ERROR_BUSY);
            CloseDesktop(def);
        }
        DestroyWindow(w);
    }
    return 0;
}

static void test_h1b9_desktop_fast_and_slow(void)
{
    /* Fast path before any custom desktop exists */
    HWND w = CreateWindowExW(0, L"STATIC", L"fg", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(w != NULL, "fg window created");
    SetForegroundWindow(w);
    for (int i = 0; i < 1000; i++) {
        if (GetForegroundWindow() != w) {
            CHECK(0, "fast-path GetForegroundWindow mismatch iter=%d", i);
            break;
        }
    }
    INPUT inp = {};
    inp.type = INPUT_KEYBOARD;
    inp.ki.wVk = VK_SHIFT;
    inp.ki.dwFlags = KEYEVENTF_KEYUP;
    CHECK(SendInput(1, &inp, sizeof(inp)) == 1, "fast-path SendInput on default desktop");

    /* Now create a custom desktop -> switches has_custom_desktop to true */
    HDESK orig = GetThreadDesktop(GetCurrentThreadId());
    HDESK custom = CreateDesktopW(L"W1357CustomDesk", NULL, NULL, 0, GENERIC_ALL, NULL);
    CHECK(custom != NULL, "CreateDesktopW succeeded");
    if (custom) {
        struct desk_thread_arg arg = { custom, (HWND)(uintptr_t)1, 99, 0, FALSE };
        HANDLE th = CreateThread(NULL, 0, custom_desktop_thread, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread for custom desktop");
        if (th) {
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        CHECK(arg.fg_result == NULL, "non-input desktop GetForegroundWindow == NULL");
        CHECK(arg.send_result == 0 && arg.send_err == ERROR_ACCESS_DENIED,
              "non-input desktop SendInput denied (res=%u err=%lu)", arg.send_result, (unsigned long)arg.send_err);
        CHECK(arg.busy_ok, "SetThreadDesktop with live window failed with ERROR_BUSY");
        /* Main thread still on input desktop */
        CHECK(GetForegroundWindow() == w, "input desktop still sees foreground window");
        /* SwitchDesktop to custom and back */
        CHECK(SwitchDesktop(custom), "SwitchDesktop(custom)");
        CHECK(GetForegroundWindow() == NULL, "after SwitchDesktop(custom), main thread not on input desktop");
        CHECK(SwitchDesktop(orig), "SwitchDesktop(orig)");
        CHECK(GetForegroundWindow() == w, "after SwitchDesktop(orig), foreground restored");
        CloseDesktop(custom);
    }
    DestroyWindow(w);
}

/* ---- 5 & 6. H1A-3/H1A-10 + H1C-9: Display/Clipboard OFD locks & HDROP round-trip ---- */
static void test_display_and_clipboard(void)
{
    DEVMODEW dm = {};
    dm.dmSize = sizeof(dm);
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm), "EnumDisplaySettingsW");
    LONG res = ChangeDisplaySettingsExW(NULL, &dm, NULL, CDS_TEST, NULL);
    CHECK(res == DISP_CHANGE_SUCCESSFUL, "ChangeDisplaySettingsExW(CDS_TEST) = %ld", res);

    HWND w = CreateWindowExW(0, L"STATIC", L"clip", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    CHECK(w != NULL, "clip window");
    if (OpenClipboard(w)) {
        EmptyClipboard();
        const WCHAR msg[] = L"wave_1357_clip_test";
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(msg));
        if (hg) {
            void *p = GlobalLock(hg);
            if (p) { memcpy(p, msg, sizeof(msg)); GlobalUnlock(hg); }
            CHECK(SetClipboardData(CF_UNICODETEXT, hg) != NULL, "SetClipboardData(CF_UNICODETEXT)");
        }
        CloseClipboard();
    }
    if (OpenClipboard(w)) {
        HANDLE h = GetClipboardData(CF_UNICODETEXT);
        CHECK(h != NULL, "GetClipboardData(CF_UNICODETEXT)");
        if (h) {
            const WCHAR *s = (const WCHAR *)GlobalLock(h);
            CHECK(s && wcscmp(s, L"wave_1357_clip_test") == 0, "clipboard text round-trip");
            if (s) GlobalUnlock(h);
        }
        EmptyClipboard();
        /* CF_HDROP round-trip */
        const WCHAR path[] = L"C:\\windows\\notepad.exe\0";
        size_t sz = sizeof(DROPFILES) + sizeof(path);
        HGLOBAL hd = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, sz);
        if (hd) {
            DROPFILES *df = (DROPFILES *)GlobalLock(hd);
            if (df) {
                df->pFiles = sizeof(DROPFILES);
                df->fWide = TRUE;
                memcpy((BYTE *)df + sizeof(DROPFILES), path, sizeof(path));
                GlobalUnlock(hd);
            }
            CHECK(SetClipboardData(CF_HDROP, hd) != NULL, "SetClipboardData(CF_HDROP)");
        }
        CloseClipboard();
    }
    if (OpenClipboard(w)) {
        HDROP drop = (HDROP)GetClipboardData(CF_HDROP);
        CHECK(drop != NULL, "GetClipboardData(CF_HDROP)");
        if (drop) {
            WCHAR out[260] = {};
            UINT n = DragQueryFileW(drop, 0, out, 260);
            CHECK(n > 0 && wcsstr(out, L"notepad.exe") != NULL, "DragQueryFileW round-trip");
        }
        EmptyClipboard();
        CloseClipboard();
    }
    DestroyWindow(w);
}

/* ---- 7. H1D-3: Metafile overflow cap & pointer probes ---- */
static void test_h1d3_metafile_safety(void)
{
    HDC mdc = CreateEnhMetaFileW(NULL, NULL, NULL, L"App\0Title\0");
    CHECK(mdc != NULL, "CreateEnhMetaFileW valid");
    Rectangle(mdc, 0, 0, 20, 20);
    HENHMETAFILE hemf = CloseEnhMetaFile(mdc);
    CHECK(hemf != NULL, "CloseEnhMetaFile valid");

    /* Valid queries */
    ENHMETAHEADER hdr = {};
    CHECK(GetEnhMetaFileHeader(hemf, sizeof(hdr), &hdr) >= 88, "GetEnhMetaFileHeader valid");
    WCHAR desc[32] = {};
    CHECK(GetEnhMetaFileDescriptionW(hemf, 32, desc) > 0, "GetEnhMetaFileDescriptionW valid");
    UINT bsz = GetEnhMetaFileBits(hemf, 0, NULL);
    CHECK(bsz >= 88, "GetEnhMetaFileBits size=%u", bsz);

    /* Unmapped output/input pointer probes must NOT crash */
    void *bad = (void *)(uintptr_t)0x1000;
    CHECK(GetEnhMetaFileBits(hemf, bsz, (BYTE *)bad) == 0, "GetEnhMetaFileBits bad out");
    CHECK(GetEnhMetaFileHeader(hemf, sizeof(hdr), (ENHMETAHEADER *)bad) == 0, "GetEnhMetaFileHeader bad out");
    CHECK(GetEnhMetaFileDescriptionW(hemf, 32, (WCHAR *)bad) == GDI_ERROR, "GetEnhMetaFileDescriptionW bad out");
    CHECK(GetEnhMetaFileDescriptionA(hemf, 32, (char *)bad) == GDI_ERROR, "GetEnhMetaFileDescriptionA bad out");
    CHECK(GetWinMetaFileBits(hemf, 4096, (BYTE *)bad, MM_ANISOTROPIC, NULL) == 0, "GetWinMetaFileBits bad out");
    CHECK(CreateEnhMetaFileW(NULL, NULL, (const RECT *)bad, NULL) == NULL, "CreateEnhMetaFileW bad rect");
    CHECK(CreateEnhMetaFileW(NULL, NULL, NULL, (const WCHAR *)bad) == NULL, "CreateEnhMetaFileW bad desc");
    CHECK(CreateEnhMetaFileW(NULL, (const WCHAR *)bad, NULL, NULL) == NULL, "CreateEnhMetaFileW bad file");
    CHECK(PlayEnhMetaFileRecord(NULL, NULL, (const ENHMETARECORD *)bad, 0) == FALSE, "PlayEnhMetaFileRecord bad rec");
    CHECK(PlayMetaFileRecord((HDC)(uintptr_t)1, NULL, (METARECORD *)bad, 0) == FALSE, "PlayMetaFileRecord bad rec");

    /* Craft EMR_CREATEDIBPATTERNBRUSHPT (94) where offBmi and offBits overlap so cbbmi + cbbits > size */
    struct {
        DWORD iType, nSize;
        DWORD ihBrush, iUsage, offBmi, cbBmi, offBits, cbBits;
        BITMAPINFOHEADER bih;
        DWORD pixels[4];
    } rec = {};
    rec.iType = 94; /* EMR_CREATEDIBPATTERNBRUSHPT */
    rec.nSize = sizeof(rec);
    rec.ihBrush = 1;
    rec.iUsage = DIB_RGB_COLORS;
    rec.offBmi = 32;
    rec.cbBmi = sizeof(BITMAPINFOHEADER) + 16; /* overlaps pixels */
    rec.offBits = 32; /* overlap so cbBmi + cbBits > nSize! */
    rec.cbBits = sizeof(BITMAPINFOHEADER) + 16;
    rec.bih.biSize = sizeof(BITMAPINFOHEADER);
    rec.bih.biWidth = 2;
    rec.bih.biHeight = 2;
    rec.bih.biPlanes = 1;
    rec.bih.biBitCount = 32;
    HGDIOBJ table[4] = {};
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(PlayEnhMetaFileRecord(dc, (HANDLETABLE *)table, (const ENHMETARECORD *)&rec, 4) == FALSE,
          "overlapping cbBmi+cbBits > size must fail");

    /* Huge nSize claiming 300 MiB (must fail cap before probing) */
    rec.nSize = (300u << 20);
    CHECK(PlayEnhMetaFileRecord(dc, (HANDLETABLE *)table, (const ENHMETARECORD *)&rec, 4) == FALSE,
          "oversized EMF record must fail");

    DeleteDC(dc);
    DeleteEnhMetaFile(hemf);
}

/* ---- 8. H1D-6: MSCMS refcounted ProfileObj/TransformObj & re-entrant callback ---- */
typedef struct { DWORD dwType; PVOID pProfileData; DWORD cbDataSize; } PROFILE_T;
typedef BOOL (WINAPI *PBMCB_T)(ULONG, ULONG, LPARAM);
typedef HANDLE (WINAPI *open_prof_w_t)(const PROFILE_T *, DWORD, DWORD, DWORD);
typedef BOOL (WINAPI *close_prof_t)(HANDLE);
typedef HANDLE (WINAPI *create_mxt_t)(HANDLE *, DWORD, DWORD *, DWORD, DWORD, DWORD);
typedef BOOL (WINAPI *delete_xt_t)(HANDLE);
typedef BOOL (WINAPI *xlat_bmp_t)(HANDLE, PVOID, DWORD, DWORD, DWORD, DWORD, PVOID, DWORD, DWORD, PBMCB_T, LPARAM);
typedef BOOL (WINAPI *get_hdr_t)(HANDLE, void *);
typedef BOOL (WINAPI *set_hdr_t)(HANDLE, const void *);

static delete_xt_t g_pDeleteTransform = NULL;
static HANDLE g_reentrant_htx = NULL;
static int g_cb_calls = 0;

static BOOL WINAPI reentrant_delete_cb(ULONG ulMax, ULONG ulCur, LPARAM lp)
{
    (void)ulMax; (void)lp;
    g_cb_calls++;
    if (ulCur == 0 && g_pDeleteTransform && g_reentrant_htx) {
        g_pDeleteTransform(g_reentrant_htx);
    }
    return TRUE;
}

struct cms_race_arg {
    HANDLE hprof;
    get_hdr_t pGetHdr;
    set_hdr_t pSetHdr;
    volatile LONG stop;
};
static DWORD WINAPI cms_reader_thread(LPVOID param)
{
    struct cms_race_arg *a = (struct cms_race_arg *)param;
    BYTE hdr[128] = {};
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        a->pGetHdr(a->hprof, hdr);
    }
    return 0;
}

static void test_h1d6_mscms_refcount(void)
{
    HMODULE mscms = LoadLibraryA("mscms.dll");
    CHECK(mscms != NULL, "LoadLibraryA(mscms.dll)");
    if (!mscms) return;
    open_prof_w_t pOpen = (open_prof_w_t)GetProcAddress(mscms, "OpenColorProfileW");
    close_prof_t pClose = (close_prof_t)GetProcAddress(mscms, "CloseColorProfile");
    create_mxt_t pCreateMxt = (create_mxt_t)GetProcAddress(mscms, "CreateMultiProfileTransform");
    g_pDeleteTransform = (delete_xt_t)GetProcAddress(mscms, "DeleteColorTransform");
    xlat_bmp_t pXlatBmp = (xlat_bmp_t)GetProcAddress(mscms, "TranslateBitmapBits");
    get_hdr_t pGetHdr = (get_hdr_t)GetProcAddress(mscms, "GetColorProfileHeader");
    set_hdr_t pSetHdr = (set_hdr_t)GetProcAddress(mscms, "SetColorProfileHeader");
    CHECK(pOpen && pClose && pCreateMxt && g_pDeleteTransform && pXlatBmp && pGetHdr && pSetHdr, "mscms exports");
    if (!pOpen || !pClose || !pCreateMxt || !g_pDeleteTransform || !pXlatBmp || !pGetHdr || !pSetHdr) return;

    WCHAR srgb[] = L"sRGB Color Space Profile.icm";
    PROFILE_T pr = { 1 /* PROFILE_FILENAME */, srgb, sizeof(srgb) };
    HANDLE hp = pOpen(&pr, 1 /* PROFILE_READ */, FILE_SHARE_READ, OPEN_EXISTING);
    CHECK(hp != NULL, "OpenColorProfileW(sRGB)");
    if (!hp) return;

    HANDLE profs[2] = { hp, hp };
    DWORD intents[1] = { 0 };
    HANDLE htx = pCreateMxt(profs, 2, intents, 1, 0, 0);
    CHECK(htx != NULL, "CreateMultiProfileTransform");
    if (htx) {
        BYTE src[4 * 4 * 3] = {};
        BYTE dst[4 * 4 * 3] = {};
        for (int i = 0; i < (int)sizeof(src); i++) src[i] = (BYTE)(i * 7);
        g_reentrant_htx = htx;
        g_cb_calls = 0;
        /* BM_RGBTRIPLETS = 0x0002 */
        BOOL ok = pXlatBmp(htx, src, 0x0002, 4, 4, 12, dst, 0x0002, 12, reentrant_delete_cb, 0);
        CHECK(ok && g_cb_calls == 4, "re-entrant DeleteColorTransform in PBMCALLBACKFN survived (ok=%d calls=%d)", ok, g_cb_calls);
        /* Transform was already removed from table by callback -> second delete returns FALSE */
        SetLastError(0);
        CHECK(!g_pDeleteTransform(htx) && GetLastError() == ERROR_INVALID_HANDLE, "second DeleteColorTransform fails cleanly");
    }

    /* Concurrent GetColorProfileHeader vs CloseColorProfile race test */
    struct cms_race_arg ra = { hp, pGetHdr, pSetHdr, 0 };
    HANDLE th = CreateThread(NULL, 0, cms_reader_thread, &ra, 0, NULL);
    Sleep(5);
    CHECK(pClose(hp), "CloseColorProfile while reader active");
    Sleep(5);
    InterlockedExchange(&ra.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
}

/* ---- 9. H1D-11: PropSheet refcounted page + bounded/probed template_size ---- */
static UINT g_psp_cb_events = 0;
static HPROPSHEETPAGE g_reentrant_hpsp = NULL;
static UINT CALLBACK reentrant_psp_cb(HWND hwnd, UINT uMsg, LPPROPSHEETPAGEW ppsp)
{
    (void)hwnd; (void)ppsp;
    if (uMsg == PSPCB_CREATE) {
        g_psp_cb_events |= 1;
        if (g_reentrant_hpsp) DestroyPropertySheetPage(g_reentrant_hpsp);
        return 1;
    }
    if (uMsg == PSPCB_RELEASE) g_psp_cb_events |= 2;
    return 1;
}
static INT_PTR CALLBACK dummy_dlg_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    (void)h; (void)m; (void)w; (void)l;
    return FALSE;
}

static void test_h1d11_propsheet_safety(void)
{
    /* Place a truncated DLGTEMPLATE right before a PAGE_NOACCESS guard page */
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc for guard-page template");
    if (mem) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(mem + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect guard page");
        /* Only 18 bytes before guard page: missing menu/class/title NULs! */
        BYTE *trunc = mem + 4096 - 18;
        memset(trunc, 0, 18);
        DWORD style = DS_CONTROL | WS_CHILD;
        memcpy(trunc, &style, 4);
        WORD cdit = 1;
        memcpy(trunc + 8, &cdit, 2);

        PROPSHEETPAGEW psp = {};
        psp.dwSize = sizeof(psp);
        psp.dwFlags = PSP_DLGINDIRECT | PSP_PREMATURE;
        psp.pResource = (LPCDLGTEMPLATEW)trunc;
        psp.pfnDlgProc = dummy_dlg_proc;
        HPROPSHEETPAGE hp = CreatePropertySheetPageW(&psp);
        CHECK(hp != NULL, "CreatePropertySheetPageW with truncated template");
        if (hp) {
            PROPSHEETHEADERW psh = {};
            psh.dwSize = sizeof(psh);
            psh.dwFlags = PSH_MODELESS;
            psh.nPages = 1;
            psh.phpage = &hp;
            HWND hs = (HWND)PropertySheetW(&psh);
            /* Must NOT crash! If a modeless sheet was created, destroy it cleanly. */
            if (hs && hs != (HWND)(INT_PTR)-1) DestroyWindow(hs);
            else DestroyPropertySheetPage(hp);
        }
        VirtualFree(mem, 0, MEM_RELEASE);
    }

    /* Re-entrant DestroyPropertySheetPage inside PSPCB_CREATE must not UAF or double-release */
    #pragma pack(push, 2)
    struct {
        DLGTEMPLATE dt;
        WORD menu, cls, title;
    } valid_tmpl = {};
    #pragma pack(pop)
    valid_tmpl.dt.style = DS_CONTROL | WS_CHILD;
    valid_tmpl.dt.cx = 80; valid_tmpl.dt.cy = 40;

    UINT ref_cnt = 0;
    g_psp_cb_events = 0;
    PROPSHEETPAGEW psp2 = {};
    psp2.dwSize = sizeof(psp2);
    psp2.dwFlags = PSP_DLGINDIRECT | PSP_USECALLBACK | PSP_USEREFPARENT | PSP_PREMATURE;
    psp2.pResource = &valid_tmpl.dt;
    psp2.pfnDlgProc = dummy_dlg_proc;
    psp2.pfnCallback = reentrant_psp_cb;
    psp2.pcRefParent = &ref_cnt;
    HPROPSHEETPAGE hp2 = CreatePropertySheetPageW(&psp2);
    CHECK(hp2 != NULL && ref_cnt == 1, "CreatePropertySheetPageW ref_cnt=%u", ref_cnt);
    if (hp2) {
        g_reentrant_hpsp = hp2;
        PROPSHEETHEADERW psh2 = {};
        psh2.dwSize = sizeof(psh2);
        psh2.dwFlags = PSH_MODELESS;
        psh2.nPages = 1;
        psh2.phpage = &hp2;
        HWND hs2 = (HWND)PropertySheetW(&psh2);
        if (hs2 && hs2 != (HWND)(INT_PTR)-1) DestroyWindow(hs2);
        CHECK((g_psp_cb_events & 3) == 3, "PSPCB_CREATE and PSPCB_RELEASE ran (mask=%u)", g_psp_cb_events);
        CHECK(ref_cnt == 0, "pcRefParent decremented exactly once (got %u)", ref_cnt);
        CHECK(!DestroyPropertySheetPage(hp2), "double DestroyPropertySheetPage returns FALSE");
        CHECK(ref_cnt == 0, "pcRefParent unchanged after double destroy");
    }
}

/* ---- 10. H1D-12: GDI biHeight == INT32_MIN ---- */
static void test_h1d12_biheight_int_min(void)
{
    BITMAPINFO bi = {};
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 1;
    bi.bmiHeader.biHeight = (LONG)0x80000000u; /* INT32_MIN */
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    void *bits = NULL;
    CHECK(CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0) == NULL, "CreateDIBSection(INT32_MIN) must fail");
    CHECK(CreateDIBPatternBrushPt(&bi, DIB_RGB_COLORS) == NULL, "CreateDIBPatternBrushPt(INT32_MIN) must fail");

    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 2, 2);
    BYTE buf[16] = {};
    CHECK(GetDIBits(dc, bm, 0, 1, buf, &bi, DIB_RGB_COLORS) == 0, "GetDIBits(INT32_MIN) must fail");
    CHECK(SetDIBitsToDevice(dc, 0, 0, 1, 1, 0, 0, 0, 1, buf, &bi, DIB_RGB_COLORS) == 0, "SetDIBitsToDevice(INT32_MIN) must fail");
    DeleteObject(bm);
    DeleteDC(dc);
}

/* ---- 11. H1D-15: g_comp_attrs cleanup on DestroyWindow ---- */
typedef struct {
    DWORD Attrib;
    PVOID pvData;
    SIZE_T cbData;
} WCA_DATA_T;
typedef BOOL (WINAPI *wca_fn_t)(HWND, WCA_DATA_T *);

static void test_h1d15_comp_attrs_cleanup(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    wca_fn_t pSetWca = (wca_fn_t)GetProcAddress(u32, "SetWindowCompositionAttribute");
    wca_fn_t pGetWca = (wca_fn_t)GetProcAddress(u32, "GetWindowCompositionAttribute");
    CHECK(pSetWca && pGetWca, "Set/GetWindowCompositionAttribute exported");
    if (!pSetWca || !pGetWca) return;

    for (int i = 0; i < 100; i++) {
        HWND w = CreateWindowExW(0, L"STATIC", L"wca", WS_OVERLAPPEDWINDOW, 0, 0, 40, 40, NULL, NULL, NULL, NULL);
        CHECK(w != NULL, "wca window %d", i);
        DWORD val = 0x11220000u + (DWORD)i;
        WCA_DATA_T d = { 19 /* WCA_ACCENT_POLICY */, &val, sizeof(val) };
        CHECK(pSetWca(w, &d), "SetWindowCompositionAttribute %d", i);
        DWORD got = 0;
        WCA_DATA_T dg = { 19, &got, sizeof(got) };
        CHECK(pGetWca(w, &dg) && got == val, "GetWindowCompositionAttribute round-trip %d", i);
        DestroyWindow(w);
        got = 0;
        CHECK(!pGetWca(w, &dg), "GetWindowCompositionAttribute after DestroyWindow fails");
    }
}

int main(void)
{
    test_h1b3_cached_pid();
    test_h1b6_gdi_side_tables();
    test_h1b8_zorder_and_gui_resources();
    test_h1b9_desktop_fast_and_slow();
    test_display_and_clipboard();
    test_h1d3_metafile_safety();
    test_h1d6_mscms_refcount();
    test_h1d11_propsheet_safety();
    test_h1d12_biheight_int_min();
    test_h1d15_comp_attrs_cleanup();

    if (g_fail) {
        fprintf(stderr, "WAVE_1357_HUNT1_UI_GDI_SAFETY FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1357_HUNT1_UI_GDI_SAFETY OK\n");
    return 0;
}
