/*
 * oracle_pass19.h: Oracle Pass 19 — Dialogs, Layered/Scroll/Geometry, GDI Deep,
 * WIC Multi-Codec/Transforms/Metadata, Direct2D Headless WIC RT + DirectWrite
 * Hit-Testing/Fallback/Analyzer, Shell/Shlwapi, Headless Audio/MF & Process/WTS.
 *
 *   p19.user.*   In-memory DLGTEMPLATE/EX, layered windows, scrollbars, DPI/rgn/geom
 *   p19.gdi.*    GdiAlphaBlend, GdiTransparentBlt, GdiGradientFill, EMF, glyphs/text
 *   p19.wic.*    JPEG/GIF/multi-TIFF/ICO roundtrips, converters, transforms, metadata
 *   p19.d2d.*    D2D1 WIC bitmap RT + PathGeometry boolean ops, DWrite hit-test/fallback/bidi
 *   p19.shell.*  Shlwapi format/streams, CommandLineToArgvW, DSound/WinMM/MF, Proc/WTS
 *
 * Included by errcode_oracle.c right before main(). Entry point:
 *   probe_pass19_all()
 */

#define P19_MISSING 0xDEADFEEDu
#define P19_N(a)    (sizeof(a) / sizeof((a)[0]))

#define P19_HRX(id, expr, ...) \
    PROBE_BEGIN(id); \
        _ret = (uint32_t)(expr); \
        snprintf(_extra, sizeof(_extra), __VA_ARGS__); \
        SetLastError(GLE_SENTINEL); \
    PROBE_END()
#define P19_HR(id, expr) P19_HRX(id, expr, "%s", "")
#define P19_IS(id, cond) P19_HRX(id, !!(cond), "%s", "")
#define P19_OKX(id, expr, ...) \
    PROBE_BEGIN(id); \
        int p19_ok = !!(expr); \
        DWORD p19_gle = p19_ok ? GLE_SENTINEL : GetLastError(); \
        _ret = (uint32_t)p19_ok; \
        snprintf(_extra, sizeof(_extra), __VA_ARGS__); \
        SetLastError(p19_gle); \
    PROBE_END()
#define P19_OK(id, expr) P19_OKX(id, expr, "%s", "")

#define P19_FN(dll, ret, name, args) ret (WINAPI *name##_) args = (ret (WINAPI *) args)gpa(dll, #name)
#define P19_M(p, slot, ret, args) ((ret (WINAPI *) args)((*(void ***)(p))[slot]))

static void p19_release(void *p)
{
    if (p) ((ULONG (WINAPI *)(void *))((*(void ***)p)[2]))(p);
}

static const char *p19_a(const WCHAR *w)
{
    static char buf[4][64];
    static unsigned idx;
    char *d = buf[idx++ & 3];
    size_t i = 0;
    if (!w) return "(null)";
    for (; w[i] && i < 63; i++) d[i] = (w[i] >= 32 && w[i] < 127) ? (char)w[i] : '.';
    d[i] = 0;
    return d;
}

static const char *p19_ca(const char *s)
{
    static char buf[4][64];
    static unsigned idx;
    char *d = buf[idx++ & 3];
    size_t i = 0;
    if (!s) return "(null)";
    for (; s[i] && i < 63; i++) d[i] = (s[i] >= 32 && s[i] < 127) ? s[i] : '.';
    d[i] = 0;
    return d;
}

/* Locale-independent numeric string copy (normalizes ',' decimal or strips group seps). */
static const char *p19_norm_size(const WCHAR *w, int strip_sep)
{
    static char buf[4][64];
    static unsigned idx;
    char *d = buf[idx++ & 3];
    size_t o = 0;
    if (!w) return "(null)";
    for (size_t i = 0; w[i] && o < 63; i++) {
        if (strip_sep && (w[i] == L',' || w[i] == L'.' || w[i] == 0x00A0u || w[i] == 0x202Fu)) continue;
        char c = (w[i] >= 32 && w[i] < 127) ? (char)w[i] : ' ';
        if (!strip_sep && c == ',') c = '.';
        d[o++] = c;
    }
    d[o] = 0;
    return d;
}

static int p19_guid_eq(const GUID *a, const GUID *b)
{
    return memcmp(a, b, sizeof(GUID)) == 0;
}

/* Portable VARIANT / PROPVARIANT layout (24 bytes on x64, 16 bytes on x86) */
typedef struct {
    WORD vt, r1, r2, r3;
    union {
        LONG   lVal;
        ULONG  ulVal;
        FLOAT  fltVal;
        double dblVal;
        char  *pszVal;
        WCHAR *pwszVal;
        void  *punkVal;
        struct { void *a, *b; } pad;
    } u;
} P19_PROPVARIANT;

typedef struct {
    DWORD  dwType;
    WORD   vt;
    WORD   cfType;
    DWORD  dwHint;
    WCHAR *pstrName;
    GUID   clsid;
} P19_PROPBAG2;

static const GUID p19_iid_unknown = {0x00000000, 0x0000, 0x0000, {0xC0,0,0,0,0,0,0,0x46}};
static const GUID p19_guid_null   = {0x00000000, 0x0000, 0x0000, {0,0,0,0,0,0,0,0}};
static const GUID p19_guid_bogus  = {0xdeadbeef, 0x1919, 0x1919, {1,2,3,4,5,6,7,8}};

/* ================================================================== 1. p19.user.* */

typedef struct {
    BYTE  *buf;
    size_t cap;
    size_t off;
} P19_DLGBUF;

static void p19_db_align4(P19_DLGBUF *b) { while (b->off & 3u) b->buf[b->off++] = 0; }
static void p19_db_u16(P19_DLGBUF *b, WORD v) { memcpy(b->buf + b->off, &v, 2); b->off += 2; }
static void p19_db_u32(P19_DLGBUF *b, DWORD v) { memcpy(b->buf + b->off, &v, 4); b->off += 4; }
static void p19_db_wstr(P19_DLGBUF *b, const WCHAR *s)
{
    size_t n = (wcslen(s) + 1) * sizeof(WCHAR);
    memcpy(b->buf + b->off, s, n);
    b->off += n;
}

static void p19_db_item(P19_DLGBUF *b, int ext, DWORD style, short x, short y, short cx, short cy,
                        DWORD id, WORD cls_atom, const WCHAR *text)
{
    p19_db_align4(b);
    if (ext) {
        p19_db_u32(b, 0);     /* helpID */
        p19_db_u32(b, 0);     /* exStyle */
        p19_db_u32(b, style);
        p19_db_u16(b, (WORD)x); p19_db_u16(b, (WORD)y);
        p19_db_u16(b, (WORD)cx); p19_db_u16(b, (WORD)cy);
        p19_db_u32(b, id);
    } else {
        p19_db_u32(b, style);
        p19_db_u32(b, 0);     /* dwExtendedStyle */
        p19_db_u16(b, (WORD)x); p19_db_u16(b, (WORD)y);
        p19_db_u16(b, (WORD)cx); p19_db_u16(b, (WORD)cy);
        p19_db_u16(b, (WORD)id);
    }
    p19_db_u16(b, 0xFFFFu);
    p19_db_u16(b, cls_atom);
    p19_db_wstr(b, text);
    p19_db_u16(b, 0); /* creationData / extraCount */
}

static void p19_build_dlg(BYTE *raw, size_t cap, int ext)
{
    P19_DLGBUF b;
    memset(raw, 0, cap);
    b.buf = raw; b.cap = cap; b.off = 0;
    DWORD style = WS_POPUP | WS_CAPTION | DS_MODALFRAME;
    if (ext) {
        p19_db_u16(&b, 1);       /* dlgVer */
        p19_db_u16(&b, 0xFFFFu); /* signature */
        p19_db_u32(&b, 0);       /* helpID */
        p19_db_u32(&b, 0);       /* exStyle */
        p19_db_u32(&b, style);
        p19_db_u16(&b, 7);       /* cDlgItems */
        p19_db_u16(&b, 0); p19_db_u16(&b, 0);
        p19_db_u16(&b, 160); p19_db_u16(&b, 100);
    } else {
        p19_db_u32(&b, style);
        p19_db_u32(&b, 0);
        p19_db_u16(&b, 7);
        p19_db_u16(&b, 0); p19_db_u16(&b, 0);
        p19_db_u16(&b, 160); p19_db_u16(&b, 100);
    }
    p19_db_u16(&b, 0); /* menu */
    p19_db_u16(&b, 0); /* windowClass */
    p19_db_wstr(&b, L"P19Dlg");
    /* Controls: IDOK, IDCANCEL, Edit(101), Check(102), Radios(103..105) */
    p19_db_item(&b, ext, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, 10, 70, 40, 14, IDOK, 0x0080u, L"OK");
    p19_db_item(&b, ext, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, 60, 70, 40, 14, IDCANCEL, 0x0080u, L"Cancel");
    p19_db_item(&b, ext, WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER, 10, 10, 120, 14, 101, 0x0081u, L"");
    p19_db_item(&b, ext, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX, 10, 30, 60, 12, 102, 0x0080u, L"Chk");
    p19_db_item(&b, ext, WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON | WS_GROUP, 10, 46, 30, 12, 103, 0x0080u, L"R1");
    p19_db_item(&b, ext, WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON, 45, 46, 30, 12, 104, 0x0080u, L"R2");
    p19_db_item(&b, ext, WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON, 80, 46, 30, 12, 105, 0x0080u, L"R3");
}

typedef struct {
    INT_PTR end_val;
    int     end_on_init;
    int     saw_init;
    int     last_cmd_id;
    int     cmd_count;
} P19_DLG_STATE;

static P19_DLG_STATE *g_p19_dlg_st = NULL;

static INT_PTR CALLBACK p19_dlg_proc(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_INITDIALOG) {
        P19_DLG_STATE *st = (P19_DLG_STATE *)(uintptr_t)lp;
        g_p19_dlg_st = st;
        if (st) {
            st->saw_init = 1;
            if (st->end_on_init) {
                EndDialog(hdlg, st->end_val);
                return TRUE;
            }
        }
        return TRUE;
    }
    if (msg == WM_COMMAND && g_p19_dlg_st) {
        g_p19_dlg_st->last_cmd_id = LOWORD(wp);
        g_p19_dlg_st->cmd_count++;
        return TRUE;
    }
    return FALSE;
}

typedef struct {
    int count;
    int stop_at;
} P19_ENUM_CTX;

static BOOL CALLBACK p19_enum_child_cb(HWND hw, LPARAM lp)
{
    P19_ENUM_CTX *c = (P19_ENUM_CTX *)(uintptr_t)lp;
    (void)hw;
    c->count++;
    if (c->stop_at > 0 && c->count >= c->stop_at) return FALSE;
    return TRUE;
}

static HWND p19_mk_win(DWORD ex, DWORD style, int x, int y, int w, int h, HWND parent)
{
    return CreateWindowExW(ex, L"STATIC", L"p19", style, x, y, w, h, parent, NULL,
                           GetModuleHandleW(NULL), NULL);
}

static void probe_p19_user(void)
{
    static DWORD tmpl_std_buf[192];
    static DWORD tmpl_ex_buf[192];
    p19_build_dlg((BYTE *)tmpl_std_buf, sizeof(tmpl_std_buf), 0);
    p19_build_dlg((BYTE *)tmpl_ex_buf, sizeof(tmpl_ex_buf), 1);
    const DLGTEMPLATE *tStd = (const DLGTEMPLATE *)tmpl_std_buf;
    const DLGTEMPLATE *tEx  = (const DLGTEMPLATE *)tmpl_ex_buf;

    /* 1A. Modal DLGTEMPLATE & DLGTEMPLATEEX */
    {
        static const struct { const char *name; int ext; INT_PTR val; } cases[] = {
            { "p19.user.dlg.modal_ret_0",     0,  0 },
            { "p19.user.dlg.modal_ret_neg1",  0, -1 },
            { "p19.user.dlg.modal_ret_42",    0, 42 },
            { "p19.user.dlg.modal_ex_ret_42", 1, 42 },
        };
        for (size_t i = 0; i < P19_N(cases); i++) {
            PROBE_BEGIN(cases[i].name);
                P19_DLG_STATE st;
                memset(&st, 0, sizeof(st));
                st.end_on_init = 1;
                st.end_val = cases[i].val;
                INT_PTR r = DialogBoxIndirectParamW(GetModuleHandleW(NULL),
                                                    cases[i].ext ? tEx : tStd,
                                                    NULL, p19_dlg_proc, (LPARAM)(uintptr_t)&st);
                _ret = (uint32_t)(int32_t)r;
                snprintf(_extra, sizeof(_extra), "init=%d", st.saw_init);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        }
        P19_OK("p19.user.dlg.modal_null_tmpl",
               DialogBoxIndirectParamW(GetModuleHandleW(NULL), NULL, NULL, p19_dlg_proc, 0) != -1);
    }

    /* 1B. Modeless dialog controls, text, int, buttons, MapDialogRect, IsDialogMessageW, DefDlgProcW */
    {
        P19_DLG_STATE st;
        memset(&st, 0, sizeof(st));
        HWND hdlg = NULL;
        PROBE_BEGIN("p19.user.dlg.create_modeless");
            hdlg = CreateDialogIndirectParamW(GetModuleHandleW(NULL), tStd, NULL,
                                              p19_dlg_proc, (LPARAM)(uintptr_t)&st);
            _ret = hdlg ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "init=%d", st.saw_init);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p19.user.dlg.create_modeless_ex");
            P19_DLG_STATE st2;
            memset(&st2, 0, sizeof(st2));
            HWND h2 = CreateDialogIndirectParamW(GetModuleHandleW(NULL), tEx, NULL,
                                                 p19_dlg_proc, (LPARAM)(uintptr_t)&st2);
            HWND hEd = h2 ? GetDlgItem(h2, 101) : NULL;
            _ret = (h2 && hEd && st2.saw_init) ? 1u : 0u;
            if (h2) DestroyWindow(h2);
            g_p19_dlg_st = &st;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hdlg) {
            HWND hEdit = GetDlgItem(hdlg, 101);
            P19_IS("p19.user.dlg.get_dlg_item_ok", hEdit != NULL && GetDlgCtrlID(hEdit) == 101);
            P19_OK("p19.user.dlg.get_dlg_item_missing", GetDlgItem(hdlg, 9999) != NULL);

            PROBE_BEGIN("p19.user.dlg.set_get_item_text");
                BOOL ok = SetDlgItemTextW(hdlg, 101, L"Hello19");
                WCHAR buf[32]; buf[0] = 0;
                UINT n = GetDlgItemTextW(hdlg, 101, buf, (int)P19_N(buf));
                _ret = (ok && n == 7 && wcscmp(buf, L"Hello19") == 0) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "n=%u s=%s", n, p19_a(buf));
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p19.user.dlg.get_item_text_trunc");
                WCHAR buf[4]; buf[0] = 0;
                UINT n = GetDlgItemTextW(hdlg, 101, buf, 4);
                _ret = (n == 3 && wcscmp(buf, L"Hel") == 0) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "n=%u s=%s", n, p19_a(buf));
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p19.user.dlg.int_signed_pos");
                BOOL s = SetDlgItemInt(hdlg, 101, 12345u, TRUE);
                BOOL tr = FALSE;
                UINT v = GetDlgItemInt(hdlg, 101, &tr, TRUE);
                _ret = (s && tr && v == 12345u) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "tr=%d v=%u", tr ? 1 : 0, v);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p19.user.dlg.int_signed_neg");
                BOOL s = SetDlgItemInt(hdlg, 101, (UINT)-42, TRUE);
                BOOL tr = FALSE;
                int v = (int)GetDlgItemInt(hdlg, 101, &tr, TRUE);
                _ret = (s && tr && v == -42) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "tr=%d v=%d", tr ? 1 : 0, v);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p19.user.dlg.int_unsigned_hi");
                BOOL s = SetDlgItemInt(hdlg, 101, 3000000000u, FALSE);
                BOOL tr = FALSE;
                UINT v = GetDlgItemInt(hdlg, 101, &tr, FALSE);
                _ret = (s && tr && v == 3000000000u) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "tr=%d v=%u", tr ? 1 : 0, v);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p19.user.dlg.int_signed_overflow");
                SetDlgItemTextW(hdlg, 101, L"3000000000");
                BOOL tr = TRUE;
                UINT v = GetDlgItemInt(hdlg, 101, &tr, TRUE);
                _ret = (!tr && v == 0) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "tr=%d v=%u", tr ? 1 : 0, v);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p19.user.dlg.int_non_numeric");
                SetDlgItemTextW(hdlg, 101, L"abc");
                BOOL tr = TRUE;
                UINT v = GetDlgItemInt(hdlg, 101, &tr, TRUE);
                _ret = (!tr && v == 0) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "tr=%d v=%u", tr ? 1 : 0, v);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p19.user.dlg.check_dlg_button");
                BOOL b1 = CheckDlgButton(hdlg, 102, BST_CHECKED);
                UINT s1 = IsDlgButtonChecked(hdlg, 102);
                BOOL b2 = CheckDlgButton(hdlg, 102, BST_UNCHECKED);
                UINT s2 = IsDlgButtonChecked(hdlg, 102);
                _ret = (b1 && s1 == BST_CHECKED && b2 && s2 == BST_UNCHECKED) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "s1=%u s2=%u", s1, s2);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p19.user.dlg.check_radio_button");
                BOOL b1 = CheckRadioButton(hdlg, 103, 105, 104);
                UINT r1a = IsDlgButtonChecked(hdlg, 103);
                UINT r2a = IsDlgButtonChecked(hdlg, 104);
                UINT r3a = IsDlgButtonChecked(hdlg, 105);
                BOOL b2 = CheckRadioButton(hdlg, 103, 105, 105);
                UINT r1b = IsDlgButtonChecked(hdlg, 103);
                UINT r2b = IsDlgButtonChecked(hdlg, 104);
                UINT r3b = IsDlgButtonChecked(hdlg, 105);
                _ret = (b1 && b2 && !r1a && r2a == 1 && !r3a && !r1b && !r2b && r3b == 1) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "a=%u%u%u b=%u%u%u", r1a, r2a, r3a, r1b, r2b, r3b);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p19.user.dlg.map_dialog_rect");
                RECT rc = { 0, 0, 100, 50 };
                BOOL ok = MapDialogRect(hdlg, &rc);
                _ret = (ok && rc.left == 0 && rc.top == 0 && rc.right > 0 && rc.bottom > 0) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p19.user.dlg.is_dlg_msg_escape");
                st.last_cmd_id = 0; st.cmd_count = 0;
                MSG m; memset(&m, 0, sizeof(m));
                m.hwnd = hEdit ? hEdit : hdlg;
                m.message = WM_KEYDOWN;
                m.wParam = VK_ESCAPE;
                BOOL handled = IsDialogMessageW(hdlg, &m);
                _ret = (handled && st.last_cmd_id == IDCANCEL) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "h=%d id=%d", handled ? 1 : 0, st.last_cmd_id);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p19.user.dlg.is_dlg_msg_return");
                st.last_cmd_id = 0; st.cmd_count = 0;
                MSG m; memset(&m, 0, sizeof(m));
                m.hwnd = hEdit ? hEdit : hdlg;
                m.message = WM_KEYDOWN;
                m.wParam = VK_RETURN;
                BOOL handled = IsDialogMessageW(hdlg, &m);
                _ret = (handled && st.last_cmd_id == IDOK) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "h=%d id=%d", handled ? 1 : 0, st.last_cmd_id);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p19.user.dlg.is_dlg_msg_tab");
                MSG m; memset(&m, 0, sizeof(m));
                m.hwnd = hEdit ? hEdit : hdlg;
                m.message = WM_KEYDOWN;
                m.wParam = VK_TAB;
                BOOL handled = IsDialogMessageW(hdlg, &m);
                _ret = handled ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p19.user.dlg.def_dlg_proc_defid");
                LRESULT r1 = DefDlgProcW(hdlg, DM_GETDEFID, 0, 0);
                DefDlgProcW(hdlg, DM_SETDEFID, 102, 0);
                LRESULT r2 = DefDlgProcW(hdlg, DM_GETDEFID, 0, 0);
                int ok1 = (HIWORD(r1) == DC_HASDEFID && LOWORD(r1) == IDOK);
                int ok2 = (HIWORD(r2) == DC_HASDEFID && LOWORD(r2) == 102);
                _ret = (ok1 && ok2) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "r1=0x%lx r2=0x%lx", (unsigned long)r1, (unsigned long)r2);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            DestroyWindow(hdlg);
        }
        g_p19_dlg_st = NULL;
    }

    /* 1C. Layered windows: Set/GetLayeredWindowAttributes + UpdateLayeredWindow */
    {
        P19_FN("user32.dll", BOOL, SetLayeredWindowAttributes, (HWND, COLORREF, BYTE, DWORD));
        P19_FN("user32.dll", BOOL, GetLayeredWindowAttributes, (HWND, COLORREF *, BYTE *, DWORD *));
        P19_FN("user32.dll", BOOL, UpdateLayeredWindow, (HWND, HDC, POINT *, SIZE *, HDC, POINT *, COLORREF, BLENDFUNCTION *, DWORD));

        HWND hPlain = p19_mk_win(0, WS_POPUP, 0, 0, 32, 32, NULL);
        HWND hLay1  = p19_mk_win(WS_EX_LAYERED, WS_POPUP, 0, 0, 32, 32, NULL);
        HWND hLay2  = p19_mk_win(WS_EX_LAYERED, WS_POPUP, 0, 0, 16, 16, NULL);

        PROBE_BEGIN("p19.user.layer.set_nonlayered_fail");
            if (!SetLayeredWindowAttributes_ || !hPlain) { _ret = P19_MISSING; }
            else { _ret = SetLayeredWindowAttributes_(hPlain, 0, 128, LWA_ALPHA) ? 1u : 0u; }
        PROBE_END();

        PROBE_BEGIN("p19.user.layer.get_nonlayered_fail");
            COLORREF cr = 0; BYTE a = 0; DWORD fl = 0;
            if (!GetLayeredWindowAttributes_ || !hPlain) { _ret = P19_MISSING; }
            else { _ret = GetLayeredWindowAttributes_(hPlain, &cr, &a, &fl) ? 1u : 0u; }
        PROBE_END();

        PROBE_BEGIN("p19.user.layer.set_alpha");
            if (!SetLayeredWindowAttributes_ || !hLay1) { _ret = P19_MISSING; }
            else {
                _ret = SetLayeredWindowAttributes_(hLay1, 0, 180, LWA_ALPHA) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.user.layer.get_alpha");
            COLORREF cr = 0; BYTE a = 0; DWORD fl = 0;
            if (!GetLayeredWindowAttributes_ || !hLay1) { _ret = P19_MISSING; }
            else {
                BOOL ok = GetLayeredWindowAttributes_(hLay1, &cr, &a, &fl);
                _ret = (ok && a == 180 && fl == LWA_ALPHA) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "a=%u fl=0x%lx", (unsigned)a, (unsigned long)fl);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.user.layer.set_get_colorkey_alpha");
            COLORREF cr = 0; BYTE a = 0; DWORD fl = 0;
            if (!SetLayeredWindowAttributes_ || !GetLayeredWindowAttributes_ || !hLay1) { _ret = P19_MISSING; }
            else {
                BOOL s = SetLayeredWindowAttributes_(hLay1, RGB(0x11, 0x22, 0x33), 200, LWA_COLORKEY | LWA_ALPHA);
                BOOL g = GetLayeredWindowAttributes_(hLay1, &cr, &a, &fl);
                _ret = (s && g && cr == RGB(0x11, 0x22, 0x33) && a == 200 && fl == (LWA_COLORKEY | LWA_ALPHA)) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "cr=0x%lx a=%u fl=0x%lx", (unsigned long)cr, (unsigned)a, (unsigned long)fl);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        /* 32bpp premultiplied DIB for UpdateLayeredWindow */
        BITMAPINFO bmi; memset(&bmi, 0, sizeof(bmi));
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 16;
        bmi.bmiHeader.biHeight = -16;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        void *bits = NULL;
        HDC memDC = CreateCompatibleDC(NULL);
        HBITMAP hbm = CreateDIBSection(memDC, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
        HGDIOBJ oldBm = (memDC && hbm) ? SelectObject(memDC, hbm) : NULL;
        if (bits) {
            DWORD *px = (DWORD *)bits;
            for (int i = 0; i < 16 * 16; i++) px[i] = 0x80402010u;
        }
        POINT ptDst = { 10, 10 }, ptSrc = { 0, 0 };
        SIZE sz = { 16, 16 };
        BLENDFUNCTION bf;
        bf.BlendOp = AC_SRC_OVER; bf.BlendFlags = 0;
        bf.SourceConstantAlpha = 255; bf.AlphaFormat = AC_SRC_ALPHA;

        PROBE_BEGIN("p19.user.layer.update_dib_alpha");
            if (!UpdateLayeredWindow_ || !hLay2 || !memDC || !hbm) { _ret = P19_MISSING; }
            else {
                BOOL ok = UpdateLayeredWindow_(hLay2, NULL, &ptDst, &sz, memDC, &ptSrc, 0, &bf, ULW_ALPHA);
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.user.layer.update_nonlayered_fail");
            if (!UpdateLayeredWindow_ || !hPlain || !memDC || !hbm) { _ret = P19_MISSING; }
            else {
                _ret = UpdateLayeredWindow_(hPlain, NULL, &ptDst, &sz, memDC, &ptSrc, 0, &bf, ULW_ALPHA) ? 1u : 0u;
            }
        PROBE_END();

        PROBE_BEGIN("p19.user.layer.update_null_blend_fail");
            if (!UpdateLayeredWindow_ || !hLay2 || !memDC || !hbm) { _ret = P19_MISSING; }
            else {
                _ret = UpdateLayeredWindow_(hLay2, NULL, &ptDst, &sz, memDC, &ptSrc, 0, NULL, ULW_ALPHA) ? 1u : 0u;
            }
        PROBE_END();

        if (oldBm) SelectObject(memDC, oldBm);
        if (hbm) DeleteObject(hbm);
        if (memDC) DeleteDC(memDC);
        if (hLay2) DestroyWindow(hLay2);
        if (hLay1) DestroyWindow(hLay1);
        if (hPlain) DestroyWindow(hPlain);
    }

    /* 1D. Scrollbars: Set/GetScrollInfo clamping, EnableScrollBar, ScrollWindowEx */
    {
        HWND hScr = p19_mk_win(0, WS_OVERLAPPEDWINDOW | WS_VSCROLL | WS_HSCROLL, 0, 0, 200, 150, NULL);
        if (hScr) {
            PROBE_BEGIN("p19.user.scroll.set_get_basic");
                SCROLLINFO si; memset(&si, 0, sizeof(si));
                si.cbSize = sizeof(si);
                si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
                si.nMin = 0; si.nMax = 100; si.nPage = 20; si.nPos = 15;
                int p = SetScrollInfo(hScr, SB_VERT, &si, FALSE);
                SCROLLINFO gi; memset(&gi, 0, sizeof(gi));
                gi.cbSize = sizeof(gi); gi.fMask = SIF_ALL;
                BOOL ok = GetScrollInfo(hScr, SB_VERT, &gi);
                _ret = (ok && p == 15 && gi.nMin == 0 && gi.nMax == 100 && gi.nPage == 20 && gi.nPos == 15) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "p=%d pos=%d pg=%u", p, gi.nPos, gi.nPage);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p19.user.scroll.clamp_high");
                SCROLLINFO si; memset(&si, 0, sizeof(si));
                si.cbSize = sizeof(si); si.fMask = SIF_POS; si.nPos = 999;
                int p = SetScrollInfo(hScr, SB_VERT, &si, FALSE);
                _ret = (p == 81) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "p=%d", p);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p19.user.scroll.clamp_low");
                SCROLLINFO si; memset(&si, 0, sizeof(si));
                si.cbSize = sizeof(si); si.fMask = SIF_POS; si.nPos = -50;
                int p = SetScrollInfo(hScr, SB_VERT, &si, FALSE);
                _ret = (p == 0) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "p=%d", p);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p19.user.scroll.page_clamp");
                SCROLLINFO si; memset(&si, 0, sizeof(si));
                si.cbSize = sizeof(si); si.fMask = SIF_PAGE | SIF_POS;
                si.nPage = 500; si.nPos = 50;
                int p = SetScrollInfo(hScr, SB_VERT, &si, FALSE);
                SCROLLINFO gi; memset(&gi, 0, sizeof(gi));
                gi.cbSize = sizeof(gi); gi.fMask = SIF_ALL;
                GetScrollInfo(hScr, SB_VERT, &gi);
                _ret = (p == 0 && gi.nPage == 101 && gi.nPos == 0) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "p=%d pg=%u", p, gi.nPage);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p19.user.scroll.bad_cbsize");
                SCROLLINFO gi; memset(&gi, 0, sizeof(gi));
                gi.cbSize = 4; gi.fMask = SIF_ALL;
                _ret = GetScrollInfo(hScr, SB_VERT, &gi) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p19.user.scroll.bad_hwnd");
                SCROLLINFO gi; memset(&gi, 0, sizeof(gi));
                gi.cbSize = sizeof(gi); gi.fMask = SIF_ALL;
                _ret = GetScrollInfo(NULL, SB_VERT, &gi) ? 1u : 0u;
            PROBE_END();

            PROBE_BEGIN("p19.user.scroll.enable_toggle");
                BOOL d = EnableScrollBar(hScr, SB_VERT, ESB_DISABLE_BOTH);
                BOOL e = EnableScrollBar(hScr, SB_VERT, ESB_ENABLE_BOTH);
                _ret = (d && e) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            P19_OK("p19.user.scroll.enable_bad_hwnd", EnableScrollBar(NULL, SB_VERT, ESB_DISABLE_BOTH));

            PROBE_BEGIN("p19.user.scroll.scroll_window_ex");
                ValidateRect(hScr, NULL);
                HRGN hr = CreateRectRgn(0, 0, 0, 0);
                RECT rcUpd; memset(&rcUpd, 0, sizeof(rcUpd));
                int r = ScrollWindowEx(hScr, 0, -10, NULL, NULL, hr, &rcUpd, SW_INVALIDATE);
                if (hr) DeleteObject(hr);
                _ret = (r != ERROR) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            P19_OK("p19.user.scroll.scroll_window_ex_bad_hwnd",
                   ScrollWindowEx(NULL, 0, -10, NULL, NULL, NULL, NULL, SW_INVALIDATE) != ERROR);

            DestroyWindow(hScr);
        }
    }

    /* 1E. Geometry: AdjustWindowRectExForDpi, EnumChildWindows, ChildWindowFromPointEx, GetAncestor, WindowRgn */
    {
        P19_FN("user32.dll", BOOL, AdjustWindowRectExForDpi, (LPRECT, DWORD, BOOL, DWORD, UINT));
        RECT r96  = { 0, 0, 100, 100 };
        RECT r144 = { 0, 0, 100, 100 };
        RECT r192 = { 0, 0, 100, 100 };
        BOOL ok96 = FALSE, ok144 = FALSE, ok192 = FALSE;

        PROBE_BEGIN("p19.user.geom.adjust_dpi_96");
            if (!AdjustWindowRectExForDpi_) { _ret = P19_MISSING; }
            else {
                ok96 = AdjustWindowRectExForDpi_(&r96, WS_OVERLAPPEDWINDOW, FALSE, 0, 96);
                _ret = (ok96 && r96.left < 0 && r96.top < 0 && (r96.right - r96.left) > 100 && (r96.bottom - r96.top) > 100) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.user.geom.adjust_dpi_144");
            if (!AdjustWindowRectExForDpi_) { _ret = P19_MISSING; }
            else {
                ok144 = AdjustWindowRectExForDpi_(&r144, WS_OVERLAPPEDWINDOW, FALSE, 0, 144);
                _ret = (ok144 && (r144.bottom - r144.top) >= (r96.bottom - r96.top)) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.user.geom.adjust_dpi_192");
            if (!AdjustWindowRectExForDpi_) { _ret = P19_MISSING; }
            else {
                ok192 = AdjustWindowRectExForDpi_(&r192, WS_OVERLAPPEDWINDOW, FALSE, 0, 192);
                _ret = (ok192 && (r192.bottom - r192.top) >= (r144.bottom - r144.top)) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.user.geom.adjust_dpi_popup");
            if (!AdjustWindowRectExForDpi_) { _ret = P19_MISSING; }
            else {
                RECT rp = { 0, 0, 100, 100 };
                BOOL ok = AdjustWindowRectExForDpi_(&rp, WS_POPUP, FALSE, 0, 192);
                _ret = (ok && rp.left == 0 && rp.top == 0 && rp.right == 100 && rp.bottom == 100) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.user.geom.adjust_dpi_zero");
            if (!AdjustWindowRectExForDpi_) { _ret = P19_MISSING; }
            else {
                RECT rz = { 0, 0, 100, 100 };
                _ret = AdjustWindowRectExForDpi_(&rz, WS_OVERLAPPEDWINDOW, FALSE, 0, 0) ? 1u : 0u;
            }
        PROBE_END();

        HWND hPar = p19_mk_win(0, WS_POPUP, 0, 0, 120, 120, NULL);
        HWND hC1  = hPar ? p19_mk_win(0, WS_CHILD | WS_VISIBLE, 0, 0, 40, 40, hPar) : NULL;
        HWND hC2  = hPar ? p19_mk_win(0, WS_CHILD, 50, 0, 40, 40, hPar) : NULL; /* invisible */
        HWND hC3  = hPar ? p19_mk_win(0, WS_CHILD | WS_VISIBLE | WS_DISABLED, 0, 50, 40, 40, hPar) : NULL;
        HWND hGC  = hC1 ? p19_mk_win(0, WS_CHILD | WS_VISIBLE, 2, 2, 10, 10, hC1) : NULL;
        HWND hOwn = hPar ? p19_mk_win(0, WS_POPUP, 0, 0, 20, 20, hPar) : NULL;

        PROBE_BEGIN("p19.user.geom.enum_child_all");
            P19_ENUM_CTX ctx = { 0, 0 };
            BOOL ok = hPar ? EnumChildWindows(hPar, p19_enum_child_cb, (LPARAM)(uintptr_t)&ctx) : FALSE;
            _ret = (ok && ctx.count == 4) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "cnt=%d", ctx.count);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p19.user.geom.enum_child_early_stop");
            P19_ENUM_CTX ctx = { 0, 2 };
            BOOL ok = hPar ? EnumChildWindows(hPar, p19_enum_child_cb, (LPARAM)(uintptr_t)&ctx) : TRUE;
            _ret = (!ok && ctx.count == 2) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "cnt=%d", ctx.count);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p19.user.geom.child_pt_basic");
            POINT pt = { 20, 20 };
            HWND hit = hPar ? ChildWindowFromPointEx(hPar, pt, CWP_ALL) : NULL;
            _ret = (hit == hC1) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p19.user.geom.child_pt_skip_invis");
            POINT pt = { 60, 10 };
            HWND hAll  = hPar ? ChildWindowFromPointEx(hPar, pt, CWP_ALL) : NULL;
            HWND hSkip = hPar ? ChildWindowFromPointEx(hPar, pt, CWP_SKIPINVISIBLE) : NULL;
            _ret = (hAll == hC2 && hSkip == hPar) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "all=%d skip=%d", hAll == hC2, hSkip == hPar);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p19.user.geom.child_pt_skip_disabled");
            POINT pt = { 10, 60 };
            HWND hAll  = hPar ? ChildWindowFromPointEx(hPar, pt, CWP_ALL) : NULL;
            HWND hSkip = hPar ? ChildWindowFromPointEx(hPar, pt, CWP_SKIPDISABLED) : NULL;
            _ret = (hAll == hC3 && hSkip == hPar) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "all=%d skip=%d", hAll == hC3, hSkip == hPar);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p19.user.geom.get_ancestor");
            HWND aPar  = hGC ? GetAncestor(hGC, GA_PARENT) : NULL;
            HWND aRoot = hGC ? GetAncestor(hGC, GA_ROOT) : NULL;
            HWND aRO   = hGC ? GetAncestor(hGC, GA_ROOTOWNER) : NULL;
            HWND oRO   = hOwn ? GetAncestor(hOwn, GA_ROOTOWNER) : NULL;
            _ret = (aPar == hC1 && aRoot == hPar && aRO == hPar && oRO == hPar) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "p=%d r=%d ro=%d oro=%d",
                     aPar == hC1, aRoot == hPar, aRO == hPar, oRO == hPar);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p19.user.geom.window_rgn_roundtrip");
            HRGN rSet = CreateRectRgn(5, 10, 55, 70);
            int sr = hPar ? SetWindowRgn(hPar, rSet, FALSE) : 0;
            if (!sr && rSet) DeleteObject(rSet);
            RECT box; memset(&box, 0, sizeof(box));
            int br = hPar ? GetWindowRgnBox(hPar, &box) : ERROR;
            HRGN rOut = CreateRectRgn(0, 0, 1, 1);
            int gr = hPar ? GetWindowRgn(hPar, rOut) : ERROR;
            if (rOut) DeleteObject(rOut);
            int clr = hPar ? SetWindowRgn(hPar, NULL, FALSE) : 0;
            RECT box2; memset(&box2, 0, sizeof(box2));
            int br2 = hPar ? GetWindowRgnBox(hPar, &box2) : -1;
            int ok = (sr != 0 && br == SIMPLEREGION && gr == SIMPLEREGION &&
                      box.left == 5 && box.top == 10 && box.right == 55 && box.bottom == 70 &&
                      clr != 0 && br2 == ERROR);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "br=%d gr=%d br2=%d", br, gr, br2);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hOwn) DestroyWindow(hOwn);
        if (hPar) DestroyWindow(hPar);
    }
}

/* ================================================================== 2. p19.gdi.* */

typedef struct {
    HDC     dc;
    HBITMAP bm;
    HGDIOBJ old;
    DWORD  *px;
    int     w, h;
} P19_DIB;

static int p19_dib_create(P19_DIB *d, int w, int h)
{
    memset(d, 0, sizeof(*d));
    d->w = w; d->h = h;
    d->dc = CreateCompatibleDC(NULL);
    if (!d->dc) return 0;
    BITMAPINFO bmi; memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = w;
    bmi.bmiHeader.biHeight = -h; /* top-down */
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    d->bm = CreateDIBSection(d->dc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (!d->bm || !bits) { DeleteDC(d->dc); d->dc = NULL; return 0; }
    d->old = SelectObject(d->dc, d->bm);
    d->px = (DWORD *)bits;
    memset(d->px, 0, (size_t)w * (size_t)h * 4);
    return 1;
}

static void p19_dib_fill(P19_DIB *d, DWORD bgra)
{
    for (int i = 0; i < d->w * d->h; i++) d->px[i] = bgra;
}

static void p19_dib_free(P19_DIB *d)
{
    if (d->dc && d->old) SelectObject(d->dc, d->old);
    if (d->bm) DeleteObject(d->bm);
    if (d->dc) DeleteDC(d->dc);
    memset(d, 0, sizeof(*d));
}

typedef struct {
    DWORD count;
    DWORD first_type;
    DWORD last_type;
    DWORD stop_at;
} P19_EMF_ENUM;

static int CALLBACK p19_emf_cb(HDC hdc, HANDLETABLE *ht, const ENHMETARECORD *rec, int nObj, LPARAM lp)
{
    P19_EMF_ENUM *c = (P19_EMF_ENUM *)(uintptr_t)lp;
    (void)hdc; (void)ht; (void)nObj;
    if (c->count == 0) c->first_type = rec->iType;
    c->last_type = rec->iType;
    c->count++;
    if (c->stop_at > 0 && c->count >= c->stop_at) return 0;
    return 1;
}

static void probe_p19_gdi(void)
{
    P19_FN("gdi32.dll", BOOL, GdiAlphaBlend, (HDC, int, int, int, int, HDC, int, int, int, int, BLENDFUNCTION));
    P19_FN("gdi32.dll", BOOL, GdiTransparentBlt, (HDC, int, int, int, int, HDC, int, int, int, int, UINT));
    P19_FN("gdi32.dll", BOOL, GdiGradientFill, (HDC, PTRIVERTEX, ULONG, PVOID, ULONG, ULONG));
    P19_FN("gdi32.dll", HANDLE, AddFontMemResourceEx, (PVOID, DWORD, PVOID, DWORD *));
    P19_FN("gdi32.dll", DWORD, GetFontUnicodeRanges, (HDC, LPGLYPHSET));

    P19_DIB src, dst;
    p19_dib_create(&src, 16, 16);
    p19_dib_create(&dst, 16, 16);

    /* 2A. GdiAlphaBlend (10 probes) */
    {
        BLENDFUNCTION bf;

        PROBE_BEGIN("p19.gdi.alpha.const_255");
            if (!GdiAlphaBlend_ || !src.dc || !dst.dc) { _ret = P19_MISSING; }
            else {
                p19_dib_fill(&dst, 0xFF000000u);
                p19_dib_fill(&src, 0x004080C0u); /* R=40 G=80 B=C0 */
                bf.BlendOp = AC_SRC_OVER; bf.BlendFlags = 0; bf.SourceConstantAlpha = 255; bf.AlphaFormat = 0;
                BOOL ok = GdiAlphaBlend_(dst.dc, 0, 0, 8, 8, src.dc, 0, 0, 8, 8, bf);
                DWORD px = dst.px[0] & 0x00FFFFFFu;
                _ret = (ok && px == 0x004080C0u) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "px=0x%06lx", (unsigned long)px);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.alpha.const_0");
            if (!GdiAlphaBlend_ || !src.dc || !dst.dc) { _ret = P19_MISSING; }
            else {
                p19_dib_fill(&dst, 0xFF123456u);
                p19_dib_fill(&src, 0xFFFFFFFFu);
                bf.BlendOp = AC_SRC_OVER; bf.BlendFlags = 0; bf.SourceConstantAlpha = 0; bf.AlphaFormat = 0;
                BOOL ok = GdiAlphaBlend_(dst.dc, 0, 0, 8, 8, src.dc, 0, 0, 8, 8, bf);
                DWORD px = dst.px[0] & 0x00FFFFFFu;
                _ret = (ok && px == 0x00123456u) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.alpha.const_128");
            if (!GdiAlphaBlend_ || !src.dc || !dst.dc) { _ret = P19_MISSING; }
            else {
                p19_dib_fill(&dst, 0xFF0000C8u); /* B=200 */
                p19_dib_fill(&src, 0xFF00C800u); /* G=200 */
                bf.BlendOp = AC_SRC_OVER; bf.BlendFlags = 0; bf.SourceConstantAlpha = 128; bf.AlphaFormat = 0;
                BOOL ok = GdiAlphaBlend_(dst.dc, 0, 0, 8, 8, src.dc, 0, 0, 8, 8, bf);
                unsigned b = dst.px[0] & 0xFFu, g = (dst.px[0] >> 8) & 0xFFu, r = (dst.px[0] >> 16) & 0xFFu;
                /* 200*128/255=100, 200*127/255=99..100 */
                _ret = (ok && r == 0 && g >= 99 && g <= 101 && b >= 99 && b <= 101) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "rgb=%u,%u,%u", r, g, b);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.alpha.per_pixel_premul");
            if (!GdiAlphaBlend_ || !src.dc || !dst.dc) { _ret = P19_MISSING; }
            else {
                p19_dib_fill(&dst, 0xFF0064C8u); /* R=0, G=100, B=200 */
                p19_dib_fill(&src, 0x80643200u); /* A=128, R=100, G=50, B=0 (premul) */
                bf.BlendOp = AC_SRC_OVER; bf.BlendFlags = 0; bf.SourceConstantAlpha = 255; bf.AlphaFormat = AC_SRC_ALPHA;
                BOOL ok = GdiAlphaBlend_(dst.dc, 0, 0, 8, 8, src.dc, 0, 0, 8, 8, bf);
                unsigned b = dst.px[0] & 0xFFu, g = (dst.px[0] >> 8) & 0xFFu, r = (dst.px[0] >> 16) & 0xFFu;
                /* R=100, G=50+100*127/255=99..100, B=0+200*127/255=99..100 */
                _ret = (ok && r == 100 && g >= 99 && g <= 101 && b >= 99 && b <= 101) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "rgb=%u,%u,%u", r, g, b);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.alpha.per_pixel_and_sca");
            if (!GdiAlphaBlend_ || !src.dc || !dst.dc) { _ret = P19_MISSING; }
            else {
                p19_dib_fill(&dst, 0xFF000000u);
                p19_dib_fill(&src, 0xFFC86400u); /* A=255, R=200, G=100, B=0 */
                bf.BlendOp = AC_SRC_OVER; bf.BlendFlags = 0; bf.SourceConstantAlpha = 128; bf.AlphaFormat = AC_SRC_ALPHA;
                BOOL ok = GdiAlphaBlend_(dst.dc, 0, 0, 8, 8, src.dc, 0, 0, 8, 8, bf);
                unsigned g = (dst.px[0] >> 8) & 0xFFu, r = (dst.px[0] >> 16) & 0xFFu;
                _ret = (ok && r >= 99 && r <= 101 && g >= 49 && g <= 51) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "rg=%u,%u", r, g);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.alpha.stretch_2x");
            if (!GdiAlphaBlend_ || !src.dc || !dst.dc) { _ret = P19_MISSING; }
            else {
                p19_dib_fill(&dst, 0xFF000000u);
                p19_dib_fill(&src, 0xFF000000u);
                for (int y = 0; y < 4; y++)
                    for (int x = 0; x < 4; x++)
                        src.px[y * 16 + x] = (x < 2) ? 0xFFFF0000u : 0xFF00FF00u;
                bf.BlendOp = AC_SRC_OVER; bf.BlendFlags = 0; bf.SourceConstantAlpha = 255; bf.AlphaFormat = 0;
                BOOL ok = GdiAlphaBlend_(dst.dc, 0, 0, 8, 8, src.dc, 0, 0, 4, 4, bf);
                DWORD pL = dst.px[0] & 0x00FFFFFFu;
                DWORD pR = dst.px[7] & 0x00FFFFFFu;
                _ret = (ok && pL == 0x00FF0000u && pR == 0x0000FF00u) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.alpha.bad_blendop");
            if (!GdiAlphaBlend_ || !src.dc || !dst.dc) { _ret = P19_MISSING; }
            else {
                bf.BlendOp = 99; bf.BlendFlags = 0; bf.SourceConstantAlpha = 255; bf.AlphaFormat = 0;
                _ret = GdiAlphaBlend_(dst.dc, 0, 0, 4, 4, src.dc, 0, 0, 4, 4, bf) ? 1u : 0u;
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.alpha.bad_blendflags");
            if (!GdiAlphaBlend_ || !src.dc || !dst.dc) { _ret = P19_MISSING; }
            else {
                bf.BlendOp = AC_SRC_OVER; bf.BlendFlags = 1; bf.SourceConstantAlpha = 255; bf.AlphaFormat = 0;
                _ret = GdiAlphaBlend_(dst.dc, 0, 0, 4, 4, src.dc, 0, 0, 4, 4, bf) ? 1u : 0u;
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.alpha.oob_src");
            if (!GdiAlphaBlend_ || !src.dc || !dst.dc) { _ret = P19_MISSING; }
            else {
                bf.BlendOp = AC_SRC_OVER; bf.BlendFlags = 0; bf.SourceConstantAlpha = 255; bf.AlphaFormat = 0;
                _ret = GdiAlphaBlend_(dst.dc, 0, 0, 4, 4, src.dc, -1, 0, 4, 4, bf) ? 1u : 0u;
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.alpha.neg_wh");
            if (!GdiAlphaBlend_ || !src.dc || !dst.dc) { _ret = P19_MISSING; }
            else {
                bf.BlendOp = AC_SRC_OVER; bf.BlendFlags = 0; bf.SourceConstantAlpha = 255; bf.AlphaFormat = 0;
                _ret = GdiAlphaBlend_(dst.dc, 0, 0, -4, 4, src.dc, 0, 0, 4, 4, bf) ? 1u : 0u;
            }
        PROBE_END();
    }

    /* 2B. GdiTransparentBlt & GdiGradientFill (10 probes) */
    {
        PROBE_BEGIN("p19.gdi.trans.basic_skip");
            if (!GdiTransparentBlt_ || !src.dc || !dst.dc) { _ret = P19_MISSING; }
            else {
                p19_dib_fill(&dst, 0xFF008000u); /* green */
                p19_dib_fill(&src, 0xFF0A141Eu); /* R=10 G=20 B=30 */
                src.px[0] = 0xFFFF00FFu;         /* magenta colorkey */
                BOOL ok = GdiTransparentBlt_(dst.dc, 0, 0, 8, 8, src.dc, 0, 0, 8, 8, RGB(255, 0, 255));
                DWORD p0 = dst.px[0] & 0x00FFFFFFu;
                DWORD p1 = dst.px[1] & 0x00FFFFFFu;
                _ret = (ok && p0 == 0x00008000u && p1 == 0x000A141Eu) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "p0=0x%06lx p1=0x%06lx", (unsigned long)p0, (unsigned long)p1);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.trans.stretch");
            if (!GdiTransparentBlt_ || !src.dc || !dst.dc) { _ret = P19_MISSING; }
            else {
                p19_dib_fill(&dst, 0xFF0000C8u); /* blue */
                for (int y = 0; y < 4; y++)
                    for (int x = 0; x < 4; x++)
                        src.px[y * 16 + x] = (x < 2) ? 0xFFFF00FFu : 0xFFC80000u;
                BOOL ok = GdiTransparentBlt_(dst.dc, 0, 0, 8, 8, src.dc, 0, 0, 4, 4, RGB(255, 0, 255));
                DWORD pL = dst.px[0] & 0x00FFFFFFu;
                DWORD pR = dst.px[7] & 0x00FFFFFFu;
                _ret = (ok && pL == 0x000000C8u && pR == 0x00C80000u) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.trans.neg_size");
            if (!GdiTransparentBlt_ || !src.dc || !dst.dc) { _ret = P19_MISSING; }
            else { _ret = GdiTransparentBlt_(dst.dc, 0, 0, 4, 4, src.dc, 0, 0, -4, 4, 0) ? 1u : 0u; }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.trans.null_dc");
            if (!GdiTransparentBlt_ || !src.dc) { _ret = P19_MISSING; }
            else { _ret = GdiTransparentBlt_(NULL, 0, 0, 4, 4, src.dc, 0, 0, 4, 4, 0) ? 1u : 0u; }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.grad.rect_h");
            if (!GdiGradientFill_ || !dst.dc) { _ret = P19_MISSING; }
            else {
                p19_dib_fill(&dst, 0);
                TRIVERTEX tv[2] = {
                    { 0, 0, 0xFF00u, 0, 0, 0xFF00u },
                    { 16, 4, 0, 0, 0xFF00u, 0xFF00u }
                };
                GRADIENT_RECT gr = { 0, 1 };
                BOOL ok = GdiGradientFill_(dst.dc, tv, 2, &gr, 1, GRADIENT_FILL_RECT_H);
                unsigned rL = (dst.px[0] >> 16) & 0xFFu, bL = dst.px[0] & 0xFFu;
                unsigned rR = (dst.px[15] >> 16) & 0xFFu, bR = dst.px[15] & 0xFFu;
                unsigned rM = (dst.px[8] >> 16) & 0xFFu, bM = dst.px[8] & 0xFFu;
                _ret = (ok && rL >= 230 && bL <= 25 && bR >= 230 && rR <= 25 && rM > 80 && bM > 80) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.grad.rect_v");
            if (!GdiGradientFill_ || !dst.dc) { _ret = P19_MISSING; }
            else {
                p19_dib_fill(&dst, 0);
                TRIVERTEX tv[2] = {
                    { 0, 0, 0, 0xFF00u, 0, 0xFF00u },
                    { 4, 16, 0, 0, 0xFF00u, 0xFF00u }
                };
                GRADIENT_RECT gr = { 0, 1 };
                BOOL ok = GdiGradientFill_(dst.dc, tv, 2, &gr, 1, GRADIENT_FILL_RECT_V);
                unsigned gT = (dst.px[0] >> 8) & 0xFFu, bT = dst.px[0] & 0xFFu;
                unsigned gB = (dst.px[15 * 16] >> 8) & 0xFFu, bB = dst.px[15 * 16] & 0xFFu;
                _ret = (ok && gT >= 230 && bT <= 25 && bB >= 230 && gB <= 25) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.grad.triangle");
            if (!GdiGradientFill_ || !dst.dc) { _ret = P19_MISSING; }
            else {
                p19_dib_fill(&dst, 0);
                TRIVERTEX tv[3] = {
                    { 0, 0, 0xFF00u, 0, 0, 0xFF00u },
                    { 15, 0, 0, 0xFF00u, 0, 0xFF00u },
                    { 0, 15, 0, 0, 0xFF00u, 0xFF00u }
                };
                GRADIENT_TRIANGLE gt = { 0, 1, 2 };
                BOOL ok = GdiGradientFill_(dst.dc, tv, 3, &gt, 1, GRADIENT_FILL_TRIANGLE);
                DWORD mid = dst.px[3 * 16 + 3] & 0x00FFFFFFu;
                DWORD out = dst.px[14 * 16 + 14] & 0x00FFFFFFu;
                _ret = (ok && mid != 0 && out == 0) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.grad.bad_mode");
            if (!GdiGradientFill_ || !dst.dc) { _ret = P19_MISSING; }
            else {
                TRIVERTEX tv[2] = { {0,0,0,0,0,0}, {4,4,0,0,0,0} };
                GRADIENT_RECT gr = { 0, 1 };
                _ret = GdiGradientFill_(dst.dc, tv, 2, &gr, 1, 99) ? 1u : 0u;
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.grad.bad_vertex_idx");
            if (!GdiGradientFill_ || !dst.dc) { _ret = P19_MISSING; }
            else {
                TRIVERTEX tv[2] = { {0,0,0,0,0,0}, {4,4,0,0,0,0} };
                GRADIENT_RECT gr = { 0, 5 };
                _ret = GdiGradientFill_(dst.dc, tv, 2, &gr, 1, GRADIENT_FILL_RECT_H) ? 1u : 0u;
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.grad.null_mesh");
            if (!GdiGradientFill_ || !dst.dc) { _ret = P19_MISSING; }
            else {
                TRIVERTEX tv[2] = { {0,0,0,0,0,0}, {4,4,0,0,0,0} };
                _ret = GdiGradientFill_(dst.dc, tv, 2, NULL, 1, GRADIENT_FILL_RECT_H) ? 1u : 0u;
            }
        PROBE_END();
    }

    p19_dib_free(&src);
    p19_dib_free(&dst);

    /* 2C. Enhanced Metafiles (11 probes) */
    {
        P19_DIB edib;
        p19_dib_create(&edib, 32, 32);
        HENHMETAFILE hemf = NULL;
        ENHMETAHEADER hdr; memset(&hdr, 0, sizeof(hdr));

        PROBE_BEGIN("p19.gdi.emf.create_close");
            HDC mdc = CreateEnhMetaFileW(edib.dc, NULL, NULL, L"P19App\0P19Desc\0");
            if (mdc) {
                HBRUSH brR = CreateSolidBrush(RGB(220, 30, 40));
                HBRUSH brB = CreateSolidBrush(RGB(20, 40, 200));
                SelectObject(mdc, GetStockObject(NULL_PEN));
                SelectObject(mdc, brR);
                Rectangle(mdc, 0, 0, 33, 33);
                SelectObject(mdc, brB);
                Rectangle(mdc, 8, 8, 25, 25);
                SetBkMode(mdc, TRANSPARENT);
                TextOutW(mdc, 1, 1, L"A", 1);
                DeleteObject(brR);
                DeleteObject(brB);
                hemf = CloseEnhMetaFile(mdc);
            }
            _ret = hemf ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p19.gdi.emf.header");
            if (!hemf) { _ret = P19_MISSING; }
            else {
                UINT cb = GetEnhMetaFileHeader(hemf, sizeof(hdr), &hdr);
                _ret = (cb == sizeof(hdr) && hdr.iType == EMR_HEADER &&
                        hdr.dSignature == ENHMETA_SIGNATURE && hdr.nRecords > 2 && hdr.nBytes >= sizeof(hdr)) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "sig=0x%lx rec_gt2=%d", (unsigned long)hdr.dSignature, hdr.nRecords > 2);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.emf.header_size_query");
            if (!hemf) { _ret = P19_MISSING; }
            else {
                UINT cb = GetEnhMetaFileHeader(hemf, 0, NULL);
                _ret = (cb >= sizeof(ENHMETAHEADER)) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.emf.description");
            if (!hemf) { _ret = P19_MISSING; }
            else {
                WCHAR dbuf[64]; memset(dbuf, 0, sizeof(dbuf));
                UINT n = GetEnhMetaFileDescriptionW(hemf, (UINT)P19_N(dbuf), dbuf);
                int ok = (n > 7 && wcscmp(dbuf, L"P19App") == 0 && wcscmp(dbuf + 7, L"P19Desc") == 0);
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.emf.play_pixel_match");
            if (!hemf || !edib.dc) { _ret = P19_MISSING; }
            else {
                p19_dib_fill(&edib, 0);
                RECT rc = { 0, 0, 32, 32 };
                BOOL ok = PlayEnhMetaFile(edib.dc, hemf, &rc);
                DWORD pCorner = edib.px[28 * 32 + 28] & 0x00FFFFFFu; /* BGRA: R=220 G=30 B=40 -> 0xDC1E28 */
                DWORD pCenter = edib.px[16 * 32 + 16] & 0x00FFFFFFu; /* BGRA: R=20 G=40 B=200 -> 0x1428C8 */
                _ret = (ok && pCorner == 0x00DC1E28u && pCenter == 0x001428C8u) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "c=0x%06lx m=0x%06lx", (unsigned long)pCorner, (unsigned long)pCenter);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        UINT emf_cb = 0;
        PROBE_BEGIN("p19.gdi.emf.get_bits_size");
            if (!hemf) { _ret = P19_MISSING; }
            else {
                emf_cb = GetEnhMetaFileBits(hemf, 0, NULL);
                _ret = (emf_cb > 0 && emf_cb == hdr.nBytes) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.emf.bits_roundtrip");
            if (!hemf || !emf_cb || !edib.dc) { _ret = P19_MISSING; }
            else {
                BYTE *bits = (BYTE *)malloc(emf_cb);
                int ok = 0;
                if (bits && GetEnhMetaFileBits(hemf, emf_cb, bits) == emf_cb) {
                    HENHMETAFILE h2 = SetEnhMetaFileBits(emf_cb, bits);
                    if (h2) {
                        p19_dib_fill(&edib, 0);
                        RECT rc = { 0, 0, 32, 32 };
                        BOOL pl = PlayEnhMetaFile(edib.dc, h2, &rc);
                        DWORD pCorner = edib.px[28 * 32 + 28] & 0x00FFFFFFu;
                        DWORD pCenter = edib.px[16 * 32 + 16] & 0x00FFFFFFu;
                        ok = (pl && pCorner == 0x00DC1E28u && pCenter == 0x001428C8u);
                        DeleteEnhMetaFile(h2);
                    }
                }
                free(bits);
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.emf.set_bits_invalid");
            BYTE junk[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
            HENHMETAFILE hbad = SetEnhMetaFileBits(sizeof(junk), junk);
            _ret = hbad ? 1u : 0u;
            if (hbad) DeleteEnhMetaFile(hbad);
        PROBE_END();

        PROBE_BEGIN("p19.gdi.emf.enum_all");
            if (!hemf || !edib.dc) { _ret = P19_MISSING; }
            else {
                P19_EMF_ENUM ec; memset(&ec, 0, sizeof(ec));
                RECT rc = { 0, 0, 32, 32 };
                BOOL ok = EnumEnhMetaFile(edib.dc, hemf, p19_emf_cb, &ec, &rc);
                _ret = (ok && ec.count == hdr.nRecords && ec.first_type == EMR_HEADER && ec.last_type == EMR_EOF) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "first=%lu last=%lu eq=%d",
                         (unsigned long)ec.first_type, (unsigned long)ec.last_type, ec.count == hdr.nRecords);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.emf.enum_early_stop");
            if (!hemf || !edib.dc) { _ret = P19_MISSING; }
            else {
                P19_EMF_ENUM ec; memset(&ec, 0, sizeof(ec));
                ec.stop_at = 2;
                RECT rc = { 0, 0, 32, 32 };
                BOOL ok = EnumEnhMetaFile(edib.dc, hemf, p19_emf_cb, &ec, &rc);
                _ret = (!ok && ec.count == 2) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "cnt=%lu", (unsigned long)ec.count);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        P19_IS("p19.gdi.emf.delete_bad", DeleteEnhMetaFile((HENHMETAFILE)g_bogus_h));

        if (hemf) DeleteEnhMetaFile(hemf);
        p19_dib_free(&edib);
    }

    /* 2D. Text & Font Glyphs / Layout (19 probes) */
    {
        HDC dc = CreateCompatibleDC(NULL);
        HFONT hf = CreateFontW(-24, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                               DEFAULT_CHARSET, OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS,
                               DEFAULT_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Arial");
        HGDIOBJ oldF = (dc && hf) ? SelectObject(dc, hf) : NULL;

        int h_single = 0;
        PROBE_BEGIN("p19.gdi.text.draw_calcrect");
            RECT rc = { 0, 0, 0, 0 };
            h_single = dc ? DrawTextExW(dc, L"Hello", 5, &rc, DT_CALCRECT | DT_SINGLELINE, NULL) : 0;
            _ret = (h_single > 0 && rc.right > 0 && rc.bottom == h_single) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p19.gdi.text.draw_wordbreak");
            RECT rc = { 0, 0, 40, 0 };
            int hw = dc ? DrawTextExW(dc, L"Alpha Beta Gamma Delta", 22, &rc, DT_CALCRECT | DT_WORDBREAK, NULL) : 0;
            _ret = (hw > h_single && h_single > 0) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p19.gdi.text.draw_end_ellipsis");
            WCHAR sbuf[64];
            wcscpy(sbuf, L"VeryLongIdentifierStringForEllipsis");
            RECT rc = { 0, 0, 35, 30 };
            int hr = dc ? DrawTextExW(dc, sbuf, -1, &rc, DT_SINGLELINE | DT_END_ELLIPSIS | DT_MODIFYSTRING, NULL) : 0;
            size_t sl = wcslen(sbuf);
            int has_dots = (sl >= 3 && wcscmp(sbuf + sl - 3, L"...") == 0);
            _ret = (hr > 0 && has_dots) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p19.gdi.text.draw_noprefix_vs_prefix");
            RECT r1 = { 0, 0, 0, 0 }, r2 = { 0, 0, 0, 0 };
            if (dc) {
                DrawTextExW(dc, L"&File", 5, &r1, DT_CALCRECT | DT_SINGLELINE, NULL);
                DrawTextExW(dc, L"&File", 5, &r2, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX, NULL);
            }
            _ret = (r2.right > r1.right && r1.right > 0) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p19.gdi.text.draw_empty");
            RECT rc = { 0, 0, 100, 100 };
            int r = dc ? DrawTextExW(dc, L"", 0, &rc, DT_CALCRECT, NULL) : 0;
            _ret = (r > 0) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p19.gdi.text.draw_bad_dtp");
            RECT rc = { 0, 0, 100, 100 };
            DRAWTEXTPARAMS dtp; memset(&dtp, 0, sizeof(dtp));
            dtp.cbSize = 4;
            _ret = (uint32_t)(dc ? DrawTextExW(dc, L"Hi", 2, &rc, DT_CALCRECT, &dtp) : 0);
        PROBE_END();

        MAT2 mat; memset(&mat, 0, sizeof(mat));
        mat.eM11.value = 1; mat.eM22.value = 1;

        PROBE_BEGIN("p19.gdi.glyph.metrics");
            GLYPHMETRICS gm; memset(&gm, 0, sizeof(gm));
            DWORD cb = dc ? GetGlyphOutlineW(dc, L'A', GGO_METRICS, &gm, 0, NULL, &mat) : GDI_ERROR;
            _ret = (cb != GDI_ERROR && gm.gmBlackBoxX > 0 && gm.gmBlackBoxY > 0 && gm.gmCellIncX > 0) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p19.gdi.glyph.native");
            GLYPHMETRICS gm; memset(&gm, 0, sizeof(gm));
            DWORD cb = dc ? GetGlyphOutlineW(dc, L'O', GGO_NATIVE, &gm, 0, NULL, &mat) : GDI_ERROR;
            int ok = 0;
            if (cb != GDI_ERROR && cb >= sizeof(TTPOLYGONHEADER)) {
                BYTE *gb = (BYTE *)malloc(cb);
                if (gb) {
                    DWORD cb2 = GetGlyphOutlineW(dc, L'O', GGO_NATIVE, &gm, cb, gb, &mat);
                    TTPOLYGONHEADER hdr;
                    memcpy(&hdr, gb, sizeof(hdr));
                    ok = (cb2 == cb && hdr.dwType == TT_POLYGON_TYPE && hdr.cb <= cb);
                    free(gb);
                }
            }
            _ret = ok ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p19.gdi.glyph.gray8_bitmap");
            GLYPHMETRICS gm; memset(&gm, 0, sizeof(gm));
            DWORD cb = dc ? GetGlyphOutlineW(dc, L'A', GGO_GRAY8_BITMAP, &gm, 0, NULL, &mat) : GDI_ERROR;
            int ok = 0;
            if (cb != GDI_ERROR && cb > 0) {
                BYTE *gb = (BYTE *)malloc(cb);
                if (gb) {
                    DWORD cb2 = GetGlyphOutlineW(dc, L'A', GGO_GRAY8_BITMAP, &gm, cb, gb, &mat);
                    int all_le64 = 1, has_nz = 0;
                    for (DWORD i = 0; i < cb2; i++) {
                        if (gb[i] > 64) all_le64 = 0;
                        if (gb[i] > 0) has_nz = 1;
                    }
                    ok = (cb2 == cb && all_le64 && has_nz);
                    free(gb);
                }
            }
            _ret = ok ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p19.gdi.glyph.space_empty");
            GLYPHMETRICS gm; memset(&gm, 0, sizeof(gm));
            DWORD cb = dc ? GetGlyphOutlineW(dc, L' ', GGO_GRAY8_BITMAP, &gm, 0, NULL, &mat) : GDI_ERROR;
            _ret = (cb == 0 && gm.gmCellIncX > 0) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p19.gdi.glyph.bad_dc");
            GLYPHMETRICS gm; memset(&gm, 0, sizeof(gm));
            DWORD cb = GetGlyphOutlineW(NULL, L'A', GGO_METRICS, &gm, 0, NULL, &mat);
            _ret = (cb == GDI_ERROR) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p19.gdi.font.unicode_ranges");
            if (!GetFontUnicodeRanges_ || !dc) { _ret = P19_MISSING; }
            else {
                DWORD cb = GetFontUnicodeRanges_(dc, NULL);
                int ok = 0;
                if (cb >= sizeof(GLYPHSET)) {
                    GLYPHSET *gs = (GLYPHSET *)malloc(cb);
                    if (gs) {
                        gs->cbThis = cb;
                        DWORD r = GetFontUnicodeRanges_(dc, gs);
                        int has_A = 0;
                        for (DWORD i = 0; i < gs->cRanges; i++) {
                            WCHAR lo = gs->ranges[i].wcLow;
                            if (L'A' >= lo && L'A' < lo + gs->ranges[i].cGlyphs) { has_A = 1; break; }
                        }
                        ok = (r == cb && gs->cRanges > 0 && gs->cGlyphsSupported > 0 && has_A);
                        free(gs);
                    }
                }
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.font.outline_metrics");
            UINT cb = dc ? GetOutlineTextMetricsW(dc, 0, NULL) : 0;
            int ok = 0;
            if (cb >= sizeof(OUTLINETEXTMETRICW)) {
                BYTE *ob = (BYTE *)malloc(cb);
                if (ob) {
                    UINT r = GetOutlineTextMetricsW(dc, cb, (OUTLINETEXTMETRICW *)ob);
                    OUTLINETEXTMETRICW *otm = (OUTLINETEXTMETRICW *)ob;
                    ok = (r == cb && otm->otmSize == cb && otm->otmEMSquare > 0 && otm->otmTextMetrics.tmHeight > 0);
                    free(ob);
                }
            }
            _ret = ok ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        ABC abc[26];
        memset(abc, 0, sizeof(abc));
        BOOL abc_ok = FALSE;
        PROBE_BEGIN("p19.gdi.font.char_abc_widths");
            abc_ok = dc ? GetCharABCWidthsW(dc, L'A', L'Z', abc) : FALSE;
            int sumA = abc[0].abcA + (int)abc[0].abcB + abc[0].abcC;
            _ret = (abc_ok && abc[0].abcB > 0 && sumA > 0) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        P19_OK("p19.gdi.font.char_abc_bad_range", dc && GetCharABCWidthsW(dc, L'Z', L'A', abc));

        PROBE_BEGIN("p19.gdi.font.char_width32");
            int w32[26]; memset(w32, 0, sizeof(w32));
            BOOL ok = dc ? GetCharWidth32W(dc, L'A', L'Z', w32) : FALSE;
            int sumA = abc[0].abcA + (int)abc[0].abcB + abc[0].abcC;
            _ret = (ok && w32[0] > 0 && (!abc_ok || w32[0] == sumA)) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        {
            int w32[2];
            P19_OK("p19.gdi.font.char_width32_bad_range", dc && GetCharWidth32W(dc, L'Z', L'A', w32));
        }

        PROBE_BEGIN("p19.gdi.font.add_mem_invalid_sfnt");
            if (!AddFontMemResourceEx_) { _ret = P19_MISSING; }
            else {
                BYTE bad_sfnt[32] = { 'N','O','T','_','S','F','N','T', 1,2,3,4 };
                DWORD cnt = 99;
                HANDLE hr = AddFontMemResourceEx_(bad_sfnt, sizeof(bad_sfnt), NULL, &cnt);
                _ret = (hr == NULL && cnt == 0) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "cnt=%lu", (unsigned long)cnt);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.gdi.font.add_mem_zero_len");
            if (!AddFontMemResourceEx_) { _ret = P19_MISSING; }
            else {
                BYTE b[4] = { 0 };
                DWORD cnt = 99;
                HANDLE hr = AddFontMemResourceEx_(b, 0, NULL, &cnt);
                _ret = (hr == NULL) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        if (oldF) SelectObject(dc, oldF);
        if (hf) DeleteObject(hf);
        if (dc) DeleteDC(dc);
    }
}

/* ================================================================== 3. p19.wic.* */

static const GUID p19_clsid_wic_fac = {0xcacaf262,0x9370,0x4615,{0xa1,0x3b,0x9f,0x55,0x39,0xda,0x4c,0x0a}};
static const GUID p19_iid_wic_fac   = {0xec5ec8a9,0xc395,0x4314,{0x9c,0x77,0x54,0xd7,0xa9,0x35,0xff,0x70}};

static const GUID p19_fmt_png  = {0x1b7cfaf4,0x713f,0x473c,{0xbb,0xcd,0x61,0x37,0x42,0x5f,0xae,0xaf}};
static const GUID p19_fmt_jpeg = {0x19e4a5aa,0x5662,0x4fc5,{0xa0,0xc0,0x17,0x58,0x02,0x8e,0x10,0x57}};
static const GUID p19_fmt_gif  = {0x1f8a5601,0x7d4d,0x4cbd,{0x9c,0x82,0x1b,0xc8,0xd4,0xee,0xb9,0xa5}};
static const GUID p19_fmt_tiff = {0x163bcc30,0xe2e9,0x4f0b,{0x96,0x1d,0xa3,0xe9,0xfd,0xb7,0x88,0xa3}};
static const GUID p19_fmt_ico  = {0xa3a860c4,0x338f,0x4c17,{0x91,0x9a,0xfb,0xa4,0xb5,0x62,0x8f,0x21}};

static const GUID p19_px_32bgra   = {0x6fddc324,0x4e03,0x4bfe,{0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x0f}};
static const GUID p19_px_32pbgra  = {0x6fddc324,0x4e03,0x4bfe,{0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x10}};
static const GUID p19_px_24rgb    = {0x6fddc324,0x4e03,0x4bfe,{0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x0d}};
static const GUID p19_px_24bgr    = {0x6fddc324,0x4e03,0x4bfe,{0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x0c}};
static const GUID p19_px_8gray    = {0x6fddc324,0x4e03,0x4bfe,{0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x08}};
static const GUID p19_px_128rgbaf = {0x6fddc324,0x4e03,0x4bfe,{0xb1,0x85,0x3d,0x77,0x76,0x8d,0xc9,0x19}};

typedef struct { INT X, Y, Width, Height; } P19_WIC_RECT;

static HRESULT p19_stm_seek0(void *stm, ULARGE_INTEGER *out_pos)
{
    LARGE_INTEGER z; z.QuadPart = 0;
    return P19_M(stm, 5, HRESULT, (void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *))(stm, z, 0 /* STREAM_SEEK_SET */, out_pos);
}

static ULONGLONG p19_stm_size(void *stm)
{
    LARGE_INTEGER z; z.QuadPart = 0;
    ULARGE_INTEGER cur; cur.QuadPart = 0;
    P19_M(stm, 5, HRESULT, (void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *))(stm, z, 2 /* STREAM_SEEK_END */, &cur);
    return cur.QuadPart;
}

static int p19_iabs(int x) { return x < 0 ? -x : x; }

static void p19_build_min_ico(BYTE *out, size_t *out_len)
{
    /* Minimal 16x16 32bpp ICO: 6 (ICONDIR) + 16 (ICONDIRENTRY) + 40 (BIH) + 1024 (XOR) + 64 (AND) = 1150 bytes */
    memset(out, 0, 1150);
    /* ICONDIR: reserved=0, type=1 (ICO), count=1 */
    out[2] = 1; out[4] = 1;
    /* ICONDIRENTRY: 16x16, 0 colors, 1 plane, 32 bpp, bytesInRes=1128, offset=22 */
    out[6] = 16; out[7] = 16; out[10] = 1; out[12] = 32;
    DWORD sz = 40 + 1024 + 64, off = 22;
    memcpy(out + 14, &sz, 4);
    memcpy(out + 18, &off, 4);
    /* BITMAPINFOHEADER at offset 22 (biHeight = 32 = 2*16 for XOR+AND) */
    BITMAPINFOHEADER bih; memset(&bih, 0, sizeof(bih));
    bih.biSize = 40; bih.biWidth = 16; bih.biHeight = 32;
    bih.biPlanes = 1; bih.biBitCount = 32; bih.biSizeImage = 1024;
    memcpy(out + 22, &bih, 40);
    /* Bottom-up 16x16 BGRA at offset 62: fill with B=0x11, G=0x22, R=0x33, A=0xFF */
    for (int i = 0; i < 16 * 16; i++) {
        out[62 + i * 4 + 0] = 0x11;
        out[62 + i * 4 + 1] = 0x22;
        out[62 + i * 4 + 2] = 0x33;
        out[62 + i * 4 + 3] = 0xFF;
    }
    *out_len = 1150;
}

static void probe_p19_wic(void *wic)
{
    P19_FN("ole32.dll", HRESULT, CreateStreamOnHGlobal, (HGLOBAL, BOOL, void **));
    P19_FN("ole32.dll", HRESULT, PropVariantClear, (P19_PROPVARIANT *));

    /* 8x8 32bppBGRA quadrant bitmap: TL red, TR green, BL blue, BR semi-white */
    BYTE quad8[8 * 8 * 4];
    for (int y = 0; y < 8; y++) {
        for (int x = 0; x < 8; x++) {
            BYTE *p = quad8 + (y * 8 + x) * 4;
            if (y < 4 && x < 4)      { p[0]=0;   p[1]=0;   p[2]=255; p[3]=255; }
            else if (y < 4 && x >= 4){ p[0]=0;   p[1]=255; p[2]=0;   p[3]=255; }
            else if (y >= 4 && x < 4){ p[0]=255; p[1]=0;   p[2]=0;   p[3]=255; }
            else                     { p[0]=200; p[1]=200; p[2]=200; p[3]=128; }
        }
    }
    void *bmQuad = NULL;
    if (wic) {
        P19_M(wic, 20, HRESULT, (void *, UINT, UINT, const GUID *, UINT, UINT, BYTE *, void **))
            (wic, 8, 8, &p19_px_32bgra, 8 * 4, sizeof(quad8), quad8, &bmQuad);
    }

    /* 3A. JPEG encode with ImageQuality property bag + decode roundtrip (3 probes) */
    {
        void *stmJpg = NULL;
        BYTE solid24[8 * 8 * 3];
        for (int i = 0; i < 64; i++) { solid24[i*3+0] = 40; solid24[i*3+1] = 180; solid24[i*3+2] = 220; } /* BGR */

        PROBE_BEGIN("p19.wic.jpeg.encode_quality");
            if (!wic || !CreateStreamOnHGlobal_) { _ret = P19_MISSING; }
            else {
                HRESULT hr = CreateStreamOnHGlobal_(NULL, TRUE, &stmJpg);
                void *enc = NULL, *fr = NULL, *bag = NULL;
                if (SUCCEEDED(hr)) hr = P19_M(wic, 8, HRESULT, (void *, const GUID *, const GUID *, void **))(wic, &p19_fmt_jpeg, NULL, &enc);
                if (SUCCEEDED(hr)) hr = P19_M(enc, 3, HRESULT, (void *, void *, UINT))(enc, stmJpg, 2 /* NoCache */);
                if (SUCCEEDED(hr)) hr = P19_M(enc, 10, HRESULT, (void *, void **, void **))(enc, &fr, &bag);
                if (SUCCEEDED(hr) && bag) {
                    P19_PROPBAG2 pb; memset(&pb, 0, sizeof(pb));
                    pb.pstrName = (WCHAR *)L"ImageQuality";
                    P19_PROPVARIANT v; memset(&v, 0, sizeof(v));
                    v.vt = 4 /* VT_R4 */; v.u.fltVal = 0.95f;
                    hr = P19_M(bag, 4, HRESULT, (void *, ULONG, P19_PROPBAG2 *, P19_PROPVARIANT *))(bag, 1, &pb, &v);
                }
                if (SUCCEEDED(hr)) hr = P19_M(fr, 3, HRESULT, (void *, void *))(fr, bag);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 4, HRESULT, (void *, UINT, UINT))(fr, 8, 8);
                GUID pf = p19_px_24bgr;
                if (SUCCEEDED(hr)) hr = P19_M(fr, 6, HRESULT, (void *, GUID *))(fr, &pf);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 10, HRESULT, (void *, UINT, UINT, UINT, BYTE *))(fr, 8, 8 * 3, sizeof(solid24), solid24);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 12, HRESULT, (void *))(fr);
                if (SUCCEEDED(hr)) hr = P19_M(enc, 11, HRESULT, (void *))(enc);
                ULONGLONG sz = stmJpg ? p19_stm_size(stmJpg) : 0;
                p19_release(bag); p19_release(fr); p19_release(enc);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "sz_gt0=%d", sz > 0 ? 1 : 0);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.jpeg.decode_roundtrip");
            if (!wic || !stmJpg) { _ret = P19_MISSING; }
            else {
                p19_stm_seek0(stmJpg, NULL);
                void *dec = NULL, *fr = NULL;
                GUID cf; memset(&cf, 0, sizeof(cf));
                UINT fc = 0, w = 0, h = 0;
                BYTE px[8 * 8 * 3]; memset(px, 0, sizeof(px));
                HRESULT hr = P19_M(wic, 4, HRESULT, (void *, void *, const GUID *, UINT, void **))(wic, stmJpg, NULL, 1, &dec);
                if (SUCCEEDED(hr)) P19_M(dec, 5, HRESULT, (void *, GUID *))(dec, &cf);
                if (SUCCEEDED(hr)) P19_M(dec, 12, HRESULT, (void *, UINT *))(dec, &fc);
                if (SUCCEEDED(hr)) hr = P19_M(dec, 13, HRESULT, (void *, UINT, void **))(dec, 0, &fr);
                if (SUCCEEDED(hr)) P19_M(fr, 3, HRESULT, (void *, UINT *, UINT *))(fr, &w, &h);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 7, HRESULT, (void *, const P19_WIC_RECT *, UINT, UINT, BYTE *))(fr, NULL, 8 * 3, sizeof(px), px);
                int near_ok = (p19_iabs((int)px[0] - 40) <= 10 && p19_iabs((int)px[1] - 180) <= 10 && p19_iabs((int)px[2] - 220) <= 10);
                p19_release(fr); p19_release(dec);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "cf=%d fc=%u wh=%ux%u px=%d", p19_guid_eq(&cf, &p19_fmt_jpeg), fc, w, h, near_ok);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();
        p19_release(stmJpg);

        PROBE_BEGIN("p19.wic.jpeg.quality_size_order");
            if (!wic || !CreateStreamOnHGlobal_) { _ret = P19_MISSING; }
            else {
                BYTE chk[16 * 16 * 3];
                for (int y = 0; y < 16; y++)
                    for (int x = 0; x < 16; x++) {
                        BYTE v = ((x ^ y) & 1) ? 240 : 15;
                        chk[(y*16+x)*3+0] = v; chk[(y*16+x)*3+1] = (BYTE)(255 - v); chk[(y*16+x)*3+2] = (BYTE)((x*17 + y*13) & 255);
                    }
                ULONGLONG szs[2] = { 0, 0 };
                FLOAT qs[2] = { 0.1f, 0.95f };
                HRESULT hr = S_OK;
                for (int k = 0; k < 2 && SUCCEEDED(hr); k++) {
                    void *s = NULL, *e = NULL, *f = NULL, *b = NULL;
                    hr = CreateStreamOnHGlobal_(NULL, TRUE, &s);
                    if (SUCCEEDED(hr)) hr = P19_M(wic, 8, HRESULT, (void *, const GUID *, const GUID *, void **))(wic, &p19_fmt_jpeg, NULL, &e);
                    if (SUCCEEDED(hr)) hr = P19_M(e, 3, HRESULT, (void *, void *, UINT))(e, s, 2);
                    if (SUCCEEDED(hr)) hr = P19_M(e, 10, HRESULT, (void *, void **, void **))(e, &f, &b);
                    if (SUCCEEDED(hr) && b) {
                        P19_PROPBAG2 pb; memset(&pb, 0, sizeof(pb)); pb.pstrName = (WCHAR *)L"ImageQuality";
                        P19_PROPVARIANT v; memset(&v, 0, sizeof(v)); v.vt = 4; v.u.fltVal = qs[k];
                        P19_M(b, 4, HRESULT, (void *, ULONG, P19_PROPBAG2 *, P19_PROPVARIANT *))(b, 1, &pb, &v);
                    }
                    if (SUCCEEDED(hr)) hr = P19_M(f, 3, HRESULT, (void *, void *))(f, b);
                    if (SUCCEEDED(hr)) hr = P19_M(f, 4, HRESULT, (void *, UINT, UINT))(f, 16, 16);
                    GUID pf = p19_px_24bgr;
                    if (SUCCEEDED(hr)) hr = P19_M(f, 6, HRESULT, (void *, GUID *))(f, &pf);
                    if (SUCCEEDED(hr)) hr = P19_M(f, 10, HRESULT, (void *, UINT, UINT, UINT, BYTE *))(f, 16, 16 * 3, sizeof(chk), chk);
                    if (SUCCEEDED(hr)) hr = P19_M(f, 12, HRESULT, (void *))(f);
                    if (SUCCEEDED(hr)) hr = P19_M(e, 11, HRESULT, (void *))(e);
                    if (s) szs[k] = p19_stm_size(s);
                    p19_release(b); p19_release(f); p19_release(e); p19_release(s);
                }
                _ret = (SUCCEEDED(hr) && szs[1] > szs[0] && szs[0] > 0) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();
    }

    /* 3B. GIF encode/decode roundtrip with palette (2 probes) */
    {
        void *stmGif = NULL;
        PROBE_BEGIN("p19.wic.gif.encode");
            if (!wic || !bmQuad || !CreateStreamOnHGlobal_) { _ret = P19_MISSING; }
            else {
                HRESULT hr = CreateStreamOnHGlobal_(NULL, TRUE, &stmGif);
                void *enc = NULL, *fr = NULL;
                if (SUCCEEDED(hr)) hr = P19_M(wic, 8, HRESULT, (void *, const GUID *, const GUID *, void **))(wic, &p19_fmt_gif, NULL, &enc);
                if (SUCCEEDED(hr)) hr = P19_M(enc, 3, HRESULT, (void *, void *, UINT))(enc, stmGif, 2);
                if (SUCCEEDED(hr)) hr = P19_M(enc, 10, HRESULT, (void *, void **, void **))(enc, &fr, NULL);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 3, HRESULT, (void *, void *))(fr, NULL);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 11, HRESULT, (void *, void *, P19_WIC_RECT *))(fr, bmQuad, NULL);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 12, HRESULT, (void *))(fr);
                if (SUCCEEDED(hr)) hr = P19_M(enc, 11, HRESULT, (void *))(enc);
                ULONGLONG sz = stmGif ? p19_stm_size(stmGif) : 0;
                p19_release(fr); p19_release(enc);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "sz_gt0=%d", sz > 0 ? 1 : 0);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.gif.decode_palette");
            if (!wic || !stmGif) { _ret = P19_MISSING; }
            else {
                p19_stm_seek0(stmGif, NULL);
                void *dec = NULL, *fr = NULL, *pal = NULL, *conv = NULL;
                GUID cf; memset(&cf, 0, sizeof(cf));
                UINT fc = 0, w = 0, h = 0, pcnt = 0;
                BYTE out[8 * 8 * 4]; memset(out, 0, sizeof(out));
                HRESULT hr = P19_M(wic, 4, HRESULT, (void *, void *, const GUID *, UINT, void **))(wic, stmGif, NULL, 1, &dec);
                if (SUCCEEDED(hr)) P19_M(dec, 5, HRESULT, (void *, GUID *))(dec, &cf);
                if (SUCCEEDED(hr)) P19_M(dec, 12, HRESULT, (void *, UINT *))(dec, &fc);
                if (SUCCEEDED(hr)) hr = P19_M(dec, 13, HRESULT, (void *, UINT, void **))(dec, 0, &fr);
                if (SUCCEEDED(hr)) P19_M(fr, 3, HRESULT, (void *, UINT *, UINT *))(fr, &w, &h);
                if (SUCCEEDED(hr) && SUCCEEDED(P19_M(wic, 9, HRESULT, (void *, void **))(wic, &pal))) {
                    if (SUCCEEDED(P19_M(fr, 6, HRESULT, (void *, void *))(fr, pal)))
                        P19_M(pal, 8, HRESULT, (void *, UINT *))(pal, &pcnt); /* IWICPalette::GetColorCount slot 8 */
                }
                if (SUCCEEDED(hr) && SUCCEEDED(P19_M(wic, 10, HRESULT, (void *, void **))(wic, &conv))) {
                    if (SUCCEEDED(P19_M(conv, 8, HRESULT, (void *, void *, const GUID *, UINT, void *, double, UINT))(conv, fr, &p19_px_32bgra, 0, NULL, 0.0, 0)))
                        P19_M(conv, 7, HRESULT, (void *, const P19_WIC_RECT *, UINT, UINT, BYTE *))(conv, NULL, 8 * 4, sizeof(out), out);
                }
                int tl_red = (out[2] >= 240 && out[1] <= 15 && out[0] <= 15);
                p19_release(conv); p19_release(pal); p19_release(fr); p19_release(dec);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "cf=%d fc=%u wh=%ux%u pal=%d red=%d",
                         p19_guid_eq(&cf, &p19_fmt_gif), fc, w, h, pcnt > 0, tl_red);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();
        p19_release(stmGif);
    }

    /* 3C. Multi-frame TIFF (2 frames) encode/decode roundtrip (5 probes) */
    {
        void *stmTif = NULL;
        BYTE f0px[4 * 4 * 4], f1px[6 * 6 * 4];
        for (int i = 0; i < 16; i++) { f0px[i*4+0]=0;   f0px[i*4+1]=0;   f0px[i*4+2]=255; f0px[i*4+3]=255; }
        for (int i = 0; i < 36; i++) { f1px[i*4+0]=255; f1px[i*4+1]=0;   f1px[i*4+2]=0;   f1px[i*4+3]=255; }

        PROBE_BEGIN("p19.wic.tiff.encode_2frames");
            if (!wic || !CreateStreamOnHGlobal_) { _ret = P19_MISSING; }
            else {
                HRESULT hr = CreateStreamOnHGlobal_(NULL, TRUE, &stmTif);
                void *enc = NULL, *fr0 = NULL, *fr1 = NULL;
                if (SUCCEEDED(hr)) hr = P19_M(wic, 8, HRESULT, (void *, const GUID *, const GUID *, void **))(wic, &p19_fmt_tiff, NULL, &enc);
                if (SUCCEEDED(hr)) hr = P19_M(enc, 3, HRESULT, (void *, void *, UINT))(enc, stmTif, 2);
                /* Frame 0: 4x4 red */
                if (SUCCEEDED(hr)) hr = P19_M(enc, 10, HRESULT, (void *, void **, void **))(enc, &fr0, NULL);
                if (SUCCEEDED(hr)) hr = P19_M(fr0, 3, HRESULT, (void *, void *))(fr0, NULL);
                if (SUCCEEDED(hr)) hr = P19_M(fr0, 4, HRESULT, (void *, UINT, UINT))(fr0, 4, 4);
                GUID pf = p19_px_32bgra;
                if (SUCCEEDED(hr)) hr = P19_M(fr0, 6, HRESULT, (void *, GUID *))(fr0, &pf);
                if (SUCCEEDED(hr)) hr = P19_M(fr0, 10, HRESULT, (void *, UINT, UINT, UINT, BYTE *))(fr0, 4, 16, sizeof(f0px), f0px);
                if (SUCCEEDED(hr)) hr = P19_M(fr0, 12, HRESULT, (void *))(fr0);
                /* Frame 1: 6x6 blue */
                if (SUCCEEDED(hr)) hr = P19_M(enc, 10, HRESULT, (void *, void **, void **))(enc, &fr1, NULL);
                if (SUCCEEDED(hr)) hr = P19_M(fr1, 3, HRESULT, (void *, void *))(fr1, NULL);
                if (SUCCEEDED(hr)) hr = P19_M(fr1, 4, HRESULT, (void *, UINT, UINT))(fr1, 6, 6);
                pf = p19_px_32bgra;
                if (SUCCEEDED(hr)) hr = P19_M(fr1, 6, HRESULT, (void *, GUID *))(fr1, &pf);
                if (SUCCEEDED(hr)) hr = P19_M(fr1, 10, HRESULT, (void *, UINT, UINT, UINT, BYTE *))(fr1, 6, 24, sizeof(f1px), f1px);
                if (SUCCEEDED(hr)) hr = P19_M(fr1, 12, HRESULT, (void *))(fr1);
                if (SUCCEEDED(hr)) hr = P19_M(enc, 11, HRESULT, (void *))(enc);
                p19_release(fr1); p19_release(fr0); p19_release(enc);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        void *decTif = NULL;
        PROBE_BEGIN("p19.wic.tiff.decode_frame_count");
            if (!wic || !stmTif) { _ret = P19_MISSING; }
            else {
                p19_stm_seek0(stmTif, NULL);
                GUID cf; memset(&cf, 0, sizeof(cf));
                UINT fc = 0;
                HRESULT hr = P19_M(wic, 4, HRESULT, (void *, void *, const GUID *, UINT, void **))(wic, stmTif, NULL, 1, &decTif);
                if (SUCCEEDED(hr)) P19_M(decTif, 5, HRESULT, (void *, GUID *))(decTif, &cf);
                if (SUCCEEDED(hr)) P19_M(decTif, 12, HRESULT, (void *, UINT *))(decTif, &fc);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "cf=%d fc=%u", p19_guid_eq(&cf, &p19_fmt_tiff), fc);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.tiff.decode_frame0");
            if (!decTif) { _ret = P19_MISSING; }
            else {
                void *fr = NULL; UINT w = 0, h = 0; BYTE out[4 * 4 * 4]; memset(out, 0, sizeof(out));
                HRESULT hr = P19_M(decTif, 13, HRESULT, (void *, UINT, void **))(decTif, 0, &fr);
                if (SUCCEEDED(hr)) P19_M(fr, 3, HRESULT, (void *, UINT *, UINT *))(fr, &w, &h);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 7, HRESULT, (void *, const P19_WIC_RECT *, UINT, UINT, BYTE *))(fr, NULL, 16, sizeof(out), out);
                p19_release(fr);
                _ret = (SUCCEEDED(hr) && w == 4 && h == 4 && out[0] == 0 && out[1] == 0 && out[2] == 255) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.tiff.decode_frame1");
            if (!decTif) { _ret = P19_MISSING; }
            else {
                void *fr = NULL; UINT w = 0, h = 0; BYTE out[6 * 6 * 4]; memset(out, 0, sizeof(out));
                HRESULT hr = P19_M(decTif, 13, HRESULT, (void *, UINT, void **))(decTif, 1, &fr);
                if (SUCCEEDED(hr)) P19_M(fr, 3, HRESULT, (void *, UINT *, UINT *))(fr, &w, &h);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 7, HRESULT, (void *, const P19_WIC_RECT *, UINT, UINT, BYTE *))(fr, NULL, 24, sizeof(out), out);
                p19_release(fr);
                _ret = (SUCCEEDED(hr) && w == 6 && h == 6 && out[0] == 255 && out[1] == 0 && out[2] == 0) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.tiff.decode_frame_oob");
            if (!decTif) { _ret = P19_MISSING; }
            else {
                void *fr = NULL;
                HRESULT hr = P19_M(decTif, 13, HRESULT, (void *, UINT, void **))(decTif, 2, &fr);
                p19_release(fr);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        p19_release(decTif);
        p19_release(stmTif);
    }

    /* 3D. Minimal 16x16 ICO decode + error checks (6 probes) */
    {
        BYTE icoBuf[1200]; size_t icoLen = 0;
        p19_build_min_ico(icoBuf, &icoLen);
        void *decIco = NULL;

        PROBE_BEGIN("p19.wic.ico.decode_stream");
            if (!wic) { _ret = P19_MISSING; }
            else {
                void *ws = NULL;
                GUID cf; memset(&cf, 0, sizeof(cf)); UINT fc = 0;
                HRESULT hr = P19_M(wic, 14, HRESULT, (void *, void **))(wic, &ws);
                if (SUCCEEDED(hr)) hr = P19_M(ws, 16, HRESULT, (void *, BYTE *, DWORD))(ws, icoBuf, (DWORD)icoLen);
                if (SUCCEEDED(hr)) hr = P19_M(wic, 4, HRESULT, (void *, void *, const GUID *, UINT, void **))(wic, ws, NULL, 1, &decIco);
                if (SUCCEEDED(hr)) P19_M(decIco, 5, HRESULT, (void *, GUID *))(decIco, &cf);
                if (SUCCEEDED(hr)) P19_M(decIco, 12, HRESULT, (void *, UINT *))(decIco, &fc);
                p19_release(ws);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "cf=%d fc=%u", p19_guid_eq(&cf, &p19_fmt_ico), fc);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.ico.decode_pixels");
            if (!decIco) { _ret = P19_MISSING; }
            else {
                void *fr = NULL; UINT w = 0, h = 0; BYTE out[16 * 16 * 4]; memset(out, 0, sizeof(out));
                HRESULT hr = P19_M(decIco, 13, HRESULT, (void *, UINT, void **))(decIco, 0, &fr);
                if (SUCCEEDED(hr)) P19_M(fr, 3, HRESULT, (void *, UINT *, UINT *))(fr, &w, &h);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 7, HRESULT, (void *, const P19_WIC_RECT *, UINT, UINT, BYTE *))(fr, NULL, 16 * 4, sizeof(out), out);
                p19_release(fr);
                _ret = (SUCCEEDED(hr) && w == 16 && h == 16 && out[0] == 0x11 && out[1] == 0x22 && out[2] == 0x33 && out[3] == 0xFF) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();
        p19_release(decIco);

        PROBE_BEGIN("p19.wic.ico.decode_corrupt");
            if (!wic) { _ret = P19_MISSING; }
            else {
                BYTE junk[16] = { 0xDE,0xAD,0xBE,0xEF,1,2,3,4,5,6,7,8,9,10,11,12 };
                void *ws = NULL, *dec = NULL;
                HRESULT hr = P19_M(wic, 14, HRESULT, (void *, void **))(wic, &ws);
                if (SUCCEEDED(hr)) hr = P19_M(ws, 16, HRESULT, (void *, BYTE *, DWORD))(ws, junk, sizeof(junk));
                if (SUCCEEDED(hr)) hr = P19_M(wic, 4, HRESULT, (void *, void *, const GUID *, UINT, void **))(wic, ws, NULL, 1, &dec);
                p19_release(dec); p19_release(ws);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.encoder.bad_guid");
            if (!wic) { _ret = P19_MISSING; }
            else {
                void *enc = NULL;
                HRESULT hr = P19_M(wic, 8, HRESULT, (void *, const GUID *, const GUID *, void **))(wic, &p19_guid_bogus, NULL, &enc);
                p19_release(enc);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.decoder.null_stream");
            if (!wic) { _ret = P19_MISSING; }
            else {
                void *dec = NULL;
                HRESULT hr = P19_M(wic, 4, HRESULT, (void *, void *, const GUID *, UINT, void **))(wic, NULL, NULL, 1, &dec);
                p19_release(dec);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.bitmap.create_zero");
            if (!wic) { _ret = P19_MISSING; }
            else {
                void *bm = NULL;
                HRESULT hr = P19_M(wic, 17, HRESULT, (void *, UINT, UINT, const GUID *, UINT, void **))(wic, 0, 8, &p19_px_32bgra, 2, &bm);
                p19_release(bm);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();
    }

    /* 3E. IWICFormatConverter (6 probes) */
    {
        /* 2x1 test bitmap: px0=(B=10,G=20,R=30,A=255), px1=(B=200,G=100,R=50,A=128) */
        BYTE src2[2 * 4] = { 10,20,30,255, 200,100,50,128 };
        BYTE wb2[2 * 4]  = { 255,255,255,255, 0,0,0,255 };
        void *bm2 = NULL, *bmWB = NULL;
        if (wic) {
            P19_M(wic, 20, HRESULT, (void *, UINT, UINT, const GUID *, UINT, UINT, BYTE *, void **))(wic, 2, 1, &p19_px_32bgra, 8, 8, src2, &bm2);
            P19_M(wic, 20, HRESULT, (void *, UINT, UINT, const GUID *, UINT, UINT, BYTE *, void **))(wic, 2, 1, &p19_px_32bgra, 8, 8, wb2, &bmWB);
        }

        PROBE_BEGIN("p19.wic.conv.can_bgra_rgb24");
            if (!wic) { _ret = P19_MISSING; }
            else {
                void *c = NULL; BOOL can = FALSE;
                HRESULT hr = P19_M(wic, 10, HRESULT, (void *, void **))(wic, &c);
                if (SUCCEEDED(hr)) hr = P19_M(c, 9, HRESULT, (void *, const GUID *, const GUID *, BOOL *))(c, &p19_px_32bgra, &p19_px_24rgb, &can);
                p19_release(c);
                _ret = (SUCCEEDED(hr) && can) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.conv.bgra_to_rgb24");
            if (!wic || !bm2) { _ret = P19_MISSING; }
            else {
                void *c = NULL; BYTE out[6]; memset(out, 0, sizeof(out));
                HRESULT hr = P19_M(wic, 10, HRESULT, (void *, void **))(wic, &c);
                if (SUCCEEDED(hr)) hr = P19_M(c, 8, HRESULT, (void *, void *, const GUID *, UINT, void *, double, UINT))(c, bm2, &p19_px_24rgb, 0, NULL, 0.0, 0);
                if (SUCCEEDED(hr)) hr = P19_M(c, 7, HRESULT, (void *, const P19_WIC_RECT *, UINT, UINT, BYTE *))(c, NULL, 6, 6, out);
                p19_release(c);
                _ret = (SUCCEEDED(hr) && out[0] == 30 && out[1] == 20 && out[2] == 10) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "rgb=%u,%u,%u", out[0], out[1], out[2]);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.conv.bgra_to_pbgra");
            if (!wic || !bm2) { _ret = P19_MISSING; }
            else {
                void *c = NULL; BYTE out[8]; memset(out, 0, sizeof(out));
                HRESULT hr = P19_M(wic, 10, HRESULT, (void *, void **))(wic, &c);
                if (SUCCEEDED(hr)) hr = P19_M(c, 8, HRESULT, (void *, void *, const GUID *, UINT, void *, double, UINT))(c, bm2, &p19_px_32pbgra, 0, NULL, 0.0, 0);
                if (SUCCEEDED(hr)) hr = P19_M(c, 7, HRESULT, (void *, const P19_WIC_RECT *, UINT, UINT, BYTE *))(c, NULL, 8, 8, out);
                p19_release(c);
                int ok = (SUCCEEDED(hr) && out[0]==10 && out[1]==20 && out[2]==30 && out[3]==255 &&
                          p19_iabs((int)out[4]-100)<=1 && p19_iabs((int)out[5]-50)<=1 && p19_iabs((int)out[6]-25)<=1 && out[7]==128);
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.conv.bgra_to_gray8");
            if (!wic || !bmWB) { _ret = P19_MISSING; }
            else {
                void *c = NULL; BYTE out[2] = { 1, 1 };
                HRESULT hr = P19_M(wic, 10, HRESULT, (void *, void **))(wic, &c);
                if (SUCCEEDED(hr)) hr = P19_M(c, 8, HRESULT, (void *, void *, const GUID *, UINT, void *, double, UINT))(c, bmWB, &p19_px_8gray, 0, NULL, 0.0, 0);
                if (SUCCEEDED(hr)) hr = P19_M(c, 7, HRESULT, (void *, const P19_WIC_RECT *, UINT, UINT, BYTE *))(c, NULL, 2, 2, out);
                p19_release(c);
                _ret = (SUCCEEDED(hr) && out[0] == 255 && out[1] == 0) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.conv.bgra_to_rgba128f");
            if (!wic || !bmWB) { _ret = P19_MISSING; }
            else {
                void *c = NULL; FLOAT out[8]; memset(out, 0, sizeof(out));
                HRESULT hr = P19_M(wic, 10, HRESULT, (void *, void **))(wic, &c);
                if (SUCCEEDED(hr)) hr = P19_M(c, 8, HRESULT, (void *, void *, const GUID *, UINT, void *, double, UINT))(c, bmWB, &p19_px_128rgbaf, 0, NULL, 0.0, 0);
                if (SUCCEEDED(hr)) hr = P19_M(c, 7, HRESULT, (void *, const P19_WIC_RECT *, UINT, UINT, BYTE *))(c, NULL, 32, 32, (BYTE *)out);
                p19_release(c);
                int ok = (SUCCEEDED(hr) && out[0] > 0.99f && out[1] > 0.99f && out[2] > 0.99f && out[3] > 0.99f &&
                          out[4] < 0.01f && out[5] < 0.01f && out[6] < 0.01f && out[7] > 0.99f);
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.conv.can_invalid_guid");
            if (!wic) { _ret = P19_MISSING; }
            else {
                void *c = NULL; BOOL can = TRUE;
                HRESULT hr = P19_M(wic, 10, HRESULT, (void *, void **))(wic, &c);
                if (SUCCEEDED(hr)) hr = P19_M(c, 9, HRESULT, (void *, const GUID *, const GUID *, BOOL *))(c, &p19_px_32bgra, &p19_guid_bogus, &can);
                p19_release(c);
                _ret = (FAILED(hr) || !can) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        p19_release(bm2);
        p19_release(bmWB);
    }

    /* 3F. Scaler, Clipper & FlipRotator (10 probes) */
    {
        PROBE_BEGIN("p19.wic.scaler.nearest");
            if (!wic || !bmQuad) { _ret = P19_MISSING; }
            else {
                void *sc = NULL; UINT w = 0, h = 0; BYTE out[4 * 4 * 4]; memset(out, 0, sizeof(out));
                HRESULT hr = P19_M(wic, 11, HRESULT, (void *, void **))(wic, &sc);
                if (SUCCEEDED(hr)) hr = P19_M(sc, 8, HRESULT, (void *, void *, UINT, UINT, UINT))(sc, bmQuad, 4, 4, 0 /* Nearest */);
                if (SUCCEEDED(hr)) P19_M(sc, 3, HRESULT, (void *, UINT *, UINT *))(sc, &w, &h);
                if (SUCCEEDED(hr)) hr = P19_M(sc, 7, HRESULT, (void *, const P19_WIC_RECT *, UINT, UINT, BYTE *))(sc, NULL, 16, sizeof(out), out);
                p19_release(sc);
                /* (0,0)=red, (3,0)=green, (0,3)=blue */
                int ok = (SUCCEEDED(hr) && w == 4 && h == 4 && out[2] == 255 && out[3*4+1] == 255 && out[3*16+0] == 255);
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.scaler.fant");
            if (!wic || !bmQuad) { _ret = P19_MISSING; }
            else {
                void *sc = NULL; UINT w = 0, h = 0; BYTE out[4 * 4 * 4]; memset(out, 0, sizeof(out));
                HRESULT hr = P19_M(wic, 11, HRESULT, (void *, void **))(wic, &sc);
                if (SUCCEEDED(hr)) hr = P19_M(sc, 8, HRESULT, (void *, void *, UINT, UINT, UINT))(sc, bmQuad, 4, 4, 3 /* Fant */);
                if (SUCCEEDED(hr)) P19_M(sc, 3, HRESULT, (void *, UINT *, UINT *))(sc, &w, &h);
                if (SUCCEEDED(hr)) hr = P19_M(sc, 7, HRESULT, (void *, const P19_WIC_RECT *, UINT, UINT, BYTE *))(sc, NULL, 16, sizeof(out), out);
                p19_release(sc);
                _ret = (SUCCEEDED(hr) && w == 4 && h == 4 && out[2] >= 240 && out[0] <= 15) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.scaler.cubic");
            if (!wic || !bmQuad) { _ret = P19_MISSING; }
            else {
                void *sc = NULL; UINT w = 0, h = 0; BYTE out[16 * 16 * 4]; memset(out, 0, sizeof(out));
                HRESULT hr = P19_M(wic, 11, HRESULT, (void *, void **))(wic, &sc);
                if (SUCCEEDED(hr)) hr = P19_M(sc, 8, HRESULT, (void *, void *, UINT, UINT, UINT))(sc, bmQuad, 16, 16, 2 /* Cubic */);
                if (SUCCEEDED(hr)) P19_M(sc, 3, HRESULT, (void *, UINT *, UINT *))(sc, &w, &h);
                if (SUCCEEDED(hr)) hr = P19_M(sc, 7, HRESULT, (void *, const P19_WIC_RECT *, UINT, UINT, BYTE *))(sc, NULL, 64, sizeof(out), out);
                p19_release(sc);
                _ret = (SUCCEEDED(hr) && w == 16 && h == 16 && out[2] >= 240 && out[0] <= 15) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.scaler.zero_size");
            if (!wic || !bmQuad) { _ret = P19_MISSING; }
            else {
                void *sc = NULL;
                HRESULT hr = P19_M(wic, 11, HRESULT, (void *, void **))(wic, &sc);
                if (SUCCEEDED(hr)) hr = P19_M(sc, 8, HRESULT, (void *, void *, UINT, UINT, UINT))(sc, bmQuad, 0, 4, 0);
                p19_release(sc);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.clipper.subrect");
            if (!wic || !bmQuad) { _ret = P19_MISSING; }
            else {
                void *cl = NULL; UINT w = 0, h = 0; BYTE out[4 * 4 * 4]; memset(out, 0, sizeof(out));
                P19_WIC_RECT rc = { 4, 0, 4, 4 };
                HRESULT hr = P19_M(wic, 12, HRESULT, (void *, void **))(wic, &cl);
                if (SUCCEEDED(hr)) hr = P19_M(cl, 8, HRESULT, (void *, void *, const P19_WIC_RECT *))(cl, bmQuad, &rc);
                if (SUCCEEDED(hr)) P19_M(cl, 3, HRESULT, (void *, UINT *, UINT *))(cl, &w, &h);
                if (SUCCEEDED(hr)) hr = P19_M(cl, 7, HRESULT, (void *, const P19_WIC_RECT *, UINT, UINT, BYTE *))(cl, NULL, 16, sizeof(out), out);
                p19_release(cl);
                _ret = (SUCCEEDED(hr) && w == 4 && h == 4 && out[0] == 0 && out[1] == 255 && out[2] == 0) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.clipper.oob_rect");
            if (!wic || !bmQuad) { _ret = P19_MISSING; }
            else {
                void *cl = NULL;
                P19_WIC_RECT rc = { 10, 0, 4, 4 };
                HRESULT hr = P19_M(wic, 12, HRESULT, (void *, void **))(wic, &cl);
                if (SUCCEEDED(hr)) hr = P19_M(cl, 8, HRESULT, (void *, void *, const P19_WIC_RECT *))(cl, bmQuad, &rc);
                p19_release(cl);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        /* 4x2 asymmetric bitmap for FlipRotator: TL=1, TR=2, BL=3, BR=4 in R channel */
        BYTE asym[4 * 2 * 4];
        memset(asym, 0, sizeof(asym));
        asym[(0*4+0)*4+2] = 10; asym[(0*4+3)*4+2] = 20;
        asym[(1*4+0)*4+2] = 30; asym[(1*4+3)*4+2] = 40;
        void *bmAsym = NULL;
        if (wic)
            P19_M(wic, 20, HRESULT, (void *, UINT, UINT, const GUID *, UINT, UINT, BYTE *, void **))(wic, 4, 2, &p19_px_32bgra, 16, sizeof(asym), asym, &bmAsym);

        PROBE_BEGIN("p19.wic.rotator.rot90");
            if (!wic || !bmAsym) { _ret = P19_MISSING; }
            else {
                void *fr = NULL; UINT w = 0, h = 0; BYTE out[2 * 4 * 4]; memset(out, 0, sizeof(out));
                HRESULT hr = P19_M(wic, 13, HRESULT, (void *, void **))(wic, &fr);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 8, HRESULT, (void *, void *, UINT))(fr, bmAsym, 1 /* Rotate90 CW */);
                if (SUCCEEDED(hr)) P19_M(fr, 3, HRESULT, (void *, UINT *, UINT *))(fr, &w, &h);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 7, HRESULT, (void *, const P19_WIC_RECT *, UINT, UINT, BYTE *))(fr, NULL, 8, sizeof(out), out);
                p19_release(fr);
                /* 90 CW of 4x2 -> 2x4: TL=old BL(30), TR=old TL(10), BL=old BR(40), BR=old TR(20) */
                int ok = (SUCCEEDED(hr) && w == 2 && h == 4 &&
                          out[(0*2+0)*4+2] == 30 && out[(0*2+1)*4+2] == 10 &&
                          out[(3*2+0)*4+2] == 40 && out[(3*2+1)*4+2] == 20);
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.rotator.flip_h");
            if (!wic || !bmAsym) { _ret = P19_MISSING; }
            else {
                void *fr = NULL; BYTE out[4 * 2 * 4]; memset(out, 0, sizeof(out));
                HRESULT hr = P19_M(wic, 13, HRESULT, (void *, void **))(wic, &fr);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 8, HRESULT, (void *, void *, UINT))(fr, bmAsym, 8 /* FlipHorizontal */);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 7, HRESULT, (void *, const P19_WIC_RECT *, UINT, UINT, BYTE *))(fr, NULL, 16, sizeof(out), out);
                p19_release(fr);
                _ret = (SUCCEEDED(hr) && out[(0*4+0)*4+2] == 20 && out[(0*4+3)*4+2] == 10) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.rotator.flip_v");
            if (!wic || !bmAsym) { _ret = P19_MISSING; }
            else {
                void *fr = NULL; BYTE out[4 * 2 * 4]; memset(out, 0, sizeof(out));
                HRESULT hr = P19_M(wic, 13, HRESULT, (void *, void **))(wic, &fr);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 8, HRESULT, (void *, void *, UINT))(fr, bmAsym, 16 /* FlipVertical */);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 7, HRESULT, (void *, const P19_WIC_RECT *, UINT, UINT, BYTE *))(fr, NULL, 16, sizeof(out), out);
                p19_release(fr);
                _ret = (SUCCEEDED(hr) && out[(0*4+0)*4+2] == 30 && out[(1*4+0)*4+2] == 10) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.rotator.rot180");
            if (!wic || !bmAsym) { _ret = P19_MISSING; }
            else {
                void *fr = NULL; BYTE out[4 * 2 * 4]; memset(out, 0, sizeof(out));
                HRESULT hr = P19_M(wic, 13, HRESULT, (void *, void **))(wic, &fr);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 8, HRESULT, (void *, void *, UINT))(fr, bmAsym, 2 /* Rotate180 */);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 7, HRESULT, (void *, const P19_WIC_RECT *, UINT, UINT, BYTE *))(fr, NULL, 16, sizeof(out), out);
                p19_release(fr);
                _ret = (SUCCEEDED(hr) && out[(0*4+0)*4+2] == 40 && out[(1*4+3)*4+2] == 10) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        p19_release(bmAsym);
    }

    /* 3G. Metadata: PNG tEXt & TIFF IFD 270 roundtrips (10 probes) */
    {
        BYTE px4[4 * 4 * 4]; memset(px4, 0x80, sizeof(px4));
        void *stmPng = NULL, *decPng = NULL, *frPng = NULL, *rdPng = NULL;

        PROBE_BEGIN("p19.wic.meta.png_write_text");
            if (!wic || !CreateStreamOnHGlobal_) { _ret = P19_MISSING; }
            else {
                HRESULT hr = CreateStreamOnHGlobal_(NULL, TRUE, &stmPng);
                void *enc = NULL, *fr = NULL, *wr = NULL;
                if (SUCCEEDED(hr)) hr = P19_M(wic, 8, HRESULT, (void *, const GUID *, const GUID *, void **))(wic, &p19_fmt_png, NULL, &enc);
                if (SUCCEEDED(hr)) hr = P19_M(enc, 3, HRESULT, (void *, void *, UINT))(enc, stmPng, 2);
                if (SUCCEEDED(hr)) hr = P19_M(enc, 10, HRESULT, (void *, void **, void **))(enc, &fr, NULL);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 3, HRESULT, (void *, void *))(fr, NULL);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 4, HRESULT, (void *, UINT, UINT))(fr, 4, 4);
                GUID pf = p19_px_32bgra;
                if (SUCCEEDED(hr)) hr = P19_M(fr, 6, HRESULT, (void *, GUID *))(fr, &pf);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 13, HRESULT, (void *, void **))(fr, &wr);
                if (SUCCEEDED(hr)) {
                    P19_PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
                    pv.vt = 30 /* VT_LPSTR */; pv.u.pszVal = (char *)"TitaniaP19";
                    hr = P19_M(wr, 7, HRESULT, (void *, LPCWSTR, const P19_PROPVARIANT *))(wr, L"/tEXt/{str=Title}", &pv);
                }
                if (SUCCEEDED(hr)) hr = P19_M(fr, 10, HRESULT, (void *, UINT, UINT, UINT, BYTE *))(fr, 4, 16, sizeof(px4), px4);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 12, HRESULT, (void *))(fr);
                if (SUCCEEDED(hr)) hr = P19_M(enc, 11, HRESULT, (void *))(enc);
                p19_release(wr); p19_release(fr); p19_release(enc);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        if (wic && stmPng) {
            p19_stm_seek0(stmPng, NULL);
            if (SUCCEEDED(P19_M(wic, 4, HRESULT, (void *, void *, const GUID *, UINT, void **))(wic, stmPng, NULL, 1, &decPng))) {
                if (SUCCEEDED(P19_M(decPng, 13, HRESULT, (void *, UINT, void **))(decPng, 0, &frPng)))
                    P19_M(frPng, 8, HRESULT, (void *, void **))(frPng, &rdPng);
            }
        }

        PROBE_BEGIN("p19.wic.meta.png_read_text");
            if (!rdPng) { _ret = P19_MISSING; }
            else {
                P19_PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
                HRESULT hr = P19_M(rdPng, 5, HRESULT, (void *, LPCWSTR, P19_PROPVARIANT *))(rdPng, L"/tEXt/{str=Title}", &pv);
                int ok = (SUCCEEDED(hr) && pv.vt == 30 && pv.u.pszVal && strcmp(pv.u.pszVal, "TitaniaP19") == 0);
                snprintf(_extra, sizeof(_extra), "vt=%u val=%s", (unsigned)pv.vt, pv.vt == 30 ? p19_ca(pv.u.pszVal) : "-");
                if (PropVariantClear_) PropVariantClear_(&pv);
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.meta.png_read_missing");
            if (!rdPng) { _ret = P19_MISSING; }
            else {
                P19_PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
                HRESULT hr = P19_M(rdPng, 5, HRESULT, (void *, LPCWSTR, P19_PROPVARIANT *))(rdPng, L"/tEXt/{str=NoSuchKey}", &pv);
                if (PropVariantClear_) PropVariantClear_(&pv);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.meta.png_location");
            if (!rdPng) { _ret = P19_MISSING; }
            else {
                WCHAR loc[32]; loc[0] = 0; UINT len = 0;
                HRESULT hr = P19_M(rdPng, 4, HRESULT, (void *, UINT, WCHAR *, UINT *))(rdPng, 32, loc, &len);
                _ret = (SUCCEEDED(hr) && wcscmp(loc, L"/") == 0) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "loc=%s", p19_a(loc));
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.meta.png_writer_remove");
            if (!wic || !CreateStreamOnHGlobal_) { _ret = P19_MISSING; }
            else {
                void *s = NULL, *enc = NULL, *fr = NULL, *wr = NULL;
                HRESULT hr = CreateStreamOnHGlobal_(NULL, TRUE, &s);
                if (SUCCEEDED(hr)) hr = P19_M(wic, 8, HRESULT, (void *, const GUID *, const GUID *, void **))(wic, &p19_fmt_png, NULL, &enc);
                if (SUCCEEDED(hr)) hr = P19_M(enc, 3, HRESULT, (void *, void *, UINT))(enc, s, 2);
                if (SUCCEEDED(hr)) hr = P19_M(enc, 10, HRESULT, (void *, void **, void **))(enc, &fr, NULL);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 3, HRESULT, (void *, void *))(fr, NULL);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 13, HRESULT, (void *, void **))(fr, &wr);
                HRESULT hRem = E_FAIL, hAfter = S_OK;
                if (SUCCEEDED(hr)) {
                    P19_PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
                    pv.vt = 30; pv.u.pszVal = (char *)"TempVal";
                    hr = P19_M(wr, 7, HRESULT, (void *, LPCWSTR, const P19_PROPVARIANT *))(wr, L"/tEXt/{str=Temp}", &pv);
                    hRem = P19_M(wr, 8, HRESULT, (void *, LPCWSTR))(wr, L"/tEXt/{str=Temp}");
                    P19_PROPVARIANT out; memset(&out, 0, sizeof(out));
                    hAfter = P19_M(wr, 5, HRESULT, (void *, LPCWSTR, P19_PROPVARIANT *))(wr, L"/tEXt/{str=Temp}", &out);
                    if (PropVariantClear_) PropVariantClear_(&out);
                }
                p19_release(wr); p19_release(fr); p19_release(enc); p19_release(s);
                _ret = (SUCCEEDED(hr) && SUCCEEDED(hRem) && FAILED(hAfter)) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "after=0x%08lx", (unsigned long)(uint32_t)hAfter);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        p19_release(rdPng); p19_release(frPng); p19_release(decPng); p19_release(stmPng);

        /* TIFF IFD tag 270 (ImageDescription) */
        void *stmT = NULL, *decT = NULL, *frT = NULL, *rdT = NULL;
        PROBE_BEGIN("p19.wic.meta.tiff_write_ifd270");
            if (!wic || !CreateStreamOnHGlobal_) { _ret = P19_MISSING; }
            else {
                HRESULT hr = CreateStreamOnHGlobal_(NULL, TRUE, &stmT);
                void *enc = NULL, *fr = NULL, *wr = NULL;
                if (SUCCEEDED(hr)) hr = P19_M(wic, 8, HRESULT, (void *, const GUID *, const GUID *, void **))(wic, &p19_fmt_tiff, NULL, &enc);
                if (SUCCEEDED(hr)) hr = P19_M(enc, 3, HRESULT, (void *, void *, UINT))(enc, stmT, 2);
                if (SUCCEEDED(hr)) hr = P19_M(enc, 10, HRESULT, (void *, void **, void **))(enc, &fr, NULL);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 3, HRESULT, (void *, void *))(fr, NULL);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 4, HRESULT, (void *, UINT, UINT))(fr, 4, 4);
                GUID pf = p19_px_32bgra;
                if (SUCCEEDED(hr)) hr = P19_M(fr, 6, HRESULT, (void *, GUID *))(fr, &pf);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 13, HRESULT, (void *, void **))(fr, &wr);
                if (SUCCEEDED(hr)) {
                    P19_PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
                    pv.vt = 30; pv.u.pszVal = (char *)"TiffDesc19";
                    hr = P19_M(wr, 7, HRESULT, (void *, LPCWSTR, const P19_PROPVARIANT *))(wr, L"/ifd/{ushort=270}", &pv);
                }
                if (SUCCEEDED(hr)) hr = P19_M(fr, 10, HRESULT, (void *, UINT, UINT, UINT, BYTE *))(fr, 4, 16, sizeof(px4), px4);
                if (SUCCEEDED(hr)) hr = P19_M(fr, 12, HRESULT, (void *))(fr);
                if (SUCCEEDED(hr)) hr = P19_M(enc, 11, HRESULT, (void *))(enc);
                p19_release(wr); p19_release(fr); p19_release(enc);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        if (wic && stmT) {
            p19_stm_seek0(stmT, NULL);
            if (SUCCEEDED(P19_M(wic, 4, HRESULT, (void *, void *, const GUID *, UINT, void **))(wic, stmT, NULL, 1, &decT))) {
                if (SUCCEEDED(P19_M(decT, 13, HRESULT, (void *, UINT, void **))(decT, 0, &frT)))
                    P19_M(frT, 8, HRESULT, (void *, void **))(frT, &rdT);
            }
        }

        PROBE_BEGIN("p19.wic.meta.tiff_read_ifd270");
            if (!rdT) { _ret = P19_MISSING; }
            else {
                P19_PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
                HRESULT hr = P19_M(rdT, 5, HRESULT, (void *, LPCWSTR, P19_PROPVARIANT *))(rdT, L"/ifd/{ushort=270}", &pv);
                int ok = (SUCCEEDED(hr) && pv.vt == 30 && pv.u.pszVal && strcmp(pv.u.pszVal, "TiffDesc19") == 0);
                snprintf(_extra, sizeof(_extra), "vt=%u val=%s", (unsigned)pv.vt, pv.vt == 30 ? p19_ca(pv.u.pszVal) : "-");
                if (PropVariantClear_) PropVariantClear_(&pv);
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.meta.tiff_read_missing");
            if (!rdT) { _ret = P19_MISSING; }
            else {
                P19_PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
                HRESULT hr = P19_M(rdT, 5, HRESULT, (void *, LPCWSTR, P19_PROPVARIANT *))(rdT, L"/ifd/{ushort=65000}", &pv);
                if (PropVariantClear_) PropVariantClear_(&pv);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.meta.tiff_container_fmt");
            if (!rdT) { _ret = P19_MISSING; }
            else {
                GUID cf; memset(&cf, 0, sizeof(cf));
                HRESULT hr = P19_M(rdT, 3, HRESULT, (void *, GUID *))(rdT, &cf);
                _ret = (SUCCEEDED(hr) && p19_guid_eq(&cf, &p19_fmt_tiff)) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.wic.meta.bad_query_syntax");
            if (!rdT) { _ret = P19_MISSING; }
            else {
                P19_PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
                HRESULT hr = P19_M(rdT, 5, HRESULT, (void *, LPCWSTR, P19_PROPVARIANT *))(rdT, L"///bad[[[query", &pv);
                if (PropVariantClear_) PropVariantClear_(&pv);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        p19_release(rdT); p19_release(frT); p19_release(decT); p19_release(stmT);
    }

    p19_release(bmQuad);
}

/* ================================================================== 4. p19.d2d.* */

typedef struct { FLOAT x, y; } P19_D2D_PT;
typedef struct { FLOAT left, top, right, bottom; } P19_D2D_RECT;
typedef struct { FLOAT r, g, b, a; } P19_D2D_COLOR;
typedef struct { P19_D2D_PT point; FLOAT radiusX, radiusY; } P19_D2D_ELLIPSE;
typedef struct { FLOAT m11, m12, m21, m22, dx, dy; } P19_D2D_MAT3X2;
typedef struct { UINT format; UINT alphaMode; } P19_D2D_PXFMT;
typedef struct {
    UINT          type;
    P19_D2D_PXFMT pixelFormat;
    FLOAT         dpiX, dpiY;
    UINT          usage;
    UINT          minLevel;
} P19_D2D_RT_PROPS;
typedef struct {
    P19_D2D_RECT   contentBounds;
    void          *geometricMask;
    UINT           maskAntialiasMode;
    P19_D2D_MAT3X2 maskTransform;
    FLOAT          opacity;
    void          *opacityBrush;
    UINT           layerOptions;
} P19_D2D_LAYER_PARAMS;

/* DirectWrite structs */
typedef struct {
    UINT32 length, trailingWhitespaceLength, newlineLength;
    FLOAT  height, baseline;
    BOOL   isTrimmed;
} P19_DW_LINE_METRICS;
typedef struct {
    FLOAT  width;
    UINT16 length;
    UINT16 flags;
} P19_DW_CLUSTER_METRICS;
typedef struct {
    UINT32 textPosition, length;
    FLOAT  left, top, width, height;
    UINT32 bidiLevel;
    BOOL   isText, isTrimmed;
} P19_DW_HIT_METRICS;
typedef struct {
    UINT16 script;
    UINT32 shapes;
} P19_DW_SCRIPT_ANALYSIS;

static const GUID p19_iid_d2d1_fac  = {0x06152247,0x6f50,0x465a,{0x92,0x45,0x11,0x8b,0xfd,0x3b,0x60,0x07}};
static const GUID p19_iid_dw_fac    = {0xb859ee5a,0xd838,0x4b5b,{0xa2,0xe8,0x1a,0xdc,0x7d,0x93,0xdb,0x48}};
static const GUID p19_iid_dw_fac2   = {0x0439fc60,0xca44,0x4994,{0x8d,0xee,0x3a,0x9a,0xf7,0xb7,0x32,0xec}};
static const GUID p19_iid_dw_tasrc  = {0x688e1a58,0x5094,0x47c8,{0xad,0xc8,0xfb,0xce,0xa6,0x0a,0xe9,0x2b}};
static const GUID p19_iid_dw_tasink = {0x5810cd44,0x0ca0,0x4701,{0xb3,0xfa,0xbe,0xc5,0x18,0x2a,0xe4,0xf6}};

/* Minimal static COM IDWriteTextAnalysisSource */
typedef struct {
    void        **vtbl;
    const WCHAR  *text;
    UINT32        len;
    const WCHAR  *locale;
} P19_DW_SRC;

static HRESULT WINAPI p19_dwsrc_qi(void *t, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (p19_guid_eq(iid, &p19_iid_unknown) || p19_guid_eq(iid, &p19_iid_dw_tasrc)) { *out = t; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI p19_dwsrc_ref(void *t) { (void)t; return 1; }
static HRESULT WINAPI p19_dwsrc_text_at(void *t, UINT32 pos, const WCHAR **txt, UINT32 *len)
{
    P19_DW_SRC *s = (P19_DW_SRC *)t;
    if (pos >= s->len) { *txt = NULL; *len = 0; return S_OK; }
    *txt = s->text + pos; *len = s->len - pos; return S_OK;
}
static HRESULT WINAPI p19_dwsrc_text_before(void *t, UINT32 pos, const WCHAR **txt, UINT32 *len)
{
    P19_DW_SRC *s = (P19_DW_SRC *)t;
    if (pos == 0 || pos > s->len) { *txt = NULL; *len = 0; return S_OK; }
    *txt = s->text; *len = pos; return S_OK;
}
static UINT32 WINAPI p19_dwsrc_dir(void *t) { (void)t; return 0 /* LEFT_TO_RIGHT */; }
static HRESULT WINAPI p19_dwsrc_loc(void *t, UINT32 pos, UINT32 *len, const WCHAR **loc)
{
    P19_DW_SRC *s = (P19_DW_SRC *)t;
    *len = (pos < s->len) ? (s->len - pos) : 0;
    *loc = s->locale;
    return S_OK;
}
static HRESULT WINAPI p19_dwsrc_numsub(void *t, UINT32 pos, UINT32 *len, void **sub)
{
    P19_DW_SRC *s = (P19_DW_SRC *)t;
    *len = (pos < s->len) ? (s->len - pos) : 0;
    *sub = NULL;
    return S_OK;
}

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTextAt)(void *, UINT32, const WCHAR **, UINT32 *);
    HRESULT (WINAPI *GetTextBefore)(void *, UINT32, const WCHAR **, UINT32 *);
    UINT32  (WINAPI *GetDir)(void *);
    HRESULT (WINAPI *GetLoc)(void *, UINT32, UINT32 *, const WCHAR **);
    HRESULT (WINAPI *GetNumSub)(void *, UINT32, UINT32 *, void **);
} P19_DW_SRC_VTBL;

static P19_DW_SRC_VTBL g_p19_dwsrc_vtbl = {
    p19_dwsrc_qi, p19_dwsrc_ref, p19_dwsrc_ref,
    p19_dwsrc_text_at, p19_dwsrc_text_before, p19_dwsrc_dir, p19_dwsrc_loc, p19_dwsrc_numsub
};

/* Minimal static COM IDWriteTextAnalysisSink */
typedef struct {
    void  **vtbl;
    UINT32  script_runs;
    UINT32  script_covered;
    UINT16  scripts[16];
    UINT32  bidi_runs;
    UINT8   bidi_levels[64];
} P19_DW_SINK;

static HRESULT WINAPI p19_dwsink_qi(void *t, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (p19_guid_eq(iid, &p19_iid_unknown) || p19_guid_eq(iid, &p19_iid_dw_tasink)) { *out = t; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI p19_dwsink_script(void *t, UINT32 pos, UINT32 len, const P19_DW_SCRIPT_ANALYSIS *sa)
{
    P19_DW_SINK *k = (P19_DW_SINK *)t;
    (void)pos;
    if (k->script_runs < 16 && sa) k->scripts[k->script_runs] = sa->script;
    k->script_runs++;
    k->script_covered += len;
    return S_OK;
}
static HRESULT WINAPI p19_dwsink_lb(void *t, UINT32 pos, UINT32 len, const void *bp)
{
    (void)t; (void)pos; (void)len; (void)bp; return S_OK;
}
static HRESULT WINAPI p19_dwsink_bidi(void *t, UINT32 pos, UINT32 len, UINT8 expl, UINT8 res)
{
    P19_DW_SINK *k = (P19_DW_SINK *)t;
    (void)expl;
    k->bidi_runs++;
    for (UINT32 i = pos; i < pos + len && i < 64; i++) k->bidi_levels[i] = res;
    return S_OK;
}
static HRESULT WINAPI p19_dwsink_numsub(void *t, UINT32 pos, UINT32 len, void *sub)
{
    (void)t; (void)pos; (void)len; (void)sub; return S_OK;
}

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetScript)(void *, UINT32, UINT32, const P19_DW_SCRIPT_ANALYSIS *);
    HRESULT (WINAPI *SetLB)(void *, UINT32, UINT32, const void *);
    HRESULT (WINAPI *SetBidi)(void *, UINT32, UINT32, UINT8, UINT8);
    HRESULT (WINAPI *SetNumSub)(void *, UINT32, UINT32, void *);
} P19_DW_SINK_VTBL;

static P19_DW_SINK_VTBL g_p19_dwsink_vtbl = {
    p19_dwsink_qi, p19_dwsrc_ref, p19_dwsrc_ref,
    p19_dwsink_script, p19_dwsink_lb, p19_dwsink_bidi, p19_dwsink_numsub
};

static void p19_wic_read_px(void *wicBm, int x, int y, BYTE bgra[4])
{
    P19_WIC_RECT rc = { x, y, 1, 1 };
    memset(bgra, 0, 4);
    if (wicBm)
        P19_M(wicBm, 7, HRESULT, (void *, const P19_WIC_RECT *, UINT, UINT, BYTE *))(wicBm, &rc, 4, 4, bgra);
}

static void probe_p19_d2d(void *wic)
{
    P19_FN("d2d1.dll", HRESULT, D2D1CreateFactory, (UINT, const GUID *, const void *, void **));
    P19_FN("dwrite.dll", HRESULT, DWriteCreateFactory, (UINT, const GUID *, void **));

    /* 4A. Direct2D WIC Bitmap Render Target + PathGeometry (18 probes) */
    {
        void *d2d = NULL, *wicBm = NULL, *rt = NULL;
        void *brRed = NULL, *brGreen = NULL;

        PROBE_BEGIN("p19.d2d.factory.create");
            if (!D2D1CreateFactory_) { _ret = P19_MISSING; }
            else {
                _ret = (uint32_t)D2D1CreateFactory_(0 /* SINGLE_THREADED */, &p19_iid_d2d1_fac, NULL, &d2d);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        if (wic)
            P19_M(wic, 17, HRESULT, (void *, UINT, UINT, const GUID *, UINT, void **))(wic, 64, 64, &p19_px_32pbgra, 2, &wicBm);

        P19_D2D_RT_PROPS rtp; memset(&rtp, 0, sizeof(rtp));
        rtp.type = 1 /* SOFTWARE */;
        rtp.pixelFormat.format = 87 /* DXGI_FORMAT_B8G8R8A8_UNORM */;
        rtp.pixelFormat.alphaMode = 1 /* PREMULTIPLIED */;
        rtp.dpiX = 96.0f; rtp.dpiY = 96.0f;

        PROBE_BEGIN("p19.d2d.wic_rt.create");
            if (!d2d || !wicBm) { _ret = P19_MISSING; }
            else {
                _ret = (uint32_t)P19_M(d2d, 13, HRESULT, (void *, void *, const P19_D2D_RT_PROPS *, void **))(d2d, wicBm, &rtp, &rt);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.wic_rt.create_null_bm");
            if (!d2d) { _ret = P19_MISSING; }
            else {
                void *rt2 = NULL;
                HRESULT hr = P19_M(d2d, 13, HRESULT, (void *, void *, const P19_D2D_RT_PROPS *, void **))(d2d, NULL, &rtp, &rt2);
                p19_release(rt2);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        if (rt) {
            P19_D2D_COLOR cRed   = { 1.0f, 0.0f, 0.0f, 1.0f };
            P19_D2D_COLOR cGreen = { 0.0f, 1.0f, 0.0f, 1.0f };
            P19_M(rt, 8, HRESULT, (void *, const P19_D2D_COLOR *, const void *, void **))(rt, &cRed, NULL, &brRed);
            P19_M(rt, 8, HRESULT, (void *, const P19_D2D_COLOR *, const void *, void **))(rt, &cGreen, NULL, &brGreen);
        }

        PROBE_BEGIN("p19.d2d.wic_rt.clear_and_fill_rect");
            if (!rt || !brRed) { _ret = P19_MISSING; }
            else {
                P19_D2D_COLOR cBlue = { 0.0f, 0.0f, 1.0f, 1.0f };
                P19_D2D_RECT rc = { 10.0f, 10.0f, 30.0f, 30.0f };
                P19_M(rt, 48, void, (void *))(rt); /* BeginDraw */
                P19_M(rt, 47, void, (void *, const P19_D2D_COLOR *))(rt, &cBlue); /* Clear */
                P19_M(rt, 17, void, (void *, const P19_D2D_RECT *, void *))(rt, &rc, brRed); /* FillRectangle */
                HRESULT hr = P19_M(rt, 49, HRESULT, (void *, UINT64 *, UINT64 *))(rt, NULL, NULL); /* EndDraw */
                BYTE pBg[4], pIn[4];
                p19_wic_read_px(wicBm, 2, 2, pBg);
                p19_wic_read_px(wicBm, 20, 20, pIn);
                int ok = (SUCCEEDED(hr) && pBg[0]==255 && pBg[1]==0 && pBg[2]==0 && pBg[3]==255 &&
                          pIn[0]==0 && pIn[1]==0 && pIn[2]==255 && pIn[3]==255);
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "hr=0x%lx", (unsigned long)(uint32_t)hr);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.wic_rt.draw_ellipse");
            if (!rt || !brGreen) { _ret = P19_MISSING; }
            else {
                P19_D2D_ELLIPSE el = { { 48.0f, 48.0f }, 10.0f, 10.0f };
                P19_M(rt, 48, void, (void *))(rt);
                P19_M(rt, 20, void, (void *, const P19_D2D_ELLIPSE *, void *, FLOAT, void *))(rt, &el, brGreen, 4.0f, NULL);
                HRESULT hr = P19_M(rt, 49, HRESULT, (void *, UINT64 *, UINT64 *))(rt, NULL, NULL);
                BYTE pRim[4], pCtr[4];
                p19_wic_read_px(wicBm, 48, 38, pRim);
                p19_wic_read_px(wicBm, 48, 48, pCtr);
                _ret = (SUCCEEDED(hr) && pRim[1] >= 200 && pCtr[0] >= 200 && pCtr[1] <= 20) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.wic_rt.axis_clip");
            if (!rt || !brGreen) { _ret = P19_MISSING; }
            else {
                P19_D2D_COLOR cBlue = { 0.0f, 0.0f, 1.0f, 1.0f };
                P19_D2D_RECT clip = { 0.0f, 0.0f, 16.0f, 64.0f };
                P19_D2D_RECT wide = { 0.0f, 0.0f, 32.0f, 32.0f };
                P19_M(rt, 48, void, (void *))(rt);
                P19_M(rt, 47, void, (void *, const P19_D2D_COLOR *))(rt, &cBlue);
                P19_M(rt, 45, void, (void *, const P19_D2D_RECT *, UINT))(rt, &clip, 1 /* ALIASED */);
                P19_M(rt, 17, void, (void *, const P19_D2D_RECT *, void *))(rt, &wide, brGreen);
                P19_M(rt, 46, void, (void *))(rt); /* PopAxisAlignedClip */
                HRESULT hr = P19_M(rt, 49, HRESULT, (void *, UINT64 *, UINT64 *))(rt, NULL, NULL);
                BYTE pIn[4], pOut[4];
                p19_wic_read_px(wicBm, 8, 8, pIn);
                p19_wic_read_px(wicBm, 24, 8, pOut);
                _ret = (SUCCEEDED(hr) && pIn[1]==255 && pIn[0]==0 && pOut[0]==255 && pOut[1]==0) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.wic_rt.push_layer");
            if (!rt || !brRed) { _ret = P19_MISSING; }
            else {
                void *layer = NULL;
                HRESULT hr = P19_M(rt, 13, HRESULT, (void *, const void *, void **))(rt, NULL, &layer);
                if (SUCCEEDED(hr) && layer) {
                    P19_D2D_COLOR cBlue = { 0.0f, 0.0f, 1.0f, 1.0f };
                    P19_D2D_RECT rcFill = { 0.0f, 32.0f, 32.0f, 64.0f };
                    P19_D2D_LAYER_PARAMS lp; memset(&lp, 0, sizeof(lp));
                    lp.contentBounds.left = 0.0f; lp.contentBounds.top = 0.0f;
                    lp.contentBounds.right = 64.0f; lp.contentBounds.bottom = 64.0f;
                    lp.maskTransform.m11 = 1.0f; lp.maskTransform.m22 = 1.0f;
                    lp.opacity = 0.5f;
                    P19_M(rt, 48, void, (void *))(rt);
                    P19_M(rt, 47, void, (void *, const P19_D2D_COLOR *))(rt, &cBlue);
                    P19_M(rt, 40, void, (void *, const P19_D2D_LAYER_PARAMS *, void *))(rt, &lp, layer);
                    P19_M(rt, 17, void, (void *, const P19_D2D_RECT *, void *))(rt, &rcFill, brRed);
                    P19_M(rt, 41, void, (void *))(rt); /* PopLayer */
                    hr = P19_M(rt, 49, HRESULT, (void *, UINT64 *, UINT64 *))(rt, NULL, NULL);
                    p19_release(layer);
                }
                BYTE p[4];
                p19_wic_read_px(wicBm, 16, 48, p);
                /* 50% red over blue -> R~128, G=0, B~128 */
                _ret = (SUCCEEDED(hr) && p[2] >= 110 && p[2] <= 145 && p[0] >= 110 && p[0] <= 145 && p[1] <= 10) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.wic_rt.enddraw_no_begin");
            if (!rt) { _ret = P19_MISSING; }
            else {
                _ret = (uint32_t)P19_M(rt, 49, HRESULT, (void *, UINT64 *, UINT64 *))(rt, NULL, NULL);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        /* PathGeometry + CombineWithGeometry */
        void *pathTri = NULL;
        PROBE_BEGIN("p19.d2d.geo.path_build");
            if (!d2d) { _ret = P19_MISSING; }
            else {
                void *sink = NULL;
                HRESULT hr = P19_M(d2d, 10, HRESULT, (void *, void **))(d2d, &pathTri);
                if (SUCCEEDED(hr)) hr = P19_M(pathTri, 17, HRESULT, (void *, void **))(pathTri, &sink);
                if (SUCCEEDED(hr) && sink) {
                    P19_D2D_PT p0 = { 0.0f, 0.0f }, p1 = { 20.0f, 0.0f }, p2 = { 20.0f, 20.0f };
                    P19_M(sink, 5, void, (void *, P19_D2D_PT, UINT))(sink, p0, 0 /* FILLED */);
                    P19_M(sink, 10, void, (void *, P19_D2D_PT))(sink, p1);
                    P19_M(sink, 10, void, (void *, P19_D2D_PT))(sink, p2);
                    P19_M(sink, 8, void, (void *, UINT))(sink, 1 /* CLOSED */);
                    hr = P19_M(sink, 9, HRESULT, (void *))(sink);
                    p19_release(sink);
                }
                UINT32 fc = 0, sc = 0;
                if (SUCCEEDED(hr)) P19_M(pathTri, 20, HRESULT, (void *, UINT32 *))(pathTri, &fc);
                if (SUCCEEDED(hr)) P19_M(pathTri, 19, HRESULT, (void *, UINT32 *))(pathTri, &sc);
                _ret = (SUCCEEDED(hr) && fc == 1 && sc >= 2) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "fc=%u sc=%u", fc, sc);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.geo.bounds");
            if (!pathTri) { _ret = P19_MISSING; }
            else {
                P19_D2D_RECT b; memset(&b, 0, sizeof(b));
                HRESULT hr = P19_M(pathTri, 4, HRESULT, (void *, const void *, P19_D2D_RECT *))(pathTri, NULL, &b);
                _ret = (SUCCEEDED(hr) && b.left == 0.0f && b.top == 0.0f && b.right == 20.0f && b.bottom == 20.0f) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.geo.fill_contains_in");
            if (!pathTri) { _ret = P19_MISSING; }
            else {
                BOOL in = FALSE; P19_D2D_PT pt = { 15.0f, 5.0f };
                HRESULT hr = P19_M(pathTri, 7, HRESULT, (void *, P19_D2D_PT, const void *, FLOAT, BOOL *))(pathTri, pt, NULL, 0.25f, &in);
                _ret = (SUCCEEDED(hr) && in) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.geo.fill_contains_out");
            if (!pathTri) { _ret = P19_MISSING; }
            else {
                BOOL in = TRUE; P19_D2D_PT pt = { 5.0f, 15.0f };
                HRESULT hr = P19_M(pathTri, 7, HRESULT, (void *, P19_D2D_PT, const void *, FLOAT, BOOL *))(pathTri, pt, NULL, 0.25f, &in);
                _ret = (SUCCEEDED(hr) && !in) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.geo.compute_area");
            if (!pathTri) { _ret = P19_MISSING; }
            else {
                FLOAT area = 0.0f;
                HRESULT hr = P19_M(pathTri, 13, HRESULT, (void *, const void *, FLOAT, FLOAT *))(pathTri, NULL, 0.25f, &area);
                _ret = (SUCCEEDED(hr) && area >= 199.0f && area <= 201.0f) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        void *gA = NULL, *gB = NULL;
        if (d2d) {
            P19_D2D_RECT rA = { 0.0f, 0.0f, 20.0f, 20.0f };
            P19_D2D_RECT rB = { 10.0f, 0.0f, 30.0f, 20.0f };
            P19_M(d2d, 5, HRESULT, (void *, const P19_D2D_RECT *, void **))(d2d, &rA, &gA);
            P19_M(d2d, 5, HRESULT, (void *, const P19_D2D_RECT *, void **))(d2d, &rB, &gB);
        }

        static const struct { const char *id; UINT mode; int in5, in15, in25; } comb_cases[] = {
            { "p19.d2d.geo.combine_union",     0 /* UNION */,     1, 1, 1 },
            { "p19.d2d.geo.combine_intersect", 1 /* INTERSECT */, 0, 1, 0 },
            { "p19.d2d.geo.combine_xor",       2 /* XOR */,       1, 0, 1 },
            { "p19.d2d.geo.combine_exclude",   3 /* EXCLUDE */,   1, 0, 0 },
        };
        for (size_t i = 0; i < P19_N(comb_cases); i++) {
            PROBE_BEGIN(comb_cases[i].id);
                if (!d2d || !gA || !gB) { _ret = P19_MISSING; }
                else {
                    void *res = NULL, *sink = NULL;
                    HRESULT hr = P19_M(d2d, 10, HRESULT, (void *, void **))(d2d, &res);
                    if (SUCCEEDED(hr)) hr = P19_M(res, 17, HRESULT, (void *, void **))(res, &sink);
                    if (SUCCEEDED(hr)) hr = P19_M(gA, 11, HRESULT, (void *, void *, UINT, const void *, FLOAT, void *))(gA, gB, comb_cases[i].mode, NULL, 0.25f, sink);
                    if (SUCCEEDED(hr)) hr = P19_M(sink, 9, HRESULT, (void *))(sink);
                    p19_release(sink);
                    BOOL c5 = FALSE, c15 = FALSE, c25 = FALSE;
                    if (SUCCEEDED(hr)) {
                        P19_D2D_PT p5 = { 5.0f, 10.0f }, p15 = { 15.0f, 10.0f }, p25 = { 25.0f, 10.0f };
                        P19_M(res, 7, HRESULT, (void *, P19_D2D_PT, const void *, FLOAT, BOOL *))(res, p5, NULL, 0.25f, &c5);
                        P19_M(res, 7, HRESULT, (void *, P19_D2D_PT, const void *, FLOAT, BOOL *))(res, p15, NULL, 0.25f, &c15);
                        P19_M(res, 7, HRESULT, (void *, P19_D2D_PT, const void *, FLOAT, BOOL *))(res, p25, NULL, 0.25f, &c25);
                    }
                    p19_release(res);
                    int ok = (SUCCEEDED(hr) && (!!c5 == comb_cases[i].in5) && (!!c15 == comb_cases[i].in15) && (!!c25 == comb_cases[i].in25));
                    _ret = ok ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "pts=%d%d%d", !!c5, !!c15, !!c25);
                    SetLastError(GLE_SENTINEL);
                }
            PROBE_END();
        }

        PROBE_BEGIN("p19.d2d.geo.render_path");
            if (!rt || !pathTri || !brGreen) { _ret = P19_MISSING; }
            else {
                P19_D2D_COLOR cBlue = { 0.0f, 0.0f, 1.0f, 1.0f };
                P19_M(rt, 48, void, (void *))(rt);
                P19_M(rt, 47, void, (void *, const P19_D2D_COLOR *))(rt, &cBlue);
                P19_M(rt, 23, void, (void *, void *, void *, void *))(rt, pathTri, brGreen, NULL); /* FillGeometry */
                HRESULT hr = P19_M(rt, 49, HRESULT, (void *, UINT64 *, UINT64 *))(rt, NULL, NULL);
                BYTE pIn[4], pOut[4];
                p19_wic_read_px(wicBm, 15, 5, pIn);
                p19_wic_read_px(wicBm, 5, 15, pOut);
                _ret = (SUCCEEDED(hr) && pIn[1]==255 && pOut[0]==255 && pOut[1]==0) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        p19_release(gB); p19_release(gA); p19_release(pathTri);
        p19_release(brGreen); p19_release(brRed); p19_release(rt); p19_release(wicBm); p19_release(d2d);
    }

    /* 4B. DirectWrite Hit-Testing, Line/Cluster Metrics, Fallback & TextAnalyzer (18 probes) */
    {
        void *dw = NULL, *fmt = NULL, *laySingle = NULL, *layWrap = NULL;
        if (DWriteCreateFactory_)
            DWriteCreateFactory_(0 /* SHARED */, &p19_iid_dw_fac, &dw);
        if (dw)
            P19_M(dw, 15, HRESULT, (void *, const WCHAR *, void *, UINT, UINT, UINT, FLOAT, const WCHAR *, void **))
                (dw, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-US", &fmt);
        if (dw && fmt) {
            P19_M(dw, 18, HRESULT, (void *, const WCHAR *, UINT32, void *, FLOAT, FLOAT, void **))
                (dw, L"ABCDEF", 6, fmt, 400.0f, 100.0f, &laySingle);
            P19_M(dw, 18, HRESULT, (void *, const WCHAR *, UINT32, void *, FLOAT, FLOAT, void **))
                (dw, L"Hello World\nSecond Line", 23, fmt, 65.0f, 200.0f, &layWrap);
        }

        PROBE_BEGIN("p19.d2d.dw.hit_point_inside");
            if (!laySingle) { _ret = P19_MISSING; }
            else {
                BOOL tr = FALSE, in = FALSE; P19_DW_HIT_METRICS hm; memset(&hm, 0, sizeof(hm));
                HRESULT hr = P19_M(laySingle, 64, HRESULT, (void *, FLOAT, FLOAT, BOOL *, BOOL *, P19_DW_HIT_METRICS *))
                    (laySingle, 2.0f, 4.0f, &tr, &in, &hm);
                _ret = (SUCCEEDED(hr) && in && hm.textPosition == 0 && hm.length == 1 && hm.width > 0.0f) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "in=%d pos=%u len=%u", !!in, hm.textPosition, hm.length);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.dw.hit_point_oob_right");
            if (!laySingle) { _ret = P19_MISSING; }
            else {
                BOOL tr = FALSE, in = TRUE; P19_DW_HIT_METRICS hm; memset(&hm, 0, sizeof(hm));
                HRESULT hr = P19_M(laySingle, 64, HRESULT, (void *, FLOAT, FLOAT, BOOL *, BOOL *, P19_DW_HIT_METRICS *))
                    (laySingle, 9999.0f, 4.0f, &tr, &in, &hm);
                _ret = (SUCCEEDED(hr) && !in && tr && hm.textPosition == 5) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "in=%d tr=%d pos=%u", !!in, !!tr, hm.textPosition);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.dw.hit_point_oob_neg");
            if (!laySingle) { _ret = P19_MISSING; }
            else {
                BOOL tr = TRUE, in = TRUE; P19_DW_HIT_METRICS hm; memset(&hm, 0, sizeof(hm));
                HRESULT hr = P19_M(laySingle, 64, HRESULT, (void *, FLOAT, FLOAT, BOOL *, BOOL *, P19_DW_HIT_METRICS *))
                    (laySingle, -50.0f, -50.0f, &tr, &in, &hm);
                _ret = (SUCCEEDED(hr) && !in && !tr && hm.textPosition == 0) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "in=%d tr=%d pos=%u", !!in, !!tr, hm.textPosition);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.dw.hit_pos_lead_trail");
            if (!laySingle) { _ret = P19_MISSING; }
            else {
                FLOAT x0 = 0, y0 = 0, x1 = 0, y1 = 0;
                P19_DW_HIT_METRICS m0, m1; memset(&m0, 0, sizeof(m0)); memset(&m1, 0, sizeof(m1));
                HRESULT h0 = P19_M(laySingle, 65, HRESULT, (void *, UINT32, BOOL, FLOAT *, FLOAT *, P19_DW_HIT_METRICS *))(laySingle, 2, FALSE, &x0, &y0, &m0);
                HRESULT h1 = P19_M(laySingle, 65, HRESULT, (void *, UINT32, BOOL, FLOAT *, FLOAT *, P19_DW_HIT_METRICS *))(laySingle, 2, TRUE, &x1, &y1, &m1);
                FLOAT diff = (x1 - x0) - m0.width;
                if (diff < 0.0f) diff = -diff;
                _ret = (SUCCEEDED(h0) && SUCCEEDED(h1) && x1 > x0 && diff < 0.5f) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.dw.hit_pos_oob");
            if (!laySingle) { _ret = P19_MISSING; }
            else {
                FLOAT x = 0, y = 0; P19_DW_HIT_METRICS m; memset(&m, 0, sizeof(m));
                HRESULT hr = P19_M(laySingle, 65, HRESULT, (void *, UINT32, BOOL, FLOAT *, FLOAT *, P19_DW_HIT_METRICS *))(laySingle, 999, FALSE, &x, &y, &m);
                _ret = (SUCCEEDED(hr) && x > 0.0f) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.dw.hit_range");
            if (!laySingle) { _ret = P19_MISSING; }
            else {
                P19_DW_HIT_METRICS arr[4]; memset(arr, 0, sizeof(arr)); UINT32 cnt = 0;
                HRESULT hr = P19_M(laySingle, 66, HRESULT, (void *, UINT32, UINT32, FLOAT, FLOAT, P19_DW_HIT_METRICS *, UINT32, UINT32 *))
                    (laySingle, 1, 3, 0.0f, 0.0f, arr, 4, &cnt);
                _ret = (SUCCEEDED(hr) && cnt == 1 && arr[0].textPosition == 1 && arr[0].length == 3 && arr[0].width > 0.0f) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "cnt=%u pos=%u len=%u", cnt, arr[0].textPosition, arr[0].length);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.dw.hit_range_small_buf");
            if (!laySingle) { _ret = P19_MISSING; }
            else {
                UINT32 cnt = 0;
                HRESULT hr = P19_M(laySingle, 66, HRESULT, (void *, UINT32, UINT32, FLOAT, FLOAT, P19_DW_HIT_METRICS *, UINT32, UINT32 *))
                    (laySingle, 1, 3, 0.0f, 0.0f, NULL, 0, &cnt);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "cnt=%u", cnt);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.dw.line_metrics_wrap");
            if (!layWrap) { _ret = P19_MISSING; }
            else {
                P19_DW_LINE_METRICS lm[8]; memset(lm, 0, sizeof(lm)); UINT32 cnt = 0;
                HRESULT hr = P19_M(layWrap, 59, HRESULT, (void *, P19_DW_LINE_METRICS *, UINT32, UINT32 *))(layWrap, lm, 8, &cnt);
                UINT32 sum = 0, nl = 0;
                for (UINT32 i = 0; i < cnt && i < 8; i++) { sum += lm[i].length; nl += lm[i].newlineLength; }
                _ret = (SUCCEEDED(hr) && cnt >= 3 && sum == 23 && nl == 1) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "ge3=%d sum=%u nl=%u", cnt >= 3, sum, nl);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.dw.line_metrics_small_buf");
            if (!layWrap) { _ret = P19_MISSING; }
            else {
                UINT32 cnt = 0;
                HRESULT hr = P19_M(layWrap, 59, HRESULT, (void *, P19_DW_LINE_METRICS *, UINT32, UINT32 *))(layWrap, NULL, 0, &cnt);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "ge3=%d", cnt >= 3);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.dw.cluster_metrics");
            if (!laySingle) { _ret = P19_MISSING; }
            else {
                P19_DW_CLUSTER_METRICS cm[8]; memset(cm, 0, sizeof(cm)); UINT32 cnt = 0;
                HRESULT hr = P19_M(laySingle, 62, HRESULT, (void *, P19_DW_CLUSTER_METRICS *, UINT32, UINT32 *))(laySingle, cm, 8, &cnt);
                int all_ok = (cnt == 6);
                for (UINT32 i = 0; i < cnt && i < 6; i++)
                    if (cm[i].length != 1 || cm[i].width <= 0.0f) all_ok = 0;
                _ret = (SUCCEEDED(hr) && all_ok) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "cnt=%u", cnt);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.dw.cluster_metrics_small_buf");
            if (!laySingle) { _ret = P19_MISSING; }
            else {
                UINT32 cnt = 0;
                HRESULT hr = P19_M(laySingle, 62, HRESULT, (void *, P19_DW_CLUSTER_METRICS *, UINT32, UINT32 *))(laySingle, NULL, 0, &cnt);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "cnt=%u", cnt);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        /* IDWriteFactory2 -> GetSystemFontFallback -> MapCharacters */
        void *dw2 = NULL, *fb = NULL;
        PROBE_BEGIN("p19.d2d.dw.fallback_get");
            if (!dw) { _ret = P19_MISSING; }
            else {
                HRESULT hr = P19_M(dw, 0, HRESULT, (void *, const GUID *, void **))(dw, &p19_iid_dw_fac2, &dw2);
                if (SUCCEEDED(hr) && dw2)
                    hr = P19_M(dw2, 26, HRESULT, (void *, void **))(dw2, &fb);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        static const WCHAR w_lat[] = L"Hello";
        static const WCHAR w_cjk[] = { 0x4E2D, 0x6587, 0 };
        static const WCHAR w_emo[] = { 0xD83D, 0xDE00, 0 }; /* U+1F600 */
        static const struct { const char *id; const WCHAR *txt; UINT32 len; } fb_cases[] = {
            { "p19.d2d.dw.fallback_latin", w_lat, 5 },
            { "p19.d2d.dw.fallback_cjk",   w_cjk, 2 },
            { "p19.d2d.dw.fallback_emoji", w_emo, 2 },
        };
        for (size_t i = 0; i < P19_N(fb_cases); i++) {
            PROBE_BEGIN(fb_cases[i].id);
                if (!fb) { _ret = P19_MISSING; }
                else {
                    P19_DW_SRC src = { (void **)&g_p19_dwsrc_vtbl, fb_cases[i].txt, fb_cases[i].len, L"en-US" };
                    UINT32 mlen = 0; void *mfont = NULL; FLOAT scale = 0.0f;
                    HRESULT hr = P19_M(fb, 3, HRESULT, (void *, void *, UINT32, UINT32, void *, const WCHAR *, UINT, UINT, UINT, UINT32 *, void **, FLOAT *))
                        (fb, &src, 0, fb_cases[i].len, NULL, L"Arial", 400, 0, 5, &mlen, &mfont, &scale);
                    int has_f = (mfont != NULL);
                    p19_release(mfont);
                    _ret = (SUCCEEDED(hr) && mlen == fb_cases[i].len && scale > 0.0f) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "mlen=%u font=%d", mlen, has_f);
                    SetLastError(GLE_SENTINEL);
                }
            PROBE_END();
        }

        /* IDWriteTextAnalyzer: AnalyzeScript & AnalyzeBidi */
        void *an = NULL;
        if (dw) P19_M(dw, 21, HRESULT, (void *, void **))(dw, &an);

        PROBE_BEGIN("p19.d2d.dw.analyze_script_mixed");
            if (!an) { _ret = P19_MISSING; }
            else {
                static const WCHAR mix[] = { 'H','e','l','l','o',' ', 0x0645,0x0631,0x062D,0x0628,0x0627, 0 };
                P19_DW_SRC src = { (void **)&g_p19_dwsrc_vtbl, mix, 11, L"en-US" };
                P19_DW_SINK sk; memset(&sk, 0, sizeof(sk)); sk.vtbl = (void **)&g_p19_dwsink_vtbl;
                HRESULT hr = P19_M(an, 3, HRESULT, (void *, void *, UINT32, UINT32, void *))(an, &src, 0, 11, &sk);
                int diff = (sk.script_runs >= 2 && sk.scripts[0] != sk.scripts[sk.script_runs - 1]);
                _ret = (SUCCEEDED(hr) && sk.script_covered == 11 && diff) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "runs=%u cov=%u diff=%d", sk.script_runs, sk.script_covered, diff);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.dw.analyze_bidi_arabic_digits");
            if (!an) { _ret = P19_MISSING; }
            else {
                /* "Hi <Arabic 5 chars> 123" -> LTR(0), RTL(1), digits inside RTL(2) */
                static const WCHAR bidi[] = { 'H','i',' ', 0x0645,0x0631,0x062D,0x0628,0x0627, ' ','1','2','3', 0 };
                P19_DW_SRC src = { (void **)&g_p19_dwsrc_vtbl, bidi, 12, L"en-US" };
                P19_DW_SINK sk; memset(&sk, 0, sizeof(sk)); sk.vtbl = (void **)&g_p19_dwsink_vtbl;
                HRESULT hr = P19_M(an, 4, HRESULT, (void *, void *, UINT32, UINT32, void *))(an, &src, 0, 12, &sk);
                int ok = (SUCCEEDED(hr) && sk.bidi_levels[0] == 0 && sk.bidi_levels[3] == 1 && sk.bidi_levels[9] == 2);
                _ret = ok ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "lvl=%u,%u,%u", sk.bidi_levels[0], sk.bidi_levels[3], sk.bidi_levels[9]);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.d2d.dw.analyze_bidi_hebrew");
            if (!an) { _ret = P19_MISSING; }
            else {
                static const WCHAR heb[] = { 0x05E9,0x05DC,0x05D5,0x05DD, 0 };
                P19_DW_SRC src = { (void **)&g_p19_dwsrc_vtbl, heb, 4, L"he-IL" };
                P19_DW_SINK sk; memset(&sk, 0, sizeof(sk)); sk.vtbl = (void **)&g_p19_dwsink_vtbl;
                HRESULT hr = P19_M(an, 4, HRESULT, (void *, void *, UINT32, UINT32, void *))(an, &src, 0, 4, &sk);
                _ret = (SUCCEEDED(hr) && sk.bidi_levels[0] == 1 && sk.bidi_levels[3] == 1) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "lvl=%u", sk.bidi_levels[0]);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        p19_release(an); p19_release(fb); p19_release(dw2);
        p19_release(layWrap); p19_release(laySingle); p19_release(fmt); p19_release(dw);
    }
}

/* ================================================================== 5. p19.shell.* */

#pragma pack(push, 1)
typedef struct {
    WORD  wFormatTag;
    WORD  nChannels;
    DWORD nSamplesPerSec;
    DWORD nAvgBytesPerSec;
    WORD  nBlockAlign;
    WORD  wBitsPerSample;
    WORD  cbSize;
} P19_WAVEFORMATEX;

typedef struct {
    WORD  wMid;
    WORD  wPid;
    UINT  vDriverVersion;
    WCHAR szPname[32];
    DWORD dwFormats;
    WORD  wChannels;
    WORD  wReserved1;
    DWORD dwSupport;
} P19_WAVEOUTCAPSW;

typedef struct {
    UINT wPeriodMin;
    UINT wPeriodMax;
} P19_TIMECAPS;

typedef struct {
    DWORD  dwFlags;
    DWORD  fccIOProc;
    void  *pIOProc;
    UINT   wErrorRet;
    HANDLE htask;
    LONG   cchBuffer;
    char  *pchBuffer;
    char  *pchNext;
    char  *pchEndRead;
    char  *pchEndWrite;
    LONG   lBufOffset;
    LONG   lDiskOffset;
    DWORD  adwInfo[3];
    DWORD  dwReserved1;
    DWORD  dwReserved2;
    HANDLE hmmio;
} P19_MMIOINFO;

typedef struct {
    DWORD ckid;
    DWORD cksize;
    DWORD fccType;
    DWORD dwDataOffset;
    DWORD dwFlags;
} P19_MMCKINFO;
#pragma pack(pop)

typedef struct {
    DWORD  SessionId;
    DWORD  ProcessId;
    LPWSTR pProcessName;
    PSID   pUserSid;
} P19_WTS_PROCESS_INFOW;

static BOOL CALLBACK p19_dsound_enum_cb(LPGUID lpGuid, LPCWSTR desc, LPCWSTR mod, LPVOID ctx)
{
    int *cnt = (int *)ctx;
    (void)lpGuid; (void)desc; (void)mod;
    (*cnt)++;
    return TRUE;
}

static DWORD p19_fourcc(char a, char b, char c, char d)
{
    return (DWORD)(BYTE)a | ((DWORD)(BYTE)b << 8) | ((DWORD)(BYTE)c << 16) | ((DWORD)(BYTE)d << 24);
}

static const GUID p19_mf_mt_major   = {0x48eba18e,0xf8c9,0x4687,{0xbf,0x11,0x0a,0x74,0xc9,0xf9,0x6a,0x8f}};
static const GUID p19_mf_mt_subtype = {0xf7e34c9a,0x42e8,0x4714,{0xb7,0x4b,0xcb,0x29,0xd7,0x2c,0x35,0xe5}};
static const GUID p19_mf_mt_audio   = {0x73647561,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID p19_mf_fmt_pcm    = {0x00000001,0x0000,0x0010,{0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};

static void probe_p19_shell(void)
{
    /* 5A. Shlwapi formatting, SHCreateMemStream, SHStrDupW, CommandLineToArgvW (18 probes) */
    {
        P19_FN("shlwapi.dll", HRESULT, PathMatchSpecExW, (LPCWSTR, LPCWSTR, DWORD));
        P19_FN("shlwapi.dll", PWSTR, StrFormatByteSizeW, (LONGLONG, PWSTR, UINT));
        P19_FN("shlwapi.dll", HRESULT, StrFormatByteSizeEx, (ULONGLONG, DWORD, PWSTR, UINT));
        P19_FN("shlwapi.dll", PWSTR, StrFormatKBSizeW, (LONGLONG, PWSTR, UINT));
        P19_FN("shlwapi.dll", void *, SHCreateMemStream, (const BYTE *, UINT));
        if (!SHCreateMemStream_)
            SHCreateMemStream_ = (void *(WINAPI *)(const BYTE *, UINT))gpa_ord("shlwapi.dll", 12);
        P19_FN("shlwapi.dll", HRESULT, SHStrDupW, (LPCWSTR, LPWSTR *));
        P19_FN("shell32.dll", LPWSTR *, CommandLineToArgvW, (LPCWSTR, int *));
        P19_FN("ole32.dll", void, CoTaskMemFree, (LPVOID));

        PROBE_BEGIN("p19.shell.path_match_multi_hit");
            _ret = PathMatchSpecExW_ ? (uint32_t)PathMatchSpecExW_(L"foo.log", L"*.txt;*.log", 1 /* PMSF_MULTIPLE */) : P19_MISSING;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p19.shell.path_match_multi_miss");
            _ret = PathMatchSpecExW_ ? (uint32_t)PathMatchSpecExW_(L"foo.bin", L"*.txt;*.log", 1) : P19_MISSING;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p19.shell.path_match_normal_semi");
            _ret = PathMatchSpecExW_ ? (uint32_t)PathMatchSpecExW_(L"foo.log", L"*.txt;*.log", 0 /* PMSF_NORMAL */) : P19_MISSING;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        static const struct { const char *id; LONGLONG val; } bs_cases[] = {
            { "p19.shell.fmt_bytes_0",    0 },
            { "p19.shell.fmt_bytes_512",  512 },
            { "p19.shell.fmt_bytes_1024", 1024 },
            { "p19.shell.fmt_bytes_1536", 1536 },
            { "p19.shell.fmt_bytes_1mb",  1048576 },
        };
        for (size_t i = 0; i < P19_N(bs_cases); i++) {
            PROBE_BEGIN(bs_cases[i].id);
                if (!StrFormatByteSizeW_) { _ret = P19_MISSING; }
                else {
                    WCHAR out[64]; out[0] = 0;
                    PWSTR r = StrFormatByteSizeW_(bs_cases[i].val, out, (UINT)P19_N(out));
                    _ret = (r == out && out[0] != 0) ? 1u : 0u;
                    snprintf(_extra, sizeof(_extra), "s=%s", p19_norm_size(out, 0));
                    SetLastError(GLE_SENTINEL);
                }
            PROBE_END();
        }

        PROBE_BEGIN("p19.shell.fmt_bytes_ex_modes");
            if (!StrFormatByteSizeEx_) { _ret = P19_MISSING; }
            else {
                WCHAR o1[64], o2[64]; o1[0] = o2[0] = 0;
                HRESULT h1 = StrFormatByteSizeEx_(1595, 1 /* ROUND */, o1, 64);
                HRESULT h2 = StrFormatByteSizeEx_(1595, 2 /* TRUNC */, o2, 64);
                _ret = (SUCCEEDED(h1) && SUCCEEDED(h2)) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "r=%s t=%s", p19_norm_size(o1, 0), p19_norm_size(o2, 0));
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.fmt_kb_size");
            if (!StrFormatKBSizeW_) { _ret = P19_MISSING; }
            else {
                WCHAR o1[64], o2[64]; o1[0] = o2[0] = 0;
                PWSTR r1 = StrFormatKBSizeW_(0, o1, 64);
                PWSTR r2 = StrFormatKBSizeW_(1048576, o2, 64);
                _ret = (r1 == o1 && r2 == o2 && wcsstr(o1, L"KB") != NULL && wcsstr(o2, L"KB") != NULL) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "z=%s m=%s", p19_norm_size(o1, 1), p19_norm_size(o2, 1));
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.mem_stream_rw");
            if (!SHCreateMemStream_) { _ret = P19_MISSING; }
            else {
                static const BYTE init[] = "Hello19";
                void *stm = SHCreateMemStream_(init, 7);
                int ok = 0;
                if (stm) {
                    char r1[16], r2[16]; memset(r1, 0, sizeof(r1)); memset(r2, 0, sizeof(r2));
                    ULONG n1 = 0, w1 = 0, n2 = 0;
                    HRESULT h1 = P19_M(stm, 3, HRESULT, (void *, void *, ULONG, ULONG *))(stm, r1, 7, &n1);
                    p19_stm_seek0(stm, NULL);
                    HRESULT h2 = P19_M(stm, 4, HRESULT, (void *, const void *, ULONG, ULONG *))(stm, "XX", 2, &w1);
                    p19_stm_seek0(stm, NULL);
                    HRESULT h3 = P19_M(stm, 3, HRESULT, (void *, void *, ULONG, ULONG *))(stm, r2, 7, &n2);
                    ok = (SUCCEEDED(h1) && n1 == 7 && memcmp(r1, "Hello19", 7) == 0 &&
                          SUCCEEDED(h2) && w1 == 2 && SUCCEEDED(h3) && n2 == 7 && memcmp(r2, "XXllo19", 7) == 0);
                    p19_release(stm);
                }
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.shstrdup_ok");
            if (!SHStrDupW_) { _ret = P19_MISSING; }
            else {
                LPWSTR out = NULL;
                HRESULT hr = SHStrDupW_(L"DupMe19", &out);
                int ok = (SUCCEEDED(hr) && out && wcscmp(out, L"DupMe19") == 0);
                if (out && CoTaskMemFree_) CoTaskMemFree_(out);
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.shstrdup_null");
            if (!SHStrDupW_) { _ret = P19_MISSING; }
            else {
                LPWSTR out = (LPWSTR)(uintptr_t)0x1;
                HRESULT hr = SHStrDupW_(NULL, &out);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        /* CommandLineToArgvW backslash-quote matrix */
        PROBE_BEGIN("p19.shell.argv.esc_quote");
            if (!CommandLineToArgvW_) { _ret = P19_MISSING; }
            else {
                int ac = 0; LPWSTR *av = CommandLineToArgvW_(L"app.exe a\\\"b", &ac);
                int ok = (av && ac == 2 && wcscmp(av[1], L"a\"b") == 0);
                snprintf(_extra, sizeof(_extra), "ac=%d a1=%s", ac, (av && ac >= 2) ? p19_a(av[1]) : "-");
                if (av) LocalFree(av);
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.argv.2bs_quote");
            if (!CommandLineToArgvW_) { _ret = P19_MISSING; }
            else {
                int ac = 0; LPWSTR *av = CommandLineToArgvW_(L"app.exe \"a\\\\\" b", &ac);
                int ok = (av && ac == 3 && wcscmp(av[1], L"a\\") == 0 && wcscmp(av[2], L"b") == 0);
                snprintf(_extra, sizeof(_extra), "ac=%d a1=%s a2=%s", ac,
                         (av && ac >= 2) ? p19_a(av[1]) : "-", (av && ac >= 3) ? p19_a(av[2]) : "-");
                if (av) LocalFree(av);
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.argv.3bs_quote");
            if (!CommandLineToArgvW_) { _ret = P19_MISSING; }
            else {
                int ac = 0; LPWSTR *av = CommandLineToArgvW_(L"app.exe \"a\\\\\\\"b\"", &ac);
                int ok = (av && ac == 2 && wcscmp(av[1], L"a\\\"b") == 0);
                snprintf(_extra, sizeof(_extra), "ac=%d a1=%s", ac, (av && ac >= 2) ? p19_a(av[1]) : "-");
                if (av) LocalFree(av);
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.argv.adj_quotes");
            if (!CommandLineToArgvW_) { _ret = P19_MISSING; }
            else {
                int ac = 0; LPWSTR *av = CommandLineToArgvW_(L"app.exe \"a\"\"b\" \"\" c", &ac);
                snprintf(_extra, sizeof(_extra), "ac=%d a1=[%s] a2=[%s]", ac,
                         (av && ac >= 2) ? p19_a(av[1]) : "-", (av && ac >= 3) ? p19_a(av[2]) : "-");
                if (av) LocalFree(av);
                _ret = (uint32_t)ac;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.argv.tabs_and_argv0");
            if (!CommandLineToArgvW_) { _ret = P19_MISSING; }
            else {
                int ac1 = 0, ac2 = 0;
                LPWSTR *av1 = CommandLineToArgvW_(L"\"C:\\a b\\x.exe\"\t\targ1", &ac1);
                LPWSTR *av2 = CommandLineToArgvW_(L"a\\\"b c", &ac2);
                int ok1 = (av1 && ac1 == 2 && wcscmp(av1[0], L"C:\\a b\\x.exe") == 0 && wcscmp(av1[1], L"arg1") == 0);
                snprintf(_extra, sizeof(_extra), "ok1=%d ac2=%d a0=[%s]", ok1, ac2,
                         (av2 && ac2 >= 1) ? p19_a(av2[0]) : "-");
                if (av1) LocalFree(av1);
                if (av2) LocalFree(av2);
                _ret = (ok1 ? 0x10u : 0u) | (uint32_t)(ac2 & 0xFu);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();
    }

    /* 5B. Headless Audio (DirectSound / WinMM / mmio) & Media Foundation (16 probes) */
    {
        P19_FN("dsound.dll", HRESULT, DirectSoundEnumerateW, (BOOL (CALLBACK *)(LPGUID, LPCWSTR, LPCWSTR, LPVOID), LPVOID));
        P19_FN("winmm.dll", UINT, waveOutGetNumDevs, (void));
        P19_FN("winmm.dll", UINT, waveOutGetDevCapsW, (UINT_PTR, P19_WAVEOUTCAPSW *, UINT));
        P19_FN("winmm.dll", UINT, timeGetDevCaps, (P19_TIMECAPS *, UINT));
        P19_FN("winmm.dll", UINT, timeBeginPeriod, (UINT));
        P19_FN("winmm.dll", UINT, timeEndPeriod, (UINT));
        P19_FN("winmm.dll", HANDLE, mmioOpenW, (LPWSTR, P19_MMIOINFO *, DWORD));
        P19_FN("winmm.dll", UINT, mmioDescend, (HANDLE, P19_MMCKINFO *, const P19_MMCKINFO *, UINT));
        P19_FN("winmm.dll", UINT, mmioAscend, (HANDLE, P19_MMCKINFO *, UINT));
        P19_FN("winmm.dll", LONG, mmioRead, (HANDLE, char *, LONG));
        P19_FN("winmm.dll", UINT, mmioClose, (HANDLE, UINT));

        PROBE_BEGIN("p19.shell.dsound.enum");
            if (!DirectSoundEnumerateW_) { _ret = P19_MISSING; }
            else {
                int cnt = 0;
                HRESULT hr = DirectSoundEnumerateW_(p19_dsound_enum_cb, &cnt);
                _ret = (uint32_t)hr;
                snprintf(_extra, sizeof(_extra), "ge0=%d", cnt >= 0 ? 1 : 0);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.winmm.waveout_numdevs");
            if (!waveOutGetNumDevs_) { _ret = P19_MISSING; }
            else {
                UINT n = waveOutGetNumDevs_();
                _ret = (n != 0xFFFFFFFFu) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.winmm.waveout_bad_id");
            if (!waveOutGetDevCapsW_) { _ret = P19_MISSING; }
            else {
                P19_WAVEOUTCAPSW caps; memset(&caps, 0, sizeof(caps));
                _ret = waveOutGetDevCapsW_(9999, &caps, sizeof(caps));
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.winmm.time_dev_caps");
            if (!timeGetDevCaps_) { _ret = P19_MISSING; }
            else {
                P19_TIMECAPS tc; memset(&tc, 0, sizeof(tc));
                UINT r = timeGetDevCaps_(&tc, sizeof(tc));
                _ret = (r == 0 && tc.wPeriodMin >= 1 && tc.wPeriodMax >= tc.wPeriodMin) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.winmm.time_begin_end_1");
            if (!timeBeginPeriod_ || !timeEndPeriod_) { _ret = P19_MISSING; }
            else {
                UINT r1 = timeBeginPeriod_(1);
                UINT r2 = timeEndPeriod_(1);
                _ret = (r1 == 0 && r2 == 0) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "r1=%u r2=%u", r1, r2);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.winmm.time_end_unmatched");
            if (!timeEndPeriod_) { _ret = P19_MISSING; }
            else {
                _ret = timeEndPeriod_(1); /* TIMERR_NOCANDO = 97 */
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.winmm.time_begin_zero");
            if (!timeBeginPeriod_) { _ret = P19_MISSING; }
            else {
                _ret = timeBeginPeriod_(0); /* TIMERR_NOCANDO = 97 */
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        /* Minimal 52-byte in-memory RIFF/WAVE */
        BYTE wav[52];
        memset(wav, 0, sizeof(wav));
        memcpy(wav + 0, "RIFF", 4);  { DWORD s = 44; memcpy(wav + 4, &s, 4); }
        memcpy(wav + 8, "WAVE", 4);
        memcpy(wav + 12, "fmt ", 4); { DWORD s = 16; memcpy(wav + 16, &s, 4); }
        {
            P19_WAVEFORMATEX wf; memset(&wf, 0, sizeof(wf));
            wf.wFormatTag = 1; wf.nChannels = 2; wf.nSamplesPerSec = 44100;
            wf.wBitsPerSample = 16; wf.nBlockAlign = 4; wf.nAvgBytesPerSec = 176400;
            memcpy(wav + 20, &wf, 16);
        }
        memcpy(wav + 36, "data", 4); { DWORD s = 8; memcpy(wav + 40, &s, 4); }
        memcpy(wav + 44, "PCM_DATA", 8);

        PROBE_BEGIN("p19.shell.winmm.mmio_riff_wav");
            if (!mmioOpenW_ || !mmioDescend_ || !mmioAscend_ || !mmioRead_ || !mmioClose_) { _ret = P19_MISSING; }
            else {
                P19_MMIOINFO mi; memset(&mi, 0, sizeof(mi));
                mi.fccIOProc = p19_fourcc('M','E','M',' ');
                mi.pchBuffer = (char *)wav;
                mi.cchBuffer = (LONG)sizeof(wav);
                HANDLE h = mmioOpenW_(NULL, &mi, 0 /* MMIO_READ */);
                int ok = 0;
                if (h) {
                    P19_MMCKINFO ckRiff, ckFmt, ckData;
                    memset(&ckRiff, 0, sizeof(ckRiff)); ckRiff.fccType = p19_fourcc('W','A','V','E');
                    memset(&ckFmt, 0, sizeof(ckFmt));   ckFmt.ckid = p19_fourcc('f','m','t',' ');
                    memset(&ckData, 0, sizeof(ckData)); ckData.ckid = p19_fourcc('d','a','t','a');
                    UINT d1 = mmioDescend_(h, &ckRiff, NULL, 0x0020 /* MMIO_FINDRIFF */);
                    UINT d2 = (d1 == 0) ? mmioDescend_(h, &ckFmt, &ckRiff, 0x0010 /* MMIO_FINDCHUNK */) : d1;
                    P19_WAVEFORMATEX rwf; memset(&rwf, 0, sizeof(rwf));
                    LONG nr = (d2 == 0) ? mmioRead_(h, (char *)&rwf, 16) : 0;
                    UINT a1 = (d2 == 0) ? mmioAscend_(h, &ckFmt, 0) : 1;
                    UINT d3 = (a1 == 0) ? mmioDescend_(h, &ckData, &ckRiff, 0x0010) : a1;
                    char dbytes[9]; memset(dbytes, 0, sizeof(dbytes));
                    LONG nr2 = (d3 == 0) ? mmioRead_(h, dbytes, 8) : 0;
                    mmioClose_(h, 0);
                    ok = (d1 == 0 && d2 == 0 && nr == 16 && rwf.nSamplesPerSec == 44100 && rwf.nChannels == 2 &&
                          a1 == 0 && d3 == 0 && ckData.cksize == 8 && nr2 == 8 && memcmp(dbytes, "PCM_DATA", 8) == 0);
                }
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.winmm.mmio_missing_chunk");
            if (!mmioOpenW_ || !mmioDescend_ || !mmioClose_) { _ret = P19_MISSING; }
            else {
                P19_MMIOINFO mi; memset(&mi, 0, sizeof(mi));
                mi.fccIOProc = p19_fourcc('M','E','M',' ');
                mi.pchBuffer = (char *)wav;
                mi.cchBuffer = (LONG)sizeof(wav);
                HANDLE h = mmioOpenW_(NULL, &mi, 0);
                UINT r = 0;
                if (h) {
                    P19_MMCKINFO ckRiff, ckBad;
                    memset(&ckRiff, 0, sizeof(ckRiff)); ckRiff.fccType = p19_fourcc('W','A','V','E');
                    memset(&ckBad, 0, sizeof(ckBad));   ckBad.ckid = p19_fourcc('N','O','P','E');
                    mmioDescend_(h, &ckRiff, NULL, 0x0020);
                    r = mmioDescend_(h, &ckBad, &ckRiff, 0x0010);
                    mmioClose_(h, 0);
                }
                _ret = r; /* MMIOERR_CHUNKNOTFOUND = 265 (0x109) */
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        /* Media Foundation headless primitives */
        P19_FN("mfplat.dll", HRESULT, MFStartup, (ULONG, DWORD));
        P19_FN("mfplat.dll", HRESULT, MFShutdown, (void));
        P19_FN("mfplat.dll", HRESULT, MFCreateEventQueue, (void **));
        P19_FN("mfplat.dll", HRESULT, MFCreateAsyncResult, (void *, void *, void *, void **));
        P19_FN("mfplat.dll", HRESULT, MFCreateMediaType, (void **));
        P19_FN("mfplat.dll", HRESULT, MFInitMediaTypeFromWaveFormatEx, (void *, const P19_WAVEFORMATEX *, UINT32));
        P19_FN("mfplat.dll", HRESULT, MFCreateWaveFormatExFromMFMediaType, (void *, P19_WAVEFORMATEX **, UINT32 *, UINT32));
        P19_FN("mfplat.dll", HRESULT, MFCreateStreamDescriptor, (DWORD, DWORD, void **, void **));
        if (!MFCreateStreamDescriptor_)
            MFCreateStreamDescriptor_ = (HRESULT (WINAPI *)(DWORD, DWORD, void **, void **))gpa("mf.dll", "MFCreateStreamDescriptor");
        P19_FN("mfplat.dll", HRESULT, MFCreatePresentationDescriptor, (DWORD, void **, void **));
        if (!MFCreatePresentationDescriptor_)
            MFCreatePresentationDescriptor_ = (HRESULT (WINAPI *)(DWORD, void **, void **))gpa("mf.dll", "MFCreatePresentationDescriptor");
        P19_FN("ole32.dll", void, CoTaskMemFree, (LPVOID));
        P19_FN("ole32.dll", HRESULT, PropVariantClear, (P19_PROPVARIANT *));

        int mf_up = (MFStartup_ && SUCCEEDED(MFStartup_(0x00020070u, 0)));
        void *evq = NULL;
        if (mf_up && MFCreateEventQueue_) MFCreateEventQueue_(&evq);

        PROBE_BEGIN("p19.shell.mf.event_queue_roundtrip");
            if (!evq) { _ret = P19_MISSING; }
            else {
                P19_PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
                pv.vt = 19 /* VT_UI4 */; pv.u.ulVal = 0x12345678u;
                HRESULT hq = P19_M(evq, 7, HRESULT, (void *, DWORD, const GUID *, HRESULT, const P19_PROPVARIANT *))
                    (evq, 77 /* custom met */, &p19_guid_null, S_OK, &pv);
                void *ev = NULL;
                HRESULT hg = SUCCEEDED(hq) ? P19_M(evq, 3, HRESULT, (void *, DWORD, void **))(evq, 1 /* NO_WAIT */, &ev) : hq;
                DWORD met = 0; HRESULT est = E_FAIL;
                P19_PROPVARIANT out; memset(&out, 0, sizeof(out));
                if (SUCCEEDED(hg) && ev) {
                    P19_M(ev, 33, HRESULT, (void *, DWORD *))(ev, &met);
                    P19_M(ev, 35, HRESULT, (void *, HRESULT *))(ev, &est);
                    P19_M(ev, 36, HRESULT, (void *, P19_PROPVARIANT *))(ev, &out);
                    p19_release(ev);
                }
                int ok = (SUCCEEDED(hq) && SUCCEEDED(hg) && met == 77 && est == S_OK && out.vt == 19 && out.u.ulVal == 0x12345678u);
                if (PropVariantClear_) PropVariantClear_(&out);
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.mf.event_queue_empty");
            if (!evq) { _ret = P19_MISSING; }
            else {
                void *ev = NULL;
                HRESULT hr = P19_M(evq, 3, HRESULT, (void *, DWORD, void **))(evq, 1 /* NO_WAIT */, &ev);
                p19_release(ev);
                _ret = (uint32_t)hr; /* MF_E_NO_EVENTS_AVAILABLE = 0xC00D3E80 */
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.mf.event_queue_shutdown");
            if (!evq) { _ret = P19_MISSING; }
            else {
                HRESULT hs = P19_M(evq, 9, HRESULT, (void *))(evq);
                void *ev = NULL;
                HRESULT hg = P19_M(evq, 3, HRESULT, (void *, DWORD, void **))(evq, 1, &ev);
                HRESULT hq = P19_M(evq, 7, HRESULT, (void *, DWORD, const GUID *, HRESULT, const P19_PROPVARIANT *))(evq, 1, &p19_guid_null, S_OK, NULL);
                p19_release(ev);
                _ret = (SUCCEEDED(hs) && (uint32_t)hg == 0xC00D3E85u && (uint32_t)hq == 0xC00D3E85u) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "hg=0x%08lx hq=0x%08lx", (unsigned long)(uint32_t)hg, (unsigned long)(uint32_t)hq);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();
        p19_release(evq);

        PROBE_BEGIN("p19.shell.mf.async_result");
            if (!mf_up || !MFCreateAsyncResult_ || !MFCreateMediaType_) { _ret = P19_MISSING; }
            else {
                void *stObj = NULL, *ar = NULL;
                MFCreateMediaType_(&stObj);
                HRESULT hr = MFCreateAsyncResult_(NULL, NULL, stObj, &ar);
                int ok = 0;
                if (SUCCEEDED(hr) && ar) {
                    HRESULT s0 = P19_M(ar, 4, HRESULT, (void *))(ar);
                    P19_M(ar, 5, HRESULT, (void *, HRESULT))(ar, E_FAIL);
                    HRESULT s1 = P19_M(ar, 4, HRESULT, (void *))(ar);
                    void *stNoRef = P19_M(ar, 7, void *, (void *))(ar);
                    ok = (s0 == S_OK && s1 == E_FAIL && stNoRef == stObj);
                    p19_release(ar);
                }
                p19_release(stObj);
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.mf.stream_pres_desc");
            if (!mf_up || !MFCreateMediaType_ || !MFCreateStreamDescriptor_ || !MFCreatePresentationDescriptor_) { _ret = P19_MISSING; }
            else {
                void *mt = NULL, *sd = NULL, *pd = NULL;
                HRESULT hr = MFCreateMediaType_(&mt);
                if (SUCCEEDED(hr)) {
                    P19_M(mt, 24, HRESULT, (void *, const GUID *, const GUID *))(mt, &p19_mf_mt_major, &p19_mf_mt_audio);
                    P19_M(mt, 24, HRESULT, (void *, const GUID *, const GUID *))(mt, &p19_mf_mt_subtype, &p19_mf_fmt_pcm);
                    hr = MFCreateStreamDescriptor_(7, 1, &mt, &sd);
                }
                if (SUCCEEDED(hr)) hr = MFCreatePresentationDescriptor_(1, &sd, &pd);
                int ok = 0;
                if (SUCCEEDED(hr) && pd && sd) {
                    DWORD sid = 0, scnt = 0;
                    BOOL sel1 = FALSE, sel2 = TRUE;
                    void *sdOut = NULL;
                    P19_M(sd, 33, HRESULT, (void *, DWORD *))(sd, &sid);
                    P19_M(pd, 33, HRESULT, (void *, DWORD *))(pd, &scnt);
                    P19_M(pd, 35, HRESULT, (void *, DWORD))(pd, 0); /* SelectStream */
                    P19_M(pd, 34, HRESULT, (void *, DWORD, BOOL *, void **))(pd, 0, &sel1, &sdOut);
                    p19_release(sdOut); sdOut = NULL;
                    P19_M(pd, 36, HRESULT, (void *, DWORD))(pd, 0); /* DeselectStream */
                    P19_M(pd, 34, HRESULT, (void *, DWORD, BOOL *, void **))(pd, 0, &sel2, &sdOut);
                    p19_release(sdOut);
                    ok = (sid == 7 && scnt == 1 && sel1 && !sel2);
                }
                p19_release(pd); p19_release(sd); p19_release(mt);
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.mf.waveformat_roundtrip");
            if (!mf_up || !MFCreateMediaType_ || !MFInitMediaTypeFromWaveFormatEx_ || !MFCreateWaveFormatExFromMFMediaType_) { _ret = P19_MISSING; }
            else {
                P19_WAVEFORMATEX inW; memset(&inW, 0, sizeof(inW));
                inW.wFormatTag = 1; inW.nChannels = 2; inW.nSamplesPerSec = 48000;
                inW.wBitsPerSample = 16; inW.nBlockAlign = 4; inW.nAvgBytesPerSec = 192000;
                void *mt = NULL;
                P19_WAVEFORMATEX *outW = NULL; UINT32 cbOut = 0;
                HRESULT hr = MFCreateMediaType_(&mt);
                if (SUCCEEDED(hr)) hr = MFInitMediaTypeFromWaveFormatEx_(mt, &inW, sizeof(inW));
                if (SUCCEEDED(hr)) hr = MFCreateWaveFormatExFromMFMediaType_(mt, &outW, &cbOut, 0);
                int ok = (SUCCEEDED(hr) && outW && cbOut >= sizeof(P19_WAVEFORMATEX) &&
                          outW->wFormatTag == 1 && outW->nChannels == 2 && outW->nSamplesPerSec == 48000 &&
                          outW->wBitsPerSample == 16 && outW->nBlockAlign == 4 && outW->nAvgBytesPerSec == 192000);
                if (outW && CoTaskMemFree_) CoTaskMemFree_(outW);
                p19_release(mt);
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.mf.waveformat_empty_mt");
            if (!mf_up || !MFCreateMediaType_ || !MFCreateWaveFormatExFromMFMediaType_) { _ret = P19_MISSING; }
            else {
                void *mt = NULL; P19_WAVEFORMATEX *outW = NULL; UINT32 cbOut = 0;
                HRESULT hr = MFCreateMediaType_(&mt);
                if (SUCCEEDED(hr)) hr = MFCreateWaveFormatExFromMFMediaType_(mt, &outW, &cbOut, 0);
                if (outW && CoTaskMemFree_) CoTaskMemFree_(outW);
                p19_release(mt);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        if (mf_up && MFShutdown_) MFShutdown_();
    }

    /* 5C. Process & WTS Counters (10 probes) */
    {
        P19_FN("kernel32.dll", BOOL, GetProcessHandleCount, (HANDLE, PDWORD));
        P19_FN("kernel32.dll", BOOL, GetProcessIoCounters, (HANDLE, PIO_COUNTERS));
        P19_FN("kernel32.dll", BOOL, GetProcessWorkingSetSizeEx, (HANDLE, PSIZE_T, PSIZE_T, PDWORD));
        P19_FN("kernel32.dll", BOOL, ProcessIdToSessionId, (DWORD, DWORD *));
        P19_FN("wtsapi32.dll", BOOL, WTSQuerySessionInformationW, (HANDLE, DWORD, UINT, LPWSTR *, DWORD *));
        P19_FN("wtsapi32.dll", BOOL, WTSEnumerateProcessesW, (HANDLE, DWORD, DWORD, P19_WTS_PROCESS_INFOW **, DWORD *));
        P19_FN("wtsapi32.dll", void, WTSFreeMemory, (PVOID));

        PROBE_BEGIN("p19.shell.proc.handle_count_delta");
            if (!GetProcessHandleCount_) { _ret = P19_MISSING; }
            else {
                DWORD c0 = 0, c1 = 0, c2 = 0;
                BOOL b0 = GetProcessHandleCount_(GetCurrentProcess(), &c0);
                HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
                BOOL b1 = GetProcessHandleCount_(GetCurrentProcess(), &c1);
                if (ev) CloseHandle(ev);
                BOOL b2 = GetProcessHandleCount_(GetCurrentProcess(), &c2);
                _ret = (b0 && b1 && b2 && ev && c1 == c0 + 1 && c2 == c0) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "d1=%ld d2=%ld", (long)(c1 - c0), (long)(c2 - c0));
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.proc.handle_count_bad");
            if (!GetProcessHandleCount_) { _ret = P19_MISSING; }
            else {
                DWORD c = 0;
                _ret = GetProcessHandleCount_(g_bogus_h, &c) ? 1u : 0u;
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.proc.io_counters_rw");
            if (!GetProcessIoCounters_) { _ret = P19_MISSING; }
            else {
                IO_COUNTERS io0, io1; memset(&io0, 0, sizeof(io0)); memset(&io1, 0, sizeof(io1));
                BOOL b0 = GetProcessIoCounters_(GetCurrentProcess(), &io0);
                WCHAR fp[MAX_PATH];
                swprintf(fp, P19_N(fp), L"%ls\\tt_p19_io_%lu.bin", g_tmp_dir, (unsigned long)GetCurrentProcessId());
                HANDLE hf = CreateFileW(fp, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    static BYTE blk[4096];
                    DWORD nw = 0, nr = 0;
                    WriteFile(hf, blk, sizeof(blk), &nw, NULL);
                    SetFilePointer(hf, 0, NULL, FILE_BEGIN);
                    ReadFile(hf, blk, sizeof(blk), &nr, NULL);
                    CloseHandle(hf);
                }
                BOOL b1 = GetProcessIoCounters_(GetCurrentProcess(), &io1);
                int ok = (b0 && b1 &&
                          io1.WriteOperationCount > io0.WriteOperationCount &&
                          io1.WriteTransferCount >= io0.WriteTransferCount + 4096 &&
                          io1.ReadOperationCount > io0.ReadOperationCount &&
                          io1.ReadTransferCount >= io0.ReadTransferCount + 4096);
                _ret = ok ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.proc.io_counters_null");
            if (!GetProcessIoCounters_) { _ret = P19_MISSING; }
            else { _ret = GetProcessIoCounters_(GetCurrentProcess(), NULL) ? 1u : 0u; }
        PROBE_END();

        PROBE_BEGIN("p19.shell.proc.working_set_ex");
            if (!GetProcessWorkingSetSizeEx_) { _ret = P19_MISSING; }
            else {
                SIZE_T mn = 0, mx = 0; DWORD fl = 0;
                BOOL ok = GetProcessWorkingSetSizeEx_(GetCurrentProcess(), &mn, &mx, &fl);
                _ret = (ok && mn > 0 && mx >= mn) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.wts.query_session_id");
            if (!WTSQuerySessionInformationW_ || !WTSFreeMemory_) { _ret = P19_MISSING; }
            else {
                LPWSTR buf = NULL; DWORD cb = 0;
                BOOL ok = WTSQuerySessionInformationW_(NULL, (DWORD)-1 /* WTS_CURRENT_SESSION */, 4 /* WTSSessionId */, &buf, &cb);
                DWORD wtsSid = (ok && buf && cb == 4) ? *(DWORD *)buf : 0xFFFFFFFFu;
                if (buf) WTSFreeMemory_(buf);
                DWORD procSid = 0xFFFFFFFEu;
                BOOL psOk = ProcessIdToSessionId_ ? ProcessIdToSessionId_(GetCurrentProcessId(), &procSid) : FALSE;
                _ret = (ok && cb == 4 && (!psOk || wtsSid == procSid)) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "cb=%lu eq=%d", (unsigned long)cb, (!psOk || wtsSid == procSid));
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.wts.query_connect_state");
            if (!WTSQuerySessionInformationW_ || !WTSFreeMemory_) { _ret = P19_MISSING; }
            else {
                LPWSTR buf = NULL; DWORD cb = 0;
                BOOL ok = WTSQuerySessionInformationW_(NULL, (DWORD)-1, 8 /* WTSConnectState */, &buf, &cb);
                DWORD st = (ok && buf && cb == 4) ? *(DWORD *)buf : 999u;
                if (buf) WTSFreeMemory_(buf);
                _ret = (ok && cb == 4 && st <= 9u) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "cb=%lu valid=%d", (unsigned long)cb, st <= 9u);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.wts.query_protocol_type");
            if (!WTSQuerySessionInformationW_ || !WTSFreeMemory_) { _ret = P19_MISSING; }
            else {
                LPWSTR buf = NULL; DWORD cb = 0;
                BOOL ok = WTSQuerySessionInformationW_(NULL, (DWORD)-1, 16 /* WTSClientProtocolType */, &buf, &cb);
                USHORT pt = (ok && buf && cb == 2) ? *(USHORT *)buf : 99u;
                if (buf) WTSFreeMemory_(buf);
                _ret = (ok && cb == 2 && pt <= 2u) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "cb=%lu valid=%d", (unsigned long)cb, pt <= 2u);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.wts.query_bad_session");
            if (!WTSQuerySessionInformationW_ || !WTSFreeMemory_) { _ret = P19_MISSING; }
            else {
                LPWSTR buf = NULL; DWORD cb = 0;
                BOOL ok = WTSQuerySessionInformationW_(NULL, 0x7FFFFFFEu, 4, &buf, &cb);
                if (buf) WTSFreeMemory_(buf);
                _ret = ok ? 1u : 0u;
            }
        PROBE_END();

        PROBE_BEGIN("p19.shell.wts.enum_processes_self");
            if (!WTSEnumerateProcessesW_ || !WTSFreeMemory_) { _ret = P19_MISSING; }
            else {
                P19_WTS_PROCESS_INFOW *procs = NULL; DWORD cnt = 0;
                BOOL ok = WTSEnumerateProcessesW_(NULL, 0, 1, &procs, &cnt);
                int found = 0, has_name = 0;
                DWORD self = GetCurrentProcessId();
                if (ok && procs) {
                    for (DWORD i = 0; i < cnt; i++) {
                        if (procs[i].ProcessId == self) {
                            found = 1;
                            has_name = (procs[i].pProcessName && procs[i].pProcessName[0] != 0);
                            break;
                        }
                    }
                    WTSFreeMemory_(procs);
                }
                _ret = (ok && cnt > 0 && found && has_name) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "found=%d name=%d", found, has_name);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();
    }
}

static void probe_pass19_all(void)
{
    probe_p19_user();
    probe_p19_gdi();

    P19_FN("ole32.dll", HRESULT, CoInitializeEx, (LPVOID, DWORD));
    P19_FN("ole32.dll", void, CoUninitialize, (void));
    P19_FN("ole32.dll", HRESULT, CoCreateInstance, (const GUID *, void *, DWORD, const GUID *, void **));

    int com_init = 0;
    if (CoInitializeEx_) {
        HRESULT hr = CoInitializeEx_(NULL, 0 /* COINIT_MULTITHREADED */);
        if (hr == S_OK || hr == S_FALSE) com_init = 1;
    }

    void *wic = NULL;
    if (CoCreateInstance_)
        CoCreateInstance_(&p19_clsid_wic_fac, NULL, 1 /* CLSCTX_INPROC_SERVER */, &p19_iid_wic_fac, &wic);

    probe_p19_wic(wic);
    probe_p19_d2d(wic);

    p19_release(wic);
    if (com_init && CoUninitialize_) CoUninitialize_();

    probe_p19_shell();
}
