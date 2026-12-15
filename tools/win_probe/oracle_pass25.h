/*
 * oracle_pass25.h: Oracle Pass 25 — RichEdit/TOM, Uniscribe (usp10), UI Automation,
 * Text Services Framework (msctf), SHCore Streams/DPI, PropSys, Shell32 Deep,
 * WinSpool/PrintTicket, MSCMS Color Management, and ComDlg32/DComp/T2Embed.
 *
 *   p25.richedit.*  RichEdit20W/RICHEDIT50W text, RTF/plain streaming, charformat, find, undo/redo, TOM
 *   p25.usp10.*     Uniscribe itemize/break/shape/place/CP<->X/fontprops/complex/ScriptString
 *   p25.uia.*       IUIAutomation root/hwnd/conditions/walkers/compare/UiaLookupId/raw provider
 *   p25.tsf.*       MSCTF ThreadMgr, DocumentMgr, CategoryMgr, DisplayAttributeMgr, InputProcessorProfiles
 *   p25.shcore.*    SHCreateMemStream, SHCreateStreamOnFileEx, IStream_* helpers, DPI/ScaleFactor
 *   p25.propsys.*   MemoryPropertyStore, PKEY string/name/desc, Coerce/Format, PropVariant* helpers
 *   p25.shell.*     AssocQueryStringW/AssocCreate, SHFileOperationW, IFileOperation, IShellFolder, CommandLineToArgvW
 *   p25.print.*     winspool.drv enum/open/default/form contracts + prntvpt.dll provider contracts
 *   p25.mscms.*     Color directory, sRGB profile open/validate/header, ColorTransform RGB roundtrip
 *   p25.miscui.*    comdlg32 GetFileTitleW + non-blocking struct-size contracts, dcomp.dll, t2embed.dll
 *
 * Included by errcode_oracle.c right before main(). Entry point:
 *   probe_pass25_all()
 */

#define P25_MISSING 0xDEADFEEDu
#define P25_N(a)    (sizeof(a) / sizeof((a)[0]))
#define P25_VTBL(p) (*(void ***)(p))
#define P25_M(p, slot, ret, args) ((ret (WINAPI *) args)(P25_VTBL(p)[slot]))

static void p25_skip(const char *id, const char *reason)
{
    printf("%s\tSKIP\t-\t-\t%s\n", id, reason ? reason : "");
    fflush(stdout);
}

static void p25_rel(void **pp)
{
    if (pp && *pp) {
        void *p = *pp;
        *pp = NULL;
        P25_M(p, 2, ULONG, (void *))(p);
    }
}

static HRESULT p25_qi(void *obj, const GUID *iid, void **out)
{
    if (!obj || !out) return (HRESULT)0x80070057u;
    *out = NULL;
    return P25_M(obj, 0, HRESULT, (void *, const GUID *, void **))(obj, iid, out);
}

static const char *p25_wa(const WCHAR *w)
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

static int p25_guid_eq(const GUID *a, const GUID *b)
{
    return memcmp(a, b, sizeof(GUID)) == 0;
}

static const GUID p25_guid_bogus = { 0xdead2525u, 0x2525, 0x2525, {1,2,3,4,5,6,7,8} };

/* Portable VARIANT / PROPVARIANT layout: 24 bytes on x64, 16 bytes on x86. */
typedef struct {
    WORD vt, r1, r2, r3;
    union {
        SHORT    iVal;
        LONG     lVal;
        ULONG    ulVal;
        LONGLONG hVal;
        double   dblVal;
        WCHAR   *pwszVal;
        void    *punkVal;
        struct { ULONG cElems; void *pElems; } ca;
        struct { void *a; void *b; } pad;
    } u;
} P25_PROPVARIANT;

typedef char p25_chk_pv_size[sizeof(P25_PROPVARIANT) == (sizeof(void *) == 8 ? 24 : 16) ? 1 : -1];

typedef struct {
    GUID  fmtid;
    DWORD pid;
} P25_PROPERTYKEY;

typedef struct {
    WCHAR         *pwcsName;
    DWORD          type;
    ULARGE_INTEGER cbSize;
    FILETIME       mtime;
    FILETIME       ctime;
    FILETIME       atime;
    DWORD          grfMode;
    DWORD          grfLocksSupported;
    GUID           clsid;
    DWORD          grfStateBits;
    DWORD          reserved;
} P25_STATSTG;

typedef HRESULT (WINAPI *p25_fn_CoInitEx)(void *, DWORD);
typedef void    (WINAPI *p25_fn_CoUninit)(void);
typedef HRESULT (WINAPI *p25_fn_CoCreateInst)(const GUID *, void *, DWORD, const GUID *, void **);
typedef void    (WINAPI *p25_fn_CoTaskMemFree)(void *);
typedef HRESULT (WINAPI *p25_fn_PropVariantClear)(P25_PROPVARIANT *);
typedef WCHAR * (WINAPI *p25_fn_SysAllocString)(const WCHAR *);
typedef void    (WINAPI *p25_fn_SysFreeString)(WCHAR *);

/* ================================================================== 1. p25.richedit.* */

#pragma pack(push, 4)
typedef struct {
    DWORD flags;
    UINT  codepage;
} P25_SETTEXTEX;

typedef struct {
    DWORD flags;
    UINT  codepage;
} P25_GETTEXTLENGTHEX;

typedef struct {
    LONG cpMin;
    LONG cpMax;
} P25_CHARRANGE;

typedef struct {
    DWORD_PTR dwCookie;
    DWORD     dwError;
    DWORD (CALLBACK *pfnCallback)(DWORD_PTR, LPBYTE, LONG, LONG *);
} P25_EDITSTREAM;

typedef struct {
    UINT     cbSize;
    DWORD    dwMask;
    DWORD    dwEffects;
    LONG     yHeight;
    LONG     yOffset;
    COLORREF crTextColor;
    BYTE     bCharSet;
    BYTE     bPitchAndFamily;
    WCHAR    szFaceName[LF_FACESIZE];
} P25_CHARFORMATW;

typedef struct {
    P25_CHARRANGE chrg;
    LPCWSTR       lpstrText;
    P25_CHARRANGE chrgText;
} P25_FINDTEXTEXW;
#pragma pack(pop)

typedef struct {
    const BYTE *src;
    LONG        len;
    LONG        pos;
} P25_ES_IN;

typedef struct {
    BYTE buf[2048];
    LONG len;
} P25_ES_OUT;

static DWORD CALLBACK p25_es_in_cb(DWORD_PTR cookie, LPBYTE pb, LONG cb, LONG *pcb)
{
    P25_ES_IN *st = (P25_ES_IN *)(uintptr_t)cookie;
    LONG rem = st->len - st->pos;
    LONG n = (cb < rem) ? cb : rem;
    if (n > 0) {
        memcpy(pb, st->src + st->pos, (size_t)n);
        st->pos += n;
    }
    if (pcb) *pcb = n;
    return 0;
}

static DWORD CALLBACK p25_es_out_cb(DWORD_PTR cookie, LPBYTE pb, LONG cb, LONG *pcb)
{
    P25_ES_OUT *st = (P25_ES_OUT *)(uintptr_t)cookie;
    LONG cap = (LONG)sizeof(st->buf) - 1 - st->len;
    LONG n = (cb < cap) ? cb : cap;
    if (n > 0) {
        memcpy(st->buf + st->len, pb, (size_t)n);
        st->len += n;
        st->buf[st->len] = 0;
    }
    if (pcb) *pcb = cb;
    return 0;
}

static void probe_p25_richedit(void)
{
    static const GUID iid_textdoc = { 0x8cc497c0u, 0xa1df, 0x11ce, {0x80,0x98,0x00,0xaa,0x00,0x47,0xbe,0x5d} };
    p25_fn_SysAllocString pSysAlloc = (p25_fn_SysAllocString)gpa("oleaut32.dll", "SysAllocString");
    p25_fn_SysFreeString  pSysFree  = (p25_fn_SysFreeString)gpa("oleaut32.dll", "SysFreeString");

    LoadLibraryA("riched20.dll");
    LoadLibraryA("msftedit.dll");

    HWND host = CreateWindowExW(0, L"STATIC", L"p25re", WS_POPUP, 0, 0, 200, 100,
                                NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND h20 = NULL, h50 = NULL;

    PROBE_BEGIN("p25.richedit.re20_create");
        h20 = CreateWindowExW(0, L"RichEdit20W", L"", WS_CHILD | ES_MULTILINE | ES_WANTRETURN,
                              0, 0, 180, 80, host, NULL, GetModuleHandleW(NULL), NULL);
        _ret = h20 ? 1u : 0u;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.richedit.re50_create");
        h50 = CreateWindowExW(0, L"RICHEDIT50W", L"", WS_CHILD | ES_MULTILINE | ES_WANTRETURN,
                              0, 0, 180, 80, host, NULL, GetModuleHandleW(NULL), NULL);
        _ret = h50 ? 1u : 0u;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    HWND hw = h50 ? h50 : h20;
    if (hw) {
        PROBE_BEGIN("p25.richedit.settextex_utf16");
            P25_SETTEXTEX st = { 0 /* ST_DEFAULT */, 1200 };
            LRESULT r = SendMessageW(hw, WM_USER + 97 /* EM_SETTEXTEX */,
                                     (WPARAM)(uintptr_t)&st, (LPARAM)(uintptr_t)L"Hello\r\nWorld");
            _ret = (uint32_t)(r != 0 ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.wm_gettext");
            WCHAR buf[64];
            memset(buf, 0, sizeof(buf));
            LRESULT n = SendMessageW(hw, WM_GETTEXT, P25_N(buf), (LPARAM)(uintptr_t)buf);
            int eq_crlf = (wcscmp(buf, L"Hello\r\nWorld") == 0);
            int eq_cr   = (wcscmp(buf, L"Hello\rWorld") == 0);
            _ret = (uint32_t)n;
            snprintf(_extra, sizeof(_extra), "crlf=%d cr=%d", eq_crlf, eq_cr);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.wm_gettextlength");
            _ret = (uint32_t)SendMessageW(hw, WM_GETTEXTLENGTH, 0, 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.gettextlengthex_default");
            P25_GETTEXTLENGTHEX gtl = { 0 /* GTL_DEFAULT */, 1200 };
            _ret = (uint32_t)SendMessageW(hw, WM_USER + 95 /* EM_GETTEXTLENGTHEX */,
                                          (WPARAM)(uintptr_t)&gtl, 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.gettextlengthex_crlf");
            P25_GETTEXTLENGTHEX gtl = { 1 | 2 /* GTL_USECRLF|GTL_PRECISE */, 1200 };
            _ret = (uint32_t)SendMessageW(hw, WM_USER + 95, (WPARAM)(uintptr_t)&gtl, 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.gettextlengthex_bytes");
            P25_GETTEXTLENGTHEX gtl = { 16 | 2 /* GTL_NUMBYTES|GTL_PRECISE */, 1200 };
            _ret = (uint32_t)SendMessageW(hw, WM_USER + 95, (WPARAM)(uintptr_t)&gtl, 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.settextex_selection");
            SendMessageW(hw, EM_SETSEL, 0, 5);
            P25_SETTEXTEX st = { 2 /* ST_SELECTION */, 1200 };
            SendMessageW(hw, WM_USER + 97, (WPARAM)(uintptr_t)&st, (LPARAM)(uintptr_t)L"Hi");
            WCHAR buf[64];
            memset(buf, 0, sizeof(buf));
            LRESULT n = SendMessageW(hw, WM_GETTEXT, P25_N(buf), (LPARAM)(uintptr_t)buf);
            _ret = (uint32_t)n;
            snprintf(_extra, sizeof(_extra), "hi=%d", wcsncmp(buf, L"Hi", 2) == 0 ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p25_skip("p25.richedit.settextex_utf16", "no richedit");
        p25_skip("p25.richedit.wm_gettext", "no richedit");
        p25_skip("p25.richedit.wm_gettextlength", "no richedit");
        p25_skip("p25.richedit.gettextlengthex_default", "no richedit");
        p25_skip("p25.richedit.gettextlengthex_crlf", "no richedit");
        p25_skip("p25.richedit.gettextlengthex_bytes", "no richedit");
        p25_skip("p25.richedit.settextex_selection", "no richedit");
    }

    if (h20) {
        PROBE_BEGIN("p25.richedit.re20_settext_getlen");
            P25_SETTEXTEX st = { 0, 1200 };
            SendMessageW(h20, WM_USER + 97, (WPARAM)(uintptr_t)&st, (LPARAM)(uintptr_t)L"RE20Text");
            WCHAR buf[32];
            memset(buf, 0, sizeof(buf));
            SendMessageW(h20, WM_GETTEXT, P25_N(buf), (LPARAM)(uintptr_t)buf);
            _ret = (uint32_t)SendMessageW(h20, WM_GETTEXTLENGTH, 0, 0);
            snprintf(_extra, sizeof(_extra), "s=%s", p25_wa(buf));
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p25_skip("p25.richedit.re20_settext_getlen", "no re20");
    }

    if (hw) {
        PROBE_BEGIN("p25.richedit.streamin_text");
            static const char txt[] = "StreamPlain25";
            P25_ES_IN in = { (const BYTE *)txt, (LONG)(sizeof(txt) - 1), 0 };
            P25_EDITSTREAM es = { (DWORD_PTR)(uintptr_t)&in, 0, p25_es_in_cb };
            LRESULT r = SendMessageW(hw, WM_USER + 73 /* EM_STREAMIN */, 1 /* SF_TEXT */, (LPARAM)(uintptr_t)&es);
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "err=%lu", (unsigned long)es.dwError);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.streamout_text");
            P25_ES_OUT out;
            memset(&out, 0, sizeof(out));
            P25_EDITSTREAM es = { (DWORD_PTR)(uintptr_t)&out, 0, p25_es_out_cb };
            LRESULT r = SendMessageW(hw, WM_USER + 74 /* EM_STREAMOUT */, 1 /* SF_TEXT */, (LPARAM)(uintptr_t)&es);
            _ret = (uint32_t)r;
            snprintf(_extra, sizeof(_extra), "eq=%d err=%lu",
                     strcmp((const char *)out.buf, "StreamPlain25") == 0 ? 1 : 0, (unsigned long)es.dwError);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.streamin_rtf");
            static const char rtf[] = "{\\rtf1\\ansi{\\b Bold} Plain}";
            P25_ES_IN in = { (const BYTE *)rtf, (LONG)(sizeof(rtf) - 1), 0 };
            P25_EDITSTREAM es = { (DWORD_PTR)(uintptr_t)&in, 0, p25_es_in_cb };
            LRESULT r = SendMessageW(hw, WM_USER + 73, 2 /* SF_RTF */, (LPARAM)(uintptr_t)&es);
            _ret = (uint32_t)(r > 0 ? 1 : 0);
            snprintf(_extra, sizeof(_extra), "err=%lu", (unsigned long)es.dwError);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.streamout_rtf");
            P25_ES_OUT out;
            memset(&out, 0, sizeof(out));
            P25_EDITSTREAM es = { (DWORD_PTR)(uintptr_t)&out, 0, p25_es_out_cb };
            LRESULT r = SendMessageW(hw, WM_USER + 74, 2 /* SF_RTF */, (LPARAM)(uintptr_t)&es);
            int hdr = (strncmp((const char *)out.buf, "{\\rtf", 5) == 0);
            int has = (strstr((const char *)out.buf, "Bold") != NULL && strstr((const char *)out.buf, "Plain") != NULL);
            _ret = (uint32_t)(r > 0 ? 1 : 0);
            snprintf(_extra, sizeof(_extra), "hdr=%d has=%d err=%lu", hdr, has, (unsigned long)es.dwError);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.streamin_rtf_plain_text");
            WCHAR buf[64];
            memset(buf, 0, sizeof(buf));
            LRESULT n = SendMessageW(hw, WM_GETTEXT, P25_N(buf), (LPARAM)(uintptr_t)buf);
            _ret = (uint32_t)n;
            snprintf(_extra, sizeof(_extra), "s=%s", p25_wa(buf));
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.setsel_exgetsel");
            P25_CHARRANGE cr = { -1, -1 };
            SendMessageW(hw, EM_SETSEL, 0, 4);
            SendMessageW(hw, WM_USER + 52 /* EM_EXGETSEL */, 0, (LPARAM)(uintptr_t)&cr);
            _ret = (cr.cpMin == 0 && cr.cpMax == 4) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "min=%ld max=%ld", (long)cr.cpMin, (long)cr.cpMax);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.getseltext");
            WCHAR sel[32];
            memset(sel, 0, sizeof(sel));
            LRESULT n = SendMessageW(hw, WM_USER + 62 /* EM_GETSELTEXT */, 0, (LPARAM)(uintptr_t)sel);
            _ret = (uint32_t)n;
            snprintf(_extra, sizeof(_extra), "s=%s", p25_wa(sel));
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.exsetsel_all");
            P25_CHARRANGE set_cr = { 0, -1 }, get_cr = { -1, -1 };
            SendMessageW(hw, WM_USER + 55 /* EM_EXSETSEL */, 0, (LPARAM)(uintptr_t)&set_cr);
            SendMessageW(hw, WM_USER + 52, 0, (LPARAM)(uintptr_t)&get_cr);
            _ret = (get_cr.cpMin == 0 && get_cr.cpMax >= 10) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "min=%ld max=%ld", (long)get_cr.cpMin, (long)get_cr.cpMax);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.setcharformat_sel");
            SendMessageW(hw, EM_SETSEL, 0, 4);
            P25_CHARFORMATW cf;
            memset(&cf, 0, sizeof(cf));
            cf.cbSize = sizeof(cf);
            cf.dwMask = 0x00000001u | 0x40000000u | 0x80000000u; /* CFM_BOLD|CFM_COLOR|CFM_SIZE */
            cf.dwEffects = 0x00000001u; /* CFE_BOLD, clear CFE_AUTOCOLOR */
            cf.crTextColor = RGB(0x11, 0x22, 0x33);
            cf.yHeight = 280;
            _ret = (uint32_t)SendMessageW(hw, WM_USER + 68 /* EM_SETCHARFORMAT */,
                                          1 /* SCF_SELECTION */, (LPARAM)(uintptr_t)&cf);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.getcharformat_sel");
            P25_CHARFORMATW cf;
            memset(&cf, 0, sizeof(cf));
            cf.cbSize = sizeof(cf);
            DWORD mask = (DWORD)SendMessageW(hw, WM_USER + 58 /* EM_GETCHARFORMAT */,
                                             1 /* SCF_SELECTION */, (LPARAM)(uintptr_t)&cf);
            int ok = ((cf.dwEffects & 1u) != 0 && cf.crTextColor == RGB(0x11, 0x22, 0x33) && cf.yHeight == 280);
            _ret = (uint32_t)ok;
            snprintf(_extra, sizeof(_extra), "bold=%d col=0x%lx h=%ld m=%d",
                     (int)(cf.dwEffects & 1u), (unsigned long)cf.crTextColor, (long)cf.yHeight,
                     (mask & 1u) ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.findtextex_match");
            P25_FINDTEXTEXW ft;
            memset(&ft, 0, sizeof(ft));
            ft.chrg.cpMin = 0; ft.chrg.cpMax = -1;
            ft.lpstrText = L"plain";
            LRESULT pos = SendMessageW(hw, WM_USER + 124 /* EM_FINDTEXTEXW */, 1 /* FR_DOWN */,
                                       (LPARAM)(uintptr_t)&ft);
            _ret = (uint32_t)(int32_t)pos;
            snprintf(_extra, sizeof(_extra), "min=%ld max=%ld", (long)ft.chrgText.cpMin, (long)ft.chrgText.cpMax);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.findtextex_case_miss");
            P25_FINDTEXTEXW ft;
            memset(&ft, 0, sizeof(ft));
            ft.chrg.cpMin = 0; ft.chrg.cpMax = -1;
            ft.lpstrText = L"plain";
            LRESULT pos = SendMessageW(hw, WM_USER + 124, 1 | 4 /* FR_DOWN|FR_MATCHCASE */,
                                       (LPARAM)(uintptr_t)&ft);
            _ret = (uint32_t)(int32_t)pos;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.findtextex_case_hit");
            P25_FINDTEXTEXW ft;
            memset(&ft, 0, sizeof(ft));
            ft.chrg.cpMin = 0; ft.chrg.cpMax = -1;
            ft.lpstrText = L"Plain";
            LRESULT pos = SendMessageW(hw, WM_USER + 124, 1 | 4, (LPARAM)(uintptr_t)&ft);
            _ret = (uint32_t)(int32_t)pos;
            snprintf(_extra, sizeof(_extra), "min=%ld max=%ld", (long)ft.chrgText.cpMin, (long)ft.chrgText.cpMax);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.findtextex_wholeword");
            P25_FINDTEXTEXW f1, f2;
            memset(&f1, 0, sizeof(f1)); memset(&f2, 0, sizeof(f2));
            f1.chrg.cpMin = 0; f1.chrg.cpMax = -1; f1.lpstrText = L"Plai";
            f2.chrg.cpMin = 0; f2.chrg.cpMax = -1; f2.lpstrText = L"Plain";
            LRESULT p1 = SendMessageW(hw, WM_USER + 124, 1 | 2 /* FR_DOWN|FR_WHOLEWORD */, (LPARAM)(uintptr_t)&f1);
            LRESULT p2 = SendMessageW(hw, WM_USER + 124, 1 | 2, (LPARAM)(uintptr_t)&f2);
            _ret = (p1 == -1 && p2 == 5) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "miss=%ld hit=%ld", (long)p1, (long)p2);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.undo_canundo");
            P25_SETTEXTEX st0 = { 0 /* ST_DEFAULT */, 1200 };
            P25_SETTEXTEX st1 = { 1 /* ST_KEEPUNDO */, 1200 };
            SendMessageW(hw, WM_USER + 97, (WPARAM)(uintptr_t)&st0, (LPARAM)(uintptr_t)L"Initial");
            SendMessageW(hw, WM_USER + 97, (WPARAM)(uintptr_t)&st1, (LPARAM)(uintptr_t)L"Edited");
            LRESULT can = SendMessageW(hw, EM_CANUNDO, 0, 0);
            LRESULT did = SendMessageW(hw, EM_UNDO, 0, 0);
            WCHAR buf[32];
            memset(buf, 0, sizeof(buf));
            SendMessageW(hw, WM_GETTEXT, P25_N(buf), (LPARAM)(uintptr_t)buf);
            _ret = (can != 0 && did != 0 && wcscmp(buf, L"Initial") == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "can=%ld did=%ld s=%s", (long)can, (long)did, p25_wa(buf));
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.richedit.redo_canredo");
            LRESULT can = SendMessageW(hw, WM_USER + 85 /* EM_CANREDO */, 0, 0);
            LRESULT did = SendMessageW(hw, WM_USER + 84 /* EM_REDO */, 0, 0);
            WCHAR buf[32];
            memset(buf, 0, sizeof(buf));
            SendMessageW(hw, WM_GETTEXT, P25_N(buf), (LPARAM)(uintptr_t)buf);
            _ret = (can != 0 && did != 0 && wcscmp(buf, L"Edited") == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "can=%ld did=%ld s=%s", (long)can, (long)did, p25_wa(buf));
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        void *ole_if = NULL;
        void *doc = NULL;
        PROBE_BEGIN("p25.richedit.getoleinterface_tom");
            LRESULT r = SendMessageW(hw, WM_USER + 60 /* EM_GETOLEINTERFACE */, 0, (LPARAM)(uintptr_t)&ole_if);
            HRESULT hr = (r && ole_if) ? p25_qi(ole_if, &iid_textdoc, &doc) : (HRESULT)0x80004005u;
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "r=%ld doc=%d", (long)r, doc ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (doc && pSysAlloc && pSysFree) {
            PROBE_BEGIN("p25.richedit.tom_range_get_set_text");
                void *rng = NULL;
                /* ITextDocument::Range is vtable slot 24 */
                HRESULT hr1 = P25_M(doc, 24, HRESULT, (void *, LONG, LONG, void **))(doc, 0, 6, &rng);
                WCHAR *bstr_get = NULL;
                HRESULT hr2 = (hr1 == 0 && rng) ? P25_M(rng, 7, HRESULT, (void *, WCHAR **))(rng, &bstr_get) : hr1;
                int got_eq = (bstr_get && wcscmp(bstr_get, L"Edited") == 0);
                if (bstr_get) pSysFree(bstr_get);
                WCHAR *bstr_set = pSysAlloc(L"TOM25!");
                HRESULT hr3 = (hr1 == 0 && rng && bstr_set)
                              ? P25_M(rng, 8, HRESULT, (void *, WCHAR *))(rng, bstr_set)
                              : (HRESULT)0x80004005u;
                if (bstr_set) pSysFree(bstr_set);
                p25_rel(&rng);
                WCHAR buf[32];
                memset(buf, 0, sizeof(buf));
                SendMessageW(hw, WM_GETTEXT, P25_N(buf), (LPARAM)(uintptr_t)buf);
                _ret = (hr1 == 0 && hr2 == 0 && hr3 == 0 && got_eq && wcscmp(buf, L"TOM25!") == 0) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "got=%d now=%s", got_eq, p25_wa(buf));
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        } else {
            p25_skip("p25.richedit.tom_range_get_set_text", "no ITextDocument");
        }
        p25_rel(&doc);
        p25_rel(&ole_if);
    } else {
        p25_skip("p25.richedit.streamin_text", "no richedit");
        p25_skip("p25.richedit.streamout_text", "no richedit");
        p25_skip("p25.richedit.streamin_rtf", "no richedit");
        p25_skip("p25.richedit.streamout_rtf", "no richedit");
        p25_skip("p25.richedit.streamin_rtf_plain_text", "no richedit");
        p25_skip("p25.richedit.setsel_exgetsel", "no richedit");
        p25_skip("p25.richedit.getseltext", "no richedit");
        p25_skip("p25.richedit.exsetsel_all", "no richedit");
        p25_skip("p25.richedit.setcharformat_sel", "no richedit");
        p25_skip("p25.richedit.getcharformat_sel", "no richedit");
        p25_skip("p25.richedit.findtextex_match", "no richedit");
        p25_skip("p25.richedit.findtextex_case_miss", "no richedit");
        p25_skip("p25.richedit.findtextex_case_hit", "no richedit");
        p25_skip("p25.richedit.findtextex_wholeword", "no richedit");
        p25_skip("p25.richedit.undo_canundo", "no richedit");
        p25_skip("p25.richedit.redo_canredo", "no richedit");
        p25_skip("p25.richedit.getoleinterface_tom", "no richedit");
        p25_skip("p25.richedit.tom_range_get_set_text", "no richedit");
    }

    if (h50) DestroyWindow(h50);
    if (h20) DestroyWindow(h20);
    if (host) DestroyWindow(host);
}

/* ================================================================== 2. p25.usp10.* */

typedef void *P25_SCRIPT_CACHE;
typedef void *P25_SCRIPT_STRING_ANALYSIS;

typedef struct {
    DWORD bits;
} P25_SCRIPT_CONTROL;

typedef struct {
    WORD bits;
} P25_SCRIPT_STATE;

typedef struct {
    WORD             bits; /* eScript:10, fRTL:1, fLayoutRTL:1, ... */
    P25_SCRIPT_STATE s;
} P25_SCRIPT_ANALYSIS;

typedef struct {
    int                 iCharPos;
    P25_SCRIPT_ANALYSIS a;
} P25_SCRIPT_ITEM;

typedef struct {
    WORD bits;
} P25_SCRIPT_VISATTR;

typedef struct {
    LONG du;
    LONG dv;
} P25_GOFFSET;

typedef struct {
    BYTE bits; /* fSoftBreak:1, fWhiteSpace:1, fCharStop:1, fWordStop:1, fInvalid:1 */
} P25_SCRIPT_LOGATTR;

typedef struct {
    int  cBytes;
    WORD wgBlank;
    WORD wgDefault;
    WORD wgInvalid;
    WORD wgKashida;
    int  iKashidaWidth;
} P25_SCRIPT_FONTPROPERTIES;

typedef struct {
    DWORD lang;
    DWORD sub;
    DWORD dwReserved;
} P25_SCRIPT_DIGITSUBSTITUTE;

static void probe_p25_usp10(void)
{
    typedef HRESULT (WINAPI *fn_GetProps)(const void ***, int *);
    typedef HRESULT (WINAPI *fn_Itemize)(const WCHAR *, int, int, const P25_SCRIPT_CONTROL *,
                                         const P25_SCRIPT_STATE *, P25_SCRIPT_ITEM *, int *);
    typedef HRESULT (WINAPI *fn_Break)(const WCHAR *, int, const P25_SCRIPT_ANALYSIS *, P25_SCRIPT_LOGATTR *);
    typedef HRESULT (WINAPI *fn_Shape)(HDC, P25_SCRIPT_CACHE *, const WCHAR *, int, int,
                                       P25_SCRIPT_ANALYSIS *, WORD *, WORD *, P25_SCRIPT_VISATTR *, int *);
    typedef HRESULT (WINAPI *fn_Place)(HDC, P25_SCRIPT_CACHE *, const WORD *, int,
                                       const P25_SCRIPT_VISATTR *, P25_SCRIPT_ANALYSIS *,
                                       int *, P25_GOFFSET *, ABC *);
    typedef HRESULT (WINAPI *fn_FreeCache)(P25_SCRIPT_CACHE *);
    typedef HRESULT (WINAPI *fn_CPtoX)(int, BOOL, int, int, const WORD *, const P25_SCRIPT_VISATTR *,
                                       const int *, const P25_SCRIPT_ANALYSIS *, int *);
    typedef HRESULT (WINAPI *fn_XtoCP)(int, int, int, const WORD *, const P25_SCRIPT_VISATTR *,
                                       const int *, const P25_SCRIPT_ANALYSIS *, int *, int *);
    typedef HRESULT (WINAPI *fn_FontProps)(HDC, P25_SCRIPT_CACHE *, P25_SCRIPT_FONTPROPERTIES *);
    typedef HRESULT (WINAPI *fn_DigitSub)(LCID, P25_SCRIPT_DIGITSUBSTITUTE *);
    typedef HRESULT (WINAPI *fn_IsComplex)(const WCHAR *, int, DWORD);
    typedef HRESULT (WINAPI *fn_StrAnalyse)(HDC, const void *, int, int, int, DWORD, int,
                                            P25_SCRIPT_CONTROL *, P25_SCRIPT_STATE *,
                                            const int *, void *, const BYTE *, P25_SCRIPT_STRING_ANALYSIS *);
    typedef HRESULT (WINAPI *fn_StrOut)(P25_SCRIPT_STRING_ANALYSIS, int, int, UINT, const RECT *, int, int, BOOL);
    typedef HRESULT (WINAPI *fn_StrFree)(P25_SCRIPT_STRING_ANALYSIS *);

    fn_GetProps   pGetProps  = (fn_GetProps)gpa("usp10.dll", "ScriptGetProperties");
    fn_Itemize    pItemize   = (fn_Itemize)gpa("usp10.dll", "ScriptItemize");
    fn_Break      pBreak     = (fn_Break)gpa("usp10.dll", "ScriptBreak");
    fn_Shape      pShape     = (fn_Shape)gpa("usp10.dll", "ScriptShape");
    fn_Place      pPlace     = (fn_Place)gpa("usp10.dll", "ScriptPlace");
    fn_FreeCache  pFreeCache = (fn_FreeCache)gpa("usp10.dll", "ScriptFreeCache");
    fn_CPtoX      pCPtoX     = (fn_CPtoX)gpa("usp10.dll", "ScriptCPtoX");
    fn_XtoCP      pXtoCP     = (fn_XtoCP)gpa("usp10.dll", "ScriptXtoCP");
    fn_FontProps  pFontProps = (fn_FontProps)gpa("usp10.dll", "ScriptGetFontProperties");
    fn_DigitSub   pDigitSub  = (fn_DigitSub)gpa("usp10.dll", "ScriptRecordDigitSubstitution");
    fn_IsComplex  pIsComplex = (fn_IsComplex)gpa("usp10.dll", "ScriptIsComplex");
    fn_StrAnalyse pStrAn     = (fn_StrAnalyse)gpa("usp10.dll", "ScriptStringAnalyse");
    fn_StrOut     pStrOut    = (fn_StrOut)gpa("usp10.dll", "ScriptStringOut");
    fn_StrFree    pStrFree   = (fn_StrFree)gpa("usp10.dll", "ScriptStringFree");

    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP hbm = CreateCompatibleBitmap(hdc, 256, 64);
    HGDIOBJ old_bm = SelectObject(hdc, hbm);
    HGDIOBJ old_fn = SelectObject(hdc, GetStockObject(DEFAULT_GUI_FONT));

    P25_SCRIPT_ITEM items[16];
    int cItems = 0;
    P25_SCRIPT_CACHE sc = NULL;
    WORD glyphs[32], logclust[16];
    P25_SCRIPT_VISATTR sva[32];
    int adv[32];
    P25_GOFFSET goff[32];
    int cGlyphs = 0;
    int total_adv = 0;
    int x_cp2 = 0;
    int shaped_ok = 0;

    PROBE_BEGIN("p25.usp10.get_properties");
        const void **pp = NULL;
        int n = 0;
        HRESULT hr = pGetProps ? pGetProps(&pp, &n) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "pp=%d gt0=%d", pp ? 1 : 0, n > 0 ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.itemize_ascii");
        memset(items, 0, sizeof(items));
        cItems = 0;
        HRESULT hr = pItemize ? pItemize(L"Hello World", 11, 15, NULL, NULL, items, &cItems) : (HRESULT)P25_MISSING;
        int sent_ok = (hr == 0 && cItems >= 1 && items[0].iCharPos == 0 && items[cItems].iCharPos == 11);
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ge1=%d sent=%d", cItems >= 1 ? 1 : 0, sent_ok);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.itemize_mixed_rtl");
        static const WCHAR mixed[] = { 'a','b','c',' ', 0x0633,0x0644,0x0627,0x0645, ' ','1','2','3', 0 };
        P25_SCRIPT_ITEM mi[16];
        int mc = 0;
        HRESULT hr = pItemize ? pItemize(mixed, 12, 15, NULL, NULL, mi, &mc) : (HRESULT)P25_MISSING;
        int has_rtl = 0;
        for (int i = 0; hr == 0 && i < mc; i++) if ((mi[i].a.bits >> 10) & 1u) has_rtl = 1;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ge2=%d rtl=%d", mc >= 2 ? 1 : 0, has_rtl);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.itemize_hebrew");
        static const WCHAR heb[] = { 0x05E9, 0x05DC, 0x05D5, 0x05DD, 0 };
        P25_SCRIPT_ITEM hi[8];
        int hc = 0;
        HRESULT hr = pItemize ? pItemize(heb, 4, 7, NULL, NULL, hi, &hc) : (HRESULT)P25_MISSING;
        int rtl = (hr == 0 && hc >= 1 && ((hi[0].a.bits >> 10) & 1u)) ? 1 : 0;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ge1=%d rtl=%d", hc >= 1 ? 1 : 0, rtl);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.itemize_empty");
        P25_SCRIPT_ITEM ei[4];
        int ec = 0;
        _ret = pItemize ? (uint32_t)pItemize(L"", 0, 3, NULL, NULL, ei, &ec) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.itemize_small_buf");
        static const WCHAR mixed[] = { 'a','b','c',' ', 0x0633,0x0644,0x0627,0x0645, ' ','x','y','z', 0 };
        P25_SCRIPT_ITEM si[4];
        int scnt = 0;
        _ret = pItemize ? (uint32_t)pItemize(mixed, 12, 2, NULL, NULL, si, &scnt) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.itemize_null_in");
        P25_SCRIPT_ITEM ni[4];
        int nc = 0;
        _ret = pItemize ? (uint32_t)pItemize(NULL, 5, 3, NULL, NULL, ni, &nc) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.break_attrs");
        P25_SCRIPT_LOGATTR la[16];
        memset(la, 0, sizeof(la));
        HRESULT hr = (pBreak && cItems >= 1) ? pBreak(L"Hello World", 11, &items[0].a, la) : (HRESULT)P25_MISSING;
        int ws5 = (hr == 0 && ((la[5].bits >> 1) & 1u)) ? 1 : 0;
        int sb6 = (hr == 0 && ((la[6].bits >> 0) & 1u)) ? 1 : 0;
        int cs0 = (hr == 0 && ((la[0].bits >> 2) & 1u)) ? 1 : 0;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ws5=%d sb6=%d cs0=%d", ws5, sb6, cs0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.break_empty");
        P25_SCRIPT_LOGATTR la[2];
        _ret = (pBreak && cItems >= 1) ? (uint32_t)pBreak(L"", 0, &items[0].a, la) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    P25_SCRIPT_ANALYSIS sa_hello;
    memset(&sa_hello, 0, sizeof(sa_hello));
    if (pItemize) {
        P25_SCRIPT_ITEM hi[4];
        int hc = 0;
        if (pItemize(L"Hello", 5, 3, NULL, NULL, hi, &hc) == 0 && hc >= 1)
            sa_hello = hi[0].a;
    }

    PROBE_BEGIN("p25.usp10.shape_ascii");
        memset(glyphs, 0, sizeof(glyphs));
        memset(logclust, 0, sizeof(logclust));
        memset(sva, 0, sizeof(sva));
        cGlyphs = 0;
        HRESULT hr = pShape ? pShape(hdc, &sc, L"Hello", 5, 32, &sa_hello, glyphs, logclust, sva, &cGlyphs)
                            : (HRESULT)P25_MISSING;
        if (hr == 0 && cGlyphs == 5) shaped_ok = 1;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "cg=%d sc=%d", cGlyphs, sc ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.shape_small_buf");
        WORD g2[2], lc2[5];
        P25_SCRIPT_VISATTR v2[2];
        int cg2 = 0;
        P25_SCRIPT_ANALYSIS sa2 = sa_hello;
        _ret = pShape ? (uint32_t)pShape(hdc, &sc, L"Hello", 5, 2, &sa2, g2, lc2, v2, &cg2) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.place_ascii");
        ABC abc = { 0, 0, 0 };
        memset(adv, 0, sizeof(adv));
        memset(goff, 0, sizeof(goff));
        HRESULT hr = (pPlace && shaped_ok) ? pPlace(hdc, &sc, glyphs, cGlyphs, sva, &sa_hello, adv, goff, &abc)
                                           : (HRESULT)P25_MISSING;
        int all_pos = (hr == 0 && cGlyphs > 0) ? 1 : 0;
        total_adv = 0;
        for (int i = 0; hr == 0 && i < cGlyphs; i++) {
            if (adv[i] <= 0) all_pos = 0;
            total_adv += adv[i];
        }
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "pos=%d abcB=%d", all_pos, abc.abcB > 0 ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.cpto_x_leading");
        int x0 = -1, x2 = -1;
        HRESULT h0 = (pCPtoX && shaped_ok) ? pCPtoX(0, FALSE, 5, cGlyphs, logclust, sva, adv, &sa_hello, &x0) : (HRESULT)P25_MISSING;
        HRESULT h2 = (pCPtoX && shaped_ok) ? pCPtoX(2, FALSE, 5, cGlyphs, logclust, sva, adv, &sa_hello, &x2) : (HRESULT)P25_MISSING;
        x_cp2 = x2;
        _ret = (uint32_t)(h0 == 0 && h2 == 0 ? 0 : (h0 ? h0 : h2));
        snprintf(_extra, sizeof(_extra), "x0=%d eq=%d", x0, (x2 == adv[0] + adv[1]) ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.cpto_x_trailing");
        int xt = -1;
        HRESULT hr = (pCPtoX && shaped_ok) ? pCPtoX(4, TRUE, 5, cGlyphs, logclust, sva, adv, &sa_hello, &xt) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "eq=%d", (hr == 0 && xt == total_adv) ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.xto_cp_roundtrip");
        int cp = -1, tr = -1;
        HRESULT hr = (pXtoCP && shaped_ok) ? pXtoCP(x_cp2 + 1, 5, cGlyphs, logclust, sva, adv, &sa_hello, &cp, &tr) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "cp=%d tr=%d", cp, tr);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.xto_cp_negative");
        int cp = -1, tr = -1;
        HRESULT hr = (pXtoCP && shaped_ok) ? pXtoCP(-10, 5, cGlyphs, logclust, sva, adv, &sa_hello, &cp, &tr) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "cp=%d tr=%d", cp, tr);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.xto_cp_past_end");
        int cp = -1, tr = -1;
        HRESULT hr = (pXtoCP && shaped_ok) ? pXtoCP(total_adv + 100, 5, cGlyphs, logclust, sva, adv, &sa_hello, &cp, &tr) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "cp=%d tr=%d", cp, tr);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.font_properties");
        P25_SCRIPT_FONTPROPERTIES fp;
        memset(&fp, 0, sizeof(fp));
        fp.cBytes = (int)sizeof(fp);
        HRESULT hr = pFontProps ? pFontProps(hdc, &sc, &fp) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "sz=%d", fp.cBytes);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.font_properties_bad_size");
        P25_SCRIPT_FONTPROPERTIES fp;
        memset(&fp, 0, sizeof(fp));
        _ret = pFontProps ? (uint32_t)pFontProps(hdc, &sc, &fp) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.free_cache");
        HRESULT h1 = pFreeCache ? pFreeCache(&sc) : (HRESULT)P25_MISSING;
        int cleared = (sc == NULL) ? 1 : 0;
        HRESULT h2 = pFreeCache ? pFreeCache(&sc) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)(h1 == 0 && h2 == 0 ? 0 : (h1 ? h1 : h2));
        snprintf(_extra, sizeof(_extra), "clr=%d", cleared);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.record_digit_sub");
        P25_SCRIPT_DIGITSUBSTITUTE sds;
        memset(&sds, 0, sizeof(sds));
        _ret = pDigitSub ? (uint32_t)pDigitSub(LOCALE_INVARIANT, &sds) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.is_complex_ascii");
        _ret = pIsComplex ? (uint32_t)pIsComplex(L"Hello 123", 9, 1 /* SIC_COMPLEX */) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.is_complex_arabic");
        static const WCHAR ar[] = { 0x0633, 0x0644, 0x0627, 0x0645, 0 };
        _ret = pIsComplex ? (uint32_t)pIsComplex(ar, 4, 1) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.is_complex_thai");
        static const WCHAR th[] = { 0x0E2A, 0x0E27, 0x0E31, 0x0E2A, 0x0E14, 0x0E35, 0 };
        _ret = pIsComplex ? (uint32_t)pIsComplex(th, 6, 1) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.usp10.string_analyse_out_free");
        P25_SCRIPT_STRING_ANALYSIS ssa = NULL;
        HRESULT h1 = pStrAn ? pStrAn(hdc, L"Uniscribe", 9, 0, -1, 0x80 /* SSA_GLYPHS */, 0,
                                     NULL, NULL, NULL, NULL, NULL, &ssa) : (HRESULT)P25_MISSING;
        HRESULT h2 = (h1 == 0 && ssa && pStrOut) ? pStrOut(ssa, 0, 0, 0, NULL, 0, 0, FALSE) : h1;
        HRESULT h3 = (ssa && pStrFree) ? pStrFree(&ssa) : 0;
        _ret = (uint32_t)(h1 == 0 && h2 == 0 && h3 == 0 ? 0 : (h1 ? h1 : (h2 ? h2 : h3)));
        snprintf(_extra, sizeof(_extra), "freed=%d", ssa == NULL ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    if (pFreeCache && sc) pFreeCache(&sc);
    SelectObject(hdc, old_fn);
    SelectObject(hdc, old_bm);
    DeleteObject(hbm);
    DeleteDC(hdc);
}

/* ================================================================== 3. p25.uia.* */

static void probe_p25_uia(void)
{
    static const GUID clsid_cuia = { 0xff48dba4u, 0x60ef, 0x4201, {0xaa,0x87,0x54,0x10,0x3e,0xef,0x59,0x4e} };
    static const GUID iid_uia    = { 0x30cbe57du, 0xd9d0, 0x452a, {0xab,0x13,0x7a,0xc5,0xac,0x48,0x25,0xee} };
    static const GUID guid_name_prop = { 0xc3a6921bu, 0x4a99, 0x44f1, {0xbc,0xa6,0x61,0x18,0x70,0x52,0xc4,0x31} };

    typedef int     (WINAPI *fn_UiaLookupId)(int, const GUID *);
    typedef LRESULT (WINAPI *fn_UiaReturnRaw)(HWND, WPARAM, LPARAM, void *);

    p25_fn_CoCreateInst   pCoCreate = (p25_fn_CoCreateInst)gpa("ole32.dll", "CoCreateInstance");
    p25_fn_SysAllocString pSysAlloc = (p25_fn_SysAllocString)gpa("oleaut32.dll", "SysAllocString");
    p25_fn_SysFreeString  pSysFree  = (p25_fn_SysFreeString)gpa("oleaut32.dll", "SysFreeString");
    fn_UiaLookupId        pLookup   = (fn_UiaLookupId)gpa("uiautomationcore.dll", "UiaLookupId");
    fn_UiaReturnRaw       pRetRaw   = (fn_UiaReturnRaw)gpa("uiautomationcore.dll", "UiaReturnRawElementProvider");

    HWND hw = CreateWindowExW(0, L"STATIC", L"P25UiaWin", WS_POPUP, 0, 0, 100, 40,
                              NULL, NULL, GetModuleHandleW(NULL), NULL);
    void *uia = NULL, *root = NULL, *el = NULL;
    void *cTrue = NULL, *cProp = NULL;

    PROBE_BEGIN("p25.uia.cocreate");
        HRESULT hr = pCoCreate ? pCoCreate(&clsid_cuia, NULL, 1 /* CLSCTX_INPROC_SERVER */, &iid_uia, &uia)
                               : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ok=%d", uia ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    if (uia) {
        PROBE_BEGIN("p25.uia.get_root");
            /* IUIAutomation::GetRootElement = slot 5 */
            HRESULT hr = P25_M(uia, 5, HRESULT, (void *, void **))(uia, &root);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ok=%d", root ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.uia.get_root_null");
            _ret = (uint32_t)P25_M(uia, 5, HRESULT, (void *, void **))(uia, NULL);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.uia.elem_from_hwnd");
            /* IUIAutomation::ElementFromHandle = slot 6 */
            HRESULT hr = P25_M(uia, 6, HRESULT, (void *, HWND, void **))(uia, hw, &el);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ok=%d", el ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.uia.elem_from_hwnd_null");
            void *tmp = NULL;
            HRESULT hr = P25_M(uia, 6, HRESULT, (void *, HWND, void **))(uia, NULL, &tmp);
            p25_rel(&tmp);
            _ret = (uint32_t)hr;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.uia.elem_from_hwnd_null_out");
            _ret = (uint32_t)P25_M(uia, 6, HRESULT, (void *, HWND, void **))(uia, hw, NULL);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.uia.compare_same");
            BOOL same = FALSE;
            /* IUIAutomation::CompareElements = slot 3 */
            HRESULT hr = el ? P25_M(uia, 3, HRESULT, (void *, void *, void *, BOOL *))(uia, el, el, &same)
                            : (HRESULT)0x80004005u;
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "same=%d", same ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.uia.compare_diff");
            BOOL same = TRUE;
            HRESULT hr = (root && el) ? P25_M(uia, 3, HRESULT, (void *, void *, void *, BOOL *))(uia, root, el, &same)
                                      : (HRESULT)0x80004005u;
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "same=%d", same ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.uia.compare_null");
            BOOL same = FALSE;
            _ret = (uint32_t)P25_M(uia, 3, HRESULT, (void *, void *, void *, BOOL *))(uia, NULL, el, &same);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.uia.create_true_cond");
            /* CreateTrueCondition = slot 21 */
            HRESULT hr = P25_M(uia, 21, HRESULT, (void *, void **))(uia, &cTrue);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ok=%d", cTrue ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.uia.create_false_cond");
            void *cFalse = NULL;
            /* CreateFalseCondition = slot 22 */
            HRESULT hr = P25_M(uia, 22, HRESULT, (void *, void **))(uia, &cFalse);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ok=%d", cFalse ? 1 : 0);
            p25_rel(&cFalse);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.uia.create_prop_cond_i4");
            P25_PROPVARIANT v;
            memset(&v, 0, sizeof(v));
            v.vt = 3; /* VT_I4 */
            v.u.lVal = 50032; /* UIA_WindowControlTypeId */
            /* CreatePropertyCondition = slot 23 (VARIANT by value) */
            HRESULT hr = P25_M(uia, 23, HRESULT, (void *, int, P25_PROPVARIANT, void **))(uia, 30003, v, &cProp);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ok=%d", cProp ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.uia.create_prop_cond_bstr");
            P25_PROPVARIANT v;
            memset(&v, 0, sizeof(v));
            void *cName = NULL;
            WCHAR *bs = pSysAlloc ? pSysAlloc(L"P25UiaWin") : NULL;
            v.vt = 8; /* VT_BSTR */
            v.u.pwszVal = bs;
            HRESULT hr = bs ? P25_M(uia, 23, HRESULT, (void *, int, P25_PROPVARIANT, void **))(uia, 30005, v, &cName)
                            : (HRESULT)P25_MISSING;
            if (bs && pSysFree) pSysFree(bs);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ok=%d", cName ? 1 : 0);
            p25_rel(&cName);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.uia.create_and_cond");
            void *cAnd = NULL;
            /* CreateAndCondition = slot 25 */
            HRESULT hr = (cTrue && cProp)
                         ? P25_M(uia, 25, HRESULT, (void *, void *, void *, void **))(uia, cTrue, cProp, &cAnd)
                         : (HRESULT)0x80004005u;
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ok=%d", cAnd ? 1 : 0);
            p25_rel(&cAnd);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.uia.create_and_cond_null");
            void *cAnd = NULL;
            HRESULT hr = P25_M(uia, 25, HRESULT, (void *, void *, void *, void **))(uia, NULL, cProp, &cAnd);
            p25_rel(&cAnd);
            _ret = (uint32_t)hr;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.uia.raw_view_walker");
            void *w = NULL, *par = NULL;
            /* get_RawViewWalker = slot 16 */
            HRESULT h1 = P25_M(uia, 16, HRESULT, (void *, void **))(uia, &w);
            /* IUIAutomationTreeWalker::GetParentElement = slot 3 */
            HRESULT h2 = (h1 == 0 && w && el) ? P25_M(w, 3, HRESULT, (void *, void *, void **))(w, el, &par) : h1;
            _ret = (uint32_t)(h1 == 0 ? h2 : h1);
            snprintf(_extra, sizeof(_extra), "w=%d par=%d", w ? 1 : 0, par ? 1 : 0);
            p25_rel(&par);
            p25_rel(&w);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.uia.ctrl_view_walker");
            void *w = NULL, *wc = NULL;
            /* get_ControlViewWalker = slot 14 */
            HRESULT h1 = P25_M(uia, 14, HRESULT, (void *, void **))(uia, &w);
            /* IUIAutomationTreeWalker::get_Condition = slot 15 */
            HRESULT h2 = (h1 == 0 && w) ? P25_M(w, 15, HRESULT, (void *, void **))(w, &wc) : h1;
            _ret = (uint32_t)(h1 == 0 ? h2 : h1);
            snprintf(_extra, sizeof(_extra), "w=%d cond=%d", w ? 1 : 0, wc ? 1 : 0);
            p25_rel(&wc);
            p25_rel(&w);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p25_skip("p25.uia.get_root", "no IUIAutomation");
        p25_skip("p25.uia.get_root_null", "no IUIAutomation");
        p25_skip("p25.uia.elem_from_hwnd", "no IUIAutomation");
        p25_skip("p25.uia.elem_from_hwnd_null", "no IUIAutomation");
        p25_skip("p25.uia.elem_from_hwnd_null_out", "no IUIAutomation");
        p25_skip("p25.uia.compare_same", "no IUIAutomation");
        p25_skip("p25.uia.compare_diff", "no IUIAutomation");
        p25_skip("p25.uia.compare_null", "no IUIAutomation");
        p25_skip("p25.uia.create_true_cond", "no IUIAutomation");
        p25_skip("p25.uia.create_false_cond", "no IUIAutomation");
        p25_skip("p25.uia.create_prop_cond_i4", "no IUIAutomation");
        p25_skip("p25.uia.create_prop_cond_bstr", "no IUIAutomation");
        p25_skip("p25.uia.create_and_cond", "no IUIAutomation");
        p25_skip("p25.uia.create_and_cond_null", "no IUIAutomation");
        p25_skip("p25.uia.raw_view_walker", "no IUIAutomation");
        p25_skip("p25.uia.ctrl_view_walker", "no IUIAutomation");
    }

    PROBE_BEGIN("p25.uia.lookup_id_name");
        _ret = pLookup ? (uint32_t)pLookup(0 /* AutomationIdentifierType_Property */, &guid_name_prop) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.uia.lookup_id_bogus");
        _ret = pLookup ? (uint32_t)pLookup(0, &p25_guid_bogus) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.uia.return_raw_null");
        _ret = pRetRaw ? (uint32_t)pRetRaw(NULL, 0, 0, NULL) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    p25_rel(&cProp);
    p25_rel(&cTrue);
    p25_rel(&el);
    p25_rel(&root);
    p25_rel(&uia);
    if (hw) DestroyWindow(hw);
}

/* ================================================================== 4. p25.tsf.* */

static void probe_p25_tsf(void)
{
    typedef HRESULT (WINAPI *fn_TF_Create)(void **);

    fn_TF_Create pCreateTM  = (fn_TF_Create)gpa("msctf.dll", "TF_CreateThreadMgr");
    fn_TF_Create pGetTM     = (fn_TF_Create)gpa("msctf.dll", "TF_GetThreadMgr");
    fn_TF_Create pCreateCat = (fn_TF_Create)gpa("msctf.dll", "TF_CreateCategoryMgr");
    fn_TF_Create pCreateDAM = (fn_TF_Create)gpa("msctf.dll", "TF_CreateDisplayAttributeMgr");
    fn_TF_Create pCreateIPP = (fn_TF_Create)gpa("msctf.dll", "TF_CreateInputProcessorProfiles");

    HWND hw = CreateWindowExW(0, L"STATIC", L"P25TsfWin", WS_POPUP, 0, 0, 64, 32,
                              NULL, NULL, GetModuleHandleW(NULL), NULL);
    void *tm = NULL, *dm = NULL;

    PROBE_BEGIN("p25.tsf.create_thread_mgr");
        HRESULT hr = pCreateTM ? pCreateTM(&tm) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ok=%d", tm ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.tsf.create_thread_mgr_null");
        _ret = pCreateTM ? (uint32_t)pCreateTM(NULL) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.tsf.get_thread_mgr");
        void *tm2 = NULL;
        HRESULT hr = pGetTM ? pGetTM(&tm2) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ok=%d", tm2 ? 1 : 0);
        p25_rel(&tm2);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.tsf.get_thread_mgr_null");
        _ret = pGetTM ? (uint32_t)pGetTM(NULL) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    if (tm) {
        DWORD cid = 0;
        PROBE_BEGIN("p25.tsf.tm_activate");
            /* ITfThreadMgr::Activate = slot 3 */
            HRESULT hr = P25_M(tm, 3, HRESULT, (void *, DWORD *))(tm, &cid);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "nz=%d", cid != 0 ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.tsf.tm_activate_null");
            _ret = (uint32_t)P25_M(tm, 3, HRESULT, (void *, DWORD *))(tm, NULL);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.tsf.tm_create_doc_mgr");
            /* CreateDocumentMgr = slot 5 */
            HRESULT hr = P25_M(tm, 5, HRESULT, (void *, void **))(tm, &dm);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ok=%d", dm ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.tsf.tm_create_doc_mgr_null");
            _ret = (uint32_t)P25_M(tm, 5, HRESULT, (void *, void **))(tm, NULL);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.tsf.tm_get_focus_initial");
            void *foc = NULL;
            /* GetFocus = slot 7 */
            HRESULT hr = P25_M(tm, 7, HRESULT, (void *, void **))(tm, &foc);
            p25_rel(&foc);
            _ret = (uint32_t)hr;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.tsf.tm_associate_focus");
            void *prev = NULL, *prev2 = NULL;
            /* AssociateFocus = slot 9 */
            HRESULT h1 = dm ? P25_M(tm, 9, HRESULT, (void *, HWND, void *, void **))(tm, hw, dm, &prev)
                            : (HRESULT)0x80004005u;
            HRESULT h2 = (h1 == 0) ? P25_M(tm, 9, HRESULT, (void *, HWND, void *, void **))(tm, hw, prev, &prev2) : 0;
            int round = (prev2 == dm) ? 1 : 0;
            p25_rel(&prev2);
            p25_rel(&prev);
            _ret = (uint32_t)(h1 == 0 ? h2 : h1);
            snprintf(_extra, sizeof(_extra), "round=%d", round);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.tsf.tm_deactivate");
            /* Deactivate = slot 4 */
            _ret = (uint32_t)P25_M(tm, 4, HRESULT, (void *))(tm);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.tsf.tm_deactivate_extra");
            _ret = (uint32_t)P25_M(tm, 4, HRESULT, (void *))(tm);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p25_skip("p25.tsf.tm_activate", "no ITfThreadMgr");
        p25_skip("p25.tsf.tm_activate_null", "no ITfThreadMgr");
        p25_skip("p25.tsf.tm_create_doc_mgr", "no ITfThreadMgr");
        p25_skip("p25.tsf.tm_create_doc_mgr_null", "no ITfThreadMgr");
        p25_skip("p25.tsf.tm_get_focus_initial", "no ITfThreadMgr");
        p25_skip("p25.tsf.tm_associate_focus", "no ITfThreadMgr");
        p25_skip("p25.tsf.tm_deactivate", "no ITfThreadMgr");
        p25_skip("p25.tsf.tm_deactivate_extra", "no ITfThreadMgr");
    }

    void *cat = NULL;
    PROBE_BEGIN("p25.tsf.create_cat_mgr");
        HRESULT hr = pCreateCat ? pCreateCat(&cat) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ok=%d", cat ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    if (cat) {
        PROBE_BEGIN("p25.tsf.cat_register_get_guid");
            static const GUID test_g = { 0x25251234u, 0x5678, 0x4abc, {0x90,0x11,0x22,0x33,0x44,0x55,0x66,0x77} };
            DWORD atom = 0;
            GUID out_g;
            memset(&out_g, 0, sizeof(out_g));
            BOOL eq_atom = FALSE;
            /* RegisterGUID=14, GetGUID=15, IsEqualTfGuidAtom=16 */
            HRESULT h1 = P25_M(cat, 14, HRESULT, (void *, const GUID *, DWORD *))(cat, &test_g, &atom);
            HRESULT h2 = (h1 == 0) ? P25_M(cat, 15, HRESULT, (void *, DWORD, GUID *))(cat, atom, &out_g) : h1;
            HRESULT h3 = (h1 == 0) ? P25_M(cat, 16, HRESULT, (void *, DWORD, const GUID *, BOOL *))(cat, atom, &test_g, &eq_atom) : h1;
            _ret = (uint32_t)(h1 == 0 && h2 == 0 && h3 == 0 ? 0 : (h1 ? h1 : (h2 ? h2 : h3)));
            snprintf(_extra, sizeof(_extra), "nz=%d geq=%d aeq=%d", atom != 0 ? 1 : 0,
                     p25_guid_eq(&test_g, &out_g), eq_atom ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.tsf.cat_get_guid_zero");
            GUID g;
            memset(&g, 0xAA, sizeof(g));
            HRESULT hr = P25_M(cat, 15, HRESULT, (void *, DWORD, GUID *))(cat, 0, &g);
            static const GUID g_zero = { 0, 0, 0, {0,0,0,0,0,0,0,0} };
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "zero=%d", p25_guid_eq(&g, &g_zero));
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p25_skip("p25.tsf.cat_register_get_guid", "no ITfCategoryMgr");
        p25_skip("p25.tsf.cat_get_guid_zero", "no ITfCategoryMgr");
    }

    PROBE_BEGIN("p25.tsf.create_disp_attr_mgr");
        void *dam = NULL, *en = NULL;
        HRESULT h1 = pCreateDAM ? pCreateDAM(&dam) : (HRESULT)P25_MISSING;
        /* EnumDisplayAttributeInfo = slot 4 */
        HRESULT h2 = (h1 == 0 && dam) ? P25_M(dam, 4, HRESULT, (void *, void **))(dam, &en) : h1;
        _ret = (uint32_t)(h1 == 0 ? h2 : h1);
        snprintf(_extra, sizeof(_extra), "dam=%d en=%d", dam ? 1 : 0, en ? 1 : 0);
        p25_rel(&en);
        p25_rel(&dam);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    void *ipp = NULL;
    PROBE_BEGIN("p25.tsf.create_input_profiles");
        HRESULT hr = pCreateIPP ? pCreateIPP(&ipp) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ok=%d", ipp ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    if (ipp) {
        PROBE_BEGIN("p25.tsf.ipp_get_current_lang");
            WORD lang = 0;
            /* GetCurrentLanguage = slot 13 */
            HRESULT h1 = P25_M(ipp, 13, HRESULT, (void *, WORD *))(ipp, &lang);
            HRESULT h2 = P25_M(ipp, 13, HRESULT, (void *, WORD *))(ipp, NULL);
            _ret = (uint32_t)h1;
            snprintf(_extra, sizeof(_extra), "nz=%d null=0x%lx", lang != 0 ? 1 : 0, (unsigned long)(uint32_t)h2);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p25_skip("p25.tsf.ipp_get_current_lang", "no ITfInputProcessorProfiles");
    }

    p25_rel(&ipp);
    p25_rel(&cat);
    p25_rel(&dm);
    p25_rel(&tm);
    if (hw) DestroyWindow(hw);
}

/* ================================================================== 5. p25.shcore.* */

static void probe_p25_shcore(void)
{
    typedef void *  (WINAPI *fn_SHCreateMemStream)(const BYTE *, UINT);
    typedef HRESULT (WINAPI *fn_SHCreateStreamOnFileEx)(LPCWSTR, DWORD, DWORD, BOOL, void *, void **);
    typedef HRESULT (WINAPI *fn_GetProcDpi)(HANDLE, int *);
    typedef HRESULT (WINAPI *fn_GetDpiMon)(HMONITOR, int, UINT *, UINT *);
    typedef HRESULT (WINAPI *fn_GetScaleMon)(HMONITOR, int *);
    typedef HRESULT (WINAPI *fn_IStream_Size)(void *, ULARGE_INTEGER *);
    typedef HRESULT (WINAPI *fn_IStream_Read)(void *, void *, ULONG);
    typedef HRESULT (WINAPI *fn_IStream_Write)(void *, const void *, ULONG);
    typedef HRESULT (WINAPI *fn_IStream_Reset)(void *);
    typedef HRESULT (WINAPI *fn_IStream_Copy)(void *, void *, DWORD);

    fn_SHCreateMemStream      pMemStm  = (fn_SHCreateMemStream)gpa("shcore.dll", "SHCreateMemStream");
    fn_SHCreateStreamOnFileEx pFileStm = (fn_SHCreateStreamOnFileEx)gpa("shcore.dll", "SHCreateStreamOnFileEx");
    fn_GetProcDpi             pProcDpi = (fn_GetProcDpi)gpa("shcore.dll", "GetProcessDpiAwareness");
    fn_GetDpiMon              pMonDpi  = (fn_GetDpiMon)gpa("shcore.dll", "GetDpiForMonitor");
    fn_GetScaleMon            pMonScl  = (fn_GetScaleMon)gpa("shcore.dll", "GetScaleFactorForMonitor");
    fn_IStream_Size           pStmSz   = (fn_IStream_Size)gpa("shcore.dll", "IStream_Size");
    fn_IStream_Read           pStmRd   = (fn_IStream_Read)gpa("shcore.dll", "IStream_Read");
    fn_IStream_Write          pStmWr   = (fn_IStream_Write)gpa("shcore.dll", "IStream_Write");
    fn_IStream_Reset          pStmRst  = (fn_IStream_Reset)gpa("shcore.dll", "IStream_Reset");
    fn_IStream_Copy           pStmCpy  = (fn_IStream_Copy)gpa("shcore.dll", "IStream_Copy");

    void *ms = NULL;

    PROBE_BEGIN("p25.shcore.memstream_init");
        ms = pMemStm ? pMemStm((const BYTE *)"HelloP25", 8) : NULL;
        ULARGE_INTEGER sz; sz.QuadPart = 0;
        HRESULT hr = (ms && pStmSz) ? pStmSz(ms, &sz) : (HRESULT)P25_MISSING;
        _ret = ms ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "hr=0x%lx sz=%llu", (unsigned long)(uint32_t)hr, (unsigned long long)sz.QuadPart);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    if (ms) {
        PROBE_BEGIN("p25.shcore.memstream_read");
            char buf[16];
            ULONG rd = 0;
            memset(buf, 0, sizeof(buf));
            /* IStream::Read = slot 3 */
            HRESULT hr = P25_M(ms, 3, HRESULT, (void *, void *, ULONG, ULONG *))(ms, buf, 8, &rd);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "rd=%lu eq=%d", (unsigned long)rd, memcmp(buf, "HelloP25", 8) == 0 ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.shcore.memstream_seek_write");
            LARGE_INTEGER mv; mv.QuadPart = 5;
            ULARGE_INTEGER np; np.QuadPart = 0;
            ULONG wr = 0, rd = 0;
            char buf[16];
            memset(buf, 0, sizeof(buf));
            /* Seek=5, Write=4, Read=3 */
            HRESULT h1 = P25_M(ms, 5, HRESULT, (void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *))(ms, mv, 0, &np);
            HRESULT h2 = P25_M(ms, 4, HRESULT, (void *, const void *, ULONG, ULONG *))(ms, "World!", 6, &wr);
            mv.QuadPart = 0;
            P25_M(ms, 5, HRESULT, (void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *))(ms, mv, 0, &np);
            HRESULT h3 = P25_M(ms, 3, HRESULT, (void *, void *, ULONG, ULONG *))(ms, buf, 11, &rd);
            _ret = (uint32_t)(h1 == 0 && h2 == 0 && h3 == 0 ? 0 : (h1 ? h1 : (h2 ? h2 : h3)));
            snprintf(_extra, sizeof(_extra), "wr=%lu rd=%lu eq=%d", (unsigned long)wr, (unsigned long)rd,
                     memcmp(buf, "HelloWorld!", 11) == 0 ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.shcore.memstream_stat");
            P25_STATSTG stg;
            memset(&stg, 0, sizeof(stg));
            /* Stat = slot 12 */
            HRESULT hr = P25_M(ms, 12, HRESULT, (void *, P25_STATSTG *, DWORD))(ms, &stg, 1 /* STATFLAG_NONAME */);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "type=%lu sz=%llu", (unsigned long)stg.type,
                     (unsigned long long)stg.cbSize.QuadPart);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.shcore.memstream_clone");
            void *cl = NULL;
            char buf[16];
            ULONG rd = 0;
            memset(buf, 0, sizeof(buf));
            /* Clone = slot 13 */
            HRESULT h1 = P25_M(ms, 13, HRESULT, (void *, void **))(ms, &cl);
            LARGE_INTEGER z; z.QuadPart = 0;
            if (h1 == 0 && cl) {
                P25_M(cl, 5, HRESULT, (void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *))(cl, z, 0, NULL);
                P25_M(cl, 3, HRESULT, (void *, void *, ULONG, ULONG *))(cl, buf, 11, &rd);
            }
            p25_rel(&cl);
            _ret = (uint32_t)h1;
            snprintf(_extra, sizeof(_extra), "rd=%lu eq=%d", (unsigned long)rd,
                     memcmp(buf, "HelloWorld!", 11) == 0 ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p25_skip("p25.shcore.memstream_read", "no memstream");
        p25_skip("p25.shcore.memstream_seek_write", "no memstream");
        p25_skip("p25.shcore.memstream_stat", "no memstream");
        p25_skip("p25.shcore.memstream_clone", "no memstream");
    }

    PROBE_BEGIN("p25.shcore.memstream_null_init");
        void *s = pMemStm ? pMemStm(NULL, 0) : NULL;
        ULARGE_INTEGER sz; sz.QuadPart = 99;
        if (s && pStmSz) pStmSz(s, &sz);
        _ret = s ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "sz=%llu", (unsigned long long)sz.QuadPart);
        p25_rel(&s);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shcore.memstream_zero_buf");
        void *s = pMemStm ? pMemStm((const BYTE *)"abc", 0) : NULL;
        ULARGE_INTEGER sz; sz.QuadPart = 99;
        if (s && pStmSz) pStmSz(s, &sz);
        _ret = s ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "sz=%llu", (unsigned long long)sz.QuadPart);
        p25_rel(&s);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shcore.istream_write_reset_read");
        void *s = pMemStm ? pMemStm(NULL, 0) : NULL;
        char buf[16];
        memset(buf, 0, sizeof(buf));
        ULARGE_INTEGER sz; sz.QuadPart = 0;
        HRESULT h1 = (s && pStmWr) ? pStmWr(s, "ShCore25", 8) : (HRESULT)P25_MISSING;
        HRESULT h2 = (s && pStmSz) ? pStmSz(s, &sz) : (HRESULT)P25_MISSING;
        HRESULT h3 = (s && pStmRst) ? pStmRst(s) : (HRESULT)P25_MISSING;
        HRESULT h4 = (s && pStmRd) ? pStmRd(s, buf, 8) : (HRESULT)P25_MISSING;
        p25_rel(&s);
        _ret = (uint32_t)(h1 == 0 && h2 == 0 && h3 == 0 && h4 == 0 ? 0 : (h1 ? h1 : (h2 ? h2 : (h3 ? h3 : h4))));
        snprintf(_extra, sizeof(_extra), "sz=%llu eq=%d", (unsigned long long)sz.QuadPart,
                 memcmp(buf, "ShCore25", 8) == 0 ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shcore.istream_read_short");
        void *s = pMemStm ? pMemStm((const BYTE *)"ab", 2) : NULL;
        char buf[8];
        _ret = (s && pStmRd) ? (uint32_t)pStmRd(s, buf, 8) : P25_MISSING;
        p25_rel(&s);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shcore.istream_copy");
        void *dst = pMemStm ? pMemStm(NULL, 0) : NULL;
        char buf[16];
        memset(buf, 0, sizeof(buf));
        HRESULT h1 = (ms && dst && pStmRst && pStmCpy) ? (pStmRst(ms), pStmCpy(ms, dst, 11)) : (HRESULT)P25_MISSING;
        HRESULT h2 = (h1 == 0 && pStmRst && pStmRd) ? (pStmRst(dst), pStmRd(dst, buf, 11)) : h1;
        p25_rel(&dst);
        _ret = (uint32_t)(h1 == 0 ? h2 : h1);
        snprintf(_extra, sizeof(_extra), "eq=%d", memcmp(buf, "HelloWorld!", 11) == 0 ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    p25_rel(&ms);

    WCHAR fpath[MAX_PATH];
    swprintf(fpath, MAX_PATH, L"%ls\\tt_p25_stm_%lu.bin", g_tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(fpath);

    PROBE_BEGIN("p25.shcore.file_stream_create_write");
        void *fs = NULL;
        /* STGM_CREATE|STGM_READWRITE|STGM_SHARE_EXCLUSIVE = 0x1012 */
        HRESULT h1 = pFileStm ? pFileStm(fpath, 0x00001012u, FILE_ATTRIBUTE_NORMAL, TRUE, NULL, &fs) : (HRESULT)P25_MISSING;
        HRESULT h2 = (h1 == 0 && fs && pStmWr) ? pStmWr(fs, "FileStream25", 12) : h1;
        p25_rel(&fs);
        _ret = (uint32_t)(h1 == 0 ? h2 : h1);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shcore.file_stream_reopen_read");
        void *fs = NULL;
        ULARGE_INTEGER sz; sz.QuadPart = 0;
        char buf[16];
        memset(buf, 0, sizeof(buf));
        /* STGM_READ|STGM_SHARE_DENY_WRITE = 0x20 */
        HRESULT h1 = pFileStm ? pFileStm(fpath, 0x00000020u, 0, FALSE, NULL, &fs) : (HRESULT)P25_MISSING;
        HRESULT h2 = (h1 == 0 && fs && pStmSz) ? pStmSz(fs, &sz) : h1;
        HRESULT h3 = (h2 == 0 && fs && pStmRd) ? pStmRd(fs, buf, 12) : h2;
        p25_rel(&fs);
        _ret = (uint32_t)(h1 == 0 && h2 == 0 ? h3 : (h1 ? h1 : h2));
        snprintf(_extra, sizeof(_extra), "sz=%llu eq=%d", (unsigned long long)sz.QuadPart,
                 memcmp(buf, "FileStream25", 12) == 0 ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();
    DeleteFileW(fpath);

    PROBE_BEGIN("p25.shcore.file_stream_missing");
        void *fs = NULL;
        WCHAR missing[MAX_PATH];
        swprintf(missing, MAX_PATH, L"%ls\\tt_p25_no_such_file_xyz.bin", g_tmp_dir);
        _ret = pFileStm ? (uint32_t)pFileStm(missing, 0x20u, 0, FALSE, NULL, &fs) : P25_MISSING;
        p25_rel(&fs);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shcore.proc_dpi_awareness");
        int aw = -1;
        HRESULT hr = pProcDpi ? pProcDpi(NULL, &aw) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "valid=%d", (aw >= 0 && aw <= 2) ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shcore.proc_dpi_awareness_null");
        _ret = pProcDpi ? (uint32_t)pProcDpi(NULL, NULL) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    POINT pt0 = { 0, 0 };
    HMONITOR hmon = MonitorFromPoint(pt0, MONITOR_DEFAULTTOPRIMARY);

    PROBE_BEGIN("p25.shcore.dpi_for_monitor_primary");
        UINT dx = 0, dy = 0;
        HRESULT hr = (pMonDpi && hmon) ? pMonDpi(hmon, 0 /* MDT_EFFECTIVE_DPI */, &dx, &dy) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ge96=%d eq=%d", (dx >= 96 && dy >= 96) ? 1 : 0, (dx == dy) ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shcore.dpi_for_monitor_invalid");
        UINT dx = 0, dy = 0;
        _ret = pMonDpi ? (uint32_t)pMonDpi((HMONITOR)(uintptr_t)0xdead, 0, &dx, &dy) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shcore.scale_factor_monitor");
        int scl = 0;
        HRESULT hr = (pMonScl && hmon) ? pMonScl(hmon, &scl) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ge100=%d", scl >= 100 ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();
}

/* ================================================================== 6. p25.propsys.* */

static void probe_p25_propsys(void)
{
    static const GUID iid_ps   = { 0x886d8eebu, 0x8cf2, 0x4446, {0x8d,0x02,0xcd,0xba,0x1d,0xbd,0xcf,0x99} };
    static const GUID iid_pd   = { 0x6f79d558u, 0x3e96, 0x4549, {0xa1,0xd1,0x7d,0x75,0xd2,0x28,0x88,0x14} };
    static const P25_PROPERTYKEY pkey_title = {
        { 0xf29f85e0u, 0x4ff9, 0x1068, {0xab,0x91,0x08,0x00,0x2b,0x27,0xb3,0xd9} }, 2
    };
    static const P25_PROPERTYKEY pkey_custom = {
        { 0x2525aaaau, 0x1111, 0x4222, {0x83,0x44,0x55,0x66,0x77,0x88,0x99,0xaa} }, 100
    };
    static const P25_PROPERTYKEY pkey_missing = {
        { 0x2525bbbbu, 0x1111, 0x4222, {0x83,0x44,0x55,0x66,0x77,0x88,0x99,0xbb} }, 101
    };

    typedef HRESULT (WINAPI *fn_PSCreateMemPS)(const GUID *, void **);
    typedef HRESULT (WINAPI *fn_PSKeyFromStr)(LPCWSTR, P25_PROPERTYKEY *);
    typedef HRESULT (WINAPI *fn_PSStrFromKey)(const P25_PROPERTYKEY *, LPWSTR, UINT);
    typedef HRESULT (WINAPI *fn_PSKeyFromName)(LPCWSTR, P25_PROPERTYKEY *);
    typedef HRESULT (WINAPI *fn_PSNameFromKey)(const P25_PROPERTYKEY *, LPWSTR *);
    typedef HRESULT (WINAPI *fn_PSGetPropDesc)(const P25_PROPERTYKEY *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_PSCoerce)(const P25_PROPERTYKEY *, P25_PROPVARIANT *);
    typedef HRESULT (WINAPI *fn_PSFormatDisp)(const P25_PROPERTYKEY *, const P25_PROPVARIANT *, DWORD, LPWSTR, DWORD);
    typedef HRESULT (WINAPI *fn_PVToI32)(const P25_PROPVARIANT *, LONG *);
    typedef HRESULT (WINAPI *fn_PVToStrAlloc)(const P25_PROPVARIANT *, WCHAR **);
    typedef HRESULT (WINAPI *fn_PVToBool)(const P25_PROPVARIANT *, BOOL *);
    typedef HRESULT (WINAPI *fn_InitPVStrVec)(const WCHAR **, ULONG, P25_PROPVARIANT *);
    typedef HRESULT (WINAPI *fn_InitPVBuf)(const void *, UINT, P25_PROPVARIANT *);
    typedef HRESULT (WINAPI *fn_PVChangeType)(P25_PROPVARIANT *, const P25_PROPVARIANT *, DWORD, WORD);

    p25_fn_CoTaskMemFree    pFree   = (p25_fn_CoTaskMemFree)gpa("ole32.dll", "CoTaskMemFree");
    p25_fn_PropVariantClear pPVClear = (p25_fn_PropVariantClear)gpa("ole32.dll", "PropVariantClear");

    fn_PSCreateMemPS pCreatePS   = (fn_PSCreateMemPS)gpa("propsys.dll", "PSCreateMemoryPropertyStore");
    fn_PSKeyFromStr  pKeyFromStr = (fn_PSKeyFromStr)gpa("propsys.dll", "PSPropertyKeyFromString");
    fn_PSStrFromKey  pStrFromKey = (fn_PSStrFromKey)gpa("propsys.dll", "PSStringFromPropertyKey");
    fn_PSKeyFromName pKeyFromNm  = (fn_PSKeyFromName)gpa("propsys.dll", "PSGetPropertyKeyFromName");
    fn_PSNameFromKey pNmFromKey  = (fn_PSNameFromKey)gpa("propsys.dll", "PSGetNameFromPropertyKey");
    fn_PSGetPropDesc pGetDesc    = (fn_PSGetPropDesc)gpa("propsys.dll", "PSGetPropertyDescription");
    fn_PSCoerce      pCoerce     = (fn_PSCoerce)gpa("propsys.dll", "PSCoerceToCanonicalValue");
    fn_PSFormatDisp  pFmtDisp    = (fn_PSFormatDisp)gpa("propsys.dll", "PSFormatForDisplay");
    fn_PVToI32       pPVToI32    = (fn_PVToI32)gpa("propsys.dll", "PropVariantToInt32");
    fn_PVToStrAlloc  pPVToStrA   = (fn_PVToStrAlloc)gpa("propsys.dll", "PropVariantToStringAlloc");
    fn_PVToBool      pPVToBool   = (fn_PVToBool)gpa("propsys.dll", "PropVariantToBoolean");
    fn_InitPVStrVec  pInitStrVec = (fn_InitPVStrVec)gpa("propsys.dll", "InitPropVariantFromStringVector");
    fn_InitPVBuf     pInitBuf    = (fn_InitPVBuf)gpa("propsys.dll", "InitPropVariantFromBuffer");
    fn_PVChangeType  pPVChg      = (fn_PVChangeType)gpa("propsys.dll", "PropVariantChangeType");

    void *ps = NULL;
    PROBE_BEGIN("p25.propsys.mem_store_create");
        HRESULT hr = pCreatePS ? pCreatePS(&iid_ps, &ps) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ok=%d", ps ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    if (ps) {
        PROBE_BEGIN("p25.propsys.mem_store_count_empty");
            DWORD cnt = 99;
            /* GetCount = slot 3 */
            HRESULT hr = P25_M(ps, 3, HRESULT, (void *, DWORD *))(ps, &cnt);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "cnt=%lu", (unsigned long)cnt);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.propsys.mem_store_set_get_str");
            WCHAR title[] = L"OracleTitle";
            P25_PROPVARIANT in_v, out_v;
            memset(&in_v, 0, sizeof(in_v)); memset(&out_v, 0, sizeof(out_v));
            in_v.vt = 31; /* VT_LPWSTR */
            in_v.u.pwszVal = title;
            /* SetValue = slot 6, GetValue = slot 5 */
            HRESULT h1 = P25_M(ps, 6, HRESULT, (void *, const P25_PROPERTYKEY *, const P25_PROPVARIANT *))(ps, &pkey_title, &in_v);
            HRESULT h2 = P25_M(ps, 5, HRESULT, (void *, const P25_PROPERTYKEY *, P25_PROPVARIANT *))(ps, &pkey_title, &out_v);
            int ok = (h2 == 0 && out_v.vt == 31 && out_v.u.pwszVal && wcscmp(out_v.u.pwszVal, L"OracleTitle") == 0);
            if (pPVClear) pPVClear(&out_v);
            _ret = (uint32_t)(h1 == 0 ? h2 : h1);
            snprintf(_extra, sizeof(_extra), "ok=%d", ok);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.propsys.mem_store_set_get_u32");
            P25_PROPVARIANT in_v, out_v;
            memset(&in_v, 0, sizeof(in_v)); memset(&out_v, 0, sizeof(out_v));
            in_v.vt = 19; /* VT_UI4 */
            in_v.u.ulVal = 42;
            HRESULT h1 = P25_M(ps, 6, HRESULT, (void *, const P25_PROPERTYKEY *, const P25_PROPVARIANT *))(ps, &pkey_custom, &in_v);
            HRESULT h2 = P25_M(ps, 5, HRESULT, (void *, const P25_PROPERTYKEY *, P25_PROPVARIANT *))(ps, &pkey_custom, &out_v);
            _ret = (uint32_t)(h1 == 0 ? h2 : h1);
            snprintf(_extra, sizeof(_extra), "vt=%u v=%lu", (unsigned)out_v.vt, (unsigned long)out_v.u.ulVal);
            if (pPVClear) pPVClear(&out_v);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.propsys.mem_store_count_getat");
            DWORD cnt = 0;
            P25_PROPERTYKEY k0, k1, koob;
            memset(&k0, 0, sizeof(k0)); memset(&k1, 0, sizeof(k1)); memset(&koob, 0, sizeof(koob));
            HRESULT hc = P25_M(ps, 3, HRESULT, (void *, DWORD *))(ps, &cnt);
            /* GetAt = slot 4 */
            HRESULT h0 = P25_M(ps, 4, HRESULT, (void *, DWORD, P25_PROPERTYKEY *))(ps, 0, &k0);
            HRESULT h1 = P25_M(ps, 4, HRESULT, (void *, DWORD, P25_PROPERTYKEY *))(ps, 1, &k1);
            HRESULT ho = P25_M(ps, 4, HRESULT, (void *, DWORD, P25_PROPERTYKEY *))(ps, 99, &koob);
            _ret = (uint32_t)hc;
            snprintf(_extra, sizeof(_extra), "cnt=%lu h01=%d oob=0x%lx", (unsigned long)cnt,
                     (h0 == 0 && h1 == 0) ? 1 : 0, (unsigned long)(uint32_t)ho);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.propsys.mem_store_get_missing");
            P25_PROPVARIANT out_v;
            memset(&out_v, 0, sizeof(out_v));
            out_v.vt = 99;
            HRESULT hr = P25_M(ps, 5, HRESULT, (void *, const P25_PROPERTYKEY *, P25_PROPVARIANT *))(ps, &pkey_missing, &out_v);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "vt=%u", (unsigned)out_v.vt);
            if (pPVClear) pPVClear(&out_v);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.propsys.mem_store_commit");
            /* Commit = slot 7 */
            _ret = (uint32_t)P25_M(ps, 7, HRESULT, (void *))(ps);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p25_skip("p25.propsys.mem_store_count_empty", "no IPropertyStore");
        p25_skip("p25.propsys.mem_store_set_get_str", "no IPropertyStore");
        p25_skip("p25.propsys.mem_store_set_get_u32", "no IPropertyStore");
        p25_skip("p25.propsys.mem_store_count_getat", "no IPropertyStore");
        p25_skip("p25.propsys.mem_store_get_missing", "no IPropertyStore");
        p25_skip("p25.propsys.mem_store_commit", "no IPropertyStore");
    }
    p25_rel(&ps);

    WCHAR key_str[128];
    memset(key_str, 0, sizeof(key_str));

    PROBE_BEGIN("p25.propsys.key_to_string");
        HRESULT hr = pStrFromKey ? pStrFromKey(&pkey_title, key_str, 128) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "s=%s", p25_wa(key_str));
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.propsys.key_from_string");
        P25_PROPERTYKEY ko;
        memset(&ko, 0, sizeof(ko));
        const WCHAR *src = key_str[0] ? key_str : L"{F29F85E0-4FF9-1068-AB91-08002B27B3D9} 2";
        HRESULT hr = pKeyFromStr ? pKeyFromStr(src, &ko) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "eq=%d pid=%lu",
                 p25_guid_eq(&ko.fmtid, &pkey_title.fmtid), (unsigned long)ko.pid);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.propsys.key_from_string_bad");
        P25_PROPERTYKEY ko;
        _ret = pKeyFromStr ? (uint32_t)pKeyFromStr(L"not-a-pkey", &ko) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.propsys.key_to_string_small");
        WCHAR small_b[4];
        _ret = pStrFromKey ? (uint32_t)pStrFromKey(&pkey_title, small_b, 4) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.propsys.key_from_name");
        P25_PROPERTYKEY ko;
        memset(&ko, 0, sizeof(ko));
        HRESULT hr = pKeyFromNm ? pKeyFromNm(L"System.Title", &ko) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "eq=%d pid=%lu",
                 p25_guid_eq(&ko.fmtid, &pkey_title.fmtid), (unsigned long)ko.pid);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.propsys.key_from_name_bad");
        P25_PROPERTYKEY ko;
        _ret = pKeyFromNm ? (uint32_t)pKeyFromNm(L"System.DoesNotExist_P25", &ko) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.propsys.name_from_key");
        WCHAR *nm = NULL;
        HRESULT hr = pNmFromKey ? pNmFromKey(&pkey_title, &nm) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "s=%s", p25_wa(nm));
        if (nm && pFree) pFree(nm);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.propsys.prop_desc_title");
        void *pd = NULL;
        WCHAR *cn = NULL;
        WORD vt = 0;
        HRESULT h1 = pGetDesc ? pGetDesc(&pkey_title, &iid_pd, &pd) : (HRESULT)P25_MISSING;
        /* GetCanonicalName = slot 4, GetPropertyType = slot 5 */
        HRESULT h2 = (h1 == 0 && pd) ? P25_M(pd, 4, HRESULT, (void *, WCHAR **))(pd, &cn) : h1;
        HRESULT h3 = (h1 == 0 && pd) ? P25_M(pd, 5, HRESULT, (void *, WORD *))(pd, &vt) : h1;
        _ret = (uint32_t)(h1 == 0 && h2 == 0 ? h3 : (h1 ? h1 : h2));
        snprintf(_extra, sizeof(_extra), "cn=%s vt=%u", p25_wa(cn), (unsigned)vt);
        if (cn && pFree) pFree(cn);
        p25_rel(&pd);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.propsys.prop_desc_unknown");
        void *pd = NULL;
        HRESULT hr = pGetDesc ? pGetDesc(&pkey_custom, &iid_pd, &pd) : (HRESULT)P25_MISSING;
        p25_rel(&pd);
        _ret = (uint32_t)hr;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.propsys.coerce_canonical");
        P25_PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = 3; /* VT_I4 */
        pv.u.lVal = 123;
        HRESULT hr = pCoerce ? pCoerce(&pkey_title, &pv) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "vt=%u s=%s", (unsigned)pv.vt,
                 (pv.vt == 31 && pv.u.pwszVal) ? p25_wa(pv.u.pwszVal) : "-");
        if (pPVClear) pPVClear(&pv);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.propsys.format_for_display");
        WCHAR val[] = L"OracleTitle";
        P25_PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = 31; pv.u.pwszVal = val;
        WCHAR disp[64];
        memset(disp, 0, sizeof(disp));
        HRESULT hr = pFmtDisp ? pFmtDisp(&pkey_title, &pv, 0, disp, 64) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "s=%s", p25_wa(disp));
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.propsys.pv_to_int32_direct");
        P25_PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = 3; pv.u.lVal = -42;
        LONG v = 0;
        HRESULT hr = pPVToI32 ? pPVToI32(&pv, &v) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "v=%ld", (long)v);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.propsys.pv_to_int32_from_str");
        WCHAR num[] = L"789";
        P25_PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = 31; pv.u.pwszVal = num;
        LONG v = 0;
        HRESULT hr = pPVToI32 ? pPVToI32(&pv, &v) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "v=%ld", (long)v);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.propsys.pv_to_int32_bad_str");
        WCHAR bad[] = L"notanumber";
        P25_PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = 31; pv.u.pwszVal = bad;
        LONG v = 99;
        HRESULT hr = pPVToI32 ? pPVToI32(&pv, &v) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "v=%ld", (long)v);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.propsys.pv_to_str_alloc");
        P25_PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = 19; pv.u.ulVal = 42;
        WCHAR *s = NULL;
        HRESULT hr = pPVToStrA ? pPVToStrA(&pv, &s) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "s=%s", p25_wa(s));
        if (s && pFree) pFree(s);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.propsys.pv_to_bool");
        P25_PROPVARIANT p1, p2;
        memset(&p1, 0, sizeof(p1)); memset(&p2, 0, sizeof(p2));
        p1.vt = 11; /* VT_BOOL */ p1.u.iVal = -1;
        WCHAR fstr[] = L"false";
        p2.vt = 31; p2.u.pwszVal = fstr;
        BOOL b1 = FALSE, b2 = TRUE;
        HRESULT h1 = pPVToBool ? pPVToBool(&p1, &b1) : (HRESULT)P25_MISSING;
        HRESULT h2 = pPVToBool ? pPVToBool(&p2, &b2) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)(h1 == 0 ? h2 : h1);
        snprintf(_extra, sizeof(_extra), "b1=%d b2=%d", b1 ? 1 : 0, b2 ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.propsys.init_pv_str_vec_buf");
        static const WCHAR *strs[2] = { L"alpha", L"beta" };
        static const BYTE raw[4] = { 1, 2, 3, 4 };
        P25_PROPVARIANT v1, v2;
        memset(&v1, 0, sizeof(v1)); memset(&v2, 0, sizeof(v2));
        HRESULT h1 = pInitStrVec ? pInitStrVec(strs, 2, &v1) : (HRESULT)P25_MISSING;
        HRESULT h2 = pInitBuf ? pInitBuf(raw, 4, &v2) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)(h1 == 0 ? h2 : h1);
        snprintf(_extra, sizeof(_extra), "vt1=0x%x n1=%lu vt2=0x%x n2=%lu",
                 (unsigned)v1.vt, (unsigned long)v1.u.ca.cElems,
                 (unsigned)v2.vt, (unsigned long)v2.u.ca.cElems);
        if (pPVClear) { pPVClear(&v1); pPVClear(&v2); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.propsys.pv_change_type");
        P25_PROPVARIANT s1, d1, s2, d2;
        memset(&s1, 0, sizeof(s1)); memset(&d1, 0, sizeof(d1));
        memset(&s2, 0, sizeof(s2)); memset(&d2, 0, sizeof(d2));
        s1.vt = 3; s1.u.lVal = -77;
        WCHAR nstr[] = L"256";
        s2.vt = 31; s2.u.pwszVal = nstr;
        HRESULT h1 = pPVChg ? pPVChg(&d1, &s1, 0, 31 /* VT_LPWSTR */) : (HRESULT)P25_MISSING;
        HRESULT h2 = pPVChg ? pPVChg(&d2, &s2, 0, 19 /* VT_UI4 */) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)(h1 == 0 ? h2 : h1);
        snprintf(_extra, sizeof(_extra), "s=%s u=%lu",
                 (d1.vt == 31 && d1.u.pwszVal) ? p25_wa(d1.u.pwszVal) : "-",
                 (unsigned long)d2.u.ulVal);
        if (pPVClear) { pPVClear(&d1); pPVClear(&d2); }
        SetLastError(GLE_SENTINEL);
    PROBE_END();
}

/* ================================================================== 7. p25.shell.* */

#ifndef _WIN64
#pragma pack(push, 1)
#endif
typedef struct {
    HWND    hwnd;
    UINT    wFunc;
    LPCWSTR pFrom;
    LPCWSTR pTo;
    WORD    fFlags;
    BOOL    fAnyOperationsAborted;
    LPVOID  hNameMappings;
    LPCWSTR lpszProgressTitle;
} P25_SHFILEOPSTRUCTW;

typedef struct {
    HICON hIcon;
    int   iIcon;
    DWORD dwAttributes;
    WCHAR szDisplayName[MAX_PATH];
    WCHAR szTypeName[80];
} P25_SHFILEINFOW;
#ifndef _WIN64
#pragma pack(pop)
#endif

#pragma pack(push, 8)
typedef struct {
    UINT uType;
    union {
        LPWSTR pOleStr;
        UINT   uOffset;
        char   cStr[260];
    } u;
} P25_STRRET;
#pragma pack(pop)

static void p25_mk_zz(WCHAR *dst, size_t cap, const WCHAR *src)
{
    size_t n = wcslen(src);
    if (n + 2 > cap) n = cap - 2;
    memcpy(dst, src, n * sizeof(WCHAR));
    dst[n] = 0;
    dst[n + 1] = 0;
}

static int p25_write_file(const WCHAR *path, const char *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0;
    BOOL ok = WriteFile(h, data, len, &w, NULL);
    CloseHandle(h);
    return ok && w == len;
}

static int p25_file_eq(const WCHAR *path, const char *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    char buf[64];
    DWORD r = 0;
    BOOL ok = (len <= sizeof(buf)) && ReadFile(h, buf, sizeof(buf), &r, NULL);
    CloseHandle(h);
    return ok && r == len && memcmp(buf, data, len) == 0;
}

static void probe_p25_shell(void)
{
    static const GUID clsid_qa  = { 0xa07034fdu, 0x6caa, 0x4954, {0xac,0x3f,0x97,0xa2,0x72,0x16,0xf9,0x8a} };
    static const GUID iid_qa    = { 0xc46ca590u, 0x3c3f, 0x11d2, {0xbe,0xe6,0x00,0x00,0xf8,0x05,0xca,0x57} };
    static const GUID clsid_ifo = { 0x3ad05575u, 0x8857, 0x4850, {0x92,0x77,0x11,0xb8,0x5b,0xdb,0x8e,0x09} };
    static const GUID iid_ifo   = { 0x947aab5fu, 0x0a5c, 0x4c13, {0xb4,0xd6,0x4b,0xf7,0x83,0x6f,0xc9,0xf8} };
    static const GUID iid_sf    = { 0x000214e6u, 0x0000, 0x0000, {0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
    static const GUID iid_si    = { 0x43826d1eu, 0xe718, 0x42ee, {0xbc,0x55,0xa1,0xe2,0x61,0xc3,0x7b,0xfe} };

    typedef HRESULT   (WINAPI *fn_AssocQueryStringW)(DWORD, int, LPCWSTR, LPCWSTR, LPWSTR, DWORD *);
    typedef HRESULT   (WINAPI *fn_AssocCreate)(GUID, const GUID *, void **);
    typedef HRESULT   (WINAPI *fn_StrRetToBufW)(P25_STRRET *, const void *, LPWSTR, UINT);
    typedef int       (WINAPI *fn_SHFileOpW)(P25_SHFILEOPSTRUCTW *);
    typedef HRESULT   (WINAPI *fn_SHCreateItemFromPath)(LPCWSTR, void *, const GUID *, void **);
    typedef HRESULT   (WINAPI *fn_SHParseDisplayName)(LPCWSTR, void *, void **, DWORD, DWORD *);
    typedef HRESULT   (WINAPI *fn_SHBindToObject)(void *, const void *, void *, const GUID *, void **);
    typedef DWORD_PTR (WINAPI *fn_SHGetFileInfoW)(LPCWSTR, DWORD, P25_SHFILEINFOW *, UINT, UINT);
    typedef void      (WINAPI *fn_SHChangeNotify)(LONG, UINT, const void *, const void *);
    typedef LPWSTR *  (WINAPI *fn_CmdLineToArgvW)(LPCWSTR, int *);

    p25_fn_CoCreateInst  pCoCreate = (p25_fn_CoCreateInst)gpa("ole32.dll", "CoCreateInstance");
    p25_fn_CoTaskMemFree pFree     = (p25_fn_CoTaskMemFree)gpa("ole32.dll", "CoTaskMemFree");

    fn_AssocQueryStringW   pAssocQ   = (fn_AssocQueryStringW)gpa("shlwapi.dll", "AssocQueryStringW");
    fn_AssocCreate         pAssocC   = (fn_AssocCreate)gpa("shlwapi.dll", "AssocCreate");
    fn_StrRetToBufW        pStrRet   = (fn_StrRetToBufW)gpa("shlwapi.dll", "StrRetToBufW");
    fn_SHFileOpW           pFileOp   = (fn_SHFileOpW)gpa("shell32.dll", "SHFileOperationW");
    fn_SHCreateItemFromPath pItemPath = (fn_SHCreateItemFromPath)gpa("shell32.dll", "SHCreateItemFromParsingName");
    fn_SHParseDisplayName  pParseDN  = (fn_SHParseDisplayName)gpa("shell32.dll", "SHParseDisplayName");
    fn_SHBindToObject      pBindObj  = (fn_SHBindToObject)gpa("shell32.dll", "SHBindToObject");
    fn_SHGetFileInfoW      pGetFI    = (fn_SHGetFileInfoW)gpa("shell32.dll", "SHGetFileInfoW");
    fn_SHChangeNotify      pChgNot   = (fn_SHChangeNotify)gpa("shell32.dll", "SHChangeNotify");
    fn_CmdLineToArgvW      pCmdArgv  = (fn_CmdLineToArgvW)gpa("shell32.dll", "CommandLineToArgvW");

    PROBE_BEGIN("p25.shell.assoc_txt_exe");
        WCHAR buf[MAX_PATH];
        DWORD cch = MAX_PATH;
        buf[0] = 0;
        HRESULT hr = pAssocQ ? pAssocQ(0, 2 /* ASSOCSTR_EXECUTABLE */, L".txt", NULL, buf, &cch) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ne=%d", buf[0] != 0 ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shell.assoc_txt_ctype");
        WCHAR buf[128];
        DWORD cch = 128;
        buf[0] = 0;
        HRESULT hr = pAssocQ ? pAssocQ(0, 14 /* ASSOCSTR_CONTENTTYPE */, L".txt", NULL, buf, &cch) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "s=%s", p25_wa(buf));
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shell.assoc_exe_progid");
        WCHAR buf[128];
        DWORD cch = 128;
        buf[0] = 0;
        HRESULT hr = pAssocQ ? pAssocQ(0, 20 /* ASSOCSTR_PROGID */, L".exe", NULL, buf, &cch) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "s=%s", p25_wa(buf));
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shell.assoc_nonexistent");
        WCHAR buf[128];
        DWORD cch = 128;
        _ret = pAssocQ ? (uint32_t)pAssocQ(0, 2, L".tt_nonexistent_ext_xyz", NULL, buf, &cch) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shell.assoc_query_size_only");
        DWORD cch = 0;
        HRESULT hr = pAssocQ ? pAssocQ(0, 14, L".txt", NULL, NULL, &cch) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "cch=%lu", (unsigned long)cch);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shell.assoc_create_init");
        void *pqa = NULL;
        WCHAR buf[128];
        DWORD cch = 128;
        buf[0] = 0;
        HRESULT h1 = pAssocC ? pAssocC(clsid_qa, &iid_qa, &pqa) : (HRESULT)P25_MISSING;
        /* IQueryAssociations::Init = slot 3, GetString = slot 4 */
        HRESULT h2 = (h1 == 0 && pqa) ? P25_M(pqa, 3, HRESULT, (void *, DWORD, LPCWSTR, HKEY, HWND))(pqa, 0, L".txt", NULL, NULL) : h1;
        HRESULT h3 = (h2 == 0 && pqa) ? P25_M(pqa, 4, HRESULT, (void *, DWORD, int, LPCWSTR, LPWSTR, DWORD *))(pqa, 0, 14, NULL, buf, &cch) : h2;
        p25_rel(&pqa);
        _ret = (uint32_t)(h1 == 0 && h2 == 0 ? h3 : (h1 ? h1 : h2));
        snprintf(_extra, sizeof(_extra), "s=%s", p25_wa(buf));
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* Temp directory for stateful file/folder probes */
    WCHAR dir[MAX_PATH], f_src[MAX_PATH], f_dst[MAX_PATH], f_ren[MAX_PATH], f_new[MAX_PATH], f_cp2[MAX_PATH];
    WCHAR zz_a[MAX_PATH + 2], zz_b[MAX_PATH + 2];
    swprintf(dir,   MAX_PATH, L"%ls\\tt_p25_sh_%lu", g_tmp_dir, (unsigned long)GetCurrentProcessId());
    swprintf(f_src, MAX_PATH, L"%ls\\src.txt", dir);
    swprintf(f_dst, MAX_PATH, L"%ls\\dst.txt", dir);
    swprintf(f_ren, MAX_PATH, L"%ls\\ren.txt", dir);
    swprintf(f_new, MAX_PATH, L"%ls\\ifo_new.txt", dir);
    swprintf(f_cp2, MAX_PATH, L"%ls\\ifo_copy.txt", dir);
    CreateDirectoryW(dir, NULL);
    p25_write_file(f_src, "ShellPayload25", 14);
    DeleteFileW(f_dst); DeleteFileW(f_ren); DeleteFileW(f_new); DeleteFileW(f_cp2);

    const WORD fof_silent = 0x0004 | 0x0010 | 0x0400; /* FOF_SILENT|FOF_NOCONFIRMATION|FOF_NOERRORUI */

    PROBE_BEGIN("p25.shell.shfileop_copy");
        P25_SHFILEOPSTRUCTW op;
        memset(&op, 0, sizeof(op));
        p25_mk_zz(zz_a, P25_N(zz_a), f_src);
        p25_mk_zz(zz_b, P25_N(zz_b), f_dst);
        op.wFunc = 2; /* FO_COPY */
        op.pFrom = zz_a; op.pTo = zz_b; op.fFlags = fof_silent;
        int rc = pFileOp ? pFileOp(&op) : (int)P25_MISSING;
        _ret = (uint32_t)rc;
        snprintf(_extra, sizeof(_extra), "eq=%d ab=%d", p25_file_eq(f_dst, "ShellPayload25", 14),
                 op.fAnyOperationsAborted ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shell.shfileop_rename");
        P25_SHFILEOPSTRUCTW op;
        memset(&op, 0, sizeof(op));
        p25_mk_zz(zz_a, P25_N(zz_a), f_dst);
        p25_mk_zz(zz_b, P25_N(zz_b), f_ren);
        op.wFunc = 4; /* FO_RENAME */
        op.pFrom = zz_a; op.pTo = zz_b; op.fFlags = fof_silent;
        int rc = pFileOp ? pFileOp(&op) : (int)P25_MISSING;
        int old_gone = (GetFileAttributesW(f_dst) == INVALID_FILE_ATTRIBUTES) ? 1 : 0;
        _ret = (uint32_t)rc;
        snprintf(_extra, sizeof(_extra), "eq=%d gone=%d", p25_file_eq(f_ren, "ShellPayload25", 14), old_gone);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shell.shfileop_delete");
        P25_SHFILEOPSTRUCTW op;
        memset(&op, 0, sizeof(op));
        p25_mk_zz(zz_a, P25_N(zz_a), f_ren);
        op.wFunc = 3; /* FO_DELETE */
        op.pFrom = zz_a; op.fFlags = fof_silent;
        int rc = pFileOp ? pFileOp(&op) : (int)P25_MISSING;
        int gone = (GetFileAttributesW(f_ren) == INVALID_FILE_ATTRIBUTES) ? 1 : 0;
        _ret = (uint32_t)rc;
        snprintf(_extra, sizeof(_extra), "gone=%d", gone);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shell.shfileop_missing");
        P25_SHFILEOPSTRUCTW op;
        memset(&op, 0, sizeof(op));
        WCHAR no_f[MAX_PATH];
        swprintf(no_f, MAX_PATH, L"%ls\\does_not_exist.txt", dir);
        p25_mk_zz(zz_a, P25_N(zz_a), no_f);
        p25_mk_zz(zz_b, P25_N(zz_b), f_dst);
        op.wFunc = 2; op.pFrom = zz_a; op.pTo = zz_b; op.fFlags = fof_silent;
        int rc = pFileOp ? pFileOp(&op) : (int)P25_MISSING;
        _ret = (rc != 0) ? 1u : 0u;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    void *ifo = NULL, *si_dir = NULL;
    PROBE_BEGIN("p25.shell.ifileop_create");
        HRESULT h1 = pCoCreate ? pCoCreate(&clsid_ifo, NULL, 1, &iid_ifo, &ifo) : (HRESULT)P25_MISSING;
        /* SetOperationFlags = slot 5 */
        HRESULT h2 = (h1 == 0 && ifo) ? P25_M(ifo, 5, HRESULT, (void *, DWORD))(ifo, 0x0614u /* FOF_NO_UI */) : h1;
        _ret = (uint32_t)(h1 == 0 ? h2 : h1);
        snprintf(_extra, sizeof(_extra), "ok=%d", ifo ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    if (ifo && pItemPath) {
        pItemPath(dir, NULL, &iid_si, &si_dir);

        PROBE_BEGIN("p25.shell.ifileop_new_item");
            /* NewItem = slot 20, PerformOperations = slot 21 */
            HRESULT h1 = si_dir ? P25_M(ifo, 20, HRESULT, (void *, void *, DWORD, LPCWSTR, LPCWSTR, void *))(
                                      ifo, si_dir, FILE_ATTRIBUTE_NORMAL, L"ifo_new.txt", NULL, NULL)
                                : (HRESULT)0x80004005u;
            HRESULT h2 = (h1 == 0) ? P25_M(ifo, 21, HRESULT, (void *))(ifo) : h1;
            int ex = (GetFileAttributesW(f_new) != INVALID_FILE_ATTRIBUTES) ? 1 : 0;
            _ret = (uint32_t)(h1 == 0 ? h2 : h1);
            snprintf(_extra, sizeof(_extra), "ex=%d", ex);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.shell.ifileop_copy_item");
            void *si_src = NULL;
            HRESULT h0 = pItemPath(f_src, NULL, &iid_si, &si_src);
            /* CopyItem = slot 16 */
            HRESULT h1 = (h0 == 0 && si_src && si_dir)
                         ? P25_M(ifo, 16, HRESULT, (void *, void *, void *, LPCWSTR, void *))(
                               ifo, si_src, si_dir, L"ifo_copy.txt", NULL)
                         : (h0 ? h0 : (HRESULT)0x80004005u);
            HRESULT h2 = (h1 == 0) ? P25_M(ifo, 21, HRESULT, (void *))(ifo) : h1;
            p25_rel(&si_src);
            _ret = (uint32_t)(h1 == 0 ? h2 : h1);
            snprintf(_extra, sizeof(_extra), "eq=%d", p25_file_eq(f_cp2, "ShellPayload25", 14));
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.shell.ifileop_delete_item");
            void *si_n = NULL, *si_c = NULL;
            HRESULT h0 = pItemPath(f_new, NULL, &iid_si, &si_n);
            HRESULT h0b = pItemPath(f_cp2, NULL, &iid_si, &si_c);
            /* DeleteItem = slot 18 */
            HRESULT h1 = (h0 == 0 && si_n) ? P25_M(ifo, 18, HRESULT, (void *, void *, void *))(ifo, si_n, NULL) : h0;
            HRESULT h1b = (h0b == 0 && si_c) ? P25_M(ifo, 18, HRESULT, (void *, void *, void *))(ifo, si_c, NULL) : h0b;
            HRESULT h2 = (h1 == 0 && h1b == 0) ? P25_M(ifo, 21, HRESULT, (void *))(ifo) : (h1 ? h1 : h1b);
            p25_rel(&si_n); p25_rel(&si_c);
            int g1 = (GetFileAttributesW(f_new) == INVALID_FILE_ATTRIBUTES) ? 1 : 0;
            int g2 = (GetFileAttributesW(f_cp2) == INVALID_FILE_ATTRIBUTES) ? 1 : 0;
            _ret = (uint32_t)h2;
            snprintf(_extra, sizeof(_extra), "g1=%d g2=%d", g1, g2);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p25_skip("p25.shell.ifileop_new_item", "no IFileOperation");
        p25_skip("p25.shell.ifileop_copy_item", "no IFileOperation");
        p25_skip("p25.shell.ifileop_delete_item", "no IFileOperation");
    }
    p25_rel(&si_dir);
    p25_rel(&ifo);
    DeleteFileW(f_new); DeleteFileW(f_cp2);

    void *pidl_dir = NULL, *sf = NULL, *pidl_child = NULL;

    PROBE_BEGIN("p25.shell.parse_display_name");
        HRESULT hr = pParseDN ? pParseDN(dir, NULL, &pidl_dir, 0, NULL) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ok=%d", pidl_dir ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shell.parse_display_name_bad");
        void *pbad = NULL;
        HRESULT hr = pParseDN ? pParseDN(L"C:\\tt_nonexistent_dir_p25_xyz", NULL, &pbad, 0, NULL) : (HRESULT)P25_MISSING;
        if (pbad && pFree) pFree(pbad);
        _ret = (uint32_t)hr;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shell.bind_to_object");
        HRESULT hr = (pBindObj && pidl_dir) ? pBindObj(NULL, pidl_dir, NULL, &iid_sf, &sf) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ok=%d", sf ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    if (sf) {
        PROBE_BEGIN("p25.shell.sf_parse_child");
            WCHAR cname[] = L"src.txt";
            /* IShellFolder::ParseDisplayName = slot 3 */
            HRESULT hr = P25_M(sf, 3, HRESULT, (void *, HWND, void *, LPWSTR, ULONG *, void **, ULONG *))(
                             sf, NULL, NULL, cname, NULL, &pidl_child, NULL);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ok=%d", pidl_child ? 1 : 0);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.shell.sf_get_display_name");
            P25_STRRET sr;
            memset(&sr, 0, sizeof(sr));
            WCHAR out_nm[128];
            out_nm[0] = 0;
            /* GetDisplayNameOf = slot 11; SHGDN_INFOLDER|SHGDN_FORPARSING = 0x8001 */
            HRESULT h1 = pidl_child ? P25_M(sf, 11, HRESULT, (void *, const void *, DWORD, P25_STRRET *))(
                                          sf, pidl_child, 0x8001u, &sr)
                                    : (HRESULT)0x80004005u;
            HRESULT h2 = (h1 == 0 && pStrRet) ? pStrRet(&sr, pidl_child, out_nm, 128) : h1;
            _ret = (uint32_t)(h1 == 0 ? h2 : h1);
            snprintf(_extra, sizeof(_extra), "s=%s", p25_wa(out_nm));
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.shell.sf_enum_objects");
            void *en = NULL;
            /* EnumObjects = slot 4; SHCONTF_NONFOLDERS = 0x40 */
            HRESULT h1 = P25_M(sf, 4, HRESULT, (void *, HWND, DWORD, void **))(sf, NULL, 0x40u, &en);
            int count = 0;
            if (h1 == 0 && en) {
                void *it = NULL;
                ULONG fetched = 0;
                while (P25_M(en, 3, HRESULT, (void *, ULONG, void **, ULONG *))(en, 1, &it, &fetched) == 0 && fetched == 1) {
                    count++;
                    if (it && pFree) pFree(it);
                    it = NULL;
                    if (count >= 16) break;
                }
            }
            p25_rel(&en);
            _ret = (uint32_t)h1;
            snprintf(_extra, sizeof(_extra), "cnt=%d", count);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p25_skip("p25.shell.sf_parse_child", "no IShellFolder");
        p25_skip("p25.shell.sf_get_display_name", "no IShellFolder");
        p25_skip("p25.shell.sf_enum_objects", "no IShellFolder");
    }
    if (pidl_child && pFree) pFree(pidl_child);
    p25_rel(&sf);
    if (pidl_dir && pFree) pFree(pidl_dir);

    DeleteFileW(f_src); DeleteFileW(f_dst); DeleteFileW(f_ren);
    RemoveDirectoryW(dir);

    PROBE_BEGIN("p25.shell.shgetfileinfo_typename");
        P25_SHFILEINFOW sfi;
        memset(&sfi, 0, sizeof(sfi));
        /* SHGFI_USEFILEATTRIBUTES(0x10) | SHGFI_TYPENAME(0x400) */
        DWORD_PTR r = pGetFI ? pGetFI(L"dummy.txt", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof(sfi), 0x410u) : 0;
        _ret = r ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "ne=%d", sfi.szTypeName[0] != 0 ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shell.shgetfileinfo_displayname");
        P25_SHFILEINFOW sfi;
        memset(&sfi, 0, sizeof(sfi));
        /* SHGFI_USEFILEATTRIBUTES(0x10) | SHGFI_DISPLAYNAME(0x200) */
        DWORD_PTR r = pGetFI ? pGetFI(L"C:\\fake\\p25_sample.qzx", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof(sfi), 0x210u) : 0;
        _ret = r ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "s=%s", p25_wa(sfi.szDisplayName));
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shell.shchangenotify");
        if (pChgNot) {
            pChgNot(0x08000000L /* SHCNE_ASSOCCHANGED */, 0 /* SHCNF_IDLIST */, NULL, NULL);
            _ret = 1u;
        } else {
            _ret = P25_MISSING;
        }
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shell.cmdline_empty");
        int argc = -1;
        LPWSTR *av = pCmdArgv ? pCmdArgv(L"", &argc) : NULL;
        _ret = (uint32_t)argc;
        snprintf(_extra, sizeof(_extra), "ne=%d", (av && argc >= 1 && av[0][0] != 0) ? 1 : 0);
        if (av) LocalFree(av);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shell.cmdline_quotes");
        int argc = -1;
        LPWSTR *av = pCmdArgv ? pCmdArgv(L"prog \"a b\" \"\" c", &argc) : NULL;
        int ok = (av && argc == 4 && wcscmp(av[1], L"a b") == 0 && av[2][0] == 0 && wcscmp(av[3], L"c") == 0);
        _ret = (uint32_t)argc;
        snprintf(_extra, sizeof(_extra), "ok=%d", ok);
        if (av) LocalFree(av);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shell.cmdline_bs_quote");
        int argc = -1;
        LPWSTR *av = pCmdArgv ? pCmdArgv(L"prog \\\" \\\\\"x\" a\\\\\"b\"", &argc) : NULL;
        int ok = (av && argc == 4 && wcscmp(av[1], L"\"") == 0 &&
                  wcscmp(av[2], L"\\x") == 0 && wcscmp(av[3], L"a\\b") == 0);
        _ret = (uint32_t)argc;
        snprintf(_extra, sizeof(_extra), "ok=%d a1=%s a2=%s a3=%s", ok,
                 (av && argc > 1) ? p25_wa(av[1]) : "-",
                 (av && argc > 2) ? p25_wa(av[2]) : "-",
                 (av && argc > 3) ? p25_wa(av[3]) : "-");
        if (av) LocalFree(av);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shell.cmdline_trailing_bs");
        int argc = -1;
        LPWSTR *av = pCmdArgv ? pCmdArgv(L"prog \"foo\\\\\" bar\\\\", &argc) : NULL;
        int ok = (av && argc == 3 && wcscmp(av[1], L"foo\\") == 0 && wcscmp(av[2], L"bar\\\\") == 0);
        _ret = (uint32_t)argc;
        snprintf(_extra, sizeof(_extra), "ok=%d a1=%s a2=%s", ok,
                 (av && argc > 1) ? p25_wa(av[1]) : "-",
                 (av && argc > 2) ? p25_wa(av[2]) : "-");
        if (av) LocalFree(av);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.shell.cmdline_double_quote_in_quoted");
        int argc = -1;
        LPWSTR *av = pCmdArgv ? pCmdArgv(L"prog \"a\"\"b\" c", &argc) : NULL;
        int ok = (av && argc == 3 && wcscmp(av[1], L"a\"b") == 0 && wcscmp(av[2], L"c") == 0);
        _ret = (uint32_t)argc;
        snprintf(_extra, sizeof(_extra), "ok=%d a1=%s", ok, (av && argc > 1) ? p25_wa(av[1]) : "-");
        if (av) LocalFree(av);
        SetLastError(GLE_SENTINEL);
    PROBE_END();
}

/* ================================================================== 8. p25.print.* */

static void probe_p25_print(void)
{
    typedef BOOL    (WINAPI *fn_EnumMonW)(LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
    typedef BOOL    (WINAPI *fn_EnumPortsW)(LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
    typedef BOOL    (WINAPI *fn_EnumPProcW)(LPWSTR, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
    typedef BOOL    (WINAPI *fn_EnumPrnW)(DWORD, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
    typedef BOOL    (WINAPI *fn_OpenPrnW)(LPWSTR, LPHANDLE, void *);
    typedef BOOL    (WINAPI *fn_ClosePrn)(HANDLE);
    typedef BOOL    (WINAPI *fn_GetDefPrnW)(LPWSTR, LPDWORD);
    typedef BOOL    (WINAPI *fn_AddFormW)(HANDLE, DWORD, LPBYTE);
    typedef BOOL    (WINAPI *fn_GetFormW)(HANDLE, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD);
    typedef HRESULT (WINAPI *fn_PTOpenEx)(LPCWSTR, DWORD, DWORD, HANDLE *, DWORD *);
    typedef HRESULT (WINAPI *fn_PTQueryVer)(LPCWSTR, DWORD *);
    typedef HRESULT (WINAPI *fn_PTClose)(HANDLE);
    typedef HRESULT (WINAPI *fn_PTRelease)(PVOID);

    fn_EnumMonW   pEnumMon   = (fn_EnumMonW)gpa("winspool.drv", "EnumMonitorsW");
    fn_EnumPortsW pEnumPorts = (fn_EnumPortsW)gpa("winspool.drv", "EnumPortsW");
    fn_EnumPProcW pEnumPP    = (fn_EnumPProcW)gpa("winspool.drv", "EnumPrintProcessorsW");
    fn_EnumPrnW   pEnumPrn   = (fn_EnumPrnW)gpa("winspool.drv", "EnumPrintersW");
    fn_OpenPrnW   pOpenPrn   = (fn_OpenPrnW)gpa("winspool.drv", "OpenPrinterW");
    fn_ClosePrn   pClosePrn  = (fn_ClosePrn)gpa("winspool.drv", "ClosePrinter");
    fn_GetDefPrnW pGetDef    = (fn_GetDefPrnW)gpa("winspool.drv", "GetDefaultPrinterW");
    fn_AddFormW   pAddForm   = (fn_AddFormW)gpa("winspool.drv", "AddFormW");
    fn_GetFormW   pGetForm   = (fn_GetFormW)gpa("winspool.drv", "GetFormW");
    fn_PTOpenEx   pPTOpen    = (fn_PTOpenEx)gpa("prntvpt.dll", "PTOpenProviderEx");
    fn_PTQueryVer pPTQuery   = (fn_PTQueryVer)gpa("prntvpt.dll", "PTQuerySchemaVersionSupport");
    fn_PTClose    pPTClose   = (fn_PTClose)gpa("prntvpt.dll", "PTCloseProvider");
    fn_PTRelease  pPTFree    = (fn_PTRelease)gpa("prntvpt.dll", "PTReleaseMemory");

    BYTE buf[256];

    PROBE_BEGIN("p25.print.enum_monitors_l1_small");
        DWORD need = 0, ret = 99;
        _ret = pEnumMon ? (uint32_t)pEnumMon(NULL, 1, buf, 1, &need, &ret) : P25_MISSING;
        snprintf(_extra, sizeof(_extra), "need_gt0=%d ret=%lu", need > 0 ? 1 : 0, (unsigned long)ret);
    PROBE_END();

    PROBE_BEGIN("p25.print.enum_monitors_l2_small");
        DWORD need = 0, ret = 99;
        _ret = pEnumMon ? (uint32_t)pEnumMon(NULL, 2, buf, 1, &need, &ret) : P25_MISSING;
        snprintf(_extra, sizeof(_extra), "need_gt0=%d ret=%lu", need > 0 ? 1 : 0, (unsigned long)ret);
    PROBE_END();

    PROBE_BEGIN("p25.print.enum_monitors_bad_level");
        DWORD need = 0, ret = 0;
        _ret = pEnumMon ? (uint32_t)pEnumMon(NULL, 99, buf, sizeof(buf), &need, &ret) : P25_MISSING;
    PROBE_END();

    PROBE_BEGIN("p25.print.enum_ports_l1_small");
        DWORD need = 0, ret = 99;
        _ret = pEnumPorts ? (uint32_t)pEnumPorts(NULL, 1, buf, 1, &need, &ret) : P25_MISSING;
        snprintf(_extra, sizeof(_extra), "need_gt0=%d ret=%lu", need > 0 ? 1 : 0, (unsigned long)ret);
    PROBE_END();

    PROBE_BEGIN("p25.print.enum_ports_l2_small");
        DWORD need = 0, ret = 99;
        _ret = pEnumPorts ? (uint32_t)pEnumPorts(NULL, 2, buf, 1, &need, &ret) : P25_MISSING;
        snprintf(_extra, sizeof(_extra), "need_gt0=%d ret=%lu", need > 0 ? 1 : 0, (unsigned long)ret);
    PROBE_END();

    PROBE_BEGIN("p25.print.enum_ports_bad_level");
        DWORD need = 0, ret = 0;
        _ret = pEnumPorts ? (uint32_t)pEnumPorts(NULL, 99, buf, sizeof(buf), &need, &ret) : P25_MISSING;
    PROBE_END();

    PROBE_BEGIN("p25.print.enum_print_procs_l1_small");
        DWORD need = 0, ret = 99;
        _ret = pEnumPP ? (uint32_t)pEnumPP(NULL, NULL, 1, buf, 1, &need, &ret) : P25_MISSING;
        snprintf(_extra, sizeof(_extra), "need_gt0=%d ret=%lu", need > 0 ? 1 : 0, (unsigned long)ret);
    PROBE_END();

    PROBE_BEGIN("p25.print.enum_print_procs_bad_level");
        DWORD need = 0, ret = 0;
        _ret = pEnumPP ? (uint32_t)pEnumPP(NULL, NULL, 99, buf, sizeof(buf), &need, &ret) : P25_MISSING;
    PROBE_END();

    PROBE_BEGIN("p25.print.enum_printers_bad_level");
        DWORD need = 0, ret = 0;
        _ret = pEnumPrn ? (uint32_t)pEnumPrn(2 /* PRINTER_ENUM_LOCAL */, NULL, 99, buf, sizeof(buf), &need, &ret)
                        : P25_MISSING;
    PROBE_END();

    PROBE_BEGIN("p25.print.enum_printers_bad_flags");
        DWORD need = 0, ret = 0;
        _ret = pEnumPrn ? (uint32_t)pEnumPrn(0x80000000u, NULL, 1, buf, sizeof(buf), &need, &ret)
                        : P25_MISSING;
    PROBE_END();

    PROBE_BEGIN("p25.print.open_printer_nonexistent");
        HANDLE h = NULL;
        WCHAR name[] = L"__TT_NonExistent_Printer_P25__";
        _ret = pOpenPrn ? (uint32_t)pOpenPrn(name, &h, NULL) : P25_MISSING;
        if (h && pClosePrn) pClosePrn(h);
    PROBE_END();

    PROBE_BEGIN("p25.print.open_printer_null_out");
        WCHAR name[] = L"__TT_NonExistent_Printer_P25__";
        _ret = pOpenPrn ? (uint32_t)pOpenPrn(name, NULL, NULL) : P25_MISSING;
    PROBE_END();

    PROBE_BEGIN("p25.print.close_printer_null");
        _ret = pClosePrn ? (uint32_t)pClosePrn(NULL) : P25_MISSING;
    PROBE_END();

    PROBE_BEGIN("p25.print.get_default_printer_small");
        WCHAR wbuf[4];
        DWORD cch = 1;
        BOOL ok = pGetDef ? pGetDef(wbuf, &cch) : FALSE;
        _ret = pGetDef ? (uint32_t)ok : P25_MISSING;
        snprintf(_extra, sizeof(_extra), "need_gt1=%d", cch > 1 ? 1 : 0);
    PROBE_END();

    PROBE_BEGIN("p25.print.get_default_printer_null_sz");
        WCHAR wbuf[4];
        _ret = pGetDef ? (uint32_t)pGetDef(wbuf, NULL) : P25_MISSING;
    PROBE_END();

    PROBE_BEGIN("p25.print.add_form_bad_handle");
        BYTE fbuf[64];
        memset(fbuf, 0, sizeof(fbuf));
        _ret = pAddForm ? (uint32_t)pAddForm(NULL, 1, fbuf) : P25_MISSING;
    PROBE_END();

    PROBE_BEGIN("p25.print.get_form_bad_handle");
        DWORD need = 0;
        WCHAR fname[] = L"Letter";
        _ret = pGetForm ? (uint32_t)pGetForm(NULL, fname, 1, buf, sizeof(buf), &need) : P25_MISSING;
    PROBE_END();

    PROBE_BEGIN("p25.print.pt_open_nonexistent");
        HANDLE hpt = NULL;
        DWORD used = 0;
        HRESULT hr = pPTOpen ? pPTOpen(L"__TT_NonExistent_Printer_P25__", 1, 1, &hpt, &used) : (HRESULT)P25_MISSING;
        if (hpt && pPTClose) pPTClose(hpt);
        _ret = (uint32_t)hr;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.print.pt_query_schema_nonexistent");
        DWORD ver = 0;
        _ret = pPTQuery ? (uint32_t)pPTQuery(L"__TT_NonExistent_Printer_P25__", &ver) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.print.pt_close_null");
        _ret = pPTClose ? (uint32_t)pPTClose(NULL) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.print.pt_release_null");
        _ret = pPTFree ? (uint32_t)pPTFree(NULL) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();
}

/* ================================================================== 9. p25.mscms.* */

typedef struct {
    DWORD dwType;
    PVOID pProfileData;
    DWORD cbDataSize;
} P25_PROFILE;

typedef struct {
    DWORD  phSize;
    DWORD  phCMMType;
    DWORD  phVersion;
    DWORD  phClass;
    DWORD  phDataColorSpace;
    DWORD  phConnectionSpace;
    DWORD  phDateTime[3];
    DWORD  phSignature;
    DWORD  phPlatform;
    DWORD  phProfileFlags;
    DWORD  phManufacturer;
    DWORD  phModel;
    DWORD  phAttributes[2];
    DWORD  phRenderingIntent;
    CIEXYZ phIlluminant;
    DWORD  phCreator;
    BYTE   phReserved[44];
} P25_PROFILEHEADER;

typedef union {
    struct { WORD red; WORD green; WORD blue; } rgb;
    BYTE   raw[8];
    struct { DWORD reserved1; void *reserved2; } pad;
} P25_COLOR;

static int p25_abs_diff_u16(WORD a, WORD b)
{
    return (a > b) ? (int)(a - b) : (int)(b - a);
}

static void probe_p25_mscms(void)
{
    typedef BOOL   (WINAPI *fn_GetColorDirW)(LPCWSTR, LPWSTR, PDWORD);
    typedef BOOL   (WINAPI *fn_GetStdCSW)(LPCWSTR, DWORD, LPWSTR, PDWORD);
    typedef HANDLE (WINAPI *fn_OpenProfW)(P25_PROFILE *, DWORD, DWORD, DWORD);
    typedef BOOL   (WINAPI *fn_CloseProf)(HANDLE);
    typedef BOOL   (WINAPI *fn_IsProfValid)(HANDLE, PBOOL);
    typedef BOOL   (WINAPI *fn_GetProfHdr)(HANDLE, P25_PROFILEHEADER *);
    typedef HANDLE (WINAPI *fn_CreateXformW)(LPLOGCOLORSPACEW, HANDLE, HANDLE, DWORD);
    typedef BOOL   (WINAPI *fn_DelXform)(HANDLE);
    typedef BOOL   (WINAPI *fn_TransColors)(HANDLE, P25_COLOR *, DWORD, DWORD, P25_COLOR *, DWORD);

    fn_GetColorDirW pGetDir   = (fn_GetColorDirW)gpa("mscms.dll", "GetColorDirectoryW");
    fn_GetStdCSW    pGetStd   = (fn_GetStdCSW)gpa("mscms.dll", "GetStandardColorSpaceProfileW");
    fn_OpenProfW    pOpenP    = (fn_OpenProfW)gpa("mscms.dll", "OpenColorProfileW");
    fn_CloseProf    pCloseP   = (fn_CloseProf)gpa("mscms.dll", "CloseColorProfile");
    fn_IsProfValid  pValidP   = (fn_IsProfValid)gpa("mscms.dll", "IsColorProfileValid");
    fn_GetProfHdr   pGetHdr   = (fn_GetProfHdr)gpa("mscms.dll", "GetColorProfileHeader");
    fn_CreateXformW pCreateXF = (fn_CreateXformW)gpa("mscms.dll", "CreateColorTransformW");
    fn_DelXform     pDelXF    = (fn_DelXform)gpa("mscms.dll", "DeleteColorTransform");
    fn_TransColors  pTrans    = (fn_TransColors)gpa("mscms.dll", "TranslateColors");

    WCHAR color_dir[MAX_PATH], srgb_name[MAX_PATH], srgb_full[MAX_PATH * 2];
    color_dir[0] = 0; srgb_name[0] = 0; srgb_full[0] = 0;

    PROBE_BEGIN("p25.mscms.get_color_dir_small");
        WCHAR tiny[2];
        DWORD sz = 2;
        _ret = pGetDir ? (uint32_t)pGetDir(NULL, tiny, &sz) : P25_MISSING;
        snprintf(_extra, sizeof(_extra), "gt2=%d", sz > 2 ? 1 : 0);
    PROBE_END();

    PROBE_BEGIN("p25.mscms.get_color_dir_ok");
        DWORD sz = sizeof(color_dir);
        BOOL ok = pGetDir ? pGetDir(NULL, color_dir, &sz) : FALSE;
        _ret = pGetDir ? (uint32_t)ok : P25_MISSING;
        snprintf(_extra, sizeof(_extra), "ne=%d", color_dir[0] != 0 ? 1 : 0);
        if (ok) SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.mscms.get_color_dir_null_sz");
        _ret = pGetDir ? (uint32_t)pGetDir(NULL, color_dir, NULL) : P25_MISSING;
    PROBE_END();

    PROBE_BEGIN("p25.mscms.get_std_srgb_small");
        WCHAR tiny[2];
        DWORD sz = 2;
        _ret = pGetStd ? (uint32_t)pGetStd(NULL, 0x73524742u /* LCS_sRGB */, tiny, &sz) : P25_MISSING;
        snprintf(_extra, sizeof(_extra), "gt2=%d", sz > 2 ? 1 : 0);
    PROBE_END();

    PROBE_BEGIN("p25.mscms.get_std_srgb_ok");
        DWORD sz = sizeof(srgb_name);
        BOOL ok = pGetStd ? pGetStd(NULL, 0x73524742u /* LCS_sRGB */, srgb_name, &sz) : FALSE;
        _ret = pGetStd ? (uint32_t)ok : P25_MISSING;
        snprintf(_extra, sizeof(_extra), "ne=%d", srgb_name[0] != 0 ? 1 : 0);
        if (ok) SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.mscms.get_std_bad_scs");
        WCHAR b[MAX_PATH];
        DWORD sz = sizeof(b);
        _ret = pGetStd ? (uint32_t)pGetStd(NULL, 0x12345678u, b, &sz) : P25_MISSING;
    PROBE_END();

    /* Build full path to sRGB profile */
    if (srgb_name[0] && (wcschr(srgb_name, L'\\') || wcschr(srgb_name, L':'))) {
        wcsncpy(srgb_full, srgb_name, P25_N(srgb_full) - 1);
        srgb_full[P25_N(srgb_full) - 1] = 0;
    } else if (color_dir[0]) {
        const WCHAR *leaf = srgb_name[0] ? srgb_name : L"sRGB Color Space Profile.icm";
        swprintf(srgb_full, P25_N(srgb_full), L"%ls\\%ls", color_dir, leaf);
    } else {
        wcsncpy(srgb_full, L"sRGB Color Space Profile.icm", P25_N(srgb_full) - 1);
        srgb_full[P25_N(srgb_full) - 1] = 0;
    }

    HANDLE hProf = NULL;
    PROBE_BEGIN("p25.mscms.open_profile_srgb");
        P25_PROFILE prof;
        prof.dwType = 1; /* PROFILE_FILENAME */
        prof.pProfileData = srgb_full;
        prof.cbDataSize = (DWORD)((wcslen(srgb_full) + 1) * sizeof(WCHAR));
        hProf = pOpenP ? pOpenP(&prof, 1 /* PROFILE_READ */, FILE_SHARE_READ, OPEN_EXISTING) : NULL;
        _ret = hProf ? 1u : 0u;
        if (hProf) SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.mscms.open_profile_missing");
        WCHAR no_p[] = L"C:\\tt_p25_nonexistent_profile.icm";
        P25_PROFILE prof = { 1, no_p, (DWORD)sizeof(no_p) };
        HANDLE h = pOpenP ? pOpenP(&prof, 1, FILE_SHARE_READ, OPEN_EXISTING) : NULL;
        _ret = h ? 1u : 0u;
        if (h && pCloseP) pCloseP(h);
    PROBE_END();

    PROBE_BEGIN("p25.mscms.open_profile_null");
        HANDLE h = pOpenP ? pOpenP(NULL, 1, FILE_SHARE_READ, OPEN_EXISTING) : NULL;
        _ret = h ? 1u : 0u;
        if (h && pCloseP) pCloseP(h);
    PROBE_END();

    PROBE_BEGIN("p25.mscms.is_profile_valid");
        BOOL v = FALSE;
        BOOL ok = (hProf && pValidP) ? pValidP(hProf, &v) : FALSE;
        _ret = (hProf && pValidP) ? (uint32_t)ok : P25_MISSING;
        snprintf(_extra, sizeof(_extra), "valid=%d", v ? 1 : 0);
        if (ok) SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.mscms.is_profile_valid_null");
        BOOL v = FALSE;
        _ret = pValidP ? (uint32_t)pValidP(NULL, &v) : P25_MISSING;
    PROBE_END();

    PROBE_BEGIN("p25.mscms.get_profile_header");
        P25_PROFILEHEADER hdr;
        memset(&hdr, 0, sizeof(hdr));
        BOOL ok = (hProf && pGetHdr) ? pGetHdr(hProf, &hdr) : FALSE;
        _ret = (hProf && pGetHdr) ? (uint32_t)ok : P25_MISSING;
        /* 'acsp' = 0x61637370, 'RGB ' = 0x52474220 */
        snprintf(_extra, sizeof(_extra), "acsp=%d rgb=%d",
                 hdr.phSignature == 0x61637370u ? 1 : 0,
                 hdr.phDataColorSpace == 0x52474220u ? 1 : 0);
        if (ok) SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.mscms.get_profile_header_null");
        P25_PROFILEHEADER hdr;
        _ret = pGetHdr ? (uint32_t)pGetHdr(NULL, &hdr) : P25_MISSING;
    PROBE_END();

    HANDLE hXF = NULL;
    PROBE_BEGIN("p25.mscms.create_transform_srgb");
        LOGCOLORSPACEW lcs;
        memset(&lcs, 0, sizeof(lcs));
        lcs.lcsSignature = 0x50534F43u; /* LCS_SIGNATURE */
        lcs.lcsVersion = 0x400;
        lcs.lcsSize = sizeof(lcs);
        lcs.lcsCSType = 0x73524742u; /* LCS_sRGB */
        lcs.lcsIntent = LCS_GM_IMAGES;
        hXF = (hProf && pCreateXF) ? pCreateXF(&lcs, hProf, NULL, 2 /* NORMAL_MODE */) : NULL;
        _ret = hXF ? 1u : 0u;
        if (hXF) SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.mscms.translate_colors_rgb");
        P25_COLOR in_c[3], out_c[3];
        memset(in_c, 0, sizeof(in_c)); memset(out_c, 0, sizeof(out_c));
        in_c[0].rgb.red = 0;     in_c[0].rgb.green = 0;     in_c[0].rgb.blue = 0;
        in_c[1].rgb.red = 65535; in_c[1].rgb.green = 0;     in_c[1].rgb.blue = 0;
        in_c[2].rgb.red = 32768; in_c[2].rgb.green = 32768; in_c[2].rgb.blue = 32768;
        BOOL ok = (hXF && pTrans) ? pTrans(hXF, in_c, 3, 2 /* COLOR_RGB */, out_c, 2) : FALSE;
        int match = ok &&
            p25_abs_diff_u16(out_c[0].rgb.red, 0) < 1024 &&
            p25_abs_diff_u16(out_c[1].rgb.red, 65535) < 1024 &&
            p25_abs_diff_u16(out_c[1].rgb.green, 0) < 1024 &&
            p25_abs_diff_u16(out_c[2].rgb.red, 32768) < 1024 &&
            p25_abs_diff_u16(out_c[2].rgb.green, 32768) < 1024 &&
            p25_abs_diff_u16(out_c[2].rgb.blue, 32768) < 1024;
        _ret = (hXF && pTrans) ? (uint32_t)ok : P25_MISSING;
        snprintf(_extra, sizeof(_extra), "match=%d", match);
        if (ok) SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.mscms.translate_colors_null");
        P25_COLOR c1, c2;
        memset(&c1, 0, sizeof(c1)); memset(&c2, 0, sizeof(c2));
        _ret = pTrans ? (uint32_t)pTrans(NULL, &c1, 1, 2, &c2, 2) : P25_MISSING;
    PROBE_END();

    PROBE_BEGIN("p25.mscms.delete_transform");
        BOOL ok = (hXF && pDelXF) ? pDelXF(hXF) : FALSE;
        BOOL nul = pDelXF ? pDelXF(NULL) : TRUE;
        hXF = NULL;
        _ret = pDelXF ? (uint32_t)(ok && !nul ? 1 : 0) : P25_MISSING;
        snprintf(_extra, sizeof(_extra), "ok=%d nul=%d", ok ? 1 : 0, nul ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.mscms.close_profile");
        BOOL ok = (hProf && pCloseP) ? pCloseP(hProf) : FALSE;
        hProf = NULL;
        _ret = pCloseP ? (uint32_t)ok : P25_MISSING;
        if (ok) SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.mscms.close_profile_null");
        _ret = pCloseP ? (uint32_t)pCloseP(NULL) : P25_MISSING;
    PROBE_END();
}

/* ================================================================== 10. p25.miscui.* */

static void probe_p25_miscui(void)
{
    static const GUID iid_dcomp1 = { 0xc37ea93au, 0xe7aa, 0x450d, {0xb1,0x6f,0x97,0x46,0xcb,0x04,0x07,0xf3} };
    static const GUID iid_dcomp2 = { 0x75f6468du, 0x1b8e, 0x447c, {0x9b,0xc6,0x75,0xfe,0xa8,0x0b,0x5b,0x25} };

    typedef short   (WINAPI *fn_GetFileTitleW)(LPCWSTR, LPWSTR, WORD);
    typedef DWORD   (WINAPI *fn_CommDlgExtErr)(void);
    typedef BOOL    (WINAPI *fn_DlgVoid)(void *);
    typedef HRESULT (WINAPI *fn_DCompCreate)(void *, const GUID *, void **);
    typedef LONG    (WINAPI *fn_TTIsEnabled)(LPCSTR, BOOL *);
    typedef LONG    (WINAPI *fn_TTGetType)(HDC, ULONG *);

    fn_GetFileTitleW pGetTitle = (fn_GetFileTitleW)gpa("comdlg32.dll", "GetFileTitleW");
    fn_CommDlgExtErr pCDExtErr = (fn_CommDlgExtErr)gpa("comdlg32.dll", "CommDlgExtendedError");
    fn_DlgVoid       pGetOpen  = (fn_DlgVoid)gpa("comdlg32.dll", "GetOpenFileNameW");
    fn_DlgVoid       pGetSave  = (fn_DlgVoid)gpa("comdlg32.dll", "GetSaveFileNameW");
    fn_DlgVoid       pChColor  = (fn_DlgVoid)gpa("comdlg32.dll", "ChooseColorW");
    fn_DlgVoid       pChFont   = (fn_DlgVoid)gpa("comdlg32.dll", "ChooseFontW");
    fn_DlgVoid       pPrintDlg = (fn_DlgVoid)gpa("comdlg32.dll", "PrintDlgW");
    fn_DlgVoid       pPageSet  = (fn_DlgVoid)gpa("comdlg32.dll", "PageSetupDlgW");

    fn_DCompCreate   pDC1      = (fn_DCompCreate)gpa("dcomp.dll", "DCompositionCreateDevice");
    fn_DCompCreate   pDC2      = (fn_DCompCreate)gpa("dcomp.dll", "DCompositionCreateDevice2");

    fn_TTIsEnabled   pTTEn     = (fn_TTIsEnabled)gpa("t2embed.dll", "TTIsEmbeddingEnabledForFacename");
    fn_TTGetType     pTTType   = (fn_TTGetType)gpa("t2embed.dll", "TTGetEmbeddingType");

    /* comdlg32 */
    PROBE_BEGIN("p25.miscui.comdlg_getfiletitle_ok");
        WCHAR buf[64];
        buf[0] = 0;
        short r = pGetTitle ? pGetTitle(L"C:\\dir\\sub\\p25_sample.qzx", buf, 64) : (short)-99;
        _ret = (uint32_t)(int32_t)r;
        snprintf(_extra, sizeof(_extra), "s=%s", p25_wa(buf));
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.miscui.comdlg_getfiletitle_small");
        WCHAR buf[4];
        short r = pGetTitle ? pGetTitle(L"C:\\dir\\sub\\p25_sample.qzx", buf, 4) : (short)-99;
        _ret = (uint32_t)(int32_t)r;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.miscui.comdlg_getfiletitle_bad");
        WCHAR buf[64];
        short r = pGetTitle ? pGetTitle(L"C:\\dir\\bad*name.qzx", buf, 64) : (short)-99;
        _ret = (uint32_t)(int32_t)r;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    BYTE zero_struct[256];
    memset(zero_struct, 0, sizeof(zero_struct));

    PROBE_BEGIN("p25.miscui.comdlg_getopen_structsize0");
        BOOL ok = pGetOpen ? pGetOpen(zero_struct) : TRUE;
        DWORD cd = pCDExtErr ? pCDExtErr() : P25_MISSING;
        _ret = (uint32_t)ok;
        snprintf(_extra, sizeof(_extra), "cd=0x%lx", (unsigned long)cd);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.miscui.comdlg_getopen_null");
        BOOL ok = pGetOpen ? pGetOpen(NULL) : TRUE;
        DWORD cd = pCDExtErr ? pCDExtErr() : P25_MISSING;
        _ret = (uint32_t)ok;
        snprintf(_extra, sizeof(_extra), "cd=0x%lx", (unsigned long)cd);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.miscui.comdlg_getsave_structsize0");
        BOOL ok = pGetSave ? pGetSave(zero_struct) : TRUE;
        DWORD cd = pCDExtErr ? pCDExtErr() : P25_MISSING;
        _ret = (uint32_t)ok;
        snprintf(_extra, sizeof(_extra), "cd=0x%lx", (unsigned long)cd);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.miscui.comdlg_choosecolor_structsize0");
        BOOL ok = pChColor ? pChColor(zero_struct) : TRUE;
        DWORD cd = pCDExtErr ? pCDExtErr() : P25_MISSING;
        _ret = (uint32_t)ok;
        snprintf(_extra, sizeof(_extra), "cd=0x%lx", (unsigned long)cd);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.miscui.comdlg_choosefont_structsize0");
        BOOL ok = pChFont ? pChFont(zero_struct) : TRUE;
        DWORD cd = pCDExtErr ? pCDExtErr() : P25_MISSING;
        _ret = (uint32_t)ok;
        snprintf(_extra, sizeof(_extra), "cd=0x%lx", (unsigned long)cd);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.miscui.comdlg_printdlg_structsize0");
        BOOL ok = pPrintDlg ? pPrintDlg(zero_struct) : TRUE;
        DWORD cd = pCDExtErr ? pCDExtErr() : P25_MISSING;
        _ret = (uint32_t)ok;
        snprintf(_extra, sizeof(_extra), "cd=0x%lx", (unsigned long)cd);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.miscui.comdlg_pagesetup_structsize0");
        BOOL ok = pPageSet ? pPageSet(zero_struct) : TRUE;
        DWORD cd = pCDExtErr ? pCDExtErr() : P25_MISSING;
        _ret = (uint32_t)ok;
        snprintf(_extra, sizeof(_extra), "cd=0x%lx", (unsigned long)cd);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* dcomp.dll */
    void *dc1 = NULL, *dc2 = NULL;

    PROBE_BEGIN("p25.miscui.dcomp_create_dev_null");
        HRESULT hr = pDC1 ? pDC1(NULL, &iid_dcomp1, &dc1) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ok=%d", dc1 ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.miscui.dcomp_create_dev2_null");
        HRESULT hr = pDC2 ? pDC2(NULL, &iid_dcomp2, &dc2) : (HRESULT)P25_MISSING;
        _ret = (uint32_t)hr;
        snprintf(_extra, sizeof(_extra), "ok=%d", dc2 ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.miscui.dcomp_create_dev_bad_iid");
        void *bad = NULL;
        HRESULT hr = pDC1 ? pDC1(NULL, &p25_guid_bogus, &bad) : (HRESULT)P25_MISSING;
        p25_rel(&bad);
        _ret = (uint32_t)hr;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* Use dc2 (slots: Commit=3, CreateVisual=6, Translate=10, Scale=11, Matrix=14) or dc1 (3, 7, 12, 13, 16) */
    void *ddev = dc2 ? dc2 : dc1;
    int is_v2 = dc2 ? 1 : 0;
    if (ddev) {
        PROBE_BEGIN("p25.miscui.dcomp_create_visual");
            void *vis = NULL;
            HRESULT hr = P25_M(ddev, is_v2 ? 6 : 7, HRESULT, (void *, void **))(ddev, &vis);
            _ret = (uint32_t)hr;
            snprintf(_extra, sizeof(_extra), "ok=%d", vis ? 1 : 0);
            p25_rel(&vis);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.miscui.dcomp_transforms");
            void *t1 = NULL, *t2 = NULL, *t3 = NULL;
            HRESULT h1 = P25_M(ddev, is_v2 ? 10 : 12, HRESULT, (void *, void **))(ddev, &t1);
            HRESULT h2 = P25_M(ddev, is_v2 ? 11 : 13, HRESULT, (void *, void **))(ddev, &t2);
            HRESULT h3 = P25_M(ddev, is_v2 ? 14 : 16, HRESULT, (void *, void **))(ddev, &t3);
            _ret = (uint32_t)(h1 == 0 && h2 == 0 ? h3 : (h1 ? h1 : h2));
            snprintf(_extra, sizeof(_extra), "tr=%d sc=%d mx=%d", t1 ? 1 : 0, t2 ? 1 : 0, t3 ? 1 : 0);
            p25_rel(&t3); p25_rel(&t2); p25_rel(&t1);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p25.miscui.dcomp_commit");
            _ret = (uint32_t)P25_M(ddev, 3, HRESULT, (void *))(ddev);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    } else {
        p25_skip("p25.miscui.dcomp_create_visual", "no dcomp device");
        p25_skip("p25.miscui.dcomp_transforms", "no dcomp device");
        p25_skip("p25.miscui.dcomp_commit", "no dcomp device");
    }
    p25_rel(&dc2);
    p25_rel(&dc1);

    /* t2embed.dll */
    PROBE_BEGIN("p25.miscui.t2_enabled_arial");
        BOOL en = FALSE;
        LONG rc = pTTEn ? pTTEn("Arial", &en) : (LONG)P25_MISSING;
        _ret = (uint32_t)rc;
        snprintf(_extra, sizeof(_extra), "en=%d", en ? 1 : 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.miscui.t2_enabled_null_name");
        BOOL en = FALSE;
        _ret = pTTEn ? (uint32_t)pTTEn(NULL, &en) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.miscui.t2_enabled_null_out");
        _ret = pTTEn ? (uint32_t)pTTEn("Arial", NULL) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    HDC hdc = CreateCompatibleDC(NULL);
    HFONT hf = CreateFontW(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                           OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, DEFAULT_PITCH, L"Arial");
    HGDIOBJ oldf = hf ? SelectObject(hdc, hf) : NULL;

    PROBE_BEGIN("p25.miscui.t2_get_type_memdc");
        ULONG priv = 0;
        LONG rc = pTTType ? pTTType(hdc, &priv) : (LONG)P25_MISSING;
        _ret = (uint32_t)rc;
        snprintf(_extra, sizeof(_extra), "priv=%lu", (unsigned long)priv);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p25.miscui.t2_get_type_null_dc");
        ULONG priv = 0;
        _ret = pTTType ? (uint32_t)pTTType(NULL, &priv) : P25_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    if (oldf) SelectObject(hdc, oldf);
    if (hf) DeleteObject(hf);
    if (hdc) DeleteDC(hdc);
}

static void probe_pass25_all(void)
{
    p25_fn_CoInitEx pCoInit   = (p25_fn_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
    p25_fn_CoUninit pCoUninit = (p25_fn_CoUninit)gpa("ole32.dll", "CoUninitialize");
    HRESULT co_hr = pCoInit ? pCoInit(NULL, 2 /* COINIT_APARTMENTTHREADED */) : (HRESULT)0x80004005u;

    probe_p25_richedit();
    probe_p25_usp10();
    probe_p25_uia();
    probe_p25_tsf();
    probe_p25_shcore();
    probe_p25_propsys();
    probe_p25_shell();
    probe_p25_print();
    probe_p25_mscms();
    probe_p25_miscui();

    if (pCoUninit && (co_hr == 0 || co_hr == 1)) pCoUninit();
}
