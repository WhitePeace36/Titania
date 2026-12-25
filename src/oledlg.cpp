/*
 * oledlg.dll: OLE 2.0 User Interface dialog & verb/link helper exports (all 23 standard Windows
 * ordinals #1..#23 in src/ordinals.inc), giving oledlg.dll a real populated PE Export Directory
 * and clean Windows-parity parameter validation on both x86_64 and i386.
 */
#include "titania.h"
#include "com.h"
#include "util/com_alloc.h"
#include "util/com_slots.h"
#include "util/call_refs.h"
#include <stdarg.h>
#include <string.h>
#include <string>
#include <vector>

namespace {

constexpr UINT OLEUI_CANCEL_                 = 2;
constexpr UINT OLEUI_ERR_STRUCTURENULL_      = 101;
constexpr UINT OLEUI_ERR_CBSTRUCTINCORRECT_  = 103;
constexpr int  IDCANCEL_                     = 2;

/* Every OLEUI* modal dialog parameter structure begins with DWORD cbStruct.
 * Validate pointer readability and minimum structure size (matching Windows OLEUI_ERR_* codes). */
static UINT validate_oleui_struct(const void *p, DWORD min_cb)
{
    if (!p || !tt_mem_readable(p, sizeof(DWORD))) return OLEUI_ERR_STRUCTURENULL_;
    DWORD cb = 0;
    memcpy(&cb, p, sizeof cb);
    if (cb < min_cb || !tt_mem_readable(p, cb)) return OLEUI_ERR_CBSTRUCTINCORRECT_;
    return 0;
}

static UINT run_oleui_dialog(const void *p, DWORD min_cb)
{
    if (UINT err = validate_oleui_struct(p, min_cb)) return err;
    return OLEUI_CANCEL_;
}

/* Minimum sizes of OLEUI* structures (identical header layout on x86_64/i386; sizeof(void*) scaled). */
constexpr DWORD MIN_OLEUI_HDR = (DWORD)(sizeof(DWORD) * 2 + sizeof(void *) * 3);

} // namespace

static WINAPI BOOL tt_OleUIAddVerbMenuW(void *lpOleObj, LPCWSTR lpszShortType, HANDLE hMenu,
                                        UINT uPos, UINT uIDVerbMin, UINT uIDVerbMax,
                                        BOOL bAddConvert, UINT idConvert, HANDLE *lphMenu)
{
    if (lphMenu) {
        if (!tt_mem_writable(lphMenu, sizeof *lphMenu)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        *lphMenu = NULL;
    }
    if (!hMenu || !lphMenu) return FALSE;

    typedef BOOL (WINAPI *del_menu_t)(HANDLE, UINT, UINT);
    typedef BOOL (WINAPI *ins_menu_t)(HANDLE, UINT, UINT, UINT_PTR, LPCWSTR);
    typedef HANDLE (WINAPI *create_popup_t)(void);
    typedef BOOL (WINAPI *append_menu_t)(HANDLE, UINT, UINT_PTR, LPCWSTR);
    typedef BOOL (WINAPI *destroy_menu_t)(HANDLE);
    static void *s_del, *s_ins, *s_pop, *s_app, *s_dst;
    auto pDeleteMenu = (del_menu_t)tt_cached_builtin(&s_del, "user32", "DeleteMenu");
    auto pInsertMenuW = (ins_menu_t)tt_cached_builtin(&s_ins, "user32", "InsertMenuW");
    auto pCreatePopupMenu = (create_popup_t)tt_cached_builtin(&s_pop, "user32", "CreatePopupMenu");
    auto pAppendMenuW = (append_menu_t)tt_cached_builtin(&s_app, "user32", "AppendMenuW");
    auto pDestroyMenu = (destroy_menu_t)tt_cached_builtin(&s_dst, "user32", "DestroyMenu");
    if (!pDeleteMenu || !pInsertMenuW) return FALSE;

    pDeleteMenu(hMenu, uPos, 0x0400 /* MF_BYPOSITION */);

    constexpr UINT MF_BYPOS_ = 0x0400, MF_STR_ = 0x0000, MF_GRAY_ = 0x0001, MF_POP_ = 0x0010, MF_SEP_ = 0x0800;
    auto insert_disabled = [&](const std::u16string &label) -> BOOL {
        pInsertMenuW(hMenu, uPos, MF_BYPOS_ | MF_STR_ | MF_GRAY_, (UINT_PTR)uIDVerbMin, (LPCWSTR)label.c_str());
        return FALSE;
    };

    if (!lpOleObj || !tt_probe_com_slots(lpOleObj, { 12 }, true)) return insert_disabled(u"Object");
    void **ovt = *(void ***)lpOleObj;

    tt::CallRefs refs;
    WCHAR *alloc_type = nullptr;
    std::u16string short_type;
    if (lpszShortType) {
        size_t n = 0;
        if (tt_safe_strnlen(lpszShortType, 2, 256, &n)) short_type.assign((const char16_t *)lpszShortType, n);
    } else if (tt_probe_com_slots(lpOleObj, { 16 }, false)) {
        typedef HRESULT (WINAPI *get_ut_t)(void *, DWORD, WCHAR **);
        HRESULT ut_hr = E_FAIL;
        { tt::AppCall app; ut_hr = ((get_ut_t)ovt[16])(lpOleObj, 2 /* USERCLASSTYPE_SHORT */, &alloc_type); }
        if (ut_hr == S_OK && alloc_type) {
            refs.hold(alloc_type, [](void *p) { tt_CoTaskMemFree(p); });
            size_t n = 0;
            if (tt_safe_strnlen(alloc_type, 2, 256, &n)) short_type.assign((const char16_t *)alloc_type, n);
        }
    }
    auto free_ut = [&]() { if (alloc_type) { refs.undo(alloc_type); alloc_type = nullptr; } };

    void *enum_v = nullptr;
    typedef HRESULT (WINAPI *enum_v_t)(void *, void **);
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = ((enum_v_t)ovt[12])(lpOleObj, &enum_v); }
    if (hr < 0 || !enum_v || !tt_probe_com_slots(enum_v, { 3 }, true)) {
        if (hr >= 0 && enum_v && tt_probe_com_slots(enum_v, { 2 }, false)) {
            typedef ULONG (WINAPI *rel_t)(void *);
            tt::AppCall app;
            ((rel_t)(*(void ***)enum_v)[2])(enum_v);
        }
        std::u16string lbl = short_type.empty() ? std::u16string(u"Object") : (short_type + u" Object");
        free_ut();
        return insert_disabled(lbl);
    }
    refs.hold(enum_v, [](void *p) {
        if (tt_probe_com_slots(p, { 2 }, false)) {
            typedef ULONG (WINAPI *rel_t)(void *);
            tt::AppCall app;
            ((rel_t)(*(void ***)p)[2])(p);
        }
    });
    void **evt = *(void ***)enum_v;
    struct OLEVERB_ { LONG lVerb; WCHAR *lpszVerbName; DWORD fuFlags; DWORD grfAttribs; };
    struct VerbEntry { LONG id; std::u16string name; DWORD flags; };
    std::vector<VerbEntry> verbs;
    {
        typedef HRESULT (WINAPI *next_t)(void *, ULONG, OLEVERB_ *, ULONG *);
        auto pNext = (next_t)evt[3];
        for (int guard = 0; guard < 256; guard++) {
            OLEVERB_ v{};
            HRESULT nhr = S_FALSE;
            { tt::AppCall app; nhr = pNext(enum_v, 1, &v, nullptr); }
            if (nhr != S_OK) break;
            if (v.lVerb >= 0 && (v.grfAttribs & 2u /* OLEVERBATTRIB_ONCONTAINERMENU */) && v.lpszVerbName) {
                size_t n = 0;
                if (tt_safe_strnlen(v.lpszVerbName, 2, 256, &n) && n > 0) {
                    verbs.push_back({ v.lVerb, std::u16string((const char16_t *)v.lpszVerbName, n), v.fuFlags });
                }
            }
            if (v.lpszVerbName) tt_CoTaskMemFree(v.lpszVerbName);
        }
    }
    refs.undo(enum_v);

    if (verbs.empty() && !bAddConvert) {
        std::u16string lbl = short_type.empty() ? std::u16string(u"Object") : (short_type + u" Object");
        free_ut();
        return insert_disabled(lbl);
    }
    auto clamp_cmd = [&](LONG vid) -> UINT {
        uint64_t c = (uint64_t)uIDVerbMin + (uint64_t)(uint32_t)vid;
        if (uIDVerbMax && c > (uint64_t)uIDVerbMax) return uIDVerbMax;
        return (UINT)c;
    };
    if (verbs.size() == 1 && !bAddConvert) {
        std::u16string lbl = verbs[0].name;
        if (!short_type.empty()) { lbl += u" "; lbl += short_type; }
        lbl += u" Object";
        UINT cmd = clamp_cmd(verbs[0].id);
        BOOL ok = pInsertMenuW(hMenu, uPos, MF_BYPOS_ | MF_STR_ | (verbs[0].flags & ~MF_POP_), (UINT_PTR)cmd, (LPCWSTR)lbl.c_str());
        free_ut();
        return ok;
    }
    HANDLE sub = pCreatePopupMenu ? pCreatePopupMenu() : NULL;
    if (!sub || !pAppendMenuW) {
        if (sub && pDestroyMenu) pDestroyMenu(sub);
        free_ut();
        return FALSE;
    }
    for (const auto &v : verbs) {
        UINT cmd = clamp_cmd(v.id);
        pAppendMenuW(sub, MF_STR_ | (v.flags & ~MF_POP_), (UINT_PTR)cmd, (LPCWSTR)v.name.c_str());
    }
    if (bAddConvert) {
        if (!verbs.empty()) pAppendMenuW(sub, MF_SEP_, 0, NULL);
        pAppendMenuW(sub, MF_STR_, (UINT_PTR)idConvert, (LPCWSTR)u"Convert...");
    }
    std::u16string lbl = short_type.empty() ? std::u16string(u"Object") : (short_type + u" Object");
    if (!pInsertMenuW(hMenu, uPos, MF_BYPOS_ | MF_POP_ | MF_STR_, (UINT_PTR)sub, (LPCWSTR)lbl.c_str())) {
        if (pDestroyMenu) pDestroyMenu(sub);
        free_ut();
        return FALSE;
    }
    *lphMenu = sub;
    free_ut();
    return TRUE;
}

static WINAPI BOOL tt_OleUIAddVerbMenuA(void *lpOleObj, LPCSTR lpszShortType, HANDLE hMenu,
                                        UINT uPos, UINT uIDVerbMin, UINT uIDVerbMax,
                                        BOOL bAddConvert, UINT idConvert, HANDLE *lphMenu)
{
    std::vector<WCHAR> wtype;
    LPCWSTR wptr = NULL;
    if (lpszShortType) {
        size_t n = 0;
        if (tt_safe_strnlen(lpszShortType, 1, 256, &n)) {
            int wn = n ? tt_acp_to_utf16(lpszShortType, (int)n, NULL, 0) : 0;
            if (wn >= 0) {
                wtype.resize((size_t)wn + 1, 0);
                if (wn > 0) tt_acp_to_utf16(lpszShortType, (int)n, wtype.data(), wn);
                wptr = wtype.data();
            }
        }
    }
    return tt_OleUIAddVerbMenuW(lpOleObj, wptr, hMenu, uPos, uIDVerbMin, uIDVerbMax, bAddConvert, idConvert, lphMenu);
}

static WINAPI BOOL tt_OleUICanConvertOrActivateAs(const void *rClsid, BOOL fIsLinkedObject, WORD wFormat)
{
    (void)fIsLinkedObject; (void)wFormat;
    if (!rClsid || !tt_mem_readable(rClsid, 16 /* sizeof(GUID) */)) return FALSE;
    return FALSE;
}

static WINAPI UINT tt_OleUIInsertObjectA(void *lpIO)     { return run_oleui_dialog(lpIO, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIInsertObjectW(void *lpIO)     { return run_oleui_dialog(lpIO, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIPasteSpecialA(void *lpPS)     { return run_oleui_dialog(lpPS, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIPasteSpecialW(void *lpPS)     { return run_oleui_dialog(lpPS, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIEditLinksA(void *lpEL)        { return run_oleui_dialog(lpEL, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIEditLinksW(void *lpEL)        { return run_oleui_dialog(lpEL, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIChangeIconA(void *lpCI)       { return run_oleui_dialog(lpCI, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIChangeIconW(void *lpCI)       { return run_oleui_dialog(lpCI, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIConvertA(void *lpCV)          { return run_oleui_dialog(lpCV, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIConvertW(void *lpCV)          { return run_oleui_dialog(lpCV, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIBusyA(void *lpBZ)             { return run_oleui_dialog(lpBZ, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIBusyW(void *lpBZ)             { return run_oleui_dialog(lpBZ, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIObjectPropertiesA(void *lpOP) { return run_oleui_dialog(lpOP, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIObjectPropertiesW(void *lpOP) { return run_oleui_dialog(lpOP, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIChangeSourceA(void *lpCS)     { return run_oleui_dialog(lpCS, MIN_OLEUI_HDR); }
static WINAPI UINT tt_OleUIChangeSourceW(void *lpCS)     { return run_oleui_dialog(lpCS, MIN_OLEUI_HDR); }

static WINAPI BOOL tt_OleUIUpdateLinksW(void *lpOleUILinkCntr, HWND hwndParent, LPWSTR lpszTitle, int cLinks)
{
    (void)hwndParent; (void)lpszTitle;
    if (!lpOleUILinkCntr || !tt_mem_readable(lpOleUILinkCntr, sizeof(void *))) return FALSE;
    return cLinks <= 0 ? TRUE : FALSE;
}

static WINAPI BOOL tt_OleUIUpdateLinksA(void *lpOleUILinkCntr, HWND hwndParent, LPSTR lpszTitle, int cLinks)
{
    (void)lpszTitle;
    return tt_OleUIUpdateLinksW(lpOleUILinkCntr, hwndParent, NULL, cLinks);
}

static CDECL int tt_OleUIPromptUserA(int nTemplate, HWND hwndParent, ...)
{
    if (nTemplate <= 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return IDCANCEL_;
    }
    if (hwndParent) {
        typedef BOOL (WINAPI *iw_t)(HWND);
        static void *slot_;
        auto pIw = (iw_t)tt_cached_builtin(&slot_, "user32", "IsWindow");
        if (pIw && !pIw(hwndParent)) {
            tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
            return IDCANCEL_;
        }
    }
    /* Variadic arguments depend on nTemplate; do not read unvalidated varargs on 2-arg calls. */
    return IDCANCEL_;
}

static CDECL int tt_OleUIPromptUserW(int nTemplate, HWND hwndParent, ...)
{
    if (nTemplate <= 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return IDCANCEL_;
    }
    if (hwndParent) {
        typedef BOOL (WINAPI *iw_t)(HWND);
        static void *slot_;
        auto pIw = (iw_t)tt_cached_builtin(&slot_, "user32", "IsWindow");
        if (pIw && !pIw(hwndParent)) {
            tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
            return IDCANCEL_;
        }
    }
    /* Variadic arguments depend on nTemplate; do not read unvalidated varargs on 2-arg calls. */
    return IDCANCEL_;
}

TT_EXPORTS("oledlg", oledlg,
    TT_X(OleUIAddVerbMenuA),
    TT_X(OleUICanConvertOrActivateAs),
    TT_X(OleUIInsertObjectA),
    TT_X(OleUIPasteSpecialA),
    TT_X(OleUIEditLinksA),
    TT_X(OleUIChangeIconA),
    TT_X(OleUIConvertA),
    TT_X(OleUIBusyA),
    TT_X(OleUIUpdateLinksA),
    TT_X(OleUIPromptUserA),
    TT_X(OleUIObjectPropertiesA),
    TT_X(OleUIChangeSourceA),
    TT_X(OleUIPromptUserW),
    TT_X(OleUIAddVerbMenuW),
    TT_X(OleUIBusyW),
    TT_X(OleUIChangeIconW),
    TT_X(OleUIChangeSourceW),
    TT_X(OleUIConvertW),
    TT_X(OleUIEditLinksW),
    TT_X(OleUIInsertObjectW),
    TT_X(OleUIObjectPropertiesW),
    TT_X(OleUIPasteSpecialW),
    TT_X(OleUIUpdateLinksW))
