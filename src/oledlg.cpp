/*
 * oledlg.dll: OLE 2.0 User Interface dialog & verb/link helper exports (all 23 standard Windows
 * ordinals #1..#23 in src/ordinals.inc), giving oledlg.dll a real populated PE Export Directory
 * and clean Windows-parity parameter validation on both x86_64 and i386.
 */
#include "titania.h"
#include "com.h"
#include "util/com_alloc.h"
#include "util/com_slots.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/guid.h"
#include "util/ascii.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/sized_read.h"
#include "util/try_alloc.h"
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
 * Validate pointer readability and exact structure size (matching Windows OLEUI_ERR_* codes). */
static UINT validate_oleui_struct(const void *p, DWORD expected_cb)
{
    if (!p || !tt_mem_readable(p, sizeof(DWORD))) return OLEUI_ERR_STRUCTURENULL_;
    DWORD cb = 0;
    memcpy(&cb, p, sizeof cb);
    if (cb != expected_cb || !tt_mem_readable(p, cb)) return OLEUI_ERR_CBSTRUCTINCORRECT_;
    return 0;
}

static UINT run_oleui_dialog(const void *p, DWORD expected_cb)
{
    if (UINT err = validate_oleui_struct(p, expected_cb)) return err;
    return OLEUI_CANCEL_;
}

/* Exact Win11 sizeof(OLEUI*A/W) per architecture (pack(8) SDK oledlg.h layout). */
#ifdef __x86_64__
constexpr DWORD CB_OLEUI_INSERTOBJECT_A = 176, CB_OLEUI_INSERTOBJECT_W = 176;
constexpr DWORD CB_OLEUI_PASTESPECIAL_A = 136, CB_OLEUI_PASTESPECIAL_W = 136;
constexpr DWORD CB_OLEUI_EDITLINKS_A    = 72,  CB_OLEUI_EDITLINKS_W    = 72;
constexpr DWORD CB_OLEUI_CHANGEICON_A   = 352, CB_OLEUI_CHANGEICON_W   = 616;
constexpr DWORD CB_OLEUI_CONVERT_A      = 192, CB_OLEUI_CONVERT_W      = 192;
constexpr DWORD CB_OLEUI_BUSY_A         = 80,  CB_OLEUI_BUSY_W         = 80;
constexpr DWORD CB_OLEUI_OBJECTPROPS_A  = 72,  CB_OLEUI_OBJECTPROPS_W  = 72;
constexpr DWORD CB_OLEUI_CHANGESOURCE_A = 136, CB_OLEUI_CHANGESOURCE_W = 136;
#else
constexpr DWORD CB_OLEUI_INSERTOBJECT_A = 112, CB_OLEUI_INSERTOBJECT_W = 112;
constexpr DWORD CB_OLEUI_PASTESPECIAL_A = 84,  CB_OLEUI_PASTESPECIAL_W = 84;
constexpr DWORD CB_OLEUI_EDITLINKS_A    = 40,  CB_OLEUI_EDITLINKS_W    = 40;
constexpr DWORD CB_OLEUI_CHANGEICON_A   = 320, CB_OLEUI_CHANGEICON_W   = 580;
constexpr DWORD CB_OLEUI_CONVERT_A      = 136, CB_OLEUI_CONVERT_W      = 136;
constexpr DWORD CB_OLEUI_BUSY_A         = 44,  CB_OLEUI_BUSY_W         = 44;
constexpr DWORD CB_OLEUI_OBJECTPROPS_A  = 40,  CB_OLEUI_OBJECTPROPS_W  = 40;
constexpr DWORD CB_OLEUI_CHANGESOURCE_A = 80,  CB_OLEUI_CHANGESOURCE_W = 80;
#endif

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
    if (!hMenu) return FALSE;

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

    void *fn_enum = nullptr;
    if (!lpOleObj || !tt_peek_com_slot(lpOleObj, 12, &fn_enum, true)) return insert_disabled(u"Object");

    tt::CallRefs refs;
    auto *short_p = new (std::nothrow) std::u16string();   /* on the heap under refs: the object's calls may raise */
    if (!short_p) return insert_disabled(u"Object");
    refs.hold(short_p, [](void *p) { delete static_cast<std::u16string *>(p); });
    std::u16string &short_type = *short_p;
    WCHAR *alloc_type = nullptr;
    void *fn_get_ut = nullptr;
    if (lpszShortType) {
        (void)tt_peek_guest_wstr(lpszShortType, short_type);
    } else if (tt_peek_com_slot(lpOleObj, 16, &fn_get_ut, false)) {
        typedef HRESULT (WINAPI *get_ut_t)(void *, DWORD, WCHAR **);
        HRESULT ut_hr = E_FAIL;
        { tt::AppCall app; ut_hr = ((get_ut_t)fn_get_ut)(lpOleObj, 2 /* USERCLASSTYPE_SHORT */, &alloc_type); }
        if (ut_hr == S_OK && alloc_type) {
            refs.hold(alloc_type, [](void *p) { tt_CoTaskMemFree(p); });
            (void)tt_peek_guest_wstr(alloc_type, short_type);
        }
    }
    auto free_ut = [&]() { if (alloc_type) { refs.undo(alloc_type); alloc_type = nullptr; } };

    void *enum_v = nullptr;
    typedef HRESULT (WINAPI *enum_v_t)(void *, void **);
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = ((enum_v_t)fn_enum)(lpOleObj, &enum_v); }
    void *fn_next = nullptr;
    if (hr < 0 || !enum_v || !tt_peek_com_slot(enum_v, 3, &fn_next, true)) {
        if (hr >= 0 && enum_v) {
            void *fn_rel = nullptr;
            if (tt_peek_com_slot(enum_v, 2, &fn_rel, false)) {
                typedef ULONG (WINAPI *rel_t)(void *);
                tt::AppCall app;
                ((rel_t)fn_rel)(enum_v);
            }
        }
        std::u16string lbl = short_type.empty() ? std::u16string(u"Object") : (short_type + u" Object");
        free_ut();
        return insert_disabled(lbl);
    }
    refs.hold(enum_v, [](void *p) {
        void *fn_rel = nullptr;
        if (tt_peek_com_slot(p, 2, &fn_rel, false)) {
            typedef ULONG (WINAPI *rel_t)(void *);
            tt::AppCall app;
            ((rel_t)fn_rel)(p);
        }
    });
    struct OLEVERB_ { LONG lVerb; WCHAR *lpszVerbName; DWORD fuFlags; DWORD grfAttribs; };
    struct VerbEntry { LONG id; std::u16string name; DWORD flags; };
    tt::BoxVec<VerbEntry> box;   /* lives across the enumerator's Next */
    if (!box.v) { free_ut(); return insert_disabled(short_type.empty() ? std::u16string(u"Object") : (short_type + u" Object")); }
    std::vector<VerbEntry> &verbs = *box.v;
    {
        typedef HRESULT (WINAPI *next_t)(void *, ULONG, OLEVERB_ *, ULONG *);
        auto pNext = (next_t)fn_next;
        OLEVERB_ *gv = static_cast<OLEVERB_ *>(tt_heap_alloc(sizeof(OLEVERB_), true));
        if (!gv) {
            refs.undo(enum_v);
            free_ut();
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        tt::UnwindUndo gv_undo(gv, tt_heap_free);
        bool oom = false;
        for (;;) {
            memset(gv, 0, sizeof *gv);
            HRESULT nhr = S_FALSE;
            { tt::AppCall app; nhr = pNext(enum_v, 1, gv, nullptr); }
            if (nhr != S_OK) break;
            OLEVERB_ v{};
            if (!tt_peek_copy(&v, gv, sizeof v)) break;
            if (v.lVerb >= 0 && (v.grfAttribs & 2u /* OLEVERBATTRIB_ONCONTAINERMENU */) && v.lpszVerbName) {
                std::u16string vname;
                bool name_oom = false;
                if (tt_peek_guest_wstr(v.lpszVerbName, vname, false, &name_oom) && !vname.empty()) {
                    if (!tt::try_vec_grow(verbs, verbs.size() + 1)) {
                        oom = true;
                        tt_CoTaskMemFree(v.lpszVerbName);
                        break;
                    }
                    verbs.push_back({ v.lVerb, std::move(vname), v.fuFlags });
                } else if (name_oom) {
                    oom = true;
                    tt_CoTaskMemFree(v.lpszVerbName);
                    break;
                }
            }
            if (v.lpszVerbName) tt_CoTaskMemFree(v.lpszVerbName);
        }
        gv_undo.end();
        tt_heap_free(gv);
        if (oom) {
            refs.undo(enum_v);
            free_ut();
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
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
    if (lphMenu) *lphMenu = sub;
    free_ut();
    return TRUE;
}

static WINAPI BOOL tt_OleUIAddVerbMenuA(void *lpOleObj, LPCSTR lpszShortType, HANDLE hMenu,
                                        UINT uPos, UINT uIDVerbMin, UINT uIDVerbMax,
                                        BOOL bAddConvert, UINT idConvert, HANDLE *lphMenu)
{
    std::u16string wtype;
    LPCWSTR wptr = NULL;
    if (lpszShortType) {
        std::string atype;
        bool oom = false;
        if (tt_peek_guest_astr(lpszShortType, atype, false, &oom)) {
            int wn = atype.empty() ? 0 : tt_acp_to_utf16(atype.c_str(), (int)atype.size(), NULL, 0);
            if (wn >= 0) {
                if (!tt::try_str_reset_resize(wtype, (size_t)wn)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                if (wn > 0) tt_acp_to_utf16(atype.c_str(), (int)atype.size(), (WCHAR *)&wtype[0], wn);
                wptr = (LPCWSTR)wtype.c_str();
            }
        } else if (oom) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    }
    return tt_OleUIAddVerbMenuW(lpOleObj, wptr, hMenu, uPos, uIDVerbMin, uIDVerbMax, bAddConvert, idConvert, lphMenu);
}

static bool oledlg_fmt_list_matches(const std::u16string &list, WORD wFormat)
{
    if (list.empty()) return false;
    if (wFormat == 0) return true;
    std::u16string reg_name;
    if (wFormat >= 0xC000u) {
        typedef int (WINAPI *gcfn_t)(UINT, WCHAR *, int);
        static void *s_gcfn;
        auto pGcfn = (gcfn_t)tt_cached_builtin(&s_gcfn, "user32", "GetClipboardFormatNameW");
        WCHAR nb[256] = {};
        if (pGcfn) {
            int n = pGcfn(wFormat, nb, 255);
            if (n > 0) reg_name.assign((const char16_t *)nb, (size_t)n);
        }
    }
    size_t i = 0;
    while (i < list.size()) {
        size_t j = list.find(u',', i);
        if (j == std::u16string::npos) j = list.size();
        size_t a = i, b = j;
        while (a < b && (list[a] == u' ' || list[a] == u'\t')) a++;
        while (b > a && (list[b - 1] == u' ' || list[b - 1] == u'\t')) b--;
        if (b > a) {
            bool all_dig = true;
            uint32_t v = 0;
            for (size_t k = a; k < b; k++) {
                if (list[k] < u'0' || list[k] > u'9') { all_dig = false; break; }
                v = v * 10u + (uint32_t)(list[k] - u'0');
                if (v > 0xFFFFu) { all_dig = false; break; }
            }
            if (all_dig && v == wFormat) return true;
            if (!reg_name.empty() && tt_u16_icmp(std::u16string_view(list.data() + a, b - a), reg_name) == 0)
                return true;
        }
        i = j + 1;
    }
    return false;
}

static bool oledlg_reg_query_u16(HANDLE hKey, const WCHAR *sub, std::u16string &out)
{
    typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *qval_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *close_t)(HANDLE);
    static void *s_open, *s_qval, *s_close;
    auto pOpen = (open_t)tt_cached_builtin(&s_open, "advapi32", "RegOpenKeyExW");
    auto pQval = (qval_t)tt_cached_builtin(&s_qval, "advapi32", "RegQueryValueExW");
    auto pClose = (close_t)tt_cached_builtin(&s_close, "advapi32", "RegCloseKey");
    if (!pOpen || !pQval || !pClose) return false;
    HANDLE k = nullptr;
    if (pOpen(hKey, sub, 0, 0x20019u /* KEY_READ */, &k) != 0 || !k) return false;
    DWORD type = 0, cb = 0;
    bool ok = false;
    if (pQval(k, nullptr, nullptr, &type, nullptr, &cb) == 0 && (type == 1 || type == 2) && cb >= 2) {
        std::vector<BYTE> buf;
        if (tt::try_alloc_probe(cb)) {
            buf.resize(cb);
            if (tt_sized_read(cb, ERROR_MORE_DATA, [&](DWORD &len) {
                    if (!tt::try_alloc_probe(len)) return (LONG)ERROR_NOT_ENOUGH_MEMORY;
                    buf.resize(len);
                    return pQval(k, nullptr, nullptr, &type, buf.data(), &len);
                }) == 0 && cb >= 2) {
                size_t wc = cb / 2;
                out.assign((const char16_t *)buf.data(), wc);
                size_t nul = out.find(u'\0');
                if (nul != std::u16string::npos) out.resize(nul);
                ok = !out.empty();
            }
        }
    }
    pClose(k);
    return ok;
}

static WINAPI BOOL tt_OleUICanConvertOrActivateAs(const void *rClsid, BOOL fIsLinkedObject, WORD wFormat)
{
    if (!rClsid || !tt_mem_readable(rClsid, 16 /* sizeof(GUID) */)) return FALSE;
    uint8_t guid_raw[16];
    memcpy(guid_raw, rClsid, 16);
    WCHAR gbuf[40] = {};
    tt_guid_format_w(guid_raw, gbuf, 40, true, true);
    const HANDLE hkcr = (HANDLE)(ULONG_PTR)0x80000000u;
    std::u16string base = u"CLSID\\";
    base.append((const char16_t *)gbuf);
    std::u16string val;
    if (oledlg_reg_query_u16(hkcr, (const WCHAR *)(base + u"\\Conversion\\Readwritable\\Main").c_str(), val) &&
        oledlg_fmt_list_matches(val, wFormat))
        return TRUE;
    if (fIsLinkedObject &&
        oledlg_reg_query_u16(hkcr, (const WCHAR *)(base + u"\\Conversion\\Readable\\Main").c_str(), val) &&
        oledlg_fmt_list_matches(val, wFormat))
        return TRUE;
    return FALSE;
}

static WINAPI UINT tt_OleUIInsertObjectA(void *lpIO)     { return run_oleui_dialog(lpIO, CB_OLEUI_INSERTOBJECT_A); }
static WINAPI UINT tt_OleUIInsertObjectW(void *lpIO)     { return run_oleui_dialog(lpIO, CB_OLEUI_INSERTOBJECT_W); }
static WINAPI UINT tt_OleUIPasteSpecialA(void *lpPS)     { return run_oleui_dialog(lpPS, CB_OLEUI_PASTESPECIAL_A); }
static WINAPI UINT tt_OleUIPasteSpecialW(void *lpPS)     { return run_oleui_dialog(lpPS, CB_OLEUI_PASTESPECIAL_W); }
static WINAPI UINT tt_OleUIEditLinksA(void *lpEL)        { return run_oleui_dialog(lpEL, CB_OLEUI_EDITLINKS_A); }
static WINAPI UINT tt_OleUIEditLinksW(void *lpEL)        { return run_oleui_dialog(lpEL, CB_OLEUI_EDITLINKS_W); }
static WINAPI UINT tt_OleUIChangeIconA(void *lpCI)       { return run_oleui_dialog(lpCI, CB_OLEUI_CHANGEICON_A); }
static WINAPI UINT tt_OleUIChangeIconW(void *lpCI)       { return run_oleui_dialog(lpCI, CB_OLEUI_CHANGEICON_W); }
static WINAPI UINT tt_OleUIConvertA(void *lpCV)          { return run_oleui_dialog(lpCV, CB_OLEUI_CONVERT_A); }
static WINAPI UINT tt_OleUIConvertW(void *lpCV)          { return run_oleui_dialog(lpCV, CB_OLEUI_CONVERT_W); }
static WINAPI UINT tt_OleUIBusyA(void *lpBZ)             { return run_oleui_dialog(lpBZ, CB_OLEUI_BUSY_A); }
static WINAPI UINT tt_OleUIBusyW(void *lpBZ)             { return run_oleui_dialog(lpBZ, CB_OLEUI_BUSY_W); }
static WINAPI UINT tt_OleUIObjectPropertiesA(void *lpOP) { return run_oleui_dialog(lpOP, CB_OLEUI_OBJECTPROPS_A); }
static WINAPI UINT tt_OleUIObjectPropertiesW(void *lpOP) { return run_oleui_dialog(lpOP, CB_OLEUI_OBJECTPROPS_W); }
static WINAPI UINT tt_OleUIChangeSourceA(void *lpCS)     { return run_oleui_dialog(lpCS, CB_OLEUI_CHANGESOURCE_A); }
static WINAPI UINT tt_OleUIChangeSourceW(void *lpCS)     { return run_oleui_dialog(lpCS, CB_OLEUI_CHANGESOURCE_W); }

static WINAPI BOOL tt_OleUIUpdateLinksW(void *lpOleUILinkCntr, HWND hwndParent, LPWSTR lpszTitle, int cLinks)
{
    (void)hwndParent; (void)lpszTitle;
    void *fn_get_next = nullptr, *fn_update = nullptr;
    if (!lpOleUILinkCntr || !tt_peek_com_slot(lpOleUILinkCntr, 3, &fn_get_next, true) ||
        !tt_peek_com_slot(lpOleUILinkCntr, 9, &fn_update, false))
        return FALSE;
    if (cLinks <= 0) return TRUE;
    typedef DWORD (WINAPI *get_next_t)(void *, DWORD);
    typedef HRESULT (WINAPI *upd_link_t)(void *, DWORD, BOOL, BOOL);
    auto pGetNext = (get_next_t)fn_get_next;
    auto pUpdate = (upd_link_t)fn_update;
    DWORD dwLink = 0;
    BOOL all_ok = TRUE;
    for (int i = 0; i < cLinks; i++) {
        DWORD next = 0;
        { tt::AppCall app; next = pGetNext(lpOleUILinkCntr, dwLink); }
        if (next == 0) break;
        dwLink = next;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = pUpdate(lpOleUILinkCntr, dwLink, TRUE, FALSE); }
        if (hr < 0) all_ok = FALSE;
    }
    return all_ok;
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
