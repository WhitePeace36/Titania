/*
 * comctl32: common control registration, window subclassing (SetWindowSubclass family), image
 * lists, TrackMouseEvent, icon loading helpers and task dialogs.
 *
 * Common controls are registered as window classes so CreateWindow on them succeeds. Real
 * controls, one file each: list view and header (listview.cpp), tree view (treeview.cpp), progress
 * bar, status bar, trackbar, up-down, hot key, tooltips, toolbar, tab control (and property sheets,
 * propsheet.cpp), SysLink; DPA/DSA in dpa.cpp; the others act like plain windows for
 * now. Image lists keep their images (icons and bitmap strips) and answer every query;
 * drawing them goes through DrawIconEx/BitBlt. Task dialogs are shown as message boxes.
 */
#include "titania.h"
#define TT_CACHED_FN(dll, name) ({ \
    static void *slot_ = nullptr; \
    tt_cached_builtin(&slot_, "" dll, "" name); \
})
#define U32_FN(name) TT_CACHED_FN("user32", name)
#define G32_FN(name) TT_CACHED_FN("gdi32", name)
#define A32_FN(name) TT_CACHED_FN("advapi32", name)
#include "fingerprint.h"
#include "user.h"
#include "com.h"
#include "nls.h"
#include "controls_ref.h"
#include "util/acp_cut.h"
#include "util/box_vec.h"
#include "util/stdcall_takes.h"
#include "util/endian.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/istream_read.h"
#include "util/code_ptr.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
#include "util/unwind_lock.h"
#include "util/io_threads.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <memory>
#include <algorithm>
#include <climits>
#include <new>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

typedef DWORD COLORREF;
typedef LRESULT (WINAPI *WNDPROC_)(HWND, UINT, WPARAM, LPARAM);
typedef LRESULT (WINAPI *SUBCLASSPROC_)(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR);
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);


/* ================================================================== registration */

static const char *const class_names[] = { "SysListView32", "SysTreeView32", "SysTabControl32", "msctls_statusbar32", "ToolbarWindow32",
    "tooltips_class32", "msctls_trackbar32", "msctls_updown32", "msctls_progress32", "ReBarWindow32", "SysHeader32", "SysLink",
    "ComboBoxEx32", "SysDateTimePick32", "SysMonthCal32", "SysIPAddress32", "SysPager", "SysAnimate32", "msctls_hotkey32", "NativeFontCtl" };
/* Windows' class styles for class_names (same order); CS_GLOBALCLASS is added at registration.
 * D = CS_DBLCLKS, H/V = CS_HREDRAW/CS_VREDRAW; tooltips carries the v6 CS_DROPSHADOW. */
enum : UINT { CS_D_ = 0x8, CS_H_ = 0x2, CS_V_ = 0x1, CS_DROPSHADOW_ = 0x20000 };
static const UINT class_styles[] = { CS_D_, CS_D_, CS_D_ | CS_H_ | CS_V_, CS_D_ | CS_V_, CS_D_,
    CS_D_ | CS_H_ | CS_V_ | CS_DROPSHADOW_, 0, CS_H_ | CS_V_, CS_H_ | CS_V_, CS_D_, CS_D_, 0,
    0, 0, 0, CS_D_ | CS_H_ | CS_V_, 0, CS_D_, 0, 0 };
static_assert(sizeof(class_styles) / sizeof(*class_styles) == sizeof(class_names) / sizeof(*class_names));
static LRESULT WINAPI animate_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    typedef HANDLE (WINAPI *gp_t)(HWND, const WCHAR *);
    typedef BOOL (WINAPI *sp_t)(HWND, const WCHAR *, HANDLE);
    typedef HANDLE (WINAPI *rp_t)(HWND, const WCHAR *);
    typedef LRESULT (WINAPI *dwp_t)(HWND, UINT, WPARAM, LPARAM);
    typedef HANDLE (WINAPI *frw_t)(HMODULE, const WCHAR *, const WCHAR *);
    typedef HANDLE (WINAPI *fra_t)(HMODULE, const char *, const char *);
    typedef HMODULE (WINAPI *gmw_t)(const WCHAR *);
    static void *s_gp, *s_sp, *s_rp, *s_dwp, *s_frw, *s_fra, *s_gmw;
    auto pGp = (gp_t)tt_cached_builtin(&s_gp, "user32", "GetPropW");
    auto pSp = (sp_t)tt_cached_builtin(&s_sp, "user32", "SetPropW");
    auto pRp = (rp_t)tt_cached_builtin(&s_rp, "user32", "RemovePropW");
    auto pDwp = (dwp_t)tt_cached_builtin(&s_dwp, "user32", "DefWindowProcW");
    static const WCHAR kState[] = { 'T', 'T', '_', 'A', 'N', 'I', 'M', 0 };
    uintptr_t st = pGp ? (uintptr_t)pGp(h, kState) : 0; /* bit 0: open, bit 1: playing */
    if (m == 0x0464 /* ACM_OPENA */ || m == 0x0467 /* ACM_OPENW */) {
        if (!lp) {
            if (pSp) pSp(h, kState, (HANDLE)0);
            return 0;
        }
        HMODULE inst = (HMODULE)wp;
        auto pFrw = (frw_t)tt_cached_builtin(&s_frw, "kernel32", "FindResourceW");
        auto pFra = (fra_t)tt_cached_builtin(&s_fra, "kernel32", "FindResourceA");
        auto pGmw = (gmw_t)tt_cached_builtin(&s_gmw, "kernel32", "GetModuleHandleW");
        HANDLE res = nullptr;
        if (m == 0x0464 && pFra) res = pFra(inst, (const char *)lp, "AVI");
        else if (pFrw) res = pFrw(inst, (const WCHAR *)lp, (const WCHAR *)u"AVI");
        if (!res && inst && pGmw && inst == pGmw((const WCHAR *)u"shell32.dll") && ((uintptr_t)lp >> 16) == 0) {
            WORD id = (WORD)(uintptr_t)lp;
            if ((id >= 150 && id <= 152) || (id >= 160 && id <= 170)) res = (HANDLE)1;
        }
        if (!res) {
            if (pSp) pSp(h, kState, (HANDLE)0);
            tt_set_last_error(1814 /* ERROR_RESOURCE_NAME_NOT_FOUND */);
            return 0;
        }
        if (pSp) pSp(h, kState, (HANDLE)1);
        return 1;
    }
    if (m == 0x0465 /* ACM_PLAY */) {
        if (!(st & 1)) return 0;
        if (pSp) pSp(h, kState, (HANDLE)3);
        return 1;
    }
    if (m == 0x0466 /* ACM_STOP */) {
        if (!(st & 1)) return 0;
        if (pSp) pSp(h, kState, (HANDLE)1);
        return 1;
    }
    if (m == 0x0468 /* ACM_ISPLAYING */) return (st & 2) ? 1 : 0;
    if (m == 0x0082 /* WM_NCDESTROY */ && pRp) pRp(h, kState);
    return pDwp ? pDwp(h, m, wp, lp) : 0;
}
TT_IMAGE_PROCS("comctl32", wndproc_animate, (void *)animate_proc)
static WNDPROC_ tt_animate_proc(void) { return animate_proc; }

/* Win11 26100 (p8s5/nfc_class, nfc_apply): NativeFontCtl registers a comctl32 WndProc distinct from
 * DefWindowProcW and creates cleanly without stamping stock DEFAULT_GUI_FONT onto sibling controls. */
static LRESULT WINAPI native_font_ctl_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    typedef LRESULT (WINAPI *dwp_t)(HWND, UINT, WPARAM, LPARAM);
    static void *s_dwp;
    auto pDwp = (dwp_t)tt_cached_builtin(&s_dwp, "user32", "DefWindowProcW");
    return pDwp ? pDwp(h, m, wp, lp) : 0;
}
TT_IMAGE_PROCS("comctl32", wndproc_nativefont, (void *)native_font_ctl_proc)
static WNDPROC_ tt_nativefont_proc(void) { return native_font_ctl_proc; }

namespace {
struct pager_state : tt::ctl_base {
    HWND child = nullptr;
    COLORREF bk = 0xFFFFFFFFu;
    int border = 0, pos = 0, btn_size = 12;
    bool forward_mouse = false, parent_unicode = true;
    WCHAR *ret_buf = nullptr;
    size_t ret_cap = 0;
    ~pager_state() { if (ret_buf) tt_heap_free(ret_buf); }
    WCHAR *set_ret(const std::vector<WCHAR> &v)
    {
        size_t n = v.empty() ? 1u : v.size();
        if (n > ret_cap || !ret_buf) {
            size_t bytes = 0;
            if (!tt::checked_mul(n, sizeof(WCHAR), &bytes)) return nullptr;
            WCHAR *p = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
            if (!p) return nullptr;
            if (ret_buf) tt_heap_free(ret_buf);
            ret_buf = p;
            ret_cap = n;
        }
        if (v.empty()) ret_buf[0] = 0;
        else memcpy(ret_buf, v.data(), v.size() * sizeof(WCHAR));
        return ret_buf;
    }
};
char *pager_guest_dup_a(const std::string &s, size_t min_cap = 1)
{
    size_t n = std::max<size_t>(s.size() + 1u, min_cap);
    char *p = static_cast<char *>(tt_heap_alloc(n, true));
    if (p && !s.empty()) memcpy(p, s.data(), s.size());
    return p;
}
struct PNMHDR_ { HWND hwndFrom; UINT_PTR idFrom; UINT code; };
struct PNMCALCSIZE_ { PNMHDR_ hdr; DWORD dwFlag; int iWidth, iHeight; };
constexpr uint32_t PNF_CONV_SEND = 1u, PNF_CONV_RECV = 2u, PNF_ZERO_SEND = 4u, PNF_EMPTY_IF_NULL = 8u, PNF_NULL_NO_MASK = 16u;

std::string pager_w2a(const WCHAR *ws, size_t max_chars = 0)
{
    if (!ws || ((uintptr_t)ws >> 16) == 0) return {};
    std::u16string tmp;
    if (max_chars) {
        if (!tt_peek_guest_wstr_n(ws, max_chars, tmp)) return {};
        size_t nul = tmp.find(u'\0');
        if (nul != std::u16string::npos) tmp.resize(nul);
    } else if (!tt_peek_guest_wstr(ws, tmp)) {
        return {};
    }
    tt::A8 a((const WCHAR *)tmp.c_str());
    if (!a.c_str()) return {};
    std::string out;
    size_t alen = strlen(a.c_str());
    if (!tt::try_str_reset_resize(out, alen)) return {};
    if (alen) memcpy(&out[0], a.c_str(), alen);
    return out;
}
std::vector<WCHAR> pager_a2w(const char *s)
{
    std::vector<WCHAR> out;
    if (!s || ((uintptr_t)s >> 16) == 0) { out.push_back(0); return out; }
    std::string tmp;
    if (!tt_peek_guest_astr(s, tmp)) { out.push_back(0); return out; }
    WCHAR *w = tt_acp2w(tmp.c_str(), -1);
    if (w) {
        size_t wn = tt_wcslen(w);
        if (tt::try_vec_grow(out, wn + 1)) out.assign(w, w + wn + 1);
        else out.push_back(0);
        free(w);
    } else {
        out.push_back(0);
    }
    return out;
}
void pager_copy_w_trunc(WCHAR *dst, int cap, const std::vector<WCHAR> &src)
{
    if (!dst || cap <= 0 || !tt_mem_writable(dst, (size_t)cap * sizeof(WCHAR))) return;
    size_t avail = src.empty() ? 0 : src.size() - 1;
    size_t take = std::min<size_t>(avail, (size_t)cap);
    if (take && !tt_probe_poke_copy(dst, src.data(), take * sizeof(WCHAR))) return;
    if (take < (size_t)cap) {
        WCHAR z = 0;
        (void)tt_probe_poke_copy(dst + take, &z, sizeof z);
    }
}
struct pager_gen_desc {
    UINT code_w, code_a;
    uint16_t sz64, sz32;
    int16_t mask64, mask32;
    UINT req_mask;
    uint16_t txt64, txt32;
    int16_t max64, max32;
    uint32_t flags;
    int16_t txt2_64 = -1, txt2_32 = -1, mask2_64 = -1, mask2_32 = -1;
};
static const pager_gen_desc kPagerGen[] = {
    /* CBEN_GETDISPINFOW -> CBEN_GETDISPINFOA */
    { (UINT)-807, (UINT)-800, 80, 48, 24, 12, 1u /* CBEIF_TEXT */, 40, 20, 48, 24, PNF_ZERO_SEND | PNF_NULL_NO_MASK | PNF_CONV_RECV },
    /* DTN_FORMATQUERYW, DTN_WMKEYDOWNW, DTN_USERSTRINGW */
    { (UINT)-742, (UINT)-755, 40, 24, -1, -1, 0, 24, 12, -1, -1, PNF_CONV_SEND },
    { (UINT)-744, (UINT)-757, 56, 36, -1, -1, 0, 32, 16, -1, -1, PNF_CONV_SEND },
    { (UINT)-745, (UINT)-758, 56, 36, -1, -1, 0, 24, 12, -1, -1, PNF_CONV_SEND },
    /* HDN_GETDISPINFOW */
    { (UINT)-329, (UINT)-309, 56, 36, 28, 16, 2u /* HDI_TEXT */, 32, 20, 40, 24, PNF_EMPTY_IF_NULL | PNF_CONV_SEND | PNF_CONV_RECV },
    /* LVN_INCREMENTALSEARCHW, LVN_ODFINDITEMW */
    { (UINT)-163, (UINT)-162, 72, 40, 32, 16, 0x0Eu /* LVFI_STRING|SUBSTRING|PARTIAL */, 40, 20, -1, -1, PNF_CONV_SEND },
    { (UINT)-179, (UINT)-152, 72, 40, 32, 16, 0x0Eu /* LVFI_STRING|SUBSTRING|PARTIAL */, 40, 20, -1, -1, PNF_CONV_SEND },
    /* LVN_BEGINLABELEDITW, LVN_ENDLABELEDITW, LVN_GETDISPINFOW, LVN_SETDISPINFOW (V1 size 80/52) */
    { (UINT)-175, (UINT)-105, 80, 52, 24, 12, 1u /* LVIF_TEXT */, 48, 32, 56, 36, PNF_NULL_NO_MASK | PNF_CONV_SEND | PNF_CONV_RECV },
    { (UINT)-176, (UINT)-106, 80, 52, 24, 12, 1u, 48, 32, 56, 36, PNF_NULL_NO_MASK | PNF_CONV_SEND | PNF_CONV_RECV },
    { (UINT)-177, (UINT)-150, 80, 52, 24, 12, 1u, 48, 32, 56, 36, PNF_CONV_RECV },
    { (UINT)-178, (UINT)-151, 80, 52, 24, 12, 1u, 48, 32, 56, 36, PNF_NULL_NO_MASK | PNF_CONV_SEND | PNF_CONV_RECV },
    /* LVN_GETINFOTIPW */
    { (UINT)-158, (UINT)-157, 64, 36, -1, -1, 0, 32, 16, 40, 20, PNF_CONV_SEND | PNF_CONV_RECV },
    /* TBN_GETBUTTONINFOW, TBN_GETINFOTIPW */
    { (UINT)-720, (UINT)-700, 96, 60, -1, -1, 0, 72, 40, 64, 36, PNF_EMPTY_IF_NULL | PNF_CONV_SEND | PNF_CONV_RECV },
    { (UINT)-719, (UINT)-718, 48, 28, -1, -1, 0, 24, 12, 32, 16, PNF_CONV_RECV },
    /* TVN_BEGINLABELEDITW, TVN_ENDLABELEDITW, TVN_GETDISPINFOW, TVN_SETDISPINFOW, TVN_GETINFOTIPW */
    { (UINT)-459, (UINT)-410, 80, 52, 24, 12, 1u /* TVIF_TEXT */, 48, 28, 56, 32, PNF_NULL_NO_MASK | PNF_CONV_SEND | PNF_CONV_RECV },
    { (UINT)-460, (UINT)-411, 80, 52, 24, 12, 1u, 48, 28, 56, 32, PNF_NULL_NO_MASK | PNF_CONV_SEND | PNF_CONV_RECV },
    { (UINT)-452, (UINT)-403, 80, 52, 24, 12, 1u, 48, 28, 56, 32, PNF_ZERO_SEND | PNF_CONV_RECV },
    { (UINT)-453, (UINT)-404, 80, 52, 24, 12, 1u, 48, 28, 56, 32, PNF_NULL_NO_MASK | PNF_CONV_SEND | PNF_CONV_RECV },
    { (UINT)-414, (UINT)-413, 56, 28, -1, -1, 0, 24, 12, 32, 16, PNF_CONV_RECV },
    /* NMTREEVIEWW: itemNew (112/72, mask 88/56), itemOld (56/32, mask 32/16) */
    { (UINT)-456, (UINT)-407, 152, 104, 88, 56, 1u, 112, 72, -1, -1, PNF_CONV_SEND },
    { (UINT)-457, (UINT)-408, 152, 104, 88, 56, 1u, 112, 72, -1, -1, PNF_CONV_SEND },
    { (UINT)-455, (UINT)-406, 152, 104, 88, 56, 1u, 112, 72, -1, -1, PNF_CONV_SEND },
    { (UINT)-454, (UINT)-405, 152, 104, 88, 56, 1u, 112, 72, -1, -1, PNF_CONV_SEND },
    { (UINT)-458, (UINT)-409, 152, 104, 32, 16, 1u, 56, 32, -1, -1, PNF_CONV_SEND },
    { (UINT)-450, (UINT)-401, 152, 104, 88, 56, 1u, 112, 72, -1, -1, PNF_CONV_SEND, 56, 32, 32, 16 },
    { (UINT)-451, (UINT)-402, 152, 104, 88, 56, 1u, 112, 72, -1, -1, PNF_CONV_SEND, 56, 32, 32, 16 },
};

LRESULT pager_forward_notify_ansi(HWND self, pager_state *ps, HWND parent, WPARAM wp, PNMHDR_ *hdr)
{
    (void)self;
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    auto pSm = (sm_t)U32_FN("SendMessageW");
    if (!pSm) return 0;
    auto alive = [&]() -> bool { return !ps->dead; };
    const bool is64 = sizeof(void *) == 8;
    UINT code = hdr->code;

    /* 1. Table-driven in-place pointer-field conversions */
    for (const auto &d : kPagerGen) {
        if (d.code_w != code) continue;
        size_t sz = is64 ? d.sz64 : d.sz32;
        if (!tt_mem_writable(hdr, sz)) return 0;
        uint8_t *base = (uint8_t *)hdr;
        int mask_off = is64 ? d.mask64 : d.mask32;
        int txt_off = is64 ? d.txt64 : d.txt32;
        int max_off = is64 ? d.max64 : d.max32;
        int txt2_off = is64 ? d.txt2_64 : d.txt2_32;
        int mask2_off = is64 ? d.mask2_64 : d.mask2_32;

        bool has_mask = (mask_off < 0) || ((tt_rd32_le(base + mask_off) & d.req_mask) != 0);
        uint8_t *ptxt_raw = base + txt_off;
        uint8_t *pmax_raw = max_off >= 0 ? (base + max_off) : nullptr;
        auto rd_ptr = [](const void *p) { void *v; memcpy(&v, p, sizeof v); return v; };
        auto wr_ptr = [](void *p, void *v) { memcpy(p, &v, sizeof v); };
        auto rd_cap = [](const uint8_t *p) -> int { if (!p) return 0; int v = (int)tt_rd32_le(p); return v > 0 ? std::min(v, 65536) : 0; };
        struct Pnf1Undo {
            char *abuf = nullptr, *abuf2 = nullptr;
            size_t abuf_sz = 0;
            uint8_t *ptxt_raw = nullptr, *ptxt2_raw = nullptr;
            WCHAR *orig_w = nullptr, *orig_w2 = nullptr;
            bool replaced = false, replaced2 = false;
            ~Pnf1Undo() { if (abuf) tt_heap_free(abuf); if (abuf2) tt_heap_free(abuf2); }
            static void unwind(void *p) {
                auto *u = static_cast<Pnf1Undo *>(p);
                if (u->replaced2 && u->ptxt2_raw) (void)tt_poke_copy(u->ptxt2_raw, &u->orig_w2, sizeof u->orig_w2);
                if (u->replaced && u->ptxt_raw) (void)tt_poke_copy(u->ptxt_raw, &u->orig_w, sizeof u->orig_w);
                delete u;
            }
        };
        Pnf1Undo *u = new (std::nothrow) Pnf1Undo();
        if (!u) return 0;
        tt::UnwindUndo undo(u, Pnf1Undo::unwind);
        u->ptxt_raw = ptxt_raw;
        u->orig_w = (WCHAR *)rd_ptr(ptxt_raw);
        const int cap = rd_cap(pmax_raw);   /* the size of the control's buffer, whatever the parent writes over it */

        if (!has_mask) {
            if (d.flags & PNF_NULL_NO_MASK) wr_ptr(ptxt_raw, nullptr);
        } else if (u->orig_w || (d.flags & PNF_EMPTY_IF_NULL)) {
            if (d.flags & PNF_ZERO_SEND) {
                u->abuf_sz = (size_t)std::max(cap, 1);
                u->abuf = static_cast<char *>(tt_heap_alloc(u->abuf_sz, true));
                if (u->abuf) {
                    wr_ptr(ptxt_raw, u->abuf);
                    u->replaced = true;
                }
            } else if (d.flags & PNF_CONV_SEND) {
                std::string a = u->orig_w ? pager_w2a(u->orig_w) : std::string();
                u->abuf = pager_guest_dup_a(a, (size_t)std::max(cap, 1));
                if (u->abuf) {
                    wr_ptr(ptxt_raw, u->abuf);
                    u->replaced = true;
                }
            } else if (d.flags & PNF_CONV_RECV) {
                u->abuf_sz = (size_t)std::max(cap, 1) + 1u;   /* the last byte stays 0: a parent may fill all of cap */
                u->abuf = static_cast<char *>(tt_heap_alloc(u->abuf_sz, true));
                if (u->abuf) {
                    if (u->orig_w) {
                        size_t wn = 0;
                        if (tt_safe_wcsnlen(u->orig_w, (size_t)std::max(cap, 256), &wn)) {
                            size_t nb = std::min((wn + 1) * sizeof(WCHAR), u->abuf_sz - 1u);
                            if (!tt_probe_peek_copy(u->abuf, u->orig_w, nb))
                                memset(u->abuf, 0, nb);
                        }
                    }
                    wr_ptr(ptxt_raw, u->abuf);
                    u->replaced = true;
                }
            }
        }

        u->ptxt2_raw = txt2_off >= 0 ? (base + txt2_off) : nullptr;
        u->orig_w2 = u->ptxt2_raw ? (WCHAR *)rd_ptr(u->ptxt2_raw) : nullptr;
        if (u->ptxt2_raw && u->orig_w2 && (mask2_off < 0 || (tt_rd32_le(base + mask2_off) & d.req_mask))) {
            u->abuf2 = pager_guest_dup_a(pager_w2a(u->orig_w2));
            if (u->abuf2) {
                wr_ptr(u->ptxt2_raw, u->abuf2);
                u->replaced2 = true;
            }
        }

        hdr->code = d.code_a;
        LRESULT res = pSm(parent, 0x004E, wp, (LPARAM)hdr);

        undo.end();
        if (u->replaced2) (void)tt_poke_copy(u->ptxt2_raw, &u->orig_w2, sizeof u->orig_w2);
        if (u->replaced) {
            const char *ret_a = nullptr;
            if (tt_peek_copy(&ret_a, ptxt_raw, sizeof ret_a) && (d.flags & PNF_CONV_RECV) && u->orig_w) {
                int room = std::min(cap, rd_cap(pmax_raw));
                if (ret_a && room > 0) {
                    auto wv = pager_a2w(ret_a);
                    pager_copy_w_trunc(u->orig_w, room, wv);
                }
            }
            (void)tt_poke_copy(ptxt_raw, &u->orig_w, sizeof u->orig_w);
        }
        delete u;
        return res;
    }

    /* 2. CBEN_DRAGBEGINW (-809 -> -808) & CBEN_ENDEDITW (-806 -> -805): copy to temp ANSI struct */
    if (code == (UINT)-809 || code == (UINT)-806) {
        size_t off = (code == (UINT)-809) ? (is64 ? 28u : 16u) : (is64 ? 32u : 20u);
        size_t wsz = (code == (UINT)-809) ? (is64 ? 552u : 536u) : (is64 ? 560u : 544u);
        if (!tt_mem_readable(hdr, wsz)) return 0;
        struct PagerTmp304 { alignas(8) uint8_t b[304]; };
        tt::GuestScratch<PagerTmp304> tmp_s;
        if (!tmp_s) return 0;
        tt::UnwindUndo tmp_u(tmp_s.heap ? (void *)tmp_s.get() : nullptr, tt_heap_free);
        uint8_t *tmp = tmp_s->b;
        memcpy(tmp, hdr, off);
        ((PNMHDR_ *)tmp)->code = (code == (UINT)-809) ? (UINT)-808 : (UINT)-805;
        {
            std::string a = pager_w2a((const WCHAR *)((const uint8_t *)hdr + off), 260u);
            size_t n = std::min<size_t>(a.size(), 259u);
            if (n) memcpy(tmp + off, a.data(), n);
        }
        if (code == (UINT)-806)
            memcpy(tmp + off + 260u, (const uint8_t *)hdr + off + 260u * sizeof(WCHAR), sizeof(int));
        return pSm(parent, 0x004E, wp, (LPARAM)tmp);
    }

    /* 3. DTN_FORMATW (-743 -> -756) */
    if (code == (UINT)-743) {
        size_t wsz = is64 ? 184u : 164u;
        size_t fmt_off = is64 ? 24u : 12u, disp_off = is64 ? 48u : 32u, sz_off = is64 ? 56u : 36u;
        if (!tt_mem_writable(hdr, wsz)) return 0;
        uint8_t *base = (uint8_t *)hdr;
        auto rd_ptr = [](const void *p) { void *v; memcpy(&v, p, sizeof v); return v; };
        auto wr_ptr = [](void *p, const void *v) { memcpy(p, &v, sizeof v); };
        struct DtnUndo {
            char *fmt_a = nullptr;
            uint8_t *pfmt = nullptr;
            const WCHAR *orig_fmt = nullptr;
            ~DtnUndo() { if (fmt_a) tt_heap_free(fmt_a); }
            static void unwind(void *p) {
                auto *u = static_cast<DtnUndo *>(p);
                if (u->orig_fmt && u->pfmt) (void)tt_poke_copy(u->pfmt, &u->orig_fmt, sizeof u->orig_fmt);
                delete u;
            }
        };
        DtnUndo *u = new (std::nothrow) DtnUndo();
        if (!u) return 0;
        tt::UnwindUndo undo(u, DtnUndo::unwind);
        u->pfmt = base + fmt_off;
        u->orig_fmt = (const WCHAR *)rd_ptr(u->pfmt);
        if (u->orig_fmt) {
            u->fmt_a = pager_guest_dup_a(pager_w2a(u->orig_fmt));
            if (u->fmt_a) wr_ptr(u->pfmt, u->fmt_a);
        }
        char *sz_a = (char *)(base + sz_off);
        wr_ptr(base + disp_off, sz_a);
        hdr->code = (UINT)-756;
        LRESULT res = pSm(parent, 0x004E, wp, (LPARAM)hdr);
        undo.end();
        if (u->orig_fmt) (void)tt_poke_copy(u->pfmt, &u->orig_fmt, sizeof u->orig_fmt);
        delete u;
        const char *ret_p = nullptr;
        if (tt_peek_copy(&ret_p, base + disp_off, sizeof ret_p)) {
            if (ret_p == sz_a) {
                auto wv = pager_a2w(sz_a);
                pager_copy_w_trunc((WCHAR *)sz_a, 64, wv);
                (void)tt_poke_copy(base + disp_off, &sz_a, sizeof sz_a);
            } else if (ret_p && alive()) {
                auto wv = pager_a2w(ret_p);
                if (WCHAR *rp = ps->set_ret(wv))
                    (void)tt_poke_copy(base + disp_off, &rp, sizeof rp);
            }
        }
        return res;
    }

    /* 4. HDN_ITEMCHANGINGW..HDN_TRACKW (-320..-328 -> -300..-308) */
    if ((int)code <= -320 && (int)code >= -328 && code != (UINT)-324) {
        size_t nm_sz = is64 ? 40u : 24u, pitem_off = is64 ? 32u : 20u;
        size_t hdi_min = is64 ? 16u : 12u, hdi_flt_sz = is64 ? 64u : 44u;
        size_t txt_off = 8u, type_off = is64 ? 48u : 36u, flt_off = is64 ? 56u : 40u;
        if (!tt_mem_writable(hdr, nm_sz)) return 0;
        uint8_t *pitem = nullptr;
        if (!tt_probe_peek_copy(&pitem, (uint8_t *)hdr + pitem_off, sizeof pitem)) return 0;
        struct HdnUndo {
            char *atxt = nullptr, *aftxt = nullptr;
            uint8_t *ptxt = nullptr, *pfilt = nullptr;
            WCHAR *orig_txt = nullptr, *orig_ftxt = nullptr;
            ~HdnUndo() { if (atxt) tt_heap_free(atxt); if (aftxt) tt_heap_free(aftxt); }
            static void unwind(void *p) {
                auto *u = static_cast<HdnUndo *>(p);
                if (u->orig_txt && u->ptxt) (void)tt_poke_copy(u->ptxt, &u->orig_txt, sizeof u->orig_txt);
                if (u->orig_ftxt && u->pfilt) (void)tt_poke_copy(u->pfilt, &u->orig_ftxt, sizeof u->orig_ftxt);
                delete u;
            }
        };
        HdnUndo *u = new (std::nothrow) HdnUndo();
        if (!u) return 0;
        tt::UnwindUndo undo(u, HdnUndo::unwind);
        uint8_t hdi_snap[64] = {};
        if (pitem && tt_mem_writable(pitem, hdi_min) && tt_probe_peek_copy(hdi_snap, pitem, hdi_min)) {
            UINT mask = tt_rd32_le(hdi_snap);
            WCHAR *txt_p = nullptr;
            memcpy(&txt_p, hdi_snap + txt_off, sizeof txt_p);
            if ((mask & 2u /* HDI_TEXT */) && txt_p) {
                u->atxt = pager_guest_dup_a(pager_w2a(txt_p));
                if (u->atxt && tt_probe_poke_copy(pitem + txt_off, &u->atxt, sizeof u->atxt)) {
                    u->ptxt = pitem + txt_off;
                    u->orig_txt = txt_p;
                }
            }
            if ((mask & 0x100u /* HDI_FILTER */) && tt_mem_writable(pitem, hdi_flt_sz) &&
                tt_probe_peek_copy(hdi_snap + hdi_min, pitem + hdi_min, hdi_flt_sz - hdi_min) &&
                ((tt_rd32_le(hdi_snap + type_off) & 0x8003u) == 0)) {
                uint8_t *filt_p = nullptr;
                memcpy(&filt_p, hdi_snap + flt_off, sizeof filt_p);
                WCHAR *ft_p = nullptr;
                if (filt_p && tt_mem_writable(filt_p, is64 ? 16u : 8u) &&
                    tt_probe_peek_copy(&ft_p, filt_p, sizeof ft_p) && ft_p) {
                    u->aftxt = pager_guest_dup_a(pager_w2a(ft_p));
                    if (u->aftxt && tt_probe_poke_copy(filt_p, &u->aftxt, sizeof u->aftxt)) {
                        u->pfilt = filt_p;
                        u->orig_ftxt = ft_p;
                    }
                }
            }
        }
        UINT acode = code + 20u;
        (void)tt_probe_poke_copy(&hdr->code, &acode, sizeof acode);
        LRESULT res = pSm(parent, 0x004E, wp, (LPARAM)hdr);
        undo.end();
        if (u->orig_txt) (void)tt_poke_copy(u->ptxt, &u->orig_txt, sizeof u->orig_txt);
        if (u->orig_ftxt) (void)tt_poke_copy(u->pfilt, &u->orig_ftxt, sizeof u->orig_ftxt);
        delete u;
        return res;
    }

    /* 5. TTN_GETDISPINFOW (-530 -> -520): copy to temp NMTTDISPINFOA (hdr->code unchanged) */
    if (code == (UINT)-530) {
        size_t wsz = is64 ? 216u : 188u, asz = is64 ? 136u : 108u;
        size_t lp_off = is64 ? 24u : 12u, sz_off = is64 ? 32u : 16u;
        size_t hi_w = is64 ? 192u : 176u, hi_a = is64 ? 112u : 96u;
        if (!tt_mem_writable(hdr, wsz)) return 0;
        uint8_t *wb = (uint8_t *)hdr;
        struct PagerTmp144 { alignas(8) uint8_t b[144]; };
        tt::GuestScratch<PagerTmp144> ab_s;
        if (!ab_s) return 0;
        tt::UnwindUndo ab_u(ab_s.heap ? (void *)ab_s.get() : nullptr, tt_heap_free);
        uint8_t *ab = ab_s->b;
        memcpy(ab, wb, lp_off);
        ((PNMHDR_ *)ab)->code = (UINT)-520;
        *(char **)(ab + lp_off) = (char *)(ab + sz_off);
        {
            std::string sa = pager_w2a((const WCHAR *)(wb + sz_off));
            size_t n = std::min<size_t>(sa.size(), 79);
            if (n) memcpy(ab + sz_off, sa.data(), n);
        }
        memcpy(ab + hi_a, wb + hi_w, asz - hi_a);
        LRESULT res = pSm(parent, 0x004E, wp, (LPARAM)ab);
        (void)tt_poke_copy(wb + hi_w, ab + hi_a, asz - hi_a);
        const char *ret_lp = *(const char **)(ab + lp_off);
        const char *asz_ptr = (const char *)(ab + sz_off);
        WCHAR *wsz_ptr = (WCHAR *)(wb + sz_off);
        if (ret_lp && ((uintptr_t)ret_lp >> 16) == 0) {
            WCHAR z = 0;
            (void)tt_poke_copy(wsz_ptr, &z, sizeof z);
            const WCHAR *wp_out = (const WCHAR *)ret_lp;
            (void)tt_poke_copy(wb + lp_off, &wp_out, sizeof wp_out);
        } else if (alive()) {
            const char *src = (ret_lp && ret_lp != asz_ptr) ? ret_lp : asz_ptr;
            auto wv = pager_a2w(src ? src : "");
            pager_copy_w_trunc(wsz_ptr, 80, wv);
            WCHAR *wp_out = wsz_ptr;
            if (wv.size() > 80) {
                if (WCHAR *rp = ps->set_ret(wv)) wp_out = rp;
            }
            (void)tt_poke_copy(wb + lp_off, &wp_out, sizeof wp_out);
        }
        return res;
    }

    return pSm(parent, 0x004E, wp, (LPARAM)hdr);
}

void pager_recalc(HWND h, pager_state *ps)
{
    typedef BOOL (WINAPI *swp_t)(HWND, HWND, int, int, int, int, UINT);
    typedef BOOL (WINAPI *gcr_t)(HWND, RECT *);
    auto pSwp = (swp_t)U32_FN("SetWindowPos");
    auto pGcr = (gcr_t)U32_FN("GetClientRect");
    if (!pSwp) return;
    pSwp(h, nullptr, 0, 0, 0, 0, 0x0037 /* SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED */);
    if (ps->dead) return;
    if (ps->child && pGcr) {
        RECT r = {};
        pGcr(h, &r);
        int cw = std::max<int>(0, r.right - r.left), ch = std::max<int>(0, r.bottom - r.top);
        pSwp(ps->child, nullptr, -ps->pos, 0, cw, ch, 0);
    }
}
} // namespace

static LRESULT WINAPI pager_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    typedef LRESULT (WINAPI *dwp_t)(HWND, UINT, WPARAM, LPARAM);
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    typedef HWND (WINAPI *gp_t)(HWND);
    typedef LONG_PTR (WINAPI *gwlp_t)(HWND, int);
    static void *s_dwp, *s_sm, *s_gp, *s_gwlp;
    auto pDwp = (dwp_t)tt_cached_builtin(&s_dwp, "user32", "DefWindowProcW");
    auto pSm = (sm_t)tt_cached_builtin(&s_sm, "user32", "SendMessageW");
    auto pGp = (gp_t)tt_cached_builtin(&s_gp, "user32", "GetParent");
    auto pGwlp = (gwlp_t)tt_cached_builtin(&s_gwlp, "user32", "GetWindowLongPtrW");

    tt::CtlRef<pager_state> ref = tt::ctl_pin<pager_state>(h);
    pager_state *ps = ref.get();
    switch (m) {
    case 0x007D /* WM_STYLECHANGED */:
        if (auto pRw = (BOOL (WINAPI *)(HWND, const RECT *, HANDLE, UINT))U32_FN("RedrawWindow")) pRw(h, nullptr, nullptr, 0x0001 | 0x0004 | 0x0400 /* RDW_INVALIDATE | RDW_ERASE | RDW_FRAME */);
        return 0;
    case 0x031A /* WM_THEMECHANGED */:
        if (auto pIr = (BOOL (WINAPI *)(HWND, const RECT *, BOOL))U32_FN("InvalidateRect")) pIr(h, nullptr, TRUE);
        return 0;
    case 0x0014 /* WM_ERASEBKGND */: {
        if (HWND par = pGp ? pGp(h) : nullptr; par && pSm) return pSm(par, 0x0014, wp, lp);
        return 1;
    }
    case 0x0081 /* WM_NCCREATE */: {
        ps = tt::ctl_attach<pager_state>(h);
        if (!ps) return FALSE;
        ref = tt::ctl_pin<pager_state>(h);
        HWND par = pGp ? pGp(h) : nullptr;
        if (par && pSm) {
            LRESULT nf = pSm(par, 0x0055 /* WM_NOTIFYFORMAT */, (WPARAM)h, 3 /* NF_QUERY */);
            if (!ref.alive()) return FALSE;
            ps->parent_unicode = (nf != 1);
        }
        return pDwp ? pDwp(h, m, wp, lp) : TRUE;
    }
    case 0x0082 /* WM_NCDESTROY */: {
        tt::ctl_detach<pager_state>(h);
        return pDwp ? pDwp(h, m, wp, lp) : 0;
    }
    case 0x0083 /* WM_NCCALCSIZE */: {
        if (ps && wp && pGp && pSm) {
            HWND par = pGp(h);
            if (par) {
                tt::GuestScratch<PNMCALCSIZE_> nm;
                if (nm) {
                    tt::UnwindUndo nm_u(nm.heap ? (void *)nm.get() : nullptr, tt_heap_free);
                    nm->hdr.hwndFrom = h;
                    nm->hdr.idFrom = (UINT_PTR)(pGwlp ? pGwlp(h, -12 /* GWLP_ID */) : 0);
                    nm->hdr.code = (UINT)-902; /* PGN_CALCSIZE */
                    DWORD style = pGwlp ? (DWORD)pGwlp(h, -16 /* GWL_STYLE */) : 0;
                    nm->dwFlag = (style & 1u /* PGS_HORZ */) ? 1u /* PGF_CALCWIDTH */ : 2u /* PGF_CALCHEIGHT */;
                    pSm(par, 0x004E, nm->hdr.idFrom, (LPARAM)nm.get());
                }
                if (!ref.alive()) return 0;
            }
        }
        return pDwp ? pDwp(h, m, wp, lp) : 0;
    }
    case 0x0047 /* WM_WINDOWPOSCHANGED */:
        return 0;
    case 0x0055 /* WM_NOTIFYFORMAT */: {
        if (lp == 3 /* NF_QUERY */) return 2 /* NFR_UNICODE */;
        if (lp == 4 /* NF_REQUERY */) {
            HWND par = pGp ? pGp(h) : nullptr;
            LRESULT r = (par && pSm) ? pSm(par, 0x0055, (WPARAM)h, 3 /* NF_QUERY */) : 2;
            if (ref.alive()) ps->parent_unicode = (r != 1);
            return r;
        }
        return 0;
    }
    case 0x004E /* WM_NOTIFY */: {
        HWND par = pGp ? pGp(h) : nullptr;
        if (!ps || !par || !lp || !tt_mem_readable((const void *)lp, sizeof(PNMHDR_))) return 0;
        if (ps->parent_unicode) return pSm ? pSm(par, m, wp, lp) : 0;
        return pager_forward_notify_ansi(h, ps, par, wp, (PNMHDR_ *)lp);
    }
    case 0x1401 /* PGM_SETCHILD */:
        if (ps) { ps->child = (HWND)lp; pager_recalc(h, ps); }
        return 0;
    case 0x1402 /* PGM_RECALCSIZE */:
        if (ps) pager_recalc(h, ps);
        return 0;
    case 0x1403 /* PGM_FORWARDMOUSE */:
        if (ps) ps->forward_mouse = (wp != 0);
        return 0;
    case 0x1404 /* PGM_SETBKCOLOR */: {
        COLORREF o = ps ? ps->bk : 0;
        if (ps) ps->bk = (COLORREF)lp;
        return (LRESULT)o;
    }
    case 0x1405 /* PGM_GETBKCOLOR */: return ps ? (LRESULT)ps->bk : 0;
    case 0x1406 /* PGM_SETBORDER */: {
        int o = ps ? ps->border : 0;
        if (ps) ps->border = (int)lp;
        return o;
    }
    case 0x1407 /* PGM_GETBORDER */: return ps ? ps->border : 0;
    case 0x1408 /* PGM_SETPOS */: {
        if (!ps) return 0;
        int np = std::max(0, (int)lp);
        if (np != ps->pos) { ps->pos = np; pager_recalc(h, ps); }
        return 0;
    }
    case 0x1409 /* PGM_GETPOS */: return ps ? ps->pos : 0;
    case 0x140A /* PGM_SETBUTTONSIZE */: {
        int o = ps ? ps->btn_size : 0;
        if (ps) ps->btn_size = (int)lp;
        return o;
    }
    case 0x140B /* PGM_GETBUTTONSIZE */: return ps ? ps->btn_size : 0;
    case 0x140C /* PGM_GETBUTTONSTATE */: return 0;
    default: break;
    }
    return pDwp ? pDwp(h, m, wp, lp) : 0;
}
TT_IMAGE_PROCS("comctl32", wndproc_pager, (void *)pager_proc)
static WNDPROC_ tt_pager_proc(void) { return pager_proc; }

/* ---- ReBarWindow32 minimal implementation ---- */
namespace {
struct REBARBANDINFO_RAW_ {
    UINT cbSize, fMask, fStyle;
    COLORREF clrFore, clrBack;
    void *lpText;
    UINT cch;
    int iImage;
    HWND hwndChild;
    UINT cxMinChild, cyMinChild, cx;
    HANDLE hbmBack;
    UINT wID, cyChild, cyMaxChild, cyIntegral, cxIdeal;
    LPARAM lParam;
    UINT cxHeader;
    RECT rcChevronLocation;
    UINT uChevronState;
};
static_assert(offsetof(REBARBANDINFO_RAW_, wID) + sizeof(UINT) == (sizeof(void *) == 8 ? 76u : 56u));
static_assert(offsetof(REBARBANDINFO_RAW_, cxHeader) + sizeof(UINT) == (sizeof(void *) == 8 ? 108u : 80u));
static_assert(sizeof(REBARBANDINFO_RAW_) == (sizeof(void *) == 8 ? 128u : 100u));

struct COLORSCHEME_RB_ { DWORD dwSize; COLORREF clrBtnHighlight, clrBtnShadow; };

struct REBARINFO_RAW_ { UINT cbSize, fMask; HANDLE himl; };
struct NMHDR_RB_ { HWND hwndFrom; UINT_PTR idFrom; UINT code; };
struct NMREBARCHEVRON_RAW_ { NMHDR_RB_ hdr; UINT uBand, wID; LPARAM lParam; RECT rc; LPARAM lParamNM; };
static_assert(offsetof(NMREBARCHEVRON_RAW_, uBand) == (sizeof(void *) == 8 ? 24u : 12u));
struct WINDOWPOS_RB_ { HWND hwnd, hwndInsertAfter; int x, y, cx, cy; UINT flags; };

struct rebar_band {
    UINT fStyle = 0;
    COLORREF clrFore = 0, clrBack = 0;
    std::u16string text;
    int iImage = -1;
    HWND hwndChild = nullptr;
    UINT cxMinChild = 0, cyMinChild = 0, cx = 0;
    HANDLE hbmBack = nullptr;
    UINT wID = 0, cyChild = 0, cyMaxChild = 0x7fffffffu, cyIntegral = 0, cxIdeal = 0;
    LPARAM lParam = 0;
    UINT cxHeader = 0;
    RECT rc = {};
    RECT rcChevron = {};
    int row = 0;
    int eff_w = 0;
    bool maximized_ideal = false;
};

struct rebar_state : tt::ctl_base {
    HWND notify_hwnd = nullptr;
    COLORREF clrText = 0xffffffffu /* CLR_NONE */;
    COLORREF clrBk = 0xffffffffu /* CLR_NONE */;
    COLORREF clrBtnHighlight = 0xff000000u /* CLR_DEFAULT */;
    COLORREF clrBtnShadow = 0xff000000u /* CLR_DEFAULT */;
    HANDLE font = nullptr;
    HANDLE himl = nullptr;
    int img_w = 0, img_h = 0;
    int version = 0;
    bool v6 = false;
    bool in_layout = false;
    bool has_sized = false;
    int bar_height = 0;
    int bar_extent = 0;
    int last_notified_h = -1;
    std::vector<UINT> row_heights;
    std::vector<rebar_band> bands;
};

static constexpr UINT kRbBandMinSize = (UINT)(offsetof(REBARBANDINFO_RAW_, fMask) + sizeof(UINT));
static constexpr UINT kRbBandV3Size = (UINT)(offsetof(REBARBANDINFO_RAW_, wID) + sizeof(UINT));
static constexpr UINT kRbBandV6Size = (UINT)(offsetof(REBARBANDINFO_RAW_, cxHeader) + sizeof(UINT));
static constexpr UINT kRbFixedHeaderStyle = 0x40000000u;

/* Win11 26100 accepts small cbSize (e.g. 12 with fMask=0) when every field requested by fMask fits;
 * structs >= kRbBandV3Size keep accepting V6 mask bits with V6 fields gated on cb >= kRbBandV6Size. */
static bool rebar_cb_fits_mask(UINT cb, UINT mask)
{
    if (cb >= kRbBandV3Size) return true;
    UINT need = kRbBandMinSize;
    auto req = [&](UINT bit, UINT end) { if ((mask & bit) && end > need) need = end; };
    req(0x0001u, (UINT)(offsetof(REBARBANDINFO_RAW_, fStyle) + sizeof(UINT)));
    req(0x0002u, (UINT)(offsetof(REBARBANDINFO_RAW_, clrBack) + sizeof(COLORREF)));
    req(0x0004u, (UINT)(offsetof(REBARBANDINFO_RAW_, cch) + sizeof(UINT)));
    req(0x0008u, (UINT)(offsetof(REBARBANDINFO_RAW_, iImage) + sizeof(int)));
    req(0x0010u, (UINT)(offsetof(REBARBANDINFO_RAW_, hwndChild) + sizeof(HWND)));
    req(0x0020u, (UINT)(offsetof(REBARBANDINFO_RAW_, cyMinChild) + sizeof(UINT)));
    req(0x0040u, (UINT)(offsetof(REBARBANDINFO_RAW_, cx) + sizeof(UINT)));
    req(0x0080u, (UINT)(offsetof(REBARBANDINFO_RAW_, hbmBack) + sizeof(HANDLE)));
    req(0x0100u, kRbBandV3Size);
    req(0x0200u, (UINT)(offsetof(REBARBANDINFO_RAW_, cxIdeal) + sizeof(UINT)));
    req(0x0400u, (UINT)(offsetof(REBARBANDINFO_RAW_, lParam) + sizeof(LPARAM)));
    req(0x0800u, kRbBandV6Size);
    req(0x1000u, (UINT)(offsetof(REBARBANDINFO_RAW_, rcChevronLocation) + sizeof(RECT)));
    req(0x2000u, (UINT)(offsetof(REBARBANDINFO_RAW_, uChevronState) + sizeof(UINT)));
    return cb >= need;
}

static HWND rebar_notify_target(HWND h, rebar_state *rs, HWND (WINAPI *pGp)(HWND))
{
    if (rs && rs->notify_hwnd) return rs->notify_hwnd;
    return pGp ? pGp(h) : nullptr;
}

static UINT rebar_measure_text(HWND h, rebar_state *rs, const std::u16string &s)
{
    (void)h;
    if (s.empty()) return 0;
    typedef HANDLE (WINAPI *ccdc_t)(HANDLE);
    typedef BOOL (WINAPI *ddc_t)(HANDLE);
    typedef HANDLE (WINAPI *so_t)(HANDLE, HANDLE);
    typedef HANDLE (WINAPI *gso_t)(int);
    struct SIZE_RB_ { LONG cx, cy; };
    typedef BOOL (WINAPI *gtep_t)(HANDLE, const WCHAR *, int, SIZE_RB_ *);
    auto pCcdc = (ccdc_t)TT_CACHED_FN("gdi32", "CreateCompatibleDC");
    auto pDdc = (ddc_t)TT_CACHED_FN("gdi32", "DeleteDC");
    auto pSo = (so_t)TT_CACHED_FN("gdi32", "SelectObject");
    auto pGso = (gso_t)TT_CACHED_FN("gdi32", "GetStockObject");
    auto pGtep = (gtep_t)TT_CACHED_FN("gdi32", "GetTextExtentPoint32W");
    if (!pCcdc || !pDdc || !pGtep) return (UINT)(s.size() * 8);
    HANDLE dc = pCcdc(nullptr);
    if (!dc) return (UINT)(s.size() * 8);
    HANDLE f = rs->font ? rs->font : (pGso ? pGso(13 /* SYSTEM_FONT */) : nullptr);
    HANDLE old = (f && pSo) ? pSo(dc, f) : nullptr;
    SIZE_RB_ sz = {};
    pGtep(dc, (const WCHAR *)s.c_str(), (int)s.size(), &sz);
    if (old && pSo) pSo(dc, old);
    pDdc(dc);
    return sz.cx > 0 ? (UINT)sz.cx : 0;
}

static UINT rebar_calc_header(HWND h, rebar_state *rs, const rebar_band &b)
{
    if (b.fStyle & kRbFixedHeaderStyle) return b.cxHeader;
    bool gripper = (rs->bands.size() > 1 || (b.fStyle & 0x0080u /* RBBS_GRIPPERALWAYS */)) &&
                   !(b.fStyle & 0x0100u /* RBBS_NOGRIPPER */);
    if (b.text.empty()) return gripper ? 9u : 0u;
    /* Win11 comctl32 includes pre/post text padding (+4 after text, +5 extra for gripper). */
    return (gripper ? 13u : 8u) + rebar_measure_text(h, rs, b.text);
}

static int rebar_font_height(HWND h, rebar_state *rs)
{
    typedef HANDLE (WINAPI *gdc_t)(HWND);
    typedef int (WINAPI *rdc_t)(HWND, HANDLE);
    typedef HANDLE (WINAPI *so_t)(HANDLE, HANDLE);
    typedef HANDLE (WINAPI *gso_t)(int);
    struct TM_RB_ { LONG tmHeight; BYTE pad[56]; };
    typedef BOOL (WINAPI *gtm_t)(HANDLE, TM_RB_ *);
    auto pGdc = (gdc_t)U32_FN("GetDC");
    auto pRdc = (rdc_t)U32_FN("ReleaseDC");
    auto pSo = (so_t)TT_CACHED_FN("gdi32", "SelectObject");
    auto pGso = (gso_t)TT_CACHED_FN("gdi32", "GetStockObject");
    auto pGtm = (gtm_t)TT_CACHED_FN("gdi32", "GetTextMetricsW");
    if (!pGdc || !pRdc || !pGtm) return 16;
    HANDLE dc = pGdc(h);
    if (!dc) return 16;
    HANDLE f = rs->font ? rs->font : (pGso ? pGso(13 /* SYSTEM_FONT */) : nullptr);
    HANDLE old = (f && pSo) ? pSo(dc, f) : nullptr;
    TM_RB_ tm = {};
    pGtm(dc, &tm);
    if (old && pSo) pSo(dc, old);
    pRdc(h, dc);
    return tm.tmHeight > 0 ? (int)tm.tmHeight : 16;
}

static UINT rebar_band_overhead(HWND h, rebar_state *rs, const rebar_band &b)
{
    bool gripper = (rs->bands.size() > 1 || (b.fStyle & 0x0080u /* RBBS_GRIPPERALWAYS */)) &&
                   !(b.fStyle & 0x0100u /* RBBS_NOGRIPPER */);
    UINT hdr = 0;
    if (b.fStyle & kRbFixedHeaderStyle) {
        hdr = b.cxHeader;
    } else {
        if (gripper) hdr += 9u;
        if (rs->himl && b.iImage != -1 && rs->img_w > 0) hdr += (UINT)rs->img_w + 4u;
        if (!b.text.empty()) hdr += rebar_measure_text(h, rs, b.text) + 4u;
    }
    return hdr + 4u; /* REBAR_POST_CHILD = 4 */
}

static UINT rebar_band_min_w(HWND h, rebar_state *rs, const rebar_band &b)
{
    return b.cxMinChild + rebar_band_overhead(h, rs, b);
}

static UINT rebar_band_height(HWND h, rebar_state *rs, rebar_band &b, int font_h)
{
    UINT cy = 4;
    if (b.fStyle & 0x0040u /* RBBS_VARIABLEHEIGHT */) {
        cy = b.cyChild;
        if (cy < b.cyMinChild) cy = b.cyMinChild;
        if (b.cyMaxChild > 0 && cy > b.cyMaxChild) cy = b.cyMaxChild;
        if (b.cyIntegral > 0) cy = b.cyMinChild + ((cy - b.cyMinChild) / b.cyIntegral) * b.cyIntegral;
        b.cyChild = cy;
    } else if (b.hwndChild) {
        cy = b.cyMinChild;
    } else {
        cy = 4;
    }
    if (b.hwndChild && (b.fStyle & 0x0004u /* RBBS_CHILDEDGE */)) cy += 4;
    if (!b.text.empty() && (UINT)(font_h + 4) > cy) cy = (UINT)(font_h + 4);
    if (rs->himl && b.iImage != -1 && rs->img_h > 0 && (UINT)(rs->img_h + 4) > cy) cy = (UINT)(rs->img_h + 4);
    if (b.hwndChild && cy < 4) cy = 4;
    return cy;
}

static void rebar_sync_window_size(HWND h, rebar_state *rs, DWORD style, int total_h, bool notify_hc)
{
    typedef HWND (WINAPI *gp_t)(HWND);
    typedef BOOL (WINAPI *gcr_t)(HWND, RECT *);
    typedef BOOL (WINAPI *gwr_t)(HWND, RECT *);
    typedef BOOL (WINAPI *swp_t)(HWND, HWND, int, int, int, int, UINT);
    typedef BOOL (WINAPI *mwp_t)(HWND, HWND, POINT *, UINT);
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    typedef LONG_PTR (WINAPI *gwlp_t)(HWND, int);
    auto pGp = (gp_t)U32_FN("GetParent");
    auto pGcr = (gcr_t)U32_FN("GetClientRect");
    auto pGwr = (gwr_t)U32_FN("GetWindowRect");
    auto pSwp = (swp_t)U32_FN("SetWindowPos");
    auto pMwp = (mwp_t)U32_FN("MapWindowPoints");
    auto pSm = (sm_t)U32_FN("SendMessageW");
    auto pGwlp = (gwlp_t)U32_FN("GetWindowLongPtrW");
    if (!pGp || !pGcr || !pGwr || !pSwp) return;

    bool vert = (style & 0x0080u /* CCS_VERT */) != 0;
    bool noresize = (style & 0x0004u /* CCS_NORESIZE */) != 0;
    bool nopa = (style & 0x0008u /* CCS_NOPARENTALIGN */) != 0;
    bool nomovey = ((style & 0x0003u) == 0x0002u); /* CCS_NOMOVEY (not CCS_BOTTOM=3!) */
    bool nodiv = (style & 0x0040u /* CCS_NODIVIDER */) != 0;
    bool border = (style & 0x00800000u /* WS_BORDER */) != 0;
    bool bottom_or_right = ((style & 0x0003u) == 0x0003u); /* CCS_BOTTOM or CCS_RIGHT */
    int div = (nodiv || border) ? 0 : 2;
    int bw = border ? 2 : 0;

    HWND par = pGp(h);
    RECT pr = {}, wr = {};
    if (par) pGcr(par, &pr);
    pGwr(h, &wr);
    if (par && pMwp) pMwp(nullptr, par, (POINT *)&wr, 2);

    int x = wr.left, y = wr.top, w = wr.right - wr.left, ch = wr.bottom - wr.top;
    if (!noresize) {
        if (!vert) {
            if (!nopa) {
                x = border ? -bw : 0;
                w = (pr.right - pr.left) + (border ? 2 * bw : 0);
            }
            ch = total_h + (border ? 2 * bw : 0);
            if (!nopa && !nomovey) {
                if (bottom_or_right) y = (pr.bottom - pr.top) - ch + (border ? bw : 0);
                else y = div;
            }
        } else {
            if (!nopa) {
                y = border ? -bw : 0;
                ch = (pr.bottom - pr.top) + (border ? 2 * bw : 0);
            }
            w = total_h + (border ? 2 * bw : 0);
            if (!nopa && !nomovey) {
                if (bottom_or_right) x = (pr.right - pr.left) - w + (border ? bw : 0);
                else x = div;
            }
        }
    }

    int prev_h = rs->last_notified_h;
    rs->bar_height = total_h;
    if (!noresize) {
        rs->in_layout = true;
        pSwp(h, nullptr, x, y, w, ch, 0x0014u /* SWP_NOZORDER | SWP_NOACTIVATE */);
        rs->in_layout = false;
        if (rs->dead) return;
    }
    HWND npar = rebar_notify_target(h, rs, pGp);
    if (notify_hc && prev_h >= 0 && prev_h != total_h && npar && pSm) {
        NMHDR_RB_ nm = { h, pGwlp ? (UINT_PTR)pGwlp(h, -12 /* GWLP_ID */) : 0, (UINT)-831 /* RBN_HEIGHTCHANGE */ };
        pSm(npar, 0x004E /* WM_NOTIFY */, nm.idFrom, (LPARAM)&nm);
        if (rs->dead) return;
    }
    rs->last_notified_h = total_h;
}

static void rebar_layout(HWND h, rebar_state *rs, bool update_size, bool notify_hc)
{
    if (!rs || rs->in_layout) return;
    typedef LONG_PTR (WINAPI *gwlp_t)(HWND, int);
    typedef BOOL (WINAPI *gcr_t)(HWND, RECT *);
    typedef HWND (WINAPI *gp_t)(HWND);
    auto pGwlp = (gwlp_t)U32_FN("GetWindowLongPtrW");
    auto pGcr = (gcr_t)U32_FN("GetClientRect");
    auto pGp = (gp_t)U32_FN("GetParent");
    DWORD style = pGwlp ? (DWORD)pGwlp(h, -16 /* GWL_STYLE */) : 0;
    bool vert = (style & 0x0080u /* CCS_VERT */) != 0;
    bool noresize = (style & 0x0004u /* CCS_NORESIZE */) != 0;
    bool nopa = (style & 0x0008u /* CCS_NOPARENTALIGN */) != 0;
    UINT sep = (style & 0x0400u /* RBS_BANDBORDERS */) ? 2u : 0u;

    RECT cr = {}, pr = {};
    if (pGcr) pGcr(h, &cr);
    if (HWND par = pGp ? pGp(h) : nullptr; par && pGcr) pGcr(par, &pr);
    int extent = vert ? (int)(cr.bottom - cr.top) : (int)(cr.right - cr.left);
    if (!noresize && !nopa) {
        int pe = vert ? (int)(pr.bottom - pr.top) : (int)(pr.right - pr.left);
        if (pe > 0) extent = pe;
    }
    rs->bar_extent = extent;

    int font_h = rebar_font_height(h, rs);
    rs->row_heights.clear();

    /* Collect visible band indices */
    std::vector<size_t> vis;
    vis.reserve(rs->bands.size());
    for (size_t i = 0; i < rs->bands.size(); i++)
        if (!(rs->bands[i].fStyle & 0x0008u /* RBBS_HIDDEN */)) vis.push_back(i);

    /* Partition visible bands into rows */
    std::vector<std::vector<size_t>> rows;
    int cur_min_sum = 0;
    for (size_t idx : vis) {
        auto &b = rs->bands[idx];
        int mw = (int)rebar_band_min_w(h, rs, b);
        bool force_break = (b.fStyle & 0x0001u /* RBBS_BREAK */) != 0;
        if (rows.empty() || force_break || (cur_min_sum + (int)sep + mw > extent)) {
            rows.push_back({ idx });
            cur_min_sum = mw;
        } else {
            rows.back().push_back(idx);
            cur_min_sum += (int)sep + mw;
        }
    }

    int y = 0;
    bool var_h = (style & 0x0200u /* RBS_VARHEIGHT */) != 0;
    UINT max_row_h = 0;
    std::vector<UINT> raw_row_h(rows.size(), 0);
    for (size_t r = 0; r < rows.size(); r++) {
        UINT rh = 0;
        for (size_t idx : rows[r]) {
            UINT bh = rebar_band_height(h, rs, rs->bands[idx], font_h);
            if (bh > rh) rh = bh;
        }
        raw_row_h[r] = rh;
        if (rh > max_row_h) max_row_h = rh;
    }

    for (size_t r = 0; r < rows.size(); r++) {
        UINT rh = var_h ? raw_row_h[r] : max_row_h;
        rs->row_heights.push_back(rh);
        auto &rb = rows[r];
        size_t k = rb.size();
        std::vector<int> mw(k), w(k);
        int sum_w = (int)((k > 0 ? k - 1 : 0) * sep);
        for (size_t j = 0; j < k; j++) {
            auto &b = rs->bands[rb[j]];
            b.row = (int)r;
            mw[j] = (int)rebar_band_min_w(h, rs, b);
            w[j] = std::max((int)b.cx, mw[j]);
            sum_w += w[j];
        }
        if (extent > 0 && sum_w > extent) {
            int excess = sum_w - extent;
            for (int j = (int)k - 1; j >= 0 && excess > 0; j--) {
                int cut = std::min(excess, w[j] - mw[j]);
                w[j] -= cut;
                excess -= cut;
            }
        } else if (extent > 0 && sum_w < extent && k > 0) {
            if (r == 0 && k >= 2 && rs->bands[rb[k - 1]].cx > 0 && (int)rs->bands[rb[k - 1]].cx == w[k - 1] && w[k - 1] < w[k - 2])
                w[k - 2] += (extent - sum_w);
            else
                w[k - 1] += (extent - sum_w);
        }
        int x = 0;
        for (size_t j = 0; j < k; j++) {
            auto &b = rs->bands[rb[j]];
            b.eff_w = w[j];
            b.rc = { x, y, x + w[j], y + (int)rh };
            /* Chevron check: RBBS_USECHEVRON (0x0200) when band narrower than header + cxIdeal + 4 */
            UINT need = rebar_band_overhead(h, rs, b) + b.cxIdeal;
            if ((b.fStyle & 0x0200u /* RBBS_USECHEVRON */) && b.cxIdeal > 0 && w[j] < (int)need)
                b.rcChevron = { b.rc.right - 12, b.rc.top, b.rc.right, b.rc.bottom };
            else
                b.rcChevron = {};
            x += w[j] + (int)sep;
        }
        y += (int)rh + (r + 1 < rows.size() ? (int)sep : 0);
    }

    int total_h = rows.empty() ? (rs->has_sized && rs->bar_height > 0 ? rs->bar_height : 0) : y;
    if (update_size) rebar_sync_window_size(h, rs, style, total_h, notify_hc);
    else { rs->bar_height = total_h; if (rs->last_notified_h < 0) rs->last_notified_h = total_h; }
}

static void rebar_max_min_band(HWND h, rebar_state *rs, size_t idx, bool maximize, bool fIdeal)
{
    if (!rs || idx >= rs->bands.size() || (rs->bands[idx].fStyle & 0x0008u)) return;
    int target_row = rs->bands[idx].row;
    std::vector<size_t> row_bands;
    for (size_t i = 0; i < rs->bands.size(); i++)
        if (!(rs->bands[i].fStyle & 0x0008u) && rs->bands[i].row == target_row) row_bands.push_back(i);
    if (row_bands.size() <= 1) return;

    size_t pos = 0;
    for (size_t j = 0; j < row_bands.size(); j++) if (row_bands[j] == idx) { pos = j; break; }

    typedef LONG_PTR (WINAPI *gwlp_t)(HWND, int);
    auto pGwlp = (gwlp_t)U32_FN("GetWindowLongPtrW");
    DWORD style = pGwlp ? (DWORD)pGwlp(h, -16) : 0;
    int sep = (style & 0x0400u) ? 2 : 0;
    int avail = rs->bar_extent - (int)(row_bands.size() - 1) * sep;
    int sum_other_min = 0;
    for (size_t j = 0; j < row_bands.size(); j++)
        if (j != pos) sum_other_min += (int)rebar_band_min_w(h, rs, rs->bands[row_bands[j]]);
    int max_w = std::max((int)rebar_band_min_w(h, rs, rs->bands[idx]), avail - sum_other_min);

    if (maximize) {
        int ideal_w = (int)(rebar_band_overhead(h, rs, rs->bands[idx]) + rs->bands[idx].cxIdeal);
        int cur_w = rs->bands[idx].eff_w;
        int want = (fIdeal && rs->bands[idx].cxIdeal > 0 && cur_w < ideal_w) ? std::min(max_w, ideal_w) : max_w;
        int delta = want - cur_w;
        if (delta > 0) {
            rs->bands[idx].cx = (UINT)want;
            /* Steal from bands to the right first, then to the left */
            for (size_t j = pos + 1; j < row_bands.size() && delta > 0; j++) {
                auto &ob = rs->bands[row_bands[j]];
                int mw = (int)rebar_band_min_w(h, rs, ob);
                int cut = std::min(delta, ob.eff_w - mw);
                ob.cx = (UINT)(ob.eff_w - cut);
                delta -= cut;
            }
            for (int j = (int)pos - 1; j >= 0 && delta > 0; j--) {
                auto &ob = rs->bands[row_bands[(size_t)j]];
                int mw = (int)rebar_band_min_w(h, rs, ob);
                int cut = std::min(delta, ob.eff_w - mw);
                ob.cx = (UINT)(ob.eff_w - cut);
                delta -= cut;
            }
        }
    } else {
        /* Minimize: only effective if not the first band on the row */
        if (pos == 0) return;
        int mw = (int)rebar_band_min_w(h, rs, rs->bands[idx]);
        int freed = rs->bands[idx].eff_w - mw;
        if (freed > 0) {
            rs->bands[idx].cx = (UINT)mw;
            auto &prev = rs->bands[row_bands[pos - 1]];
            prev.cx = (UINT)(prev.eff_w + freed);
        }
    }
    rebar_layout(h, rs, false, false);
}

static void rebar_apply_band(rebar_band &b, const REBARBANDINFO_RAW_ *bi, bool unicode)
{
    UINT mask = bi->fMask;
    bool was_var = (b.fStyle & 0x0040u /* RBBS_VARIABLEHEIGHT */) != 0;
    if (mask & 0x0001u /* RBBIM_STYLE */) b.fStyle = bi->fStyle;
    if (mask & 0x0002u /* RBBIM_COLORS */) { b.clrFore = bi->clrFore; b.clrBack = bi->clrBack; }
    if (mask & 0x0004u /* RBBIM_TEXT */) {
        b.text.clear();
        if (bi->lpText) {
            if (unicode) {
                const WCHAR *ws = (const WCHAR *)bi->lpText;
                size_t n = 0;
                while (n < 4096 && tt_mem_readable(ws + n, sizeof(WCHAR)) && ws[n]) n++;
                b.text.assign((const char16_t *)ws, n);
            } else {
                const char *as = (const char *)bi->lpText;
                size_t n = 0;
                while (n < 4096 && tt_mem_readable(as + n, 1) && as[n]) n++;
                auto wv = pager_a2w(std::string(as, n).c_str());
                size_t wn = wv.size();
                while (wn > 0 && wv[wn - 1] == 0) wn--;
                b.text.assign((const char16_t *)wv.data(), wn);
            }
        }
    }
    if (mask & 0x0008u /* RBBIM_IMAGE */) b.iImage = bi->iImage;
    if (mask & 0x0010u /* RBBIM_CHILD */) b.hwndChild = bi->hwndChild;
    if (mask & 0x0020u /* RBBIM_CHILDSIZE */) {
        b.cxMinChild = bi->cxMinChild;
        b.cyMinChild = bi->cyMinChild;
        if (bi->cbSize >= kRbBandV6Size && (b.fStyle & 0x0040u)) {
            b.cyChild = bi->cyChild;
            b.cyMaxChild = bi->cyMaxChild;
            b.cyIntegral = bi->cyIntegral;
        }
    }
    if (!was_var && (b.fStyle & 0x0040u) && !(mask & 0x0020u)) {
        b.cyChild = b.cyMinChild;
        b.cyMaxChild = 0x7fffffffu;
        b.cyIntegral = 0;
    }
    if (mask & 0x0040u /* RBBIM_SIZE */) b.cx = bi->cx;
    if (mask & 0x0080u /* RBBIM_BACKGROUND */) b.hbmBack = bi->hbmBack;
    if (mask & 0x0100u /* RBBIM_ID */) b.wID = bi->wID;
    if (bi->cbSize >= kRbBandV6Size) {
        if (mask & 0x0200u /* RBBIM_IDEALSIZE */) b.cxIdeal = bi->cxIdeal;
        if (mask & 0x0400u /* RBBIM_LPARAM */) b.lParam = bi->lParam;
        if (mask & 0x0800u /* RBBIM_HEADERSIZE */) {
            b.cxHeader = bi->cxHeader;
            b.fStyle |= kRbFixedHeaderStyle;
        }
    }
}
} // namespace

static LRESULT WINAPI rebar_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    typedef LRESULT (WINAPI *dwp_t)(HWND, UINT, WPARAM, LPARAM);
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    typedef HWND (WINAPI *gp_t)(HWND);
    typedef LONG_PTR (WINAPI *gwlp_t)(HWND, int);
    typedef DWORD (WINAPI *gsc_t)(int);
    typedef BOOL (WINAPI *sw_t)(HWND, int);
    static void *s_dwp, *s_sm, *s_gp, *s_gwlp, *s_gsc, *s_sw;
    auto pDwp = (dwp_t)tt_cached_builtin(&s_dwp, "user32", "DefWindowProcW");
    auto pSm = (sm_t)tt_cached_builtin(&s_sm, "user32", "SendMessageW");
    auto pGp = (gp_t)tt_cached_builtin(&s_gp, "user32", "GetParent");
    auto pGwlp = (gwlp_t)tt_cached_builtin(&s_gwlp, "user32", "GetWindowLongPtrW");
    auto pGsc = (gsc_t)tt_cached_builtin(&s_gsc, "user32", "GetSysColor");
    auto pSw = (sw_t)tt_cached_builtin(&s_sw, "user32", "ShowWindow");

    tt::CtlRef<rebar_state> rr = tt::ctl_pin<rebar_state>(h);
    rebar_state *rs = rr.get();
    switch (m) {
    case 0x0081 /* WM_NCCREATE */: {
        rs = tt::ctl_attach<rebar_state>(h);
        if (!rs) return FALSE;
        rr = tt::CtlRef<rebar_state>(rs);
        rs->v6 = comctl_v6_active();
        return pDwp ? pDwp(h, m, wp, lp) : TRUE;
    }
    case 0x0001 /* WM_CREATE */: {
        LRESULT r = pDwp ? pDwp(h, m, wp, lp) : 0;
        if (rs && !rs->dead) {
            rebar_layout(h, rs, true, false);
            if (!rs->dead) rs->has_sized = true;
        }
        return r;
    }
    case 0x0005 /* WM_SIZE */:
        if (rs && !rs->in_layout) rebar_layout(h, rs, true, true);
        return 0;
    case 0x007D /* WM_STYLECHANGED */: {
        if (rs && wp == (WPARAM)-16) {
            DWORD ss[2] = {};
            if (lp && tt_mem_readable((const void *)lp, sizeof ss)) memcpy(ss, (const void *)lp, sizeof ss);
            if ((ss[0] ^ ss[1]) & 0x0080u /* CCS_VERT */) rebar_layout(h, rs, true, false);
        }
        return 0;
    }
    case 0x0046 /* WM_WINDOWPOSCHANGING */: {
        auto *wp_s = (WINDOWPOS_RB_ *)lp;
        if (rs && !rs->in_layout && wp_s && tt_mem_writable(wp_s, sizeof(*wp_s))) {
            DWORD style = pGwlp ? (DWORD)pGwlp(h, -16) : 0;
            bool vert = (style & 0x0080u) != 0;
            bool noresize = (style & 0x0004u) != 0;
            bool nopa = (style & 0x0008u) != 0;
            bool nomovey = ((style & 0x0003u) == 0x0002u);
            bool nodiv = (style & 0x0040u) != 0;
            bool border = (style & 0x00800000u) != 0;
            bool bottom_or_right = ((style & 0x0003u) == 0x0003u);
            int div = (nodiv || border) ? 0 : 2;
            int bw = border ? 2 : 0;
            if (!noresize) {
                RECT pr = {};
                if (HWND par = pGp ? pGp(h) : nullptr) {
                    if (auto pGcr = (BOOL (WINAPI *)(HWND, RECT *))U32_FN("GetClientRect")) pGcr(par, &pr);
                }
                if (!(wp_s->flags & 1u /* SWP_NOSIZE */)) {
                    if (!vert) {
                        wp_s->cy = rs->bar_height + (border ? 2 * bw : 0);
                        if (!nopa) wp_s->cx = (pr.right - pr.left) + (border ? 2 * bw : 0);
                    } else {
                        wp_s->cx = rs->bar_height + (border ? 2 * bw : 0);
                        if (!nopa) wp_s->cy = (pr.bottom - pr.top) + (border ? 2 * bw : 0);
                    }
                }
                if (!nopa && !(wp_s->flags & 2u /* SWP_NOMOVE */)) {
                    if (!vert) {
                        wp_s->x = border ? -bw : 0;
                        if (!nomovey) wp_s->y = bottom_or_right ? ((pr.bottom - pr.top) - (rs->bar_height + (border ? bw : 0))) : div;
                    } else {
                        wp_s->y = border ? -bw : 0;
                        if (!nomovey) wp_s->x = bottom_or_right ? ((pr.right - pr.left) - (rs->bar_height + (border ? bw : 0))) : div;
                    }
                }
            }
        }
        return pDwp ? pDwp(h, m, wp, lp) : 0;
    }
    case 0x0082 /* WM_NCDESTROY */:
        tt::ctl_detach<rebar_state>(h);
        return pDwp ? pDwp(h, m, wp, lp) : 0;
    case 0x0030 /* WM_SETFONT */:
        if (rs) rs->font = (HANDLE)wp;
        return 0;
    case 0x0031 /* WM_GETFONT */:
        return rs ? (LRESULT)rs->font : 0;
    case 0x002C /* WM_MEASUREITEM */: {
        HWND par = pGp ? pGp(h) : nullptr;
        return (par && pSm) ? pSm(par, m, wp, lp) : 0;
    }
    case 0x0401 /* RB_INSERTBANDA */:
    case 0x040A /* RB_INSERTBANDW */: {
        auto *bi = (const REBARBANDINFO_RAW_ *)lp;
        NTSTATUS pst = 0;
        UINT cb = 0;
        if (!rs || !bi || !tt_probe_read_val(&bi->cbSize, &cb, &pst) || cb < kRbBandMinSize ||
            cb > sizeof(REBARBANDINFO_RAW_) || !tt_probe_read_range(bi, cb, &pst))
            return FALSE;
        REBARBANDINFO_RAW_ snap = {};
        memcpy(&snap, bi, cb);
        snap.cbSize = cb;
        if (!rebar_cb_fits_mask(cb, snap.fMask)) return FALSE;
        rebar_band b;
        b.clrFore = 0;
        b.clrBack = pGsc ? pGsc(15 /* COLOR_3DFACE */) : 0x00f0f0f0u;
        rebar_apply_band(b, &snap, m == 0x040A);
        size_t idx = ((int)wp < 0 || (size_t)wp >= rs->bands.size()) ? rs->bands.size() : (size_t)wp;
        rs->bands.insert(rs->bands.begin() + (ptrdiff_t)idx, std::move(b));
        rebar_layout(h, rs, true, true);
        return TRUE;
    }
    case 0x0402 /* RB_DELETEBAND */:
        if (!rs || (size_t)wp >= rs->bands.size()) return FALSE;
        rs->bands.erase(rs->bands.begin() + (ptrdiff_t)wp);
        rebar_layout(h, rs, true, true);
        return TRUE;
    case 0x0403 /* RB_GETBARINFO */: {
        auto *ri = (REBARINFO_RAW_ *)lp;
        NTSTATUS pst = 0;
        REBARINFO_RAW_ snap = {};
        if (!rs || !ri || !tt_probe_read_val(ri, &snap, &pst) || snap.cbSize != sizeof(snap) ||
            !tt_probe_write_range(ri, sizeof(snap), &pst))
            return FALSE;
        if (snap.fMask & 0x0001u /* RBIM_IMAGELIST */) snap.himl = rs->himl;
        memcpy(ri, &snap, sizeof(snap));
        return TRUE;
    }
    case 0x0404 /* RB_SETBARINFO */: {
        auto *ri = (const REBARINFO_RAW_ *)lp;
        NTSTATUS pst = 0;
        REBARINFO_RAW_ snap = {};
        if (!rs || !ri || !tt_probe_read_val(ri, &snap, &pst) || snap.cbSize != sizeof(snap)) return FALSE;
        if (snap.fMask & 0x0001u /* RBIM_IMAGELIST */) {
            rs->himl = snap.himl;
            rs->img_w = rs->img_h = 0;
            if (rs->himl) {
                typedef BOOL (WINAPI *gis_t)(HANDLE, int *, int *);
                if (auto pGis = (gis_t)TT_CACHED_FN("comctl32", "ImageList_GetIconSize"))
                    pGis(rs->himl, &rs->img_w, &rs->img_h);
            }
            rebar_layout(h, rs, true, true);
        }
        return TRUE;
    }
    case 0x0406 /* RB_SETBANDINFOA */:
    case 0x040B /* RB_SETBANDINFOW */: {
        auto *bi = (const REBARBANDINFO_RAW_ *)lp;
        NTSTATUS pst = 0;
        UINT cb = 0;
        if (!rs || (size_t)wp >= rs->bands.size() || !bi || !tt_probe_read_val(&bi->cbSize, &cb, &pst) ||
            cb < kRbBandMinSize || cb > sizeof(REBARBANDINFO_RAW_) || !tt_probe_read_range(bi, cb, &pst))
            return FALSE;
        REBARBANDINFO_RAW_ snap = {};
        memcpy(&snap, bi, cb);
        snap.cbSize = cb;
        if (!rebar_cb_fits_mask(cb, snap.fMask)) return FALSE;
        rebar_apply_band(rs->bands[(size_t)wp], &snap, m == 0x040B);
        rebar_layout(h, rs, true, true);
        return TRUE;
    }
    case 0x0409 /* RB_GETRECT */: {
        RECT *rc = (RECT *)lp;
        if (!rs || (size_t)wp >= rs->bands.size() || !rc || !tt_mem_writable(rc, sizeof(*rc))) return FALSE;
        *rc = rs->bands[(size_t)wp].rc;
        return TRUE;
    }
    case 0x040E /* RB_GETROWHEIGHT */:
        if (!rs || (size_t)wp >= rs->row_heights.size()) return 0;
        return (LRESULT)rs->row_heights[(size_t)wp];
    case 0x041B /* RB_GETBARHEIGHT */:
        return rs ? (LRESULT)rs->bar_height : 0;
    case 0x041E /* RB_MINIMIZEBAND */:
        if (!rs || (size_t)wp >= rs->bands.size()) return 0;
        rebar_max_min_band(h, rs, (size_t)wp, false, false);
        return 0;
    case 0x041F /* RB_MAXIMIZEBAND */:
        if (!rs || (size_t)wp >= rs->bands.size()) return 0;
        rebar_max_min_band(h, rs, (size_t)wp, true, lp != 0);
        return 0;
    case 0x042B /* RB_PUSHCHEVRON */: {
        if (!rs || (size_t)wp >= rs->bands.size()) return 0;
        const auto &b = rs->bands[(size_t)wp];
        HWND par = rebar_notify_target(h, rs, pGp);
        if (par && pSm) {
            NMREBARCHEVRON_RAW_ nm = {};
            nm.hdr.hwndFrom = h;
            nm.hdr.idFrom = pGwlp ? (UINT_PTR)pGwlp(h, -12) : 0;
            nm.hdr.code = (UINT)-841 /* RBN_CHEVRONPUSHED */;
            nm.uBand = (UINT)wp;
            nm.wID = b.wID;
            nm.lParam = b.lParam;
            nm.rc = b.rcChevron;
            nm.lParamNM = lp;
            pSm(par, 0x004E /* WM_NOTIFY */, nm.hdr.idFrom, (LPARAM)&nm);
        }
        return 0;
    }
    case 0x041C /* RB_GETBANDINFOW */:
    case 0x041D /* RB_GETBANDINFOA */: {
        auto *bi = (REBARBANDINFO_RAW_ *)lp;
        NTSTATUS pst = 0;
        UINT cb = 0;
        if (!rs || (size_t)wp >= rs->bands.size() || !bi || !tt_probe_read_val(&bi->cbSize, &cb, &pst) ||
            cb < kRbBandMinSize || cb > sizeof(REBARBANDINFO_RAW_) ||
            !tt_probe_read_range(bi, cb, &pst) || !tt_probe_write_range(bi, cb, &pst))
            return FALSE;
        REBARBANDINFO_RAW_ snap = {};
        memcpy(&snap, bi, cb);
        snap.cbSize = cb;
        if (!rebar_cb_fits_mask(cb, snap.fMask)) return FALSE;
        const rebar_band &b = rs->bands[(size_t)wp];
        UINT mask = snap.fMask;
        if (mask & 0x0001u) snap.fStyle = b.fStyle;
        if (mask & 0x0002u) { snap.clrFore = b.clrFore; snap.clrBack = b.clrBack; }
        if ((mask & 0x0004u) && snap.lpText && snap.cch > 0) {
            if (m == 0x041C) {
                WCHAR *dst = (WCHAR *)snap.lpText;
                size_t n = std::min<size_t>(b.text.size(), (size_t)snap.cch - 1u);
                size_t wb = 0;
                if (tt::checked_mul(n + 1u, sizeof(WCHAR), &wb) && tt_probe_write_range(dst, wb, &pst)) {
                    if (n) (void)tt_poke_copy(dst, b.text.data(), n * sizeof(WCHAR));
                    WCHAR z = 0;
                    (void)tt_poke_copy(dst + n, &z, sizeof z);
                }
            } else {
                char *dst = (char *)snap.lpText;
                std::string s = pager_w2a((const WCHAR *)b.text.c_str());
                size_t n = std::min<size_t>(s.size(), (size_t)snap.cch - 1u);
                if (tt_probe_write_range(dst, n + 1u, &pst)) {
                    if (n) (void)tt_poke_copy(dst, s.data(), n);
                    char z = '\0';
                    (void)tt_poke_copy(dst + n, &z, 1u);
                }
            }
        }
        if (mask & 0x0008u) snap.iImage = b.iImage;
        if (mask & 0x0010u) snap.hwndChild = b.hwndChild;
        if (mask & 0x0020u) {
            snap.cxMinChild = b.cxMinChild;
            snap.cyMinChild = b.cyMinChild;
            if (cb >= kRbBandV6Size && (b.fStyle & 0x0040u)) {
                snap.cyChild = b.cyChild;
                snap.cyMaxChild = b.cyMaxChild;
                snap.cyIntegral = b.cyIntegral;
            }
        }
        if (mask & 0x0040u) snap.cx = b.cx;
        if (mask & 0x0080u) snap.hbmBack = b.hbmBack;
        if (mask & 0x0100u) snap.wID = b.wID;
        if (cb >= kRbBandV6Size) {
            if (mask & 0x0200u) snap.cxIdeal = b.cxIdeal;
            if (mask & 0x0400u) snap.lParam = b.lParam;
            if (mask & 0x0800u) snap.cxHeader = rebar_calc_header(h, rs, b);
        }
        memcpy(bi, &snap, cb);
        return TRUE;
    }
    case 0x040C /* RB_GETBANDCOUNT */:
        return rs ? (LRESULT)rs->bands.size() : 0;
    case 0x040D /* RB_GETROWCOUNT */:
        return rs ? (LRESULT)rs->row_heights.size() : 0;
    case 0x0410 /* RB_IDTOINDEX */: {
        if (!rs) return -1;
        UINT id = (UINT)wp;
        for (size_t i = 0; i < rs->bands.size(); i++)
            if (rs->bands[i].wID == id) return (LRESULT)i;
        return -1;
    }
    case 0x0413 /* RB_SETBKCOLOR */: {
        if (!rs) return (LRESULT)0xffffffffu;
        COLORREF prev = rs->clrBk;
        rs->clrBk = (COLORREF)lp;
        return (LRESULT)prev;
    }
    case 0x0414 /* RB_GETBKCOLOR */:
        return rs ? (LRESULT)rs->clrBk : (LRESULT)0xffffffffu;
    case 0x0415 /* RB_SETTEXTCOLOR */: {
        if (!rs) return (LRESULT)0xffffffffu;
        COLORREF prev = rs->clrText;
        rs->clrText = (COLORREF)lp;
        return (LRESULT)prev;
    }
    case 0x0416 /* RB_GETTEXTCOLOR */:
        return rs ? (LRESULT)rs->clrText : (LRESULT)0xffffffffu;
    case 0x2002 /* CCM_SETCOLORSCHEME */: {
        auto *cs = (const COLORSCHEME_RB_ *)lp;
        if (!rs || !cs || !tt_mem_readable(cs, sizeof(*cs)) || cs->dwSize != sizeof(*cs)) return 0;
        rs->clrBtnHighlight = cs->clrBtnHighlight;
        rs->clrBtnShadow = cs->clrBtnShadow;
        return 0;
    }
    case 0x2003 /* CCM_GETCOLORSCHEME */: {
        auto *cs = (COLORSCHEME_RB_ *)lp;
        if (!rs || !cs || !tt_mem_writable(cs, sizeof(*cs)) || cs->dwSize != sizeof(*cs)) return FALSE;
        cs->clrBtnHighlight = rs->clrBtnHighlight;
        cs->clrBtnShadow = rs->clrBtnShadow;
        return TRUE;
    }
    case 0x0423 /* RB_SHOWBAND */: {
        if (!rs || (size_t)wp >= rs->bands.size()) return FALSE;
        auto &b = rs->bands[(size_t)wp];
        if (lp) b.fStyle &= ~0x0008u /* RBBS_HIDDEN */;
        else b.fStyle |= 0x0008u;
        if (b.hwndChild && pSw) pSw(b.hwndChild, lp ? 5 /* SW_SHOW */ : 0 /* SW_HIDE */);
        rebar_layout(h, rs, true, true);   /* the other bands move up (bug: a hidden band kept its row) */
        return TRUE;
    }
    case 0x0407 /* RB_SETPARENT */:
    case 0x2009 /* CCM_SETNOTIFYWINDOW */: {
        HWND prev = rebar_notify_target(h, rs, pGp);
        if (rs) rs->notify_hwnd = (HWND)wp;
        return (LRESULT)prev;
    }
    case 0x2007 /* CCM_SETVERSION */: {
        if (!rs) return -1;
        if (rs->v6) return 6;
        int nv = (int)wp;
        if (nv >= 6 || nv < 0) return -1;
        int prev = rs->version;
        rs->version = nv;
        return prev;
    }
    case 0x2008 /* CCM_GETVERSION */:
        return rs ? (rs->v6 ? 6 : rs->version) : 0;
    case 0x0427 /* RB_MOVEBAND */: {
        if (!rs || (size_t)wp >= rs->bands.size() || (size_t)lp >= rs->bands.size()) return FALSE;
        size_t from = (size_t)wp, to = (size_t)lp;
        if (from != to) {
            auto band = std::move(rs->bands[from]);
            rs->bands.erase(rs->bands.begin() + (ptrdiff_t)from);
            rs->bands.insert(rs->bands.begin() + (ptrdiff_t)to, std::move(band));
        }
        return TRUE;
    }
    default: break;
    }
    return pDwp ? pDwp(h, m, wp, lp) : 0;
}
TT_IMAGE_PROCS("comctl32", wndproc_rebar, (void *)rebar_proc)
static WNDPROC_ tt_rebar_proc(void) { return rebar_proc; }

struct ipaddr_state : tt::ctl_base {
    HWND edits[4] = {};
    BYTE vals[4] = {};
    BYTE min_v[4] = { 0, 0, 0, 0 };
    BYTE max_v[4] = { 255, 255, 255, 255 };
    bool blank[4] = { true, true, true, true };
    HANDLE font = nullptr; /* Win11 26100 quirk (comctl32:misc misc.c:1338): SysIPAddress32 deletes its WM_SETFONT handle on WM_NCDESTROY */
};

static LRESULT WINAPI ipaddress_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    typedef LRESULT (WINAPI *dwp_t)(HWND, UINT, WPARAM, LPARAM);
    typedef HWND (WINAPI *cw_t)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HANDLE, HINSTANCE, void *);
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    typedef BOOL (WINAPI *swt_t)(HWND, const WCHAR *);
    typedef HWND (WINAPI *sf_t)(HWND);
    typedef BOOL (WINAPI *gcr_t)(HWND, RECT *);
    typedef BOOL (WINAPI *mw_t)(HWND, int, int, int, int, BOOL);
    auto pDwp = (dwp_t)U32_FN("DefWindowProcW");
    tt::CtlRef<ipaddr_state> ref = tt::ctl_pin<ipaddr_state>(h);
    ipaddr_state *st = ref.get();
    if (m == 0x0081 /* WM_NCCREATE */) {
        st = tt::ctl_attach<ipaddr_state>(h);
        if (!st) return FALSE;
        ref = tt::CtlRef<ipaddr_state>(st);
        return pDwp ? pDwp(h, m, wp, lp) : TRUE;
    }
    if (m == 0x0001 /* WM_CREATE */ && st) {
        auto pCw = (cw_t)U32_FN("CreateWindowExW");
        auto pSm = (sm_t)U32_FN("SendMessageW");
        static const WCHAR kEdit[] = { 'E', 'd', 'i', 't', 0 };
        if (pCw) {
            for (int i = 0; i < 4; i++) {
                if (st->dead) break;
                HWND ed = pCw(0, kEdit, nullptr, 0x50002001u /* WS_CHILD|WS_VISIBLE|ES_CENTER|ES_NUMBER */,
                              i * 30, 0, 26, 20, h, (HANDLE)(ULONG_PTR)(100 + i), nullptr, nullptr);
                if (st->dead) break;
                st->edits[i] = ed;
                if (ed && pSm) {
                    pSm(ed, 0x00C5 /* EM_LIMITTEXT */, 3, 0);
                    if (st->dead) break;
                }
            }
        }
        return 0;
    }
    if (m == 0x0005 /* WM_SIZE */ && st) {
        auto pGcr = (gcr_t)U32_FN("GetClientRect");
        auto pMw = (mw_t)U32_FN("MoveWindow");
        RECT rc = {};
        if (pGcr && pMw && pGcr(h, &rc)) {
            int w = std::max(0, (int)(rc.right - rc.left));
            int cy = std::max(0, (int)(rc.bottom - rc.top));
            int fw = w / 4;
            for (int i = 0; i < 4; i++) {
                if (st->dead) break;
                HWND ed = st->edits[i];
                if (ed) {
                    pMw(ed, i * fw, 0, fw > 2 ? fw - 2 : fw, cy, TRUE);
                    if (st->dead) break;
                }
            }
        }
        return 0;
    }
    if (m == 0x0082 /* WM_NCDESTROY */) {
        if (st && st->font) {
            typedef BOOL (WINAPI *do_t)(HANDLE);
            if (auto pDo = (do_t)TT_CACHED_FN("gdi32", "DeleteObject")) pDo(st->font);
            st->font = nullptr;
        }
        tt::ctl_detach<ipaddr_state>(h);
        return pDwp ? pDwp(h, m, wp, lp) : 0;
    }
    if (!st || st->dead) return pDwp ? pDwp(h, m, wp, lp) : 0;
    auto fmt_ip = [&](char *buf, size_t cap) -> int {
        return snprintf(buf, cap, "%u.%u.%u.%u",
                        st->blank[0] ? 0u : (unsigned)st->vals[0],
                        st->blank[1] ? 0u : (unsigned)st->vals[1],
                        st->blank[2] ? 0u : (unsigned)st->vals[2],
                        st->blank[3] ? 0u : (unsigned)st->vals[3]);
    };
    switch (m) {
    case 0x000D: /* WM_GETTEXT */ {
        if (!lp || wp == 0) return 0;
        char tmp[32];
        int n = fmt_ip(tmp, sizeof(tmp));
        size_t cp = std::min((size_t)std::max(0, n), (size_t)wp - 1);
        WCHAR *dst = (WCHAR *)lp;
        if (!tt_mem_writable(dst, (cp + 1) * sizeof(WCHAR))) return 0;
        for (size_t i = 0; i < cp; i++) dst[i] = (WCHAR)(unsigned char)tmp[i];
        dst[cp] = 0;
        return (LRESULT)cp;
    }
    case 0x000E: /* WM_GETTEXTLENGTH */ {
        char tmp[32];
        return fmt_ip(tmp, sizeof(tmp));
    }
    case 0x0007: /* WM_SETFOCUS */ {
        auto pSf = (sf_t)U32_FN("SetFocus");
        auto pSm = (sm_t)U32_FN("SendMessageW");
        HWND ed = st->edits[0];
        if (ed) {
            if (pSf) pSf(ed);
            if (!st->dead && pSm && st->edits[0]) pSm(st->edits[0], 0x00B1 /* EM_SETSEL */, 0, -1);
        }
        return 0;
    }
    case 0x0030: /* WM_SETFONT */ {
        st->font = (HANDLE)wp;
        auto pSm = (sm_t)U32_FN("SendMessageW");
        if (pSm) {
            for (int i = 0; i < 4; i++) {
                if (st->dead) break;
                HWND ed = st->edits[i];
                if (ed) {
                    pSm(ed, 0x0030, wp, lp);
                    if (st->dead) break;
                }
            }
        }
        return 0;
    }
    case 0x0031: /* WM_GETFONT */
        return 0;
    case 0x031A: /* WM_THEMECHANGED */
        if (auto pIr = (BOOL (WINAPI *)(HWND, const RECT *, BOOL))U32_FN("InvalidateRect")) pIr(h, nullptr, TRUE);
        return 0;
    case 0x0464: /* IPM_CLEARADDRESS */ {
        auto pSwt = (swt_t)U32_FN("SetWindowTextW");
        static const WCHAR kEmpty[] = { 0 };
        for (int i = 0; i < 4; i++) {
            if (st->dead) break;
            st->blank[i] = true;
            st->vals[i] = 0;
            HWND ed = st->edits[i];
            if (ed && pSwt) {
                pSwt(ed, kEmpty);
                if (st->dead) break;
            }
        }
        return 1;
    }
    case 0x0465: /* IPM_SETADDRESS */ {
        DWORD addr = (DWORD)lp;
        auto pSwt = (swt_t)U32_FN("SetWindowTextW");
        for (int i = 0; i < 4; i++) {
            if (st->dead) break;
            BYTE v = (BYTE)((addr >> ((3 - i) * 8)) & 0xFFu);
            /* Win11: out-of-range fields are left unchanged (retaining previous value or blank state) */
            if (v < st->min_v[i] || v > st->max_v[i]) continue;
            st->vals[i] = v;
            st->blank[i] = false;
            HWND ed = st->edits[i];
            if (ed && pSwt) {
                char buf[8];
                int n = snprintf(buf, sizeof(buf), "%u", (unsigned)v);
                WCHAR wb[8];
                for (int k = 0; k < n; k++) wb[k] = (WCHAR)(unsigned char)buf[k];
                wb[n] = 0;
                pSwt(ed, wb);
                if (st->dead) break;
            }
        }
        return 1;
    }
    case 0x0466: /* IPM_GETADDRESS */ {
        if (!lp || !tt_mem_writable((void *)lp, sizeof(DWORD))) return 0;
        DWORD out = 0;
        int nonblank = 0;
        for (int i = 0; i < 4; i++) {
            if (!st->blank[i]) nonblank++;
            out = (out << 8) | (st->blank[i] ? 0u : (DWORD)st->vals[i]);
        }
        *(DWORD *)lp = out;
        return nonblank;
    }
    case 0x0467: /* IPM_SETRANGE */ {
        if (wp >= 4) return FALSE;
        BYTE lo = (BYTE)(lp & 0xFFu), hi = (BYTE)((lp >> 8) & 0xFFu);
        if (lo > hi) std::swap(lo, hi);
        LRESULT prev = (LRESULT)(((DWORD)st->max_v[wp] << 8) | (DWORD)st->min_v[wp]);
        st->min_v[wp] = lo;
        st->max_v[wp] = hi;
        return prev;
    }
    case 0x0468: /* IPM_SETFOCUS */ {
        int idx = (wp < 4) ? (int)wp : 0;
        auto pSf = (sf_t)U32_FN("SetFocus");
        auto pSm = (sm_t)U32_FN("SendMessageW");
        HWND ed = st->edits[idx];
        if (ed) {
            if (pSf) pSf(ed);
            if (!st->dead && pSm && st->edits[idx]) pSm(st->edits[idx], 0x00B1 /* EM_SETSEL */, 0, -1);
        }
        return 1;
    }
    case 0x0469: /* IPM_ISBLANK */
        return (st->blank[0] && st->blank[1] && st->blank[2] && st->blank[3]) ? TRUE : FALSE;
    }
    return pDwp ? pDwp(h, m, wp, lp) : 0;
}
TT_IMAGE_PROCS("comctl32", wndproc_ipaddress, (void *)ipaddress_proc)
static WNDPROC_ tt_ipaddress_proc(void) { return ipaddress_proc; }

struct SYSTEMTIME_DT_ { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; };
struct FILETIME_DT_ { DWORD dwLowDateTime, dwHighDateTime; };
struct datetime_state : tt::ctl_base {
    SYSTEMTIME_DT_ cur = {};
    SYSTEMTIME_DT_ min_st = {}, max_st = {};
    DWORD range_flags = 0;
    bool is_none = false;
    bool has_shownone = false;
    std::u16string fmt;
    HANDLE font = nullptr;
    HANDLE mc_font = nullptr;
    COLORREF mc_colors[6] = { 0x00FFFFFF, 0x00000000, 0x00800000, 0x00FFFFFF, 0x00FFFFFF, 0x00808080 };
};

static bool dt_days_in_month(WORD y, WORD m, WORD &out_days)
{
    if (m < 1 || m > 12) return false;
    static const WORD md[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    WORD d = md[m - 1];
    if (m == 2 && ((y % 4 == 0 && y % 100 != 0) || (y % 400 == 0))) d = 29;
    out_days = d;
    return true;
}

static bool dt_fields_valid(const SYSTEMTIME_DT_ &st)
{
    WORD maxd = 0;
    if (!dt_days_in_month(st.wYear, st.wMonth, maxd)) return false;
    if (st.wDay < 1 || st.wDay > maxd) return false;
    if (st.wHour > 23 || st.wMinute > 59 || st.wSecond > 59 || st.wMilliseconds > 999) return false;
    return true;
}

static bool dt_to_ft(const SYSTEMTIME_DT_ &st, uint64_t &ft_out, WORD *dow_out = nullptr)
{
    typedef BOOL (WINAPI *st2ft_t)(const SYSTEMTIME_DT_ *, FILETIME_DT_ *);
    typedef BOOL (WINAPI *ft2st_t)(const FILETIME_DT_ *, SYSTEMTIME_DT_ *);
    auto pS2F = (st2ft_t)TT_CACHED_FN("kernel32", "SystemTimeToFileTime");
    auto pF2S = (ft2st_t)TT_CACHED_FN("kernel32", "FileTimeToSystemTime");
    if (!pS2F || st.wYear < 1601 || st.wYear > 30827) return false;
    FILETIME_DT_ ft = {};
    if (!pS2F(&st, &ft)) return false;
    ft_out = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    if (dow_out && pF2S) {
        SYSTEMTIME_DT_ rt = {};
        if (pF2S(&ft, &rt)) *dow_out = rt.wDayOfWeek;
    }
    return true;
}

static std::u16string dt_format_text(HWND h, const datetime_state *st)
{
    typedef LONG (WINAPI *gwl_t)(HWND, int);
    auto pGwl = (gwl_t)U32_FN("GetWindowLongW");
    DWORD style = pGwl ? (DWORD)pGwl(h, -16 /* GWL_STYLE */) : 0;
    if (st->fmt.empty()) {
        WCHAR buf[128] = {};
        if ((style & 0x0Cu) == 0x08u /* DTS_TIMEFORMAT */) {
            typedef int (WINAPI *gtf_t)(DWORD, DWORD, const SYSTEMTIME_DT_ *, const WCHAR *, WCHAR *, int);
            auto pGtf = (gtf_t)TT_CACHED_FN("kernel32", "GetTimeFormatW");
            int n = pGtf ? pGtf(0x0400 /* LOCALE_USER_DEFAULT */, 0, &st->cur, nullptr, buf, 128) : 0;
            if (n > 1) return std::u16string((const char16_t *)buf, (size_t)(n - 1));
        } else {
            typedef int (WINAPI *gdf_t)(DWORD, DWORD, const SYSTEMTIME_DT_ *, const WCHAR *, WCHAR *, int);
            auto pGdf = (gdf_t)TT_CACHED_FN("kernel32", "GetDateFormatW");
            DWORD df = (style & 0x04u /* DTS_LONGDATEFORMAT */) ? 2u : 0u;
            int n = pGdf ? pGdf(0x0400 /* LOCALE_USER_DEFAULT */, df, &st->cur, nullptr, buf, 128) : 0;
            if (n > 1) return std::u16string((const char16_t *)buf, (size_t)(n - 1));
        }
        char fb[32];
        int n = snprintf(fb, sizeof(fb), "%u/%u/%u", st->cur.wMonth, st->cur.wDay, st->cur.wYear);
        std::u16string out;
        for (int i = 0; i < n; i++) out.push_back((char16_t)(unsigned char)fb[i]);
        return out;
    }
    std::u16string out;
    const std::u16string &f = st->fmt;
    auto push_ascii = [&](const char *s) { while (*s) out.push_back((char16_t)(unsigned char)*s++); };
    auto push_num = [&](unsigned v, int pad) {
        char b[16];
        snprintf(b, sizeof(b), pad == 4 ? "%04u" : (pad == 2 ? "%02u" : "%u"), v);
        push_ascii(b);
    };
    static const char *const kMonthsShort[12] = { "Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec" };
    static const char *const kMonthsLong[12] = { "January","February","March","April","May","June","July","August","September","October","November","December" };
    static const char *const kDaysShort[7] = { "Sun","Mon","Tue","Wed","Thu","Fri","Sat" };
    static const char *const kDaysLong[7] = { "Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday" };
    for (size_t i = 0; i < f.size(); ) {
        char16_t ch = f[i];
        if (ch == u'\'') {
            i++;
            if (i < f.size() && f[i] == u'\'') { out.push_back(u'\''); i++; continue; }
            while (i < f.size()) {
                if (f[i] == u'\'') {
                    i++;
                    if (i < f.size() && f[i] == u'\'') { out.push_back(u'\''); i++; }
                    else break;
                } else {
                    out.push_back(f[i++]);
                }
            }
            continue;
        }
        if (ch == u'y' || ch == u'M' || ch == u'd' || ch == u'h' || ch == u'H' || ch == u'm' || ch == u's' || ch == u't') {
            size_t j = i;
            while (j < f.size() && f[j] == ch) j++;
            size_t cnt = j - i;
            i = j;
            if (ch == u'y') {
                if (cnt >= 4) push_num(st->cur.wYear, 4);
                else if (cnt == 2) push_num(st->cur.wYear % 100u, 2);
                else push_num(st->cur.wYear % 100u, 1);
            } else if (ch == u'M') {
                unsigned mo = (st->cur.wMonth >= 1 && st->cur.wMonth <= 12) ? st->cur.wMonth : 1;
                if (cnt >= 4) push_ascii(kMonthsLong[mo - 1]);
                else if (cnt == 3) push_ascii(kMonthsShort[mo - 1]);
                else push_num(mo, cnt >= 2 ? 2 : 1);
            } else if (ch == u'd') {
                unsigned dow = st->cur.wDayOfWeek < 7 ? st->cur.wDayOfWeek : 0;
                if (cnt >= 4) push_ascii(kDaysLong[dow]);
                else if (cnt == 3) push_ascii(kDaysShort[dow]);
                else push_num(st->cur.wDay, cnt >= 2 ? 2 : 1);
            } else if (ch == u'h') {
                unsigned hr = st->cur.wHour % 12u;
                if (hr == 0) hr = 12;
                push_num(hr, cnt >= 2 ? 2 : 1);
            } else if (ch == u'H') {
                push_num(st->cur.wHour, cnt >= 2 ? 2 : 1);
            } else if (ch == u'm') {
                push_num(st->cur.wMinute, cnt >= 2 ? 2 : 1);
            } else if (ch == u's') {
                push_num(st->cur.wSecond, cnt >= 2 ? 2 : 1);
            } else if (ch == u't') {
                bool pm = st->cur.wHour >= 12;
                push_ascii(cnt >= 2 ? (pm ? "PM" : "AM") : (pm ? "P" : "A"));
            }
            continue;
        }
        out.push_back(ch);
        i++;
    }
    return out;
}

static LRESULT WINAPI datetime_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    typedef LRESULT (WINAPI *dwp_t)(HWND, UINT, WPARAM, LPARAM);
    auto pDwp = (dwp_t)U32_FN("DefWindowProcW");
    tt::CtlRef<datetime_state> ref = tt::ctl_pin<datetime_state>(h);
    datetime_state *st = ref.get();
    if (m == 0x0081 /* WM_NCCREATE */) {
        st = tt::ctl_attach<datetime_state>(h);
        if (!st) return FALSE;
        ref = tt::CtlRef<datetime_state>(st);
        typedef void (WINAPI *glt_t)(SYSTEMTIME_DT_ *);
        auto pGlt = (glt_t)TT_CACHED_FN("kernel32", "GetLocalTime");
        if (pGlt) pGlt(&st->cur);
        struct CSW_ { void *lpCreateParams; HINSTANCE hInstance; HANDLE hMenu; HWND hwndParent; int cy, cx, y, x; LONG style; const WCHAR *lpszName; const WCHAR *lpszClass; DWORD dwExStyle; };
        CSW_ copy = {};
        if (lp && tt_mem_readable((const void *)lp, sizeof(CSW_))) {
            memcpy(&copy, (const void *)lp, sizeof(CSW_));
            st->has_shownone = (copy.style & 0x0002 /* DTS_SHOWNONE */) != 0;
            copy.lpszName = nullptr; /* DateTimePicker does not store initial window text */
            lp = (LPARAM)&copy;
        }
        return pDwp ? pDwp(h, m, wp, lp) : TRUE;
    }
    if (m == 0x0001 /* WM_CREATE */ && st) {
        static const WCHAR kEmpty[] = { 0 };
        if (pDwp) pDwp(h, 0x000C /* WM_SETTEXT */, 0, (LPARAM)kEmpty);
        return 0;
    }
    if (m == 0x0082 /* WM_NCDESTROY */) {
        tt::ctl_detach<datetime_state>(h);
        return pDwp ? pDwp(h, m, wp, lp) : 0;
    }
    if (!st || st->dead) return pDwp ? pDwp(h, m, wp, lp) : 0;
    switch (m) {
    case 0x007C: /* WM_STYLECHANGING */ {
        if (wp == (WPARAM)(INT_PTR)-16 /* GWL_STYLE */ && lp && tt_mem_writable((void *)lp, 2 * sizeof(DWORD))) {
            DWORD *ss = (DWORD *)lp; /* [0]=styleOld, [1]=styleNew */
            if (st->has_shownone) ss[1] |= 0x0002u;
            else ss[1] &= ~0x0002u;
        }
        return 0;
    }
    case 0x000C: /* WM_SETTEXT */
        return -1; /* CB_ERR */
    case 0x000D: /* WM_GETTEXT */ {
        if (!lp || wp == 0) return 0;
        std::u16string s = dt_format_text(h, st);
        size_t cp = std::min(s.size(), (size_t)wp - 1);
        WCHAR *dst = (WCHAR *)lp;
        if (!tt_mem_writable(dst, (cp + 1) * sizeof(WCHAR))) return 0;
        if (cp) memcpy(dst, s.data(), cp * sizeof(WCHAR));
        dst[cp] = 0;
        return (LRESULT)cp;
    }
    case 0x000E: /* WM_GETTEXTLENGTH */ {
        std::u16string s = dt_format_text(h, st);
        return (LRESULT)s.size();
    }
    case 0x0030: /* WM_SETFONT */
        st->font = (HANDLE)wp;
        return 0;
    case 0x0031: /* WM_GETFONT */
        return (LRESULT)st->font;
    case 0x031A: /* WM_THEMECHANGED */
        if (auto pIr = (BOOL (WINAPI *)(HWND, const RECT *, BOOL))U32_FN("InvalidateRect")) pIr(h, nullptr, TRUE);
        return 0;
    case 0x1001: /* DTM_GETSYSTEMTIME */ {
        if (st->is_none) return 1 /* GDT_NONE */;
        if (!lp || !tt_mem_writable((void *)lp, sizeof(SYSTEMTIME_DT_))) return -1 /* GDT_ERROR */;
        memcpy((void *)lp, &st->cur, sizeof(SYSTEMTIME_DT_));
        return 0 /* GDT_VALID */;
    }
    case 0x1002: /* DTM_SETSYSTEMTIME */ {
        if (wp == 1 /* GDT_NONE */) {
            if (!st->has_shownone) return FALSE;
            st->is_none = true;
            return TRUE;
        }
        if (wp != 0 /* GDT_VALID */ || !lp || !tt_mem_readable((const void *)lp, sizeof(SYSTEMTIME_DT_))) return FALSE;
        SYSTEMTIME_DT_ in = {};
        memcpy(&in, (const void *)lp, sizeof(SYSTEMTIME_DT_));
        if (!dt_fields_valid(in)) return FALSE;
        uint64_t ft = 0;
        WORD dow = 0;
        if (!dt_to_ft(in, ft, &dow)) return TRUE; /* year outside 1601..30827: out-of-range succeeds without changing cur */
        in.wDayOfWeek = dow;
        if (st->range_flags & 1u /* GDTR_MIN */) {
            uint64_t mft = 0;
            if (dt_to_ft(st->min_st, mft) && ft < mft) return TRUE;
        }
        if (st->range_flags & 2u /* GDTR_MAX */) {
            uint64_t mft = 0;
            if (dt_to_ft(st->max_st, mft) && ft > mft) return TRUE;
        }
        st->cur = in;
        st->is_none = false;
        return TRUE;
    }
    case 0x1003: /* DTM_GETRANGE */ {
        if (!lp || !tt_mem_writable((void *)lp, 2 * sizeof(SYSTEMTIME_DT_))) return 0;
        SYSTEMTIME_DT_ *out = (SYSTEMTIME_DT_ *)lp;
        memset(out, 0, 2 * sizeof(SYSTEMTIME_DT_));
        if (st->range_flags & 1u) out[0] = st->min_st;
        if (st->range_flags & 2u) out[1] = st->max_st;
        return st->range_flags;
    }
    case 0x1004: /* DTM_SETRANGE */ {
        DWORD fl = (DWORD)(wp & 3u);
        if (fl == 0) {
            st->range_flags = 0;
            memset(&st->min_st, 0, sizeof(SYSTEMTIME_DT_));
            memset(&st->max_st, 0, sizeof(SYSTEMTIME_DT_));
            return TRUE;
        }
        if (!lp || !tt_mem_readable((const void *)lp, 2 * sizeof(SYSTEMTIME_DT_))) return FALSE;
        const SYSTEMTIME_DT_ *in = (const SYSTEMTIME_DT_ *)lp;
        uint64_t ft0 = 0, ft1 = 0;
        if ((fl & 1u) && (!dt_fields_valid(in[0]) || !dt_to_ft(in[0], ft0))) return FALSE;
        if ((fl & 2u) && (!dt_fields_valid(in[1]) || !dt_to_ft(in[1], ft1))) return FALSE;
        /* Windows comctl32 compares the *previous* min/max before updating, flipping the input
         * indices on subsequent calls whenever the stored range was inverted (min > max). */
        int i_min = 0, i_max = 1;
        if ((fl & 3u) == 3u && (st->range_flags & 3u) == 3u) {
            uint64_t old_min = 0, old_max = 0;
            if (dt_to_ft(st->min_st, old_min) && dt_to_ft(st->max_st, old_max) && old_min > old_max) {
                i_min = 1; i_max = 0;
            }
        }
        st->range_flags = fl;
        if (fl & 1u) st->min_st = in[i_min]; else memset(&st->min_st, 0, sizeof(SYSTEMTIME_DT_));
        if (fl & 2u) st->max_st = in[i_max]; else memset(&st->max_st, 0, sizeof(SYSTEMTIME_DT_));
        /* Clamp the current date (preserving time fields) into the newly configured bounds. */
        if (!st->is_none) {
            uint64_t cft = 0, mft = 0;
            WORD dow = 0;
            if ((fl & 1u) && dt_to_ft(st->cur, cft) && dt_to_ft(st->min_st, mft, &dow) && cft < mft) {
                st->cur.wYear = st->min_st.wYear; st->cur.wMonth = st->min_st.wMonth;
                st->cur.wDayOfWeek = dow; st->cur.wDay = st->min_st.wDay;
            }
            if ((fl & 2u) && dt_to_ft(st->cur, cft) && dt_to_ft(st->max_st, mft, &dow) && cft > mft) {
                st->cur.wYear = st->max_st.wYear; st->cur.wMonth = st->max_st.wMonth;
                st->cur.wDayOfWeek = dow; st->cur.wDay = st->max_st.wDay;
            }
        }
        return TRUE;
    }
    case 0x1005: /* DTM_SETFORMATA */ {
        if (!lp) st->fmt.clear();
        else {
            std::string raw;
            if (!tt_peek_guest_astr((const char *)lp, raw)) return FALSE;
            size_t nul = raw.find('\0');
            if (nul != std::string::npos) raw.resize(nul);
            std::u16string u16;
            if (!tt_acp_to_u16(raw.c_str(), raw.size(), u16)) return FALSE;
            st->fmt = std::move(u16);
        }
        return TRUE;   /* no EVENT_OBJECT_VALUECHANGE (Win11 26100) */
    }
    case 0x1032: /* DTM_SETFORMATW */ {
        if (!lp) st->fmt.clear();
        else {
            std::u16string u16;
            if (!tt_peek_guest_wstr((const WCHAR *)lp, u16)) return FALSE;
            size_t nul = u16.find(u'\0');
            if (nul != std::u16string::npos) u16.resize(nul);
            st->fmt = std::move(u16);
        }
        return TRUE;   /* no EVENT_OBJECT_VALUECHANGE (Win11 26100) */
    }
    case 0x1006: /* DTM_SETMCCOLOR */ {
        if (wp >= 6) return (LRESULT)~0u;
        COLORREF prev = st->mc_colors[wp];
        st->mc_colors[wp] = (COLORREF)lp;
        return (LRESULT)prev;
    }
    case 0x1007: /* DTM_GETMCCOLOR */
        return wp < 6 ? (LRESULT)st->mc_colors[wp] : (LRESULT)~0u;
    case 0x1008: /* DTM_GETMONTHCAL */
        return 0;
    case 0x1009: /* DTM_SETMCFONT */
        st->mc_font = (HANDLE)wp;
        return 0;
    case 0x100A: /* DTM_GETMCFONT */
        return (LRESULT)st->mc_font;
    case 0x100F: /* DTM_GETIDEALSIZE */ {
        struct SIZE_DT_ { LONG cx, cy; };
        if (!lp || !tt_mem_writable((void *)lp, sizeof(SIZE_DT_))) return FALSE;
        std::u16string s = dt_format_text(h, st);
        SIZE_DT_ sz = { (LONG)(s.size() * 8 + 24), 20 };
        typedef HANDLE (WINAPI *gdc_t)(HWND);
        typedef int (WINAPI *rdc_t)(HWND, HANDLE);
        typedef HANDLE (WINAPI *so_t)(HANDLE, HANDLE);
        typedef BOOL (WINAPI *gtep_t)(HANDLE, const WCHAR *, int, SIZE_DT_ *);
        auto pGdc = (gdc_t)U32_FN("GetDC");
        auto pRdc = (rdc_t)U32_FN("ReleaseDC");
        auto pSo = (so_t)G32_FN("SelectObject");
        auto pGtep = (gtep_t)G32_FN("GetTextExtentPoint32W");
        if (pGdc && pRdc && pGtep) {
            HANDLE dc = pGdc(h);
            if (dc) {
                HANDLE old = (st->font && pSo) ? pSo(dc, st->font) : nullptr;
                SIZE_DT_ ts = {};
                if (!s.empty() && pGtep(dc, (const WCHAR *)s.c_str(), (int)s.size(), &ts)) {
                    sz.cx = ts.cx + 24;
                    sz.cy = ts.cy + 6;
                }
                if (old && pSo) pSo(dc, old);
                pRdc(h, dc);
            }
        }
        *(SIZE_DT_ *)lp = sz;
        return TRUE;
    }
    }
    return pDwp ? pDwp(h, m, wp, lp) : 0;
}
TT_IMAGE_PROCS("comctl32", wndproc_datetime, (void *)datetime_proc)
static WNDPROC_ tt_datetime_proc(void) { return datetime_proc; }

/* ---- ComboBoxEx32 ---- */
namespace {
struct COMBOBOXEXITEM_ {
    UINT mask;
    INT_PTR iItem;
    void *pszText;
    int cchTextMax;
    int iImage;
    int iSelectedImage;
    int iOverlay;
    int iIndent;
    LPARAM lParam;
};
static_assert(sizeof(COMBOBOXEXITEM_) == (TT_64 ? 56 : 36), "COMBOBOXEXITEM ABI");
struct NMCOMBOBOXEX_ { PNMHDR_ hdr; COMBOBOXEXITEM_ ceItem; };
struct NMCBEENDEDITA_ { PNMHDR_ hdr; BOOL fChanged; int iNewSelection; char szText[260]; int iWhy; };
struct NMCBEENDEDITW_ { PNMHDR_ hdr; BOOL fChanged; int iNewSelection; WCHAR szText[260]; int iWhy; };
struct CBE_WINDOWPOS_ { HWND hwnd, after; int x, y, cx, cy; UINT flags; };

enum {
    CBEIF_TEXT_ = 1, CBEIF_IMAGE_ = 2, CBEIF_SELECTEDIMAGE_ = 4, CBEIF_OVERLAY_ = 8,
    CBEIF_INDENT_ = 0x10, CBEIF_LPARAM_ = 0x20, CBEIF_DI_SETITEM_ = 0x10000000
};
struct comboex_item {
    std::u16string text;
    bool has_text = false, text_cb = false;
    int image = 0, sel_image = 0, overlay = 0, indent = 0;
    LPARAM lparam = 0;
};
struct comboex_state : tt::ctl_base {
    HWND hwnd = nullptr, parent = nullptr, notify_hwnd = nullptr, combo = nullptr, edit = nullptr;
    HANDLE himl = nullptr;
    DWORD style = 0, ex_style = 0;
    bool unicode = false, edit_changed = false;
    int closed_h = 24;
    comboex_item edit_item;
    std::vector<comboex_item> items;
};
static LRESULT WINAPI comboex_child_sub(HWND h, UINT m, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR)
{
    typedef LRESULT (WINAPI *dsp_t)(HWND, UINT, WPARAM, LPARAM);
    static void *slot_;
    auto dsp = (dsp_t)tt_cached_builtin(&slot_, "comctl32", "DefSubclassProc");
    return dsp ? dsp(h, m, wp, lp) : 0;
}
static HWND comboex_notify_target(comboex_state *s)
{
    if (!s) return nullptr;
    if (s->notify_hwnd) return s->notify_hwnd;
    typedef HWND (WINAPI *gp_t)(HWND);
    auto pGp = (gp_t)U32_FN("GetParent");
    HWND gp = pGp ? pGp(s->hwnd) : nullptr;
    return gp ? gp : s->parent;
}
static void comboex_send_endedit(comboex_state *s, int sel, int why)
{
    HWND par = comboex_notify_target(s);
    if (!par) return;
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    typedef int (WINAPI *gci_t)(HWND);
    auto pSm = (sm_t)U32_FN("SendMessageW");
    auto pId = (gci_t)U32_FN("GetDlgCtrlID");
    if (!pSm) return;
    UINT_PTR id = pId ? (UINT_PTR)pId(s->hwnd) : 0;
    WCHAR wbuf[260] = {};
    const WCHAR *src = nullptr;
    size_t slen = 0;
    if (sel >= 0 && sel < (int)s->items.size() && s->items[(size_t)sel].has_text) {
        src = (const WCHAR *)s->items[(size_t)sel].text.data();
        slen = s->items[(size_t)sel].text.size();
    } else if (s->edit) {
        int n = (int)pSm(s->edit, 0x000D /* WM_GETTEXT */, 260, (LPARAM)wbuf);
        if (n > 0) { src = wbuf; slen = (size_t)std::min(n, 259); }   /* the edit can be subclassed: any answer */
    }
    if (s->unicode) {
        NMCBEENDEDITW_ nm = {};
        nm.hdr = { s->hwnd, id, (UINT)-806 /* CBEN_ENDEDITW */ };
        nm.fChanged = TRUE; nm.iNewSelection = sel; nm.iWhy = why;
        size_t n = std::min<size_t>(slen, 259);
        if (n) memcpy(nm.szText, src, n * sizeof(WCHAR));
        nm.szText[n] = 0;
        pSm(par, 0x004E /* WM_NOTIFY */, id, (LPARAM)&nm);
    } else {
        NMCBEENDEDITA_ nm = {};
        nm.hdr = { s->hwnd, id, (UINT)-805 /* CBEN_ENDEDITA */ };
        nm.fChanged = TRUE; nm.iNewSelection = sel; nm.iWhy = why;
        if (slen)
            tt_utf16_to_acp_cut(src, slen, nm.szText, sizeof nm.szText);
        pSm(par, 0x004E /* WM_NOTIFY */, id, (LPARAM)&nm);
    }
}
static std::u16string cbe_text_in(const void *p, bool ansi, bool *is_cb, bool *has)
{
    *is_cb = false; *has = false;
    if (!p) return {};
    if (p == (const void *)(LONG_PTR)-1) { *is_cb = true; *has = true; return {}; }
    *has = true;
    if (!ansi) {
        std::u16string out;
        if (!tt_peek_guest_wstr((const WCHAR *)p, out)) { *has = false; return {}; }
        return out;
    }
    std::string tmp;
    if (!tt_peek_guest_astr((const char *)p, tmp)) { *has = false; return {}; }
    tt::A16 w(tmp.c_str());
    if (!w.c_str()) return {};
    std::u16string out;
    size_t wn = tt_wcslen(w.c_str());
    if (!tt::try_str_reset_resize(out, wn)) { *has = false; return {}; }
    if (wn) memcpy(&out[0], w.c_str(), wn * sizeof(WCHAR));
    return out;
}
static void cbe_text_out(const std::u16string &s, void *buf, int cap, bool ansi)
{
    if (!buf || cap <= 0) return;
    if (!ansi) {
        size_t n = std::min<size_t>(s.size(), (size_t)(cap - 1));
        WCHAR nul = 0;
        if (!tt_mem_writable(buf, (n + 1) * sizeof(WCHAR))) return;
        if (n && !tt_poke_copy(buf, s.data(), n * sizeof(WCHAR))) return;
        (void)tt_poke_copy((WCHAR *)buf + n, &nul, sizeof(nul));
    } else {
        size_t lim = std::min<size_t>((size_t)cap, s.size() * 4 + 1);
        std::string tmp;
        if (!tt::try_str_reset_resize(tmp, lim)) return;
        tt_utf16_to_acp_cut((const WCHAR *)s.data(), s.size(), &tmp[0], lim);
        size_t n = strlen(tmp.c_str());
        (void)tt_poke_copy(buf, tmp.c_str(), n + 1);
    }
}
static LRESULT WINAPI comboex_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    typedef LRESULT (WINAPI *dwp_t)(HWND, UINT, WPARAM, LPARAM);
    typedef BOOL (WINAPI *swp_t)(HWND, HWND, int, int, int, int, UINT);
    typedef BOOL (WINAPI *gr_t)(HWND, RECT *);
    typedef HWND (WINAPI *sf_t)(HWND);
    typedef HWND (WINAPI *cw_t)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *);
    typedef BOOL (WINAPI *ss_t)(HWND, void *, UINT_PTR, DWORD_PTR);
    typedef int (WINAPI *gci_t)(HWND);
    auto pSm = (sm_t)U32_FN("SendMessageW");
    auto pSmA = (sm_t)U32_FN("SendMessageA");
    auto pDwp = (dwp_t)U32_FN("DefWindowProcW");
    auto pSwp = (swp_t)U32_FN("SetWindowPos");
    auto pGwr = (gr_t)U32_FN("GetWindowRect");
    auto pGcr = (gr_t)U32_FN("GetClientRect");
    auto pSf = (sf_t)U32_FN("SetFocus");
    auto pCw = (cw_t)U32_FN("CreateWindowExW");
    auto pId = (gci_t)U32_FN("GetDlgCtrlID");
    if (m == 0x0081 /* WM_NCCREATE */) {
        struct CS_ { void *p; HINSTANCE i; HMENU m; HWND par; int cy, cx, y, x; LONG st; const void *n, *c; DWORD ex; };
        CS_ cs = {};
        bool has_cs = lp && tt_peek_copy(&cs, (const void *)lp, sizeof cs);
        auto *ns = tt::ctl_attach<comboex_state>(h);
        if (!ns) return FALSE;
        if (!ns->hwnd) {
            ns->hwnd = h; ns->parent = has_cs ? cs.par : nullptr; ns->style = has_cs ? (DWORD)cs.st : 0;
        }
        return pDwp ? pDwp(h, m, wp, lp) : TRUE;
    }
    tt::CtlRef<comboex_state> sref = tt::ctl_pin<comboex_state>(h);
    comboex_state *s = sref.get();
    if (!s) return pDwp ? pDwp(h, m, wp, lp) : 0;
    bool ansi = false;
    switch (m) {
    case 0x0001 /* WM_CREATE */: {
        struct CS_ { void *p; HINSTANCE i; HMENU m; HWND par; int cy, cx, y, x; LONG st; const void *n, *c; DWORD ex; };
        CS_ cs = {};
        bool has_cs = lp && tt_mem_readable((const void *)lp, sizeof cs);
        if (has_cs) memcpy(&cs, (const void *)lp, sizeof cs);
        if (s->parent && pSm) {
            LRESULT nf = pSm(s->parent, 0x0055 /* WM_NOTIFYFORMAT */, (WPARAM)h, 3 /* NF_QUERY */);
            if (s->dead) return -1;
            s->unicode = (nf == 2);
        }
        DWORD cbs = s->style & 3u;
        if (!cbs) cbs = 2 /* CBS_DROPDOWN */;
        DWORD cstyle = 0x40000000u /* WS_CHILD */ | 0x10000000u /* WS_VISIBLE */ | 0x04000000u /* WS_CLIPSIBLINGS */ | 0x02000000u /* WS_CLIPCHILDREN */
                     | 0x0010u /* CBS_OWNERDRAWFIXED */ | (cbs == 1u ? 1u : 3u /* CBS_DROPDOWNLIST */)
                     | (s->style & 0x00000CC0u /* CBS_AUTOHSCROLL | CBS_OEMCONVERT | CBS_NOINTEGRALHEIGHT | CBS_DISABLENOSCROLL */);
        int cw = has_cs ? cs.cx : 100, ch = has_cs ? cs.cy : 100;
        HINSTANCE cinst = has_cs ? cs.i : nullptr;
        if (pCw) {
            s->combo = pCw(0, (const WCHAR *)u"ComboBox", nullptr, cstyle, 0, 0, cw, ch, h, (HMENU)1000, cinst, nullptr);
            if (s->dead) return -1;
            if (cbs != 3u && s->combo) {
                RECT rc = {}; if (pGcr) pGcr(s->combo, &rc);
                int ew = (rc.right - rc.left) > 24 ? (rc.right - rc.left) - 22 : 10;
                int eh = (rc.bottom - rc.top) > 6 ? (rc.bottom - rc.top) - 6 : 16;
                s->edit = pCw(0, (const WCHAR *)u"Edit", nullptr, 0x40000000u | 0x10000000u | 0x80u /* ES_AUTOHSCROLL */,
                              3, 3, ew, eh, s->combo, (HMENU)1001, cinst, nullptr);
                if (s->dead) return -1;
            }
        }
        static void *ss_slot_;
        auto pSs = (ss_t)tt_cached_builtin(&ss_slot_, "comctl32", "SetWindowSubclass");
        if (pSs) {
            if (s->combo) pSs(s->combo, (void *)comboex_child_sub, 1, (DWORD_PTR)h);
            if (s->edit) pSs(s->edit, (void *)comboex_child_sub, 1, (DWORD_PTR)h);
        }
        RECT wr = {};
        if (s->combo && pGwr && pGwr(s->combo, &wr) && wr.bottom > wr.top) s->closed_h = wr.bottom - wr.top;
        if (cbs != 1u && pSwp) pSwp(h, nullptr, 0, 0, cw, s->closed_h, 0x0016 /* SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE */);
        return s->dead ? -1 : 0;
    }
    case 0x0082 /* WM_NCDESTROY */: {
        tt::ctl_detach<comboex_state>(h);
        return pDwp ? pDwp(h, m, wp, lp) : 0;
    }
    case 0x0046 /* WM_WINDOWPOSCHANGING */: {
        if (!lp || !tt_mem_writable((void *)lp, sizeof(CBE_WINDOWPOS_))) return 0;
        CBE_WINDOWPOS_ *p = (CBE_WINDOWPOS_ *)lp;
        if (!(p->flags & 1 /* SWP_NOSIZE */) && (s->style & 3u) != 1u && s->closed_h > 0)
            p->cy = s->closed_h;
        return 0;
    }
    case 0x0005 /* WM_SIZE */: {
        int w = (short)(lp & 0xFFFF);
        if (s->combo && pSwp) pSwp(s->combo, nullptr, 0, 0, w, s->closed_h, 0x0016);
        if (!s->dead && s->edit && pSwp) pSwp(s->edit, nullptr, 3, 3, w > 24 ? w - 24 : 10, s->closed_h > 6 ? s->closed_h - 6 : 16, 0x0016);
        return 0;
    }
    case 0x0007 /* WM_SETFOCUS */:
        if (pSf) pSf(s->edit ? s->edit : s->combo);
        return 0;
    case 0x0111 /* WM_COMMAND */: {
        HWND from = (HWND)lp;
        WORD code = (WORD)((wp >> 16) & 0xFFFF);
        if (from == s->combo) {
            int sel = (s->combo && pSm) ? (int)pSm(s->combo, 0x0147 /* CB_GETCURSEL */, 0, 0) : -1;
            if (s->dead) return 0;
            if (code == 1 /* CBN_SELCHANGE */ || code == 9 /* CBN_SELENDOK */ || code == 8 /* CBN_CLOSEUP */) {
                if (s->edit && sel >= 0 && sel < (int)s->items.size() && pSm) {
                    tt::BoxVec<WCHAR> txt;
                    if (txt.v) {
                        if (s->items[(size_t)sel].has_text) {
                            const auto &src = s->items[(size_t)sel].text;
                            if (tt::try_vec_grow(*txt.v, src.size() + 1)) txt.v->assign(src.begin(), src.end());
                        }
                        if (tt::try_vec_grow(*txt.v, txt.v->size() + 1)) txt.v->push_back(0);
                        pSm(s->edit, 0x000C /* WM_SETTEXT */, 0, (LPARAM)(txt.v->empty() ? (const WCHAR *)u"" : txt.v->data()));
                    }
                    if (s->dead) return 0;
                }
                if (code == 8 /* CBN_CLOSEUP */) {
                    if (s->edit && pSf) pSf(s->edit);
                    if (s->dead) return 0;
                    comboex_send_endedit(s, sel, 4 /* CBENF_DROPDOWN */);
                    if (s->dead) return 0;
                }
            }
            if (HWND par = comboex_notify_target(s); par && pSm) {
                UINT_PTR id = pId ? (UINT_PTR)pId(h) : 0;
                pSm(par, 0x0111, (WPARAM)((id & 0xFFFF) | ((DWORD)code << 16)), (LPARAM)h);
            }
        }
        return 0;
    }
    case 0x0401 /* CBEM_INSERTITEMA */: ansi = true; [[fallthrough]];
    case 0x040B /* CBEM_INSERTITEMW */: {
        if (!lp || !tt_mem_readable((const void *)lp, sizeof(COMBOBOXEXITEM_))) return -1;
        COMBOBOXEXITEM_ ci = {}; memcpy(&ci, (const void *)lp, sizeof ci);
        int n = (int)s->items.size();
        int idx = (int)ci.iItem;
        if (idx == -1) idx = n;
        if (idx < 0 || idx > n) return -1;
        LPARAM item_lp = 0;
        {
            comboex_item it;
            if (ci.mask & CBEIF_TEXT_) it.text = cbe_text_in(ci.pszText, ansi, &it.text_cb, &it.has_text);
            if (ci.mask & CBEIF_IMAGE_) it.image = ci.iImage;
            if (ci.mask & CBEIF_SELECTEDIMAGE_) it.sel_image = ci.iSelectedImage;
            if (ci.mask & CBEIF_OVERLAY_) it.overlay = ci.iOverlay;
            if (ci.mask & CBEIF_INDENT_) it.indent = ci.iIndent;
            if (ci.mask & CBEIF_LPARAM_) it.lparam = ci.lParam;
            item_lp = it.lparam;
            s->items.insert(s->items.begin() + idx, std::move(it));
        }
        if (s->combo && pSm) pSm(s->combo, 0x014A /* CB_INSERTSTRING */, (WPARAM)idx, item_lp);
        return s->dead ? -1 : idx;
    }
    case 0x0144 /* CBEM_DELETEITEM / CB_DELETESTRING */: {
        int idx = (int)wp;
        if (idx < 0 || idx >= (int)s->items.size()) return -1;
        s->items.erase(s->items.begin() + idx);
        if (s->combo && pSm) pSm(s->combo, 0x0144, (WPARAM)idx, 0);
        return s->dead ? -1 : (LRESULT)s->items.size();
    }
    case 0x0404 /* CBEM_GETITEMA */: ansi = true; [[fallthrough]];
    case 0x040D /* CBEM_GETITEMW */: {
        if (!lp || !tt_mem_writable((void *)lp, sizeof(COMBOBOXEXITEM_))) return FALSE;
        COMBOBOXEXITEM_ ci = {}; memcpy(&ci, (const void *)lp, sizeof ci);
        auto get_it = [&]() -> comboex_item * {
            if (ci.iItem == -1) return &s->edit_item;
            if (ci.iItem >= 0 && ci.iItem < (INT_PTR)s->items.size()) return &s->items[(size_t)ci.iItem];
            return nullptr;
        };
        comboex_item *it = get_it();
        if (!it) return FALSE;
        UINT cb_mask = 0;
        if ((ci.mask & CBEIF_TEXT_) && it->text_cb) cb_mask |= CBEIF_TEXT_;
        if ((ci.mask & CBEIF_IMAGE_) && it->image == -1) cb_mask |= CBEIF_IMAGE_;
        if ((ci.mask & CBEIF_SELECTEDIMAGE_) && it->sel_image == -1) cb_mask |= CBEIF_SELECTEDIMAGE_;
        if ((ci.mask & CBEIF_OVERLAY_) && it->overlay == -1) cb_mask |= CBEIF_OVERLAY_;
        if ((ci.mask & CBEIF_INDENT_) && it->indent == -1) cb_mask |= CBEIF_INDENT_;
        if (HWND par = comboex_notify_target(s); cb_mask && par && pSm) {
            NMCOMBOBOXEX_ nm = {};
            UINT_PTR id = pId ? (UINT_PTR)pId(h) : 0;
            nm.hdr = { h, id, (UINT)(s->unicode ? -807 /* CBEN_GETDISPINFOW */ : -800 /* CBEN_GETDISPINFOA */) };
            nm.ceItem.mask = cb_mask;
            nm.ceItem.iItem = ci.iItem;
            nm.ceItem.lParam = it->lparam;
            nm.ceItem.iImage = it->image;
            nm.ceItem.iSelectedImage = it->sel_image;
            nm.ceItem.iOverlay = it->overlay;
            nm.ceItem.iIndent = (it->indent == -1) ? 0 : it->indent;
            WCHAR tbufW[261] = {}; char tbufA[261] = {};   /* one more than cchTextMax: a parent may fill all of it */
            if (cb_mask & CBEIF_TEXT_) {
                nm.ceItem.pszText = s->unicode ? (void *)tbufW : (void *)tbufA;
                nm.ceItem.cchTextMax = std::clamp(ci.cchTextMax, 0, 260);
            }
            pSm(par, 0x004E /* WM_NOTIFY */, id, (LPARAM)&nm);
            if (s->dead) return FALSE;
            it = get_it();
            bool store = (nm.ceItem.mask & CBEIF_DI_SETITEM_) != 0;
            if (cb_mask & CBEIF_TEXT_) {
                bool dummy_cb = false, dummy_has = false;
                std::u16string got = cbe_text_in(nm.ceItem.pszText, !s->unicode, &dummy_cb, &dummy_has);
                if (store && it) { it->text = got; it->text_cb = false; it->has_text = dummy_has; }
                if (ci.pszText && ci.cchTextMax > 0) cbe_text_out(got, ci.pszText, ci.cchTextMax, ansi);
            }
            if (cb_mask & CBEIF_IMAGE_) { ci.iImage = nm.ceItem.iImage; if (store && it) it->image = nm.ceItem.iImage; }
            if (cb_mask & CBEIF_SELECTEDIMAGE_) { ci.iSelectedImage = nm.ceItem.iSelectedImage; if (store && it) it->sel_image = nm.ceItem.iSelectedImage; }
            if (cb_mask & CBEIF_OVERLAY_) { ci.iOverlay = nm.ceItem.iOverlay; if (store && it) it->overlay = nm.ceItem.iOverlay; }
            if (cb_mask & CBEIF_INDENT_) { ci.iIndent = nm.ceItem.iIndent; if (store && it) it->indent = nm.ceItem.iIndent; }
            if (!it) { memcpy((void *)lp, &ci, sizeof ci); return TRUE; }
        }
        if ((ci.mask & CBEIF_TEXT_) && !(cb_mask & CBEIF_TEXT_)) {
            if (!it->has_text || it->text.empty()) {
                if (ci.pszText && ci.cchTextMax > 0) cbe_text_out(u"", ci.pszText, ci.cchTextMax, ansi);
            } else if (ci.pszText && ci.cchTextMax > 0) {
                cbe_text_out(it->text, ci.pszText, ci.cchTextMax, ansi);
            }
        }
        if ((ci.mask & CBEIF_IMAGE_) && !(cb_mask & CBEIF_IMAGE_)) ci.iImage = it->image;
        if ((ci.mask & CBEIF_SELECTEDIMAGE_) && !(cb_mask & CBEIF_SELECTEDIMAGE_)) ci.iSelectedImage = it->sel_image;
        if ((ci.mask & CBEIF_OVERLAY_) && !(cb_mask & CBEIF_OVERLAY_)) ci.iOverlay = it->overlay;
        if ((ci.mask & CBEIF_INDENT_) && !(cb_mask & CBEIF_INDENT_)) ci.iIndent = it->indent;
        if (ci.mask & CBEIF_LPARAM_) ci.lParam = it->lparam;
        memcpy((void *)lp, &ci, sizeof ci);
        return TRUE;
    }
    case 0x0405 /* CBEM_SETITEMA */: ansi = true; [[fallthrough]];
    case 0x040C /* CBEM_SETITEMW */: {
        if (!lp || !tt_mem_readable((const void *)lp, sizeof(COMBOBOXEXITEM_))) return FALSE;
        COMBOBOXEXITEM_ ci = {}; memcpy(&ci, (const void *)lp, sizeof ci);
        auto get_it = [&]() -> comboex_item * {
            if (ci.iItem == -1) return &s->edit_item;
            if (ci.iItem >= 0 && ci.iItem < (INT_PTR)s->items.size()) return &s->items[(size_t)ci.iItem];
            return nullptr;
        };
        comboex_item *it = get_it();
        if (!it) return FALSE;
        if (ci.mask & CBEIF_IMAGE_) it->image = ci.iImage;
        if (ci.mask & CBEIF_SELECTEDIMAGE_) it->sel_image = ci.iSelectedImage;
        if (ci.mask & CBEIF_OVERLAY_) it->overlay = ci.iOverlay;
        if (ci.mask & CBEIF_INDENT_) it->indent = ci.iIndent;
        if (ci.mask & CBEIF_LPARAM_) it->lparam = ci.lParam;
        if (ci.mask & CBEIF_TEXT_) {
            it->text = cbe_text_in(ci.pszText, ansi, &it->text_cb, &it->has_text);
            if (ci.iItem == -1 && s->edit && pSm) {
                if (ansi && pSmA) {
                    char *abuf = tt_w2a((const WCHAR *)it->text.c_str(), -1, tt_acp);
                    tt::UnwindUndo a_undo(abuf, free);
                    pSmA(s->edit, 0x000C /* WM_SETTEXT */, 0, (LPARAM)(abuf ? abuf : ""));
                    a_undo.end();
                    free(abuf);
                } else {
                    tt::BoxVec<WCHAR> edit_txt;
                    if (edit_txt.v) {
                        if (tt::try_vec_grow(*edit_txt.v, it->text.size() + 1)) {
                            edit_txt.v->assign(it->text.begin(), it->text.end());
                            edit_txt.v->push_back(0);
                        }
                        pSm(s->edit, 0x000C /* WM_SETTEXT */, 0, (LPARAM)(edit_txt.v->empty() ? (const WCHAR *)u"" : edit_txt.v->data()));
                    }
                }
                if (s->dead) return TRUE;
                if (s->edit) {
                    pSm(s->edit, 0x00B1 /* EM_SETSEL */, 0, 0);
                    if (!s->dead && s->edit) pSm(s->edit, 0x00B1 /* EM_SETSEL */, 0, (LPARAM)-1);
                }
            }
        }
        return TRUE;
    }
    case 0x0030 /* WM_SETFONT */:
        if (s->combo && pSm) pSm(s->combo, m, wp, lp);
        if (s->edit && pSm) pSm(s->edit, m, wp, lp);
        return 0;
    case 0x0031 /* WM_GETFONT */:
        return s->combo && pSm ? pSm(s->combo, m, 0, 0) : 0;
    case 0x0402 /* CBEM_SETIMAGELIST */: { HANDLE o = s->himl; s->himl = (HANDLE)lp; return (LRESULT)o; }
    case 0x0403 /* CBEM_GETIMAGELIST */: return (LRESULT)s->himl;
    case 0x0406 /* CBEM_GETCOMBOCONTROL */: return (LRESULT)s->combo;
    case 0x0407 /* CBEM_GETEDITCONTROL */: return (LRESULT)s->edit;
    case 0x0408 /* CBEM_SETEXSTYLE */:
    case 0x040E /* CBEM_SETEXTENDEDSTYLE */: {
        DWORD o = s->ex_style, mask = wp ? (DWORD)wp : 0xFFFFFFFFu;
        s->ex_style = (s->ex_style & ~mask) | ((DWORD)lp & mask);
        return o;
    }
    case 0x0409 /* CBEM_GETEXTENDEDSTYLE */: return s->ex_style;
    case 0x040A /* CBEM_HASEDITCHANGED */: return s->edit_changed;
    case 0x2005 /* CBEM_SETUNICODEFORMAT */: { bool o = s->unicode; s->unicode = wp != 0; return o; }
    case 0x2006 /* CBEM_GETUNICODEFORMAT */: return s->unicode;
    case 0x2009 /* CCM_SETNOTIFYWINDOW */: { HWND o = comboex_notify_target(s); s->notify_hwnd = (HWND)wp; return (LRESULT)o; }
    case 0x0148 /* CB_GETLBTEXT */: {
        int idx = (int)wp;
        if (idx < 0 || idx >= (int)s->items.size() || !lp) return -1;
        const auto &it = s->items[(size_t)idx];
        tt_window *w = tt_window_get(h);
        bool is_u = !w || w->unicode;
        if (!it.has_text || it.text.empty()) {
            if (!tt_mem_writable((void *)lp, is_u ? sizeof(WCHAR) : 1)) return -1;
            if (is_u) *(WCHAR *)lp = 0; else *(char *)lp = 0;
            return 0;
        }
        if (is_u) {
            if (!tt_mem_writable((void *)lp, (it.text.size() + 1) * sizeof(WCHAR))) return -1;
            memcpy((void *)lp, it.text.data(), it.text.size() * sizeof(WCHAR));
            ((WCHAR *)lp)[it.text.size()] = 0;
            return (LRESULT)it.text.size();
        }
        tt::A8 a((const WCHAR *)it.text.c_str());
        if (!a.c_str()) return -1;
        size_t len = strlen(a.c_str());
        if (!tt_mem_writable((void *)lp, len + 1)) return -1;
        memcpy((void *)lp, a.c_str(), len + 1);
        return (LRESULT)len;
    }
    case 0x0149 /* CB_GETLBTEXTLEN */: {
        int idx = (int)wp;
        if (idx < 0 || idx >= (int)s->items.size()) return -1;
        const auto &it = s->items[(size_t)idx];
        if (!it.has_text || it.text.empty()) return 0;
        tt_window *w = tt_window_get(h);
        if (!w || w->unicode) return (LRESULT)it.text.size();
        tt::A8 a((const WCHAR *)it.text.c_str());
        return a.c_str() ? (LRESULT)strlen(a.c_str()) : -1;
    }
    case 0x014B /* CB_RESETCONTENT */:
        s->items.clear();
        return s->combo && pSm ? pSm(s->combo, m, wp, lp) : TRUE;
    default:
        if ((m >= 0x0140 && m <= 0x0165) || m == 0x1701 || m == 0x1702)
            return s->combo && pSm ? pSm(s->combo, m, wp, lp) : 0;
        break;
    }
    return pDwp ? pDwp(h, m, wp, lp) : 0;
}
}
TT_IMAGE_PROCS("comctl32", wndproc_comboex, (void *)comboex_proc)
static WNDPROC_ tt_comboex_proc(void) { return comboex_proc; }

static bool register_one_class(size_t i, bool v6)
{
    typedef LRESULT (WINAPI *dwp_t)(HWND, UINT, WPARAM, LPARAM);
    struct WNDCLASSW_ { UINT style; WNDPROC_ proc; int cbClsExtra, cbWndExtra; HINSTANCE inst; HANDLE icon, cursor, brush; const WCHAR *menu, *name; };
    typedef WORD (WINAPI *rc_t)(const WNDCLASSW_ *);
    static void *rc_slot_; rc_t const rc = (rc_t)tt_cached_builtin(&rc_slot_, "user32", "RegisterClassW");
    dwp_t dwp = (dwp_t)U32_FN("DefWindowProcW");
    if (!rc || !dwp || i >= sizeof(class_names) / sizeof(*class_names)) return false;
    const char *n = class_names[i];
    if (!strcmp(n, "SysLink") && !v6) return false;
    extern WNDPROC_ tt_listview_proc(void), tt_header_proc(void), tt_treeview_proc(void), tt_progress_proc(void), tt_status_proc(void),
        tt_trackbar_proc(void), tt_updown_proc(void), tt_hotkey_proc(void), tt_tooltip_proc(void), tt_toolbar_proc(void), tt_tab_proc(void), tt_syslink_proc(void), tt_monthcal_proc(void);
    static const struct { const char *name; WNDPROC_ (*proc)(void); } procs[] = {
        { "SysListView32", tt_listview_proc }, { "SysHeader32", tt_header_proc }, { "SysTreeView32", tt_treeview_proc },
        { "msctls_progress32", tt_progress_proc }, { "msctls_statusbar32", tt_status_proc }, { "msctls_trackbar32", tt_trackbar_proc },
        { "msctls_updown32", tt_updown_proc }, { "msctls_hotkey32", tt_hotkey_proc }, { "tooltips_class32", tt_tooltip_proc },
        { "ToolbarWindow32", tt_toolbar_proc }, { "SysTabControl32", tt_tab_proc }, { "SysLink", tt_syslink_proc },
        { "SysMonthCal32", tt_monthcal_proc }, { "SysAnimate32", tt_animate_proc }, { "SysPager", tt_pager_proc },
        { "ReBarWindow32", tt_rebar_proc }, { "SysIPAddress32", tt_ipaddress_proc }, { "SysDateTimePick32", tt_datetime_proc },
        { "ComboBoxEx32", tt_comboex_proc }, { "NativeFontCtl", tt_nativefont_proc },
    };
    UINT st = class_styles[i];
    if (!strcmp(n, "tooltips_class32")) st = v6 ? (CS_D_ | CS_H_ | CS_V_ | CS_DROPSHADOW_) : (CS_D_ | 0x800u /* CS_SAVEBITS */);
    WCHAR *w = tt_u2w(n, -1);
    WNDCLASSW_ wc = {};
    wc.style = 0x4000 /* CS_GLOBALCLASS */ | st; wc.proc = (WNDPROC_)dwp; wc.cbWndExtra = sizeof(void *); wc.name = w;
    for (const auto &p : procs) if (!strcmp(n, p.name)) wc.proc = p.proc();
    if (wc.proc != (WNDPROC_)dwp) wc.cursor = ((HANDLE (WINAPI *)(HINSTANCE, const WCHAR *))U32_FN("LoadCursorW"))(nullptr, (const WCHAR *)(ULONG_PTR)32512 /* IDC_ARROW */);
    DWORD saved_gle = tt_get_last_error();
    WORD atom = rc(&wc);
    bool ok = atom != 0 || tt_get_last_error() == 1410 /* ERROR_CLASS_ALREADY_EXISTS */;
    if (ok) tt_set_last_error(saved_gle);
    free(w);
    return ok;
}
static uint8_t comctl32_mod_loaded;
static void ensure_comctl32_loaded(bool v6)
{
    /* Ensure comctl32.dll is loaded before RegisterClassW (outside pthread_once to avoid
     * AB-BA deadlock with tt_loader_lock / DllMain) so TT_IMAGE_PROCS thunks resolve into comctl32. */
    uint8_t bit = v6 ? 2u : 1u;
    if (!(__atomic_load_n(&comctl32_mod_loaded, __ATOMIC_ACQUIRE) & bit)) {
        DWORD saved_gle = tt_get_last_error();
        if (tt_load_library("comctl32.dll", nullptr))
            __atomic_fetch_or(&comctl32_mod_loaded, bit, __ATOMIC_RELEASE);
        tt_set_last_error(saved_gle);
    }
}
static void register_classes(void)
{
    bool v6 = comctl_v6_active();
    ensure_comctl32_loaded(v6);
    for (size_t i = 0; i < sizeof(class_names) / sizeof(*class_names); i++) register_one_class(i, v6);
}
/* registers the classes when name is one of them (user32.cpp, a window of a class nobody registered) */
void *tt_comctl32_syslink_proc(void)
{
    ensure_comctl32_loaded(false);
    extern WNDPROC_ tt_syslink_proc(void);
    return (void *)tt_syslink_proc();
}
bool tt_comctl32_register(const WCHAR *name)
{
    if (!name || (uintptr_t)name < 0x10000u) return false;
    bool v6 = comctl_v6_active();
    for (size_t idx = 0; idx < sizeof(class_names) / sizeof(*class_names); idx++) {
        const char *n = class_names[idx];
        size_t i = 0;
        while (n[i] && tt_downcase16_hot((WCHAR)(unsigned char)n[i]) == tt_downcase16_hot(name[i])) i++;
        if (!n[i] && !name[i]) {
            if (!strcmp(n, "SysLink") && !v6) return false;
            ensure_comctl32_loaded(v6);
            return register_one_class(idx, v6);
        }
    }
    return false;
}
/* also used by tooltips.cpp (TTM_ADJUSTRECT margins differ by version) */
bool comctl_v6_active()
{
    typedef BOOL (WINAPI *facss_t)(DWORD, const void *, ULONG, LPCWSTR, void *);
    if (auto pFind = (facss_t)TT_CACHED_FN("kernel32", "FindActCtxSectionStringW")) {
        struct { ULONG cbSize; DWORD pad[31]; } kd = {};
        kd.cbSize = sizeof kd;
        DWORD saved = tt_get_last_error();
        bool v6 = pFind(0, nullptr, 2 /* ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION */, (LPCWSTR)u"comctl32.dll", &kd) != 0;
        tt_set_last_error(saved);
        return v6;
    }
    return false;
}
static uint8_t icc_classes_ready;
static WINAPI __attribute__((noinline, cold)) void init_common_controls_slow(void)
{
    register_classes();
    __atomic_store_n(&icc_classes_ready, 1, __ATOMIC_RELEASE);
}
static WINAPI __attribute__((no_stack_protector)) void tt_InitCommonControls(void)
{
    if (__builtin_expect(__atomic_load_n(&icc_classes_ready, __ATOMIC_ACQUIRE), 1)) return;
    init_common_controls_slow();
}
static WINAPI BOOL tt_InitCommonControlsEx(const DWORD *icc)
{
    if (!icc || !tt_mem_readable(icc, 8) || icc[0] != 8) return FALSE;
    DWORD flags = icc[1];
    register_classes();
    /* Win11 26100 (p14.ctrl.init.bad_class, p8s5/nfc_class): v5 rejects v6-only ICC_STANDARD_CLASSES (0x4000)
     * and ICC_LINK_CLASS (0x8000) while still registering valid v5 classes, and ignores bits >= 0x10000. */
    if (!comctl_v6_active() && (flags & 0x0000C000u)) return FALSE;
    return TRUE;
}
static WORD mui_lang;
static WINAPI void tt_InitMUILanguage(WORD lang) { __atomic_store_n(&mui_lang, lang, __ATOMIC_RELEASE); }
static WINAPI WORD tt_GetMUILanguage(void) { return __atomic_load_n(&mui_lang, __ATOMIC_ACQUIRE); }

/* ================================================================== subclassing */

static WINAPI LRESULT subclass_wndproc(HWND h, UINT msg, WPARAM w, LPARAM l);

namespace {
enum ChainState : uint8_t { CHAIN_INSTALLING, CHAIN_INSTALLED, CHAIN_UNINSTALLING, CHAIN_DEAD, CHAIN_REAPING, CHAIN_ERASED };
struct subclass { SUBCLASSPROC_ proc; UINT_PTR id; DWORD_PTR ref; bool removed; };
struct subclass_chain {
    HWND hwnd = NULL;
    WNDPROC_ original = NULL;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;   /* lock order: chains_rw -> mu */
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    uint32_t waiters = 0;
    std::vector<subclass> procs;   /* procs.back() runs first */
    bool ansi = false;             /* the window's kind before subclassing */
    ChainState state = CHAIN_INSTALLING;
    bool pending_uninstall = false;
    bool destroyed = false;        /* WM_NCDESTROY observed: never cancel pending uninstall */
    bool restored = false;         /* restore_wndproc already restored GWLP_WNDPROC during uninstall */
    uint32_t active_calls = 0;     /* in-flight subclass_wndproc invocations holding procs indices */
    uint32_t refs = 1;
    subclass_chain *next_retired = nullptr;
    ~subclass_chain()
    {
        pthread_cond_destroy(&cv);
        pthread_mutex_destroy(&mu);
    }
};
static_assert(alignof(subclass_chain) >= 2, "low bit tags WM_NCDESTROY");
inline void chain_wake_locked(subclass_chain *c)
{
    if (c->waiters > 0) pthread_cond_broadcast(&c->cv);
}
void chain_ref(subclass_chain *c) { if (c) __atomic_add_fetch(&c->refs, 1u, __ATOMIC_RELAXED); }
void chain_unref(subclass_chain *c) { if (c && __atomic_sub_fetch(&c->refs, 1u, __ATOMIC_ACQ_REL) == 0) delete c; }
pthread_rwlock_t chains_rw = PTHREAD_RWLOCK_INITIALIZER;
std::unordered_map<HWND, subclass_chain *> *chains;
subclass_chain *retired_chains = nullptr;
void drain_retired_chains();
TT_RETIRE_DRAIN_HOOK(comctl32_chains_retire_hook, drain_retired_chains)
void repush_retired_chains(void *p)
{
    auto *rem = static_cast<subclass_chain *>(p);
    if (!rem) return;
    subclass_chain *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    subclass_chain *head = __atomic_load_n(&retired_chains, __ATOMIC_RELAXED);
    do { tail->next_retired = head; }
    while (!__atomic_compare_exchange_n(&retired_chains, &head, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&comctl32_chains_retire_hook);
}
void drain_retired_chains()
{
    if (__builtin_expect(!__atomic_load_n(&retired_chains, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&comctl32_chains_retire_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_chains, /*at_end=*/true);
    subclass_chain *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&retired_chains, (subclass_chain *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        subclass_chain *next = nullptr;
        {
            tt::NoStop ns;
            next = list->next_retired;
            repush.held(next);
            list->next_retired = nullptr;
        }
        delete list;
        list = next;
    }
    repush.end();
}
void chain_unref_unwind(subclass_chain *c)
{
    if (c && __atomic_sub_fetch(&c->refs, 1u, __ATOMIC_ACQ_REL) == 0) {
        subclass_chain *head = __atomic_load_n(&retired_chains, __ATOMIC_RELAXED);
        do { c->next_retired = head; }
        while (!__atomic_compare_exchange_n(&retired_chains, &head, c, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&comctl32_chains_retire_hook);
    }
}
/* DefSubclassProc continues from the subclass currently running on this thread (borrowed ref: caller holds guarded ref for call_chain) */
struct active { HWND hwnd; subclass_chain *chain; int level; };
static tt::FiberObj<std::vector<active>> running;

/* Returns true if subclass_wndproc was restored (or window is gone), false if an external proc sits on top. */
bool restore_wndproc(HWND h, WNDPROC_ orig, bool ansi)
{
    typedef LONG_PTR (WINAPI *gwl_t)(HWND, int);
    typedef LONG_PTR (WINAPI *swl_t)(HWND, int, LONG_PTR);
    static void *gwl_slot_, *swl_slot_, *swla_slot_;
    gwl_t const gwl = (gwl_t)tt_cached_builtin(&gwl_slot_, "user32", "GetWindowLongPtrW");
    swl_t const swl = (swl_t)tt_cached_builtin(&swl_slot_, "user32", "SetWindowLongPtrW"), swla = (swl_t)tt_cached_builtin(&swla_slot_, "user32", "SetWindowLongPtrA");
    if (!orig) return true;
    WNDPROC_ cur = gwl ? (WNDPROC_)gwl(h, -4 /* GWLP_WNDPROC */) : NULL;
    if (!cur || cur == orig) return true;
    const void *cur_t = tt_builtin_thunk_target((const void *)cur);
    const void *orig_t = tt_builtin_thunk_target((const void *)orig);
    if (cur_t && cur_t == orig_t) return true;
    if (cur_t != (const void *)subclass_wndproc) return false;
    (ansi ? swla : swl)(h, -4 /* GWLP_WNDPROC */, (LONG_PTR)orig);
    return true;
}

void abort_chain_uninstall(void *p)
{
    uintptr_t v = (uintptr_t)p;
    auto *c = (subclass_chain *)(v & ~(uintptr_t)1);
    if (!c) return;
    if (v & 1u) {
        tt::PlainLock pl(c->mu);
        if (c->state == CHAIN_UNINSTALLING) {
            if (c->procs.empty()) {
                c->state = CHAIN_DEAD;
            } else {
                c->state = CHAIN_INSTALLED;
                c->pending_uninstall = false;
            }
            chain_wake_locked(c);
        }
    }
    chain_unref_unwind(c);
}

void abort_chain_reap(void *p)
{
    uintptr_t v = (uintptr_t)p;
    auto *c = (subclass_chain *)(v & ~(uintptr_t)1);
    if (!c) return;
    if (v & 1u) {
        tt::PlainLock pl(c->mu);
        if (c->state == CHAIN_REAPING) {
            c->state = CHAIN_DEAD;
            chain_wake_locked(c);
        }
    }
    chain_unref_unwind(c);
}

void abort_chain_wait(void *p)
{
    uintptr_t v = (uintptr_t)p;
    auto *c = (subclass_chain *)(v & ~(uintptr_t)1);
    if (!c) return;
    if (v & 1u) {
        tt::PlainLock pl(c->mu);
        if (c->waiters > 0) c->waiters--;
    }
    chain_unref_unwind(c);
}

void abort_subclass_call_end(void *p)
{
    if (!p || !tt_unwind_ending) return;
    uintptr_t v = (uintptr_t)p;
    auto *c = (subclass_chain *)(v & ~(uintptr_t)1);
    bool is_ncdestroy = (v & 1u) != 0;
    {
        tt::PlainLock pl(c->mu);
        if (is_ncdestroy) {
            c->destroyed = true;
            c->pending_uninstall = true;
            for (subclass &s : c->procs) s.removed = true;
        }
        if (c->active_calls > 0 && --c->active_calls == 0) {
            auto &vp = c->procs;
            vp.erase(std::remove_if(vp.begin(), vp.end(), [](const subclass &s) { return s.removed; }), vp.end());
            if ((c->pending_uninstall || vp.empty()) && c->state == CHAIN_INSTALLED) {
                c->state = CHAIN_DEAD;
                chain_wake_locked(c);
            }
        }
    }
    chain_unref_unwind(c);
}

bool reap_dead_chain(HWND h, WNDPROC_ *orig_out = nullptr)
{
    subclass_chain *dead = nullptr;
    bool was_destroyed = false;
    tt::UnwindUndo reap_undo((void *)nullptr, abort_chain_reap, /*at_end=*/true);
    {
        tt::SysvScopedRdLock rlk(chains_rw);
        if (!chains) return false;
        auto it = chains->find(h);
        if (it == chains->end()) return false;
        dead = it->second;
        chain_ref(dead);
        reap_undo.held(dead);
    }
    bool reaping = false;
    {
        tt::NoStop ns;
        {
            tt::SysvScopedLock lk(dead->mu);
            if (dead->state == CHAIN_DEAD) {
                was_destroyed = dead->destroyed;
                dead->state = CHAIN_REAPING;
                reap_undo.held((void *)((uintptr_t)dead | 1u));
                reaping = true;
            } else {
                reap_undo.end();
            }
        }
        if (!reaping) chain_unref(dead);
    }
    if (!reaping) return false;
    WNDPROC_ dorig = __atomic_load_n(&dead->original, __ATOMIC_ACQUIRE);
    if (orig_out) *orig_out = dorig;
    bool restored = __atomic_load_n(&dead->restored, __ATOMIC_ACQUIRE) || (dorig && restore_wndproc(h, dorig, dead->ansi));
    if (restored || was_destroyed) {
        typedef HANDLE (WINAPI *rmprop_t)(HWND, const WCHAR *);
        static void *rmprop_slot_;
        if (auto rmprop = (rmprop_t)tt_cached_builtin(&rmprop_slot_, "user32", "RemovePropW"))
            rmprop(h, (const WCHAR *)u"CC32SubclassInfo");
    }
    subclass_chain *drop_map = nullptr;
    {
        tt::NoStop ns;
        {
            tt::SysvScopedWrLock wlk(chains_rw);
            tt::SysvScopedLock lk(dead->mu);
            if (restored || dead->destroyed || !dead->procs.empty() || !dorig) {
                if (chains) {
                    auto it = chains->find(h);
                    if (it != chains->end() && it->second == dead) {
                        drop_map = it->second;
                        chains->erase(it);
                    }
                }
                dead->state = CHAIN_ERASED;
            } else {
                dead->state = CHAIN_INSTALLED;
                dead->pending_uninstall = false;
            }
            reap_undo.end();
            chain_wake_locked(dead);
        }
        chain_unref(drop_map);
        chain_unref(dead);
    }
    return true;
}

/* Per-thread refcounted cache of recently seen subclass_chain pointers: eliminates global chains_rw
 * + hash lookup on every message while keeping 100% UAF safety via counted chain_ref ownership. */
struct SubclassTlsCache {
    static constexpr size_t N = 4;
    struct Slot { HWND h = NULL; subclass_chain *c = nullptr; } slots[N];
    size_t next = 0;

    subclass_chain *lookup_ref(HWND h)
    {
        for (size_t i = 0; i < N; i++) {
            if (slots[i].h == h && slots[i].c) {
                chain_ref(slots[i].c);
                return slots[i].c;
            }
        }
        return nullptr;
    }
    void put(HWND h, subclass_chain *c)
    {
        if (!h || !c) return;
        subclass_chain *drop = nullptr;
        {
            tt::NoStop ns;
            for (size_t i = 0; i < N; i++) {
                if (slots[i].h == h) {
                    if (slots[i].c == c) return;
                    drop = slots[i].c;
                    chain_ref(c);
                    slots[i].c = c;
                    break;
                }
            }
            if (!drop) {
                size_t idx = N;
                for (size_t i = 0; i < N; i++) if (!slots[i].c) { idx = i; break; }
                if (idx == N) idx = next++ % N;
                drop = slots[idx].c;
                chain_ref(c);
                slots[idx] = { h, c };
            }
        }
        chain_unref(drop);
    }
    void evict(HWND h)
    {
        subclass_chain *drop = nullptr;
        {
            tt::NoStop ns;
            for (size_t i = 0; i < N; i++) {
                if (slots[i].h == h) {
                    drop = slots[i].c;
                    slots[i] = { NULL, nullptr };
                    break;
                }
            }
        }
        chain_unref(drop);
    }
    ~SubclassTlsCache()
    {
        for (size_t i = 0; i < N; i++) {
            subclass_chain *c = slots[i].c;
            slots[i] = { NULL, nullptr };
            chain_unref(c);
        }
    }
};
static thread_local SubclassTlsCache tl_sub_cache;

void finish_subclass_call(subclass_chain *c, bool is_ncdestroy, tt::UnwindUndo *undo = nullptr, tt::UnwindUndo *end_undo = nullptr)
{
    HWND h = c->hwnd;
    WNDPROC_ orig = NULL; bool ansi = false, do_restore = false, was_destroyed = false;
    tt::UnwindUndo uninst_undo((void *)nullptr, abort_chain_uninstall, /*at_end=*/true);
    {
        tt::NoStop ns;
        {
            tt::SysvScopedLock lk(c->mu);
            if (undo) undo->end();
            if (end_undo) end_undo->end();
            if (is_ncdestroy) {
                c->destroyed = true;
                c->pending_uninstall = true;
                for (subclass &s : c->procs) s.removed = true;
            }
            if (--c->active_calls == 0) {
                auto &v = c->procs;
                v.erase(std::remove_if(v.begin(), v.end(), [](const subclass &s) { return s.removed; }), v.end());
                if ((c->pending_uninstall || v.empty()) && c->state == CHAIN_INSTALLED) {
                    c->state = CHAIN_UNINSTALLING;
                    __atomic_store_n(&c->restored, false, __ATOMIC_RELAXED);
                    uninst_undo.held((void *)((uintptr_t)c | 1u));
                    orig = c->original; ansi = c->ansi; was_destroyed = c->destroyed; do_restore = true;
                }
            }
        }
        if (!do_restore) { chain_unref(c); return; }
    }
    tl_sub_cache.evict(h);
    bool restored = restore_wndproc(h, orig, ansi);
    if (restored) __atomic_store_n(&c->restored, true, __ATOMIC_RELEASE);
    if (restored || was_destroyed) {
        typedef HANDLE (WINAPI *rmprop_t)(HWND, const WCHAR *);
        static void *rmprop_slot_;
        if (auto rmprop = (rmprop_t)tt_cached_builtin(&rmprop_slot_, "user32", "RemovePropW"))
            rmprop(h, (const WCHAR *)u"CC32SubclassInfo");
    }
    subclass_chain *drop = nullptr;
    {
        tt::NoStop ns;
        {
            tt::SysvScopedWrLock wlk(chains_rw);
            tt::SysvScopedLock lk(c->mu);
            if (restored || c->destroyed) {
                if (chains) {
                    auto it = chains->find(h);
                    if (it != chains->end() && it->second == c) { drop = it->second; chains->erase(it); }
                }
                c->state = CHAIN_ERASED;
            } else {
                c->state = CHAIN_INSTALLED;
                c->pending_uninstall = false;
            }
            uninst_undo.end();
            chain_wake_locked(c);
        }
        chain_unref(drop);
        chain_unref(c);
    }
}

LRESULT call_chain_resolved(subclass_chain *c, HWND h, int level, const subclass &s, WNDPROC_ original, UINT msg, WPARAM w, LPARAM l)
{
    typedef LRESULT (WINAPI *cwp_t)(WNDPROC_, HWND, UINT, WPARAM, LPARAM);
    static void *cwp_slot_; cwp_t const cwp = (cwp_t)tt_cached_builtin(&cwp_slot_, "user32", "CallWindowProcW");
    if (level < 0) return original ? cwp(original, h, msg, w, l) : 0;
    auto *rv = running.get();
    if (!rv) return 0;
    size_t base = 0;
    tt::UnwindUndo run_undo(
        [&] { auto *v = running.peek(); return (void *)(uintptr_t)(base = v ? v->size() : 0); },
        [](void *p) {
            size_t n = (size_t)(uintptr_t)p;
            if (auto *v = running.peek(); v && v->size() > n) v->resize(n);
        });
    if (!tt_code_callable((const void *)s.proc) || !tt::try_vec_grow(*rv, rv->size() + 1u)) {
        run_undo.back();
        if (rv->size() > base) rv->resize(base);
        return 0;
    }
    rv->push_back({ h, c, level });
    LRESULT r;
    { tt::AppCall app; r = s.proc(h, msg, w, l, s.id, s.ref); }
    run_undo.back();
    if (rv->size() > base) rv->resize(base);
    return r;
}

LRESULT call_chain(subclass_chain *c, HWND h, int level, UINT msg, WPARAM w, LPARAM l)
{
    subclass s = {}; WNDPROC_ original = NULL;
    {
        /* per-window lock only covers the lookup: procedures may send this window more messages */
        tt::SysvScopedLock lk(c->mu);
        original = c->original;
        if (level >= (int)c->procs.size()) level = (int)c->procs.size() - 1;
        while (level >= 0 && c->procs[(size_t)level].removed) level--;
        if (level >= 0) s = c->procs[(size_t)level];
    }
    return call_chain_resolved(c, h, level, s, original, msg, w, l);
}
}
static WINAPI LRESULT subclass_wndproc(HWND h, UINT msg, WPARAM w, LPARAM l)
{
    subclass_chain *c = nullptr;
    WNDPROC_ passthrough = NULL;
    subclass top_sub = {};
    WNDPROC_ top_orig = NULL;
    int top = -1;
    tt::UnwindUndo call_undo(nullptr, [](void *p) {
        uintptr_t v = (uintptr_t)p;
        if (v) finish_subclass_call((subclass_chain *)(v & ~(uintptr_t)1), (v & 1) != 0);
    });
    tt::UnwindUndo call_end_undo(nullptr, abort_subclass_call_end, /*at_end=*/true);
    tt::UnwindUndo cur_u(nullptr, abort_chain_wait, /*at_end=*/true);
    bool tried_tls = false;
    for (;;) {
        subclass_chain *cur = nullptr;
        bool from_tls = false;
        if (!tried_tls) {
            tried_tls = true;
            tt::NoStop ns;
            cur = tl_sub_cache.lookup_ref(h);
            if (cur) { cur_u.held(cur); from_tls = true; }
        }
        if (!cur) {
            tt::SysvScopedRdLock rlk(chains_rw);
            if (!chains) break;
            auto it = chains->find(h);
            if (it == chains->end()) break;
            cur = it->second;
            chain_ref(cur);
            cur_u.held(cur);
        }
        bool need_reap = false, retry = false;
        {
            tt::SysvScopedLock lk(cur->mu);
            while (cur->state == CHAIN_INSTALLING && !tt_process_only_exiter()) {
                cur->waiters++;
                cur_u.held((void *)((uintptr_t)cur | 1u));
                tt_cond_wait_look(&cur->cv, &cur->mu);
                cur->waiters--;
                cur_u.held(cur);
            }
            if (cur->state == CHAIN_ERASED) {
                retry = true;
            } else if (cur->state == CHAIN_DEAD) {
                passthrough = __atomic_load_n(&cur->original, __ATOMIC_ACQUIRE);
                need_reap = true;
            } else if (cur->state == CHAIN_UNINSTALLING || cur->state == CHAIN_REAPING) {
                passthrough = __atomic_load_n(&cur->original, __ATOMIC_ACQUIRE);
            } else if (cur->state == CHAIN_INSTALLED) {
                c = cur;
                cur = nullptr;
                c->active_calls++;
                void *tag = (void *)((uintptr_t)c | (msg == 0x0082 /* WM_NCDESTROY */ ? 1u : 0u));
                call_undo.held(tag);
                call_end_undo.held(tag);
                cur_u.held(nullptr);
                top_orig = c->original;
                top = (int)c->procs.size() - 1;
                while (top >= 0 && c->procs[(size_t)top].removed) top--;
                if (top >= 0) top_sub = c->procs[(size_t)top];
            }
        }
        if (cur) {
            if (from_tls) tl_sub_cache.evict(h);
            { tt::NoStop ns; cur_u.held(nullptr); chain_unref(cur); }
        } else if (c && !from_tls && msg != 0x0082 /* WM_NCDESTROY */) {
            tl_sub_cache.put(h, c);
        }
        if (retry) continue;
        if (need_reap) {
            if (reap_dead_chain(h, &passthrough)) break;
            continue;
        }
        break;
    }
    if (!c) {
        if (!passthrough) return 0;
        typedef LRESULT (WINAPI *cwp_t)(WNDPROC_, HWND, UINT, WPARAM, LPARAM);
        static void *cwp_slot_; cwp_t const cwp = (cwp_t)tt_cached_builtin(&cwp_slot_, "user32", "CallWindowProcW");
        return cwp(passthrough, h, msg, w, l);
    }
    LRESULT r = call_chain_resolved(c, h, top, top_sub, top_orig, msg, w, l);
    call_undo.back();
    if (msg == 0x0082 /* WM_NCDESTROY */) tl_sub_cache.evict(h);
    finish_subclass_call(c, msg == 0x0082 /* WM_NCDESTROY */, &call_undo, &call_end_undo);
    return r;
}
/* as a program reads it from a window with subclasses (GWLP_WNDPROC): a thunk in comctl32's image, as Windows'
 * master subclass procedure is (include/titania.h) */
TT_IMAGE_PROCS("comctl32", wndproc_subclass, (void *)subclass_wndproc)
extern const void *const tt_comctl32_subclass_proc = (const void *)subclass_wndproc;   /* takes Unicode on any window (user32_xlate.cpp) */
static WINAPI BOOL tt_SetWindowSubclass(HWND h, SUBCLASSPROC_ proc, UINT_PTR id, DWORD_PTR ref)
{
    tt_undo_left();
    drain_retired_chains();
    typedef BOOL (WINAPI *is_win_t)(HWND);
    static void *is_win_slot_;
    is_win_t const is_win = (is_win_t)tt_cached_builtin(&is_win_slot_, "user32", "IsWindow");
    if (!h || !proc || !tt_code_callable((const void *)proc) || (is_win && !is_win(h))) return FALSE;
    subclass_chain *fresh = nullptr;
    tt::UnwindUndo install_undo((void *)nullptr, [](void *p) {
        auto *c = (subclass_chain *)p;
        if (!c) return;
        {
            tt::PlainLock pl(c->mu);
            if (c->state == CHAIN_INSTALLING) c->state = CHAIN_DEAD;
            chain_wake_locked(c);
        }
        chain_unref_unwind(c);
    }, /*at_end=*/true);
    tt::UnwindUndo cur_u(nullptr, abort_chain_wait, /*at_end=*/true);
    for (;;) {
        subclass_chain *cur = nullptr;
        {
            tt::SysvScopedRdLock rlk(chains_rw);
            if (chains) {
                auto it = chains->find(h);
                if (it != chains->end()) { cur = it->second; chain_ref(cur); cur_u.held(cur); }
            }
        }
        if (!cur) {
            tt::SysvScopedWrLock wlk(chains_rw);
            if (!chains) {
                chains = new (std::nothrow) std::unordered_map<HWND, subclass_chain *>();
                if (!chains) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            }
            auto it = chains->find(h);
            if (it != chains->end()) {
                cur = it->second;
                chain_ref(cur);
                cur_u.held(cur);
            } else {
                subclass_chain *nc = new (std::nothrow) subclass_chain();
                if (!nc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                if (!tt::try_vec_grow(nc->procs, 1u) || !tt::try_hash_insert_probe(*chains)) {
                    delete nc;
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                nc->hwnd = h;
                nc->procs.push_back({ proc, id, ref, false });
                fresh = nc;               /* install_undo owns initial ref */
                chain_ref(nc);            /* map owns 1 ref */
                (*chains)[h] = nc;
                install_undo.held(nc);
                break;
            }
        }
        bool need_reap = false, retry = false, done = false;
        BOOL done_ret = FALSE;
        {
            tt::SysvScopedLock lk(cur->mu);
            while (cur->state != CHAIN_INSTALLED && cur->state != CHAIN_DEAD && cur->state != CHAIN_ERASED && !tt_process_only_exiter()) {
                cur->waiters++;
                cur_u.held((void *)((uintptr_t)cur | 1u));
                tt_cond_wait_look(&cur->cv, &cur->mu);
                cur->waiters--;
                cur_u.held(cur);
            }
            if (cur->state == CHAIN_ERASED) {
                retry = true;
            } else if (cur->state == CHAIN_DEAD) {
                need_reap = true;
            } else if (cur->state != CHAIN_INSTALLED) {
                done = true; done_ret = FALSE;
            } else {
                if (!cur->destroyed) cur->pending_uninstall = false;
                bool updated = false;
                for (subclass &s : cur->procs) if (!s.removed && s.proc == proc && s.id == id) { s.ref = ref; updated = true; break; }   /* update the data */
                if (!updated) {
                    if (!tt::try_vec_grow(cur->procs, cur->procs.size() + 1u)) {
                        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                        done = true; done_ret = FALSE;
                    } else {
                        cur->procs.push_back({ proc, id, ref, false });
                        done = true; done_ret = TRUE;
                    }
                } else {
                    done = true; done_ret = TRUE;
                }
            }
        }
        { tt::NoStop ns; cur_u.held(nullptr); chain_unref(cur); }
        if (done) return done_ret;
        if (retry) continue;
        if (need_reap) { reap_dead_chain(h); continue; }
    }
    /* First install for this window: always install subclass_wndproc via SetWindowLongPtrW (Windows
     * converts an ANSI window to Unicode while subclassed and restores the original proc on uninstall). */
    typedef LONG_PTR (WINAPI *gwl_t)(HWND, int);
    typedef LONG_PTR (WINAPI *swl_t)(HWND, int, LONG_PTR);
    static void *gwl_slot_, *swl_slot_;
    gwl_t const gwl = (gwl_t)tt_cached_builtin(&gwl_slot_, "user32", "GetWindowLongPtrW");
    swl_t const swl = (swl_t)tt_cached_builtin(&swl_slot_, "user32", "SetWindowLongPtrW");
    typedef BOOL (WINAPI *is_unicode_t)(HWND);
    static void *is_unicode_slot_;
    is_unicode_t const is_unicode = (is_unicode_t)tt_cached_builtin(&is_unicode_slot_, "user32", "IsWindowUnicode");
    bool ansi = !is_unicode(h);
    WNDPROC_ pre = gwl ? (WNDPROC_)gwl(h, -4 /* GWLP_WNDPROC */) : NULL;
    if (pre && tt_builtin_thunk_target((const void *)pre) != (const void *)subclass_wndproc) {
        fresh->ansi = ansi;
        __atomic_store_n(&fresh->original, pre, __ATOMIC_RELEASE);
    }
    WNDPROC_ orig = (WNDPROC_)swl(h, -4 /* GWLP_WNDPROC */, (LONG_PTR)subclass_wndproc);
    bool installed = orig && tt_builtin_thunk_target((const void *)orig) != (const void *)subclass_wndproc;
    if (installed) {
        fresh->ansi = ansi;
        __atomic_store_n(&fresh->original, orig, __ATOMIC_RELEASE);
        typedef BOOL (WINAPI *setprop_t)(HWND, const WCHAR *, HANDLE);
        static void *setprop_slot_;
        if (auto setprop = (setprop_t)tt_cached_builtin(&setprop_slot_, "user32", "SetPropW"))
            setprop(h, (const WCHAR *)u"CC32SubclassInfo", (HANDLE)fresh);
    }
    if (!installed) {   /* the old value reads as its image thunk */
        subclass_chain *drop_map = nullptr;
        {
            tt::NoStop ns;
            {
                tt::SysvScopedWrLock wlk(chains_rw);
                tt::SysvScopedLock lk(fresh->mu);
                if (chains) {
                    auto it = chains->find(h);
                    if (it != chains->end() && it->second == fresh) { drop_map = it->second; chains->erase(it); }
                }
                fresh->state = CHAIN_ERASED;
                install_undo.end();
                chain_wake_locked(fresh);
            }
            chain_unref(drop_map);
            chain_unref(fresh);
        }
        return FALSE;
    }
    {
        tt::NoStop ns;
        {
            tt::SysvScopedLock lk(fresh->mu);
            fresh->ansi = ansi;
            fresh->original = orig;
            fresh->state = CHAIN_INSTALLED;
            install_undo.end();
            chain_wake_locked(fresh);
        }
        chain_unref(fresh);
    }
    return TRUE;
}
static WINAPI BOOL tt_GetWindowSubclass(HWND h, SUBCLASSPROC_ proc, UINT_PTR id, DWORD_PTR *ref)
{
    tt_undo_left();
    if (ref) {
        if (!tt_mem_writable(ref, sizeof(*ref))) return FALSE;
        *ref = 0;
    }
    DWORD_PTR out_ref = 0;
    bool found = false;
    tt::UnwindUndo cur_u(nullptr, abort_chain_wait, /*at_end=*/true);
    for (;;) {
        subclass_chain *cur = nullptr;
        {
            tt::SysvScopedRdLock rlk(chains_rw);
            if (!chains) return FALSE;
            auto it = chains->find(h);
            if (it == chains->end()) return FALSE;
            cur = it->second;
            chain_ref(cur);
            cur_u.held(cur);
        }
        bool need_reap = false, retry = false;
        {
            tt::SysvScopedLock lk(cur->mu);
            while (cur->state != CHAIN_INSTALLED && cur->state != CHAIN_DEAD && cur->state != CHAIN_ERASED && !tt_process_only_exiter()) {
                cur->waiters++;
                cur_u.held((void *)((uintptr_t)cur | 1u));
                tt_cond_wait_look(&cur->cv, &cur->mu);
                cur->waiters--;
                cur_u.held(cur);
            }
            if (cur->state == CHAIN_ERASED) {
                retry = true;
            } else if (cur->state == CHAIN_DEAD) {
                need_reap = true;
            } else if (cur->state == CHAIN_INSTALLED) {
                for (subclass &s : cur->procs) if (!s.removed && s.proc == proc && s.id == id) { out_ref = s.ref; found = true; break; }
            }
        }
        { tt::NoStop ns; cur_u.held(nullptr); chain_unref(cur); }
        if (retry) continue;
        if (need_reap) { reap_dead_chain(h); continue; }
        break;
    }
    if (found && ref) *ref = out_ref;
    return found ? TRUE : FALSE;
}
static WINAPI BOOL tt_RemoveWindowSubclass(HWND h, SUBCLASSPROC_ proc, UINT_PTR id)
{
    tt_undo_left();
    drain_retired_chains();
    bool found = false, do_restore = false, was_destroyed = false;
    WNDPROC_ orig = NULL; bool ansi = false;
    subclass_chain *c = nullptr;
    tt::UnwindUndo uninst_undo((void *)nullptr, abort_chain_uninstall, /*at_end=*/true);
    tt::UnwindUndo cur_u(nullptr, abort_chain_wait, /*at_end=*/true);
    for (;;) {
        subclass_chain *cur = nullptr;
        {
            tt::SysvScopedRdLock rlk(chains_rw);
            if (!chains) return FALSE;
            auto it = chains->find(h);
            if (it == chains->end()) return FALSE;
            cur = it->second;
            chain_ref(cur);
            cur_u.held(cur);
        }
        bool need_reap = false, retry = false, abort_ret = false;
        {
            tt::SysvScopedLock lk(cur->mu);
            while (cur->state != CHAIN_INSTALLED && cur->state != CHAIN_DEAD && cur->state != CHAIN_ERASED && !tt_process_only_exiter()) {
                cur->waiters++;
                cur_u.held((void *)((uintptr_t)cur | 1u));
                tt_cond_wait_look(&cur->cv, &cur->mu);
                cur->waiters--;
                cur_u.held(cur);
            }
            if (cur->state == CHAIN_ERASED) {
                retry = true;
            } else if (cur->state == CHAIN_DEAD) {
                need_reap = true;
            } else if (cur->state != CHAIN_INSTALLED) {
                abort_ret = true;
            } else {
                auto &v = cur->procs;
                for (size_t i = 0; i < v.size(); i++) {
                    if (!v[i].removed && v[i].proc == proc && v[i].id == id) {
                        found = true;
                        if (cur->active_calls > 0) {
                            /* Mark as tombstone so active call_chain levels remain valid; compacted when active_calls == 0. */
                            v[i].removed = true;
                        } else {
                            v.erase(v.begin() + (long)i);
                        }
                        break;
                    }
                }
                if (found) {
                    bool any_live = false;
                    for (const subclass &s : v) if (!s.removed) { any_live = true; break; }
                    if (!any_live) {
                        if (cur->active_calls > 0) {
                            cur->pending_uninstall = true;
                        } else {
                            cur->state = CHAIN_UNINSTALLING;
                            __atomic_store_n(&cur->restored, false, __ATOMIC_RELAXED);
                            c = cur;
                            cur = nullptr;
                            uninst_undo.held((void *)((uintptr_t)c | 1u));
                            cur_u.held(nullptr);
                            orig = c->original; ansi = c->ansi; was_destroyed = c->destroyed; do_restore = true;
                        }
                    }
                }
            }
        }
        if (cur) { tt::NoStop ns; cur_u.held(nullptr); chain_unref(cur); }
        if (abort_ret) return FALSE;
        if (retry) continue;
        if (need_reap) { reap_dead_chain(h); continue; }
        break;
    }
    if (do_restore) {
        bool restored = restore_wndproc(h, orig, ansi);
        if (restored) __atomic_store_n(&c->restored, true, __ATOMIC_RELEASE);
        if (restored || was_destroyed) {
            typedef HANDLE (WINAPI *rmprop_t)(HWND, const WCHAR *);
            static void *rmprop_slot_;
            if (auto rmprop = (rmprop_t)tt_cached_builtin(&rmprop_slot_, "user32", "RemovePropW"))
                rmprop(h, (const WCHAR *)u"CC32SubclassInfo");
        }
        subclass_chain *drop = nullptr;
        {
            tt::NoStop ns;
            {
                tt::SysvScopedWrLock wlk(chains_rw);
                tt::SysvScopedLock lk(c->mu);
                if (restored || c->destroyed) {
                    if (chains) {
                        auto it = chains->find(h);
                        if (it != chains->end() && it->second == c) { drop = it->second; chains->erase(it); }
                    }
                    c->state = CHAIN_ERASED;
                } else {
                    c->state = CHAIN_INSTALLED;
                    c->pending_uninstall = false;
                }
                uninst_undo.end();
                chain_wake_locked(c);
            }
            chain_unref(drop);
            chain_unref(c);
        }
        tl_sub_cache.evict(h);
    }
    return found;
}
static WINAPI LRESULT tt_DefSubclassProc(HWND h, UINT msg, WPARAM w, LPARAM l)
{
    tt_undo_left();
    subclass_chain *raw = nullptr;
    int next_level = -1;
    tt::UnwindUndo ref_undo((void *)nullptr, [](void *p) { chain_unref_unwind((subclass_chain *)p); }, /*at_end=*/true);
    {
        tt::NoStop ns;
        if (auto *rv = running.peek()) {
            for (auto it = rv->rbegin(); it != rv->rend(); ++it) {
                if (it->hwnd == h) { raw = it->chain; chain_ref(raw); ref_undo.held(raw); next_level = it->level - 1; break; }
            }
        }
    }
    if (!raw) {
        tt::SysvScopedRdLock rlk(chains_rw);
        if (chains) {
            auto it = chains->find(h);
            if (it != chains->end()) {
                subclass_chain *cand = it->second;
                tt::SysvScopedLock clk(cand->mu);
                if (cand->state == CHAIN_INSTALLED || cand->state == CHAIN_UNINSTALLING) {
                    raw = cand;
                    chain_ref(raw);
                    ref_undo.held(raw);
                }
            }
        }
    }
    if (!raw) return 0;
    LRESULT r = call_chain(raw, h, next_level, msg, w, l);
    {
        tt::NoStop ns;
        ref_undo.end();
        chain_unref(raw);
    }
    return r;
}

/* ================================================================== image lists */

namespace {
/* a bitmap strip the list copied from the application's bitmap (and its mask), shared by its images */
struct strip {
    std::atomic<LONG> refs{ 1 };
    HANDLE bmp = nullptr, mask = nullptr;
    uint32_t *bits = nullptr;   /* top-down 32bpp DIB pixel buffer when created by il_create_topdown_dib32() */
    int bits_w = 0, bits_h = 0;
    uint32_t *mask_bits = nullptr;   /* lazily cached top-down 32bpp decoded mask strip (owned, freed on ~strip) */
    int mask_w = 0, mask_h = 0;
    uint8_t mask_failed = 0;
    ~strip()
    {
        typedef BOOL (WINAPI *do_t)(HANDLE);
        static void *del_slot_;
        do_t const del = (do_t)tt_cached_builtin(&del_slot_, "gdi32", "DeleteObject");
        if (bmp) del(bmp);
        if (mask) del(mask);
        free(mask_bits);
    }
};
struct StripPtr {
    strip *p = nullptr;
    StripPtr() = default;
    explicit StripPtr(strip *raw) noexcept : p(raw) {}
    StripPtr(const StripPtr &o) noexcept : p(o.p) { if (p) p->refs.fetch_add(1, std::memory_order_relaxed); }
    StripPtr(StripPtr &&o) noexcept : p(o.p) { o.p = nullptr; }
    ~StripPtr() { reset(); }
    StripPtr &operator=(const StripPtr &o) noexcept
    {
        if (p != o.p) { strip *np = o.p; if (np) np->refs.fetch_add(1, std::memory_order_relaxed); reset(np); }
        return *this;
    }
    StripPtr &operator=(StripPtr &&o) noexcept
    {
        if (this != &o) { strip *np = o.p; o.p = nullptr; reset(np); }
        return *this;
    }
    void reset(strip *raw = nullptr) noexcept
    {
        strip *old = p;
        p = raw;
        if (old && old->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete old;
    }
    strip *operator->() const noexcept { return p; }
    explicit operator bool() const noexcept { return p != nullptr; }
};
/* an icon, or image `index` of a bitmap strip, drawn through its mask or with a key colour */
struct image { HANDLE icon = nullptr; StripPtr s; int index = 0; COLORREF key = 0xFFFFFFFF; int orig_cx = 0, orig_cy = 0; bool has_alpha = false; };
struct il_draw_cache {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    HDC tmp_dc = nullptr;
    HANDLE tmp_dib = nullptr, tmp_old = nullptr;
    uint32_t *tmp_px = nullptr;
    int tmp_w = 0, tmp_h = 0;
    HDC src_dc = nullptr;
    il_draw_cache() = default;
    il_draw_cache(const il_draw_cache &) {}
    il_draw_cache &operator=(const il_draw_cache &) { return *this; }
    ~il_draw_cache()
    {
        typedef HANDLE (WINAPI *so_t)(HDC, HANDLE);
        typedef BOOL (WINAPI *dd_t)(HDC);
        typedef BOOL (WINAPI *do_t)(HANDLE);
        auto pSo = (so_t)G32_FN("SelectObject");
        auto pDd = (dd_t)G32_FN("DeleteDC");
        auto pDo = (do_t)G32_FN("DeleteObject");
        if (tmp_dc) {
            if (pSo && tmp_old) pSo(tmp_dc, tmp_old);
            if (pDd) pDd(tmp_dc);
        }
        if (tmp_dib && pDo) pDo(tmp_dib);
        if (src_dc && pDd) pDd(src_dc);
        pthread_mutex_destroy(&mu);
    }
};
struct imagelist {
    uint32_t magic; int cx, cy; UINT flags; int grow;
    std::vector<image> images; COLORREF bk; int overlay[16];
    void *filter_fn = nullptr; LPARAM filter_lp = 0;
    DWORD palette[256] = {}; int max_images = 1;
    HANDLE atlas_bmp = nullptr, atlas_mask = nullptr;
    bool atlas_dirty = true;
    il_draw_cache draw_cache;
};
static void il_free_atlas(imagelist *p)
{
    if (!p) return;
    typedef BOOL (WINAPI *do_t)(HANDLE);
    auto del = (do_t)G32_FN("DeleteObject");
    if (p->atlas_bmp && del) del(p->atlas_bmp);
    if (p->atlas_mask && del) del(p->atlas_mask);
    p->atlas_bmp = nullptr; p->atlas_mask = nullptr; p->atlas_dirty = true;
}
constexpr uint32_t IL_MAGIC = 0x534C4D49;   /* "IMLS" */
constexpr COLORREF CLR_NONE_ = 0xFFFFFFFF, CLR_DEFAULT_ = 0xFF000000;
constexpr UINT ILC_MASK = 1;
struct com_IImageList;
com_IImageList *iml_from_handle(void *h);
com_IImageList *iml_retain_handle(void *h);
com_IImageList *iml_alloc(imagelist *state);
ULONG WINAPI iml_Release(com_IImageList *self);
WINAPI __attribute__((no_stack_protector)) imagelist *il(void *h);
struct BITMAP_ { LONG type, width, height, widthBytes; WORD planes, bpp; void *bits; };
bool bitmap_info(HANDLE bmp, BITMAP_ *b)
{
    typedef int (WINAPI *go_t)(HANDLE, int, void *);
    static void *go_slot_;
    go_t const go = (go_t)tt_cached_builtin(&go_slot_, "gdi32", "GetObjectW");
    *b = {};
    return bmp && go && go(bmp, sizeof *b, b) && b->width > 0;
}
int il_effective_bpp(UINT flags)
{
    switch (flags & 0xFEu) {
    case 0: case 4: return 4;
    case 8: return 8;
    case 16: return 16;
    case 24: return 24;
    default: return 32; /* ILC_COLOR32, ILC_COLORDDB */
    }
}
int il_grow_aligned(int grow)
{
    uint16_t g = (uint16_t)(grow > 0 ? grow : 1);
    return (int)((uint16_t)(g + 3u) & ~3u);
}
void il_grow_max(imagelist *p, size_t count, size_t added = 1)
{
    if (p->max_images <= 0) p->max_images = 1;
    if (count >= (size_t)p->max_images) {
        int64_t step = (int64_t)std::max<size_t>(added, (size_t)il_grow_aligned(p->grow)) + 1;
        int64_t next = (int64_t)p->max_images + step;
        if (count < (size_t)INT_MAX && next <= (int64_t)count) next = (int64_t)count + 1;
        p->max_images = next > INT_MAX ? INT_MAX : (int)next;
    }
}
void il_init_default_palette(imagelist *p)
{
    int bpp = il_effective_bpp(p->flags);
    if (bpp != 4 && bpp != 8) return;
    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef BOOL (WINAPI *dd_t)(HDC);
    typedef BOOL (WINAPI *do_t)(HANDLE);
    auto pCcdc = (ccdc_t)G32_FN("CreateCompatibleDC");
    auto pDd = (dd_t)G32_FN("DeleteDC");
    auto pDo = (do_t)G32_FN("DeleteObject");
    if (!pCcdc || !pDd || !pDo) return;
    HDC dc = pCcdc(NULL);
    if (!dc) return;
    if (bpp == 4) {
        typedef HANDLE (WINAPI *cb_t)(int, int, UINT, UINT, const void *);
        typedef int (WINAPI *gdib_t)(HDC, HANDLE, UINT, UINT, void *, void *, UINT);
        auto pCb = (cb_t)G32_FN("CreateBitmap");
        auto pGdib = (gdib_t)G32_FN("GetDIBits");
        if (pCb && pGdib) {
            HANDLE tmp = pCb(1, 1, 1, 1, NULL);
            if (tmp) {
                struct { DWORD sz; LONG w, h; WORD pl, bc; DWORD comp, img; LONG xp, yp; DWORD cu, ci; DWORD pal[16]; } bmi = {};
                bmi.sz = 40; bmi.w = 1; bmi.h = 1; bmi.pl = 1; bmi.bc = 4;
                pGdib(dc, tmp, 0, 0, NULL, &bmi, 0);
                memcpy(p->palette, bmi.pal, 16 * sizeof(DWORD));
                std::swap(p->palette[7], p->palette[8]);
                pDo(tmp);
            }
        }
    } else {
        typedef HANDLE (WINAPI *chp_t)(HDC);
        typedef UINT (WINAPI *gpe_t)(HANDLE, UINT, UINT, void *);
        auto pChp = (chp_t)G32_FN("CreateHalftonePalette");
        auto pGpe = (gpe_t)G32_FN("GetPaletteEntries");
        if (pChp && pGpe) {
            HANDLE pal = pChp(dc);
            if (pal) {
                struct { BYTE r, g, b, f; } ent[256] = {};
                UINT got = pGpe(pal, 0, 256, ent);
                for (UINT i = 0; i < got && i < 256; i++)
                    p->palette[i] = ((DWORD)ent[i].r << 16) | ((DWORD)ent[i].g << 8) | (DWORD)ent[i].b;
                pDo(pal);
            }
        }
    }
    pDd(dc);
}
HANDLE il_create_bitmap(const imagelist *p, int w, int h)
{
    if (w <= 0 || h <= 0) return nullptr;
    if ((p->flags & 0xFEu) == 0xFEu /* ILC_COLORDDB */) {
        typedef HANDLE (WINAPI *cb_t)(int, int, UINT, UINT, const void *);
        auto pCb = (cb_t)G32_FN("CreateBitmap");
        return pCb ? pCb(w, h, 1, 32, NULL) : nullptr;
    }
    int bpp = il_effective_bpp(p->flags);
    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HANDLE (WINAPI *cdib_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    typedef BOOL (WINAPI *dd_t)(HDC);
    auto pCcdc = (ccdc_t)G32_FN("CreateCompatibleDC");
    auto pCdib = (cdib_t)G32_FN("CreateDIBSection");
    auto pDd = (dd_t)G32_FN("DeleteDC");
    if (!pCcdc || !pCdib || !pDd) return nullptr;
    struct { DWORD sz; LONG w, h; WORD pl, bc; DWORD comp, img; LONG xp, yp; DWORD cu, ci; DWORD pal[256]; } bmi = {};
    bmi.sz = 40; bmi.w = w; bmi.h = h; bmi.pl = 1; bmi.bc = (WORD)bpp;
    if (bpp <= 8) memcpy(bmi.pal, p->palette, (size_t)(1u << bpp) * sizeof(DWORD));
    HDC dc = pCcdc(NULL);
    if (!dc) return nullptr;
    HANDLE dib = pCdib(dc, &bmi, 0, NULL, NULL, 0);
    pDd(dc);
    return dib;
}
/* a private copy: applications delete their bitmap right after adding it
 * (Win11 26100 comctl32 v6 does not implicitly capture DIB color tables on Add; comctl32:imagelist:2306) */
HANDLE copy_bitmap(HANDLE src, imagelist *p = nullptr)
{
    BITMAP_ b;
    if (!bitmap_info(src, &b)) return nullptr;
    typedef HDC (WINAPI *ccdc_t)(HDC); typedef HANDLE (WINAPI *so_t)(HDC, HANDLE); typedef BOOL (WINAPI *bb_t)(HDC, int, int, int, int, HDC, int, int, DWORD);
    typedef BOOL (WINAPI *dd_t)(HDC); typedef HANDLE (WINAPI *cb_t)(int, int, UINT, UINT, const void *);
    static void *ccdc_slot_, *so_slot_, *bb_slot_, *dd_slot_, *cb_slot_;
    ccdc_t const ccdc = (ccdc_t)tt_cached_builtin(&ccdc_slot_, "gdi32", "CreateCompatibleDC");
    so_t const so = (so_t)tt_cached_builtin(&so_slot_, "gdi32", "SelectObject");
    bb_t const bb = (bb_t)tt_cached_builtin(&bb_slot_, "gdi32", "BitBlt");
    dd_t const dd = (dd_t)tt_cached_builtin(&dd_slot_, "gdi32", "DeleteDC");
    cb_t const cb = (cb_t)tt_cached_builtin(&cb_slot_, "gdi32", "CreateBitmap");
    HDC s = ccdc(NULL), d = ccdc(NULL);
    if (!s || !d) { if (s) dd(s); if (d) dd(d); return nullptr; }
    HANDLE os = so(s, src);
    HANDLE c = (p && b.bpp != 1) ? il_create_bitmap(p, b.width, b.height) : cb(b.width, b.height, 1, b.bpp == 1 ? 1 : 32, NULL);
    if (c) {
        HANDLE od = so(d, c);
        bb(d, 0, 0, b.width, b.height, s, 0, 0, 0x00CC0020);
        so(d, od);
    }
    so(s, os);
    dd(s); dd(d);
    return c;
}
/* the colour of a bitmap's top-left pixel (CLR_DEFAULT as a mask colour) */
COLORREF corner_pixel(HANDLE bmp)
{
    typedef HDC (WINAPI *ccdc_t)(HDC); typedef HANDLE (WINAPI *so_t)(HDC, HANDLE); typedef DWORD (WINAPI *gp_t)(HDC, int, int); typedef BOOL (WINAPI *dd_t)(HDC);
    static void *ccdc_slot_, *so_slot_, *gp_slot_, *dd_slot_;
    ccdc_t const ccdc = (ccdc_t)tt_cached_builtin(&ccdc_slot_, "gdi32", "CreateCompatibleDC");
    so_t const so = (so_t)tt_cached_builtin(&so_slot_, "gdi32", "SelectObject");
    gp_t const gp = (gp_t)tt_cached_builtin(&gp_slot_, "gdi32", "GetPixel");
    dd_t const dd = (dd_t)tt_cached_builtin(&dd_slot_, "gdi32", "DeleteDC");
    HDC dc = ccdc(NULL);
    HANDLE o = so(dc, bmp);
    COLORREF c = gp(dc, 0, 0);
    so(dc, o); dd(dc);
    return c;
}
void fill_bk(HDC dc, int x, int y, int cx, int cy, COLORREF bk)
{
    typedef int (WINAPI *fr_t)(HDC, const RECT *, HANDLE); typedef HANDLE (WINAPI *csb_t)(DWORD); typedef BOOL (WINAPI *do_t)(HANDLE);
    HANDLE br = ((csb_t)G32_FN("CreateSolidBrush"))(bk); RECT r = { x, y, x + cx, y + cy }; ((fr_t)U32_FN("FillRect"))(dc, &r, br); ((do_t)G32_FN("DeleteObject"))(br);
}
}
static bool il_dims_ok(int cx, int cy, bool allow_zero)
{
    if (cx < 0 || cy < 0 || (!allow_zero && (cx == 0 || cy == 0))) return false;
    if (cx == 0 || cy == 0) return true;
    size_t px = 0;
    return tt::checked_mul((size_t)cx, (size_t)cy, &px) &&
           tt::checked_mul(px, (size_t)4u, &px) &&
           tt::can_alloc_hw(px);
}
static imagelist *il_alloc_state(int cx, int cy, UINT flags, int initial, int grow)
{
    bool ddb = (flags & 0xFEu) == 0xFEu /* ILC_COLORDDB */;
    if (!il_dims_ok(cx, cy, ddb)) return nullptr;
    if ((flags & 0xFEu) == 0u) flags |= 4u /* ILC_COLOR4 */;
    int init = initial > 0 ? initial : 0;
    int gr = grow > 0 ? grow : 1;
    imagelist *p = new (std::nothrow) imagelist{ IL_MAGIC, cx, cy, flags, gr, {}, CLR_NONE_, {} };
    if (!p) return nullptr;
    size_t cap = init > 0 ? (size_t)init : 4u;
    if (!tt::try_vec_grow(p->images, cap)) { tt::kill_magic(p->magic); delete p; return nullptr; }
    p->max_images = (init < INT_MAX) ? (init + 1) : INT_MAX;
    for (int &o : p->overlay) o = -1;
    il_init_default_palette(p);
    return p;
}
static WINAPI void *tt_ImageList_Create(int cx, int cy, UINT flags, int initial, int grow)
{
    imagelist *p = il_alloc_state(cx, cy, flags, initial, grow);
    if (!p) return NULL;
    com_IImageList *obj = iml_alloc(p);
    if (!obj) { tt::kill_magic(p->magic); delete p; return NULL; }
    return obj;
}
static void destroy_icon(HANDLE icon)
{
    if (!icon) return;
    typedef BOOL (WINAPI *di_t)(HANDLE);
    static void *di_slot_; di_t const di = (di_t)tt_cached_builtin(&di_slot_, "user32", "DestroyIcon");
    if (di) di(icon);
}
static WINAPI BOOL tt_ImageList_Destroy(void *h)
{
    com_IImageList *c = iml_retain_handle(h);
    if (!c) return FALSE;
    iml_Release(c); /* drop retain ref */
    iml_Release(c); /* drop caller's owning ref */
    return TRUE;
}
static WINAPI int tt_ImageList_GetImageCount(void *h) { imagelist *p = il(h); return p ? (int)p->images.size() : 0; }
static WINAPI BOOL tt_ImageList_SetImageCount(void *h, UINT n)
{
    imagelist *p = il(h);
    if (!p || n > (UINT)INT_MAX) return FALSE;
    if (n > p->images.size() && !tt::try_vec_grow(p->images, (size_t)n)) return FALSE;
    for (size_t k = n; k < p->images.size(); k++) destroy_icon(p->images[k].icon);
    p->images.resize(n);
    p->max_images = (int)n < INT_MAX ? (int)n + 1 : INT_MAX;
    p->atlas_dirty = true;
    return TRUE;
}
static inline uint32_t il_div255(uint32_t x) { return (x + 1u + (x >> 8)) >> 8; }
static uint32_t il_premul(uint32_t px)
{
    uint32_t a = px >> 24;
    uint32_t r = il_div255(((px >> 16) & 0xFFu) * a);
    uint32_t g = il_div255(((px >> 8) & 0xFFu) * a);
    uint32_t b = il_div255((px & 0xFFu) * a);
    return (a << 24) | (r << 16) | (g << 8) | b;
}
static HANDLE il_create_topdown_dib32(int w, int h, uint32_t **out_bits)
{
    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HANDLE (WINAPI *cdib_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    typedef BOOL (WINAPI *dd_t)(HDC);
    auto pCcdc = (ccdc_t)G32_FN("CreateCompatibleDC");
    auto pCdib = (cdib_t)G32_FN("CreateDIBSection");
    auto pDd = (dd_t)G32_FN("DeleteDC");
    if (!pCcdc || !pCdib || !pDd) return nullptr;
    struct { DWORD sz; LONG w, h; WORD pl, bc; DWORD comp, img; LONG xp, yp; DWORD cu, ci; } bmi = {};
    bmi.sz = 40; bmi.w = w; bmi.h = -h; bmi.pl = 1; bmi.bc = 32;
    HDC dc = pCcdc(NULL);
    if (!dc) return nullptr;
    void *bits = nullptr;
    HANDLE dib = pCdib(dc, &bmi, 0, &bits, NULL, 0);
    pDd(dc);
    if (out_bits) *out_bits = (uint32_t *)bits;
    return dib;
}
struct il_buf {
    uint32_t *p = nullptr;
    size_t n = 0;
    ~il_buf() { free(p); }
};
static bool il_read_topdown_bits32(HANDLE bmp, int w, int h, il_buf &out)
{
    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef int (WINAPI *gdib_t)(HDC, HANDLE, UINT, UINT, void *, void *, UINT);
    typedef BOOL (WINAPI *dd_t)(HDC);
    auto pCcdc = (ccdc_t)G32_FN("CreateCompatibleDC");
    auto pGdib = (gdib_t)G32_FN("GetDIBits");
    auto pDd = (dd_t)G32_FN("DeleteDC");
    if (!pCcdc || !pGdib || !pDd || w <= 0 || h <= 0) return false;
    size_t npix = 0, nbytes = 0;
    if (!tt::checked_mul((size_t)w, (size_t)h, &npix) || !tt::checked_mul(npix, sizeof(uint32_t), &nbytes)) return false;
    free(out.p);
    out.p = (uint32_t *)calloc(npix, sizeof(uint32_t));
    if (!out.p) { out.n = 0; return false; }
    out.n = npix;
    struct { DWORD sz; LONG w, h; WORD pl, bc; DWORD comp, img; LONG xp, yp; DWORD cu, ci; } bmi = {};
    bmi.sz = 40; bmi.w = w; bmi.h = -h; bmi.pl = 1; bmi.bc = 32;
    HDC dc = pCcdc(NULL);
    if (!dc) return false;
    int r = pGdib(dc, bmp, 0, (UINT)h, out.p, &bmi, 0);
    pDd(dc);
    return r != 0;
}
/* a bitmap strip adds width / cx images; the mask is a 1-bpp bitmap or a key colour */
static int add_bitmap(imagelist *p, HANDLE bmp, HANDLE mask, COLORREF key)
{
    if (!p || p->cx <= 0 || p->cy <= 0) return -1;
    BITMAP_ b;
    if (!bitmap_info(bmp, &b)) return -1;
    int first = (int)p->images.size(), n = b.width / p->cx;
    int added = n > 0 ? n : 1;
    bool is_c32 = ((p->flags & 0xFEu) == 0x20u /* ILC_COLOR32 */) && b.bpp == 32 && b.bits != nullptr;
    bool has_mask_flag = (p->flags & ILC_MASK) != 0;
    if (!has_mask_flag) key = CLR_NONE_;
    else if (key == CLR_DEFAULT_) key = corner_pixel(bmp);
    StripPtr st(new (std::nothrow) strip());
    if (!st) return -1;
    if (is_c32) {
        il_buf src_px;
        uint32_t *dst_px = nullptr;
        if (!il_read_topdown_bits32(bmp, (int)b.width, (int)b.height, src_px)) return -1;
        st->bmp = il_create_topdown_dib32((int)b.width, (int)b.height, &dst_px);
        if (!st->bmp || !dst_px) return -1;
        st->bits = dst_px; st->bits_w = (int)b.width; st->bits_h = (int)b.height;
        memcpy(dst_px, src_px.p, src_px.n * sizeof(uint32_t));
        il_buf mask_px;
        BITMAP_ mb = {};
        bool have_mask_px = false;
        if (has_mask_flag && mask) {
            if (bitmap_info(mask, &mb) && mb.width > 0 && mb.height > 0)
                have_mask_px = il_read_topdown_bits32(mask, (int)mb.width, (int)mb.height, mask_px);
            st->mask = copy_bitmap(mask);
        }
        bool v6 = comctl_v6_active();
        uint32_t key_bgr = ((key & 0xFFu) << 16) | (key & 0xFF00u) | ((key >> 16) & 0xFFu);
        int y1 = std::min(p->cy, (int)b.height);
        size_t mask_row_bytes = (size_t)(((b.width + 15) / 16) * 2);
        size_t mask_total_bytes = 0;
        uint8_t *gen_mask = nullptr;
        bool need_gen_mask = false;
        for (int i = 0; i < added; i++) {
            int x0 = i * p->cx, x1 = std::min(x0 + p->cx, (int)b.width);
            bool has_alpha = false;
            for (int y = 0; y < y1 && !has_alpha; y++)
                for (int x = x0; x < x1; x++)
                    if ((dst_px[(size_t)y * (size_t)b.width + (size_t)x] & 0xFF000000u) != 0u) { has_alpha = true; break; }
            image im; im.s = st; im.index = i; im.key = key;
            if (!has_mask_flag) {
                if (v6 && has_alpha) {
                    im.has_alpha = true;
                    for (int y = 0; y < y1; y++)
                        for (int x = x0; x < x1; x++)
                            dst_px[(size_t)y * (size_t)b.width + (size_t)x] = il_premul(dst_px[(size_t)y * (size_t)b.width + (size_t)x]);
                } else {
                    im.has_alpha = false;
                    if (!v6) {
                        for (int y = 0; y < y1; y++)
                            for (int x = x0; x < x1; x++)
                                dst_px[(size_t)y * (size_t)b.width + (size_t)x] &= 0x00FFFFFFu;
                    }
                }
            } else if (key != CLR_NONE_) {
                if (v6 && has_alpha) {
                    im.has_alpha = true; im.key = CLR_NONE_;
                    for (int y = 0; y < y1; y++)
                        for (int x = x0; x < x1; x++)
                            dst_px[(size_t)y * (size_t)b.width + (size_t)x] = il_premul(dst_px[(size_t)y * (size_t)b.width + (size_t)x]);
                } else {
                    im.has_alpha = false;
                    if (!gen_mask && b.height > 0 && tt::checked_mul(mask_row_bytes, (size_t)b.height, &mask_total_bytes))
                        gen_mask = (uint8_t *)calloc(1, mask_total_bytes);
                    if (gen_mask) { need_gen_mask = true; im.key = CLR_NONE_; }
                    for (int y = 0; y < y1; y++)
                        for (int x = x0; x < x1; x++) {
                            uint32_t &px = dst_px[(size_t)y * (size_t)b.width + (size_t)x];
                            if (px == key_bgr) {
                                px = 0u;
                                if (gen_mask) gen_mask[(size_t)y * mask_row_bytes + (size_t)(x >> 3)] |= (uint8_t)(0x80u >> (x & 7));
                            }
                        }
                }
            } else if (have_mask_px) {
                if (v6 && has_alpha) {
                    im.has_alpha = true;
                    for (int y = 0; y < y1; y++)
                        for (int x = x0; x < x1; x++)
                            dst_px[(size_t)y * (size_t)b.width + (size_t)x] = il_premul(dst_px[(size_t)y * (size_t)b.width + (size_t)x]);
                } else {
                    im.has_alpha = false;
                    for (int y = 0; y < y1; y++) {
                        for (int x = x0; x < x1; x++) {
                            bool mbit = (x < (int)mb.width && y < (int)mb.height) && ((mask_px.p[(size_t)y * (size_t)mb.width + (size_t)x] & 0x00FFFFFFu) != 0u);
                            if (mbit) {
                                uint32_t &px = dst_px[(size_t)y * (size_t)b.width + (size_t)x];
                                px = v6 ? 0u : (px & 0xFF000000u);
                            }
                        }
                    }
                }
            } else {
                if (v6 && has_alpha) {
                    im.has_alpha = true;
                    for (int y = 0; y < y1; y++)
                        for (int x = x0; x < x1; x++)
                            dst_px[(size_t)y * (size_t)b.width + (size_t)x] = il_premul(dst_px[(size_t)y * (size_t)b.width + (size_t)x]);
                }
            }
            p->images.push_back(im);
        }
        if (need_gen_mask && gen_mask && !st->mask) {
            typedef HANDLE (WINAPI *cb_t)(int, int, UINT, UINT, const void *);
            if (auto pCb = (cb_t)G32_FN("CreateBitmap")) st->mask = pCb(b.width, b.height, 1, 1, gen_mask);
        }
        free(gen_mask);
        il_grow_max(p, p->images.size(), (size_t)added);
        p->atlas_dirty = true;
        return first;
    }
    HANDLE src_bmp = bmp, tmp_bmp = nullptr;
    if (comctl_v6_active() && b.bpp == 32 && b.bits != nullptr && b.width > 0 && b.height > 0) {
        il_buf src_px;
        if (il_read_topdown_bits32(bmp, (int)b.width, (int)b.height, src_px)) {
            int y1 = std::min(p->cy, (int)b.height);
            bool any_alpha = false;
            for (int i = 0; i < added; i++) {
                int x0 = i * p->cx, x1 = std::min(x0 + p->cx, (int)b.width);
                bool has_alpha = false;
                for (int y = 0; y < y1 && !has_alpha; y++)
                    for (int x = x0; x < x1; x++)
                        if ((src_px.p[(size_t)y * (size_t)b.width + (size_t)x] & 0xFF000000u) != 0u) { has_alpha = true; break; }
                if (!has_alpha) continue;
                any_alpha = true;
                for (int y = 0; y < y1; y++) {
                    for (int x = x0; x < x1; x++) {
                        uint32_t &px = src_px.p[(size_t)y * (size_t)b.width + (size_t)x];
                        uint32_t pm = il_premul(px), a = pm >> 24;
                        uint32_t r = ((pm >> 16) & 0xFFu) + (255u - a);
                        uint32_t g = ((pm >> 8) & 0xFFu) + (255u - a);
                        uint32_t bl = (pm & 0xFFu) + (255u - a);
                        px = (r << 16) | (g << 8) | bl;
                    }
                }
            }
            if (any_alpha) {
                uint32_t *tmp_px = nullptr;
                tmp_bmp = il_create_topdown_dib32((int)b.width, (int)b.height, &tmp_px);
                if (tmp_bmp && tmp_px) {
                    memcpy(tmp_px, src_px.p, src_px.n * sizeof(uint32_t));
                    src_bmp = tmp_bmp;
                }
            }
        }
    }
    st->bmp = copy_bitmap(src_bmp, p);
    if (tmp_bmp) {
        typedef BOOL (WINAPI *do_t)(HANDLE);
        if (auto pDo = (do_t)G32_FN("DeleteObject")) pDo(tmp_bmp);
    }
    if (!st->bmp) return -1;
    if (has_mask_flag && mask) st->mask = copy_bitmap(mask);
    for (int i = 0; i < added; i++) {
        image im; im.s = st; im.index = i; im.key = key;
        p->images.push_back(im);
    }
    il_grow_max(p, p->images.size(), (size_t)added);
    p->atlas_dirty = true;
    return first;
}
static WINAPI int tt_ImageList_Add(void *h, HANDLE bmp, HANDLE mask) { imagelist *p = il(h); return p ? add_bitmap(p, bmp, mask, CLR_NONE_) : -1; }
static WINAPI int tt_ImageList_AddMasked(void *h, HANDLE bmp, COLORREF key) { imagelist *p = il(h); return p ? add_bitmap(p, bmp, nullptr, key) : -1; }
static WINAPI int tt_ImageList_ReplaceIcon(void *h, int i, HANDLE icon)
{
    imagelist *p = il(h);
    if (!p || !icon) return -1;
    if (i >= 0 && (size_t)i >= p->images.size()) return -1;
    typedef HANDLE (WINAPI *ci_t)(HANDLE);
    static void *ci_slot_; ci_t const ci = (ci_t)tt_cached_builtin(&ci_slot_, "user32", "CopyIcon");
    HANDLE copy = ci ? ci(icon) : icon;   /* the list owns a copy; the caller may destroy its icon */
    if (ci && !copy) return -1;
    image im; im.icon = copy;
    if (i < 0) { p->images.push_back(im); il_grow_max(p, p->images.size()); p->atlas_dirty = true; return (int)p->images.size() - 1; }
    destroy_icon(p->images[(size_t)i].icon);
    p->images[(size_t)i] = im;
    p->atlas_dirty = true;
    return i;
}
static WINAPI int tt_ImageList_AddIcon(void *h, HANDLE icon) { return tt_ImageList_ReplaceIcon(h, -1, icon); }
static WINAPI BOOL tt_ImageList_Replace(void *h, int i, HANDLE bmp, HANDLE mask)
{
    imagelist *p = il(h);
    if (!p || i < 0 || (size_t)i >= p->images.size()) return FALSE;
    StripPtr st(new (std::nothrow) strip());
    if (!st) return FALSE;
    st->bmp = copy_bitmap(bmp, p);
    if (!st->bmp) return FALSE;
    if ((p->flags & ILC_MASK) && mask) st->mask = copy_bitmap(mask);
    image im; im.s = st;
    destroy_icon(p->images[(size_t)i].icon);
    p->images[(size_t)i] = im;
    p->atlas_dirty = true;
    return TRUE;
}
static WINAPI BOOL tt_ImageList_Remove(void *h, int i)
{
    imagelist *p = il(h);
    if (!p) return FALSE;
    if (i == -1) {
        bool had = !p->images.empty();
        for (image &im : p->images) destroy_icon(im.icon);
        p->images.clear();
        if (had) p->max_images = std::min(il_grow_aligned(p->grow), 65535);
        p->atlas_dirty = true;
        return TRUE;
    }
    if (i < 0 || (size_t)i >= p->images.size()) return FALSE;
    destroy_icon(p->images[(size_t)i].icon);
    p->images.erase(p->images.begin() + i);
    p->atlas_dirty = true;
    return TRUE;
}
static WINAPI HANDLE tt_ImageList_GetIcon(void *h, int i, UINT flags)
{
    (void)flags;
    imagelist *p = il(h);
    if (!p || i < 0 || (size_t)i >= p->images.size() || !p->images[(size_t)i].icon) return NULL;
    typedef HANDLE (WINAPI *ci_t)(HANDLE);
    static void *ci_slot_; ci_t const ci = (ci_t)tt_cached_builtin(&ci_slot_, "user32", "CopyIcon");
    return ci ? ci(p->images[(size_t)i].icon) : NULL;   /* the caller destroys what it gets */
}
static WINAPI BOOL tt_ImageList_GetIconSize(void *h, int *cx, int *cy)
{
    imagelist *p = il(h);
    if (!p || !cx || !cy || !tt_mem_writable(cx, sizeof(int)) || !tt_mem_writable(cy, sizeof(int))) return FALSE;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cx), static_cast<uint32_t>(p->cx)) &&
           tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cy), static_cast<uint32_t>(p->cy)) ? TRUE : FALSE;
}
static WINAPI BOOL tt_ImageList_SetIconSize(void *h, int cx, int cy)
{
    imagelist *p = il(h);
    if (!p || !il_dims_ok(cx, cy, true)) return FALSE;
    for (image &im : p->images) destroy_icon(im.icon);
    p->cx = cx; p->cy = cy; p->images.clear();
    p->atlas_dirty = true;
    return TRUE;
}
struct IMAGEINFO_ { HANDLE hbmImage, hbmMask; int Unused1, Unused2; LONG left, top, right, bottom; };
static void il_rebuild_atlas(imagelist *p)
{
    if (!p || !p->atlas_dirty || p->cx <= 0 || p->cy <= 0 || p->images.empty()) return;
    il_free_atlas(p);
    size_t count = p->images.size(), total_h_sz = 0, total_bytes = 0;
    if (!tt::checked_mul(count, (size_t)p->cy, &total_h_sz) || total_h_sz > (size_t)INT_MAX ||
        !tt::checked_mul((size_t)p->cx, total_h_sz, &total_bytes) || !tt::checked_mul(total_bytes, sizeof(uint32_t), &total_bytes))
        return;
    int total_h = (int)total_h_sz;
    bool is_c32 = (p->flags & 0xFEu) == 0x20u /* ILC_COLOR32 */;
    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HANDLE (WINAPI *so_t)(HDC, HANDLE);
    typedef BOOL (WINAPI *bb_t)(HDC, int, int, int, int, HDC, int, int, DWORD);
    typedef BOOL (WINAPI *dd_t)(HDC);
    typedef BOOL (WINAPI *die_t)(HDC, int, int, HANDLE, int, int, UINT, HANDLE, UINT);
    typedef HANDLE (WINAPI *cb_t)(int, int, UINT, UINT, const void *);
    auto pCcdc = (ccdc_t)G32_FN("CreateCompatibleDC");
    auto pSo = (so_t)G32_FN("SelectObject");
    auto pBb = (bb_t)G32_FN("BitBlt");
    auto pDd = (dd_t)G32_FN("DeleteDC");
    auto pDie = (die_t)U32_FN("DrawIconEx");
    auto pCb = (cb_t)G32_FN("CreateBitmap");
    uint32_t *atlas_px = nullptr;
    if (is_c32) p->atlas_bmp = il_create_topdown_dib32(p->cx, total_h, &atlas_px);
    else p->atlas_bmp = il_create_bitmap(p, p->cx, total_h);
    if (!p->atlas_bmp) return;
    if ((p->flags & ILC_MASK) && pCb) p->atlas_mask = pCb(p->cx, total_h, 1, 1, NULL);
    HDC ddc = pCcdc ? pCcdc(NULL) : nullptr;
    HDC sdc = pCcdc ? pCcdc(NULL) : nullptr;
    if (ddc && pSo) {
        HANDLE od = pSo(ddc, p->atlas_bmp);
        const strip *cached_strip = nullptr;
        il_buf cached_spx;
        int cached_sw = 0, cached_sh = 0;
        for (size_t k = 0; k < count; k++) {
            const image &im = p->images[k];
            int dy = (int)k * p->cy;
            if (is_c32 && atlas_px && im.s && im.s->bmp) {
                const uint32_t *src_px = im.s->bits;
                int sw = im.s->bits_w, sh = im.s->bits_h;
                if (!src_px || sw <= 0 || sh <= 0) {
                    if (im.s.p != cached_strip) {
                        cached_strip = nullptr;
                        BITMAP_ sb = {};
                        if (bitmap_info(im.s->bmp, &sb) && il_read_topdown_bits32(im.s->bmp, (int)sb.width, (int)sb.height, cached_spx)) {
                            cached_strip = im.s.p;
                            cached_sw = (int)sb.width;
                            cached_sh = (int)sb.height;
                        }
                    }
                    if (im.s.p == cached_strip) {
                        src_px = cached_spx.p;
                        sw = cached_sw;
                        sh = cached_sh;
                    }
                }
                if (src_px && sw > 0 && sh > 0) {
                    int sx0 = im.index * p->cx;
                    int cw = std::min(p->cx, std::max(0, sw - sx0));
                    int ch = std::min(p->cy, sh);
                    for (int y = 0; y < ch; y++)
                        memcpy(atlas_px + (size_t)(dy + y) * (size_t)p->cx,
                               src_px + (size_t)y * (size_t)sw + (size_t)sx0,
                               (size_t)cw * sizeof(uint32_t));
                    continue;
                }
            }
            if (im.icon && pDie) {
                pDie(ddc, 0, dy, im.icon, p->cx, p->cy, 0, NULL, 2 /* DI_IMAGE */);
            } else if (im.s && im.s->bmp && sdc && pBb) {
                HANDLE os = pSo(sdc, im.s->bmp);
                pBb(ddc, 0, dy, p->cx, p->cy, sdc, im.index * p->cx, 0, 0x00CC0020 /* SRCCOPY */);
                pSo(sdc, os);
            }
        }
        pSo(ddc, od);
        if (p->atlas_mask) {
            HANDLE om = pSo(ddc, p->atlas_mask);
            for (size_t k = 0; k < count; k++) {
                const image &im = p->images[k];
                int dy = (int)k * p->cy;
                if (im.icon && pDie) {
                    pDie(ddc, 0, dy, im.icon, p->cx, p->cy, 0, NULL, 1 /* DI_MASK */);
                } else if (im.s && im.s->mask && sdc && pBb) {
                    HANDLE os = pSo(sdc, im.s->mask);
                    pBb(ddc, 0, dy, p->cx, p->cy, sdc, im.index * p->cx, 0, 0x00CC0020);
                    pSo(sdc, os);
                }
            }
            pSo(ddc, om);
        }
    }
    if (sdc && pDd) pDd(sdc);
    if (ddc && pDd) pDd(ddc);
    p->atlas_dirty = false;
}
static WINAPI TT_NOSP BOOL tt_ImageList_GetImageInfo(void *h, int i, IMAGEINFO_ *info)
{
    imagelist *p = il(h);
    if (!p || !info || !tt_mem_writable(info, sizeof(IMAGEINFO_)) || i < 0 || (size_t)i >= p->images.size()) return FALSE;
    il_rebuild_atlas(p);
    IMAGEINFO_ out = {};
    if (p->atlas_bmp) {
        out.hbmImage = p->atlas_bmp;
        out.hbmMask = p->atlas_mask;
        out.left = 0; out.top = i * p->cy; out.right = p->cx; out.bottom = (i + 1) * p->cy;
    } else {
        image &im = p->images[(size_t)i];
        if (im.s) { out.hbmImage = im.s->bmp; out.hbmMask = im.s->mask; }
        out.left = im.index * p->cx; out.right = out.left + p->cx; out.bottom = p->cy;
    }
    return tt_poke_copy(info, &out, sizeof(out)) ? TRUE : FALSE;
}
static WINAPI BOOL tt_ImageList_GetImageRect(void *h, int i, RECT *r)
{
    imagelist *p = il(h);
    if (!p || !r || !tt_mem_writable(r, sizeof(RECT)) || i < 0 || (size_t)i >= p->images.size()) return FALSE;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&r->left), 0u) &&
           tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&r->top), static_cast<uint32_t>(i * p->cy)) &&
           tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&r->right), static_cast<uint32_t>(p->cx)) &&
           tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&r->bottom), static_cast<uint32_t>((i + 1) * p->cy))
           ? TRUE : FALSE;
}
static WINAPI COLORREF tt_ImageList_SetBkColor(void *h, COLORREF c) { imagelist *p = il(h); if (!p) return c; COLORREF o = p->bk; p->bk = c; return o; }
static WINAPI COLORREF tt_ImageList_GetBkColor(void *h) { imagelist *p = il(h); return p ? p->bk : 0; }
static WINAPI UINT tt_ImageList_GetFlags(void *h) { imagelist *p = il(h); return p ? p->flags : 0; }
static WINAPI BOOL tt_ImageList_SetFlags(void *h, UINT f) { imagelist *p = il(h); if (!p) return FALSE; p->flags = f; return TRUE; }
/* overlay images 1..15 for INDEXTOOVERLAYMASK(n) in the drawing style */
static WINAPI int tt_ImageList_SetColorTable(void *h, int start, int len, const DWORD *prgb)
{
    imagelist *p = il(h);
    if (!p || !prgb || start < 0 || len <= 0) return 0;
    UINT col = p->flags & 0xFEu;
    int max_entries = (col == 0x04 /* ILC_COLOR4 */) ? 16 : (col == 0x08 /* ILC_COLOR8 */) ? 256 : 0;
    if (!max_entries || start >= max_entries) return 0;
    int count = std::min(len, max_entries - start);
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(DWORD), &bytes) || !tt_mem_readable(prgb, bytes)) return 0;
    memcpy(p->palette + start, prgb, bytes);
    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HANDLE (WINAPI *so_t)(HDC, HANDLE);
    typedef UINT (WINAPI *sdct_t)(HDC, UINT, UINT, const void *);
    typedef BOOL (WINAPI *dd_t)(HDC);
    auto ccdc = (ccdc_t)G32_FN("CreateCompatibleDC");
    auto so = (so_t)G32_FN("SelectObject");
    auto sdct = (sdct_t)G32_FN("SetDIBColorTable");
    auto dd = (dd_t)G32_FN("DeleteDC");
    if (ccdc && so && sdct && dd && !p->images.empty()) {
        HDC dc = ccdc(NULL);
        if (dc) {
            HANDLE prev_bmp = nullptr;
            for (const image &im : p->images) {
                if (im.s && im.s->bmp && im.s->bmp != prev_bmp) {
                    prev_bmp = im.s->bmp;
                    HANDLE old = so(dc, im.s->bmp);
                    sdct(dc, (UINT)start, (UINT)count, p->palette + start);
                    so(dc, old);
                }
            }
            /* in place: hbmImage handed out by ImageList_GetImageInfo stays valid and sees the new table */
            if (p->atlas_bmp) { HANDLE old = so(dc, p->atlas_bmp); sdct(dc, (UINT)start, (UINT)count, p->palette + start); so(dc, old); }
            dd(dc);
        }
    }
    return count;
}

static WINAPI BOOL tt_ImageList_SetOverlayImage(void *h, int i, int overlay)
{
    imagelist *p = il(h);
    if (!p || overlay < 1 || overlay > 15 || i < -1 || i >= (int)p->images.size()) return FALSE;
    p->overlay[overlay] = i;
    return TRUE;
}
static bool draw_one_dib32(imagelist *p, const image &im, HDC dc, int x, int y, int cx, int cy, int xbm, int ybm,
                           COLORREF bk, UINT style, DWORD dwRop, DWORD fState, DWORD frame)
{
    (void)dwRop;
    if (!im.s || !im.s->bmp || cx <= 0 || cy <= 0) return false;
    bool need_rop = ((style & 0x40u /* ILD_ROP */) != 0u) && !im.has_alpha;
    if (need_rop) return false;
    size_t npix = 0, nbytes = 0;
    if (!tt::checked_mul((size_t)cx, (size_t)cy, &npix) || !tt::checked_mul(npix, sizeof(uint32_t), &nbytes)) return false;
    const uint32_t *src_px = im.s->bits;
    int src_w = im.s->bits_w, src_h = im.s->bits_h;
    il_buf spx;
    if (!src_px || src_w <= 0 || src_h <= 0) {
        BITMAP_ sb = {};
        if (!bitmap_info(im.s->bmp, &sb) || sb.bpp != 32) return false;
        if (!il_read_topdown_bits32(im.s->bmp, (int)sb.width, (int)sb.height, spx)) return false;
        src_px = spx.p; src_w = (int)sb.width; src_h = (int)sb.height;
    }
    const uint32_t *mask_px = nullptr;
    int mask_w = 0, mask_h = 0;
    bool have_mask = false;
    if (!im.has_alpha && (p->flags & ILC_MASK) && !(style & 0x20u /* ILD_IMAGE */) && im.s->mask) {
        mask_px = __atomic_load_n(&im.s->mask_bits, __ATOMIC_ACQUIRE);
        if (mask_px) {
            mask_w = __atomic_load_n(&im.s->mask_w, __ATOMIC_RELAXED);
            mask_h = __atomic_load_n(&im.s->mask_h, __ATOMIC_RELAXED);
            have_mask = mask_w > 0 && mask_h > 0;
        } else if (!__atomic_load_n(&im.s->mask_failed, __ATOMIC_ACQUIRE)) {
            BITMAP_ mb = {};
            il_buf mpx;
            if (!bitmap_info(im.s->mask, &mb) || mb.width <= 0 || mb.height <= 0) {
                __atomic_store_n(&im.s->mask_failed, 1, __ATOMIC_RELEASE);
            } else if (il_read_topdown_bits32(im.s->mask, (int)mb.width, (int)mb.height, mpx)) {
                __atomic_store_n(&im.s->mask_w, (int)mb.width, __ATOMIC_RELAXED);
                __atomic_store_n(&im.s->mask_h, (int)mb.height, __ATOMIC_RELAXED);
                uint32_t *exp = nullptr;
                if (__atomic_compare_exchange_n(&im.s->mask_bits, &exp, mpx.p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                    mask_px = mpx.p;
                    mpx.p = nullptr;   /* ownership transferred to strip::mask_bits */
                } else {
                    mask_px = exp;
                }
                mask_w = __atomic_load_n(&im.s->mask_w, __ATOMIC_RELAXED);
                mask_h = __atomic_load_n(&im.s->mask_h, __ATOMIC_RELAXED);
                have_mask = mask_px && mask_w > 0 && mask_h > 0;
            }
        }
    }
    bool key_mask = !im.has_alpha && !have_mask && (p->flags & ILC_MASK) && !(style & 0x20u /* ILD_IMAGE */) && im.key != CLR_NONE_;
    bool transparent = (style & 1u /* ILD_TRANSPARENT */) || bk == CLR_NONE_;
    uint32_t bk_bgr = ((bk & 0xFFu) << 16) | (bk & 0xFF00u) | ((bk >> 16) & 0xFFu);
    uint32_t key_bgr = ((im.key & 0xFFu) << 16) | (im.key & 0xFF00u) | ((im.key >> 16) & 0xFFu);
    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HANDLE (WINAPI *so_t)(HDC, HANDLE);
    typedef BOOL (WINAPI *bb_t)(HDC, int, int, int, int, HDC, int, int, DWORD);
    typedef BOOL (WINAPI *dd_t)(HDC);
    typedef BOOL (WINAPI *do_t)(HANDLE);
    auto pCcdc = (ccdc_t)G32_FN("CreateCompatibleDC");
    auto pSo = (so_t)G32_FN("SelectObject");
    auto pBb = (bb_t)G32_FN("BitBlt");
    auto pDd = (dd_t)G32_FN("DeleteDC");
    auto pDo = (do_t)G32_FN("DeleteObject");
    if (!pCcdc || !pSo || !pBb || !pDd || !pDo) return false;
    HDC tmp_dc = nullptr;
    HANDLE tmp_dib = nullptr, tmp_old = nullptr;
    uint32_t *tmp_px = nullptr;
    int tmp_w = 0, tmp_h = 0;
    {
        tt::SysvScopedLock l(p->draw_cache.mu);
        tmp_dc = p->draw_cache.tmp_dc; p->draw_cache.tmp_dc = nullptr;
        tmp_dib = p->draw_cache.tmp_dib; p->draw_cache.tmp_dib = nullptr;
        tmp_old = p->draw_cache.tmp_old; p->draw_cache.tmp_old = nullptr;
        tmp_px = p->draw_cache.tmp_px; p->draw_cache.tmp_px = nullptr;
        tmp_w = p->draw_cache.tmp_w; p->draw_cache.tmp_w = 0;
        tmp_h = p->draw_cache.tmp_h; p->draw_cache.tmp_h = 0;
    }
    auto release_tmp = [&]() {
        if (tmp_dc && tmp_dib && tmp_px) {
            tt::SysvScopedLock l(p->draw_cache.mu);
            if (!p->draw_cache.tmp_dc) {
                p->draw_cache.tmp_dc = tmp_dc; p->draw_cache.tmp_dib = tmp_dib;
                p->draw_cache.tmp_old = tmp_old; p->draw_cache.tmp_px = tmp_px;
                p->draw_cache.tmp_w = tmp_w; p->draw_cache.tmp_h = tmp_h;
                tmp_dc = nullptr; tmp_dib = nullptr; tmp_old = nullptr; tmp_px = nullptr;
                return;
            }
        }
        if (tmp_dc) { if (tmp_old) pSo(tmp_dc, tmp_old); pDd(tmp_dc); tmp_dc = nullptr; }
        if (tmp_dib) { pDo(tmp_dib); tmp_dib = nullptr; }
    };
    if (!tmp_dc || !tmp_dib || !tmp_px || tmp_w < cx || tmp_h < cy) {
        int nw = std::max(tmp_w, cx), nh = std::max(tmp_h, cy);
        uint32_t *npx = nullptr;
        HANDLE ndib = il_create_topdown_dib32(nw, nh, &npx);
        if (!ndib || !npx) {
            if (ndib) pDo(ndib);
            release_tmp();
            return false;
        }
        if (!tmp_dc) {
            tmp_dc = pCcdc(NULL);
            if (!tmp_dc) {
                pDo(ndib);
                release_tmp();
                return false;
            }
        }
        HANDLE prev = pSo(tmp_dc, ndib);
        if (tmp_dib) pDo(tmp_dib);
        else tmp_old = prev;
        tmp_dib = ndib; tmp_px = npx; tmp_w = nw; tmp_h = nh;
    }
    /* Round-trip via GDI BitBlt(SRCCOPY): honors viewport/window org, clipping, transforms, and top-down/bottom-up DIBs while preserving 32-bit alpha */
    pBb(tmp_dc, 0, 0, cx, cy, dc, x, y, 0x00CC0020u /* SRCCOPY */);
    int sx0 = im.index * p->cx + xbm, sy0 = ybm;
    for (int row = 0; row < cy; row++) {
        int sy = sy0 + row;
        if (sy < 0 || sy >= src_h) continue;
        uint32_t *drow = tmp_px + (size_t)row * (size_t)tmp_w;
        const uint32_t *srow = src_px + (size_t)sy * (size_t)src_w;
        for (int col = 0; col < cx; col++) {
            int sx = sx0 + col;
            if (sx < 0 || sx >= src_w) continue;
            uint32_t sp = srow[sx];
            uint32_t dp = drow[col];
            if (fState & 0x4u /* ILS_SATURATE */) {
                uint32_t a = sp >> 24, r = (sp >> 16) & 0xFFu, g = (sp >> 8) & 0xFFu, b = sp & 0xFFu;
                uint32_t gray = (r * 299u + g * 587u + b * 114u + 500u) / 1000u;
                if (im.has_alpha) {
                    uint32_t g2 = il_div255(gray * a);
                    if (style & 0x1000u /* ILD_PRESERVEALPHA */) {
                        drow[col] = (a << 24) | (g2 << 16) | (g2 << 8) | g2;
                    } else {
                        uint32_t da = dp >> 24, dr = (dp >> 16) & 0xFFu, dg = (dp >> 8) & 0xFFu, db = dp & 0xFFu;
                        uint32_t inv_a = 255u - a;
                        uint32_t oa = std::min(255u, a + il_div255(da * inv_a));
                        uint32_t or_ = std::min(255u, g2 + il_div255(dr * inv_a));
                        uint32_t og = std::min(255u, g2 + il_div255(dg * inv_a));
                        uint32_t ob = std::min(255u, g2 + il_div255(db * inv_a));
                        drow[col] = (oa << 24) | (or_ << 16) | (og << 8) | ob;
                    }
                } else {
                    drow[col] = 0xFF000000u | (gray << 16) | (gray << 8) | gray;
                }
                continue;
            }
            if (fState & 0x8u /* ILS_ALPHA */) {
                uint32_t scale = 255u - (frame & 0xFFu);
                uint32_t a = im.has_alpha ? il_div255((sp >> 24) * scale) : scale;
                uint32_t sr = il_div255(((sp >> 16) & 0xFFu) * scale);
                uint32_t sg = il_div255(((sp >> 8) & 0xFFu) * scale);
                uint32_t sb_ = il_div255((sp & 0xFFu) * scale);
                uint32_t da = dp >> 24, dr = (dp >> 16) & 0xFFu, dg = (dp >> 8) & 0xFFu, db = dp & 0xFFu;
                uint32_t inv_a = 255u - a;
                uint32_t oa = std::min(255u, a + il_div255(da * inv_a));
                uint32_t or_ = std::min(255u, sr + il_div255(dr * inv_a));
                uint32_t og = std::min(255u, sg + il_div255(dg * inv_a));
                uint32_t ob = std::min(255u, sb_ + il_div255(db * inv_a));
                drow[col] = (oa << 24) | (or_ << 16) | (og << 8) | ob;
                continue;
            }
            if (im.has_alpha) {
                if (style & 0x1000u /* ILD_PRESERVEALPHA */) {
                    drow[col] = sp;
                } else {
                    uint32_t a = sp >> 24, sr = (sp >> 16) & 0xFFu, sg = (sp >> 8) & 0xFFu, sb_ = sp & 0xFFu;
                    uint32_t da = dp >> 24, dr = (dp >> 16) & 0xFFu, dg = (dp >> 8) & 0xFFu, db = dp & 0xFFu;
                    uint32_t inv_a = 255u - a;
                    uint32_t oa = std::min(255u, a + il_div255(da * inv_a));
                    uint32_t or_ = std::min(255u, sr + il_div255(dr * inv_a));
                    uint32_t og = std::min(255u, sg + il_div255(dg * inv_a));
                    uint32_t ob = std::min(255u, sb_ + il_div255(db * inv_a));
                    if (style & (0x02u /* ILD_BLEND25 */ | 0x04u /* ILD_BLEND50 */)) {
                        or_ = (or_ + dr) / 2u; og = (og + dg) / 2u; ob = (ob + db) / 2u;
                    }
                    drow[col] = (oa << 24) | (or_ << 16) | (og << 8) | ob;
                }
                continue;
            }
            bool is_masked = false;
            if (have_mask && sx < mask_w && sy < mask_h)
                is_masked = (mask_px[(size_t)sy * (size_t)mask_w + (size_t)sx] & 0x00FFFFFFu) != 0u;
            else if (key_mask)
                is_masked = ((sp & 0x00FFFFFFu) == key_bgr);
            if (is_masked) {
                if (!transparent) drow[col] = bk_bgr;
                else if (have_mask && !comctl_v6_active() && (sp & 0xFF000000u)) drow[col] |= (sp & 0xFF000000u);
            } else {
                drow[col] = sp;
            }
        }
    }
    pBb(dc, x, y, cx, cy, tmp_dc, 0, 0, 0x00CC0020u /* SRCCOPY */);
    release_tmp();
    return true;
}
static WINAPI void draw_one(imagelist *p, const image &im, HDC dc, int x, int y, int cx, int cy, COLORREF bk, UINT style,
                     int xbm = 0, int ybm = 0, DWORD dwRop = 0x00CC0020u, DWORD fState = 0, DWORD frame = 0)
{
    if (cx <= 0 || cy <= 0) return;
    bool transparent = (style & 1 /* ILD_TRANSPARENT */) || bk == CLR_NONE_;
    if (im.icon) {
        typedef BOOL (WINAPI *die_t)(HDC, int, int, HANDLE, int, int, UINT, HANDLE, UINT);
        static void *die_slot_; die_t const die = (die_t)tt_cached_builtin(&die_slot_, "user32", "DrawIconEx");
        if (!transparent) fill_bk(dc, x, y, cx, cy, bk);
        if (die) die(dc, x, y, im.icon, cx, cy, 0, NULL, (style & 0x10 /* ILD_MASK */) ? 1 /* DI_MASK */ : 3 /* DI_NORMAL */);
        return;
    }
    if (!im.s || !im.s->bmp) return;
    if ((p->flags & 0xFEu) == 0x20u && draw_one_dib32(p, im, dc, x, y, cx, cy, xbm, ybm, bk, style, dwRop, fState, frame))
        return;
    typedef HDC (WINAPI *ccdc_t)(HDC); typedef HANDLE (WINAPI *so_t)(HDC, HANDLE); typedef BOOL (WINAPI *bb_t)(HDC, int, int, int, int, HDC, int, int, DWORD); typedef BOOL (WINAPI *dd_t)(HDC);
    typedef BOOL (WINAPI *tb_t)(HDC, int, int, int, int, HDC, int, int, int, int, UINT); typedef BOOL (WINAPI *mb_t)(HDC, int, int, int, int, HDC, int, int, HANDLE, int, int, DWORD);
    static void *ccdc_slot_, *so_slot_, *bb_slot_, *dd_slot_, *tblt_slot_, *mblt_slot_;
    ccdc_t const ccdc = (ccdc_t)tt_cached_builtin(&ccdc_slot_, "gdi32", "CreateCompatibleDC");
    so_t const so = (so_t)tt_cached_builtin(&so_slot_, "gdi32", "SelectObject");
    bb_t const bb = (bb_t)tt_cached_builtin(&bb_slot_, "gdi32", "BitBlt");
    dd_t const dd = (dd_t)tt_cached_builtin(&dd_slot_, "gdi32", "DeleteDC");
    tb_t const tblt = (tb_t)tt_cached_builtin(&tblt_slot_, "gdi32", "GdiTransparentBlt");
    mb_t const mblt = (mb_t)tt_cached_builtin(&mblt_slot_, "gdi32", "MaskBlt");
    HDC src = nullptr;
    {
        tt::SysvScopedLock l(p->draw_cache.mu);
        src = p->draw_cache.src_dc;
        p->draw_cache.src_dc = nullptr;
    }
    if (!src) src = ccdc(NULL);
    if (!src) return;
    HANDLE old = so(src, im.s->bmp);
    int sx = im.index * p->cx + xbm;
    DWORD rop = (style & 0x40u /* ILD_ROP */) ? dwRop : 0x00CC0020u /* SRCCOPY */;
    bool masked = (p->flags & ILC_MASK) && !(style & 0x20 /* ILD_IMAGE */) && !(style & 0x40u /* ILD_ROP */) && (im.s->mask || im.key != CLR_NONE_);
    if (masked && !transparent) fill_bk(dc, x, y, cx, cy, bk);   /* ILD_NORMAL with a background colour: the mask shows it */
    if (!masked) bb(dc, x, y, cx, cy, src, sx, ybm, rop);
    else if (im.s->mask) mblt(dc, x, y, cx, cy, src, sx, ybm, im.s->mask, sx, ybm, 0xCCAA0020 /* MAKEROP4(dest, SRCCOPY): 1=transparent, 0=opaque */);
    else tblt(dc, x, y, cx, cy, src, sx, ybm, cx, cy, im.key);
    so(src, old);
    {
        tt::SysvScopedLock l(p->draw_cache.mu);
        if (!p->draw_cache.src_dc) { p->draw_cache.src_dc = src; src = nullptr; }
    }
    if (src) dd(src);
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_ImageList_DrawEx(void *h, int i, HDC dc, int x, int y, int dx, int dy, COLORREF bk, COLORREF fg, UINT style)
{
    (void)fg;
    imagelist *p = il(h);
    if (!p || i < 0 || (size_t)i >= p->images.size()) return FALSE;
    int cx = dx > 0 ? std::min(dx, p->cx) : p->cx, cy = dy > 0 ? std::min(dy, p->cy) : p->cy;
    if (bk == CLR_DEFAULT_) bk = p->bk;
    draw_one(p, p->images.data()[(size_t)i], dc, x, y, cx, cy, bk, style);
    int ov = (int)((style >> 8) & 0xF);   /* INDEXTOOVERLAYMASK */
    if (ov && p->overlay[ov] >= 0 && p->overlay[ov] < (int)p->images.size()) draw_one(p, p->images.data()[(size_t)p->overlay[ov]], dc, x, y, cx, cy, CLR_NONE_, style | 1);
    return TRUE;
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_ImageList_Draw(void *h, int i, HDC dc, int x, int y, UINT style) { return tt_ImageList_DrawEx(h, i, dc, x, y, 0, 0, CLR_DEFAULT_, CLR_DEFAULT_, style); }
struct IMAGELISTDRAWPARAMS_ { DWORD cbSize; void *himl; int i; HDC hdcDst; int x, y, cx, cy, xBitmap, yBitmap; COLORREF rgbBk, rgbFg; UINT fStyle; DWORD dwRop, fState, Frame; COLORREF crEffect; };
static inline __attribute__((always_inline)) bool snapshot_draw_params(const IMAGELISTDRAWPARAMS_ *d, IMAGELISTDRAWPARAMS_ *cp)
{
    constexpr DWORD kV5Size = (DWORD)offsetof(IMAGELISTDRAWPARAMS_, fState);
    DWORD cb = 0;
    if (!d || !tt_peek_copy(&cb, &d->cbSize, sizeof cb) || cb < kV5Size) return false;
    DWORD copy_sz = std::min(cb, (DWORD)sizeof(IMAGELISTDRAWPARAMS_));
    *cp = {};
    if (!tt_peek_copy(cp, d, copy_sz)) return false;
    cp->cbSize = cb;
    return true;
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_ImageList_DrawIndirect(IMAGELISTDRAWPARAMS_ *d)
{
    IMAGELISTDRAWPARAMS_ cp;
    if (!snapshot_draw_params(d, &cp)) return FALSE;
    imagelist *p = il(cp.himl);
    if (!p || cp.i < 0 || (size_t)cp.i >= p->images.size()) return FALSE;
    int cx = cp.cx > 0 ? std::min(cp.cx, p->cx) : p->cx, cy = cp.cy > 0 ? std::min(cp.cy, p->cy) : p->cy;
    COLORREF bk = cp.rgbBk == CLR_DEFAULT_ ? p->bk : cp.rgbBk;
    draw_one(p, p->images.data()[(size_t)cp.i], cp.hdcDst, cp.x, cp.y, cx, cy, bk, cp.fStyle, cp.xBitmap, cp.yBitmap, cp.dwRop, cp.fState, cp.Frame);
    int ov = (int)((cp.fStyle >> 8) & 0xF);
    if (ov && p->overlay[ov] >= 0 && p->overlay[ov] < (int)p->images.size())
        draw_one(p, p->images.data()[(size_t)p->overlay[ov]], cp.hdcDst, cp.x, cp.y, cx, cy, CLR_NONE_, cp.fStyle | 1u);
    return TRUE;
}
/* ImageList_Copy: ILCF_MOVE (0) copies src's image over dst's, ILCF_SWAP (1) exchanges them */
static WINAPI BOOL tt_ImageList_Copy(void *dst, int id, void *src, int is, UINT flags)
{
    imagelist *d = il(dst), *s = il(src);
    if (!d || !s || id < 0 || is < 0 || (size_t)id >= d->images.size() || (size_t)is >= s->images.size()) return FALSE;
    typedef HANDLE (WINAPI *ci_t)(HANDLE);
    static void *ci_slot_; ci_t const ci = (ci_t)tt_cached_builtin(&ci_slot_, "user32", "CopyIcon");
    if (flags & 1) { std::swap(d->images[(size_t)id], s->images[(size_t)is]); d->atlas_dirty = true; s->atlas_dirty = true; return TRUE; }
    image im = s->images[(size_t)is];
    if (im.icon) im.icon = ci(im.icon);
    destroy_icon(d->images[(size_t)id].icon);
    d->images[(size_t)id] = im;
    d->atlas_dirty = true;
    return TRUE;
}
/* ImageList_LoadImage: a bitmap (or icon) resource or file, cut into cx-wide images */
static WINAPI void *tt_ImageList_LoadImageW(HINSTANCE inst, const WCHAR *name, int cx, int grow, COLORREF mask, UINT type, UINT flags)
{
    if (type > 2 || ((ULONG_PTR)name >= 0x10000 && !tt_mem_readable(name, sizeof(WCHAR)))) return NULL;
    typedef HANDLE (WINAPI *li_t)(HINSTANCE, const WCHAR *, UINT, int, int, UINT);
    static void *li_slot_; li_t const li = (li_t)tt_cached_builtin(&li_slot_, "user32", "LoadImageW");
    DWORD saved = tt_get_last_error();
    HANDLE img = li(inst, name, type, 0, 0, flags | (type == 0 ? 0x2000 /* LR_CREATEDIBSECTION */ : 0));
    if (!img) {
        if (type == 0 && inst && (ULONG_PTR)name >= 120u && (ULONG_PTR)name <= 135u) {
            typedef HMODULE (WINAPI *gmh_t)(const WCHAR *);
            auto pGmh = (gmh_t)TT_CACHED_FN("kernel32", "GetModuleHandleW");
            if (pGmh && inst == pGmh((const WCHAR *)u"comctl32.dll")) {
                ULONG_PTR id = (ULONG_PTR)name;
                int sz = (id == 121u || id == 125u || id == 131u) ? 24 : 16;
                int w = cx > 0 ? cx : sz;
                void *l = tt_ImageList_Create(w, sz, (mask != CLR_NONE_ ? ILC_MASK : 0) | 0xFEu, 15, grow);
                if (l) tt_ImageList_SetImageCount(l, 15);
                return l;
            }
        }
        if (tt_get_last_error() == ERROR_INVALID_PARAMETER) tt_set_last_error(saved);
        return NULL;
    }
    void *list = NULL;
    if (type == 0 /* IMAGE_BITMAP */) {
        BITMAP_ b;
        if (bitmap_info(img, &b)) {
            if (cx <= 0) cx = b.height;
            int n = cx > 0 ? b.width / cx : 0;
            UINT col = (flags & 0x2000u /* LR_CREATEDIBSECTION */)
                ? (b.bpp <= 4 ? 4u : b.bpp <= 8 ? 8u : b.bpp <= 16 ? 16u : b.bpp <= 24 ? 24u : 32u)
                : 0xFEu /* ILC_COLORDDB */;
            list = tt_ImageList_Create(cx, b.height, (mask != CLR_NONE_ ? ILC_MASK : 0) | col, n, grow);
            if (list) { if (mask != CLR_NONE_) tt_ImageList_AddMasked(list, img, mask); else tt_ImageList_Add(list, img, NULL); }
        }
        typedef BOOL (WINAPI *do_t)(HANDLE); ((do_t)G32_FN("DeleteObject"))(img);
    } else {
        int sz = cx > 0 ? cx : 32;
        list = tt_ImageList_Create(sz, sz, ILC_MASK | 0x20, 1, grow);
        if (list) tt_ImageList_ReplaceIcon(list, -1, img);
        typedef BOOL (WINAPI *di_t)(HANDLE); ((di_t)U32_FN("DestroyIcon"))(img);
    }
    return list;
}
static WINAPI void *tt_ImageList_LoadImageA(HINSTANCE inst, const char *name, int cx, int grow, COLORREF mask, UINT type, UINT flags)
{
    if (type > 2) return NULL;
    if ((ULONG_PTR)name < 0x10000) return tt_ImageList_LoadImageW(inst, (const WCHAR *)name, cx, grow, mask, type, flags);
    std::string tmp;
    if (!tt_peek_guest_astr(name, tmp)) return NULL;
    tt::A16 w(tmp.c_str());
    if (!w.c_str()) return NULL;
    return tt_ImageList_LoadImageW(inst, w.c_str(), cx, grow, mask, type, flags);
}
static WINAPI void *tt_ImageList_Duplicate(void *h)
{
    imagelist *p = il(h);
    if (!p) return NULL;
    imagelist *c = new (std::nothrow) imagelist(*p);
    if (!c) return NULL;
    c->atlas_bmp = nullptr;
    c->atlas_mask = nullptr;
    c->atlas_dirty = true;
    typedef HANDLE (WINAPI *ci_t)(HANDLE);
    static void *ci_slot_; ci_t const ci = (ci_t)tt_cached_builtin(&ci_slot_, "user32", "CopyIcon");
    for (image &im : c->images) if (im.icon && ci) im.icon = ci(im.icon);
    com_IImageList *obj = iml_alloc(c);
    if (!obj) {
        for (image &im : c->images) destroy_icon(im.icon);
        tt::kill_magic(c->magic);
        delete c;
        return NULL;
    }
    return obj;
}
/* image list dragging: tracks the active temporary drag image list, coordinates, hotspot, lock window and visibility */
namespace {
struct drag_state {
    com_IImageList *himl = nullptr;
    HWND hwnd = nullptr;
    int x = 0, y = 0;
    int dx_hot = 0, dy_hot = 0;
    bool active = false;
    bool visible = false;
};
pthread_mutex_t drag_lock = PTHREAD_MUTEX_INITIALIZER;
drag_state drag;
}
static WINAPI BOOL tt_ImageList_BeginDrag(void *h, int i, int x, int y)
{
    imagelist *src = il(h);
    if (!src || (i >= 0 && (size_t)i >= src->images.size())) return FALSE;
    com_IImageList *tmp = (com_IImageList *)tt_ImageList_Create(src->cx, src->cy, src->flags, 1, 1);
    if (!tmp) return FALSE;
    imagelist *tp = il(tmp);
    tp->bk = src->bk;
    image im;
    if (i >= 0) {
        im = src->images[(size_t)i];
        if (im.icon) {
            typedef HANDLE (WINAPI *ci_t)(HANDLE);
            static void *ci_slot_; ci_t const ci = (ci_t)tt_cached_builtin(&ci_slot_, "user32", "CopyIcon");
            if (ci) im.icon = ci(im.icon);
        }
    }
    tp->images.push_back(im);
    bool busy = false;
    {
        tt::SysvScopedLock l(drag_lock);
        if (drag.active) {
            busy = true;
        } else {
            drag.himl = tmp;
            drag.hwnd = nullptr;
            drag.x = 0;
            drag.y = 0;
            drag.dx_hot = x;
            drag.dy_hot = y;
            drag.active = true;
            drag.visible = false;
        }
    }
    if (busy) {
        tt_ImageList_Destroy(tmp);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_ImageList_DragEnter(HWND w, int x, int y)
{
    if (!w) {
        typedef HWND (WINAPI *gdw_t)(void);
        static void *gdw_slot_; gdw_t const gdw = (gdw_t)tt_cached_builtin(&gdw_slot_, "user32", "GetDesktopWindow");
        if (gdw) w = gdw();
    }
    tt::ScopedLock l(drag_lock);
    if (!drag.active || !drag.himl) return FALSE;
    drag.hwnd = w;
    drag.x = x;
    drag.y = y;
    drag.visible = true;
    return TRUE;
}
static WINAPI BOOL tt_ImageList_DragMove(int x, int y)
{
    tt::ScopedLock l(drag_lock);
    if (!drag.active || !drag.himl) return FALSE;
    drag.x = x;
    drag.y = y;
    return TRUE;
}
static WINAPI BOOL tt_ImageList_DragLeave(HWND w)
{
    (void)w;
    tt::ScopedLock l(drag_lock);
    if (!drag.active || !drag.himl) return FALSE;
    drag.visible = false;
    return TRUE;
}
static WINAPI BOOL tt_ImageList_DragShowNolock(BOOL show)
{
    tt::ScopedLock l(drag_lock);
    if (!drag.active || !drag.himl) return FALSE;
    drag.visible = (show != FALSE);
    return TRUE;
}
static WINAPI void tt_ImageList_EndDrag(void)
{
    com_IImageList *old = nullptr;
    {
        tt::SysvScopedLock l(drag_lock);
        old = drag.himl;
        drag = drag_state{};
    }
    if (old) tt_ImageList_Destroy(old);
}
static WINAPI void *tt_ImageList_GetDragImage(POINT *pt, POINT *hotspot)
{
    if (pt && !tt_mem_writable(pt, sizeof(POINT))) return NULL;
    if (hotspot && !tt_mem_writable(hotspot, sizeof(POINT))) return NULL;
    void *himl = NULL;
    int x = 0, y = 0, dx_hot = 0, dy_hot = 0;
    {
        tt::ScopedLock l(drag_lock);
        if (!drag.active || !drag.himl) return NULL;
        himl = drag.himl;
        x = drag.x; y = drag.y; dx_hot = drag.dx_hot; dy_hot = drag.dy_hot;
    }
    if (pt && (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&pt->x), static_cast<uint32_t>(x)) ||
               !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&pt->y), static_cast<uint32_t>(y))))
        return NULL;
    if (hotspot && (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&hotspot->x), static_cast<uint32_t>(dx_hot)) ||
                    !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&hotspot->y), static_cast<uint32_t>(dy_hot))))
        return NULL;
    return himl;
}

/* ================================================================== misc */

static WINAPI BOOL tt__TrackMouseEvent(void *tme)
{
    typedef BOOL (WINAPI *tme_t)(void *);
    static void *t_slot_; tme_t const t = (tme_t)tt_cached_builtin(&t_slot_, "user32", "TrackMouseEvent");
    return t ? t(tme) : FALSE;
}
/* LoadIconMetric (#380): LIM_SMALL 0 / LIM_LARGE 1; LoadIconWithScaleDown (#381) */
static WINAPI LONG tt_LoadIconWithScaleDown(HINSTANCE inst, const WCHAR *name, int cx, int cy, HANDLE *icon)
{
    if (!tt::com_clear(icon)) return (LONG)0x80070057; /* E_INVALIDARG */
    if (!name) return (LONG)0x80070057;
    std::u16string name_copy;
    const WCHAR *load_name = name;
    if ((ULONG_PTR)name > 0xFFFFu) {
        if (!tt_probe_copy_wstr(name, name_copy)) return (LONG)0x80070057;
        load_name = (const WCHAR *)name_copy.c_str();
    }
    typedef HANDLE (WINAPI *li_t)(HINSTANCE, const WCHAR *, UINT, int, int, UINT);
    static void *li_slot_; li_t const li = (li_t)tt_cached_builtin(&li_slot_, "user32", "LoadImageW");
    UINT flags = (!inst && (ULONG_PTR)name > 0xFFFFu) ? 0x0010u /* LR_LOADFROMFILE */ : 0u;
    HANDLE h = li ? li(inst, load_name, 1 /* IMAGE_ICON */, cx, cy, flags) : nullptr;
    if (!h) return (LONG)0x80070715;   /* HRESULT_FROM_WIN32(ERROR_RESOURCE_TYPE_NOT_FOUND) */
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(icon), h)) {
        if (auto di = (BOOL (WINAPI *)(HANDLE))U32_FN("DestroyIcon")) di(h);
        return (LONG)0x80004003;   /* E_POINTER */
    }
    return 0;
}
static WINAPI LONG tt_LoadIconMetric(HINSTANCE inst, const WCHAR *name, int metric, HANDLE *icon)
{
    if (!tt::com_clear(icon)) return (LONG)0x80070057;
    if (metric != 0 && metric != 1) return (LONG)0x80070057;
    auto pGsm = (int (WINAPI *)(int))U32_FN("GetSystemMetrics");
    int cx = pGsm ? pGsm(metric == 0 ? 49 /* SM_CXSMICON */ : 11 /* SM_CXICON */) : (metric == 0 ? 16 : 32);
    int cy = pGsm ? pGsm(metric == 0 ? 50 /* SM_CYSMICON */ : 12 /* SM_CYICON */) : (metric == 0 ? 16 : 32);
    return tt_LoadIconWithScaleDown(inst, name, cx, cy, icon);
}

/* TASKDIALOGCONFIG (1-byte packed on both x86_64 and i386 per Windows commctrl.h) */
#pragma pack(push, 1)
struct TASKDIALOG_BUTTON_ { int id; const WCHAR *text; };
typedef LONG (WINAPI *PFTASKDIALOGCALLBACK_)(HWND, UINT, WPARAM, LPARAM, LONG_PTR);
struct TASKDIALOGCONFIG_ {
    UINT cbSize;
    HWND parent;
    HINSTANCE inst;
    DWORD flags, common_buttons;
    const WCHAR *title;
    void *main_icon;
    const WCHAR *main_instruction, *content;
    UINT cButtons;
    const TASKDIALOG_BUTTON_ *buttons;
    int default_button;
    UINT cRadioButtons;
    const TASKDIALOG_BUTTON_ *radio_buttons;
    int default_radio_button;
    const WCHAR *verification_text;
    const WCHAR *expanded_info;
    const WCHAR *expanded_control_text;
    const WCHAR *collapsed_control_text;
    void *footer_icon;
    const WCHAR *footer;
    PFTASKDIALOGCALLBACK_ callback;
    LONG_PTR callback_data;
    UINT cx_width;
};
#pragma pack(pop)
static_assert(sizeof(TASKDIALOG_BUTTON_) == (TT_64 ? 12 : 8), "TASKDIALOG_BUTTON ABI size");
static_assert(sizeof(TASKDIALOGCONFIG_) == (TT_64 ? 160 : 96), "TASKDIALOGCONFIG ABI size");

namespace {

enum {
    TD_TDF_ALLOW_CANCELLATION = 0x0008,
    TD_TDF_USE_COMMAND_LINKS = 0x0010,
    TD_TDF_USE_COMMAND_LINKS_NO_ICON = 0x0020,
    TD_TDF_VERIFICATION_CHECKED = 0x0100,
    TD_TDF_SHOW_PROGRESS_BAR = 0x0200,
    TD_TDF_SHOW_MARQUEE_PROGRESS_BAR = 0x0400,
    TD_TDF_NO_DEFAULT_RADIO = 0x4000,

    TD_TDCBF_OK = 0x01,
    TD_TDCBF_YES = 0x02,
    TD_TDCBF_NO = 0x04,
    TD_TDCBF_CANCEL = 0x08,
    TD_TDCBF_RETRY = 0x10,
    TD_TDCBF_CLOSE = 0x20,

    TD_TDM_NAVIGATE_PAGE = 0x0400 + 101,
    TD_TDM_CLICK_BUTTON = 0x0400 + 102,
    TD_TDM_SET_MARQUEE_PROGRESS_BAR = 0x0400 + 103,
    TD_TDM_SET_PROGRESS_BAR_STATE = 0x0400 + 104,
    TD_TDM_SET_PROGRESS_BAR_RANGE = 0x0400 + 105,
    TD_TDM_SET_PROGRESS_BAR_POS = 0x0400 + 106,
    TD_TDM_SET_ELEMENT_TEXT = 0x0400 + 108,
    TD_TDM_CLICK_RADIO_BUTTON = 0x0400 + 110,
    TD_TDM_ENABLE_BUTTON = 0x0400 + 111,
    TD_TDM_ENABLE_RADIO_BUTTON = 0x0400 + 112,
    TD_TDM_CLICK_VERIFICATION = 0x0400 + 113,
    TD_TDM_UPDATE_ELEMENT_TEXT = 0x0400 + 114,

    TD_TDN_CREATED = 0,
    TD_TDN_NAVIGATED = 1,
    TD_TDN_BUTTON_CLICKED = 2,
    TD_TDN_TIMER = 4,
    TD_TDN_DESTROYED = 5,
    TD_TDN_RADIO_BUTTON_CLICKED = 6,
    TD_TDN_DIALOG_CONSTRUCTED = 7,
    TD_TDN_VERIFICATION_CLICKED = 8,
    TD_TDN_HELP = 9,
    TD_TDF_CALLBACK_TIMER = 0x0800,

    TD_TDE_CONTENT = 0,
    TD_TDE_EXPANDED_INFO = 1,
    TD_TDE_FOOTER = 2,
    TD_TDE_MAIN_INSTRUCTION = 3,

    TD_ID_MAIN = 0x7F01,
    TD_ID_CONTENT = 0x7F02,
    TD_ID_EXPANDED = 0x7F03,
    TD_ID_FOOTER = 0x7F04,
    TD_ID_VERIFY = 0x7F05,
};

struct td_btn {
    int td_id;
    WORD ctrl_id;
    std::u16string text;
    bool cmdlink;
    HWND hwnd;
};

struct td_state {
    uint32_t refs = 1;
    TASKDIALOGCONFIG_ cfg = {};
    std::u16string title, main_text, content_text, expanded_text, footer_text, verify_text;
    std::vector<td_btn> btns;
    std::vector<td_btn> radios;
    int default_btn_idx = 0;
    int selected_radio_idx = -1;
    bool has_verify = false;
    bool allow_cancel = false;
    bool has_timer = false;
    uint64_t timer_start_ms = 0;
    bool ended = false;
    bool destroyed = false;
    int result_btn = 1;
    int result_radio = 0;
    BOOL result_verify = FALSE;
    int pb_state = 1 /* PBST_NORMAL */, pb_lo = 0, pb_hi = 100, pb_pos = 0;
    bool pb_marquee = false;
    uint32_t nav_gen = 0;
    HWND main_hwnd = nullptr, content_hwnd = nullptr, expanded_hwnd = nullptr, footer_hwnd = nullptr, verify_hwnd = nullptr;
};

static bool td_populate_state(td_state &st, const TASKDIALOGCONFIG_ *c);

static pthread_mutex_t g_td_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HWND, td_state *> g_td_map;

static void td_state_drop(void *p)
{
    auto *st = static_cast<td_state *>(p);
    if (st && __atomic_sub_fetch(&st->refs, 1u, __ATOMIC_ACQ_REL) == 0) delete st;
}
static bool td_attach_st(HWND h, td_state *st)
{
    tt::SysvScopedLock l(g_td_mu);
    if (g_td_map.count(h) || !tt::try_hash_insert_probe(g_td_map)) return false;
    __atomic_add_fetch(&st->refs, 1u, __ATOMIC_RELAXED);
    g_td_map[h] = st;
    return true;
}
static td_state *td_retain_st(HWND h)
{
    tt::SysvScopedLock l(g_td_mu);
    auto it = g_td_map.find(h);
    if (it == g_td_map.end() || !it->second) return nullptr;
    __atomic_add_fetch(&it->second->refs, 1u, __ATOMIC_RELAXED);
    return it->second;
}
static td_state *td_detach_st(HWND h)
{
    tt::SysvScopedLock l(g_td_mu);
    auto it = g_td_map.find(h);
    if (it == g_td_map.end()) return nullptr;
    td_state *st = it->second;
    g_td_map.erase(it);
    return st;
}

static std::u16string td_load_str(HINSTANCE inst, const WCHAR *s)
{
    if (!s) return {};
    if (((uintptr_t)s >> 16) == 0) {
        if (!inst) return {};
        typedef int (WINAPI *ls_t)(HINSTANCE, UINT, WCHAR *, int);
        static void *slot_; auto pLs = (ls_t)tt_cached_builtin(&slot_, "user32", "LoadStringW");
        if (!pLs) return {};
        WCHAR buf[1024];
        int n = pLs(inst, (UINT)(uintptr_t)s, buf, 1024);
        return n > 0 ? std::u16string((const char16_t *)buf, (size_t)n) : std::u16string();
    }
    std::u16string out;
    if (!tt_peek_guest_wstr(s, out)) return {};
    return out;
}

static LRESULT td_send(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    static void *slot_; auto pSm = (sm_t)tt_cached_builtin(&slot_, "user32", "SendMessageW");
    return pSm ? pSm(h, m, wp, lp) : 0;
}

static LONG td_notify(td_state *st, HWND h, UINT n, WPARAM wp, LPARAM lp)
{
    if (!st || !st->cfg.callback || !tt_code_callable((const void *)st->cfg.callback)) return 0;
    tt::AppCall app;
    return st->cfg.callback(h, n, wp, lp, st->cfg.callback_data);
}

static void td_finish_button(td_state *st, HWND h, int td_id)
{
    if (!st || st->ended) return;
    if (td_notify(st, h, TD_TDN_BUTTON_CLICKED, (WPARAM)td_id, 0) == 1 /* S_FALSE */) return;
    if (st->ended) return;
    st->result_btn = td_id;
    st->ended = true;
    typedef BOOL (WINAPI *ed_t)(HWND, INT_PTR);
    static void *slot_; auto pEd = (ed_t)tt_cached_builtin(&slot_, "user32", "EndDialog");
    if (pEd) pEd(h, 1);
}

static void td_layout(HWND dlg, td_state *st)
{
    typedef HDC (WINAPI *gdc_t)(HWND);
    typedef int (WINAPI *rdc_t)(HWND, HDC);
    typedef int (WINAPI *dt_t)(HDC, const WCHAR *, int, RECT *, UINT);
    typedef BOOL (WINAPI *swp_t)(HWND, HWND, int, int, int, int, UINT);
    typedef BOOL (WINAPI *sw_t)(HWND, int);
    typedef BOOL (WINAPI *awr_t)(RECT *, DWORD, BOOL, DWORD);
    typedef int (WINAPI *gsm_t)(int);
    typedef HANDLE (WINAPI *so_t)(HDC, HANDLE);
    auto pGdc = (gdc_t)U32_FN("GetDC");
    auto pRdc = (rdc_t)U32_FN("ReleaseDC");
    auto pDt = (dt_t)U32_FN("DrawTextW");
    auto pSwp = (swp_t)U32_FN("SetWindowPos");
    auto pSw = (sw_t)U32_FN("ShowWindow");
    auto pAwr = (awr_t)U32_FN("AdjustWindowRectEx");
    auto pGsm = (gsm_t)U32_FN("GetSystemMetrics");
    auto pSo = (so_t)G32_FN("SelectObject");
    if (!pGdc || !pRdc || !pDt || !pSwp || !pSw || !pAwr) return;

    int scrw = pGsm ? pGsm(0) : 1024;
    int scrh = pGsm ? pGsm(1) : 768;
    if (scrw < 400) scrw = 1024;
    if (scrh < 300) scrh = 768;
    int maxw = st->cfg.cx_width ? std::max<int>((int)std::min<UINT>(st->cfg.cx_width, 2000u) * 2, 320) : std::min(std::max(scrw * 2 / 5, 420), 640);
    const int margin = 14, gap = 8;

    HANDLE font = (HANDLE)td_send(dlg, 0x0031 /* WM_GETFONT */, 0, 0);
    HDC dc = pGdc(dlg);
    if (!dc) return;
    HANDLE oldf = (font && pSo) ? pSo(dc, font) : nullptr;
    struct TdDcUndo {
        HWND dlg; HDC dc; HANDLE oldf;
        static void cleanup(void *x)
        {
            auto *g = static_cast<TdDcUndo *>(x);
            if (!g) return;
            if (g->oldf) { if (auto so = (HANDLE (WINAPI *)(HDC, HANDLE))G32_FN("SelectObject")) so(g->dc, g->oldf); }
            if (auto rdc = (int (WINAPI *)(HWND, HDC))U32_FN("ReleaseDC")) rdc(g->dlg, g->dc);
            delete g;
        }
    };
    auto *td_dc = new (std::nothrow) TdDcUndo{ dlg, dc, oldf };
    tt::UnwindUndo dc_undo(td_dc, TdDcUndo::cleanup);

    int fh = 15;
    auto measure = [&](const std::u16string &s, int w, int &ow, int &oh, UINT extra = 0) {
        if (s.empty()) { ow = 0; oh = 0; return; }
        RECT r = { 0, 0, w, 0 };
        pDt(dc, (const WCHAR *)s.c_str(), -1, &r, 0x0400 /* DT_CALCRECT */ | 0x0010 /* DT_WORDBREAK */ | 0x0800 /* DT_NOPREFIX */ | extra);
        ow = (int)(r.right - r.left);
        oh = std::max<int>((int)(r.bottom - r.top), fh);
    };

    int std_bw = 80, std_bh = 26, n_std = 0, n_cmd = 0;
    for (const auto &b : st->btns) {
        if (b.cmdlink) { n_cmd++; continue; }
        n_std++;
        RECT r = { 0, 0, 0, 0 };
        UINT dt_flags = 0x0400u | (b.text.find(u'\n') == std::u16string::npos ? 0x0020u /* DT_SINGLELINE */ : 0u);
        pDt(dc, (const WCHAR *)b.text.c_str(), -1, &r, dt_flags);
        std_bw = std::max(std_bw, (int)(r.right - r.left) + 28);
        int h_btn = (int)(r.bottom - r.top);
        if (dt_flags & 0x0020u) fh = std::max(fh, h_btn);
        std_bh = std::max(std_bh, h_btn + 12);
    }
    int bh = std::max(fh + 12, 26);
    std_bh = std::max(std_bh, bh);
    int std_row_w = n_std ? (n_std * std_bw + (n_std - 1) * gap) : 0;
    int cw = std::max(maxw, std_row_w + 2 * margin);
    int inner_w = cw - 2 * margin;
    int y = margin;

    uint32_t gen = st->nav_gen;
    auto place_static = [&](HWND hw, const std::u16string &s) {
        if (!hw || st->ended || st->nav_gen != gen) return;
        if (s.empty()) { pSw(hw, 0 /* SW_HIDE */); return; }
        int tw = 0, th = 0;
        measure(s, inner_w, tw, th, 0x0040 /* DT_EXPANDTABS */ | 0x2000 /* DT_EDITCONTROL */);
        th = std::min(th, scrh / 3);
        pSwp(hw, nullptr, margin, y, inner_w, th, 0x14 /* SWP_NOZORDER | SWP_NOACTIVATE */);
        if (st->ended || st->nav_gen != gen) return;
        pSw(hw, 5 /* SW_SHOW */);
        y += th + gap;
    };
    place_static(st->main_hwnd, st->main_text);
    place_static(st->content_hwnd, st->content_text);
    place_static(st->expanded_hwnd, st->expanded_text);

    for (size_t i = 0; i < st->radios.size() && !st->ended && st->nav_gen == gen; i++) {
        HWND rh = st->radios[i].hwnd;
        if (!rh) continue;
        pSwp(rh, nullptr, margin + 8, y, inner_w - 8, bh, 0x14);
        y += bh + 4;
    }
    if (!st->radios.empty()) y += 4;

    if (n_cmd) {
        for (size_t i = 0; i < st->btns.size() && !st->ended && st->nav_gen == gen; i++) {
            if (!st->btns[i].cmdlink || !st->btns[i].hwnd) continue;
            HWND bhw = st->btns[i].hwnd;
            int tw = 0, th = 0;
            measure(st->btns[i].text, inner_w - 20, tw, th);
            int ch_btn = std::max(th + 14, bh + 8);
            pSwp(bhw, nullptr, margin, y, inner_w, ch_btn, 0x14);
            y += ch_btn + 6;
        }
        y += 4;
    }

    if (!st->ended && st->nav_gen == gen && st->has_verify && st->verify_hwnd) {
        pSwp(st->verify_hwnd, nullptr, margin, y, inner_w, bh, 0x14);
        y += bh + gap;
    }

    if (n_std) {
        int bx = cw - margin - std_row_w;
        for (size_t i = 0; i < st->btns.size() && !st->ended && st->nav_gen == gen; i++) {
            if (st->btns[i].cmdlink || !st->btns[i].hwnd) continue;
            HWND bhw = st->btns[i].hwnd;
            pSwp(bhw, nullptr, bx, y, std_bw, std_bh, 0x14);
            bx += std_bw + gap;
        }
        y += std_bh + margin;
    } else {
        y += margin - gap;
    }

    if (!st->ended && st->nav_gen == gen) {
        place_static(st->footer_hwnd, st->footer_text);
        if (!st->footer_text.empty()) y += margin - gap;
    }

    dc_undo.end();
    if (td_dc) TdDcUndo::cleanup(td_dc);
    else {
        if (oldf && pSo) pSo(dc, oldf);
        pRdc(dlg, dc);
    }
    if (st->ended || st->nav_gen != gen) return;

    RECT wr = { 0, 0, cw, std::max(y, 80) };
    tt_window *w = tt_window_get(dlg);
    pAwr(&wr, w ? w->style : 0, FALSE, w ? w->exstyle : 0);
    int ww = (int)(wr.right - wr.left), wh = (int)(wr.bottom - wr.top);
    pSwp(dlg, nullptr, std::max(0, (scrw - ww) / 2), std::max(0, (scrh - wh) / 2), ww, wh, 0x14);
}

static INT_PTR td_dlg_proc_msg(HWND h, UINT msg, WPARAM wp, LPARAM lp, td_state *st)
{
    typedef BOOL (WINAPI *ew_t)(HWND, BOOL);
    typedef HWND (WINAPI *sf_t)(HWND);
    typedef BOOL (WINAPI *swt_t)(HWND, const WCHAR *);

    switch (msg) {
    case 0x0113 /* WM_TIMER */: {
        if (st && st->has_timer && !st->ended && wp == 1) {
            uint64_t now = tt_monotonic_100ns() / 10000;
            DWORD elapsed = (DWORD)(now - st->timer_start_ms);
            if (td_notify(st, h, TD_TDN_TIMER, (WPARAM)elapsed, 0) == 1 /* S_FALSE */)
                st->timer_start_ms = tt_monotonic_100ns() / 10000;
        }
        return TRUE;
    }
    case 0x004D /* WM_KEYF1 */:
    case 0x0053 /* WM_HELP */: {
        if (st && !st->ended) td_notify(st, h, TD_TDN_HELP, 0, 0);
        return TRUE;
    }
    case 0x0111 /* WM_COMMAND */: {
        if (!st || st->ended) return TRUE;
        WORD cid = (WORD)(wp & 0xFFFFu);
        WORD code = (WORD)((wp >> 16) & 0xFFFFu);
        HWND src = (HWND)lp;
        if (src) {
            if (code != 0 /* BN_CLICKED */) return FALSE;
            if (st->has_verify && src == st->verify_hwnd) {
                st->result_verify = td_send(src, 0x00F0 /* BM_GETCHECK */, 0, 0) ? TRUE : FALSE;
                td_notify(st, h, TD_TDN_VERIFICATION_CLICKED, (WPARAM)st->result_verify, 0);
                return TRUE;
            }
            for (size_t i = 0; i < st->radios.size(); i++) {
                if (st->radios[i].hwnd == src) {
                    st->selected_radio_idx = (int)i;
                    st->result_radio = st->radios[i].td_id;
                    td_notify(st, h, TD_TDN_RADIO_BUTTON_CLICKED, (WPARAM)st->radios[i].td_id, 0);
                    return TRUE;
                }
            }
            for (const auto &b : st->btns) {
                if (b.hwnd == src) { td_finish_button(st, h, b.td_id); return TRUE; }
            }
        }
        if (cid == 2 /* IDCANCEL */) {
            if (st->allow_cancel) td_finish_button(st, h, 2 /* IDCANCEL */);
            return TRUE;
        }
        if (cid == 1 /* IDOK */) {
            for (const auto &b : st->btns) {
                if (b.td_id == 1) { td_finish_button(st, h, 1); return TRUE; }
            }
            if (!st->btns.empty()) {
                size_t di = (st->default_btn_idx >= 0 && (size_t)st->default_btn_idx < st->btns.size()) ? (size_t)st->default_btn_idx : 0;
                td_finish_button(st, h, st->btns[di].td_id);
            }
            return TRUE;
        }
        for (const auto &b : st->btns) {
            if (b.ctrl_id == cid) { td_finish_button(st, h, b.td_id); return TRUE; }
        }
        for (size_t i = 0; i < st->radios.size(); i++) {
            if (st->radios[i].ctrl_id == cid) {
                st->selected_radio_idx = (int)i;
                st->result_radio = st->radios[i].td_id;
                td_notify(st, h, TD_TDN_RADIO_BUTTON_CLICKED, (WPARAM)st->radios[i].td_id, 0);
                return TRUE;
            }
        }
        return FALSE;
    }
    case 0x0010 /* WM_CLOSE */: {
        if (st && st->allow_cancel) td_finish_button(st, h, 2 /* IDCANCEL */);
        return TRUE;
    }
    case TD_TDM_NAVIGATE_PAGE: {
        const TASKDIALOGCONFIG_ *nc = (const TASKDIALOGCONFIG_ *)lp;
        if (!st || st->ended || !nc || !tt_mem_readable(nc, sizeof(UINT))) return TRUE;
        UINT cb = 0;
        memcpy(&cb, nc, sizeof cb);
        if (cb != sizeof(TASKDIALOGCONFIG_) || !tt_mem_readable(nc, sizeof(TASKDIALOGCONFIG_))) return TRUE;
        td_state next;
        if (!td_populate_state(next, nc)) return TRUE;
        if (st->has_timer) {
            typedef BOOL (WINAPI *kt_t)(HWND, UINT_PTR);
            static void *kt_slot_; auto pKt = (kt_t)tt_cached_builtin(&kt_slot_, "user32", "KillTimer");
            if (pKt) pKt(h, 1);
            st->has_timer = false;
        }
        typedef BOOL (WINAPI *dw_t)(HWND);
        typedef HWND (WINAPI *cwe_t)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *);
        static void *dw_slot_; auto pDw = (dw_t)tt_cached_builtin(&dw_slot_, "user32", "DestroyWindow");
        static void *cwe_slot_; auto pCwe = (cwe_t)tt_cached_builtin(&cwe_slot_, "user32", "CreateWindowExW");
        static void *swt_slot_; auto pSwt = (swt_t)tt_cached_builtin(&swt_slot_, "user32", "SetWindowTextW");
        static void *sf_slot_; auto pSf = (sf_t)tt_cached_builtin(&sf_slot_, "user32", "SetFocus");
        uint32_t gen = ++st->nav_gen;
        std::vector<HWND> old_hwnds;
        if (st->verify_hwnd) { old_hwnds.push_back(st->verify_hwnd); st->verify_hwnd = nullptr; }
        for (auto &b : st->btns) if (b.hwnd) { old_hwnds.push_back(b.hwnd); b.hwnd = nullptr; }
        for (auto &r : st->radios) if (r.hwnd) { old_hwnds.push_back(r.hwnd); r.hwnd = nullptr; }
        if (pDw) {
            for (HWND oh : old_hwnds) pDw(oh);
        }
        if (st->ended || st->nav_gen != gen) return TRUE;
        st->cfg = next.cfg;
        st->title = std::move(next.title);
        st->main_text = std::move(next.main_text);
        st->content_text = std::move(next.content_text);
        st->expanded_text = std::move(next.expanded_text);
        st->footer_text = std::move(next.footer_text);
        st->verify_text = std::move(next.verify_text);
        st->btns = std::move(next.btns);
        st->radios = std::move(next.radios);
        st->default_btn_idx = next.default_btn_idx;
        st->selected_radio_idx = next.selected_radio_idx;
        st->has_verify = next.has_verify;
        st->allow_cancel = next.allow_cancel;
        st->result_btn = next.result_btn;
        st->result_radio = next.result_radio;
        st->result_verify = next.result_verify;
        st->pb_state = next.pb_state;
        st->pb_lo = next.pb_lo;
        st->pb_hi = next.pb_hi;
        st->pb_pos = next.pb_pos;
        st->pb_marquee = next.pb_marquee;
        st->verify_hwnd = nullptr;
        if (pSwt) {
            pSwt(h, (const WCHAR *)st->title.c_str());
            if (st->ended || st->nav_gen != gen) return TRUE;
            if (st->main_hwnd) { pSwt(st->main_hwnd, (const WCHAR *)st->main_text.c_str()); if (st->ended || st->nav_gen != gen) return TRUE; }
            if (st->content_hwnd) { pSwt(st->content_hwnd, (const WCHAR *)st->content_text.c_str()); if (st->ended || st->nav_gen != gen) return TRUE; }
            if (st->expanded_hwnd) { pSwt(st->expanded_hwnd, (const WCHAR *)st->expanded_text.c_str()); if (st->ended || st->nav_gen != gen) return TRUE; }
            if (st->footer_hwnd) { pSwt(st->footer_hwnd, (const WCHAR *)st->footer_text.c_str()); if (st->ended || st->nav_gen != gen) return TRUE; }
        }
        HANDLE font = (HANDLE)td_send(h, 0x0031 /* WM_GETFONT */, 0, 0);
        if (st->ended || st->nav_gen != gen) return TRUE;
        if (pCwe) {
            for (size_t i = 0; i < st->radios.size(); i++) {
                DWORD rs = 0x50000000u | 0x0009u | 0x00010000u | (i == 0 ? 0x00020000u : 0u);
                HWND ch = pCwe(0, (const WCHAR *)u"BUTTON", (const WCHAR *)st->radios[i].text.c_str(), rs, 0, 0, 1, 1, h, (HMENU)(uintptr_t)st->radios[i].ctrl_id, nullptr, nullptr);
                if (st->ended || st->nav_gen != gen) { if (ch && pDw) pDw(ch); return TRUE; }
                st->radios[i].hwnd = ch;
                if (ch && font) {
                    td_send(ch, 0x0030 /* WM_SETFONT */, (WPARAM)font, 0);
                    if (st->ended || st->nav_gen != gen) return TRUE;
                }
            }
            if (st->has_verify) {
                HWND ch = pCwe(0, (const WCHAR *)u"BUTTON", (const WCHAR *)st->verify_text.c_str(), 0x50000000u | 0x0003u | 0x00010000u | 0x00020000u, 0, 0, 1, 1, h, (HMENU)(uintptr_t)TD_ID_VERIFY, nullptr, nullptr);
                if (st->ended || st->nav_gen != gen) { if (ch && pDw) pDw(ch); return TRUE; }
                st->verify_hwnd = ch;
                if (ch && font) {
                    td_send(ch, 0x0030 /* WM_SETFONT */, (WPARAM)font, 0);
                    if (st->ended || st->nav_gen != gen) return TRUE;
                }
            }
            for (size_t i = 0; i < st->btns.size(); i++) {
                DWORD bs = 0x50000000u | 0x00010000u | (i == 0 ? 0x00020000u : 0u);
                if (st->btns[i].cmdlink || st->btns[i].text.find(u'\n') != std::u16string::npos) bs |= 0x2000u;
                HWND ch = pCwe(0, (const WCHAR *)u"BUTTON", (const WCHAR *)st->btns[i].text.c_str(), bs, 0, 0, 1, 1, h, (HMENU)(uintptr_t)st->btns[i].ctrl_id, nullptr, nullptr);
                if (st->ended || st->nav_gen != gen) { if (ch && pDw) pDw(ch); return TRUE; }
                st->btns[i].hwnd = ch;
                if (ch && font) {
                    td_send(ch, 0x0030 /* WM_SETFONT */, (WPARAM)font, 0);
                    if (st->ended || st->nav_gen != gen) return TRUE;
                }
            }
        }
        if (st->selected_radio_idx >= 0 && (size_t)st->selected_radio_idx < st->radios.size() &&
            !(st->cfg.flags & TD_TDF_NO_DEFAULT_RADIO)) {
            if (HWND rh = st->radios[(size_t)st->selected_radio_idx].hwnd) {
                td_send(rh, 0x00F1 /* BM_SETCHECK */, 1, 0);
                if (st->ended || st->nav_gen != gen) return TRUE;
            }
        }
        if (st->has_verify && st->verify_hwnd && st->result_verify) {
            td_send(st->verify_hwnd, 0x00F1 /* BM_SETCHECK */, 1, 0);
            if (st->ended || st->nav_gen != gen) return TRUE;
        }
        HWND def_hw = nullptr;
        if (!st->btns.empty()) {
            size_t di = (st->default_btn_idx >= 0 && (size_t)st->default_btn_idx < st->btns.size()) ? (size_t)st->default_btn_idx : 0;
            def_hw = st->btns[di].hwnd;
            td_send(h, 0x0401 /* DM_SETDEFID */, (WPARAM)st->btns[di].ctrl_id, 0);
            if (st->ended || st->nav_gen != gen) return TRUE;
            if (def_hw) {
                td_send(def_hw, 0x00F4 /* BM_SETSTYLE */, 1 /* BS_DEFPUSHBUTTON */, TRUE);
                if (st->ended || st->nav_gen != gen) return TRUE;
            }
        }
        td_layout(h, st);
        if (st->ended || st->nav_gen != gen) return TRUE;
        td_notify(st, h, TD_TDN_DIALOG_CONSTRUCTED, 0, 0);
        if (!st->ended && st->nav_gen == gen && st->selected_radio_idx >= 0 && (size_t)st->selected_radio_idx < st->radios.size())
            td_notify(st, h, TD_TDN_RADIO_BUTTON_CLICKED, (WPARAM)st->radios[(size_t)st->selected_radio_idx].td_id, 0);
        if (!st->ended && st->nav_gen == gen) td_notify(st, h, TD_TDN_NAVIGATED, 0, 0);
        if (!st->ended && st->nav_gen == gen && (st->cfg.flags & TD_TDF_CALLBACK_TIMER)) {
            typedef UINT_PTR (WINAPI *st_t)(HWND, UINT_PTR, UINT, void *);
            static void *st_slot_; auto pSt = (st_t)tt_cached_builtin(&st_slot_, "user32", "SetTimer");
            st->timer_start_ms = tt_monotonic_100ns() / 10000;
            st->has_timer = true;
            if (pSt) pSt(h, 1, 200, nullptr);
        }
        if (!st->ended && st->nav_gen == gen && def_hw && pSf) pSf(def_hw);
        return TRUE;
    }
    case TD_TDM_SET_MARQUEE_PROGRESS_BAR:
    case TD_TDM_SET_PROGRESS_BAR_STATE:
    case TD_TDM_SET_PROGRESS_BAR_RANGE:
    case TD_TDM_SET_PROGRESS_BAR_POS: {
        LONG_PTR res = 0;
        if (st) {
            if (msg == TD_TDM_SET_MARQUEE_PROGRESS_BAR) {
                st->pb_marquee = (wp != 0);
            } else if (msg == TD_TDM_SET_PROGRESS_BAR_STATE) {
                res = st->pb_state;
                st->pb_state = (int)wp;
            } else if (msg == TD_TDM_SET_PROGRESS_BAR_RANGE) {
                res = (LONG_PTR)(DWORD)(((DWORD)(uint16_t)st->pb_hi << 16) | (uint16_t)st->pb_lo);
                st->pb_lo = (uint16_t)(lp & 0xFFFFu);
                st->pb_hi = (uint16_t)((lp >> 16) & 0xFFFFu);
            } else if (!st->pb_marquee) {
                res = st->pb_pos;
                st->pb_pos = (int)wp;
            }
        }
        typedef LONG_PTR (WINAPI *swl_t)(HWND, int, LONG_PTR);
        static void *swl_slot_; auto pSwl = (swl_t)tt_cached_builtin(&swl_slot_, "user32", "SetWindowLongPtrW");
        if (pSwl) pSwl(h, 0 /* DWLP_MSGRESULT */, res);
        return TRUE;
    }
    case TD_TDM_CLICK_BUTTON: {
        if (st) td_finish_button(st, h, (int)wp);
        return TRUE;
    }
    case TD_TDM_CLICK_RADIO_BUTTON: {
        if (!st) return TRUE;
        int want_id = (int)wp;
        int found = -1;
        for (size_t i = 0; i < st->radios.size(); i++) {
            if (st->radios[i].td_id == want_id) { found = (int)i; break; }
        }
        if (found < 0) return TRUE;
        for (size_t i = 0; i < st->radios.size(); i++) {
            bool match = ((int)i == found);
            if (st->radios[i].hwnd) td_send(st->radios[i].hwnd, 0x00F1 /* BM_SETCHECK */, match ? 1 : 0, 0);
        }
        st->selected_radio_idx = found;
        st->result_radio = want_id;
        td_notify(st, h, TD_TDN_RADIO_BUTTON_CLICKED, (WPARAM)want_id, 0);
        return TRUE;
    }
    case TD_TDM_ENABLE_BUTTON: {
        if (!st) return TRUE;
        static void *ew_slot_; auto pEw = (ew_t)tt_cached_builtin(&ew_slot_, "user32", "EnableWindow");
        for (const auto &b : st->btns) {
            if (b.td_id == (int)wp && b.hwnd && pEw) { pEw(b.hwnd, lp != 0); break; }
        }
        return TRUE;
    }
    case TD_TDM_ENABLE_RADIO_BUTTON: {
        if (!st) return TRUE;
        static void *ew_slot_; auto pEw = (ew_t)tt_cached_builtin(&ew_slot_, "user32", "EnableWindow");
        for (const auto &r : st->radios) {
            if (r.td_id == (int)wp && r.hwnd && pEw) { pEw(r.hwnd, lp != 0); break; }
        }
        return TRUE;
    }
    case TD_TDM_CLICK_VERIFICATION: {
        if (!st || !st->has_verify) return TRUE;
        st->result_verify = (wp != 0) ? TRUE : FALSE;
        if (st->verify_hwnd) {
            td_send(st->verify_hwnd, 0x00F1 /* BM_SETCHECK */, st->result_verify ? 1 : 0, 0);
            if (lp) {
                static void *sf_slot_; auto pSf = (sf_t)tt_cached_builtin(&sf_slot_, "user32", "SetFocus");
                if (pSf) pSf(st->verify_hwnd);
            }
        }
        td_notify(st, h, TD_TDN_VERIFICATION_CLICKED, (WPARAM)st->result_verify, 0);
        return TRUE;
    }
    case TD_TDM_SET_ELEMENT_TEXT:
    case TD_TDM_UPDATE_ELEMENT_TEXT: {
        if (!st) return TRUE;
        std::u16string s = td_load_str(st->cfg.inst, (const WCHAR *)lp);
        HWND target = nullptr;
        switch ((int)wp) {
        case TD_TDE_CONTENT: st->content_text = s; target = st->content_hwnd; break;
        case TD_TDE_EXPANDED_INFO: st->expanded_text = s; target = st->expanded_hwnd; break;
        case TD_TDE_FOOTER: st->footer_text = s; target = st->footer_hwnd; break;
        case TD_TDE_MAIN_INSTRUCTION: st->main_text = s; target = st->main_hwnd; break;
        default: break;
        }
        static void *swt_slot_; auto pSwt = (swt_t)tt_cached_builtin(&swt_slot_, "user32", "SetWindowTextW");
        if (target && pSwt) pSwt(target, (const WCHAR *)s.c_str());
        if (msg == TD_TDM_SET_ELEMENT_TEXT) td_layout(h, st);
        return TRUE;
    }
    }
    return FALSE;
}

static INT_PTR WINAPI td_dlg_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x0110 /* WM_INITDIALOG */) {
        td_state *st = (td_state *)lp;
        if (!st || !td_attach_st(h, st)) return FALSE;
        __atomic_add_fetch(&st->refs, 1u, __ATOMIC_RELAXED);
        tt::UnwindUndo st_pin(st, td_state_drop);
        typedef HWND (WINAPI *gdi_t)(HWND, int);
        typedef HWND (WINAPI *sf_t)(HWND);
        static void *gdi_slot_; auto pGdi = (gdi_t)tt_cached_builtin(&gdi_slot_, "user32", "GetDlgItem");
        static void *sf_slot_; auto pSf = (sf_t)tt_cached_builtin(&sf_slot_, "user32", "SetFocus");
        if (pGdi) {
            st->main_hwnd = pGdi(h, (int)(int16_t)TD_ID_MAIN);
            st->content_hwnd = pGdi(h, (int)(int16_t)TD_ID_CONTENT);
            st->expanded_hwnd = pGdi(h, (int)(int16_t)TD_ID_EXPANDED);
            st->footer_hwnd = pGdi(h, (int)(int16_t)TD_ID_FOOTER);
            st->verify_hwnd = pGdi(h, (int)(int16_t)TD_ID_VERIFY);
            for (auto &b : st->btns) b.hwnd = pGdi(h, (int)(int16_t)b.ctrl_id);
            for (auto &r : st->radios) r.hwnd = pGdi(h, (int)(int16_t)r.ctrl_id);
        }
        if (st->selected_radio_idx >= 0 && (size_t)st->selected_radio_idx < st->radios.size() &&
            !(st->cfg.flags & TD_TDF_NO_DEFAULT_RADIO)) {
            if (HWND rh = st->radios[(size_t)st->selected_radio_idx].hwnd)
                td_send(rh, 0x00F1 /* BM_SETCHECK */, 1, 0);
        }
        if (st->has_verify && st->verify_hwnd && st->result_verify)
            td_send(st->verify_hwnd, 0x00F1 /* BM_SETCHECK */, 1, 0);

        HWND def_hw = nullptr;
        if (!st->btns.empty()) {
            size_t di = (st->default_btn_idx >= 0 && (size_t)st->default_btn_idx < st->btns.size()) ? (size_t)st->default_btn_idx : 0;
            def_hw = st->btns[di].hwnd;
            td_send(h, 0x0401 /* DM_SETDEFID */, (WPARAM)st->btns[di].ctrl_id, 0);
            if (def_hw) td_send(def_hw, 0x00F4 /* BM_SETSTYLE */, 1 /* BS_DEFPUSHBUTTON */, TRUE);
        }
        td_layout(h, st);
        uint32_t gen = st->nav_gen;
        td_notify(st, h, TD_TDN_DIALOG_CONSTRUCTED, 0, 0);
        if (!st->ended && st->nav_gen == gen) td_notify(st, h, TD_TDN_CREATED, 0, 0);
        if (!st->ended && st->nav_gen == gen && st->selected_radio_idx >= 0 && (size_t)st->selected_radio_idx < st->radios.size())
            td_notify(st, h, TD_TDN_RADIO_BUTTON_CLICKED, (WPARAM)st->radios[(size_t)st->selected_radio_idx].td_id, 0);
        if (!st->ended && st->nav_gen == gen && (st->cfg.flags & TD_TDF_CALLBACK_TIMER)) {
            typedef UINT_PTR (WINAPI *st_t)(HWND, UINT_PTR, UINT, void *);
            static void *st_slot_; auto pSt = (st_t)tt_cached_builtin(&st_slot_, "user32", "SetTimer");
            st->timer_start_ms = tt_monotonic_100ns() / 10000;
            st->has_timer = true;
            if (pSt) pSt(h, 1, 200, nullptr);
        }
        if (!st->ended && st->nav_gen == gen && def_hw && pSf) pSf(def_hw);
        st_pin.end();
        td_state_drop(st);
        return FALSE;
    }
    if (msg == 0x0002 /* WM_DESTROY */) {
        td_state *st = td_detach_st(h);
        if (st) {
            tt::UnwindUndo st_pin(st, td_state_drop);
            if (st->has_timer) {
                typedef BOOL (WINAPI *kt_t)(HWND, UINT_PTR);
                static void *kt_slot_; auto pKt = (kt_t)tt_cached_builtin(&kt_slot_, "user32", "KillTimer");
                if (pKt) pKt(h, 1);
                st->has_timer = false;
            }
            if (!st->destroyed) {
                st->destroyed = true;
                td_notify(st, h, TD_TDN_DESTROYED, 0, 0);
            }
            st_pin.end();
            td_state_drop(st);
        }
        return FALSE;
    }
    td_state *st = td_retain_st(h);
    tt::UnwindUndo st_pin(st, td_state_drop);
    INT_PTR r = td_dlg_proc_msg(h, msg, wp, lp, st);
    st_pin.end();
    td_state_drop(st);
    return r;
}

static void td_put_w(std::vector<WORD> &t, const char16_t *s) { do t.push_back(*s); while (*s++); }
static void td_put_item(std::vector<WORD> &t, DWORD style, WORD id, WORD cls, const char16_t *text)
{
    while (t.size() & 1) t.push_back(0);
    style |= 0x50000000u;   /* WS_CHILD | WS_VISIBLE */
    t.push_back((WORD)style); t.push_back((WORD)(style >> 16));
    t.push_back(0); t.push_back(0);
    t.push_back(0); t.push_back(0); t.push_back(1); t.push_back(1);
    t.push_back(id);
    t.push_back(0xFFFF); t.push_back(cls);
    td_put_w(t, text);
    t.push_back(0);
}

static bool td_populate_state(td_state &st, const TASKDIALOGCONFIG_ *c)
{
    TASKDIALOGCONFIG_ cfg = {};
    if (!tt_peek_copy(&cfg, c, sizeof cfg)) return false;
    size_t btn_bytes = 0, radio_bytes = 0;
    if (cfg.cButtons && (!cfg.buttons || !tt::checked_mul((size_t)cfg.cButtons, sizeof(TASKDIALOG_BUTTON_), &btn_bytes) || !tt_mem_readable(cfg.buttons, btn_bytes)))
        return false;
    if (cfg.cRadioButtons && (!cfg.radio_buttons || !tt::checked_mul((size_t)cfg.cRadioButtons, sizeof(TASKDIALOG_BUTTON_), &radio_bytes) || !tt_mem_readable(cfg.radio_buttons, radio_bytes)))
        return false;
    size_t total_btns = 0, b_vec = 0, r_vec = 0, vec_probe = 0;
    if (!tt::checked_add((size_t)cfg.cButtons, (size_t)7, &total_btns) ||
        !tt::checked_mul(total_btns, sizeof(td_btn), &b_vec) ||
        (cfg.cRadioButtons && !tt::checked_mul((size_t)cfg.cRadioButtons, sizeof(td_btn), &r_vec)) ||
        !tt::checked_add(b_vec, r_vec, &vec_probe) ||
        !tt::try_alloc_probe(vec_probe))
        return false;

    st.btns.clear();
    st.radios.clear();
    st.btns.reserve(total_btns);
    if (cfg.cRadioButtons) st.radios.reserve(cfg.cRadioButtons);

    st.cfg = cfg;
    st.title = td_load_str(st.cfg.inst, st.cfg.title);
    st.main_text = td_load_str(st.cfg.inst, st.cfg.main_instruction);
    st.content_text = td_load_str(st.cfg.inst, st.cfg.content);
    st.expanded_text = td_load_str(st.cfg.inst, st.cfg.expanded_info);
    st.footer_text = td_load_str(st.cfg.inst, st.cfg.footer);
    st.verify_text = td_load_str(st.cfg.inst, st.cfg.verification_text);
    st.has_verify = !st.verify_text.empty();
    st.result_verify = (st.cfg.flags & TD_TDF_VERIFICATION_CHECKED) ? TRUE : FALSE;
    st.pb_state = 1;
    st.pb_lo = 0;
    st.pb_hi = 100;
    st.pb_pos = 0;
    st.pb_marquee = (st.cfg.flags & TD_TDF_SHOW_MARQUEE_PROGRESS_BAR) != 0;
    st.selected_radio_idx = -1;
    st.result_radio = 0;

    WORD next_dyn_id = 0x7000;
    std::unordered_set<WORD> used_ids;
    auto alloc_cid = [&](int td_id, bool for_radio) -> WORD {
        if (td_id > 0 && td_id < 0x7000 && (!for_radio || (td_id != 1 && td_id != 2))) {
            WORD w = (WORD)td_id;
            if (used_ids.insert(w).second) return w;
        }
        WORD w = next_dyn_id++;
        used_ids.insert(w);
        return w;
    };

    bool use_cmdlinks = (st.cfg.flags & (TD_TDF_USE_COMMAND_LINKS | TD_TDF_USE_COMMAND_LINKS_NO_ICON)) != 0;
    for (UINT i = 0; i < st.cfg.cButtons; i++) {
        TASKDIALOG_BUTTON_ tb = {};
        if (!tt_peek_copy(&tb, &st.cfg.buttons[i], sizeof tb)) return false;
        std::u16string txt = td_load_str(st.cfg.inst, tb.text);
        st.btns.push_back({ tb.id, alloc_cid(tb.id, false), std::move(txt), use_cmdlinks, nullptr });
    }
    static const struct { DWORD flag; int id; const char16_t *label; } common_tbl[] = {
        { TD_TDCBF_OK, 1, u"OK" },
        { TD_TDCBF_YES, 6, u"Yes" },
        { TD_TDCBF_NO, 7, u"No" },
        { TD_TDCBF_RETRY, 4, u"Retry" },
        { TD_TDCBF_CANCEL, 2, u"Cancel" },
        { TD_TDCBF_CLOSE, 8, u"Close" },
    };
    for (const auto &cb_ent : common_tbl) {
        if (st.cfg.common_buttons & cb_ent.flag)
            st.btns.push_back({ cb_ent.id, alloc_cid(cb_ent.id, false), cb_ent.label, false, nullptr });
    }
    if (st.btns.empty())
        st.btns.push_back({ 1, alloc_cid(1, false), u"OK", false, nullptr });

    for (UINT i = 0; i < st.cfg.cRadioButtons; i++) {
        TASKDIALOG_BUTTON_ rb = {};
        if (!tt_peek_copy(&rb, &st.cfg.radio_buttons[i], sizeof rb)) return false;
        std::u16string txt = td_load_str(st.cfg.inst, rb.text);
        st.radios.push_back({ rb.id, alloc_cid(rb.id, true), std::move(txt), false, nullptr });
    }

    st.default_btn_idx = 0;
    if (st.cfg.default_button != 0) {
        for (size_t i = 0; i < st.btns.size(); i++) {
            if (st.btns[i].td_id == st.cfg.default_button) { st.default_btn_idx = (int)i; break; }
        }
    }
    st.result_btn = st.btns[(size_t)st.default_btn_idx].td_id;

    if (!st.radios.empty()) {
        if (!(st.cfg.flags & TD_TDF_NO_DEFAULT_RADIO)) {
            st.selected_radio_idx = 0;
            if (st.cfg.default_radio_button != 0) {
                for (size_t i = 0; i < st.radios.size(); i++) {
                    if (st.radios[i].td_id == st.cfg.default_radio_button) { st.selected_radio_idx = (int)i; break; }
                }
            }
            st.result_radio = st.radios[(size_t)st.selected_radio_idx].td_id;
        } else if (st.cfg.default_radio_button != 0) {
            for (size_t i = 0; i < st.radios.size(); i++) {
                if (st.radios[i].td_id == st.cfg.default_radio_button) {
                    st.selected_radio_idx = (int)i;
                    st.result_radio = st.radios[i].td_id;
                    break;
                }
            }
        }
    }

    st.allow_cancel = (st.cfg.flags & TD_TDF_ALLOW_CANCELLATION) != 0;
    if (!st.allow_cancel) {
        for (const auto &b : st.btns) if (b.td_id == 2 /* IDCANCEL */) { st.allow_cancel = true; break; }
    }
    return true;
}

} // namespace

TT_IMAGE_PROCS("comctl32", dlgproc_taskdialog, (void *)td_dlg_proc)

static WINAPI LONG tt_TaskDialogIndirect(const TASKDIALOGCONFIG_ *c, int *button, int *radio, BOOL *verify)
{
    if (!c || !tt_mem_readable(c, sizeof(UINT))) return (LONG)0x80070057;
    UINT cb = 0;
    if (!tt_peek_u32(c, &cb)) return (LONG)0x80070057;
    if (cb != sizeof(TASKDIALOGCONFIG_) || !tt_mem_readable(c, sizeof(TASKDIALOGCONFIG_))) return (LONG)0x80070057;
    if (button && !tt_mem_writable(button, sizeof(int))) return (LONG)0x80070057;
    if (radio && !tt_mem_writable(radio, sizeof(int))) return (LONG)0x80070057;
    if (verify && !tt_mem_writable(verify, sizeof(BOOL))) return (LONG)0x80070057;

    td_state *st = new (std::nothrow) td_state();
    if (!st) return (LONG)0x8007000E;
    tt::UnwindUndo st_undo(st, td_state_drop);
    if (!td_populate_state(*st, c)) {
        st_undo.end();
        td_state_drop(st);
        return (LONG)0x80070057;
    }

    {
        char *tc = tt_w2u((const WCHAR *)st->title.c_str(), -1);
        char *mc = tt_w2u((const WCHAR *)st->main_text.c_str(), -1);
        tt_log("TaskDialog [%s]: %s (%zu buttons)\n", tc ? tc : "", mc ? mc : "", st->btns.size());
        free(tc); free(mc);
    }

    if (!st->cfg.callback && tt_msgbox_auto()) {
        LONG hr = 0;
        if ((button && !tt_mem_writable(button, sizeof(int))) ||
            (radio && !tt_mem_writable(radio, sizeof(int))) ||
            (verify && !tt_mem_writable(verify, sizeof(BOOL))) ||
            (button && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(button), static_cast<uint32_t>(st->result_btn))) ||
            (radio && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(radio), static_cast<uint32_t>(st->result_radio))) ||
            (verify && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(verify), static_cast<uint32_t>(st->result_verify))))
            hr = (LONG)0x80004003; /* E_POINTER */
        st_undo.end();
        td_state_drop(st);
        return hr;
    }

    bool always_statics = (st->cfg.callback != nullptr);
    bool has_main = always_statics || !st->main_text.empty();
    bool has_content = always_statics || !st->content_text.empty();
    bool has_expanded = always_statics || !st->expanded_text.empty();
    bool has_footer = always_statics || !st->footer_text.empty();
    size_t total_items = (size_t)(has_main ? 1 : 0) + (has_content ? 1 : 0) + (has_expanded ? 1 : 0) + (has_footer ? 1 : 0)
                       + (st->has_verify ? 1 : 0) + st->radios.size() + st->btns.size();
    if (total_items > 0xFFFFu) {
        st_undo.end();
        td_state_drop(st);
        return E_INVALIDARG;
    }
    WORD nitems = (WORD)total_items;

    std::vector<WORD> tpl;
    DWORD dstyle = 0x80000000u | 0x00C00000u | 0x00080000u | 0x00000040u | 0x00000080u | 0x00000100u; /* WS_POPUP|WS_CAPTION|WS_SYSMENU|DS_SETFONT|DS_MODALFRAME|DS_NOIDLEMSG */
    DWORD dex = 0x00010000u | 0x00000100u; /* WS_EX_CONTROLPARENT|WS_EX_WINDOWEDGE */
    tpl.push_back((WORD)dstyle); tpl.push_back((WORD)(dstyle >> 16));
    tpl.push_back((WORD)dex); tpl.push_back((WORD)(dex >> 16));
    tpl.push_back(nitems);
    tpl.push_back(0); tpl.push_back(0); tpl.push_back(220); tpl.push_back(120);
    tpl.push_back(0); tpl.push_back(0);
    td_put_w(tpl, st->title.c_str());
    tpl.push_back(8); td_put_w(tpl, u"MS Shell Dlg");

    DWORD st_style = 0x0080u /* SS_NOPREFIX */ | 0x2000u /* SS_EDITCONTROL */;
    if (has_main) td_put_item(tpl, st_style, TD_ID_MAIN, 0x82, st->main_text.c_str());
    if (has_content) td_put_item(tpl, st_style, TD_ID_CONTENT, 0x82, st->content_text.c_str());
    if (has_expanded) td_put_item(tpl, st_style, TD_ID_EXPANDED, 0x82, st->expanded_text.c_str());
    if (has_footer) td_put_item(tpl, st_style, TD_ID_FOOTER, 0x82, st->footer_text.c_str());
    for (size_t i = 0; i < st->radios.size(); i++) {
        DWORD rs = 0x0009u /* BS_AUTORADIOBUTTON */ | 0x00010000u /* WS_TABSTOP */ | (i == 0 ? 0x00020000u /* WS_GROUP */ : 0u);
        td_put_item(tpl, rs, st->radios[i].ctrl_id, 0x80, st->radios[i].text.c_str());
    }
    if (st->has_verify)
        td_put_item(tpl, 0x0003u /* BS_AUTOCHECKBOX */ | 0x00010000u | 0x00020000u, TD_ID_VERIFY, 0x80, st->verify_text.c_str());
    for (size_t i = 0; i < st->btns.size(); i++) {
        DWORD bs = 0x00010000u /* WS_TABSTOP */ | (i == 0 ? 0x00020000u /* WS_GROUP */ : 0u);
        if (st->btns[i].cmdlink || st->btns[i].text.find(u'\n') != std::u16string::npos) bs |= 0x2000u /* BS_MULTILINE */;
        td_put_item(tpl, bs, st->btns[i].ctrl_id, 0x80, st->btns[i].text.c_str());
    }

    typedef INT_PTR (WINAPI *dbip_t)(HINSTANCE, const void *, HWND, void *, LPARAM);
    static void *db_slot_; auto pDbip = (dbip_t)tt_cached_builtin(&db_slot_, "user32", "DialogBoxIndirectParamW");
    if (!pDbip) {
        st_undo.end();
        td_state_drop(st);
        return (LONG)0x80004005;
    }
    INT_PTR r = pDbip(nullptr, tpl.data(), st->cfg.parent, (void *)td_dlg_proc, (LPARAM)st);
    LONG hr = (r < 0 && !st->ended) ? (LONG)0x80004005 : 0;
    if (hr == 0) {
        if ((button && !tt_mem_writable(button, sizeof(int))) ||
            (radio && !tt_mem_writable(radio, sizeof(int))) ||
            (verify && !tt_mem_writable(verify, sizeof(BOOL))) ||
            (button && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(button), static_cast<uint32_t>(st->result_btn))) ||
            (radio && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(radio), static_cast<uint32_t>(st->result_radio))) ||
            (verify && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(verify), static_cast<uint32_t>(st->result_verify))))
            hr = (LONG)0x80004003; /* E_POINTER */
    }
    st_undo.end();
    td_state_drop(st);
    return hr;
}
static WINAPI LONG tt_TaskDialog(HWND parent, HINSTANCE inst, const WCHAR *title, const WCHAR *main, const WCHAR *content, DWORD buttons, const WCHAR *icon, int *pressed)
{
    TASKDIALOGCONFIG_ cfg = {};
    cfg.cbSize = sizeof cfg;
    cfg.parent = parent;
    cfg.inst = inst;
    cfg.common_buttons = buttons;
    cfg.title = title;
    cfg.main_icon = (void *)icon;
    cfg.main_instruction = main;
    cfg.content = content;
    return tt_TaskDialogIndirect(&cfg, pressed, nullptr, nullptr);
}

/* ================================================================== additional comctl32 exports */

static WINAPI void *tt_ImageList_Merge(void *h1, int i1, void *h2, int i2, int dx, int dy)
{
    imagelist *p1 = il(h1), *p2 = il(h2);
    if (!p1 || !p2)
        return NULL;
    int64_t x0 = std::min<int64_t>(0, dx), y0 = std::min<int64_t>(0, dy);
    int64_t x1 = std::max<int64_t>(p1->cx, (int64_t)dx + p2->cx);
    int64_t y1 = std::max<int64_t>(p1->cy, (int64_t)dy + p2->cy);
    int64_t w64 = x1 - x0, h64 = y1 - y0;
    if (w64 <= 0 || h64 <= 0 || w64 > INT_MAX || h64 > INT_MAX) return NULL;
    int w = (int)w64, h = (int)h64;
    size_t px_bytes = 0, mask_bytes = 0;
    size_t mask_stride = (((size_t)w + 15u) / 16u) * 2u;
    if (!tt::checked_mul((size_t)w, (size_t)h, &px_bytes) ||
        !tt::checked_mul(px_bytes, (size_t)4, &px_bytes) ||
        !tt::can_alloc_hw(px_bytes) ||
        !tt::checked_mul(mask_stride, (size_t)h, &mask_bytes) ||
        !tt::can_alloc_hw(mask_bytes))
        return NULL;

    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HANDLE (WINAPI *cb_t)(int, int, UINT, UINT, const void *);
    typedef HANDLE (WINAPI *so_t)(HDC, HANDLE);
    typedef BOOL (WINAPI *dd_t)(HDC);
    typedef BOOL (WINAPI *do_t)(HANDLE);
    auto pCcdc = (ccdc_t)G32_FN("CreateCompatibleDC");
    auto pCb = (cb_t)G32_FN("CreateBitmap");
    auto pSo = (so_t)G32_FN("SelectObject");
    auto pDd = (dd_t)G32_FN("DeleteDC");
    auto pDo = (do_t)G32_FN("DeleteObject");
    if (!pCcdc || !pCb || !pSo || !pDd || !pDo) return NULL;

    HDC dc = pCcdc(NULL);
    HANDLE bmp = pCb(w, h, 1, 32, NULL);
    if (!dc || !bmp) { if (bmp) pDo(bmp); if (dc) pDd(dc); return NULL; }
    HANDLE old = pSo(dc, bmp);
    fill_bk(dc, 0, 0, w, h, p1->bk == CLR_NONE_ ? 0 : p1->bk);
    if (i1 >= 0 && (size_t)i1 < p1->images.size())
        tt_ImageList_DrawEx(h1, i1, dc, (int)(-x0), (int)(-y0), p1->cx, p1->cy, CLR_NONE_, CLR_NONE_, 1 /* ILD_TRANSPARENT */);
    if (i2 >= 0 && (size_t)i2 < p2->images.size())
        tt_ImageList_DrawEx(h2, i2, dc, (int)((int64_t)dx - x0), (int)((int64_t)dy - y0), p2->cx, p2->cy, CLR_NONE_, CLR_NONE_, 1 /* ILD_TRANSPARENT */);
    pSo(dc, old);
    pDd(dc);

    UINT c1 = p1->flags & 0xFEu, c2 = p2->flags & 0xFEu;
    UINT merged_col = (c1 == 0x10u && c2 == 0xFEu) ? 0x10u : std::max(c1, c2);
    std::vector<uint8_t> ones;
    if (!tt::try_vec_grow(ones, mask_bytes)) { pDo(bmp); return NULL; }
    ones.assign(mask_bytes, 0xFFu);
    HANDLE mask = pCb(w, h, 1, 1, ones.data());
    void *res = tt_ImageList_Create(w, h, merged_col | ILC_MASK, 1, 1);
    if (res) tt_ImageList_Add(res, bmp, mask);
    if (mask) pDo(mask);
    pDo(bmp);
    return res;
}

static WINAPI BOOL tt_ImageList_SetDragCursorImage(void *himlDrag, int iDrag, int dxHotspot, int dyHotspot)
{
    com_IImageList *snap = nullptr;
    {
        tt::SysvScopedLock l(drag_lock);
        if (!drag.active || !drag.himl) return FALSE;
        snap = (com_IImageList *)tt_ImageList_Duplicate(drag.himl);
    }
    if (!snap) return FALSE;
    com_IImageList *merged = (com_IImageList *)tt_ImageList_Merge(snap, 0, himlDrag, iDrag, dxHotspot, dyHotspot);
    tt_ImageList_Destroy(snap);
    if (!merged) return FALSE;
    com_IImageList *old = nullptr;
    {
        tt::SysvScopedLock l(drag_lock);
        if (!drag.active) {
            old = merged;
        } else {
            old = drag.himl;
            drag.himl = merged;
        }
    }
    if (old) tt_ImageList_Destroy(old);
    return old != merged ? TRUE : FALSE;
}

static WINAPI BOOL tt_ImageList_SetFilter(void *h, void *pfnFilter, LPARAM lParam)
{
    imagelist *p = il(h);
    if (!p) return FALSE;
    p->filter_fn = pfnFilter;
    p->filter_lp = lParam;
    return TRUE;
}

namespace {

struct com_IStream;
struct com_IStreamVtbl {
    HRESULT (WINAPI *QueryInterface)(com_IStream *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(com_IStream *);
    ULONG (WINAPI *Release)(com_IStream *);
    HRESULT (WINAPI *Read)(com_IStream *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(com_IStream *, const void *, ULONG, ULONG *);
};
struct com_IStream { const com_IStreamVtbl *lpVtbl; };

HRESULT stm_write_all_hr(com_IStream *s, const void *buf, size_t cb)
{
    if (cb == 0) return S_OK;
    return tt_istream_write_exact(s, buf, cb, nullptr, E_FAIL);
}

HRESULT stm_read_all_hr(com_IStream *s, void *buf, size_t cb)
{
    if (cb == 0) return S_OK;
    return tt_istream_read_exact(s, buf, cb, nullptr, E_FAIL);
}

constexpr DWORD ILP_NORMAL_ = 0;
constexpr DWORD ILP_DOWNLEVEL_ = 1;
constexpr uint16_t IL_STREAM_MAGIC = 0x4C49u; /* "IL" */
constexpr uint16_t IL_STREAM_VER_V5 = 0x0101u;
constexpr uint16_t IL_STREAM_VER_V6 = 0x0600u;

#pragma pack(push, 1)
struct il_stream_hdr {
    uint16_t magic;   /* 0x4C49 = "IL" */
    uint16_t version; /* 0x0101 (downlevel/v5) or 0x0600 (v6 extended) */
    uint16_t count;
    uint16_t max_count;
    uint16_t grow;
    uint16_t cx;
    uint16_t cy;
    uint32_t bk;
    uint16_t flags;
    int16_t overlay[4];
};
static_assert(sizeof(il_stream_hdr) == 28, "ILHEAD size");

struct il_stream_v6_ext {
    uint32_t flags;       /* full 32-bit ILC_* flags */
    int16_t overlay[11];  /* overlays 5..15 */
};
static_assert(sizeof(il_stream_v6_ext) == 26, "IL v6 ext size");

struct il_bmfh {
    uint16_t bfType;      /* 0x4D42 = "BM" */
    uint32_t bfSize;
    uint16_t bfReserved1;
    uint16_t bfReserved2;
    uint32_t bfOffBits;
};
static_assert(sizeof(il_bmfh) == 14, "BITMAPFILEHEADER size");

struct il_bmih {
    uint32_t biSize;      /* 40 */
    int32_t  biWidth;
    int32_t  biHeight;
    uint16_t biPlanes;    /* 1 */
    uint16_t biBitCount;
    uint32_t biCompression;
    uint32_t biSizeImage;
    int32_t  biXPelsPerMeter;
    int32_t  biYPelsPerMeter;
    uint32_t biClrUsed;
    uint32_t biClrImportant;
};
static_assert(sizeof(il_bmih) == 40, "BITMAPINFOHEADER size");
#pragma pack(pop)

/* IImageList / IImageList2 COM wrapper for HIMAGELIST_QueryInterface & ImageList_CoCreateInstance */
const GUID IID_IUnknown_il = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
const GUID IID_IImageList_il = { 0x46eb5926, 0x582e, 0x4017, { 0x9f, 0xdf, 0xe8, 0x99, 0x8d, 0xaa, 0x09, 0x50 } };
const GUID IID_IImageList2_il = { 0x192b9d83, 0x50fc, 0x457b, { 0x90, 0xa0, 0x2b, 0x82, 0xa8, 0xb5, 0xda, 0xe1 } };
const GUID CLSID_ImageList_il = { 0x7c476ba2, 0x02b1, 0x48f4, { 0x80, 0x48, 0xb2, 0x46, 0x19, 0xdd, 0xc0, 0x58 } };

struct IMAGELISTSTATS_ {
    DWORD cbSize;
    int cAlloc;
    int cUsed;
    int cStandby;
};
static_assert(sizeof(IMAGELISTSTATS_) == 16, "IMAGELISTSTATS layout");

struct com_IUnknown_il;
struct com_IUnknownVtbl_il {
    HRESULT (WINAPI *QueryInterface)(com_IUnknown_il *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(com_IUnknown_il *);
    ULONG (WINAPI *Release)(com_IUnknown_il *);
};
struct com_IUnknown_il { const com_IUnknownVtbl_il *lpVtbl; };

struct com_IImageList;
struct com_IImageListVtbl {
    /* IUnknown (slots 0..2) */
    HRESULT (WINAPI *QueryInterface)(com_IImageList *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(com_IImageList *);
    ULONG (WINAPI *Release)(com_IImageList *);
    /* IImageList (slots 3..31) */
    HRESULT (WINAPI *Add)(com_IImageList *, HANDLE, HANDLE, int *);
    HRESULT (WINAPI *ReplaceIcon)(com_IImageList *, int, HANDLE, int *);
    HRESULT (WINAPI *SetOverlayImage)(com_IImageList *, int, int);
    HRESULT (WINAPI *Replace)(com_IImageList *, int, HANDLE, HANDLE);
    HRESULT (WINAPI *AddMasked)(com_IImageList *, HANDLE, COLORREF, int *);
    HRESULT (WINAPI *Draw)(com_IImageList *, IMAGELISTDRAWPARAMS_ *);
    HRESULT (WINAPI *Remove)(com_IImageList *, int);
    HRESULT (WINAPI *GetIcon)(com_IImageList *, int, UINT, HANDLE *);
    HRESULT (WINAPI *GetImageInfo)(com_IImageList *, int, IMAGEINFO_ *);
    HRESULT (WINAPI *Copy)(com_IImageList *, int, void *, int, UINT);
    HRESULT (WINAPI *Merge)(com_IImageList *, int, void *, int, int, int, const GUID *, void **);
    HRESULT (WINAPI *Clone)(com_IImageList *, const GUID *, void **);
    HRESULT (WINAPI *GetImageRect)(com_IImageList *, int, RECT *);
    HRESULT (WINAPI *GetIconSize)(com_IImageList *, int *, int *);
    HRESULT (WINAPI *SetIconSize)(com_IImageList *, int, int);
    HRESULT (WINAPI *GetImageCount)(com_IImageList *, int *);
    HRESULT (WINAPI *SetImageCount)(com_IImageList *, UINT);
    HRESULT (WINAPI *SetBkColor)(com_IImageList *, COLORREF, COLORREF *);
    HRESULT (WINAPI *GetBkColor)(com_IImageList *, COLORREF *);
    HRESULT (WINAPI *BeginDrag)(com_IImageList *, int, int, int);
    HRESULT (WINAPI *EndDrag)(com_IImageList *);
    HRESULT (WINAPI *DragEnter)(com_IImageList *, HWND, int, int);
    HRESULT (WINAPI *DragLeave)(com_IImageList *, HWND);
    HRESULT (WINAPI *DragMove)(com_IImageList *, int, int);
    HRESULT (WINAPI *SetDragCursorImage)(com_IImageList *, void *, int, int, int);
    HRESULT (WINAPI *DragShowNolock)(com_IImageList *, BOOL);
    HRESULT (WINAPI *GetDragImage)(com_IImageList *, POINT *, POINT *, const GUID *, void **);
    HRESULT (WINAPI *GetItemFlags)(com_IImageList *, int, DWORD *);
    HRESULT (WINAPI *GetOverlayImage)(com_IImageList *, int, int *);
    /* IImageList2 (slots 32..43) */
    HRESULT (WINAPI *Resize)(com_IImageList *, int, int);
    HRESULT (WINAPI *GetOriginalSize)(com_IImageList *, int, DWORD, int *, int *);
    HRESULT (WINAPI *SetOriginalSize)(com_IImageList *, int, int, int);
    HRESULT (WINAPI *SetCallback)(com_IImageList *, void *);
    HRESULT (WINAPI *GetCallback)(com_IImageList *, const GUID *, void **);
    HRESULT (WINAPI *ForceImagePresent)(com_IImageList *, int, DWORD);
    HRESULT (WINAPI *DiscardImages)(com_IImageList *, int, int, DWORD);
    HRESULT (WINAPI *PreloadImages)(com_IImageList *, IMAGELISTDRAWPARAMS_ *);
    HRESULT (WINAPI *GetStatistics)(com_IImageList *, IMAGELISTSTATS_ *);
    HRESULT (WINAPI *Initialize)(com_IImageList *, int, int, UINT, int, int);
    HRESULT (WINAPI *Replace2)(com_IImageList *, int, HANDLE, HANDLE, void *, DWORD);
    HRESULT (WINAPI *ReplaceFromImageList)(com_IImageList *, int, void *, int, void *, DWORD);
};
using iml_cb_box = tt::ComBoxNode<com_IUnknown_il>;
struct com_IImageList {
    const com_IImageListVtbl *lpVtbl;
    uint32_t magic;
    LONG ref;
    imagelist *state;
    iml_cb_box *callback;
};

extern const com_IImageListVtbl iml_vtbl;

pthread_mutex_t g_iml_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<com_IImageList *> *g_iml_live = nullptr;
WINAPI __attribute__((noinline, cold)) std::unordered_set<com_IImageList *> *iml_live_init_cold()
{
    auto *s = new (std::nothrow) std::unordered_set<com_IImageList *>();
    g_iml_live = s;
    return s;
}

bool iml_try_addref(com_IImageList *c)
{
    LONG cur = __atomic_load_n(&c->ref, __ATOMIC_ACQUIRE);
    while (cur > 0) {
        if (__atomic_compare_exchange_n(&c->ref, &cur, cur + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return true;
    }
    return false;
}

/* Direct live-set lookup under lock (never dereferences forged/unmapped guest pointers). */
com_IImageList *iml_from_handle(void *h)
{
    if (!h) return nullptr;
    auto *c = static_cast<com_IImageList *>(h);
    tt::ScopedLock l(g_iml_mu);
    if (!g_iml_live) return nullptr;
    auto it = g_iml_live->find(c);
    if (it == g_iml_live->end()) return nullptr;
    return __atomic_load_n(&(*it)->ref, __ATOMIC_ACQUIRE) > 0 ? *it : nullptr;
}

com_IImageList *iml_retain_handle(void *h)
{
    if (!h) return nullptr;
    auto *c = static_cast<com_IImageList *>(h);
    tt::SysvScopedLock l(g_iml_mu);
    if (!g_iml_live) return nullptr;
    auto it = g_iml_live->find(c);
    return (it != g_iml_live->end() && iml_try_addref(*it)) ? *it : nullptr;
}

com_IImageList *iml_alloc(imagelist *state)
{
    com_IImageList *obj = new (std::nothrow) com_IImageList{ &iml_vtbl, IL_MAGIC, 1, state, nullptr };
    if (obj) {
        tt::SysvScopedLock l(g_iml_mu);
        auto *live = g_iml_live ? g_iml_live : iml_live_init_cold();
        if (!live || !tt::try_hash_insert_probe(*live)) {
            l.unlock();
            delete obj;
            return nullptr;
        }
        live->insert(obj);
    }
    return obj;
}

WINAPI __attribute__((no_stack_protector)) imagelist *il(void *h)
{
    com_IImageList *c = iml_from_handle(h);
    if (!c) return nullptr;
    imagelist *p = __atomic_load_n(&c->state, __ATOMIC_ACQUIRE);
    return (p && p->magic == IL_MAGIC) ? p : nullptr;
}

bool iml_iid_supported(const GUID *riid)
{
    return !memcmp(riid, &IID_IUnknown_il, sizeof(GUID)) ||
           !memcmp(riid, &IID_IImageList_il, sizeof(GUID)) ||
           !memcmp(riid, &IID_IImageList2_il, sizeof(GUID));
}

ULONG WINAPI iml_Release(com_IImageList *self);

HRESULT iml_create_empty(const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    if (!iml_iid_supported(&g)) return E_NOINTERFACE;
    com_IImageList *obj = iml_alloc(nullptr);
    if (!obj) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(ppv, obj)) {
        iml_Release(obj);
        return E_POINTER;
    }
    return S_OK;
}

HRESULT WINAPI TT_NOSP iml_QI(com_IImageList *self, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    if (iml_iid_supported(&g)) {
        __atomic_add_fetch(&self->ref, 1, __ATOMIC_RELAXED);
        if (!tt::com_poke_ptr_ms(ppv, self)) {
            iml_Release(self);
            return E_POINTER;
        }
        return S_OK;
    }
    return E_NOINTERFACE;
}
ULONG WINAPI iml_AddRef(com_IImageList *self) { return (ULONG)__atomic_add_fetch(&self->ref, 1, __ATOMIC_RELAXED); }
WINAPI __attribute__((noinline, cold)) void iml_destroy_cold(com_IImageList *self)
{
    iml_cb_box *cb = nullptr;
    {
        tt::SysvScopedLock l(g_iml_mu);
        if (g_iml_live) g_iml_live->erase(self);
        cb = self->callback;
        self->callback = nullptr;
    }
    imagelist *p = __atomic_exchange_n(&self->state, (imagelist *)nullptr, __ATOMIC_ACQ_REL);
    if (p) {
        il_free_atlas(p);
        for (image &i : p->images) destroy_icon(i.icon);
        tt::kill_magic(p->magic);
        delete p;
    }
    self->lpVtbl = nullptr;
    tt::kill_magic(self->magic);
    delete self;
    if (cb) cb->unpin();
}
ULONG WINAPI __attribute__((no_stack_protector)) iml_Release(com_IImageList *self)
{
    LONG r = __atomic_sub_fetch(&self->ref, 1, __ATOMIC_ACQ_REL);
    if (__builtin_expect(r == 0, 0)) iml_destroy_cold(self);
    return (ULONG)r;
}
HRESULT WINAPI iml_Add(com_IImageList *s, HANDLE b, HANDLE m, int *pi)
{
    if (pi && !tt_mem_writable(pi, sizeof(int))) return E_POINTER;
    int r = tt_ImageList_Add(s, b, m);
    if (pi && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pi), static_cast<uint32_t>(r))) return E_POINTER;
    return r >= 0 ? S_OK : E_FAIL;
}
HRESULT WINAPI iml_ReplaceIcon(com_IImageList *s, int i, HANDLE ic, int *pi)
{
    if (pi && !tt_mem_writable(pi, sizeof(int))) return E_POINTER;
    int r = tt_ImageList_ReplaceIcon(s, i, ic);
    if (pi && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pi), static_cast<uint32_t>(r))) return E_POINTER;
    return r >= 0 ? S_OK : E_FAIL;
}
HRESULT WINAPI iml_SetOverlayImage(com_IImageList *s, int i, int ov) { return tt_ImageList_SetOverlayImage(s, i, ov) ? S_OK : E_INVALIDARG; }
HRESULT WINAPI iml_Replace(com_IImageList *s, int i, HANDLE b, HANDLE m) { return tt_ImageList_Replace(s, i, b, m) ? S_OK : E_FAIL; }
HRESULT WINAPI iml_AddMasked(com_IImageList *s, HANDLE b, COLORREF c, int *pi)
{
    if (pi && !tt_mem_writable(pi, sizeof(int))) return E_POINTER;
    int r = tt_ImageList_AddMasked(s, b, c);
    if (pi && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pi), static_cast<uint32_t>(r))) return E_POINTER;
    return r >= 0 ? S_OK : E_FAIL;
}
HRESULT WINAPI iml_Draw(com_IImageList *s, IMAGELISTDRAWPARAMS_ *d)
{
    IMAGELISTDRAWPARAMS_ cp;
    if (!snapshot_draw_params(d, &cp)) return E_INVALIDARG;
    cp.cbSize = sizeof(cp);
    cp.himl = s;
    imagelist *p = il(s);
    if (!p || cp.i < 0 || (size_t)cp.i >= p->images.size()) return E_INVALIDARG;
    return tt_ImageList_DrawIndirect(&cp) ? S_OK : E_FAIL;
}
HRESULT WINAPI iml_Remove(com_IImageList *s, int i) { return tt_ImageList_Remove(s, i) ? S_OK : E_INVALIDARG; }
HRESULT WINAPI iml_GetIcon(com_IImageList *s, int i, UINT f, HANDLE *out)
{
    if (!out || !tt_mem_writable(out, sizeof(HANDLE))) return E_POINTER;
    HANDLE h = tt_ImageList_GetIcon(s, i, f);
    if (!h) {
        (void)tt::com_clear(out);
        return E_FAIL;
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), h)) {
        destroy_icon(h);
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI TT_NOSP iml_GetImageInfo(com_IImageList *s, int i, IMAGEINFO_ *inf)
{
    if (!inf || !tt_mem_writable(inf, sizeof(IMAGEINFO_))) return E_POINTER;
    return tt_ImageList_GetImageInfo(s, i, inf) ? S_OK : E_FAIL;
}
HRESULT WINAPI iml_Copy(com_IImageList *s, int dst, void *src, int isrc, UINT f)
{
    com_IImageList *sh = src ? iml_retain_handle(src) : s;
    if (!sh) return E_INVALIDARG;
    BOOL ok = tt_ImageList_Copy(s, dst, sh, isrc, f);
    if (src) iml_Release(sh);
    return ok ? S_OK : E_FAIL;
}
HRESULT WINAPI iml_Merge(com_IImageList *s, int i1, void *u2, int i2, int dx, int dy, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    com_IImageList *h2 = u2 ? iml_retain_handle(u2) : s;
    if (!h2) return E_INVALIDARG;
    if (!iml_iid_supported(&g)) {
        if (u2) iml_Release(h2);
        return E_NOINTERFACE;
    }
    void *m = tt_ImageList_Merge(s, i1, h2, i2, dx, dy);
    if (u2) iml_Release(h2);
    if (!m) return E_FAIL;
    if (!tt::com_poke_ptr_ms(ppv, m)) {
        iml_Release(static_cast<com_IImageList *>(m));
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI TT_NOSP iml_Clone(com_IImageList *s, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    if (!iml_iid_supported(&g)) return E_NOINTERFACE;
    void *c = tt_ImageList_Duplicate(s);
    if (!c) return E_FAIL;
    if (!tt::com_poke_ptr_ms(ppv, c)) {
        iml_Release(static_cast<com_IImageList *>(c));
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI iml_GetImageRect(com_IImageList *s, int i, RECT *r)
{
    if (!r || !tt_mem_writable(r, sizeof(RECT))) return E_POINTER;
    return tt_ImageList_GetImageRect(s, i, r) ? S_OK : E_INVALIDARG;
}
HRESULT WINAPI iml_GetIconSize(com_IImageList *s, int *cx, int *cy)
{
    if (!cx || !cy || !tt_mem_writable(cx, sizeof(int)) || !tt_mem_writable(cy, sizeof(int))) return E_INVALIDARG;
    if (!il(s)) {
        return (tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cx), 0u) &&
                tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cy), 0u)) ? S_OK : E_POINTER;
    }
    return tt_ImageList_GetIconSize(s, cx, cy) ? S_OK : E_INVALIDARG;
}
HRESULT WINAPI iml_SetIconSize(com_IImageList *s, int cx, int cy) { return tt_ImageList_SetIconSize(s, cx, cy) ? S_OK : E_INVALIDARG; }
HRESULT WINAPI iml_GetImageCount(com_IImageList *s, int *pi)
{
    if (!pi || !tt_mem_writable(pi, sizeof(int))) return E_POINTER;
    int n = tt_ImageList_GetImageCount(s);
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pi), static_cast<uint32_t>(n)) ? S_OK : E_POINTER;
}
HRESULT WINAPI iml_SetImageCount(com_IImageList *s, UINT n) { return tt_ImageList_SetImageCount(s, n) ? S_OK : E_FAIL; }
HRESULT WINAPI iml_SetBkColor(com_IImageList *s, COLORREF c, COLORREF *old)
{
    if (old && !tt_mem_writable(old, sizeof(COLORREF))) return E_POINTER;
    COLORREF o = tt_ImageList_SetBkColor(s, c);
    if (old && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(old), static_cast<uint32_t>(o))) return E_POINTER;
    return S_OK;
}
HRESULT WINAPI iml_GetBkColor(com_IImageList *s, COLORREF *out)
{
    if (!out || !tt_mem_writable(out, sizeof(COLORREF))) return E_POINTER;
    COLORREF c = tt_ImageList_GetBkColor(s);
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), static_cast<uint32_t>(c)) ? S_OK : E_POINTER;
}
HRESULT WINAPI iml_BeginDrag(com_IImageList *s, int i, int x, int y) { return tt_ImageList_BeginDrag(s, i, x, y) ? S_OK : E_FAIL; }
HRESULT WINAPI iml_EndDrag(com_IImageList *) { tt_ImageList_EndDrag(); return S_OK; }
HRESULT WINAPI iml_DragEnter(com_IImageList *, HWND w, int x, int y) { return tt_ImageList_DragEnter(w, x, y) ? S_OK : E_FAIL; }
HRESULT WINAPI iml_DragLeave(com_IImageList *, HWND w) { return tt_ImageList_DragLeave(w) ? S_OK : E_FAIL; }
HRESULT WINAPI iml_DragMove(com_IImageList *, int x, int y) { return tt_ImageList_DragMove(x, y) ? S_OK : E_FAIL; }
HRESULT WINAPI iml_SetDragCursorImage(com_IImageList *, void *u, int i, int x, int y)
{
    com_IImageList *uh = iml_retain_handle(u);
    if (!uh) return E_INVALIDARG;
    BOOL ok = tt_ImageList_SetDragCursorImage(uh, i, x, y);
    iml_Release(uh);
    return ok ? S_OK : E_FAIL;
}
HRESULT WINAPI iml_DragShowNolock(com_IImageList *, BOOL show) { return tt_ImageList_DragShowNolock(show) ? S_OK : E_FAIL; }
HRESULT WINAPI iml_GetDragImage(com_IImageList *, POINT *pt, POINT *hot, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *)) ||
        (pt && !tt_mem_writable(pt, sizeof(POINT))) ||
        (hot && !tt_mem_writable(hot, sizeof(POINT))))
        return E_POINTER;
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID iid{};
    if (!tt_probe_read_guid(riid, &iid)) return E_INVALIDARG;
    void *out_iface = nullptr;
    int x = 0, y = 0, dx_hot = 0, dy_hot = 0;
    HRESULT hr = E_FAIL;
    {
        tt::SysvScopedLock l(drag_lock);
        if (!drag.active || !drag.himl) return E_FAIL;
        hr = iml_QI(drag.himl, &iid, &out_iface);
        x = drag.x; y = drag.y; dx_hot = drag.dx_hot; dy_hot = drag.dy_hot;
    }
    if (hr >= 0) {
        if ((pt && (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&pt->x), static_cast<uint32_t>(x)) ||
                    !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&pt->y), static_cast<uint32_t>(y)))) ||
            (hot && (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&hot->x), static_cast<uint32_t>(dx_hot)) ||
                     !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&hot->y), static_cast<uint32_t>(dy_hot)))) ||
            !tt::com_poke_ptr_ms(ppv, out_iface)) {
            iml_Release(static_cast<com_IImageList *>(out_iface));
            return E_POINTER;
        }
    }
    return hr;
}
HRESULT WINAPI iml_GetItemFlags(com_IImageList *s, int i, DWORD *pf)
{
    if (pf && !tt_mem_writable(pf, sizeof(DWORD))) return E_POINTER;
    imagelist *p = il(s);
    if (!p || i < 0 || (size_t)i >= p->images.size() || !pf) return E_INVALIDARG;
    DWORD fl = p->images[(size_t)i].has_alpha ? 1u /* ILIF_ALPHA */ : 0u;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pf), fl) ? S_OK : E_POINTER;
}
HRESULT WINAPI iml_GetOverlayImage(com_IImageList *s, int ov, int *pi)
{
    if (!pi || !tt_mem_writable(pi, sizeof(int))) return E_POINTER;
    imagelist *p = il(s);
    if (!p || ov < 1 || ov > 15) return E_INVALIDARG;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pi), static_cast<uint32_t>(p->overlay[ov])) ? S_OK : E_POINTER;
}
/* IImageList2 methods (slots 32..43) */
HRESULT WINAPI iml_Resize(com_IImageList *s, int cx, int cy)
{
    return tt_ImageList_SetIconSize(s, cx, cy) ? S_OK : E_INVALIDARG;
}
HRESULT WINAPI iml_GetOriginalSize(com_IImageList *s, int image, DWORD flags, int *cx, int *cy)
{
    (void)flags;
    if (!cx || !cy || !tt_mem_writable(cx, sizeof(int)) || !tt_mem_writable(cy, sizeof(int))) return E_INVALIDARG;
    imagelist *p = il(s);
    if (!p || image < 0 || (size_t)image >= p->images.size()) return E_INVALIDARG;
    const struct image &im = p->images[(size_t)image];
    int ox = im.orig_cx > 0 ? im.orig_cx : p->cx;
    int oy = im.orig_cy > 0 ? im.orig_cy : p->cy;
    return (tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cx), static_cast<uint32_t>(ox)) &&
            tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cy), static_cast<uint32_t>(oy))) ? S_OK : E_POINTER;
}
HRESULT WINAPI iml_SetOriginalSize(com_IImageList *s, int image, int cx, int cy)
{
    imagelist *p = il(s);
    if (!p || image < 0 || (size_t)image >= p->images.size() || cx <= 0 || cy <= 0) return E_INVALIDARG;
    p->images[(size_t)image].orig_cx = cx;
    p->images[(size_t)image].orig_cy = cy;
    return S_OK;
}
HRESULT WINAPI iml_SetCallback(com_IImageList *s, void *cb_ptr)
{
    com_IUnknown_il *cb = (com_IUnknown_il *)cb_ptr;
    if (cb && !tt_probe_com_iface(cb, 3, true))
        return E_INVALIDARG;
    if (!iml_retain_handle(s))
        return E_INVALIDARG;
    tt::UnwindUndo self_undo(s, [](void *x) { if (x && !tt_unwind_ending) iml_Release(static_cast<com_IImageList *>(x)); });
    iml_cb_box *nbox = nullptr;
    if (cb) {
        nbox = iml_cb_box::retain(cb);
        if (!nbox) {
            self_undo.back();
            self_undo.end();
            iml_Release(s);
            return E_OUTOFMEMORY;
        }
    }
    iml_cb_box *old = nullptr;
    {
        tt::SysvScopedLock l(g_iml_mu);
        old = s->callback;
        s->callback = nbox;
    }
    if (old) old->unpin();
    self_undo.back();
    self_undo.end();
    iml_Release(s);
    return S_OK;
}
HRESULT WINAPI iml_GetCallback(com_IImageList *s, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    if (!iml_retain_handle(s)) return E_INVALIDARG;
    tt::UnwindUndo self_undo(s, [](void *x) { if (x && !tt_unwind_ending) iml_Release(static_cast<com_IImageList *>(x)); });
    iml_cb_box *cur = nullptr;
    {
        tt::SysvScopedLock l(g_iml_mu);
        cur = s->callback;
        if (cur) cur->pin();
    }
    if (!cur) {
        self_undo.back();
        self_undo.end();
        iml_Release(s);
        return E_NOINTERFACE;
    }
    HRESULT hr = E_NOINTERFACE;
    {
        tt::ComBoxPin<com_IUnknown_il> cur_pin(cur);
        if (tt_probe_com_iface(cur_pin.get(), 3, true)) {
            tt::AppCall app;
            hr = cur_pin->lpVtbl->QueryInterface(cur_pin.get(), riid, ppv);
        }
    }
    self_undo.back();
    self_undo.end();
    iml_Release(s);
    return hr;
}
HRESULT WINAPI iml_ForceImagePresent(com_IImageList *s, int image, DWORD flags)
{
    (void)flags;
    imagelist *p = il(s);
    if (!p || image < 0 || (size_t)image >= p->images.size()) return E_INVALIDARG;
    return S_OK;
}
HRESULT WINAPI iml_DiscardImages(com_IImageList *s, int first, int last, DWORD flags)
{
    (void)flags;
    imagelist *p = il(s);
    if (!p || first < 0 || (last >= 0 && last < first)) return E_INVALIDARG;
    return S_OK;
}
HRESULT WINAPI iml_PreloadImages(com_IImageList *s, IMAGELISTDRAWPARAMS_ *params)
{
    imagelist *p = il(s);
    IMAGELISTDRAWPARAMS_ cp;
    if (!p || !snapshot_draw_params(params, &cp)) return E_INVALIDARG;
    return S_OK;
}
HRESULT WINAPI TT_NOSP iml_GetStatistics(com_IImageList *s, IMAGELISTSTATS_ *stats)
{
    DWORD cb = 0;
    if (!stats || !tt_mem_writable(stats, sizeof(IMAGELISTSTATS_)) ||
        !tt_peek_u32(&stats->cbSize, &cb) || cb != sizeof(IMAGELISTSTATS_))
        return E_INVALIDARG;
    imagelist *p = il(s);
    uint32_t cnt = p ? static_cast<uint32_t>(p->images.size()) : 0u;
    return (tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&stats->cAlloc), cnt) &&
            tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&stats->cUsed), cnt) &&
            tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&stats->cStandby), 0u)) ? S_OK : E_POINTER;
}
HRESULT WINAPI iml_Initialize(com_IImageList *s, int cx, int cy, UINT flags, int initial, int grow)
{
    if (!s || !il_dims_ok(cx, cy, false) || initial < 0 || grow < 0)
        return E_INVALIDARG;
    imagelist *p = __atomic_load_n(&s->state, __ATOMIC_ACQUIRE);
    if (!p) {
        imagelist *fresh = il_alloc_state(cx, cy, flags, initial, grow > 0 ? grow : 1);
        if (!fresh) return E_OUTOFMEMORY;
        imagelist *expected = nullptr;
        if (__atomic_compare_exchange_n(&s->state, &expected, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return S_OK;
        tt::kill_magic(fresh->magic);
        delete fresh;
        return (HRESULT)0x8000FFFF; /* E_UNEXPECTED: lost concurrent initialization race */
    }
    if (p->magic != IL_MAGIC) return E_FAIL;
    if (initial > 0 && !tt::try_vec_grow(p->images, (size_t)initial)) return E_OUTOFMEMORY;
    for (image &im : p->images) destroy_icon(im.icon);
    il_free_atlas(p);
    p->images.clear();
    p->cx = cx; p->cy = cy; p->flags = flags; p->grow = grow > 0 ? grow : 1;
    p->bk = CLR_NONE_;
    for (int &o : p->overlay) o = -1;
    int init = initial > 0 ? initial : 0;
    p->max_images = (init < INT_MAX) ? (init + 1) : INT_MAX;
    memset(p->palette, 0, sizeof(p->palette));
    il_init_default_palette(p);
    return S_OK;
}
HRESULT WINAPI iml_Replace2(com_IImageList *s, int i, HANDLE img, HANDLE mask, void *unk, DWORD flags)
{
    (void)unk; (void)flags;
    return tt_ImageList_Replace(s, i, img, mask) ? S_OK : E_FAIL;
}
HRESULT WINAPI iml_ReplaceFromImageList(com_IImageList *s, int i, void *src_iml, int src, void *unk, DWORD flags)
{
    (void)unk; (void)flags;
    com_IImageList *sh = iml_retain_handle(src_iml);
    if (!sh) return E_INVALIDARG;
    BOOL ok = tt_ImageList_Copy(s, i, sh, src, 0);
    iml_Release(sh);
    return ok ? S_OK : E_FAIL;
}
const com_IImageListVtbl iml_vtbl = {
    iml_QI, iml_AddRef, iml_Release, iml_Add, iml_ReplaceIcon, iml_SetOverlayImage, iml_Replace, iml_AddMasked,
    iml_Draw, iml_Remove, iml_GetIcon, iml_GetImageInfo, iml_Copy, iml_Merge, iml_Clone, iml_GetImageRect,
    iml_GetIconSize, iml_SetIconSize, iml_GetImageCount, iml_SetImageCount, iml_SetBkColor, iml_GetBkColor,
    iml_BeginDrag, iml_EndDrag, iml_DragEnter, iml_DragLeave, iml_DragMove, iml_SetDragCursorImage,
    iml_DragShowNolock, iml_GetDragImage, iml_GetItemFlags, iml_GetOverlayImage,
    iml_Resize, iml_GetOriginalSize, iml_SetOriginalSize, iml_SetCallback, iml_GetCallback,
    iml_ForceImagePresent, iml_DiscardImages, iml_PreloadImages, iml_GetStatistics,
    iml_Initialize, iml_Replace2, iml_ReplaceFromImageList
};
} // namespace

static HRESULT iml_com_factory(const GUID &iid, void **out)
{
    return iml_create_empty(&iid, out);
}
TT_COM_CLASS(ImageList, CLSID_ImageList_il, iml_com_factory)

static WINAPI HRESULT tt_ImageList_CoCreateInstance(const GUID *rclsid, const void *punkOuter, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID clsid{}, iid{};
    if (!tt_probe_read_guid(rclsid, &clsid) || !tt_probe_read_guid(riid, &iid))
        return E_INVALIDARG;
    if (!(clsid == CLSID_ImageList_il))
        return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
    if (punkOuter) return CLASS_E_NOAGGREGATION;
    return iml_create_empty(&iid, ppv);
}

static WINAPI TT_NOSP HRESULT tt_HIMAGELIST_QueryInterface(void *himl, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (!tt::com_clear(ppv)) return E_POINTER;
    com_IImageList *c = iml_retain_handle(himl);
    if (!c) return E_INVALIDARG;
    HRESULT hr = iml_QI(c, riid, ppv);
    iml_Release(c);
    return hr;
}

namespace {
HRESULT il_write_color_dib(com_IStream *stm, int w, int h, const uint8_t *bgra_topdown, uint16_t bpp, const DWORD *palette)
{
    uint32_t pal_count = (bpp <= 8u) ? (1u << bpp) : 0u;
    uint64_t row_bits = 0, img_bytes64 = 0, total_size = 0;
    if (!tt::checked_mul((uint64_t)w, (uint64_t)bpp, &row_bits)) return E_FAIL;
    uint64_t stride64 = ((row_bits + 31ull) / 32ull) * 4ull;
    if (!tt::checked_mul(stride64, (uint64_t)h, &img_bytes64) || stride64 > SIZE_MAX)
        return E_FAIL;
    const uint64_t hdr_bytes = sizeof(il_bmfh) + sizeof(il_bmih) + (uint64_t)pal_count * 4ull;
    if (!tt::checked_add(hdr_bytes, img_bytes64, &total_size) || total_size > 0xFFFFFFFFull)
        return E_FAIL;

    il_bmfh bmfh = { 0x4D42u /* "BM" */, (uint32_t)total_size, 0, 0, (uint32_t)hdr_bytes };
    il_bmih bmih = { sizeof(il_bmih), w, h, 1u, bpp, 0u /* BI_RGB */, (uint32_t)img_bytes64, 0, 0, 0, 0 };
    HRESULT hr = stm_write_all_hr(stm, &bmfh, sizeof(bmfh));
    if (hr < 0) return hr;
    hr = stm_write_all_hr(stm, &bmih, sizeof(bmih));
    if (hr < 0) return hr;
    if (pal_count > 0) {
        hr = stm_write_all_hr(stm, palette, (size_t)pal_count * 4u);
        if (hr < 0) return hr;
    }

    size_t src_stride = (size_t)w * 4u;
    if (bpp == 32u) {
        for (int y = h - 1; y >= 0; y--) {
            hr = stm_write_all_hr(stm, bgra_topdown + (size_t)y * src_stride, src_stride);
            if (hr < 0) return hr;
        }
    } else {
        uint8_t *row = (uint8_t *)tt_heap_alloc((size_t)stride64, true);
        if (!row) return E_OUTOFMEMORY;
        tt::UnwindUndo row_undo(row, tt_heap_free);
        for (int y = h - 1; y >= 0; y--) {
            memset(row, 0, (size_t)stride64);
            const uint8_t *s = bgra_topdown + (size_t)y * src_stride;
            if (bpp == 24u) {
                for (int x = 0; x < w; x++) {
                    row[(size_t)x * 3u + 0u] = s[(size_t)x * 4u + 0u];
                    row[(size_t)x * 3u + 1u] = s[(size_t)x * 4u + 1u];
                    row[(size_t)x * 3u + 2u] = s[(size_t)x * 4u + 2u];
                }
            } else if (bpp == 16u) {
                for (int x = 0; x < w; x++) {
                    uint16_t v = (uint16_t)(((s[(size_t)x * 4u + 2u] >> 3) << 10) |
                                            ((s[(size_t)x * 4u + 1u] >> 3) << 5) |
                                            (s[(size_t)x * 4u + 0u] >> 3));
                    memcpy(row + (size_t)x * 2u, &v, 2);
                }
            } else {
                for (int x = 0; x < w; x++) {
                    int b0 = s[(size_t)x * 4u + 0u], g0 = s[(size_t)x * 4u + 1u], r0 = s[(size_t)x * 4u + 2u];
                    uint32_t best_idx = 0, best_d = 0xFFFFFFFFu;
                    for (uint32_t k = 0; k < pal_count; k++) {
                        int pb = (int)(palette[k] & 0xFFu), pg = (int)((palette[k] >> 8) & 0xFFu), pr = (int)((palette[k] >> 16) & 0xFFu);
                        uint32_t d = (uint32_t)((r0 - pr) * (r0 - pr) + (g0 - pg) * (g0 - pg) + (b0 - pb) * (b0 - pb));
                        if (d < best_d) { best_d = d; best_idx = k; if (!d) break; }
                    }
                    if (bpp == 8u) row[(size_t)x] = (uint8_t)best_idx;
                    else if (x & 1) row[(size_t)(x >> 1)] |= (uint8_t)(best_idx & 0x0Fu);
                    else row[(size_t)(x >> 1)] = (uint8_t)((best_idx & 0x0Fu) << 4);
                }
            }
            hr = stm_write_all_hr(stm, row, (size_t)stride64);
            if (hr < 0) break;
        }
        row_undo.end();
        tt_heap_free(row);
        if (hr < 0) return hr;
    }
    return S_OK;
}

HRESULT il_write_mask_dib(com_IStream *stm, int w, int h, const uint8_t *mask_bgra_topdown)
{
    uint64_t stride64 = (((uint64_t)w + 31ull) / 32ull) * 4ull;
    uint64_t img_bytes64 = 0, total_size = 0;
    if (!tt::checked_mul(stride64, (uint64_t)h, &img_bytes64) || stride64 > SIZE_MAX)
        return E_FAIL;
    const uint64_t hdr_bytes = sizeof(il_bmfh) + sizeof(il_bmih) + 2u * sizeof(uint32_t);
    if (!tt::checked_add(hdr_bytes, img_bytes64, &total_size) || total_size > 0xFFFFFFFFull)
        return E_FAIL;

    il_bmfh bmfh = { 0x4D42u /* "BM" */, (uint32_t)total_size, 0, 0, (uint32_t)hdr_bytes };
    il_bmih bmih = { sizeof(il_bmih), w, h, 1u, 1u, 0u /* BI_RGB */, (uint32_t)img_bytes64, 0, 0, 2u, 0 };
    uint32_t pal[2] = { 0x00000000u, 0x00FFFFFFu };
    HRESULT hr = stm_write_all_hr(stm, &bmfh, sizeof(bmfh));
    if (hr < 0) return hr;
    hr = stm_write_all_hr(stm, &bmih, sizeof(bmih));
    if (hr < 0) return hr;
    hr = stm_write_all_hr(stm, pal, sizeof(pal));
    if (hr < 0) return hr;

    uint8_t *row = (uint8_t *)tt_heap_alloc((size_t)stride64, true);
    if (!row) return E_OUTOFMEMORY;
    tt::UnwindUndo row_undo(row, tt_heap_free);
    size_t src_stride = (size_t)w * 4u;
    for (int y = h - 1; y >= 0; y--) {
        memset(row, 0, (size_t)stride64);
        const uint8_t *s = mask_bgra_topdown + (size_t)y * src_stride;
        for (int x = 0; x < w; x++) {
            uint32_t px = 0;
            memcpy(&px, s + (size_t)x * 4u, 4);
            if ((px & 0x00FFFFFFu) != 0)
                row[(size_t)(x >> 3)] |= (uint8_t)(0x80u >> (x & 7));
        }
        hr = stm_write_all_hr(stm, row, (size_t)stride64);
        if (hr < 0) break;
    }
    row_undo.end();
    tt_heap_free(row);
    return hr;
}

HRESULT il_read_dib(com_IStream *stm, HANDLE *out_dib, int *out_w, int *out_h, bool require_1bpp = false)
{
    *out_dib = nullptr; *out_w = 0; *out_h = 0;
    il_bmfh bmfh = {};
    il_bmih bmih = {};
    HRESULT hr = stm_read_all_hr(stm, &bmfh, sizeof(bmfh));
    if (hr < 0) return hr;
    if (bmfh.bfType != 0x4D42u) return E_FAIL;
    hr = stm_read_all_hr(stm, &bmih, sizeof(bmih));
    if (hr < 0) return hr;
    if (bmih.biSize != sizeof(il_bmih) || bmih.biPlanes != 1u || bmih.biCompression != 0u)
        return E_FAIL;
    if (require_1bpp) {
        if (bmih.biBitCount != 1u) return E_FAIL;
    } else if (bmih.biBitCount != 1 && bmih.biBitCount != 4 && bmih.biBitCount != 8 &&
               bmih.biBitCount != 16 && bmih.biBitCount != 24 && bmih.biBitCount != 32) {
        return E_FAIL;
    }
    int64_t h64 = bmih.biHeight < 0 ? -(int64_t)bmih.biHeight : (int64_t)bmih.biHeight;
    if (bmih.biWidth <= 0 || h64 <= 0 || h64 > INT_MAX)
        return E_FAIL;

    uint32_t pal_count = 0;
    if (bmih.biBitCount <= 8) {
        uint32_t max_pal = 1u << bmih.biBitCount;
        if (bmih.biClrUsed > max_pal) return E_FAIL;
        pal_count = bmih.biClrUsed ? bmih.biClrUsed : max_pal;
    } else {
        if (bmih.biClrUsed > 256u) return E_FAIL;
        pal_count = bmih.biClrUsed;
    }
    uint64_t pal_bytes = (uint64_t)pal_count * 4ull;
    uint64_t min_off = sizeof(il_bmfh) + sizeof(il_bmih) + pal_bytes;
    if (bmfh.bfOffBits < min_off)
        return E_FAIL;

    struct { il_bmih hdr; uint32_t colors[256]; } bmi = {};
    bmi.hdr = bmih;
    if (pal_count > 0) {
        hr = stm_read_all_hr(stm, bmi.colors, (size_t)pal_bytes);
        if (hr < 0) return hr;
    }
    uint64_t pad = bmfh.bfOffBits - min_off;
    while (pad > 0) {
        uint8_t skip[512];
        size_t chunk = pad > sizeof(skip) ? sizeof(skip) : (size_t)pad;
        hr = stm_read_all_hr(stm, skip, chunk);
        if (hr < 0) return hr;
        pad -= chunk;
    }

    uint64_t row_bits = 0, img_bytes64 = 0;
    if (!tt::checked_mul((uint64_t)bmih.biWidth, (uint64_t)bmih.biBitCount, &row_bits)) return E_FAIL;
    uint64_t stride64 = ((row_bits + 31ull) / 32ull) * 4ull;
    if (!tt::checked_mul(stride64, (uint64_t)h64, &img_bytes64) || img_bytes64 == 0 || img_bytes64 > SIZE_MAX)
        return E_FAIL;

    tt::TryBuf raw;
    hr = tt_istream_read_all(stm, raw, img_bytes64);
    if (hr < 0) return hr;
    if (raw.size() != (size_t)img_bytes64) return E_FAIL;

    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HANDLE (WINAPI *cdib_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    typedef BOOL (WINAPI *dd_t)(HDC);
    typedef BOOL (WINAPI *do_t)(HANDLE);
    auto pCcdc = (ccdc_t)G32_FN("CreateCompatibleDC");
    auto pCdib = (cdib_t)G32_FN("CreateDIBSection");
    auto pDd = (dd_t)G32_FN("DeleteDC");
    auto pDo = (do_t)G32_FN("DeleteObject");
    if (!pCcdc || !pCdib || !pDd || !pDo) return E_FAIL;

    HDC dc = pCcdc(NULL);
    void *bits = nullptr;
    HANDLE dib = dc ? pCdib(dc, &bmi, 0 /* DIB_RGB_COLORS */, &bits, NULL, 0) : NULL;
    if (dc) pDd(dc);
    if (!dib || !bits) { if (dib) pDo(dib); return E_OUTOFMEMORY; }
    memcpy(bits, raw.bytes(), (size_t)img_bytes64);
    *out_dib = dib;
    *out_w = bmih.biWidth;
    *out_h = (int)h64;
    return S_OK;
}

void il_unwind_del_obj(void *h)
{
    if (!h) return;
    typedef BOOL (WINAPI *do_t)(HANDLE);
    if (auto pDo = (do_t)G32_FN("DeleteObject")) pDo((HANDLE)h);
}

void il_unwind_release_iml(void *p)
{
    if (p && !tt_unwind_ending) iml_Release((com_IImageList *)p);
}

HRESULT il_write_stream_body(void *h, DWORD dwFlags, com_IStream *stm)
{
    imagelist *p = il(h);
    if (!p) return E_INVALIDARG;

    size_t count = p->images.size();
    if (count > 0xFFFF || p->cx <= 0 || p->cy <= 0 || p->cx > 0xFFFF || p->cy > 0xFFFF) return E_FAIL;
    int max_img = std::max(p->max_images, (int)count);
    if (max_img < 1) max_img = 1;
    if (max_img > 0xFFFF) max_img = 0xFFFF;
    const int cols = 4;
    const int rows = (max_img + cols - 1) / cols;
    uint64_t total_w64 = 0, total_h64 = 0, pix_count64 = 0, pix_bytes64 = 0;
    if (!tt::checked_mul((uint64_t)cols, (uint64_t)p->cx, &total_w64) || total_w64 > (uint64_t)INT_MAX) return E_FAIL;
    if (!tt::checked_mul((uint64_t)rows, (uint64_t)p->cy, &total_h64) || total_h64 > (uint64_t)INT_MAX) return E_FAIL;
    if (!tt::checked_mul(total_w64, total_h64, &pix_count64) ||
        !tt::checked_mul(pix_count64, 4ull, &pix_bytes64) || pix_bytes64 > SIZE_MAX)
        return E_FAIL;

    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HANDLE (WINAPI *cdib_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    typedef HANDLE (WINAPI *so_t)(HDC, HANDLE);
    typedef BOOL (WINAPI *bb_t)(HDC, int, int, int, int, HDC, int, int, DWORD);
    typedef BOOL (WINAPI *dd_t)(HDC);
    typedef BOOL (WINAPI *do_t)(HANDLE);
    typedef BOOL (WINAPI *die_t)(HDC, int, int, HANDLE, int, int, UINT, HANDLE, UINT);
    auto pCcdc = (ccdc_t)G32_FN("CreateCompatibleDC");
    auto pCdib = (cdib_t)G32_FN("CreateDIBSection");
    auto pSo = (so_t)G32_FN("SelectObject");
    auto pBb = (bb_t)G32_FN("BitBlt");
    auto pDd = (dd_t)G32_FN("DeleteDC");
    auto pDo = (do_t)G32_FN("DeleteObject");
    auto pDie = (die_t)U32_FN("DrawIconEx");
    if (!pCcdc || !pCdib || !pSo || !pBb || !pDd || !pDo) return E_FAIL;

    int total_w = (int)total_w64, total_h = (int)total_h64;
    struct { DWORD biSize; LONG w, h; WORD planes, bpp; DWORD comp, img; LONG xp, yp; DWORD cu, ci; } bi = {
        40, total_w, -total_h, 1, 32, 0, 0, 0, 0, 0, 0
    };
    HDC dc = pCcdc(NULL);
    void *color_bits = nullptr;
    HANDLE color_dib = dc ? pCdib(dc, &bi, 0, &color_bits, NULL, 0) : NULL;
    if (!color_dib || !color_bits) { if (color_dib) pDo(color_dib); if (dc) pDd(dc); return E_OUTOFMEMORY; }

    HANDLE old_color = pSo(dc, color_dib);
    memset(color_bits, 0, (size_t)pix_bytes64);
    bool has_mask = (p->flags & ILC_MASK) != 0;
    for (size_t i = 0; i < count; i++) {
        COLORREF draw_bk = has_mask ? 0 : (p->bk == CLR_NONE_ ? 0 : p->bk);
        UINT style = has_mask ? 0x20u /* ILD_IMAGE */ : 0u;
        int dx = (int)(i % (size_t)cols) * p->cx;
        int dy = (int)(i / (size_t)cols) * p->cy;
        tt_ImageList_DrawEx(h, (int)i, dc, dx, dy, p->cx, p->cy, draw_bk, CLR_NONE_, style);
    }
    pSo(dc, old_color);

    HANDLE mask_dib = nullptr;
    void *mask_bits = nullptr;
    if (has_mask) {
        mask_dib = pCdib(dc, &bi, 0, &mask_bits, NULL, 0);
        if (!mask_dib || !mask_bits) {
            if (mask_dib) pDo(mask_dib);
            pDd(dc); pDo(color_dib);
            return E_OUTOFMEMORY;
        }
        HANDLE old_mask = pSo(dc, mask_dib);
        /* Win11 1-bpp mask convention: 1 (white) = transparent, 0 (black) = opaque */
        uint32_t *mpx_all = (uint32_t *)mask_bits;
        for (size_t k = 0; k < (size_t)pix_count64; k++) mpx_all[k] = 0u;
        HDC src_dc = pCcdc(NULL);
        for (size_t i = 0; i < count; i++) {
            const image &im = p->images[i];
            int dx = (int)(i % (size_t)cols) * p->cx;
            int dy = (int)(i / (size_t)cols) * p->cy;
            if (im.icon) {
                /* DI_MASK writes white (1) for transparent and black (0) for opaque, matching IL mask polarity */
                if (pDie) pDie(dc, dx, dy, im.icon, p->cx, p->cy, 0, NULL, 1 /* DI_MASK */);
            } else if (im.s && im.s->mask && src_dc) {
                HANDLE om = pSo(src_dc, im.s->mask);
                pBb(dc, dx, dy, p->cx, p->cy, src_dc, im.index * p->cx, 0, 0x00CC0020 /* SRCCOPY */);
                pSo(src_dc, om);
            } else if (im.s && im.s->bmp && im.key != CLR_NONE_) {
                uint32_t key_rgb = ((im.key & 0xFFu) << 16) | (im.key & 0xFF00u) | ((im.key >> 16) & 0xFFu);
                const uint32_t *cpx = (const uint32_t *)color_bits;
                for (int y = 0; y < p->cy; y++) {
                    for (int x = 0; x < p->cx; x++) {
                        size_t idx = (size_t)(dy + y) * (size_t)total_w + (size_t)(dx + x);
                        mpx_all[idx] = ((cpx[idx] & 0x00FFFFFFu) == key_rgb) ? 0x00FFFFFFu : 0u;
                    }
                }
            }
        }
        if (src_dc) pDd(src_dc);
        pSo(dc, old_mask);
    }
    pDd(dc);

    il_stream_hdr hdr = {};
    hdr.magic = IL_STREAM_MAGIC;
    hdr.version = (dwFlags == ILP_DOWNLEVEL_) ? IL_STREAM_VER_V5 : IL_STREAM_VER_V6;
    hdr.count = (uint16_t)count;
    hdr.max_count = (uint16_t)max_img;
    int grow_base = p->grow > 0 ? p->grow : 1;
    int grow_out = (dwFlags == ILP_DOWNLEVEL_) ? il_grow_aligned(grow_base) : (int)((uint16_t)((uint16_t)grow_base + 5u) & ~3u);
    hdr.grow = (uint16_t)grow_out;
    hdr.cx = (uint16_t)p->cx;
    hdr.cy = (uint16_t)p->cy;
    hdr.bk = p->bk;
    hdr.flags = (uint16_t)(p->flags & 0xFFFFu);
    for (int i = 0; i < 4; i++) hdr.overlay[i] = (int16_t)p->overlay[i + 1];

    tt::UnwindUndo color_undo(color_dib, il_unwind_del_obj);
    tt::UnwindUndo mask_undo(mask_dib, il_unwind_del_obj);
    HRESULT hr = stm_write_all_hr(stm, &hdr, sizeof(hdr));
    if (hr >= 0) {
        uint16_t out_bpp = (uint16_t)il_effective_bpp(p->flags);
        if (dwFlags == ILP_DOWNLEVEL_ && (p->flags & 0xFEu) == 0x20u) out_bpp = 24u;
        hr = il_write_color_dib(stm, total_w, total_h, (const uint8_t *)color_bits, out_bpp, p->palette);
    }
    if (hr >= 0 && has_mask)
        hr = il_write_mask_dib(stm, total_w, total_h, (const uint8_t *)mask_bits);
    if (hr >= 0 && dwFlags == ILP_NORMAL_) {
        il_stream_v6_ext ext = {};
        ext.flags = p->flags;
        for (int i = 0; i < 11; i++) ext.overlay[i] = (int16_t)p->overlay[i + 5];
        hr = stm_write_all_hr(stm, &ext, sizeof(ext));
    }
    mask_undo.end();
    if (mask_dib) pDo(mask_dib);
    color_undo.end();
    pDo(color_dib);
    return hr;
}

HRESULT il_write_stream(void *h, DWORD dwFlags, void *pstm_ptr)
{
    if (dwFlags != ILP_NORMAL_ && dwFlags != ILP_DOWNLEVEL_) return E_INVALIDARG;
    com_IStream *stm = (com_IStream *)pstm_ptr;
    if (!tt_probe_com_slots(stm, { 4 }, false)) return E_INVALIDARG;
    /* Retain the imagelist handle before reading any fields: another thread or stream::Write can destroy it. */
    com_IImageList *keep = iml_retain_handle(h);
    if (!keep) return E_INVALIDARG;
    tt::UnwindUndo keep_undo(keep, il_unwind_release_iml);
    HRESULT hr = il_write_stream_body(h, dwFlags, stm);
    keep_undo.end();
    iml_Release(keep);
    return hr;
}

HRESULT il_read_stream(DWORD dwFlags, void *pstm_ptr, void **out_himl)
{
    *out_himl = nullptr;
    if (dwFlags != ILP_NORMAL_ && dwFlags != ILP_DOWNLEVEL_) return E_INVALIDARG;
    com_IStream *stm = (com_IStream *)pstm_ptr;
    if (!tt_probe_com_slots(stm, { 3 }, false)) return E_INVALIDARG;

    il_stream_hdr hdr = {};
    HRESULT hr = stm_read_all_hr(stm, &hdr, sizeof(hdr));
    if (hr < 0) return hr;
    if (hdr.magic != IL_STREAM_MAGIC) return E_FAIL;
    if (hdr.version != IL_STREAM_VER_V5 && hdr.version != IL_STREAM_VER_V6) return E_FAIL;
    if (hdr.cx == 0 || hdr.cy == 0) return E_FAIL;

    typedef BOOL (WINAPI *do_t)(HANDLE);
    auto pDo = (do_t)G32_FN("DeleteObject");
    if (!pDo) return E_FAIL;

    HANDLE color_dib = nullptr, mask_dib = nullptr;
    int cw = 0, ch = 0, mw = 0, mh = 0;
    hr = il_read_dib(stm, &color_dib, &cw, &ch);
    if (hr < 0) return hr;
    tt::UnwindUndo color_undo(color_dib, il_unwind_del_obj);

    bool has_mask = (hdr.flags & ILC_MASK) != 0;
    tt::UnwindUndo mask_undo(nullptr, il_unwind_del_obj);
    if (has_mask) {
        hr = il_read_dib(stm, &mask_dib, &mw, &mh, true);
        if (hr < 0) { color_undo.end(); pDo(color_dib); return hr; }
        mask_undo.held(mask_dib);
        if (mw < cw || mh < ch) { mask_undo.end(); pDo(mask_dib); color_undo.end(); pDo(color_dib); return E_FAIL; }
    }

    il_stream_v6_ext ext = {};
    bool has_v6_ext = (hdr.version == IL_STREAM_VER_V6);
    if (has_v6_ext) {
        hr = stm_read_all_hr(stm, &ext, sizeof(ext));
        if (hr < 0 || (ext.flags & 0xFFFFu) != (uint32_t)hdr.flags) {
            mask_undo.end();
            if (mask_dib) pDo(mask_dib);
            color_undo.end();
            pDo(color_dib);
            return hr < 0 ? hr : E_FAIL;
        }
    }
    mask_undo.end();
    color_undo.end();

    UINT final_flags = (has_v6_ext && dwFlags == ILP_NORMAL_) ? ext.flags : (UINT)hdr.flags;
    int init_cap = hdr.max_count > 0 ? (int)hdr.max_count - 1 : 0;
    void *h = tt_ImageList_Create(hdr.cx, hdr.cy, final_flags, init_cap, hdr.grow ? hdr.grow : 1);
    if (!h) {
        if (mask_dib) pDo(mask_dib);
        pDo(color_dib);
        return E_OUTOFMEMORY;
    }
    tt_ImageList_SetBkColor(h, hdr.bk);

    if (hdr.count > 0) {
        int cols = cw / hdr.cx;
        int rows = ch / hdr.cy;
        uint64_t cap = 0, flat_w64 = 0, flat_px64 = 0, flat_bytes64 = 0;
        if (cols <= 0 || rows <= 0 || !tt::checked_mul((uint64_t)cols, (uint64_t)rows, &cap) || cap < (uint64_t)hdr.count ||
            !tt::checked_mul((uint64_t)hdr.count, (uint64_t)hdr.cx, &flat_w64) || flat_w64 > (uint64_t)INT_MAX ||
            !tt::checked_mul(flat_w64, (uint64_t)hdr.cy, &flat_px64) ||
            !tt::checked_mul(flat_px64, 4ull, &flat_bytes64) || flat_bytes64 > SIZE_MAX) {
            tt_ImageList_Destroy(h);
            if (mask_dib) pDo(mask_dib);
            pDo(color_dib);
            return E_FAIL;
        }
        if (rows == 1 && cols == (int)hdr.count && cw == (int)flat_w64 && ch == (int)hdr.cy) {
            if (tt_ImageList_Add(h, color_dib, mask_dib) < 0) {
                tt_ImageList_Destroy(h);
                if (mask_dib) pDo(mask_dib);
                pDo(color_dib);
                return E_FAIL;
            }
        } else {
            /* Repack multi-row or padded strip into exact hdr.count x 1 horizontal strip */
            typedef HDC (WINAPI *ccdc_t)(HDC);
            typedef HANDLE (WINAPI *cb_t)(int, int, UINT, UINT, const void *);
            typedef HANDLE (WINAPI *so_t)(HDC, HANDLE);
            typedef BOOL (WINAPI *bb_t)(HDC, int, int, int, int, HDC, int, int, DWORD);
            typedef BOOL (WINAPI *dd_t)(HDC);
            auto pCcdc = (ccdc_t)G32_FN("CreateCompatibleDC");
            auto pCb = (cb_t)G32_FN("CreateBitmap");
            auto pSo = (so_t)G32_FN("SelectObject");
            auto pBb = (bb_t)G32_FN("BitBlt");
            auto pDd = (dd_t)G32_FN("DeleteDC");
            if (!pCcdc || !pCb || !pSo || !pBb || !pDd) {
                tt_ImageList_Destroy(h);
                if (mask_dib) pDo(mask_dib);
                pDo(color_dib);
                return E_FAIL;
            }
            HDC sdc = pCcdc(NULL);
            HDC ddc = pCcdc(NULL);
            HANDLE flat_c = (sdc && ddc) ? pCb((int)flat_w64, hdr.cy, 1, 32, NULL) : NULL;
            HANDLE flat_m = (flat_c && mask_dib) ? pCb((int)flat_w64, hdr.cy, 1, 1, NULL) : NULL;
            if (!flat_c || (mask_dib && !flat_m)) {
                if (flat_m) pDo(flat_m);
                if (flat_c) pDo(flat_c);
                if (sdc) pDd(sdc);
                if (ddc) pDd(ddc);
                tt_ImageList_Destroy(h);
                if (mask_dib) pDo(mask_dib);
                pDo(color_dib);
                return E_OUTOFMEMORY;
            }
            HANDLE os = pSo(sdc, color_dib), od = pSo(ddc, flat_c);
            for (int i = 0; i < (int)hdr.count; i++) {
                int sx = (i % cols) * hdr.cx, sy = (i / cols) * hdr.cy;
                pBb(ddc, i * hdr.cx, 0, hdr.cx, hdr.cy, sdc, sx, sy, 0x00CC0020 /* SRCCOPY */);
            }
            pSo(sdc, os); pSo(ddc, od);
            if (mask_dib && flat_m) {
                os = pSo(sdc, mask_dib); od = pSo(ddc, flat_m);
                for (int i = 0; i < (int)hdr.count; i++) {
                    int sx = (i % cols) * hdr.cx, sy = (i / cols) * hdr.cy;
                    pBb(ddc, i * hdr.cx, 0, hdr.cx, hdr.cy, sdc, sx, sy, 0x00CC0020 /* SRCCOPY */);
                }
                pSo(sdc, os); pSo(ddc, od);
            }
            pDd(sdc); pDd(ddc);
            int added = tt_ImageList_Add(h, flat_c, flat_m);
            if (flat_m) pDo(flat_m);
            pDo(flat_c);
            if (added < 0) {
                tt_ImageList_Destroy(h);
                if (mask_dib) pDo(mask_dib);
                pDo(color_dib);
                return E_FAIL;
            }
        }
    }

    if (mask_dib) pDo(mask_dib);
    pDo(color_dib);
    if (imagelist *rp = il(h); rp && hdr.max_count > 0) rp->max_images = (int)hdr.max_count;

    for (int i = 0; i < 4; i++) {
        if (hdr.overlay[i] >= 0 && hdr.overlay[i] < (int)hdr.count)
            tt_ImageList_SetOverlayImage(h, hdr.overlay[i], i + 1);
    }
    if (has_v6_ext && dwFlags == ILP_NORMAL_) {
        for (int i = 0; i < 11; i++) {
            if (ext.overlay[i] >= 0 && ext.overlay[i] < (int)hdr.count)
                tt_ImageList_SetOverlayImage(h, ext.overlay[i], i + 5);
        }
    }
    *out_himl = h;
    return S_OK;
}
} // namespace

static WINAPI BOOL tt_ImageList_Write(void *h, void *pstm_ptr)
{
    return il_write_stream(h, ILP_DOWNLEVEL_, pstm_ptr) == S_OK ? TRUE : FALSE;
}

static WINAPI HRESULT tt_ImageList_WriteEx(void *h, DWORD dwFlags, void *pstm_ptr)
{
    return il_write_stream(h, dwFlags, pstm_ptr);
}

static WINAPI void *tt_ImageList_Read(void *pstm_ptr)
{
    void *h = nullptr;
    return il_read_stream(ILP_NORMAL_, pstm_ptr, &h) == S_OK ? h : NULL;
}

static WINAPI HRESULT tt_ImageList_ReadEx(DWORD dwFlags, void *pstm_ptr, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (dwFlags != ILP_NORMAL_ && dwFlags != ILP_DOWNLEVEL_) return E_INVALIDARG;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    if (!iml_iid_supported(&g)) return E_NOINTERFACE;
    void *h = nullptr;
    HRESULT hr = il_read_stream(dwFlags, pstm_ptr, &h);
    if (hr < 0) return hr;
    if (!tt::com_poke_ptr_ms(ppv, h)) {
        iml_Release(static_cast<com_IImageList *>(h));
        return E_POINTER;
    }
    return S_OK;
}

/* comctl32 v6 DrawShadowText: soft alpha-blended shadow at (ixOffset, iyOffset) + foreground text */
static WINAPI int tt_DrawShadowText(HDC hdc, LPCWSTR pszText, UINT cch, RECT *prc, DWORD dwFlags,
                                    COLORREF crText, COLORREF crShadow, int ixOffset, int iyOffset)
{
    constexpr DWORD DT_CENTER_ = 0x00000001u, DT_RIGHT_ = 0x00000002u;
    constexpr DWORD DT_VCENTER_ = 0x00000004u, DT_BOTTOM_ = 0x00000008u;
    constexpr DWORD DT_SINGLELINE_ = 0x00000020u, DT_NOCLIP_ = 0x00000100u;
    constexpr DWORD DT_CALCRECT_ = 0x00000400u, DT_MODIFYSTRING_ = 0x00010000u;

    if (!hdc || !pszText || !prc) return 0;
    bool calc_only = (dwFlags & DT_CALCRECT_) != 0;
    RECT rc = {};
    if (!tt_peek_copy(&rc, prc, sizeof(RECT)) || (calc_only && !tt_mem_writable(prc, sizeof(RECT))))
        return 0;

    if (cch != (UINT)-1 && (cch == 0 || cch > (UINT)INT_MAX)) return 0;
    std::u16string text_snap;
    if (cch == (UINT)-1) {
        if (!tt_peek_guest_wstr(pszText, text_snap) || text_snap.empty()) return 0;
    } else {
        size_t actual_len = 0;
        if (!tt_safe_wcsnlen(pszText, (size_t)cch, &actual_len) || actual_len == 0) return 0;
        if (!tt::try_str_reset_resize(text_snap, actual_len)) return 0;
        if (!tt_peek_copy(&text_snap[0], pszText, actual_len * sizeof(WCHAR))) return 0;
        size_t nul_pos = text_snap.find(u'\0');
        if (nul_pos != std::u16string::npos) text_snap.resize(nul_pos);
        if (text_snap.empty()) return 0;
    }
    int n = (int)std::min(text_snap.size(), (size_t)INT_MAX);
    const WCHAR *snap_w = (const WCHAR *)text_snap.c_str();

    typedef int (WINAPI *dtw_t)(HDC, LPCWSTR, int, RECT *, UINT);
    typedef int (WINAPI *sbm_t)(HDC, int);
    typedef COLORREF (WINAPI *stc_t)(HDC, COLORREF);
    typedef HANDLE (WINAPI *gco_t)(HDC, UINT);
    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HANDLE (WINAPI *cdib_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    typedef HANDLE (WINAPI *so_t)(HDC, HANDLE);
    typedef BOOL (WINAPI *dd_t)(HDC);
    typedef BOOL (WINAPI *do_t)(HANDLE);
    struct BLENDFUNCTION_ { BYTE BlendOp, BlendFlags, SourceConstantAlpha, AlphaFormat; };
    static_assert(sizeof(BLENDFUNCTION_) == 4, "BLENDFUNCTION size");
    typedef BOOL (WINAPI *ab_t)(HDC, int, int, int, int, HDC, int, int, int, int, BLENDFUNCTION_);

    auto pDtw = (dtw_t)U32_FN("DrawTextW");
    auto pSbm = (sbm_t)G32_FN("SetBkMode");
    auto pStc = (stc_t)G32_FN("SetTextColor");
    if (!pDtw || !pSbm || !pStc) return 0;

    dwFlags &= ~DT_MODIFYSTRING_;
    if (calc_only) {
        int r = pDtw(hdc, snap_w, n, &rc, dwFlags);
        if (!tt_poke_copy(prc, &rc, sizeof(RECT))) return 0;
        return r;
    }

    int old_bk = pSbm(hdc, 1 /* TRANSPARENT */);
    if (old_bk == 0) return 0;
    COLORREF old_clr = pStc(hdc, crText);

    RECT calc = rc;
    int measured_h = pDtw(hdc, snap_w, n, &calc, dwFlags | DT_CALCRECT_);
    if (measured_h <= 0) {
        pStc(hdc, old_clr);
        pSbm(hdc, old_bk);
        return 0;
    }

    int64_t calc_w = (int64_t)calc.right - (int64_t)calc.left;
    int64_t calc_h = (int64_t)calc.bottom - (int64_t)calc.top;
    int64_t rc_w = (int64_t)rc.right - (int64_t)rc.left;
    int64_t rc_h = (int64_t)rc.bottom - (int64_t)rc.top;
    int64_t bx0 = rc.left;
    if (dwFlags & DT_CENTER_) bx0 = (int64_t)rc.left + (rc_w - calc_w) / 2;
    else if (dwFlags & DT_RIGHT_) bx0 = (int64_t)rc.right - calc_w;
    int64_t by0 = rc.top;
    if ((dwFlags & DT_SINGLELINE_) && (dwFlags & DT_VCENTER_)) by0 = (int64_t)rc.top + (rc_h - calc_h) / 2;
    else if ((dwFlags & DT_SINGLELINE_) && (dwFlags & DT_BOTTOM_)) by0 = (int64_t)rc.bottom - calc_h;
    int64_t bx1 = bx0 + calc_w;
    int64_t by1 = by0 + calc_h;
    if (!(dwFlags & DT_NOCLIP_)) {
        if (bx0 < rc.left) bx0 = rc.left;
        if (by0 < rc.top) by0 = rc.top;
        if (bx1 > rc.right) bx1 = rc.right;
        if (by1 > rc.bottom) by1 = rc.bottom;
    }

    if (bx1 > bx0 && by1 > by0) {
        constexpr int pad = 2;
        int64_t ox64 = bx0 - pad, oy64 = by0 - pad;
        int64_t dw64 = (bx1 - bx0) + 2 * pad, dh64 = (by1 - by0) + 2 * pad;
        int64_t dx64 = ox64 + (int64_t)ixOffset, dy64 = oy64 + (int64_t)iyOffset;
        uint64_t pixels64 = 0;

        auto pGco = (gco_t)G32_FN("GetCurrentObject");
        auto pCcdc = (ccdc_t)G32_FN("CreateCompatibleDC");
        auto pCdib = (cdib_t)G32_FN("CreateDIBSection");
        auto pSo = (so_t)G32_FN("SelectObject");
        auto pDd = (dd_t)G32_FN("DeleteDC");
        auto pDo = (do_t)G32_FN("DeleteObject");
        auto pAb = (ab_t)G32_FN("GdiAlphaBlend");

        bool drew_shadow = false;
        if (pGco && pCcdc && pCdib && pSo && pDd && pDo && pAb &&
            dw64 > 0 && dh64 > 0 && dw64 <= 8192 && dh64 <= 8192 &&
            tt::checked_mul((uint64_t)dw64, (uint64_t)dh64, &pixels64) && pixels64 <= 16ull * 1024ull * 1024ull &&
            ox64 >= (int64_t)INT_MIN / 2 && ox64 <= (int64_t)INT_MAX / 2 &&
            oy64 >= (int64_t)INT_MIN / 2 && oy64 <= (int64_t)INT_MAX / 2 &&
            dx64 >= (int64_t)INT_MIN / 2 && dx64 <= (int64_t)INT_MAX / 2 &&
            dy64 >= (int64_t)INT_MIN / 2 && dy64 <= (int64_t)INT_MAX / 2) {
            int dw = (int)dw64, dh = (int)dh64;
            HDC memdc = pCcdc(hdc);
            struct { DWORD biSize; LONG w, h; WORD planes, bpp; DWORD comp, img; LONG xp, yp; DWORD cu, ci; } bi = {
                40, dw, -dh, 1, 32, 0, 0, 0, 0, 0, 0
            };
            void *bits_ptr = nullptr;
            HANDLE dib = memdc ? pCdib(memdc, &bi, 0, &bits_ptr, NULL, 0) : NULL;
            if (dib && bits_ptr) {
                HANDLE old_bmp = pSo(memdc, dib);
                HANDLE hfont = pGco(hdc, 6 /* OBJ_FONT */);
                HANDLE old_font = hfont ? pSo(memdc, hfont) : NULL;
                uint32_t *bits = (uint32_t *)bits_ptr;
                memset(bits, 0, (size_t)pixels64 * sizeof(uint32_t));
                pSbm(memdc, 1 /* TRANSPARENT */);
                pStc(memdc, 0x00FFFFFFu);
                auto clamp32 = [](int64_t v) -> LONG {
                    if (v < (int64_t)INT_MIN / 2) return INT_MIN / 2;
                    if (v > (int64_t)INT_MAX / 2) return INT_MAX / 2;
                    return (LONG)v;
                };
                RECT drc = {
                    clamp32((int64_t)rc.left - ox64), clamp32((int64_t)rc.top - oy64),
                    clamp32((int64_t)rc.right - ox64), clamp32((int64_t)rc.bottom - oy64)
                };
                pDtw(memdc, snap_w, n, &drc, dwFlags);

                uint8_t *cov = (uint8_t *)malloc((size_t)pixels64);
                if (cov) {
                for (size_t i = 0; i < (size_t)pixels64; i++) {
                    uint32_t px = bits[i];
                    uint8_t r = (uint8_t)((px >> 16) & 0xFFu);
                    uint8_t g = (uint8_t)((px >> 8) & 0xFFu);
                    uint8_t b = (uint8_t)(px & 0xFFu);
                    cov[i] = std::max(r, std::max(g, b));
                }

                uint32_t sr = crShadow & 0xFFu;
                uint32_t sg = (crShadow >> 8) & 0xFFu;
                uint32_t sb = (crShadow >> 16) & 0xFFu;
                static const uint32_t k3[3][3] = { { 1, 2, 1 }, { 2, 8, 2 }, { 1, 2, 1 } };
                for (int y = 0; y < dh; y++) {
                    for (int x = 0; x < dw; x++) {
                        uint32_t acc = 0;
                        for (int ky = -1; ky <= 1; ky++) {
                            int yy = y + ky;
                            if (yy < 0 || yy >= dh) continue;
                            const uint8_t *row = cov + (size_t)yy * (size_t)dw;
                            for (int kx = -1; kx <= 1; kx++) {
                                int xx = x + kx;
                                if (xx < 0 || xx >= dw) continue;
                                acc += (uint32_t)row[xx] * k3[ky + 1][kx + 1];
                            }
                        }
                        if (acc == 0) {
                            bits[(size_t)y * (size_t)dw + (size_t)x] = 0;
                        } else {
                            uint32_t a = (acc * 200u + 2550u) / 5100u;
                            if (a > 255u) a = 255u;
                            uint32_t tr = sr * a + 128u, tg = sg * a + 128u, tb = sb * a + 128u;
                            uint32_t pr = (tr + (tr >> 8)) >> 8;
                            uint32_t pg = (tg + (tg >> 8)) >> 8;
                            uint32_t pb = (tb + (tb >> 8)) >> 8;
                            bits[(size_t)y * (size_t)dw + (size_t)x] = (a << 24) | (pr << 16) | (pg << 8) | pb;
                        }
                    }
                }
                free(cov);

                BLENDFUNCTION_ bf = { 0 /* AC_SRC_OVER */, 0, 255, 1 /* AC_SRC_ALPHA */ };
                drew_shadow = pAb(hdc, (int)dx64, (int)dy64, dw, dh, memdc, 0, 0, dw, dh, bf) != FALSE;
                }

                if (old_font) pSo(memdc, old_font);
                pSo(memdc, old_bmp);
                pDo(dib);
            } else if (dib) {
                pDo(dib);
            }
            if (memdc) pDd(memdc);
        }

        if (!drew_shadow) {
            auto clamp32 = [](int64_t v) -> LONG {
                if (v < (int64_t)INT_MIN / 2) return INT_MIN / 2;
                if (v > (int64_t)INT_MAX / 2) return INT_MAX / 2;
                return (LONG)v;
            };
            RECT srect = {
                clamp32((int64_t)rc.left + ixOffset), clamp32((int64_t)rc.top + iyOffset),
                clamp32((int64_t)rc.right + ixOffset), clamp32((int64_t)rc.bottom + iyOffset)
            };
            pStc(hdc, crShadow);
            pDtw(hdc, snap_w, n, &srect, dwFlags);
        }
    }

    pStc(hdc, crText);
    int ret = pDtw(hdc, snap_w, n, &rc, dwFlags);
    pStc(hdc, old_clr);
    pSbm(hdc, old_bk);
    return ret;
}

static WINAPI void tt_GetEffectiveClientRect(HWND hWnd, RECT *lprc, const int *lpInfo)
{
    if (!lprc || !tt_mem_writable(lprc, sizeof(RECT))) return;
    typedef BOOL (WINAPI *gcr_t)(HWND, RECT *);
    typedef HWND (WINAPI *gdi_t)(HWND, int);
    typedef BOOL (WINAPI *isv_t)(HWND);
    typedef BOOL (WINAPI *gwr_t)(HWND, RECT *);
    typedef int (WINAPI *mwp_t)(HWND, HWND, POINT *, UINT);
    auto pGcr = (gcr_t)U32_FN("GetClientRect");
    auto pGdi = (gdi_t)U32_FN("GetDlgItem");
    auto pIsv = (isv_t)U32_FN("IsWindowVisible");
    auto pGwr = (gwr_t)U32_FN("GetWindowRect");
    auto pMwp = (mwp_t)U32_FN("MapWindowPoints");
    if (!pGcr || !pGcr(hWnd, lprc)) return;
    if (!lpInfo) return;
    /* lpInfo is pairs of (show_flag, ctrl_id), terminated by (0, 0); skip first 2 ints (menu/main) per Windows */
    size_t n_info = 0;
    for (const int *p = lpInfo + 2; n_info < 4096 && tt_mem_readable(p, 2 * sizeof(int)) && (p[0] || p[1]); p += 2, n_info++) {
        if (!p[0]) continue;
        HWND child = pGdi ? pGdi(hWnd, p[1]) : NULL;
        if (!child || (pIsv && !pIsv(child))) continue;
        RECT wr = {};
        if (!pGwr || !pGwr(child, &wr)) continue;
        if (pMwp) pMwp(NULL, hWnd, (POINT *)&wr, 2);
        if (wr.left <= lprc->left && wr.right >= lprc->right) {
            if (wr.top <= lprc->top && wr.bottom > lprc->top) lprc->top = wr.bottom;
            else if (wr.bottom >= lprc->bottom && wr.top < lprc->bottom) lprc->bottom = wr.top;
        } else if (wr.top <= lprc->top && wr.bottom >= lprc->bottom) {
            if (wr.left <= lprc->left && wr.right > lprc->left) lprc->left = wr.right;
            else if (wr.right >= lprc->right && wr.left < lprc->right) lprc->right = wr.left;
        }
    }
}

static WINAPI BOOL tt_ShowHideMenuCtl(HWND hWnd, UINT_PTR uFlags, int *lpInfo)
{
    if (!hWnd || !lpInfo) return FALSE;
    typedef HANDLE (WINAPI *gm_t)(HWND);
    typedef DWORD (WINAPI *cmi_t)(HANDLE, UINT, UINT);
    typedef HWND (WINAPI *gdi_t)(HWND, int);
    typedef BOOL (WINAPI *sw_t)(HWND, int);
    auto pGm = (gm_t)U32_FN("GetMenu");
    auto pCmi = (cmi_t)U32_FN("CheckMenuItem");
    auto pGdi = (gdi_t)U32_FN("GetDlgItem");
    auto pSw = (sw_t)U32_FN("ShowWindow");
    HANDLE hmenu = pGm ? pGm(hWnd) : NULL;
    if (!hmenu) { tt_set_last_error(1401 /* ERROR_INVALID_MENU_HANDLE */); return FALSE; }
    size_t n_info = 0;
    for (int *p = lpInfo + 2; n_info < 4096 && tt_mem_readable(p, 2 * sizeof(int)) && (p[0] || p[1]); p += 2, n_info++) {
        if ((UINT_PTR)(UINT)p[0] == uFlags) {
            HWND child = pGdi ? pGdi(hWnd, p[1]) : NULL;
            if (!child) return FALSE;
            BOOL checked = FALSE;
            if (hmenu && pCmi) {
                DWORD prev = pCmi(hmenu, (UINT)uFlags, 0 /* MF_BYCOMMAND | MF_UNCHECKED */);
                checked = !(prev & 8 /* MF_CHECKED */);
                pCmi(hmenu, (UINT)uFlags, checked ? 8u /* MF_CHECKED */ : 0u);
            }
            if (pSw) pSw(child, checked ? 5 /* SW_SHOW */ : 0 /* SW_HIDE */);
            return TRUE;
        }
    }
    return FALSE;
}

static WINAPI void tt_MenuHelp(UINT uMsg, WPARAM wParam, LPARAM lParam, HANDLE hMainMenu, HINSTANCE hInst, HWND hwndStatus, UINT *lpwIDs)
{
    if (uMsg != 0x011F /* WM_MENUSELECT */ || !hwndStatus || !lpwIDs) return;
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    typedef int (WINAPI *ls_t)(HINSTANCE, UINT, WCHAR *, int);
    auto pSm = (sm_t)U32_FN("SendMessageW");
    auto pLs = (ls_t)U32_FN("LoadStringW");
    if (!pSm) return;
    UINT flags = (UINT)((wParam >> 16) & 0xFFFFu);
    UINT item = (UINT)(wParam & 0xFFFFu);
    if (flags == 0xFFFFu && !lParam) {
        pSm(hwndStatus, 0x0409 /* SB_SIMPLE */, FALSE, 0);
        return;
    }
    pSm(hwndStatus, 0x0409 /* SB_SIMPLE */, TRUE, 0);
    WCHAR buf[256] = {};
    UINT id = 0;
    if (flags & 0x0010u /* MF_POPUP */) {
        if ((HANDLE)lParam == hMainMenu && tt_mem_readable(lpwIDs, 2 * sizeof(UINT))) id = lpwIDs[1] + item;
    } else if (!(flags & 0x0800u /* MF_SEPARATOR */)) {
        if (tt_mem_readable(lpwIDs, sizeof(UINT))) id = lpwIDs[0] + item;
    }
    if (id && pLs) pLs(hInst, id, buf, 256);
    pSm(hwndStatus, 0x040B /* SB_SETTEXTW */, 255 /* SB_SIMPLEID */ | 0x0100 /* SBT_NOBORDERS */, (LPARAM)buf);
}

static pthread_mutex_t g_draglist_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HWND, bool> g_draglists;
static uint32_t g_draglist_count = 0;

extern "C" void tt_comctl32_window_destroyed(HWND h)
{
    if (!h || __builtin_expect(__atomic_load_n(&g_draglist_count, __ATOMIC_ACQUIRE) == 0, 1)) return;
    tt::SysvScopedLock l(g_draglist_lock);
    if (g_draglists.erase(h))
        __atomic_store_n(&g_draglist_count, (uint32_t)g_draglists.size(), __ATOMIC_RELEASE);
}

static WINAPI BOOL tt_MakeDragList(HWND hLB)
{
    if (!tt_window_get(hLB)) return FALSE;
    typedef UINT (WINAPI *rwm_t)(LPCWSTR);
    auto pRwm = (rwm_t)U32_FN("RegisterWindowMessageW");
    if (pRwm) {
        static const WCHAR msg[] = { 'c','o','m','m','c','t','r','l','_','D','r','a','g','L','i','s','t','M','s','g',0 };
        pRwm(msg);
    }
    tt::SysvScopedLock l(g_draglist_lock);
    auto it = g_draglists.find(hLB);
    if (it == g_draglists.end()) {
        if (!tt::try_hash_insert_probe(g_draglists)) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return FALSE; }
        g_draglists.emplace(hLB, true);
    } else {
        it->second = true;
    }
    __atomic_store_n(&g_draglist_count, (uint32_t)g_draglists.size(), __ATOMIC_RELEASE);
    return TRUE;
}

static WINAPI int tt_LBItemFromPt(HWND hLB, POINT pt, BOOL bAutoScroll)
{
    if (!tt_window_get(hLB)) { tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */); return -1; }
    typedef BOOL (WINAPI *stc_t)(HWND, POINT *);
    typedef BOOL (WINAPI *gcr_t)(HWND, RECT *);
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    auto pStc = (stc_t)U32_FN("ScreenToClient");
    auto pGcr = (gcr_t)U32_FN("GetClientRect");
    auto pSm = (sm_t)U32_FN("SendMessageW");
    if (!pStc || !pGcr || !pSm) return -1;
    POINT client = pt;
    pStc(hLB, &client);
    RECT rc = {};
    pGcr(hLB, &rc);
    if (client.x < rc.left || client.x >= rc.right || client.y < rc.top || client.y >= rc.bottom) {
        if (bAutoScroll && client.x >= rc.left && client.x < rc.right) {
            int top = (int)pSm(hLB, 0x018E /* LB_GETTOPINDEX */, 0, 0);
            if (client.y < rc.top && top > 0) pSm(hLB, 0x0197 /* LB_SETTOPINDEX */, (WPARAM)(top - 1), 0);
            else if (client.y >= rc.bottom) pSm(hLB, 0x0197 /* LB_SETTOPINDEX */, (WPARAM)(top + 1), 0);
        }
        return -1;
    }
    LRESULT res = pSm(hLB, 0x01A9 /* LB_ITEMFROMPOINT */, 0, (LPARAM)(((DWORD)(WORD)client.y << 16) | (WORD)client.x));
    return ((res >> 16) & 0xFFFF) ? -1 : (int)(res & 0xFFFF);
}

static WINAPI void tt_DrawInsert(HWND handParent, HWND hLB, int nItem)
{
    if (!tt_window_get(handParent)) {
        tt_set_last_error(handParent ? ERROR_INVALID_HANDLE : 1400 /* ERROR_INVALID_WINDOW_HANDLE */);
        return;
    }
    if (!tt_window_get(hLB)) { tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */); return; }
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    typedef BOOL (WINAPI *gwr_t)(HWND, RECT *);
    typedef int (WINAPI *mwp_t)(HWND, HWND, POINT *, UINT);
    typedef HDC (WINAPI *gdc_t)(HWND);
    typedef int (WINAPI *rdc_t)(HWND, HDC);
    typedef BOOL (WINAPI *ir_t)(HWND, const RECT *, BOOL);
    auto pSm = (sm_t)U32_FN("SendMessageW");
    auto pGwr = (gwr_t)U32_FN("GetWindowRect");
    auto pMwp = (mwp_t)U32_FN("MapWindowPoints");
    auto pGdc = (gdc_t)U32_FN("GetDC");
    auto pRdc = (rdc_t)U32_FN("ReleaseDC");
    auto pIr = (ir_t)U32_FN("InvalidateRect");
    RECT lbrc = {};
    if (!pGwr || !pGwr(hLB, &lbrc)) return;
    if (pMwp) pMwp(NULL, handParent, (POINT *)&lbrc, 2);
    RECT band = { lbrc.left - 16, lbrc.top - 8, lbrc.left, lbrc.bottom + 8 };
    if (pIr) pIr(handParent, &band, TRUE);
    if (nItem < 0 || !pSm || !pGdc || !pRdc) return;
    RECT irc = {};
    if (pSm(hLB, 0x0198 /* LB_GETITEMRECT */, (WPARAM)nItem, (LPARAM)&irc) == -1) return;
    int y = lbrc.top + irc.top;
    HDC dc = pGdc(handParent);
    if (dc) {
        fill_bk(dc, lbrc.left - 12, y - 2, 10, 4, 0x000000);
        pRdc(handParent, dc);
    }
}

/* MRU list (ordinals 151-157, 167, 169, 400-404) */
namespace {
enum { MRU_BINARY_ = 1, MRU_CACHEWRITE_ = 2 };
struct MRUINFOA_ {
    DWORD cbSize;
    UINT uMax;
    UINT fFlags;
    HANDLE hKey;
    LPCSTR lpszSubKey;
    void *lpfnCompare;
};
struct MRUINFOW_ {
    DWORD cbSize;
    UINT uMax;
    UINT fFlags;
    HANDLE hKey;
    LPCWSTR lpszSubKey;
    void *lpfnCompare;
};
struct mru_slot {
    bool used = false;
    std::vector<BYTE> data;   /* NUL-terminated UTF-16 for string, raw bytes for binary */
};
struct mru_list {
    uint32_t magic = 0x55524D43u; /* "CMRU" */
    uint64_t gen = 0;         /* bumped on every mutation to detect TOCTOU across lock drops */
    UINT max_items = 0;
    UINT flags = 0;
    bool unicode = false;
    bool dirty = false;
    HANDLE reg_key = nullptr;
    void *cmp_fn = nullptr;
    std::string order;        /* most-recent first; each char is 'a' + slot */
    mru_slot slots[29];
};
pthread_mutex_t g_mru_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<HANDLE, mru_list *> g_mrus;


void mru_write_order(mru_list *m)
{
    if (!m->reg_key) return;
    typedef LONG (WINAPI *rsv_t)(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
    auto pSet = (rsv_t)A32_FN("RegSetValueExW");
    if (!pSet) return;
    std::u16string worder;
    worder.reserve(m->order.size() + 1);
    for (char c : m->order) worder.push_back((char16_t)(unsigned char)c);
    pSet(m->reg_key, (LPCWSTR)u"MRUList", 0, 1 /* REG_SZ */, (const BYTE *)worder.c_str(), (DWORD)((worder.size() + 1) * sizeof(WCHAR)));
    m->dirty = false;
}

void mru_write_slot(mru_list *m, int slot)
{
    if (!m->reg_key || slot < 0 || slot >= 29) return;
    typedef LONG (WINAPI *rsv_t)(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
    auto pSet = (rsv_t)A32_FN("RegSetValueExW");
    if (!pSet) return;
    WCHAR name[2] = { (WCHAR)(u'a' + slot), 0 };
    const auto &d = m->slots[slot].data;
    DWORD type = (m->flags & MRU_BINARY_) ? 3 /* REG_BINARY */ : 1 /* REG_SZ */;
    pSet(m->reg_key, name, 0, type, d.empty() ? (const BYTE *)"" : d.data(), (DWORD)d.size());
}

void mru_load_from_reg(mru_list *m)
{
    if (!m->reg_key) return;
    typedef LONG (WINAPI *rqv_t)(HANDLE, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
    auto pQry = (rqv_t)A32_FN("RegQueryValueExW");
    if (!pQry) return;
    WCHAR obuf[64] = {};
    DWORD otype = 0, osz = sizeof(obuf);
    if (pQry(m->reg_key, (LPCWSTR)u"MRUList", nullptr, &otype, (BYTE *)obuf, &osz) != 0 || otype != 1)
        return;
    size_t nchars = osz / sizeof(WCHAR);
    for (size_t i = 0; i < nchars && obuf[i] && m->order.size() < m->max_items; i++) {
        int slot = (int)obuf[i] - 'a';
        if (slot < 0 || slot >= (int)m->max_items || m->slots[slot].used) continue;
        WCHAR name[2] = { (WCHAR)obuf[i], 0 };
        DWORD vtype = 0, vsz = 0;
        if (pQry(m->reg_key, name, nullptr, &vtype, nullptr, &vsz) != 0) continue;
        std::unique_ptr<BYTE[]> tmp(vsz ? new (std::nothrow) BYTE[vsz] : nullptr);
        if (vsz > 0 && !tmp) continue;
        DWORD got_sz = vsz;
        if (vsz > 0 && pQry(m->reg_key, name, nullptr, &vtype, tmp.get(), &got_sz) != 0) continue;
        std::vector<BYTE> buf;
        if (got_sz > 0) buf.assign(tmp.get(), tmp.get() + got_sz);
        if (!(m->flags & MRU_BINARY_)) {
            /* Pad odd byte lengths before ensuring a 2-byte WCHAR NUL terminator so WCHAR reads never over-read. */
            if (buf.size() & 1u) buf.push_back(0);
            if (buf.size() < 2 || buf[buf.size() - 2] != 0 || buf[buf.size() - 1] != 0) {
                buf.push_back(0); buf.push_back(0);
            }
        }
        m->slots[slot].used = true;
        m->slots[slot].data = std::move(buf);
        m->order.push_back((char)('a' + slot));
    }
}

HANDLE mru_create_impl(const void *lpmi_ptr, bool unicode)
{
    DWORD saved_err = tt_get_last_error();
    if (!lpmi_ptr) return NULL;
    HANDLE hKey = nullptr;
    UINT uMax = 0, fFlags = 0;
    void *cmp = nullptr;
    std::u16string subkey;
    if (unicode) {
        const MRUINFOW_ *mi = (const MRUINFOW_ *)lpmi_ptr;
        if (!tt_mem_readable(mi, sizeof *mi) || !mi->hKey || !mi->lpszSubKey) { tt_set_last_error(saved_err); return NULL; }
        if (!tt_peek_guest_wstr(mi->lpszSubKey, subkey)) { tt_set_last_error(saved_err); return NULL; }
        hKey = mi->hKey; uMax = mi->uMax; fFlags = mi->fFlags; cmp = mi->lpfnCompare;
    } else {
        const MRUINFOA_ *mi = (const MRUINFOA_ *)lpmi_ptr;
        if (!tt_mem_readable(mi, sizeof *mi) || !mi->hKey || !mi->lpszSubKey) { tt_set_last_error(saved_err); return NULL; }
        std::string sa;
        if (!tt_peek_guest_astr(mi->lpszSubKey, sa)) { tt_set_last_error(saved_err); return NULL; }
        WCHAR *w = tt_acp2w(sa.c_str(), -1);
        if (!w) { tt_set_last_error(saved_err); return NULL; }
        size_t wn = tt_wcslen(w);
        if (!tt::try_str_reset_resize(subkey, wn)) { free(w); tt_set_last_error(saved_err); return NULL; }
        if (wn) memcpy(&subkey[0], w, wn * sizeof(WCHAR));
        free(w);
        hKey = mi->hKey; uMax = mi->uMax; fFlags = mi->fFlags; cmp = mi->lpfnCompare;
    }

    typedef LONG (WINAPI *rck_t)(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, void *, HANDLE *, DWORD *);
    auto pCreateKey = (rck_t)A32_FN("RegCreateKeyExW");
    HANDLE reg_key = nullptr;
    if (pCreateKey) {
        DWORD disp = 0;
        if (pCreateKey(hKey, (LPCWSTR)subkey.c_str(), 0, nullptr, 0, 0x000F003F /* KEY_ALL_ACCESS */, nullptr, &reg_key, &disp) != 0) {
            tt_set_last_error(saved_err);
            return NULL;
        }
    }

    mru_list *m = new (std::nothrow) mru_list();
    if (!m) {
        if (reg_key) { typedef LONG (WINAPI *rclk_t)(HANDLE); if (auto pClose = (rclk_t)A32_FN("RegCloseKey")) pClose(reg_key); }
        tt_set_last_error(saved_err);
        return NULL;
    }
    m->max_items = uMax > 29 ? 29 : uMax;
    m->flags = fFlags;
    m->unicode = unicode;
    m->reg_key = reg_key;
    m->cmp_fn = cmp;
    if (m->max_items > 0) mru_load_from_reg(m);
    bool inserted = false;
    {
        tt::SysvScopedLock l(g_mru_lock);
        if (tt::try_hash_insert_probe(g_mrus)) {
            g_mrus[(HANDLE)m] = m;
            inserted = true;
        }
    }
    if (!inserted) {
        if (m->reg_key) { typedef LONG (WINAPI *rclk_t)(HANDLE); if (auto pClose = (rclk_t)A32_FN("RegCloseKey")) pClose(m->reg_key); }
        delete m;
        tt_set_last_error(saved_err);
        return NULL;
    }
    tt_set_last_error(saved_err);
    return (HANDLE)m;
}

struct mru_cand {
    int slot;
    size_t order_pos;
    std::vector<BYTE> data;
};

struct MruStrState {
    std::u16string sw;
    std::string sa;
    std::vector<mru_cand> cands;
};

struct MruBinState {
    BYTE *in_buf = nullptr;
    std::vector<mru_cand> cands;
    ~MruBinState() { free(in_buf); }
};

void mru_free_scratch(void *q)
{
    if (q && !tt_unwind_ending) tt_heap_free(q);
}

BYTE *mru_stage_pair(size_t a_bytes, size_t b_bytes, size_t *off_b)
{
    size_t a_pad = 0, total = 0;
    if (!tt::checked_add(a_bytes, (size_t)15u, &a_pad)) return nullptr;
    a_pad &= ~(size_t)15u;
    if (!tt::checked_add(a_pad, b_bytes, &total)) return nullptr;
    BYTE *buf = (BYTE *)tt_heap_alloc(total, false);
    if (!buf) return nullptr;
    *off_b = a_pad;
    return buf;
}

bool mru_snapshot_cands_locked(const mru_list *m, std::vector<mru_cand> &cands)
{
    for (size_t i = 0; i < m->order.size(); i++) {
        int s = m->order[i] - 'a';
        if (s < 0 || s >= 29 || !m->slots[s].used) continue;
        if (!tt::try_vec_grow(cands, cands.size() + 1u)) return false;
        std::vector<BYTE> data_copy;
        if (!m->slots[s].data.empty()) {
            if (!tt::try_vec_grow(data_copy, m->slots[s].data.size())) return false;
            data_copy.assign(m->slots[s].data.begin(), m->slots[s].data.end());
        }
        cands.push_back({ s, i, std::move(data_copy) });
    }
    return true;
}

int mru_find_match_unlocked(const std::vector<mru_cand> &cands, void *cmp_fn, bool unicode,
                            const std::u16string &sw, const std::string &sa, size_t *out_pos)
{
    for (const auto &c : cands) {
        const WCHAR *cw = c.data.size() >= sizeof(WCHAR) ? (const WCHAR *)c.data.data() : (const WCHAR *)u"";
        size_t cw_max = c.data.size() / sizeof(WCHAR);
        size_t cw_len = 0;
        while (cw_len < cw_max && cw[cw_len]) cw_len++;
        bool eq = false;
        if (cmp_fn) {
            if (!tt_code_callable(cmp_fn)) return -1;
            if (unicode) {
                typedef int (WINAPI *cmpw_t)(LPCWSTR, LPCWSTR);
                size_t a_bytes = (sw.size() + 1u) * sizeof(WCHAR);
                size_t b_bytes = (cw_len + 1u) * sizeof(WCHAR);
                size_t off_b = 0;
                BYTE *buf = mru_stage_pair(a_bytes, b_bytes, &off_b);
                if (!buf) continue;
                memcpy(buf, sw.c_str(), a_bytes);
                if (cw_len) memcpy(buf + off_b, cw, cw_len * sizeof(WCHAR));
                WCHAR z = 0;
                memcpy(buf + off_b + cw_len * sizeof(WCHAR), &z, sizeof z);
                int r;
                {
                    tt::UnwindUndo buf_undo(buf, mru_free_scratch);
                    { tt::AppCall app; r = ((cmpw_t)cmp_fn)((LPCWSTR)buf, (LPCWSTR)(buf + off_b)); }
                    buf_undo.end();
                }
                tt_heap_free(buf);
                eq = (r == 0);
            } else {
                typedef int (WINAPI *cmpa_t)(LPCSTR, LPCSTR);
                char *ca = cw_len ? tt_w2acp(cw, (int)cw_len) : nullptr;
                if (cw_len && !ca) continue;
                size_t a_bytes = sa.size() + 1u;
                size_t b_bytes = ca ? (strlen(ca) + 1u) : 1u;
                size_t off_b = 0;
                BYTE *buf = mru_stage_pair(a_bytes, b_bytes, &off_b);
                if (!buf) { free(ca); continue; }
                memcpy(buf, sa.c_str(), a_bytes);
                if (ca) memcpy(buf + off_b, ca, b_bytes);
                else buf[off_b] = '\0';
                free(ca);
                int r;
                {
                    tt::UnwindUndo buf_undo(buf, mru_free_scratch);
                    { tt::AppCall app; r = ((cmpa_t)cmp_fn)((LPCSTR)buf, (LPCSTR)(buf + off_b)); }
                    buf_undo.end();
                }
                tt_heap_free(buf);
                eq = (r == 0);
            }
        } else {
            const char16_t *a = sw.c_str(), *b = (const char16_t *)cw;
            size_t bi = 0;
            while (*a && bi < cw_len && tt_downcase16_hot(*a) == tt_downcase16_hot(b[bi])) { a++; bi++; }
            eq = (*a == 0 && bi == cw_len);
        }
        if (eq) {
            if (out_pos) *out_pos = c.order_pos;
            return c.slot;
        }
    }
    return -1;
}

int mru_find_bin_unlocked(const std::vector<mru_cand> &cands, void *cmp_fn,
                          const void *data, UINT cb, size_t *out_pos)
{
    static const BYTE empty_byte = 0;
    const void *a_ptr = data ? data : (const void *)&empty_byte;
    for (const auto &c : cands) {
        bool eq = false;
        if (cmp_fn) {
            if (!tt_code_callable(cmp_fn)) return -1;
            typedef int (WINAPI *cmpb_t)(const void *, const void *, UINT);
            UINT min_cb = std::min<UINT>(cb, (UINT)c.data.size());
            size_t a_bytes = cb ? (size_t)cb : 1u;
            size_t b_bytes = c.data.empty() ? 1u : c.data.size();
            size_t off_b = 0;
            BYTE *buf = mru_stage_pair(a_bytes, b_bytes, &off_b);
            if (!buf) continue;
            if (cb) memcpy(buf, a_ptr, cb); else buf[0] = 0;
            if (!c.data.empty()) memcpy(buf + off_b, c.data.data(), c.data.size()); else buf[off_b] = 0;
            int r;
            {
                tt::UnwindUndo buf_undo(buf, mru_free_scratch);
                { tt::AppCall app; r = ((cmpb_t)cmp_fn)(buf, buf + off_b, min_cb); }
                buf_undo.end();
            }
            tt_heap_free(buf);
            eq = (r == 0);
        } else {
            eq = (c.data.size() == cb) && (cb == 0 || memcmp(c.data.data(), a_ptr, cb) == 0);
        }
        if (eq) {
            if (out_pos) *out_pos = c.order_pos;
            return c.slot;
        }
    }
    return -1;
}

int mru_add_string_impl(HANDLE hMRU, const void *str_ptr, bool unicode)
{
    DWORD saved_err = tt_get_last_error();
    if (!hMRU) { tt_set_last_error(saved_err); return -1; }
    if (!str_ptr) {
        tt::SysvScopedLock l(g_mru_lock);
        bool valid = (g_mrus.find(hMRU) != g_mrus.end());
        tt_set_last_error(saved_err);
        return valid ? 0 : -1;
    }
    tt::Box<MruStrState> st;
    if (!st) { tt_set_last_error(saved_err); return -1; }
    if (unicode) {
        if (!tt_peek_guest_wstr((const WCHAR *)str_ptr, st->sw)) { tt_set_last_error(saved_err); return -1; }
        tt::A8 tmp((const WCHAR *)st->sw.c_str());
        if (!tmp.c_str()) { tt_set_last_error(saved_err); return -1; }
        size_t alen = strlen(tmp.c_str());
        if (!tt::try_str_reset_resize(st->sa, alen)) { tt_set_last_error(saved_err); return -1; }
        if (alen) memcpy(&st->sa[0], tmp.c_str(), alen);
    } else {
        if (!tt_peek_guest_astr((const char *)str_ptr, st->sa)) { tt_set_last_error(saved_err); return -1; }
        WCHAR *w = tt_acp2w(st->sa.c_str(), -1);
        if (!w) { tt_set_last_error(saved_err); return -1; }
        size_t wn = tt_wcslen(w);
        if (!tt::try_str_reset_resize(st->sw, wn)) { free(w); tt_set_last_error(saved_err); return -1; }
        if (wn) memcpy(&st->sw[0], w, wn * sizeof(WCHAR));
        free(w);
    }

    for (int attempt = 0; attempt < 4; attempt++) {
        st->cands.clear();
        void *cmp_fn = nullptr;
        bool list_unicode = unicode;
        uint64_t snap_gen = 0;
        {
            tt::SysvScopedLock l(g_mru_lock);
            auto it = g_mrus.find(hMRU);
            if (it == g_mrus.end()) { tt_set_last_error(saved_err); return -1; }
            mru_list *m = it->second;
            if (m->max_items == 0) { tt_set_last_error(saved_err); return -1; }
            snap_gen = m->gen;
            cmp_fn = m->cmp_fn;
            list_unicode = m->unicode;
            if (!mru_snapshot_cands_locked(m, st->cands)) { tt_set_last_error(saved_err); return -1; }
        }

        /* Run caller comparator outside g_mru_lock (fault/re-entrancy safe) */
        size_t found_pos = 0;
        int found_slot = mru_find_match_unlocked(st->cands, cmp_fn, list_unicode, st->sw, st->sa, &found_pos);

        tt::SysvScopedLock l(g_mru_lock);
        auto it = g_mrus.find(hMRU);
        if (it == g_mrus.end()) { tt_set_last_error(saved_err); return -1; }
        mru_list *m = it->second;
        if (m->max_items == 0) { tt_set_last_error(saved_err); return -1; }
        if (m->gen != snap_gen && attempt + 1 < 4) continue;

        int slot = -1;
        bool valid_found = found_slot >= 0 && found_slot < 29 && m->gen == snap_gen &&
                           m->slots[found_slot].used &&
                           m->order.find((char)('a' + found_slot)) != std::string::npos;
        if (valid_found) {
            slot = found_slot;
            size_t pos = m->order.find((char)('a' + slot));
            if (pos != std::string::npos) m->order.erase(m->order.begin() + (long)pos);
            m->order.insert(m->order.begin(), (char)('a' + slot));
        } else {
            size_t bytes = 0;
            if (!tt::checked_mul(st->sw.size() + 1, sizeof(WCHAR), &bytes)) {
                tt_set_last_error(saved_err);
                return -1;
            }
            if (m->order.size() < m->max_items) {
                for (int s = 0; s < (int)m->max_items; s++) {
                    if (!m->slots[s].used) { slot = s; break; }
                }
            }
            bool evict = false;
            if (slot < 0) {
                if (m->order.empty()) { tt_set_last_error(saved_err); return -1; }
                slot = m->order.back() - 'a';
                if (slot < 0 || slot >= 29) { tt_set_last_error(saved_err); return -1; }
                evict = true;
            }
            if (!tt::try_vec_grow(m->slots[slot].data, bytes) ||
                (!evict && !tt::try_str_reserve(m->order, m->order.size() + 1))) {
                tt_set_last_error(saved_err);
                return -1;
            }
            if (evict) m->order.pop_back();
            m->slots[slot].used = true;
            m->slots[slot].data.resize(bytes);
            memcpy(m->slots[slot].data.data(), st->sw.c_str(), bytes);
            m->order.insert(m->order.begin(), (char)('a' + slot));
            mru_write_slot(m, slot);
        }
        m->gen++;
        if (m->flags & MRU_CACHEWRITE_) m->dirty = true;
        else mru_write_order(m);
        tt_set_last_error(saved_err);
        return slot;
    }
    tt_set_last_error(saved_err);
    return -1;
}

int mru_enum_impl(HANDLE hMRU, int nItem, void *lpData, UINT uLen, bool unicode)
{
    if (!hMRU) return -1;
    bool is_binary = false;
    std::vector<BYTE> d;
    {
        tt::SysvScopedLock l(g_mru_lock);
        auto it = g_mrus.find(hMRU);
        if (it == g_mrus.end()) return -1;
        mru_list *m = it->second;
        if (nItem < 0 || !lpData) return (int)m->order.size();
        if ((size_t)nItem >= m->order.size()) return -1;
        int slot = m->order[(size_t)nItem] - 'a';
        if (slot < 0 || slot >= 29 || !m->slots[slot].used) return -1;
        is_binary = (m->flags & MRU_BINARY_) != 0;
        if (!m->slots[slot].data.empty()) {
            if (!tt::try_vec_grow(d, m->slots[slot].data.size())) return -1;
            d.assign(m->slots[slot].data.begin(), m->slots[slot].data.end());
        }
    }
    if (is_binary) {
        UINT copy = std::min<UINT>(uLen, (UINT)d.size());
        if (copy && !tt_poke_copy(lpData, d.data(), copy)) return -1;
        return (int)copy;
    }
    const WCHAR *sw = d.size() >= sizeof(WCHAR) ? (const WCHAR *)d.data() : (const WCHAR *)u"";
    if (unicode) {
        size_t full_len = tt_wcslen(sw);
        if (uLen > 0) {
            size_t copy = std::min(full_len, (size_t)(uLen - 1));
            WCHAR nul = 0;
            if (!tt_mem_writable(lpData, (copy + 1) * sizeof(WCHAR)) ||
                (copy && !tt_poke_copy(lpData, sw, copy * sizeof(WCHAR))) ||
                !tt_poke_copy((WCHAR *)lpData + copy, &nul, sizeof(nul)))
                return -1;
        }
        return (int)full_len;
    } else {
        size_t wlen = tt_wcslen(sw);
        int full_i = tt_utf16_to_acp(sw, (int)wlen, nullptr, 0);
        size_t full_len = full_i > 0 ? (size_t)full_i : 0;
        if (uLen > 0) {
            size_t cap = std::min<size_t>((size_t)uLen, full_len + 1);
            std::string tmp;
            if (!tt::try_str_reset_resize(tmp, cap)) return -1;
            tt_utf16_to_acp_cut(sw, wlen, &tmp[0], cap);
            size_t copy = strlen(tmp.c_str());
            if (!tt_poke_copy(lpData, tmp.c_str(), copy + 1)) return -1;
        }
        return (int)full_len;
    }
}

int mru_find_string_impl(HANDLE hMRU, const void *str_ptr, int *lpRegNum, bool unicode)
{
    if (!hMRU || !str_ptr) return -1;
    tt::Box<MruStrState> st;
    if (!st) return -1;
    if (unicode) {
        if (!tt_peek_guest_wstr((const WCHAR *)str_ptr, st->sw)) return -1;
        tt::A8 tmp((const WCHAR *)st->sw.c_str());
        if (!tmp.c_str()) return -1;
        size_t alen = strlen(tmp.c_str());
        if (!tt::try_str_reset_resize(st->sa, alen)) return -1;
        if (alen) memcpy(&st->sa[0], tmp.c_str(), alen);
    } else {
        if (!tt_peek_guest_astr((const char *)str_ptr, st->sa)) return -1;
        WCHAR *w = tt_acp2w(st->sa.c_str(), -1);
        if (!w) return -1;
        size_t wn = tt_wcslen(w);
        if (!tt::try_str_reset_resize(st->sw, wn)) { free(w); return -1; }
        if (wn) memcpy(&st->sw[0], w, wn * sizeof(WCHAR));
        free(w);
    }
    void *cmp_fn = nullptr;
    bool list_unicode = unicode;
    {
        tt::SysvScopedLock l(g_mru_lock);
        auto it = g_mrus.find(hMRU);
        if (it == g_mrus.end()) return -1;
        mru_list *m = it->second;
        cmp_fn = m->cmp_fn;
        list_unicode = m->unicode;
        if (!mru_snapshot_cands_locked(m, st->cands)) return -1;
    }
    size_t pos = 0;
    int slot = mru_find_match_unlocked(st->cands, cmp_fn, list_unicode, st->sw, st->sa, &pos);
    if (slot < 0) return -1;
    if (lpRegNum && tt_mem_writable(lpRegNum, sizeof(int))) *lpRegNum = slot;
    return (int)pos;
}
} // namespace

static WINAPI HANDLE tt_CreateMRUListW(const void *lpmi_ptr) { return mru_create_impl(lpmi_ptr, true); }
static WINAPI HANDLE tt_CreateMRUListA(const void *lpmi_ptr) { return mru_create_impl(lpmi_ptr, false); }
static WINAPI HANDLE tt_CreateMRUListLazyW(const void *lpmi_ptr, DWORD, DWORD, DWORD) { return mru_create_impl(lpmi_ptr, true); }
static WINAPI HANDLE tt_CreateMRUListLazyA(const void *lpmi_ptr, DWORD, DWORD, DWORD) { return mru_create_impl(lpmi_ptr, false); }

static WINAPI void tt_FreeMRUList(HANDLE hMRU)
{
    if (!hMRU) return;
    mru_list *m = nullptr;
    {
        tt::SysvScopedLock l(g_mru_lock);
        auto it = g_mrus.find(hMRU);
        if (it == g_mrus.end()) return;
        m = it->second;
        g_mrus.erase(it);
    }
    if (m->dirty) mru_write_order(m);
    if (m->reg_key) {
        typedef LONG (WINAPI *rclk_t)(HANDLE);
        if (auto pClose = (rclk_t)A32_FN("RegCloseKey")) pClose(m->reg_key);
    }
    tt::kill_magic(m->magic);
    delete m;
}

static WINAPI int tt_AddMRUStringW(HANDLE hMRU, LPCWSTR szString) { return mru_add_string_impl(hMRU, szString, true); }
static WINAPI int tt_AddMRUStringA(HANDLE hMRU, LPCSTR szString) { return mru_add_string_impl(hMRU, szString, false); }
static WINAPI int tt_EnumMRUListW(HANDLE hMRU, int nItem, void *lpData, UINT uLen) { return mru_enum_impl(hMRU, nItem, lpData, uLen, true); }
static WINAPI int tt_EnumMRUListA(HANDLE hMRU, int nItem, void *lpData, UINT uLen) { return mru_enum_impl(hMRU, nItem, lpData, uLen, false); }
static WINAPI int tt_FindMRUStringW(HANDLE hMRU, LPCWSTR szString, int *lpRegNum) { return mru_find_string_impl(hMRU, szString, lpRegNum, true); }
static WINAPI int tt_FindMRUStringA(HANDLE hMRU, LPCSTR szString, int *lpRegNum) { return mru_find_string_impl(hMRU, szString, lpRegNum, false); }

static WINAPI int tt_AddMRUData(HANDLE hMRU, const void *lpData, UINT cbData)
{
    if (!hMRU || !lpData) return -1;
    if (cbData > 0 && !tt_mem_readable(lpData, cbData)) return -1;
    tt::Box<MruBinState> st;
    if (!st) return -1;
    if (cbData) {
        st->in_buf = (BYTE *)malloc(cbData);
        if (!st->in_buf) return -1;
        if (!tt_peek_copy(st->in_buf, lpData, cbData)) return -1;
    }
    const void *cmp_in = cbData ? (const void *)st->in_buf : lpData;

    int result = -1;
    for (int attempt = 0; attempt < 4; attempt++) {
        st->cands.clear();
        void *cmp_fn = nullptr;
        uint64_t snap_gen = 0;
        {
            tt::SysvScopedLock l(g_mru_lock);
            auto it = g_mrus.find(hMRU);
            if (it == g_mrus.end()) return -1;
            mru_list *m = it->second;
            if (m->max_items == 0) return -1;
            snap_gen = m->gen;
            cmp_fn = m->cmp_fn;
            if (!mru_snapshot_cands_locked(m, st->cands)) return -1;
        }
        size_t found_pos = 0;
        int found_slot = mru_find_bin_unlocked(st->cands, cmp_fn, cmp_in, cbData, &found_pos);

        tt::SysvScopedLock l(g_mru_lock);
        auto it = g_mrus.find(hMRU);
        if (it == g_mrus.end()) return -1;
        mru_list *m = it->second;
        if (m->max_items == 0) return -1;
        if (m->gen != snap_gen && attempt + 1 < 4) continue;

        int slot = -1;
        bool valid_found = found_slot >= 0 && found_slot < 29 && m->gen == snap_gen &&
                           m->slots[found_slot].used &&
                           m->order.find((char)('a' + found_slot)) != std::string::npos;
        if (valid_found) {
            slot = found_slot;
            size_t pos = m->order.find((char)('a' + slot));
            if (pos != std::string::npos) m->order.erase(m->order.begin() + (long)pos);
            m->order.insert(m->order.begin(), (char)('a' + slot));
        } else {
            if (m->order.size() < m->max_items) {
                for (int s = 0; s < (int)m->max_items; s++) {
                    if (!m->slots[s].used) { slot = s; break; }
                }
            }
            bool evict = false;
            if (slot < 0) {
                if (m->order.empty()) return -1;
                slot = m->order.back() - 'a';
                if (slot < 0 || slot >= 29) return -1;
                evict = true;
            }
            if ((cbData && !tt::try_vec_grow(m->slots[slot].data, cbData)) ||
                (!evict && !tt::try_str_reserve(m->order, m->order.size() + 1)))
                return -1;
            if (evict) m->order.pop_back();
            m->slots[slot].used = true;
            if (cbData) m->slots[slot].data.assign(st->in_buf, st->in_buf + cbData);
            else m->slots[slot].data.clear();
            m->order.insert(m->order.begin(), (char)('a' + slot));
            mru_write_slot(m, slot);
        }
        m->gen++;
        if (m->flags & MRU_CACHEWRITE_) m->dirty = true;
        else mru_write_order(m);
        result = slot;
        break;
    }
    return result;
}

static WINAPI int tt_FindMRUData(HANDLE hMRU, const void *lpData, UINT cbData, int *lpRegNum)
{
    if (!hMRU || !lpData) return -1;
    if (cbData > 0 && !tt_mem_readable(lpData, cbData)) return -1;
    tt::Box<MruBinState> st;
    if (!st) return -1;
    if (cbData) {
        st->in_buf = (BYTE *)malloc(cbData);
        if (!st->in_buf) return -1;
        if (!tt_peek_copy(st->in_buf, lpData, cbData)) return -1;
    }
    const void *cmp_in = cbData ? (const void *)st->in_buf : lpData;

    void *cmp_fn = nullptr;
    {
        tt::SysvScopedLock l(g_mru_lock);
        auto it = g_mrus.find(hMRU);
        if (it == g_mrus.end()) return -1;
        mru_list *m = it->second;
        cmp_fn = m->cmp_fn;
        if (!mru_snapshot_cands_locked(m, st->cands)) return -1;
    }
    size_t pos = 0;
    int slot = mru_find_bin_unlocked(st->cands, cmp_fn, cmp_in, cbData, &pos);
    if (slot < 0) return -1;
    if (lpRegNum && tt_mem_writable(lpRegNum, sizeof(int))) *lpRegNum = slot;
    return (int)pos;
}

static WINAPI BOOL tt_DelMRUString(HANDLE hMRU, int nItem)
{
    if (!hMRU || nItem < 0) return FALSE;
    tt::SysvScopedLock l(g_mru_lock);
    auto it = g_mrus.find(hMRU);
    if (it == g_mrus.end()) return FALSE;
    mru_list *m = it->second;
    if ((size_t)nItem >= m->order.size()) return FALSE;
    int slot = m->order[(size_t)nItem] - 'a';
    m->order.erase(m->order.begin() + nItem);
    m->gen++;
    if (slot >= 0 && slot < 29) {
        m->slots[slot].used = false;
        m->slots[slot].data.clear();
        if (m->reg_key) {
            typedef LONG (WINAPI *rdv_t)(HANDLE, LPCWSTR);
            if (auto pDel = (rdv_t)A32_FN("RegDeleteValueW")) {
                WCHAR name[2] = { (WCHAR)(u'a' + slot), 0 };
                pDel(m->reg_key, name);
            }
        }
    }
    if (m->flags & MRU_CACHEWRITE_) m->dirty = true;
    else mru_write_order(m);
    return TRUE;
}

static WINAPI HRESULT tt_DllGetVersion_comctl32(void *pdvi)
{
    struct DLLVERSIONINFO_ { DWORD cbSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformID; };
    struct DLLVERSIONINFO2_ { DLLVERSIONINFO_ info1; DWORD dwFlags; alignas(8) ULONGLONG ullVersion; };
    if (!pdvi || !tt_mem_readable(pdvi, sizeof(DWORD))) return E_INVALIDARG;
    DWORD cb = 0;
    if (!tt_peek_u32(pdvi, &cb)) return E_INVALIDARG;
    if (cb != sizeof(DLLVERSIONINFO_) && cb != sizeof(DLLVERSIONINFO2_)) return E_INVALIDARG;
    if (!tt_mem_writable(pdvi, cb)) return E_INVALIDARG;

    /* Check whether the active activation context redirects comctl32.dll (v6 manifest) */
    bool v6 = comctl_v6_active();

    DLLVERSIONINFO2_ out = {};
    out.info1.cbSize = cb;
    out.info1.dwMajorVersion = v6 ? 6 : 5;
    out.info1.dwMinorVersion = v6 ? 10 : 82;
    out.info1.dwBuildNumber = TT_WIN_BUILD;
    out.info1.dwPlatformID = 2 /* DLLVER_PLATFORM_NT */;
    out.dwFlags = 0;
    out.ullVersion = ((ULONGLONG)out.info1.dwMajorVersion << 48) | ((ULONGLONG)out.info1.dwMinorVersion << 32)
                   | ((ULONGLONG)out.info1.dwBuildNumber << 16) | 1ULL;
    return tt_poke_copy(pdvi, &out, cb) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_DllInstall_comctl32(BOOL, LPCWSTR) { return S_OK; }

static WINAPI BOOL tt_RegisterClassNameW(LPCWSTR lpClassName)
{
    if (!lpClassName || (uintptr_t)lpClassName < 0x10000u) return FALSE;
    std::u16string local_name;
    if (!tt_read_guest_wstr(lpClassName, local_name, 256, false)) return FALSE;
    const WCHAR *name = (const WCHAR *)local_name.c_str();
    tt_comctl32_register(name);
    struct WNDCLASSW_ { UINT style; WNDPROC_ proc; int cbClsExtra, cbWndExtra; HINSTANCE inst; HANDLE icon, cursor, brush; const WCHAR *menu, *name; };
    typedef BOOL (WINAPI *gci_t)(HINSTANCE, LPCWSTR, WNDCLASSW_ *);
    auto pGci = (gci_t)U32_FN("GetClassInfoW");
    DWORD saved = tt_get_last_error();
    WNDCLASSW_ wc = {};
    if (pGci && pGci(NULL, name, &wc)) return TRUE;
    tt_set_last_error(saved);
    return FALSE;
}

/* -noname #415-#421: Windows' comctl32 forwards these old Win9x "Wrap" helpers to user32/gdi32's W functions */
#define TT_COMCTL_WRAP(name, mod, target, ret, params, args)                                        \
    static void *s_wrap_##name;                                                                     \
    static WINAPI __attribute__((noinline, cold)) ret name##_cold params                            \
    {                                                                                               \
        auto fn = (ret (WINAPI *) params)tt_builtin_lookup_slot(&s_wrap_##name, "" mod, "" target); \
        return fn ? fn args : (ret)0;                                                               \
    }                                                                                               \
    static WINAPI TT_NOSP ret tt_##name params                                                      \
    {                                                                                               \
        auto fn = (ret (WINAPI *) params)__atomic_load_n(&s_wrap_##name, __ATOMIC_ACQUIRE);         \
        if (__builtin_expect(!fn, 0)) return name##_cold args;                                      \
        return fn args;                                                                             \
    }
TT_COMCTL_WRAP(DrawTextWrap, "user32", "DrawTextW", int,
               (HDC hdc, LPCWSTR s, int n, RECT *rc, UINT fmt), (hdc, s, n, rc, fmt))
TT_COMCTL_WRAP(DrawTextExPrivWrap, "user32", "DrawTextExW", int,
               (HDC hdc, LPWSTR s, int n, RECT *rc, UINT fmt, void *dtp), (hdc, s, n, rc, fmt, dtp))
TT_COMCTL_WRAP(ExtTextOutWrap, "gdi32", "ExtTextOutW", BOOL,
               (HDC hdc, int x, int y, UINT opts, const RECT *rc, LPCWSTR s, UINT n, const INT *dx),
               (hdc, x, y, opts, rc, s, n, dx))
TT_COMCTL_WRAP(GetCharWidthWrap, "gdi32", "GetCharWidthW", BOOL,
               (HDC hdc, UINT first, UINT last, INT *widths), (hdc, first, last, widths))
TT_COMCTL_WRAP(GetTextExtentPointWrap, "gdi32", "GetTextExtentPointW", BOOL,
               (HDC hdc, LPCWSTR s, int n, SIZE *sz), (hdc, s, n, sz))
TT_COMCTL_WRAP(GetTextExtentPoint32Wrap, "gdi32", "GetTextExtentPoint32W", BOOL,
               (HDC hdc, LPCWSTR s, int n, SIZE *sz), (hdc, s, n, sz))
TT_COMCTL_WRAP(TextOutWrap, "gdi32", "TextOutW", BOOL,
               (HDC hdc, int x, int y, LPCWSTR s, int n), (hdc, x, y, s, n))
#undef TT_COMCTL_WRAP

/* SendNotify/SendNotifyEx (#341/#342): WM_NOTIFY to hwndTo with the NMHDR filled from hwndFrom (its control ID);
 * hwndFrom == -1 sends hdr as the caller filled it; otherwise hdr may be NULL (a local NMHDR stands in). SendNotifyEx
 * with no hwndTo notifies hwndFrom's parent. Bad pointers answer 0 instead of faulting. */
static inline __attribute__((always_inline)) LRESULT send_notify(HWND to, HWND from, UINT code, PNMHDR_ *hdr)
{
    typedef LRESULT (WINAPI *send_t)(HWND, UINT, WPARAM, LPARAM);
    typedef int (WINAPI *ctrl_id_t)(HWND);
    static void *send_slot_, *ctrl_id_slot_;
    send_t const send_msg = (send_t)tt_cached_builtin(&send_slot_, "user32", "SendMessageW");
    ctrl_id_t const ctrl_id = (ctrl_id_t)tt_cached_builtin(&ctrl_id_slot_, "user32", "GetDlgCtrlID");
    if (!to || !send_msg || !ctrl_id) return 0;
    if (from == (HWND)(LONG_PTR)-1) {
        PNMHDR_ snap = {};
        if (!hdr || !tt_peek_copy(&snap, hdr, sizeof snap)) return 0;
        return send_msg(to, 0x004E /* WM_NOTIFY */, snap.idFrom, (LPARAM)hdr);
    }
    if (hdr) {
        if (!tt_mem_writable(hdr, sizeof *hdr)) return 0;
        PNMHDR_ val = { from, from ? (UINT_PTR)(UINT)ctrl_id(from) : 0, code };
        if (!tt_poke_copy(hdr, &val, sizeof val)) return 0;
        return send_msg(to, 0x004E /* WM_NOTIFY */, val.idFrom, (LPARAM)hdr);
    }
    tt::GuestScratch<PNMHDR_> local;
    if (!local) return 0;
    tt::UnwindUndo local_u(local.heap ? (void *)local.get() : nullptr, tt_heap_free);
    *local.get() = { from, from ? (UINT_PTR)(UINT)ctrl_id(from) : 0, code };
    return send_msg(to, 0x004E /* WM_NOTIFY */, local->idFrom, (LPARAM)local.get());
}
static WINAPI __attribute__((no_stack_protector)) LRESULT tt_SendNotify(HWND to, HWND from, UINT code, PNMHDR_ *hdr) { return send_notify(to, from, code, hdr); }
static WINAPI __attribute__((no_stack_protector)) LRESULT tt_SendNotifyEx(HWND to, HWND from, UINT code, PNMHDR_ *hdr, BOOL unicode)
{
    (void)unicode;   /* the form of the caller's notification data: WM_NOTIFY carries it unchanged */
    typedef BOOL (WINAPI *is_win_t)(HWND);
    typedef HWND (WINAPI *parent_t)(HWND);
    static void *is_win_slot_, *parent_slot_;
    is_win_t const is_win = (is_win_t)tt_cached_builtin(&is_win_slot_, "user32", "IsWindow");
    parent_t const parent = (parent_t)tt_cached_builtin(&parent_slot_, "user32", "GetParent");
    if (!to && is_win && parent && from != (HWND)(LONG_PTR)-1 && is_win(from)) to = parent(from);
    return send_notify(to, from, code, hdr);
}

/* SetPathWordBreakProc (#384): an edit control's word breaks at path separators ('\\', '/', '.', ' '). WB_LEFT / WB_RIGHT
 * look from the character before / after the caret, so Ctrl+Left/Right never stays on a separator. */
static bool path_delim(WCHAR c) { return c == u'\\' || c == u'/' || c == u'.' || c == u' '; }
int WINAPI tt_path_word_break(LPWSTR s, int cur, int len, int code)   /* the Edit control calls it with WCHARs (stdctrls.cpp) */
{
    if (!s || len <= 0) return 0;
    if (code == 2 /* WB_ISDELIMITER */) return cur >= 0 && cur < len && path_delim(s[cur]);
    if (code == 0 /* WB_LEFT */) {
        for (int i = (cur <= 0 ? 0 : cur < len ? cur : len) - 1; i >= 0; i--) if (path_delim(s[i])) return i;
        return 0;
    }
    for (int i = cur < 0 ? 0 : cur >= len ? len : cur + 1; i < len; i++) if (path_delim(s[i])) return i;
    return len;
}
static WINAPI __attribute__((no_stack_protector)) LRESULT tt_SetPathWordBreakProc(HWND hwnd, BOOL set)
{
    typedef LRESULT (WINAPI *send_t)(HWND, UINT, WPARAM, LPARAM);
    static void *send_slot_;
    send_t const send_msg = (send_t)tt_cached_builtin(&send_slot_, "user32", "SendMessageW");
    return send_msg ? send_msg(hwnd, 0x00D0 /* EM_SETWORDBREAKPROC */, 0, set ? (LPARAM)tt_path_word_break : 0) : 0;
}

/* SmoothScrollWindow (#382): ScrollWindowEx (or the caller's scroll function with SSIF_SCROLLPROC, x2 bit 0)
 * with the structure's arguments; the update rectangle is emptied first, even when a wrong dwSize then fails
 * (Win11 26100).
 * shortcut: one jump instead of the stepped animation of the SmoothScroll setting (the end state and the
 * update area are the same); animate with stepinterval/dx_step/dy_step if a program depends on it. */
struct SMOOTHSCROLLSTRUCT_ {
    DWORD dwSize, x2; HWND hwnd; int dx, dy; const RECT *scroll, *clip; HANDLE hrgnupdate; RECT *update;
    DWORD flags, stepinterval, dx_step, dy_step;
    int (WINAPI *scrollfun)(HWND, int, int, const RECT *, const RECT *, HANDLE, RECT *, UINT);
};
static_assert(sizeof(SMOOTHSCROLLSTRUCT_) == (sizeof(void *) == 8 ? 80 : 56), "SMOOTHSCROLLSTRUCT size");
static WINAPI BOOL tt_SmoothScrollWindow(const SMOOTHSCROLLSTRUCT_ *s)
{
    SMOOTHSCROLLSTRUCT_ ss;
    if (!s || !tt_mem_readable(s, sizeof ss)) return FALSE;
    memcpy(&ss, s, sizeof ss);
    RECT local;
    RECT *upd = ss.update ? ss.update : &local;
    if (ss.update && !tt_mem_writable(ss.update, sizeof *upd)) return FALSE;
    bool use_cb = (ss.x2 & 1) && ss.scrollfun;
    if (use_cb && !tt_code_callable((const void *)ss.scrollfun)) return FALSE;
    typedef int (WINAPI *sw_t)(HWND, int, int, const RECT *, const RECT *, HANDLE, RECT *, UINT);
    static void *sw_slot_;
    sw_t const sw = (sw_t)tt_cached_builtin(&sw_slot_, "user32", "ScrollWindowEx");
    if (ss.dwSize == sizeof ss && !use_cb) {
        if (!sw || (ss.scroll && !tt_mem_readable(ss.scroll, sizeof(RECT))) ||
            (ss.clip && !tt_mem_readable(ss.clip, sizeof(RECT))))
            return FALSE;
    }
    memset(upd, 0, sizeof *upd);
    if (ss.dwSize != sizeof ss) return FALSE;
    UINT fl = ss.flags & 0xFFFF;   /* the SW_* flags; the high word selects animation */
    if (use_cb) { tt::AppCall app; return ss.scrollfun(ss.hwnd, ss.dx, ss.dy, ss.scroll, ss.clip, ss.hrgnupdate, upd, fl); }
    return sw(ss.hwnd, ss.dx, ss.dy, ss.scroll, ss.clip, ss.hrgnupdate, upd, fl);
}

/* MirrorIcon (#414): each icon given is replaced by its left-right mirror image (for a mirrored, RTL DC) and the
 * original destroyed; color planes keep their alpha (mirrored as 32-bit rows). Always TRUE (Win11 26100: NULL
 * pointers or icons too); an icon that cannot be mirrored is left as it was. Both mirrors exist before either
 * original is destroyed, so the second never reuses the first original's handle value. */
struct ICONINFO_ { BOOL fIcon; DWORD xHotspot, yHotspot; HANDLE hbmMask, hbmColor; };
struct BMPINFO_ { DWORD sz; LONG w, h; WORD planes, bits; DWORD comp, img; LONG xp, yp; DWORD used, important; };
/* a bitmap's pixels mirrored: a 32-bit DIB section (color) or a 1-bit bitmap (mask, bits == 1) */
static HANDLE mirror_bitmap(HANDLE bmp, bool mono)
{
    typedef int (WINAPI *gob_t)(HANDLE, int, void *);
    typedef int (WINAPI *gdib_t)(HDC, HANDLE, UINT, UINT, void *, void *, UINT);
    typedef HANDLE (WINAPI *cdib_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    typedef HANDLE (WINAPI *cb_t)(int, int, UINT, UINT, const void *);
    typedef int (WINAPI *sdib_t)(HDC, HANDLE, UINT, UINT, const void *, const void *, UINT);
    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef BOOL (WINAPI *ddc_t)(HDC);
    static void *gob_slot_, *gdib_slot_, *cdib_slot_, *cb_slot_, *sdib_slot_, *ccdc_slot_, *ddc_slot_;
    gob_t const gob = (gob_t)tt_cached_builtin(&gob_slot_, "gdi32", "GetObjectW");
    gdib_t const gdib = (gdib_t)tt_cached_builtin(&gdib_slot_, "gdi32", "GetDIBits");
    cdib_t const cdib = (cdib_t)tt_cached_builtin(&cdib_slot_, "gdi32", "CreateDIBSection");
    cb_t const cb = (cb_t)tt_cached_builtin(&cb_slot_, "gdi32", "CreateBitmap");
    sdib_t const sdib = (sdib_t)tt_cached_builtin(&sdib_slot_, "gdi32", "SetDIBits");
    ccdc_t const ccdc = (ccdc_t)tt_cached_builtin(&ccdc_slot_, "gdi32", "CreateCompatibleDC");
    ddc_t const ddc = (ddc_t)tt_cached_builtin(&ddc_slot_, "gdi32", "DeleteDC");
    struct { LONG type, w, h, wb; WORD planes, bits; void *bits_ptr; } bm = {};
    if (!gob || !gdib || !cdib || !cb || !sdib || !ccdc || !ddc || !gob(bmp, sizeof bm, &bm) || bm.w <= 0 || bm.h <= 0) return nullptr;
    size_t px = 0, row_bytes = 0;
    if (!tt::checked_mul((size_t)bm.w, (size_t)bm.h, &px) ||
        !tt::checked_mul(px, sizeof(DWORD), &row_bytes)) return nullptr;
    DWORD *rows = (DWORD *)malloc(row_bytes);
    if (!rows) return nullptr;
    struct { BMPINFO_ h; DWORD pal[2]; } bi = {};
    bi.h.sz = sizeof bi.h; bi.h.w = bm.w; bi.h.h = -bm.h; bi.h.planes = 1; bi.h.bits = 32;
    HDC dc = ccdc(nullptr);
    if (!dc) { free(rows); return nullptr; }
    HANDLE out = nullptr;
    if (gdib(dc, bmp, 0, (UINT)bm.h, rows, &bi, 0 /* DIB_RGB_COLORS */) == bm.h) {
        for (LONG y = 0; y < bm.h; y++) std::reverse(rows + (size_t)y * bm.w, rows + (size_t)(y + 1) * bm.w);
        if (mono) {
            out = cb(bm.w, bm.h, 1, 1, nullptr);
            if (out && sdib(dc, out, 0, (UINT)bm.h, rows, &bi, 0) != bm.h) { ((BOOL (WINAPI *)(HANDLE))G32_FN("DeleteObject"))(out); out = nullptr; }
        } else {
            void *bits = nullptr;
            out = cdib(dc, &bi, 0, &bits, nullptr, 0);
            if (out && bits) memcpy(bits, rows, row_bytes);
        }
    }
    ddc(dc);
    free(rows);
    return out;
}
static HICON mirror_icon(HICON icon)
{
    typedef BOOL (WINAPI *gii_t)(HICON, ICONINFO_ *);
    typedef HICON (WINAPI *cii_t)(ICONINFO_ *);
    typedef BOOL (WINAPI *del_t)(HANDLE);
    static void *gii_slot_, *cii_slot_, *del_slot_;
    gii_t const gii = (gii_t)tt_cached_builtin(&gii_slot_, "user32", "GetIconInfo");
    cii_t const cii = (cii_t)tt_cached_builtin(&cii_slot_, "user32", "CreateIconIndirect");
    del_t const del = (del_t)tt_cached_builtin(&del_slot_, "gdi32", "DeleteObject");
    ICONINFO_ ii = {};
    if (!gii || !cii || !del || !icon || !gii(icon, &ii)) return nullptr;
    HICON out = nullptr;
    ICONINFO_ m = ii;
    m.hbmMask = mirror_bitmap(ii.hbmMask, true);
    m.hbmColor = ii.hbmColor ? mirror_bitmap(ii.hbmColor, false) : nullptr;
    if (m.hbmMask && (!ii.hbmColor || m.hbmColor)) {
        LONG w = 0;   /* the hot spot moves with the mirror */
        struct { LONG type, w, h, wb; WORD planes, bits; void *bits_ptr; } bm = {};
        if (((int (WINAPI *)(HANDLE, int, void *))G32_FN("GetObjectW"))(ii.hbmMask, sizeof bm, &bm)) w = bm.w;
        if (!ii.fIcon && w > 0 && ii.xHotspot < (DWORD)w) m.xHotspot = (DWORD)w - 1 - ii.xHotspot;
        out = cii(&m);
    }
    for (HANDLE b : { ii.hbmMask, ii.hbmColor, m.hbmMask, m.hbmColor }) if (b) del(b);
    return out;
}
static WINAPI BOOL tt_MirrorIcon(HICON *small_icon, HICON *large_icon)
{
    typedef BOOL (WINAPI *destroy_t)(HICON);
    static void *destroy_slot_;
    destroy_t const destroy = (destroy_t)tt_cached_builtin(&destroy_slot_, "user32", "DestroyIcon");
    HICON *slot[2] = { small_icon, large_icon }, old[2] = {}, mirrored[2] = {};
    for (int i = 0; i < 2; i++) {
        if (!slot[i] || (i && slot[1] == slot[0]) || !tt_mem_writable(slot[i], sizeof(HICON))) continue;   /* one slot twice: once */
        memcpy(&old[i], slot[i], sizeof(HICON));
        if (old[i]) mirrored[i] = mirror_icon(old[i]);
    }
    for (int i = 0; i < 2; i++) {
        if (!mirrored[i]) continue;
        if (destroy && !(i && old[1] == old[0] && mirrored[0])) destroy(old[i]);   /* one icon in two slots: destroyed once */
        memcpy(slot[i], &mirrored[i], sizeof(HICON));
    }
    return TRUE;
}

struct READERMODEINFO_cc {
    UINT cbSize;
    HWND hwnd;
    DWORD fFlags;
    void *prc;
    void *pfnScroll;
    void *pfnTranslateDispatch;
    LPARAM lParam;
};
static_assert(sizeof(READERMODEINFO_cc) == (TT_64 ? 56 : 28), "READERMODEINFO layout");

static WINAPI void tt_DoReaderMode(const READERMODEINFO_cc *prmi)
{
    READERMODEINFO_cc local = {};
    if (!prmi || !tt_peek_copy(&local, prmi, sizeof(local))) {
        ULONG_PTR info[2] = { 0u, (ULONG_PTR)prmi };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return;
    }
    if (local.cbSize != sizeof(local) || !local.hwnd) return;
    if (!tt_window_get(local.hwnd)) {
        tt_set_last_error(1400u /* ERROR_INVALID_WINDOW_HANDLE */);
        return;
    }
    if (!local.pfnScroll || !tt_code_callable(local.pfnScroll)) {
        ULONG_PTR info[2] = { 0u, (ULONG_PTR)local.pfnScroll };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return;
    }
    if (local.prc && !tt_mem_readable(local.prc, 16)) {
        ULONG_PTR info[2] = { 0u, (ULONG_PTR)local.prc };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return;
    }
    tt_set_last_error(0);
}

static WINAPI DWORD tt_SHGetProcessDword(DWORD idProcess, LONG iIndex)
{
    (void)idProcess; (void)iIndex;
    return 0;   /* Win11 26100 comctl32 #389 always returns 0 */
}

static WINAPI BOOL tt_comctl32_ord_stub(void) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }

TT_EXPORTS("comctl32", comctl32,
    TT_X(InitCommonControls), { "#17", (void *)tt_InitCommonControls }, TT_X(InitCommonControlsEx), TT_X(InitMUILanguage), TT_X(GetMUILanguage),
    TT_X(SetWindowSubclass), TT_X(GetWindowSubclass), TT_X(RemoveWindowSubclass), TT_X(DefSubclassProc),
    { "#410", (void *)tt_SetWindowSubclass }, { "#411", (void *)tt_GetWindowSubclass }, { "#412", (void *)tt_RemoveWindowSubclass }, { "#413", (void *)tt_DefSubclassProc },
    TT_X(ImageList_Create), TT_X(ImageList_Destroy), TT_X(ImageList_GetImageCount), TT_X(ImageList_SetImageCount), TT_X(ImageList_Add),
    TT_X(ImageList_AddMasked), TT_X(ImageList_ReplaceIcon), TT_X(ImageList_Replace), TT_X(ImageList_Remove), TT_X(ImageList_GetIcon),
    TT_X(ImageList_GetIconSize), TT_X(ImageList_SetIconSize), TT_X(ImageList_GetImageInfo), TT_X(ImageList_SetBkColor), TT_X(ImageList_GetBkColor),
    TT_X(ImageList_Draw), TT_X(ImageList_DrawEx), TT_X(ImageList_Duplicate), TT_X(ImageList_BeginDrag), TT_X(ImageList_DragEnter),
    TT_X(ImageList_DragMove), TT_X(ImageList_DragLeave), TT_X(ImageList_DragShowNolock), TT_X(ImageList_EndDrag), TT_X(ImageList_GetDragImage),
    TT_X(ImageList_AddIcon), TT_X(ImageList_GetImageRect), TT_X(ImageList_GetFlags), TT_X(ImageList_SetFlags), TT_X(ImageList_SetOverlayImage),
    TT_X(ImageList_DrawIndirect), TT_X(ImageList_Copy), TT_X(ImageList_LoadImageW), TT_X(ImageList_LoadImageA), { "ImageList_LoadImage", (void *)tt_ImageList_LoadImageA },
    TT_X(ImageList_Merge), TT_X(ImageList_Read), TT_X(ImageList_ReadEx), TT_X(ImageList_Write), TT_X(ImageList_WriteEx),
    TT_X(ImageList_SetDragCursorImage), TT_X(ImageList_SetFilter), TT_X(ImageList_SetColorTable), { "#390", (void *)tt_ImageList_SetColorTable },
    TT_X(ImageList_CoCreateInstance), TT_X(HIMAGELIST_QueryInterface), TT_X(DrawShadowText),
    { "DllGetVersion", (void *)tt_DllGetVersion_comctl32 }, { "DllInstall", (void *)tt_DllInstall_comctl32 },
    TT_X(MenuHelp), { "#2", (void *)tt_MenuHelp },
    TT_X(ShowHideMenuCtl), { "#3", (void *)tt_ShowHideMenuCtl },
    TT_X(GetEffectiveClientRect), { "#4", (void *)tt_GetEffectiveClientRect },
    TT_X(MakeDragList), { "#13", (void *)tt_MakeDragList },
    TT_X(LBItemFromPt), { "#14", (void *)tt_LBItemFromPt },
    TT_X(DrawInsert), { "#15", (void *)tt_DrawInsert },
    TT_X(CreateMRUListA), { "#151", (void *)tt_CreateMRUListA },
    TT_X(FreeMRUList), { "#152", (void *)tt_FreeMRUList },
    TT_X(AddMRUStringA), { "#153", (void *)tt_AddMRUStringA },
    TT_X(EnumMRUListA), { "#154", (void *)tt_EnumMRUListA },
    TT_X(FindMRUStringA), { "#155", (void *)tt_FindMRUStringA },
    TT_X(DelMRUString), { "#156", (void *)tt_DelMRUString },
    { "#157", (void *)tt_CreateMRUListLazyA },
    TT_X(AddMRUData), { "#167", (void *)tt_AddMRUData },
    TT_X(FindMRUData), { "#169", (void *)tt_FindMRUData },
    TT_X(CreateMRUListW), { "#400", (void *)tt_CreateMRUListW },
    TT_X(AddMRUStringW), { "#401", (void *)tt_AddMRUStringW },
    TT_X(FindMRUStringW), { "#402", (void *)tt_FindMRUStringW },
    TT_X(EnumMRUListW), { "#403", (void *)tt_EnumMRUListW },
    { "#404", (void *)tt_CreateMRUListLazyW },
    TT_X(RegisterClassNameW),
    TT_X(_TrackMouseEvent), TT_X(LoadIconWithScaleDown), TT_X(LoadIconMetric),
    { "#380", (void *)tt_LoadIconMetric }, { "#381", (void *)tt_LoadIconWithScaleDown },
    TT_X(TaskDialogIndirect), TT_X(TaskDialog), { "#344", (void *)tt_TaskDialog }, { "#345", (void *)tt_TaskDialogIndirect },
    { "#163", (void *)TT_TAKES(tt_comctl32_ord_stub, 2) }, { "#164", (void *)TT_TAKES(tt_comctl32_ord_stub, 2) },
    TT_X(SendNotify), { "#341", (void *)tt_SendNotify }, TT_X(SendNotifyEx), { "#342", (void *)tt_SendNotifyEx },
    TT_X(SmoothScrollWindow), { "#382", (void *)tt_SmoothScrollWindow }, { "#383", (void *)tt_DoReaderMode },
    { "#384", (void *)tt_SetPathWordBreakProc } /* ordinal-only: no name in comctl32, shell32 or shlwapi (Win11 26100) */, { "#389", (void *)tt_SHGetProcessDword },
    TT_X(MirrorIcon), { "#414", (void *)tt_MirrorIcon }, TT_X(DrawTextWrap), { "#415", (void *)tt_DrawTextWrap },
    TT_X(DrawTextExPrivWrap), { "#416", (void *)tt_DrawTextExPrivWrap }, TT_X(ExtTextOutWrap), { "#417", (void *)tt_ExtTextOutWrap },
    TT_X(GetCharWidthWrap), { "#418", (void *)tt_GetCharWidthWrap }, TT_X(GetTextExtentPointWrap), { "#419", (void *)tt_GetTextExtentPointWrap },
    TT_X(GetTextExtentPoint32Wrap), { "#420", (void *)tt_GetTextExtentPoint32Wrap }, TT_X(TextOutWrap), { "#421", (void *)tt_TextOutWrap },
    { "#422", (void *)tt_comctl32_ord_stub })
