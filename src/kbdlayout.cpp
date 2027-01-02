/*
 * Keyboard layouts: the Windows view (HKL, virtual keys, characters, dead keys) of the xkb keymap.
 *
 * The compositor's keymap (wl_keyboard.keymap, one layout per xkb group) is the source; before one
 * arrives (or without Wayland) the keymap is compiled from the XKB_DEFAULT_* environment ("us" when
 * unset). Each group becomes a Windows layout:
 *  - HKL and KLID from the xkb layout code ("de" -> 0x04070407 / "00000407", "at" -> 0x04070C07 / "00000407"),
 *    parsed from the keymap's symbols section ("pc+de+us:2+inet(evdev)").
 *  - Virtual keys per physical key: the US positions, the OEM keys of the Windows layout for German
 *    (KBDGR), Swiss German (KBDSG) and French (KBDFR), letters from the key's xkb keysym (Dvorak etc.).
 *  - Characters like a Windows layout table: Shift, Caps Lock, AltGr (Ctrl+Alt, only on layouts whose
 *    right Alt is ISO_Level3_Shift: KLLF_ALTGR), Alt alone ignored, Ctrl alone the US control
 *    characters (Ctrl+A = 1, Ctrl+Enter = '\n', ...), dead keys with their spacing character.
 * LoadKeyboardLayout compiles further layouts from their KLID. All state is behind one lock: the
 * Wayland thread replaces the keymap while application threads translate keys.
 */
#include "user.h"
#include "kbdlayout.h"
#include "util/guest_probe.h"
#include <xkbcommon/xkbcommon.h>
#include <unicode/unorm2.h>
#include <array>
#include <atomic>
#include <limits.h>
#include <new>
#include <pthread.h>
#include <string.h>
#include <stdlib.h>
#include <vector>

/* evdev -> (US virtual key, scan code, extended) for the keys of a PC keyboard */
struct KeyDef { uint16_t evdev; uint8_t vk, scan, ext; };
static constexpr KeyDef key_defs[] = {
    { 1, 0x1B, 0x01, 0 }, { 2, '1', 2, 0 }, { 3, '2', 3, 0 }, { 4, '3', 4, 0 }, { 5, '4', 5, 0 }, { 6, '5', 6, 0 }, { 7, '6', 7, 0 },
    { 8, '7', 8, 0 }, { 9, '8', 9, 0 }, { 10, '9', 10, 0 }, { 11, '0', 11, 0 }, { 12, 0xBD, 12, 0 }, { 13, 0xBB, 13, 0 }, { 14, 0x08, 14, 0 },
    { 15, 0x09, 15, 0 }, { 16, 'Q', 16, 0 }, { 17, 'W', 17, 0 }, { 18, 'E', 18, 0 }, { 19, 'R', 19, 0 }, { 20, 'T', 20, 0 },
    { 21, 'Y', 21, 0 }, { 22, 'U', 22, 0 }, { 23, 'I', 23, 0 }, { 24, 'O', 24, 0 }, { 25, 'P', 25, 0 }, { 26, 0xDB, 26, 0 },
    { 27, 0xDD, 27, 0 }, { 28, 0x0D, 28, 0 }, { 29, 0xA2, 29, 0 }, { 30, 'A', 30, 0 }, { 31, 'S', 31, 0 }, { 32, 'D', 32, 0 },
    { 33, 'F', 33, 0 }, { 34, 'G', 34, 0 }, { 35, 'H', 35, 0 }, { 36, 'J', 36, 0 }, { 37, 'K', 37, 0 }, { 38, 'L', 38, 0 },
    { 39, 0xBA, 39, 0 }, { 40, 0xDE, 40, 0 }, { 41, 0xC0, 41, 0 }, { 42, 0xA0, 42, 0 }, { 43, 0xDC, 43, 0 }, { 44, 'Z', 44, 0 },
    { 45, 'X', 45, 0 }, { 46, 'C', 46, 0 }, { 47, 'V', 47, 0 }, { 48, 'B', 48, 0 }, { 49, 'N', 49, 0 }, { 50, 'M', 50, 0 },
    { 51, 0xBC, 51, 0 }, { 52, 0xBE, 52, 0 }, { 53, 0xBF, 53, 0 }, { 54, 0xA1, 54, 0 }, { 55, 0x6A, 55, 0 }, { 56, 0xA4, 56, 0 },
    { 57, 0x20, 57, 0 }, { 58, 0x14, 58, 0 }, { 59, 0x70, 59, 0 }, { 60, 0x71, 60, 0 }, { 61, 0x72, 61, 0 }, { 62, 0x73, 62, 0 },
    { 63, 0x74, 63, 0 }, { 64, 0x75, 64, 0 }, { 65, 0x76, 65, 0 }, { 66, 0x77, 66, 0 }, { 67, 0x78, 67, 0 }, { 68, 0x79, 68, 0 },
    { 69, 0x90, 69, 0 }, { 70, 0x91, 70, 0 }, { 71, 0x67, 71, 0 }, { 72, 0x68, 72, 0 }, { 73, 0x69, 73, 0 }, { 74, 0x6D, 74, 0 },
    { 75, 0x64, 75, 0 }, { 76, 0x65, 76, 0 }, { 77, 0x66, 77, 0 }, { 78, 0x6B, 78, 0 }, { 79, 0x61, 79, 0 }, { 80, 0x62, 80, 0 },
    { 81, 0x63, 81, 0 }, { 82, 0x60, 82, 0 }, { 83, 0x6E, 83, 0 }, { 86, 0xE2, 86, 0 }, { 87, 0x7A, 87, 0 }, { 88, 0x7B, 88, 0 },
    { 96, 0x0D, 0x1C, 1 }, { 97, 0xA3, 0x1D, 1 }, { 98, 0x6F, 0x35, 1 }, { 99, 0x2C, 0x37, 1 }, { 100, 0xA5, 0x38, 1 }, { 102, 0x24, 0x47, 1 },
    { 103, 0x26, 0x48, 1 }, { 104, 0x21, 0x49, 1 }, { 105, 0x25, 0x4B, 1 }, { 106, 0x27, 0x4D, 1 }, { 107, 0x23, 0x4F, 1 },
    { 108, 0x28, 0x50, 1 }, { 109, 0x22, 0x51, 1 }, { 110, 0x2D, 0x52, 1 }, { 111, 0x2E, 0x53, 1 }, { 113, 0xAD, 0x20, 1 },
    { 114, 0xAE, 0x2E, 1 }, { 115, 0xAF, 0x30, 1 }, { 119, 0x13, 0x45, 0 }, { 125, 0x5B, 0x5B, 1 }, { 126, 0x5C, 0x5C, 1 },
    { 127, 0x5D, 0x5D, 1 }, { 163, 0xB0, 0x19, 1 }, { 164, 0xB3, 0x22, 1 }, { 165, 0xB1, 0x10, 1 }, { 166, 0xB2, 0x24, 1 },
};
struct KeyEntry { uint8_t vk, scan, ext; };
static constexpr auto make_base_tab(void)
{
    std::array<KeyEntry, 256> t{};
    for (const KeyDef &d : key_defs) t[d.evdev] = { d.vk, d.scan, d.ext };
    return t;
}
static constexpr std::array<KeyEntry, 256> base_tab = make_base_tab();
bool tt_kbd_scan(uint32_t evdev, uint8_t *scan, bool *ext)
{
    if (evdev >= 256 || !base_tab[evdev].scan) return false;
    *scan = base_tab[evdev].scan; *ext = base_tab[evdev].ext;
    return true;
}
/* the keypad keys whose virtual key depends on Num Lock: evdev -> the key without Num Lock */
uint8_t tt_kbd_numpad_nav(uint32_t evdev)
{
    switch (evdev) {
    case 71: return 0x24; case 72: return 0x26; case 73: return 0x21;   /* VK_HOME VK_UP VK_PRIOR */
    case 75: return 0x25; case 76: return 0x0C; case 77: return 0x27;   /* VK_LEFT VK_CLEAR VK_RIGHT */
    case 79: return 0x23; case 80: return 0x28; case 81: return 0x22;   /* VK_END VK_DOWN VK_NEXT */
    case 82: return 0x2D; case 83: return 0x2E;                         /* VK_INSERT VK_DELETE */
    }
    return 0;
}

/* xkb layout code -> Windows (language id, keyboard layout id); regional codes without their own
 * Windows KLID (at, au, za) pair their LANGID with the base layout's KLID (e.g. de-AT: 0x04070C07 / "00000407"). */
struct LangCode { const char *code; uint16_t lang, klid; };
static const LangCode lang_codes[] = {
    { "us", 0x0409, 0x0409 }, { "de", 0x0407, 0x0407 }, { "at", 0x0C07, 0x0407 }, { "ch", 0x0807, 0x0807 },
    { "fr", 0x040C, 0x040C }, { "be", 0x080C, 0x080C }, { "gb", 0x0809, 0x0809 }, { "ie", 0x1809, 0x1809 },
    { "ca", 0x1009, 0x1009 }, { "au", 0x0C09, 0x0409 }, { "es", 0x040A, 0x040A }, { "latam", 0x080A, 0x080A },
    { "pt", 0x0816, 0x0816 }, { "br", 0x0416, 0x0416 }, { "it", 0x0410, 0x0410 }, { "nl", 0x0413, 0x0413 },
    { "se", 0x041D, 0x041D }, { "no", 0x0414, 0x0414 }, { "dk", 0x0406, 0x0406 }, { "fi", 0x040B, 0x040B },
    { "is", 0x040F, 0x040F }, { "pl", 0x0415, 0x0415 }, { "cz", 0x0405, 0x0405 }, { "sk", 0x041B, 0x041B },
    { "hu", 0x040E, 0x040E }, { "si", 0x0424, 0x0424 }, { "hr", 0x041A, 0x041A }, { "rs", 0x081A, 0x081A },
    { "ro", 0x0418, 0x0418 }, { "bg", 0x0402, 0x0402 }, { "gr", 0x0408, 0x0408 }, { "tr", 0x041F, 0x041F },
    { "ru", 0x0419, 0x0419 }, { "ua", 0x0422, 0x0422 }, { "by", 0x0423, 0x0423 }, { "ee", 0x0425, 0x0425 },
    { "lv", 0x0426, 0x0426 }, { "lt", 0x0427, 0x0427 }, { "il", 0x040D, 0x040D }, { "ara", 0x0401, 0x0401 },
    { "ir", 0x0429, 0x0429 }, { "jp", 0x0411, 0x0411 }, { "kr", 0x0412, 0x0412 }, { "cn", 0x0804, 0x0804 },
    { "tw", 0x0404, 0x0404 }, { "th", 0x041E, 0x041E }, { "vn", 0x042A, 0x042A }, { "in", 0x0439, 0x0439 },
    { "za", 0x1C09, 0x0409 },
};
static const LangCode *entry_of_code(const char *c, size_t n)
{
    for (auto &e : lang_codes) if (strlen(e.code) == n && !memcmp(e.code, c, n)) return &e;
    return nullptr;
}
static const LangCode *entry_of_klid(uint16_t klid)
{
    for (auto &e : lang_codes) if (e.klid == klid && e.lang == klid) return &e;
    for (auto &e : lang_codes) if (e.klid == klid) return &e;
    return nullptr;
}

enum Family { FAM_QWERTY, FAM_DE, FAM_CH, FAM_FR };
struct Layout {
    HANDLE hkl;
    uint32_t klid;                 /* 0000<layout_id> */
    uint16_t lang;
    Family fam;
    struct xkb_keymap *km;
    struct xkb_state *st;          /* scratch state for lookups */
    xkb_layout_index_t group;
    xkb_mod_mask_t shift, ctrl, caps, num, l3;
    bool altgr;                    /* KLLF_ALTGR: right Alt is AltGr (Ctrl+Alt) */
    bool compositor;               /* from the compositor's (or the default) keymap: replaced with the next one */
    uint8_t vk[256];               /* evdev -> virtual key */
};

static pthread_mutex_t kbd_lock = PTHREAD_MUTEX_INITIALIZER;
static struct xkb_context *ctx;
static Layout **layouts;
static int nlayouts, caplayouts;
static HANDLE active_hkl;          /* the process's active layout (Windows: per thread) */
static uint32_t last_group = ~0u;  /* the compositor's group last seen: only a change switches layouts */

/* OEM keys of the Windows layouts (scan code -> VK), from the layout DLLs */
static uint8_t family_vk(Family f, uint8_t scan)
{
    switch (f) {
    case FAM_DE:   /* KBDGR */
        switch (scan) { case 0x0C: return 0xDB; case 0x0D: return 0xDD; case 0x15: return 'Z'; case 0x1A: return 0xBA; case 0x1B: return 0xBB;
                        case 0x27: return 0xC0; case 0x28: return 0xDE; case 0x29: return 0xDC; case 0x2B: return 0xBF; case 0x2C: return 'Y'; case 0x35: return 0xBD; }
        break;
    case FAM_CH:   /* KBDSG */
        switch (scan) { case 0x0C: return 0xDB; case 0x0D: return 0xDD; case 0x15: return 'Z'; case 0x1A: return 0xBA; case 0x1B: return 0xC0;
                        case 0x27: return 0xDE; case 0x28: return 0xDC; case 0x29: return 0xBF; case 0x2B: return 0xDF; case 0x2C: return 'Y'; case 0x35: return 0xBD; }
        break;
    case FAM_FR:   /* KBDFR */
        switch (scan) { case 0x0C: return 0xDB; case 0x10: return 'A'; case 0x11: return 'Z'; case 0x1A: return 0xDD; case 0x1B: return 0xBA; case 0x1E: return 'Q';
                        case 0x27: return 'M'; case 0x28: return 0xC0; case 0x29: return 0xDE; case 0x2B: return 0xDC; case 0x2C: return 'W'; case 0x32: return 0xBC;
                        case 0x33: return 0xBE; case 0x34: return 0xBF; case 0x35: return 0xDF; }
        break;
    default: break;
    }
    return 0;
}

static xkb_mod_mask_t mod_bit(struct xkb_keymap *km, const char *name)
{
    xkb_mod_index_t i = xkb_keymap_mod_get_index(km, name);
    return i == XKB_MOD_INVALID ? 0 : (xkb_mod_mask_t)1 << i;
}
static Layout *make_layout(struct xkb_keymap *km, xkb_layout_index_t group, uint16_t lang, uint16_t klid, bool compositor)
{
    Layout *l = new (std::nothrow) Layout();
    if (!l) return nullptr;
    l->km = xkb_keymap_ref(km); l->st = xkb_state_new(km);
    if (!l->st) { xkb_keymap_unref(l->km); delete l; return nullptr; }
    l->group = group;
    l->lang = lang ? lang : 0x0409;
    l->klid = klid ? klid : l->lang;
    l->compositor = compositor;
    l->fam = (l->lang & 0x3FF) == 0x07 ? (l->lang == 0x0807 ? FAM_CH : FAM_DE) : (l->lang == 0x040C || l->lang == 0x080C) ? FAM_FR : FAM_QWERTY;
    l->shift = mod_bit(km, XKB_MOD_NAME_SHIFT); l->ctrl = mod_bit(km, XKB_MOD_NAME_CTRL); l->caps = mod_bit(km, XKB_MOD_NAME_CAPS);
    l->num = mod_bit(km, XKB_MOD_NAME_NUM); l->l3 = mod_bit(km, "Mod5");
    const xkb_keysym_t *syms;
    int n = xkb_keymap_key_get_syms_by_level(km, 100 + 8, group, 0, &syms);
    for (int i = 0; i < n; i++) if (syms[i] == XKB_KEY_ISO_Level3_Shift) l->altgr = true;
    for (int e = 0; e < 256; e++) {
        uint8_t vk = base_tab[e].vk;
        if (!vk) continue;
        if (!base_tab[e].ext) if (uint8_t f = family_vk(l->fam, base_tab[e].scan)) vk = f;
        /* letters follow the key's keysym (Dvorak, Colemak); digits stay on the number row */
        if (xkb_keymap_key_get_syms_by_level(km, (xkb_keycode_t)e + 8, group, 0, &syms) > 0) {
            xkb_keysym_t s = syms[0];
            if (s >= XKB_KEY_a && s <= XKB_KEY_z && !(vk >= '0' && vk <= '9')) vk = (uint8_t)(s - XKB_KEY_a + 'A');
        }
        l->vk[e] = vk;
    }
    return l;
}
static void free_layout(Layout *l)
{
    if (!l) return;
    xkb_state_unref(l->st); xkb_keymap_unref(l->km);
    delete l;
}
static Layout *find(HANDLE hkl)
{
    for (int i = 0; i < nlayouts; i++) if (layouts[i]->hkl == hkl) return layouts[i];
    return nullptr;
}
static void assign_hkl(Layout *l)
{
    /* HIWORD is the layout id (l->klid), LOWORD is the language id (l->lang); a second layout of the
     * same language gets a synthetic device handle in the high word (0xF00n). */
    int same = 0;
    for (int i = 0; i < nlayouts; i++) if (layouts[i] != l && layouts[i]->lang == l->lang) same++;
    uint32_t hi = same ? (uint32_t)(0xF000 | same) : (l->klid & 0xFFFFu);
    l->hkl = (HANDLE)(uintptr_t)((hi << 16) | l->lang);
}
static bool add(Layout *l)
{
    if (!l) return false;
    if (nlayouts == caplayouts) {
        if (caplayouts > INT_MAX / 2) { free_layout(l); return false; }
        int ncap = caplayouts ? caplayouts * 2 : 16;
        Layout **nl = (Layout **)realloc(layouts, (size_t)ncap * sizeof(*nl));
        if (!nl) { free_layout(l); return false; }
        layouts = nl;
        caplayouts = ncap;
    }
    assign_hkl(l);
    layouts[nlayouts++] = l;
    return true;
}

/* the layout codes of the groups, from the symbols section name: "pc+de+us:2+inet(evdev)" as compiled,
 * "pc_de_us_2_inet(evdev)" once serialized (what compositors send) */
static void parse_symbols(const char *text, uint16_t *langs, uint16_t *klids, int ngroups, char *hdr, size_t hdr_sz)
{
    if (hdr && hdr_sz) hdr[0] = 0;
    const char *s = text ? strstr(text, "xkb_symbols") : nullptr;
    if (!s) return;
    s = strchr(s, '"');
    if (!s) return;
    s++;
    const char *end = strchr(s, '"');
    if (!end) return;
    if (hdr && hdr_sz > 1) {
        size_t hn = (size_t)(end - s);
        if (hn >= hdr_sz) hn = hdr_sz - 1;
        memcpy(hdr, s, hn);
        hdr[hn] = 0;
    }
    const char *tok[32]; size_t len[32]; int n = 0;
    while (s < end && n < 32) {   /* tokens split at '+', '_' and ':' outside parentheses */
        const char *t = s; int depth = 0;
        while (t < end && (depth || (*t != '+' && *t != '_' && *t != ':'))) { if (*t == '(') depth++; else if (*t == ')' && depth) depth--; t++; }
        tok[n] = s; len[n] = (size_t)(t - s); n++;
        s = t + 1;
    }
    for (int i = 0; i < n; i++) {
        size_t base = 0;
        while (base < len[i] && tok[i][base] != '(') base++;
        const LangCode *e = entry_of_code(tok[i], base);
        if (!e) continue;
        int grp = 1;
        if (i + 1 < n && len[i + 1] && tok[i + 1][0] >= '1' && tok[i + 1][0] <= '9' && len[i + 1] <= 2) grp = atoi(tok[i + 1]);
        if (grp >= 1 && grp <= ngroups && !langs[grp - 1]) { langs[grp - 1] = e->lang; klids[grp - 1] = e->klid; }
    }
}

static __attribute__((noinline, cold)) void log_keymap_hdr(const char *hdr, xkb_layout_index_t ng)
{
    tt_log("kbdlayout: install_keymap symbols=\"%s\" ng=%u\n", hdr[0] ? hdr : "<none>", (unsigned)ng);
}
static __attribute__((noinline, cold)) void log_layout(const Layout *l)
{
    auto ch = [](uint8_t vk) -> char { return (vk >= 0x20 && vk < 0x7F) ? (char)vk : '.'; };
    tt_log("kbdlayout: grp=%u lang=0x%04X klid=%08X hkl=%p fam=%d altgr=%d "
           "vk[Q=%02X(%c) W=%02X(%c) E=%02X(%c) A=%02X(%c) S=%02X(%c) D=%02X(%c) Y=%02X(%c) Z=%02X(%c) 1=%02X(%c) 2=%02X(%c) 3=%02X(%c)]\n",
           (unsigned)l->group, (unsigned)l->lang, (unsigned)l->klid, l->hkl, (int)l->fam, (int)l->altgr,
           l->vk[16], ch(l->vk[16]), l->vk[17], ch(l->vk[17]), l->vk[18], ch(l->vk[18]),
           l->vk[30], ch(l->vk[30]), l->vk[31], ch(l->vk[31]), l->vk[32], ch(l->vk[32]),
           l->vk[21], ch(l->vk[21]), l->vk[44], ch(l->vk[44]),
           l->vk[2], ch(l->vk[2]), l->vk[3], ch(l->vk[3]), l->vk[4], ch(l->vk[4]));
}

static void install_keymap_locked(struct xkb_keymap *km)
{
    /* drop the previous compositor (or default) layouts; LoadKeyboardLayout's stay */
    HANDLE old_active = active_hkl;
    bool active_was_compositor = !find(old_active) || find(old_active)->compositor;
    int j = 0;
    for (int i = 0; i < nlayouts; i++) { if (layouts[i]->compositor) free_layout(layouts[i]); else layouts[j++] = layouts[i]; }
    nlayouts = j;
    xkb_layout_index_t ng = xkb_keymap_num_layouts(km);
    std::vector<uint16_t> langs(ng, 0), klids(ng, 0);
    char hdr[128] = "";
    char *text = xkb_keymap_get_as_string(km, XKB_KEYMAP_FORMAT_TEXT_V1);
    parse_symbols(text, langs.data(), klids.data(), (int)ng, hdr, sizeof hdr);
    free(text);
    if (__builtin_expect(tt_debug >= 1, 0)) log_keymap_hdr(hdr, ng);
    Layout *first = nullptr;
    for (xkb_layout_index_t g = 0; g < ng; g++) {
        Layout *l = make_layout(km, g, langs[g], klids[g], true);
        if (add(l)) {
            if (!first) first = l;
            if (__builtin_expect(tt_debug >= 1, 0)) log_layout(l);
        }
    }
    last_group = ~0u;
    if (active_was_compositor || !find(old_active)) active_hkl = first ? first->hkl : (nlayouts ? layouts[0]->hkl : nullptr);
}
/* a keymap from the environment (XKB_DEFAULT_LAYOUT etc., else "us") until the compositor's arrives */
static void ensure_locked(void)
{
    if (nlayouts) return;
    if (!ctx) ctx = xkb_context_new(XKB_CONTEXT_NO_FLAGS);
    if (!ctx) return;
    struct xkb_keymap *km = xkb_keymap_new_from_names(ctx, nullptr, XKB_KEYMAP_COMPILE_NO_FLAGS);
    if (!km) {
        struct xkb_rule_names us = { nullptr, "pc105", "us", nullptr, nullptr };
        km = xkb_keymap_new_from_names(ctx, &us, XKB_KEYMAP_COMPILE_NO_FLAGS);
    }
    if (!km) return;
    install_keymap_locked(km);
    xkb_keymap_unref(km);
}
static Layout *get_locked(HANDLE hkl)
{
    ensure_locked();
    if (!hkl) return find(active_hkl);
    return find(hkl);
}

/* the lock for the query functions; they connect to the compositor first (outside the lock: its
 * keymap event arrives during the connection's roundtrips and takes the lock) */
struct KbdLock {
    __attribute__((always_inline)) KbdLock() { tt_wl_available(); pthread_mutex_lock(&kbd_lock); }
    __attribute__((always_inline)) ~KbdLock() { pthread_mutex_unlock(&kbd_lock); }
};
struct KbdLockRaw {
    __attribute__((always_inline)) KbdLockRaw() { pthread_mutex_lock(&kbd_lock); }
    __attribute__((always_inline)) ~KbdLockRaw() { pthread_mutex_unlock(&kbd_lock); }
};

void tt_user_on_keymap_changed(HANDLE old_active, HANDLE new_active, const HANDLE *removed, int n_removed);

bool tt_kbd_exists_raw(HANDLE hkl)
{
    KbdLockRaw g;
    return find(hkl) != nullptr;
}

void tt_kbd_set_keymap(struct xkb_keymap *km)
{
    if (!km) return;
    HANDLE old_active = nullptr, new_active = nullptr;
    std::vector<HANDLE> removed;
    {
        KbdLockRaw g;
        old_active = active_hkl;
        std::vector<HANDLE> old_comp;
        for (int i = 0; i < nlayouts; i++)
            if (layouts[i]->compositor) old_comp.push_back(layouts[i]->hkl);
        install_keymap_locked(km);
        new_active = active_hkl;
        for (HANDLE h : old_comp)
            if (!find(h)) removed.push_back(h);
    }
    if (new_active != old_active || !removed.empty())
        tt_user_on_keymap_changed(old_active, new_active, removed.data(), (int)removed.size());
}

bool tt_kbd_test_set_keymap(const char *layout)
{
    if (!layout || !*layout) return false;
    struct xkb_context *c = xkb_context_new(XKB_CONTEXT_NO_FLAGS);
    if (!c) return false;
    struct xkb_rule_names rn = { nullptr, "pc105", layout, nullptr, nullptr };
    struct xkb_keymap *km = xkb_keymap_new_from_names(c, &rn, XKB_KEYMAP_COMPILE_NO_FLAGS);
    xkb_context_unref(c);
    if (!km) return false;
    tt_kbd_set_keymap(km);
    xkb_keymap_unref(km);
    return true;
}
HANDLE tt_kbd_set_group(uint32_t group)
{
    KbdLockRaw g;
    ensure_locked();
    if (group == last_group) return nullptr;
    last_group = group;
    for (int i = 0; i < nlayouts; i++)
        if (layouts[i]->compositor && layouts[i]->group == group) {
            if (active_hkl == layouts[i]->hkl) return nullptr;
            active_hkl = layouts[i]->hkl;
            return active_hkl;
        }
    return nullptr;
}
bool tt_kbd_available(void) { KbdLock g; return get_locked(nullptr) != nullptr; }

uint8_t tt_kbd_vk(HANDLE hkl, uint32_t evdev)
{
    if (evdev >= 256) return 0;
    KbdLock g;
    Layout *l = get_locked(hkl);
    return l ? l->vk[evdev] : base_tab[evdev].vk;
}
bool tt_kbd_altgr(HANDLE hkl)
{
    KbdLock g;
    Layout *l = get_locked(hkl);
    return l && l->altgr;
}
/* the physical key of a virtual key (generic modifiers: the left one; numpad navigation: the keypad key) */
static int evdev_of_vk(Layout *l, UINT vk)
{
    if (vk == 0x10) vk = 0xA0; else if (vk == 0x11) vk = 0xA2; else if (vk == 0x12) vk = 0xA4;
    for (int e = 0; e < 256; e++) if (l ? l->vk[e] == vk : base_tab[e].vk == vk) return e;
    for (int e = 0; e < 256; e++) if (tt_kbd_numpad_nav((uint32_t)e) == vk) return e;
    return -1;
}
int tt_kbd_evdev(HANDLE hkl, UINT vk, bool ext)
{
    KbdLock g;
    Layout *l = get_locked(hkl);
    if (ext) {   /* the extended key of that virtual key (right Ctrl/Alt, keypad Enter) */
        UINT v = vk == 0x11 ? 0xA3 : vk == 0x12 ? 0xA5 : vk;
        for (int e = 0; e < 256; e++) if ((l ? l->vk[e] : base_tab[e].vk) == v && base_tab[e].ext) return e;
    }
    return evdev_of_vk(l, vk);
}

/* dead keysyms: the spacing character Windows reports (WM_DEADCHAR) and the combining mark */
static const struct { xkb_keysym_t sym; WCHAR spacing, combining; } dead_keys[] = {
    { XKB_KEY_dead_grave, 0x60, 0x300 }, { XKB_KEY_dead_acute, 0xB4, 0x301 }, { XKB_KEY_dead_circumflex, 0x5E, 0x302 },
    { XKB_KEY_dead_tilde, 0x7E, 0x303 }, { XKB_KEY_dead_macron, 0xAF, 0x304 }, { XKB_KEY_dead_breve, 0x2D8, 0x306 },
    { XKB_KEY_dead_abovedot, 0x2D9, 0x307 }, { XKB_KEY_dead_diaeresis, 0xA8, 0x308 }, { XKB_KEY_dead_abovering, 0x2DA, 0x30A },
    { XKB_KEY_dead_doubleacute, 0x2DD, 0x30B }, { XKB_KEY_dead_caron, 0x2C7, 0x30C }, { XKB_KEY_dead_cedilla, 0xB8, 0x327 },
    { XKB_KEY_dead_ogonek, 0x2DB, 0x328 },
};
WCHAR tt_kbd_compose(WCHAR dead, WCHAR base)
{
    if (base == ' ') return dead;
    WCHAR comb = 0;
    for (auto &d : dead_keys) if (d.spacing == dead) comb = d.combining;
    if (!comb) return 0;
    static std::atomic<const UNormalizer2 *> nfc_cache{};
    const UNormalizer2 *nfc = nfc_cache.load(std::memory_order_acquire);
    if (!nfc) {
        UErrorCode err = U_ZERO_ERROR;
        nfc = unorm2_getNFCInstance(&err);
        if (U_FAILURE(err) || !nfc) return 0;
        nfc_cache.store(nfc, std::memory_order_release);
    }
    UChar32 c = unorm2_composePair(nfc, base, comb);
    return c > 0 && c < 0x10000 ? (WCHAR)c : 0;
}

/* Ctrl alone: the control characters of the US table (Windows uses them on most layouts) */
static int ctrl_char(UINT vk, bool shift, WCHAR *out)
{
    if (vk >= 'A' && vk <= 'Z') { *out = (WCHAR)(vk - 'A' + 1); return 1; }
    if (!shift) switch (vk) {
        case 0xDB: *out = 0x1B; return 1;   /* VK_OEM_4 '[' */
        case 0xDD: *out = 0x1D; return 1;   /* VK_OEM_6 ']' */
        case 0xDC: case 0xE2: *out = 0x1C; return 1;   /* VK_OEM_5, VK_OEM_102 '\' */
        case 0x08: *out = 0x7F; return 1;   /* Backspace */
        case 0x0D: *out = 0x0A; return 1;   /* Enter: line feed */
        case 0x1B: *out = 0x1B; return 1;
        case 0x20: *out = 0x20; return 1;
        case 0x03: *out = 0x03; return 1;   /* VK_CANCEL */
    }
    else switch (vk) {
        case '2': *out = 0x00; return 1;
        case '6': *out = 0x1E; return 1;
        case 0xBD: *out = 0x1F; return 1;   /* VK_OEM_MINUS */
        case 0x20: *out = 0x20; return 1;
    }
    return 0;
}

/* the character(s) of a key in a keyboard state, like a Windows layout table */
static int key_chars(Layout *l, int evdev, UINT vk, const BYTE *st, WCHAR *out, bool *dead)
{
    *dead = false;
    bool shift = st[0x10] & 0x80, ctrl = st[0x11] & 0x80, alt = st[0x12] & 0x80, caps = st[0x14] & 1;
    if (ctrl && !alt) return ctrl_char(vk, shift, out);
    if (ctrl && alt && !l->altgr) return 0;
    if (!ctrl && vk == 0x1B) { *out = 0x1B; return 1; }
    if (evdev < 0) return 0;
    bool numpad = (vk >= 0x60 && vk <= 0x69) || vk == 0x6E;   /* VK_NUMPAD0-9, VK_DECIMAL */
    if (!numpad && tt_kbd_numpad_nav((uint32_t)evdev)) return 0;   /* the keypad without Num Lock */
    xkb_mod_mask_t base = (shift ? l->shift : 0) | (numpad ? l->num : 0);
    xkb_mod_mask_t lock = caps ? l->caps : 0;
    xkb_keycode_t kc = (xkb_keycode_t)evdev + 8;
    xkb_state_update_mask(l->st, base, 0, lock, 0, 0, l->group);
    xkb_level_index_t plain = xkb_state_key_get_level(l->st, kc, l->group);
    if (ctrl && alt) {   /* AltGr: only keys with a third/fourth level have a character */
        xkb_state_update_mask(l->st, base | l->l3, 0, lock, 0, 0, l->group);
        if (xkb_state_key_get_level(l->st, kc, l->group) == plain) return 0;
    }
    xkb_keysym_t sym = xkb_state_key_get_one_sym(l->st, kc);
    for (auto &d : dead_keys) if (d.sym == sym) { *dead = true; *out = d.spacing; return 1; }
    uint32_t u = xkb_state_key_get_utf32(l->st, kc);
    if (!u || u == 0x7F) return 0;   /* Delete has no character */
    if (u >= 0x10000) { out[0] = (WCHAR)(0xD800 + ((u - 0x10000) >> 10)); out[1] = (WCHAR)(0xDC00 + ((u - 0x10000) & 0x3FF)); return 2; }
    out[0] = (WCHAR)u;
    return 1;
}
int tt_kbd_key_chars(HANDLE hkl, uint32_t evdev, UINT vk, const BYTE *state, WCHAR out[2], bool *dead)
{
    BYTE st_copy[256] = {};
    if (state) {
        if (!tt_mem_readable(state, 256)) { if (dead) *dead = false; tt_set_last_error(ERROR_NOACCESS); return 0; }
        memcpy(st_copy, state, 256);
    }
    WCHAR local_out[2] = {};
    bool local_dead = false;
    int res;
    {
        KbdLock g;
        Layout *l = get_locked(hkl);
        if (!l) { if (dead) *dead = false; return -1; }
        res = key_chars(l, evdev < 256 ? (int)evdev : -1, vk, st_copy, local_out, &local_dead);
    }
    if (dead) *dead = local_dead;
    if (res > 0) memcpy(out, local_out, sizeof(local_out));
    return res;
}
int tt_kbd_vk_chars(HANDLE hkl, UINT vk, const BYTE *state, WCHAR out[2], bool *dead)
{
    BYTE st_copy[256] = {};
    if (state) {
        if (!tt_mem_readable(state, 256)) { if (dead) *dead = false; tt_set_last_error(ERROR_NOACCESS); return 0; }
        memcpy(st_copy, state, 256);
    }
    WCHAR local_out[2] = {};
    bool local_dead = false;
    int res;
    {
        KbdLock g;
        Layout *l = get_locked(hkl);
        if (!l || vk == 0 || vk > 0xFE) { if (dead) *dead = false; return 0; }
        res = key_chars(l, evdev_of_vk(l, vk), vk, st_copy, local_out, &local_dead);
    }
    if (dead) *dead = local_dead;
    if (res > 0) memcpy(out, local_out, sizeof(local_out));
    return res;
}

/* VkKeyScanEx: the key and shift state (1 Shift, 2 Ctrl, 4 Alt) that types a character */
WINAPI SHORT tt_kbd_vk_scan(HANDLE hkl, WCHAR ch)
{
    KbdLock g;
    Layout *l = get_locked(hkl);
    if (!l) return -1;
    static const BYTE mods[] = { 0, 1, 2, 3, 6, 7 };
    for (int pass = 0; pass < 2; pass++)   /* the main block first, then the keypad */
        for (BYTE m : mods) {              /* lower shift state wins across all keys (e.g. unshifted ^/$ over AltGr on FR 0x40c) */
            BYTE st[256] = { 0 };
            if (m & 1) st[0x10] = 0x80;
            if (m & 2) st[0x11] = 0x80;
            if (m & 4) st[0x12] = 0x80;
            for (int e = 1; e < 256; e++) {
                if (e == 86 && l->klid == 0x0409) continue; /* pc105 <LSGT> does not produce '<' on Windows kbdus */
                UINT vk = l->vk[e];
                if (!vk || vk == 0xE7) continue;
                bool pad = (e >= 71 && e <= 83) || e == 55 || e == 96 || e == 98;
                if (pad != (pass == 1)) continue;
                WCHAR out[2]; bool dead;
                int n = key_chars(l, e, vk, st, out, &dead);
                if (n == 1 && out[0] == ch) return (SHORT)((m << 8) | vk);
            }
        }
    return -1;
}

/* MapVirtualKeyEx */
static UINT generic_vk(UINT vk) { return vk == 0xA0 || vk == 0xA1 ? 0x10 : vk == 0xA2 || vk == 0xA3 ? 0x11 : vk == 0xA4 || vk == 0xA5 ? 0x12 : vk; }
UINT tt_kbd_map_vk(HANDLE hkl, UINT code, UINT type)
{
    KbdLock g;
    Layout *l = get_locked(hkl);
    auto vk_of = [&](int e) -> UINT { return l ? l->vk[e] : base_tab[e].vk; };
    switch (type) {
    case 0: case 4: {   /* MAPVK_VK_TO_VSC(_EX) */
        if (code == 0x13) return type == 4 ? 0xE11D : 0x1D;   /* VK_PAUSE: E1 1D 45 */
        if (code == 0x2C) return 0x54;                        /* VK_SNAPSHOT: the SysRq scan code */
        /* the navigation keys the keypad also has: the keypad's (unprefixed) scan code first, as Windows */
        for (int e = 0; e < 256; e++) if (tt_kbd_numpad_nav((uint32_t)e) == code) return base_tab[e].scan;
        UINT v = code == 0x10 ? 0xA0 : code == 0x11 ? 0xA2 : code == 0x12 ? 0xA4 : code;
        for (int e = 0; e < 256; e++)
            if (vk_of(e) == v && base_tab[e].scan) return base_tab[e].scan | (type == 4 && base_tab[e].ext ? 0xE000u : 0u);
        return 0;
    }
    case 1: case 3: {   /* MAPVK_VSC_TO_VK(_EX): 0xE0xx are the extended keys */
        bool ext = (code & 0xFF00) == 0xE000;
        if ((code & 0xFF00) && !ext) return 0;
        UINT sc = code & 0xFF;
        if (!sc) return 0;
        for (int e = 0; e < 256; e++)
            if (base_tab[e].scan == sc && !!base_tab[e].ext == ext && vk_of(e)) {
                UINT v = tt_kbd_numpad_nav((uint32_t)e) ? tt_kbd_numpad_nav((uint32_t)e) : vk_of(e);   /* Windows prefers the non-numpad key */
                if (sc == 0x36 && !ext) v = 0xA1;
                return type == 1 ? generic_vk(v) : v;
            }
        return 0;
    }
    case 2: {   /* MAPVK_VK_TO_CHAR: the unshifted character, letters upper case, dead keys with bit 31 */
        if (code >= 'A' && code <= 'Z') return code;
        if (!l) return code >= '0' && code <= '9' ? code : 0;
        int e = evdev_of_vk(l, code);
        BYTE st[256] = { 0 };
        WCHAR out[2]; bool dead;
        int n = key_chars(l, e, code, st, out, &dead);
        if (n != 1) return 0;
        return out[0] | (dead ? 0x80000000u : 0u);
    }
    default:
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
}

/* the layouts themselves */
WINAPI HANDLE tt_kbd_active(void) { KbdLock g; ensure_locked(); return active_hkl ? active_hkl : (HANDLE)(uintptr_t)0x04090409; }
int tt_kbd_list(int n, HANDLE *out)
{
    HANDLE sbuf[16];
    HANDLE *snap = sbuf;
    int total = 0;
    {
        KbdLock g;
        ensure_locked();
        if (!nlayouts) {
            snap[0] = (HANDLE)(uintptr_t)0x04090409;
            total = 1;
        } else {
            total = nlayouts;
            if (total > 16) {
                snap = (HANDLE *)malloc((size_t)total * sizeof(HANDLE));
                if (!snap) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
            }
            for (int i = 0; i < total; i++) snap[i] = layouts[i]->hkl;
        }
    }
    int ret = total;
    if (n != 0 && out) {
        if (n < 0) {
            tt_set_last_error(ERROR_NOACCESS);
            ret = 0;
        } else {
            int c = n < total ? n : total;
            if (!tt_mem_writable(out, (size_t)c * sizeof(HANDLE))) {
                tt_set_last_error(ERROR_NOACCESS);
                ret = 0;
            } else {
                for (int i = 0; i < c; i++) out[i] = snap[i];
                ret = c;
            }
        }
    }
    if (snap != sbuf) free(snap);
    return ret;
}
bool tt_kbd_name(HANDLE hkl, WCHAR out[9])
{
    uint32_t klid;
    {
        KbdLock g;
        Layout *l = get_locked(hkl);
        klid = l ? l->klid : 0x0409;
    }
    if (!out || !tt_mem_writable(out, 9 * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return false;
    }
    static const char hex[] = "0123456789ABCDEF";
    for (int i = 0; i < 8; i++) out[i] = (WCHAR)hex[(klid >> (28 - 4 * i)) & 15];
    out[8] = 0;
    return true;
}
HANDLE tt_kbd_load(const WCHAR *klid_str, UINT flags)
{
    std::u16string s;
    if (!tt_read_guest_wstr(klid_str, s, 16) || s.empty() || s.size() > 8) return nullptr;
    uint32_t klid = 0;
    for (char16_t ch : s) {
        int d = ch >= '0' && ch <= '9' ? ch - '0' : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10 : ch >= 'A' && ch <= 'F' ? ch - 'A' + 10 : -1;
        if (d < 0) return nullptr;
        klid = klid << 4 | (uint32_t)d;
    }
    uint16_t id = (uint16_t)(klid & 0xFFFF);
    KbdLock g;
    ensure_locked();
    Layout *l = nullptr;
    for (int i = 0; i < nlayouts && !l; i++) if (layouts[i]->klid == klid) l = layouts[i];
    if (!l) {
        const LangCode *e = entry_of_klid(id);
        if (!ctx) ctx = xkb_context_new(XKB_CONTEXT_NO_FLAGS);
        if (!e || !ctx) return nullptr;
        struct xkb_rule_names names = { nullptr, "pc105", e->code, nullptr, nullptr };
        struct xkb_keymap *km = xkb_keymap_new_from_names(ctx, &names, XKB_KEYMAP_COMPILE_NO_FLAGS);
        if (!km) return nullptr;
        l = make_layout(km, 0, e->lang, e->klid, false);
        xkb_keymap_unref(km);
        if (!add(l)) return nullptr;
    }
    if (flags & 0x1 /* KLF_ACTIVATE */) active_hkl = l->hkl;
    return l->hkl;
}
WINAPI HANDLE tt_kbd_resolve(HANDLE hkl, HANDLE cur, bool set_active)
{
    KbdLock g;
    ensure_locked();
    if (!nlayouts) return nullptr;
    HANDLE resolved = nullptr;
    if ((uintptr_t)hkl == 1 /* HKL_NEXT */ || (uintptr_t)hkl == 0 /* HKL_PREV */) {
        int idx = 0;
        HANDLE base = cur ? cur : active_hkl;
        for (int i = 0; i < nlayouts; i++) if (layouts[i]->hkl == base) { idx = i; break; }
        resolved = (uintptr_t)hkl == 1 ? layouts[(idx + 1) % nlayouts]->hkl : layouts[(idx + nlayouts - 1) % nlayouts]->hkl;
    } else if (Layout *l = find(hkl)) {
        resolved = l->hkl;
    } else {
        return nullptr;
    }
    if (set_active) active_hkl = resolved;
    return resolved;
}
HANDLE tt_kbd_activate(HANDLE hkl)
{
    KbdLock g;
    ensure_locked();
    HANDLE prev = active_hkl;
    if (!nlayouts) return nullptr;
    int cur = 0;
    for (int i = 0; i < nlayouts; i++) if (layouts[i]->hkl == active_hkl) cur = i;
    if ((uintptr_t)hkl == 1) active_hkl = layouts[(cur + 1) % nlayouts]->hkl;                  /* HKL_NEXT */
    else if ((uintptr_t)hkl == 0) active_hkl = layouts[(cur + nlayouts - 1) % nlayouts]->hkl;  /* HKL_PREV */
    else if (Layout *l = find(hkl)) active_hkl = l->hkl;
    else return nullptr;
    return prev;
}
bool tt_kbd_unload(HANDLE hkl)
{
    KbdLock g;
    ensure_locked();
    for (int i = 0; i < nlayouts; i++)
        if (layouts[i]->hkl == hkl) {
            if (layouts[i]->compositor) return true;   /* the system's layouts stay loaded */
            free_layout(layouts[i]);
            for (int j = i; j + 1 < nlayouts; j++) layouts[j] = layouts[j + 1];
            nlayouts--;
            if (active_hkl == hkl) active_hkl = nlayouts ? layouts[0]->hkl : nullptr;
            return true;
        }
    return false;
}

/* ---- kbdus.dll: Win11 US keyboard layout descriptor (64-bit KBD_LONG_POINTER ABI for x64 & WOW64) ---- */
namespace {
struct kbd_vk_to_bit { BYTE vk, mod_bits; };
struct alignas(8) kbd_modifiers {
    alignas(8) uint64_t pVkToBit;
    WORD wMaxModBits;
    BYTE ModNumber[8];
};
struct kbd_vk_to_wchars2 { BYTE vk, attr; WCHAR wch[2]; };
struct kbd_vk_to_wchars3 { BYTE vk, attr; WCHAR wch[3]; };
struct kbd_vk_to_wchars4 { BYTE vk, attr; WCHAR wch[4]; };
struct alignas(8) kbd_vk_to_wchar_table {
    alignas(8) uint64_t pVkToWchars;
    BYTE nModifications;
    BYTE cbSize;
};
struct alignas(8) kbd_vsc_lpwstr {
    BYTE vsc;
    alignas(8) uint64_t pwsz;
};
struct kbd_vsc_vk {
    BYTE vsc;
    uint16_t vk;
};
struct alignas(8) kbd_tables64 {
    alignas(8) uint64_t pCharModifiers;
    alignas(8) uint64_t pVkToWcharTable;
    alignas(8) uint64_t pDeadKey;
    alignas(8) uint64_t pKeyNames;
    alignas(8) uint64_t pKeyNamesExt;
    alignas(8) uint64_t pKeyNamesDead;
    alignas(8) uint64_t pusVSCtoVK;
    BYTE bMaxVSCtoVK;
    alignas(8) uint64_t pVSCtoVK_E0;
    alignas(8) uint64_t pVSCtoVK_E1;
    DWORD fLocaleFlags;
    BYTE nLgMax;
    BYTE cbLgEntry;
    alignas(8) uint64_t pLigature;
    DWORD dwType;
    DWORD dwSubType;
};
static_assert(offsetof(kbd_tables64, pCharModifiers) == 0);
static_assert(offsetof(kbd_tables64, pusVSCtoVK) == 48);
static_assert(offsetof(kbd_tables64, bMaxVSCtoVK) == 56);
static_assert(offsetof(kbd_tables64, pVSCtoVK_E0) == 64);
static_assert(offsetof(kbd_tables64, pVSCtoVK_E1) == 72);
static_assert(offsetof(kbd_tables64, fLocaleFlags) == 80);
static_assert(offsetof(kbd_tables64, pLigature) == 88);
static_assert(offsetof(kbd_tables64, dwType) == 96);
static_assert(offsetof(kbd_tables64, dwSubType) == 100);
static_assert(sizeof(kbd_tables64) == 104);
static_assert(sizeof(kbd_vk_to_wchar_table) == 16);
static_assert(offsetof(kbd_vsc_lpwstr, pwsz) == 8);
static_assert(sizeof(kbd_vsc_lpwstr) == 16);
static_assert(sizeof(kbd_vsc_vk) == 4);

static const kbd_vk_to_bit kbdus_vk_to_bit[] = {
    { 0x10 /* VK_SHIFT */, 1 }, { 0x11 /* VK_CONTROL */, 2 }, { 0x12 /* VK_MENU */, 4 }, { 0, 0 }
};
static const kbd_vk_to_wchars2 kbdus_wchars2[] = {
    { '1', 0, {'1', '!'} }, { '3', 0, {'3', '#'} }, { '4', 0, {'4', '$'} }, { '5', 0, {'5', '%'} },
    { '7', 0, {'7', '&'} }, { '8', 0, {'8', '*'} }, { '9', 0, {'9', '('} }, { '0', 0, {'0', ')'} },
    { 0xBB /* VK_OEM_PLUS */, 0, {'=', '+'} },
    { 'Q', 1, {'q', 'Q'} }, { 'W', 1, {'w', 'W'} }, { 'E', 1, {'e', 'E'} }, { 'R', 1, {'r', 'R'} },
    { 'T', 1, {'t', 'T'} }, { 'Y', 1, {'y', 'Y'} }, { 'U', 1, {'u', 'U'} }, { 'I', 1, {'i', 'I'} },
    { 'O', 1, {'o', 'O'} }, { 'P', 1, {'p', 'P'} }, { 'A', 1, {'a', 'A'} }, { 'S', 1, {'s', 'S'} },
    { 'D', 1, {'d', 'D'} }, { 'F', 1, {'f', 'F'} }, { 'G', 1, {'g', 'G'} }, { 'H', 1, {'h', 'H'} },
    { 'J', 1, {'j', 'J'} }, { 'K', 1, {'k', 'K'} }, { 'L', 1, {'l', 'L'} }, { 'Z', 1, {'z', 'Z'} },
    { 'X', 1, {'x', 'X'} }, { 'C', 1, {'c', 'C'} }, { 'V', 1, {'v', 'V'} }, { 'B', 1, {'b', 'B'} },
    { 'N', 1, {'n', 'N'} }, { 'M', 1, {'m', 'M'} },
    { 0xBA /* VK_OEM_1 */, 0, {';', ':'} }, { 0xDE /* VK_OEM_7 */, 0, {'\'', '"'} },
    { 0xC0 /* VK_OEM_3 */, 0, {'`', '~'} }, { 0xBC /* VK_OEM_COMMA */, 0, {',', '<'} },
    { 0xBE /* VK_OEM_PERIOD */, 0, {'.', '>'} }, { 0xBF /* VK_OEM_2 */, 0, {'/', '?'} },
    { 0x09 /* VK_TAB */, 0, {'\t', '\t'} }, { 0x6B /* VK_ADD */, 0, {'+', '+'} },
    { 0x6E /* VK_DECIMAL */, 0, {'.', '.'} }, { 0x6F /* VK_DIVIDE */, 0, {'/', '/'} },
    { 0x6A /* VK_MULTIPLY */, 0, {'*', '*'} }, { 0x6D /* VK_SUBTRACT */, 0, {'-', '-'} },
    { 0x60, 0, {'0', '0'} }, { 0x61, 0, {'1', '1'} }, { 0x62, 0, {'2', '2'} }, { 0x63, 0, {'3', '3'} },
    { 0x64, 0, {'4', '4'} }, { 0x65, 0, {'5', '5'} }, { 0x66, 0, {'6', '6'} }, { 0x67, 0, {'7', '7'} },
    { 0x68, 0, {'8', '8'} }, { 0x69, 0, {'9', '9'} },
    { 0, 0, {0, 0} }
};
static const kbd_vk_to_wchars3 kbdus_wchars3[] = {
    { 0xDB /* VK_OEM_4 */, 0, {'[', '{', 0x1B} },
    { 0xDD /* VK_OEM_6 */, 0, {']', '}', 0x1D} },
    { 0xDC /* VK_OEM_5 */, 0, {'\\', '|', 0x1C} },
    { 0x08 /* VK_BACK */, 0, {'\b', '\b', 0x7F} },
    { 0x1B /* VK_ESCAPE */, 0, {0x1B, 0x1B, 0x1B} },
    { 0x0D /* VK_RETURN */, 0, {'\r', '\r', '\n'} },
    { 0x20 /* VK_SPACE */, 0, {' ', ' ', ' '} },
    { 0x03 /* VK_CANCEL */, 0, {0x03, 0x03, 0x03} },
    { 0, 0, {0, 0, 0} }
};
static const kbd_vk_to_wchars4 kbdus_wchars4[] = {
    { '2', 0, {'2', '@', 0xF000 /* WCH_NONE */, 0x00} },
    { '6', 0, {'6', '^', 0xF000 /* WCH_NONE */, 0x1E} },
    { 0xBD /* VK_OEM_MINUS */, 0, {'-', '_', 0xF000 /* WCH_NONE */, 0x1F} },
    { 0, 0, {0, 0, 0, 0} }
};
static const uint16_t kbdus_vsc_to_vk[0x80] = {
    0xFF, 0x1B, '1',  '2',  '3',  '4',  '5',  '6',  '7',  '8',  '9',  '0',  0xBD, 0xBB, 0x08, 0x09,
    'Q',  'W',  'E',  'R',  'T',  'Y',  'U',  'I',  'O',  'P',  0xDB, 0xDD, 0x0D, 0xA2, 'A',  'S',
    'D',  'F',  'G',  'H',  'J',  'K',  'L',  0xBA, 0xDE, 0xC0, 0xA0, 0xDC, 'Z',  'X',  'C',  'V',
    'B',  'N',  'M',  0xBC, 0xBE, 0xBF, 0x01A1, 0x026A, 0xA4, 0x20, 0x14, 0x70, 0x71, 0x72, 0x73, 0x74,
    0x75, 0x76, 0x77, 0x78, 0x79, 0x0390, 0x0291, 0x0A24, 0x0A26, 0x0A21, 0x6D, 0x0A25, 0x0A0C, 0x0A27, 0x6B, 0x0A23,
    0x0A28, 0x0A22, 0x0A2D, 0x0A2E, 0x2C, 0xFF, 0xE2, 0x7A, 0x7B, 0x0C, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0x7C, 0x7D, 0x7E, 0x7F, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x87, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
};
static const kbd_vsc_vk kbdus_vsc_to_vk_e0[] = {
    { 0x1C, 0x010D }, { 0x1D, 0x01A3 }, { 0x35, 0x016F }, { 0x37, 0x012C }, { 0x38, 0x01A5 },
    { 0x45, 0x0190 }, { 0x46, 0x0103 }, { 0x47, 0x0124 }, { 0x48, 0x0126 }, { 0x49, 0x0121 },
    { 0x4B, 0x0125 }, { 0x4D, 0x0127 }, { 0x4F, 0x0123 }, { 0x50, 0x0128 }, { 0x51, 0x0122 },
    { 0x52, 0x012D }, { 0x53, 0x012E }, { 0x5B, 0x015B }, { 0x5C, 0x015C }, { 0x5D, 0x015D },
    { 0, 0 }
};
static const kbd_vsc_vk kbdus_vsc_to_vk_e1[] = {
    { 0x1D, 0x13 /* VK_PAUSE */ }, { 0, 0 }
};
static const char16_t kn_esc[] = u"Esc", kn_bs[] = u"Backspace", kn_tab[] = u"Tab", kn_ent[] = u"Enter",
                      kn_ctrl[] = u"Ctrl", kn_sh[] = u"Shift", kn_alt[] = u"Alt", kn_sp[] = u"Space",
                      kn_rctrl[] = u"Right Ctrl", kn_ralt[] = u"Right Alt";
static kbd_tables64 *alloc_kbdus_guest_tables()
{
    auto align8 = [](size_t x) { return (x + 7u) & ~(size_t)7u; };
    const char16_t *const kn_strs[8] = { kn_esc, kn_bs, kn_tab, kn_ent, kn_ctrl, kn_sh, kn_alt, kn_sp };
    const size_t kn_sz[8] = { sizeof(kn_esc), sizeof(kn_bs), sizeof(kn_tab), sizeof(kn_ent),
                              sizeof(kn_ctrl), sizeof(kn_sh), sizeof(kn_alt), sizeof(kn_sp) };
    const BYTE kn_vsc[8] = { 0x01, 0x0E, 0x0F, 0x1C, 0x1D, 0x2A, 0x38, 0x39 };
    const char16_t *const kne_strs[2] = { kn_rctrl, kn_ralt };
    const size_t kne_sz[2] = { sizeof(kn_rctrl), sizeof(kn_ralt) };
    const BYTE kne_vsc[2] = { 0x1D, 0x38 };

    size_t sz = 0;
    size_t off_tbl = sz;     sz = align8(sz + sizeof(kbd_tables64));
    size_t off_mods = sz;    sz = align8(sz + sizeof(kbd_modifiers));
    size_t off_v2b = sz;     sz = align8(sz + sizeof(kbdus_vk_to_bit));
    size_t off_wtbl = sz;    sz = align8(sz + 4u * sizeof(kbd_vk_to_wchar_table));
    size_t off_w2 = sz;      sz = align8(sz + sizeof(kbdus_wchars2));
    size_t off_w3 = sz;      sz = align8(sz + sizeof(kbdus_wchars3));
    size_t off_w4 = sz;      sz = align8(sz + sizeof(kbdus_wchars4));
    size_t off_kn = sz;      sz = align8(sz + 9u * sizeof(kbd_vsc_lpwstr));
    size_t off_kne = sz;     sz = align8(sz + 3u * sizeof(kbd_vsc_lpwstr));
    size_t off_v2v = sz;     sz = align8(sz + sizeof(kbdus_vsc_to_vk));
    size_t off_e0 = sz;      sz = align8(sz + sizeof(kbdus_vsc_to_vk_e0));
    size_t off_e1 = sz;      sz = align8(sz + sizeof(kbdus_vsc_to_vk_e1));
    size_t off_kns[8], off_knes[2];
    for (int i = 0; i < 8; i++) { off_kns[i] = sz; sz = align8(sz + kn_sz[i]); }
    for (int i = 0; i < 2; i++) { off_knes[i] = sz; sz = align8(sz + kne_sz[i]); }

    BYTE *base = static_cast<BYTE *>(tt_heap_alloc(sz, true));
    if (!base) return nullptr;
    auto at = [&](size_t off) -> void * { return base + off; };
    auto ptr64 = [&](size_t off) -> uint64_t { return (uint64_t)(uintptr_t)(base + off); };

    memcpy(at(off_v2b), kbdus_vk_to_bit, sizeof(kbdus_vk_to_bit));
    memcpy(at(off_w2), kbdus_wchars2, sizeof(kbdus_wchars2));
    memcpy(at(off_w3), kbdus_wchars3, sizeof(kbdus_wchars3));
    memcpy(at(off_w4), kbdus_wchars4, sizeof(kbdus_wchars4));
    memcpy(at(off_v2v), kbdus_vsc_to_vk, sizeof(kbdus_vsc_to_vk));
    memcpy(at(off_e0), kbdus_vsc_to_vk_e0, sizeof(kbdus_vsc_to_vk_e0));
    memcpy(at(off_e1), kbdus_vsc_to_vk_e1, sizeof(kbdus_vsc_to_vk_e1));

    auto *mods = static_cast<kbd_modifiers *>(at(off_mods));
    *mods = { ptr64(off_v2b), 3, { 0, 1, 2, 3, 0x0F, 0x0F, 0x0F, 0x0F } };

    auto *wtbl = static_cast<kbd_vk_to_wchar_table *>(at(off_wtbl));
    wtbl[0] = { ptr64(off_w2), 2, sizeof(kbd_vk_to_wchars2) };
    wtbl[1] = { ptr64(off_w3), 3, sizeof(kbd_vk_to_wchars3) };
    wtbl[2] = { ptr64(off_w4), 4, sizeof(kbd_vk_to_wchars4) };
    wtbl[3] = { 0, 0, 0 };

    auto *kn = static_cast<kbd_vsc_lpwstr *>(at(off_kn));
    for (int i = 0; i < 8; i++) {
        memcpy(at(off_kns[i]), kn_strs[i], kn_sz[i]);
        kn[i] = { kn_vsc[i], ptr64(off_kns[i]) };
    }
    kn[8] = { 0, 0 };

    auto *kne = static_cast<kbd_vsc_lpwstr *>(at(off_kne));
    for (int i = 0; i < 2; i++) {
        memcpy(at(off_knes[i]), kne_strs[i], kne_sz[i]);
        kne[i] = { kne_vsc[i], ptr64(off_knes[i]) };
    }
    kne[2] = { 0, 0 };

    auto *t = static_cast<kbd_tables64 *>(at(off_tbl));
    t->pCharModifiers = ptr64(off_mods);
    t->pVkToWcharTable = ptr64(off_wtbl);
    t->pKeyNames = ptr64(off_kn);
    t->pKeyNamesExt = ptr64(off_kne);
    t->pusVSCtoVK = ptr64(off_v2v);
    t->bMaxVSCtoVK = (BYTE)(sizeof(kbdus_vsc_to_vk) / sizeof(kbdus_vsc_to_vk[0]));
    t->pVSCtoVK_E0 = ptr64(off_e0);
    t->pVSCtoVK_E1 = ptr64(off_e1);
    t->fLocaleFlags = 0x00010000u;   /* MAKELONG(0, KBD_VERSION=1): US layout has no KLLF_ALTGR */
    t->dwType = 4;
    return t;
}
}   /* namespace */
static WINAPI void *tt_KbdLayerDescriptor(void)
{
    static kbd_tables64 *s_tbl = nullptr;
    kbd_tables64 *cur = __atomic_load_n(&s_tbl, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    kbd_tables64 *p = alloc_kbdus_guest_tables();
    if (!p) return nullptr;
    kbd_tables64 *expected = nullptr;
    if (!__atomic_compare_exchange_n(&s_tbl, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(p);
        return expected;
    }
    return p;
}
TT_EXPORTS("kbdus", kbdus_exports, TT_X(KbdLayerDescriptor))
