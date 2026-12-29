/*
 * Unified Steam Input coexistence and user-space peripheral device filter.
 *
 * Enforces Steam Input's device-filter environment variables consistently across all input and
 * device backends (evdev/XInput/DirectInput/winmm_joy/XUSB, hidraw/hid.dll/SetupAPI, WinUSB):
 *   - SDL_GAMECONTROLLER_IGNORE_DEVICES        (comma-separated VID/PID or VID:PID or VID blocklist)
 *   - SDL_GAMECONTROLLER_IGNORE_DEVICES_EXCEPT (comma-separated allowlist; overrides ignore list)
 *   - SteamVirtualGamepadInfo                  (Steam VDF file path or inline VID/PID metadata)
 *   - TITANIA_HIDRAW_ALLOW / TITANIA_HIDRAW_BLOCK / PROTON_ENABLE_HIDRAW / PROTON_DISABLE_HIDRAW
 *
 * When Steam Input is active and translating a physical VID:PID, Titania hides that physical
 * hidraw/evdev/WinUSB device while keeping Steam's virtual gamepad exposed (preventing double
 * input and LED/rumble conflicts). Unmanaged peripherals (HOTAS, wheels, DACs, VR/USB utilities)
 * pass through cleanly.
 */
#pragma once
#include "titania.h"
#include "ascii.h"
#include "guest_probe.h"
#include "try_alloc.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <array>
#include <string>
#include <vector>

enum tt_si_backend {
    TT_SI_EVDEV  = 0, /* XInput, DirectInput, winmm_joy, XUSB, WGI */
    TT_SI_HIDRAW = 1, /* hid.dll, SetupAPI HID interfaces */
    TT_SI_WINUSB = 2, /* winusb.dll, SetupAPI USB device interfaces */
};

struct tt_vid_pid {
    uint16_t vid;
    uint16_t pid;
    bool any_pid;
};

struct tt_si_policy {
    std::vector<tt_vid_pid> ignore_list;
    std::vector<tt_vid_pid> except_list;
    std::vector<tt_vid_pid> steam_vg_phys;
    std::vector<tt_vid_pid> steam_vg_virt;
    bool steam_vg_active = false;
    std::vector<tt_vid_pid> hidraw_allow;
    std::vector<tt_vid_pid> hidraw_block;
    bool hidraw_allow_all = false;
    bool hidraw_block_all = false;
    std::vector<tt_vid_pid> proton_enable_list;
    std::vector<tt_vid_pid> proton_disable_list;
    bool proton_enable_all = false;
    bool proton_disable_all = false;
};

static inline void tt_si_trim(const char *&b, const char *&e)
{
    while (b < e && (*b == ' ' || *b == '\t' || *b == '\r' || *b == '\n')) b++;
    while (e > b && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n')) e--;
}

static inline int tt_si_hex_digit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static inline bool tt_si_parse_u16_hex(const char *b, const char *e, uint16_t *out)
{
    tt_si_trim(b, e);
    if (e - b >= 2 && b[0] == '0' && (b[1] == 'x' || b[1] == 'X')) b += 2;
    size_t len = (size_t)(e - b);
    if (len == 0 || len > 4) return false;
    uint32_t v = 0;
    for (const char *p = b; p < e; p++) {
        int d = tt_si_hex_digit(*p);
        if (d < 0) return false;
        v = (v << 4) | (uint32_t)d;
    }
    *out = (uint16_t)v;
    return true;
}

// Parse a single VID/PID token: "0xVVVV/0xPPPP", "VVVV/PPPP", "0xVVVV:0xPPPP", "VVVV:PPPP",
// "0xVVVV", "VVVV", "0xVVVV/*", or "0xVVVV/0x0000" (PID 0 with nonzero VID = wildcard, as SDL).
static inline bool tt_si_parse_vidpid_token(const char *b, const char *e, tt_vid_pid *out)
{
    tt_si_trim(b, e);
    if (b >= e) return false;
    const char *sep = nullptr;
    for (const char *p = b; p < e; p++) {
        if (*p == '/' || *p == ':') { sep = p; break; }
    }
    uint16_t vid = 0, pid = 0;
    if (!sep) {
        if (!tt_si_parse_u16_hex(b, e, &vid) || vid == 0) return false;
        *out = { vid, 0, true };
        return true;
    }
    if (!tt_si_parse_u16_hex(b, sep, &vid)) return false;
    const char *pb = sep + 1, *pe = e;
    tt_si_trim(pb, pe);
    if (pb == pe || (pe - pb == 1 && *pb == '*')) {
        if (vid == 0) return false;
        *out = { vid, 0, true };
        return true;
    }
    if (!tt_si_parse_u16_hex(pb, pe, &pid)) return false;
    if (vid == 0 && pid == 0) return false;
    *out = { vid, pid, (vid != 0 && pid == 0) };
    return true;
}

static inline void tt_si_parse_vidpid_list(const char *s, std::vector<tt_vid_pid> &out)
{
    if (!s || !*s) return;
    const char *p = s;
    while (*p) {
        const char *c = p;
        while (*c && *c != ',') c++;
        tt_vid_pid vp;
        if (tt_si_parse_vidpid_token(p, c, &vp)) out.push_back(vp);
        p = *c ? c + 1 : c;
    }
}

static inline bool tt_si_list_matches(const std::vector<tt_vid_pid> &list, uint16_t vid, uint16_t pid)
{
    for (const tt_vid_pid &e : list) {
        if (e.vid == vid && (e.any_pid || e.pid == pid)) return true;
    }
    return false;
}

static inline bool tt_si_is_all_token(const char *s)
{
    if (!s) return false;
    const char *b = s, *e = s + strlen(s);
    tt_si_trim(b, e);
    size_t n = (size_t)(e - b);
    return (n == 1 && *b == '*') || (n == 3 && !tt_ascii_strncasecmp(b, "all", 3));
}

static inline bool tt_si_is_truthy(const char *s)
{
    if (!s) return false;
    const char *b = s, *e = s + strlen(s);
    tt_si_trim(b, e);
    size_t n = (size_t)(e - b);
    return (n == 1 && *b == '1') || (n == 4 && !tt_ascii_strncasecmp(b, "true", 4)) ||
           (n == 3 && !tt_ascii_strncasecmp(b, "yes", 3));
}

static inline bool tt_si_name_has_steam_vg(const char *name)
{
    if (!name || !*name) return false;
    static const char needle[] = "steam virtual gamepad";
    constexpr size_t nlen = sizeof(needle) - 1;
    size_t hlen = strlen(name);
    if (hlen < nlen) return false;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (!tt_ascii_strncasecmp(name + i, needle, nlen)) return true;
    }
    return false;
}

static inline bool tt_si_is_steam_virtual_gamepad(uint16_t vid, uint16_t pid, const char *name,
                                                  const std::vector<tt_vid_pid> *extra_virt = nullptr)
{
    if (vid == 0x28DEu && pid == 0x11FFu) return true;
    if (tt_si_name_has_steam_vg(name)) return true;
    if (extra_virt && tt_si_list_matches(*extra_virt, vid, pid)) return true;
    return false;
}

static inline void tt_si_parse_vg_text(const char *text, size_t len,
                                       std::vector<tt_vid_pid> &phys_out,
                                       std::vector<tt_vid_pid> &virt_out)
{
    bool has_vid = false, has_pid = false, has_vvid = false, has_vpid = false;
    uint16_t cur_vid = 0, cur_pid = 0, cur_vvid = 0, cur_vpid = 0;
    auto flush_phys = [&]() {
        if (has_vid && cur_vid) phys_out.push_back({ cur_vid, has_pid ? cur_pid : (uint16_t)0, !has_pid || cur_pid == 0 });
        has_vid = has_pid = false; cur_vid = cur_pid = 0;
    };
    auto flush_virt = [&]() {
        if (has_vvid && cur_vvid) virt_out.push_back({ cur_vvid, has_vpid ? cur_vpid : (uint16_t)0, !has_vpid || cur_vpid == 0 });
        has_vvid = has_vpid = false; cur_vvid = cur_vpid = 0;
    };
    enum PendingKey { PK_NONE, PK_VID, PK_PID, PK_VVID, PK_VPID };
    PendingKey pk = PK_NONE;
    auto apply_val = [&](PendingKey k, const char *vb, const char *ve) {
        uint16_t v = 0;
        if (!tt_si_parse_u16_hex(vb, ve, &v)) return;
        if (k == PK_VID) { if (has_vid) flush_phys(); cur_vid = v; has_vid = true; }
        else if (k == PK_PID) { cur_pid = v; has_pid = true; if (has_vid) flush_phys(); }
        else if (k == PK_VVID) { if (has_vvid) flush_virt(); cur_vvid = v; has_vvid = true; }
        else if (k == PK_VPID) { cur_vpid = v; has_vpid = true; if (has_vvid) flush_virt(); }
    };
    auto match_key = [](const char *kb, const char *ke) -> PendingKey {
        size_t n = (size_t)(ke - kb);
        if (n == 3 && !tt_ascii_strncasecmp(kb, "vid", 3)) return PK_VID;
        if (n == 3 && !tt_ascii_strncasecmp(kb, "pid", 3)) return PK_PID;
        if (n == 11 && !tt_ascii_strncasecmp(kb, "virtual_vid", 11)) return PK_VVID;
        if (n == 11 && !tt_ascii_strncasecmp(kb, "virtual_pid", 11)) return PK_VPID;
        return PK_NONE;
    };

    const char *p = text, *end = text + len;
    while (p < end) {
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',' || *p == ';')) p++;
        if (p >= end) break;
        if (*p == '{' || *p == '}') {
            flush_phys(); flush_virt(); pk = PK_NONE;
            p++;
            continue;
        }
        if (*p == '"') {
            const char *tb = ++p;
            while (p < end && *p != '"' && *p != '\n') p++;
            const char *te = p;
            if (p < end && *p == '"') p++;
            if (pk != PK_NONE) { apply_val(pk, tb, te); pk = PK_NONE; }
            else pk = match_key(tb, te);
            continue;
        }
        const char *tb = p;
        while (p < end && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && *p != ',' && *p != ';' && *p != '{' && *p != '}' && *p != '"') p++;
        const char *te = p;
        const char *eq = nullptr;
        for (const char *q = tb; q < te; q++) if (*q == '=') { eq = q; break; }
        if (eq) {
            PendingKey k = match_key(tb, eq);
            if (k != PK_NONE) apply_val(k, eq + 1, te);
            pk = PK_NONE;
        } else if (pk != PK_NONE) {
            apply_val(pk, tb, te);
            pk = PK_NONE;
        } else {
            PendingKey k = match_key(tb, te);
            if (k != PK_NONE) {
                pk = k;
            } else {
                tt_vid_pid vp;
                bool has_sep = false;
                for (const char *q = tb; q < te; q++) if (*q == '/' || *q == ':') { has_sep = true; break; }
                if (has_sep && tt_si_parse_vidpid_token(tb, te, &vp)) phys_out.push_back(vp);
            }
        }
    }
    flush_phys();
    flush_virt();
}

static inline bool tt_si_parse_virtual_gamepad_info(const char *val,
                                                    std::vector<tt_vid_pid> &phys_out,
                                                    std::vector<tt_vid_pid> &virt_out)
{
    if (!val || !*val) return false;
    int fd;
    do { fd = open(val, O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
            tt::TryBuf buf;
            char tmp[2048];
            for (;;) {
                ssize_t r;
                do { r = read(fd, tmp, sizeof(tmp)); } while (r < 0 && errno == EINTR);
                if (r <= 0) break;
                if (!buf.append(tmp, (size_t)r)) { close(fd); return false; }
            }
            close(fd);
            if (buf.size()) tt_si_parse_vg_text(buf.data(), buf.size(), phys_out, virt_out);
            return true;
        }
        close(fd);
    }
    size_t before_p = phys_out.size(), before_v = virt_out.size();
    tt_si_parse_vg_text(val, strlen(val), phys_out, virt_out);
    return phys_out.size() > before_p || virt_out.size() > before_v;
}

static inline bool tt_si_getenv(const char *name, std::string &out)
{
    out.clear();
    if (char *v = tt_env_get(name)) {
        out = v;
        free(v);
        return !out.empty();
    }
    /* Once Windows env (tt_peb) is initialized, trust tt_env_get() alone for non-TITANIA_*
     * vars so SetEnvironmentVariable(..., NULL) or custom child env blocks are not resurrected
     * from host environ. TITANIA_* vars are intentionally omitted from PEB unless TITANIA_TEST_ENV=1
     * (src/process_env.cpp), so fall back to host getenv() only for those when !test_env. */
    bool allow_host = !tt_peb;
    if (!allow_host && !strncmp(name, "TITANIA_", 8)) {
        const char *te = getenv("TITANIA_TEST_ENV");
        allow_host = !(te && !strcmp(te, "1"));
    }
    if (allow_host) {
        if (const char *g = getenv(name)) {
            if (*g) { out = g; return true; }
        }
    }
    return false;
}

static inline void tt_si_load_policy(tt_si_policy &pol)
{
    std::string v;
    if (tt_si_getenv("SDL_GAMECONTROLLER_IGNORE_DEVICES", v))
        tt_si_parse_vidpid_list(v.c_str(), pol.ignore_list);
    if (tt_si_getenv("SDL_GAMECONTROLLER_IGNORE_DEVICES_EXCEPT", v))
        tt_si_parse_vidpid_list(v.c_str(), pol.except_list);
    if (tt_si_getenv("SteamVirtualGamepadInfo", v))
        pol.steam_vg_active = tt_si_parse_virtual_gamepad_info(v.c_str(), pol.steam_vg_phys, pol.steam_vg_virt);
    if (tt_si_getenv("TITANIA_HIDRAW_ALLOW", v)) {
        if (tt_si_is_all_token(v.c_str())) pol.hidraw_allow_all = true;
        else tt_si_parse_vidpid_list(v.c_str(), pol.hidraw_allow);
    }
    if (tt_si_getenv("TITANIA_HIDRAW_BLOCK", v)) {
        if (tt_si_is_all_token(v.c_str())) pol.hidraw_block_all = true;
        else tt_si_parse_vidpid_list(v.c_str(), pol.hidraw_block);
    }
    if (tt_si_getenv("PROTON_ENABLE_HIDRAW", v)) {
        if (tt_si_is_truthy(v.c_str()) || tt_si_is_all_token(v.c_str())) pol.proton_enable_all = true;
        else tt_si_parse_vidpid_list(v.c_str(), pol.proton_enable_list);
    }
    if (tt_si_getenv("PROTON_DISABLE_HIDRAW", v)) {
        if (tt_si_is_truthy(v.c_str()) || tt_si_is_all_token(v.c_str())) pol.proton_disable_all = true;
        else tt_si_parse_vidpid_list(v.c_str(), pol.proton_disable_list);
    }
}

/* Changes with a file, or with the entries of a directory; all 0: not there. Before Linux 6.13 two changes within a tick have
 * the same time, so an id differs from itself once the last change is 20 ms old: what came in between is seen then. */
using tt_si_file_id = std::array<uint64_t, 4>;
static inline tt_si_file_id tt_si_file_id_of(const char *path)
{
    struct stat st;
    if (stat(path, &st)) return {};
    auto ns = [](const struct timespec &t) { return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec; };
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    return { (uint64_t)st.st_ino, (uint64_t)st.st_size, ns(st.st_mtim), ns(st.st_ctim) | (ns(now) - ns(st.st_mtim) < 20000000u ? 1ull << 63 : 0) };
}
/* What a policy was read from: the environment and Steam's file. An answer that came from a policy holds as long as same()
 * says so, without a search through the environment (bug: seven of them per joyGetPosEx). As Windows' loader does with PATH,
 * it goes by EnvironmentVersion, which every change through the API raises. Take it before the policy is read. */
struct tt_si_source {
    void *env = nullptr, *version = nullptr;   /* env NULL: none (yet), never the same */
    std::string file;
    tt_si_file_id file_id = {};

    static bool read_env(void **env, void **version)
    {
        void *pp = nullptr;
        return tt_peb && tt_probe_peek_copy(&pp, tt_peb + PEB_ProcessParameters, sizeof(pp)) && pp &&
               tt_probe_peek_copy(env, &((RTL_USER_PROCESS_PARAMETERS *)pp)->Environment, sizeof(*env)) &&
               tt_probe_peek_copy(version, &((RTL_USER_PROCESS_PARAMETERS *)pp)->EnvironmentVersion, sizeof(*version));
    }
    static tt_si_source now()
    {
        tt_si_source s;
        if (!read_env(&s.env, &s.version)) s.env = nullptr;
        if (tt_si_getenv("SteamVirtualGamepadInfo", s.file)) s.file_id = tt_si_file_id_of(s.file.c_str());
        return s;
    }
    bool same() const
    {
        void *e, *v;
        return env && read_env(&e, &v) && e == env && v == version && (file.empty() || tt_si_file_id_of(file.c_str()) == file_id);
    }
};

/* Returns true if the device should be HIDDEN on `backend`. */
static inline bool tt_si_device_hidden(const tt_si_policy &pol, tt_si_backend backend,
                                       uint16_t vid, uint16_t pid, const char *name,
                                       bool is_game_controller)
{
    if (backend == TT_SI_HIDRAW) {
        if (pol.hidraw_block_all || tt_si_list_matches(pol.hidraw_block, vid, pid)) return true;
        if (pol.hidraw_allow_all) return false;
        if (!pol.hidraw_allow.empty()) return !tt_si_list_matches(pol.hidraw_allow, vid, pid);
        if (tt_si_list_matches(pol.proton_enable_list, vid, pid)) return false;
        if (tt_si_list_matches(pol.proton_disable_list, vid, pid)) return true;
        if (pol.proton_disable_all && !pol.proton_enable_all) return true;
    }

    bool is_vg = tt_si_is_steam_virtual_gamepad(vid, pid, name, &pol.steam_vg_virt);

    /* SDL_GAMECONTROLLER_IGNORE_DEVICES_EXCEPT overrides SDL_GAMECONTROLLER_IGNORE_DEVICES. */
    if (!pol.except_list.empty()) {
        if (tt_si_list_matches(pol.except_list, vid, pid)) return false;
        if (pol.steam_vg_active && is_vg) return false;
        if (backend == TT_SI_EVDEV) return true;
        if (backend == TT_SI_HIDRAW && is_game_controller) return true;
    }

    if (tt_si_list_matches(pol.ignore_list, vid, pid)) {
        if (pol.steam_vg_active && tt_si_name_has_steam_vg(name)) return false;
        return true;
    }

    if (pol.steam_vg_active) {
        if (is_vg) return false;
        if (tt_si_list_matches(pol.steam_vg_phys, vid, pid)) return true;
    }

    return false;
}

static inline bool tt_si_device_hidden(tt_si_backend backend, uint16_t vid, uint16_t pid,
                                       const char *name, bool is_game_controller)
{
    tt_si_policy pol;
    tt_si_load_policy(pol);
    return tt_si_device_hidden(pol, backend, vid, pid, name, is_game_controller);
}
