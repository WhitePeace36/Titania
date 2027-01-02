/*
 * advapi32 security: access tokens, SIDs, privileges, account lookup, security descriptors and
 * ACLs, and the ETW entry points programs call unconditionally.
 *
 * The process runs as one desktop user: a per-machine user SID S-1-5-21-a-b-c-1000 derived from
 * /etc/machine-id, the usual default groups, and an elevated administrator's token (the default, like
 * Proton) or with TITANIA_UAC=1 UAC's filtered one (see tt_elevated). Tokens are objects with their own
 * privilege state: duplicates are independent, threads impersonate with real token objects.
 * AdjustTokenPrivileges reports ERROR_NOT_ALL_ASSIGNED for privileges a token does not hold.
 */
#include "security_internal.h"
#include "util/as_process.h"
#include "util/ascii.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/handle_rights.h"
#include "util/keep_errno.h"
#include "util/named_object.h"
#include "util/sid.h"
#include "proclist.h"
#include "util/random.h"
#include "util/sa_copy.h"
#include "util/sd_probe.h"
#include "util/token_serial.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <limits.h>
#include <unordered_map>
#include <time.h>
#include <new>

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

DWORD tt_sec::map_generic(DWORD m, const GENERIC_MAPPING_ *g)
{
    if (m & 0x80000000) m |= g->GenericRead;
    if (m & 0x40000000) m |= g->GenericWrite;
    if (m & 0x20000000) m |= g->GenericExecute;
    if (m & 0x10000000) m |= g->GenericAll;
    return m & 0x0FFFFFFF;
}

/* Two modes (decision 28 of the out-of-process COM review):
 *  - default (TITANIA_UAC unset or 0): like Proton, programs run as an elevated administrator; launchers,
 *    installers and anti-cheat setups insist on it and Wine-based environments always granted it.
 *  - TITANIA_UAC=1: UAC as on Windows for a member of Administrators: programs start with the filtered
 *    token (Administrators for deny only, medium integrity, the standard privileges); a program whose
 *    manifest asks for requireAdministrator or highestAvailable, a "runas" child (ShellExecute) and a
 *    32-bit installer without a requestedExecutionLevel (UAC's installer detection: "setup", "install",
 *    "update" in the file name) start elevated. Windows shows a consent prompt (ShellExecute) or fails
 *    CreateProcess with ERROR_ELEVATION_REQUIRED; with no security boundary between the processes of one
 *    Linux user, Titania approves every request (CreateProcess too, as Wine does).
 * In both modes a child gets its parent's token unless it is elevated as above, Explorer (COM's
 * ShellWindows, how Chromium and WebView2 start a program "as the user") runs with the filtered token, the
 * builtin msiexec always runs elevated (the Installer service's custom actions), and the compatibility
 * layers decide per program as on Windows: AppCompatFlags\Layers (HKCU, then HKLM; the value named after
 * the program's path) or __COMPAT_LAYER holding RUNASADMIN elevates it, RUNASINVOKER keeps a manifest from
 * elevating it and, in the default mode, starts a program not started by another Titania process with
 * the filtered token (as Explorer on Windows would). */
static bool uac_on(void) { const char *u = getenv("TITANIA_UAC"); return u && *u && strcmp(u, "0"); }
bool tt_elevated = !uac_on();
bool tt_sec_limited;   /* see tt_access_limited (titania.h) */
__thread bool tt_spawn_elevate;
__thread bool tt_spawn_deelevate;
__thread unsigned tt_as_process;

/* the requestedExecutionLevel of a manifest: -1 none, 0 asInvoker, 1 highestAvailable, 2 requireAdministrator */
int tt_manifest_run_level(const char *m, size_t len)
{
    if (!m) return -1;
    std::string x(m, len);
    for (char &c : x) c = (char)tolower((unsigned char)c);
    size_t p = x.find("requestedexecutionlevel");
    if (p == std::string::npos) return -1;
    size_t e = x.find('>', p), l = x.find("level", p + 23);
    if (l == std::string::npos || (e != std::string::npos && l > e)) return -1;
    size_t q = x.find_first_of("\"'", l);
    if (q == std::string::npos || (e != std::string::npos && q > e)) return -1;
    size_t v = q + 1;
    while (v < x.size() && isspace((unsigned char)x[v])) v++;
    if (!x.compare(v, 20, "requireadministrator")) return 2;
    if (!x.compare(v, 16, "highestavailable")) return 1;
    return 0;
}
#define SEC_CACHED_BUILTIN(dll, name) ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })

/* the compatibility layers of the program at win_path: __COMPAT_LAYER and AppCompatFlags\Layers, lower case */
static std::string compat_layers(const WCHAR *win_path)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    std::string layer;                                      /* the Windows environment (a child's is its parent's block) */
    typedef DWORD (WINAPI *gev_t)(const char *, char *, DWORD);
    if (gev_t gev = (gev_t)SEC_CACHED_BUILTIN("kernel32", "GetEnvironmentVariableA")) {
        char cl[256];
        DWORD n = gev("__COMPAT_LAYER", cl, sizeof cl);
        if (n && n < sizeof cl) {
            layer.assign(cl, n);
        } else if (n >= sizeof cl) {
            std::string big;
            for (int attempt = 0; attempt < 4; attempt++) {
                if (!tt::try_str_reset_resize(big, n)) break;
                DWORD got = gev("__COMPAT_LAYER", &big[0], n);
                if (got && got < n) { layer.assign(big.data(), got); break; }
                if (!got) break;
                n = got;
            }
        }
    }
    if (win_path && *win_path) {
        typedef LONG (WINAPI *rgv_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
        rgv_t rgv = (rgv_t)SEC_CACHED_BUILTIN("advapi32", "RegGetValueW");
        static const char key[] = "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers";
        WCHAR k[sizeof key];
        for (size_t i = 0; i < sizeof key; i++) k[i] = (WCHAR)key[i];
        const HANDLE roots[2] = { (HANDLE)(ULONG_PTR)0x80000001 /* HKCU */, (HANDLE)(ULONG_PTR)0x80000002 /* HKLM */ };
        for (HANDLE r : roots) {
            if (!rgv) break;
            WCHAR v[256]; DWORD bytes = sizeof v;
            LONG st = rgv(r, k, win_path, 0x2 /* RRF_RT_REG_SZ */, nullptr, v, &bytes);
            if (!st) {
                for (const WCHAR *p = v; *p; p++) layer += (char)(*p < 128 ? *p : '_');
                break;
            }
            if (st == 234 /* ERROR_MORE_DATA */ && bytes) {
                std::vector<WCHAR> big;
                bool found = false;
                for (int attempt = 0; attempt < 4; attempt++) {
                    size_t need = (size_t)bytes / sizeof(WCHAR) + 2;
                    if (need > UINT32_MAX / sizeof(WCHAR) || !tt::try_vec_grow(big, need)) break;
                    big.assign(need, 0);
                    DWORD cap = (DWORD)(need * sizeof(WCHAR));
                    st = rgv(r, k, win_path, 0x2, nullptr, big.data(), &cap);
                    if (!st) {
                        for (const WCHAR *p = big.data(); *p; p++) layer += (char)(*p < 128 ? *p : '_');
                        found = true;
                        break;
                    }
                    if (st != 234 || !cap) break;
                    bytes = cap;
                }
                if (found) break;
            }
        }
    }
    for (char &c : layer) c = (char)tolower((unsigned char)c);
    return layer;
}
/* true when the token is a pure LUA_TOKEN (no extra restrictions, deny-only SIDs, or AppContainer).
 * require_high: true for manifest/RunAsAdmin elevation (must come from High IL, NTR-1/NTS-3); false for msiexec. */
static bool lua_only(const token *t, bool require_high)
{
    return t->lua && t->acct == TOK_ACCT_USER && !(t->kind & IMP_ANONYMOUS) &&
           t->nprivs >= STANDARD_PRIVS && !t->nrestrict && !t->write_restricted &&
           !t->deny_only && !t->appcontainer && (!require_high || token_il(t) >= 12288u);
}
/* whether the program starting in this process is elevated (process.cpp, once the main image is mapped,
 * before any of its code or DLL entry point runs): see the comment at tt_elevated */
void tt_token_main_image(const WCHAR *win_path, const char *manifest, size_t len)
{
    /* An explicit primary token from CreateProcessAsUser (adopted in tt_spawn_child_init) is authoritative,
     * except a pure elevated LUA_TOKEN child launching a requireAdministrator/RunAsAdmin program (NTR-1/NTS-3) */
    bool lua = false;
    { token *t = process_token(); tt::SysvScopedLock l(t->lock); lua = lua_only(t, true); }
    if (!lua && tt_spawn_info && (tt_spawn_info->flags & TT_SPAWN_HAS_TOKEN) && tt_spawn_info->token_size) return;
    std::string layer = compat_layers(win_path);
    bool invoker = layer.find("runasinvoker") != std::string::npos, admin = layer.find("runasadmin") != std::string::npos;
    extern void tt_token_refresh_elevation(void);
    if (tt_elevated) {                                      /* the default mode, an elevated parent or runas */
        if (invoker && !tt_spawn_info && !uac_on()) {       /* the per-program switch to the user's token */
            TT_TRACE("UAC: RunAsInvoker: the program starts with the filtered token\n");
            tt_elevated = false;
            tt_token_refresh_elevation();
        }
        return;
    }
    if (invoker) return;
    int level = tt_manifest_run_level(manifest, len);
    bool elevate = level >= 1 || admin;
    if (level < 0 && !TT_64 && win_path) {                  /* installer detection: 32-bit programs without a level */
        const WCHAR *b = win_path;
        for (const WCHAR *p = win_path; *p; p++) if (*p == '\\' || *p == '/') b = p + 1;
        std::string n;
        for (const WCHAR *p = b; *p; p++) n += (char)(*p < 128 ? tt_ascii_tolower((uint32_t)*p) : '_');
        elevate = elevate || n.find("setup") != std::string::npos || n.find("install") != std::string::npos || n.find("update") != std::string::npos;
    }
    if (!elevate) return;
    TT_TRACE("UAC: the program starts elevated (run level %d)\n", level);
    tt_elevated = true;
    tt_token_refresh_elevation();
}
/* the builtin msiexec / svchost: elevated unless launched from a sandboxed or further-restricted token (NTS-1/2/3) */
void tt_token_elevate_process(void)
{
    if (tt_elevated) return;
    if (!tt_session0) {
        token *t = process_token();
        tt::SysvScopedLock l(t->lock);
        if (t->appcontainer || t->nrestrict || t->write_restricted || t->deny_only || token_il(t) < 8192u ||
            (t->filtered && !lua_only(t, false)))
            return;
    }
    extern void tt_token_refresh_elevation(void);
    tt_elevated = true;
    tt_token_refresh_elevation();
}

namespace tt_sec {

/* ---- SIDs (binary layout: revision, count, 6-byte authority, count x DWORD) ---- */
DWORD sid_len(const void *s) { return 8 + 4 * ((const BYTE *)s)[1]; }
bool sid_valid(const void *s) { const BYTE *b = (const BYTE *)s; return b && b[0] == 1 && b[1] <= 15; }
sid_buf make_sid(uint64_t auth, std::initializer_list<DWORD> subs)
{
    sid_buf s = {};
    s.b[0] = 1; s.b[1] = (BYTE)subs.size();
    for (int i = 0; i < 6; i++) s.b[2 + i] = (BYTE)(auth >> (8 * (5 - i)));
    int i = 0; for (DWORD v : subs) memcpy(s.b + 8 + 4 * i++, &v, 4);
    return s;
}
uint32_t machine_part(int i) { return tt_fp::sid_part(i); }   /* from the machine id (src/fingerprint.cpp) */
sid_buf user_sid(void) { return make_sid(5, { 21, machine_part(0), machine_part(1), machine_part(2), 1000 }); }
sid_buf none_group_sid(void) { return make_sid(5, { 21, machine_part(0), machine_part(1), machine_part(2), 513 }); }

sid_buf wk_sid(const wk &w)
{
    sid_buf s = {};
    s.b[0] = 1; s.b[1] = (BYTE)w.n;
    for (int i = 0; i < 6; i++) s.b[2 + i] = (BYTE)(w.auth >> (8 * (5 - i)));
    for (int i = 0; i < w.n; i++) memcpy(s.b + 8 + 4 * i, &w.subs[i], 4);
    return s;
}
bool sid_eq(const void *a, const void *b)
{
    WORD ha, hb;   /* revision and count */
    if (!a || !b) return false;
    tt_read_once(ha, a); tt_read_once(hb, b);
    return ha == hb && (BYTE)ha == 1 && ha <= 0x0FFF && !memcmp(a, b, 8 + 4 * (size_t)(ha >> 8));
}

/* Shared zero-syscall variable-length SID/ACL/SECURITY_DESCRIPTOR read probes (util/sd_probe.h). */
bool probe_sid_read(const void *sid, NTSTATUS *status) { return tt_probe_sid_read(sid, status); }
bool probe_acl_read(const void *acl, NTSTATUS *status) { return tt_probe_acl_read(acl, status); }
bool probe_sd_read(const SD_ *sd, NTSTATUS *status)    { return tt_probe_sd_read(sd, status); }
static bool sec_range_ok(const void *p, size_t n, NTSTATUS *st)
{
    if (!n) return true;
    if (st) return tt_sd_probe_user_ok(p, n, st);
    uintptr_t a = (uintptr_t)p;
    return a != 0 && a + n - 1u >= a;
}
static bool sec_peek(void *dst, const void *src, size_t n, NTSTATUS *st)
{
    if (!n) return true;
    if (st) return tt_sd_probe_peek(dst, src, n, st);
    if (!sec_range_ok(src, n, nullptr)) return false;
    return tt_probe_peek_copy(dst, src, n);
}
static bool sec_probe_pages(const void *p, size_t n, NTSTATUS *st)
{
    if (!n) return true;
    if (st) return tt_sd_probe_pages(p, n, st);
    if (!sec_range_ok(p, n, nullptr)) return false;
    uintptr_t cur = (uintptr_t)p;
    uintptr_t last = cur + n - 1u;
    for (;;) {
        BYTE b = 0;
        if (!tt_probe_peek_copy(&b, (const void *)cur, 1)) return false;
        if ((cur | 4095u) >= last) return true;
        cur = (cur | 4095u) + 1u;
    }
}
bool sid_copy(sid_buf &out, const void *sid, NTSTATUS *st)
{
    if (st) *st = 0;
    BYTE head[8];
    if (!sec_peek(head, sid, sizeof(head), st)) return false;
    const BYTE n = head[1];
    if (head[0] != 1 || n > 15) return false;
    const size_t total = 8 + 4 * (size_t)n;
    if (!sec_range_ok(sid, total, st)) return false;
    memcpy(out.b, head, sizeof(head));
    if (n && !sec_peek(out.b + 8, (const BYTE *)sid + 8, 4 * (size_t)n, st)) return false;
    out.b[0] = 1; out.b[1] = n;
    return true;
}
bool acl_copy(std::vector<BYTE> &out, const ACL_ *acl, NTSTATUS *st)
{
    if (st) *st = 0;
    ACL_ h;
    if (!sec_peek(&h, acl, sizeof h, st)) return false;
    if (h.AclSize < sizeof h) return false;
    if (!sec_range_ok(acl, h.AclSize, st)) return false;
    if (!tt::try_vec_grow(out, h.AclSize)) {
        if (st) *st = (NTSTATUS)0xC0000017; /* STATUS_NO_MEMORY */
        return false;
    }
    out.resize(h.AclSize);
    memcpy(out.data(), &h, sizeof h);
    if (h.AclSize > sizeof h && !sec_peek(out.data() + sizeof h, (const BYTE *)acl + sizeof h, h.AclSize - sizeof h, st)) {
        out.clear();
        return false;
    }
    return acl_ok((const ACL_ *)out.data(), h);
}
/* probe_sd_read and view_sd in one pass: every part is probed before the first one is judged */
bool sd_copy(sd_snap &v, const SD_ *sd, NTSTATUS *st, bool *bad_acl, unsigned any)
{
    auto refuse = [&](DWORD e) { v.err = e; if (bad_acl) *bad_acl = e == 1336 /* ERROR_INVALID_ACL */; return false; };
    auto fail_mem = [&](const void *p, size_t n) {
        v.bad = (const BYTE *)p + n - 1;
        return refuse(998 /* ERROR_NOACCESS */);
    };
    auto peek_mem = [&](void *dst, const void *p, size_t n) {
        if (sec_peek(dst, p, n, st)) return true;
        return fail_mem(p, n);
    };
    auto probe_mem = [&](const void *p, size_t n) {
        if (sec_probe_pages(p, n, st)) return true;
        return fail_mem(p, n);
    };
    if (st) *st = 0;
    if (bad_acl) *bad_acl = false;
    v.err = 0; v.bad = nullptr;
    DWORD h = 0;
    if (!peek_mem(&h, sd, sizeof h)) return false;
    v.rev = (BYTE)h; v.sbz1 = (BYTE)(h >> 8); v.ctrl = (WORD)(h >> 16);
    const bool rel = v.ctrl & 0x8000;   /* SE_SELF_RELATIVE */
    BYTE hdr_buf[sizeof(SD_)];
    const size_t hdr_sz = rel ? 20u : sizeof(SD_);
    if (!peek_mem(hdr_buf, sd, hdr_sz)) return false;
    if (v.rev != 1 && !(any & SD_UNCHECKED)) return refuse(1305 /* ERROR_UNKNOWN_REVISION */);
    const BYTE *src[4];
    if (rel) {
        DWORD off[4];
        memcpy(off, hdr_buf + 4, sizeof off);
        for (int i = 0; i < 4; i++) {
            if (off[i] && !(any & (SD_ANY_PART | SD_ANY_OFFSET | SD_UNCHECKED))) {
                if (off[i] & 3) return refuse(998);   /* Windows' probe wants aligned addresses */
                if (off[i] < 20) return refuse(1338 /* ERROR_INVALID_SECURITY_DESCR */);
            }
            src[i] = off[i] ? (const BYTE *)((uintptr_t)sd + off[i]) : nullptr;
        }
    } else memcpy(src, hdr_buf + offsetof(SD_, Owner), sizeof src);
    if (!(v.ctrl & 0x10) && !(any & SD_ANY_PART)) src[2] = nullptr;
    if (!(v.ctrl & 0x4) && !(any & SD_ANY_PART)) src[3] = nullptr;
    BYTE head[4][8];
    size_t len[4], total = 0;
    bool sid_bad = false, acl_bad = false;
    for (int i = 0; i < 4; i++) {
        v.part[i] = nullptr;
        len[i] = 0;
        if (!src[i]) continue;
        if (rel && src[i] < (const BYTE *)sd) { if (st) *st = STATUS_ACCESS_VIOLATION; return refuse(998); }   /* wraps around */
        if (!peek_mem(head[i], src[i], 8)) return false;
        if (i < 2) {
            if (!(any & SD_ANY_SID) && ((head[i][0] != 1 && !(any & SD_UNCHECKED)) || head[i][1] > 15)) { sid_bad = true; continue; }
            len[i] = 8 + 4 * (size_t)head[i][1];
        } else if ((len[i] = tt_rd16_le(head[i] + 2)) < (any & SD_UNCHECKED ? 4 : 8)) { acl_bad = true; continue; }
        if (len[i] > 8) {
            if (!sec_range_ok(src[i], len[i], st)) return fail_mem(src[i], len[i]);
            if (!probe_mem(src[i] + 8, len[i] - 8)) return false;
        }
        total += (len[i] + 3) & ~(size_t)3;
    }
    if (sid_bad) return refuse(1337 /* ERROR_INVALID_SID */);
    if (acl_bad) return refuse(1336);
    v.used = total;
    BYTE *at = v.small;
    if (total > sizeof v.small) {
        if (!tt::try_vec_grow(v.big, total)) {
            if (st) *st = (NTSTATUS)0xC0000017; /* STATUS_NO_MEMORY */
            return refuse(8 /* ERROR_NOT_ENOUGH_MEMORY */);
        }
        v.big.resize(total);
        at = v.big.data();
    }
    for (int i = 0; i < 4; i++) {
        if (!len[i]) continue;
        memcpy(at, head[i], len[i] < 8 ? len[i] : 8);
        if (len[i] > 8 && !peek_mem(at + 8, src[i] + 8, len[i] - 8)) return false;
        if (i >= 2 && !(any & SD_UNCHECKED) && !acl_ok((const ACL_ *)at)) return refuse(1336);
        v.part[i] = at;
        at += (len[i] + 3) & ~(size_t)3;
    }
    return true;
}

/* Measure required part byte lengths from 8-byte SID/ACL headers only so an undersized output buffer
 * fails with a "too small" error without probing past a short caller SID/ACL payload. */
bool sd_measure_headers(const SD_ *sd, int expect_rel, unsigned any, DWORD need[4])
{
    NTSTATUS pst = 0;
    DWORD h = 0;
    if (!sd || !tt_sd_probe_peek(&h, sd, sizeof h, &pst)) return false;
    BYTE rev = (BYTE)h;
    WORD ctrl = (WORD)(h >> 16);
    bool rel = (ctrl & 0x8000 /* SE_SELF_RELATIVE */) != 0;
    if (rev != 1 && !(any & SD_UNCHECKED)) return false;
    if (expect_rel >= 0 && rel != (expect_rel != 0)) return false;
    BYTE hdr_buf[sizeof(SD_)];
    const size_t hdr_sz = rel ? 20u : sizeof(SD_);
    if (!tt_sd_probe_peek(hdr_buf, sd, hdr_sz, &pst)) return false;
    const BYTE *src[4] = {};
    if (rel) {
        DWORD off[4] = {};
        memcpy(off, hdr_buf + 4, sizeof off);
        for (int i = 0; i < 4; i++) {
            if (!off[i]) continue;
            if (!(any & (SD_ANY_PART | SD_ANY_OFFSET | SD_UNCHECKED)) && ((off[i] & 3u) || off[i] < 20)) return false;
            src[i] = (const BYTE *)((uintptr_t)sd + off[i]);
            if (src[i] < (const BYTE *)sd) return false;
        }
    } else {
        memcpy(src, hdr_buf + offsetof(SD_, Owner), sizeof src);
    }
    if (!(ctrl & 0x10 /* SE_SACL_PRESENT */) && !(any & SD_ANY_PART)) src[2] = nullptr;
    if (!(ctrl & 0x4 /* SE_DACL_PRESENT */) && !(any & SD_ANY_PART)) src[3] = nullptr;
    for (int i = 0; i < 4; i++) {
        need[i] = 0;
        if (!src[i]) continue;
        BYTE head[8];
        if (!tt_sd_probe_peek(head, src[i], sizeof head, &pst)) return false;
        if (i < 2) {
            if (!(any & SD_ANY_SID) && ((head[0] != 1 && !(any & SD_UNCHECKED)) || head[1] > 15)) return false;
            need[i] = 8u + 4u * (DWORD)head[1];
        } else {
            DWORD acl_sz = tt_rd16_le(head + 2);
            if (any & SD_UNCHECKED) {
                if (acl_sz < 4u) return false;
            } else {
                if (acl_sz < 8u || head[0] < 2 || head[0] > 4) return false;
            }
            need[i] = acl_sz;
        }
    }
    return true;
}

/* ---- tokens ---- */
const char *const priv_names[] = { NULL, NULL, "SeCreateTokenPrivilege", "SeAssignPrimaryTokenPrivilege", "SeLockMemoryPrivilege",
    "SeIncreaseQuotaPrivilege", "SeMachineAccountPrivilege", "SeTcbPrivilege", "SeSecurityPrivilege", "SeTakeOwnershipPrivilege",
    "SeLoadDriverPrivilege", "SeSystemProfilePrivilege", "SeSystemtimePrivilege", "SeProfileSingleProcessPrivilege",
    "SeIncreaseBasePriorityPrivilege", "SeCreatePagefilePrivilege", "SeCreatePermanentPrivilege", "SeBackupPrivilege",
    "SeRestorePrivilege", "SeShutdownPrivilege", "SeDebugPrivilege", "SeAuditPrivilege", "SeSystemEnvironmentPrivilege",
    "SeChangeNotifyPrivilege", "SeRemoteShutdownPrivilege", "SeUndockPrivilege", "SeSyncAgentPrivilege",
    "SeEnableDelegationPrivilege", "SeManageVolumePrivilege", "SeImpersonatePrivilege", "SeCreateGlobalPrivilege",
    "SeTrustedCredManAccessPrivilege", "SeRelabelPrivilege", "SeIncreaseWorkingSetPrivilege", "SeTimeZonePrivilege",
    "SeCreateSymbolicLinkPrivilege", "SeDelegateSessionUserImpersonatePrivilege" };

int base_groups(group_def *out, bool elevated)
{
    int n = 0;
    out[n++] = { none_group_sid(), 7 };
    out[n++] = { make_sid(1, { 0 }), 7 };                 /* Everyone */
    out[n++] = { make_sid(5, { 32, 545 }), 7 };           /* BUILTIN\Users */
    out[n++] = { make_sid(5, { 4 }), 7 };                 /* INTERACTIVE */
    out[n++] = { make_sid(5, { 11 }), 7 };                /* Authenticated Users */
    out[n++] = { make_sid(5, { 15 }), 7 };                /* This Organization */
    out[n++] = { make_sid(2, { 0 }), 7 };                 /* LOCAL */
    out[n++] = { make_sid(5, { 5, 0, 0x10000 }), 0xC0000007 };   /* logon SID: shared across logon session (TKS-1) */
    /* BUILTIN\Administrators: the user is an administrator under UAC, like the default account of
     * Wine and Proton. Elevated: enabled (mandatory, default, enabled, owner); the filtered token of
     * a non-elevated process keeps it for deny only, as Windows does. */
    out[n++] = { make_sid(5, { 32, 544 }), elevated ? 0xFu : 0x10u /* SE_GROUP_USE_FOR_DENY_ONLY */ };
    out[n++] = { make_sid(16, { elevated ? 12288u : 8192u }), 0x60 };   /* High / Medium Mandatory Level (SE_GROUP_INTEGRITY|ENABLED) */
    return n;
}
/* Every token is the process user's. A token object holds what can differ between tokens: its kind,
 * (TOKEN_TYPE << 8) | impersonation level (TokenPrimary 1 / TokenImpersonation 2, SecurityAnonymous..
 * SecurityDelegation 0-3; IMP_ANONYMOUS: ImpersonateAnonymousToken's ANONYMOUS LOGON token), its
 * privileges and their state, the groups CreateRestrictedToken turned into deny-only ones, its
 * restricting SIDs, owner, primary group and default DACL. OpenProcessToken hands out the one
 * process token (AdjustTokenPrivileges on any handle of it changes it for all); DuplicateToken and
 * CreateRestrictedToken make independent copies; SetThreadToken and impersonation put a token on a
 * thread (tt_thread::imp_token holds a reference). */
DWORD imp_kind(int level) { return (2u << 8) | (DWORD)level; }
/* LUIDs for token ids and NtAllocateLocallyUniqueId (shared monotonic 64-bit counter) */
static uint64_t next_luid64(void) { static uint64_t n = 0x100000ull; return __atomic_add_fetch(&n, 1, __ATOMIC_RELAXED); }
uint32_t next_luid(void) { return (uint32_t)next_luid64(); }
static uint64_t next_serial(void) { static uint64_t n; return __atomic_add_fetch(&n, 1, __ATOMIC_RELAXED); }
/* after a change, under t->lock: a new ModifiedId, as Windows, and a new serial */
void token_changed(token *t) { t->modified = { next_luid(), 0 }; t->modified_state = true; __atomic_store_n(&t->serial, next_serial(), __ATOMIC_RELEASE); }
token *token_new(DWORD kind)
{
    token *t = new (std::nothrow) token();
    if (!t) return nullptr;
    t->refs = 1; t->kind = kind; t->il = -1;
    t->id = { next_luid(), 0 }; t->modified = t->id; t->serial = next_serial();
    pthread_mutex_init(&t->lock, NULL);
    return t;
}
token *proc_tok;   /* the process token: never freed, so never counted */
void token_ref(token *t) { if (t != proc_tok) __atomic_add_fetch(&t->refs, 1, __ATOMIC_RELAXED); }
WINAPI void token_unref(token *t)
{
    if (t && t != proc_tok && __atomic_sub_fetch(&t->refs, 1, __ATOMIC_ACQ_REL) == 0) { pthread_mutex_destroy(&t->lock); delete t->dacl; delete t; }
}
/* a copy with the source's state (DuplicateToken, CreateRestrictedToken) */
token *token_copy(token *src, DWORD kind)
{
    token *t = token_new(kind);
    if (!t) return nullptr;
    bool oom = false;
    {
        tt::SysvScopedLock l(src->lock);
        t->nprivs = src->nprivs; memcpy(t->p, src->p, sizeof t->p);
        t->deny_only = src->deny_only; t->nrestrict = src->nrestrict;
        t->filtered = src->filtered; t->write_restricted = src->write_restricted; t->elevated = src->elevated; t->owner_admins = src->owner_admins; t->group = src->group; t->il = src->il;
        t->other_session = src->other_session; t->acct = src->acct; t->src_advapi = src->src_advapi;
        t->lua = src->lua; t->appcontainer = src->appcontainer; t->modified_state = src->modified_state; t->pkg_sid = src->pkg_sid;
        if (!tt::try_vec_grow(t->restrict_sids, src->restrict_sids.size()) ||
            !tt::try_vec_grow(t->caps, src->caps.size())) {
            oom = true;
        } else {
            t->restrict_sids.assign(src->restrict_sids.begin(), src->restrict_sids.end());
            t->caps.assign(src->caps.begin(), src->caps.end());
            if (src->dacl) {
                auto *dv = new (std::nothrow) std::vector<BYTE>();
                if (!dv || !tt::try_vec_grow(*dv, src->dacl->size())) {
                    delete dv;
                    oom = true;
                } else {
                    dv->assign(src->dacl->begin(), src->dacl->end());
                    t->dacl = dv;
                }
            }
        }
    }
    if (oom) { token_unref(t); return nullptr; }
    return t;
}
/* a copy of our token that stands for a user/client: a service's own SeDebugPrivilege is not on in it (TKR-1, TKS-2) */
void token_of_user(token *t, bool force_user)
{
    if (force_user && t->acct != TOK_ACCT_USER) {
        t->acct = TOK_ACCT_USER;
        t->il = -1;
        t->group = none_group_sid();
        t->elevated = !uac_on();
        t->owner_admins = t->elevated;
        t->nprivs = t->elevated ? ADMIN_PRIVS : STANDARD_PRIVS;
        for (int i = 0; i < t->nprivs; i++) t->p[i] = { privs[i].luid, privs[i].attrs };
    }
    int k = priv_index(t, 20 /* SeDebugPrivilege */);
    if (tt_session0 && k >= 0) t->p[k].attrs = 0;
}
pthread_once_t proc_once = PTHREAD_ONCE_INIT;
/* what a process starts with. LocalSystem has SeDebugPrivilege on (sweep305 token.LocalSystem.privileges)
 * shortcut: its other privileges are an administrator's here, until W19-99 */
static void default_rights(token *t)
{
    t->elevated = tt_elevated;
    t->owner_admins = tt_elevated;
    t->nprivs = tt_elevated ? ADMIN_PRIVS : STANDARD_PRIVS;
    for (int i = 0; i < t->nprivs; i++) t->p[i] = { privs[i].luid, tt_session0 && privs[i].luid == 20 ? 3 : privs[i].attrs };
}
void proc_init(void)
{
    token *t = token_new(KIND_PRIMARY);
    default_rights(t);
    t->group = none_group_sid();
    t->primary_in_use = true;
    __atomic_store_n(&proc_tok, t, __ATOMIC_RELEASE);
}
static WINAPI __attribute__((noinline, cold)) token *process_token_slow(void)
{
    pthread_once(&proc_once, proc_init);
    return __atomic_load_n(&proc_tok, __ATOMIC_ACQUIRE);
}
WINAPI __attribute__((no_stack_protector)) token *process_token(void)
{
    token *t = __atomic_load_n(&proc_tok, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!t, 0)) return process_token_slow();
    return t;
}
}
/* the process token made before the program's elevation or session 0 was known follows it (tt_token_main_image, tt_session0_enter) */
void tt_token_refresh_elevation(void)
{
    token *t = __atomic_load_n(&proc_tok, __ATOMIC_ACQUIRE);
    if (!t) return;
    tt::SysvScopedLock l(t->lock);
    if (lua_only(t, false)) {
        t->lua = false; t->filtered = false; t->il = -1;
        if (!tt_impersonation_serial()) tt_sec_limited = false;
    }
    default_rights(t);
}
namespace tt_sec {

/* the thread's impersonation token: imp_token is a token* with a reference, swapped under imp_lock
 * so that another thread reading it (OpenThreadToken) never sees a freed one */
pthread_mutex_t imp_lock = PTHREAD_MUTEX_INITIALIZER;
template <class LockT>
static inline __attribute__((always_inline)) token *thread_token_t(tt_thread *t)
{
    if (!t || !__atomic_load_n(&t->imp_token, __ATOMIC_ACQUIRE)) return nullptr;
    if (tt_as_process && t == tt_current()) return nullptr;   /* util/as_process.h */
    LockT l(imp_lock);
    token *k = (token *)t->imp_token;
    if (k) token_ref(k);
    return k;
}
static inline token *thread_token_sysv(tt_thread *t) { return thread_token_t<tt::SysvScopedLock>(t); }
WINAPI __attribute__((no_stack_protector)) token *thread_token(tt_thread *t)   /* + a reference, or NULL */
{
    return thread_token_t<tt::ScopedLock>(t);
}
} // namespace tt_sec
uint64_t tt_impersonation_serial(void)
{
    if (!tt_thread_has_teb() || tt_as_process) return 0;
    void *const *slot = &tt_current()->imp_token;
    if (!__atomic_load_n(slot, __ATOMIC_ACQUIRE)) return 0;
    tt::SysvScopedLock l(imp_lock);   /* another thread may take the token away (SetThreadToken) */
    const token *k = (const token *)*slot;
    return k ? __atomic_load_n(&k->serial, __ATOMIC_ACQUIRE) : 0;
}
namespace tt_sec {
template <class LockT>
static inline __attribute__((always_inline)) void set_thread_token_t(tt_thread *t, token *k)
{
    if (!t) { token_unref(k); return; }
    token *old;
    {
        LockT l(imp_lock);
        old = (token *)t->imp_token;
        if (k) tt_sec_limited = true;   /* an impersonating thread: its token decides (checks on for good) */
        /* a thread that has ended keeps no token (bug: SetThreadToken parked a reference on it for good) */
        if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) && k) { token *drop = k; k = nullptr; token_unref(drop); }
        __atomic_store_n(&t->imp_token, (void *)k, __ATOMIC_RELEASE);
    }
    token_unref(old);
}
void set_thread_token(tt_thread *t, token *k)   /* takes over the caller's reference to k */
{
    set_thread_token_t<tt::SysvScopedLock>(t, k);
}

void token_destroy(void *p) { token_unref((token *)p); }
/* token rights: generic ones mapped (Win11 Token GenericMapping & ValidAccessMask 0x001F01FF) */
DWORD token_access(DWORD a)
{
    DWORD r = a & 0x001F01FFu;
    if (a & 0x02000000u /* MAXIMUM_ALLOWED */) r |= 0x000F01FFu;
    if (a & 0x80000000u) r |= 0x0002001Au;
    if (a & 0x40000000u) r |= 0x000201E0u;
    if (a & 0x20000000u) r |= 0x00020005u;
    if (a & 0x10000000u) r |= 0x000F01FFu;
    return r;
}
DWORD token_open_check(DWORD access)
{
    if (access & 0x0CF00000u) return ERROR_ACCESS_DENIED;   /* before the privilege (sweep192 OpenProcessToken.own_process.impossible_access; SYNCHRONIZE: q1440.nowait.OpenProcessToken.*) */
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !priv_enabled(8 /* SeSecurityPrivilege */))
        return 1314 /* ERROR_PRIVILEGE_NOT_HELD */;
    if ((access & 0x001FFFFFu) & ~0x001F01FFu) return ERROR_ACCESS_DENIED;
    if (!token_access(access) && !(access & 0x01000000u)) return ERROR_ACCESS_DENIED;
    return 0;
}
} // namespace
DWORD tt_token_rights(DWORD access) { return token_access(access); }   /* DuplicateHandle (sync.cpp) */
namespace tt_sec {
/* a handle to t (takes a new reference); its granted rights are the mapped `access`, with SD & inherit set before publication */
HANDLE token_handle_sa(token *t, DWORD access, const void *sa, bool inherit, tt::Ref *hold_out = nullptr)
{
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) return NULL;   /* out of memory: as a full handle table */
    token_ref(t);
    o->u.custom.kind = 'K'; o->u.custom.destroy = token_destroy; o->u.custom.data = t;
    if (sa) tt_object_created(o, sa);
    DWORD a = token_access(access) | (access & 0x01000000u);
    tt::Ref hold;
    if (hold_out && tt_object_try_ref(o)) hold = tt::Ref(o);
    HANDLE h = tt_handle_alloc_counted(o, a ? a : 0x80000000u /* nothing granted (0 would read as unrestricted) */, inherit, false);
    if (!h) { hold = tt::Ref(); tt_object_release(o); }
    else if (hold_out) *hold_out = std::move(hold);
    return h;
}
HANDLE token_handle(token *t, DWORD access, tt::Ref *hold_out) { return token_handle_sa(t, access, nullptr, false, hold_out); }
/* the token a handle names (+ a reference); -4 GetCurrentProcessToken, -5 GetCurrentThreadToken,
 * -6 GetCurrentThreadEffectiveToken (the thread's token, else the process's). `need`: the rights the
 * call needs (ERROR_ACCESS_DENIED without them; pseudo handles have all). NULL with the error. */
template <class LockT>
static inline __attribute__((always_inline)) token *token_of_t(HANDLE h, DWORD need, DWORD *err, DWORD *granted_out = nullptr)
{
    *err = 0;
    if (granted_out) *granted_out = 0;
    if (h == (HANDLE)(LONG_PTR)-4) { if (granted_out) *granted_out = 0xF01FFu; token *t = process_token(); token_ref(t); return t; }
    if (h == (HANDLE)(LONG_PTR)-5 || h == (HANDLE)(LONG_PTR)-6) {
        token *t = thread_token_t<LockT>(tt_thread_has_teb() ? tt_current() : nullptr);
        if (!t && h == (HANDLE)(LONG_PTR)-6) { t = process_token(); token_ref(t); }
        if (!t) *err = ERROR_NO_TOKEN;
        else if (granted_out) *granted_out = 0xF01FFu;
        return t;
    }
    DWORD granted = 0;
    tt::Ref r = tt_ref_rights(h, TT_OBJ_CUSTOM, &granted);
    if (!r || r->u.custom.kind != 'K') { *err = ERROR_INVALID_HANDLE; return nullptr; }
    if (need && granted && (granted & need) != need) { *err = ERROR_ACCESS_DENIED; return nullptr; }
    if (granted_out) *granted_out = granted;
    token *t = (token *)r->u.custom.data;
    token_ref(t);
    return t;
}
static inline token *token_of_sysv(HANDLE h, DWORD need, DWORD *err, DWORD *granted_out = nullptr)
{
    return token_of_t<tt::SysvScopedLock>(h, need, err, granted_out);
}
struct SysvTokRef {
    DWORD err = 0, granted = 0;
    token *t;
    SysvTokRef(HANDLE h, DWORD need = 0) : t(token_of_sysv(h, need, &err, &granted)) {}
    ~SysvTokRef() { token_unref(t); }
    explicit operator bool() const { return t != nullptr; }
    token *operator->() const { return t; }
    bool fail() const { if (!t) tt_set_last_error(err); return !t; }
};
WINAPI __attribute__((no_stack_protector)) token *token_of(HANDLE h, DWORD need, DWORD *err, DWORD *granted_out)
{
    return token_of_t<tt::ScopedLock>(h, need, err, granted_out);
}
DWORD token_kind(HANDLE h) { SysvTokRef t(h); return t ? t->kind : 0; }
bool is_token(HANDLE h) { return token_kind(h) != 0; }
bool token_type_imp(const token *t) { return (t->kind >> 8 & 0xFF) == 2; }
/* its integrity RID: what SetTokenInformation set, else System (service account), High (elevated) or Medium */
DWORD token_il(const token *t)
{
    return t->il >= 0 ? (DWORD)t->il
         : t->acct != TOK_ACCT_USER ? 16384u
         : t->elevated ? 12288u : 8192u;
}
/* Effective integrity RID (caller holds t->lock): token_il(t), promoted to System (16384) for a
 * session-0 LocalSystem service's default process token. */
DWORD token_effective_il_locked(const token *t)
{
    DWORD il = token_il(t);
    if (tt_session0 && t == __atomic_load_n(&proc_tok, __ATOMIC_ACQUIRE) && t->il < 0 &&
        !t->nrestrict && !t->deny_only && il >= 12288u &&
        (t->acct == TOK_ACCT_SYSTEM || (t->acct == TOK_ACCT_USER && !t->src_advapi)))
        return 16384u;
    return il;
}
DWORD token_effective_il(const token *t)
{
    tt::SysvScopedLock l(const_cast<token *>(t)->lock);
    return token_effective_il_locked(t);
}
}
DWORD tt_process_il(void) { return token_effective_il(process_token()); }
void tt_token_of_user(HANDLE h) { SysvTokRef t(h); if (t) { tt::SysvScopedLock l(t->lock); token_of_user(t.t); } }   /* session.cpp, schannel.cpp */
/* what the caller's token (the thread's when it impersonates, else the process's) may do with the task store
 * (src/taskschd.cpp): 2 a full administrator (elevated, not filtered or restricted, High IL or above: may register
 * elevated and service-account tasks), 1 a standard user, 0 restricted or below Medium IL (no access at all) */
int tt_caller_rights(void)
{
    DWORD e;
    token *t = token_of_sysv((HANDLE)(LONG_PTR)-6, 0, &e);
    if (!t) return 0;
    int r;
    {
        tt::SysvScopedLock l(t->lock);
        DWORD il = token_effective_il_locked(t);
        r = (t->kind & IMP_ANONYMOUS) || (token_type_imp(t) && (t->kind & 0xFFu) < 2u) || t->nrestrict || il < 8192
            ? 0 : t->elevated && !t->filtered && il >= 12288 ? 2 : 1;
    }
    token_unref(t);
    return r;
}
namespace tt_sec {
sid_buf token_integrity(const token *t) { return make_sid(16, { token_effective_il(t) }); }
sid_buf token_user_sid(const token *t)
{
    if (t->kind & IMP_ANONYMOUS) return make_sid(5, { 7 });
    if (t->acct == TOK_ACCT_SYSTEM) return make_sid(5, { 18 });
    if (t->acct == TOK_ACCT_LOCAL_SERVICE) return make_sid(5, { 19 });
    if (t->acct == TOK_ACCT_NETWORK_SERVICE) return make_sid(5, { 20 });
    return user_sid();
}
int token_base_groups(const token *t, group_def *out)
{
    if (t->acct == TOK_ACCT_SYSTEM) {
        int n = 0;
        out[n++] = { make_sid(5, { 32, 544 }), 0xEu };   /* Administrators: ENABLED|ENABLED_BY_DEFAULT|OWNER */
        out[n++] = { make_sid(1, { 0 }), 7 };            /* Everyone */
        out[n++] = { make_sid(5, { 11 }), 7 };           /* Authenticated Users */
        out[n++] = { make_sid(16, { 16384u }), 0x60 };   /* System Mandatory Level */
        return n;
    }
    if (t->acct == TOK_ACCT_LOCAL_SERVICE || t->acct == TOK_ACCT_NETWORK_SERVICE) {
        int n = 0;
        out[n++] = { make_sid(1, { 0 }), 7 };            /* Everyone */
        out[n++] = { make_sid(5, { 32, 545 }), 7 };      /* BUILTIN\Users */
        out[n++] = { make_sid(5, { 11 }), 7 };           /* Authenticated Users */
        out[n++] = { make_sid(2, { 0 }), 7 };            /* LOCAL */
        out[n++] = { make_sid(2, { 1 }), 7 };            /* CONSOLE LOGON */
        out[n++] = { make_sid(5, { 6 }), 7 };            /* SERVICE */
        out[n++] = { make_sid(16, { 16384u }), 0x60 };   /* System Mandatory Level */
        return n;
    }
    return base_groups(out, t->elevated);
}
/* the token's groups with what CreateRestrictedToken changed */
int token_groups(const token *t, group_def *out)
{
    int n = token_base_groups(t, out);
    for (int i = 0; i < n; i++) if (t->deny_only & (1u << i)) out[i].attrs = (out[i].attrs & ~0xFu) | 0x10;   /* SE_GROUP_USE_FOR_DENY_ONLY; sweep434: SE_GROUP_OWNER goes too */
    const DWORD il = token_effective_il_locked(t);
    for (int i = 0; i < n; i++) if (out[i].attrs & 0x20 /* SE_GROUP_INTEGRITY */) out[i].sid = make_sid(16, { il });
    return n;
}
int token_groups(group_def *out) { SysvTokRef t((HANDLE)(LONG_PTR)-6); return token_groups(t.t, out); }
int priv_index(token *t, DWORD luid) { for (int i = 0; i < t->nprivs; i++) if (t->p[i].luid == luid) return i; return -1; }
template <class LockT>
static inline __attribute__((always_inline)) bool token_priv_enabled_t(token *t, DWORD luid)
{
    LockT l(t->lock);
    int i = priv_index(t, luid);
    return i >= 0 && (t->p[i].attrs & 2 /* SE_PRIVILEGE_ENABLED */);
}
bool token_priv_enabled(token *t, DWORD luid)
{
    return token_priv_enabled_t<tt::SysvScopedLock>(t, luid);
}
/* is sid the token's user or an enabled group (deny: deny-only groups count too); anonymous tokens
 * are ANONYMOUS LOGON and Everyone. Restricting SIDs are a second check (token_restricted_match). */
bool token_has_sid(const token *t, const void *sid, bool deny)
{
    if (t->kind & IMP_ANONYMOUS) {
        sid_buf an = make_sid(5, { 7 }), wd = make_sid(1, { 0 });
        return sid_eq(sid, an.b) || sid_eq(sid, wd.b);
    }
    sid_buf u = token_user_sid(t);
    if (sid_eq(sid, u.b)) return deny || !(t->deny_only & 0x80000000u);
    group_def g[MAX_GROUPS]; int n = token_groups(t, g);
    for (int i = 0; i < n; i++)
        if (sid_eq(sid, g[i].sid.b) && ((g[i].attrs & 0x4 /* ENABLED */) || (deny && (g[i].attrs & 0x10)))) return true;
    return false;
}
/* the user or a group of a token only counts for refusing from now on (SidsToDisable); a SID it does not have is ignored */
void token_deny_sid(token *t, const void *sid)
{
    group_def g[MAX_GROUPS]; int n = token_base_groups(t, g);
    if (sid_eq(sid, token_user_sid(t).b)) t->deny_only |= 0x80000000u;
    for (int k = 0; k < n; k++) if (sid_eq(sid, g[k].sid.b) && !(g[k].attrs & 0x60 /* integrity label */)) t->deny_only |= 1u << k;
}
/* LUA_TOKEN for both CreateRestrictedToken and NtFilterToken (RUN28 sweep434 JQ #7-9):
 * elevation 0, source's integrity level preserved (High stays 0x3000), Administrators deny-only (0x10), 5 standard privileges. */
void token_apply_lua(token *n, bool pure_lua)
{
    if (n->il < 0) n->il = (int)token_il(n);
    n->elevated = false;
    n->owner_admins = false;
    if (n->acct == TOK_ACCT_SYSTEM) token_deny_sid(n, make_sid(5, { 32, 544 }).b);
    for (int k = n->nprivs; k-- > 0; ) {
        bool std_priv = false;
        for (int s = 0; s < STANDARD_PRIVS; s++)
            if (n->p[k].luid == privs[s].luid) { std_priv = true; break; }
        if (!std_priv) {
            memmove(&n->p[k], &n->p[k + 1], sizeof n->p[0] * (size_t)(n->nprivs - k - 1));
            n->nprivs--;
        }
    }
    n->lua = pure_lua && n->acct == TOK_ACCT_USER && !(n->kind & IMP_ANONYMOUS) &&
             n->nprivs >= STANDARD_PRIVS && !n->nrestrict && !n->write_restricted &&
             !n->deny_only && !n->appcontainer;
}
/* WRITE_RESTRICTED in flags and the restricting SIDs of CreateRestrictedToken and NtFilterToken. A token that has some keeps those
 * that both lists have; false (ERROR_INVALID_PARAMETER): none is left, or it is write-restricted already and there are none (sweep306) */
static bool token_restrict_slice(token *t, ULONG flags, const sid_buf *sids, size_t n)
{
    if (!(flags & 8u) && !n) return true;
    if (!n && (t->nrestrict || t->write_restricted)) return false;
    if (t->nrestrict) {
        auto has = [](const sid_buf *v, size_t vn, const sid_buf &s) { for (size_t i = 0; i < vn; i++) if (sid_eq(v[i].b, s.b)) return true; return false; };
        std::vector<sid_buf> both;
        for (const sid_buf &s : t->restrict_sids) if (has(sids, n, s) && !has(both.data(), both.size(), s)) both.push_back(s);
        if (both.empty()) return false;
        if (!(flags & 8u)) t->write_restricted = false;   /* these SIDs count for reading too; the flag takes no such restriction away */
        t->restrict_sids.swap(both);
    } else {
        t->write_restricted = (flags & 8u) != 0;
        t->restrict_sids.assign(sids, sids + n);
    }
    t->nrestrict = (int)t->restrict_sids.size();
    return true;
}
bool token_restrict(token *t, ULONG flags, const std::vector<sid_buf> &sids)
{
    return token_restrict_slice(t, flags, sids.data(), sids.size());
}
sid_buf token_owner_sid(const token *t) { return t->owner_admins ? make_sid(5, { 32, 544 }) : token_user_sid(t); }

/* serialize "struct + trailing SIDs" results */
void *reserve(out_buf &o, DWORD n, DWORD align = 8)
{
    o.len = (o.len + align - 1) & ~(align - 1);
    void *r = o.len + n <= o.cap && o.p ? o.p + o.len : nullptr;
    o.len += n;
    return r;
}
void *put_sid(out_buf &o, const sid_buf &s)
{
    DWORD l = sid_len(s.b);
    void *d = reserve(o, l, 4);
    if (d) memcpy(d, s.b, l);
    return d;
}

} // namespace

/* ------------------------------------------------------------------ tokens */

/* a thread ends: its impersonation token goes (sync.cpp tt_thread_finished) */
void tt_token_thread_exit(tt_thread *t) { if (t && t->imp_token) set_thread_token(t, nullptr); }
/* effective user name for GetUserNameA/W (respects impersonated NT AUTHORITY service accounts) */
std::string tt_effective_user_name(void)
{
    token *t = thread_token_sysv(tt_current());
    uint8_t acct = TOK_ACCT_USER;
    if (t) { acct = t->acct; token_unref(t); }
    else if (token *p = process_token()) acct = p->acct;
    if (acct == TOK_ACCT_SYSTEM) return "SYSTEM";
    if (acct == TOK_ACCT_LOCAL_SERVICE) return "LOCAL SERVICE";
    if (acct == TOK_ACCT_NETWORK_SERVICE) return tt_fp::computer_name() + "$";
    return tt_user_name();
}

/* Per-child-PID primary tokens assigned via NtSetInformationProcess(ProcessAccessToken = 9). */
static pthread_mutex_t proc_tok_map_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<DWORD, token *> proc_tok_map;
static size_t proc_tok_prune_at = 64;

static void prune_dead_proc_tokens_locked(token **sbo, size_t &n_sbo, size_t sbo_cap, std::vector<token *> &evict)
{
    if (proc_tok_map.size() < proc_tok_prune_at) return;
    tt::KeepErrno ke;
    DWORD self_pid = (DWORD)getpid();
    for (auto it = proc_tok_map.begin(); it != proc_tok_map.end(); ) {
        pid_t ep = (pid_t)it->first;
        if (it->first != self_pid && ep > 0 && kill(ep, 0) < 0 && errno == ESRCH) {
            if (n_sbo < sbo_cap) {
                sbo[n_sbo++] = it->second;
            } else if (tt::try_vec_grow(evict, evict.size() + 1u)) {
                evict.push_back(it->second);
            } else {
                break;
            }
            it = proc_tok_map.erase(it);
        } else {
            ++it;
        }
    }
    size_t sz = proc_tok_map.size();
    proc_tok_prune_at = std::max<size_t>(64, sz <= SIZE_MAX / 2 ? sz * 2 : SIZE_MAX);
}

/* True if target is a subset of caller (same user, <= IL/elevation/privs, >= restrictions/AppContainer scope). */
extern bool tt_caller_is_system_service(void);
static bool primary_token_is_subset(token *caller, token *target)
{
    if (!caller || !target) return false;
    if (caller == target) return true;
    const bool caller_sys = (caller == process_token() && tt_caller_is_system_service());
    token *lo = caller < target ? caller : target;
    token *hi = caller < target ? target : caller;
    tt::SysvScopedLock l1(lo->lock), l2(hi->lock);
    if ((caller->kind & IMP_ANONYMOUS) && !(target->kind & IMP_ANONYMOUS)) return false;
    DWORD cil = (caller->kind & IMP_ANONYMOUS) ? 0u : token_effective_il_locked(caller);
    DWORD til = (target->kind & IMP_ANONYMOUS) ? 0u : token_effective_il_locked(target);
    if (til > cil) return false;
    if (!caller->elevated && target->elevated) return false;
    if (caller->filtered && !target->filtered) return false;
    if ((caller->deny_only & ~target->deny_only) != 0) return false;
    if (caller->appcontainer) {
        if (!target->appcontainer) return false;
        bool pkg_ok = sid_eq(caller->pkg_sid.b, target->pkg_sid.b);
        if (!pkg_ok) {
            static const BYTE kAppAuth[6] = { 0, 0, 0, 0, 0, 15 };
            const BYTE *cb = caller->pkg_sid.b, *tb = target->pkg_sid.b;
            pkg_ok = (cb[0] == 1 && cb[1] == 8 && memcmp(cb + 2, kAppAuth, 6) == 0 && tt_rd32_le(cb + 8) == 2u &&
                      tb[0] == 1 && tb[1] == 12 && memcmp(tb + 2, cb + 2, 6 + 8 * 4) == 0);
        }
        if (!pkg_ok) return false;
        for (const group_def &tc : target->caps) {
            bool have = false;
            for (const group_def &cc : caller->caps)
                if (sid_eq(cc.sid.b, tc.sid.b)) { have = true; break; }
            if (!have) return false;
        }
    }
    if (caller->write_restricted && caller->nrestrict <= 0 && (!target->write_restricted || target->nrestrict > 0)) return false;
    if (caller->nrestrict > 0) {
        if (target->nrestrict <= 0 || (!caller->write_restricted && target->write_restricted)) return false;
        for (const sid_buf &ts : target->restrict_sids) {
            bool in_caller = false;
            for (const sid_buf &cs : caller->restrict_sids)
                if (sid_eq(cs.b, ts.b)) { in_caller = true; break; }
            if (!in_caller) return false;
        }
    }
    if (!(caller_sys && target->acct == TOK_ACCT_SYSTEM) &&
        !sid_eq(token_user_sid(caller).b, token_user_sid(target).b))
        return false;
    for (int i = 0; i < target->nprivs; i++)
        if (priv_index(caller, target->p[i].luid) < 0) return false;
    return true;
}

NTSTATUS tt_sec_set_process_token(HANDLE proc_h, HANDLE tok_h)
{
    DWORD pid = (DWORD)getpid();
    if (proc_h != (HANDLE)(LONG_PTR)-1) {
        DWORD prights = 0;
        tt::Ref pr = tt_ref_rights(proc_h, TT_OBJ_PROCESS, &prights);
        if (!pr) return (NTSTATUS)0xC0000008u;   /* STATUS_INVALID_HANDLE */
        if (!tt_rights_any(prights, 0x0200u /* PROCESS_SET_INFORMATION */))
            return (NTSTATUS)0xC0000022u;        /* STATUS_ACCESS_DENIED */
        pid = (DWORD)pr->u.process.pid;
    }
    if (!tok_h || (LONG_PTR)tok_h < 0) return (NTSTATUS)0xC0000008u;
    DWORD granted = 0;
    tt::Ref tr = tt_ref_rights(tok_h, 0, &granted);
    if (!tr) return (NTSTATUS)0xC0000008u;       /* STATUS_INVALID_HANDLE */
    if (tr->type != TT_OBJ_CUSTOM || tr->u.custom.kind != 'K') return (NTSTATUS)0xC0000024u; /* STATUS_OBJECT_TYPE_MISMATCH */
    token *tk = (token *)tr->u.custom.data;
    if (!tk) return (NTSTATUS)0xC0000008u;
    if ((tk->kind >> 8 & 0xFF) != 1) return (NTSTATUS)0xC00000A5u; /* STATUS_BAD_IMPERSONATION_LEVEL */
    if (granted && !(granted & 0x0001u /* TOKEN_ASSIGN_PRIMARY */)) return (NTSTATUS)0xC0000022u;
    SysvTokRef caller((HANDLE)(LONG_PTR)-6);
    if (!caller) return (NTSTATUS)0xC0000022u;
    if (token_type_imp(caller.t) && (caller.t->kind & 0xFFu) < 2u /* SecurityImpersonation */)
        return (NTSTATUS)0xC00000A5u;            /* STATUS_BAD_IMPERSONATION_LEVEL */
    bool can_assign = !(caller.t->kind & IMP_ANONYMOUS) &&
                      token_priv_enabled(caller.t, 3 /* SeAssignPrimaryTokenPrivilege */);
    if (!can_assign && !primary_token_is_subset(caller.t, tk))
        return (NTSTATUS)0xC0000061u;            /* STATUS_PRIVILEGE_NOT_HELD */
    token *evict_sbo[32];
    size_t n_evict = 0;
    std::vector<token *> evict;
    token *replaced = nullptr;
    NTSTATUS st = 0;
    {
        tt::SysvScopedLock l(proc_tok_map_lock);
        prune_dead_proc_tokens_locked(evict_sbo, n_evict, 32u, evict);
        if (tk->primary_in_use) { st = (NTSTATUS)0xC000012Bu; }             /* STATUS_TOKEN_ALREADY_IN_USE */
        else {
            auto it = proc_tok_map.find(pid);
            if (it != proc_tok_map.end()) {
                token_ref(tk);
                tk->primary_in_use = true;
                replaced = it->second;
                it->second = tk;
            } else if (!tt::try_hash_insert_probe(proc_tok_map)) {
                st = (NTSTATUS)0xC0000017u;                                /* STATUS_NO_MEMORY */
            } else {
                token_ref(tk);
                tk->primary_in_use = true;
                proc_tok_map.emplace(pid, tk);
            }
        }
    }
    if (replaced) token_unref(replaced);
    for (size_t i = 0; i < n_evict; i++) token_unref(evict_sbo[i]);
    for (token *e : evict) token_unref(e);
    return st;
}

BOOL tt_open_process_token_ex(HANDLE p, DWORD access, bool inherit, HANDLE *t)
{
    if (!t || !tt_mem_writable(t, sizeof(HANDLE))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if constexpr (!TT_64) {   /* what a failed call leaves: 0 for a 32-bit program, what was there for a 64-bit one (Win11 26100) */
        HANDLE zero = NULL;
        if (!tt_poke_copy(t, &zero, sizeof zero)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    }
    token *tk = process_token();
    bool owned = false, remote = false;
    if (p != (HANDLE)(LONG_PTR)-1) {
        DWORD rights = 0;
        tt::Ref r = tt_ref_rights(p, TT_OBJ_PROCESS, &rights);
        if (!r) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (!tt_rights_any(rights, 0x1400 /* PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_QUERY_INFORMATION */)) {
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return FALSE;
        }
        DWORD pid = (DWORD)r->u.process.pid;
        remote = (pid_t)pid != getpid();
        token *evict_sbo[32];
        size_t n_evict = 0;
        token *dead_tok = nullptr;
        std::vector<token *> evict;
        {
            tt::SysvScopedLock l(proc_tok_map_lock);
            prune_dead_proc_tokens_locked(evict_sbo, n_evict, 32u, evict);
            auto it = proc_tok_map.find(pid);
            if (it != proc_tok_map.end()) {
                tt::KeepErrno ke;
                pid_t ep = (pid_t)pid;
                if (remote && ep > 0 && kill(ep, 0) < 0 && errno == ESRCH) {
                    dead_tok = it->second;
                    proc_tok_map.erase(it);
                    if (proc_tok_map.empty()) proc_tok_prune_at = 64;
                } else {
                    tk = it->second; token_ref(tk); owned = true;
                }
            }
        }
        if (dead_tok) token_unref(dead_tok);
        for (size_t i = 0; i < n_evict; i++) token_unref(evict_sbo[i]);
        for (token *e : evict) token_unref(e);
        if (!owned && remote && pid > 0 && !r->u.process.exited && !r->u.process.host && !tt_proc_stopped((pid_t)pid)) {
            extern tt_object *tt_hbroker_process_token(pid_t pid, bool query_only);
            if (tt_object *o = tt_hbroker_process_token((pid_t)pid, true)) {
                if (o->type == TT_OBJ_CUSTOM && o->u.custom.kind == 'K' && o->u.custom.data) {
                    tk = (token *)o->u.custom.data;
                    token_ref(tk);
                    owned = true;
                }
                tt_object_release(o);
            }
        }
        /* a service's view of a program, or a program's of a service: the other session's, as ProcessIdToSessionId says (a
         * launcher service checks the token's session before CreateProcessAsUser) */
        if (!owned && tt_process_session(pid) != tt_session_id()) {
            tk = token_copy(tk, tk->kind);
            if (!tk) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            tk->other_session = true; token_of_user(tk); owned = true;
        }
    }
    /* no access / invalid bits / ACCESS_SYSTEM_SECURITY check (Win11 26100), after process handle checks */
    if (DWORD ae = token_open_check(access)) { if (owned) token_unref(tk); tt_set_last_error(ae); return FALSE; }
    /* MIC / restriction boundary on remote process tokens: a lower-IL or restricted caller gets query-only rights
     * against a higher-IL or unrestricted process's token (prevents sandbox escape / privilege elevation). */
    if (remote && tt_access_limited()) {
        DWORD target_il = 0, caller_il = 8192u;
        bool target_restricted = false, caller_restricted = false;
        {
            tt::SysvScopedLock l(tk->lock);
            target_il = token_effective_il_locked(tk);
            target_restricted = tk->nrestrict > 0 || tk->appcontainer;
        }
        {
            TokRef eff((HANDLE)(LONG_PTR)-6);
            if (!eff || (token_type_imp(eff.t) && (eff.t->kind & 0xFFu) < 2u /* SecurityImpersonation */)) {
                if (owned) token_unref(tk);
                tt_set_last_error(ERROR_ACCESS_DENIED);
                return FALSE;
            }
            tt::SysvScopedLock l(eff->lock);
            caller_il = (eff->kind & IMP_ANONYMOUS) ? 0u : token_effective_il_locked(eff.t);
            caller_restricted = eff->nrestrict > 0 || eff->appcontainer;
        }
        if (target_il > caller_il || (caller_restricted && !target_restricted)) {
            constexpr DWORD query_only = 0x00020018u;   /* READ_CONTROL | TOKEN_QUERY | TOKEN_QUERY_SOURCE */
            const bool sacl_denied = (access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) != 0 && target_il > caller_il;
            if (access & 0x02000000u /* MAXIMUM_ALLOWED */) {
                if (sacl_denied || (token_access(access & ~0x02000000u) & ~query_only)) {
                    if (owned) token_unref(tk);
                    tt_set_last_error(ERROR_ACCESS_DENIED);
                    return FALSE;
                }
                access = query_only | (target_il > caller_il ? 0u : (access & 0x01000000u));
            } else if (sacl_denied || (token_access(access) & ~query_only)) {
                if (owned) token_unref(tk);
                tt_set_last_error(ERROR_ACCESS_DENIED);
                return FALSE;
            }
        }
    }
    tt::Ref hold;
    HANDLE h = token_handle_sa(tk, access, nullptr, inherit, &hold);
    if (owned) token_unref(tk);
    if (!h) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!tt_poke_copy(t, &h, sizeof h)) {
        if (hold) tt_handle_close_if(h, hold.get());
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_OpenProcessToken(HANDLE p, DWORD access, HANDLE *t) { return tt_open_process_token_ex(p, access, false, t); }
/* the tt_thread a thread handle names (-2: the calling thread); ref keeps the object (local or remote) and *rights its access */
static tt_thread *thread_of(HANDLE th, tt::Ref &ref, DWORD *rights = nullptr)
{
    if (rights) *rights = 0;
    if (th == (HANDLE)(LONG_PTR)-2) return tt_current();
    DWORD acc = 0;
    ref = tt_ref_rights(th, TT_OBJ_THREAD, &acc);
    if (rights) *rights = acc;
    return ref ? ref->u.thread.t : nullptr;
}
/* OpenThreadToken: the thread's impersonation token (the same token object); ERROR_NO_TOKEN when it has none */
BOOL tt_open_thread_token_ex(HANDLE th, DWORD access, BOOL self, bool inherit, HANDLE *t)
{
    (void)self;
    if (!t || !tt_mem_writable(t, sizeof *t)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if constexpr (!TT_64) {   /* as OpenProcessToken */
        HANDLE zero = NULL;
        if (!tt_poke_copy(t, &zero, sizeof zero)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    }
    tt::Ref href; DWORD rights = 0;
    tt_thread *thr = thread_of(th, href, &rights);
    tt_object *rthr = (!thr && href && href->u.thread.proc) ? href.get() : nullptr;
    if (!thr && !rthr) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_rights_any(rights, 0x0840 /* THREAD_QUERY_LIMITED_INFORMATION | THREAD_QUERY_INFORMATION */)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    token *k;
    if (rthr) {   /* a child's primary thread: the token SetThreadToken gave it */
        tt::SysvScopedLock l(imp_lock);
        if ((k = (token *)rthr->u.thread.rtoken)) token_ref(k);
    } else k = thread_token_sysv(thr);
    if (!k) { tt_set_last_error(ERROR_NO_TOKEN); return FALSE; }
    if ((k->kind & 0xFF) == 0 /* SecurityAnonymous */) { token_unref(k); tt_set_last_error(ERROR_CANT_OPEN_ANONYMOUS_); return FALSE; }
    if (DWORD ae = token_open_check(access)) { token_unref(k); tt_set_last_error(ae); return FALSE; }   /* as OpenProcessToken */
    tt::Ref hold;
    HANDLE h = token_handle_sa(k, access, nullptr, inherit, &hold);
    token_unref(k);
    if (!h) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }   /* handle table full */
    if (!tt_poke_copy(t, &h, sizeof h)) {
        if (hold) tt_handle_close_if(h, hold.get());
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_OpenThreadToken(HANDLE th, DWORD access, BOOL self, HANDLE *t) { return tt_open_thread_token_ex(th, access, self, false, t); }
/* DuplicateTokenEx/NtDuplicateToken: an independent copy; effective_only drops the disabled
 * privileges (and groups), as NtDuplicateToken's EffectiveOnly does. 0 or the error. */
static DWORD duplicate_token_sa_impl(HANDLE src, DWORD access, int level, int type, bool effective_only, HANDLE *out, const void *sa, bool inherit, tt::Ref *hold_out)
{
    DWORD err, have = 0;
    token *s = token_of_sysv(src, 0x2 /* TOKEN_DUPLICATE */, &err, &have);
    if (!s) return err;
    struct Unref { token *k; ~Unref() { token_unref(k); } } u = { s };
    DWORD k = s->kind;
    if (!out) return 998;
    if (type != 1 && type != 2) return ERROR_INVALID_PARAMETER;
    if (level < 0 || level > 3) return ERROR_BAD_IMPERSONATION_LEVEL_;
    /* an impersonation token cannot become one with a higher level, nor a primary one below SecurityImpersonation */
    if ((k >> 8 & 0xFF) == 2 && ((type == 2 && level > (int)(k & 0xFF)) || (type == 1 && (k & 0xFF) < 2))) return ERROR_BAD_IMPERSONATION_LEVEL_;
    if (access & ~0xF31F01FFu) return ERROR_ACCESS_DENIED;
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !priv_enabled(8 /* SeSecurityPrivilege */))
        return ERROR_PRIVILEGE_NOT_HELD;
    /* a primary token keeps the requested level too (TokenStatistics reports it, Win11) */
    token *n = token_copy(s, (type == 1 ? KIND_PRIMARY | (DWORD)level : imp_kind(level)) | (k & IMP_ANONYMOUS));
    if (!n) return ERROR_NOT_ENOUGH_MEMORY;
    { tt::SysvScopedLock l(s->lock); n->modified = s->modified; }   /* a duplicate keeps the source's ModifiedId (Win11) */
    if (effective_only) {
        int m = 0;
        for (int i = 0; i < n->nprivs; i++) if (n->p[i].attrs & 2) n->p[m++] = n->p[i];
        n->nprivs = m;
    }
    /* access 0: the source handle's rights, as Windows (preserve pure ACCESS_SYSTEM_SECURITY without escalating) */
    DWORD eff = access ? access : (have ? (have == 0x80000000u ? 0u : (have & 0x01FFFFFFu)) : 0xF01FFu);
    HANDLE h = token_handle_sa(n, eff, sa, inherit, hold_out);
    token_unref(n);
    if (!h) return ERROR_NOT_ENOUGH_MEMORY;
    *out = h;
    return 0;
}
namespace tt_sec {
DWORD duplicate_token_sa(HANDLE src, DWORD access, int level, int type, bool effective_only, HANDLE *out, const void *sa, bool inherit)
{
    return duplicate_token_sa_impl(src, access, level, type, effective_only, out, sa, inherit, nullptr);
}
}
DWORD tt_sec::duplicate_token(HANDLE src, DWORD access, int level, int type, bool effective_only, HANDLE *out)
{
    return duplicate_token_sa(src, access, level, type, effective_only, out, nullptr, false);
}
static WINAPI BOOL tt_DuplicateTokenEx(HANDLE src, DWORD access, const void *sa, int level, int type, HANDLE *out)
{
    tt_sa_copy own;
    DWORD e = own.check(sa, true);
    if (!e && !out) e = ERROR_INVALID_PARAMETER;
    if (!e && !tt_mem_writable(out, sizeof(HANDLE))) e = 998 /* ERROR_NOACCESS */;
    if (!e && type != 1 && type != 2) e = ERROR_INVALID_PARAMETER;
    HANDLE h = NULL;
    tt::Ref hold;
    if (!e) e = duplicate_token_sa_impl(src, access, level, type, false, &h, sa, sa && tt_sa_inherit(sa), &hold);
    if (e) { tt_set_last_error(e); return FALSE; }
    if (!tt_poke_copy(out, &h, sizeof h)) {
        if (hold) tt_handle_close_if(h, hold.get());
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_DuplicateToken(HANDLE src, int level, HANDLE *out)
{
    if (!out || !tt_mem_writable(out, sizeof(HANDLE))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (level < 0 || level > 3) { tt_set_last_error(ERROR_BAD_IMPERSONATION_LEVEL_); return FALSE; }
    return tt_DuplicateTokenEx(src, 0x4 | 0x8 /* TOKEN_IMPERSONATE | TOKEN_QUERY */, NULL, level, 2, out);
}
static WINAPI BOOL tt_ImpersonateSelf(int level)
{
    if (level < 0 || level > 3) { tt_set_last_error(ERROR_BAD_IMPERSONATION_LEVEL_); return FALSE; }
    token *t = token_copy(process_token(), imp_kind(level));
    if (!t) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    token_of_user(t, false);   /* TKS-2: ImpersonateSelf/RPC/ALPC give SeDebugPrivilege no more than golden */
    set_thread_token(tt_current(), t);
    return TRUE;
}
static WINAPI BOOL tt_RevertToSelf(void) { set_thread_token_t<tt::ScopedLock>(tt_current(), nullptr); return TRUE; }
/* Windows SeTokenCanImpersonate policy (H42-SEC-06): preserve same-user same-IL behavior (PCP-6),
 * and downgrade >= SecurityImpersonation to SecurityIdentification when the calling process lacks
 * enabled SeImpersonatePrivilege (29) and the target has higher IL, fewer restrictions, or another account SID. */
static bool impersonation_needs_downgrade(token *target)
{
    if (!target) return false;
    DWORD lvl = target->kind & 0xFFu;
    if (lvl < 2u /* SecurityImpersonation */ || (target->kind & IMP_ANONYMOUS)) return false;
    token *caller = process_token();
    if (!caller || caller == target) return false;
    token *lo = caller < target ? caller : target;
    token *hi = caller < target ? target : caller;
    tt::SysvScopedLock l1(lo->lock), l2(hi->lock);
    if (!(caller->kind & IMP_ANONYMOUS)) {
        int pi = priv_index(caller, 29 /* SeImpersonatePrivilege */);
        if (pi >= 0 && (caller->p[pi].attrs & 2u /* SE_PRIVILEGE_ENABLED */)) return false;
    }
    if (token_effective_il_locked(target) > token_effective_il_locked(caller)) return true;
    if (!caller->elevated && target->elevated) return true;
    if (caller->appcontainer) {
        if (!target->appcontainer || !sid_eq(caller->pkg_sid.b, target->pkg_sid.b))
            return true;
        for (const group_def &tc : target->caps) {
            bool have = false;
            for (const group_def &cc : caller->caps) {
                if (sid_eq(cc.sid.b, tc.sid.b)) { have = true; break; }
            }
            if (!have) return true;
        }
    }
    if ((caller->deny_only & ~target->deny_only) != 0) return true;
    if (caller->write_restricted && caller->nrestrict <= 0 && (!target->write_restricted || target->nrestrict > 0)) return true;
    if (caller->nrestrict > 0) {
        if (target->nrestrict <= 0 || (!caller->write_restricted && target->write_restricted))
            return true;
        for (const sid_buf &ts : target->restrict_sids) {
            bool in_caller = false;
            for (const sid_buf &cs : caller->restrict_sids) {
                if (sid_eq(cs.b, ts.b)) { in_caller = true; break; }
            }
            if (!in_caller) return true;
        }
    }
    if (caller->filtered && !target->filtered) return true;
    return !sid_eq(token_user_sid(caller).b, token_user_sid(target).b);
}
token *tt_sec::impersonation_apply_downgrade(token *k, bool copy_on_downgrade)
{
    if (!k || !impersonation_needs_downgrade(k)) return k;
    DWORD dk = imp_kind(1 /* SecurityIdentification */) | (k->kind & IMP_ANONYMOUS);
    if (!copy_on_downgrade) {
        k->kind = dk;
        return k;
    }
    token *d = token_copy(k, dk);
    token_unref(k);
    return d;
}
/* SetThreadToken: NULL thread = the calling one, NULL token = stop impersonating; the thread gets
 * the token object itself */
extern DWORD tt_rthread_set_token(tt_object *t, const uint8_t *blob, uint32_t size);   /* spawn.cpp */
static WINAPI BOOL tt_SetThreadToken(HANDLE *th, HANDLE t)
{
    HANDLE h = (HANDLE)(LONG_PTR)-2;
    if (th) {
        if (!tt_mem_readable(th, sizeof(HANDLE))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        tt_read_once(h, th);
    }
    tt::Ref href; DWORD rights = 0;
    tt_thread *thr = thread_of(h, href, &rights);
    tt_object *rthr = (!thr && href && href->u.thread.proc) ? href.get() : nullptr;
    if (!thr && !rthr) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_rights_any(rights, 0x0080 /* THREAD_SET_THREAD_TOKEN */)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    token *k = nullptr;
    if (t) {
        DWORD err;
        k = token_of(t, 0x4 /* TOKEN_IMPERSONATE */, &err);
        if (!k) { tt_set_last_error(err); return FALSE; }
        if (!token_type_imp(k)) { token_unref(k); tt_set_last_error(ERROR_BAD_TOKEN_TYPE_); return FALSE; }
        k = impersonation_apply_downgrade(k, true);
        if (!k) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    /* the primary thread of a child that has not started (Chromium's sandbox: its target's initial token).
     * OpenThreadToken on it keeps giving this token after the child reverted (Windows: ERROR_NO_TOKEN) - enough for Chromium */
    if (rthr) {
        std::vector<uint8_t> blob;
        if (k) {
            uint32_t cap = token_blob(k, nullptr, 0);
            for (;;) {
                blob.resize(cap);
                uint32_t got = token_blob(k, blob.data(), cap);
                if (got <= cap) { blob.resize(got); break; }
                cap = got;
            }
        }
        if (DWORD e = tt_rthread_set_token(rthr, blob.data(), (uint32_t)blob.size())) { token_unref(k); tt_set_last_error(e); return FALSE; }
        token *old;
        { tt::SysvScopedLock l(imp_lock); old = (token *)rthr->u.thread.rtoken; rthr->u.thread.rtoken = k; }
        token_unref(old);
        return TRUE;
    }
    set_thread_token(thr, k);
    return TRUE;
}
/* ImpersonateLoggedOnUser: a primary token is impersonated through a SecurityImpersonation copy */
static WINAPI BOOL tt_ImpersonateLoggedOnUser(HANDLE t)
{
    SysvTokRef k(t, 0x8 /* TOKEN_QUERY */);
    if (k.fail()) return FALSE;
    /* and TOKEN_DUPLICATE for a primary token, TOKEN_IMPERSONATE for an impersonation one (bug: any handle) */
    DWORD granted = k.granted, need = token_type_imp(k.t) ? 0x4 : 0x2;
    if (granted && (granted & need) != need) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    token *imp;
    if (token_type_imp(k.t)) {
        imp = k.t;
        token_ref(imp);
        imp = impersonation_apply_downgrade(imp, true);
        if (!imp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    } else {
        imp = token_copy(k.t, imp_kind(2) | (k->kind & IMP_ANONYMOUS));
        if (!imp) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        imp = impersonation_apply_downgrade(imp, false);
    }
    set_thread_token(tt_current(), imp);
    return TRUE;
}
void tt_sec::impersonate_anonymous_on(tt_thread *thr)
{
    token *k = token_new(imp_kind(2) | IMP_ANONYMOUS);
    if (!k) return;
    k->group = make_sid(5, { 7 });
    set_thread_token(thr, k);
}
static WINAPI BOOL tt_ImpersonateAnonymousToken(HANDLE th)
{
    tt::Ref href; DWORD rights = 0;
    tt_thread *thr = thread_of(th, href, &rights);
    if (!thr) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_rights_any(rights, 0x0100 /* THREAD_IMPERSONATE */)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    impersonate_anonymous_on(thr);
    return TRUE;
}
namespace tt_sec { bool token_unblob(token *t, const uint8_t *buf, uint32_t size); }
extern "C++" uint64_t tt_sec_effective_token_serial(void)
{
    token *src = tt_thread_has_teb() ? thread_token_sysv(tt_current()) : nullptr;
    if (src) {
        uint64_t s = __atomic_load_n(&src->serial, __ATOMIC_ACQUIRE);
        token_unref(src);
        return s;
    }
    token *p = process_token();
    return __atomic_load_n(&p->serial, __ATOMIC_ACQUIRE);
}
extern "C++" void *tt_sec_capture_pipe_token(int level, bool effective_only)
{
    token *src = tt_thread_has_teb() ? thread_token_sysv(tt_current()) : nullptr;
    bool from_thread = src != nullptr;
    if (!src) src = process_token();
    token *t = token_copy(src, imp_kind(level) | (src->kind & IMP_ANONYMOUS));
    if (from_thread) token_unref(src);
    if (!t) return nullptr;
    if (effective_only) {
        int dst = 0;
        for (int i = 0; i < t->nprivs; i++)
            if (t->p[i].attrs & 2u /* SE_PRIVILEGE_ENABLED */)
                t->p[dst++] = t->p[i];
        t->nprivs = dst;
    }
    return t;
}
extern "C++" std::vector<uint8_t> tt_sec_pipe_token_blob(void *tok)
{
    if (!tok) return {};
    token *t = (token *)tok;
    for (int tries = 0; tries < 4; tries++) {
        uint32_t sz = token_blob(t, nullptr, 0);
        if (!sz) return {};
        std::vector<uint8_t> out(sz);
        if (token_blob(t, out.data(), sz) == sz) return out;
    }
    return {};
}
extern "C++" void *tt_sec_pipe_token_from_blob(const uint8_t *buf, size_t size, int level)
{
    if (!buf || size < 12 || size > UINT32_MAX) return nullptr;
    uint32_t raw_kind = 0;
    memcpy(&raw_kind, buf + 8, 4);   /* offsetof(tok_blob, kind) == 8 */
    DWORD kind = imp_kind(level) | (raw_kind & IMP_ANONYMOUS);
    token *t = token_new(kind);
    if (!t) return nullptr;
    if (!token_unblob(t, buf, (uint32_t)size)) { token_unref(t); return nullptr; }
    t->kind = kind;
    return t;
}
extern "C++" void tt_sec_ref_pipe_token(void *tok) { if (tok) token_ref((token *)tok); }
extern "C++" void tt_sec_release_pipe_token(void *tok) { token_unref((token *)tok); }
extern "C++" BOOL tt_sec_impersonate_token(void *tok)
{
    if (!tok) return FALSE;
    token *src = (token *)tok;
    token *t = token_copy(src, src->kind);
    if (!t) return FALSE;
    t = impersonation_apply_downgrade(t, false);
    set_thread_token(tt_current(), t);
    return TRUE;
}
/* the client of a named pipe runs as the same user: its token is captured at open (static) or write (dynamic)
 * with its SECURITY_QUALITY_OF_SERVICE level & EffectiveOnly; ERROR_CANNOT_IMPERSONATE while no client context. */
static WINAPI BOOL tt_ImpersonateNamedPipeClient(HANDLE pipe)
{
    tt::Ref r = tt::handle(pipe, TT_OBJ_FILE);
    if (!r || !r->u.file.pipe) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    extern int tt_pipe_client_imp_level(tt_object *o, void **tok_out);
    void *ctok = nullptr;
    int level = tt_pipe_client_imp_level(r.get(), &ctok);
    if (level < 0 || !ctok) {
        if (ctok) token_unref((token *)ctok);
        tt_set_last_error(1368 /* ERROR_CANNOT_IMPERSONATE */);
        return FALSE;
    }
    token *t = token_copy((token *)ctok, ((token *)ctok)->kind);
    token_unref((token *)ctok);
    if (!t) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    t = impersonation_apply_downgrade(t, false);
    set_thread_token(tt_current(), t);
    return TRUE;
}
/* the default DACL of a token: the user (or its owner) and SYSTEM full access, the logon session read
 * and execute, as Windows gives a desktop user; or what SetTokenInformation set */
std::vector<BYTE> tt_sec::token_default_dacl(token *t)
{
    {
        tt::SysvScopedLock l(t->lock);
        if (t->dacl) return *t->dacl;
    }
    group_def g[MAX_GROUPS]; int n = token_groups(t, g);
    const sid_buf *logon = nullptr;
    for (int i = 0; i < n; i++) if (g[i].attrs & 0xC0000000) logon = &g[i].sid;
    sid_buf owner = token_owner_sid(t), sys = make_sid(5, { 18 });
    std::vector<BYTE> acl(8, 0);
    auto add = [&](const sid_buf &s, DWORD mask) {
        DWORD l = sid_len(s.b); size_t at = acl.size(); acl.resize(at + 8 + l);
        acl[at] = 0; acl[at + 1] = 0; tt_wr16_le(&acl[at + 2], (WORD)(8 + l)); tt_wr32_le(&acl[at + 4], mask); memcpy(&acl[at + 8], s.b, l);
        tt_wr16_le(&acl[4], (WORD)(tt_rd16_le(&acl[4]) + 1u));
    };
    add(owner, 0x10000000 /* GENERIC_ALL */);
    add(sys, 0x10000000);
    if (logon) add(*logon, 0xA0000000 /* GENERIC_READ | GENERIC_EXECUTE */);
    acl[0] = 2; tt_wr16_le(&acl[2], (WORD)acl.size());
    return acl;
}
/* one information class into o (o.p NULL: only measure) */
static BOOL token_info(token *tk, int cls, out_buf &o)
{
    DWORD kind = tk->kind;
    switch (cls) {
    case 1: {   /* TokenUser: { SID_AND_ATTRIBUTES } */
        void **hdr = (void **)reserve(o, 2 * sizeof(void *));
        void *s = put_sid(o, token_user_sid(tk));
        if (hdr && s) { hdr[0] = s; hdr[1] = 0; if (tk->deny_only & 0x80000000u) *(DWORD *)&hdr[1] = 0x10; }
        return TRUE;
    }
    case 2: case 28: case 11: {   /* TokenGroups / TokenLogonSid / TokenRestrictedSids: { count, SID_AND_ATTRIBUTES[] } */
        group_def g_sbo[MAX_GROUPS];
        std::vector<group_def> g_dyn;
        group_def *gp = g_sbo;
        int n = 0;
        if (cls == 2) n = token_groups(tk, gp);
        else if (cls == 28) { group_def all[MAX_GROUPS]; int k = token_groups(tk, all); for (int i = 0; i < k; i++) if (all[i].attrs & 0xC0000000) gp[n++] = all[i]; }
        else {
            bool oom = false;
            {
                tt::SysvScopedLock l(tk->lock);
                int nr = tk->nrestrict;
                if (nr < 0) nr = 0;
                if (nr > (int)tk->restrict_sids.size()) nr = (int)tk->restrict_sids.size();
                if (nr > MAX_GROUPS) {
                    if (!tt::try_vec_grow(g_dyn, (size_t)nr)) {
                        oom = true;
                    } else {
                        g_dyn.resize((size_t)nr);
                        gp = g_dyn.data();
                    }
                }
                if (!oom) {
                    for (int i = 0; i < nr; i++) gp[n++] = { tk->restrict_sids[i], 7 };
                }
            }
            if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        }
        /* { DWORD count; SID_AND_ATTRIBUTES { PSID; DWORD } [] } at pointer alignment: 8 + 16n on x64, 4 + 8n on x86 */
        DWORD *count = (DWORD *)reserve(o, sizeof(void *) + 2 * sizeof(void *) * n);
        void **slots = count ? (void **)((BYTE *)count + sizeof(void *)) : nullptr;
        for (int i = 0; i < n; i++) {
            void *s = put_sid(o, gp[i].sid);
            if (slots && s) { slots[2 * i] = s; slots[2 * i + 1] = 0; *(DWORD *)&slots[2 * i + 1] = gp[i].attrs; }
        }
        if (count) *count = (DWORD)n;
        return TRUE;
    }
    case 3: {   /* TokenPrivileges: { count, LUID_AND_ATTRIBUTES[] (12 bytes each) } */
        int n = 0;
        struct { DWORD luid, attrs; } ps[MAX_PRIVS];
        {
            tt::SysvScopedLock l(tk->lock);
            n = tk->nprivs;
            if (n > MAX_PRIVS) n = MAX_PRIVS;
            for (int i = 0; i < n; i++) { ps[i].luid = tk->p[i].luid; ps[i].attrs = tk->p[i].attrs; }
        }
        DWORD *p = (DWORD *)reserve(o, 4 + 12 * n, 4);
        if (p) { p[0] = (DWORD)n; for (int i = 0; i < n; i++) { p[1 + 3 * i] = ps[i].luid; p[2 + 3 * i] = 0; p[3 + 3 * i] = ps[i].attrs; } }
        return TRUE;
    }
    case 4: case 5: {   /* TokenOwner / TokenPrimaryGroup: { PSID } */
        sid_buf s;
        { tt::SysvScopedLock l(tk->lock); s = cls == 4 ? token_owner_sid(tk) : tk->group; }
        void **hdr = (void **)reserve(o, sizeof(void *));
        void *d = put_sid(o, s);
        if (hdr && d) *hdr = d;
        return TRUE;
    }
    case 6: {   /* TokenDefaultDacl: { PACL } (NULL after SetTokenInformation removed it) */
        std::vector<BYTE> acl = token_default_dacl(tk);
        void **hdr = (void **)reserve(o, sizeof(void *));
        BYTE *a = acl.empty() ? nullptr : (BYTE *)reserve(o, (DWORD)acl.size(), 4);
        if (hdr) *hdr = a;
        if (a) memcpy(a, acl.data(), acl.size());
        return TRUE;
    }
    case 7: {   /* TokenSource */
        BYTE *s = (BYTE *)reserve(o, 16, 4);
        if (s) {
            if (tk->src_advapi) { memcpy(s, "Advapi  ", 8); memcpy(s + 8, &tk->id, 8); }
            else { memcpy(s, "User32 ", 8); memset(s + 8, 0, 8); s[8] = 0x7a; }   /* "User32 " and its NUL (Win11) */
        }
        return TRUE;
    }
    case 8: { DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = kind >> 8 & 0xFF; return TRUE; }   /* TokenType */
    case 9:   /* TokenImpersonationLevel: only for impersonation tokens */
        if ((kind >> 8 & 0xFF) != 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        { DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = kind & 0xFF; return TRUE; }
    case 10: {   /* TokenStatistics */
        BYTE *s = (BYTE *)reserve(o, 56, 8);
        if (s) {
            BYTE buf[56] = {};
            group_def g[MAX_GROUPS];
            {
                tt::SysvScopedLock l(tk->lock);
                memcpy(buf, &tk->id, 8); tt_wr32_le(buf + 8, 0x3e7u + 0x1000u); tt_wr64_le(buf + 16, (uint64_t)INT64_MAX);
                tt_wr32_le(buf + 24, (kind >> 8) & 0xFFu); tt_wr32_le(buf + 28, kind & 0xFFu);
                tt_wr32_le(buf + 40, (DWORD)token_groups(tk, g)); tt_wr32_le(buf + 44, (DWORD)tk->nprivs); memcpy(buf + 48, &tk->modified, 8);
            }
            memcpy(s, buf, sizeof buf);
        }
        return TRUE;
    }
    case 12: { DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = token_session(tk); return TRUE; }       /* TokenSessionId: its process's session, the console's for a session-0 process's console-session token */
    case 13: {   /* TokenGroupsAndPrivileges */
        struct tok_gp_hdr {
            DWORD SidCount, SidLength; void *Sids;
            DWORD RestrictedSidCount, RestrictedSidLength; void *RestrictedSids;
            DWORD PrivilegeCount, PrivilegeLength; void *Privileges;
            DWORD AuthIdLow; LONG AuthIdHigh;
        };
        const DWORD P = sizeof(void *);
        tok_gp_hdr *hdr = (tok_gp_hdr *)reserve(o, sizeof(tok_gp_hdr), P);
        std::vector<group_def> g(MAX_GROUPS + 1), rg;
        g[0] = { token_user_sid(tk), (tk->deny_only & 0x80000000u) ? 0x10u : 0u };
        int ng = 1 + token_groups(tk, g.data() + 1);
        int nrg = 0, np = 0;
        struct { DWORD luid, attrs; } ps[MAX_PRIVS];
        bool oom = false;
        {
            tt::SysvScopedLock l(tk->lock);
            nrg = tk->nrestrict;
            if (nrg < 0) nrg = 0;
            if (nrg > (int)tk->restrict_sids.size()) nrg = (int)tk->restrict_sids.size();
            if (!tt::try_vec_grow(rg, (size_t)nrg)) {
                oom = true;
            } else {
                rg.resize((size_t)nrg);
                for (int i = 0; i < nrg; i++) rg[i] = { tk->restrict_sids[i], 7 };
                np = tk->nprivs;
                if (np > MAX_PRIVS) np = MAX_PRIVS;
                for (int i = 0; i < np; i++) { ps[i].luid = tk->p[i].luid; ps[i].attrs = tk->p[i].attrs; }
            }
        }
        if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        DWORD g_start = (o.len + P - 1) & ~(P - 1);
        void **g_slots = ng ? (void **)reserve(o, 2 * P * (DWORD)ng, P) : nullptr;
        for (int i = 0; i < ng; i++) {
            void *s = put_sid(o, g[i].sid);
            if (g_slots && s) { g_slots[2 * i] = s; g_slots[2 * i + 1] = nullptr; *(DWORD *)&g_slots[2 * i + 1] = g[i].attrs; }
        }
        DWORD g_len = ng ? (o.len - g_start) : 0;
        DWORD rg_start = (o.len + P - 1) & ~(P - 1);
        void **rg_slots = nrg ? (void **)reserve(o, 2 * P * (DWORD)nrg, P) : nullptr;
        for (int i = 0; i < nrg; i++) {
            void *s = put_sid(o, rg[i].sid);
            if (rg_slots && s) { rg_slots[2 * i] = s; rg_slots[2 * i + 1] = nullptr; *(DWORD *)&rg_slots[2 * i + 1] = rg[i].attrs; }
        }
        DWORD rg_len = nrg ? (o.len - rg_start) : 0;
        DWORD *privs_out = np ? (DWORD *)reserve(o, 12u * (DWORD)np, 4) : nullptr;
        if (privs_out) {
            for (int i = 0; i < np; i++) { privs_out[3 * i] = ps[i].luid; privs_out[3 * i + 1] = 0; privs_out[3 * i + 2] = ps[i].attrs; }
        }
        if (hdr) {
            memset(hdr, 0, sizeof *hdr);
            hdr->SidCount = (DWORD)ng; hdr->SidLength = g_len; hdr->Sids = g_slots;
            hdr->RestrictedSidCount = (DWORD)nrg; hdr->RestrictedSidLength = rg_len; hdr->RestrictedSids = rg_slots;
            hdr->PrivilegeCount = (DWORD)np; hdr->PrivilegeLength = 12u * (DWORD)np; hdr->Privileges = privs_out;
            hdr->AuthIdLow = 0x13e7;
        }
        return TRUE;
    }
    case 15: case 42: case 47: case 48: {   /* TokenSandBoxInert / PrivateNameSpace / IsSandboxed / IsAppSilo */
        DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = 0; return TRUE;
    }
    case 17: { DWORD *v = (DWORD *)reserve(o, 8, 4); if (v) { v[0] = 0x3e7; v[1] = 0; } return TRUE; }   /* TokenOrigin */
    case 18: { DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = tk->acct ? 1u : (tk->elevated ? 2u : 3u); return TRUE; }   /* TokenElevationType: Default / Full / Limited */
    case 19: {   /* TokenLinkedToken: the other half of the split token, at SecurityIdentification; a primary token for a
                  * caller with SeTcbPrivilege (LocalSystem: here a session-0 process, a service or its child), as on Windows */
        if (tk->acct != TOK_ACCT_USER) { tt_set_last_error(1312 /* ERROR_NO_SUCH_LOGON_SESSION */); return FALSE; }
        HANDLE *v = (HANDLE *)reserve(o, sizeof(HANDLE), sizeof(HANDLE));
        if (v) {   /* a fresh token: privilege changes of this one do not carry over */
            token *n = token_new(tt_session0 ? KIND_PRIMARY : imp_kind(1));
            if (!n) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            n->elevated = !tk->elevated; n->other_session = tk->other_session;
            n->nprivs = n->elevated ? ADMIN_PRIVS : STANDARD_PRIVS;
            for (int i = 0; i < n->nprivs; i++) { n->p[i].luid = privs[i].luid; n->p[i].attrs = privs[i].attrs; }
            n->group = none_group_sid();
            tt::Ref hold;
            HANDLE h = token_handle(n, 0xF01FF, &hold);
            token_unref(n);
            if (!h) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }   /* handle table full */
            if (!tt_poke_copy(v, &h, sizeof h)) {
                tt_handle_close_if(h, hold.get());
                tt_set_last_error(998 /* ERROR_NOACCESS */);
                return FALSE;
            }
        }
        return TRUE;
    }
    case 20: { DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = tk->elevated; return TRUE; }   /* TokenElevation */
    case 21: { BYTE *v = (BYTE *)reserve(o, 1, 1); if (v) { bool f; { tt::SysvScopedLock l(tk->lock); f = tk->filtered; } *v = f ? 1 : 0; } return TRUE; }   /* TokenHasRestrictions: 1-byte BOOLEAN (Win11 26100) */
    case 22: {   /* TokenAccessInformation */
        struct sid_hash_ { DWORD SidCount; void *SidAttr; ULONG_PTR Hash[32]; };
        struct tok_acc_hdr {
            sid_hash_ *SidHash, *RestrictedSidHash;
            void *Privileges;
            DWORD AuthIdLow; LONG AuthIdHigh;
            DWORD TokenType, ImpersonationLevel, MandatoryPolicy, Flags, AppContainerNumber;
            void *PackageSid;
            sid_hash_ *CapabilitiesHash;
            void *TrustLevelSid, *SecurityAttributes;
        };
        const DWORD P = sizeof(void *);
        tok_acc_hdr *hdr = (tok_acc_hdr *)reserve(o, sizeof(tok_acc_hdr), P);
        sid_hash_ *sh = (sid_hash_ *)reserve(o, sizeof(sid_hash_), P);
        sid_hash_ *rh = (sid_hash_ *)reserve(o, sizeof(sid_hash_), P);
        sid_hash_ *ch = (sid_hash_ *)reserve(o, sizeof(sid_hash_), P);
        std::vector<group_def> g(MAX_GROUPS + 1), rg, cg;
        g[0] = { token_user_sid(tk), (tk->deny_only & 0x80000000u) ? 0x10u : 0u };
        int ng = 1 + token_groups(tk, g.data() + 1);
        int nrg = 0, np = 0;
        bool is_ac = false;
        sid_buf pkg = {};
        struct { DWORD luid, attrs; } ps[MAX_PRIVS];
        bool oom = false;
        {
            tt::SysvScopedLock l(tk->lock);
            nrg = tk->nrestrict;
            if (nrg < 0) nrg = 0;
            if (nrg > (int)tk->restrict_sids.size()) nrg = (int)tk->restrict_sids.size();
            is_ac = tk->appcontainer;
            if (!tt::try_vec_grow(rg, (size_t)nrg) ||
                (is_ac && !tt::try_vec_grow(cg, tk->caps.size()))) {
                oom = true;
            } else {
                rg.resize((size_t)nrg);
                for (int i = 0; i < nrg; i++) rg[i] = { tk->restrict_sids[i], 7 };
                np = tk->nprivs;
                if (np > MAX_PRIVS) np = MAX_PRIVS;
                for (int i = 0; i < np; i++) { ps[i].luid = tk->p[i].luid; ps[i].attrs = tk->p[i].attrs; }
                if (is_ac) { pkg = tk->pkg_sid; cg.assign(tk->caps.begin(), tk->caps.end()); }
            }
        }
        if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        auto fill_sid_hash = [&](sid_hash_ *dst, const group_def *list, int count) {
            void **slots = count ? (void **)reserve(o, 2 * P * (DWORD)count, P) : nullptr;
            if (dst) {
                memset(dst, 0, sizeof *dst);
                dst->SidCount = (DWORD)count;
                dst->SidAttr = slots;
            }
            constexpr unsigned kBits = (unsigned)(sizeof(ULONG_PTR) * 8);
            for (int i = 0; i < count; i++) {
                void *s = put_sid(o, list[i].sid);
                if (slots && s) { slots[2 * i] = s; slots[2 * i + 1] = nullptr; *(DWORD *)&slots[2 * i + 1] = list[i].attrs; }
                if (dst) {
                    const BYTE *sb = list[i].sid.b;
                    BYTE sc = sb[1];
                    DWORD rid = sc ? tt_rd32_le(sb + 8 + 4u * (sc - 1)) : (DWORD)sb[7];
                    unsigned bit = (unsigned)i < kBits ? (unsigned)i : (kBits - 1u);
                    dst->Hash[rid & 31u] |= (ULONG_PTR)1u << bit;
                }
            }
        };
        fill_sid_hash(sh, g.data(), ng);
        fill_sid_hash(rh, rg.data(), nrg);
        fill_sid_hash(ch, cg.data(), (int)cg.size());
        void *pkg_out = is_ac ? put_sid(o, pkg) : nullptr;
        DWORD *pbuf = (DWORD *)reserve(o, 4 + 12u * (DWORD)np, 4);
        if (pbuf) {
            pbuf[0] = (DWORD)np;
            for (int i = 0; i < np; i++) { pbuf[1 + 3 * i] = ps[i].luid; pbuf[2 + 3 * i] = 0; pbuf[3 + 3 * i] = ps[i].attrs; }
        }
        if (hdr) {
            memset(hdr, 0, sizeof *hdr);
            hdr->SidHash = sh; hdr->RestrictedSidHash = rh; hdr->CapabilitiesHash = ch;
            hdr->Privileges = pbuf;
            hdr->AuthIdLow = 0x13e7;
            hdr->TokenType = kind >> 8 & 0xFF;
            hdr->ImpersonationLevel = kind & 0xFF;
            hdr->MandatoryPolicy = 1;
            hdr->AppContainerNumber = is_ac ? 1u : 0u;
            hdr->PackageSid = pkg_out;
        }
        return TRUE;
    }
    case 23: case 24: case 26: {                                                 /* Virtualization allowed/enabled, UIAccess */
        DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = 0; return TRUE;
    }
    case 29: case 32: {                                                          /* TokenIsAppContainer / TokenAppContainerNumber */
        DWORD *v = (DWORD *)reserve(o, 4, 4);
        if (v) { bool ac; { tt::SysvScopedLock l(tk->lock); ac = tk->appcontainer; } *v = ac ? 1u : 0u; }
        return TRUE;
    }
    case 27: { DWORD *v = (DWORD *)reserve(o, 4, 4); if (v) *v = 1; return TRUE; }       /* TokenMandatoryPolicy: NO_WRITE_UP */
    case 25: {   /* TokenIntegrityLevel: TOKEN_MANDATORY_LABEL */
        void **hdr = (void **)reserve(o, 2 * sizeof(void *));
        void *s = put_sid(o, token_integrity(tk));
        if (hdr && s) { hdr[0] = s; hdr[1] = 0; *(DWORD *)&hdr[1] = 0x60; }
        return TRUE;
    }
    case 30: {   /* TokenCapabilities: TOKEN_GROUPS { count, SID_AND_ATTRIBUTES[] } */
        std::vector<group_def> cg;
        bool oom = false;
        {
            tt::SysvScopedLock l(tk->lock);
            if (!tt::try_vec_grow(cg, tk->caps.size())) oom = true;
            else cg.assign(tk->caps.begin(), tk->caps.end());
        }
        if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        int n = (int)cg.size();
        DWORD *count = (DWORD *)reserve(o, sizeof(void *) + 2 * sizeof(void *) * (DWORD)n);
        void **slots = count ? (void **)((BYTE *)count + sizeof(void *)) : nullptr;
        for (int i = 0; i < n; i++) {
            void *s = put_sid(o, cg[i].sid);
            if (slots && s) { slots[2 * i] = s; slots[2 * i + 1] = 0; *(DWORD *)&slots[2 * i + 1] = cg[i].attrs; }
        }
        if (count) { memset(count, 0, sizeof(void *)); *count = (DWORD)n; }
        return TRUE;
    }
    case 31: {   /* TokenAppContainerSid: { PSID } */
        bool is_ac = false;
        sid_buf pkg = {};
        { tt::SysvScopedLock l(tk->lock); is_ac = tk->appcontainer; if (is_ac) pkg = tk->pkg_sid; }
        void **v = (void **)reserve(o, sizeof(void *), sizeof(void *));
        void *s = is_ac ? put_sid(o, pkg) : nullptr;
        if (v) *v = s;
        return TRUE;
    }
    case 37: case 41: {   /* TokenDeviceGroups / ProcessTrustLevel */
        void **v = (void **)reserve(o, sizeof(void *), sizeof(void *)); if (v) *v = NULL; return TRUE;
    }
    case 33: case 34: case 39: case 43: {   /* TokenUserClaimAttributes / DeviceClaimAttributes / SecurityAttributes / SingletonAttributes */
        struct { WORD ver, res; DWORD cnt; void *attr; } hdr = { 1, 0, 0, nullptr };
        void *v = reserve(o, sizeof hdr, sizeof(void *)); if (v) memcpy(v, &hdr, sizeof hdr); return TRUE;
    }
    case 40: {   /* TokenIsRestricted (x64; WoW64 rejected before handle check) */
        DWORD *v = (DWORD *)reserve(o, 4, 4);
        if (v) { bool r; { tt::SysvScopedLock l(tk->lock); r = tk->nrestrict || tk->write_restricted; } *v = r ? 1u : 0u; }
        return TRUE;   /* (sweep306: also without a SID) */
    }
    case 44: {   /* TokenBnoIsolation */
        void *v = reserve(o, 2 * sizeof(void *), sizeof(void *)); if (v) memset(v, 0, 2 * sizeof(void *)); return TRUE;
    }
    default:
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
}
static bool is_invalid_token_info_class(int cls)
{
    if (cls < 1 || cls >= 49) return true;
    switch (cls) {
    case 14: case 35: case 36: case 38: case 45: case 46: return true;
    case 40: return !TT_64;
    default: return false;
    }
}
static WINAPI BOOL tt_GetTokenInformation(HANDLE t, int cls, void *info, DWORD len, DWORD *ret)
{
    if (!ret || !tt_mem_writable(ret, sizeof(DWORD)) || (info && len && !tt_mem_writable(info, len))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (is_invalid_token_info_class(cls)) {
        if (!TT_64 && cls == 49) *ret = 0xFFFFFFF8u;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (cls == 16 /* TokenAuditPolicy */) {
        tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */);
        return FALSE;
    }
    if (cls == 20 /* TokenElevation */) {
        /* Win11 10.0.26100 writes *ret = 4 and checks exact len == 4 before handle validation. */
        *ret = 4;
        if (len != 4) { tt_set_last_error(ERROR_BAD_LENGTH); return FALSE; }
    }
    TokRef tk(t, cls == 7 ? 0x10 /* TOKEN_QUERY_SOURCE */ : 0x8 /* TOKEN_QUERY */);
    if (tk.fail()) {
        if (!TT_64 && tt_get_last_error() == ERROR_INVALID_HANDLE) {
            /* WoW64 whNtQueryInformationToken writes its adjusted length on error for thunked classes. */
            switch (cls) {
            case 1: case 25: *ret = 0xFFFFFFF8u; break;
            case 4: case 5: case 6: case 19: case 31: case 41: *ret = 0xFFFFFFFCu; break;
            case 10: case 13: *ret = 0; break;
            default: break;
            }
        }
        return FALSE;
    }
    if (cls == 20) {
        if (!info) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        tt_wr32_le(info, tk->elevated);
        return TRUE;
    }
    if (cls == 19 /* TokenLinkedToken */) {
        if (len != sizeof(HANDLE)) {
            *ret = (DWORD)sizeof(HANDLE);
            tt_set_last_error(ERROR_BAD_LENGTH);
            return FALSE;
        }
        if (!info) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    }
    /* the DWORD classes programs ask most (elevation checks), without token_info's frame */
    if (cls == 18 || cls == 8 || cls == 12) {
        DWORD v = cls == 18 ? (tk->acct ? 1u : (tk->elevated ? 2u : 3u)) : cls == 8 ? (tk->kind >> 8 & 0xFF) : token_session(tk.t);
        *ret = 4;
        if (!info || len < 4) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        tt_wr32_le(info, v);
        return TRUE;
    }
    if (cls == 1 && !(tk->kind & IMP_ANONYMOUS)) {   /* TokenUser, the other common one */
        sid_buf u = token_user_sid(tk.t);
        DWORD need = 2 * sizeof(void *) + sid_len(u.b);
        *ret = need;
        if (!info || len < need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        BYTE *b = (BYTE *)info;
        void *sidp = b + 2 * sizeof(void *);
        memcpy(sidp, u.b, sid_len(u.b));
        memcpy(b, &sidp, sizeof(void *));
        memset(b + sizeof(void *), 0, sizeof(void *));
        if (tk->deny_only & 0x80000000u) tt_wr32_le(b + sizeof(void *), 0x10u);
        return TRUE;
    }
    /* a buffer too small stays untouched: the classes with a header and trailing SIDs are measured
     * first unless the buffer holds the largest any of them needs; the others write one block that
     * fits or nothing (TokenLinkedToken opens its handle only when it fits) */
    const DWORD P = sizeof(void *), SA = 2 * P + 4 + 68;   /* a SID_AND_ATTRIBUTES and the largest SID, aligned */
    DWORD bound = cls == 1 || cls == 25 ? SA : cls == 4 || cls == 5 || cls == 31 ? P + 4 + 68 : cls == 28 ? P + SA : cls == 2 ? P + 10 * (2 * P + 28) /* base_groups: 10 SIDs of at most 28 bytes */ :
                  cls == 11 || cls == 6 || cls == 13 || cls == 22 || cls == 30 ? 0xFFFFFFFF : 0;
    out_buf o = { (uint8_t *)info, info ? len : 0, 0 };
    if (bound && len < bound) {
        out_buf m = { nullptr, 0, 0 };
        if (!token_info(tk.t, cls, m)) return FALSE;
        if (m.len > len || !info) {
            DWORD need = m.len;
#if !TT_64
            /* WoW64 hands back the 64-bit kernel's size for TokenGroupsAndPrivileges (a wider header and 16-byte
             * SID_AND_ATTRIBUTES); the converted 32-bit data is smaller (Win11 26100: the second call's length differs) */
            if (cls == 13) {
                std::vector<uint8_t> tmp(m.len);
                out_buf w = { tmp.data(), m.len, 0 };
                DWORD sc = 0, rc = 0;
                if (token_info(tk.t, 13, w) && m.len >= 16) { memcpy(&sc, tmp.data(), 4); memcpy(&rc, tmp.data() + 12, 4); need += 16 + 8 * (sc + rc); }
            }
#endif
            *ret = need;
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
    }
    if (!token_info(tk.t, cls, o)) return FALSE;
    *ret = o.len;
    if (o.len > o.cap) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    return TRUE;
}
/* SetTokenInformation: the owner (the user or a group with SE_GROUP_OWNER), the primary group (the
 * user or one of its groups), the default DACL; the classes Windows refuses to change are
 * ERROR_INVALID_PARAMETER; the integrity level can be lowered (Chromium's sandbox runs its children at
 * Low or Untrusted), raising it needs SeTcbPrivilege; the session id moves a token between session 0 and the console
 * session for CreateProcessAsUser (SeTcbPrivilege: a session-0 process); the rest are accepted and have no effect here
 * (origin, virtualization, mandatory policy) */
static WINAPI BOOL tt_SetTokenInformation(HANDLE t, int cls, void *info, DWORD len)
{
    if (cls <= 0 || cls > 51 || cls == 1 || cls == 2 || cls == 3 || (cls >= 7 && cls <= 11)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    SysvTokRef tk(t, cls == 12 /* TokenSessionId */ ? 0x100u /* TOKEN_ADJUST_SESSIONID */ : 0x80u /* TOKEN_ADJUST_DEFAULT */);
    if (tk.fail()) return FALSE;
    switch (cls) {
    case 4: case 5: case 6: {   /* TokenOwner, TokenPrimaryGroup, TokenDefaultDacl: { PSID / PACL } */
        if (len < sizeof(void *)) { tt_set_last_error(ERROR_BAD_LENGTH); return FALSE; }
        if (!info || !tt_mem_readable(info, sizeof(void *))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        void *p = nullptr;
        tt_read_once(p, info);
        if (cls == 6) {
            std::vector<BYTE> *nd = nullptr;
            if (p) {
                if (!tt_mem_readable(p, sizeof(ACL_))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
                WORD asz = 0;
                tt_read_once(asz, (const BYTE *)p + 2);
                if (asz < sizeof(ACL_)) { tt_set_last_error(1336 /* ERROR_INVALID_ACL */); return FALSE; }
                if (!tt_mem_readable(p, asz)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
                nd = new (std::nothrow) std::vector<BYTE>((const BYTE *)p, (const BYTE *)p + asz);
                if (!nd) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                if (((const ACL_ *)nd->data())->AclSize != asz || !acl_ok((const ACL_ *)nd->data())) {
                    delete nd;
                    tt_set_last_error(1336 /* ERROR_INVALID_ACL */);
                    return FALSE;
                }
            } else {
                nd = new (std::nothrow) std::vector<BYTE>();
                if (!nd) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            }
            tt::SysvScopedLock l(tk->lock);
            delete tk->dacl;
            tk->dacl = nd;
            token_changed(tk.t);
            return TRUE;
        }
        if (!p) { tt_set_last_error(cls == 4 ? ERROR_INVALID_OWNER_ : ERROR_INVALID_PRIMARY_GROUP_); return FALSE; }
        if (!tt_mem_readable(p, 8)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        BYTE shdr[8];
        tt_read_once(shdr, p);
        if (!sid_valid(shdr)) { tt_set_last_error(cls == 4 ? ERROR_INVALID_OWNER_ : ERROR_INVALID_PRIMARY_GROUP_); return FALSE; }
        DWORD sl = sid_len(shdr);
        if (!tt_mem_readable(p, sl)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        sid_buf local_sid = {};
        if (!tt_peek_copy(local_sid.b, p, sl)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        if (!sid_valid(local_sid.b) || sid_len(local_sid.b) != sl) {
            tt_set_last_error(cls == 4 ? ERROR_INVALID_OWNER_ : ERROR_INVALID_PRIMARY_GROUP_);
            return FALSE;
        }
        sid_buf u = token_user_sid(tk.t), ba = make_sid(5, { 32, 544 });
        if (cls == 4) {
            /* the owner: the user, or a group the token holds with SE_GROUP_OWNER (enabled Administrators) */
            tt::SysvScopedLock l(tk->lock);   /* the token's state read and written under its own lock */
            int admin_idx = tk->acct == TOK_ACCT_SYSTEM ? 0 : 8;
            bool admins = sid_eq(local_sid.b, ba.b) && tk->elevated && !(tk->deny_only & (1u << admin_idx));
            if (!sid_eq(local_sid.b, u.b) && !admins) { tt_set_last_error(ERROR_INVALID_OWNER_); return FALSE; }
            tk->owner_admins = admins;
            token_changed(tk.t);
            return TRUE;
        }
        group_def g[MAX_GROUPS]; int n = token_groups(tk.t, g); bool ok = sid_eq(local_sid.b, u.b);
        for (int i = 0; i < n; i++) if (sid_eq(local_sid.b, g[i].sid.b) && !(g[i].attrs & 0x60 /* integrity */)) ok = true;
        if (!ok) { tt_set_last_error(ERROR_INVALID_PRIMARY_GROUP_); return FALSE; }
        tt::SysvScopedLock l(tk->lock);
        tk->group = local_sid;
        token_changed(tk.t);
        return TRUE;
    }
    case 25: {   /* TokenIntegrityLevel: TOKEN_MANDATORY_LABEL { { PSID, Attributes } } */
        if (len < 2 * sizeof(void *)) { tt_set_last_error(ERROR_BAD_LENGTH); return FALSE; }
        if (!info || !tt_mem_readable(info, 2 * sizeof(void *))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        const BYTE *sid = nullptr;
        if (!tt_peek_copy(&sid, info, sizeof sid)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        if (!sid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!tt_mem_readable(sid, 8)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        BYTE shdr[8];
        if (!tt_peek_copy(shdr, sid, sizeof shdr)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        /* a mandatory label SID: S-1-16-<rid> (bug: any SID was accepted and the level never changed) */
        if (!sid_valid(shdr)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        DWORD sl = sid_len(shdr);
        if (!tt_mem_readable(sid, sl)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        sid_buf local_sid = {};
        if (!tt_peek_copy(local_sid.b, sid, sl)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        if (!sid_valid(local_sid.b) || local_sid.b[1] != 1 || memcmp(local_sid.b + 2, "\0\0\0\0\0\x10", 6)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        DWORD rid = 0;
        memcpy(&rid, local_sid.b + 8, 4);
        if (rid > 0x7FFFFFFF) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        const bool tcb = tt_privilege_enabled(7 /* SeTcbPrivilege */);
        tt::SysvScopedLock l(tk->lock);
        if (rid > token_effective_il_locked(tk.t) && !tcb) { tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */); return FALSE; }
        tk->il = (int)rid;
        token_changed(tk.t);
        if (rid < 12288) tt_sec_limited = true;   /* (the process's token, or one a thread may use) */
        return TRUE;
    }
    case 12: {   /* TokenSessionId: DWORD; only 0 and the console session 1 exist (another id counts as 1) */
        if (len < sizeof(DWORD)) { tt_set_last_error(ERROR_BAD_LENGTH); return FALSE; }
        if (!info || !tt_mem_readable(info, sizeof(DWORD))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        if (!tt_session0) { tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */); return FALSE; }
        DWORD s = 0;
        if (!tt_peek_copy(&s, info, sizeof s)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        tt::SysvScopedLock l(tk->lock); tk->other_session = s != 0; token_changed(tk.t);
        return TRUE;
    }
    case 1: case 2: case 3: case 7: case 8: case 9: case 10: case 11: case 13: case 14: case 15: case 16: case 18: case 20: case 21: case 22: case 23:
        tt_set_last_error(ERROR_INVALID_PARAMETER);   /* TokenUser, Groups, Privileges, Source, Type, ... cannot be set */
        return FALSE;
    default:
        if (!info && len) { tt_set_last_error(998); return FALSE; }
        return TRUE;
    }
}
/* CheckTokenMembership: NULL = the thread's impersonation token, else the process's; a token
 * handle must be an impersonation token, as on Windows. Deny-only groups are no membership. */
static BOOL check_token_membership(HANDLE t, const void *sid, DWORD flags, BOOL *is)
{
    if (!sid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (is) {
        while (__builtin_expect(!tt_poke(is, (BOOL)FALSE), 0))
            tt_raise_guest_fault(true);   /* cleared on failure too */
    }
    bool member = false;
    {
        token *k;
        if (t) { DWORD err; k = token_of_sysv(t, 0x8, &err); if (!k) { tt_set_last_error(err); return FALSE; } }
        else if (!(k = thread_token_sysv(tt_current()))) k = process_token();   /* checked as its impersonation copy would be (no copy made) */
        struct Unref { token *k; ~Unref() { token_unref(k); } } u = { k };
        if (t && !token_type_imp(k)) { tt_set_last_error(ERROR_NO_IMPERSONATION_TOKEN_); return FALSE; }
        if (!is) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        NTSTATUS pst = 0;
        sid_buf local_sid;
        if (!sid_copy(local_sid, sid, &pst)) { tt_set_last_error(pst ? 998 /* ERROR_NOACCESS */ : ERROR_INVALID_PARAMETER); return FALSE; }
        tt::SysvScopedLock l(k->lock);
        member = token_has_sid(k, local_sid.b, false);
        if (!member && k->appcontainer && (flags & 1u /* CTMF_INCLUDE_APPCONTAINER */)) {
            if (sid_eq(local_sid.b, k->pkg_sid.b) || sid_eq(local_sid.b, make_sid(15, { 2, 1 }).b)) {
                member = true;
            } else {
                for (const group_def &c : k->caps)
                    if (sid_eq(local_sid.b, c.sid.b)) { member = true; break; }
            }
        }
        if (member && k->nrestrict > 0) {
            bool rmatch = false;
            for (const sid_buf &rs : k->restrict_sids)
                if (sid_eq(local_sid.b, rs.b)) { rmatch = true; break; }
            member = rmatch;
        }
    }
    while (__builtin_expect(!tt_poke(is, (BOOL)(member ? TRUE : FALSE)), 0))
        tt_raise_guest_fault(true);
    return TRUE;
}
static WINAPI BOOL tt_CheckTokenMembership(HANDLE t, const void *sid, BOOL *is)
{
    return check_token_membership(t, sid, 0, is);
}

/* CheckTokenMembershipEx (kernelbase, Windows 8): CheckTokenMembership with flags. CTMF_INCLUDE_APPCONTAINER (1)
 * widens the check to include the AppContainer package SID, ALL APPLICATION PACKAGES, and token capabilities. */
static WINAPI BOOL tt_CheckTokenMembershipEx(HANDLE t, const void *sid, DWORD flags, BOOL *is)
{
    if (flags & ~3u) {
        if (is) {
            while (__builtin_expect(!tt_poke(is, (BOOL)FALSE), 0))
                tt_raise_guest_fault(true);
        }
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return check_token_membership(t, sid, flags, is);
}

/* ------------------------------------------------------------------ privileges */

static bool is_local_system_name_u8(const char *s)
{
    if (!s || !*s) return true;
    const char *p = s;
    if (p[0] == '\\' && p[1] == '\\') p += 2;
    if (!*p || !strcmp(p, ".") || !strcasecmp(p, "localhost")) return true;
    std::string comp = tt_fp::computer_name();
    return !strcasecmp(p, comp.c_str());
}
static bool is_local_system_name_w(const WCHAR *sys, bool *bad, bool *oom = nullptr)
{
    *bad = false;
    if (oom) *oom = false;
    if (!sys) return true;
    std::u16string wb;
    bool peek_oom = false;
    if (!tt_peek_guest_wstr(sys, wb, false, &peek_oom)) {
        if (peek_oom) { if (oom) *oom = true; }
        else *bad = true;
        return false;
    }
    if (wb.empty()) return true;
    char *s = tt_w2u(reinterpret_cast<const WCHAR *>(wb.c_str()), -1);
    if (!s) { if (oom) *oom = true; return false; }
    bool ok = is_local_system_name_u8(s);
    free(s);
    return ok;
}
static bool is_local_system_name_a(const char *sys, bool *bad, bool *oom = nullptr)
{
    *bad = false;
    if (oom) *oom = false;
    if (!sys) return true;
    std::string ab;
    bool peek_oom = false;
    if (!tt_peek_guest_astr(sys, ab, false, &peek_oom)) {
        if (peek_oom) { if (oom) *oom = true; }
        else *bad = true;
        return false;
    }
    if (ab.empty()) return true;
    tt::AU u(ab.c_str());
    if (!u.c_str()) { if (oom) *oom = true; return false; }
    return is_local_system_name_u8(u.c_str());
}
static WINAPI BOOL tt_LookupPrivilegeValueW(const WCHAR *sys, const WCHAR *name, DWORD *luid)
{
    bool bad = false, sys_oom = false;
    if (!is_local_system_name_w(sys, &bad, &sys_oom)) { tt_set_last_error(sys_oom ? ERROR_NOT_ENOUGH_MEMORY : bad ? 998 /* ERROR_NOACCESS */ : 1722 /* RPC_S_SERVER_UNAVAILABLE */); return FALSE; }
    if (!luid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(luid, 2 * sizeof(DWORD))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    luid[0] = luid[1] = 0;   /* Windows clears the LUID on failure too */
    if (!name) { tt_set_last_error(1313 /* ERROR_NO_SUCH_PRIVILEGE */); return FALSE; }
    std::u16string nb;
    bool oom = false;
    if (!tt_peek_guest_wstr(name, nb, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (nb.empty()) { tt_set_last_error(1313 /* ERROR_NO_SUCH_PRIVILEGE */); return FALSE; }
    char *n = tt_w2u(reinterpret_cast<const WCHAR *>(nb.c_str()), -1);
    if (!n) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (DWORD i = 2; i < sizeof priv_names / sizeof priv_names[0]; i++)
        if (!strcasecmp(n, priv_names[i])) { free(n); luid[0] = i; tt_set_last_error(0); return TRUE; }
    free(n);
    tt_set_last_error(1313 /* ERROR_NO_SUCH_PRIVILEGE */);
    return FALSE;
}
static WINAPI BOOL tt_LookupPrivilegeValueA(const char *sys, const char *name, DWORD *luid)
{
    bool bad = false, sys_oom = false;
    if (!is_local_system_name_a(sys, &bad, &sys_oom)) { tt_set_last_error(sys_oom ? ERROR_NOT_ENOUGH_MEMORY : bad ? 998 /* ERROR_NOACCESS */ : 1722 /* RPC_S_SERVER_UNAVAILABLE */); return FALSE; }
    if (!luid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(luid, 2 * sizeof(DWORD))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    luid[0] = luid[1] = 0;
    if (!name) { tt_set_last_error(1313 /* ERROR_NO_SUCH_PRIVILEGE */); return FALSE; }
    std::string nb;
    bool oom = false;
    if (!tt_peek_guest_astr(name, nb, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (nb.empty()) { tt_set_last_error(1313 /* ERROR_NO_SUCH_PRIVILEGE */); return FALSE; }
    for (DWORD i = 2; i < sizeof priv_names / sizeof priv_names[0]; i++)
        if (!strcasecmp(nb.c_str(), priv_names[i])) { luid[0] = i; tt_set_last_error(0); return TRUE; }
    tt_set_last_error(1313 /* ERROR_NO_SUCH_PRIVILEGE */);
    return FALSE;
}
static WINAPI BOOL tt_LookupPrivilegeNameW(const WCHAR *sys, const DWORD *luid, WCHAR *name, DWORD *len)
{
    bool bad = false, sys_oom = false;
    if (!is_local_system_name_w(sys, &bad, &sys_oom)) { tt_set_last_error(sys_oom ? ERROR_NOT_ENOUGH_MEMORY : bad ? 998 /* ERROR_NOACCESS */ : 1722 /* RPC_S_SERVER_UNAVAILABLE */); return FALSE; }
    if (luid && !tt_mem_readable(luid, 2 * sizeof(DWORD))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (len && !tt_mem_writable(len, sizeof(DWORD))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    LUID_ lv = {};
    if (luid) tt_read_once(lv, luid);
    if (!luid || !len || lv.hi || lv.lo < 2 || lv.lo >= sizeof priv_names / sizeof priv_names[0]) { tt_set_last_error(1313); return FALSE; }
    const char *n = priv_names[lv.lo]; DWORD l = (DWORD)strlen(n);
    DWORD cap = 0; tt_read_once(cap, len);
    if (cap < l + 1 || !name) { *len = l + 1; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(name, (size_t)(l + 1) * sizeof(WCHAR))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    for (DWORD i = 0; i <= l; i++) name[i] = (WCHAR)n[i];
    *len = l;
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_LookupPrivilegeNameA(const char *sys, const DWORD *luid, char *name, DWORD *len)
{
    bool bad = false, sys_oom = false;
    if (!is_local_system_name_a(sys, &bad, &sys_oom)) { tt_set_last_error(sys_oom ? ERROR_NOT_ENOUGH_MEMORY : bad ? 998 /* ERROR_NOACCESS */ : 1722 /* RPC_S_SERVER_UNAVAILABLE */); return FALSE; }
    if (luid && !tt_mem_readable(luid, 2 * sizeof(DWORD))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (len && !tt_mem_writable(len, sizeof(DWORD))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    LUID_ lv = {};
    if (luid) tt_read_once(lv, luid);
    if (!luid || !len || lv.hi || lv.lo < 2 || lv.lo >= sizeof priv_names / sizeof priv_names[0]) { tt_set_last_error(1313); return FALSE; }
    const char *n = priv_names[lv.lo]; DWORD l = (DWORD)strlen(n);
    DWORD cap = 0; tt_read_once(cap, len);
    if (cap < l + 1 || !name) { *len = l + 1; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(name, (size_t)(l + 1))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    memcpy(name, n, l + 1);
    *len = l;
    tt_set_last_error(0);
    return TRUE;
}
/* current thread's impersonation level (0=Anonymous, 1=Identification, 2=Impersonation, 3=Delegation), or -1 if not impersonating */
int tt_thread_impersonation_level(void)
{
    token *t = thread_token_sysv(tt_current());
    if (!t) return -1;
    int lv = (int)(t->kind & 0xFFu);
    token_unref(t);
    return lv;
}
/* Who asks NtQuerySystemInformation for what the kernel knows of others (classes 11, 16, 64, 66, 77, 148; recorded, sweep238):
 * 1 a thread that impersonates at anonymous or identification level, 2 the anonymous logon, 3 one below medium integrity, else 0 */
int tt_kernel_info_caller(void)
{
    token *t = thread_token_sysv(tt_current());
    if (!t) return tt_process_il() < 8192 ? 3 : 0;
    int r;
    {
        tt::SysvScopedLock l(t->lock);
        r = (t->kind & 0xFFu) < 2 ? 1 : t->kind & IMP_ANONYMOUS ? 2 : token_il(t) < 8192 ? 3 : 0;
    }
    token_unref(t);
    return r;
}
/* is Administrators an enabled group of the effective token (and in restricting SIDs if restricted: NTS-5) */
bool tt_admin_enabled(void)
{
    SysvTokRef t((HANDLE)(LONG_PTR)-6);
    if (!t) return false;
    sid_buf ba = make_sid(5, { 32, 544 });
    tt::SysvScopedLock l(t.t->lock);
    if ((t.t->kind & IMP_ANONYMOUS) || (token_type_imp(t.t) && (t.t->kind & 0xFFu) < 2u)) return false;
    if (!token_has_sid(t.t, ba.b, false)) return false;
    if (t.t->nrestrict > 0) {
        for (const sid_buf &rs : t.t->restrict_sids)
            if (sid_eq(ba.b, rs.b)) return true;
        return false;
    }
    return true;
}
/* the SID of the user this process runs as */
std::string tt_process_user_sid(void)
{
    SysvTokRef t((HANDLE)(LONG_PTR)-4);
    const sid_buf s = t ? token_user_sid(t.t) : user_sid();
    return std::string((const char *)s.b, sid_len(s.b));
}
/* is a privilege (by LUID) held and enabled in the effective token (the thread's, else the process's) */
WINAPI __attribute__((no_stack_protector)) bool tt_privilege_enabled(DWORD luid)
{
    TokRef t((HANDLE)(LONG_PTR)-6);
    if (!t) return false;
    if ((t.t->kind & IMP_ANONYMOUS) || (token_type_imp(t.t) && (t.t->kind & 0xFFu) < 2u)) return false;
    return token_priv_enabled_t<tt::ScopedLock>(t.t, luid);
}
/* is a privilege held at all (enabled or not) in the effective token: kernel32 enables such a privilege for a
 * call that needs it (SetPriorityClass(REALTIME_PRIORITY_CLASS)) */
bool tt_privilege_held(DWORD luid)
{
    SysvTokRef t((HANDLE)(LONG_PTR)-6);
    if (!t) return false;
    tt::SysvScopedLock l(t.t->lock);
    if ((t.t->kind & IMP_ANONYMOUS) || (token_type_imp(t.t) && (t.t->kind & 0xFFu) < 2u)) return false;
    return priv_index(t.t, luid) >= 0;
}
WINAPI bool tt_sec::priv_enabled(DWORD luid) { return tt_privilege_enabled(luid); }
/* AdjustTokenPrivileges on one token: only privileges the token holds change (the others give
 * ERROR_NOT_ALL_ASSIGNED with success); PreviousState lists the privileges whose state changed,
 * and a PreviousState buffer that is too small fails the call before anything changes.
 * Returns 0, ERROR_NOT_ALL_ASSIGNED or an error that fails the call. */
DWORD tt_sec::adjust_privileges(token *t, bool disable_all, const DWORD *state, DWORD buflen, DWORD *prev, DWORD *retlen, int64_t count_override)
{
    uint8_t op[64] = {};   /* bit 0: seen, bit 1: SE_PRIVILEGE_ENABLED, bit 2: SE_PRIVILEGE_REMOVED */
    bool unknown = false;
    if (!disable_all && state) {
        DWORD nstate = 0;
        if (count_override >= 0) nstate = (DWORD)count_override;
        else tt_read_once(nstate, state);
        for (DWORD k = 0; k < nstate; k++) {
            DWORD ent[3];
            memcpy(ent, state + 1 + 3 * (size_t)k, sizeof ent);
            if (ent[1] || ent[0] >= 64u) { unknown = true; continue; }
            uint8_t &o = op[ent[0]];
            o |= 1u;
            if (ent[2] & 0x4u /* SE_PRIVILEGE_REMOVED */) o |= 4u;
            else o = (uint8_t)((o & ~2u) | (ent[2] & 2u));
        }
    }
    DWORD prev_local[1 + 3 * MAX_PRIVS];
    DWORD need = 0;
    bool too_small = false;
    bool all = !unknown;
    {
        tt::SysvScopedLock l(t->lock);
        DWORD newattrs[MAX_PRIVS]; bool removed[MAX_PRIVS] = {};
        for (int i = 0; i < t->nprivs; i++) newattrs[i] = t->p[i].attrs;
        if (disable_all) {
            for (int i = 0; i < t->nprivs; i++) newattrs[i] &= ~2u;
        } else if (state) {
            for (DWORD lo = 0; lo < 64u; lo++) {
                if (!(op[lo] & 1u)) continue;
                int i = priv_index(t, lo);
                if (i < 0) { all = false; continue; }
                if (op[lo] & 4u) removed[i] = true;
                else newattrs[i] = (newattrs[i] & ~2u) | (op[lo] & 2u);
            }
        }
        int changed = 0;
        for (int i = 0; i < t->nprivs; i++) if (removed[i] || (newattrs[i] & 2) != (t->p[i].attrs & 2)) changed++;
        if (prev) {
            need = 4u + 12u * (DWORD)changed;
            if (buflen < need) {
                too_small = true;
            } else {
                DWORD out_n = 0;
                for (int i = 0; i < t->nprivs; i++) {
                    if (removed[i] || (newattrs[i] & 2) != (t->p[i].attrs & 2)) {
                        DWORD *e = prev_local + 1 + 3 * (size_t)out_n++;
                        e[0] = t->p[i].luid; e[1] = 0; e[2] = t->p[i].attrs;
                    }
                }
                prev_local[0] = out_n;
            }
        }
        if (!too_small) {
            int n = 0;
            for (int i = 0; i < t->nprivs; i++) if (!removed[i]) { t->p[n].luid = t->p[i].luid; t->p[n].attrs = newattrs[i]; n++; }
            t->nprivs = n;
            if (changed) token_changed(t);
        }
    }
    if (prev) {
        if (retlen) *retlen = need;
        if (too_small) return ERROR_INSUFFICIENT_BUFFER;
        memcpy(prev, prev_local, need);
    }
    return all ? 0 : ERROR_NOT_ALL_ASSIGNED_;
}
static WINAPI BOOL tt_AdjustTokenPrivileges(HANDLE t, BOOL disable_all, const DWORD *state, DWORD buflen, DWORD *prev, DWORD *retlen)
{
    if (!disable_all && !state) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    int64_t count_override = -1;
    if (!disable_all && state) {
        if (!tt_mem_readable(state, sizeof(DWORD))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        DWORD count = 0;
        tt_read_once(count, state);
        if (count > ((size_t)-1 - 4u) / 12u || !tt_mem_readable(state, 4u + (size_t)count * 12u)) {
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return FALSE;
        }
        count_override = (int64_t)count;
    }
    if (prev) {
        if (!retlen || !tt_mem_writable(retlen, sizeof(DWORD)) || (buflen && !tt_mem_writable(prev, buflen))) {
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return FALSE;
        }
    } else if (retlen && !tt_mem_writable(retlen, sizeof(DWORD))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    TokRef k(t, 0x20 /* TOKEN_ADJUST_PRIVILEGES */ | (prev ? 0x8 : 0));
    if (k.fail()) return FALSE;
    DWORD e = adjust_privileges(k.t, disable_all, disable_all ? nullptr : state, buflen, prev, retlen, count_override);
    if (e && e != ERROR_NOT_ALL_ASSIGNED_) { tt_set_last_error(e); return FALSE; }
    tt_set_last_error(e);
    return TRUE;
}
/* PrivilegeCheck: a primary token or an impersonation token at SecurityIdentification or above
 * (Windows checks primary ones too, whatever the documentation says); each enabled privilege is
 * marked SE_PRIVILEGE_USED_FOR_ACCESS */
WINAPI BOOL tt_sec::tt_PrivilegeCheck(HANDLE t, DWORD *set, BOOL *result)
{
    if (!set || !result || !tt_mem_writable(result, sizeof(*result)) || !tt_mem_writable(set, 8)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    DWORD hdr[2] = {};
    if (!tt_peek_copy(hdr, set, sizeof hdr)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    DWORD count = hdr[0], ctrl = hdr[1];
    if (count > ((size_t)-1 - 8u) / 12u || (count && !tt_mem_writable(set, 8u + (size_t)count * 12u))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    SysvTokRef k(t, 0x8);
    if (k.fail()) return FALSE;
    if (token_type_imp(k.t) && (k->kind & 0xFF) < 1) { tt_set_last_error(ERROR_BAD_IMPERSONATION_LEVEL_); return FALSE; }
    bool need_all = (ctrl & 1) != 0 /* PRIVILEGE_SET_ALL_NECESSARY */, any = false, every = true;
    for (DWORD i = 0; i < count; i++) {
        size_t off = 2u + 3u * (size_t)i;
        DWORD ent[3] = {};
        if (!tt_peek_copy(ent, set + off, sizeof ent)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        bool on = !ent[1] && token_priv_enabled(k.t, ent[0]);
        if (on) {
            any = true;
            ent[2] |= 0x80000000u;
            if (!tt_poke_copy(set + off + 2, &ent[2], 4)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        }
        else every = false;
    }
    BOOL res = need_all ? every : any;
    if (!tt_poke_copy(result, &res, sizeof res)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;
}

/* ------------------------------------------------------------------ SIDs */

static WINAPI BOOL tt_AllocateAndInitializeSid(const BYTE *auth, BYTE count, DWORD s0, DWORD s1, DWORD s2, DWORD s3, DWORD s4, DWORD s5, DWORD s6, DWORD s7, void **out)
{
    if (!auth || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(auth, 6) || !tt_mem_writable(out, sizeof *out)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (count > 8) { tt_set_last_error(ERROR_INVALID_SID); return FALSE; }
    BYTE auth_snap[6];
    if (!tt_peek_copy(auth_snap, auth, 6)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    BYTE *s = (BYTE *)tt_heap_alloc(8 + 4 * count, true);
    if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    s[0] = 1; s[1] = count; memcpy(s + 2, auth_snap, 6);
    DWORD v[8] = { s0, s1, s2, s3, s4, s5, s6, s7 };
    memcpy(s + 8, v, 4 * count);
    if (!tt_poke_copy(out, &s, sizeof s)) { tt_heap_free(s); tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;
}
static WINAPI void *tt_FreeSid(void *s) { tt_heap_free(s); return NULL; }
static WINAPI TT_NOSP BOOL tt_InitializeSid(BYTE *s, const BYTE *auth, BYTE count)
{
    if (!s || !auth || count > 15) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD sl = 8u + 4u * count;
    if (!tt_mem_readable(auth, 6) || !tt_mem_writable(s, sl)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    sid_buf local = {};
    local.b[0] = 1; local.b[1] = count;
    if (!tt_peek_copy(local.b + 2, auth, 6) || !tt_poke_copy(s, local.b, sl)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}
static WINAPI DWORD tt_GetSidLengthRequired(BYTE count) { return 8 + 4 * count; }
static WINAPI DWORD tt_GetLengthSid(const void *s)
{
    tt_set_last_error(0);
    if (!s || !tt_mem_readable(s, 8)) return 0;
    BYTE cnt = ((const volatile BYTE *)s)[1];
    return 8u + 4u * (DWORD)cnt;
}
static WINAPI TT_NOSP BOOL tt_IsValidSid(const void *s) { if (!sid_readable_valid(s)) { tt_set_last_error(ERROR_INVALID_SID); return FALSE; } return TRUE; }
static WINAPI TT_NOSP BOOL tt_EqualSid(const void *a, const void *b)
{
    tt_set_last_error(0);
    if (!a || !b || !tt_mem_readable(a, 8) || !tt_mem_readable(b, 8)) return FALSE;
    BYTE ha[8], hb[8];
    if (!tt_peek_copy(ha, a, 8) || !tt_peek_copy(hb, b, 8)) return FALSE;
    if (ha[0] != hb[0] || ha[1] != hb[1] || ha[1] > 15) return FALSE;
    DWORD len = 8u + 4u * ha[1];
    if (!tt_mem_readable(a, len) || !tt_mem_readable(b, len)) return FALSE;
    sid_buf sa = {}, sb = {};
    if (!tt_peek_copy(sa.b, a, len) || !tt_peek_copy(sb.b, b, len)) return FALSE;
    uint32_t diff = 0;
    for (DWORD i = 0; i < len; i++) diff |= (uint32_t)(sa.b[i] ^ sb.b[i]);
    return diff == 0;
}
static WINAPI TT_NOSP BOOL tt_EqualPrefixSid(const void *a, const void *b)
{
    tt_set_last_error(0);
    if (!a || !b || !tt_mem_readable(a, 8) || !tt_mem_readable(b, 8)) return FALSE;
    BYTE ha[8], hb[8];
    if (!tt_peek_copy(ha, a, 8) || !tt_peek_copy(hb, b, 8)) return FALSE;
    BYTE cnt = ha[1];
    if (ha[0] != hb[0] || cnt != hb[1] || cnt > 15) return FALSE;
    DWORD len = 8u + 4u * cnt;
    if (!tt_mem_readable(a, len) || !tt_mem_readable(b, len)) return FALSE;
    uint32_t diff = 0;
    for (int i = 2; i < 8; i++) diff |= (uint32_t)(ha[i] ^ hb[i]);
    if (!cnt) return diff == 0;
    sid_buf sa = {}, sb = {};
    if (!tt_peek_copy(sa.b, a, len) || !tt_peek_copy(sb.b, b, len)) return FALSE;
    DWORD sub_len = 4u * (cnt - 1);
    for (DWORD i = 0; i < sub_len; i++) diff |= (uint32_t)(sa.b[8 + i] ^ sb.b[8 + i]);
    return diff == 0;
}
static WINAPI BOOL tt_CopySid(DWORD len, void *dst, const void *src)
{
    if (!src || !tt_mem_readable(src, 8)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    BYTE hdr[8];   /* any revision is copied, so not sid_copy */
    if (!tt_peek_copy(hdr, src, 8)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    BYTE cnt = hdr[1];
    DWORD sl = 8u + 4u * cnt;
    if (cnt > 15 || !tt_mem_readable(src, sl) || len < sl) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!dst) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(dst, sl)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    sid_buf tmp = {};
    if (!tt_peek_copy(tmp.b, src, sl)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    memcpy(tmp.b, hdr, 8);
    if (!tt_poke_copy(dst, tmp.b, sl)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;
}
static WINAPI DWORD *tt_GetSidSubAuthority(void *s, DWORD i) { tt_set_last_error(0); return (DWORD *)((BYTE *)s + 8 + 4 * i); }
static WINAPI BYTE *tt_GetSidSubAuthorityCount(void *s) { tt_set_last_error(0); return (BYTE *)s + 1; }
static WINAPI void *tt_GetSidIdentifierAuthority(void *s) { tt_set_last_error(0); return (BYTE *)s + 2; }
static WINAPI BOOL tt_IsWellKnownSid(const void *s, int type)
{
    sid_buf sb;
    if (!sid_copy(sb, s)) return FALSE;
    s = sb.b;
    if (type == 21 /* WinLogonIdsSid: S-1-5-5-X-Y */) { const BYTE *b = (const BYTE *)s; DWORD r0; return b[1] == 3 && !memcmp(b + 2, "\0\0\0\0\0\5", 6) && (memcpy(&r0, b + 8, 4), r0 == 5); }
    for (const wk &w : known) if (w.type == type) { sid_buf b = wk_sid(w); return sid_eq(s, b.b); }
    return FALSE;
}
/* the computer's account domain S-1-5-21-x-y-z (the user's SID without its RID) */
sid_buf tt_sec::account_domain_sid(void) { return make_sid(5, { 21, machine_part(0), machine_part(1), machine_part(2) }); }
/* account SIDs (WinAccount*Sid) are the given domain SID plus a fixed RID */
static DWORD account_rid(int type)
{
    static const DWORD rids[] = { 500, 501, 502, 512, 513, 514, 515, 516, 517, 518, 519, 520, 553 };   /* types 38..50 */
    if (type >= 38 && type <= 50) return rids[type - 38];
    switch (type) {
    case 72: return 571;    /* WinCacheablePrincipalsGroupSid */
    case 73: return 572;    /* WinNonCacheablePrincipalsGroupSid */
    case 75: return 521;    /* WinAccountReadonlyControllersSid */
    case 77: return 498;    /* WinNewEnterpriseReadonlyControllersSid */
    case 100: return 522;   /* WinAccountCloneableControllersSid */
    case 110: return 503;   /* WinAccountDefaultSystemManagedSid */
    case 107: return 525;   /* WinAccountProtectedUsersSid */
    case 113: return 526;   /* WinAccountKeyAdminsSid */
    case 114: return 527;   /* WinAccountEnterpriseKeyAdminsSid */
    }
    return 0;
}
static WINAPI BOOL tt_CreateWellKnownSid(int type, const void *domain, void *sid, DWORD *len)
{
    if (!len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(len, sizeof *len)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    sid_buf dom_snap = {};
    bool have_dom = false;
    if (domain) {
        if (!tt_mem_readable(domain, 8)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        BYTE hdr[8];
        if (!tt_peek_copy(hdr, domain, 8)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (hdr[0] != 1 || hdr[1] > 15) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        DWORD dl = 8u + 4u * hdr[1];
        if (!tt_mem_readable(domain, dl) || !tt_peek_copy(dom_snap.b, domain, dl)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        dom_snap.b[0] = hdr[0]; dom_snap.b[1] = hdr[1];
        have_dom = true;
    }
    sid_buf b;
    bool found = false;
    if (DWORD rid = account_rid(type)) {
        /* needs the domain SID (S-1-5-21-...): all its sub-authorities (at most 14), then the account RID */
        if (!have_dom || dom_snap.b[1] < 1 || dom_snap.b[1] > 14) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        BYTE dcnt = dom_snap.b[1];
        memcpy(b.b, dom_snap.b, 8u + 4u * dcnt);
        memcpy(b.b + 8u + 4u * dcnt, &rid, 4); b.b[1] = (BYTE)(dcnt + 1);
        found = true;
    }
    else for (const wk &w : known) if (w.type == type) { b = wk_sid(w); found = true; break; }
    if (!found) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD l = sid_len(b.b);
    DWORD cap = 0;
    if (!tt_peek_copy(&cap, len, sizeof cap)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (cap < l) {
        if (!tt_poke_copy(len, &l, sizeof l)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!sid) {
        if (!tt_poke_copy(len, &l, sizeof l)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }   /* Win11 26100: writes required size even when pSid == NULL */
    if (!tt_mem_writable(sid, l) || !tt_poke_copy(sid, b.b, l) || !tt_poke_copy(len, &l, sizeof l)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}
char *tt_sec::sid_string(const void *s)
{
    char buf[256];
    if (tt_sid_format_a(s, buf, sizeof buf) < 0) return nullptr;
    return strdup(buf);
}
static WINAPI BOOL tt_ConvertSidToStringSidW(const void *s, WCHAR **out)
{
    if (!s || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    sid_buf sb;
    if (!sid_copy(sb, s)) { tt_set_last_error(ERROR_INVALID_SID); return FALSE; }
    if (!tt_mem_writable(out, sizeof *out)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    char *a = sid_string(sb.b);
    if (!a) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    size_t n = strlen(a);
    WCHAR *w = (WCHAR *)tt_local_alloc((n + 1) * 2, false);
    if (!w) { free(a); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (size_t i = 0; i <= n; i++) w[i] = (WCHAR)a[i];
    free(a);
    if (!tt_poke_copy(out, &w, sizeof w)) { tt_heap_free(w); tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    tt_set_last_error(0);   /* the SDDL converters report ERROR_SUCCESS too */
    return TRUE;
}
static WINAPI BOOL tt_ConvertSidToStringSidA(const void *s, char **out)
{
    if (!s || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    sid_buf sb;
    if (!sid_copy(sb, s)) { tt_set_last_error(ERROR_INVALID_SID); return FALSE; }
    if (!tt_mem_writable(out, sizeof *out)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    char *a = sid_string(sb.b);
    if (!a) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    size_t n = strlen(a);
    char *r = (char *)tt_local_alloc(n + 1, false);
    if (!r) { free(a); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    memcpy(r, a, n + 1); free(a);
    if (!tt_poke_copy(out, &r, sizeof r)) { tt_heap_free(r); tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}

TT_EXPORTS("advapi32", security_security, TT_X(ImpersonateAnonymousToken), TT_X(ImpersonateNamedPipeClient), TT_X(OpenProcessToken),
    TT_X(OpenThreadToken), TT_X(DuplicateTokenEx), TT_X(DuplicateToken), TT_X(ImpersonateSelf), TT_X(RevertToSelf), TT_X(SetThreadToken),
    TT_X(ImpersonateLoggedOnUser), TT_X(GetTokenInformation), TT_X(SetTokenInformation), TT_X(CheckTokenMembership),
    TT_X(LookupPrivilegeValueW), TT_X(LookupPrivilegeValueA), TT_X(LookupPrivilegeNameA), TT_X(LookupPrivilegeNameW), TT_X(AdjustTokenPrivileges), TT_X(PrivilegeCheck),
    TT_X(AllocateAndInitializeSid), TT_X(FreeSid), TT_X(InitializeSid), TT_X(GetSidLengthRequired), TT_X(GetLengthSid), TT_X(IsValidSid),
    TT_X(EqualSid), TT_X(EqualPrefixSid), TT_X(CopySid), TT_X(GetSidSubAuthority), TT_X(GetSidSubAuthorityCount), TT_X(GetSidIdentifierAuthority),
    TT_X(IsWellKnownSid), TT_X(CreateWellKnownSid), TT_X(ConvertSidToStringSidW), TT_X(ConvertSidToStringSidA))
/* kernelbase (and api-ms-win-security-base-l1-2-0) only: GetProcAddress on kernel32 and advapi32 fails (loader.cpp) */
TT_EXPORTS("kernelbase", security_kb, TT_X(CheckTokenMembershipEx))

/* ------------------------------------------------------------------ ntdll token, LUID & UUID syscalls */

bool tt_token_pseudo_ref(HANDLE h, void **tok_out, DWORD *err)
{
    DWORD e = 0;
    token *t = token_of_sysv(h, 0, &e);
    if (err) *err = e;
    if (!t) return false;
    *tok_out = t;
    return true;
}

static NTSTATUS_S sec_token_err_to_nt(HANDLE h, DWORD err)
{
    if (err == ERROR_ACCESS_DENIED) return (NTSTATUS_S)0xC0000022;
    if (err == ERROR_NO_TOKEN) return (NTSTATUS_S)0xC000007C;
    LONG_PTR v = (LONG_PTR)h;
    if (v == -1 || v == -2) return (NTSTATUS_S)0xC0000024;
    if (v > 0) {
        tt::Ref any = tt::handle(h, 0);
        if (any && (any->type != TT_OBJ_CUSTOM || any->u.custom.kind != 'K'))
            return (NTSTATUS_S)0xC0000024;
    }
    return (NTSTATUS_S)0xC0000008;
}

static WINAPI NTSTATUS_S tt_NtCompareTokens(HANDLE h1, HANDLE h2, BOOLEAN *equal)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(equal, sizeof(BOOLEAN), &pst)) return (NTSTATUS_S)pst;
    DWORD err1 = 0, err2 = 0;
    token *t1 = token_of(h1, 0x8 /* TOKEN_QUERY */, &err1);
    if (!t1) return sec_token_err_to_nt(h1, err1);
    struct Unref { token *k; ~Unref() { token_unref(k); } } u1 = { t1 };
    token *t2 = token_of(h2, 0x8 /* TOKEN_QUERY */, &err2);
    if (!t2) return sec_token_err_to_nt(h2, err2);
    Unref u2 = { t2 };
    if (t1 == t2) {
        BOOLEAN eq = 1;
        return tt_poke_copy(equal, &eq, sizeof eq) ? 0 : (NTSTATUS_S)0xC0000005;
    }
    bool same = false;
    {
        token *lo = t1 < t2 ? t1 : t2;
        token *hi = t1 < t2 ? t2 : t1;
        tt::SysvScopedLock l1(lo->lock), l2(hi->lock);
        same = ((t1->kind & IMP_ANONYMOUS) == (t2->kind & IMP_ANONYMOUS)) &&
               (t1->acct == t2->acct) &&
               ((t1->deny_only & 0x80000000u) == (t2->deny_only & 0x80000000u)) &&
               (t1->elevated == t2->elevated) &&
               (token_effective_il_locked(t1) == token_effective_il_locked(t2)) &&
               (t1->other_session == t2->other_session) &&
               (t1->nprivs == t2->nprivs) &&
               ((t1->nrestrict != 0) == (t2->nrestrict != 0)) &&
               (t1->appcontainer == t2->appcontainer) &&
               (!t1->appcontainer || sid_eq(t1->pkg_sid.b, t2->pkg_sid.b)) &&
               (t1->caps.size() == t2->caps.size());
        if (same && t1->appcontainer && !t1->caps.empty()) {
            auto has_cap = [](const std::vector<group_def> &v, const BYTE *s) {
                for (const group_def &c : v) if (sid_eq(c.sid.b, s)) return true;
                return false;
            };
            for (const group_def &c : t1->caps) if (!has_cap(t2->caps, c.sid.b)) { same = false; break; }
            for (const group_def &c : t2->caps) if (same && !has_cap(t1->caps, c.sid.b)) { same = false; break; }
        }
        if (same) {
            group_def g1[MAX_GROUPS], g2[MAX_GROUPS];
            int n1 = token_groups(t1, g1), n2 = token_groups(t2, g2);
            if (n1 != n2) same = false;
            for (int i = 0; same && i < n1; i++) {
                if (!sid_eq(g1[i].sid.b, g2[i].sid.b) ||
                    ((g1[i].attrs & 0x34u) != (g2[i].attrs & 0x34u)))
                    same = false;
            }
        }
        if (same && t1->nrestrict > 0) {
            auto has_sid = [](const std::vector<sid_buf> &v, const BYTE *s) {
                for (const sid_buf &b : v) if (sid_eq(b.b, s)) return true;
                return false;
            };
            for (const sid_buf &s : t1->restrict_sids) if (!has_sid(t2->restrict_sids, s.b)) { same = false; break; }
            for (const sid_buf &s : t2->restrict_sids) if (same && !has_sid(t1->restrict_sids, s.b)) { same = false; break; }
        }
        if (same) {
            for (int i = 0; i < t1->nprivs; i++) {
                int j = priv_index(t2, t1->p[i].luid);
                if (j < 0 || ((t1->p[i].attrs & 2u) != (t2->p[j].attrs & 2u))) { same = false; break; }
            }
        }
    }
    BOOLEAN eq = same ? 1 : 0;
    return tt_poke_copy(equal, &eq, sizeof eq) ? 0 : (NTSTATUS_S)0xC0000005;
}

static WINAPI TT_NOSP NTSTATUS_S tt_NtAllocateLocallyUniqueId(LUID_ *luid)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(luid, sizeof(LUID_), &pst)) return (NTSTATUS_S)pst;
    uint64_t v = next_luid64();
    LUID_ out = { (DWORD)(v & 0xFFFFFFFFu), (LONG)(v >> 32) };
    return tt_poke_copy(luid, &out, sizeof out) ? 0 : (NTSTATUS_S)0xC0000005;
}

/* NtAllocateUuids' node id: random per process, or the one LocalSystem set with NtSetUuidSeed
 * (ntdll_sysadmin_syscalls.cpp) */
static pthread_mutex_t uuid_lock = PTHREAD_MUTEX_INITIALIZER;
static bool uuid_seed_given = false;
static BYTE uuid_given_seed[6] = {};
void tt_uuid_set_seed(const BYTE seed[6])
{
    tt::SysvScopedLock l(uuid_lock);
    memcpy(uuid_given_seed, seed, sizeof uuid_given_seed);
    uuid_seed_given = true;
}

static WINAPI NTSTATUS_S tt_NtAllocateUuids(uint64_t *time_out, ULONG *range_out, ULONG *seq_out, BYTE *seed_out)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(time_out, sizeof(uint64_t), &pst) ||
        !tt_probe_write_range(range_out, sizeof(ULONG), &pst) ||
        !tt_probe_write_range(seq_out, sizeof(ULONG), &pst) ||
        !tt_probe_write_range(seed_out, 6, &pst))
        return (NTSTATUS_S)pst;
    static bool uuid_inited = false;
    static uint64_t uuid_last_end = 0;
    static ULONG uuid_seq = 0;
    static BYTE uuid_seed[6] = {};
    constexpr ULONG kUuidRange = 10000;
    uint64_t t = 0;
    ULONG seq = 0;
    BYTE seed[6] = {};
    {
        tt::SysvScopedLock l(uuid_lock);
        if (!uuid_inited) {
            BYTE rnd[8] = {};
            if (!tt_getrandom_full(rnd, sizeof rnd, 0)) {
                struct timespec rts = {};
                clock_gettime(CLOCK_MONOTONIC, &rts);
                uint64_t mix = ((uint64_t)rts.tv_sec << 32) ^ (uint64_t)rts.tv_nsec ^ ((uint64_t)getpid() * 0x9E3779B97F4A7C15ull);
                memcpy(rnd, &mix, sizeof rnd);
            }
            memcpy(uuid_seed, rnd, 6);
            uuid_seed[0] |= 0x01;   /* RFC 4122 multicast bit for randomly generated node ID */
            uuid_seq = (((ULONG)rnd[6] << 8) | (ULONG)rnd[7]) & 0x3FFFu;
            uuid_inited = true;
        }
        uint64_t now = tt_now_ft100();
        if (uuid_last_end && now < uuid_last_end) {
            if (now + 10000000ull < uuid_last_end)
                uuid_seq = (uuid_seq + 1u) & 0x3FFFu;
            t = uuid_last_end;
        } else {
            t = now;
        }
        uuid_last_end = t + kUuidRange;
        seq = uuid_seq;
        memcpy(seed, uuid_seed_given ? uuid_given_seed : uuid_seed, 6);
    }
    ULONG range = kUuidRange;
    if (!tt_poke_copy(time_out, &t, sizeof t) ||
        !tt_poke_copy(range_out, &range, sizeof range) ||
        !tt_poke_copy(seq_out, &seq, sizeof seq) ||
        !tt_poke_copy(seed_out, seed, 6))
        return (NTSTATUS_S)0xC0000005;
    return 0;
}

static NTSTATUS_S probe_token_groups(const void *tg, tt::TryBuf &out)
{
    if (!tg) return 0;
    struct sid_attr_ { void *sid; DWORD attrs; };
    struct tok_groups_ { DWORD count; sid_attr_ groups[1]; };
    static_assert(sizeof(sid_attr_) == 2 * sizeof(void *), "SID_AND_ATTRIBUTES ABI size");
    static_assert(offsetof(tok_groups_, groups) == sizeof(void *), "TOKEN_GROUPS ABI offset");
    NTSTATUS pst = 0;
    DWORD count = 0;
    if (!tt_probe_read_val((const DWORD *)tg, &count, &pst)) return (NTSTATUS_S)pst;
    if (!count) return 0;
    size_t arr_mul = 0, arr_bytes = 0;
    if (__builtin_mul_overflow((size_t)count, sizeof(sid_attr_), &arr_mul) ||
        __builtin_add_overflow(offsetof(tok_groups_, groups), arr_mul, &arr_bytes))
        return (NTSTATUS_S)0xC0000005;   /* STATUS_ACCESS_VIOLATION */
    if (!tt_probe_read_range(tg, arr_bytes, &pst)) return (NTSTATUS_S)pst;
    for (DWORD i = 0; i < count; i++) {
        sid_attr_ sa = {};
        if (!tt_peek_copy(&sa, (const BYTE *)tg + offsetof(tok_groups_, groups) + (size_t)i * sizeof(sid_attr_), sizeof sa))
            return (NTSTATUS_S)0xC0000005;
        sid_buf b;
        if (!sid_copy(b, sa.sid, &pst)) return pst ? (NTSTATUS_S)pst : (NTSTATUS_S)0xC0000078;   /* STATUS_INVALID_SID */
        if (!out.append(&b, sizeof b)) return (NTSTATUS_S)0xC000009A;   /* STATUS_INSUFFICIENT_RESOURCES */
    }
    return 0;
}

static WINAPI NTSTATUS_S tt_NtFilterToken(HANDLE existing, ULONG flags, const void *sids_disable,
                                          const void *privs_delete, const void *sids_restrict, HANDLE *out)
{
    if (flags & ~0xFu) return (NTSTATUS_S)0xC000000D;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return (NTSTATUS_S)pst;
    tt::TryBuf dis_buf, res_buf;
    if (NTSTATUS_S st = probe_token_groups(sids_disable, dis_buf)) return st;
    if (NTSTATUS_S st = probe_token_groups(sids_restrict, res_buf)) return st;
    const sid_buf *dis_sids = (const sid_buf *)dis_buf.data();
    const size_t dis_n = dis_buf.size() / sizeof(sid_buf);
    const sid_buf *res_sids = (const sid_buf *)res_buf.data();
    const size_t res_n = res_buf.size() / sizeof(sid_buf);
    if (res_n > (size_t)INT_MAX) return (NTSTATUS_S)0xC000009A;
    tt::TryBuf del_buf;
    if (privs_delete) {
        DWORD pcount = 0;
        if (!tt_probe_read_val((const DWORD *)privs_delete, &pcount, &pst)) return (NTSTATUS_S)pst;
        if (pcount) {
            size_t pmul = 0, pbytes = 0;
            if (__builtin_mul_overflow((size_t)pcount, 12u, &pmul) ||
                __builtin_add_overflow(4u, pmul, &pbytes))
                return (NTSTATUS_S)0xC0000005;   /* STATUS_ACCESS_VIOLATION */
            if (!tt_probe_read_range(privs_delete, pbytes, &pst)) return (NTSTATUS_S)pst;
            for (DWORD i = 0; i < pcount; i++) {
                DWORD e[3];
                if (!tt_peek_copy(e, (const BYTE *)privs_delete + 4u + (size_t)i * 12u, 12))
                    return (NTSTATUS_S)0xC0000005;
                if (!e[1] && !del_buf.append(&e[0], sizeof(DWORD))) return (NTSTATUS_S)0xC000009A;
            }
        }
    }
    const DWORD *del_luids = (const DWORD *)del_buf.data();
    const size_t del_n = del_buf.size() / sizeof(DWORD);
    DWORD err = 0, have = 0;
    token *src = token_of(existing, 0x2 /* TOKEN_DUPLICATE */, &err, &have);
    if (!src) return sec_token_err_to_nt(existing, err);
    struct Unref { token *k; ~Unref() { token_unref(k); } } u_src = { src };
    token *n = token_copy(src, src->kind);
    if (!n) return (NTSTATUS_S)0xC000009A;
    Unref u_new = { n };
    const bool was_plain = !n->filtered || n->lua;
    if ((flags & ~2u /* SANDBOX_INERT: sweep434 */) || dis_n || del_n || res_n) n->filtered = true;   /* (sweep168: restricted.no_SID) */
    if (!token_restrict_slice(n, flags, res_sids, res_n)) return (NTSTATUS_S)0xC000000D;
    auto drop_priv = [&](DWORD luid) {
        int k = priv_index(n, luid);
        if (k >= 0) {
            memmove(&n->p[k], &n->p[k + 1], sizeof n->p[0] * (size_t)(n->nprivs - k - 1));
            n->nprivs--;
        }
    };
    const bool other_res = (flags & (1u | 8u)) || dis_n || del_n || res_n;
    if (other_res) n->lua = false;
    if (flags & 4u /* LUA_TOKEN */) token_apply_lua(n, !other_res && was_plain);
    for (size_t i = 0; i < dis_n; i++) token_deny_sid(n, dis_sids[i].b);
    if (flags & 1u /* DISABLE_MAX_PRIVILEGE */) {
        for (int k = n->nprivs; k-- > 0; )
            if (n->p[k].luid != 23 /* SeChangeNotifyPrivilege */) drop_priv(n->p[k].luid);
    } else {
        for (size_t i = 0; i < del_n; i++) drop_priv(del_luids[i]);
    }
    DWORD out_acc = (have & 0x00FFFFFFu) ? have : 0xF01FFu;
    tt::Ref hold;
    HANDLE h_out = token_handle(n, out_acc, &hold);
    if (!h_out) return (NTSTATUS_S)0xC000009A;
    if (!tt_poke_copy(out, &h_out, sizeof h_out)) {
        tt_handle_close_if(h_out, hold.get());
        return (NTSTATUS_S)0xC0000005;
    }
    return 0;
}

NTSTATUS_S tt_sec::nt_filter_token_impl(HANDLE existing, ULONG flags, const void *sids_disable,
                                        const void *privs_delete, const void *sids_restrict, HANDLE *out)
{
    return tt_NtFilterToken(existing, flags, sids_disable, privs_delete, sids_restrict, out);
}

/* RtlAddProcessTrustLabelAce: validates type (SYSTEM_PROCESS_TRUST_LABEL_ACE_TYPE = 0x14),
 * access mask (SYSTEM_PROCESS_TRUST_LABEL_VALID_MASK = 0x00FFFFFF), SID, ACL revision/integrity
 * and remaining capacity, then appends a SYSTEM_PROCESS_TRUST_LABEL_ACE. */
static WINAPI NTSTATUS_S tt_RtlAddProcessTrustLabelAce(ACL_ *acl, DWORD rev, DWORD flags, void *sid, DWORD type, DWORD mask)
{
    if (type != 0x14u /* SYSTEM_PROCESS_TRUST_LABEL_ACE_TYPE */) return (NTSTATUS_S)0xC000000D;
    if (mask & ~0x00FFFFFFu /* SYSTEM_PROCESS_TRUST_LABEL_VALID_MASK */) return (NTSTATUS_S)0xC000000D;
    NTSTATUS pst = 0;
    if (!sid) return (NTSTATUS_S)0xC0000078; /* STATUS_INVALID_SID */
    if (!tt_probe_read_range(sid, 8, &pst)) return (NTSTATUS_S)pst;
    BYTE sid_hdr[8];
    if (!tt_peek_copy(sid_hdr, sid, 8)) return (NTSTATUS_S)0xC0000005;
    if (sid_hdr[0] != 1 || sid_hdr[1] > 15) return (NTSTATUS_S)0xC0000078; /* STATUS_INVALID_SID */
    DWORD slen = 8u + (DWORD)sid_hdr[1] * 4u;
    if (!tt_probe_read_range(sid, slen, &pst)) return (NTSTATUS_S)pst;
    BYTE sid_local[68];
    if (!tt_peek_copy(sid_local, sid, slen)) return (NTSTATUS_S)0xC0000005;
    if (sid_local[0] != 1 || sid_local[1] != sid_hdr[1]) return (NTSTATUS_S)0xC0000078; /* STATUS_INVALID_SID */
    if (!acl) return (NTSTATUS_S)0xC0000077; /* STATUS_INVALID_ACL */
    if (!tt_probe_write_range(acl, sizeof(ACL_), &pst)) return (NTSTATUS_S)pst;
    ACL_ hdr = {};
    if (!tt_peek_copy(&hdr, acl, sizeof hdr)) return (NTSTATUS_S)0xC0000005;
    if (hdr.AclRevision < 2 || hdr.AclRevision > 4 || rev < 2 || rev > 4)
        return (NTSTATUS_S)0xC0000059; /* STATUS_REVISION_MISMATCH */
    if (hdr.AclSize < sizeof(ACL_)) return (NTSTATUS_S)0xC0000077; /* STATUS_INVALID_ACL */
    if (!tt_probe_write_range(acl, hdr.AclSize, &pst)) return (NTSTATUS_S)pst;
    BYTE *base = (BYTE *)acl, *e = base + sizeof(ACL_), *lim = base + hdr.AclSize;
    for (WORD i = 0; i < hdr.AceCount; i++) {
        if ((size_t)(lim - e) < 4u) return (NTSTATUS_S)0xC0000077;
        WORD sz = 0;
        if (!tt_peek_copy(&sz, e + 2, sizeof sz)) return (NTSTATUS_S)0xC0000005;
        if (sz < 4u || (size_t)(lim - e) < sz) return (NTSTATUS_S)0xC0000077;
        e += sz;
    }
    if (hdr.AceCount == 0xFFFFu) return (NTSTATUS_S)0xC0000099; /* STATUS_ALLOTTED_SPACE_EXCEEDED */
    DWORD ace_len = 8u + slen;
    size_t used = (size_t)(e - base);
    if (ace_len > (size_t)hdr.AclSize - used) return (NTSTATUS_S)0xC0000099; /* STATUS_ALLOTTED_SPACE_EXCEEDED */
    BYTE ace[76];
    ace[0] = (BYTE)type;
    ace[1] = (BYTE)flags;
    WORD wl = (WORD)ace_len;
    memcpy(ace + 2, &wl, 2);
    memcpy(ace + 4, &mask, 4);
    memcpy(ace + 8, sid_local, slen);
    if (rev > hdr.AclRevision) hdr.AclRevision = (BYTE)rev;
    hdr.AceCount = (WORD)(hdr.AceCount + 1);
    if (!tt_poke_copy(e, ace, ace_len) || !tt_poke_copy(acl, &hdr, sizeof hdr))
        return (NTSTATUS_S)0xC0000005;
    return 0;
}

TT_EXPORTS("ntdll", security_nt_extra,
    TT_X(NtCompareTokens), { "ZwCompareTokens", (void *)tt_NtCompareTokens },
    TT_X(NtAllocateLocallyUniqueId), { "ZwAllocateLocallyUniqueId", (void *)tt_NtAllocateLocallyUniqueId },
    TT_X(NtAllocateUuids), { "ZwAllocateUuids", (void *)tt_NtAllocateUuids },
    TT_X(NtFilterToken), { "ZwFilterToken", (void *)tt_NtFilterToken },
    TT_X(RtlAddProcessTrustLabelAce))
