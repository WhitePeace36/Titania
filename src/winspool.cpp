/*
 * winspool.drv: printers, DEVMODE, forms, device capabilities and print jobs.
 *
 *   - Printers: "Microsoft Print to PDF" (always there, as on Windows 10+: port PORTPROMPT:, writes a
 *     PDF file, asking for its name with the save dialog unless DOCINFO names it) and the host's CUPS
 *     queues (libcups.so.2 loaded with dlopen; without it, or with TITANIA_PRINT_CUPS=0, only the PDF
 *     printer). The default printer: HKCU\...\Windows NT\CurrentVersion\Windows "Device" (written by
 *     SetDefaultPrinter) when it names a printer that exists, else CUPS' default, else the PDF printer.
 *   - Jobs: GDI pages (gdi.cpp's printer DCs) become a PDF with one Flate-compressed image per page,
 *     at the printer's resolution; raw jobs (StartDocPrinter/WritePrinter, AddJob/ScheduleJob) are
 *     the program's bytes. Either goes to a file (the PDF printer, DOCINFO lpszOutput, "print to
 *     file") or, for a CUPS queue, is spooled to a temporary file and handed to cupsPrintFile at the
 *     end (raw jobs with "raw"); copies, collation, duplex and the paper go along as options.
 *   - Handles from OpenPrinter are heap objects checked against a live set (a stale or made-up
 *     handle fails with ERROR_INVALID_HANDLE).
 * Not modelled: the spooler's job queue (EnumJobs/SetJob), printer drivers and ports beyond what
 * the GetPrinter levels report, AddPrinter/forms changes, and the XPS print APIs.
 */
#include "print_internal.h"
#include "util/acp_cut.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/filetime.h"
#include "util/host_clock.h"
#include "util/random.h"
#include "util/str_conv.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include "util/poll_eintr.h"
#include "util/unwind_lock.h"
#include "fingerprint.h"
#include "nls.h"
#include "ui.h"
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <new>
#include <atomic>
#include <set>
#include <unordered_set>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <wctype.h>
#include <zlib.h>

#define TT_NOSP __attribute__((no_stack_protector))

#define ERROR_FILE_NOT_FOUND_ 2
#define ERROR_ACCESS_DENIED_ 5
#define ERROR_NOT_ENOUGH_MEMORY_ 8
#define ERROR_WRITE_FAULT_ 29
#define ERROR_NOT_SUPPORTED_ 50
#define ERROR_INVALID_LEVEL_ 124
#define ERROR_CANCELLED_ 1223
#define ERROR_INVALID_FLAGS_ 1004
#define ERROR_INVALID_PRINTER_NAME_ 1801
#define ERROR_INVALID_DATATYPE_ 1804
#define ERROR_INVALID_ENVIRONMENT_ 1805
#define ERROR_INVALID_FORM_NAME_ 1902
#define ERROR_SPL_NO_STARTDOC_ 3003
#define ERROR_INVALID_PRINTER_STATE_ 1906
#define RPC_X_NULL_REF_POINTER_ 1780
#define ERROR_INVALID_USER_BUFFER_ 1784
#define ERROR_PRINT_CANCELLED_ 63

static const char16_t PDF_NAME[] = u"Microsoft Print to PDF";

/* ================================================================== helpers */

static tt_wstr wstr_of(const char16_t *s) { return tt_wstr((const WCHAR *)s); }
static tt_wstr from_u8(const char *s) { std::u16string w = tt_utf8_to_u16(s); return tt_wstr(reinterpret_cast<const WCHAR *>(w.data()), w.size()); }
static std::string to_u8(const tt_wstr &s) { return tt_u16_to_utf8(s.data(), s.size()); }
static tt_wstr from_acp(const char *s) { std::u16string w = tt_acp_to_u16(s); return tt_wstr(reinterpret_cast<const WCHAR *>(w.data()), w.size()); }
static std::string to_acp(const tt_wstr &s) { return tt_u16_to_acp(s.data(), s.size()); }
static bool same_name(const tt_wstr &a, const WCHAR *b)
{
    size_t i = 0;
    for (; i < a.size() && b[i]; i++) if (tt_downcase16_hot(a[i]) != tt_downcase16_hot(b[i])) return false;
    return i == a.size() && !b[i];
}
static size_t wlen(const WCHAR *s) { size_t n = 0; while (s[n]) n++; return n; }

/* ================================================================== forms */

static const tt_form forms[] = {
    { 1, u"Letter", 215900, 279400 }, { 3, u"Tabloid", 279400, 431800 }, { 5, u"Legal", 215900, 355600 },
    { 6, u"Statement", 139700, 215900 }, { 7, u"Executive", 184150, 266700 }, { 8, u"A3", 297000, 420000 },
    { 9, u"A4", 210000, 297000 }, { 11, u"A5", 148000, 210000 }, { 12, u"B4 (JIS)", 257000, 364000 },
    { 13, u"B5 (JIS)", 182000, 257000 }, { 20, u"Envelope #10", 104775, 241300 }, { 27, u"Envelope DL", 110000, 220000 },
    { 28, u"Envelope C5", 162000, 229000 }, { 70, u"A6", 105000, 148000 },
};
/* the CUPS (PWG) media names of the forms above, in the same order */
static const char *const pwg_media[] = {
    "na_letter_8.5x11in", "na_ledger_11x17in", "na_legal_8.5x14in", "na_invoice_5.5x8.5in", "na_executive_7.25x10.5in",
    "iso_a3_297x420mm", "iso_a4_210x297mm", "iso_a5_148x210mm", "jis_b4_257x364mm", "jis_b5_182x257mm",
    "na_number-10_4.125x9.5in", "iso_dl_110x220mm", "iso_c5_162x229mm", "iso_a6_105x148mm",
};
static_assert(sizeof(forms) / sizeof(forms[0]) == sizeof(pwg_media) / sizeof(pwg_media[0]), "media table");
const tt_form *tt_forms(int *n) { *n = (int)(sizeof(forms) / sizeof(forms[0])); return forms; }
const tt_form *tt_form_by_id(int id) { for (const tt_form &f : forms) if (f.id == id) return &f; return nullptr; }
static const tt_form *form_by_name(const WCHAR *name) { for (const tt_form &f : forms) if (same_name(wstr_of(f.name), name)) return &f; return nullptr; }
/* the region's paper (LOCALE_IPAPERSIZE: 1 letter, 9 A4) */
static int locale_paper()
{
    UI("kernel32", GetLocaleInfoW, int (WINAPI *)(DWORD, DWORD, WCHAR *, int));
    WCHAR b[8] = {};
    if (GetLocaleInfoW_ && GetLocaleInfoW_(0x400, 0x100A, b, 8) > 0 && b[0] == '1' && !b[1]) return 1;
    return 9;
}

/* ================================================================== CUPS (optional, dlopen'ed) */

namespace {
struct cups_option_ { char *name, *value; };
struct cups_dest_ { char *name, *instance; int is_default; int num_options; cups_option_ *options; };
struct cups_api {
    int (*GetDests)(cups_dest_ **);
    void (*FreeDests)(int, cups_dest_ *);
    int (*EnumDests)(unsigned, int, int *, unsigned, unsigned, int (*)(void *, unsigned, cups_dest_ *), void *);
    const char *(*GetOption)(const char *, int, cups_option_ *);
    int (*PrintFile)(const char *, const char *, const char *, int, cups_option_ *);
    const char *(*LastErrorString)(void);
    const char *(*Server)(void);
    cups_dest_ *(*GetNamedDest)(void *, const char *, const char *);
    void *(*ConnectDest)(cups_dest_ *, unsigned, int, int *, char *, size_t, int (*)(void *, unsigned, cups_dest_ *), void *);
    void *(*CopyDestInfo)(void *, cups_dest_ *);
    void (*FreeDestInfo)(void *);
    int (*CreateDestJob)(void *, cups_dest_ *, void *, int *, const char *, int, cups_option_ *);
    int (*StartDestDocument)(void *, cups_dest_ *, void *, int, const char *, const char *, int, cups_option_ *, int);
    int (*WriteRequestData)(void *, const char *, size_t);
    int (*FinishDestDocument)(void *, cups_dest_ *, void *);
    void (*HttpClose)(void *);
};
struct cups_queue {
    tt_printer_desc d;
    std::string queue, instance;
    bool color = true, duplex = false;
    int paper = 0, orientation = 1, duplex_def = 1, copies_def = 1;
};

pthread_mutex_t cups_mu = PTHREAD_MUTEX_INITIALIZER;
pthread_once_t cups_once = PTHREAD_ONCE_INIT;
cups_api g_cups_api;
bool g_cups_ready = false;
void cups_init(void)
{
    const char *e = getenv("TITANIA_PRINT_CUPS");
    if (e && *e == '0') return;
    void *h = dlopen("libcups.so.2", RTLD_LAZY | RTLD_LOCAL);
    if (!h) h = dlopen("libcups.so", RTLD_LAZY | RTLD_LOCAL);
    if (!h) return;
    g_cups_api.GetDests = (int (*)(cups_dest_ **))dlsym(h, "cupsGetDests");
    g_cups_api.FreeDests = (void (*)(int, cups_dest_ *))dlsym(h, "cupsFreeDests");
    g_cups_api.EnumDests = (int (*)(unsigned, int, int *, unsigned, unsigned, int (*)(void *, unsigned, cups_dest_ *), void *))dlsym(h, "cupsEnumDests");
    g_cups_api.GetOption = (const char *(*)(const char *, int, cups_option_ *))dlsym(h, "cupsGetOption");
    g_cups_api.PrintFile = (int (*)(const char *, const char *, const char *, int, cups_option_ *))dlsym(h, "cupsPrintFile");
    g_cups_api.LastErrorString = (const char *(*)(void))dlsym(h, "cupsLastErrorString");
    g_cups_api.Server = (const char *(*)(void))dlsym(h, "cupsServer");
    g_cups_api.GetNamedDest = (cups_dest_ *(*)(void *, const char *, const char *))dlsym(h, "cupsGetNamedDest");
    g_cups_api.ConnectDest = (void *(*)(cups_dest_ *, unsigned, int, int *, char *, size_t, int (*)(void *, unsigned, cups_dest_ *), void *))dlsym(h, "cupsConnectDest");
    g_cups_api.CopyDestInfo = (void *(*)(void *, cups_dest_ *))dlsym(h, "cupsCopyDestInfo");
    g_cups_api.FreeDestInfo = (void (*)(void *))dlsym(h, "cupsFreeDestInfo");
    g_cups_api.CreateDestJob = (int (*)(void *, cups_dest_ *, void *, int *, const char *, int, cups_option_ *))dlsym(h, "cupsCreateDestJob");
    g_cups_api.StartDestDocument = (int (*)(void *, cups_dest_ *, void *, int, const char *, const char *, int, cups_option_ *, int))dlsym(h, "cupsStartDestDocument");
    g_cups_api.WriteRequestData = (int (*)(void *, const char *, size_t))dlsym(h, "cupsWriteRequestData");
    g_cups_api.FinishDestDocument = (int (*)(void *, cups_dest_ *, void *))dlsym(h, "cupsFinishDestDocument");
    g_cups_api.HttpClose = (void (*)(void *))dlsym(h, "httpClose");
    if (!g_cups_api.GetDests || !g_cups_api.FreeDests || !g_cups_api.GetOption || !g_cups_api.PrintFile) { dlclose(h); return; }
    g_cups_ready = true;
}
const cups_api *cups()
{
    pthread_once(&cups_once, cups_init);
    return g_cups_ready ? &g_cups_api : nullptr;
}
/* Non-blocking liveness probe for local CUPS UNIX sockets so an unreachable/sandboxed daemon never blocks. */
bool cups_server_reachable(const cups_api *c)
{
    const char *srv = getenv("CUPS_SERVER");
    if ((!srv || !*srv) && c->Server) srv = c->Server();
    if (!srv || !*srv) srv = "/run/cups/cups.sock";
    if (srv[0] != '/') return true;
    size_t len = strlen(srv);
    struct sockaddr_un sa = {};
    if (len >= sizeof(sa.sun_path)) return false;
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, srv, len + 1);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    int rc;
    do { rc = connect(fd, (struct sockaddr *)&sa, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + len + 1)); } while (rc < 0 && errno == EINTR);
    bool ok = (rc == 0 || (rc < 0 && errno == EISCONN));
    if (rc < 0 && (errno == EINPROGRESS || errno == EAGAIN || errno == EALREADY)) {
        if (tt_poll_fd_eintr(fd, POLLOUT, 150) > 0) {
            int err = 0; socklen_t el = sizeof(err);
            ok = getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0;
        }
    }
    close(fd);
    return ok;
}
void push_cups_dest(const cups_api *c, const cups_dest_ &dest, std::vector<cups_queue> &cache)
{
    cups_queue q;
    q.queue = dest.name ? dest.name : "";
    if (q.queue.empty()) return;
    if (dest.instance && *dest.instance) q.instance = dest.instance;
    std::string shown = q.queue;
    if (!q.instance.empty()) { shown += "/"; shown += q.instance; }
    q.d.name = from_u8(shown.c_str());
    auto opt = [&](const char *k) { const char *v = c->GetOption(k, dest.num_options, dest.options); return v ? v : ""; };
    q.d.comment = from_u8(opt("printer-info"));
    q.d.location = from_u8(opt("printer-location"));
    q.d.driver = from_u8(*opt("printer-make-and-model") ? opt("printer-make-and-model") : "CUPS");
    q.d.port = from_u8(("cups:" + shown).c_str());
    int st = atoi(opt("printer-state"));
    DWORD status = st == 5 ? 0x1 /* PRINTER_STATUS_PAUSED */ : st == 4 ? 0x400 /* PRINTER_STATUS_PRINTING */ : 0;
    if (!strcasecmp(opt("printer-is-accepting-jobs"), "false")) status |= 0x80 /* PRINTER_STATUS_OFFLINE */;
    const char *reasons = opt("printer-state-reasons");
    if (*reasons && strcmp(reasons, "none")) {
        if (strstr(reasons, "offline")) status |= 0x80 /* PRINTER_STATUS_OFFLINE */;
        if (strstr(reasons, "media-empty")) status |= 0x10 /* PRINTER_STATUS_PAPER_OUT */;
        if (strstr(reasons, "media-jam")) status |= 0x8 /* PRINTER_STATUS_PAPER_JAM */;
        if (strstr(reasons, "toner-empty") || strstr(reasons, "marker-supply-empty")) status |= 0x40000 /* PRINTER_STATUS_NO_TONER */;
        if (strstr(reasons, "door-open") || strstr(reasons, "cover-open")) status |= 0x400000 /* PRINTER_STATUS_DOOR_OPEN */;
    }
    q.d.status = status;
    q.d.is_default = dest.is_default != 0;
    unsigned long type = strtoul(opt("printer-type"), nullptr, 0);
    if (*opt("printer-type")) { q.color = type & 0x4 /* CUPS_PRINTER_COLOR */; q.duplex = type & 0x8 /* CUPS_PRINTER_DUPLEX */; }
    const char *media = opt("media");
    if (!*media) media = opt("media-default");
    if (!*media) media = opt("PageSize");
    for (size_t f = 0; *media && f < sizeof(forms) / sizeof(forms[0]); f++) {
        std::string short_name = tt_u16_to_utf8(reinterpret_cast<const WCHAR *>(forms[f].name));
        if (!strcasecmp(media, pwg_media[f]) || (!short_name.empty() && !strcasecmp(media, short_name.c_str()))) { q.paper = forms[f].id; break; }
    }
    int orient = atoi(opt("orientation-requested"));
    if (orient == 4 || orient == 5) q.orientation = 2 /* DMORIENT_LANDSCAPE */;
    const char *sides = opt("sides");
    if (!strcasecmp(sides, "two-sided-long-edge")) q.duplex_def = 2;
    else if (!strcasecmp(sides, "two-sided-short-edge")) q.duplex_def = 3;
    int cp = atoi(opt("copies"));
    if (cp >= 1 && cp <= 999) q.copies_def = cp;
    cache.push_back(q);
}
/* the queues, asked again at most every 3 s (network/CUPS IPC runs outside cups_mu) */
std::vector<cups_queue> cups_queues()
{
    static std::vector<cups_queue> *cache_p;   /* under cups_mu; never freed (no exit-time destructor) */
    static uint64_t when;
    const cups_api *c = cups();
    if (!c) return {};
    uint64_t now = tt_monotonic_100ns();
    {
        tt::SysvScopedLock g(cups_mu);
        if (cache_p && now >= when && now - when < 30000000ULL) return *cache_p;
    }
    std::vector<cups_queue> fresh;
    if (cups_server_reachable(c)) {
        if (c->EnumDests) {
            /* Skip 1 s mDNS/Avahi browse by masking out CUPS_PRINTER_DISCOVERED (0x1000000); local/configured queues return in <1 ms. */
            struct EnumCtx { const cups_api *c; std::vector<cups_queue> *cache; } ctx{ c, &fresh };
            c->EnumDests(0, 250, nullptr, 0, 0x1000000u, [](void *ud, unsigned, cups_dest_ *dest) -> int {
                if (dest) { auto *ctx_ = (EnumCtx *)ud; push_cups_dest(ctx_->c, *dest, *ctx_->cache); }
                return 1;
            }, &ctx);
        } else {
            cups_dest_ *d = nullptr;
            int n = c->GetDests(&d);
            for (int i = 0; i < n; i++) push_cups_dest(c, d[i], fresh);
            if (d) c->FreeDests(n, d);
        }
    }
    {
        tt::SysvScopedLock g(cups_mu);
        if (!cache_p) cache_p = new (std::nothrow) std::vector<cups_queue>();
        if (cache_p) { *cache_p = fresh; when = tt_monotonic_100ns(); }
    }
    return fresh;
}
bool cups_queue_of(const WCHAR *name, cups_queue *out)
{
    for (const cups_queue &q : cups_queues()) if (same_name(q.d.name, name)) { if (out) *out = q; return true; }
    return false;
}
}   /* namespace */

/* ================================================================== printers */

static const HANDLE HKCU_ = (HANDLE)(LONG_PTR)(LONG)0x80000001;
static const char16_t WINDOWS_KEY[] = u"Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows";

static tt_printer_desc pdf_printer()
{
    tt_printer_desc d;
    d.name = wstr_of(PDF_NAME); d.port = wstr_of(u"PORTPROMPT:"); d.driver = wstr_of(u"Microsoft Print To PDF");
    d.pdf = true;
    return d;
}
/* the printer SetDefaultPrinter chose ("name,winspool,port"), empty if none */
static tt_wstr registry_default()
{
    UI("advapi32", RegGetValueW, LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *));
    if (!RegGetValueW_) return tt_wstr();
    WCHAR v[300]; DWORD n = sizeof(v);
    LONG st = RegGetValueW_(HKCU_, (const WCHAR *)WINDOWS_KEY, (const WCHAR *)u"Device", 0x2 /* RRF_RT_REG_SZ */, nullptr, v, &n);
    tt_wstr s;
    if (!st) {
        s = v;
    } else if (st == 234 /* ERROR_MORE_DATA */ && n) {
        std::vector<WCHAR> big;
        for (int attempt = 0; attempt < 4; attempt++) {
            size_t need = (size_t)n / sizeof(WCHAR) + 2;
            if (need > UINT32_MAX / sizeof(WCHAR) || !tt::try_vec_grow(big, need)) return tt_wstr();
            big.assign(need, 0);
            DWORD cap = (DWORD)(need * sizeof(WCHAR));
            st = RegGetValueW_(HKCU_, (const WCHAR *)WINDOWS_KEY, (const WCHAR *)u"Device", 0x2, nullptr, big.data(), &cap);
            if (!st) { s = big.data(); break; }
            if (st != 234 || !cap) return tt_wstr();
            n = cap;
        }
        if (st) return tt_wstr();
    } else {
        return tt_wstr();
    }
    size_t c = s.find(',');
    return c == tt_wstr::npos ? s : s.substr(0, c);
}
std::vector<tt_printer_desc> tt_printers(void)
{
    std::vector<tt_printer_desc> out;
    if (!tt_ext_is_printer_deleted((const WCHAR *)PDF_NAME)) out.push_back(pdf_printer());
    for (const cups_queue &q : cups_queues()) {
        if (tt_ext_is_printer_deleted(q.d.name.c_str())) continue;
        bool dup = false;
        for (const auto &e : out) if (same_name(e.name, q.d.name.c_str())) { dup = true; break; }
        if (!dup) out.push_back(q.d);
    }
    for (const tt_printer_desc &dyn : tt_ext_dynamic_printers()) {
        bool dup = false;
        for (const auto &e : out) if (same_name(e.name, dyn.name.c_str())) { dup = true; break; }
        if (!dup) out.push_back(dyn);
    }
    for (auto &d : out) tt_ext_apply_printer_overrides(d);
    tt_wstr def = registry_default();
    int pick = -1;
    for (size_t i = 0; i < out.size() && pick < 0; i++) if (!def.empty() && same_name(out[i].name, def.c_str())) pick = (int)i;
    for (size_t i = 0; i < out.size() && pick < 0; i++) if (out[i].is_default) pick = (int)i;
    if (pick < 0 && !out.empty()) pick = 0;
    for (size_t i = 0; i < out.size(); i++) {
        out[i].is_default = (int)i == pick;
        DWORD base_attr = out[i].attributes ? (out[i].attributes & ~(DWORD)0x4) : (0x40 /* LOCAL */ | 0x200 /* DO_COMPLETE_FIRST */);
        out[i].attributes = base_attr | (out[i].is_default ? 0x4 /* DEFAULT */ : 0);
    }
    return out;
}
bool tt_printer_find(const WCHAR *name, tt_printer_desc *out)
{
    if (name && *name)
        for (const tt_printer_desc &d : tt_printers()) if (same_name(d.name, name)) { if (out) *out = d; return true; }
    tt_set_last_error(ERROR_INVALID_PRINTER_NAME_);
    return false;
}
static std::atomic<bool> winini_device_seeded { false };
static void seed_winini_default_once(const tt_printer_desc &d)
{
    if (winini_device_seeded.exchange(true, std::memory_order_acq_rel)) return;
    DWORD saved = tt_get_last_error();
    UI("kernel32", GetProfileStringW, DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, WCHAR *, DWORD));
    UI("kernel32", WriteProfileStringW, BOOL (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *));
    WCHAR cur[16] = {};
    if (GetProfileStringW_ && WriteProfileStringW_ &&
        GetProfileStringW_((const WCHAR *)u"windows", (const WCHAR *)u"device", (const WCHAR *)u"", cur, 16) == 0) {
        tt_wstr v = d.name + wstr_of(u",winspool,") + d.port;
        WriteProfileStringW_((const WCHAR *)u"windows", (const WCHAR *)u"device", v.c_str());
    }
    tt_set_last_error(saved);
}
tt_wstr tt_printer_default(void)
{
    for (const tt_printer_desc &d : tt_printers()) if (d.is_default) { seed_winini_default_once(d); return d.name; }
    tt_printer_desc pdf = pdf_printer();
    seed_winini_default_once(pdf);
    return wstr_of(PDF_NAME);
}

/* ================================================================== DEVMODE */

enum : DWORD {
    DM_ORIENTATION = 0x1, DM_PAPERSIZE = 0x2, DM_PAPERLENGTH = 0x4, DM_PAPERWIDTH = 0x8, DM_SCALE = 0x10, DM_COPIES = 0x100,
    DM_DEFAULTSOURCE = 0x200, DM_PRINTQUALITY = 0x400, DM_COLOR = 0x800, DM_DUPLEX = 0x1000, DM_YRESOLUTION = 0x2000,
    DM_TTOPTION = 0x4000, DM_COLLATE = 0x8000, DM_FORMNAME = 0x10000,
};
static const DWORD DM_SUPPORTED = DM_ORIENTATION | DM_PAPERSIZE | DM_PAPERLENGTH | DM_PAPERWIDTH | DM_SCALE | DM_COPIES | DM_DEFAULTSOURCE |
                                  DM_PRINTQUALITY | DM_COLOR | DM_DUPLEX | DM_YRESOLUTION | DM_TTOPTION | DM_COLLATE | DM_FORMNAME;

static void copy_w(WCHAR *dst, const tt_wstr &s, size_t n) { size_t k = s.size() < n - 1 ? s.size() : n - 1; memcpy(dst, s.c_str(), k * 2); memset(dst + k, 0, (n - k) * 2); }
static tt_wstr fixed_w(const WCHAR *s, size_t n) { size_t k = 0; while (k < n && s[k]) k++; return tt_wstr(s, k); }

void tt_devmode_w_to_a(const tt_devmodew *w, tt_devmodea *a)
{
    memset(a, 0, sizeof(*a));
    tt_wstr dn = fixed_w(w->dmDeviceName, 32), fn = fixed_w(w->dmFormName, 32);
    tt_utf16_to_acp_cut(dn.data(), dn.size(), a->dmDeviceName, sizeof a->dmDeviceName);
    tt_utf16_to_acp_cut(fn.data(), fn.size(), a->dmFormName, sizeof a->dmFormName);
    memcpy(&a->dmSpecVersion, &w->dmSpecVersion, offsetof(tt_devmodew, dmFormName) - offsetof(tt_devmodew, dmSpecVersion));
    memcpy(&a->dmLogPixels, &w->dmLogPixels, sizeof(tt_devmodew) - offsetof(tt_devmodew, dmLogPixels));
    a->dmSize = sizeof(tt_devmodea);
    a->dmDriverExtra = 0;
}
void tt_devmode_a_to_w(const tt_devmodea *a, tt_devmodew *w)
{
    memset(w, 0, sizeof(*w));
    size_t n = a->dmSize < sizeof(*a) ? a->dmSize : sizeof(*a);
    tt_devmodea c = {}; memcpy(&c, a, n);
    std::string dn(c.dmDeviceName, strnlen(c.dmDeviceName, 32)), fn(c.dmFormName, strnlen(c.dmFormName, 32));
    copy_w(w->dmDeviceName, from_acp(dn.c_str()), 32); copy_w(w->dmFormName, from_acp(fn.c_str()), 32);
    memcpy(&w->dmSpecVersion, &c.dmSpecVersion, offsetof(tt_devmodea, dmFormName) - offsetof(tt_devmodea, dmSpecVersion));
    memcpy(&w->dmLogPixels, &c.dmLogPixels, sizeof(tt_devmodea) - offsetof(tt_devmodea, dmLogPixels));
    /* fields beyond an older DEVMODE's size are not set */
    if (n < offsetof(tt_devmodea, dmFormName) + 32) w->dmFields &= ~DM_FORMNAME;
    w->dmSize = (WORD)(n + 64 > sizeof(*w) ? sizeof(*w) : n + 64);
    w->dmDriverExtra = 0;
}

static bool safe_read_devmode(const void *in, bool wide, tt_devmodew *w, bool clamp_user = true)
{
    memset(w, 0, sizeof(*w));
    if (!in) return true;
    auto readable = [&](const void *p, size_t len) -> bool {
        if (!len) return true;
        if (!clamp_user) return tt_mem_readable(p, len);
        NTSTATUS pst = 0;
        return tt_probe_read_range(p, len, &pst);
    };
    size_t min_hdr = wide ? (offsetof(tt_devmodew, dmSize) + sizeof(WORD)) : (offsetof(tt_devmodea, dmSize) + sizeof(WORD));
    if (!readable(in, min_hdr)) return false;
    WORD raw_sz = 0;
    memcpy(&raw_sz, (const uint8_t *)in + (wide ? offsetof(tt_devmodew, dmSize) : offsetof(tt_devmodea, dmSize)), sizeof(raw_sz));
    size_t max_sz = wide ? sizeof(tt_devmodew) : sizeof(tt_devmodea);
    size_t n = raw_sz < max_sz ? (size_t)raw_sz : max_sz;
    if (n && !readable(in, n)) return false;
    if (wide) {
        memcpy(w, in, n);
        w->dmSize = (WORD)n;
        w->dmDriverExtra = 0;
    } else {
        tt_devmodea a = {};
        memcpy(&a, in, n);
        a.dmSize = (WORD)n;
        tt_devmode_a_to_w(&a, w);
    }
    return true;
}

static void default_devmode(const tt_printer_desc &p, tt_devmodew *dm)
{
    memset(dm, 0, sizeof(*dm));
    cups_queue q;
    bool is_cups = !p.pdf && cups_queue_of(p.name.c_str(), &q);
    copy_w(dm->dmDeviceName, p.name, 32);
    dm->dmSpecVersion = 0x401; dm->dmDriverVersion = 0x400; dm->dmSize = sizeof(*dm);
    dm->dmFields = DM_ORIENTATION | DM_PAPERSIZE | DM_SCALE | DM_COPIES | DM_DEFAULTSOURCE | DM_PRINTQUALITY | DM_COLOR |
                   DM_DUPLEX | DM_YRESOLUTION | DM_TTOPTION | DM_COLLATE | DM_FORMNAME;
    int paper = is_cups && q.paper ? q.paper : locale_paper();
    dm->dmOrientation = (short)(is_cups ? q.orientation : 1);
    dm->dmPaperSize = (short)paper; dm->dmScale = 100;
    dm->dmCopies = (short)(is_cups ? q.copies_def : 1);
    dm->dmDefaultSource = 15 /* DMBIN_FORMSOURCE */;
    dm->dmPrintQuality = dm->dmYResolution = p.pdf ? 600 : 300;
    dm->dmColor = !is_cups || q.color ? 2 /* DMCOLOR_COLOR */ : 1;
    dm->dmDuplex = (short)(is_cups && q.duplex ? q.duplex_def : 1);
    dm->dmTTOption = 1 /* DMTT_BITMAP */; dm->dmCollate = 1;
    copy_w(dm->dmFormName, wstr_of(tt_form_by_id(paper)->name), 32);
}
/* the fields 'in' sets (within its dmSize), checked */
enum { MIN_EXTENT = 100, MAX_EXTENT = 4318 };   /* tenths of a mm: 10 mm; tabloid's longer side, 431.8 mm */
/* the most pixels one page raster may have: 80 Mpx = 320 MB at 32 bpp. Tabloid and A3 at 600 dpi
   fit; larger sheets or resolutions render (and report LOGPIXELS) at a proportionally lower dpi */
enum : long long { MAX_PAGE_PIXELS = 80LL * 1000 * 1000 };
static void merge_devmode(tt_devmodew *dm, const tt_devmodew *in)
{
    DWORD f = in->dmFields;
    if (in->dmSize < offsetof(tt_devmodew, dmFormName)) f &= ~(DWORD)DM_FORMNAME;
    if (f & DM_ORIENTATION && (in->dmOrientation == 1 || in->dmOrientation == 2)) dm->dmOrientation = in->dmOrientation;
    if (f & DM_FORMNAME && in->dmFormName[0]) {
        if (const tt_form *fm = form_by_name(fixed_w(in->dmFormName, 32).c_str())) {
            dm->dmPaperSize = fm->id; copy_w(dm->dmFormName, wstr_of(fm->name), 32);
            dm->dmFields &= ~(DWORD)(DM_PAPERLENGTH | DM_PAPERWIDTH);
        }
    }
    if (f & DM_PAPERSIZE) {
        if (const tt_form *fm = tt_form_by_id(in->dmPaperSize)) {
            dm->dmPaperSize = fm->id; copy_w(dm->dmFormName, wstr_of(fm->name), 32);
            dm->dmFields &= ~(DWORD)(DM_PAPERLENGTH | DM_PAPERWIDTH);
        }
    }
    /* a custom size (tenths of a millimetre), clamped to DC_MINEXTENT..DC_MAXEXTENT as drivers do */
    if ((f & (DM_PAPERLENGTH | DM_PAPERWIDTH)) == (DM_PAPERLENGTH | DM_PAPERWIDTH) && in->dmPaperLength > 0 && in->dmPaperWidth > 0) {
        auto clamp = [](short v) { return (short)(v < (short)MIN_EXTENT ? (short)MIN_EXTENT : v > (short)MAX_EXTENT ? (short)MAX_EXTENT : v); };
        dm->dmPaperLength = clamp(in->dmPaperLength); dm->dmPaperWidth = clamp(in->dmPaperWidth);
        dm->dmPaperSize = 256 /* DMPAPER_USER */; dm->dmFields |= DM_PAPERLENGTH | DM_PAPERWIDTH;
        copy_w(dm->dmFormName, wstr_of(u"Custom"), 32);
    }
    if (f & DM_SCALE && in->dmScale >= 10 && in->dmScale <= 400) dm->dmScale = in->dmScale;
    if (f & DM_COPIES && in->dmCopies >= 1) dm->dmCopies = in->dmCopies > 999 ? 999 : in->dmCopies;
    if (f & DM_DEFAULTSOURCE) dm->dmDefaultSource = in->dmDefaultSource;
    if (f & DM_PRINTQUALITY) {
        short q = in->dmPrintQuality;
        if (q < 0) q = q == -4 /* DMRES_HIGH */ ? 600 : q == -1 /* DRAFT */ || q == -2 /* LOW */ ? 150 : 300;
        if (q >= 72 && q <= 1200) { dm->dmPrintQuality = q; if (!(f & DM_YRESOLUTION)) dm->dmYResolution = q; }
    }
    if (f & DM_YRESOLUTION && in->dmYResolution >= 72 && in->dmYResolution <= 1200) dm->dmYResolution = in->dmYResolution;
    if (f & DM_COLOR && (in->dmColor == 1 || in->dmColor == 2)) dm->dmColor = in->dmColor;
    if (f & DM_DUPLEX && in->dmDuplex >= 1 && in->dmDuplex <= 3) dm->dmDuplex = in->dmDuplex;
    if (f & DM_TTOPTION && in->dmTTOption >= 1 && in->dmTTOption <= 4) dm->dmTTOption = in->dmTTOption;
    if (f & DM_COLLATE && (in->dmCollate == 0 || in->dmCollate == 1)) dm->dmCollate = in->dmCollate;
}
bool tt_printer_merge_devmode(const WCHAR *name, const tt_devmodew *in, tt_devmodew *out)
{
    tt_printer_desc p;
    if (!tt_printer_find(name, &p)) return false;
    if (!tt_ext_default_devmode(p.name, out)) default_devmode(p, out);
    if (in) merge_devmode(out, in);
    return true;
}
bool tt_printer_devmode(const WCHAR *name, const void *in, bool wide, tt_devmodew *out)
{
    tt_printer_desc p;
    if (!tt_printer_find(name, &p)) return false;
    if (!tt_ext_default_devmode(p.name, out)) default_devmode(p, out);
    if (in) {
        tt_devmodew w;
        /* Internal callers (e.g. comdlg_print setup_proc) may pass host-heap tt_devmodew pointers (> 0x7FFEFFFF on non-LAA i386). */
        if (!safe_read_devmode(in, wide, &w, false)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
        merge_devmode(out, &w);
    }
    return true;
}
/* the sheet in 1/1000 mm, oriented */
static void sheet_size(const tt_devmodew *dm, int *w, int *h)
{
    if (dm->dmPaperSize == 256 && dm->dmPaperWidth > 0 && dm->dmPaperLength > 0) { *w = dm->dmPaperWidth * 100; *h = dm->dmPaperLength * 100; }
    else { const tt_form *f = tt_form_by_id(dm->dmPaperSize); if (!f) f = tt_form_by_id(9); *w = f->w; *h = f->h; }
    if (dm->dmOrientation == 2) { int t = *w; *w = *h; *h = t; }
}
void tt_devmode_metrics(const tt_devmodew *dm, tt_page_metrics *m)
{
    int w, h;
    sheet_size(dm, &w, &h);
    m->dpi_x = dm->dmPrintQuality > 0 ? dm->dmPrintQuality : 600;
    m->dpi_y = dm->dmYResolution > 0 ? dm->dmYResolution : m->dpi_x;
    long long px = ((long long)w * m->dpi_x / 25400) * ((long long)h * m->dpi_y / 25400);
    if (px > MAX_PAGE_PIXELS) {   /* scale both resolutions by sqrt(MAX / px), rounded down */
        double k = __builtin_sqrt((double)MAX_PAGE_PIXELS / (double)px);
        m->dpi_x = (int)(m->dpi_x * k); m->dpi_y = (int)(m->dpi_y * k);
        if (m->dpi_x < 1) m->dpi_x = 1;
        if (m->dpi_y < 1) m->dpi_y = 1;
    }
    m->phys_w = (int)((long long)w * m->dpi_x / 25400); m->phys_h = (int)((long long)h * m->dpi_y / 25400);
    m->off_x = m->off_y = 0;   /* the whole sheet: PDF pages, and CUPS fits them to the device */
    m->res_w = m->phys_w; m->res_h = m->phys_h;
    m->color = dm->dmColor != 1;
}

/* ================================================================== the PDF writer */

namespace {
struct pdf_writer {
    FILE *f = nullptr;
    std::vector<long long> offs { 0, 0, 0, 0 };   /* 1 catalog, 2 page tree, 3 info (64-bit: i386 too) */
    std::vector<int> pages;
    int obj() { offs.push_back(0); return (int)offs.size() - 1; }
    void begin(int n) { offs[n] = (long long)ftello(f); fprintf(f, "%d 0 obj\n", n); }
    void start(const tt_wstr &title)
    {
        fputs("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n", f);
        begin(3);
        fputs("<< /Producer (Microsoft: Print To PDF) /Title <FEFF", f);
        for (WCHAR c : title) fprintf(f, "%04X", (unsigned)c);
        int64_t sec = tt_host_clock(CLOCK_REALTIME).sec;
        int64_t days = sec >= 0 ? sec / 86400 : (sec - 86399) / 86400;
        int64_t rem = sec - days * 86400;
        int64_t yr = 0; int mo = 0, md = 0;
        tt_civil_from_days(days, &yr, &mo, &md);
        fprintf(f, "> /CreationDate (D:%04lld%02d%02d%02d%02d%02dZ) >>\nendobj\n",
                (long long)yr, mo, md, (int)(rem / 3600), (int)((rem % 3600) / 60), (int)(rem % 60));
    }
    static void pt(char *b, size_t n, long long px, int dpi)   /* pixels -> points, 2 decimals, locale-free */
    {
        long long c = px * 7200 / dpi;
        snprintf(b, n, "%lld.%02lld", c / 100, c % 100);
    }
    bool page(const uint32_t *px, long pitch, int w, int h, int dpi_x, int dpi_y, bool color)
    {
        int img = obj(), len = obj(), content = obj(), pg = obj();
        begin(img);
        fprintf(f, "<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /%s /BitsPerComponent 8 /Filter /FlateDecode /Length %d 0 R >>\nstream\n",
                w, h, color ? "DeviceRGB" : "DeviceGray", len);
        long long start = (long long)ftello(f);
        z_stream z = {};
        if (deflateInit(&z, 6) != Z_OK) return false;
        int bpp = color ? 3 : 1;
        std::vector<uint8_t> row((size_t)w * bpp), out(65536);
        bool ok = true;
        for (int y = 0; y < h && ok; y++) {
            const uint32_t *s = px + (long)y * pitch;
            uint8_t *d = row.data();
            for (int x = 0; x < w; x++) {
                uint32_t p = s[x];
                uint8_t r = (uint8_t)(p >> 16), g = (uint8_t)(p >> 8), b = (uint8_t)p;
                if (color) { d[0] = r; d[1] = g; d[2] = b; d += 3; }
                else *d++ = (uint8_t)((r * 299 + g * 587 + b * 114) / 1000);
            }
            z.next_in = row.data(); z.avail_in = (uInt)row.size();
            int flush = y == h - 1 ? Z_FINISH : Z_NO_FLUSH;
            do {
                z.next_out = out.data(); z.avail_out = (uInt)out.size();
                if (deflate(&z, flush) == Z_STREAM_ERROR) { ok = false; break; }
                size_t n = out.size() - z.avail_out;
                if (n && fwrite(out.data(), 1, n, f) != n) { ok = false; break; }
            } while (z.avail_out == 0 || (flush == Z_FINISH && z.avail_in));
        }
        deflateEnd(&z);
        if (!ok) return false;
        long long length = (long long)ftello(f) - start;
        fputs("\nendstream\nendobj\n", f);
        begin(len); fprintf(f, "%lld\nendobj\n", length);
        char pw[32], ph[32];
        pt(pw, sizeof(pw), w, dpi_x); pt(ph, sizeof(ph), h, dpi_y);
        char cs[128];
        int cn = snprintf(cs, sizeof(cs), "q %s 0 0 %s 0 0 cm /Im0 Do Q", pw, ph);
        begin(content); fprintf(f, "<< /Length %d >>\nstream\n%s\nendstream\nendobj\n", cn, cs);
        begin(pg);
        fprintf(f, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %s %s] /Resources << /XObject << /Im0 %d 0 R >> >> /Contents %d 0 R >>\nendobj\n", pw, ph, img, content);
        pages.push_back(pg);
        return !ferror(f);
    }
    bool finish()
    {
        begin(1); fputs("<< /Type /Catalog /Pages 2 0 R >>\nendobj\n", f);
        begin(2); fputs("<< /Type /Pages /Kids [", f);
        for (int p : pages) fprintf(f, " %d 0 R", p);
        fprintf(f, " ] /Count %d >>\nendobj\n", (int)pages.size());
        long long xref = (long long)ftello(f);
        fprintf(f, "xref\n0 %d\n0000000000 65535 f \n", (int)offs.size());
        for (size_t i = 1; i < offs.size(); i++) fprintf(f, "%010lld 00000 n \n", offs[i]);
        fprintf(f, "trailer\n<< /Size %d /Root 1 0 R /Info 3 0 R >>\nstartxref\n%lld\n%%%%EOF\n", (int)offs.size(), xref);
        return !ferror(f);
    }
};
}   /* namespace */

/* ================================================================== jobs */

struct tt_print_job {
    int id = 0;
    bool raw = false, pdf_started = false, to_cups = false, created_target = false;
    std::string path, stage_path, queue, instance;   /* the output or spool file; sibling staging path; CUPS queue[/instance] */
    tt_wstr title;
    tt_devmodew dm;
    FILE *f = nullptr;
    int spool_fd = -1;   /* CUPS: the unlinked spool file, streamed via Dest API or /proc/self/fd/N */
    pdf_writer pdf;
};
static int next_job_id(void) { static int n; return __atomic_add_fetch(&n, 1, __ATOMIC_RELAXED); }
static DWORD errno_error(int e) { return e == ENOENT || e == ENOTDIR ? 3 /* ERROR_PATH_NOT_FOUND */ : e == EACCES || e == EPERM || e == EROFS || e == EISDIR ? ERROR_ACCESS_DENIED_ : e == ENOSPC ? 112 /* ERROR_DISK_FULL */ : ERROR_WRITE_FAULT_; }

/* the save dialog for "Microsoft Print to PDF" and "print to file": the Windows path, or empty (cancelled) */
static tt_wstr ask_output_file(const tt_wstr &title)
{
    struct OFN_ { DWORD lStructSize; HWND hwndOwner; HINSTANCE hInstance; const WCHAR *lpstrFilter; WCHAR *lpstrCustomFilter; DWORD nMaxCustFilter, nFilterIndex;
                  WCHAR *lpstrFile; DWORD nMaxFile; WCHAR *lpstrFileTitle; DWORD nMaxFileTitle; const WCHAR *lpstrInitialDir, *lpstrTitle; DWORD Flags;
                  WORD nFileOffset, nFileExtension; const WCHAR *lpstrDefExt; LPARAM lCustData; void *lpfnHook; const WCHAR *lpTemplateName;
                  void *pvReserved; DWORD dwReserved, FlagsEx; };
    UI("comdlg32", GetSaveFileNameW, BOOL (WINAPI *)(OFN_ *));
    UI("user32", GetActiveWindow, HWND (WINAPI *)(void));
    WCHAR file[1024] = {};
    tt_wstr base = title.empty() ? wstr_of(u"Untitled") : title;
    for (WCHAR &c : base) if (c < 32 || (c <= 0x7f && strchr("\\/:*?\"<>|", (char)c))) c = '_';
    if (base.size() > 200) base.resize(200);
    base += wstr_of(u".pdf");
    copy_w(file, base, 1024);
    OFN_ o = {};
    o.lStructSize = sizeof(o); o.hwndOwner = GetActiveWindow_ ? GetActiveWindow_() : nullptr;
    o.lpstrFilter = (const WCHAR *)u"PDF Document (*.pdf)\0*.pdf\0";
    o.lpstrFile = file; o.nMaxFile = 1024; o.lpstrTitle = (const WCHAR *)u"Save Print Output As";
    o.Flags = 0x2 /* OFN_OVERWRITEPROMPT */ | 0x800 /* OFN_PATHMUSTEXIST */ | 0x8 /* OFN_NOCHANGEDIR */ | 0x80000 /* OFN_EXPLORER */;
    o.lpstrDefExt = (const WCHAR *)u"pdf";
    if (!GetSaveFileNameW_ || !GetSaveFileNameW_(&o)) return tt_wstr();
    return file;
}
/* "LPT1:", "cups:queue", "nul:": a port, not a file */
static bool is_port(const WCHAR *s)
{
    size_t n = wlen(s);
    if (n < 2 || s[n - 1] != ':') return false;
    for (size_t i = 0; i < n; i++) if (s[i] == '\\' || s[i] == '/' || s[i] == '.') return false;
    return true;
}

tt_print_job *tt_print_job_start(const WCHAR *printer, const tt_devmodew *dm, const WCHAR *title, const WCHAR *output, bool raw)
{
    tt_printer_desc p;
    if (!tt_printer_find(printer, &p)) return nullptr;
    tt_print_job *j = new (std::nothrow) tt_print_job();
    if (!j) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    j->raw = raw; j->title = title ? title : tt_wstr();
    if (dm) j->dm = *dm; else default_devmode(p, &j->dm);
    tt_wstr out = output && *output ? output : tt_wstr();
    bool prompt = (out.empty() && p.pdf) || same_name(wstr_of(u"FILE:"), out.c_str()) || same_name(wstr_of(u"PORTPROMPT:"), out.c_str());
    if (prompt) {
        out = ask_output_file(j->title);
        if (out.empty()) { delete j; tt_set_last_error(ERROR_CANCELLED_); return nullptr; }
    }
    if (same_name(wstr_of(u"NUL:"), out.c_str()) || same_name(wstr_of(u"NUL"), out.c_str()) ||
        (out.empty() && (same_name(wstr_of(u"NUL:"), p.port.c_str()) || same_name(wstr_of(u"NUL"), p.port.c_str()))))
        out = wstr_of(u"Z:\\dev\\null");   /* discarded */
    else if (!out.empty() && is_port(out.c_str())) out.clear();   /* a port name: the printer's own destination */
    if (out.empty()) {   /* a CUPS queue: spool to a temporary file */
        cups_queue q;
        if (!cups_queue_of(p.name.c_str(), &q)) { delete j; tt_set_last_error(ERROR_INVALID_PRINTER_NAME_); return nullptr; }
        const char *tmp = getenv("TMPDIR");
        std::string t = std::string(tmp && *tmp ? tmp : "/tmp") + "/print-XXXXXX";
        int fd = mkostemp(&t[0], O_CLOEXEC);
        if (fd < 0) { DWORD e = errno_error(errno); delete j; tt_set_last_error(e); return nullptr; }
        unlink(t.c_str());   /* nothing left behind if the process dies mid-job */
        int wfd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
        j->f = wfd >= 0 ? fdopen(wfd, "wb") : nullptr;
        if (!j->f) { if (wfd >= 0) close(wfd); close(fd); delete j; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        j->spool_fd = fd;
        j->path = "/proc/self/fd/" + std::to_string(fd); j->queue = q.queue; j->instance = q.instance; j->to_cups = true;
    } else {
        std::string u = to_u8(out);
        char *up = !u.empty() ? tt_win_to_unix(u.c_str()) : nullptr;
        if (!up) { delete j; tt_set_last_error(3 /* ERROR_PATH_NOT_FOUND */); return nullptr; }
        j->path = up; free(up);
        int fd = -1;
        if (j->path == "/dev/null") {
            do { fd = open(j->path.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
            if (fd < 0) { DWORD e = errno_error(errno); delete j; tt_set_last_error(e); return nullptr; }
            int fl = fcntl(fd, F_GETFL);
            if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
        } else {
            /* New file: create atomically with O_EXCL so exists() is true during the job and AbortPrinter removes only what we created.
             * Pre-existing file (EEXIST): never block on a FIFO or truncate/unlink a user file on abort — stage to a sibling temp file. */
            do {
                fd = open(j->path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0666);
            } while (fd < 0 && errno == EINTR);
            if (fd >= 0) {
                j->created_target = true;
            } else if (errno == EEXIST) {
                struct stat st;
                if (stat(j->path.c_str(), &st) != 0) {
                    DWORD e = errno_error(errno); delete j; tt_set_last_error(e); return nullptr;
                }
                if (!S_ISREG(st.st_mode) || (access(j->path.c_str(), W_OK) != 0 && errno == EACCES)) {
                    delete j; tt_set_last_error(ERROR_ACCESS_DENIED_); return nullptr;
                }
                size_t slash = j->path.rfind('/');
                std::string dir = slash == std::string::npos ? std::string() : j->path.substr(0, slash + 1);
                std::string cand;
                int open_err = EEXIST;
                for (int tries = 0; tries < 64; tries++) {
                    uint64_t rnd = 0;
                    if (!tt_getrandom_full(&rnd, sizeof rnd))
                        rnd = (uint64_t)tt_host_clock(CLOCK_MONOTONIC).nsec ^ ((uint64_t)getpid() << 32) ^ (uint64_t)tries;
                    char tag[48];
                    snprintf(tag, sizeof tag, ".tt-print-%016llx.tmp", (unsigned long long)rnd);
                    cand = dir + tag;
                    do {
                        fd = open(cand.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0666);
                    } while (fd < 0 && errno == EINTR);
                    if (fd >= 0) break;
                    open_err = errno;
                    if (open_err != EEXIST) break;
                }
                if (fd < 0) { DWORD e = errno_error(open_err); delete j; tt_set_last_error(e); return nullptr; }
                j->stage_path = std::move(cand);
            } else {
                DWORD e = errno_error(errno); delete j; tt_set_last_error(e); return nullptr;
            }
        }
        j->f = fdopen(fd, "w+b");
        if (!j->f) {
            close(fd);
            if (!j->stage_path.empty()) unlink(j->stage_path.c_str());
            else if (j->created_target) unlink(j->path.c_str());
            delete j; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
        }
    }
    j->pdf.f = j->f;
    j->id = next_job_id();
    return j;
}
int tt_print_job_id(const tt_print_job *j) { return j->id; }
bool tt_print_job_write(tt_print_job *j, const void *data, size_t n)
{
    if (n && fwrite(data, 1, n, j->f) != n) { tt_set_last_error(errno_error(errno)); return false; }
    return true;
}
bool tt_print_job_page(tt_print_job *j, const uint32_t *px, long pitch, int w, int h, int dpi_x, int dpi_y)
{
    if (!j->pdf_started) { j->pdf.start(j->title); j->pdf_started = true; }
    if (!j->pdf.page(px, pitch, w, h, dpi_x, dpi_y, j->dm.dmColor != 1)) { tt_set_last_error(errno_error(errno)); return false; }
    return true;
}
static void job_free(tt_print_job *j, bool remove)
{
    if (j->f) fclose(j->f);
    if (j->spool_fd >= 0) close(j->spool_fd);   /* already unlinked */
    else if (remove && !j->stage_path.empty()) unlink(j->stage_path.c_str());
    else if (remove && j->created_target && !j->path.empty()) unlink(j->path.c_str());
    delete j;
}
void tt_print_job_abort(tt_print_job *j) { job_free(j, true); }
static bool cups_submit(tt_print_job *j)
{
    const cups_api *c = cups();
    if (!c || !cups_server_reachable(c)) { tt_set_last_error(ERROR_INVALID_PRINTER_NAME_); return false; }
    std::vector<std::pair<std::string, std::string>> kv;
    char n[16];
    snprintf(n, sizeof(n), "%d", j->dm.dmCopies > 1 ? j->dm.dmCopies : 1);
    kv.push_back({ "copies", n });
    bool is_pdf = !j->raw;
    if (j->raw && j->spool_fd >= 0) {
        char magic[5] = {};
        if (tt_pread_all(j->spool_fd, magic, 5, 0) && !memcmp(magic, "%PDF-", 5)) is_pdf = true;
    }
    if (!is_pdf) kv.push_back({ "raw", "true" });
    else {
        for (size_t f = 0; f < sizeof(forms) / sizeof(forms[0]); f++) if (forms[f].id == j->dm.dmPaperSize) kv.push_back({ "media", pwg_media[f] });
        kv.push_back({ "sides", j->dm.dmDuplex == 2 ? (j->dm.dmOrientation == 2 ? "two-sided-short-edge" : "two-sided-long-edge")
                               : j->dm.dmDuplex == 3 ? (j->dm.dmOrientation == 2 ? "two-sided-long-edge" : "two-sided-short-edge") : "one-sided" });
        kv.push_back({ "multiple-document-handling", j->dm.dmCollate ? "separate-documents-collated-copies" : "separate-documents-uncollated-copies" });
        if (j->dm.dmColor == 1) kv.push_back({ "print-color-mode", "monochrome" });
    }
    std::vector<cups_option_> opts;
    for (auto &p : kv) opts.push_back({ &p.first[0], &p.second[0] });
    std::string title = to_u8(j->title.empty() ? wstr_of(u"Untitled") : j->title);
    /* Prefer CUPS 2.x streaming destination API (explicit connect timeout, no /proc/self/fd dependency). */
    if (j->spool_fd >= 0 && c->GetNamedDest && c->ConnectDest && c->CopyDestInfo && c->FreeDestInfo &&
        c->CreateDestJob && c->StartDestDocument && c->WriteRequestData && c->FinishDestDocument && c->HttpClose) {
        cups_dest_ *dest = c->GetNamedDest(nullptr, j->queue.c_str(), j->instance.empty() ? nullptr : j->instance.c_str());
        if (dest) {
            char resource[256] = {};
            void *http = c->ConnectDest(dest, 0, 1500, nullptr, resource, sizeof(resource), nullptr, nullptr);
            void *dinfo = http ? c->CopyDestInfo(http, dest) : nullptr;
            int job_id = 0;
            bool ok = false;
            if (http && dinfo) {
                int cst = c->CreateDestJob(http, dest, dinfo, &job_id, title.c_str(), (int)opts.size(), opts.data());
                if ((unsigned)cst <= 0x00ffu && job_id > 0) {
                    const char *fmt = is_pdf ? "application/pdf" : "application/vnd.cups-raw";
                    if (c->StartDestDocument(http, dest, dinfo, job_id, title.c_str(), fmt, (int)opts.size(), opts.data(), 1) == 100 /* HTTP_STATUS_CONTINUE */) {
                        ok = (lseek(j->spool_fd, 0, SEEK_SET) == 0);
                        char buf[2048];
                        while (ok) {
                            ssize_t r = read(j->spool_fd, buf, sizeof(buf));
                            if (r < 0 && errno == EINTR) continue;
                            if (r <= 0) { if (r < 0) ok = false; break; }
                            if (c->WriteRequestData(http, buf, (size_t)r) != 100 /* HTTP_STATUS_CONTINUE */) ok = false;
                        }
                        if (ok) {
                            int fst = c->FinishDestDocument(http, dest, dinfo);
                            if ((unsigned)fst > 0x00ffu) ok = false;
                        }
                    }
                }
            }
            if (dinfo) c->FreeDestInfo(dinfo);
            if (http) c->HttpClose(http);
            c->FreeDests(1, dest);
            if (ok) return true;
            tt_log("winspool: CUPS dest submit failed for %s: %s\n", j->queue.c_str(), c->LastErrorString ? c->LastErrorString() : "?");
            tt_set_last_error(ERROR_PRINT_CANCELLED_);
            return false;
        }
    }
    int id = c->PrintFile(j->queue.c_str(), j->path.c_str(), title.c_str(), (int)opts.size(), opts.data());
    if (id <= 0) {
        tt_log("winspool: CUPS refused the job for %s: %s\n", j->queue.c_str(), c->LastErrorString ? c->LastErrorString() : "?");
        tt_set_last_error(ERROR_PRINT_CANCELLED_);
        return false;
    }
    return true;
}
bool tt_print_job_end(tt_print_job *j)
{
    bool ok = true;
    if (!j->raw) {
        if (!j->pdf_started) { j->pdf.start(j->title); j->pdf_started = true; }
        ok = j->pdf.finish();
    }
    if (fflush(j->f) || ferror(j->f)) ok = false;
    DWORD e = ok ? 0 : errno_error(errno);
    if (ok && (!j->stage_path.empty() || j->created_target)) {
        int se = tt_fd_sync(fileno(j->f), false);
        if (se) { ok = false; e = errno_error(se); }
    }
    int r = fclose(j->f); j->f = nullptr;
    if (r) { ok = false; e = errno_error(errno); }
    bool need_dir_sync = j->created_target;
    if (ok && !j->stage_path.empty()) {
        if (rename(j->stage_path.c_str(), j->path.c_str()) != 0) {
            ok = false; e = errno_error(errno);
        } else {
            j->stage_path.clear();
            need_dir_sync = true;
        }
    }
    if (ok && need_dir_sync) {
        int de = tt_sync_parent_dir(j->path.c_str());
        if (de) { ok = false; e = errno_error(de); }
    }
    if (ok && j->to_cups) ok = cups_submit(j), e = ok ? 0 : tt_get_last_error();
    job_free(j, !ok || j->to_cups);
    if (!ok) tt_set_last_error(e);
    return ok;
}

/* ================================================================== printer handles */

namespace {
struct prn_handle {
    std::atomic<int> refs { 1 };   /* the open handle, plus one per call in progress */
    tt::CallMutex mu;              /* held for the body of every call on the handle (fiber-keyed recursive: the save
                                      dialog of StartDocPrinter pumps messages) */
    bool closed = false;           /* ClosePrinter ran: calls that waited on mu fail */
    bool server = false;
    tt_printer_desc p;
    tt_devmodew dm;              /* PRINTER_DEFAULTS' DEVMODE merged with the printer's */
    bool has_def_dm = false;     /* verbatim PRINTER_DEFAULTS' DEVMODE for jobs created on this handle */
    tt_devmodew def_dm = {};
    tt_print_job *job = nullptr; /* StartDocPrinter */
    bool in_page = false;
    uint64_t gen = 0;
    struct added { int id; std::string path; };
    std::vector<added> added_jobs;   /* AddJob, waiting for ScheduleJob */
    prn_handle() = default;
    ~prn_handle() = default;
    prn_handle(const prn_handle &) = delete;
    prn_handle &operator=(const prn_handle &) = delete;
};
pthread_mutex_t handles_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<prn_handle *> handles;
uint64_t handles_gen = 0;
void unref(prn_handle *h) { if (h->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete h; }
bool publish_prn_handle(prn_handle *h, HANDLE *out)
{
    uint64_t my_gen = 0;
    bool ins_ok = false;
    {
        tt::SysvScopedLock g(handles_mu);
        if (tt::try_hash_insert_probe(handles)) {
            my_gen = ++handles_gen;
            h->gen = my_gen;
            handles.insert(h);
            ins_ok = true;
        }
    }
    if (!ins_ok) { delete h; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    HANDLE hp = (HANDLE)h;
    if (!tt_probe_poke_copy(out, &hp, sizeof hp)) {
        bool owned = false;
        {
            tt::SysvScopedLock g(handles_mu);
            auto it = handles.find(h);
            if (it != handles.end() && (*it)->gen == my_gen) {
                handles.erase(it);
                owned = true;
            }
        }
        if (owned) {
            { tt::HostCallLock lk(&h->mu); h->closed = true; }
            unref(h);
        }
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return false;
    }
    return true;
}
/* one call's use of a printer handle: counted (ClosePrinter never frees it under us) and locked */
class handle_use {
    prn_handle *p_ = nullptr;
    tt::CallEntry on_unwind_;
    static void drop(void *x)
    {
        if (!x) return;
        auto *h = (prn_handle *)x;
        tt::unlock_held(&h->mu);
        if (!tt_unwind_ending) unref(h);   /* (stopped anywhere: its members may be half changed) */
    }
public:
    __attribute__((always_inline)) explicit handle_use(HANDLE hp) : on_unwind_(drop)
    {
        prn_handle *p = nullptr;
        {
            tt::SysvScopedLock g(handles_mu);
            if (hp && handles.count((prn_handle *)hp)) { p = (prn_handle *)hp; p->refs.fetch_add(1, std::memory_order_relaxed); }
        }
        if (!p) { tt_set_last_error(ERROR_INVALID_HANDLE); return; }
        on_unwind_.lock(&p->mu, p, false);
        if (p->closed) {
            on_unwind_.unlock(&p->mu);
            unref(p);
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return;
        }
        p_ = p;
    }
    ~handle_use()
    {
        if (p_) {
            prn_handle *p = p_;
            p_ = nullptr;
            on_unwind_.unlock(&p->mu);
            unref(p);
        }
    }
    handle_use(const handle_use &) = delete;
    handle_use &operator=(const handle_use &) = delete;
    explicit operator bool() const { return p_ != nullptr; }
    prn_handle *operator->() const { return p_; }
};
}   /* namespace */

/* PRINTER_DEFAULTSW / A: pDatatype, pDevMode, DesiredAccess */
struct printer_defaults_ { void *pDatatype; void *pDevMode; DWORD DesiredAccess; };

extern bool tt_ext_has_monitor(const WCHAR *name);
static bool is_xcv_name(const WCHAR *name)
{
    if (!name || name[0] != ',') return false;
    static const char16_t kMon[] = u",XcvMonitor ";
    static const char16_t kPort[] = u",XcvPort ";
    auto eq_prefix = [&](const char16_t *pre, size_t n) {
        for (size_t i = 0; i < n; i++) if (!name[i] || tt_downcase16_hot(name[i]) != tt_downcase16_hot(pre[i])) return false;
        return true;
    };
    if (eq_prefix(kMon, 12)) return tt_ext_has_monitor(name + 12);
    if (eq_prefix(kPort, 9)) return name[9] != 0;
    return false;
}

static bool copy_raw_devmode(const void *in, bool wide, tt_devmodew *out)
{
    return safe_read_devmode(in, wide, out);
}

static BOOL open_printer(const WCHAR *name, HANDLE *out, const printer_defaults_ *def, bool wide)
{
    NTSTATUS pst = 0;
    if (!out || !tt_probe_write_range(out, sizeof(HANDLE), &pst)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *out = nullptr;
    printer_defaults_ def_copy = {};
    const printer_defaults_ *dp = nullptr;
    if (def) {
        if (!tt_probe_read_range(def, sizeof(printer_defaults_), &pst)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        memcpy(&def_copy, def, sizeof(def_copy));
        dp = &def_copy;
        if (dp->pDatatype) {
            bool oom = false;
            bool ok = false;
            if (wide) { std::u16string tmp; ok = tt_peek_guest_wstr((const WCHAR *)dp->pDatatype, tmp, false, &oom); }
            else { std::string tmp; ok = tt_peek_guest_astr((const char *)dp->pDatatype, tmp, false, &oom); }
            if (!ok) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
        }
        if (dp->DesiredAccess & ~0xF21F003Fu) { tt_set_last_error(ERROR_ACCESS_DENIED_); return FALSE; }
    }
    if (name && name[0] == '\\' && name[1] == '\\') {   /* "\\<this computer>": the local server; "\\<this computer>\<printer>" */
        UI("kernel32", GetComputerNameW, BOOL (WINAPI *)(WCHAR *, DWORD *));
        WCHAR cn[64]; DWORD n = 64;
        size_t k = 0;
        while (name[2 + k] && name[2 + k] != '\\') k++;
        if (GetComputerNameW_ && GetComputerNameW_(cn, &n) && k == n && same_name(tt_wstr(cn, n), tt_wstr(name + 2, k).c_str()))
            name = name[2 + k] ? name + 3 + k : nullptr;
    }
    prn_handle *h = new (std::nothrow) prn_handle();
    if (!h) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!name || is_xcv_name(name)) h->server = true;   /* the local print server or XcvMonitor/XcvPort */
    else {
        tt_devmodew raw_dm = {};
        if (dp && dp->pDevMode && !copy_raw_devmode(dp->pDevMode, wide, &raw_dm)) {
            delete h; tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        if (!*name || !tt_printer_merge_devmode(name, (dp && dp->pDevMode) ? &raw_dm : nullptr, &h->dm) || !tt_printer_find(name, &h->p)) {
            DWORD err = tt_get_last_error();
            delete h;
            tt_set_last_error(err == ERROR_INVALID_PARAMETER ? ERROR_INVALID_PARAMETER : ERROR_INVALID_PRINTER_NAME_);
            return FALSE;
        }
        if (dp && dp->pDevMode) {
            h->has_def_dm = true;
            h->def_dm = raw_dm;
        }
    }
    return publish_prn_handle(h, out) ? TRUE : FALSE;
}
static WINAPI BOOL tt_OpenPrinterW(LPWSTR name, HANDLE *h, void *def)
{
    std::u16string nw;
    bool oom = false;
    if (name && !tt_peek_guest_wstr(name, nw, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
    return open_printer(name ? (const WCHAR *)nw.c_str() : nullptr, h, (const printer_defaults_ *)def, true);
}
static WINAPI BOOL tt_OpenPrinterA(LPSTR name, HANDLE *h, void *def)
{
    std::string na;
    bool oom = false;
    if (name && !tt_peek_guest_astr(name, na, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
    tt_wstr w = name ? from_acp(na.c_str()) : tt_wstr();
    return open_printer(name ? w.c_str() : nullptr, h, (const printer_defaults_ *)def, false);
}
static WINAPI BOOL tt_OpenPrinter2W(LPWSTR name, HANDLE *h, void *def, void *opts) { (void)opts; return tt_OpenPrinterW(name, h, def); }
static WINAPI BOOL tt_OpenPrinter2A(LPSTR name, HANDLE *h, void *def, void *opts) { (void)opts; return tt_OpenPrinterA(name, h, def); }
static WINAPI BOOL tt_ClosePrinter(HANDLE hp)
{
    prn_handle *h;
    {
        tt::SysvScopedLock g(handles_mu);
        h = (prn_handle *)hp;
        if (!hp || !handles.count(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        handles.erase(h);   /* new calls fail; calls in progress finish first (mu) */
    }
    {
        tt::UnwindLock g(h->mu);
        h->closed = true;
        if (h->job) {
            DWORD jid = (DWORD)tt_print_job_id(h->job);
            tt_print_job_abort(h->job);   /* an unfinished document is cancelled */
            tt_ext_job_remove(jid);
        }
        h->job = nullptr;
        for (auto &a : h->added_jobs) { tt_ext_job_remove((DWORD)a.id); unlink(a.path.c_str()); }
        h->added_jobs.clear();
    }
    unref(h);
    return TRUE;
}

/* ---- packing structures and their strings into the caller's buffer */
namespace {
struct packer {
    uint8_t *buf; DWORD cb; size_t need = 0;   /* structures first, strings and DEVMODEs after them */
    size_t tail;
    bool wide;
    packer(void *b, DWORD n, size_t structs, bool w) : buf((uint8_t *)b), cb(n), tail(structs), wide(w) { need = structs; }
    bool fits() const { return buf && need <= cb; }
    /* the A functions report and need the W layout's size (Windows converts the W result in place;
       Outlook 2003 sizes EnumPrintersA's buffer by EnumPrintersW): an A string takes its W slot */
    void *str(const tt_wstr &s)
    {
        size_t off = need + (need & 1), n = (s.size() + 1) * 2;
        std::string a;
        if (!wide) a = to_acp(s);
        need = off + (a.size() + 1 > n ? a.size() + 1 : n);   /* UTF-8 ACP: 3 bytes per BMP char */
        if (!fits()) return nullptr;
        if (wide) memcpy(buf + off, s.c_str(), n); else memcpy(buf + off, a.c_str(), a.size() + 1);
        return buf + off;
    }
    void *str_opt(const tt_wstr &s) { return s.empty() ? nullptr : str(s); }
    void *devmode(const tt_devmodew *dm)
    {
        size_t off = (need + sizeof(void *) - 1) & ~(sizeof(void *) - 1), n = wide ? sizeof(tt_devmodew) : sizeof(tt_devmodea);
        need = off + sizeof(tt_devmodew);
        if (!fits()) return nullptr;
        if (wide) memcpy(buf + off, dm, n);
        else { tt_devmodea a; tt_devmode_w_to_a(dm, &a); memcpy(buf + off, &a, n); }
        return buf + off;
    }
};
struct printer_info_1 { DWORD Flags; void *pDescription, *pName, *pComment; };
struct printer_info_2 { void *pServerName, *pPrinterName, *pShareName, *pPortName, *pDriverName, *pComment, *pLocation, *pDevMode, *pSepFile, *pPrintProcessor,
                        *pDatatype, *pParameters, *pSecurityDescriptor; DWORD Attributes, Priority, DefaultPriority, StartTime, UntilTime, Status, cJobs, AveragePPM; };
struct printer_info_4 { void *pPrinterName, *pServerName; DWORD Attributes; };
struct printer_info_5 { void *pPrinterName, *pPortName; DWORD Attributes, DeviceNotSelectedTimeout, TransmissionRetryTimeout; };
struct printer_info_6 { DWORD dwStatus; };
struct printer_info_8 { void *pDevMode; };
size_t info_size(DWORD level)
{
    switch (level) {
    case 1: return sizeof(printer_info_1); case 2: return sizeof(printer_info_2); case 4: return sizeof(printer_info_4);
    case 5: return sizeof(printer_info_5); case 6: return sizeof(printer_info_6); case 8: case 9: return sizeof(printer_info_8);
    }
    return 0;
}
/* one printer's structure at 'at' (when everything fits) */
void pack_printer(packer &pk, uint8_t *at, DWORD level, const tt_printer_desc &p, const tt_devmodew *dm)
{
    bool w = pk.fits();
    switch (level) {
    case 1: {
        printer_info_1 i = {};
        i.Flags = 0x00800000 /* PRINTER_ENUM_ICON8 */;
        tt_wstr desc = p.name + wstr_of(u",") + p.driver + wstr_of(u",") + p.location;
        i.pDescription = pk.str(desc); i.pName = pk.str(p.name); i.pComment = pk.str(p.comment);
        if (w && pk.fits()) memcpy(at, &i, sizeof(i));
        break;
    }
    case 2: {
        printer_info_2 i = {};
        i.pPrinterName = pk.str(p.name); i.pShareName = pk.str(tt_wstr()); i.pPortName = pk.str(p.port); i.pDriverName = pk.str(p.driver);
        i.pComment = pk.str(p.comment); i.pLocation = pk.str(p.location); i.pDevMode = pk.devmode(dm); i.pSepFile = pk.str(tt_wstr());
        i.pPrintProcessor = pk.str(wstr_of(u"winprint")); i.pDatatype = pk.str(wstr_of(u"RAW")); i.pParameters = pk.str(tt_wstr());
        i.Attributes = p.attributes; i.Priority = 1; i.Status = p.status;
        if (w && pk.fits()) memcpy(at, &i, sizeof(i));
        break;
    }
    case 4: { printer_info_4 i = {}; i.pPrinterName = pk.str(p.name); i.Attributes = p.attributes; if (w && pk.fits()) memcpy(at, &i, sizeof(i)); break; }
    case 5: {
        printer_info_5 i = {}; i.pPrinterName = pk.str(p.name); i.pPortName = pk.str(p.port); i.Attributes = p.attributes;
        i.DeviceNotSelectedTimeout = 15000; i.TransmissionRetryTimeout = 45000;
        if (w && pk.fits()) memcpy(at, &i, sizeof(i));
        break;
    }
    case 6: { printer_info_6 i = { p.status }; if (w && pk.fits()) memcpy(at, &i, sizeof(i)); break; }
    case 8: case 9: { printer_info_8 i = {}; i.pDevMode = pk.devmode(dm); if (w && pk.fits()) memcpy(at, &i, sizeof(i)); break; }
    }
}
}   /* namespace */

static BOOL enum_printers(DWORD flags, const WCHAR *name, DWORD level, void *buf, DWORD cb, DWORD *needed, DWORD *returned, bool wide)
{
    if (!needed || !returned || !tt_mem_writable(needed, sizeof(DWORD)) || !tt_mem_writable(returned, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (level != 1 && level != 2 && level != 4 && level != 5) { tt_set_last_error(ERROR_INVALID_LEVEL_); return FALSE; }
    if ((!buf && cb) || (buf && cb && !tt_mem_writable(buf, cb))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER_); return FALSE; }
    *returned = 0;
    std::vector<tt_printer_desc> list;
    bool local_server = !name || !*name || (name[0] == '\\' && name[1] == '\\');   /* this machine: no remote servers */
    if ((flags & (0x2 /* LOCAL */ | 0x8 /* NAME */)) && local_server) list = tt_printers();
    else if (flags & 0x1 /* DEFAULT */) { for (const tt_printer_desc &d : tt_printers()) if (d.is_default) list.push_back(d); }
    size_t sz = info_size(level);
    packer pk(buf, cb, sz * list.size(), wide);
    std::vector<tt_devmodew> dms(list.size());
    for (size_t i = 0; i < list.size(); i++) {
        if (!tt_ext_default_devmode(list[i].name, &dms[i])) default_devmode(list[i], &dms[i]);
        pack_printer(pk, pk.buf ? pk.buf + i * sz : nullptr, level, list[i], &dms[i]);
    }
    *needed = (DWORD)pk.need;
    if (!pk.fits() && pk.need) {
        if (buf && cb >= sz * list.size()) memset(buf, 0, sz * list.size());   /* half-packed structures are not left behind */
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE;
    }
    *returned = (DWORD)list.size();
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_EnumPrintersW(DWORD flags, LPWSTR name, DWORD level, BYTE *buf, DWORD cb, DWORD *needed, DWORD *returned)
{
    std::u16string nw;
    bool oom = false;
    if (name && !tt_peek_guest_wstr(name, nw, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
    return enum_printers(flags, name ? (const WCHAR *)nw.c_str() : nullptr, level, buf, cb, needed, returned, true);
}
static WINAPI BOOL tt_EnumPrintersA(DWORD flags, LPSTR name, DWORD level, BYTE *buf, DWORD cb, DWORD *needed, DWORD *returned)
{
    std::string na;
    bool oom = false;
    if (name && !tt_peek_guest_astr(name, na, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
    tt_wstr w = name ? from_acp(na.c_str()) : tt_wstr();
    return enum_printers(flags, name ? w.c_str() : nullptr, level, buf, cb, needed, returned, false);
}

static BOOL get_printer(HANDLE hp, DWORD level, void *buf, DWORD cb, DWORD *needed, bool wide)
{
    handle_use h(hp);
    if (!h) return FALSE;
    NTSTATUS pst = 0;
    if (!needed) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_probe_write_range(needed, sizeof(DWORD), &pst)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER_); return FALSE; }
    if (h->server) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    size_t sz = info_size(level);
    if (!sz) { tt_set_last_error(ERROR_INVALID_LEVEL_); return FALSE; }
    if ((!buf && cb) || (buf && cb && !tt_probe_write_range(buf, cb, &pst))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER_); return FALSE; }
    tt_printer_desc p;
    if (!tt_printer_find(h->p.name.c_str(), &p)) p = h->p;   /* gone from CUPS since: what it was */
    tt_devmodew prn_dm;
    if (!tt_ext_default_devmode(p.name, &prn_dm)) default_devmode(p, &prn_dm);
    packer pk(buf, cb, sz, wide);
    /* Win11: GetPrinter level 2 returns the printer's default DEVMODE; levels 8/9 reflect handle defaults */
    pack_printer(pk, (uint8_t *)buf, level, p, (level == 8 || level == 9) ? &h->dm : &prn_dm);
    *needed = (DWORD)pk.need;
    if (!pk.fits()) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetPrinterW(HANDLE h, DWORD level, BYTE *buf, DWORD cb, DWORD *needed) { return get_printer(h, level, buf, cb, needed, true); }
static WINAPI BOOL tt_GetPrinterA(HANDLE h, DWORD level, BYTE *buf, DWORD cb, DWORD *needed) { return get_printer(h, level, buf, cb, needed, false); }

namespace {
/* Validate pEnvironment against Windows print environments; NULL/"" picks the process architecture. */
const char16_t *validate_driver_env(const WCHAR *env)
{
    static const char16_t *const envs[] = { u"Windows x64", u"Windows NT x86", u"Windows ARM", u"Windows ARM64", u"Windows 4.0" };
    const char16_t *def = TT_64 ? u"Windows x64" : u"Windows NT x86";
    if (!env) return def;
    size_t n = 0;
    if (!tt_safe_cwcsnlen(env, 128, &n) || n >= 128) { tt_set_last_error(ERROR_INVALID_ENVIRONMENT_); return nullptr; }
    if (!n) return def;
    tt_wstr copy(env, n);
    for (const char16_t *e : envs) if (same_name(wstr_of(e), copy.c_str())) return e;
    tt_set_last_error(ERROR_INVALID_ENVIRONMENT_);
    return nullptr;
}
}   /* namespace */

static BOOL get_printer_driver(HANDLE hp, const WCHAR *env, DWORD level, void *buf, DWORD cb, DWORD *needed, bool wide)
{
    NTSTATUS pst = 0;
    if ((!buf && cb) || (buf && cb && !tt_probe_write_range(buf, cb, &pst))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER_); return FALSE; }
    handle_use h(hp);
    if (!h) return FALSE;
    if (!needed) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_probe_write_range(needed, sizeof(DWORD), &pst)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER_); return FALSE; }
    if (h->server) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    size_t sz = tt_driver_info_size(level);
    if (!sz) { tt_set_last_error(ERROR_INVALID_LEVEL_); return FALSE; }
    const char16_t *env_name = validate_driver_env(env);
    if (!env_name) return FALSE;
    if (buf && cb) memset(buf, 0, cb);
    tt_printer_desc p;
    if (!tt_printer_find(h->p.name.c_str(), &p)) p = h->p;
    tt_driver_entry d;
    d.name = p.driver;
    d.driver_path = d.data_file = d.config_file = wstr_of(u"C:\\Windows\\system32\\winspool.drv");
    packer pk(buf, cb, sz, wide);
    tt_pack_driver_info(pk, (uint8_t *)buf, level, d, wstr_of(env_name));
    *needed = (DWORD)pk.need;
    if (!pk.fits()) {
        if (buf && cb) memset(buf, 0, cb);
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_GetPrinterDriverW(HANDLE h, LPWSTR env, DWORD level, BYTE *buf, DWORD cb, DWORD *needed)
{
    std::u16string ew;
    bool oom = false;
    if (env && !tt_peek_guest_wstr(env, ew, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_ENVIRONMENT_); return FALSE; }
    return get_printer_driver(h, env ? (const WCHAR *)ew.c_str() : nullptr, level, buf, cb, needed, true);
}
static WINAPI BOOL tt_GetPrinterDriverA(HANDLE h, LPSTR env, DWORD level, BYTE *buf, DWORD cb, DWORD *needed)
{
    std::string ea;
    bool oom = false;
    if (env && !tt_peek_guest_astr(env, ea, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_ENVIRONMENT_); return FALSE; }
    tt_wstr w = env ? from_acp(ea.c_str()) : tt_wstr();
    return get_printer_driver(h, env ? w.c_str() : nullptr, level, buf, cb, needed, false);
}

/* ---- the default printer */
static WINAPI BOOL tt_GetDefaultPrinterW(LPWSTR buf, DWORD *size)
{
    if (!size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(size, sizeof *size) || !tt_mem_writable(size, sizeof *size)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    tt_wstr d = tt_printer_default();
    DWORD n = (DWORD)d.size() + 1;
    DWORD cap = 0; memcpy(&cap, size, sizeof cap);
    if (!buf || cap < n) { memcpy(size, &n, sizeof n); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(buf, (size_t)n * 2)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    memcpy(buf, d.c_str(), (size_t)n * 2);
    memcpy(size, &n, sizeof n);
    return TRUE;
}
static WINAPI BOOL tt_GetDefaultPrinterA(LPSTR buf, DWORD *size)
{
    if (!size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(size, sizeof *size) || !tt_mem_writable(size, sizeof *size)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    std::string d = to_acp(tt_printer_default());
    DWORD n = (DWORD)d.size() + 1;
    DWORD cap = 0; memcpy(&cap, size, sizeof cap);
    if (!buf || cap < n) { memcpy(size, &n, sizeof n); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(buf, n)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    memcpy(buf, d.c_str(), n);
    memcpy(size, &n, sizeof n);
    return TRUE;
}
/* NULL or "": the first printer */
static WINAPI BOOL tt_SetDefaultPrinterW(LPCWSTR name)
{
    std::u16string nw;
    bool oom = false;
    if (name && !tt_peek_guest_wstr(name, nw, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
    tt_printer_desc p;
    if (!name || nw.empty()) {
        auto ps = tt_printers();
        if (ps.empty()) { tt_set_last_error(ERROR_INVALID_PRINTER_NAME_); return FALSE; }
        p = ps[0];
    }
    else if (!tt_printer_find((const WCHAR *)nw.c_str(), &p)) return FALSE;
    tt_wstr v = p.name + wstr_of(u",winspool,") + p.port;
    UI("advapi32", RegSetKeyValueW, LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, const void *, DWORD));
    if (!RegSetKeyValueW_ || RegSetKeyValueW_(HKCU_, (const WCHAR *)WINDOWS_KEY, (const WCHAR *)u"Device", 1 /* REG_SZ */, v.c_str(), (DWORD)(v.size() + 1) * 2)) {
        tt_set_last_error(ERROR_ACCESS_DENIED_); return FALSE;
    }
    DWORD saved = tt_get_last_error();
    UI("kernel32", WriteProfileStringW, BOOL (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *));
    if (WriteProfileStringW_) WriteProfileStringW_((const WCHAR *)u"windows", (const WCHAR *)u"device", v.c_str());
    tt_set_last_error(saved);
    winini_device_seeded.store(true, std::memory_order_release);
    return TRUE;
}
static WINAPI BOOL tt_SetDefaultPrinterA(LPCSTR name)
{
    if (!name) return tt_SetDefaultPrinterW(nullptr);
    std::string na;
    bool oom = false;
    if (!tt_peek_guest_astr(name, na, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string w;
    if (!tt_acp_to_u16(na, w)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    return tt_SetDefaultPrinterW((const WCHAR *)w.c_str());
}

/* ---- DocumentProperties */
enum { DM_OUT_BUFFER = 2, DM_IN_PROMPT = 4, DM_IN_BUFFER = 8 };
static LONG document_properties(HWND owner, HANDLE hp, const WCHAR *device, void *out, const void *in, DWORD mode, bool wide)
{
    tt_wstr name;
    tt_devmodew base;
    if (hp) {
        handle_use h(hp);   /* released before the dialog */
        if (!h) return -1;
        if (h->server) { tt_set_last_error(ERROR_INVALID_HANDLE); return -1; }
        name = h->p.name; base = h->dm;
    } else {
        if (!device || !tt_printer_devmode(device, nullptr, true, &base)) { tt_set_last_error(ERROR_INVALID_PRINTER_NAME_); return -1; }
        name = device;
    }
    LONG size = wide ? (LONG)sizeof(tt_devmodew) : (LONG)sizeof(tt_devmodea);
    if (!mode || ((mode & DM_OUT_BUFFER) && !out)) return size;
    NTSTATUS pst = 0;
    if ((mode & DM_OUT_BUFFER) && !tt_probe_write_range(out, (size_t)size, &pst)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return -1;
    }
    tt_devmodew dm = base;
    if ((mode & DM_IN_BUFFER) && in) {
        tt_devmodew w;
        if (!safe_read_devmode(in, wide, &w)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return -1; }
        merge_devmode(&dm, &w);
    }
    LONG r = 1 /* IDOK */;
    if (mode & DM_IN_PROMPT) r = tt_printer_properties_dialog(owner, &dm);
    if ((mode & DM_OUT_BUFFER) && r == 1) {
        if (wide) memcpy(out, &dm, sizeof(dm));
        else { tt_devmodea a; tt_devmode_w_to_a(&dm, &a); memcpy(out, &a, sizeof(a)); }
    }
    return r;
}
static WINAPI LONG tt_DocumentPropertiesW(HWND w, HANDLE h, LPWSTR name, void *out, void *in, DWORD mode)
{
    std::u16string nw;
    bool oom = false;
    if (name && !tt_peek_guest_wstr(name, nw, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return -1; }
    return document_properties(w, h, name ? (const WCHAR *)nw.c_str() : nullptr, out, in, mode, true);
}
static WINAPI LONG tt_DocumentPropertiesA(HWND w, HANDLE h, LPSTR name, void *out, void *in, DWORD mode)
{
    std::string na;
    bool oom = false;
    if (name && !tt_peek_guest_astr(name, na, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return -1; }
    tt_wstr n = name ? from_acp(na.c_str()) : tt_wstr();
    return document_properties(w, h, name ? n.c_str() : nullptr, out, in, mode, false);
}
static WINAPI LONG tt_AdvancedDocumentPropertiesW(HWND w, HANDLE h, LPWSTR name, void *out, void *in)
{
    std::u16string nw;
    bool oom = false;
    if (name && !tt_peek_guest_wstr(name, nw, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return 0; }
    return document_properties(w, h, name ? (const WCHAR *)nw.c_str() : nullptr, out, in, DM_IN_PROMPT | DM_OUT_BUFFER | (in ? DM_IN_BUFFER : 0), true) == 1 ? 1 : 0;
}
/* Windows: dmSize covers dmFields and every field dmFields flags, dmSize + dmDriverExtra fits in 'size' */
template <class D> static BOOL valid_devmode(const void *p, size_t size)
{
#define END(f) (offsetof(D, f) + sizeof(D::f))
    static const struct { DWORD flag; size_t end; } fields[] = {
        { 0x1, END(dmOrientation) }, { 0x2, END(dmPaperSize) }, { 0x4, END(dmPaperLength) }, { 0x8, END(dmPaperWidth) },
        { 0x10, END(dmScale) }, { 0x20 /* POSITION */, END(dmPaperWidth) }, { 0x40 /* NUP */, END(dmNup) },
        { 0x80 /* DISPLAYORIENTATION */, END(dmCopies) }, { 0x100, END(dmCopies) }, { 0x200, END(dmDefaultSource) },
        { 0x400, END(dmPrintQuality) }, { 0x800, END(dmColor) }, { 0x1000, END(dmDuplex) }, { 0x2000, END(dmYResolution) },
        { 0x4000, END(dmTTOption) }, { 0x8000, END(dmCollate) }, { 0x10000, END(dmFormName) }, { 0x20000, END(dmLogPixels) },
        { 0x40000, END(dmBitsPerPel) }, { 0x80000, END(dmPelsWidth) }, { 0x100000, END(dmPelsHeight) },
        { 0x200000 /* DISPLAYFLAGS */, END(dmNup) }, { 0x400000, END(dmDisplayFrequency) }, { 0x800000, END(dmICMMethod) },
        { 0x1000000, END(dmICMIntent) }, { 0x2000000, END(dmMediaType) }, { 0x4000000, END(dmDitherType) },
        { 0x8000000, END(dmPanningWidth) }, { 0x10000000, END(dmPanningHeight) },
        { 0x20000000 /* DISPLAYFIXEDOUTPUT */, END(dmPrintQuality) },
    };
    if (!p || size < END(dmFields)) return FALSE;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(p, END(dmFields), &pst)) return FALSE;
#undef END
    D d{};
    memcpy(&d, p, offsetof(D, dmFields) + sizeof(DWORD));   /* the header only: the caller's block may be shorter */
    if (d.dmSize < offsetof(D, dmFields) + sizeof(DWORD) || (size_t)d.dmSize + d.dmDriverExtra > size) return FALSE;
    for (const auto &f : fields) if ((d.dmFields & f.flag) && d.dmSize < f.end) return FALSE;
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_IsValidDevmodeW(const void *dm, size_t size) { return valid_devmode<tt_devmodew>(dm, size); }
static WINAPI TT_NOSP BOOL tt_IsValidDevmodeA(const void *dm, size_t size) { return valid_devmode<tt_devmodea>(dm, size); }

/* ---- DeviceCapabilities */
static int device_caps(const WCHAR *device, WORD cap, void *out, const void *devmode, bool wide)
{
    tt_printer_desc p;
    tt_devmodew dm, raw_dm;
    if (!device || !tt_printer_find(device, &p)) {
        tt_set_last_error(ERROR_INVALID_PRINTER_NAME_);
        return -1;
    }
    if (devmode && !safe_read_devmode(devmode, wide, &raw_dm)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return -1;
    }
    if (!tt_printer_merge_devmode(device, devmode ? &raw_dm : nullptr, &dm)) {
        tt_set_last_error(ERROR_INVALID_PRINTER_NAME_);
        return -1;
    }
    cups_queue q;
    bool is_cups = !p.pdf && cups_queue_of(p.name.c_str(), &q);
    int nf; const tt_form *fl = tt_forms(&nf);
    NTSTATUS pst = 0;
    auto probe_out = [&](size_t bytes) -> bool {
        if (!out || !bytes) return true;
        if (!tt_probe_write_range(out, bytes, &pst)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
        return true;
    };
    auto names = [&](int count, int width, auto get) -> int {
        if (out) {
            if (!probe_out((size_t)count * (size_t)width * (wide ? 2u : 1u))) return -1;
            for (int i = 0; i < count; i++) {
                tt_wstr s = get(i);
                if (wide) { WCHAR *d = (WCHAR *)out + i * width; memset(d, 0, width * 2); memcpy(d, s.c_str(), (s.size() < (size_t)width ? s.size() : width - 1) * 2); }
                else { char *d = (char *)out + i * width; memset(d, 0, width); if (width > 0) tt_utf16_to_acp_cut(s.data(), s.size(), d, (size_t)width); }
            }
        }
        return count;
    };
    switch (cap) {
    case 1: return (int)(DM_SUPPORTED & ~(DM_PAPERLENGTH | DM_PAPERWIDTH)); /* DC_FIELDS */
    case 2: if (!probe_out((size_t)nf * sizeof(WORD))) return -1; if (out) for (int i = 0; i < nf; i++) ((WORD *)out)[i] = (WORD)fl[i].id; return nf;   /* DC_PAPERS */
    case 3: if (!probe_out((size_t)nf * sizeof(POINT))) return -1; if (out) for (int i = 0; i < nf; i++) ((POINT *)out)[i] = { fl[i].w / 100, fl[i].h / 100 }; return nf;   /* DC_PAPERSIZE (0.1 mm) */
    case 4: return (int)((DWORD)MIN_EXTENT << 16 | MIN_EXTENT);         /* DC_MINEXTENT: 10 x 10 mm */
    case 5: return (int)((DWORD)MAX_EXTENT << 16 | MAX_EXTENT);         /* DC_MAXEXTENT: tabloid's longer side both ways */
    case 6: if (!probe_out(sizeof(WORD))) return -1; if (out) ((WORD *)out)[0] = 15 /* DMBIN_FORMSOURCE */; return 1;   /* DC_BINS */
    case 7: return is_cups && q.duplex ? 1 : 0;                         /* DC_DUPLEX */
    case 8: return wide ? (int)sizeof(tt_devmodew) : (int)sizeof(tt_devmodea);   /* DC_SIZE */
    case 9: return 0;                                                    /* DC_EXTRA */
    case 10: return 0x401;                                               /* DC_VERSION */
    case 11: return 0x400;                                               /* DC_DRIVER */
    case 12: return names(1, 24, [](int) { return wstr_of(u"Automatically Select"); });   /* DC_BINNAMES */
    case 13: {                                                           /* DC_ENUMRESOLUTIONS: LONG pairs */
        static const LONG pdf_res[] = { 600, 600 }, cups_res[] = { 300, 300, 600, 600 };
        const LONG *r = p.pdf ? pdf_res : cups_res; int n = p.pdf ? 1 : 2;
        if (!probe_out((size_t)n * 2 * sizeof(LONG))) return -1;
        if (out) memcpy(out, r, (size_t)n * 2 * sizeof(LONG));
        return n;
    }
    case 14: return 0;                                                   /* DC_FILEDEPENDENCIES */
    case 15: return 0x1;                                                 /* DC_TRUETYPE: DCTT_BITMAP */
    case 16: case 29: return names(nf, 64, [&](int i) { return wstr_of(fl[i].name); });   /* DC_PAPERNAMES, DC_MEDIAREADY */
    case 17: return 90;                                                  /* DC_ORIENTATION */
    case 18: return p.pdf ? 1 : 999;                                     /* DC_COPIES */
    case 20: return 1;                                                   /* DC_EMF_COMPLIANT */
    case 22: return p.pdf ? 0 : 1;                                       /* DC_COLLATE */
    case 26: case 27: case 28: case 30: case 31: return 0;               /* DC_PRINTRATE(UNIT), DC_PRINTERMEM, DC_STAPLE, DC_PRINTRATEPPM */
    case 32: return dm.dmColor != 1 || p.pdf ? 1 : (is_cups && q.color ? 1 : 0);   /* DC_COLORDEVICE */
    case 33: if (!probe_out(sizeof(DWORD))) return -1; if (out) ((DWORD *)out)[0] = 1; return 1; /* DC_NUP */
    case 34: case 35: return 0;                                          /* DC_MEDIATYPENAMES, DC_MEDIATYPES */
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED_);
    return -1;
}
static WINAPI int tt_DeviceCapabilitiesW(LPCWSTR device, LPCWSTR port, WORD cap, LPWSTR out, const void *dm)
{
    std::u16string dw, pw;
    bool oom = false;
    if (device && !tt_peek_guest_wstr(device, dw, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return -1; }
    if (port && !tt_peek_guest_wstr(port, pw, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return -1; }
    return device_caps(device ? (const WCHAR *)dw.c_str() : nullptr, cap, out, dm, true);
}
static WINAPI int tt_DeviceCapabilitiesA(LPCSTR device, LPCSTR port, WORD cap, LPSTR out, const void *dm)
{
    std::string da, pa;
    bool oom = false;
    if (device && !tt_peek_guest_astr(device, da, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return -1; }
    if (port && !tt_peek_guest_astr(port, pa, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return -1; }
    tt_wstr d = device ? from_acp(da.c_str()) : tt_wstr();
    return device_caps(device ? d.c_str() : nullptr, cap, out, dm, false);
}

/* ---- forms */
namespace { struct form_info_1 { DWORD Flags; void *pName; SIZE Size; RECT ImageableArea; }; }
static void pack_form(packer &pk, uint8_t *at, const tt_form &f)
{
    bool w = pk.fits();
    form_info_1 i = {};
    i.Flags = 1 /* FORM_BUILTIN */;
    i.pName = pk.str(wstr_of(f.name));
    i.Size = { f.w, f.h }; i.ImageableArea = { 0, 0, f.w, f.h };
    if (w && pk.fits()) memcpy(at, &i, sizeof(i));
}
static void pack_custom_form(packer &pk, uint8_t *at, const tt_custom_form &f)
{
    bool w = pk.fits();
    form_info_1 i = {};
    i.Flags = f.flags;
    i.pName = pk.str(f.name);
    i.Size = { f.w, f.h }; i.ImageableArea = f.area;
    if (w && pk.fits()) memcpy(at, &i, sizeof(i));
}
static BOOL enum_forms(HANDLE hp, DWORD level, void *buf, DWORD cb, DWORD *needed, DWORD *returned, bool wide)
{
    if (!handle_use(hp)) return FALSE;
    if (!needed || !returned || !tt_mem_writable(needed, sizeof(DWORD)) || !tt_mem_writable(returned, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (level != 1) { tt_set_last_error(ERROR_INVALID_LEVEL_); return FALSE; }
    if ((!buf && cb) || (buf && cb && !tt_mem_writable(buf, cb))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER_); return FALSE; }
    *returned = 0;
    int n; const tt_form *fl = tt_forms(&n);
    std::vector<tt_custom_form> custom = tt_ext_custom_forms();
    size_t total = (size_t)n + custom.size();
    packer pk(buf, cb, sizeof(form_info_1) * total, wide);
    for (int i = 0; i < n; i++) pack_form(pk, pk.buf ? pk.buf + (size_t)i * sizeof(form_info_1) : nullptr, fl[i]);
    for (size_t i = 0; i < custom.size(); i++) pack_custom_form(pk, pk.buf ? pk.buf + ((size_t)n + i) * sizeof(form_info_1) : nullptr, custom[i]);
    *needed = (DWORD)pk.need;
    if (!pk.fits()) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    *returned = (DWORD)total;
    return TRUE;
}
static WINAPI BOOL tt_EnumFormsW(HANDLE h, DWORD level, BYTE *buf, DWORD cb, DWORD *needed, DWORD *returned) { return enum_forms(h, level, buf, cb, needed, returned, true); }
static WINAPI BOOL tt_EnumFormsA(HANDLE h, DWORD level, BYTE *buf, DWORD cb, DWORD *needed, DWORD *returned) { return enum_forms(h, level, buf, cb, needed, returned, false); }
static BOOL get_form(HANDLE hp, const WCHAR *name, DWORD level, void *buf, DWORD cb, DWORD *needed, bool wide)
{
    if (!handle_use(hp)) return FALSE;
    NTSTATUS pst = 0;
    if (!needed) { tt_set_last_error(RPC_X_NULL_REF_POINTER_); return FALSE; }
    if (!tt_probe_write_range(needed, sizeof(DWORD), &pst)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER_); return FALSE; }
    if (level != 1) { tt_set_last_error(ERROR_INVALID_LEVEL_); return FALSE; }
    if ((!buf && cb) || (buf && cb && !tt_probe_write_range(buf, cb, &pst))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER_); return FALSE; }
    const tt_form *f = name ? form_by_name(name) : nullptr;
    tt_custom_form cf;
    bool has_custom = !f && name && tt_ext_find_custom_form(name, &cf);
    if (!f && !has_custom) { tt_set_last_error(ERROR_INVALID_FORM_NAME_); return FALSE; }
    packer pk(buf, cb, sizeof(form_info_1), wide);
    if (f) pack_form(pk, (uint8_t *)buf, *f);
    else pack_custom_form(pk, (uint8_t *)buf, cf);
    *needed = (DWORD)pk.need;
    if (!pk.fits()) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetFormW(HANDLE h, LPWSTR name, DWORD level, BYTE *buf, DWORD cb, DWORD *needed)
{
    std::u16string nw;
    bool oom = false;
    if (name && !tt_peek_guest_wstr(name, nw, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
    return get_form(h, name ? (const WCHAR *)nw.c_str() : nullptr, level, buf, cb, needed, true);
}
static WINAPI BOOL tt_GetFormA(HANDLE h, LPSTR name, DWORD level, BYTE *buf, DWORD cb, DWORD *needed)
{
    std::string na;
    bool oom = false;
    if (name && !tt_peek_guest_astr(name, na, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return FALSE; }
    tt_wstr n = name ? from_acp(na.c_str()) : tt_wstr();
    return get_form(h, name ? n.c_str() : nullptr, level, buf, cb, needed, false);
}

/* ---- raw jobs: StartDocPrinter / WritePrinter / EndDocPrinter */
namespace { struct doc_info_1 { void *pDocName, *pOutputFile, *pDatatype; }; }
static DWORD start_doc_printer(HANDLE hp, DWORD level, const doc_info_1 *di, bool wide)
{
    handle_use h(hp);
    if (!h) return 0;
    if (h->server) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    if (level != 1 && level != 2 && level != 3) { tt_set_last_error(ERROR_INVALID_LEVEL_); return 0; }
    NTSTATUS pst = 0;
    if (!di || !tt_probe_read_range(di, sizeof(doc_info_1), &pst)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (h->job) { tt_set_last_error(ERROR_INVALID_PRINTER_STATE_); return 0; }
    doc_info_1 di_copy = {};
    memcpy(&di_copy, di, sizeof(di_copy));
    auto safe_s = [&](void *p, tt_wstr &out) -> bool {
        if (!p) { out.clear(); return true; }
        if (wide) {
            std::u16string tmp;
            if (!tt_peek_guest_wstr((const WCHAR *)p, tmp)) return false;
            out.assign((const WCHAR *)tmp.data(), tmp.size());
        } else {
            std::string tmp;
            if (!tt_peek_guest_astr((const char *)p, tmp)) return false;
            out = from_acp(tmp.c_str());
        }
        return true;
    };
    tt_wstr name, output, type;
    if (!safe_s(di_copy.pDocName, name) || !safe_s(di_copy.pOutputFile, output) || !safe_s(di_copy.pDatatype, type)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return 0;
    }
    if (!type.empty() && !same_name(wstr_of(u"RAW"), type.c_str()) && !same_name(wstr_of(u"XPS_PASS"), type.c_str())) { tt_set_last_error(ERROR_INVALID_DATATYPE_); return 0; }
    tt_print_job *j = tt_print_job_start(h->p.name.c_str(), &h->dm, name.c_str(), output.empty() ? nullptr : output.c_str(), true);
    if (!j) return 0;
    if (h->closed || h->job) {   /* closed or started again from the save dialog's message loop */
        tt_print_job_abort(j);
        tt_set_last_error(h->closed ? ERROR_INVALID_HANDLE : ERROR_INVALID_PRINTER_STATE_);
        return 0;
    }
    h->job = j;
    tt_job_record rec;
    rec.id = (DWORD)tt_print_job_id(j);
    rec.printer = h->p.name;
    rec.document = name.empty() ? wstr_of(u"Local Downlevel Document") : name;
    rec.datatype = type.empty() ? wstr_of(u"RAW") : type;
    rec.print_processor = wstr_of(u"winprint");
    rec.driver = h->p.driver;
    rec.status = 0x8 /* JOB_STATUS_SPOOLING */;
    rec.dm = h->has_def_dm ? h->def_dm : h->dm;
    rec.spool_path = j->path;
    UI("kernel32", GetSystemTime, void (WINAPI *)(tt_systemtime *));
    if (GetSystemTime_) GetSystemTime_(&rec.submitted);
    tt_ext_job_register(rec);
    tt_ext_notify_printer_change(h->p.name.c_str(), 0x100 /* PRINTER_CHANGE_ADD_JOB */);
    return rec.id;
}
static WINAPI DWORD tt_StartDocPrinterW(HANDLE h, DWORD level, BYTE *di) { return start_doc_printer(h, level, (const doc_info_1 *)di, true); }
static WINAPI DWORD tt_StartDocPrinterA(HANDLE h, DWORD level, BYTE *di) { return start_doc_printer(h, level, (const doc_info_1 *)di, false); }
static WINAPI BOOL tt_StartPagePrinter(HANDLE hp)
{
    handle_use h(hp);
    if (!h) return FALSE;
    if (!h->job) { tt_set_last_error(ERROR_SPL_NO_STARTDOC_); return FALSE; }
    h->in_page = true;
    return TRUE;
}
static WINAPI BOOL tt_EndPagePrinter(HANDLE hp)
{
    handle_use h(hp);
    if (!h) return FALSE;
    if (!h->job) { tt_set_last_error(ERROR_SPL_NO_STARTDOC_); return FALSE; }
    h->in_page = false;
    tt_ext_job_update_pages((DWORD)tt_print_job_id(h->job), 1);
    return TRUE;
}
static WINAPI BOOL tt_WritePrinter(HANDLE hp, void *data, DWORD n, DWORD *written)
{
    handle_use h(hp);
    if (!h) return FALSE;
    if (!written) { tt_set_last_error(RPC_X_NULL_REF_POINTER_); return FALSE; }
    if (!tt_mem_writable(written, sizeof *written)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    DWORD zero = 0; memcpy(written, &zero, sizeof zero);
    if (!h->job) { tt_set_last_error(ERROR_SPL_NO_STARTDOC_); return FALSE; }
    if (n && (!data || !tt_mem_readable(data, n))) { tt_set_last_error(data ? 998u : ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_print_job_write(h->job, data, n)) return FALSE;
    memcpy(written, &n, sizeof n);
    tt_ext_job_update_size((DWORD)tt_print_job_id(h->job), n);
    return TRUE;
}
static WINAPI BOOL tt_EndDocPrinter(HANDLE hp)
{
    handle_use h(hp);
    if (!h) return FALSE;
    if (!h->job) { tt_set_last_error(ERROR_SPL_NO_STARTDOC_); return FALSE; }
    tt_print_job *j = h->job;
    DWORD jid = (DWORD)tt_print_job_id(j);
    tt_wstr pname = h->p.name;
    h->job = nullptr; h->in_page = false;
    BOOL ok = tt_print_job_end(j);
    tt_ext_job_remove(jid);
    tt_ext_notify_printer_change(pname.c_str(), 0x400 /* PRINTER_CHANGE_DELETE_JOB */);
    return ok;
}
static WINAPI BOOL tt_AbortPrinter(HANDLE hp)
{
    handle_use h(hp);
    if (!h) return FALSE;
    if (!h->job) { tt_set_last_error(ERROR_SPL_NO_STARTDOC_); return FALSE; }
    DWORD jid = (DWORD)tt_print_job_id(h->job);
    tt_wstr pname = h->p.name;
    tt_print_job_abort(h->job);
    h->job = nullptr; h->in_page = false;
    tt_ext_job_remove(jid);
    tt_ext_notify_printer_change(pname.c_str(), 0x400 /* PRINTER_CHANGE_DELETE_JOB */);
    return TRUE;
}

/* dir under drive_c, opened component by component without following a symlink (a link the program planted would
 * put the spool file, or ScheduleJob's read/unlink, outside the prefix); walks dir's actual case from tt_prefix_path */
static int spool_dir_fd(const char *dir, bool create)
{
    char *root = (char *)malloc(4096);
    if (!root) { errno = ENOMEM; return -1; }
    if (!*tt_prefix_path(root, 4096, nullptr, "drive_c")) { free(root); errno = ENOENT; return -1; }
    size_t rlen = strlen(root);
    if (!dir || strncmp(dir, root, rlen) != 0 || dir[rlen] != '/') { free(root); errno = ENOENT; return -1; }
    int fd;
    do { fd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    free(root);
    if (fd < 0) return -1;
    const char *p = dir + rlen + 1;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *slash = strchr(p, '/');
        std::string comp = slash ? std::string(p, (size_t)(slash - p)) : std::string(p);
        if (comp.empty() || comp == "." || comp == "..") { close(fd); errno = EINVAL; return -1; }
        if (create) mkdirat(fd, comp.c_str(), 0755);   /* may already exist */
        int sub;
        do { sub = openat(fd, comp.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (sub < 0 && errno == EINTR);
        int e = errno; close(fd); errno = e;
        fd = sub;
        if (fd < 0) return -1;
        if (!slash) break;
        p = slash + 1;
    }
    return fd;
}
/* ---- AddJob / ScheduleJob: the program writes the spool file itself */
static BOOL add_job(HANDLE hp, DWORD level, void *buf, DWORD cb, DWORD *needed, bool wide)
{
    handle_use h(hp);
    if (!h) return FALSE;
    if (h->server) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    NTSTATUS pst = 0;
    if (!needed) { tt_set_last_error(RPC_X_NULL_REF_POINTER_); return FALSE; }
    if (!tt_probe_write_range(needed, sizeof(DWORD), &pst)) { tt_set_last_error(ERROR_INVALID_USER_BUFFER_); return FALSE; }
    if (level != 1) { tt_set_last_error(ERROR_INVALID_LEVEL_); return FALSE; }
    if ((!buf && cb) || (buf && cb && !tt_probe_write_range(buf, cb, &pst))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER_); return FALSE; }
    struct addjob_info_1 { void *Path; DWORD JobId; };
    /* the spool file lies in the spooler's directory, as on Windows (%SystemRoot%\System32\spool\PRINTERS\NNNNN.SPL;
     * exempt from WOW64 redirection), never in the host's $TMPDIR: that path named host directories to the program */
    struct FreeChar { char *p; ~FreeChar() { free(p); } } dir_buf{(char *)malloc(4096)};
    if (!dir_buf.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    char *dir = dir_buf.p;
    if (!*tt_prefix_path(dir, 4096, nullptr, "drive_c/windows/system32/spool/PRINTERS")) { tt_set_last_error(3 /* ERROR_PATH_NOT_FOUND */); return FALSE; }
    int dfd = spool_dir_fd(dir, true);
    if (dfd < 0) { tt_set_last_error(errno_error(errno)); return FALSE; }
    /* the name made in the opened directory itself (/proc/self/fd: no path component is looked up again) */
    std::string tmpl = "/proc/self/fd/" + std::to_string(dfd) + "/XXXXXX.SPL";
    int fd = mkostemps(&tmpl[0], 4, O_CLOEXEC);
    int e = errno;
    if (fd < 0) { close(dfd); tt_set_last_error(errno_error(e)); return FALSE; }
    close(fd);
    std::string base = tmpl.substr(tmpl.rfind('/') + 1);
    std::string spl = std::string(dir) + "/" + base;
    char *win = tt_unix_to_win(spl.c_str());
    tt_wstr wp = from_u8(win ? win : ""); free(win);
    packer pk(buf, cb, sizeof(addjob_info_1), wide);
    addjob_info_1 i = {};
    i.Path = pk.str(wp);
    *needed = (DWORD)pk.need;
    if (!pk.fits()) { unlinkat(dfd, base.c_str(), 0); close(dfd); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    close(dfd);
    i.JobId = (DWORD)next_job_id();
    memcpy(buf, &i, sizeof(i));
    h->added_jobs.push_back({ (int)i.JobId, spl });
    tt_job_record rec;
    rec.id = i.JobId;
    rec.printer = h->p.name;
    rec.document = wstr_of(u"Local Downlevel Document");
    rec.datatype = wstr_of(u"RAW");
    rec.print_processor = wstr_of(u"winprint");
    rec.driver = h->p.driver;
    rec.status = 0x8 /* JOB_STATUS_SPOOLING */;
    rec.dm = h->has_def_dm ? h->def_dm : h->dm;
    rec.spool_path = spl;
    UI("kernel32", GetSystemTime, void (WINAPI *)(tt_systemtime *));
    if (GetSystemTime_) GetSystemTime_(&rec.submitted);
    tt_ext_job_register(rec);
    tt_ext_notify_printer_change(h->p.name.c_str(), 0x100 /* PRINTER_CHANGE_ADD_JOB */);
    return TRUE;
}
static WINAPI BOOL tt_AddJobW(HANDLE h, DWORD level, BYTE *buf, DWORD cb, DWORD *needed) { return add_job(h, level, buf, cb, needed, true); }
static WINAPI BOOL tt_AddJobA(HANDLE h, DWORD level, BYTE *buf, DWORD cb, DWORD *needed) { return add_job(h, level, buf, cb, needed, false); }
static WINAPI BOOL tt_ScheduleJob(HANDLE hp, DWORD id)
{
    handle_use h(hp);
    if (!h) return FALSE;
    for (size_t i = 0; i < h->added_jobs.size(); i++) {
        if (h->added_jobs[i].id != (int)id) continue;
        std::string spl = h->added_jobs[i].path;
        h->added_jobs.erase(h->added_jobs.begin() + i);
        tt_ext_job_remove(id);
        /* open directory and file with O_NOFOLLOW at every component: a swapped PRINTERS dir or .SPL symlink
         * cannot escape the prefix, a FIFO cannot hang, and a device (Z:\dev\zero) cannot OOM/loop */
        size_t slash = spl.rfind('/');
        std::string sdir = slash != std::string::npos ? spl.substr(0, slash) : std::string();
        std::string base = slash != std::string::npos ? spl.substr(slash + 1) : std::string();
        int dfd = spool_dir_fd(sdir.c_str(), false);
        if (dfd < 0 || base.empty()) { if (dfd >= 0) close(dfd); tt_set_last_error(ERROR_FILE_NOT_FOUND_); return FALSE; }
        int in;
        do { in = openat(dfd, base.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC); } while (in < 0 && errno == EINTR);
        if (in < 0) { close(dfd); tt_set_last_error(ERROR_FILE_NOT_FOUND_); return FALSE; }
        struct stat st;
        if (fstat(in, &st) || !S_ISREG(st.st_mode) || st.st_size < 0) {
            close(in); unlinkat(dfd, base.c_str(), 0); close(dfd); tt_set_last_error(ERROR_FILE_NOT_FOUND_); return FALSE;
        }
        tt_print_job *j = tt_print_job_start(h->p.name.c_str(), &h->dm, nullptr, nullptr, true);
        bool ok = j != nullptr;
        tt::TryBuf b;
        if (ok && !b.resize(65536)) { ok = false; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY_); }
        for (uint64_t left = (uint64_t)st.st_size; ok && left > 0;) {
            size_t want = left < (uint64_t)b.size() ? (size_t)left : b.size();
            ssize_t n = read(in, b.data(), want);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) { ok = false; tt_set_last_error(errno_error(errno)); break; }
            if (n == 0) break;
            left -= (uint64_t)n;
            ok = tt_print_job_write(j, b.data(), (size_t)n);
        }
        close(in); unlinkat(dfd, base.c_str(), 0); close(dfd);
        if (!j) return FALSE;
        if (!ok) { DWORD e = tt_get_last_error(); tt_print_job_abort(j); tt_set_last_error(e); return FALSE; }
        return tt_print_job_end(j);
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

/* ---- internal hooks for src/winspool_ext.cpp */
bool tt_ws_is_valid_handle(HANDLE hp, bool *is_server, tt_printer_desc *out_desc, tt_devmodew *out_dm)
{
    handle_use h(hp);
    if (!h) return false;
    if (is_server) *is_server = h->server;
    if (out_desc) *out_desc = h->p;
    if (out_dm) *out_dm = h->dm;
    return true;
}
bool tt_ws_open_printer_handle(const tt_printer_desc &desc, const tt_devmodew *dm, HANDLE *out)
{
    if (!out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    prn_handle *h = new (std::nothrow) prn_handle();
    if (!h) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    h->server = false;
    h->p = desc;
    if (dm) h->dm = *dm; else default_devmode(desc, &h->dm);
    return publish_prn_handle(h, out);
}
bool tt_ws_reset_handle(HANDLE hp, const void *devmode, bool wide)
{
    handle_use h(hp);
    if (!h) return false;
    if (h->server) { tt_set_last_error(ERROR_INVALID_HANDLE); return false; }
    tt_devmodew raw_dm = {}, dm = {};
    bool ok_dm = devmode && copy_raw_devmode(devmode, wide, &raw_dm);
    if (!tt_printer_merge_devmode(h->p.name.c_str(), ok_dm ? &raw_dm : nullptr, &dm)) default_devmode(h->p, &dm);
    h->dm = dm;
    h->has_def_dm = ok_dm;
    h->def_dm = raw_dm;
    return true;
}
bool tt_ws_update_handle_desc(HANDLE hp, const tt_printer_desc &desc, const tt_devmodew *dm)
{
    handle_use h(hp);
    if (!h) return false;
    if (h->server) { tt_set_last_error(ERROR_INVALID_HANDLE); return false; }
    h->p = desc;
    if (dm) h->dm = *dm;
    return true;
}
bool tt_ws_abort_handle_job(HANDLE hp)
{
    handle_use h(hp);
    if (!h) return false;
    if (h->job) {
        DWORD jid = (DWORD)tt_print_job_id(h->job);
        tt_print_job_abort(h->job);
        h->job = nullptr; h->in_page = false;
        tt_ext_job_remove(jid);
    }
    return true;
}
bool tt_ws_read_handle(HANDLE hp, void *buf, DWORD cb, DWORD *read_out)
{
    handle_use h(hp);
    if (!h) return false;
    NTSTATUS st = 0;
    if (!read_out || !tt_probe_write_range(read_out, sizeof(DWORD), &st)) {
        tt_set_last_error(!read_out ? RPC_X_NULL_REF_POINTER_ : ERROR_INVALID_USER_BUFFER_);
        return false;
    }
    *read_out = 0;
    if (cb && (!buf || !tt_probe_write_range(buf, cb, &st))) {
        tt_set_last_error(!buf ? ERROR_INVALID_PARAMETER : ERROR_INVALID_USER_BUFFER_);
        return false;
    }
    if (!h->job || !h->job->f) { tt_set_last_error(ERROR_SPL_NO_STARTDOC_); return false; }
    fflush(h->job->f);
    size_t r = cb ? fread(buf, 1, cb, h->job->f) : 0;
    *read_out = (DWORD)r;
    return true;
}
bool tt_ws_seek_handle(HANDLE hp, int64_t dist, int64_t *new_pos, DWORD method)
{
    handle_use h(hp);
    if (!h) return false;
    if (!h->job || !h->job->f) { tt_set_last_error(ERROR_SPL_NO_STARTDOC_); return false; }
    if (new_pos && !tt_mem_writable(new_pos, sizeof(int64_t))) { tt_set_last_error(ERROR_INVALID_USER_BUFFER_); return false; }
    int whence = method == 0 ? SEEK_SET : method == 1 ? SEEK_CUR : method == 2 ? SEEK_END : -1;
    if (whence < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    fflush(h->job->f);
    if (fseeko(h->job->f, (off_t)dist, whence) != 0) { tt_set_last_error(errno_error(errno)); return false; }
    off_t pos = ftello(h->job->f);
    if (new_pos) *new_pos = (int64_t)pos;
    return true;
}
bool tt_ws_get_spool_path(HANDLE hp, std::string *path_out, DWORD *job_id_out)
{
    handle_use h(hp);
    if (!h) return false;
    if (h->job) {
        if (path_out) *path_out = !h->job->stage_path.empty() ? h->job->stage_path : h->job->path;
        if (job_id_out) *job_id_out = (DWORD)tt_print_job_id(h->job);
        return true;
    }
    if (!h->added_jobs.empty()) {
        if (path_out) *path_out = h->added_jobs.back().path;
        if (job_id_out) *job_id_out = (DWORD)h->added_jobs.back().id;
        return true;
    }
    tt_set_last_error(ERROR_SPL_NO_STARTDOC_);
    return false;
}
LONG tt_ws_document_properties(HWND owner, HANDLE hp, const WCHAR *device, void *out, const void *in, DWORD mode, bool wide)
{
    return document_properties(owner, hp, device, out, in, mode, wide);
}
int tt_ws_device_caps_a(LPCSTR device, LPCSTR port, WORD cap, LPSTR out, const void *dm)
{
    return tt_DeviceCapabilitiesA(device, port, cap, out, dm);
}
tt_wstr tt_ws_ask_output_file(const tt_wstr &title) { return ask_output_file(title); }
const char16_t *tt_ws_validate_env(const WCHAR *env, bool allow_all)
{
    if (allow_all && env) {
        size_t n = 0;
        if (!tt_safe_cwcsnlen(env, 128, &n) || n >= 128) { tt_set_last_error(ERROR_INVALID_ENVIRONMENT_); return nullptr; }
        if (n == 3 && same_name(wstr_of(u"all"), tt_wstr(env, n).c_str())) return u"all";
    }
    return validate_driver_env(env);
}
void tt_ws_default_devmode(const tt_printer_desc &p, tt_devmodew *dm) { default_devmode(p, dm); }
bool tt_ws_same_name(const tt_wstr &a, const WCHAR *b) { return same_name(a, b); }
tt_wstr tt_ws_from_acp(const char *s) { return from_acp(s); }
std::string tt_ws_to_acp(const tt_wstr &s) { return to_acp(s); }
tt_wstr tt_ws_from_u8(const char *s) { return from_u8(s); }
std::string tt_ws_to_u8(const tt_wstr &s) { return to_u8(s); }
bool tt_ws_is_builtin_form(const WCHAR *name) { return name && form_by_name(name) != nullptr; }

TT_EXPORTS("winspool.drv", winspool,
    TT_X(OpenPrinterW), TT_X(OpenPrinterA), TT_X(OpenPrinter2W), TT_X(OpenPrinter2A), TT_X(ClosePrinter),
    TT_X(EnumPrintersW), TT_X(EnumPrintersA), TT_X(GetPrinterW), TT_X(GetPrinterA),
    TT_X(GetPrinterDriverW), TT_X(GetPrinterDriverA),
    TT_X(GetDefaultPrinterW), TT_X(GetDefaultPrinterA), TT_X(SetDefaultPrinterW), TT_X(SetDefaultPrinterA),
    TT_X(DocumentPropertiesW), TT_X(DocumentPropertiesA), TT_X(AdvancedDocumentPropertiesW), TT_X(IsValidDevmodeW), TT_X(IsValidDevmodeA),
    TT_X(DeviceCapabilitiesW), TT_X(DeviceCapabilitiesA), TT_X(EnumFormsW), TT_X(EnumFormsA), TT_X(GetFormW), TT_X(GetFormA),
    TT_X(StartDocPrinterW), TT_X(StartDocPrinterA), TT_X(StartPagePrinter), TT_X(EndPagePrinter), TT_X(WritePrinter),
    TT_X(EndDocPrinter), TT_X(AbortPrinter), TT_X(AddJobW), TT_X(AddJobA), TT_X(ScheduleJob))
