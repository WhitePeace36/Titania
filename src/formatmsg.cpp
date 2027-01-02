/*
 * FormatMessageA/W.
 *
 * Message sources: a string (FROM_STRING), a module's RT_MESSAGETABLE resource (FROM_HMODULE; the
 * builtin ntdll serves NTSTATUS texts, kernel32/kernelbase the system table), the system table
 * (FROM_SYSTEM: Win32 errors, HRESULTs; HRESULT_FROM_WIN32 codes map to their Win32 text). The
 * system tables are generated (gen/gen_messages.py -> messages.inc) and are English (0x409).
 *
 * Formatting follows Windows: inserts %1..%99 with an optional !printf format! ("!s!" by default;
 * '*' width/precision take further arguments), %0 ends the output, %n and %r are hard line breaks,
 * %t a tab, %x any other character x; a regular line break in the message becomes CRLF, or a space
 * when a width is given (the low byte of the flags), and width 1..254 wraps lines.
 * IGNORE_INSERTS keeps inserts (and everything but %0 %n %r %t) literally. Arguments come from a
 * DWORD_PTR array (ARGUMENT_ARRAY) or from the caller's va_list, one pointer-sized slot each
 * (a 64-bit I64 insert takes two slots on x86, low half first).
 * ALLOCATE_BUFFER allocates with LocalAlloc (tt_local_alloc): the caller frees with LocalFree.
 */
#include "titania.h"
#include "module_lookup.h"
#include "nls.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include <limits.h>
#include <string>
#include <unordered_map>
#include <vector>

extern void tt_relay_dump(int n);

namespace {
struct tt_message { DWORD id; const char *text; };
#include "messages.inc"

/* WinINet / WinHTTP module message table (12000-range IDs; served only for FROM_HMODULE
 * on wininet.dll / winhttp.dll, never FROM_SYSTEM). Must stay sorted ascending by id. */
static const tt_message inet_messages[] = {
    { 12001, "No more Internet handles can be allocated.\r\n" },
    { 12002, "The operation timed out.\r\n" },
    { 12003, "The server returned extended information.\r\n" },
    { 12004, "An internal error occurred in the Internet extensions.\r\n" },
    { 12005, "The URL is invalid.\r\n" },
    { 12006, "The URL does not use a recognized protocol.\r\n" },
    { 12007, "The server name or address could not be resolved.\r\n" },
    { 12008, "The requested protocol could not be located.\r\n" },
    { 12009, "The option is invalid.\r\n" },
    { 12010, "The length is incorrect for the option type.\r\n" },
    { 12011, "The option value cannot be set.\r\n" },
    { 12012, "Internet support has been shut down.\r\n" },
    { 12013, "The user name was not allowed.\r\n" },
    { 12014, "The password was not allowed.\r\n" },
    { 12015, "The login request was denied.\r\n" },
    { 12016, "The requested operation is invalid.\r\n" },
    { 12017, "The operation was canceled.\r\n" },
    { 12018, "The supplied handle is the wrong type for the requested operation.\r\n" },
    { 12019, "The handle is in the wrong state for the requested operation.\r\n" },
    { 12020, "The request cannot be made on a proxy.\r\n" },
    { 12021, "The registry value could not be found.\r\n" },
    { 12022, "The registry parameter was incorrect.\r\n" },
    { 12023, "Direct Internet access is not available.\r\n" },
    { 12024, "No context value was supplied.\r\n" },
    { 12025, "No status callback was supplied.\r\n" },
    { 12026, "There are outstanding requests.\r\n" },
    { 12027, "The information format is incorrect.\r\n" },
    { 12028, "The requested item could not be found.\r\n" },
    { 12029, "A connection with the server could not be established.\r\n" },
    { 12030, "The connection with the server was terminated abnormally.\r\n" },
    { 12031, "The connection with the server was reset.\r\n" },
    { 12032, "The request must be resent.\r\n" },
    { 12033, "The proxy request is invalid.\r\n" },
    { 12034, "User interaction is required to complete the operation.\r\n" },
    { 12036, "The handle already exists.\r\n" },
    { 12037, "The date in the certificate is invalid or has expired.\r\n" },
    { 12038, "The host name in the certificate is invalid or does not match.\r\n" },
    { 12039, "A redirect request will change a non-secure to a secure connection.\r\n" },
    { 12040, "A redirect request will change a secure to a non-secure connection.\r\n" },
    { 12041, "Mixed secure and non-secure content.\r\n" },
    { 12042, "The form is being submitted over a non-secure connection.\r\n" },
    { 12043, "The data is being submitted over a non-secure connection.\r\n" },
    { 12044, "A certificate is required to complete client authentication.\r\n" },
    { 12045, "The certificate authority is invalid or incorrect.\r\n" },
    { 12046, "Client authorization is not set up on this computer.\r\n" },
    { 12047, "The asynchronous thread could not be started.\r\n" },
    { 12048, "A redirect request changed the scheme.\r\n" },
    { 12049, "Another thread has a dialog box in progress.\r\n" },
    { 12050, "The dialog box should be retried.\r\n" },
    { 12052, "The data being submitted to an SSL connection is being redirected to a non-SSL connection.\r\n" },
    { 12053, "The request requires a CD-ROM to be inserted.\r\n" },
    { 12054, "The requested resource requires Fortezza authentication.\r\n" },
    { 12055, "The SSL certificate contains errors.\r\n" },
    { 12056, "The SSL certificate was not checked for revocation.\r\n" },
    { 12057, "It was not possible to connect to the revocation server or a definitive response could not be obtained.\r\n" },
    { 12060, "HSTS redirect is required.\r\n" },
    { 12062, "The SSL certificate uses a weak signature.\r\n" },
    { 12100, "This method cannot be called before Open.\r\n" },
    { 12101, "This method cannot be called before Send.\r\n" },
    { 12102, "This method cannot be called after Send.\r\n" },
    { 12103, "This method cannot be called after Open.\r\n" },
    { 12110, "There is already an FTP request in progress on this session.\r\n" },
    { 12111, "The FTP session was terminated.\r\n" },
    { 12112, "Passive mode is not available on the server.\r\n" },
    { 12150, "The requested header was not found.\r\n" },
    { 12151, "The server did not return any headers.\r\n" },
    { 12152, "The server returned an invalid or unrecognized response.\r\n" },
    { 12153, "The supplied HTTP header is invalid.\r\n" },
    { 12154, "The request for an HTTP header is invalid.\r\n" },
    { 12155, "The HTTP header already exists.\r\n" },
    { 12156, "The HTTP redirect request failed.\r\n" },
    { 12157, "An error occurred in the secure channel support.\r\n" },
    { 12158, "Unable to write the file to the cache.\r\n" },
    { 12159, "The TCP/IP protocol is not installed.\r\n" },
    { 12160, "The HTTP request was not redirected.\r\n" },
    { 12161, "The HTTP cookie requires confirmation.\r\n" },
    { 12162, "The HTTP cookie was declined by the server.\r\n" },
    { 12163, "The Internet connection has been lost.\r\n" },
    { 12164, "The server is unreachable.\r\n" },
    { 12165, "The proxy server is unreachable.\r\n" },
    { 12166, "An error occurred in the proxy auto-configuration script.\r\n" },
    { 12167, "The proxy auto-configuration script could not be downloaded.\r\n" },
    { 12168, "The HTTP redirect request must be confirmed by the user.\r\n" },
    { 12169, "The SSL certificate is invalid.\r\n" },
    { 12170, "The SSL certificate has been revoked.\r\n" },
    { 12171, "The function failed the security check.\r\n" },
    { 12172, "WinHTTP is not initialized.\r\n" },
    { 12173, "The MSN SSPI package is required.\r\n" },
    { 12174, "The login request was denied.\r\n" },
    { 12175, "Content decoding failed.\r\n" },
    { 12176, "The proxy auto-configuration script type is not supported.\r\n" },
    { 12177, "An error occurred executing the proxy auto-configuration script.\r\n" },
    { 12178, "The WinHTTP Web Proxy Auto-Discovery Service encountered an error.\r\n" },
    { 12179, "The certificate is not valid for the requested usage.\r\n" },
    { 12180, "The Proxy Auto-configuration URL was not found.\r\n" },
    { 12181, "The number of response headers exceeded the limit.\r\n" },
    { 12182, "The size of the response headers exceeded the limit.\r\n" },
    { 12183, "The size of the chunked encoding header exceeded the limit.\r\n" },
    { 12184, "The response drain size exceeded the limit.\r\n" },
    { 12185, "The client certificate has no associated private key.\r\n" },
    { 12186, "The application does not have access to the client certificate private key.\r\n" },
    { 12187, "A client certificate is required by the proxy.\r\n" },
    { 12188, "A security error occurred with the proxy server.\r\n" },
};

constexpr DWORD F_ALLOCATE = 0x100, F_IGNORE = 0x200, F_STRING = 0x400, F_HMODULE = 0x800, F_SYSTEM = 0x1000,
                F_ARRAY = 0x2000, F_WIDTH = 0xFF;
constexpr DWORD E_MR_MID_NOT_FOUND = 317, E_RES_TYPE = 1813, E_RES_LANG = 1815, E_NO_WORK = 235,
    E_MUI_NOT_LOADED = 15100 /* ERROR_MUI_FILE_NOT_LOADED */;

const char *table_find(const tt_message *t, size_t n, DWORD id)
{
    size_t lo = 0, hi = n;
    while (lo < hi) { size_t m = (lo + hi) / 2; if (t[m].id == id) return t[m].text; if (t[m].id < id) lo = m + 1; else hi = m; }
    return nullptr;
}
const char *system_message(DWORD id)
{
    const char *s = table_find(system_messages, sizeof system_messages / sizeof *system_messages, id);
    if (!s && (id & 0xFFFF0000) == 0x80070000) s = table_find(system_messages, sizeof system_messages / sizeof *system_messages, id & 0xFFFF);
    if (!s && (id & 0x10000000)) s = table_find(ntdll_messages, sizeof ntdll_messages / sizeof *ntdll_messages, id & ~0x10000000u);
    return s;
}
/* The system tables exist in English only; mask to 16-bit LANGID and accept any English sublanguage
 * (en-GB 0x0809, en-AU 0x0C09, en-CA 0x1009, etc.), and the display language Titania reports: a Windows in that
 * language has the texts, so a program that asks for them gets the English ones, not an empty error text. */
bool english_ok(DWORD lang)
{
    WORD primary = (WORD)lang & 0x3FF;
    return primary == 0 /* LANG_NEUTRAL / USER_DEFAULT / SYSTEM_DEFAULT */ || primary == 9 /* LANG_ENGLISH */ ||
           (WORD)lang == (WORD)tt_nls_lcid(tt_nls_ui());   /* (not its sister languages: recorded, 0809 on en-US is 15100) */
}

#define API_FN(dll, name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "" dll, "" name); })
#define K32_FN(name, ...) API_FN("kernel32", name, __VA_ARGS__)

struct MESSAGE_RESOURCE_ENTRY_ {
    WORD Length;
    WORD Flags;
    uint8_t Text[1];
};
struct MESSAGE_RESOURCE_BLOCK_ {
    DWORD LowId;
    DWORD HighId;
    DWORD OffsetToEntries;
};
static_assert(sizeof(MESSAGE_RESOURCE_BLOCK_) == 12, "MESSAGE_RESOURCE_BLOCK size");
static_assert(offsetof(MESSAGE_RESOURCE_ENTRY_, Text) == 4, "MESSAGE_RESOURCE_ENTRY::Text");

/* Bounds-checked lookup in an RT_MESSAGETABLE resource buffer (unaligned-safe, guards against
 * corrupt/truncated tables and zero-length entries that would otherwise spin). */
const MESSAGE_RESOURCE_ENTRY_ *find_message_entry(const uint8_t *d, size_t res_size, DWORD id)
{
    NTSTATUS pst = 0;
    if (!d || res_size < 4 || !tt_probe_read_range(d, res_size, &pst)) return nullptr;
    DWORD nblocks = 0;
    memcpy(&nblocks, d, 4);
    if (nblocks > (res_size - 4) / 12) return nullptr;
    for (DWORD i = 0; i < nblocks; i++) {
        DWORD lo = 0, hi = 0, off = 0;
        memcpy(&lo, d + 4 + (size_t)i * 12, 4);
        memcpy(&hi, d + 4 + (size_t)i * 12 + 4, 4);
        memcpy(&off, d + 4 + (size_t)i * 12 + 8, 4);
        if (id < lo || id > hi) continue;
        size_t pos = off;
        for (DWORD k = lo; ; k++) {
            if (pos > res_size || res_size - pos < 4) return nullptr;
            WORD len = 0;
            memcpy(&len, d + pos, 2);
            if (len < 4 || (size_t)len > res_size - pos) return nullptr;
            if (k == id) return (const MESSAGE_RESOURCE_ENTRY_ *)(d + pos);
            pos += len;
        }
    }
    return nullptr;
}

pthread_mutex_t builtin_msg_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<const char *, const MESSAGE_RESOURCE_ENTRY_ *> builtin_msg_cache;

const MESSAGE_RESOURCE_ENTRY_ *builtin_message_entry(const char *text)
{
    if (!text) return nullptr;
    pthread_mutex_lock(&builtin_msg_lock);
    auto it = builtin_msg_cache.find(text);
    if (it != builtin_msg_cache.end()) {
        const MESSAGE_RESOURCE_ENTRY_ *e = it->second;
        pthread_mutex_unlock(&builtin_msg_lock);
        return e;
    }
    /* Synthesize MESSAGE_RESOURCE_UNICODE (Flags = 1, UTF-16LE), matching native Windows ntdll/kernelbase. */
    size_t slen = strlen(text);
    if (slen > 0x7FF0) slen = 0x7FF0;
    size_t total = (4 + (slen + 1) * 2 + 3) & ~(size_t)3;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    const MESSAGE_RESOURCE_ENTRY_ *e = nullptr;
    if (buf) {
        if (!tt::try_hash_insert_probe(builtin_msg_cache)) {
            free(buf);
        } else {
            WORD len16 = (WORD)total, flags16 = 1 /* MESSAGE_RESOURCE_UNICODE */;
            memcpy(buf, &len16, 2);
            memcpy(buf + 2, &flags16, 2);
            for (size_t i = 0; i < slen; i++) {
                uint16_t ch = (uint8_t)text[i];
                memcpy(buf + 4 + i * 2, &ch, 2);
            }
            e = (const MESSAGE_RESOURCE_ENTRY_ *)buf;
            builtin_msg_cache[text] = e;
        }
    }
    pthread_mutex_unlock(&builtin_msg_lock);
    return e;
}

/* a message out of a module's message table: UTF-16 in *out; 0 or the error */
DWORD module_message(HMODULE h, DWORD id, DWORD lang, std::u16string *out, bool *ascii_table, const char **ascii)
{
    *ascii = nullptr;
    HMODULE res_mod = h;
    HMODULE h_clean = (HMODULE)((uintptr_t)h & ~(uintptr_t)3);
    if (!h || h_clean) {
        tt::module_loc loc = h_clean ? tt::locate_module_by_addr(h_clean) : tt::locate_module_locked(tt_main_module);
        if (!loc.found) {
            if (!h) return E_RES_TYPE;
            /* Non-NULL unregistered handle may be a manually-mapped PE: let FindResourceExW probe it. */
        } else if (loc.builtin) {
            bool nt = !strcmp(loc.name, "ntdll.dll"), sys = !strcmp(loc.name, "kernel32.dll") || !strcmp(loc.name, "kernelbase.dll");
            bool inet = !strcmp(loc.name, "wininet.dll") || !strcmp(loc.name, "winhttp.dll");
            if (!nt && !sys && !inet) return E_RES_TYPE;
            if (!english_ok(lang)) return E_RES_LANG;
            *ascii = nt ? table_find(ntdll_messages, sizeof ntdll_messages / sizeof *ntdll_messages, id)
                   : inet ? table_find(inet_messages, sizeof inet_messages / sizeof *inet_messages, id)
                          : system_message(id);
            *ascii_table = true;
            return *ascii ? 0 : E_MR_MID_NOT_FOUND;
        } else if (((uintptr_t)h & 3) == 0) {
            res_mod = (HMODULE)loc.base;
        }
    }
    auto find = K32_FN("FindResourceExW", HANDLE (WINAPI *)(HMODULE, LPCWSTR, LPCWSTR, WORD));
    auto load = K32_FN("LoadResource", void *(WINAPI *)(HMODULE, HANDLE));
    auto szof = K32_FN("SizeofResource", DWORD (WINAPI *)(HMODULE, HANDLE));
    auto lasterr = K32_FN("GetLastError", DWORD (WINAPI *)(void));
    HANDLE r = find(res_mod, (LPCWSTR)(uintptr_t)11 /* RT_MESSAGETABLE */, (LPCWSTR)(uintptr_t)1, (WORD)lang);
    if (!r) { DWORD e = lasterr(); return e == E_RES_LANG || e == 1812 /* ERROR_RESOURCE_DATA_NOT_FOUND: no resources */ ? e : E_RES_TYPE; }
    const uint8_t *d = (const uint8_t *)load(res_mod, r);
    DWORD res_size = szof ? szof(res_mod, r) : 0;
    if (!d || !res_size) return E_RES_TYPE;
    const MESSAGE_RESOURCE_ENTRY_ *ent = find_message_entry(d, res_size, id);
    if (!ent) return E_MR_MID_NOT_FOUND;
    WORD len = 0, flags = 0;
    memcpy(&len, ent, 2);
    memcpy(&flags, (const uint8_t *)ent + 2, 2);
    const uint8_t *t = (const uint8_t *)ent + 4;
    size_t n = len >= 4 ? (size_t)len - 4 : 0;
    out->clear();
    if (flags & 1) {
        for (size_t j = 0; j + 1 < n; j += 2) {
            char16_t ch = 0;
            memcpy(&ch, t + j, 2);
            if (!ch) break;
            out->push_back(ch);
        }
    } else {
        WCHAR *w = tt_acp2w(std::string((const char *)t, strnlen((const char *)t, n)).c_str(), -1);
        if (w) { for (WCHAR *p = w; *p; p++) out->push_back(*p); free(w); }
    }
    *ascii_table = false;
    return 0;
}

/* ---- the formatter, on char16_t; the A version converts in and out ---- */
struct args_t {
    const ULONG_PTR *slots;         /* ARGUMENT_ARRAY: argument i (1-based) is slots[i - 1] */
    const ULONG_PTR **va_ptr;       /* va_list mode: cursor advanced as args are pulled */
    std::vector<ULONG_PTR> cache;   /* va_list mode: 1-based cached insert values */
    bool is_array;
    bool safe_probe = false;        /* RtlFormatMessageEx: return STATUS_ACCESS_VIOLATION on bad guest memory */
    bool faulted = false;
    bool oom = false;
    bool read_slot(size_t idx, ULONG_PTR *out)
    {
        if (!safe_probe) { *out = slots[idx]; return true; }
        if (!tt_peek_copy(out, slots + idx, sizeof *out)) { faulted = true; return false; }
        return true;
    }
    bool pull_va(ULONG_PTR *out)
    {
        if (!safe_probe) { *out = *(*va_ptr)++; return true; }
        const ULONG_PTR *cur = nullptr;
        if (!tt_peek_copy(&cur, va_ptr, sizeof cur) || !cur ||
            !tt_peek_copy(out, cur, sizeof *out)) {
            faulted = true;
            return false;
        }
        const ULONG_PTR *next = cur + 1;
        if (!tt_poke_copy(va_ptr, &next, sizeof next)) {
            faulted = true;
            return false;
        }
        return true;
    }
    bool get_insert(unsigned n, ULONG_PTR *out)
    {
        while (cache.size() < n) {
            ULONG_PTR val = 0;
            if (!pull_va(&val)) return false;
            cache.push_back(val);
        }
        *out = cache[n - 1];
        return true;
    }
};

void put_num(std::u16string *o, const char *fmt_flags, int width, int prec, bool have_w, bool have_p, const char *len, char conv, unsigned long long v)
{
    char f[32], buf[128];
    int fn = snprintf(f, sizeof f, "%%%s%s%s%s%c", fmt_flags, have_w ? "*" : "", have_p ? ".*" : "", len, conv);
    if (fn < 0 || fn >= (int)sizeof f) return;
    int n;
    if (!strcmp(len, "ll")) {
        if (have_w && have_p) n = snprintf(buf, sizeof buf, f, width, prec, (unsigned long long)v);
        else if (have_w) n = snprintf(buf, sizeof buf, f, width, (unsigned long long)v);
        else if (have_p) n = snprintf(buf, sizeof buf, f, prec, (unsigned long long)v);
        else n = snprintf(buf, sizeof buf, f, (unsigned long long)v);
    } else if (!strcmp(len, "h")) {
        unsigned short s = (unsigned short)v;
        if (have_w && have_p) n = snprintf(buf, sizeof buf, f, width, prec, s);
        else if (have_w) n = snprintf(buf, sizeof buf, f, width, s);
        else if (have_p) n = snprintf(buf, sizeof buf, f, prec, s);
        else n = snprintf(buf, sizeof buf, f, s);
    } else {
        unsigned int u = (unsigned int)v;
        if (have_w && have_p) n = snprintf(buf, sizeof buf, f, width, prec, u);
        else if (have_w) n = snprintf(buf, sizeof buf, f, width, u);
        else if (have_p) n = snprintf(buf, sizeof buf, f, prec, u);
        else n = snprintf(buf, sizeof buf, f, u);
    }
    for (int i = 0; i < n && i < (int)sizeof buf - 1; i++) o->push_back((unsigned char)buf[i]);
}

void put_str(std::u16string *o, const std::u16string &s, bool left, int width, int prec)
{
    size_t n = s.size();
    if (prec >= 0 && (size_t)prec < n) n = (size_t)prec;
    size_t pad = width > 0 && (size_t)width > n ? (size_t)width - n : 0;
    if (!left) o->append(pad, u' ');
    o->append(s, 0, n);
    if (left) o->append(pad, u' ');
}

/* one insert's text. narrow_default: the A function ("!s!" is a narrow string) */
bool format_insert(const char16_t *&p, unsigned n, args_t &a, unsigned *last, bool narrow_default, std::u16string *o)
{
    std::string fl, len; int width = 0, prec = -1; bool have_w = false, have_p = false, star_w = false, star_p = false;
    char conv = 's';
    char16_t raw_conv = u's';
    bool have_spec = false;
    std::u16string tail;
    if (*p == u'!') {
        have_spec = true;
        const char16_t *q = p + 1;
        const char16_t *q_end = q;
        unsigned stars = 0;
        while (*q_end && *q_end != u'!') {
            if (*q_end == u'*') stars++;
            q_end++;
        }
        if (!*q_end) return false;
        size_t spec_len = (size_t)(q_end - q);
        if (spec_len > 30 || stars > 2) return false;   /* Win11: 32-WCHAR internal spec buffer ("%" + spec + NUL) and <= 2 '*' */
        p = q_end + 1;
        if (spec_len == 0) return true;                 /* "%1!!" prints nothing */
        unsigned nflags = 0;
        while (q < q_end && (*q == u'-' || *q == u'+' || *q == u' ' || *q == u'#' || *q == u'0')) {
            if (++nflags > 16) return false;
            char ch = (char)*q++;
            if (fl.find(ch) == std::string::npos) fl += ch;
        }
        if (q < q_end && *q == u'*') { star_w = have_w = true; q++; }
        else while (q < q_end && *q >= u'0' && *q <= u'9') {
            if (width <= 1000000) width = width * 10 + (*q - u'0');
            q++; have_w = true;
        }
        if (q < q_end && *q == u'.') {
            q++; have_p = true; prec = 0;
            if (q < q_end && *q == u'*') { star_p = true; q++; }
            else while (q < q_end && *q >= u'0' && *q <= u'9') {
                if (prec <= 1000000) prec = prec * 10 + (*q - u'0');
                q++;
            }
        }
        /* size prefixes */
        if (q + 3 <= q_end && q[0] == u'I' && q[1] == u'6' && q[2] == u'4') { len = "ll"; q += 3; }
        else if (q + 3 <= q_end && q[0] == u'I' && q[1] == u'3' && q[2] == u'2') { len = ""; q += 3; }
        else if (q < q_end && q[0] == u'I') { len = sizeof(void *) == 8 ? "ll" : ""; q++; }
        else if (q + 2 <= q_end && q[0] == u'l' && q[1] == u'l') { len = "l"; q += 2; }
        else if (q < q_end && (q[0] == u'h' || q[0] == u'l' || q[0] == u'w' || q[0] == u'L')) len = (char)*q++;
        if (q >= q_end) return true;
        raw_conv = *q++;
        conv = raw_conv < 0x80 ? (char)raw_conv : '\x7f';   /* no truncation into a known conversion */
        if (q < q_end) tail.assign(q, q_end);
    }
    bool known_conv = conv == 's' || conv == 'S' || conv == 'c' || conv == 'C' ||
                      conv == 'd' || conv == 'i' || conv == 'u' || conv == 'x' || conv == 'X' || conv == 'o' ||
                      conv == 'p' || conv == 'e' || conv == 'E' || conv == 'f' || conv == 'g' || conv == 'G';
    if (have_spec && !known_conv) {
        o->push_back(raw_conv);
        if (!tail.empty()) *o += tail;
        return true;
    }
    if (a.is_array) {
        if (!a.slots) return false;
    } else {
        if (!a.va_ptr) return false;
        const ULONG_PTR *cur = nullptr;
        if (a.safe_probe) {
            if (!tt_peek_copy(&cur, a.va_ptr, sizeof cur)) { a.faulted = true; return false; }
        } else {
            cur = *a.va_ptr;
        }
        if (!cur) return false;
    }
    bool is_float = conv == 'e' || conv == 'E' || conv == 'f' || conv == 'g' || conv == 'G';
    ULONG_PTR v = 0;
    unsigned long long v64 = 0;
    if (a.is_array) {
        /* arguments: the first at n, '*' extras and the value after the furthest one used so far */
        unsigned idx = n;
        auto next = [&](bool first, ULONG_PTR *out) -> bool {
            if (!first) idx = (idx > *last ? idx : *last) + 1;
            *last = idx > *last ? idx : *last;
            return a.read_slot(idx - 1, out);
        };
        bool first = true;
        if (star_w) {
            ULONG_PTR wv = 0;
            if (!next(first, &wv)) return false;
            width = (int)wv; first = false;
            if (width < 0) { if (fl.find('-') == std::string::npos) fl += '-'; width = width == INT_MIN ? 0 : -width; }
        }
        if (star_p) {
            ULONG_PTR pv = 0;
            if (!next(first, &pv)) return false;
            prec = (int)pv; first = false;
        }
        if (!next(first, &v)) return false;
        v64 = v;
        if ((len == "ll" || is_float) && sizeof(ULONG_PTR) == 4) {
            ULONG_PTR hi = 0;
            if (!a.read_slot(idx, &hi)) return false;
            if (idx + 1 > *last) *last = idx + 1;
            v64 = (unsigned long long)hi << 32 | v;
        }
    } else {
        /* Windows va_list semantics: first slot uses cached insert[n]; a second '*' pulls from va_list
         * into the next cache slot; the formatted value after any '*' pulls directly from va_list. */
        bool first = true;
        if (star_w) {
            ULONG_PTR wv = 0;
            if (!a.get_insert(n, &wv)) return false;
            width = (int)wv;
            first = false;
            if (width < 0) { if (fl.find('-') == std::string::npos) fl += '-'; width = width == INT_MIN ? 0 : -width; }
        }
        if (star_p) {
            if (first) {
                ULONG_PTR pv = 0;
                if (!a.get_insert(n, &pv)) return false;
                prec = (int)pv; first = false;
            } else {
                ULONG_PTR pv = 0;
                if (!a.pull_va(&pv)) return false;
                a.cache.push_back(pv); prec = (int)pv;
            }
        }
        if (first) {
            if (!a.get_insert(n, &v)) return false;
        } else {
            if (!a.pull_va(&v)) return false;
        }
        v64 = v;
        if ((len == "ll" || is_float) && sizeof(ULONG_PTR) == 4) {
            ULONG_PTR hi = 0;
            if (first) {
                if (!a.get_insert(n + 1, &hi)) return false;
            } else {
                if (!a.pull_va(&hi)) return false;
            }
            v64 = (unsigned long long)hi << 32 | v;
        }
    }
    bool left = fl.find('-') != std::string::npos;
    switch (conv) {
    case 's': case 'S': {
        bool wide = conv == 'S' ? narrow_default : !narrow_default;
        if (len == "l" || len == "w") wide = true;
        if (len == "h") wide = false;
        std::u16string s;
        if (!v) s = u"(null)";
        else if (a.safe_probe) {
            if (wide) {
                size_t slen = 0;
                if (!tt_safe_cwcsnlen((const WCHAR *)v, 0x3FFFFFFF, &slen)) { a.faulted = true; return false; }
                if (!tt::try_str_reset_resize(s, slen)) { a.oom = true; return false; }
                if (slen && !tt_peek_copy(s.data(), (const void *)v, slen * sizeof(WCHAR))) { a.faulted = true; return false; }
            } else {
                size_t slen = 0;
                if (!tt_safe_cstrnlen((const char *)v, 0x3FFFFFFF, &slen)) { a.faulted = true; return false; }
                std::string nb;
                if (!tt::try_str_reset_resize(nb, slen)) { a.oom = true; return false; }
                if (slen && !tt_peek_copy(nb.data(), (const void *)v, slen)) { a.faulted = true; return false; }
                if (slen) {
                    WCHAR *w = tt_acp2w(nb.c_str(), (int)slen);
                    if (!w) { a.oom = true; return false; }
                    size_t wlen = tt_wcslen(w);
                    if (!tt::try_str_reset_resize(s, wlen)) { free(w); a.oom = true; return false; }
                    if (wlen) memcpy(s.data(), w, wlen * sizeof(WCHAR));
                    free(w);
                }
            }
        }
        else if (wide) for (const char16_t *w = (const char16_t *)v; *w; w++) s.push_back(*w);
        else { WCHAR *w = tt_acp2w((const char *)v, -1); for (WCHAR *t = w; t && *t; t++) s.push_back(*t); free(w); }   /* the ANSI code page */
        put_str(o, s, left, width, have_p ? prec : -1);
        break;
    }
    case 'c': case 'C': {
        bool wide = conv == 'C' ? narrow_default : !narrow_default;
        if (len == "l" || len == "w") wide = true;
        if (len == "h") wide = false;
        std::u16string s(1, wide ? (char16_t)(v & 0xFFFF) : (char16_t)(unsigned char)(v & 0xFF));
        if (!wide && (v & 0xFF) >= 0x80) { char c = (char)v; WCHAR w; if (tt_acp_to_utf16(&c, 1, &w, 1) == 1) s[0] = (char16_t)w; }   /* the ANSI code page */
        put_str(o, s, left, width, -1);
        break;
    }
    case 'd': case 'i': case 'u': case 'x': case 'X': case 'o': {
        const char *l = len == "ll" ? "ll" : len == "h" ? "h" : "";
        put_num(o, fl.c_str(), width, prec, have_w, have_p, l, conv, !strcmp(l, "ll") ? v64 : (unsigned long long)v);
        break;
    }
    case 'p': {
        char buf[32]; snprintf(buf, sizeof buf, sizeof(void *) == 8 ? "%016llX" : "%08llX", (unsigned long long)v);
        std::u16string s; for (char *c = buf; *c; c++) s.push_back((unsigned char)*c);
        put_str(o, s, left, width, -1);
        break;
    }
    case 'e': case 'E': case 'f': case 'g': case 'G': {
        double dv; memcpy(&dv, &v64, sizeof dv);
        char f[32], buf[256];
        int fn = snprintf(f, sizeof f, "%%%s%s%s%c", fl.c_str(), have_w ? "*" : "", have_p ? ".*" : "", conv);
        if (fn < 0 || fn >= (int)sizeof f) return false;
        int k = have_w && have_p ? snprintf(buf, sizeof buf, f, width, prec, dv) : have_w ? snprintf(buf, sizeof buf, f, width, dv) : have_p ? snprintf(buf, sizeof buf, f, prec, dv) : snprintf(buf, sizeof buf, f, dv);
        for (int i = 0; i < k && i < (int)sizeof buf - 1; i++) o->push_back((unsigned char)buf[i]);
        break;
    }
    default: break;
    }
    if (!tail.empty()) *o += tail;
    return true;
}

/* line output with wrapping at `width` (0: none) */
struct emitter {
    std::u16string out, line;
    std::vector<uint8_t> brk;   /* 1 where line[i] is an unescaped breakable space */
    unsigned width;
    bool pending_wrap = false;
    void flush_pending()
    {
        if (pending_wrap) { out += line; out += u"\r\n"; line.clear(); brk.clear(); pending_wrap = false; }
    }
    void ch(char16_t c, bool breakable = true)
    {
        if (pending_wrap) {
            flush_pending();
            if (breakable && c == u' ') return;   /* consume the space immediately following an overflowing insert */
        }
        line.push_back(c);
        brk.push_back((breakable && c == u' ') ? 1u : 0u);
        if (width && line.size() >= width) wrap();
    }
    size_t last_break(size_t limit) const
    {
        for (size_t i = limit; i > 0; i--) if (brk[i - 1]) return i - 1;
        return std::u16string::npos;
    }
    void wrap()
    {
        size_t k = last_break(line.size());
        if (k == std::u16string::npos) { out += line; out += u"\r\n"; line.clear(); brk.clear(); return; }
        bool only_tabs = true;
        for (size_t j = k + 1; j < line.size(); j++) if (line[j] != u'\t') { only_tabs = false; break; }
        if (only_tabs) k = line.size() - 1;
        size_t e = k;
        while (e > 0 && (line[e - 1] == u' ' || line[e - 1] == u'\t')) e--;
        out.append(line, 0, e); out += u"\r\n";
        line.erase(0, k + 1);
        brk.erase(brk.begin(), brk.begin() + (ptrdiff_t)(k + 1));
    }
    /* Win11: an insert is never split or broken at its own spaces, but wraps at a space before it if needed */
    void insert(const std::u16string &s)
    {
        flush_pending();
        size_t pre = line.size();
        line += s;
        brk.resize(line.size(), 0u);
        if (width && line.size() >= width) {
            if (pre > 0) {
                size_t k = last_break(pre);
                if (k != std::u16string::npos) {
                    size_t e = k;
                    while (e > 0 && (line[e - 1] == u' ' || line[e - 1] == u'\t')) e--;
                    out.append(line, 0, e); out += u"\r\n";
                    line.erase(0, k + 1);
                    brk.erase(brk.begin(), brk.begin() + (ptrdiff_t)(k + 1));
                }
            }
            if (line.size() >= width) pending_wrap = true;
        }
    }
    void hard(const char16_t *b) { flush_pending(); out += line; line.clear(); brk.clear(); out += b; }
    std::u16string done() { flush_pending(); out += line; line.clear(); brk.clear(); return out; }
};

/* returns false with *err; stop_limit > 0 stops once emitted chars >= stop_limit (so FormatMessageW
 * does not consume further va_list args past an overflowing caller buffer) and still fills *res. */
bool format(const std::u16string &msg, DWORD flags, args_t *a, bool narrow, std::u16string *res, DWORD *err, bool has_width_override = false, ULONG width_override = 0, size_t stop_limit = 0, bool *overflow_from_insert = nullptr)
{
    unsigned w = has_width_override ? width_override : (flags & F_WIDTH);
    bool ignore_breaks = has_width_override ? (w == 0xFFFFFFFFu) : (w == F_WIDTH);
    emitter em; em.width = ignore_breaks ? 0 : w;
    unsigned last = 0;
    const char16_t *p = msg.c_str();
    if (overflow_from_insert) *overflow_from_insert = false;
    while (*p) {
        if (stop_limit && em.out.size() + em.line.size() >= stop_limit) { *res = em.done(); *err = ERROR_INSUFFICIENT_BUFFER; return false; }
        char16_t c = *p;
        if (c == u'\r' || c == u'\n') {   /* a regular line break */
            if (c == u'\r' && p[1] == u'\n') p++;
            p++;
            if (w) em.ch(u' ');
            else {
                if (stop_limit && em.out.size() + em.line.size() + 2 > stop_limit) { *res = em.done(); *err = ERROR_INSUFFICIENT_BUFFER; return false; }
                em.hard(u"\r\n");
            }
            continue;
        }
        if (c != u'%') { em.ch(c); p++; continue; }
        char16_t d = p[1];
        if (!d) { *res = em.done(); *err = ERROR_INVALID_PARAMETER; return false; }
        if (d == u'0') break;
        if (d == u'n') {
            if (stop_limit && em.out.size() + em.line.size() + 2 > stop_limit) { *res = em.done(); *err = ERROR_INSUFFICIENT_BUFFER; return false; }
            em.hard(u"\r\n"); p += 2; continue;
        }
        if (d == u'r') { em.hard(u"\r"); p += 2; continue; }
        if (d == u'b') { em.ch(u' ', false); p += 2; continue; }
        if (d == u't') {
            if (em.width && ((em.line.size() + 8u) & ~7u) >= em.width) em.hard(u"\r\n");
            else em.ch(u'\t');
            p += 2; continue;
        }
        if (flags & F_IGNORE) {
            em.ch(u'%'); em.ch(d); p += 2;
            /* Win11 still parses an insert's !format!: one left open fails ("%1!" -> ERROR_INVALID_PARAMETER) */
            if (d >= u'1' && d <= u'9') {
                while (*p >= u'0' && *p <= u'9') em.ch(*p++);
                if (*p == u'!') {
                    const char16_t *e = p + 1;
                    while (*e && *e != u'!') e++;
                    if (!*e) { *res = em.done(); *err = ERROR_INVALID_PARAMETER; return false; }
                    /* Win11 RtlFormatMessageEx defaults insert format to "s" before checking IgnoreInserts,
                     * so "!s!" is omitted when re-emitting ignored inserts while other specs (e.g. "!u!") stay. */
                    if (e == p + 2 && p[1] == u's') p = e + 1;
                    else while (p <= e) em.ch(*p++);
                }
            }
            continue;
        }
        if (d >= u'1' && d <= u'9') {
            unsigned n = d - u'0';
            p += 2;
            if (*p >= u'0' && *p <= u'9') n = n * 10 + (*p++ - u'0');
            while (*p >= u'0' && *p <= u'9') p++;   /* Win11: "%100" is insert 10 with no trailing "0" printed */
            if (!a) { *res = em.done(); *err = ERROR_INVALID_PARAMETER; return false; }
            std::u16string ins;
            if (!format_insert(p, n, *a, &last, narrow, &ins)) {
                *res = em.done();
                *err = a->oom ? ERROR_NOT_ENOUGH_MEMORY : (a->faulted ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER);
                return false;
            }
            em.insert(ins);
            if (stop_limit && em.out.size() + em.line.size() >= stop_limit) {
                if (overflow_from_insert) *overflow_from_insert = true;
                *res = em.done(); *err = ERROR_INSUFFICIENT_BUFFER; return false;
            }
            continue;
        }
        em.ch(d, false);   /* %% %. %! %space and any other escaped character (non-breaking) */
        p += 2;
    }
    *res = em.done();
    return true;
}

std::u16string widen(const char *s, bool utf8)   /* utf8: the ANSI code page (named before it was more than UTF-8) */
{
    std::u16string r;
    if (!utf8) { for (; *s; s++) r.push_back((unsigned char)*s); return r; }
    WCHAR *w = tt_acp2w(s, -1);   /* a FormatMessageA source string: the ANSI code page */
    for (WCHAR *p = w; p && *p; p++) r.push_back(*p);
    free(w);
    return r;
}

/* the common body: returns the TCHAR count, or 0 with the last error set */
static bool is_resource_err_id(DWORD id)
{
    return id == 1450 /* ERROR_NO_SYSTEM_RESOURCES */ || id == 0xC000009Au /* STATUS_INSUFFICIENT_RESOURCES */ ||
           id == 10055 /* WSAENOBUFS */ || id == 1816 /* ERROR_NOT_ENOUGH_QUOTA */ ||
           id == 8 /* ERROR_NOT_ENOUGH_MEMORY */ || id == 14 /* ERROR_OUTOFMEMORY */ ||
           id == 0x800705AAu /* HRESULT_FROM_WIN32(1450) */ || id == 0x8007000Eu /* E_OUTOFMEMORY */ ||
           id == 0x80070008u /* HRESULT_FROM_WIN32(8) */;
}

DWORD format_message(DWORD flags, const void *src, DWORD id, DWORD lang, void *buf, DWORD size, void *va, bool narrow, const void *caller)
{
    if (__builtin_expect(tt_debug >= 2, 0) && (flags & F_SYSTEM) && is_resource_err_id(id)) {
        tt::module_loc loc = tt::locate_module_by_addr(caller);
        char where[160] = "";
        if (loc.found) snprintf(where, sizeof where, " (%s+%#llx)", loc.name, (unsigned long long)((const uint8_t *)caller - loc.base));
        TT_TRACE("FormatMessage%c(FROM_SYSTEM, id=%u/%#x) from %p%s\n", narrow ? 'A' : 'W', (unsigned)id, (unsigned)id, caller, where);
        static int res_dumps;
        static const bool relay = getenv("TITANIA_RELAY") != nullptr;
        if (relay && __atomic_fetch_add(&res_dumps, 1, __ATOMIC_RELAXED) < 4)
            ::tt_relay_dump(80);
    }
    if (!narrow && !buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (flags & F_ALLOCATE) { if (!buf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; } *(void **)buf = nullptr; }
    if (!(flags & (F_STRING | F_HMODULE | F_SYSTEM))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::u16string msg;
    if (flags & F_STRING) {
        if (!src) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (narrow) {
            if (strlen((const char *)src) >= 32767) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
            msg = widen((const char *)src, true);
        }
        else for (const char16_t *w = (const char16_t *)src; *w; w++) msg.push_back(*w);
    } else {
        DWORD e = E_MR_MID_NOT_FOUND;
        bool found = false;
        if (flags & F_HMODULE) {
            bool ascii_table; const char *ascii;
            e = module_message((HMODULE)src, id, lang, &msg, &ascii_table, &ascii);
            if (!e) { found = true; if (ascii) msg = widen(ascii, false); }
        }
        if (!found && (flags & F_SYSTEM)) {
            if (!english_ok(lang)) e = E_MUI_NOT_LOADED;   /* system messages live in MUI files: no such language installed */
            else if (const char *s = system_message(id)) { msg = widen(s, false); found = true; }
            else e = E_MR_MID_NOT_FOUND;
        }
        if (!found) { tt_set_last_error(e); return 0; }
    }
    args_t a = { nullptr, nullptr, {}, (flags & F_ARRAY) != 0 };
    args_t *ap = nullptr;
    if (va) {
        if (a.is_array) {
            a.slots = (const ULONG_PTR *)va;
            if (a.slots) ap = &a;
        } else {
            a.va_ptr = (const ULONG_PTR **)va;
            if (a.va_ptr && *a.va_ptr) ap = &a;
        }
    }
    std::u16string res; DWORD err = 0;
    size_t stop_limit = (!narrow && !(flags & F_ALLOCATE) && size > 0) ? (size_t)size : 0;
    if (!format(msg, flags, ap, narrow, &res, &err, false, 0, stop_limit)) {
        if (!narrow && !(flags & F_ALLOCATE) && buf && size > 0) {
            if (err == ERROR_INSUFFICIENT_BUFFER) {
                size_t copy_w = size - 1;
                if (copy_w > res.size()) copy_w = res.size();
                if (copy_w) memcpy(buf, res.data(), copy_w * sizeof(WCHAR));
                ((WCHAR *)buf)[copy_w] = 0;
            } else if (!res.empty()) {
                size_t copy_w = res.size() < size ? res.size() : size;
                memcpy(buf, res.data(), copy_w * sizeof(WCHAR));
            }
        }
        tt_set_last_error(err);
        return 0;
    }
    std::string nres;
    size_t len = res.size();
    if (narrow) {
        /* FormatMessageA converts via UNICODE_STRING (max 65534 bytes = 32766 WCHARs + NUL). */
        if (res.size() >= 32767) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (!res.empty()) {
            char *s = tt_w2acp((const WCHAR *)res.c_str(), (int)res.size());
            if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
            size_t slen = strlen(s);
            if (!tt::try_str_reserve(nres, slen)) { free(s); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
            nres.assign(s, slen);
            free(s);
            len = slen;
        } else {
            len = 0;
        }
    }
    if (!len) {
        if (!narrow && !(flags & F_ALLOCATE) && buf && size > 0) ((WCHAR *)buf)[0] = 0;
        tt_set_last_error(E_NO_WORK);
        return 0;
    }
    size_t unit = narrow ? 1 : 2;
    size_t need_chars = 0;
    if (!tt::checked_add(len, (size_t)1, &need_chars)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (flags & F_ALLOCATE) {
        size_t n = need_chars > size ? need_chars : size;
        size_t alloc_bytes = 0;
        if (!tt::checked_mul(n, unit, &alloc_bytes)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        void *p = tt_local_alloc(alloc_bytes, true);
        if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        memcpy(p, narrow ? (const void *)nres.c_str() : (const void *)res.c_str(), need_chars * unit);
        *(void **)buf = p;
        return (DWORD)len;
    }
    if (need_chars > size) {
        if (!narrow && buf && size > 0) {
            size_t copy_w = size - 1;
            if (copy_w) memcpy(buf, res.data(), copy_w * sizeof(WCHAR));
            ((WCHAR *)buf)[copy_w] = 0;
        }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    if (!buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    memcpy(buf, narrow ? (const void *)nres.c_str() : (const void *)res.c_str(), need_chars * unit);
    return (DWORD)len;
}
}

static WINAPI DWORD tt_FormatMessageA(DWORD flags, LPCVOID src, DWORD id, DWORD lang, LPSTR buf, DWORD size, void *args)
{ return format_message(flags, src, id, lang, buf, size, args, true, __builtin_return_address(0)); }
static WINAPI DWORD tt_FormatMessageW(DWORD flags, LPCVOID src, DWORD id, DWORD lang, LPWSTR buf, DWORD size, void *args)
{ return format_message(flags, src, id, lang, buf, size, args, false, __builtin_return_address(0)); }

struct LDR_RESOURCE_INFO_FM { ULONG_PTR Type, Name; ULONG Language; };
static WINAPI NTSTATUS tt_RtlFindMessage(HMODULE hmod, ULONG type, ULONG lang, ULONG msg_id, const MESSAGE_RESOURCE_ENTRY_ **ret)
{
    constexpr NTSTATUS ST_INVALID_PARAM = (NTSTATUS)0xC000000D;
    constexpr NTSTATUS ST_RES_DATA      = (NTSTATUS)0xC0000089;
    constexpr NTSTATUS ST_RES_TYPE      = (NTSTATUS)0xC000008A;
    constexpr NTSTATUS ST_MSG_NOT_FOUND = (NTSTATUS)0xC0000109;
    constexpr NTSTATUS ST_RES_LANG      = (NTSTATUS)0xC0000204;

    if (!ret) return ST_INVALID_PARAM;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(ret, sizeof(*ret), &pst)) return pst;
    if (!hmod) return ST_RES_DATA;
    /* type is a 16-bit integer resource type ID (e.g. RT_MESSAGETABLE = 11); values > 0xFFFF
     * cannot be integer IDs and must never be passed as string pointers into LdrFindResource_U. */
    if (type > 0xFFFF) return ST_RES_TYPE;

    HMODULE hmod_clean = (HMODULE)((uintptr_t)hmod & ~(uintptr_t)3);
    if (hmod_clean) {
        tt::module_loc loc = tt::locate_module_by_addr(hmod_clean);
        if (loc.found && loc.builtin) {
            if (type != 11 /* RT_MESSAGETABLE */) return ST_RES_TYPE;
            bool nt = !strcmp(loc.name, "ntdll.dll");
            bool sys = !strcmp(loc.name, "kernel32.dll") || !strcmp(loc.name, "kernelbase.dll");
            bool inet = !strcmp(loc.name, "wininet.dll") || !strcmp(loc.name, "winhttp.dll");
            if (!nt && !sys && !inet) return ST_RES_TYPE;
            if (!english_ok(lang)) return ST_RES_LANG;
            /* Prefer the real in-image .rsrc RT_MESSAGETABLE so returned pointers lie within [hmod, hmod + SizeOfImage) */
            auto ldr_find = API_FN("ntdll", "LdrFindResource_U", NTSTATUS (WINAPI *)(HMODULE, const LDR_RESOURCE_INFO_FM *, ULONG, void **));
            auto ldr_acc  = API_FN("ntdll", "LdrAccessResource", NTSTATUS (WINAPI *)(HMODULE, const void *, void **, ULONG *));
            if (ldr_find && ldr_acc) {
                struct ldr_msg_sc_t { LDR_RESOURCE_INFO_FM info; void *rsrc; void *ptr; ULONG res_size; };
                tt::GuestScratch<ldr_msg_sc_t> sc;
                if (sc) {
                    sc->info = { 11, 1, 0x0409 };
                    if (ldr_find(hmod, &sc->info, 3, &sc->rsrc) == 0 && ldr_acc(hmod, sc->rsrc, &sc->ptr, &sc->res_size) == 0) {
                        const MESSAGE_RESOURCE_ENTRY_ *ent = find_message_entry((const uint8_t *)sc->ptr, sc->res_size, msg_id);
                        if (!ent && sys && (msg_id & 0xFFFF0000u) == 0x80070000u)
                            ent = find_message_entry((const uint8_t *)sc->ptr, sc->res_size, msg_id & 0xFFFFu);
                        if (!ent) return ST_MSG_NOT_FOUND;
                        *ret = ent;
                        return 0;
                    }
                }
            }
            const char *txt = nt ? table_find(ntdll_messages, sizeof ntdll_messages / sizeof *ntdll_messages, msg_id)
                            : inet ? table_find(inet_messages, sizeof inet_messages / sizeof *inet_messages, msg_id)
                                   : system_message(msg_id);
            if (!txt) return ST_MSG_NOT_FOUND;
            const MESSAGE_RESOURCE_ENTRY_ *ent = builtin_message_entry(txt);
            if (!ent) return (NTSTATUS)0xC0000017; /* STATUS_NO_MEMORY */
            *ret = ent;
            return 0;
        }
    }

    auto ldr_find = API_FN("ntdll", "LdrFindResource_U", NTSTATUS (WINAPI *)(HMODULE, const LDR_RESOURCE_INFO_FM *, ULONG, void **));
    auto ldr_acc  = API_FN("ntdll", "LdrAccessResource", NTSTATUS (WINAPI *)(HMODULE, const void *, void **, ULONG *));
    if (!ldr_find || !ldr_acc) return ST_RES_DATA;
    struct ldr_msg_sc_t { LDR_RESOURCE_INFO_FM info; void *rsrc; void *ptr; ULONG res_size; };
    tt::GuestScratch<ldr_msg_sc_t> sc;
    if (!sc) return (NTSTATUS)0xC0000017; /* STATUS_NO_MEMORY */
    sc->info = { (ULONG_PTR)type, 1, lang };
    NTSTATUS st = ldr_find(hmod, &sc->info, 3, &sc->rsrc);
    if (st != 0) return st;
    st = ldr_acc(hmod, sc->rsrc, &sc->ptr, &sc->res_size);
    if (st != 0) return st;
    const MESSAGE_RESOURCE_ENTRY_ *ent = find_message_entry((const uint8_t *)sc->ptr, sc->res_size, msg_id);
    if (!ent) return ST_MSG_NOT_FOUND;
    *ret = ent;
    return 0;
}

static WINAPI NTSTATUS tt_RtlFormatMessageEx(LPCWSTR src, ULONG max_width, BOOLEAN ignore_inserts,
    BOOLEAN ansi, BOOLEAN is_array, void *args, LPWSTR buf, ULONG size, ULONG *retsize, ULONG flags)
{
    (void)flags;
    NTSTATUS pst = 0;
    if (!src) return (NTSTATUS)0xC000000D; /* STATUS_INVALID_PARAMETER */
    size_t slen = 0;
    if (!tt_safe_cwcsnlen(src, 0x3FFFFFFF, &slen)) return (NTSTATUS)0xC0000005; /* STATUS_ACCESS_VIOLATION */
    std::u16string msg;
    if (!tt::try_str_reset_resize(msg, slen)) return (NTSTATUS)0xC0000017; /* STATUS_NO_MEMORY */
    if (slen && !tt_peek_copy(msg.data(), src, slen * sizeof(WCHAR))) return (NTSTATUS)0xC0000005;
    DWORD fm_flags = (ignore_inserts ? 0x200u : 0u) | (is_array ? 0x2000u : 0u);
    args_t a = { nullptr, nullptr, {}, is_array != 0, true, false, false };
    args_t *ap = nullptr;
    if (args) {
        if (is_array) {
            a.slots = (const ULONG_PTR *)args;
            if (a.slots) ap = &a;
        } else {
            const ULONG_PTR *slots = nullptr;
            if (!tt_probe_read_val((const ULONG_PTR *const *)args, &slots, &pst)) return pst;
            a.va_ptr = (const ULONG_PTR **)args;
            if (slots) ap = &a;
        }
    }
    std::u16string res;
    DWORD err = 0;
    size_t cap_w = size / sizeof(WCHAR);
    size_t stop_limit = cap_w ? cap_w : 1;
    bool overflow = false, from_insert = false;
    if (!format(msg, fm_flags, ap, ansi != 0, &res, &err, true, max_width, stop_limit, &from_insert)) {
        if (err == ERROR_NOACCESS) return (NTSTATUS)0xC0000005; /* STATUS_ACCESS_VIOLATION */
        if (err == ERROR_NOT_ENOUGH_MEMORY) return (NTSTATUS)0xC0000017; /* STATUS_NO_MEMORY */
        if (err == ERROR_INSUFFICIENT_BUFFER) {
            overflow = true;
        } else {
            if (buf && cap_w >= 1 && !res.empty()) {
                size_t copy_w = std::min<size_t>(res.size(), cap_w);
                if (!tt_probe_write_range(buf, copy_w * sizeof(WCHAR), &pst)) return pst;
                memcpy(buf, res.data(), copy_w * sizeof(WCHAR));
            }
            return (NTSTATUS)0xC000000D;
        }
    }
    ULONG need_bytes = (ULONG)((res.size() + 1) * sizeof(WCHAR));
    if (overflow || size < need_bytes) {
        if (buf && cap_w >= 1) {
            if (from_insert) {
                size_t copy_w = std::min<size_t>(res.size(), cap_w - 1);
                if (!tt_probe_write_range(buf, (copy_w + 1) * sizeof(WCHAR), &pst)) return pst;
                if (copy_w) memcpy(buf, res.data(), copy_w * sizeof(WCHAR));
                buf[copy_w] = 0;
            } else if (!res.empty()) {
                size_t copy_w = std::min<size_t>(res.size(), cap_w);
                if (!tt_probe_write_range(buf, copy_w * sizeof(WCHAR), &pst)) return pst;
                memcpy(buf, res.data(), copy_w * sizeof(WCHAR));
            }
        }
        return (NTSTATUS)0x80000005; /* STATUS_BUFFER_OVERFLOW */
    }
    if (!buf) return (NTSTATUS)0xC0000005;
    if (!tt_probe_write_range(buf, need_bytes, &pst)) return pst;
    if (!res.empty()) memcpy(buf, res.data(), res.size() * sizeof(WCHAR));
    buf[res.size()] = 0;
    if (retsize && !tt_probe_write_val(retsize, need_bytes, &pst)) return pst;
    return 0;
}

static WINAPI NTSTATUS tt_RtlFormatMessage(LPCWSTR src, ULONG max_width, BOOLEAN ignore_inserts,
    BOOLEAN ansi, BOOLEAN is_array, void *args, LPWSTR buf, ULONG size, ULONG *retsize)
{
    return tt_RtlFormatMessageEx(src, max_width, ignore_inserts, ansi, is_array, args, buf, size, retsize, 0);
}

TT_EXPORTS("kernel32", formatmsg, TT_X(FormatMessageA), TT_X(FormatMessageW))
TT_EXPORTS("ntdll", formatmsg_nt, TT_X(RtlFindMessage), TT_X(RtlFormatMessage), TT_X(RtlFormatMessageEx))

/* Build a real Windows RT_MESSAGETABLE (MESSAGE_RESOURCE_DATA, MESSAGE_RESOURCE_UNICODE) blob
 * for base builtin PE .rsrc sections (ntdll -> NTSTATUS table; kernelbase/kernel32 -> system table). */
std::vector<uint8_t> tt_builtin_messagetable(const char *lname)
{
    const tt_message *tab = nullptr;
    size_t count = 0;
    if (!strcmp(lname, "ntdll")) { tab = ntdll_messages; count = sizeof ntdll_messages / sizeof *ntdll_messages; }
    else if (!strcmp(lname, "kernelbase") || !strcmp(lname, "kernel32")) { tab = system_messages; count = sizeof system_messages / sizeof *system_messages; }
    if (!tab || !count) return {};

    struct run { size_t start, end; uint32_t off; };
    std::vector<run> runs;
    for (size_t i = 0; i < count; ) {
        size_t j = i + 1;
        while (j < count && tab[j].id == tab[j - 1].id + 1) j++;
        runs.push_back({ i, j, 0 });
        i = j;
    }
    uint32_t hdr_size = 4u + 12u * (uint32_t)runs.size();
    std::vector<uint8_t> out(hdr_size, 0);
    uint32_t nblocks = (uint32_t)runs.size();
    memcpy(out.data(), &nblocks, 4);
    for (size_t r = 0; r < runs.size(); r++) {
        runs[r].off = (uint32_t)out.size();
        for (size_t i = runs[r].start; i < runs[r].end; i++) {
            const char *s = tab[i].text ? tab[i].text : "";
            size_t slen = strlen(s);
            if (slen > 0x7FF0) slen = 0x7FF0;
            uint16_t elen = (uint16_t)((4 + (slen + 1) * 2 + 3) & ~(size_t)3);
            uint16_t eflags = 1; /* MESSAGE_RESOURCE_UNICODE */
            size_t base = out.size();
            out.resize(base + elen, 0);
            memcpy(out.data() + base, &elen, 2);
            memcpy(out.data() + base + 2, &eflags, 2);
            for (size_t k = 0; k < slen; k++) {
                uint16_t ch = (uint8_t)s[k];
                memcpy(out.data() + base + 4 + k * 2, &ch, 2);
            }
        }
        uint32_t lo = tab[runs[r].start].id, hi = tab[runs[r].end - 1].id;
        memcpy(out.data() + 4 + r * 12, &lo, 4);
        memcpy(out.data() + 4 + r * 12 + 4, &hi, 4);
        memcpy(out.data() + 4 + r * 12 + 8, &runs[r].off, 4);
    }
    return out;
}
