/*
 * webservices_xml.cpp: WWSAPI XML Buffer, XML Reader & Writer (Text UTF-8/UTF-16,
 * MC-NBFX Binary XML, MTOM, Raw, Buffer & Stream I/O, Canonicalization),
 * and Typed Serialization / Deserialization (WsReadType/WsWriteType, structs,
 * unions, enums, arrays, custom types, EndpointAddress, Fault).
 */
#include "webservices_internal.h"
#include "util/base64.h"
#include "util/code_ptr.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/guid.h"
#include "util/keep_errno.h"
#include "util/peek_len.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include "util/xml_esc.h"
#include <string_view>
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <limits>
#include <locale.h>
#include <map>
#include <unordered_map>
#include <stdarg.h>
#include <sstream>

namespace ws {

static pthread_once_t ws_c_loc_once = PTHREAD_ONCE_INIT;
static locale_t ws_c_loc_val = (locale_t)0;
static bool ws_c_loc_ready = false;
static void ws_c_loc_init(void)
{
    ws_c_loc_val = newlocale(LC_NUMERIC_MASK, "C", (locale_t)0);
    __atomic_store_n(&ws_c_loc_ready, true, __ATOMIC_RELEASE);
}
[[gnu::noinline, gnu::cold]] static locale_t ws_c_loc_slow(void) noexcept
{
    pthread_once(&ws_c_loc_once, ws_c_loc_init);
    return ws_c_loc_val;
}
static inline locale_t ws_c_num_loc() noexcept
{
    return __builtin_expect(__atomic_load_n(&ws_c_loc_ready, __ATOMIC_ACQUIRE), 1)
           ? ws_c_loc_val : ws_c_loc_slow();
}

static float ws_c_strtof(const char *s, char **end) noexcept
{
    tt::KeepErrno ke;
    locale_t c = ws_c_num_loc();
    return c ? strtof_l(s, end, c) : strtof(s, end);
}

static double ws_c_strtod(const char *s, char **end) noexcept
{
    tt::KeepErrno ke;
    locale_t c = ws_c_num_loc();
    return c ? strtod_l(s, end, c) : strtod(s, end);
}

__attribute__((format(printf, 3, 4)))
static int ws_c_snprintf(char *buf, size_t sz, const char *fmt, ...) noexcept
{
    locale_t c = ws_c_num_loc();
    locale_t prev = c ? uselocale(c) : (locale_t)0;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sz, fmt, ap);
    va_end(ap);
    if (c && prev) uselocale(prev);
    return n;
}

/* =========================================================================
 * Constants & Limits
 * ========================================================================= */
constexpr ULONG kDefaultMaxDepth      = 32;
constexpr ULONG kDefaultMaxAttributes = 128;
constexpr ULONG kDefaultMaxNamespaces = 32;
constexpr ULONG kDefaultStreamBufSize = 4096;

/* =========================================================================
 * Base64, Hex, GUID, DateTime, TimeSpan, Duration, Decimal Helpers
 * ========================================================================= */

static bool parse_guid_str(const char *s, size_t len, GUID *g) {
    while (len > 0 && isspace((unsigned char)*s)) { ++s; --len; }
    while (len > 0 && isspace((unsigned char)s[len - 1])) { --len; }
    if (len >= 9 && strncasecmp(s, "urn:uuid:", 9) == 0) { s += 9; len -= 9; }
    return tt_guid_parse_a(s, len, g, TT_GUID_BARE_ONLY);
}

static bool is_leap_year(int y) {
    return (y % 4 == 0) && ((y % 100 != 0) || (y % 400 == 0));
}

static int days_in_month(int y, int m) {
    static const int kDays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (m < 1 || m > 12) return 0;
    return (m == 2 && is_leap_year(y)) ? 29 : kDays[m - 1];
}

static uint64_t ymd_to_days(int y, int m, int d) {
    return (uint64_t)(tt_days_from_civil(y, m, d) + 719162LL);
}

static void days_to_ymd(uint64_t days, int *outY, int *outM, int *outD) {
    int64_t y = 0;
    tt_civil_from_days((int64_t)days - 719162LL, &y, outM, outD);
    *outY = (int)y;
}

static std::string format_datetime(const WS_DATETIME &dt) {
    uint64_t totalTicks = dt.ticks;
    uint64_t frac = totalTicks % 10000000ULL;
    uint64_t totalSec = totalTicks / 10000000ULL;
    uint64_t days = totalSec / 86400ULL;
    uint64_t rem = totalSec % 86400ULL;
    int hh = (int)(rem / 3600ULL);
    int mm = (int)((rem % 3600ULL) / 60ULL);
    int ss = (int)(rem % 60ULL);
    int y = 1, mo = 1, d = 1;
    days_to_ymd(days, &y, &mo, &d);

    char buf[64];
    int n = snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d", y, mo, d, hh, mm, ss);
    if (frac != 0) {
        char fbuf[16];
        snprintf(fbuf, sizeof(fbuf), ".%07llu", (unsigned long long)frac);
        size_t fl = strlen(fbuf);
        while (fl > 1 && fbuf[fl - 1] == '0') fbuf[--fl] = '\0';
        snprintf(buf + n, sizeof(buf) - (size_t)n, "%s", fbuf);
        n += (int)fl;
    }
    if (dt.format == WS_DATETIME_FORMAT_UTC) {
        buf[n++] = 'Z';
        buf[n] = '\0';
    } else if (dt.format == WS_DATETIME_FORMAT_LOCAL) {
        time_t now = time(nullptr);
        struct tm lt{};
        localtime_r(&now, &lt);
        long off = lt.tm_gmtoff;
        char sign = off >= 0 ? '+' : '-';
        if (off < 0) off = -off;
        snprintf(buf + n, sizeof(buf) - (size_t)n, "%c%02ld:%02ld", sign, off / 3600, (off % 3600) / 60);
    }
    return std::string(buf);
}

static bool parse_uint_fixed(const char *s, size_t n, int *out) {
    int v = 0;
    for (size_t i = 0; i < n; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
        v = v * 10 + (s[i] - '0');
    }
    *out = v;
    return true;
}

static bool parse_datetime_str(const char *s, size_t len, WS_DATETIME *dt) {
    while (len > 0 && isspace((unsigned char)*s)) { ++s; --len; }
    while (len > 0 && isspace((unsigned char)s[len - 1])) { --len; }
    if (len < 19) return false;
    int y = 0, mo = 0, d = 0, hh = 0, mm = 0, ss = 0;
    if (s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':')
        return false;
    if (!parse_uint_fixed(s, 4, &y) || !parse_uint_fixed(s + 5, 2, &mo) ||
        !parse_uint_fixed(s + 8, 2, &d) || !parse_uint_fixed(s + 11, 2, &hh) ||
        !parse_uint_fixed(s + 14, 2, &mm) || !parse_uint_fixed(s + 17, 2, &ss))
        return false;
    if (y < 1 || y > 9999 || mo < 1 || mo > 12 || d < 1 || d > days_in_month(y, mo))
        return false;
    bool is24 = (hh == 24 && mm == 0 && ss == 0);
    if (!is24 && (hh < 0 || hh > 23 || mm < 0 || mm > 59 || ss < 0 || ss > 59))
        return false;

    size_t pos = 19;
    uint64_t frac = 0;
    if (pos < len && s[pos] == '.') {
        ++pos;
        uint64_t mult = 1000000ULL;
        size_t digits = 0;
        while (pos < len && s[pos] >= '0' && s[pos] <= '9') {
            if (mult > 0) {
                frac += (uint64_t)(s[pos] - '0') * mult;
                mult /= 10;
            }
            ++pos; ++digits;
        }
        if (digits == 0 || digits > 7) return false;
        if (is24 && frac != 0) return false;
    }

    uint64_t days = ymd_to_days(y, mo, d);
    uint64_t ticks = ((days * 86400ULL + (uint64_t)hh * 3600ULL + (uint64_t)mm * 60ULL + (uint64_t)ss) * 10000000ULL) + frac;

    WS_DATETIME_FORMAT fmt = WS_DATETIME_FORMAT_NONE;
    if (pos < len) {
        if (s[pos] == 'Z' || s[pos] == 'z') {
            if (pos + 1 != len) return false;
            fmt = WS_DATETIME_FORMAT_UTC;
        } else if (s[pos] == '+' || s[pos] == '-') {
            if (pos + 6 != len || s[pos + 3] != ':') return false;
            int tzh = 0, tzm = 0;
            if (!parse_uint_fixed(s + pos + 1, 2, &tzh) || !parse_uint_fixed(s + pos + 4, 2, &tzm))
                return false;
            if (tzh > 14 || tzm > 59 || (tzh == 14 && tzm != 0)) return false;
            uint64_t tzTicks = ((uint64_t)tzh * 3600ULL + (uint64_t)tzm * 60ULL) * 10000000ULL;
            if (s[pos] == '+') {
                if (ticks < tzTicks) return false;
                ticks -= tzTicks;
            } else {
                ticks += tzTicks;
            }
            fmt = WS_DATETIME_FORMAT_LOCAL;
        } else {
            return false;
        }
    }
    if (ticks > 3155378975999999999ULL) return false;
    dt->ticks = ticks;
    dt->format = fmt;
    return true;
}

static std::string format_duration(const WS_DURATION &dur) {
    std::string out;
    if (dur.negative) out.push_back('-');
    out.push_back('P');
    bool any = false;
    char buf[32];
    if (dur.years)  { snprintf(buf, sizeof(buf), "%uY", (unsigned)dur.years); out += buf; any = true; }
    if (dur.months) { snprintf(buf, sizeof(buf), "%uM", (unsigned)dur.months); out += buf; any = true; }
    if (dur.days)   { snprintf(buf, sizeof(buf), "%uD", (unsigned)dur.days); out += buf; any = true; }
    bool hasTime = dur.hours || dur.minutes || dur.seconds || dur.milliseconds || dur.ticks || !any;
    if (hasTime) {
        out.push_back('T');
        if (dur.hours)   { snprintf(buf, sizeof(buf), "%uH", (unsigned)dur.hours); out += buf; }
        if (dur.minutes) { snprintf(buf, sizeof(buf), "%uM", (unsigned)dur.minutes); out += buf; }
        if (dur.seconds || dur.milliseconds || dur.ticks || (!dur.hours && !dur.minutes)) {
            uint64_t frac = (uint64_t)dur.milliseconds * 10000ULL + (uint64_t)dur.ticks;
            if (frac == 0) {
                snprintf(buf, sizeof(buf), "%uS", (unsigned)dur.seconds);
                out += buf;
            } else {
                snprintf(buf, sizeof(buf), "%u.%07llu", (unsigned)dur.seconds, (unsigned long long)frac);
                std::string sb(buf);
                while (sb.size() > 1 && sb.back() == '0') sb.pop_back();
                sb.push_back('S');
                out += sb;
            }
        }
    }
    return out;
}

static bool parse_duration_str(const char *s, size_t len, WS_DURATION *dur) {
    memset(dur, 0, sizeof(*dur));
    while (len > 0 && isspace((unsigned char)*s)) { ++s; --len; }
    while (len > 0 && isspace((unsigned char)s[len - 1])) { --len; }
    if (len < 2) return false;
    size_t i = 0;
    if (s[i] == '-') { dur->negative = TRUE; ++i; }
    if (i >= len || s[i] != 'P') return false;
    ++i;
    bool inTime = false;
    while (i < len) {
        if (s[i] == 'T') {
            if (inTime) return false;
            inTime = true; ++i; continue;
        }
        uint64_t v = 0;
        size_t digits = 0;
        while (i < len && s[i] >= '0' && s[i] <= '9') {
            uint64_t tmp = 0;
            if (!tt::checked_mul(v, 10ULL, &tmp) ||
                !tt::checked_add(tmp, (uint64_t)(s[i] - '0'), &v) ||
                v > UINT32_MAX)
                return false;
            ++i; ++digits;
        }
        if (digits == 0 || i >= len) return false;
        uint64_t frac = 0;
        if (s[i] == '.') {
            if (!inTime) return false;
            ++i;
            uint64_t mult = 1000000ULL;
            while (i < len && s[i] >= '0' && s[i] <= '9') {
                if (mult > 0) { frac += (uint64_t)(s[i] - '0') * mult; mult /= 10; }
                ++i;
            }
            if (i >= len || s[i] != 'S') return false;
        }
        char unit = s[i++];
        if (!inTime) {
            if (unit == 'Y') dur->years = (ULONG)v;
            else if (unit == 'M') dur->months = (ULONG)v;
            else if (unit == 'D') dur->days = (ULONG)v;
            else return false;
        } else {
            if (unit == 'H') dur->hours = (ULONG)v;
            else if (unit == 'M') dur->minutes = (ULONG)v;
            else if (unit == 'S') {
                dur->seconds = (ULONG)v;
                dur->milliseconds = (ULONG)(frac / 10000ULL);
                dur->ticks = (ULONG)(frac % 10000ULL);
            } else return false;
        }
    }
    return true;
}

static std::string format_timespan(const WS_TIMESPAN &ts) {
    WS_DURATION d{};
    int64_t ns = ts.ns;
    uint64_t absNs = (ns < 0) ? (0ULL - (uint64_t)ns) : (uint64_t)ns;
    if (ns < 0) d.negative = TRUE;
    uint64_t ticks = absNs / 100ULL;
    uint64_t sec = ticks / 10000000ULL;
    uint64_t remTicks = ticks % 10000000ULL;
    d.days = (ULONG)(sec / 86400ULL);
    sec %= 86400ULL;
    d.hours = (ULONG)(sec / 3600ULL);
    sec %= 3600ULL;
    d.minutes = (ULONG)(sec / 60ULL);
    d.seconds = (ULONG)(sec % 60ULL);
    d.milliseconds = (ULONG)(remTicks / 10000ULL);
    d.ticks = (ULONG)(remTicks % 10000ULL);
    return format_duration(d);
}

static bool parse_timespan_str(const char *s, size_t len, WS_TIMESPAN *ts) {
    WS_DURATION d{};
    if (!parse_duration_str(s, len, &d)) return false;
    if (d.years || d.months) return false;
    uint64_t secDays = 0, secHours = 0, secMins = 0, totalSec = 0;
    if (!tt::checked_mul((uint64_t)d.days, 86400ULL, &secDays) ||
        !tt::checked_mul((uint64_t)d.hours, 3600ULL, &secHours) ||
        !tt::checked_mul((uint64_t)d.minutes, 60ULL, &secMins) ||
        !tt::checked_add(secDays, secHours, &totalSec) ||
        !tt::checked_add(totalSec, secMins, &totalSec) ||
        !tt::checked_add(totalSec, (uint64_t)d.seconds, &totalSec))
        return false;
    uint64_t secTicks = 0, msTicks = 0, totalTicks = 0, absNs = 0;
    if (!tt::checked_mul(totalSec, 10000000ULL, &secTicks) ||
        !tt::checked_mul((uint64_t)d.milliseconds, 10000ULL, &msTicks) ||
        !tt::checked_add(secTicks, msTicks, &totalTicks) ||
        !tt::checked_add(totalTicks, (uint64_t)d.ticks, &totalTicks) ||
        !tt::checked_mul(totalTicks, 100ULL, &absNs))
        return false;
    if (d.negative) {
        if (absNs > (uint64_t)INT64_MAX + 1ULL) return false;
        if (absNs == (uint64_t)INT64_MAX + 1ULL) ts->ns = INT64_MIN;
        else ts->ns = -(int64_t)absNs;
    } else {
        if (absNs > (uint64_t)INT64_MAX) return false;
        ts->ns = (int64_t)absNs;
    }
    return true;
}

static std::string format_decimal(const WS_DECIMAL &dec) {
    /* Convert 96-bit unsigned integer (Hi32:Lo64) to base-10 string */
    uint32_t words[3] = { (uint32_t)(dec.Lo64 & 0xFFFFFFFFu), (uint32_t)(dec.Lo64 >> 32), (uint32_t)dec.Hi32 };
    std::string digits;
    while (words[0] || words[1] || words[2]) {
        uint64_t rem = 0;
        for (int i = 2; i >= 0; --i) {
            uint64_t cur = (rem << 32) | words[i];
            words[i] = (uint32_t)(cur / 10);
            rem = cur % 10;
        }
        digits.push_back((char)('0' + rem));
    }
    if (digits.empty()) digits.push_back('0');
    std::reverse(digits.begin(), digits.end());
    if (dec.scale > 0) {
        if (digits.size() <= dec.scale) {
            digits.insert(0, (size_t)dec.scale - digits.size() + 1, '0');
        }
        digits.insert(digits.size() - dec.scale, 1, '.');
    }
    if (dec.sign & 0x80u) digits.insert(0, 1, '-');
    return digits;
}

static bool parse_decimal_str(const char *s, size_t len, WS_DECIMAL *dec) {
    memset(dec, 0, sizeof(*dec));
    while (len > 0 && isspace((unsigned char)*s)) { ++s; --len; }
    while (len > 0 && isspace((unsigned char)s[len - 1])) { --len; }
    if (len == 0) return false;
    size_t i = 0;
    if (s[i] == '-') { dec->sign = 0x80; ++i; }
    else if (s[i] == '+') { ++i; }

    uint32_t words[3] = { 0, 0, 0 };
    bool seenDot = false;
    bool seenDigit = false;
    uint8_t scale = 0;
    for (; i < len; ++i) {
        if (s[i] == '.') {
            if (seenDot) return false;
            seenDot = true;
            continue;
        }
        if (s[i] < '0' || s[i] > '9') return false;
        seenDigit = true;
        if (seenDot) {
            if (scale >= 28) return false;
            ++scale;
        }
        uint64_t carry = (uint64_t)(s[i] - '0');
        for (int w = 0; w < 3; ++w) {
            uint64_t cur = (uint64_t)words[w] * 10ULL + carry;
            words[w] = (uint32_t)(cur & 0xFFFFFFFFu);
            carry = cur >> 32;
        }
        if (carry != 0) return false;
    }
    if (!seenDigit) return false;
    dec->scale = scale;
    dec->Lo64 = ((uint64_t)words[1] << 32) | words[0];
    dec->Hi32 = words[2];
    return true;
}

/* =========================================================================
 * XML Tree Node Helpers & XML Buffer
 * ========================================================================= */

XmlNode *xmlnode_create(WS_XML_NODE_TYPE type) {
    XmlNode *n = new (std::nothrow) XmlNode();
    if (!n) return nullptr;
    n->pub.base.nodeType = type;
    if (type == WS_XML_NODE_TYPE_ELEMENT) {
        n->pub.elem.prefix = &n->prefixWs;
        n->pub.elem.localName = &n->localNameWs;
        n->pub.elem.ns = &n->nsWs;
    } else if (type == WS_XML_NODE_TYPE_TEXT) {
        n->utf8Text.text.textType = WS_XML_TEXT_TYPE_UTF8;
        n->pub.text.text = &n->utf8Text.text;
    }
    return n;
}

void xmlnode_free_subtree(XmlNode *n) {
    if (!n) return;
    std::vector<XmlNode *> stack;
    stack.push_back(n);
    while (!stack.empty()) {
        XmlNode *cur = stack.back();
        stack.pop_back();
        for (XmlNode *c = cur->firstChild; c; c = c->nextSibling) {
            stack.push_back(c);
        }
        delete cur;
    }
}

void xmlnode_append_child(XmlNode *parent, XmlNode *child) {
    if (!parent || !child) return;
    child->parent = parent;
    child->prevSibling = parent->lastChild;
    child->nextSibling = nullptr;
    if (parent->lastChild) parent->lastChild->nextSibling = child;
    else parent->firstChild = child;
    parent->lastChild = child;
}

void xmlnode_insert_before(XmlNode *parent, XmlNode *ref, XmlNode *child) {
    if (!parent || !child) return;
    if (!ref) { xmlnode_append_child(parent, child); return; }
    child->parent = parent;
    child->nextSibling = ref;
    child->prevSibling = ref->prevSibling;
    if (ref->prevSibling) ref->prevSibling->nextSibling = child;
    else parent->firstChild = child;
    ref->prevSibling = child;
}

void xmlnode_unlink(XmlNode *n) {
    if (!n || !n->parent) return;
    if (n->prevSibling) n->prevSibling->nextSibling = n->nextSibling;
    else n->parent->firstChild = n->nextSibling;
    if (n->nextSibling) n->nextSibling->prevSibling = n->prevSibling;
    else n->parent->lastChild = n->prevSibling;
    n->parent = nullptr;
    n->prevSibling = nullptr;
    n->nextSibling = nullptr;
}

static BYTE kEmptyXmlNsByte[1] = { 0 };

static void sync_attr_pub(XmlNode::OwnedAttr *a) {
    if (a->pub.isXmlNs && a->localNameStr.empty())
        a->localNameStr = a->prefixStr.empty() ? "xmlns" : a->prefixStr;
    a->prefixWs = make_xml_string_view(a->prefixStr);
    a->localNameWs = make_xml_string_view(a->localNameStr);
    a->localNameWs.dictionary = const_cast<WS_XML_DICTIONARY *>(a->localNameDict);
    a->localNameWs.id = a->localNameId;
    a->pub.prefix = &a->prefixWs;
    a->pub.localName = &a->localNameWs;
    if (a->pub.isXmlNs) {
        /* WWSAPI exposes the declared namespace URI in attr->ns and an empty UTF-8 text in attr->value */
        a->nsWs = make_xml_string_view(a->valStr);
        if (!a->nsWs.bytes) a->nsWs.bytes = kEmptyXmlNsByte;
        a->nsWs.dictionary = const_cast<WS_XML_DICTIONARY *>(a->nsDict);
        a->nsWs.id = a->nsId;
        a->pub.ns = &a->nsWs;
        a->valText.text.textType = WS_XML_TEXT_TYPE_UTF8;
        a->valText.value = { 0, a->nsDict ? kEmptyXmlNsByte : nullptr, nullptr, 0 };
        a->pub.value = &a->valText.text;
        return;
    }
    a->nsWs = make_xml_string_view(a->nsStr);
    a->nsWs.dictionary = const_cast<WS_XML_DICTIONARY *>(a->nsDict);
    a->nsWs.id = a->nsId;
    a->pub.ns = &a->nsWs;
    if (a->customText) {
        if (a->customText->textType == WS_XML_TEXT_TYPE_BASE64) {
            a->typed.b64.bytes = a->binData.empty() ? nullptr : a->binData.data();
            a->typed.b64.length = (ULONG)a->binData.size();
        } else if (a->customText->textType == WS_XML_TEXT_TYPE_UTF16) {
            a->typed.u16.bytes = a->binData.empty() ? nullptr : a->binData.data();
            a->typed.u16.byteCount = (ULONG)a->binData.size();
        } else if (a->customText->textType == WS_XML_TEXT_TYPE_QNAME) {
            a->qnPrefixWs = make_xml_string_view(a->qnPrefixStr);
            a->qnLocalWs = make_xml_string_view(a->qnLocalStr);
            a->qnNsWs = make_xml_string_view(a->qnNsStr);
            a->typed.qn.prefix = &a->qnPrefixWs;
            a->typed.qn.localName = &a->qnLocalWs;
            a->typed.qn.ns = &a->qnNsWs;
        }
        a->pub.value = a->customText;
    } else {
        a->valText.text.textType = WS_XML_TEXT_TYPE_UTF8;
        a->valText.value = make_xml_string_view(a->valStr);
        if (!a->valText.value.bytes) a->valText.value.bytes = kEmptyXmlNsByte;
        a->pub.value = &a->valText.text;
    }
}

void xmlnode_sync_pub(XmlNode *n) {
    if (!n) return;
    if (n->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) {
        n->prefixWs = make_xml_string_view(n->prefixStr);
        n->localNameWs = make_xml_string_view(n->localNameStr);
        n->localNameWs.dictionary = const_cast<WS_XML_DICTIONARY *>(n->localNameDict);
        n->localNameWs.id = n->localNameId;
        n->nsWs = make_xml_string_view(n->nsStr);
        if (!n->nsWs.bytes) n->nsWs.bytes = kEmptyXmlNsByte;
        n->pub.elem.prefix = &n->prefixWs;
        n->pub.elem.localName = &n->localNameWs;
        n->pub.elem.ns = &n->nsWs;
        n->attrPtrs.clear();
        n->attrPtrs.reserve(n->attrs.size());
        for (XmlNode::OwnedAttr *a : n->attrs) {
            sync_attr_pub(a);
            n->attrPtrs.push_back(&a->pub);
        }
        n->pub.elem.attributeCount = (ULONG)n->attrPtrs.size();
        n->pub.elem.attributes = n->attrPtrs.empty() ? nullptr : n->attrPtrs.data();
    } else if (n->pub.base.nodeType == WS_XML_NODE_TYPE_TEXT) {
        if (!n->pub.text.text || n->pub.text.text->textType == WS_XML_TEXT_TYPE_UTF8) {
            n->utf8Text.text.textType = WS_XML_TEXT_TYPE_UTF8;
            n->utf8Text.value = make_xml_string_view(n->textBytes);
            if (!n->utf8Text.value.bytes) n->utf8Text.value.bytes = kEmptyXmlNsByte;
            n->pub.text.text = &n->utf8Text.text;
        } else if (n->pub.text.text->textType == WS_XML_TEXT_TYPE_BASE64) {
            n->typedText.b64.bytes = n->binBytes.empty() ? nullptr : n->binBytes.data();
            n->typedText.b64.length = (ULONG)n->binBytes.size();
            n->pub.text.text = &n->typedText.b64.text;
        } else if (n->pub.text.text->textType == WS_XML_TEXT_TYPE_UTF16) {
            n->typedText.u16.bytes = n->binBytes.empty() ? nullptr : n->binBytes.data();
            n->typedText.u16.byteCount = (ULONG)n->binBytes.size();
            n->pub.text.text = &n->typedText.u16.text;
        } else if (n->pub.text.text->textType == WS_XML_TEXT_TYPE_QNAME) {
            n->qnPrefixWs = make_xml_string_view(n->qnPrefixStr);
            n->qnLocalWs = make_xml_string_view(n->qnLocalStr);
            n->qnNsWs = make_xml_string_view(n->qnNsStr);
            n->typedText.qn.prefix = &n->qnPrefixWs;
            n->typedText.qn.localName = &n->qnLocalWs;
            n->typedText.qn.ns = &n->qnNsWs;
            n->pub.text.text = &n->typedText.qn.text;
        }
    } else if (n->pub.base.nodeType == WS_XML_NODE_TYPE_COMMENT) {
        n->pub.comment.value = make_xml_string_view(n->textBytes);
    }
}

void xmlnode_add_attr(XmlNode *elem, XmlNode::OwnedAttr *attr) {
    if (!elem || !attr) return;
    elem->attrs.push_back(attr);
    xmlnode_sync_pub(elem);
}

static XmlNode *xmlnode_clone_shallow(const XmlNode *src) {
    XmlNode *dst = xmlnode_create(src->pub.base.nodeType);
    if (!dst) return nullptr;
    dst->prefixStr = src->prefixStr;
    dst->localNameStr = src->localNameStr;
    dst->nsStr = src->nsStr;
    dst->textBytes = src->textBytes;
    dst->binBytes = src->binBytes;
    dst->qnPrefixStr = src->qnPrefixStr;
    dst->qnLocalStr = src->qnLocalStr;
    dst->qnNsStr = src->qnNsStr;
    dst->implicitEndElement = src->implicitEndElement;

    if (src->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) {
        dst->pub.elem.isEmpty = src->pub.elem.isEmpty;
        for (const XmlNode::OwnedAttr *sa : src->attrs) {
            auto *da = new (std::nothrow) XmlNode::OwnedAttr();
            if (!da) { xmlnode_free_subtree(dst); return nullptr; }
            da->pub.singleQuote = sa->pub.singleQuote;
            da->pub.isXmlNs = sa->pub.isXmlNs;
            da->prefixStr = sa->prefixStr;
            da->localNameStr = sa->localNameStr;
            da->nsStr = sa->nsStr;
            da->valStr = sa->valStr;
            da->isBinaryVal = sa->isBinaryVal;
            da->binData = sa->binData;
            da->qnPrefixStr = sa->qnPrefixStr;
            da->qnLocalStr = sa->qnLocalStr;
            da->qnNsStr = sa->qnNsStr;
            if (sa->customText) {
                da->typed = sa->typed;
                da->customText = (WS_XML_TEXT *)&da->typed;
            }
            dst->attrs.push_back(da);
        }
    } else if (src->pub.base.nodeType == WS_XML_NODE_TYPE_TEXT) {
        if (src->pub.text.text && src->pub.text.text->textType != WS_XML_TEXT_TYPE_UTF8) {
            dst->typedText = src->typedText;
            dst->pub.text.text = (WS_XML_TEXT *)&dst->typedText;
        }
    }
    xmlnode_sync_pub(dst);
    return dst;
}

XmlNode *xmlnode_clone_subtree(const XmlNode *src) {
    if (!src) return nullptr;
    XmlNode *root = xmlnode_clone_shallow(src);
    if (!root) return nullptr;
    struct CloneWork { const XmlNode *srcChild; XmlNode *dstParent; };
    std::vector<CloneWork> stack;
    if (src->firstChild) {
        if (!tt::try_vec_grow(stack, 1)) { xmlnode_free_subtree(root); return nullptr; }
        stack.push_back({ src->firstChild, root });
    }
    while (!stack.empty()) {
        CloneWork &top = stack.back();
        const XmlNode *sc = top.srcChild;
        XmlNode *dp = top.dstParent;
        if (!sc) {
            stack.pop_back();
            continue;
        }
        top.srcChild = sc->nextSibling;
        XmlNode *dc = xmlnode_clone_shallow(sc);
        if (!dc) { xmlnode_free_subtree(root); return nullptr; }
        xmlnode_append_child(dp, dc);
        if (sc->firstChild) {
            if (!tt::try_vec_grow(stack, stack.size() + 1)) { xmlnode_free_subtree(root); return nullptr; }
            stack.push_back({ sc->firstChild, dc });
        }
    }
    return root;
}

/* A text of the program with the strings in it (not the items of a list: xml_text_to_utf8 takes those one by one) */
struct WsTextCopy {
    union {
        WS_XML_TEXT text;
        WS_XML_UTF8_TEXT u8;
        WS_XML_UTF16_TEXT u16;
        WS_XML_BASE64_TEXT b64;
        WS_XML_BOOL_TEXT b;
        WS_XML_INT32_TEXT i32;
        WS_XML_INT64_TEXT i64;
        WS_XML_UINT64_TEXT u64;
        WS_XML_FLOAT_TEXT f;
        WS_XML_DOUBLE_TEXT d;
        WS_XML_DECIMAL_TEXT dec;
        WS_XML_GUID_TEXT guid;
        WS_XML_UNIQUE_ID_TEXT uid;
        WS_XML_DATETIME_TEXT dt;
        WS_XML_TIMESPAN_TEXT ts;
        WS_XML_QNAME_TEXT qn;
        WS_XML_LIST_TEXT list;
    };
    WS_XML_STRING prefix, localName, ns;
};

struct WsTextSeen {
    const WS_XML_TEXT *p;
    const WsTextSeen *prev;
};

static bool ws_text_in_seen(const WsTextSeen *s, const WS_XML_TEXT *p) {
    for (; s; s = s->prev) if (s->p == p) return true;
    return false;
}

/* Copy and validate a single WS_XML_TEXT node (non-recursive for LIST). */
static bool take_xml_text_single(const WS_XML_TEXT *orig, WsTextCopy &c) {
    if (!orig || !ws_take(orig, &c.text)) return false;
    const auto type = c.text.textType;
    auto whole = [&](auto &m) { return ws_take(reinterpret_cast<const std::remove_reference_t<decltype(m)> *>(orig), &m); };
    auto name = [](WS_XML_STRING *&s, WS_XML_STRING &copy) {
        const WS_XML_STRING *p = s;
        if (p && !take_xml_string(p, copy)) return false;
        s = const_cast<WS_XML_STRING *>(p);
        return true;
    };
    bool ok = false;
    switch (type) {
        case WS_XML_TEXT_TYPE_UTF8:      ok = whole(c.u8) && probe_read(c.u8.value.bytes, c.u8.value.length); break;
        case WS_XML_TEXT_TYPE_UTF16:     ok = whole(c.u16) && probe_read(c.u16.bytes, c.u16.byteCount); break;
        case WS_XML_TEXT_TYPE_BASE64:    ok = whole(c.b64) && probe_read(c.b64.bytes, c.b64.length); break;
        case WS_XML_TEXT_TYPE_BOOL:      ok = whole(c.b); break;
        case WS_XML_TEXT_TYPE_INT32:     ok = whole(c.i32); break;
        case WS_XML_TEXT_TYPE_INT64:     ok = whole(c.i64); break;
        case WS_XML_TEXT_TYPE_UINT64:    ok = whole(c.u64); break;
        case WS_XML_TEXT_TYPE_FLOAT:     ok = whole(c.f); break;
        case WS_XML_TEXT_TYPE_DOUBLE:    ok = whole(c.d); break;
        case WS_XML_TEXT_TYPE_DECIMAL:   ok = whole(c.dec); break;
        case WS_XML_TEXT_TYPE_GUID:      ok = whole(c.guid); break;
        case WS_XML_TEXT_TYPE_UNIQUE_ID: ok = whole(c.uid); break;
        case WS_XML_TEXT_TYPE_DATETIME:  ok = whole(c.dt); break;
        case WS_XML_TEXT_TYPE_TIMESPAN:  ok = whole(c.ts); break;
        case WS_XML_TEXT_TYPE_QNAME:
            ok = whole(c.qn) && name(c.qn.prefix, c.prefix) && name(c.qn.localName, c.localName) && name(c.qn.ns, c.ns);
            break;
        case WS_XML_TEXT_TYPE_LIST:
            ok = whole(c.list) && c.list.itemCount <= 65536 && probe_read_t(c.list.items, c.list.itemCount);
            break;
        default: break;
    }
    c.text.textType = type;   /* (the second look at it) */
    return ok;
}

static bool take_xml_text_impl(const WS_XML_TEXT *&t, WsTextCopy &c, const WsTextSeen *seen,
                               std::unordered_map<const WS_XML_TEXT *, size_t> &validated,
                               size_t *out_min_bytes) {
    const WS_XML_TEXT *orig = t;
    if (!orig || tt_stack_ends(32768) || ws_text_in_seen(seen, orig) || !take_xml_text_single(orig, c))
        return false;
    size_t min_bytes = 0;
    if (c.text.textType == WS_XML_TEXT_TYPE_UTF8) min_bytes = c.u8.value.length;
    else if (c.text.textType == WS_XML_TEXT_TYPE_UTF16) min_bytes = c.u16.byteCount / 2;
    else if (c.text.textType == WS_XML_TEXT_TYPE_BASE64) min_bytes = c.b64.length;
    else if (c.text.textType == WS_XML_TEXT_TYPE_LIST) {
        auto it = validated.find(orig);
        if (it != validated.end()) {
            min_bytes = it->second;
        } else {
            WsTextSeen cur{ orig, seen };
            for (ULONG i = 0; i < c.list.itemCount; ++i) {
                if (i > 0 && (__builtin_add_overflow(min_bytes, (size_t)1u, &min_bytes) || !tt::can_alloc_hw(min_bytes)))
                    return false;
                WS_XML_TEXT *own = nullptr;
                if (!ws_take(c.list.items + i, &own)) return false;
                if (!own) continue;
                const WS_XML_TEXT *item = own;
                WsTextCopy ic;
                size_t sub = 0;
                if (!take_xml_text_impl(item, ic, &cur, validated, &sub)) return false;
                if (__builtin_add_overflow(min_bytes, sub, &min_bytes) || !tt::can_alloc_hw(min_bytes))
                    return false;
            }
            if (!tt::try_hash_insert_probe(validated)) return false;
            validated.emplace(orig, min_bytes);
        }
    }
    if (out_min_bytes) *out_min_bytes = min_bytes;
    t = &c.text;
    return true;
}

/* On success t points to the copy */
static bool take_xml_text(const WS_XML_TEXT *&t, WsTextCopy &c) {
    std::unordered_map<const WS_XML_TEXT *, size_t> validated;
    return take_xml_text_impl(t, c, nullptr, validated, nullptr);
}

/* Append any WS_XML_TEXT to UTF-8 string (cycle-safe, stack-checked, OOM-propagating) */
static bool xml_text_append_utf8(const WS_XML_TEXT *t, std::string &out, const WsTextSeen *seen) {
    if (!t || tt_stack_ends(32768)) return false;
    auto app = [&](const char *p, size_t n) -> bool {
        if (!n) return true;
        size_t need = 0;
        if (__builtin_add_overflow(out.size(), n, &need) || !tt::try_str_reserve(out, need)) return false;
        out.append(p, n);
        return true;
    };
    auto app_s = [&](const std::string &s) -> bool { return app(s.data(), s.size()); };
    switch (t->textType) {
        case WS_XML_TEXT_TYPE_UTF8: {
            const auto *u = (const WS_XML_UTF8_TEXT *)t;
            if (!u->value.bytes || u->value.length == 0) return true;
            return app((const char *)u->value.bytes, u->value.length);
        }
        case WS_XML_TEXT_TYPE_UTF16: {
            const auto *u = (const WS_XML_UTF16_TEXT *)t;
            if (!u->bytes || u->byteCount < 2) return true;
            return app_s(utf16_to_utf8((const WCHAR *)u->bytes, u->byteCount / 2));
        }
        case WS_XML_TEXT_TYPE_BASE64: {
            const auto *b = (const WS_XML_BASE64_TEXT *)t;
            if (!b->bytes || b->length == 0) return true;
            return app_s(tt_base64_encode(b->bytes, b->length));
        }
        case WS_XML_TEXT_TYPE_BOOL: {
            const char *s = ((const WS_XML_BOOL_TEXT *)t)->value ? "true" : "false";
            return app(s, strlen(s));
        }
        case WS_XML_TEXT_TYPE_INT32: {
            char buf[32];
            int n = snprintf(buf, sizeof(buf), "%d", (int)((const WS_XML_INT32_TEXT *)t)->value);
            return n <= 0 || app(buf, (size_t)n);
        }
        case WS_XML_TEXT_TYPE_INT64: {
            char buf[32];
            int n = snprintf(buf, sizeof(buf), "%lld", (long long)((const WS_XML_INT64_TEXT *)t)->value);
            return n <= 0 || app(buf, (size_t)n);
        }
        case WS_XML_TEXT_TYPE_UINT64: {
            char buf[32];
            int n = snprintf(buf, sizeof(buf), "%llu", (unsigned long long)((const WS_XML_UINT64_TEXT *)t)->value);
            return n <= 0 || app(buf, (size_t)n);
        }
        case WS_XML_TEXT_TYPE_FLOAT: {
            float v = ((const WS_XML_FLOAT_TEXT *)t)->value;
            if (std::isnan(v)) return app("NaN", 3);
            if (std::isinf(v)) return v < 0 ? app("-INF", 4) : app("INF", 3);
            char buf[64];
            ws_c_snprintf(buf, sizeof(buf), "%.7G", (double)v);
            if (ws_c_strtof(buf, nullptr) != v) ws_c_snprintf(buf, sizeof(buf), "%.9G", (double)v);
            return app(buf, strlen(buf));
        }
        case WS_XML_TEXT_TYPE_DOUBLE: {
            double v = ((const WS_XML_DOUBLE_TEXT *)t)->value;
            if (std::isnan(v)) return app("NaN", 3);
            if (std::isinf(v)) return v < 0 ? app("-INF", 4) : app("INF", 3);
            char buf[64];
            if (v != 0.0 && std::fabs(v) < 0.1) {
                ws_c_snprintf(buf, sizeof(buf), "%.14E", v);
                if (ws_c_strtod(buf, nullptr) != v) ws_c_snprintf(buf, sizeof(buf), "%.16E", v);
                /* Strip trailing zeros in mantissa and leading zero in exponent (1.00E-02 -> 1E-2) */
                std::string s(buf);
                size_t epos = s.find('E');
                if (epos != std::string::npos) {
                    std::string mant = s.substr(0, epos);
                    std::string exp = s.substr(epos + 1);
                    if (mant.find('.') != std::string::npos) {
                        while (!mant.empty() && mant.back() == '0') mant.pop_back();
                        if (!mant.empty() && mant.back() == '.') mant.pop_back();
                    }
                    if (exp.size() >= 3 && (exp[0] == '+' || exp[0] == '-') && exp[1] == '0') {
                        exp.erase(1, 1);
                    }
                    return app_s(mant) && app("E", 1) && app_s(exp);
                }
                return app_s(s);
            }
            ws_c_snprintf(buf, sizeof(buf), "%.15G", v);
            if (ws_c_strtod(buf, nullptr) != v) ws_c_snprintf(buf, sizeof(buf), "%.17G", v);
            return app(buf, strlen(buf));
        }
        case WS_XML_TEXT_TYPE_DECIMAL:
            return app_s(format_decimal(((const WS_XML_DECIMAL_TEXT *)t)->value));
        case WS_XML_TEXT_TYPE_GUID:
            return app_s(tt_guid_format_a(((const WS_XML_GUID_TEXT *)t)->value, false, false));
        case WS_XML_TEXT_TYPE_UNIQUE_ID:
            return app("urn:uuid:", 9) && app_s(tt_guid_format_a(((const WS_XML_UNIQUE_ID_TEXT *)t)->value, false, false));
        case WS_XML_TEXT_TYPE_DATETIME:
            return app_s(format_datetime(((const WS_XML_DATETIME_TEXT *)t)->value));
        case WS_XML_TEXT_TYPE_TIMESPAN:
            return app_s(format_timespan(((const WS_XML_TIMESPAN_TEXT *)t)->value));
        case WS_XML_TEXT_TYPE_QNAME: {
            const auto *q = (const WS_XML_QNAME_TEXT *)t;
            if (q->prefix && q->prefix->length > 0 && q->prefix->bytes) {
                if (!app((const char *)q->prefix->bytes, q->prefix->length) || !app(":", 1)) return false;
            }
            if (q->localName && q->localName->length > 0 && q->localName->bytes) {
                if (!app((const char *)q->localName->bytes, q->localName->length)) return false;
            }
            return true;
        }
        case WS_XML_TEXT_TYPE_LIST: {
            const auto *l = (const WS_XML_LIST_TEXT *)t;
            for (ULONG i = 0; i < l->itemCount; ++i) {
                if (i > 0 && !app(" ", 1)) return false;
                WS_XML_TEXT *own = nullptr;
                if (!ws_take(l->items + i, &own)) break;
                if (!own) continue;
                if (ws_text_in_seen(seen, own)) return false;
                WsTextCopy ic;
                if (take_xml_text_single(own, ic)) {
                    WsTextSeen cur{ own, seen };
                    if (!xml_text_append_utf8(&ic.text, out, &cur)) return false;
                }
            }
            return true;
        }
        default:
            return true;
    }
}

/* Convert any WS_XML_TEXT to UTF-8 text string */
static std::string xml_text_to_utf8(const WS_XML_TEXT *t) {
    std::string s;
    if (!xml_text_append_utf8(t, s, nullptr)) return {};
    return s;
}

static void xmlnode_set_text_from_ws_text(XmlNode *n, const WS_XML_TEXT *t) {
    if (!n || !t) return;
    switch (t->textType) {
        case WS_XML_TEXT_TYPE_UTF8: {
            const auto *u = (const WS_XML_UTF8_TEXT *)t;
            if (u->value.bytes && u->value.length > 0)
                n->textBytes.assign((const char *)u->value.bytes, u->value.length);
            else
                n->textBytes.clear();
            n->utf8Text.text.textType = WS_XML_TEXT_TYPE_UTF8;
            n->pub.text.text = &n->utf8Text.text;
            break;
        }
        case WS_XML_TEXT_TYPE_UTF16: {
            const auto *u = (const WS_XML_UTF16_TEXT *)t;
            if (u->bytes && u->byteCount > 0)
                n->binBytes.assign(u->bytes, u->bytes + u->byteCount);
            else
                n->binBytes.clear();
            n->typedText.u16.text.textType = WS_XML_TEXT_TYPE_UTF16;
            n->pub.text.text = &n->typedText.u16.text;
            break;
        }
        case WS_XML_TEXT_TYPE_BASE64: {
            const auto *b = (const WS_XML_BASE64_TEXT *)t;
            if (b->bytes && b->length > 0)
                n->binBytes.assign(b->bytes, b->bytes + b->length);
            else
                n->binBytes.clear();
            n->typedText.b64.text.textType = WS_XML_TEXT_TYPE_BASE64;
            n->pub.text.text = &n->typedText.b64.text;
            break;
        }
        case WS_XML_TEXT_TYPE_BOOL:
            n->typedText.b = *(const WS_XML_BOOL_TEXT *)t;
            n->pub.text.text = &n->typedText.b.text;
            break;
        case WS_XML_TEXT_TYPE_INT32:
            n->typedText.i32 = *(const WS_XML_INT32_TEXT *)t;
            n->pub.text.text = &n->typedText.i32.text;
            break;
        case WS_XML_TEXT_TYPE_INT64:
            n->typedText.i64 = *(const WS_XML_INT64_TEXT *)t;
            n->pub.text.text = &n->typedText.i64.text;
            break;
        case WS_XML_TEXT_TYPE_UINT64:
            n->typedText.u64 = *(const WS_XML_UINT64_TEXT *)t;
            n->pub.text.text = &n->typedText.u64.text;
            break;
        case WS_XML_TEXT_TYPE_FLOAT:
            n->typedText.f = *(const WS_XML_FLOAT_TEXT *)t;
            n->pub.text.text = &n->typedText.f.text;
            break;
        case WS_XML_TEXT_TYPE_DOUBLE:
            n->typedText.d = *(const WS_XML_DOUBLE_TEXT *)t;
            n->pub.text.text = &n->typedText.d.text;
            break;
        case WS_XML_TEXT_TYPE_DECIMAL:
            n->typedText.dec = *(const WS_XML_DECIMAL_TEXT *)t;
            n->pub.text.text = &n->typedText.dec.text;
            break;
        case WS_XML_TEXT_TYPE_GUID:
            n->typedText.guid = *(const WS_XML_GUID_TEXT *)t;
            n->pub.text.text = &n->typedText.guid.text;
            break;
        case WS_XML_TEXT_TYPE_UNIQUE_ID:
            n->typedText.uid = *(const WS_XML_UNIQUE_ID_TEXT *)t;
            n->pub.text.text = &n->typedText.uid.text;
            break;
        case WS_XML_TEXT_TYPE_DATETIME:
            n->typedText.dt = *(const WS_XML_DATETIME_TEXT *)t;
            n->pub.text.text = &n->typedText.dt.text;
            break;
        case WS_XML_TEXT_TYPE_TIMESPAN:
            n->typedText.ts = *(const WS_XML_TIMESPAN_TEXT *)t;
            n->pub.text.text = &n->typedText.ts.text;
            break;
        case WS_XML_TEXT_TYPE_QNAME: {
            const auto *q = (const WS_XML_QNAME_TEXT *)t;
            n->qnPrefixStr = (q->prefix && q->prefix->bytes) ? std::string((const char *)q->prefix->bytes, q->prefix->length) : "";
            n->qnLocalStr = (q->localName && q->localName->bytes) ? std::string((const char *)q->localName->bytes, q->localName->length) : "";
            n->qnNsStr = (q->ns && q->ns->bytes) ? std::string((const char *)q->ns->bytes, q->ns->length) : "";
            n->typedText.qn.text.textType = WS_XML_TEXT_TYPE_QNAME;
            n->pub.text.text = &n->typedText.qn.text;
            break;
        }
        default: {
            n->textBytes = xml_text_to_utf8(t);
            n->utf8Text.text.textType = WS_XML_TEXT_TYPE_UTF8;
            n->pub.text.text = &n->utf8Text.text;
            break;
        }
    }
    xmlnode_sync_pub(n);
}

void xmlbuf_register_subtree(WS_XML_BUFFER *buf, XmlNode *n) {
    if (!buf || !n) return;
    std::vector<XmlNode *> stack;
    stack.push_back(n);
    while (!stack.empty()) {
        XmlNode *cur = stack.back();
        stack.pop_back();
        buf->ownedNodes.insert(cur);
        if (cur->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT)
            buf->endPosMap[&cur->endPosMarker] = cur;
        for (XmlNode *c = cur->firstChild; c; c = c->nextSibling) {
            stack.push_back(c);
        }
    }
}

void xmlbuf_unregister_subtree(WS_XML_BUFFER *buf, XmlNode *n) {
    if (!buf || !n) return;
    std::vector<XmlNode *> stack;
    stack.push_back(n);
    while (!stack.empty()) {
        XmlNode *cur = stack.back();
        stack.pop_back();
        buf->ownedNodes.erase(cur);
        if (cur->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT)
            buf->endPosMap.erase(&cur->endPosMarker);
        for (XmlNode *c = cur->firstChild; c; c = c->nextSibling) {
            stack.push_back(c);
        }
    }
}

bool xmlbuf_owns_node(const WS_XML_BUFFER *buf, const XmlNode *n) {
    if (!buf || !n) return false;
    return buf->ownedNodes.find(const_cast<XmlNode *>(n)) != buf->ownedNodes.end();
}

WS_XML_BUFFER *xmlbuf_create_internal(WS_HEAP *heap) {
    if (!ws_obj_valid(heap, MAGIC_HEAP)) return nullptr;
    WS_XML_BUFFER *b = new (std::nothrow) WS_XML_BUFFER();
    if (!b) return nullptr;
    b->heap = heap;
    b->bof = xmlnode_create(WS_XML_NODE_TYPE_BOF);
    b->eof = xmlnode_create(WS_XML_NODE_TYPE_EOF);
    if (!b->bof || !b->eof) {
        xmlnode_free_subtree(b->bof);
        xmlnode_free_subtree(b->eof);
        delete b;
        return nullptr;
    }
    b->ownedNodes.insert(b->bof);
    b->ownedNodes.insert(b->eof);
    ws_obj_register(b, MAGIC_XMLBUF);
    if (!ws_heap_add_xmlbuf(heap, b)) {
        xmlbuf_destroy_internal(b);
        return nullptr;
    }
    return b;
}

void xmlbuf_delete_internal(WS_XML_BUFFER *buf) {
    if (!buf) return;
    buf->magic = 0;
    buf->ownedNodes.clear();
    xmlnode_free_subtree(buf->bof);
    xmlnode_free_subtree(buf->eof);
    delete buf;
}

void xmlbuf_destroy_internal(WS_XML_BUFFER *buf) {
    bool destroyNow = false;
    if (!ws_obj_begin_free(buf, MAGIC_XMLBUF, &destroyNow)) return;
    if (destroyNow) xmlbuf_delete_internal(buf);
}

HRESULT WINAPI WsCreateXmlBuffer(WS_HEAP *heap, const WS_XML_BUFFER_PROPERTY *properties,
                                 ULONG propertyCount, WS_XML_BUFFER **buffer, WS_ERROR *error) {
    if (!ws_obj_valid(heap, MAGIC_HEAP) || !probe_write_t(buffer))
        return E_INVALIDARG;
    *buffer = nullptr;
    if (propertyCount > 0) return E_INVALIDARG;
    WS_XML_BUFFER *b = xmlbuf_create_internal(heap);
    if (!b) return E_OUTOFMEMORY;
    *buffer = b;
    return S_OK;
}

HRESULT WINAPI WsRemoveNode(const WS_XML_NODE_POSITION *nodePosition, WS_ERROR *error) {
    WS_XML_NODE_POSITION pos{};
    if (!ws_take(nodePosition, &pos) || !pos.node)
        return E_INVALIDARG;
    XmlBufRef bref(pos.buffer);
    if (!bref) return E_INVALIDARG;
    XmlNode *n = (XmlNode *)pos.node;
    if (!xmlbuf_owns_node(pos.buffer, n))
        return WS_E_INVALID_OPERATION;
    if (n == pos.buffer->bof || n == pos.buffer->eof || !n->parent)
        return WS_E_INVALID_OPERATION;
    xmlbuf_unregister_subtree(pos.buffer, n);
    xmlnode_unlink(n);
    xmlnode_free_subtree(n);
    return S_OK;
}

/* =========================================================================
 * Text XML Parser (UTF-8 / UTF-16LE / UTF-16BE -> XmlNode tree)
 * ========================================================================= */

struct NsScope {
    std::string prefix;
    std::string uri;
    ULONG depth;
};

static std::string decode_xml_entities(const char *s, size_t len, bool allowInvalidCharRefs, bool *ok) {
    std::string out;
    out.reserve(len);
    size_t i = 0;
    while (i < len) {
        if (s[i] != '&') {
            if (s[i] == '\r') {
                out.push_back('\n');
                if (i + 1 < len && s[i + 1] == '\n') ++i;
            } else {
                out.push_back(s[i]);
            }
            ++i;
            continue;
        }
        size_t semi = i + 1;
        while (semi < len && s[semi] != ';' && semi - i < 16) ++semi;
        if (semi >= len || s[semi] != ';') { *ok = false; return {}; }
        std::string ent(s + i + 1, semi - i - 1);
        if (ent == "amp") out.push_back('&');
        else if (ent == "lt") out.push_back('<');
        else if (ent == "gt") out.push_back('>');
        else if (ent == "quot") out.push_back('"');
        else if (ent == "apos") out.push_back('\'');
        else if (!ent.empty() && ent[0] == '#') {
            uint32_t cp = 0;
            bool valid = true;
            if (ent.size() >= 2 && (ent[1] == 'x' || ent[1] == 'X')) {
                if (ent.size() < 3) valid = false;
                for (size_t k = 2; valid && k < ent.size(); ++k) {
                    int d = tt_hex_val(static_cast<unsigned char>(ent[k]));
                    if (d < 0) valid = false;
                    else cp = (cp << 4) | (uint32_t)d;
                    if (cp > 0x10FFFFu) valid = false;   /* stop before 32-bit wrap (&#x100000041;) */
                }
            } else {
                if (ent.size() < 2) valid = false;
                for (size_t k = 1; valid && k < ent.size(); ++k) {
                    if (ent[k] < '0' || ent[k] > '9') valid = false;
                    else cp = cp * 10 + (uint32_t)(ent[k] - '0');
                    if (cp > 0x10FFFFu) valid = false;
                }
            }
            bool xmlCharValid = (cp == 0x9 || cp == 0xA || cp == 0xD ||
                                 (cp >= 0x20 && cp <= 0xD7FF) ||
                                 (cp >= 0xE000 && cp <= 0xFFFD) ||
                                 (cp >= 0x10000 && cp <= 0x10FFFF));
            if (!valid || (!xmlCharValid && !allowInvalidCharRefs) || cp > 0x10FFFFu) {
                *ok = false; return {};
            }
            if (cp < 0x80u) out.push_back((char)cp);
            else if (cp < 0x800u) {
                out.push_back((char)(0xC0u | (cp >> 6)));
                out.push_back((char)(0x80u | (cp & 0x3Fu)));
            } else if (cp < 0x10000u) {
                out.push_back((char)(0xE0u | (cp >> 12)));
                out.push_back((char)(0x80u | ((cp >> 6) & 0x3Fu)));
                out.push_back((char)(0x80u | (cp & 0x3Fu)));
            } else {
                out.push_back((char)(0xF0u | (cp >> 18)));
                out.push_back((char)(0x80u | ((cp >> 12) & 0x3Fu)));
                out.push_back((char)(0x80u | ((cp >> 6) & 0x3Fu)));
                out.push_back((char)(0x80u | (cp & 0x3Fu)));
            }
        } else {
            *ok = false; return {};
        }
        i = semi + 1;
    }
    *ok = true;
    return out;
}

static bool lookup_ns_in_scopes(const std::vector<NsScope> &scopes, const std::string &prefix, std::string &uriOut) {
    if (prefix == "xml") {
        uriOut = "http://www.w3.org/XML/1998/namespace";
        return true;
    }
    if (prefix == "xmlns") {
        uriOut = "http://www.w3.org/2000/xmlns/";
        return true;
    }
    for (auto it = scopes.rbegin(); it != scopes.rend(); ++it) {
        if (it->prefix == prefix) {
            uriOut = it->uri;
            return true;
        }
    }
    if (prefix.empty()) {
        uriOut.clear();
        return true;
    }
    return false;
}

static HRESULT decode_text_to_utf8(const BYTE *data, size_t len, WS_CHARSET reqCharset,
                                   WS_CHARSET *detectedCharset, tt::TryBuf &utf8Out) {
    utf8Out = tt::TryBuf();
    WS_CHARSET cs = reqCharset;
    size_t offset = 0;
    if (cs == WS_CHARSET_AUTO) {
        if (len >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF) {
            cs = WS_CHARSET_UTF8; offset = 3;
        } else if (len >= 2 && data[0] == 0xFF && data[1] == 0xFE) {
            cs = WS_CHARSET_UTF16LE; offset = 2;
        } else if (len >= 2 && data[0] == 0xFE && data[1] == 0xFF) {
            cs = WS_CHARSET_UTF16BE; offset = 2;
        } else if (len < 3) {
            return WS_E_INVALID_FORMAT;
        } else if (data[0] == 0x3C && data[1] == 0x00) {
            cs = WS_CHARSET_UTF16LE;
        } else if (data[0] == 0x00 && data[1] == 0x3C) {
            cs = WS_CHARSET_UTF16BE;
        } else {
            cs = WS_CHARSET_UTF8;
        }
    } else if (cs == WS_CHARSET_UTF8 && len >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF) {
        offset = 3;
    } else if (cs == WS_CHARSET_UTF16LE && len >= 2 && data[0] == 0xFF && data[1] == 0xFE) {
        offset = 2;
    } else if (cs == WS_CHARSET_UTF16BE && len >= 2 && data[0] == 0xFE && data[1] == 0xFF) {
        offset = 2;
    }

    if (cs == WS_CHARSET_UTF8) {
        if (!utf8Out.append(data + offset, len - offset)) return E_OUTOFMEMORY;
    } else {
        if ((len - offset) % 2 != 0) return WS_E_INVALID_FORMAT;
        size_t wlen = (len - offset) / 2;
        WCHAR wchunk[1024];
        size_t i = 0;
        while (i < wlen) {
            size_t n = std::min<size_t>(1024, wlen - i);
            for (size_t j = 0; j < n; ++j) {
                BYTE b0 = data[offset + (i + j) * 2];
                BYTE b1 = data[offset + (i + j) * 2 + 1];
                wchunk[j] = (cs == WS_CHARSET_UTF16LE) ? (WCHAR)(b0 | ((WCHAR)b1 << 8)) : (WCHAR)(b1 | ((WCHAR)b0 << 8));
            }
            /* Keep surrogate pair intact across chunk boundary */
            if (n == 1024 && i + n < wlen && wchunk[n - 1] >= 0xD800u && wchunk[n - 1] <= 0xDBFFu) --n;
            std::string piece = utf16_to_utf8(wchunk, n);
            if (!utf8Out.append(piece.data(), piece.size())) return E_OUTOFMEMORY;
            i += n;
        }
    }

    if (reqCharset == WS_CHARSET_AUTO) {
        std::string_view sv(utf8Out.data() ? utf8Out.data() : "", utf8Out.size());
        if (sv.size() >= 2 && sv[0] == '<' && sv[1] == '?') {
            size_t endPi = sv.find("?>", 2);
            if (endPi == std::string_view::npos || sv.compare(0, 6, "<?xml ") != 0 ||
                sv.find("version=", 6) == std::string_view::npos || sv.find("version=", 6) > endPi)
                return WS_E_INVALID_FORMAT;
        } else if (sv.size() >= 2 && sv[0] == '<' && sv[1] == '!' && sv.size() < 4) {
            return WS_E_INVALID_FORMAT;
        }
    }

    if (detectedCharset) *detectedCharset = cs;
    return S_OK;
}

static bool is_name_delim(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '/' || c == '<' || c == '>' || c == '=' || c == '?' || c == '\0';
}

static HRESULT parse_text_xml_to_tree(std::string_view src, XmlNode *bof,
                                      ULONG maxDepth, ULONG maxAttrs, ULONG maxNs,
                                      bool allowFragment, bool allowInvalidCharRefs) {
    size_t pos = 0;
    size_t len = src.size();
    XmlNode *curParent = bof;
    ULONG depth = 0;
    bool rootSeen = false;
    std::vector<NsScope> scopes;

    auto skip_ws = [&]() {
        while (pos < len && (src[pos] == ' ' || src[pos] == '\t' || src[pos] == '\r' || src[pos] == '\n')) ++pos;
    };
    auto defer_err = [&](HRESULT err) -> HRESULT {
        XmlNode *en = xmlnode_create(WS_XML_NODE_TYPE_TEXT);
        if (!en) return E_OUTOFMEMORY;
        en->implicitEndElement = true;
        en->typedText.i32.value = (int32_t)err;
        xmlnode_sync_pub(en);
        xmlnode_append_child(curParent, en);
        return S_OK;
    };

    while (pos < len) {
        if (src[pos] == '<') {
            if (pos + 1 >= len) return defer_err(WS_E_INVALID_FORMAT);
            if (src[pos + 1] == '?') {
                /* Processing instruction / XML declaration */
                size_t close = src.find("?>", pos + 2);
                if (close == std::string::npos) return defer_err(WS_E_INVALID_FORMAT);
                pos = close + 2;
                continue;
            }
            if (pos + 4 <= len && src.compare(pos, 4, "<!--") == 0) {
                size_t close = src.find("-->", pos + 4);
                if (close == std::string::npos) return defer_err(WS_E_INVALID_FORMAT);
                XmlNode *cm = xmlnode_create(WS_XML_NODE_TYPE_COMMENT);
                if (!cm) return E_OUTOFMEMORY;
                cm->textBytes.assign(src.data() + pos + 4, close - (pos + 4));
                xmlnode_sync_pub(cm);
                xmlnode_append_child(curParent, cm);
                pos = close + 3;
                continue;
            }
            if (pos + 9 <= len && src.compare(pos, 9, "<![CDATA[") == 0) {
                if (depth == 0 && !allowFragment) return defer_err(WS_E_INVALID_FORMAT);
                size_t close = src.find("]]>", pos + 9);
                if (close == std::string::npos) return defer_err(WS_E_INVALID_FORMAT);
                XmlNode *cdStart = xmlnode_create(WS_XML_NODE_TYPE_CDATA);
                XmlNode *txt = xmlnode_create(WS_XML_NODE_TYPE_TEXT);
                XmlNode *cdEnd = xmlnode_create(WS_XML_NODE_TYPE_END_CDATA);
                if (!cdStart || !txt || !cdEnd) {
                    delete cdStart; delete txt; delete cdEnd;
                    return E_OUTOFMEMORY;
                }
                txt->textBytes.assign(src.data() + pos + 9, close - (pos + 9));
                xmlnode_sync_pub(txt);
                xmlnode_append_child(curParent, cdStart);
                xmlnode_append_child(curParent, txt);
                xmlnode_append_child(curParent, cdEnd);
                pos = close + 3;
                continue;
            }
            if (pos + 9 <= len && src.compare(pos, 9, "<!DOCTYPE") == 0) {
                /* Skip DOCTYPE (reject or skip safely without external entity expansion) */
                size_t close = src.find('>', pos + 9);
                if (close == std::string::npos) return defer_err(WS_E_INVALID_FORMAT);
                pos = close + 1;
                continue;
            }
            if (src[pos + 1] == '/') {
                /* End element */
                if (depth == 0 || curParent == bof) return defer_err(WS_E_INVALID_FORMAT);
                pos += 2;
                size_t nameStart = pos;
                while (pos < len && !is_name_delim(src[pos])) ++pos;
                std::string fullName(src.substr(nameStart, pos - nameStart));
                skip_ws();
                if (pos >= len || src[pos] != '>') return defer_err(WS_E_INVALID_FORMAT);
                ++pos;
                std::string eprefix, elocal;
                size_t colon = fullName.find(':');
                if (colon != std::string::npos) {
                    eprefix = fullName.substr(0, colon);
                    elocal = fullName.substr(colon + 1);
                } else {
                    elocal = fullName;
                }
                if (curParent->prefixStr != eprefix || curParent->localNameStr != elocal)
                    return defer_err(WS_E_INVALID_FORMAT);
                while (!scopes.empty() && scopes.back().depth == depth) scopes.pop_back();
                --depth;
                curParent = curParent->parent;
                continue;
            }

            /* Start element */
            if (depth == 0 && rootSeen && !allowFragment) return defer_err(WS_E_INVALID_FORMAT);
            if (depth >= maxDepth) return defer_err(WS_E_QUOTA_EXCEEDED);
            ++pos;
            size_t nameStart = pos;
            while (pos < len && !is_name_delim(src[pos])) ++pos;
            if (pos == nameStart) return defer_err(WS_E_INVALID_FORMAT);
            std::string fullName(src.substr(nameStart, pos - nameStart));
            std::string prefix, localName;
            size_t colon = fullName.find(':');
            if (colon != std::string::npos) {
                prefix = fullName.substr(0, colon);
                localName = fullName.substr(colon + 1);
                if (prefix.empty() || localName.empty()) return defer_err(WS_E_INVALID_FORMAT);
            } else {
                localName = fullName;
            }

            XmlNode *elem = xmlnode_create(WS_XML_NODE_TYPE_ELEMENT);
            if (!elem) return E_OUTOFMEMORY;
            elem->prefixStr = prefix;
            elem->localNameStr = localName;

            ULONG newDepth = depth + 1;
            ULONG attrCount = 0;
            bool selfClosing = false;

            while (true) {
                skip_ws();
                if (pos >= len) { delete elem; return defer_err(WS_E_INVALID_FORMAT); }
                if (src[pos] == '>') { ++pos; break; }
                if (src[pos] == '/' && pos + 1 < len && src[pos + 1] == '>') {
                    selfClosing = true; pos += 2; break;
                }
                if (attrCount >= maxAttrs) { delete elem; return defer_err(WS_E_QUOTA_EXCEEDED); }
                size_t anStart = pos;
                while (pos < len && !is_name_delim(src[pos])) ++pos;
                if (pos == anStart) { delete elem; return defer_err(WS_E_INVALID_FORMAT); }
                std::string aFull(src.substr(anStart, pos - anStart));
                skip_ws();
                if (pos >= len || src[pos] != '=') { delete elem; return defer_err(WS_E_INVALID_FORMAT); }
                ++pos;
                skip_ws();
                if (pos >= len || (src[pos] != '"' && src[pos] != '\'')) { delete elem; return defer_err(WS_E_INVALID_FORMAT); }
                char q = src[pos++];
                size_t avStart = pos;
                while (pos < len && src[pos] != q) ++pos;
                if (pos >= len) { delete elem; return defer_err(WS_E_INVALID_FORMAT); }
                bool entOk = false;
                std::string aVal = decode_xml_entities(src.data() + avStart, pos - avStart, allowInvalidCharRefs, &entOk);
                if (!entOk) { delete elem; return defer_err(WS_E_INVALID_FORMAT); }
                ++pos;

                auto *attr = new (std::nothrow) XmlNode::OwnedAttr();
                if (!attr) { delete elem; return E_OUTOFMEMORY; }
                attr->pub.singleQuote = (q == '\'') ? 1 : 0;
                attr->valStr = std::move(aVal);

                size_t acolon = aFull.find(':');
                if (aFull == "xmlns") {
                    attr->pub.isXmlNs = 1;
                    attr->prefixStr.clear();
                    attr->localNameStr = "xmlns";
                    if (scopes.size() >= maxNs) { delete attr; delete elem; return defer_err(WS_E_QUOTA_EXCEEDED); }
                    scopes.push_back({ "", attr->valStr, newDepth });
                } else if (acolon != std::string::npos && aFull.compare(0, acolon, "xmlns") == 0) {
                    attr->pub.isXmlNs = 1;
                    attr->prefixStr = aFull.substr(acolon + 1);
                    attr->localNameStr = attr->prefixStr;
                    if (scopes.size() >= maxNs) { delete attr; delete elem; return defer_err(WS_E_QUOTA_EXCEEDED); }
                    scopes.push_back({ attr->prefixStr, attr->valStr, newDepth });
                } else if (acolon != std::string::npos) {
                    attr->prefixStr = aFull.substr(0, acolon);
                    attr->localNameStr = aFull.substr(acolon + 1);
                } else {
                    attr->localNameStr = aFull;
                }
                elem->attrs.push_back(attr);
                ++attrCount;
            }

            /* Resolve namespaces for element and attributes */
            if (!lookup_ns_in_scopes(scopes, elem->prefixStr, elem->nsStr)) {
                delete elem; return defer_err(WS_E_INVALID_FORMAT);
            }
            for (auto *attr : elem->attrs) {
                if (!attr->pub.isXmlNs && !attr->prefixStr.empty()) {
                    if (!lookup_ns_in_scopes(scopes, attr->prefixStr, attr->nsStr)) {
                        delete elem; return defer_err(WS_E_INVALID_FORMAT);
                    }
                }
            }
            /* XML 1.0 well-formedness: no attribute (ns, localName) and no xmlns prefix twice in a start tag
             * (WWSAPI: WS_E_INVALID_FORMAT). Sorted keys: maxAttrs is caller-set, keep it O(n log n). */
            if (elem->attrs.size() > 1) {
                std::vector<std::string> keys;
                keys.reserve(elem->attrs.size());
                for (auto *attr : elem->attrs)
                    keys.push_back(attr->pub.isXmlNs ? std::string("\x01", 1) + attr->prefixStr
                                                     : attr->nsStr + std::string("\0", 1) + attr->localNameStr);
                std::sort(keys.begin(), keys.end());
                if (std::adjacent_find(keys.begin(), keys.end()) != keys.end()) {
                    delete elem; return defer_err(WS_E_INVALID_FORMAT);
                }
            }
            elem->pub.elem.isEmpty = selfClosing ? TRUE : FALSE;
            xmlnode_sync_pub(elem);
            xmlnode_append_child(curParent, elem);
            if (depth == 0) rootSeen = true;

            if (selfClosing) {
                while (!scopes.empty() && scopes.back().depth == newDepth) scopes.pop_back();
            } else {
                depth = newDepth;
                curParent = elem;
            }
        } else {
            /* Text content */
            size_t tStart = pos;
            while (pos < len && src[pos] != '<') ++pos;
            bool entOk = false;
            std::string txt = decode_xml_entities(src.data() + tStart, pos - tStart, allowInvalidCharRefs, &entOk);
            if (!entOk) return defer_err(WS_E_INVALID_FORMAT);
            bool allWs = true;
            for (char c : txt) {
                if (c != ' ' && c != '\t' && c != '\r' && c != '\n') { allWs = false; break; }
            }
            if (depth == 0 && !allWs && !allowFragment) return defer_err(WS_E_INVALID_FORMAT);
            if (!txt.empty()) {
                XmlNode *tn = xmlnode_create(WS_XML_NODE_TYPE_TEXT);
                if (!tn) return E_OUTOFMEMORY;
                tn->textBytes = std::move(txt);
                xmlnode_sync_pub(tn);
                xmlnode_append_child(curParent, tn);
            }
        }
    }

    for (XmlNode *p = curParent; p && p != bof; p = p->parent) {
        p->implicitEndElement = true;
        p->typedText.i32.value = (int32_t)WS_E_INVALID_FORMAT;
    }
    return S_OK;
}

/* =========================================================================
 * MC-NBFX Binary XML Parser & Serializer
 * ========================================================================= */

static void write_mbint31(std::vector<uint8_t> &out, uint32_t v) {
    while (v >= 0x80u) {
        out.push_back((uint8_t)((v & 0x7Fu) | 0x80u));
        v >>= 7;
    }
    out.push_back((uint8_t)v);
}

static bool resolve_dict_id(uint32_t rawId, const WS_XML_DICTIONARY *staticDict,
                            const WS_XML_DICTIONARY *dynDict, std::string &out,
                            const WS_XML_DICTIONARY **dictOut = nullptr, ULONG *idOut = nullptr,
                            bool requireXmlName = false) {
    uint32_t idx = rawId >> 1;
    const WS_XML_DICTIONARY *d = ((rawId & 1u) == 0)
        ? (staticDict ? staticDict : get_static_dictionary())
        : dynDict;
    if (!d) return false;
    bool isBuiltin = (d == get_static_dictionary());
    WS_XML_DICTIONARY table;
    WS_XML_STRING entry;
    if (isBuiltin) table = *d;
    else if (!ws_take(d, &table)) return false;
    if (idx >= table.stringCount || !table.strings) return false;
    size_t elemOff = 0;
    if (!tt::checked_mul((size_t)idx, sizeof(WS_XML_STRING), &elemOff) ||
        (uintptr_t)table.strings + elemOff < (uintptr_t)table.strings)
        return false;
    const WS_XML_STRING *sp = (const WS_XML_STRING *)((const BYTE *)table.strings + elemOff);
    const WS_XML_STRING *src = sp;
    if (!isBuiltin) {
        if (!ws_take(sp, &entry)) return false;
        src = &entry;
    }
    if (src->length > 0) {
        if (!src->bytes) return false;
        if (isBuiltin) {
            if (requireXmlName && memchr(src->bytes, 0, src->length)) return false;
            out.assign((const char *)src->bytes, src->length);
        } else {
            tt::TryBuf tmp;
            char chunk[2048];
            for (size_t off = 0; off < src->length; ) {
                size_t take = src->length - off < sizeof(chunk) ? (size_t)(src->length - off) : sizeof(chunk);
                if (!tt_peek_copy(chunk, src->bytes + off, take)) return false;
                if (requireXmlName && memchr(chunk, 0, take)) return false;
                if (!tmp.append(chunk, take)) return false;
                off += take;
            }
            if (tmp.size() > out.max_size()) return false;
            if (tmp.size() > out.capacity()) {
                std::string().swap(out);
                size_t probe = 0;
                if (!tt::checked_add(tmp.size(), (size_t)65u, &probe) || !tt::try_alloc_probe(probe))
                    return false;
            }
            out.assign(tmp.data(), tmp.size());
        }
    } else {
        if (requireXmlName) return false;
        out.clear();
    }
    if (dictOut) *dictOut = d;
    if (idOut) *idOut = src->id;
    return true;
}

static bool read_bin_str(const BYTE *buf, size_t len, size_t &pos, std::string &out) {
    uint32_t slen = 0;
    if (!ws_parse_mbint31_buf(buf, len, pos, &slen)) return false;
    if (slen > len - pos) return false;
    if (slen > out.max_size()) return false;
    if (slen > out.capacity()) {
        std::string().swap(out);
        size_t probe = 0;
        if (!tt::checked_add((size_t)slen, (size_t)65u, &probe) || !tt::try_alloc_probe(probe)) return false;
    }
    out.assign((const char *)buf + pos, slen);
    pos += slen;
    return true;
}

static bool read_bin_text_record(BYTE rec, const BYTE *buf, size_t len, size_t &pos,
                                 const WS_XML_DICTIONARY *staticDict, const WS_XML_DICTIONARY *dynDict,
                                 XmlNode *nodeOut, XmlNode::OwnedAttr *attrOut) {
    BYTE base = (rec >= 0x80 && (rec & 1u)) ? (BYTE)(rec - 1) : rec;
    auto store_utf8 = [&](std::string s) {
        if (nodeOut) { nodeOut->textBytes = std::move(s); nodeOut->utf8Text.text.textType = WS_XML_TEXT_TYPE_UTF8; nodeOut->pub.text.text = &nodeOut->utf8Text.text; }
        if (attrOut) { attrOut->valStr = std::move(s); attrOut->customText = nullptr; }
    };
    auto store_bool = [&](BOOL v) {
        if (nodeOut) { nodeOut->typedText.b = { { WS_XML_TEXT_TYPE_BOOL }, v }; nodeOut->pub.text.text = &nodeOut->typedText.b.text; }
        if (attrOut) { attrOut->typed.b = { { WS_XML_TEXT_TYPE_BOOL }, v }; attrOut->customText = &attrOut->typed.b.text; }
    };
    auto store_i32 = [&](int32_t v) {
        if (nodeOut) { nodeOut->typedText.i32 = { { WS_XML_TEXT_TYPE_INT32 }, v }; nodeOut->pub.text.text = &nodeOut->typedText.i32.text; }
        if (attrOut) { attrOut->typed.i32 = { { WS_XML_TEXT_TYPE_INT32 }, v }; attrOut->customText = &attrOut->typed.i32.text; }
    };
    auto store_i64 = [&](int64_t v) {
        if (nodeOut) { nodeOut->typedText.i64 = { { WS_XML_TEXT_TYPE_INT64 }, v }; nodeOut->pub.text.text = &nodeOut->typedText.i64.text; }
        if (attrOut) { attrOut->typed.i64 = { { WS_XML_TEXT_TYPE_INT64 }, v }; attrOut->customText = &attrOut->typed.i64.text; }
    };
    auto store_u64 = [&](uint64_t v) {
        if (nodeOut) { nodeOut->typedText.u64 = { { WS_XML_TEXT_TYPE_UINT64 }, v }; nodeOut->pub.text.text = &nodeOut->typedText.u64.text; }
        if (attrOut) { attrOut->typed.u64 = { { WS_XML_TEXT_TYPE_UINT64 }, v }; attrOut->customText = &attrOut->typed.u64.text; }
    };

    switch (base) {
        case 0x80: store_i32(0); return true;
        case 0x82: store_i32(1); return true;
        case 0x84: store_bool(FALSE); return true;
        case 0x86: store_bool(TRUE); return true;
        case 0x88: { if (pos + 1 > len) return false; store_i32((int8_t)buf[pos++]); return true; }
        case 0x8A: { if (pos + 2 > len) return false; int16_t v; memcpy(&v, buf + pos, 2); pos += 2; store_i32(v); return true; }
        case 0x8C: { if (pos + 4 > len) return false; int32_t v; memcpy(&v, buf + pos, 4); pos += 4; store_i32(v); return true; }
        case 0x8E: { if (pos + 8 > len) return false; int64_t v; memcpy(&v, buf + pos, 8); pos += 8; store_i64(v); return true; }
        case 0x90: {
            if (pos + 4 > len) return false;
            float v; memcpy(&v, buf + pos, 4); pos += 4;
            if (nodeOut) { nodeOut->typedText.f = { { WS_XML_TEXT_TYPE_FLOAT }, v }; nodeOut->pub.text.text = &nodeOut->typedText.f.text; }
            if (attrOut) { attrOut->typed.f = { { WS_XML_TEXT_TYPE_FLOAT }, v }; attrOut->customText = &attrOut->typed.f.text; }
            return true;
        }
        case 0x92: {
            if (pos + 8 > len) return false;
            double v; memcpy(&v, buf + pos, 8); pos += 8;
            if (nodeOut) { nodeOut->typedText.d = { { WS_XML_TEXT_TYPE_DOUBLE }, v }; nodeOut->pub.text.text = &nodeOut->typedText.d.text; }
            if (attrOut) { attrOut->typed.d = { { WS_XML_TEXT_TYPE_DOUBLE }, v }; attrOut->customText = &attrOut->typed.d.text; }
            return true;
        }
        case 0x94: {
            if (pos + 16 > len) return false;
            WS_DECIMAL dec{};
            memcpy(&dec.wReserved, buf + pos, 2);
            dec.scale = buf[pos + 2]; dec.sign = buf[pos + 3];
            memcpy(&dec.Hi32, buf + pos + 4, 4);
            memcpy(&dec.Lo64, buf + pos + 8, 8);
            pos += 16;
            if (nodeOut) { nodeOut->typedText.dec = { { WS_XML_TEXT_TYPE_DECIMAL }, dec }; nodeOut->pub.text.text = &nodeOut->typedText.dec.text; }
            if (attrOut) { attrOut->typed.dec = { { WS_XML_TEXT_TYPE_DECIMAL }, dec }; attrOut->customText = &attrOut->typed.dec.text; }
            return true;
        }
        case 0x96: {
            if (pos + 8 > len) return false;
            uint64_t raw; memcpy(&raw, buf + pos, 8); pos += 8;
            WS_DATETIME dt{};
            dt.ticks = raw & 0x3FFFFFFFFFFFFFFFULL;
            uint32_t kind = (uint32_t)(raw >> 62);
            dt.format = (kind == 1) ? WS_DATETIME_FORMAT_UTC : (kind == 2) ? WS_DATETIME_FORMAT_LOCAL : WS_DATETIME_FORMAT_NONE;
            if (nodeOut) { nodeOut->typedText.dt = { { WS_XML_TEXT_TYPE_DATETIME }, dt }; nodeOut->pub.text.text = &nodeOut->typedText.dt.text; }
            if (attrOut) { attrOut->typed.dt = { { WS_XML_TEXT_TYPE_DATETIME }, dt }; attrOut->customText = &attrOut->typed.dt.text; }
            return true;
        }
        case 0x98: case 0x9A: case 0x9C: {
            uint32_t n = 0;
            if (base == 0x98) { if (pos + 1 > len) return false; n = buf[pos++]; }
            else if (base == 0x9A) { if (pos + 2 > len) return false; uint16_t u; memcpy(&u, buf + pos, 2); pos += 2; n = u; }
            else { if (pos + 4 > len) return false; memcpy(&n, buf + pos, 4); pos += 4; }
            if (n > len - pos) return false;
            store_utf8(std::string((const char *)buf + pos, n));
            pos += n;
            return true;
        }
        case 0x9E: case 0xA0: case 0xA2: {
            uint32_t n = 0;
            if (base == 0x9E) { if (pos + 1 > len) return false; n = buf[pos++]; }
            else if (base == 0xA0) { if (pos + 2 > len) return false; uint16_t u; memcpy(&u, buf + pos, 2); pos += 2; n = u; }
            else { if (pos + 4 > len) return false; memcpy(&n, buf + pos, 4); pos += 4; }
            if (n > len - pos) return false;
            if (nodeOut) {
                nodeOut->binBytes.assign(buf + pos, buf + pos + n);
                nodeOut->typedText.b64.text.textType = WS_XML_TEXT_TYPE_BASE64;
                nodeOut->pub.text.text = &nodeOut->typedText.b64.text;
            }
            if (attrOut) {
                attrOut->binData.assign(buf + pos, buf + pos + n);
                attrOut->typed.b64.text.textType = WS_XML_TEXT_TYPE_BASE64;
                attrOut->customText = &attrOut->typed.b64.text;
            }
            pos += n;
            return true;
        }
        case 0xA8: store_utf8(""); return true;
        case 0xAA: {
            uint32_t id = 0;
            if (!ws_parse_mbint31_buf(buf, len, pos, &id)) return false;
            std::string s;
            if (!resolve_dict_id(id, staticDict, dynDict, s)) return false;
            store_utf8(std::move(s));
            return true;
        }
        case 0xAC: case 0xB0: {
            if (pos + 16 > len) return false;
            GUID g{}; memcpy(&g, buf + pos, 16); pos += 16;
            WS_XML_TEXT_TYPE tt = (base == 0xAC) ? WS_XML_TEXT_TYPE_UNIQUE_ID : WS_XML_TEXT_TYPE_GUID;
            if (nodeOut) { nodeOut->typedText.guid = { { tt }, g }; nodeOut->pub.text.text = &nodeOut->typedText.guid.text; }
            if (attrOut) { attrOut->typed.guid = { { tt }, g }; attrOut->customText = &attrOut->typed.guid.text; }
            return true;
        }
        case 0xAE: {
            if (pos + 8 > len) return false;
            int64_t ticks = 0; memcpy(&ticks, buf + pos, 8); pos += 8;
            if (ticks < INT64_MIN / 100LL || ticks > INT64_MAX / 100LL) return false;
            WS_TIMESPAN ts{}; ts.ns = ticks * 100LL;
            if (nodeOut) { nodeOut->typedText.ts = { { WS_XML_TEXT_TYPE_TIMESPAN }, ts }; nodeOut->pub.text.text = &nodeOut->typedText.ts.text; }
            if (attrOut) { attrOut->typed.ts = { { WS_XML_TEXT_TYPE_TIMESPAN }, ts }; attrOut->customText = &attrOut->typed.ts.text; }
            return true;
        }
        case 0xB2: { if (pos + 8 > len) return false; uint64_t v; memcpy(&v, buf + pos, 8); pos += 8; store_u64(v); return true; }
        case 0xB4: { if (pos + 4 > len) return false; uint32_t v; memcpy(&v, buf + pos, 4); pos += 4; store_bool(v ? TRUE : FALSE); return true; }
        case 0xB6: case 0xB8: case 0xBA: {
            uint32_t n = 0;
            if (base == 0xB6) { if (pos + 1 > len) return false; n = buf[pos++]; }
            else if (base == 0xB8) { if (pos + 2 > len) return false; uint16_t u; memcpy(&u, buf + pos, 2); pos += 2; n = u; }
            else { if (pos + 4 > len) return false; memcpy(&n, buf + pos, 4); pos += 4; }
            if (n > len - pos || (n & 1u)) return false;
            if (nodeOut) {
                nodeOut->binBytes.assign(buf + pos, buf + pos + n);
                nodeOut->typedText.u16.text.textType = WS_XML_TEXT_TYPE_UTF16;
                nodeOut->pub.text.text = &nodeOut->typedText.u16.text;
            }
            if (attrOut) {
                attrOut->binData.assign(buf + pos, buf + pos + n);
                attrOut->typed.u16.text.textType = WS_XML_TEXT_TYPE_UTF16;
                attrOut->customText = &attrOut->typed.u16.text;
            }
            pos += n;
            return true;
        }
        case 0xBC: {
            if (pos + 1 > len) return false;
            BYTE pIdx = buf[pos++];
            uint32_t id = 0;
            if (!ws_parse_mbint31_buf(buf, len, pos, &id)) return false;
            std::string local;
            if (!resolve_dict_id(id, staticDict, dynDict, local)) return false;
            std::string pfx(1, (char)('a' + (pIdx % 26)));
            if (nodeOut) {
                nodeOut->qnPrefixStr = pfx; nodeOut->qnLocalStr = local;
                nodeOut->typedText.qn.text.textType = WS_XML_TEXT_TYPE_QNAME;
                nodeOut->pub.text.text = &nodeOut->typedText.qn.text;
            }
            if (attrOut) {
                attrOut->qnPrefixStr = pfx; attrOut->qnLocalStr = local;
                attrOut->typed.qn.text.textType = WS_XML_TEXT_TYPE_QNAME;
                attrOut->customText = &attrOut->typed.qn.text;
            }
            return true;
        }
        default:
            return false;
    }
}

static HRESULT parse_binary_xml_to_tree(const BYTE *buf, size_t len, XmlNode *bof,
                                        const WS_XML_DICTIONARY *staticDict,
                                        const WS_XML_DICTIONARY *dynDict,
                                        ULONG maxDepth, ULONG maxAttrs, ULONG maxNs) {
    size_t pos = 0;
    XmlNode *curParent = bof;
    ULONG depth = 0;
    bool hasRoot = false;
    std::vector<NsScope> scopes;

    auto finish_element_attrs = [&](XmlNode *elem, ULONG elemDepth) -> HRESULT {
        if (!lookup_ns_in_scopes(scopes, elem->prefixStr, elem->nsStr))
            return WS_E_INVALID_FORMAT;
        for (auto *a : elem->attrs) {
            if (!a->pub.isXmlNs && !a->prefixStr.empty()) {
                if (!lookup_ns_in_scopes(scopes, a->prefixStr, a->nsStr))
                    return WS_E_INVALID_FORMAT;
            }
        }
        xmlnode_sync_pub(elem);
        return S_OK;
    };

    while (pos < len) {
        BYTE rec = buf[pos++];
        if (rec == 0x00 && depth == 0 && hasRoot) break; /* Trailing NBFX padding after root element */
        if (rec == 0x01) { /* EndElement */
            if (depth == 0 || curParent == bof) return WS_E_INVALID_FORMAT;
            while (!scopes.empty() && scopes.back().depth == depth) scopes.pop_back();
            --depth;
            curParent = curParent->parent;
            if (depth == 0) hasRoot = true;
            continue;
        }
        if (rec == 0x02) { /* Comment */
            std::string s;
            if (!read_bin_str(buf, len, pos, s)) return WS_E_INVALID_FORMAT;
            XmlNode *cm = xmlnode_create(WS_XML_NODE_TYPE_COMMENT);
            if (!cm) return E_OUTOFMEMORY;
            cm->textBytes = std::move(s);
            xmlnode_sync_pub(cm);
            xmlnode_append_child(curParent, cm);
            continue;
        }
        if (rec >= 0x40 && rec <= 0x77) { /* Element records */
            if (depth >= maxDepth) return WS_E_QUOTA_EXCEEDED;
            auto defer_bin_err = [&](HRESULT err) -> HRESULT {
                XmlNode *en = xmlnode_create(WS_XML_NODE_TYPE_TEXT);
                if (!en) return E_OUTOFMEMORY;
                en->implicitEndElement = true;
                en->typedText.i32.value = (int32_t)err;
                xmlnode_sync_pub(en);
                xmlnode_append_child(curParent, en);
                return S_OK;
            };
            std::string prefix, local;
            const WS_XML_DICTIONARY *locDict = nullptr;
            ULONG locId = 0;
            if (rec == 0x40) {
                if (!read_bin_str(buf, len, pos, local)) return defer_bin_err(WS_E_INVALID_FORMAT);
            } else if (rec == 0x41) {
                if (!read_bin_str(buf, len, pos, prefix) || !read_bin_str(buf, len, pos, local))
                    return defer_bin_err(WS_E_INVALID_FORMAT);
            } else if (rec == 0x42) {
                uint32_t id = 0;
                if (!ws_parse_mbint31_buf(buf, len, pos, &id) || !resolve_dict_id(id, staticDict, dynDict, local, &locDict, &locId, true))
                    return defer_bin_err(WS_E_INVALID_FORMAT);
            } else if (rec == 0x43) {
                uint32_t id = 0;
                if (!read_bin_str(buf, len, pos, prefix) || !ws_parse_mbint31_buf(buf, len, pos, &id) ||
                    !resolve_dict_id(id, staticDict, dynDict, local, &locDict, &locId, true))
                    return defer_bin_err(WS_E_INVALID_FORMAT);
            } else if (rec >= 0x44 && rec <= 0x5D) {
                prefix.assign(1, (char)('a' + (rec - 0x44)));
                uint32_t id = 0;
                if (!ws_parse_mbint31_buf(buf, len, pos, &id) || !resolve_dict_id(id, staticDict, dynDict, local, &locDict, &locId, true))
                    return defer_bin_err(WS_E_INVALID_FORMAT);
            } else {
                prefix.assign(1, (char)('a' + (rec - 0x5E)));
                if (!read_bin_str(buf, len, pos, local)) return defer_bin_err(WS_E_INVALID_FORMAT);
            }

            XmlNode *elem = xmlnode_create(WS_XML_NODE_TYPE_ELEMENT);
            if (!elem) return E_OUTOFMEMORY;
            elem->prefixStr = std::move(prefix);
            elem->localNameStr = std::move(local);
            elem->localNameDict = locDict ? locDict : (staticDict ? staticDict : get_static_dictionary());
            elem->localNameId = locId;
            ULONG newDepth = depth + 1;

            /* Read following attribute records (0x04..0x3F) */
            ULONG attrCount = 0;
            while (pos < len && buf[pos] >= 0x04 && buf[pos] <= 0x3F) {
                if (attrCount >= maxAttrs) { delete elem; return WS_E_QUOTA_EXCEEDED; }
                BYTE arec = buf[pos++];
                auto *a = new (std::nothrow) XmlNode::OwnedAttr();
                if (!a) { delete elem; return E_OUTOFMEMORY; }
                bool ok = true;
                if (arec == 0x08 || arec == 0x09 || arec == 0x0A || arec == 0x0B) {
                    a->pub.isXmlNs = 1;
                    if (arec == 0x09 || arec == 0x0B) {
                        ok = read_bin_str(buf, len, pos, a->prefixStr);
                        a->localNameStr = a->prefixStr;
                    } else {
                        a->localNameStr = "xmlns";
                    }
                    if (ok) {
                        if (arec == 0x08 || arec == 0x09) ok = read_bin_str(buf, len, pos, a->valStr);
                        else {
                            uint32_t id = 0;
                            ok = ws_parse_mbint31_buf(buf, len, pos, &id) &&
                                 resolve_dict_id(id, staticDict, dynDict, a->valStr, &a->nsDict, &a->nsId);
                        }
                    }
                    if (ok) {
                        if (scopes.size() >= maxNs) { delete a; delete elem; return WS_E_QUOTA_EXCEEDED; }
                        scopes.push_back({ a->prefixStr, a->valStr, newDepth });
                    }
                } else {
                    if (arec == 0x04) ok = read_bin_str(buf, len, pos, a->localNameStr);
                    else if (arec == 0x05) ok = read_bin_str(buf, len, pos, a->prefixStr) && read_bin_str(buf, len, pos, a->localNameStr);
                    else if (arec == 0x06) { uint32_t id = 0; ok = ws_parse_mbint31_buf(buf, len, pos, &id) && resolve_dict_id(id, staticDict, dynDict, a->localNameStr, &a->localNameDict, &a->localNameId, true); }
                    else if (arec == 0x07) { uint32_t id = 0; ok = read_bin_str(buf, len, pos, a->prefixStr) && ws_parse_mbint31_buf(buf, len, pos, &id) && resolve_dict_id(id, staticDict, dynDict, a->localNameStr, &a->localNameDict, &a->localNameId, true); }
                    else if (arec >= 0x0C && arec <= 0x25) {
                        a->prefixStr.assign(1, (char)('a' + (arec - 0x0C)));
                        uint32_t id = 0;
                        ok = ws_parse_mbint31_buf(buf, len, pos, &id) && resolve_dict_id(id, staticDict, dynDict, a->localNameStr, &a->localNameDict, &a->localNameId, true);
                    } else if (arec >= 0x26 && arec <= 0x3F) {
                        a->prefixStr.assign(1, (char)('a' + (arec - 0x26)));
                        ok = read_bin_str(buf, len, pos, a->localNameStr);
                    }
                    if (ok && pos < len) {
                        BYTE vrec = buf[pos++];
                        ok = read_bin_text_record(vrec, buf, len, pos, staticDict, dynDict, nullptr, a);
                    } else ok = false;
                }
                if (!ok) { delete a; delete elem; return defer_bin_err(WS_E_INVALID_FORMAT); }
                elem->attrs.push_back(a);
                ++attrCount;
            }

            HRESULT hr = finish_element_attrs(elem, newDepth);
            if (FAILED(hr)) { delete elem; return hr; }
            xmlnode_append_child(curParent, elem);
            depth = newDepth;
            curParent = elem;
            continue;
        }
        if (rec >= 0x80 && rec <= 0xBD) { /* Text records */
            bool withEnd = (rec & 1u) != 0;
            XmlNode *tn = xmlnode_create(WS_XML_NODE_TYPE_TEXT);
            if (!tn) return E_OUTOFMEMORY;
            if (!read_bin_text_record(rec, buf, len, pos, staticDict, dynDict, tn, nullptr)) {
                tn->implicitEndElement = true;
                tn->typedText.i32.value = (int32_t)WS_E_INVALID_FORMAT;
                xmlnode_sync_pub(tn);
                xmlnode_append_child(curParent, tn);
                return S_OK;
            }
            xmlnode_sync_pub(tn);
            xmlnode_append_child(curParent, tn);
            if (withEnd) {
                if (depth == 0 || curParent == bof) return WS_E_INVALID_FORMAT;
                while (!scopes.empty() && scopes.back().depth == depth) scopes.pop_back();
                --depth;
                curParent = curParent->parent;
                if (depth == 0) hasRoot = true;
            }
            continue;
        }
        return WS_E_INVALID_FORMAT;
    }

    if (depth != 0) return WS_E_INVALID_FORMAT;
    return S_OK;
}

/* =========================================================================
 * XML Reader Implementation
 * ========================================================================= */

struct FlatEntry {
    XmlNode *node;       /* element/text/comment/cdata/end_cdata/bof/eof */
    bool isEndElement;   /* synthetic END_ELEMENT for an element */
};

struct WS_XML_READER {
    uint32_t magic = MAGIC_READER;
    /* Properties */
    ULONG maxDepth = kDefaultMaxDepth;
    BOOL allowFragment = FALSE;
    ULONG maxAttributes = kDefaultMaxAttributes;
    BOOL readDeclaration = TRUE;
    WS_CHARSET charset = WS_CHARSET_UTF8;
    ULONG row = 1;
    ULONG column = 1;
    ULONG utf8TrimSize = 4096;
    ULONG streamBufferSize = kDefaultStreamBufSize;
    ULONG maxRootMimePartSize = 65536;
    ULONG maxMimeHeadersSize = 4096;
    ULONG maxMimeParts = 16;
    BOOL allowInvalidCharRefs = FALSE;
    ULONG maxNamespaces = kDefaultMaxNamespaces;

    /* Input state */
    bool hasInput = false;
    bool inputFromBuffer = false;
    bool faulted = false;
    WS_XML_BUFFER *attachedBuffer = nullptr; /* refcounted via ws_obj_acquire(MAGIC_XMLBUF) */
    XmlNode *ownedBof = nullptr;             /* owned parsed tree for buffer/stream input */
    XmlNode *ownedEof = nullptr;

    /* Stream input (callback invoked outside locks) */
    WS_READ_CALLBACK streamReadCb = nullptr;
    void *streamReadState = nullptr;
    bool streamEof = false;
    WS_XML_READER_ENCODING_TYPE encodingType = WS_XML_READER_ENCODING_TYPE_TEXT;
    WS_CHARSET encodingCharset = WS_CHARSET_AUTO;
    const WS_XML_DICTIONARY *staticDict = nullptr;
    const WS_XML_DICTIONARY *dynDict = nullptr;
    tt::TryBuf rawInputBytes;

    /* Cursor over flattened event stream or direct buffer tree */
    XmlNode *curNode = nullptr;
    bool atEndElement = false;
    WS_XML_NODE endElementNode{ WS_XML_NODE_TYPE_END_ELEMENT };

    /* Attribute reading state */
    bool inAttribute = false;
    ULONG attrIndex = 0;
    bool attrTextConsumed = false;
    WS_XML_TEXT_NODE attrTextNode{};
    size_t textReadOffset = 0;
    size_t bytesReadOffset = 0;
    std::vector<uint8_t> decodedBytesCache;
    bool bytesCacheValid = false;

    /* Canonicalization state */
    bool canonActive = false;
    WS_WRITE_CALLBACK canonCb = nullptr;
    void *canonState = nullptr;
    WS_XML_CANONICALIZATION_ALGORITHM canonAlgo = WS_EXCLUSIVE_XML_CANONICALIZATION_ALGORITHM;
    std::string canonBuf;

    /* Temporary namespace string storage for WsGetNamespaceFromPrefix */
    std::string nsLookupBuf;
    WS_XML_STRING nsLookupWs{};

    ~WS_XML_READER() {
        if (attachedBuffer) {
            WS_XML_BUFFER *old = attachedBuffer;
            attachedBuffer = nullptr;
            if (ws_obj_release(old, MAGIC_XMLBUF)) xmlbuf_delete_internal(old);
        }
        xmlnode_free_subtree(ownedBof);
        xmlnode_free_subtree(ownedEof);
    }
};

static void reader_detach_buffer(WS_XML_READER *r) {
    if (WS_XML_BUFFER *old = r->attachedBuffer) {
        r->attachedBuffer = nullptr;
        if (ws_obj_release(old, MAGIC_XMLBUF)) xmlbuf_delete_internal(old);
    }
}

void xmlreader_delete_internal(WS_XML_READER *r) {
    if (!r) return;
    r->magic = 0;
    delete r;
}

static XmlNode *reader_bof(WS_XML_READER *r) {
    return r->inputFromBuffer ? (r->attachedBuffer ? r->attachedBuffer->bof : nullptr) : r->ownedBof;
}

static XmlNode *reader_eof(WS_XML_READER *r) {
    return r->inputFromBuffer ? (r->attachedBuffer ? r->attachedBuffer->eof : nullptr) : r->ownedEof;
}

static void reader_reset_read_offsets(WS_XML_READER *r) {
    r->textReadOffset = 0;
    r->bytesReadOffset = 0;
    r->bytesCacheValid = false;
    r->decodedBytesCache.clear();
}

static HRESULT call_write_cb_guest(WS_WRITE_CALLBACK cb, void *state, const void *data, size_t len, WS_ERROR *error) {
    if (!tt_code_callable((const void *)cb)) return E_INVALIDARG;
    size_t total = 0;
    if (!tt::checked_add<size_t>(sizeof(WS_BYTES), len, &total)) return E_OUTOFMEMORY;
    auto *blk = (WS_BYTES *)tt_heap_alloc(total, false);
    if (!blk) return E_OUTOFMEMORY;
    tt::UnwindUndo blk_u(blk, tt_heap_free);
    BYTE *payload = (BYTE *)(blk + 1);
    if (len) memcpy(payload, data, len);
    blk->length = (ULONG)len;
    blk->bytes = len ? payload : nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = cb(state, blk, 1, nullptr, error); }
    blk_u.end();
    tt_heap_free(blk);
    return hr;
}

static HRESULT reader_emit_canon_chunk(WS_XML_READER *r, const std::string &s, WS_ERROR *error) {
    if (!r->canonActive || s.empty() || !r->canonCb) return S_OK;
    return call_write_cb_guest(r->canonCb, r->canonState, s.data(), s.size(), error);
}

static bool xml_escape_text_into(std::string &out, const std::string &in, bool forAttr, char quoteChar = '"') {
    unsigned flags = forAttr
        ? (TT_XML_ESC_CTRL_WS | TT_XML_ESC_KEEP_GT |
           (quoteChar == '\'' ? TT_XML_ESC_APOS : (quoteChar == '"' ? TT_XML_ESC_QUOT : 0u)))
        : (TT_XML_ESC_TEXT | TT_XML_ESC_CTRL_WS);
    return tt_xml_escape_append_u8(out, in, flags);
}

static HRESULT reader_canon_current(WS_XML_READER *r, WS_ERROR *error) {
    if (!r->canonActive || !r->curNode) return S_OK;
    if (r->atEndElement) {
        std::string s = "</";
        if (!r->curNode->prefixStr.empty()) { s += r->curNode->prefixStr; s.push_back(':'); }
        s += r->curNode->localNameStr;
        s.push_back('>');
        return reader_emit_canon_chunk(r, s, error);
    }
    switch (r->curNode->pub.base.nodeType) {
        case WS_XML_NODE_TYPE_ELEMENT: {
            std::string s = "<";
            if (!r->curNode->prefixStr.empty()) { s += r->curNode->prefixStr; s.push_back(':'); }
            s += r->curNode->localNameStr;
            /* Sort xmlns attributes first, then regular attributes by ns + localName per C14N */
            std::vector<XmlNode::OwnedAttr *> nsAttrs, regAttrs;
            for (auto *a : r->curNode->attrs) {
                if (a->pub.isXmlNs) nsAttrs.push_back(a);
                else regAttrs.push_back(a);
            }
            std::sort(nsAttrs.begin(), nsAttrs.end(), [](const auto *a, const auto *b) {
                return a->prefixStr < b->prefixStr;
            });
            std::sort(regAttrs.begin(), regAttrs.end(), [](const auto *a, const auto *b) {
                if (a->nsStr != b->nsStr) return a->nsStr < b->nsStr;
                return a->localNameStr < b->localNameStr;
            });
            for (auto *a : nsAttrs) {
                s += " xmlns";
                if (!a->prefixStr.empty()) { s.push_back(':'); s += a->prefixStr; }
                s += "=\"";
                if (!xml_escape_text_into(s, a->valStr, true)) return E_OUTOFMEMORY;
                s.push_back('"');
            }
            for (auto *a : regAttrs) {
                s.push_back(' ');
                if (!a->prefixStr.empty()) { s += a->prefixStr; s.push_back(':'); }
                s += a->localNameStr;
                s += "=\"";
                if (!xml_escape_text_into(s, xml_text_to_utf8(a->pub.value), true)) return E_OUTOFMEMORY;
                s.push_back('"');
            }
            s.push_back('>');
            return reader_emit_canon_chunk(r, s, error);
        }
        case WS_XML_NODE_TYPE_TEXT: {
            std::string esc;
            if (!xml_escape_text_into(esc, xml_text_to_utf8(r->curNode->pub.text.text), false)) return E_OUTOFMEMORY;
            return reader_emit_canon_chunk(r, esc, error);
        }
        case WS_XML_NODE_TYPE_COMMENT:
            if (r->canonAlgo == WS_EXCLUSIVE_WITH_COMMENTS_XML_CANONICALIZATION_ALGORITHM ||
                r->canonAlgo == WS_INCLUSIVE_WITH_COMMENTS_XML_CANONICALIZATION_ALGORITHM) {
                return reader_emit_canon_chunk(r, "<!--" + r->curNode->textBytes + "-->", error);
            }
            return S_OK;
        default:
            return S_OK;
    }
}

static HRESULT apply_reader_properties(WS_XML_READER *r, const WS_XML_READER_PROPERTY *props, ULONG count) {
    if (count > 0 && !probe_read_t(props, count)) return E_INVALIDARG;
    for (ULONG i = 0; i < count; ++i) {
        const auto p = props[i];
        if (!p.value || !probe_read(p.value, p.valueSize)) return E_INVALIDARG;
        switch (p.id) {
            case WS_XML_READER_PROPERTY_MAX_DEPTH:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&r->maxDepth, p.value, sizeof(ULONG));
                break;
            case WS_XML_READER_PROPERTY_ALLOW_FRAGMENT:
                if (p.valueSize != sizeof(BOOL)) return E_INVALIDARG;
                memcpy(&r->allowFragment, p.value, sizeof(BOOL));
                break;
            case WS_XML_READER_PROPERTY_MAX_ATTRIBUTES:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&r->maxAttributes, p.value, sizeof(ULONG));
                break;
            case WS_XML_READER_PROPERTY_READ_DECLARATION:
                if (p.valueSize != sizeof(BOOL)) return E_INVALIDARG;
                memcpy(&r->readDeclaration, p.value, sizeof(BOOL));
                break;
            case WS_XML_READER_PROPERTY_UTF8_TRIM_SIZE:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&r->utf8TrimSize, p.value, sizeof(ULONG));
                break;
            case WS_XML_READER_PROPERTY_STREAM_BUFFER_SIZE:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&r->streamBufferSize, p.value, sizeof(ULONG));
                break;
            case WS_XML_READER_PROPERTY_STREAM_MAX_ROOT_MIME_PART_SIZE:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&r->maxRootMimePartSize, p.value, sizeof(ULONG));
                break;
            case WS_XML_READER_PROPERTY_STREAM_MAX_MIME_HEADERS_SIZE:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&r->maxMimeHeadersSize, p.value, sizeof(ULONG));
                break;
            case WS_XML_READER_PROPERTY_MAX_MIME_PARTS:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&r->maxMimeParts, p.value, sizeof(ULONG));
                break;
            case WS_XML_READER_PROPERTY_ALLOW_INVALID_CHARACTER_REFERENCES:
                if (p.valueSize != sizeof(BOOL)) return E_INVALIDARG;
                memcpy(&r->allowInvalidCharRefs, p.value, sizeof(BOOL));
                break;
            case WS_XML_READER_PROPERTY_MAX_NAMESPACES:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&r->maxNamespaces, p.value, sizeof(ULONG));
                break;
            default:
                return E_INVALIDARG;
        }
    }
    return S_OK;
}

static HRESULT reader_parse_raw_bytes(WS_XML_READER *r) {
    xmlnode_free_subtree(r->ownedBof);
    xmlnode_free_subtree(r->ownedEof);
    r->ownedBof = xmlnode_create(WS_XML_NODE_TYPE_BOF);
    r->ownedEof = xmlnode_create(WS_XML_NODE_TYPE_EOF);
    if (!r->ownedBof || !r->ownedEof) return E_OUTOFMEMORY;

    if (r->rawInputBytes.size() == 0) {
        if ((r->encodingType == WS_XML_READER_ENCODING_TYPE_TEXT ||
             r->encodingType == WS_XML_READER_ENCODING_TYPE_BINARY ||
             r->encodingType == WS_XML_READER_ENCODING_TYPE_MTOM) &&
            !r->allowFragment) {
            XmlNode *en = xmlnode_create(WS_XML_NODE_TYPE_TEXT);
            if (!en) return E_OUTOFMEMORY;
            en->implicitEndElement = true;
            en->typedText.i32.value = (int32_t)WS_E_INVALID_FORMAT;
            xmlnode_sync_pub(en);
            xmlnode_append_child(r->ownedBof, en);
        }
        r->curNode = r->ownedBof;
        r->atEndElement = false;
        return S_OK;
    }

    HRESULT hr = S_OK;
    if (r->encodingType == WS_XML_READER_ENCODING_TYPE_TEXT) {
        tt::TryBuf utf8;
        hr = decode_text_to_utf8((const BYTE *)r->rawInputBytes.data(), r->rawInputBytes.size(),
                                 r->encodingCharset, &r->charset, utf8);
        if (SUCCEEDED(hr)) {
            hr = parse_text_xml_to_tree(std::string_view(utf8.data() ? utf8.data() : "", utf8.size()),
                                        r->ownedBof, r->maxDepth, r->maxAttributes,
                                        r->maxNamespaces, r->allowFragment != FALSE,
                                        r->allowInvalidCharRefs != FALSE);
        } else if (hr == WS_E_INVALID_FORMAT) {
            r->charset = (WS_CHARSET)0;
            XmlNode *en = xmlnode_create(WS_XML_NODE_TYPE_TEXT);
            if (!en) return E_OUTOFMEMORY;
            en->implicitEndElement = true;
            en->typedText.i32.value = (int32_t)hr;
            xmlnode_sync_pub(en);
            xmlnode_append_child(r->ownedBof, en);
            hr = S_OK;
        }
    } else if (r->encodingType == WS_XML_READER_ENCODING_TYPE_BINARY) {
        hr = parse_binary_xml_to_tree((const BYTE *)r->rawInputBytes.data(), r->rawInputBytes.size(), r->ownedBof,
                                      r->staticDict, r->dynDict, r->maxDepth, r->maxAttributes, r->maxNamespaces);
    } else if (r->encodingType == WS_XML_READER_ENCODING_TYPE_MTOM) {
        /* Parse MIME multipart MTOM root XML part, MIME-header-prefixed XML, or direct XML */
        std::string_view raw(r->rawInputBytes.data() ? r->rawInputBytes.data() : "", r->rawInputBytes.size());
        size_t pos = 0;
        while (pos < raw.size() && (raw[pos] == ' ' || raw[pos] == '\t' || raw[pos] == '\r' || raw[pos] == '\n')) ++pos;
        size_t bodyStart = pos;
        size_t bodyEnd = raw.size();
        if (pos + 2 <= raw.size() && raw[pos] == '-' && raw[pos + 1] == '-') {
            size_t lineEnd = raw.find('\n', pos);
            if (lineEnd == std::string_view::npos) {
                hr = WS_E_INVALID_FORMAT;
            } else {
                size_t bEnd = lineEnd;
                if (bEnd > pos && raw[bEnd - 1] == '\r') --bEnd;
                std::string boundary(raw.substr(pos, bEnd - pos));
                size_t hdrEnd = raw.find("\r\n\r\n", lineEnd + 1);
                size_t sepLen = 4;
                size_t hdrEndLf = raw.find("\n\n", lineEnd + 1);
                if (hdrEndLf != std::string_view::npos && (hdrEnd == std::string_view::npos || hdrEndLf < hdrEnd)) {
                    hdrEnd = hdrEndLf;
                    sepLen = 2;
                }
                if (hdrEnd == std::string_view::npos) {
                    hr = WS_E_INVALID_FORMAT;
                } else {
                    bodyStart = hdrEnd + sepLen;
                    std::string crlfB = "\r\n" + boundary;
                    std::string lfB = "\n" + boundary;
                    size_t nextB = raw.find(crlfB, bodyStart);
                    size_t nextBLf = raw.find(lfB, bodyStart);
                    if (nextBLf != std::string_view::npos && (nextB == std::string_view::npos || nextBLf < nextB))
                        nextB = nextBLf;
                    if (nextB != std::string_view::npos) {
                        bodyEnd = nextB;
                    } else {
                        size_t directB = raw.find(boundary, bodyStart);
                        if (directB != std::string_view::npos) bodyEnd = directB;
                    }
                }
            }
        } else if (pos < raw.size() && raw[pos] != '<') {
            size_t hdrEnd = raw.find("\r\n\r\n", pos);
            size_t sepLen = 4;
            size_t hdrEndLf = raw.find("\n\n", pos);
            if (hdrEndLf != std::string_view::npos && (hdrEnd == std::string_view::npos || hdrEndLf < hdrEnd)) {
                hdrEnd = hdrEndLf;
                sepLen = 2;
            }
            if (hdrEnd != std::string_view::npos) {
                bodyStart = hdrEnd + sepLen;
            } else {
                hr = WS_E_INVALID_FORMAT;
            }
        }
        if (SUCCEEDED(hr)) {
            if (bodyStart < bodyEnd) {
                hr = parse_text_xml_to_tree(raw.substr(bodyStart, bodyEnd - bodyStart),
                                            r->ownedBof, r->maxDepth, r->maxAttributes,
                                            r->maxNamespaces, r->allowFragment != FALSE,
                                            r->allowInvalidCharRefs != FALSE);
            } else {
                hr = WS_E_INVALID_FORMAT;
            }
        }
    } else if (r->encodingType == WS_XML_READER_ENCODING_TYPE_RAW) {
        XmlNode *elem = xmlnode_create(WS_XML_NODE_TYPE_ELEMENT);
        XmlNode *txt = xmlnode_create(WS_XML_NODE_TYPE_TEXT);
        if (!elem || !txt) { delete elem; delete txt; return E_OUTOFMEMORY; }
        elem->localNameStr = "Binary";
        xmlnode_sync_pub(elem);
        if (r->rawInputBytes.size()) {
            if (!tt::try_alloc_probe(r->rawInputBytes.size())) { delete elem; delete txt; return E_OUTOFMEMORY; }
            txt->binBytes.assign((const uint8_t *)r->rawInputBytes.data(),
                                 (const uint8_t *)r->rawInputBytes.data() + r->rawInputBytes.size());
        }
        txt->typedText.b64.text.textType = WS_XML_TEXT_TYPE_BASE64;
        txt->pub.text.text = &txt->typedText.b64.text;
        xmlnode_sync_pub(txt);
        xmlnode_append_child(elem, txt);
        xmlnode_append_child(r->ownedBof, elem);
    } else {
        hr = E_INVALIDARG;
    }

    r->curNode = r->ownedBof;
    r->atEndElement = false;
    return hr;
}

static bool reader_tree_has_deferred_err(const XmlNode *n) {
    for (const XmlNode *c = n ? n->firstChild : nullptr; c; c = c->nextSibling) {
        if (c->implicitEndElement || reader_tree_has_deferred_err(c)) return true;
    }
    return false;
}

static bool reader_tree_needs_more(const XmlNode *bof) {
    if (!bof) return true;
    bool hasElem = false;
    for (const XmlNode *c = bof->firstChild; c; c = c->nextSibling) {
        if (c->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) hasElem = true;
    }
    return !hasElem || reader_tree_has_deferred_err(bof);
}

static HRESULT reader_fill_stream(WS_XML_READER *r, ULONG minSize, bool drainAll, WS_ERROR *error) {
    if (!r->streamReadCb || r->streamEof) return S_OK;
    if (r->ownedBof && r->curNode != r->ownedBof) return S_OK;
    if (!drainAll && minSize == 0) return S_OK;
    if (!drainAll && minSize > 0 && r->rawInputBytes.size() >= minSize) return S_OK;
    ULONG bufSz = r->streamBufferSize ? r->streamBufferSize : kDefaultStreamBufSize;
    if (minSize > bufSz) bufSz = minSize;
    uint8_t *tmp = (uint8_t *)tt_heap_alloc(bufSz, false);
    if (!tmp) return E_OUTOFMEMORY;
    tt::UnwindUndo tmp_u(tmp, tt_heap_free);
    bool appended = false;
    HRESULT loopHr = S_OK;
    while (!r->streamEof) {
        if (!drainAll && ((minSize > 0 && r->rawInputBytes.size() >= minSize) ||
                          (minSize == 0 && r->rawInputBytes.size() > 0)))
            break;
        ULONG got = 0;
        if (!tt_code_callable((const void *)r->streamReadCb)) { loopHr = E_INVALIDARG; break; }
        HRESULT hr;
        { tt::AppCall app; hr = r->streamReadCb(r->streamReadState, tmp, bufSz, &got, nullptr, error); }
        if (FAILED(hr)) { loopHr = hr; break; }
        if (got == 0) {
            r->streamEof = true;
            break;
        }
        if (got > bufSz) got = bufSz;
        if (!r->rawInputBytes.append(tmp, got)) { loopHr = E_OUTOFMEMORY; break; }
        appended = true;
    }
    tmp_u.end();
    tt_heap_free(tmp);
    if (FAILED(loopHr)) return loopHr;
    if (!appended && !r->streamEof) return S_OK;
    return reader_parse_raw_bytes(r);
}

static HRESULT reader_ensure_stream_loaded(WS_XML_READER *r, WS_ERROR *error) {
    if (!r->streamReadCb) return S_OK;
    if (r->rawInputBytes.size() == 0) return WS_E_QUOTA_EXCEEDED;
    if (r->streamEof) return S_OK;
    if (r->ownedBof && r->curNode != r->ownedBof) return S_OK;
    if (!reader_tree_needs_more(r->ownedBof)) return S_OK;
    return reader_fill_stream(r, 0, true, error);
}

/* Advance cursor by one XML event in document order */
static void reader_step_next(WS_XML_READER *r) {
    XmlNode *bof = reader_bof(r);
    XmlNode *eof = reader_eof(r);
    if (!r->curNode || r->curNode == eof) {
        r->curNode = eof;
        r->atEndElement = false;
        return;
    }
    if (r->curNode == bof) {
        r->curNode = bof->firstChild ? bof->firstChild : eof;
        r->atEndElement = false;
        return;
    }
    if (r->curNode->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT && !r->atEndElement) {
        if (r->curNode->firstChild) {
            r->curNode = r->curNode->firstChild;
            r->atEndElement = false;
        } else {
            r->atEndElement = true;
        }
        return;
    }
    /* Leaving current node (either atEndElement for element, or leaf node) */
    if (r->curNode->nextSibling) {
        r->curNode = r->curNode->nextSibling;
        r->atEndElement = false;
    } else if (r->curNode->parent && r->curNode->parent != bof) {
        r->curNode = r->curNode->parent;
        r->atEndElement = true;
    } else {
        r->curNode = eof;
        r->atEndElement = false;
    }
}

HRESULT WINAPI WsCreateReader(const WS_XML_READER_PROPERTY *properties, ULONG propertyCount,
                              WS_XML_READER **reader, WS_ERROR *error) {
    if (!probe_write_t(reader)) return E_INVALIDARG;
    *reader = nullptr;
    WS_XML_READER *r = new (std::nothrow) WS_XML_READER();
    if (!r) return E_OUTOFMEMORY;
    HRESULT hr = apply_reader_properties(r, properties, propertyCount);
    if (FAILED(hr)) { delete r; return hr; }
    ws_obj_register(r, MAGIC_READER);
    *reader = r;
    return S_OK;
}

void WINAPI WsFreeReader(WS_XML_READER *reader) {
    bool destroyNow = false;
    if (!ws_obj_begin_free(reader, MAGIC_READER, &destroyNow)) return;
    if (destroyNow) xmlreader_delete_internal(reader);
}

HRESULT WINAPI WsSetInput(WS_XML_READER *reader, const WS_XML_READER_ENCODING *encoding,
                          const WS_XML_READER_INPUT *input, const WS_XML_READER_PROPERTY *properties,
                          ULONG propertyCount, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref || !probe_read_t(encoding) || !probe_read_t(input))
        return E_INVALIDARG;

    HRESULT hr = apply_reader_properties(reader, properties, propertyCount);
    if (FAILED(hr)) return hr;

    reader->hasInput = false;
    reader->inputFromBuffer = false;
    reader->faulted = false;
    reader_detach_buffer(reader);
    reader->streamReadCb = nullptr;
    reader->streamReadState = nullptr;
    reader->streamEof = false;
    reader->inAttribute = false;
    reader->canonActive = false;
    reader->charset = WS_CHARSET_UTF8;
    reader->rawInputBytes = tt::TryBuf();
    reader_reset_read_offsets(reader);

    reader->encodingType = encoding->encodingType;
    reader->staticDict = nullptr;
    reader->dynDict = nullptr;
    if (encoding->encodingType == WS_XML_READER_ENCODING_TYPE_TEXT) {
        const auto *te = (const WS_XML_READER_TEXT_ENCODING *)encoding;
        if (!probe_read_t(te)) return E_INVALIDARG;
        reader->encodingCharset = te->charSet;
    } else if (encoding->encodingType == WS_XML_READER_ENCODING_TYPE_BINARY) {
        const auto *be = (const WS_XML_READER_BINARY_ENCODING *)encoding;
        if (!probe_read_t(be)) return E_INVALIDARG;
        if (be->staticDictionary && be->staticDictionary != get_static_dictionary() && !probe_read_t(be->staticDictionary))
            return E_INVALIDARG;
        if (be->dynamicDictionary && !probe_read_t(be->dynamicDictionary))
            return E_INVALIDARG;
        reader->staticDict = be->staticDictionary;
        reader->dynDict = be->dynamicDictionary;
    } else if (encoding->encodingType == WS_XML_READER_ENCODING_TYPE_MTOM) {
        const auto *me = (const WS_XML_READER_MTOM_ENCODING *)encoding;
        if (!probe_read_t(me)) return E_INVALIDARG;
        reader->encodingCharset = WS_CHARSET_AUTO;
    } else if (encoding->encodingType == WS_XML_READER_ENCODING_TYPE_RAW) {
        reader->encodingCharset = WS_CHARSET_UTF8;
    } else {
        return E_INVALIDARG;
    }

    if (input->inputType == WS_XML_READER_INPUT_TYPE_BUFFER) {
        const auto *bi = (const WS_XML_READER_BUFFER_INPUT *)input;
        if (!probe_read_t(bi)) return E_INVALIDARG;
        WS_XML_READER_BUFFER_INPUT bi_snap{};
        memcpy(&bi_snap, bi, sizeof(bi_snap));
        if (bi_snap.encodedDataSize > 0) {
            if (!bi_snap.encodedData ||
                !probe_read(bi_snap.encodedData, bi_snap.encodedDataSize))
                return E_INVALIDARG;
            if (!reader->rawInputBytes.append(bi_snap.encodedData, bi_snap.encodedDataSize))
                return E_OUTOFMEMORY;
        }
        reader->streamEof = true;
        hr = reader_parse_raw_bytes(reader);
        if (FAILED(hr)) return hr;
    } else if (input->inputType == WS_XML_READER_INPUT_TYPE_STREAM) {
        const auto *si = (const WS_XML_READER_STREAM_INPUT *)input;
        if (!probe_read_t(si) || !si->readCallback || !tt_code_callable((const void *)si->readCallback)) return E_INVALIDARG;
        reader->streamReadCb = si->readCallback;
        reader->streamReadState = si->readCallbackState;
        reader->streamEof = false;
        xmlnode_free_subtree(reader->ownedBof);
        xmlnode_free_subtree(reader->ownedEof);
        reader->ownedBof = xmlnode_create(WS_XML_NODE_TYPE_BOF);
        reader->ownedEof = xmlnode_create(WS_XML_NODE_TYPE_EOF);
        if (!reader->ownedBof || !reader->ownedEof) return E_OUTOFMEMORY;
        reader->curNode = reader->ownedBof;
        reader->atEndElement = false;
    } else {
        return E_INVALIDARG;
    }

    reader->hasInput = true;
    return S_OK;
}

HRESULT WINAPI WsSetInputToBuffer(WS_XML_READER *reader, WS_XML_BUFFER *buffer,
                                  const WS_XML_READER_PROPERTY *properties, ULONG propertyCount,
                                  WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!buffer) return E_INVALIDARG;
    XmlBufRef bref(buffer);
    if (!rref || !bref) return E_INVALIDARG;
    HRESULT hr = apply_reader_properties(reader, properties, propertyCount);
    if (FAILED(hr)) return hr;
    if (!ws_obj_acquire(buffer, MAGIC_XMLBUF)) return E_INVALIDARG;
    reader_detach_buffer(reader);
    reader->hasInput = true;
    reader->inputFromBuffer = true;
    reader->faulted = false;
    reader->attachedBuffer = buffer;
    reader->streamReadCb = nullptr;
    reader->streamEof = true;
    reader->inAttribute = false;
    reader->canonActive = false;
    reader->charset = WS_CHARSET_UTF8;
    reader->curNode = buffer->bof;
    reader->atEndElement = false;
    reader_reset_read_offsets(reader);
    return S_OK;
}

HRESULT WINAPI WsGetReaderProperty(WS_XML_READER *reader, WS_XML_READER_PROPERTY_ID id,
                                   void *value, ULONG valueSize, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    if (!reader->hasInput) return WS_E_INVALID_OPERATION;
    auto write_u32 = [&](uint32_t v) -> HRESULT {
        if (valueSize != sizeof(uint32_t)) return E_INVALIDARG;
        memcpy(value, &v, sizeof(uint32_t));
        return S_OK;
    };
    switch (id) {
        case WS_XML_READER_PROPERTY_MAX_DEPTH: return write_u32(reader->maxDepth);
        case WS_XML_READER_PROPERTY_ALLOW_FRAGMENT: return write_u32((uint32_t)reader->allowFragment);
        case WS_XML_READER_PROPERTY_MAX_ATTRIBUTES: return write_u32(reader->maxAttributes);
        case WS_XML_READER_PROPERTY_READ_DECLARATION: return write_u32((uint32_t)reader->readDeclaration);
        case WS_XML_READER_PROPERTY_CHARSET:
            if (reader->streamReadCb && reader->rawInputBytes.size() == 0)
                return WS_E_QUOTA_EXCEEDED;
            if (reader->hasInput && reader->charset == (WS_CHARSET)0) return WS_E_INVALID_FORMAT;
            return write_u32((uint32_t)reader->charset);
        case WS_XML_READER_PROPERTY_ROW: return write_u32(reader->row);
        case WS_XML_READER_PROPERTY_COLUMN: return write_u32(reader->column);
        case WS_XML_READER_PROPERTY_UTF8_TRIM_SIZE:
        case WS_XML_READER_PROPERTY_STREAM_BUFFER_SIZE:
            return E_INVALIDARG;
        case WS_XML_READER_PROPERTY_IN_ATTRIBUTE: return write_u32(reader->inAttribute ? 1u : 0u);
        case WS_XML_READER_PROPERTY_STREAM_MAX_ROOT_MIME_PART_SIZE: return write_u32(reader->maxRootMimePartSize);
        case WS_XML_READER_PROPERTY_STREAM_MAX_MIME_HEADERS_SIZE: return write_u32(reader->maxMimeHeadersSize);
        case WS_XML_READER_PROPERTY_MAX_MIME_PARTS: return write_u32(reader->maxMimeParts);
        case WS_XML_READER_PROPERTY_ALLOW_INVALID_CHARACTER_REFERENCES: return write_u32((uint32_t)reader->allowInvalidCharRefs);
        case WS_XML_READER_PROPERTY_MAX_NAMESPACES: return write_u32(reader->maxNamespaces);
        default: return E_INVALIDARG;
    }
}

HRESULT WINAPI WsGetReaderNode(WS_XML_READER *reader, const WS_XML_NODE **node, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref || !probe_write_t(node)) return E_INVALIDARG;
    if (!reader->hasInput) {
        static const WS_XML_NODE k_eof_node = { WS_XML_NODE_TYPE_EOF };
        *node = &k_eof_node;
        return S_OK;
    }
    if (reader->streamReadCb && !reader->streamEof) {
        HRESULT hr = reader_ensure_stream_loaded(reader, error);
        if (FAILED(hr)) return hr;
    }
    if (reader->inAttribute) {
        /* When inside an attribute, return the text node of the attribute value */
        if (!reader->curNode || reader->curNode->pub.base.nodeType != WS_XML_NODE_TYPE_ELEMENT ||
            reader->attrIndex >= reader->curNode->attrs.size())
            return WS_E_INVALID_OPERATION;
        if (reader->attrTextConsumed) {
            *node = &reader_eof(reader)->pub.base;
            return S_OK;
        }
        reader->attrTextNode.node.nodeType = WS_XML_NODE_TYPE_TEXT;
        reader->attrTextNode.text = reader->curNode->attrs[reader->attrIndex]->pub.value;
        *node = &reader->attrTextNode.node;
        return S_OK;
    }
    if (!reader->curNode) {
        *node = &reader_eof(reader)->pub.base;
        return S_OK;
    }
    if (reader->atEndElement) {
        *node = &reader->endElementNode;
    } else {
        *node = &reader->curNode->pub.base;
    }
    return S_OK;
}

HRESULT WINAPI WsGetReaderPosition(WS_XML_READER *reader, WS_XML_NODE_POSITION *nodePosition, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref || !probe_write_t(nodePosition)) return E_INVALIDARG;
    if (!reader->inputFromBuffer || !reader->attachedBuffer) return WS_E_INVALID_OPERATION;
    nodePosition->buffer = reader->attachedBuffer;
    if (reader->atEndElement && reader->curNode &&
        reader->curNode->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) {
        reader->attachedBuffer->endPosMap[&reader->curNode->endPosMarker] = reader->curNode;
        nodePosition->node = &reader->curNode->endPosMarker;
    } else {
        nodePosition->node = reader->curNode;
    }
    return S_OK;
}

HRESULT WINAPI WsSetReaderPosition(WS_XML_READER *reader, const WS_XML_NODE_POSITION *nodePosition, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref || !probe_read_t(nodePosition)) return E_INVALIDARG;
    if (!reader->inputFromBuffer || !reader->attachedBuffer)
        return WS_E_INVALID_OPERATION;
    if (nodePosition->buffer != reader->attachedBuffer || !nodePosition->node)
        return E_INVALIDARG;
    auto it = reader->attachedBuffer->endPosMap.find((WS_XML_NODE *)nodePosition->node);
    if (it != reader->attachedBuffer->endPosMap.end()) {
        reader->curNode = it->second;
        reader->atEndElement = true;
        reader->inAttribute = false;
        reader_reset_read_offsets(reader);
        return S_OK;
    }
    XmlNode *n = (XmlNode *)nodePosition->node;
    if (!xmlbuf_owns_node(reader->attachedBuffer, n))
        return WS_E_INVALID_OPERATION;
    reader->curNode = n;
    reader->atEndElement = false;
    reader->inAttribute = false;
    reader_reset_read_offsets(reader);
    return S_OK;
}

static HRESULT reader_check_deferred_error(WS_XML_READER *r, XmlNode *prevNode, bool prevAtEnd,
                                           XmlNode *node, bool atEnd) {
    if (node && node->implicitEndElement &&
        (atEnd || node->pub.base.nodeType != WS_XML_NODE_TYPE_ELEMENT)) {
        HRESULT err = node->typedText.i32.value
                          ? (HRESULT)node->typedText.i32.value
                          : WS_E_INVALID_FORMAT;
        r->curNode = prevNode;
        r->atEndElement = prevAtEnd;
        r->faulted = true;
        return err;
    }
    return S_OK;
}

HRESULT WINAPI WsReadNode(WS_XML_READER *reader, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref) return E_INVALIDARG;
    if (!reader->hasInput) return WS_E_INVALID_OPERATION;
    if (reader->faulted) return WS_E_OBJECT_FAULTED;
    if (reader->streamReadCb && !reader->streamEof) {
        HRESULT hr = reader_ensure_stream_loaded(reader, error);
        if (FAILED(hr)) return hr;
    }
    if (reader->inAttribute) {
        reader->attrTextConsumed = true;
        return S_OK;
    }
    reader_reset_read_offsets(reader);
    XmlNode *prevNode = reader->curNode;
    bool prevAtEnd = reader->atEndElement;
    reader_step_next(reader);
    HRESULT derr = reader_check_deferred_error(reader, prevNode, prevAtEnd, reader->curNode, reader->atEndElement);
    if (FAILED(derr)) return derr;
    return reader_canon_current(reader, error);
}

HRESULT WINAPI WsFillReader(WS_XML_READER *reader, ULONG minSize, const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref) return E_INVALIDARG;
    if (!reader->hasInput) return WS_E_INVALID_OPERATION;
    HRESULT hr = S_OK;
    if (reader->streamReadCb && !reader->streamEof) {
        hr = reader_fill_stream(reader, minSize, false, error);
    }
    /* Return synchronously; WWSAPI does not invoke asyncContext callback unless WS_S_ASYNC is returned */
    return hr;
}

HRESULT WINAPI WsMoveReader(WS_XML_READER *reader, WS_MOVE_TO moveTo, BOOL *found, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref) return E_INVALIDARG;
    if (found && !probe_write_t(found)) return E_INVALIDARG;
    if (reader->faulted) return WS_E_OBJECT_FAULTED;
    if (!reader->inputFromBuffer) return WS_E_INVALID_OPERATION;
    if (reader->inAttribute) return WS_E_INVALID_OPERATION;

    XmlNode *bof = reader_bof(reader);
    XmlNode *eof = reader_eof(reader);
    XmlNode *target = nullptr;
    bool targetEnd = false;

    auto set_not_found = [&]() -> HRESULT {
        if (found) { *found = FALSE; return S_OK; }
        return WS_E_INVALID_FORMAT;
    };

    switch (moveTo) {
        case WS_MOVE_TO_ROOT_ELEMENT: {
            for (XmlNode *c = bof->firstChild; c; c = c->nextSibling) {
                if (c->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) { target = c; break; }
            }
            if (!target) return set_not_found();
            break;
        }
        case WS_MOVE_TO_NEXT_ELEMENT: {
            if (!reader->curNode || reader->curNode == bof || reader->curNode == eof) return set_not_found();
            for (XmlNode *c = reader->curNode->nextSibling; c; c = c->nextSibling) {
                if (c->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) { target = c; break; }
            }
            if (!target) return set_not_found();
            break;
        }
        case WS_MOVE_TO_PREVIOUS_ELEMENT: {
            if (!reader->curNode || reader->curNode == bof || reader->curNode == eof) return set_not_found();
            for (XmlNode *c = reader->curNode->prevSibling; c; c = c->prevSibling) {
                if (c->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) { target = c; break; }
            }
            if (!target) return set_not_found();
            break;
        }
        case WS_MOVE_TO_CHILD_ELEMENT: {
            if (!reader->curNode || reader->curNode == eof) return set_not_found();
            for (XmlNode *c = reader->curNode->firstChild; c; c = c->nextSibling) {
                if (c->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) { target = c; break; }
            }
            if (!target) return set_not_found();
            break;
        }
        case WS_MOVE_TO_END_ELEMENT: {
            if (!reader->curNode || reader->curNode == bof || reader->curNode == eof) return set_not_found();
            if (reader->curNode->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT && !reader->atEndElement) {
                target = reader->curNode;
                targetEnd = true;
            } else if (reader->curNode->parent && reader->curNode->parent != bof) {
                target = reader->curNode->parent;
                targetEnd = true;
            } else return set_not_found();
            break;
        }
        case WS_MOVE_TO_PARENT_ELEMENT: {
            if (!reader->curNode) return set_not_found();
            if (reader->atEndElement) {
                target = reader->curNode;
                targetEnd = false;
            } else if (reader->curNode->parent) {
                target = reader->curNode->parent;
                targetEnd = false;
            } else {
                return set_not_found();
            }
            break;
        }
        case WS_MOVE_TO_NEXT_NODE: {
            if (!reader->curNode || reader->curNode == eof) return set_not_found();
            if (reader->curNode == bof) target = bof->firstChild ? bof->firstChild : eof;
            else if (reader->curNode->nextSibling) target = reader->curNode->nextSibling;
            else if (reader->curNode->parent && reader->curNode->parent != bof) {
                target = reader->curNode->parent;
                targetEnd = true;
            } else if (reader->curNode->parent == bof) {
                target = eof;
            } else return set_not_found();
            break;
        }
        case WS_MOVE_TO_PREVIOUS_NODE: {
            if (!reader->curNode || reader->curNode == bof || reader->curNode == eof) return set_not_found();
            if (reader->curNode->prevSibling) target = reader->curNode->prevSibling;
            else return set_not_found();
            break;
        }
        case WS_MOVE_TO_FIRST_NODE: {
            if (!reader->curNode || !reader->curNode->parent) return set_not_found();
            target = reader->curNode->parent->firstChild;
            if (!target) return set_not_found();
            break;
        }
        case WS_MOVE_TO_BOF:
            target = bof;
            break;
        case WS_MOVE_TO_EOF:
            target = eof;
            break;
        case WS_MOVE_TO_CHILD_NODE: {
            if (!reader->curNode || !reader->curNode->firstChild) return set_not_found();
            target = reader->curNode->firstChild;
            break;
        }
        default:
            return E_INVALIDARG;
    }

    HRESULT derr = reader_check_deferred_error(reader, reader->curNode, reader->atEndElement, target, targetEnd);
    if (FAILED(derr)) return derr;

    reader->curNode = target;
    reader->atEndElement = targetEnd;
    reader_reset_read_offsets(reader);
    if (found) *found = TRUE;
    return S_OK;
}

HRESULT WINAPI WsSkipNode(WS_XML_READER *reader, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref) return E_INVALIDARG;
    if (!reader->hasInput) return WS_E_INVALID_OPERATION;
    if (reader->faulted) return WS_E_OBJECT_FAULTED;
    if (reader->streamReadCb && !reader->streamEof) {
        HRESULT hr = reader_ensure_stream_loaded(reader, error);
        if (FAILED(hr)) return hr;
    }
    if (reader->inAttribute) return WS_E_INVALID_OPERATION;
    if (!reader->curNode || reader->curNode == reader_eof(reader)) return WS_E_INVALID_OPERATION;

    if (reader->curNode->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT && !reader->atEndElement) {
        /* Step through the element subtree via WsReadNode so deferred errors and unclosed elements are checked */
        XmlNode *eof = reader_eof(reader);
        ULONG depth = 1;
        while (depth > 0) {
            HRESULT hr = WsReadNode(reader, error);
            if (FAILED(hr)) return hr;
            if (!reader->curNode || reader->curNode == eof) break;
            if (reader->curNode->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) {
                if (!reader->atEndElement) ++depth;
                else --depth;
            }
        }
        return WsReadNode(reader, error);
    }
    return WsReadNode(reader, error);
}

static bool is_ignorable_ws_node(const XmlNode *n, bool atEnd) {
    if (!n || atEnd) return false;
    if (n->pub.base.nodeType == WS_XML_NODE_TYPE_COMMENT) return true;
    if (n->pub.base.nodeType == WS_XML_NODE_TYPE_TEXT &&
        n->pub.text.text && n->pub.text.text->textType == WS_XML_TEXT_TYPE_UTF8) {
        for (char c : n->textBytes) {
            if (c != ' ' && c != '\t' && c != '\r' && c != '\n') return false;
        }
        return true;
    }
    return false;
}

static HRESULT reader_skip_trivia(WS_XML_READER *r, WS_ERROR *error) {
    if (r->streamReadCb && !r->streamEof) {
        HRESULT hr = reader_ensure_stream_loaded(r, error);
        if (FAILED(hr)) return hr;
    }
    if (r->curNode == reader_bof(r)) {
        HRESULT hr = WsReadNode(r, error);
        if (FAILED(hr)) return hr;
    }
    while (r->curNode && r->curNode != reader_eof(r) && is_ignorable_ws_node(r->curNode, r->atEndElement)) {
        HRESULT hr = WsReadNode(r, error);
        if (FAILED(hr)) return hr;
    }
    return S_OK;
}

HRESULT WINAPI WsReadStartElement(WS_XML_READER *reader, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref) return E_INVALIDARG;
    if (!reader->hasInput || reader->inAttribute) return WS_E_INVALID_OPERATION;
    if (reader->faulted) return WS_E_OBJECT_FAULTED;
    HRESULT hr = reader_skip_trivia(reader, error);
    if (FAILED(hr)) return hr;
    if (!reader->curNode || reader->atEndElement || reader->curNode->pub.base.nodeType != WS_XML_NODE_TYPE_ELEMENT) {
        reader->faulted = true;
        return WS_E_INVALID_FORMAT;
    }
    return WsReadNode(reader, error);
}

HRESULT WINAPI WsReadEndElement(WS_XML_READER *reader, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref) return E_INVALIDARG;
    if (!reader->hasInput || reader->inAttribute) return WS_E_INVALID_OPERATION;
    if (reader->faulted) return WS_E_OBJECT_FAULTED;
    HRESULT hr = reader_skip_trivia(reader, error);
    if (FAILED(hr)) return hr;
    if (!reader->curNode || !reader->atEndElement || reader->curNode->implicitEndElement) {
        reader->faulted = true;
        return WS_E_INVALID_FORMAT;
    }
    return WsReadNode(reader, error);
}

HRESULT WINAPI WsReadToStartElement(WS_XML_READER *reader, const WS_XML_STRING *localName,
                                    const WS_XML_STRING *ns, BOOL *found, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref) return E_INVALIDARG;
    WS_XML_STRING nameCopy, nsCopy;
    if (localName && !take_xml_string(localName, nameCopy)) return E_INVALIDARG;
    if (ns && !take_xml_string(ns, nsCopy)) return E_INVALIDARG;
    if (found && !probe_write_t(found)) return E_INVALIDARG;
    if (!reader->hasInput || reader->inAttribute) return WS_E_INVALID_OPERATION;
    if (reader->faulted) return WS_E_OBJECT_FAULTED;

    HRESULT hr = reader_skip_trivia(reader, error);
    if (FAILED(hr)) return hr;

    bool matched = false;
    if (reader->curNode && !reader->atEndElement &&
        reader->curNode->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) {
        bool locOk = !localName || xml_str_eq(reader->curNode->pub.elem.localName, localName);
        bool nsOk = !ns || xml_str_eq(reader->curNode->pub.elem.ns, ns);
        matched = locOk && nsOk;
    }
    if (found) {
        *found = matched ? TRUE : FALSE;
        return S_OK;
    }
    return matched ? S_OK : WS_E_INVALID_FORMAT;
}

HRESULT WINAPI WsFindAttribute(WS_XML_READER *reader, const WS_XML_STRING *localName,
                               const WS_XML_STRING *ns, BOOL required, ULONG *attributeIndex,
                               WS_ERROR *error) {
    WS_XML_STRING nameCopy, nsCopy;
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref || !take_xml_string(localName, nameCopy) || !take_xml_string(ns, nsCopy) ||
        !probe_write_t(attributeIndex))
        return E_INVALIDARG;
    if (!reader->hasInput || reader->inAttribute || !reader->curNode || reader->atEndElement ||
        reader->curNode->pub.base.nodeType != WS_XML_NODE_TYPE_ELEMENT)
        return WS_E_INVALID_OPERATION;

    for (ULONG i = 0; i < reader->curNode->attrs.size(); ++i) {
        const auto *a = reader->curNode->attrs[i];
        if (a->pub.isXmlNs) continue;
        if (xml_str_eq(a->pub.localName, localName) && xml_str_eq(a->pub.ns, ns)) {
            *attributeIndex = i;
            return S_OK;
        }
    }
    if (required) return WS_E_INVALID_FORMAT;
    *attributeIndex = ~0u;
    return S_FALSE;
}

HRESULT WINAPI WsGetXmlAttribute(WS_XML_READER *reader, const WS_XML_STRING *localName,
                                 WS_HEAP *heap, WCHAR **valueChars, ULONG *valueCharCount,
                                 WS_ERROR *error) {
    WS_XML_STRING nameCopy;
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref || !take_xml_string(localName, nameCopy) || !ws_obj_valid(heap, MAGIC_HEAP) ||
        !probe_write_t(valueChars) || !probe_write_t(valueCharCount))
        return E_INVALIDARG;
    *valueChars = nullptr;
    *valueCharCount = 0;
    if (!reader->hasInput || !reader->curNode) return WS_E_INVALID_OPERATION;

    /* Walk ancestor chain looking for xml:<localName> */
    static const BYTE kXmlNs[] = "http://www.w3.org/XML/1998/namespace";
    WS_XML_STRING xmlNsWs{ sizeof(kXmlNs) - 1, (BYTE *)kXmlNs, nullptr, 0 };
    for (XmlNode *n = reader->curNode; n && n != reader_bof(reader); n = n->parent) {
        if (n->pub.base.nodeType != WS_XML_NODE_TYPE_ELEMENT) continue;
        for (const auto *a : n->attrs) {
            if (!a->pub.isXmlNs && xml_str_eq(a->pub.localName, localName) && xml_str_eq(a->pub.ns, &xmlNsWs)) {
                std::string utf8 = xml_text_to_utf8(a->pub.value);
                std::u16string u16 = utf8_to_utf16(utf8.data(), utf8.size());
                WCHAR *buf = heap_dup_wstr(heap, (const WCHAR *)u16.data(), (ULONG)u16.size(), true);
                if (!buf) return WS_E_QUOTA_EXCEEDED;
                *valueChars = buf;
                *valueCharCount = (ULONG)u16.size();
                return S_OK;
            }
        }
    }
    return S_FALSE;
}

HRESULT WINAPI WsGetNamespaceFromPrefix(WS_XML_READER *reader, const WS_XML_STRING *prefix,
                                        BOOL required, const WS_XML_STRING **ns, WS_ERROR *error) {
    WS_XML_STRING prefixCopy;
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref || !take_xml_string(prefix, prefixCopy) || !probe_write_t(ns))
        return E_INVALIDARG;
    if (!reader->hasInput || !reader->curNode) return WS_E_INVALID_OPERATION;

    std::string pfx(prefix->bytes ? (const char *)prefix->bytes : "", prefix->length);
    if (pfx == "xml") {
        reader->nsLookupBuf = "http://www.w3.org/XML/1998/namespace";
        reader->nsLookupWs = make_xml_string_view(reader->nsLookupBuf);
        *ns = &reader->nsLookupWs;
        return S_OK;
    }
    if (pfx == "xmlns") {
        reader->nsLookupBuf = "http://www.w3.org/2000/xmlns/";
        reader->nsLookupWs = make_xml_string_view(reader->nsLookupBuf);
        *ns = &reader->nsLookupWs;
        return S_OK;
    }

    for (XmlNode *n = reader->curNode; n && n != reader_bof(reader); n = n->parent) {
        if (n->pub.base.nodeType != WS_XML_NODE_TYPE_ELEMENT) continue;
        for (const auto *a : n->attrs) {
            if (a->pub.isXmlNs && a->prefixStr == pfx) {
                reader->nsLookupBuf = a->valStr;
                reader->nsLookupWs = make_xml_string_view(reader->nsLookupBuf);
                *ns = &reader->nsLookupWs;
                return S_OK;
            }
        }
    }
    if (pfx.empty()) {
        reader->nsLookupBuf.clear();
        reader->nsLookupWs = make_xml_string_view(reader->nsLookupBuf);
        *ns = &reader->nsLookupWs;
        return S_OK;
    }
    if (!required) *ns = nullptr;
    return required ? WS_E_INVALID_FORMAT : S_FALSE;
}

HRESULT WINAPI WsReadStartAttribute(WS_XML_READER *reader, ULONG attributeIndex, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref) return E_INVALIDARG;
    if (!reader->hasInput || reader->inAttribute || !reader->curNode || reader->atEndElement ||
        reader->curNode->pub.base.nodeType != WS_XML_NODE_TYPE_ELEMENT)
        return WS_E_INVALID_OPERATION;
    if (attributeIndex >= reader->curNode->attrs.size()) return E_INVALIDARG;
    reader->inAttribute = true;
    reader->attrIndex = attributeIndex;
    reader->attrTextConsumed = false;
    reader_reset_read_offsets(reader);
    return S_OK;
}

HRESULT WINAPI WsReadEndAttribute(WS_XML_READER *reader, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref) return E_INVALIDARG;
    if (!reader->inAttribute) return WS_E_INVALID_OPERATION;
    reader->inAttribute = false;
    reader->attrTextConsumed = false;
    reader_reset_read_offsets(reader);
    return S_OK;
}

/* Helper: collect contiguous text from current reader position (attribute or element text nodes) */
static HRESULT reader_collect_text_utf8(WS_XML_READER *r, std::string &out, bool consume, WS_ERROR *error) {
    out.clear();
    if (r->inAttribute) {
        if (r->attrTextConsumed) return S_OK;
        out = xml_text_to_utf8(r->curNode->attrs[r->attrIndex]->pub.value);
        if (consume) r->attrTextConsumed = true;
        return S_OK;
    }
    while (r->curNode && !r->atEndElement &&
           (r->curNode->pub.base.nodeType == WS_XML_NODE_TYPE_TEXT ||
            r->curNode->pub.base.nodeType == WS_XML_NODE_TYPE_CDATA ||
            r->curNode->pub.base.nodeType == WS_XML_NODE_TYPE_END_CDATA ||
            r->curNode->pub.base.nodeType == WS_XML_NODE_TYPE_COMMENT)) {
        if (r->curNode->pub.base.nodeType == WS_XML_NODE_TYPE_TEXT) {
            out += xml_text_to_utf8(r->curNode->pub.text.text);
        }
        if (!consume) break;
        HRESULT hr = WsReadNode(r, error);
        if (FAILED(hr)) return hr;
    }
    return S_OK;
}

HRESULT WINAPI WsReadCharsUtf8(WS_XML_READER *reader, BYTE *bytes, ULONG maxByteCount,
                               ULONG *actualByteCount, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref) return E_INVALIDARG;
    if (!reader->hasInput) return WS_E_INVALID_OPERATION;
    if (reader->faulted) return WS_E_OBJECT_FAULTED;
    if (!probe_write_t(actualByteCount)) return E_INVALIDARG;
    if (maxByteCount > 0 && bytes && !probe_write(bytes, maxByteCount)) return E_INVALIDARG;
    *actualByteCount = 0;
    if (maxByteCount == 0) return S_OK;

    if (reader->inAttribute) {
        if (reader->attrTextConsumed) return S_OK;
        std::string txt = xml_text_to_utf8(reader->curNode->attrs[reader->attrIndex]->pub.value);
        if (reader->textReadOffset >= txt.size()) {
            reader->attrTextConsumed = true;
            return S_OK;
        }
        size_t avail = txt.size() - reader->textReadOffset;
        ULONG copy = (ULONG)std::min<size_t>(avail, maxByteCount);
        if (copy > 0) {
            if (!bytes || !tt_poke_copy(bytes, txt.data() + reader->textReadOffset, copy)) return E_INVALIDARG;
        }
        reader->textReadOffset += copy;
        if (copy < maxByteCount && reader->textReadOffset >= txt.size()) reader->attrTextConsumed = true;
        if (!tt_poke_copy(actualByteCount, &copy, sizeof(copy))) return E_INVALIDARG;
        return S_OK;
    }

    ULONG total = 0;
    while (total < maxByteCount && reader->curNode && !reader->atEndElement) {
        WS_XML_NODE_TYPE nt = reader->curNode->pub.base.nodeType;
        if (nt == WS_XML_NODE_TYPE_CDATA || nt == WS_XML_NODE_TYPE_END_CDATA || nt == WS_XML_NODE_TYPE_COMMENT) {
            HRESULT hr = WsReadNode(reader, error);
            if (FAILED(hr)) return hr;
            continue;
        }
        if (nt != WS_XML_NODE_TYPE_TEXT) break;
        std::string txt = xml_text_to_utf8(reader->curNode->pub.text.text);
        size_t avail = (reader->textReadOffset < txt.size()) ? (txt.size() - reader->textReadOffset) : 0;
        ULONG copy = (ULONG)std::min<size_t>(avail, (size_t)(maxByteCount - total));
        if (copy > 0) {
            if (!bytes || !tt_poke_copy(bytes + total, txt.data() + reader->textReadOffset, copy)) return E_INVALIDARG;
            total += copy;
            reader->textReadOffset += copy;
        }
        if (total >= maxByteCount) break;
        if (reader->textReadOffset >= txt.size()) {
            HRESULT hr = WsReadNode(reader, error);
            if (FAILED(hr)) return hr;
        } else {
            break;
        }
    }
    if (!tt_poke_copy(actualByteCount, &total, sizeof(total))) return E_INVALIDARG;
    return S_OK;
}

HRESULT WINAPI WsReadChars(WS_XML_READER *reader, WCHAR *chars, ULONG maxCharCount,
                           ULONG *actualCharCount, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref) return E_INVALIDARG;
    if (!reader->hasInput) return WS_E_INVALID_OPERATION;
    if (reader->faulted) return WS_E_OBJECT_FAULTED;
    if (!probe_write_t(actualCharCount)) return E_INVALIDARG;
    if (maxCharCount > 0 && chars) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)maxCharCount, sizeof(WCHAR), &bytes) || !probe_write(chars, bytes))
            return E_INVALIDARG;
    }
    *actualCharCount = 0;
    if (maxCharCount == 0) return S_OK;

    if (reader->inAttribute) {
        if (reader->attrTextConsumed) return S_OK;
        std::string utf8 = xml_text_to_utf8(reader->curNode->attrs[reader->attrIndex]->pub.value);
        std::u16string u16 = utf8_to_utf16(utf8.data(), utf8.size());
        if (reader->textReadOffset >= u16.size()) { reader->attrTextConsumed = true; return S_OK; }
        ULONG copy = (ULONG)std::min<size_t>(u16.size() - reader->textReadOffset, maxCharCount);
        if (copy > 0) {
            if (!chars || !tt_poke_copy(chars, u16.data() + reader->textReadOffset, (size_t)copy * sizeof(WCHAR)))
                return E_INVALIDARG;
        }
        reader->textReadOffset += copy;
        if (copy < maxCharCount && reader->textReadOffset >= u16.size()) reader->attrTextConsumed = true;
        if (!tt_poke_copy(actualCharCount, &copy, sizeof(copy))) return E_INVALIDARG;
        return S_OK;
    }

    ULONG total = 0;
    while (total < maxCharCount && reader->curNode && !reader->atEndElement) {
        WS_XML_NODE_TYPE nt = reader->curNode->pub.base.nodeType;
        if (nt == WS_XML_NODE_TYPE_CDATA || nt == WS_XML_NODE_TYPE_END_CDATA || nt == WS_XML_NODE_TYPE_COMMENT) {
            HRESULT hr = WsReadNode(reader, error);
            if (FAILED(hr)) return hr;
            continue;
        }
        if (nt != WS_XML_NODE_TYPE_TEXT) break;
        std::string utf8 = xml_text_to_utf8(reader->curNode->pub.text.text);
        std::u16string u16 = utf8_to_utf16(utf8.data(), utf8.size());
        size_t avail = (reader->textReadOffset < u16.size()) ? (u16.size() - reader->textReadOffset) : 0;
        ULONG copy = (ULONG)std::min<size_t>(avail, (size_t)(maxCharCount - total));
        if (copy > 0) {
            if (!chars || !tt_poke_copy(chars + total, u16.data() + reader->textReadOffset, (size_t)copy * sizeof(WCHAR)))
                return E_INVALIDARG;
            total += copy;
            reader->textReadOffset += copy;
        }
        if (total >= maxCharCount) break;
        if (reader->textReadOffset >= u16.size()) {
            HRESULT hr = WsReadNode(reader, error);
            if (FAILED(hr)) return hr;
        } else {
            break;
        }
    }
    if (!tt_poke_copy(actualCharCount, &total, sizeof(total))) return E_INVALIDARG;
    return S_OK;
}

HRESULT WINAPI WsReadBytes(WS_XML_READER *reader, void *bytes, ULONG maxByteCount,
                           ULONG *actualByteCount, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref) return E_INVALIDARG;
    if (!reader->hasInput) return WS_E_INVALID_OPERATION;
    if (reader->faulted) return WS_E_OBJECT_FAULTED;
    if (!probe_write_t(actualByteCount)) return E_INVALIDARG;
    if (maxByteCount > 0 && bytes && !probe_write(bytes, maxByteCount)) return E_INVALIDARG;
    *actualByteCount = 0;
    if (maxByteCount == 0) return S_OK;

    ULONG total = 0;
    while (total < maxByteCount) {
        if (!reader->bytesCacheValid) {
            const WS_XML_TEXT *t = nullptr;
            if (reader->inAttribute) {
                if (reader->attrTextConsumed) break;
                t = reader->curNode->attrs[reader->attrIndex]->pub.value;
            } else {
                while (reader->curNode && !reader->atEndElement) {
                    WS_XML_NODE_TYPE nt = reader->curNode->pub.base.nodeType;
                    if (nt == WS_XML_NODE_TYPE_CDATA || nt == WS_XML_NODE_TYPE_END_CDATA ||
                        nt == WS_XML_NODE_TYPE_COMMENT) {
                        HRESULT hr = WsReadNode(reader, error);
                        if (FAILED(hr)) return hr;
                        continue;
                    }
                    break;
                }
                if (!reader->curNode || reader->atEndElement ||
                    reader->curNode->pub.base.nodeType != WS_XML_NODE_TYPE_TEXT)
                    break;
                t = reader->curNode->pub.text.text;
            }
            if (t && t->textType == WS_XML_TEXT_TYPE_BASE64) {
                const auto *b = (const WS_XML_BASE64_TEXT *)t;
                reader->decodedBytesCache.assign(b->bytes, b->bytes ? (b->bytes + b->length) : b->bytes);
            } else {
                std::string b64;
                HRESULT hr = reader_collect_text_utf8(reader, b64, false, error);
                if (FAILED(hr)) return hr;
                if (!tt_base64_decode(b64.data(), b64.size(), reader->decodedBytesCache, TT_B64_SKIP_WS))
                    return WS_E_INVALID_FORMAT;
            }
            reader->bytesCacheValid = true;
            reader->bytesReadOffset = 0;
        }

        size_t avail = (reader->bytesReadOffset < reader->decodedBytesCache.size())
            ? (reader->decodedBytesCache.size() - reader->bytesReadOffset) : 0;
        ULONG copy = (ULONG)std::min<size_t>(avail, (size_t)(maxByteCount - total));
        if (copy > 0) {
            if (!bytes || !tt_poke_copy((BYTE *)bytes + total, reader->decodedBytesCache.data() + reader->bytesReadOffset, copy))
                return E_INVALIDARG;
            total += copy;
            reader->bytesReadOffset += copy;
        }
        if (total >= maxByteCount) break;
        reader->bytesCacheValid = false;
        reader->decodedBytesCache.clear();
        reader->bytesReadOffset = 0;
        if (reader->inAttribute) {
            reader->attrTextConsumed = true;
            break;
        }
        HRESULT hr = WsReadNode(reader, error);
        if (FAILED(hr)) return hr;
    }
    if (!tt_poke_copy(actualByteCount, &total, sizeof(total))) return E_INVALIDARG;
    return S_OK;
}

static ULONG value_type_size(WS_VALUE_TYPE vt) {
    switch (vt) {
        case WS_BOOL_VALUE_TYPE:     return sizeof(BOOL);
        case WS_INT8_VALUE_TYPE:     return sizeof(int8_t);
        case WS_INT16_VALUE_TYPE:    return sizeof(int16_t);
        case WS_INT32_VALUE_TYPE:    return sizeof(int32_t);
        case WS_INT64_VALUE_TYPE:    return sizeof(int64_t);
        case WS_UINT8_VALUE_TYPE:    return sizeof(uint8_t);
        case WS_UINT16_VALUE_TYPE:   return sizeof(uint16_t);
        case WS_UINT32_VALUE_TYPE:   return sizeof(uint32_t);
        case WS_UINT64_VALUE_TYPE:   return sizeof(uint64_t);
        case WS_FLOAT_VALUE_TYPE:    return sizeof(float);
        case WS_DOUBLE_VALUE_TYPE:   return sizeof(double);
        case WS_DECIMAL_VALUE_TYPE:  return sizeof(WS_DECIMAL);
        case WS_DATETIME_VALUE_TYPE: return sizeof(WS_DATETIME);
        case WS_TIMESPAN_VALUE_TYPE: return sizeof(WS_TIMESPAN);
        case WS_GUID_VALUE_TYPE:     return sizeof(GUID);
        case WS_DURATION_VALUE_TYPE: return sizeof(WS_DURATION);
        default: return 0;
    }
}

static std::string trim_ascii(const std::string &s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
    return s.substr(a, b - a);
}

static HRESULT parse_value_from_text(WS_VALUE_TYPE vt, const std::string &raw, void *value, ULONG valueSize) {
    ULONG expected = value_type_size(vt);
    if (expected == 0 || valueSize != expected) return E_INVALIDARG;
    std::string s = trim_ascii(raw);
    if (s.empty()) return WS_E_INVALID_FORMAT;

    switch (vt) {
        case WS_BOOL_VALUE_TYPE: {
            BOOL v = FALSE;
            if (s == "true" || s == "1") v = TRUE;
            else if (s == "false" || s == "0") v = FALSE;
            else return WS_E_INVALID_FORMAT;
            memcpy(value, &v, sizeof(v));
            return S_OK;
        }
        case WS_INT8_VALUE_TYPE:
        case WS_INT16_VALUE_TYPE:
        case WS_INT32_VALUE_TYPE:
        case WS_INT64_VALUE_TYPE: {
            tt::KeepErrno ke;
            errno = 0;
            char *end = nullptr;
            long long v = strtoll(s.c_str(), &end, 10);
            if (errno == ERANGE)
                return (vt == WS_INT32_VALUE_TYPE || vt == WS_INT64_VALUE_TYPE) ? WS_E_INVALID_FORMAT : WS_E_NUMERIC_OVERFLOW;
            if (!end || *end != '\0') return WS_E_INVALID_FORMAT;
            if (vt == WS_INT8_VALUE_TYPE) {
                if (v < INT8_MIN || v > INT8_MAX) return WS_E_NUMERIC_OVERFLOW;
                int8_t r = (int8_t)v; memcpy(value, &r, 1);
            } else if (vt == WS_INT16_VALUE_TYPE) {
                if (v < INT16_MIN || v > INT16_MAX) return WS_E_NUMERIC_OVERFLOW;
                int16_t r = (int16_t)v; memcpy(value, &r, 2);
            } else if (vt == WS_INT32_VALUE_TYPE) {
                if (v < INT32_MIN || v > INT32_MAX) return WS_E_INVALID_FORMAT;
                int32_t r = (int32_t)v; memcpy(value, &r, 4);
            } else {
                int64_t r = (int64_t)v; memcpy(value, &r, 8);
            }
            return S_OK;
        }
        case WS_UINT8_VALUE_TYPE:
        case WS_UINT16_VALUE_TYPE:
        case WS_UINT32_VALUE_TYPE:
        case WS_UINT64_VALUE_TYPE: {
            if (s[0] == '+') return WS_E_INVALID_FORMAT;
            if (s[0] == '-') {
                if (s.size() <= 1) return WS_E_INVALID_FORMAT;
                for (size_t i = 1; i < s.size(); ++i)
                    if (!isdigit((unsigned char)s[i])) return WS_E_INVALID_FORMAT;
                return WS_E_NUMERIC_OVERFLOW;
            }
            if (!isdigit((unsigned char)s[0])) return WS_E_INVALID_FORMAT;
            tt::KeepErrno ke;
            errno = 0;
            char *end = nullptr;
            unsigned long long v = strtoull(s.c_str(), &end, 10);
            if (errno == ERANGE)
                return (vt == WS_UINT64_VALUE_TYPE) ? WS_E_INVALID_FORMAT : WS_E_NUMERIC_OVERFLOW;
            if (!end || *end != '\0') return WS_E_INVALID_FORMAT;
            if (vt == WS_UINT8_VALUE_TYPE) {
                if (v > UINT8_MAX) return WS_E_NUMERIC_OVERFLOW;
                uint8_t r = (uint8_t)v; memcpy(value, &r, 1);
            } else if (vt == WS_UINT16_VALUE_TYPE) {
                if (v > UINT16_MAX) return WS_E_NUMERIC_OVERFLOW;
                uint16_t r = (uint16_t)v; memcpy(value, &r, 2);
            } else if (vt == WS_UINT32_VALUE_TYPE) {
                if (v > UINT32_MAX) return WS_E_NUMERIC_OVERFLOW;
                uint32_t r = (uint32_t)v; memcpy(value, &r, 4);
            } else {
                uint64_t r = (uint64_t)v; memcpy(value, &r, 8);
            }
            return S_OK;
        }
        case WS_FLOAT_VALUE_TYPE:
        case WS_DOUBLE_VALUE_TYPE: {
            auto is_valid_xsd_float = [](const std::string &str) -> bool {
                size_t p = 0;
                if (p < str.size() && (str[p] == '+' || str[p] == '-')) ++p;
                size_t dig = 0;
                while (p < str.size() && isdigit((unsigned char)str[p])) { ++p; ++dig; }
                if (p < str.size() && str[p] == '.') {
                    ++p;
                    while (p < str.size() && isdigit((unsigned char)str[p])) { ++p; ++dig; }
                }
                if (dig == 0) return false;
                if (p < str.size() && (str[p] == 'e' || str[p] == 'E')) {
                    ++p;
                    if (p < str.size() && (str[p] == '+' || str[p] == '-')) ++p;
                    size_t edig = 0;
                    while (p < str.size() && isdigit((unsigned char)str[p])) { ++p; ++edig; }
                    if (edig == 0) return false;
                }
                return p == str.size();
            };
            bool isSpecialZero = (s == "-" || s == "-." || s == "+" || s == "+." || s == ".");
            if (vt == WS_FLOAT_VALUE_TYPE) {
                float f = 0.0f;
                if (s == "INF") f = std::numeric_limits<float>::infinity();
                else if (s == "-INF") f = -std::numeric_limits<float>::infinity();
                else if (s == "NaN") { uint32_t bits = 0xFFC00000u; memcpy(&f, &bits, 4); }
                else if (!isSpecialZero) {
                    if (!is_valid_xsd_float(s)) return WS_E_INVALID_FORMAT;
                    char *end = nullptr;
                    f = ws_c_strtof(s.c_str(), &end);
                    if (!end || *end != '\0') return WS_E_INVALID_FORMAT;
                }
                memcpy(value, &f, sizeof(f));
            } else {
                double d = 0.0;
                if (s == "INF") d = std::numeric_limits<double>::infinity();
                else if (s == "-INF") d = -std::numeric_limits<double>::infinity();
                else if (s == "NaN") { uint64_t bits = 0xFFF8000000000000ULL; memcpy(&d, &bits, 8); }
                else if (!isSpecialZero) {
                    if (!is_valid_xsd_float(s)) return WS_E_INVALID_FORMAT;
                    char *end = nullptr;
                    d = ws_c_strtod(s.c_str(), &end);
                    if (!end || *end != '\0') return WS_E_INVALID_FORMAT;
                }
                memcpy(value, &d, sizeof(d));
            }
            return S_OK;
        }
        case WS_DECIMAL_VALUE_TYPE: {
            WS_DECIMAL dec{};
            if (!parse_decimal_str(s.data(), s.size(), &dec)) return WS_E_INVALID_FORMAT;
            memcpy(value, &dec, sizeof(dec));
            return S_OK;
        }
        case WS_DATETIME_VALUE_TYPE: {
            WS_DATETIME dt{};
            if (!parse_datetime_str(s.data(), s.size(), &dt)) return WS_E_INVALID_FORMAT;
            memcpy(value, &dt, sizeof(dt));
            return S_OK;
        }
        case WS_TIMESPAN_VALUE_TYPE: {
            WS_TIMESPAN ts{};
            if (!parse_timespan_str(s.data(), s.size(), &ts)) return WS_E_INVALID_FORMAT;
            memcpy(value, &ts, sizeof(ts));
            return S_OK;
        }
        case WS_GUID_VALUE_TYPE: {
            GUID g{};
            if (!parse_guid_str(s.data(), s.size(), &g)) return WS_E_INVALID_FORMAT;
            memcpy(value, &g, sizeof(g));
            return S_OK;
        }
        case WS_DURATION_VALUE_TYPE: {
            WS_DURATION dur{};
            if (!parse_duration_str(s.data(), s.size(), &dur)) return WS_E_INVALID_FORMAT;
            memcpy(value, &dur, sizeof(dur));
            return S_OK;
        }
        default:
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsReadValue(WS_XML_READER *reader, WS_VALUE_TYPE valueType, void *value,
                           ULONG valueSize, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    if (!reader->hasInput) return WS_E_INVALID_OPERATION;
    if (reader->faulted) return WS_E_OBJECT_FAULTED;
    std::string txt;
    HRESULT hr = reader_collect_text_utf8(reader, txt, true, error);
    if (FAILED(hr)) return hr;
    alignas(16) uint8_t localVal[64] = {};
    static_assert(sizeof(WS_DURATION) <= sizeof(localVal) && sizeof(WS_DECIMAL) <= sizeof(localVal) && sizeof(GUID) <= sizeof(localVal));
    if (valueSize > sizeof(localVal)) return E_INVALIDARG;
    hr = parse_value_from_text(valueType, txt, localVal, valueSize);
    if (hr == WS_E_INVALID_FORMAT) reader->faulted = true;   /* until the next WsSetInput */
    if (SUCCEEDED(hr) && !tt_poke_copy(value, localVal, valueSize)) return E_INVALIDARG;
    return hr;
}

HRESULT WINAPI WsReadQualifiedName(WS_XML_READER *reader, WS_HEAP *heap, WS_XML_STRING *prefix,
                                   WS_XML_STRING *localName, WS_XML_STRING *ns, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref || !ws_obj_valid(heap, MAGIC_HEAP))
        return E_INVALIDARG;
    if (!reader->hasInput) return WS_E_INVALID_OPERATION;
    if (!probe_write_t(localName)) return E_INVALIDARG;
    if (prefix && !probe_write_t(prefix)) return E_INVALIDARG;
    if (ns && !probe_write_t(ns)) return E_INVALIDARG;

    /* Snapshot in-scope namespace map before consuming text (callbacks may free/replace curNode) */
    bool hadCurNode = (reader->curNode != nullptr);
    std::unordered_map<std::string, std::string> nsScope;
    if (hadCurNode) {
        XmlNode *bof = reader_bof(reader);
        for (XmlNode *n = reader->curNode; n && n != bof; n = n->parent) {
            if (n->pub.base.nodeType != WS_XML_NODE_TYPE_ELEMENT) continue;
            for (const auto *a : n->attrs) {
                if (a->pub.isXmlNs) nsScope.emplace(a->prefixStr, a->valStr);
            }
        }
    }
    std::string raw;
    HRESULT hr = reader_collect_text_utf8(reader, raw, true, error);
    if (FAILED(hr)) return hr;
    std::string s = trim_ascii(raw);
    if (s.empty()) return WS_E_INVALID_FORMAT;

    std::string pfx, loc;
    size_t colon = s.find(':');
    if (colon != std::string::npos) {
        pfx = s.substr(0, colon);
        loc = s.substr(colon + 1);
        if (pfx.empty() || loc.empty()) return WS_E_INVALID_FORMAT;
    } else {
        loc = s;
    }

    /* Resolve prefix from snapshotted namespace map */
    if (!hadCurNode) return WS_E_INVALID_OPERATION;
    std::string resolvedNsStr;
    if (pfx == "xml") {
        resolvedNsStr = "http://www.w3.org/XML/1998/namespace";
    } else if (pfx == "xmlns") {
        resolvedNsStr = "http://www.w3.org/2000/xmlns/";
    } else {
        auto it = nsScope.find(pfx);
        if (it != nsScope.end()) resolvedNsStr = it->second;
        else if (!pfx.empty()) return WS_E_INVALID_FORMAT;
    }
    WS_XML_STRING pfxWs = make_xml_string_view(pfx);
    WS_XML_STRING resolvedNsWs = make_xml_string_view(resolvedNsStr);

    WS_XML_STRING locWs = make_xml_string_view(loc);
    WS_XML_STRING locOut{}, nsOut{}, pfxOut{};
    hr = heap_dup_xml_string(heap, locWs, &locOut);
    if (FAILED(hr)) return hr;
    if (!locOut.bytes) locOut.bytes = (BYTE *)heap_alloc(heap, 0);
    if (ns) {
        hr = heap_dup_xml_string(heap, resolvedNsWs, &nsOut);
        if (FAILED(hr)) return hr;
        if (!nsOut.bytes) nsOut.bytes = (BYTE *)heap_alloc(heap, 0);
    }
    if (prefix) {
        hr = heap_dup_xml_string(heap, pfxWs, &pfxOut);
        if (FAILED(hr)) return hr;
        if (!pfxOut.bytes) pfxOut.bytes = (BYTE *)heap_alloc(heap, 0);
    }
    if (!tt_poke_copy(localName, &locOut, sizeof(locOut))) return E_INVALIDARG;
    if (ns && !tt_poke_copy(ns, &nsOut, sizeof(nsOut))) return E_INVALIDARG;
    if (prefix && !tt_poke_copy(prefix, &pfxOut, sizeof(pfxOut))) return E_INVALIDARG;
    return S_OK;
}

HRESULT WINAPI WsReadArray(WS_XML_READER *reader, const WS_XML_STRING *localName,
                           const WS_XML_STRING *ns, WS_VALUE_TYPE valueType, void *array,
                           ULONG arraySize, ULONG itemOffset, ULONG itemCount,
                           ULONG *actualItemCount, WS_ERROR *error) {
    WS_XML_STRING nameCopy, nsCopy;
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref || !take_xml_string(localName, nameCopy) || !take_xml_string(ns, nsCopy) ||
        !probe_write_t(actualItemCount))
        return E_INVALIDARG;
    ULONG elemSz = value_type_size(valueType);
    if (elemSz == 0) return E_INVALIDARG;
    size_t endItems = 0, reqBytes = 0;
    if (!tt::checked_add((size_t)itemOffset, (size_t)itemCount, &endItems) ||
        !tt::checked_mul(endItems, (size_t)elemSz, &reqBytes) || reqBytes > arraySize)
        return E_INVALIDARG;
    if (reqBytes > 0 && !probe_write(array, arraySize)) return E_INVALIDARG;

    ULONG count = 0;
    BYTE *base = (BYTE *)array;
    while (count < itemCount) {
        BOOL found = FALSE;
        HRESULT hr = WsReadToStartElement(reader, localName, ns, &found, error);
        if (FAILED(hr)) return hr;
        if (!found) break;
        hr = WsReadStartElement(reader, error);
        if (FAILED(hr)) return hr;
        hr = WsReadValue(reader, valueType, base + (size_t)(itemOffset + count) * elemSz, elemSz, error);
        if (FAILED(hr)) return hr;
        hr = WsReadEndElement(reader, error);
        if (FAILED(hr)) return hr;
        ++count;
    }
    if (!tt_poke_copy(actualItemCount, &count, sizeof(count))) return E_INVALIDARG;
    return S_OK;
}

HRESULT WINAPI WsStartReaderCanonicalization(WS_XML_READER *reader, WS_WRITE_CALLBACK writeCallback,
                                             void *writeCallbackState,
                                             const WS_XML_CANONICALIZATION_PROPERTY *properties,
                                             ULONG propertyCount, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref || !writeCallback || !tt_code_callable((const void *)writeCallback)) return E_INVALIDARG;
    if (reader->canonActive) return WS_E_INVALID_OPERATION;
    if (propertyCount > 0 && !probe_read_t(properties, propertyCount)) return E_INVALIDARG;
    reader->canonAlgo = WS_EXCLUSIVE_XML_CANONICALIZATION_ALGORITHM;
    for (ULONG i = 0; i < propertyCount; ++i) {
        const auto p = properties[i];
        if (p.id == WS_XML_CANONICALIZATION_PROPERTY_ALGORITHM) {
            if (p.valueSize != sizeof(WS_XML_CANONICALIZATION_ALGORITHM) ||
                !probe_read(p.value, sizeof(WS_XML_CANONICALIZATION_ALGORITHM)))
                return E_INVALIDARG;
            memcpy(&reader->canonAlgo, p.value, sizeof(WS_XML_CANONICALIZATION_ALGORITHM));
        }
    }
    reader->canonCb = writeCallback;
    reader->canonState = writeCallbackState;
    reader->canonActive = true;
    return S_OK;
}

HRESULT WINAPI WsEndReaderCanonicalization(WS_XML_READER *reader, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref) return E_INVALIDARG;
    if (!reader->canonActive) return WS_E_INVALID_OPERATION;
    reader->canonActive = false;
    reader->canonCb = nullptr;
    reader->canonState = nullptr;
    return S_OK;
}

/* =========================================================================
 * XML Writer Implementation
 * ========================================================================= */

struct WS_XML_WRITER {
    uint32_t magic = MAGIC_WRITER;
    /* Properties */
    ULONG maxDepth = kDefaultMaxDepth;
    BOOL allowFragment = FALSE;
    ULONG maxAttributes = kDefaultMaxAttributes;
    BOOL writeDeclaration = FALSE;
    ULONG indent = 0;
    ULONG bufferTrimSize = 4096;
    WS_CHARSET charset = WS_CHARSET_UTF8;
    ULONG bufferMaxSize = 65536;
    ULONG maxMimePartsBufferSize = 65536;
    BOOL allowInvalidCharRefs = FALSE;
    ULONG maxNamespaces = kDefaultMaxNamespaces;
    BOOL compressEmptyElements = TRUE;
    BOOL emitUncompressedEmptyElements = FALSE;

    /* Output mode */
    bool hasOutput = false;
    bool outputToBuffer = false;
    bool faulted = false;
    WS_XML_BUFFER *attachedBuffer = nullptr;
    XmlNode *bufCurParent = nullptr;
    XmlNode *bufInsertBefore = nullptr;

    WS_XML_WRITER_ENCODING_TYPE encodingType = WS_XML_WRITER_ENCODING_TYPE_TEXT;
    WS_XML_WRITER_OUTPUT_TYPE outputType = WS_XML_WRITER_OUTPUT_TYPE_BUFFER;
    const WS_XML_DICTIONARY *staticDict = nullptr;
    WS_DYNAMIC_STRING_CALLBACK dynStringCb = nullptr;
    void *dynStringState = nullptr;
    WS_WRITE_CALLBACK streamWriteCb = nullptr;
    void *streamWriteState = nullptr;

    /* Owned tree built during write, serialized to outBytes on flush/end/get_bytes */
    XmlNode *ownedBof = nullptr;
    XmlNode *curElem = nullptr;
    ULONG curDepth = 0;
    bool atEndElement = false;
    bool startTagOpen = false;
    bool inAttribute = false;
    XmlNode::OwnedAttr *curAttr = nullptr;
    int curAttrTextKind = 0; /* 0=none, 1=utf8, 2=utf16, 3=other */
    bool inCData = false;
    ULONG autoPrefixCounter = 0;

    /* Serialized output buffer */
    std::vector<uint8_t> outBytes;
    bool serializedDirty = true;
    WS_BYTES cachedWsBytes{};
    WS_BUFFERS cachedWsBuffers{};

    /* Canonicalization */
    bool canonActive = false;
    WS_WRITE_CALLBACK canonCb = nullptr;
    void *canonState = nullptr;
    WS_XML_CANONICALIZATION_ALGORITHM canonAlgo = WS_EXCLUSIVE_XML_CANONICALIZATION_ALGORITHM;

    /* Prefix lookup scratch */
    std::string prefixLookupBuf;
    WS_XML_STRING prefixLookupWs{};

    ~WS_XML_WRITER() {
        if (attachedBuffer) {
            WS_XML_BUFFER *old = attachedBuffer;
            attachedBuffer = nullptr;
            if (ws_obj_release(old, MAGIC_XMLBUF)) xmlbuf_delete_internal(old);
        }
        xmlnode_free_subtree(ownedBof);
        delete curAttr;
    }
};

static void writer_detach_buffer(WS_XML_WRITER *w) {
    if (WS_XML_BUFFER *old = w->attachedBuffer) {
        w->attachedBuffer = nullptr;
        if (ws_obj_release(old, MAGIC_XMLBUF)) xmlbuf_delete_internal(old);
    }
}

void xmlwriter_delete_internal(WS_XML_WRITER *w) {
    if (!w) return;
    w->magic = 0;
    delete w;
}

static HRESULT apply_writer_properties(WS_XML_WRITER *w, const WS_XML_WRITER_PROPERTY *props, ULONG count) {
    if (count > 0 && !probe_read_t(props, count)) return E_INVALIDARG;
    for (ULONG i = 0; i < count; ++i) {
        const auto p = props[i];
        if (!p.value || !probe_read(p.value, p.valueSize)) return E_INVALIDARG;
        switch (p.id) {
            case WS_XML_WRITER_PROPERTY_MAX_DEPTH:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&w->maxDepth, p.value, sizeof(ULONG));
                break;
            case WS_XML_WRITER_PROPERTY_ALLOW_FRAGMENT:
                if (p.valueSize != sizeof(BOOL)) return E_INVALIDARG;
                memcpy(&w->allowFragment, p.value, sizeof(BOOL));
                break;
            case WS_XML_WRITER_PROPERTY_MAX_ATTRIBUTES:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&w->maxAttributes, p.value, sizeof(ULONG));
                break;
            case WS_XML_WRITER_PROPERTY_WRITE_DECLARATION:
                if (p.valueSize != sizeof(BOOL)) return E_INVALIDARG;
                memcpy(&w->writeDeclaration, p.value, sizeof(BOOL));
                break;
            case WS_XML_WRITER_PROPERTY_INDENT:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&w->indent, p.value, sizeof(ULONG));
                if (w->indent > 64u) w->indent = 64u;
                break;
            case WS_XML_WRITER_PROPERTY_BUFFER_TRIM_SIZE:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&w->bufferTrimSize, p.value, sizeof(ULONG));
                break;
            case WS_XML_WRITER_PROPERTY_BUFFER_MAX_SIZE:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&w->bufferMaxSize, p.value, sizeof(ULONG));
                break;
            case WS_XML_WRITER_PROPERTY_MAX_MIME_PARTS_BUFFER_SIZE:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&w->maxMimePartsBufferSize, p.value, sizeof(ULONG));
                break;
            case WS_XML_WRITER_PROPERTY_ALLOW_INVALID_CHARACTER_REFERENCES:
                if (p.valueSize != sizeof(BOOL)) return E_INVALIDARG;
                memcpy(&w->allowInvalidCharRefs, p.value, sizeof(BOOL));
                break;
            case WS_XML_WRITER_PROPERTY_MAX_NAMESPACES:
                if (p.valueSize != sizeof(ULONG)) return E_INVALIDARG;
                memcpy(&w->maxNamespaces, p.value, sizeof(ULONG));
                break;
            case WS_XML_WRITER_PROPERTY_COMPRESS_EMPTY_ELEMENTS:
                if (p.valueSize != sizeof(BOOL)) return E_INVALIDARG;
                memcpy(&w->compressEmptyElements, p.value, sizeof(BOOL));
                break;
            case WS_XML_WRITER_PROPERTY_EMIT_UNCOMPRESSED_EMPTY_ELEMENTS:
                if (p.valueSize != sizeof(BOOL)) return E_INVALIDARG;
                memcpy(&w->emitUncompressedEmptyElements, p.value, sizeof(BOOL));
                break;
            case WS_XML_WRITER_PROPERTY_INITIAL_BUFFER:
                break;
            default:
                return E_INVALIDARG;
        }
    }
    return S_OK;
}

static bool find_declared_prefix(const XmlNode *elem, const std::string &ns, std::string &pfxOut) {
    if (ns == "http://www.w3.org/XML/1998/namespace") { pfxOut = "xml"; return true; }
    if (ns == "http://www.w3.org/2000/xmlns/") { pfxOut = "xmlns"; return true; }
    for (const XmlNode *n = elem; n && n->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT; n = n->parent) {
        for (const auto *a : n->attrs) {
            if (a->pub.isXmlNs && a->valStr == ns) {
                pfxOut = a->prefixStr;
                return true;
            }
        }
    }
    return false;
}

static bool prefix_bound_to_ns(const XmlNode *elem, const std::string &pfx, const std::string &ns) {
    if (pfx == "xml") return ns == "http://www.w3.org/XML/1998/namespace";
    for (const XmlNode *n = elem; n && n->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT; n = n->parent) {
        for (const auto *a : n->attrs) {
            if (a->pub.isXmlNs && a->prefixStr == pfx) {
                return a->valStr == ns;
            }
        }
    }
    return pfx.empty() && ns.empty();
}

static HRESULT serialize_node_text(const XmlNode *root, std::string &out, ULONG indent, ULONG startDepth,
                                   bool compressEmpty, size_t maxOut,
                                   const XmlNode *openCur = nullptr, bool startTagOpen = false) {
    if (!root) return S_OK;
    if (out.size() > maxOut) return WS_E_QUOTA_EXCEEDED;
    if (indent > 64u) indent = 64u;
    std::unordered_set<const XmlNode *> openAnc;
    for (const XmlNode *p = openCur; p; p = p->parent) {
        if (!tt::try_hash_insert_probe(openAnc)) return E_OUTOFMEMORY;
        openAnc.insert(p);
    }
    struct TextFrame {
        const XmlNode *n;
        const XmlNode *child;
        ULONG depth;
        bool isOpen;
        bool hasChildElem;
        bool inCData;
        bool entered;
    };
    std::vector<TextFrame> stack;
    if (!tt::try_vec_grow(stack, 1)) return E_OUTOFMEMORY;
    stack.push_back({ root, nullptr, startDepth, false, false, false, false });
    while (!stack.empty()) {
        TextFrame &fr = stack.back();
        const XmlNode *n = fr.n;
        if (!fr.entered) {
            fr.entered = true;
            switch (n->pub.base.nodeType) {
                case WS_XML_NODE_TYPE_BOF:
                    fr.child = n->firstChild;
                    continue;
                case WS_XML_NODE_TYPE_ELEMENT: {
                    if (startTagOpen && n == openCur) { stack.pop_back(); continue; }
                    fr.isOpen = openCur && openAnc.count(n) != 0;
                    if (indent && fr.depth > 0 && !out.empty() && out.back() != '\n') out.push_back('\n');
                    if (indent) {
                        size_t pad = 0;
                        if (__builtin_mul_overflow((size_t)indent, (size_t)fr.depth, &pad) ||
                            pad > maxOut - std::min(out.size(), maxOut))
                            return WS_E_QUOTA_EXCEEDED;
                        out.append(pad, ' ');
                    }
                    out.push_back('<');
                    if (!n->prefixStr.empty()) { out += n->prefixStr; out.push_back(':'); }
                    out += n->localNameStr;
                    for (int pass = 0; pass < 3; ++pass) {
                        for (const auto *a : n->attrs) {
                            int bucket = !a->pub.isXmlNs ? 0 : (!a->prefixStr.empty() ? 1 : 2);
                            if (bucket != pass) continue;
                            char q = a->pub.singleQuote ? '\'' : '"';
                            out.push_back(' ');
                            if (a->pub.isXmlNs) {
                                out += "xmlns";
                                if (!a->prefixStr.empty()) { out.push_back(':'); out += a->prefixStr; }
                                out.push_back('='); out.push_back(q);
                                if (!xml_escape_text_into(out, a->valStr, true, q)) return E_OUTOFMEMORY;
                                out.push_back(q);
                            } else {
                                if (!a->prefixStr.empty()) { out += a->prefixStr; out.push_back(':'); }
                                out += a->localNameStr;
                                out.push_back('='); out.push_back(q);
                                if (!xml_escape_text_into(out, xml_text_to_utf8(a->pub.value), true, q)) return E_OUTOFMEMORY;
                                out.push_back(q);
                            }
                            if (out.size() > maxOut) return WS_E_QUOTA_EXCEEDED;
                        }
                    }
                    if (!fr.isOpen && !n->firstChild && !n->explicitEndStart && (compressEmpty || n->pub.elem.isEmpty)) {
                        out += "/>";
                        if (out.size() > maxOut) return WS_E_QUOTA_EXCEEDED;
                        stack.pop_back();
                        continue;
                    }
                    out.push_back('>');
                    if (out.size() > maxOut) return WS_E_QUOTA_EXCEEDED;
                    fr.child = n->firstChild;
                    continue;
                }
                case WS_XML_NODE_TYPE_TEXT:
                    if (!xml_escape_text_into(out, xml_text_to_utf8(n->pub.text.text), false)) return E_OUTOFMEMORY;
                    if (out.size() > maxOut) return WS_E_QUOTA_EXCEEDED;
                    stack.pop_back();
                    continue;
                case WS_XML_NODE_TYPE_COMMENT:
                    out += "<!--"; out += n->textBytes; out += "-->";
                    if (out.size() > maxOut) return WS_E_QUOTA_EXCEEDED;
                    stack.pop_back();
                    continue;
                case WS_XML_NODE_TYPE_CDATA:
                    out += "<![CDATA[";
                    if (out.size() > maxOut) return WS_E_QUOTA_EXCEEDED;
                    stack.pop_back();
                    continue;
                case WS_XML_NODE_TYPE_END_CDATA:
                    out += "]]>";
                    if (out.size() > maxOut) return WS_E_QUOTA_EXCEEDED;
                    stack.pop_back();
                    continue;
                default:
                    stack.pop_back();
                    continue;
            }
        }
        if (fr.child) {
            const XmlNode *c = fr.child;
            fr.child = c->nextSibling;
            if (n->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) {
                if (c->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) fr.hasChildElem = true;
                if (c->pub.base.nodeType == WS_XML_NODE_TYPE_CDATA) {
                    fr.inCData = true;
                    out += "<![CDATA[";
                    if (out.size() > maxOut) return WS_E_QUOTA_EXCEEDED;
                    continue;
                }
                if (c->pub.base.nodeType == WS_XML_NODE_TYPE_END_CDATA) {
                    fr.inCData = false;
                    out += "]]>";
                    if (out.size() > maxOut) return WS_E_QUOTA_EXCEEDED;
                    continue;
                }
                if (fr.inCData && c->pub.base.nodeType == WS_XML_NODE_TYPE_TEXT) {
                    out += xml_text_to_utf8(c->pub.text.text);
                    if (out.size() > maxOut) return WS_E_QUOTA_EXCEEDED;
                    continue;
                }
            }
            ULONG nextDepth = (n->pub.base.nodeType == WS_XML_NODE_TYPE_BOF) ? 0 : (fr.depth + 1);
            if (!tt::try_vec_grow(stack, stack.size() + 1)) return E_OUTOFMEMORY;
            stack.push_back({ c, nullptr, nextDepth, false, false, false, false });
            continue;
        }
        if (n->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT && !fr.isOpen) {
            if (indent && fr.hasChildElem) {
                if (!out.empty() && out.back() != '\n') out.push_back('\n');
                size_t pad = 0;
                if (__builtin_mul_overflow((size_t)indent, (size_t)fr.depth, &pad) ||
                    pad > maxOut - std::min(out.size(), maxOut))
                    return WS_E_QUOTA_EXCEEDED;
                out.append(pad, ' ');
            }
            out += "</";
            if (!n->prefixStr.empty()) { out += n->prefixStr; out.push_back(':'); }
            out += n->localNameStr;
            out.push_back('>');
            if (out.size() > maxOut) return WS_E_QUOTA_EXCEEDED;
        }
        stack.pop_back();
    }
    return out.size() > maxOut ? WS_E_QUOTA_EXCEEDED : S_OK;
}

/* own: the program's string that xs is a copy of; its callback gets that one */
static void resolve_writer_xml_str_dict(const WS_XML_WRITER *w, const WS_XML_STRING *xs, const WS_XML_STRING *own,
                                        bool *hasRaw, uint32_t *rawOut) {
    *hasRaw = false;
    *rawOut = 0;
    if (!w || w->encodingType != WS_XML_WRITER_ENCODING_TYPE_BINARY || !xs || xs->length == 0)
        return;
    if (w->staticDict && xs->dictionary == w->staticDict && xs->id < 0x40000000u) {
        const WS_XML_DICTIONARY *d = w->staticDict;
        bool isBuiltin = (d == get_static_dictionary());
        WS_XML_DICTIONARY table = {};
        WS_XML_STRING entry;
        if (isBuiltin) table = *d;
        else ws_take(d, &table);
        if (table.strings && xs->id < table.stringCount) {
            const WS_XML_STRING *ds = &table.strings[xs->id];
            if ((isBuiltin || take_xml_string(ds, entry)) &&
                ds->length == xs->length && ds->bytes && xs->bytes &&
                memcmp(ds->bytes, xs->bytes, ds->length) == 0) {
                *hasRaw = true;
                *rawOut = xs->id << 1;
                return;
            }
        }
    }
    if (w->dynStringCb && tt_code_callable((const void *)w->dynStringCb)) {
        BOOL found = FALSE;
        ULONG id = 0;
        HRESULT hr;
        { tt::AppCall app; hr = w->dynStringCb(w->dynStringState, own, &found, &id, nullptr); }
        if (SUCCEEDED(hr) && found && id < 0x40000000u) {
            *hasRaw = true;
            *rawOut = (id << 1) | 1u;
        }
    }
}

static void write_bin_str(std::vector<uint8_t> &out, const std::string &s) {
    write_mbint31(out, (uint32_t)s.size());
    out.insert(out.end(), (const uint8_t *)s.data(), (const uint8_t *)s.data() + s.size());
}

static void write_bin_compact_int64(int64_t v, BYTE endFlag, std::vector<uint8_t> &out) {
    if (v == 0) out.push_back((BYTE)(0x80 | endFlag));
    else if (v == 1) out.push_back((BYTE)(0x82 | endFlag));
    else if (v >= INT8_MIN && v <= INT8_MAX) { out.push_back((BYTE)(0x88 | endFlag)); out.push_back((uint8_t)(int8_t)v); }
    else if (v >= INT16_MIN && v <= INT16_MAX) { out.push_back((BYTE)(0x8A | endFlag)); int16_t s = (int16_t)v; out.insert(out.end(), (uint8_t *)&s, (uint8_t *)&s + 2); }
    else if (v >= INT32_MIN && v <= INT32_MAX) { out.push_back((BYTE)(0x8C | endFlag)); int32_t i = (int32_t)v; out.insert(out.end(), (uint8_t *)&i, (uint8_t *)&i + 4); }
    else { out.push_back((BYTE)(0x8E | endFlag)); out.insert(out.end(), (uint8_t *)&v, (uint8_t *)&v + 8); }
}

static void write_bin_text(const WS_XML_WRITER *w, const WS_XML_TEXT *t, bool withEnd, bool isAttr, std::vector<uint8_t> &out) {
    BYTE endFlag = withEnd ? 1 : 0;
    if (!t) {
        if (isAttr) { out.push_back(0x98); out.push_back(0x00); }
        else out.push_back((BYTE)(0xA8 | endFlag));
        return;
    }
    switch (t->textType) {
        case WS_XML_TEXT_TYPE_BOOL: {
            BOOL v = ((const WS_XML_BOOL_TEXT *)t)->value;
            out.push_back((BYTE)((v ? 0x86 : 0x84) | endFlag));
            return;
        }
        case WS_XML_TEXT_TYPE_INT32: {
            int32_t v = ((const WS_XML_INT32_TEXT *)t)->value;
            write_bin_compact_int64((int64_t)v, endFlag, out);
            return;
        }
        case WS_XML_TEXT_TYPE_INT64: {
            int64_t v = ((const WS_XML_INT64_TEXT *)t)->value;
            write_bin_compact_int64(v, endFlag, out);
            return;
        }
        case WS_XML_TEXT_TYPE_UINT64: {
            uint64_t v = ((const WS_XML_UINT64_TEXT *)t)->value;
            if (v <= (uint64_t)INT64_MAX) {
                write_bin_compact_int64((int64_t)v, endFlag, out);
            } else {
                out.push_back((BYTE)(0xB2 | endFlag));
                out.insert(out.end(), (uint8_t *)&v, (uint8_t *)&v + 8);
            }
            return;
        }
        case WS_XML_TEXT_TYPE_FLOAT: {
            float v = ((const WS_XML_FLOAT_TEXT *)t)->value;
            out.push_back((BYTE)(0x90 | endFlag));
            out.insert(out.end(), (uint8_t *)&v, (uint8_t *)&v + 4);
            return;
        }
        case WS_XML_TEXT_TYPE_DOUBLE: {
            double v = ((const WS_XML_DOUBLE_TEXT *)t)->value;
            if (std::isfinite(v) && !(v == 0.0 && std::signbit(v)) &&
                v >= (double)INT32_MIN && v <= (double)INT32_MAX &&
                (double)(int32_t)v == v) {
                write_bin_compact_int64((int64_t)(int32_t)v, endFlag, out);
                return;
            }
            out.push_back((BYTE)(0x92 | endFlag));
            out.insert(out.end(), (uint8_t *)&v, (uint8_t *)&v + 8);
            return;
        }
        case WS_XML_TEXT_TYPE_DECIMAL: {
            const WS_DECIMAL &dec = ((const WS_XML_DECIMAL_TEXT *)t)->value;
            out.push_back((BYTE)(0x94 | endFlag));
            uint8_t raw[16]{};
            memcpy(raw, &dec.wReserved, 2);
            raw[2] = dec.scale; raw[3] = dec.sign;
            memcpy(raw + 4, &dec.Hi32, 4);
            memcpy(raw + 8, &dec.Lo64, 8);
            out.insert(out.end(), raw, raw + 16);
            return;
        }
        case WS_XML_TEXT_TYPE_DATETIME: {
            const WS_DATETIME &dt = ((const WS_XML_DATETIME_TEXT *)t)->value;
            uint64_t kind = (dt.format == WS_DATETIME_FORMAT_UTC) ? 1ULL : (dt.format == WS_DATETIME_FORMAT_LOCAL) ? 2ULL : 0ULL;
            uint64_t raw = (dt.ticks & 0x3FFFFFFFFFFFFFFFULL) | (kind << 62);
            out.push_back((BYTE)(0x96 | endFlag));
            out.insert(out.end(), (uint8_t *)&raw, (uint8_t *)&raw + 8);
            return;
        }
        case WS_XML_TEXT_TYPE_GUID:
        case WS_XML_TEXT_TYPE_UNIQUE_ID: {
            const GUID &g = ((const WS_XML_GUID_TEXT *)t)->value;
            out.push_back((BYTE)((t->textType == WS_XML_TEXT_TYPE_UNIQUE_ID ? 0xAC : 0xB0) | endFlag));
            out.insert(out.end(), (const uint8_t *)&g, (const uint8_t *)&g + 16);
            return;
        }
        case WS_XML_TEXT_TYPE_TIMESPAN: {
            int64_t ticks = ((const WS_XML_TIMESPAN_TEXT *)t)->value.ns / 100LL;
            out.push_back((BYTE)(0xAE | endFlag));
            out.insert(out.end(), (uint8_t *)&ticks, (uint8_t *)&ticks + 8);
            return;
        }
        case WS_XML_TEXT_TYPE_BASE64: {
            const auto *b = (const WS_XML_BASE64_TEXT *)t;
            if (b->length == 0) {
                if (isAttr) { out.push_back(0x98); out.push_back(0x00); }
                else if (withEnd) out.push_back(0x01);
                return;
            }
            size_t off = 0, rem = b->length;
            while (rem > 0) {
                size_t chunk;
                if (rem > 255) chunk = 255;
                else if (rem > 3 && (rem % 3) != 0) chunk = rem - (rem % 3);
                else chunk = rem;
                bool last = (off + chunk == b->length);
                out.push_back((BYTE)(0x9E | (last ? endFlag : 0)));
                out.push_back((uint8_t)chunk);
                if (b->bytes) out.insert(out.end(), b->bytes + off, b->bytes + off + chunk);
                off += chunk;
                rem -= chunk;
            }
            return;
        }
        default: {
            std::string s = xml_text_to_utf8(t);
            if (s.empty()) {
                if (isAttr) { out.push_back(0x98); out.push_back(0x00); }
                else out.push_back((BYTE)(0xA8 | endFlag));
                return;
            }
            if (s.size() <= 0xFFu) { out.push_back((BYTE)(0x98 | endFlag)); out.push_back((uint8_t)s.size()); }
            else if (s.size() <= 0xFFFFu) { out.push_back((BYTE)(0x9A | endFlag)); uint16_t u = (uint16_t)s.size(); out.insert(out.end(), (uint8_t *)&u, (uint8_t *)&u + 2); }
            else { out.push_back((BYTE)(0x9C | endFlag)); uint32_t u = (uint32_t)s.size(); out.insert(out.end(), (uint8_t *)&u, (uint8_t *)&u + 4); }
            out.insert(out.end(), (const uint8_t *)s.data(), (const uint8_t *)s.data() + s.size());
            return;
        }
    }
}

static HRESULT serialize_node_binary(const WS_XML_WRITER *w, const XmlNode *root,
                                     std::vector<uint8_t> &out, ULONG /*depth*/, size_t maxOut) {
    if (!root) return S_OK;
    if (out.size() > maxOut) return WS_E_QUOTA_EXCEEDED;
    struct BinFrame { const XmlNode *n; const XmlNode *child; bool entered; };
    std::vector<BinFrame> stack;
    if (!tt::try_vec_grow(stack, 1)) return E_OUTOFMEMORY;
    stack.push_back({ root, nullptr, false });
    while (!stack.empty()) {
        BinFrame &fr = stack.back();
        const XmlNode *n = fr.n;
        if (!fr.entered) {
            fr.entered = true;
            switch (n->pub.base.nodeType) {
                case WS_XML_NODE_TYPE_BOF:
                    fr.child = n->firstChild;
                    continue;
                case WS_XML_NODE_TYPE_COMMENT:
                    out.push_back(0x02);
                    write_bin_str(out, n->textBytes);
                    if (out.size() > maxOut) return WS_E_QUOTA_EXCEEDED;
                    stack.pop_back();
                    continue;
                case WS_XML_NODE_TYPE_ELEMENT: {
                    bool inDict = n->hasLocalDictRaw;
                    uint32_t dictId = n->localDictRaw;
                    if (n->prefixStr.empty()) {
                        if (inDict) { out.push_back(0x42); write_mbint31(out, dictId); }
                        else { out.push_back(0x40); write_bin_str(out, n->localNameStr); }
                    } else if (n->prefixStr.size() == 1 && n->prefixStr[0] >= 'a' && n->prefixStr[0] <= 'z') {
                        BYTE idx = (BYTE)(n->prefixStr[0] - 'a');
                        if (inDict) { out.push_back((BYTE)(0x44 + idx)); write_mbint31(out, dictId); }
                        else { out.push_back((BYTE)(0x5E + idx)); write_bin_str(out, n->localNameStr); }
                    } else {
                        if (inDict) { out.push_back(0x43); write_bin_str(out, n->prefixStr); write_mbint31(out, dictId); }
                        else { out.push_back(0x41); write_bin_str(out, n->prefixStr); write_bin_str(out, n->localNameStr); }
                    }
                    for (const auto *a : n->attrs) {
                        if (a->pub.isXmlNs) {
                            bool nsDict = a->hasNsDictRaw;
                            uint32_t nsId = a->nsDictRaw;
                            if (a->prefixStr.empty()) {
                                if (nsDict) { out.push_back(0x0A); write_mbint31(out, nsId); }
                                else { out.push_back(0x08); write_bin_str(out, a->valStr); }
                            } else {
                                if (nsDict) { out.push_back(0x0B); write_bin_str(out, a->prefixStr); write_mbint31(out, nsId); }
                                else { out.push_back(0x09); write_bin_str(out, a->prefixStr); write_bin_str(out, a->valStr); }
                            }
                        } else {
                            bool aDict = a->hasLocalDictRaw;
                            uint32_t aId = a->localDictRaw;
                            if (a->prefixStr.empty()) {
                                if (aDict) { out.push_back(0x06); write_mbint31(out, aId); }
                                else { out.push_back(0x04); write_bin_str(out, a->localNameStr); }
                            } else if (a->prefixStr.size() == 1 && a->prefixStr[0] >= 'a' && a->prefixStr[0] <= 'z') {
                                BYTE idx = (BYTE)(a->prefixStr[0] - 'a');
                                if (aDict) { out.push_back((BYTE)(0x0C + idx)); write_mbint31(out, aId); }
                                else { out.push_back((BYTE)(0x26 + idx)); write_bin_str(out, a->localNameStr); }
                            } else {
                                if (aDict) { out.push_back(0x07); write_bin_str(out, a->prefixStr); write_mbint31(out, aId); }
                                else { out.push_back(0x05); write_bin_str(out, a->prefixStr); write_bin_str(out, a->localNameStr); }
                            }
                            write_bin_text(w, a->pub.value, false, true, out);
                        }
                        if (out.size() > maxOut) return WS_E_QUOTA_EXCEEDED;
                    }
                    /* Children: optimize single text child with WithEndElement */
                    if (n->firstChild && n->firstChild == n->lastChild &&
                        n->firstChild->pub.base.nodeType == WS_XML_NODE_TYPE_TEXT) {
                        write_bin_text(w, n->firstChild->pub.text.text, true, false, out);
                        if (out.size() > maxOut) return WS_E_QUOTA_EXCEEDED;
                        stack.pop_back();
                        continue;
                    }
                    fr.child = n->firstChild;
                    continue;
                }
                case WS_XML_NODE_TYPE_TEXT:
                    write_bin_text(w, n->pub.text.text, false, false, out);
                    if (out.size() > maxOut) return WS_E_QUOTA_EXCEEDED;
                    stack.pop_back();
                    continue;
                default:
                    stack.pop_back();
                    continue;
            }
        }
        if (fr.child) {
            const XmlNode *c = fr.child;
            fr.child = c->nextSibling;
            if (!tt::try_vec_grow(stack, stack.size() + 1)) return E_OUTOFMEMORY;
            stack.push_back({ c, nullptr, false });
            continue;
        }
        if (n->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) {
            out.push_back(0x01); /* EndElement */
            if (out.size() > maxOut) return WS_E_QUOTA_EXCEEDED;
        }
        stack.pop_back();
    }
    return out.size() > maxOut ? WS_E_QUOTA_EXCEEDED : S_OK;
}

static HRESULT writer_rebuild_bytes(WS_XML_WRITER *w) {
    if (!w->serializedDirty) return S_OK;
    w->outBytes.clear();
    if (!w->ownedBof) { w->serializedDirty = false; return S_OK; }

    size_t maxOut = w->bufferMaxSize > 0 ? (size_t)w->bufferMaxSize : SIZE_MAX;

    if (w->encodingType == WS_XML_WRITER_ENCODING_TYPE_BINARY) {
        HRESULT hr = serialize_node_binary(w, w->ownedBof, w->outBytes, 0, maxOut);
        if (FAILED(hr)) { w->outBytes.clear(); return hr; }
    } else if (w->encodingType == WS_XML_WRITER_ENCODING_TYPE_RAW) {
        /* Emit raw binary bytes from root <Binary> element */
        if (w->ownedBof->firstChild && w->ownedBof->firstChild->firstChild) {
            const XmlNode *t = w->ownedBof->firstChild->firstChild;
            if (t->pub.base.nodeType == WS_XML_NODE_TYPE_TEXT) {
                if (t->pub.text.text && t->pub.text.text->textType == WS_XML_TEXT_TYPE_BASE64) {
                    if (t->binBytes.size() > maxOut) return WS_E_QUOTA_EXCEEDED;
                    w->outBytes = t->binBytes;
                } else {
                    std::string s = xml_text_to_utf8(t->pub.text.text);
                    tt_base64_decode(s.data(), s.size(), w->outBytes, TT_B64_SKIP_WS | TT_B64_ALLOW_TRUNC);
                    if (w->outBytes.size() > maxOut) { w->outBytes.clear(); return WS_E_QUOTA_EXCEEDED; }
                }
            }
        }
    } else {
        std::string text;
        if (w->writeDeclaration) {
            if (w->charset == WS_CHARSET_UTF16LE || w->charset == WS_CHARSET_UTF16BE)
                text += "<?xml version=\"1.0\" encoding=\"utf-16\"?>";
            else
                text += "<?xml version=\"1.0\" encoding=\"utf-8\"?>";
        }
        const XmlNode *openCur = (w->curDepth > 0 && w->curElem && w->curElem != w->ownedBof) ? w->curElem : nullptr;
        HRESULT hr = serialize_node_text(w->ownedBof, text, w->indent, 0,
                                         w->compressEmptyElements != FALSE && !w->emitUncompressedEmptyElements,
                                         maxOut, openCur, w->startTagOpen);
        if (FAILED(hr)) return hr;
        if (w->charset == WS_CHARSET_UTF16LE || w->charset == WS_CHARSET_UTF16BE) {
            std::u16string u16 = utf8_to_utf16(text.data(), text.size());
            size_t u16Bytes = 0;
            if (!tt::checked_mul(u16.size(), (size_t)2, &u16Bytes) || u16Bytes > maxOut)
                return WS_E_QUOTA_EXCEEDED;
            w->outBytes.reserve(u16Bytes);
            for (char16_t ch : u16) {
                if (w->charset == WS_CHARSET_UTF16LE) {
                    w->outBytes.push_back((uint8_t)(ch & 0xFFu));
                    w->outBytes.push_back((uint8_t)(ch >> 8));
                } else {
                    w->outBytes.push_back((uint8_t)(ch >> 8));
                    w->outBytes.push_back((uint8_t)(ch & 0xFFu));
                }
            }
        } else {
            if (text.size() > maxOut) return WS_E_QUOTA_EXCEEDED;
            w->outBytes.assign((const uint8_t *)text.data(), (const uint8_t *)text.data() + text.size());
        }
    }
    w->serializedDirty = false;
    return S_OK;
}

HRESULT xml_writer_get_bytes(WS_XML_WRITER *writer, const BYTE **outBytes, ULONG *outLen) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref || !outBytes || !outLen) return E_INVALIDARG;
    HRESULT hr = writer_rebuild_bytes(writer);
    if (FAILED(hr)) return hr;
    *outBytes = writer->outBytes.empty() ? nullptr : writer->outBytes.data();
    *outLen = (ULONG)writer->outBytes.size();
    return S_OK;
}

HRESULT xml_writer_set_xml_header_mode(WS_XML_WRITER *writer, bool omitDecl) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref) return E_INVALIDARG;
    writer->writeDeclaration = omitDecl ? FALSE : TRUE;
    writer->serializedDirty = true;
    return S_OK;
}

HRESULT WINAPI WsCreateWriter(const WS_XML_WRITER_PROPERTY *properties, ULONG propertyCount,
                              WS_XML_WRITER **writer, WS_ERROR *error) {
    if (!probe_write_t(writer)) return E_INVALIDARG;
    *writer = nullptr;
    WS_XML_WRITER *w = new (std::nothrow) WS_XML_WRITER();
    if (!w) return E_OUTOFMEMORY;
    HRESULT hr = apply_writer_properties(w, properties, propertyCount);
    if (FAILED(hr)) { delete w; return hr; }
    ws_obj_register(w, MAGIC_WRITER);
    *writer = w;
    return S_OK;
}

void WINAPI WsFreeWriter(WS_XML_WRITER *writer) {
    bool destroyNow = false;
    if (!ws_obj_begin_free(writer, MAGIC_WRITER, &destroyNow)) return;
    if (destroyNow) xmlwriter_delete_internal(writer);
}

HRESULT WINAPI WsSetOutput(WS_XML_WRITER *writer, const WS_XML_WRITER_ENCODING *encoding,
                           const WS_XML_WRITER_OUTPUT *output, const WS_XML_WRITER_PROPERTY *properties,
                           ULONG propertyCount, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref || !probe_read_t(encoding) || !probe_read_t(output))
        return E_INVALIDARG;
    HRESULT hr = apply_writer_properties(writer, properties, propertyCount);
    if (FAILED(hr)) return hr;

    writer->hasOutput = false;
    writer->outputToBuffer = false;
    writer->faulted = false;
    writer_detach_buffer(writer);
    writer->bufCurParent = nullptr;
    writer->bufInsertBefore = nullptr;
    writer->startTagOpen = false;
    writer->inAttribute = false;
    delete writer->curAttr; writer->curAttr = nullptr;
    writer->inCData = false;
    writer->curDepth = 0;
    writer->autoPrefixCounter = 0;
    writer->canonActive = false;
    writer->outBytes.clear();
    writer->serializedDirty = true;

    writer->encodingType = encoding->encodingType;
    writer->staticDict = nullptr;
    writer->dynStringCb = nullptr;
    writer->dynStringState = nullptr;
    if (encoding->encodingType == WS_XML_WRITER_ENCODING_TYPE_TEXT) {
        const auto *te = (const WS_XML_WRITER_TEXT_ENCODING *)encoding;
        if (!probe_read_t(te)) return E_INVALIDARG;
        writer->charset = (te->charSet == WS_CHARSET_AUTO) ? WS_CHARSET_UTF8 : te->charSet;
    } else if (encoding->encodingType == WS_XML_WRITER_ENCODING_TYPE_BINARY) {
        const auto *be = (const WS_XML_WRITER_BINARY_ENCODING *)encoding;
        if (!probe_read_t(be)) return E_INVALIDARG;
        if (be->staticDictionary && be->staticDictionary != get_static_dictionary() && !probe_read_t(be->staticDictionary))
            return E_INVALIDARG;
        if (be->dynamicStringCallback && !tt_code_callable((const void *)be->dynamicStringCallback))
            return E_INVALIDARG;
        writer->staticDict = be->staticDictionary;
        writer->dynStringCb = be->dynamicStringCallback;
        writer->dynStringState = be->dynamicStringCallbackState;
        writer->charset = WS_CHARSET_UTF8;
    } else if (encoding->encodingType == WS_XML_WRITER_ENCODING_TYPE_MTOM) {
        const auto *me = (const WS_XML_WRITER_MTOM_ENCODING *)encoding;
        if (!probe_read_t(me)) return E_INVALIDARG;
        writer->charset = WS_CHARSET_UTF8;
    } else if (encoding->encodingType == WS_XML_WRITER_ENCODING_TYPE_RAW) {
        writer->charset = WS_CHARSET_UTF8;
    } else {
        return E_INVALIDARG;
    }

    writer->outputType = output->outputType;
    writer->streamWriteCb = nullptr;
    writer->streamWriteState = nullptr;
    if (output->outputType == WS_XML_WRITER_OUTPUT_TYPE_BUFFER) {
        /* ok */
    } else if (output->outputType == WS_XML_WRITER_OUTPUT_TYPE_STREAM) {
        const auto *so = (const WS_XML_WRITER_STREAM_OUTPUT *)output;
        if (!probe_read_t(so) || !so->writeCallback || !tt_code_callable((const void *)so->writeCallback)) return E_INVALIDARG;
        writer->streamWriteCb = so->writeCallback;
        writer->streamWriteState = so->writeCallbackState;
    } else {
        return E_INVALIDARG;
    }

    xmlnode_free_subtree(writer->ownedBof);
    writer->ownedBof = xmlnode_create(WS_XML_NODE_TYPE_BOF);
    if (!writer->ownedBof) return E_OUTOFMEMORY;
    writer->curElem = writer->ownedBof;
    writer->hasOutput = true;
    return S_OK;
}

HRESULT WINAPI WsSetOutputToBuffer(WS_XML_WRITER *writer, WS_XML_BUFFER *buffer,
                                   const WS_XML_WRITER_PROPERTY *properties, ULONG propertyCount,
                                   WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!buffer) return E_INVALIDARG;
    XmlBufRef bref(buffer);
    if (!wref || !bref) return E_INVALIDARG;
    HRESULT hr = apply_writer_properties(writer, properties, propertyCount);
    if (FAILED(hr)) return hr;
    if (!ws_obj_acquire(buffer, MAGIC_XMLBUF)) return E_INVALIDARG;
    writer_detach_buffer(writer);
    writer->hasOutput = true;
    writer->outputToBuffer = true;
    writer->faulted = false;
    writer->attachedBuffer = buffer;
    writer->bufCurParent = buffer->bof;
    writer->bufInsertBefore = nullptr;
    writer->curElem = buffer->bof;
    writer->curDepth = 0;
    writer->atEndElement = false;
    writer->startTagOpen = false;
    writer->inAttribute = false;
    delete writer->curAttr; writer->curAttr = nullptr;
    writer->inCData = false;
    writer->autoPrefixCounter = 0;
    writer->streamWriteCb = nullptr;
    writer->canonActive = false;
    return S_OK;
}

HRESULT WINAPI WsGetWriterProperty(WS_XML_WRITER *writer, WS_XML_WRITER_PROPERTY_ID id,
                                   void *value, ULONG valueSize, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    if (!writer->hasOutput) return WS_E_INVALID_OPERATION;
    auto write_u32 = [&](uint32_t v) -> HRESULT {
        if (valueSize != sizeof(uint32_t)) return E_INVALIDARG;
        memcpy(value, &v, sizeof(uint32_t));
        return S_OK;
    };
    switch (id) {
        case WS_XML_WRITER_PROPERTY_MAX_DEPTH: return write_u32(writer->maxDepth);
        case WS_XML_WRITER_PROPERTY_ALLOW_FRAGMENT: return write_u32((uint32_t)writer->allowFragment);
        case WS_XML_WRITER_PROPERTY_MAX_ATTRIBUTES: return write_u32(writer->maxAttributes);
        case WS_XML_WRITER_PROPERTY_WRITE_DECLARATION: return write_u32((uint32_t)writer->writeDeclaration);
        case WS_XML_WRITER_PROPERTY_INDENT: return write_u32(writer->indent);
        case WS_XML_WRITER_PROPERTY_BUFFER_TRIM_SIZE: return write_u32(writer->bufferTrimSize);
        case WS_XML_WRITER_PROPERTY_CHARSET: return write_u32((uint32_t)writer->charset);
        case WS_XML_WRITER_PROPERTY_BUFFER_MAX_SIZE: return write_u32(writer->bufferMaxSize);
        case WS_XML_WRITER_PROPERTY_IN_ATTRIBUTE: return write_u32(writer->inAttribute ? 1u : 0u);
        case WS_XML_WRITER_PROPERTY_MAX_MIME_PARTS_BUFFER_SIZE: return write_u32(writer->maxMimePartsBufferSize);
        case WS_XML_WRITER_PROPERTY_ALLOW_INVALID_CHARACTER_REFERENCES: return write_u32((uint32_t)writer->allowInvalidCharRefs);
        case WS_XML_WRITER_PROPERTY_MAX_NAMESPACES: return write_u32(writer->maxNamespaces);
        case WS_XML_WRITER_PROPERTY_EMIT_UNCOMPRESSED_EMPTY_ELEMENTS: return write_u32((uint32_t)writer->emitUncompressedEmptyElements);
        case WS_XML_WRITER_PROPERTY_INITIAL_BUFFER: {
            if (valueSize != sizeof(WS_BYTES)) return E_INVALIDARG;
            WS_BYTES empty{ 0, nullptr };
            memcpy(value, &empty, sizeof(WS_BYTES));
            return S_OK;
        }
        case WS_XML_WRITER_PROPERTY_BYTES: {
            if (valueSize != sizeof(WS_BYTES)) return E_INVALIDARG;
            if (writer->outputToBuffer || writer->outputType != WS_XML_WRITER_OUTPUT_TYPE_BUFFER)
                return E_INVALIDARG;
            HRESULT hr = writer_rebuild_bytes(writer);
            if (FAILED(hr)) return hr;
            static BYTE kEmptyBuf = 0;
            writer->cachedWsBytes.length = (ULONG)writer->outBytes.size();
            writer->cachedWsBytes.bytes = writer->outBytes.empty() ? &kEmptyBuf : writer->outBytes.data();
            memcpy(value, &writer->cachedWsBytes, sizeof(WS_BYTES));
            return S_OK;
        }
        case WS_XML_WRITER_PROPERTY_BUFFERS: {
            if (valueSize != sizeof(WS_BUFFERS)) return E_INVALIDARG;
            if (writer->outputToBuffer || writer->outputType != WS_XML_WRITER_OUTPUT_TYPE_BUFFER)
                return WS_E_INVALID_OPERATION;
            HRESULT hr = writer_rebuild_bytes(writer);
            if (FAILED(hr)) return hr;
            writer->cachedWsBytes.length = (ULONG)writer->outBytes.size();
            writer->cachedWsBytes.bytes = writer->outBytes.empty() ? nullptr : writer->outBytes.data();
            writer->cachedWsBuffers.bufferCount = writer->outBytes.empty() ? 0u : 1u;
            writer->cachedWsBuffers.buffers = writer->outBytes.empty() ? nullptr : &writer->cachedWsBytes;
            memcpy(value, &writer->cachedWsBuffers, sizeof(WS_BUFFERS));
            return S_OK;
        }
        case WS_XML_WRITER_PROPERTY_BYTES_WRITTEN: {
            HRESULT hr = writer_rebuild_bytes(writer);
            if (FAILED(hr)) return hr;
            return write_u32((ULONG)writer->outBytes.size());
        }
        case WS_XML_WRITER_PROPERTY_BYTES_TO_CLOSE:
            return write_u32(0);
        default:
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsGetWriterPosition(WS_XML_WRITER *writer, WS_XML_NODE_POSITION *nodePosition, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref || !probe_write_t(nodePosition)) return E_INVALIDARG;
    if (!writer->outputToBuffer || !writer->attachedBuffer) return WS_E_INVALID_OPERATION;
    nodePosition->buffer = writer->attachedBuffer;
    if (writer->curElem && writer->curElem->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT &&
        (!writer->startTagOpen && (writer->curDepth > 0 || writer->atEndElement))) {
        nodePosition->node = &writer->curElem->endPosMarker;
    } else {
        nodePosition->node = writer->curElem;
    }
    return S_OK;
}

HRESULT WINAPI WsSetWriterPosition(WS_XML_WRITER *writer, const WS_XML_NODE_POSITION *nodePosition, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref || !probe_read_t(nodePosition)) return E_INVALIDARG;
    if (!writer->outputToBuffer || !writer->attachedBuffer)
        return WS_E_INVALID_OPERATION;
    if (nodePosition->buffer != writer->attachedBuffer || !nodePosition->node)
        return E_INVALIDARG;
    auto it = writer->attachedBuffer->endPosMap.find((WS_XML_NODE *)nodePosition->node);
    if (it != writer->attachedBuffer->endPosMap.end()) {
        writer->curElem = it->second;
        writer->bufCurParent = writer->curElem;
        writer->bufInsertBefore = nullptr;
        writer->atEndElement = true;
        writer->startTagOpen = false;
        return S_OK;
    }
    XmlNode *n = (XmlNode *)nodePosition->node;
    if (!xmlbuf_owns_node(writer->attachedBuffer, n))
        return WS_E_INVALID_OPERATION;
    writer->curElem = n;
    writer->bufCurParent = writer->curElem;
    writer->bufInsertBefore = nullptr;
    writer->atEndElement = false;
    writer->startTagOpen = false;
    return S_OK;
}

HRESULT WINAPI WsMoveWriter(WS_XML_WRITER *writer, WS_MOVE_TO moveTo, BOOL *found, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (found && !probe_write_t(found)) return E_INVALIDARG;
    if (!writer->outputToBuffer || !writer->attachedBuffer) return WS_E_INVALID_OPERATION;
    if (moveTo == WS_MOVE_TO_BOF) return E_INVALIDARG;

    XmlNode *bof = writer->attachedBuffer->bof;
    XmlNode *eof = writer->attachedBuffer->eof;
    XmlNode *cur = writer->curElem ? writer->curElem : bof;
    XmlNode *target = nullptr;
    bool targetEnd = false;

    auto not_found = [&]() -> HRESULT {
        if (found) { *found = FALSE; return S_OK; }
        return WS_E_INVALID_FORMAT;
    };

    switch (moveTo) {
        case WS_MOVE_TO_ROOT_ELEMENT:
            for (XmlNode *c = bof->firstChild; c; c = c->nextSibling)
                if (c->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) { target = c; break; }
            if (!target) return not_found();
            break;
        case WS_MOVE_TO_NEXT_ELEMENT:
            for (XmlNode *c = cur->nextSibling; c; c = c->nextSibling)
                if (c->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) { target = c; break; }
            if (!target) return not_found();
            break;
        case WS_MOVE_TO_PREVIOUS_ELEMENT:
            if (cur == eof) {
                for (XmlNode *c = bof->lastChild; c; c = c->prevSibling)
                    if (c->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) { target = c; break; }
            } else {
                for (XmlNode *c = cur->prevSibling; c; c = c->prevSibling)
                    if (c->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) { target = c; break; }
            }
            if (!target) return not_found();
            break;
        case WS_MOVE_TO_CHILD_ELEMENT:
            for (XmlNode *c = cur->firstChild; c; c = c->nextSibling)
                if (c->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) { target = c; break; }
            if (!target) return not_found();
            break;
        case WS_MOVE_TO_PARENT_ELEMENT:
            if (writer->atEndElement && cur != bof && cur != eof) {
                target = cur;
            } else if (cur->parent && cur->parent != bof) {
                target = cur->parent;
            } else {
                return not_found();
            }
            break;
        case WS_MOVE_TO_END_ELEMENT:
            if (cur == bof || cur == eof) return not_found();
            target = cur;
            targetEnd = true;
            break;
        case WS_MOVE_TO_EOF:
            target = eof;
            break;
        case WS_MOVE_TO_CHILD_NODE:
            if (!cur->firstChild) return not_found();
            target = cur->firstChild;
            break;
        case WS_MOVE_TO_NEXT_NODE:
            if (!cur->nextSibling) return not_found();
            target = cur->nextSibling;
            break;
        case WS_MOVE_TO_PREVIOUS_NODE:
            if (cur == eof) {
                target = bof->lastChild;
                if (!target) return not_found();
            } else {
                if (!cur->prevSibling) return not_found();
                target = cur->prevSibling;
            }
            break;
        case WS_MOVE_TO_FIRST_NODE:
            if (!cur->parent || !cur->parent->firstChild) return not_found();
            target = cur->parent->firstChild;
            break;
        default:
            return E_INVALIDARG;
    }

    writer->curElem = target;
    writer->bufCurParent = target;
    writer->bufInsertBefore = nullptr;
    writer->atEndElement = targetEnd;
    if (found) *found = TRUE;
    return S_OK;
}

HRESULT WINAPI WsFlushWriter(WS_XML_WRITER *writer, ULONG minSize, const WS_ASYNC_CONTEXT *asyncContext,
                             WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput) return WS_E_INVALID_OPERATION;
    if (writer->outputToBuffer) return S_OK;

    HRESULT hr = writer_rebuild_bytes(writer);
    if (FAILED(hr)) return hr;
    if (writer->outputType == WS_XML_WRITER_OUTPUT_TYPE_STREAM && writer->streamWriteCb) {
        if (!writer->outBytes.empty() && writer->outBytes.size() >= minSize) {
            hr = call_write_cb_guest(writer->streamWriteCb, writer->streamWriteState,
                                     writer->outBytes.data(), writer->outBytes.size(), error);
            if (SUCCEEDED(hr)) {
                writer->outBytes.clear();
                xmlnode_free_subtree(writer->ownedBof);
                writer->ownedBof = xmlnode_create(WS_XML_NODE_TYPE_BOF);
                writer->curElem = writer->ownedBof;
                writer->serializedDirty = true;
            }
        }
    }
    return hr;
}

HRESULT WINAPI WsGetPrefixFromNamespace(WS_XML_WRITER *writer, const WS_XML_STRING *ns,
                                        BOOL required, const WS_XML_STRING **prefix, WS_ERROR *error) {
    WS_XML_STRING nsCopy;
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref || !take_xml_string(ns, nsCopy) || !probe_write_t(prefix))
        return E_INVALIDARG;
    if (!writer->hasOutput) return WS_E_INVALID_OPERATION;

    std::string nsStr(ns->bytes ? (const char *)ns->bytes : "", ns->length);
    std::string foundPfx;
    if (find_declared_prefix(writer->curElem, nsStr, foundPfx)) {
        writer->prefixLookupBuf = std::move(foundPfx);
        writer->prefixLookupWs = make_xml_string_view(writer->prefixLookupBuf);
        *prefix = &writer->prefixLookupWs;
        return S_OK;
    }
    if (nsStr.empty() && prefix_bound_to_ns(writer->curElem, "", "")) {
        writer->prefixLookupBuf.clear();
        writer->prefixLookupWs = make_xml_string_view(writer->prefixLookupBuf);
        *prefix = &writer->prefixLookupWs;
        return S_OK;
    }
    if (!required) { *prefix = nullptr; return S_FALSE; }
    return WS_E_INVALID_FORMAT;
}

static void writer_ensure_ns_declared(WS_XML_WRITER *w, XmlNode *elem, std::string &pfx, const std::string &ns, bool isAttr,
                                      bool hasNsDictRaw = false, uint32_t nsDictRaw = 0) {
    if (ns.empty()) {
        if (!isAttr && !pfx.empty()) pfx.clear();
        if (!isAttr && !prefix_bound_to_ns(elem, "", "")) {
            auto *a = new (std::nothrow) XmlNode::OwnedAttr();
            if (a) { a->pub.isXmlNs = 1; a->prefixStr.clear(); a->localNameStr = "xmlns"; a->valStr.clear(); elem->attrs.push_back(a); }
        }
        return;
    }
    if (ns == "http://www.w3.org/XML/1998/namespace") { pfx = "xml"; return; }
    if (!pfx.empty()) {
        if (!prefix_bound_to_ns(elem, pfx, ns)) {
            auto *a = new (std::nothrow) XmlNode::OwnedAttr();
            if (a) {
                a->pub.isXmlNs = 1; a->prefixStr = pfx; a->localNameStr = pfx; a->valStr = ns;
                a->hasNsDictRaw = hasNsDictRaw; a->nsDictRaw = nsDictRaw;
                elem->attrs.push_back(a);
            }
        }
        return;
    }
    /* No explicit prefix supplied */
    if (isAttr) {
        /* Attributes in a non-empty namespace MUST have a non-empty prefix */
        std::string existing;
        if (find_declared_prefix(elem, ns, existing) && !existing.empty()) {
            pfx = existing;
            return;
        }
        auto is_prefix_used = [&](const std::string &cand) {
            for (const XmlNode *cur = elem; cur; cur = cur->parent) {
                if (cur->pub.base.nodeType != WS_XML_NODE_TYPE_ELEMENT) continue;
                for (const auto *a : cur->attrs) {
                    if (a->pub.isXmlNs && a->prefixStr == cand) return true;
                }
            }
            return false;
        };
        std::string cand;
        unsigned idx = 0;
        do {
            char pbuf[16];
            if (idx < 26) { pbuf[0] = (char)('a' + idx); pbuf[1] = '\0'; }
            else snprintf(pbuf, sizeof(pbuf), "a%u", idx - 25);
            ++idx;
            cand = pbuf;
        } while (is_prefix_used(cand));
        pfx = cand;
        auto *a = new (std::nothrow) XmlNode::OwnedAttr();
        if (a) {
            a->pub.isXmlNs = 1; a->prefixStr = pfx; a->localNameStr = pfx; a->valStr = ns;
            a->hasNsDictRaw = hasNsDictRaw; a->nsDictRaw = nsDictRaw;
            elem->attrs.push_back(a);
        }
    } else {
        std::string existing;
        if (find_declared_prefix(elem, ns, existing)) {
            pfx = existing;
            return;
        }
        /* Declare default namespace xmlns="..." */
        auto *a = new (std::nothrow) XmlNode::OwnedAttr();
        if (a) {
            a->pub.isXmlNs = 1; a->prefixStr.clear(); a->localNameStr = "xmlns"; a->valStr = ns;
            a->hasNsDictRaw = hasNsDictRaw; a->nsDictRaw = nsDictRaw;
            elem->attrs.push_back(a);
        }
    }
}

static HRESULT writer_close_start_tag(WS_XML_WRITER *writer) {
    if (!writer->startTagOpen) return S_OK;
    XmlNode *elem = writer->curElem;
    if (elem && elem->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) {
        /* Reject conflicting explicit xmlns bindings or reserved 'xmlns' attribute prefix */
        for (size_t i = 0; i < elem->attrs.size(); ++i) {
            const auto *a = elem->attrs[i];
            if (a->pub.isXmlNs) {
                if (a->prefixStr == elem->prefixStr && a->valStr != elem->nsStr)
                    return WS_E_INVALID_FORMAT;
                for (size_t j = i + 1; j < elem->attrs.size(); ++j) {
                    const auto *b = elem->attrs[j];
                    if (b->pub.isXmlNs && b->prefixStr == a->prefixStr && b->valStr != a->valStr)
                        return WS_E_INVALID_FORMAT;
                }
            } else if (a->prefixStr == "xmlns" || a->prefixStr.find('\0') != std::string::npos) {
                return WS_E_INVALID_FORMAT;
            }
        }
        writer_ensure_ns_declared(writer, elem, elem->prefixStr, elem->nsStr, false, elem->hasNsDictRaw, elem->nsDictRaw);
        /* Declare namespaces for non-xmlns attributes after element's own namespace */
        size_t attrCount = elem->attrs.size();
        for (size_t i = 0; i < attrCount; ++i) {
            auto *a = elem->attrs[i];
            if (!a->pub.isXmlNs && !a->nsStr.empty())
                writer_ensure_ns_declared(writer, elem, a->prefixStr, a->nsStr, true, a->hasNsDictRaw, a->nsDictRaw);
        }
        xmlnode_sync_pub(elem);
    }
    writer->startTagOpen = false;
    return S_OK;
}

struct WriterStrSnap {
    std::string pfx, loc, ns;
};
struct BoxWriterStrSnap {
    WriterStrSnap *p;
    tt::UnwindUndo u;
    __attribute__((always_inline)) BoxWriterStrSnap()
        : p(new (std::nothrow) WriterStrSnap()),
          u(p, [](void *x) { delete static_cast<WriterStrSnap *>(x); }) {}
    __attribute__((always_inline)) ~BoxWriterStrSnap() { u.end(); delete p; }
    BoxWriterStrSnap(const BoxWriterStrSnap &) = delete;
    BoxWriterStrSnap &operator=(const BoxWriterStrSnap &) = delete;
};
static bool copy_ws_str_fallible(const WS_XML_STRING &s, std::string &dst, HRESULT &hr) {
    if (!s.bytes || !s.length) { dst.clear(); return true; }
    if (!tt::try_str_reset_resize(dst, s.length)) { hr = E_OUTOFMEMORY; return false; }
    if (!tt_peek_copy(&dst[0], s.bytes, s.length)) { dst.clear(); hr = E_INVALIDARG; return false; }
    return true;
}

HRESULT WINAPI WsWriteStartElement(WS_XML_WRITER *writer, const WS_XML_STRING *prefix,
                                   const WS_XML_STRING *localName, const WS_XML_STRING *ns,
                                   WS_ERROR *error) {
    WS_XML_STRING prefixCopy, localNameCopy, nsCopy;
    const WS_XML_STRING *const ownName = localName, *const ownNs = ns;
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref || !take_xml_string(localName, localNameCopy) || !take_xml_string(ns, nsCopy))
        return E_INVALIDARG;
    if (prefix && !take_xml_string(prefix, prefixCopy)) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput || writer->inAttribute || writer->inCData) return WS_E_INVALID_OPERATION;
    if (localNameCopy.length == 0) return E_INVALIDARG;
    if (writer->curDepth >= writer->maxDepth) return WS_E_QUOTA_EXCEEDED;

    if (writer->outputToBuffer && writer->attachedBuffer && !writer->allowFragment && writer->curDepth == 0) {
        XmlNode *bof = writer->attachedBuffer->bof;
        XmlNode *eof = writer->attachedBuffer->eof;
        if (writer->curElem && writer->curElem != bof && writer->curElem != eof &&
            writer->curElem->parent == bof && !writer->atEndElement)
            return WS_E_INVALID_FORMAT;
    }

    /* Snapshot guest string bytes into a heap-boxed UnwindUndo-guarded struct BEFORE any dynStringCb AppCall */
    BoxWriterStrSnap snap;
    if (!snap.p) return E_OUTOFMEMORY;
    HRESULT shr = S_OK;
    if ((prefix && !copy_ws_str_fallible(prefixCopy, snap.p->pfx, shr)) ||
        !copy_ws_str_fallible(localNameCopy, snap.p->loc, shr) ||
        !copy_ws_str_fallible(nsCopy, snap.p->ns, shr))
        return shr;
    localNameCopy.bytes = snap.p->loc.empty() ? nullptr : (BYTE *)snap.p->loc.data();
    nsCopy.bytes = snap.p->ns.empty() ? nullptr : (BYTE *)snap.p->ns.data();

    HRESULT closeHr = writer_close_start_tag(writer);
    if (FAILED(closeHr)) return closeHr;

    /* Resolve dynamic dictionary callbacks before allocating XmlNode so SEH unwind cannot leak */
    bool hasLocalDictRaw = false, hasNsDictRaw = false;
    uint32_t localDictRaw = 0, nsDictRaw = 0;
    resolve_writer_xml_str_dict(writer, &localNameCopy, ownName, &hasLocalDictRaw, &localDictRaw);
    resolve_writer_xml_str_dict(writer, &nsCopy, ownNs, &hasNsDictRaw, &nsDictRaw);
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput || writer->inAttribute || writer->inCData) return WS_E_INVALID_OPERATION;

    XmlNode *elem = xmlnode_create(WS_XML_NODE_TYPE_ELEMENT);
    if (!elem) return E_OUTOFMEMORY;
    elem->prefixStr = std::move(snap.p->pfx);
    elem->localNameStr = std::move(snap.p->loc);
    elem->nsStr = std::move(snap.p->ns);
    elem->hasLocalDictRaw = hasLocalDictRaw;
    elem->localDictRaw = localDictRaw;
    elem->hasNsDictRaw = hasNsDictRaw;
    elem->nsDictRaw = nsDictRaw;

    XmlNode *parent = writer->curElem ? writer->curElem : (writer->outputToBuffer ? writer->attachedBuffer->bof : writer->ownedBof);
    if (writer->outputToBuffer && writer->attachedBuffer && parent == writer->attachedBuffer->eof)
        parent = writer->attachedBuffer->bof;
    if (writer->outputToBuffer && writer->bufInsertBefore && parent == writer->bufCurParent) {
        xmlnode_insert_before(parent, writer->bufInsertBefore, elem);
    } else {
        xmlnode_append_child(parent, elem);
    }
    if (writer->outputToBuffer && writer->attachedBuffer)
        xmlbuf_register_subtree(writer->attachedBuffer, elem);

    xmlnode_sync_pub(elem);

    writer->curElem = elem;
    ++writer->curDepth;
    writer->atEndElement = false;
    writer->startTagOpen = true;
    writer->serializedDirty = true;
    return S_OK;
}

HRESULT WINAPI WsWriteEndStartElement(WS_XML_WRITER *writer, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput || writer->inAttribute) return WS_E_INVALID_OPERATION;
    HRESULT hr = writer_close_start_tag(writer);
    if (FAILED(hr)) return hr;
    if (writer->curElem && writer->curElem->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT)
        writer->curElem->explicitEndStart = true;
    writer->serializedDirty = true;
    return S_OK;
}

HRESULT WINAPI WsWriteEndElement(WS_XML_WRITER *writer, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput || writer->inAttribute || writer->inCData) return WS_E_INVALID_OPERATION;
    if (writer->curDepth == 0 || !writer->curElem || writer->curElem->pub.base.nodeType != WS_XML_NODE_TYPE_ELEMENT) {
        writer->faulted = true;
        return WS_E_INVALID_FORMAT;
    }

    HRESULT hr = writer_close_start_tag(writer);
    if (FAILED(hr)) return hr;

    WS_WRITE_CALLBACK canonCb = nullptr;
    void *canonState = nullptr;
    std::string *c14n = nullptr;
    tt::UnwindUndo c14n_u((void *)nullptr, [](void *p) { delete static_cast<std::string *>(p); });
    if (writer->canonActive && writer->canonCb && writer->curDepth == 1) {
        if (!tt_code_callable((const void *)writer->canonCb)) return E_INVALIDARG;
        c14n = new (std::nothrow) std::string();
        if (!c14n) return E_OUTOFMEMORY;
        c14n_u.held(c14n);
        HRESULT chr = serialize_node_text(writer->curElem, *c14n, 0, 0, false, SIZE_MAX);
        if (FAILED(chr)) { c14n_u.end(); delete c14n; return chr; }
        canonCb = writer->canonCb;
        canonState = writer->canonState;
    }

    /* Pop element state BEFORE invoking guest canonCb so re-entrant WsSetOutput/WsWriteEndElement cannot UAF/underflow */
    writer->curElem = writer->curElem->parent;
    --writer->curDepth;
    if (writer->outputToBuffer && writer->attachedBuffer && writer->curDepth == 0) {
        if (writer->curElem == writer->attachedBuffer->bof) {
            writer->curElem = writer->attachedBuffer->eof;
            writer->atEndElement = false;
        } else if (writer->curElem && writer->curElem->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) {
            writer->atEndElement = true;
        }
    } else {
        writer->atEndElement = false;
    }
    writer->startTagOpen = false;
    writer->serializedDirty = true;

    if (canonCb) {
        HRESULT chr = call_write_cb_guest(canonCb, canonState, c14n->data(), c14n->size(), error);
        c14n_u.end();
        delete c14n;
        if (FAILED(chr)) return chr;
    }
    return S_OK;
}

HRESULT WINAPI WsWriteStartAttribute(WS_XML_WRITER *writer, const WS_XML_STRING *prefix,
                                     const WS_XML_STRING *localName, const WS_XML_STRING *ns,
                                     BOOL singleQuote, WS_ERROR *error) {
    WS_XML_STRING prefixCopy, localNameCopy, nsCopy;
    const WS_XML_STRING *const ownName = localName, *const ownNs = ns;
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref || !take_xml_string(localName, localNameCopy) || !take_xml_string(ns, nsCopy))
        return E_INVALIDARG;
    if (prefix && !take_xml_string(prefix, prefixCopy)) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput || !writer->startTagOpen || writer->inAttribute || !writer->curElem)
        return WS_E_INVALID_OPERATION;
    if (writer->curElem->attrs.size() >= writer->maxAttributes) return WS_E_QUOTA_EXCEEDED;

    /* Snapshot guest string bytes into a heap-boxed UnwindUndo-guarded struct BEFORE any dynStringCb AppCall */
    BoxWriterStrSnap snap;
    if (!snap.p) return E_OUTOFMEMORY;
    HRESULT shr = S_OK;
    if ((prefix && !copy_ws_str_fallible(prefixCopy, snap.p->pfx, shr)) ||
        !copy_ws_str_fallible(localNameCopy, snap.p->loc, shr) ||
        !copy_ws_str_fallible(nsCopy, snap.p->ns, shr))
        return shr;
    localNameCopy.bytes = snap.p->loc.empty() ? nullptr : (BYTE *)snap.p->loc.data();
    nsCopy.bytes = snap.p->ns.empty() ? nullptr : (BYTE *)snap.p->ns.data();

    bool hasLocalDictRaw = false, hasNsDictRaw = false;
    uint32_t localDictRaw = 0, nsDictRaw = 0;
    resolve_writer_xml_str_dict(writer, &localNameCopy, ownName, &hasLocalDictRaw, &localDictRaw);
    resolve_writer_xml_str_dict(writer, &nsCopy, ownNs, &hasNsDictRaw, &nsDictRaw);
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput || !writer->startTagOpen || writer->inAttribute || !writer->curElem)
        return WS_E_INVALID_OPERATION;

    auto *a = new (std::nothrow) XmlNode::OwnedAttr();
    if (!a) return E_OUTOFMEMORY;
    a->pub.singleQuote = singleQuote ? 1 : 0;
    a->pub.isXmlNs = 0;
    a->prefixStr = std::move(snap.p->pfx);
    a->localNameStr = std::move(snap.p->loc);
    a->nsStr = std::move(snap.p->ns);
    a->hasLocalDictRaw = hasLocalDictRaw;
    a->localDictRaw = localDictRaw;
    a->hasNsDictRaw = hasNsDictRaw;
    a->nsDictRaw = nsDictRaw;
    writer->curAttr = a;
    writer->curAttrTextKind = 0;
    writer->inAttribute = true;
    return S_OK;
}

HRESULT WINAPI WsWriteEndAttribute(WS_XML_WRITER *writer, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->inAttribute || !writer->curAttr || !writer->curElem) return WS_E_INVALID_OPERATION;
    xmlnode_add_attr(writer->curElem, writer->curAttr);
    writer->curAttr = nullptr;
    writer->curAttrTextKind = 0;
    writer->inAttribute = false;
    writer->serializedDirty = true;
    return S_OK;
}

HRESULT WINAPI WsWriteXmlnsAttribute(WS_XML_WRITER *writer, const WS_XML_STRING *prefix,
                                     const WS_XML_STRING *ns, BOOL singleQuote, WS_ERROR *error) {
    WS_XML_STRING prefixCopy, nsCopy;
    const WS_XML_STRING *const ownNs = ns;
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref || !take_xml_string(ns, nsCopy)) return E_INVALIDARG;
    if (prefix && !take_xml_string(prefix, prefixCopy)) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput || !writer->startTagOpen || writer->inAttribute || !writer->curElem)
        return WS_E_INVALID_OPERATION;

    BoxWriterStrSnap snap;
    if (!snap.p) return E_OUTOFMEMORY;
    HRESULT shr = S_OK;
    if ((prefix && !copy_ws_str_fallible(prefixCopy, snap.p->pfx, shr)) ||
        !copy_ws_str_fallible(nsCopy, snap.p->ns, shr))
        return shr;
    nsCopy.bytes = snap.p->ns.empty() ? nullptr : (BYTE *)snap.p->ns.data();
    /* Avoid duplicate identical xmlns declaration on same element; conflicting redefinition is caught at tag close */
    for (auto *existing : writer->curElem->attrs) {
        if (existing->pub.isXmlNs && existing->prefixStr == snap.p->pfx && existing->valStr == snap.p->ns) {
            existing->pub.singleQuote = singleQuote ? 1 : 0;
            xmlnode_sync_pub(writer->curElem);
            writer->serializedDirty = true;
            return S_OK;
        }
    }
    bool hasNsDictRaw = false;
    uint32_t nsDictRaw = 0;
    resolve_writer_xml_str_dict(writer, &nsCopy, ownNs, &hasNsDictRaw, &nsDictRaw);
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput || !writer->startTagOpen || writer->inAttribute || !writer->curElem)
        return WS_E_INVALID_OPERATION;

    auto *a = new (std::nothrow) XmlNode::OwnedAttr();
    if (!a) return E_OUTOFMEMORY;
    if (!snap.p->pfx.empty()) {
        if (!tt::try_str_reserve(a->localNameStr, snap.p->pfx.size())) { delete a; return E_OUTOFMEMORY; }
        a->localNameStr = snap.p->pfx;
    } else {
        a->localNameStr = "xmlns";
    }
    a->pub.isXmlNs = 1;
    a->pub.singleQuote = singleQuote ? 1 : 0;
    a->prefixStr = std::move(snap.p->pfx);
    a->valStr = std::move(snap.p->ns);
    a->hasNsDictRaw = hasNsDictRaw;
    a->nsDictRaw = nsDictRaw;
    xmlnode_add_attr(writer->curElem, a);
    writer->serializedDirty = true;
    return S_OK;
}

HRESULT WINAPI WsWriteStartCData(WS_XML_WRITER *writer, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput || writer->inAttribute || writer->inCData || !writer->curElem)
        return WS_E_INVALID_OPERATION;
    HRESULT closeHr = writer_close_start_tag(writer);
    if (FAILED(closeHr)) return closeHr;
    XmlNode *cd = xmlnode_create(WS_XML_NODE_TYPE_CDATA);
    if (!cd) return E_OUTOFMEMORY;
    xmlnode_append_child(writer->curElem, cd);
    if (writer->outputToBuffer && writer->attachedBuffer)
        xmlbuf_register_subtree(writer->attachedBuffer, cd);
    writer->inCData = true;
    writer->serializedDirty = true;
    return S_OK;
}

HRESULT WINAPI WsWriteEndCData(WS_XML_WRITER *writer, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->inCData || !writer->curElem) return WS_E_INVALID_OPERATION;
    XmlNode *cd = xmlnode_create(WS_XML_NODE_TYPE_END_CDATA);
    if (!cd) return E_OUTOFMEMORY;
    xmlnode_append_child(writer->curElem, cd);
    if (writer->outputToBuffer && writer->attachedBuffer)
        xmlbuf_register_subtree(writer->attachedBuffer, cd);
    writer->inCData = false;
    writer->serializedDirty = true;
    return S_OK;
}

HRESULT WINAPI WsWriteText(WS_XML_WRITER *writer, const WS_XML_TEXT *text, WS_ERROR *error) {
    WsTextCopy tc;
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref || !take_xml_text(text, tc)) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput) return WS_E_INVALID_OPERATION;
    if (text->textType == WS_XML_TEXT_TYPE_DATETIME) {
        const WS_DATETIME &dt = ((const WS_XML_DATETIME_TEXT *)text)->value;
        if (dt.ticks > 3155378975999999999ULL || dt.format > WS_DATETIME_FORMAT_NONE)
            return WS_E_INVALID_FORMAT;
    }

    if (writer->inAttribute && writer->curAttr) {
        int kind = (text->textType == WS_XML_TEXT_TYPE_UTF8) ? 1 :
                   (text->textType == WS_XML_TEXT_TYPE_UTF16) ? 2 : 3;
        if (writer->curAttrTextKind != 0) {
            if (kind == 3 || writer->curAttrTextKind == 3 || writer->curAttrTextKind != kind)
                return WS_E_INVALID_OPERATION;
        }
        writer->curAttrTextKind = kind;
        if (writer->curAttr->valStr.empty() && !writer->curAttr->customText &&
            text->textType != WS_XML_TEXT_TYPE_UTF8 && text->textType != WS_XML_TEXT_TYPE_LIST) {
            /* Preserve typed text for binary XML fidelity */
            XmlNode tmp;
            tmp.pub.base.nodeType = WS_XML_NODE_TYPE_TEXT;
            xmlnode_set_text_from_ws_text(&tmp, text);
            writer->curAttr->valStr = xml_text_to_utf8(text);
        } else {
            writer->curAttr->valStr += xml_text_to_utf8(text);
        }
        return S_OK;
    }

    if (writer->curDepth == 0) return WS_E_INVALID_FORMAT;
    if (!writer->inCData &&
        ((text->textType == WS_XML_TEXT_TYPE_BASE64 && ((const WS_XML_BASE64_TEXT *)text)->length == 0) ||
         (text->textType == WS_XML_TEXT_TYPE_UTF8 && ((const WS_XML_UTF8_TEXT *)text)->value.length == 0))) {
        return S_OK;
    }
    HRESULT closeHr = writer_close_start_tag(writer);
    if (FAILED(closeHr)) return closeHr;
    XmlNode *tn = xmlnode_create(WS_XML_NODE_TYPE_TEXT);
    if (!tn) return E_OUTOFMEMORY;
    xmlnode_set_text_from_ws_text(tn, text);
    xmlnode_append_child(writer->curElem, tn);
    if (writer->outputToBuffer && writer->attachedBuffer)
        xmlbuf_register_subtree(writer->attachedBuffer, tn);
    writer->serializedDirty = true;
    return S_OK;
}

HRESULT WINAPI WsWriteCharsUtf8(WS_XML_WRITER *writer, const BYTE *bytes, ULONG byteCount, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput) return WS_E_INVALID_OPERATION;
    if (byteCount > 0 && !probe_read(bytes, byteCount)) return E_INVALIDARG;
    WS_XML_UTF8_TEXT t{};
    t.text.textType = WS_XML_TEXT_TYPE_UTF8;
    t.value.length = byteCount;
    t.value.bytes = (BYTE *)bytes;
    return WsWriteText(writer, &t.text, error);
}

HRESULT WINAPI WsWriteChars(WS_XML_WRITER *writer, const WCHAR *chars, ULONG charCount, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput) return WS_E_INVALID_OPERATION;
    if (charCount > 0) {
        size_t b = 0;
        if (!tt::checked_mul((size_t)charCount, sizeof(WCHAR), &b) || !probe_read(chars, b))
            return E_INVALIDARG;
    }
    std::string utf8 = utf16_to_utf8(chars, charCount);
    return WsWriteCharsUtf8(writer, (const BYTE *)utf8.data(), (ULONG)utf8.size(), error);
}

HRESULT WINAPI WsWriteBytes(WS_XML_WRITER *writer, const void *bytes, ULONG byteCount, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput) return WS_E_INVALID_OPERATION;
    if (byteCount > 0 && !probe_read(bytes, byteCount)) return E_INVALIDARG;
    WS_XML_BASE64_TEXT t{};
    t.text.textType = WS_XML_TEXT_TYPE_BASE64;
    t.bytes = (BYTE *)bytes;
    t.length = byteCount;
    return WsWriteText(writer, &t.text, error);
}

HRESULT WINAPI WsWriteValue(WS_XML_WRITER *writer, WS_VALUE_TYPE valueType, const void *value,
                            ULONG valueSize, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref || !value || !probe_read(value, valueSize)) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    ULONG expected = value_type_size(valueType);
    if (expected == 0 || valueSize != expected) return E_INVALIDARG;

    switch (valueType) {
        case WS_BOOL_VALUE_TYPE: {
            WS_XML_BOOL_TEXT t{ { WS_XML_TEXT_TYPE_BOOL }, FALSE };
            memcpy(&t.value, value, sizeof(BOOL));
            return WsWriteText(writer, &t.text, error);
        }
        case WS_INT8_VALUE_TYPE: {
            int8_t v = 0; memcpy(&v, value, 1);
            WS_XML_INT32_TEXT t{ { WS_XML_TEXT_TYPE_INT32 }, (int32_t)v };
            return WsWriteText(writer, &t.text, error);
        }
        case WS_INT16_VALUE_TYPE: {
            int16_t v = 0; memcpy(&v, value, 2);
            WS_XML_INT32_TEXT t{ { WS_XML_TEXT_TYPE_INT32 }, (int32_t)v };
            return WsWriteText(writer, &t.text, error);
        }
        case WS_INT32_VALUE_TYPE: {
            int32_t v = 0; memcpy(&v, value, 4);
            WS_XML_INT32_TEXT t{ { WS_XML_TEXT_TYPE_INT32 }, v };
            return WsWriteText(writer, &t.text, error);
        }
        case WS_INT64_VALUE_TYPE: {
            int64_t v = 0; memcpy(&v, value, 8);
            WS_XML_INT64_TEXT t{ { WS_XML_TEXT_TYPE_INT64 }, v };
            return WsWriteText(writer, &t.text, error);
        }
        case WS_UINT8_VALUE_TYPE: {
            uint8_t v = 0; memcpy(&v, value, 1);
            WS_XML_INT32_TEXT t{ { WS_XML_TEXT_TYPE_INT32 }, (int32_t)v };
            return WsWriteText(writer, &t.text, error);
        }
        case WS_UINT16_VALUE_TYPE: {
            uint16_t v = 0; memcpy(&v, value, 2);
            WS_XML_INT32_TEXT t{ { WS_XML_TEXT_TYPE_INT32 }, (int32_t)v };
            return WsWriteText(writer, &t.text, error);
        }
        case WS_UINT32_VALUE_TYPE: {
            uint32_t v = 0; memcpy(&v, value, 4);
            WS_XML_UINT64_TEXT t{ { WS_XML_TEXT_TYPE_UINT64 }, (uint64_t)v };
            return WsWriteText(writer, &t.text, error);
        }
        case WS_UINT64_VALUE_TYPE: {
            uint64_t v = 0; memcpy(&v, value, 8);
            WS_XML_UINT64_TEXT t{ { WS_XML_TEXT_TYPE_UINT64 }, v };
            return WsWriteText(writer, &t.text, error);
        }
        case WS_FLOAT_VALUE_TYPE: {
            float v = 0; memcpy(&v, value, 4);
            WS_XML_FLOAT_TEXT t{ { WS_XML_TEXT_TYPE_FLOAT }, v };
            return WsWriteText(writer, &t.text, error);
        }
        case WS_DOUBLE_VALUE_TYPE: {
            double v = 0; memcpy(&v, value, 8);
            WS_XML_DOUBLE_TEXT t{ { WS_XML_TEXT_TYPE_DOUBLE }, v };
            return WsWriteText(writer, &t.text, error);
        }
        case WS_DECIMAL_VALUE_TYPE: {
            WS_DECIMAL v{}; memcpy(&v, value, sizeof(v));
            WS_XML_DECIMAL_TEXT t{ { WS_XML_TEXT_TYPE_DECIMAL }, v };
            return WsWriteText(writer, &t.text, error);
        }
        case WS_DATETIME_VALUE_TYPE: {
            WS_DATETIME v{}; memcpy(&v, value, sizeof(v));
            WS_XML_DATETIME_TEXT t{ { WS_XML_TEXT_TYPE_DATETIME }, v };
            return WsWriteText(writer, &t.text, error);
        }
        case WS_TIMESPAN_VALUE_TYPE: {
            WS_TIMESPAN v{}; memcpy(&v, value, sizeof(v));
            WS_XML_TIMESPAN_TEXT t{ { WS_XML_TEXT_TYPE_TIMESPAN }, v };
            return WsWriteText(writer, &t.text, error);
        }
        case WS_GUID_VALUE_TYPE: {
            GUID v{}; memcpy(&v, value, sizeof(v));
            WS_XML_GUID_TEXT t{ { WS_XML_TEXT_TYPE_GUID }, v };
            return WsWriteText(writer, &t.text, error);
        }
        case WS_DURATION_VALUE_TYPE: {
            WS_DURATION v{}; memcpy(&v, value, sizeof(v));
            std::string s = format_duration(v);
            return WsWriteCharsUtf8(writer, (const BYTE *)s.data(), (ULONG)s.size(), error);
        }
        default:
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsWriteQualifiedName(WS_XML_WRITER *writer, const WS_XML_STRING *prefix,
                                    const WS_XML_STRING *localName, const WS_XML_STRING *ns,
                                    WS_ERROR *error) {
    WS_XML_STRING prefixCopy, localNameCopy, nsCopy;
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput) return WS_E_INVALID_OPERATION;
    if (writer->curDepth == 0 && !writer->inAttribute) return WS_E_INVALID_FORMAT;
    if (!take_xml_string(localName, localNameCopy)) return E_INVALIDARG;
    if (!prefix && !ns) return E_INVALIDARG;
    if (prefix && !take_xml_string(prefix, prefixCopy)) return E_INVALIDARG;
    if (ns && !take_xml_string(ns, nsCopy)) return E_INVALIDARG;

    if (!writer->inAttribute) {
        HRESULT closeHr = writer_close_start_tag(writer);
        if (FAILED(closeHr)) return closeHr;
    }

    std::string pfx;
    std::string loc = (localName->bytes) ? std::string((const char *)localName->bytes, localName->length) : "";
    if (prefix) {
        pfx = prefix->bytes ? std::string((const char *)prefix->bytes, prefix->length) : "";
    } else if (ns && ns->length > 0 && ns->bytes) {
        std::string nsStr((const char *)ns->bytes, ns->length);
        std::string found;
        if (!find_declared_prefix(writer->curElem, nsStr, found))
            return WS_E_INVALID_FORMAT;
        pfx = found;
    }
    std::string qn = pfx.empty() ? loc : (pfx + ":" + loc);
    if (qn.empty()) {
        writer->serializedDirty = true;
        return S_OK;
    }
    return WsWriteCharsUtf8(writer, (const BYTE *)qn.data(), (ULONG)qn.size(), error);
}

HRESULT WINAPI WsWriteArray(WS_XML_WRITER *writer, const WS_XML_STRING *localName,
                            const WS_XML_STRING *ns, WS_VALUE_TYPE valueType, const void *array,
                            ULONG arraySize, ULONG itemOffset, ULONG itemCount, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput) return WS_E_INVALID_OPERATION;
    WS_XML_STRING nameCopy, nsCopy;
    if (!take_xml_string(localName, nameCopy) || !take_xml_string(ns, nsCopy))
        return E_INVALIDARG;
    ULONG elemSz = value_type_size(valueType);
    if (elemSz == 0) return E_INVALIDARG;
    size_t endItems = 0, reqBytes = 0;
    if (!tt::checked_add((size_t)itemOffset, (size_t)itemCount, &endItems) ||
        !tt::checked_mul(endItems, (size_t)elemSz, &reqBytes) || reqBytes > arraySize)
        return E_INVALIDARG;
    if (reqBytes > 0 && !probe_read(array, arraySize)) return E_INVALIDARG;

    const BYTE *base = (const BYTE *)array;
    for (ULONG i = 0; i < itemCount; ++i) {
        HRESULT hr = WsWriteStartElement(writer, nullptr, localName, ns, error);
        if (FAILED(hr)) return hr;
        hr = WsWriteValue(writer, valueType, base + (size_t)(itemOffset + i) * elemSz, elemSz, error);
        if (FAILED(hr)) return hr;
        hr = WsWriteEndElement(writer, error);
        if (FAILED(hr)) return hr;
    }
    return S_OK;
}

HRESULT WINAPI WsWriteNode(WS_XML_WRITER *writer, const WS_XML_NODE *node, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput) return WS_E_INVALID_OPERATION;
    if (!probe_read_t(node)) return E_INVALIDARG;

    switch (node->nodeType) {
        case WS_XML_NODE_TYPE_ELEMENT: {
            WS_XML_ELEMENT_NODE en;
            if (!ws_take((const WS_XML_ELEMENT_NODE *)node, &en)) return E_INVALIDARG;
            const auto *e = &en;
            HRESULT hr = WsWriteStartElement(writer, e->prefix, e->localName, e->ns, error);
            if (FAILED(hr)) return hr;
            if (e->attributeCount > 0 && probe_read_t(e->attributes, e->attributeCount)) {
                for (ULONG i = 0; i < e->attributeCount; ++i) {
                    WS_XML_ATTRIBUTE an;
                    if (!ws_take_at(e->attributes, i, &an)) return E_INVALIDARG;
                    const auto *a = &an;
                    if (a->isXmlNs) {
                        if (a->ns) {
                            hr = WsWriteXmlnsAttribute(writer, a->prefix, a->ns, a->singleQuote, error);
                        } else {
                            const WS_XML_TEXT *value = a->value;
                            WsTextCopy vc;
                            if (value && !take_xml_text(value, vc)) return E_INVALIDARG;
                            std::string val = xml_text_to_utf8(value);
                            WS_XML_STRING valWs = make_xml_string_view(val);
                            hr = WsWriteXmlnsAttribute(writer, a->prefix, &valWs, a->singleQuote, error);
                        }
                    } else {
                        hr = WsWriteStartAttribute(writer, a->prefix, a->localName, a->ns, a->singleQuote, error);
                        if (SUCCEEDED(hr) && a->value) hr = WsWriteText(writer, a->value, error);
                        if (SUCCEEDED(hr)) hr = WsWriteEndAttribute(writer, error);
                    }
                    if (FAILED(hr)) return hr;
                }
            }
            if (e->isEmpty) {
                /* Wait: in WWSAPI, reader emits a separate END_ELEMENT after isEmpty element too */
            }
            return S_OK;
        }
        case WS_XML_NODE_TYPE_END_ELEMENT:
            return WsWriteEndElement(writer, error);
        case WS_XML_NODE_TYPE_TEXT: {
            const auto *tn = (const WS_XML_TEXT_NODE *)node;
            if (!probe_read_t(tn) || !tn->text) return E_INVALIDARG;
            return WsWriteText(writer, tn->text, error);
        }
        case WS_XML_NODE_TYPE_COMMENT: {
            const WS_XML_STRING *comment = &((const WS_XML_COMMENT_NODE *)node)->value;
            WS_XML_STRING commentCopy;
            if (!take_xml_string(comment, commentCopy)) return E_INVALIDARG;
            HRESULT closeHr = writer_close_start_tag(writer);
            if (FAILED(closeHr)) return closeHr;
            XmlNode *parent = writer->curElem ? writer->curElem
                : (writer->outputToBuffer && writer->attachedBuffer ? writer->attachedBuffer->bof : writer->ownedBof);
            if (writer->outputToBuffer && writer->attachedBuffer && parent == writer->attachedBuffer->eof)
                parent = writer->attachedBuffer->bof;
            if (!parent) return WS_E_INVALID_OPERATION;
            XmlNode *cm = xmlnode_create(WS_XML_NODE_TYPE_COMMENT);
            if (!cm) return E_OUTOFMEMORY;
            cm->textBytes.assign(comment->bytes ? (const char *)comment->bytes : "", comment->length);
            xmlnode_sync_pub(cm);
            if (writer->outputToBuffer && writer->bufInsertBefore && parent == writer->bufCurParent) {
                xmlnode_insert_before(parent, writer->bufInsertBefore, cm);
            } else {
                xmlnode_append_child(parent, cm);
            }
            if (writer->outputToBuffer && writer->attachedBuffer)
                xmlbuf_register_subtree(writer->attachedBuffer, cm);
            writer->serializedDirty = true;
            return S_OK;
        }
        case WS_XML_NODE_TYPE_CDATA:
            return WsWriteStartCData(writer, error);
        case WS_XML_NODE_TYPE_END_CDATA:
            return WsWriteEndCData(writer, error);
        case WS_XML_NODE_TYPE_BOF:
        case WS_XML_NODE_TYPE_EOF:
            return S_OK;
        default:
            return E_INVALIDARG;
    }
}

HRESULT WINAPI WsCopyNode(WS_XML_WRITER *writer, WS_XML_READER *reader, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!wref || !rref) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput || !reader->hasInput) return WS_E_INVALID_OPERATION;

    const WS_XML_NODE *node = nullptr;
    HRESULT hr = WsGetReaderNode(reader, &node, error);
    if (FAILED(hr)) return hr;

    if (node->nodeType == WS_XML_NODE_TYPE_BOF) {
        hr = WsReadNode(reader, error);
        while (SUCCEEDED(hr)) {
            hr = WsGetReaderNode(reader, &node, error);
            if (FAILED(hr) || node->nodeType == WS_XML_NODE_TYPE_EOF) break;
            hr = WsCopyNode(writer, reader, error);
        }
        return hr;
    }
    if (node->nodeType == WS_XML_NODE_TYPE_EOF) return WS_E_INVALID_OPERATION;

    if (node->nodeType == WS_XML_NODE_TYPE_ELEMENT) {
        ULONG depth = 0;
        do {
            hr = WsGetReaderNode(reader, &node, error);
            if (FAILED(hr)) return hr;
            if (node->nodeType == WS_XML_NODE_TYPE_EOF) return WS_E_INVALID_FORMAT;
            if (node->nodeType == WS_XML_NODE_TYPE_ELEMENT) ++depth;
            else if (node->nodeType == WS_XML_NODE_TYPE_END_ELEMENT) --depth;
            hr = WsWriteNode(writer, node, error);
            if (FAILED(hr)) return hr;
            hr = WsReadNode(reader, error);
            if (FAILED(hr)) return hr;
        } while (depth > 0);
        return S_OK;
    }

    hr = WsWriteNode(writer, node, error);
    if (SUCCEEDED(hr)) hr = WsReadNode(reader, error);
    return hr;
}

HRESULT WINAPI WsPullBytes(WS_XML_WRITER *writer, WS_PULL_BYTES_CALLBACK callback,
                           void *callbackState, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref || !callback || !tt_code_callable((const void *)callback)) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput) return WS_E_INVALID_OPERATION;

    auto *accum = new (std::nothrow) tt::TryBuf();
    if (!accum) return E_OUTOFMEMORY;
    tt::UnwindUndo accum_u(accum, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
    constexpr ULONG kPullChunkSz = 4096;
    uint8_t *chunk = (uint8_t *)tt_heap_alloc(kPullChunkSz, false);
    if (!chunk) { accum_u.end(); delete accum; return E_OUTOFMEMORY; }
    tt::UnwindUndo chunk_u(chunk, tt_heap_free);
    HRESULT hr = S_OK;
    while (true) {
        ULONG got = 0;
        { tt::AppCall app; hr = callback(callbackState, chunk, kPullChunkSz, &got, nullptr, error); }
        if (FAILED(hr)) break;
        if (got == 0) break;
        if (got > kPullChunkSz) got = kPullChunkSz;
        if ((size_t)got > (size_t)ULONG_MAX - accum->size()) { hr = E_OUTOFMEMORY; break; }
        if (!accum->append(chunk, got)) { hr = E_OUTOFMEMORY; break; }
    }
    chunk_u.end();
    tt_heap_free(chunk);
    if (SUCCEEDED(hr))
        hr = WsWriteBytes(writer, accum->size() ? (const BYTE *)accum->data() : nullptr, (ULONG)accum->size(), error);
    accum_u.end();
    delete accum;
    return hr;
}

struct PushBytesCtx {
    tt::TryBuf data;
    HRESULT status = S_OK;
};

static HRESULT WINAPI push_bytes_write_cb(void *state, const WS_BYTES *buffers, ULONG count,
                                          const WS_ASYNC_CONTEXT *asyncContext, WS_ERROR *error) {
    auto *ctx = (PushBytesCtx *)state;
    if (!ctx) return E_INVALIDARG;
    if (count > 0 && !probe_read_t(buffers, count)) return E_INVALIDARG;
    for (ULONG i = 0; i < count; ++i) {
        WS_BYTES b;
        if (!ws_take(&buffers[i], &b) || !probe_read(b.bytes, b.length)) return E_INVALIDARG;
        if ((size_t)b.length > (size_t)ULONG_MAX - ctx->data.size()) return E_OUTOFMEMORY;
        if (!ctx->data.append(b.bytes, b.length)) return E_OUTOFMEMORY;
    }
    return S_OK;
}

HRESULT WINAPI WsPushBytes(WS_XML_WRITER *writer, WS_PUSH_BYTES_CALLBACK callback,
                           void *callbackState, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref || !callback || !tt_code_callable((const void *)callback)) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput) return WS_E_INVALID_OPERATION;

    auto *ctx = new (std::nothrow) PushBytesCtx();
    if (!ctx) return E_OUTOFMEMORY;
    tt::UnwindUndo ctx_u(ctx, [](void *p) { delete static_cast<PushBytesCtx *>(p); });
    HRESULT hr;
    { tt::AppCall app; hr = callback(callbackState, push_bytes_write_cb, ctx, nullptr, error); }
    if (SUCCEEDED(hr))
        hr = WsWriteBytes(writer, ctx->data.size() ? (const BYTE *)ctx->data.data() : nullptr, (ULONG)ctx->data.size(), error);
    ctx_u.end();
    delete ctx;
    return hr;
}

HRESULT WINAPI WsStartWriterCanonicalization(WS_XML_WRITER *writer, WS_WRITE_CALLBACK writeCallback,
                                             void *writeCallbackState,
                                             const WS_XML_CANONICALIZATION_PROPERTY *properties,
                                             ULONG propertyCount, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref || !writeCallback || !tt_code_callable((const void *)writeCallback)) return E_INVALIDARG;
    if (writer->canonActive) return WS_E_INVALID_OPERATION;
    if (propertyCount > 0 && !probe_read_t(properties, propertyCount)) return E_INVALIDARG;
    writer->canonAlgo = WS_EXCLUSIVE_XML_CANONICALIZATION_ALGORITHM;
    for (ULONG i = 0; i < propertyCount; ++i) {
        const auto p = properties[i];
        if (p.id == WS_XML_CANONICALIZATION_PROPERTY_ALGORITHM) {
            if (p.valueSize != sizeof(WS_XML_CANONICALIZATION_ALGORITHM) ||
                !probe_read(p.value, sizeof(WS_XML_CANONICALIZATION_ALGORITHM)))
                return E_INVALIDARG;
            memcpy(&writer->canonAlgo, p.value, sizeof(WS_XML_CANONICALIZATION_ALGORITHM));
        }
    }
    writer->canonCb = writeCallback;
    writer->canonState = writeCallbackState;
    writer->canonActive = true;
    return S_OK;
}

HRESULT WINAPI WsEndWriterCanonicalization(WS_XML_WRITER *writer, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref) return E_INVALIDARG;
    if (!writer->canonActive) return WS_E_INVALID_OPERATION;
    writer->canonActive = false;
    writer->canonCb = nullptr;
    writer->canonState = nullptr;
    return S_OK;
}

/* =========================================================================
 * XML Buffer Read / Write / Bytes Round-Trip
 * ========================================================================= */

HRESULT xml_reader_read_element_to_buffer(WS_XML_READER *reader, WS_HEAP *heap, WS_XML_BUFFER **outBuf) {
    WS_XML_BUFFER *buf = nullptr;
    HRESULT hr = WsCreateXmlBuffer(heap, nullptr, 0, &buf, nullptr);
    if (FAILED(hr)) return hr;
    WS_XML_WRITER *w = nullptr;
    tt::UnwindUndo w_u((void *)nullptr, [](void *p) { if (p) WsFreeWriter((WS_XML_WRITER *)p); });
    hr = WsCreateWriter(nullptr, 0, &w, nullptr);
    if (w) w_u.held(w);
    if (SUCCEEDED(hr)) hr = WsSetOutputToBuffer(w, buf, nullptr, 0, nullptr);
    if (SUCCEEDED(hr)) hr = WsCopyNode(w, reader, nullptr);
    w_u.end();
    if (w) WsFreeWriter(w);
    if (SUCCEEDED(hr)) *outBuf = buf;
    return hr;
}

HRESULT xml_reader_read_header_into_buffer(WS_XML_READER *reader, WS_HEAP *heap, WS_XML_BUFFER **outBuf) {
    return xml_reader_read_element_to_buffer(reader, heap, outBuf);
}

HRESULT WINAPI WsReadXmlBuffer(WS_XML_READER *reader, WS_HEAP *heap,
                               WS_XML_BUFFER **xmlBuffer, WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref || !ws_obj_valid(heap, MAGIC_HEAP))
        return E_INVALIDARG;
    if (!xmlBuffer) return E_FAIL;
    if (!probe_write_t(xmlBuffer)) return E_INVALIDARG;
    *xmlBuffer = nullptr;
    if (!reader->hasInput) return E_FAIL;

    const WS_XML_NODE *cur = nullptr;
    HRESULT hr = WsGetReaderNode(reader, &cur, error);
    if (FAILED(hr)) return hr;
    if (!cur || (cur->nodeType != WS_XML_NODE_TYPE_BOF && cur->nodeType != WS_XML_NODE_TYPE_ELEMENT))
        return E_FAIL;

    WS_XML_BUFFER *buf = nullptr;
    hr = WsCreateXmlBuffer(heap, nullptr, 0, &buf, error);
    if (FAILED(hr)) return hr;
    WS_XML_WRITER *w = nullptr;
    tt::UnwindUndo w_u((void *)nullptr, [](void *p) { if (p) WsFreeWriter((WS_XML_WRITER *)p); });
    hr = WsCreateWriter(nullptr, 0, &w, error);
    if (w) w_u.held(w);
    if (SUCCEEDED(hr)) hr = WsSetOutputToBuffer(w, buf, nullptr, 0, error);
    if (SUCCEEDED(hr)) hr = WsCopyNode(w, reader, error);
    w_u.end();
    if (w) WsFreeWriter(w);
    if (SUCCEEDED(hr) && !tt_poke_copy(xmlBuffer, &buf, sizeof(buf))) return E_INVALIDARG;
    return hr;
}

HRESULT WINAPI WsReadXmlBufferFromBytes(WS_XML_READER *reader, const WS_XML_READER_ENCODING *encoding,
                                        const WS_XML_READER_PROPERTY *properties, ULONG propertyCount,
                                        const void *bytes, ULONG byteCount, WS_HEAP *heap,
                                        WS_XML_BUFFER **xmlBuffer, WS_ERROR *error) {
    if (!ws_obj_valid(heap, MAGIC_HEAP) || !probe_write_t(xmlBuffer))
        return E_INVALIDARG;
    ReaderRef rref(reader);
    if (reader && !rref) return E_INVALIDARG;
    *xmlBuffer = nullptr;
    if (byteCount > 0 && !probe_read(bytes, byteCount)) return E_INVALIDARG;

    WS_XML_READER *localReader = nullptr;
    tt::UnwindUndo r_u((void *)nullptr, [](void *p) { if (p) WsFreeReader((WS_XML_READER *)p); });
    WS_XML_READER *r = reader;
    if (!r) {
        HRESULT hr = WsCreateReader(nullptr, 0, &localReader, error);
        if (FAILED(hr)) return hr;
        r_u.held(localReader);
        r = localReader;
    }

    WS_XML_READER_TEXT_ENCODING defEnc{};
    defEnc.encoding.encodingType = WS_XML_READER_ENCODING_TYPE_TEXT;
    defEnc.charSet = WS_CHARSET_AUTO;
    const WS_XML_READER_ENCODING *enc = encoding ? encoding : &defEnc.encoding;

    WS_XML_READER_BUFFER_INPUT bi{};
    bi.input.inputType = WS_XML_READER_INPUT_TYPE_BUFFER;
    bi.encodedData = (void *)bytes;
    bi.encodedDataSize = byteCount;

    HRESULT hr = WsSetInput(r, enc, &bi.input, properties, propertyCount, error);
    if (SUCCEEDED(hr)) hr = WsReadXmlBuffer(r, heap, xmlBuffer, error);
    r_u.end();
    if (localReader) WsFreeReader(localReader);
    return hr;
}

HRESULT WINAPI WsWriteXmlBuffer(WS_XML_WRITER *writer, WS_XML_BUFFER *xmlBuffer, WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!xmlBuffer) return E_INVALIDARG;
    XmlBufRef bref(xmlBuffer);
    if (!wref || !bref) return E_INVALIDARG;
    if (writer->faulted) return WS_E_OBJECT_FAULTED;
    if (!writer->hasOutput) return WS_E_INVALID_OPERATION;

    WS_XML_READER *r = nullptr;
    tt::UnwindUndo r_u((void *)nullptr, [](void *p) { if (p) WsFreeReader((WS_XML_READER *)p); });
    HRESULT hr = WsCreateReader(nullptr, 0, &r, error);
    if (FAILED(hr)) return hr;
    r_u.held(r);
    hr = WsSetInputToBuffer(r, xmlBuffer, nullptr, 0, error);
    if (SUCCEEDED(hr)) hr = WsCopyNode(writer, r, error);
    r_u.end();
    WsFreeReader(r);
    return hr;
}

HRESULT WINAPI WsWriteXmlBufferToBytes(WS_XML_WRITER *writer, WS_XML_BUFFER *xmlBuffer,
                                       const WS_XML_WRITER_ENCODING *encoding,
                                       const WS_XML_WRITER_PROPERTY *properties, ULONG propertyCount,
                                       WS_HEAP *heap, void **bytes, ULONG *byteCount, WS_ERROR *error) {
    if (!xmlBuffer) return E_INVALIDARG;
    XmlBufRef bref(xmlBuffer);
    WriterRef wref(writer);
    if (!bref || (writer && !wref) || !ws_obj_valid(heap, MAGIC_HEAP) ||
        !probe_write_t(bytes) || !probe_write_t(byteCount))
        return E_INVALIDARG;
    *bytes = nullptr;
    *byteCount = 0;

    WS_XML_WRITER *localWriter = nullptr;
    tt::UnwindUndo w_u((void *)nullptr, [](void *p) { if (p) WsFreeWriter((WS_XML_WRITER *)p); });
    WS_XML_WRITER *w = writer;
    if (!w) {
        HRESULT hr = WsCreateWriter(nullptr, 0, &localWriter, error);
        if (FAILED(hr)) return hr;
        w_u.held(localWriter);
        w = localWriter;
    }

    WS_XML_WRITER_TEXT_ENCODING defEnc{};
    defEnc.encoding.encodingType = WS_XML_WRITER_ENCODING_TYPE_TEXT;
    defEnc.charSet = WS_CHARSET_UTF8;
    const WS_XML_WRITER_ENCODING *enc = encoding ? encoding : &defEnc.encoding;

    WS_XML_WRITER_BUFFER_OUTPUT bo{};
    bo.output.outputType = WS_XML_WRITER_OUTPUT_TYPE_BUFFER;

    HRESULT hr = WsSetOutput(w, enc, &bo.output, properties, propertyCount, error);
    if (SUCCEEDED(hr)) hr = WsWriteXmlBuffer(w, xmlBuffer, error);
    if (SUCCEEDED(hr)) {
        WS_BYTES out{};
        hr = WsGetWriterProperty(w, WS_XML_WRITER_PROPERTY_BYTES, &out, sizeof(out), error);
        if (SUCCEEDED(hr)) {
            void *copy = heap_dup_bytes(heap, out.bytes, out.length);
            if (!copy) hr = WS_E_QUOTA_EXCEEDED;
            else {
                *bytes = copy;
                *byteCount = out.length;
            }
        }
    }
    w_u.end();
    if (localWriter) WsFreeWriter(localWriter);
    return hr;
}

/* =========================================================================
 * Typed Serialization / Deserialization (WsReadType / WsWriteType / etc.)
 * ========================================================================= */

ULONG ws_type_size(WS_TYPE type, const void *typeDesc) {
    switch (type) {
        case WS_BOOL_TYPE:             return sizeof(BOOL);
        case WS_INT8_TYPE:             return sizeof(int8_t);
        case WS_INT16_TYPE:            return sizeof(int16_t);
        case WS_INT32_TYPE:            return sizeof(int32_t);
        case WS_INT64_TYPE:            return sizeof(int64_t);
        case WS_UINT8_TYPE:            return sizeof(uint8_t);
        case WS_UINT16_TYPE:           return sizeof(uint16_t);
        case WS_UINT32_TYPE:           return sizeof(uint32_t);
        case WS_UINT64_TYPE:           return sizeof(uint64_t);
        case WS_FLOAT_TYPE:            return sizeof(float);
        case WS_DOUBLE_TYPE:           return sizeof(double);
        case WS_DECIMAL_TYPE:          return sizeof(WS_DECIMAL);
        case WS_DATETIME_TYPE:         return sizeof(WS_DATETIME);
        case WS_TIMESPAN_TYPE:         return sizeof(WS_TIMESPAN);
        case WS_GUID_TYPE:             return sizeof(GUID);
        case WS_UNIQUE_ID_TYPE:        return sizeof(WS_UNIQUE_ID);
        case WS_STRING_TYPE:           return sizeof(WS_STRING);
        case WS_WSZ_TYPE:              return sizeof(WCHAR *);
        case WS_BYTES_TYPE:            return sizeof(WS_BYTES);
        case WS_XML_STRING_TYPE:       return sizeof(WS_XML_STRING);
        case WS_XML_QNAME_TYPE:        return sizeof(WS_XML_QNAME);
        case WS_XML_BUFFER_TYPE:       return sizeof(WS_XML_BUFFER *);
        case WS_ENUM_TYPE:             return sizeof(int);
        case WS_DURATION_TYPE:         return sizeof(WS_DURATION);
        case WS_ENDPOINT_ADDRESS_TYPE: return sizeof(WS_ENDPOINT_ADDRESS);
        case WS_FAULT_TYPE:            return sizeof(WS_FAULT);
        case WS_ANY_ATTRIBUTES_TYPE:   return sizeof(WS_ANY_ATTRIBUTES);
        case WS_VOID_TYPE:             return 0;
        case WS_STRUCT_TYPE: {
            const auto *sd = (const WS_STRUCT_DESCRIPTION *)typeDesc;
            return (sd && probe_read_t(sd)) ? sd->size : 0;
        }
        case WS_UNION_TYPE: {
            const auto *ud = (const WS_UNION_DESCRIPTION *)typeDesc;
            return (ud && probe_read_t(ud)) ? ud->size : 0;
        }
        case WS_CUSTOM_TYPE: {
            const auto *cd = (const WS_CUSTOM_TYPE_DESCRIPTION *)typeDesc;
            return (cd && probe_read_t(cd)) ? cd->size : 0;
        }
        default: return 0;
    }
}

static bool reader_current_elem_is_nil(WS_XML_READER *reader) {
    static const BYTE kNil[] = "nil";
    static const BYTE kXsi[] = "http://www.w3.org/2001/XMLSchema-instance";
    WS_XML_STRING nilWs{ 3, (BYTE *)kNil, nullptr, 0 };
    WS_XML_STRING xsiWs{ sizeof(kXsi) - 1, (BYTE *)kXsi, nullptr, 0 };
    ULONG idx = 0;
    if (WsFindAttribute(reader, &nilWs, &xsiWs, FALSE, &idx, nullptr) == S_OK) {
        std::string v = trim_ascii(xml_text_to_utf8(reader->curNode->attrs[idx]->pub.value));
        return (v == "true" || v == "1");
    }
    return false;
}

static HRESULT write_xsi_nil(WS_XML_WRITER *writer, WS_ERROR *error) {
    static const BYTE kNil[] = "nil";
    static const BYTE kXsi[] = "http://www.w3.org/2001/XMLSchema-instance";
    static const BYTE kTrue[] = "true";
    WS_XML_STRING nilWs{ 3, (BYTE *)kNil, nullptr, 0 };
    WS_XML_STRING xsiWs{ sizeof(kXsi) - 1, (BYTE *)kXsi, nullptr, 0 };
    HRESULT hr = WsWriteStartAttribute(writer, nullptr, &nilWs, &xsiWs, FALSE, error);
    if (SUCCEEDED(hr)) hr = WsWriteCharsUtf8(writer, kTrue, 4, error);
    if (SUCCEEDED(hr)) hr = WsWriteEndAttribute(writer, error);
    return hr;
}

/* Forward declarations for EndpointAddress and Fault serialization */
HRESULT xml_read_endpoint_address_internal(WS_XML_READER *reader, WS_ADDRESSING_VERSION addrVer,
                                           WS_HEAP *heap, WS_ENDPOINT_ADDRESS *ep, WS_ERROR *error) {
    if (!ep || !heap) return E_INVALIDARG;
    memset(ep, 0, sizeof(*ep));
    const char *wsaNs = (addrVer == WS_ADDRESSING_VERSION_0_9)
        ? "http://schemas.xmlsoap.org/ws/2004/08/addressing"
        : "http://www.w3.org/2005/08/addressing";
    WS_XML_STRING nsWs{ (ULONG)strlen(wsaNs), (BYTE *)wsaNs, nullptr, 0 };
    static const BYTE kAddr[] = "Address";
    WS_XML_STRING addrWs{ 7, (BYTE *)kAddr, nullptr, 0 };

    BOOL found = FALSE;
    HRESULT hr = WsReadToStartElement(reader, &addrWs, &nsWs, &found, error);
    if (FAILED(hr)) return hr;
    if (!found) {
        /* Fallback: accept either addressing namespace */
        hr = WsReadToStartElement(reader, &addrWs, nullptr, &found, error);
        if (FAILED(hr) || !found) return WS_E_INVALID_FORMAT;
    }
    hr = WsReadStartElement(reader, error);
    if (FAILED(hr)) return hr;
    std::string urlUtf8;
    hr = reader_collect_text_utf8(reader, urlUtf8, true, error);
    if (FAILED(hr)) return hr;
    hr = WsReadEndElement(reader, error);
    if (FAILED(hr)) return hr;

    std::u16string url16 = utf8_to_utf16(urlUtf8.data(), urlUtf8.size());
    ep->url.length = (ULONG)url16.size();
    ep->url.chars = heap_dup_wstr(heap, (const WCHAR *)url16.data(), ep->url.length, true);
    if (!ep->url.chars) return WS_E_QUOTA_EXCEEDED;

    /* Read optional ReferenceParameters / Metadata / extensions until end element */
    while (true) {
        hr = reader_skip_trivia(reader, error);
        if (FAILED(hr)) return hr;
        const WS_XML_NODE *node = nullptr;
        hr = WsGetReaderNode(reader, &node, error);
        if (FAILED(hr)) return hr;
        if (node->nodeType != WS_XML_NODE_TYPE_ELEMENT) break;
        const auto *el = (const WS_XML_ELEMENT_NODE *)node;
        if (xml_str_eq_lit(el->localName, "ReferenceParameters") || xml_str_eq_lit(el->localName, "ReferenceProperties")) {
            hr = xml_reader_read_element_to_buffer(reader, heap, &ep->headers);
            if (FAILED(hr)) return hr;
        } else {
            if (!ep->extensions) {
                hr = WsCreateXmlBuffer(heap, nullptr, 0, &ep->extensions, error);
                if (FAILED(hr)) return hr;
            }
            WS_XML_WRITER *w = nullptr;
            tt::UnwindUndo w_u((void *)nullptr, [](void *p) { if (p) WsFreeWriter((WS_XML_WRITER *)p); });
            hr = WsCreateWriter(nullptr, 0, &w, error);
            if (w) w_u.held(w);
            if (SUCCEEDED(hr)) hr = WsSetOutputToBuffer(w, ep->extensions, nullptr, 0, error);
            if (SUCCEEDED(hr)) hr = WsCopyNode(w, reader, error);
            w_u.end();
            if (w) WsFreeWriter(w);
            if (FAILED(hr)) return hr;
        }
    }
    return S_OK;
}

HRESULT xml_write_endpoint_address_internal(WS_XML_WRITER *writer, WS_ADDRESSING_VERSION addrVer,
                                            const WS_ENDPOINT_ADDRESS *ep, WS_ERROR *error) {
    WS_ENDPOINT_ADDRESS own;
    if (!ws_take(ep, &own) || !probe_ws_string(&own.url)) return E_INVALIDARG;
    ep = &own;
    const char *wsaNs = (addrVer == WS_ADDRESSING_VERSION_0_9)
        ? "http://schemas.xmlsoap.org/ws/2004/08/addressing"
        : "http://www.w3.org/2005/08/addressing";
    WS_XML_STRING nsWs{ (ULONG)strlen(wsaNs), (BYTE *)wsaNs, nullptr, 0 };
    static const BYTE kAddr[] = "Address";
    WS_XML_STRING addrWs{ 7, (BYTE *)kAddr, nullptr, 0 };
    static const BYTE kPfx[] = "a";
    WS_XML_STRING pfxWs{ 1, (BYTE *)kPfx, nullptr, 0 };

    HRESULT hr = WsWriteStartElement(writer, &pfxWs, &addrWs, &nsWs, error);
    if (SUCCEEDED(hr)) hr = WsWriteChars(writer, ep->url.chars, ep->url.length, error);
    if (SUCCEEDED(hr)) hr = WsWriteEndElement(writer, error);
    if (SUCCEEDED(hr) && ep->headers) hr = WsWriteXmlBuffer(writer, ep->headers, error);
    if (SUCCEEDED(hr) && ep->extensions) hr = WsWriteXmlBuffer(writer, ep->extensions, error);
    return hr;
}

HRESULT xml_read_fault_internal(WS_XML_READER *reader, WS_ENVELOPE_VERSION envVer, WS_HEAP *heap,
                                WS_FAULT *fault, WS_ERROR *error) {
    if (!fault || !heap) return E_INVALIDARG;
    if (envVer != WS_ENVELOPE_VERSION_SOAP_1_1 && envVer != WS_ENVELOPE_VERSION_SOAP_1_2)
        return E_INVALIDARG;
    memset(fault, 0, sizeof(*fault));
    if (envVer == WS_ENVELOPE_VERSION_SOAP_1_1) {
        /* SOAP 1.1 Fault: faultcode, faultstring, [faultactor], [detail] */
        while (true) {
            HRESULT hr = reader_skip_trivia(reader, error);
            if (FAILED(hr)) return hr;
            const WS_XML_NODE *node = nullptr;
            hr = WsGetReaderNode(reader, &node, error);
            if (FAILED(hr) || node->nodeType != WS_XML_NODE_TYPE_ELEMENT) break;
            const auto *el = (const WS_XML_ELEMENT_NODE *)node;
            if (xml_str_eq_lit(el->localName, "faultcode")) {
                hr = WsReadStartElement(reader, error);
                if (SUCCEEDED(hr)) {
                    fault->code = (WS_FAULT_CODE *)heap_alloc_zero(heap, sizeof(WS_FAULT_CODE));
                    if (!fault->code) return WS_E_QUOTA_EXCEEDED;
                    hr = WsReadQualifiedName(reader, heap, nullptr, &fault->code->value.localName, &fault->code->value.ns, error);
                }
                if (SUCCEEDED(hr)) hr = WsReadEndElement(reader, error);
            } else if (xml_str_eq_lit(el->localName, "faultstring")) {
                hr = WsReadStartElement(reader, error);
                std::string txt;
                if (SUCCEEDED(hr)) hr = reader_collect_text_utf8(reader, txt, true, error);
                if (SUCCEEDED(hr)) hr = WsReadEndElement(reader, error);
                if (SUCCEEDED(hr)) {
                    auto *r = (WS_FAULT_REASON *)heap_alloc_zero(heap, sizeof(WS_FAULT_REASON));
                    if (!r) return WS_E_QUOTA_EXCEEDED;
                    std::u16string u16 = utf8_to_utf16(txt.data(), txt.size());
                    r->text.length = (ULONG)u16.size();
                    r->text.chars = heap_dup_wstr(heap, (const WCHAR *)u16.data(), r->text.length, true);
                    fault->reasons = r;
                    fault->reasonCount = 1;
                }
            } else if (xml_str_eq_lit(el->localName, "faultactor")) {
                hr = WsReadStartElement(reader, error);
                std::string txt;
                if (SUCCEEDED(hr)) hr = reader_collect_text_utf8(reader, txt, true, error);
                if (SUCCEEDED(hr)) hr = WsReadEndElement(reader, error);
                if (SUCCEEDED(hr)) {
                    std::u16string u16 = utf8_to_utf16(txt.data(), txt.size());
                    fault->actor.length = (ULONG)u16.size();
                    fault->actor.chars = heap_dup_wstr(heap, (const WCHAR *)u16.data(), fault->actor.length, true);
                }
            } else if (xml_str_eq_lit(el->localName, "detail")) {
                hr = xml_reader_read_element_to_buffer(reader, heap, &fault->detail);
            } else {
                hr = WsSkipNode(reader, error);
            }
            if (FAILED(hr)) return hr;
        }
        return fault->code ? S_OK : WS_E_INVALID_FORMAT;
    }

    /* SOAP 1.2 Fault: Code, Reason, [Node], [Role], [Detail] */
    std::vector<WS_FAULT_REASON> reasons;
    while (true) {
        HRESULT hr = reader_skip_trivia(reader, error);
        if (FAILED(hr)) return hr;
        const WS_XML_NODE *node = nullptr;
        hr = WsGetReaderNode(reader, &node, error);
        if (FAILED(hr) || node->nodeType != WS_XML_NODE_TYPE_ELEMENT) break;
        const auto *el = (const WS_XML_ELEMENT_NODE *)node;
        if (xml_str_eq_lit(el->localName, "Code")) {
            hr = WsReadStartElement(reader, error);
            WS_FAULT_CODE **tail = &fault->code;
            while (SUCCEEDED(hr)) {
                hr = reader_skip_trivia(reader, error);
                if (FAILED(hr)) break;
                hr = WsGetReaderNode(reader, &node, error);
                if (FAILED(hr) || node->nodeType != WS_XML_NODE_TYPE_ELEMENT) break;
                const auto *cel = (const WS_XML_ELEMENT_NODE *)node;
                if (xml_str_eq_lit(cel->localName, "Value")) {
                    hr = WsReadStartElement(reader, error);
                    if (SUCCEEDED(hr)) {
                        WS_FAULT_CODE *fc = (WS_FAULT_CODE *)heap_alloc_zero(heap, sizeof(WS_FAULT_CODE));
                        if (!fc) return WS_E_QUOTA_EXCEEDED;
                        hr = WsReadQualifiedName(reader, heap, nullptr, &fc->value.localName, &fc->value.ns, error);
                        if (SUCCEEDED(hr)) { *tail = fc; tail = &fc->subCode; }
                    }
                    if (SUCCEEDED(hr)) hr = WsReadEndElement(reader, error);
                } else if (xml_str_eq_lit(cel->localName, "Subcode")) {
                    hr = WsReadStartElement(reader, error);
                    /* Read nested Value inside Subcode */
                    BOOL f = FALSE;
                    static const BYTE kVal[] = "Value";
                    WS_XML_STRING valWs{ 5, (BYTE *)kVal, nullptr, 0 };
                    if (SUCCEEDED(hr)) hr = WsReadToStartElement(reader, &valWs, nullptr, &f, error);
                    if (SUCCEEDED(hr) && f) {
                        hr = WsReadStartElement(reader, error);
                        if (SUCCEEDED(hr)) {
                            WS_FAULT_CODE *fc = (WS_FAULT_CODE *)heap_alloc_zero(heap, sizeof(WS_FAULT_CODE));
                            if (!fc) return WS_E_QUOTA_EXCEEDED;
                            hr = WsReadQualifiedName(reader, heap, nullptr, &fc->value.localName, &fc->value.ns, error);
                            if (SUCCEEDED(hr)) { *tail = fc; tail = &fc->subCode; }
                        }
                        if (SUCCEEDED(hr)) hr = WsReadEndElement(reader, error);
                    }
                    if (SUCCEEDED(hr)) hr = WsReadEndElement(reader, error);
                } else {
                    hr = WsSkipNode(reader, error);
                }
            }
            if (SUCCEEDED(hr)) hr = WsReadEndElement(reader, error);
        } else if (xml_str_eq_lit(el->localName, "Reason")) {
            hr = WsReadStartElement(reader, error);
            while (SUCCEEDED(hr)) {
                hr = reader_skip_trivia(reader, error);
                if (FAILED(hr)) break;
                hr = WsGetReaderNode(reader, &node, error);
                if (FAILED(hr) || node->nodeType != WS_XML_NODE_TYPE_ELEMENT) break;
                const auto *tel = (const WS_XML_ELEMENT_NODE *)node;
                if (xml_str_eq_lit(tel->localName, "Text")) {
                    WS_FAULT_REASON r{};
                    static const BYTE kLang[] = "lang";
                    WS_XML_STRING langWs{ 4, (BYTE *)kLang, nullptr, 0 };
                    WsGetXmlAttribute(reader, &langWs, heap, &r.lang.chars, &r.lang.length, error);
                    hr = WsReadStartElement(reader, error);
                    std::string txt;
                    if (SUCCEEDED(hr)) hr = reader_collect_text_utf8(reader, txt, true, error);
                    if (SUCCEEDED(hr)) hr = WsReadEndElement(reader, error);
                    if (SUCCEEDED(hr)) {
                        std::u16string u16 = utf8_to_utf16(txt.data(), txt.size());
                        r.text.length = (ULONG)u16.size();
                        r.text.chars = heap_dup_wstr(heap, (const WCHAR *)u16.data(), r.text.length, true);
                        reasons.push_back(r);
                    }
                } else {
                    hr = WsSkipNode(reader, error);
                }
            }
            if (SUCCEEDED(hr)) hr = WsReadEndElement(reader, error);
        } else if (xml_str_eq_lit(el->localName, "Node")) {
            hr = WsReadStartElement(reader, error);
            std::string txt;
            if (SUCCEEDED(hr)) hr = reader_collect_text_utf8(reader, txt, true, error);
            if (SUCCEEDED(hr)) hr = WsReadEndElement(reader, error);
            if (SUCCEEDED(hr)) {
                std::u16string u16 = utf8_to_utf16(txt.data(), txt.size());
                fault->node.length = (ULONG)u16.size();
                fault->node.chars = heap_dup_wstr(heap, (const WCHAR *)u16.data(), fault->node.length, true);
            }
        } else if (xml_str_eq_lit(el->localName, "Role")) {
            hr = WsReadStartElement(reader, error);
            std::string txt;
            if (SUCCEEDED(hr)) hr = reader_collect_text_utf8(reader, txt, true, error);
            if (SUCCEEDED(hr)) hr = WsReadEndElement(reader, error);
            if (SUCCEEDED(hr)) {
                std::u16string u16 = utf8_to_utf16(txt.data(), txt.size());
                fault->actor.length = (ULONG)u16.size();
                fault->actor.chars = heap_dup_wstr(heap, (const WCHAR *)u16.data(), fault->actor.length, true);
            }
        } else if (xml_str_eq_lit(el->localName, "Detail")) {
            hr = xml_reader_read_element_to_buffer(reader, heap, &fault->detail);
        } else {
            hr = WsSkipNode(reader, error);
        }
        if (FAILED(hr)) return hr;
    }

    if (!reasons.empty()) {
        size_t sz = 0;
        if (!tt::checked_mul(reasons.size(), sizeof(WS_FAULT_REASON), &sz))
            return WS_E_QUOTA_EXCEEDED;
        fault->reasons = (WS_FAULT_REASON *)heap_alloc_zero(heap, sz);
        if (!fault->reasons) return WS_E_QUOTA_EXCEEDED;
        memcpy(fault->reasons, reasons.data(), sz);
        fault->reasonCount = (ULONG)reasons.size();
    }
    return fault->code ? S_OK : WS_E_INVALID_FORMAT;
}

/* xml:lang of a reason, whose element has just been started; its text is checked too */
static HRESULT write_fault_lang(WS_XML_WRITER *writer, const WS_FAULT_REASON &reason, WS_ERROR *error) {
    static const char kXmlNs[] = "http://www.w3.org/XML/1998/namespace";
    WS_XML_STRING prefix{ 3, (BYTE *)"xml", nullptr, 0 }, name{ 4, (BYTE *)"lang", nullptr, 0 }, ns{ sizeof(kXmlNs) - 1, (BYTE *)kXmlNs, nullptr, 0 };
    if (!probe_ws_string(&reason.lang) || !probe_ws_string(&reason.text)) return E_INVALIDARG;
    if (!reason.lang.length) return S_OK;
    HRESULT hr = WsWriteStartAttribute(writer, &prefix, &name, &ns, FALSE, error);
    if (SUCCEEDED(hr)) hr = WsWriteChars(writer, reason.lang.chars, reason.lang.length, error);
    return SUCCEEDED(hr) ? WsWriteEndAttribute(writer, error) : hr;
}

HRESULT xml_write_fault_internal(WS_XML_WRITER *writer, WS_ENVELOPE_VERSION envVer,
                                 const WS_FAULT *fault, WS_ERROR *error) {
    WS_FAULT own;
    WS_FAULT_CODE code, subCode;
    if (!ws_take(fault, &own)) return E_INVALIDARG;
    fault = &own;
    if (own.code) {
        if (!ws_take(own.code, &code)) return E_INVALIDARG;
        own.code = &code;
        if (code.subCode) {
            if (!ws_take(code.subCode, &subCode)) return E_INVALIDARG;
            code.subCode = &subCode;
        }
    }
    if (fault->reasonCount > 0) {
        if (!fault->reasons || !probe_read_t(fault->reasons, fault->reasonCount)) return E_INVALIDARG;
    }
    if (!probe_ws_string(&fault->actor) || !probe_ws_string(&fault->node)) return E_INVALIDARG;
    const char *soapNs = (envVer == WS_ENVELOPE_VERSION_SOAP_1_1)
        ? "http://schemas.xmlsoap.org/soap/envelope/"
        : "http://www.w3.org/2003/05/soap-envelope";
    WS_XML_STRING sNs{ (ULONG)strlen(soapNs), (BYTE *)soapNs, nullptr, 0 };
    WS_XML_STRING emptyNs{ 0, nullptr, nullptr, 0 };
    static const BYTE kS[] = "s";
    WS_XML_STRING pfxS{ 1, (BYTE *)kS, nullptr, 0 };

    if (envVer == WS_ENVELOPE_VERSION_SOAP_1_1) {
        static const BYTE kFc[] = "faultcode";
        static const BYTE kFs[] = "faultstring";
        static const BYTE kFa[] = "faultactor";
        WS_XML_STRING fcWs{ 9, (BYTE *)kFc, nullptr, 0 };
        WS_XML_STRING fsWs{ 11, (BYTE *)kFs, nullptr, 0 };
        WS_XML_STRING faWs{ 10, (BYTE *)kFa, nullptr, 0 };
        HRESULT hr = WsWriteStartElement(writer, nullptr, &fcWs, &emptyNs, error);
        if (SUCCEEDED(hr) && fault->code)
            hr = WsWriteQualifiedName(writer, nullptr, &fault->code->value.localName, &fault->code->value.ns, error);
        if (SUCCEEDED(hr)) hr = WsWriteEndElement(writer, error);
        if (SUCCEEDED(hr)) hr = WsWriteStartElement(writer, nullptr, &fsWs, &emptyNs, error);
        if (SUCCEEDED(hr) && fault->reasonCount > 0 && fault->reasons) {
            const WS_FAULT_REASON r = fault->reasons[0];
            hr = write_fault_lang(writer, r, error);
            if (SUCCEEDED(hr)) hr = WsWriteChars(writer, r.text.chars, r.text.length, error);
        }
        if (SUCCEEDED(hr)) hr = WsWriteEndElement(writer, error);
        if (SUCCEEDED(hr) && fault->actor.length > 0) {
            hr = WsWriteStartElement(writer, nullptr, &faWs, &emptyNs, error);
            if (SUCCEEDED(hr)) hr = WsWriteChars(writer, fault->actor.chars, fault->actor.length, error);
            if (SUCCEEDED(hr)) hr = WsWriteEndElement(writer, error);
        }
        if (SUCCEEDED(hr) && fault->detail) hr = WsWriteXmlBuffer(writer, fault->detail, error);
        return hr;
    }

    static const BYTE kCode[] = "Code", kValue[] = "Value", kSub[] = "Subcode";
    static const BYTE kReason[] = "Reason", kText[] = "Text", kNode[] = "Node", kRole[] = "Role";
    WS_XML_STRING codeWs{ 4, (BYTE *)kCode, nullptr, 0 };
    WS_XML_STRING valWs{ 5, (BYTE *)kValue, nullptr, 0 };
    WS_XML_STRING subWs{ 7, (BYTE *)kSub, nullptr, 0 };
    WS_XML_STRING rsnWs{ 6, (BYTE *)kReason, nullptr, 0 };
    WS_XML_STRING txtWs{ 4, (BYTE *)kText, nullptr, 0 };
    WS_XML_STRING nodeWs{ 4, (BYTE *)kNode, nullptr, 0 };
    WS_XML_STRING roleWs{ 4, (BYTE *)kRole, nullptr, 0 };

    HRESULT hr = WsWriteStartElement(writer, &pfxS, &codeWs, &sNs, error);
    if (SUCCEEDED(hr) && fault->code) {
        hr = WsWriteStartElement(writer, &pfxS, &valWs, &sNs, error);
        if (SUCCEEDED(hr)) hr = WsWriteQualifiedName(writer, nullptr, &fault->code->value.localName, &fault->code->value.ns, error);
        if (SUCCEEDED(hr)) hr = WsWriteEndElement(writer, error);
        if (SUCCEEDED(hr) && fault->code->subCode) {
            hr = WsWriteStartElement(writer, &pfxS, &subWs, &sNs, error);
            if (SUCCEEDED(hr)) hr = WsWriteStartElement(writer, &pfxS, &valWs, &sNs, error);
            if (SUCCEEDED(hr)) hr = WsWriteQualifiedName(writer, nullptr, &fault->code->subCode->value.localName, &fault->code->subCode->value.ns, error);
            if (SUCCEEDED(hr)) hr = WsWriteEndElement(writer, error);
            if (SUCCEEDED(hr)) hr = WsWriteEndElement(writer, error);
        }
    }
    if (SUCCEEDED(hr)) hr = WsWriteEndElement(writer, error);

    if (SUCCEEDED(hr)) {
        hr = WsWriteStartElement(writer, &pfxS, &rsnWs, &sNs, error);
        for (ULONG i = 0; SUCCEEDED(hr) && i < fault->reasonCount && fault->reasons; ++i) {
            const WS_FAULT_REASON r = fault->reasons[i];
            hr = WsWriteStartElement(writer, &pfxS, &txtWs, &sNs, error);
            if (SUCCEEDED(hr)) hr = write_fault_lang(writer, r, error);
            if (SUCCEEDED(hr)) hr = WsWriteChars(writer, r.text.chars, r.text.length, error);
            if (SUCCEEDED(hr)) hr = WsWriteEndElement(writer, error);
        }
        if (SUCCEEDED(hr)) hr = WsWriteEndElement(writer, error);
    }
    if (SUCCEEDED(hr) && fault->node.length > 0) {
        hr = WsWriteStartElement(writer, &pfxS, &nodeWs, &sNs, error);
        if (SUCCEEDED(hr)) hr = WsWriteChars(writer, fault->node.chars, fault->node.length, error);
        if (SUCCEEDED(hr)) hr = WsWriteEndElement(writer, error);
    }
    if (SUCCEEDED(hr) && fault->actor.length > 0) {
        hr = WsWriteStartElement(writer, &pfxS, &roleWs, &sNs, error);
        if (SUCCEEDED(hr)) hr = WsWriteChars(writer, fault->actor.chars, fault->actor.length, error);
        if (SUCCEEDED(hr)) hr = WsWriteEndElement(writer, error);
    }
    if (SUCCEEDED(hr) && fault->detail) hr = WsWriteXmlBuffer(writer, fault->detail, error);
    return hr;
}

static HRESULT read_content_value(WS_XML_READER *reader, WS_TYPE type, const void *typeDesc,
                                  WS_HEAP *heap, void *dst, ULONG dstSize, WS_ERROR *error,
                                  int recDepth = 0, bool structStartElem = true);
static HRESULT write_content_value(WS_XML_WRITER *writer, WS_TYPE type, const void *typeDesc,
                                   const void *src, ULONG srcSize, WS_ERROR *error, int recDepth = 0);
static HRESULT read_element_internal(WS_XML_READER *reader, const WS_ELEMENT_DESCRIPTION *elementDescription,
                                     WS_READ_OPTION readOption, WS_HEAP *heap, void *value, ULONG valueSize,
                                     WS_ERROR *error, int recDepth);
static HRESULT write_element_internal(WS_XML_WRITER *writer, const WS_ELEMENT_DESCRIPTION *elementDescription,
                                      WS_WRITE_OPTION writeOption, const void *value, ULONG valueSize,
                                      WS_ERROR *error, int recDepth);

static bool field_in_bounds(ULONG structSize, ULONG offset, ULONG len) {
    size_t endOff = 0;
    return tt::checked_add((size_t)offset, (size_t)len, &endOff) && endOff <= (size_t)structSize;
}

/* ud, sd: copies that the caller took and sized dst by. The callbacks of the reader and of the custom types run in between
 * and may change the program's own descriptions. */
static HRESULT read_union_content(WS_XML_READER *reader, const WS_UNION_DESCRIPTION *ud, bool optional,
                                  WS_HEAP *heap, void *dst, WS_ERROR *error, int recDepth) {
    if (tt_stack_ends(65536)) return WS_E_QUOTA_EXCEEDED;
    (void)recDepth;
    if (!field_in_bounds(ud->size, ud->enumOffset, sizeof(int))) return E_INVALIDARG;
    if (ud->fieldCount > 0 && (!ud->fields || !probe_read_t(ud->fields, ud->fieldCount))) return E_INVALIDARG;
    if (!tt_poke_copy((BYTE *)dst + ud->enumOffset, &ud->noneEnumValue, sizeof(int))) return E_INVALIDARG;
    for (ULONG i = 0; i < ud->fieldCount; ++i) {
        WS_UNION_FIELD_DESCRIPTION ufCopy;
        if (!ws_take_at(ud->fields, i, &ufCopy)) return E_INVALIDARG;
        const auto *uf = &ufCopy;
        BOOL found = FALSE;
        HRESULT hr = WsReadToStartElement(reader, uf->field.localName, uf->field.ns, &found, error);
        if (FAILED(hr)) return hr;
        if (found) {
            bool isPtr = ((uf->field.options & WS_FIELD_POINTER) != 0) || uf->field.type == WS_WSZ_TYPE;
            ULONG fsz = isPtr ? (ULONG)sizeof(void *) : ws_type_size(uf->field.type, uf->field.typeDescription);
            if (!field_in_bounds(ud->size, uf->field.offset, fsz)) return E_INVALIDARG;
            if (!tt_poke_copy((BYTE *)dst + ud->enumOffset, &uf->value, sizeof(int))) return E_INVALIDARG;
            WS_ELEMENT_DESCRIPTION ed{ uf->field.localName, uf->field.ns, uf->field.type, uf->field.typeDescription };
            WS_READ_OPTION ropt = isPtr
                ? ((uf->field.options & WS_FIELD_NILLABLE) ? WS_READ_NILLABLE_POINTER : WS_READ_REQUIRED_POINTER)
                : ((uf->field.options & WS_FIELD_NILLABLE) ? WS_READ_NILLABLE_VALUE : WS_READ_REQUIRED_VALUE);
            return read_element_internal(reader, &ed, ropt, heap, (BYTE *)dst + uf->field.offset, fsz, error, recDepth + 1);
        }
    }
    return optional ? S_OK : WS_E_INVALID_FORMAT;
}

static HRESULT read_struct_content(WS_XML_READER *reader, const WS_STRUCT_DESCRIPTION *sd, const WS_STRUCT_DESCRIPTION *own,
                                   WS_HEAP *heap, void *dst, WS_ERROR *error, int recDepth, bool readStartElem = true) {
    if (tt_stack_ends(65536)) return WS_E_QUOTA_EXCEEDED;
    (void)recDepth;
    if (sd->fieldCount > 0 && !probe_read_t(sd->fields, sd->fieldCount)) return E_INVALIDARG;

    /* Zero-init struct and apply defaults */
    if (!tt_poke_zero(dst, sd->size)) return E_INVALIDARG;
    std::vector<WS_FIELD_DESCRIPTION> attrFields, elemFields;
    WS_FIELD_DESCRIPTION textField, anyAttrField;
    bool hasText = false, hasAnyAttr = false;
    for (ULONG i = 0; i < sd->fieldCount; ++i) {
        WS_FIELD_DESCRIPTION fc;
        if (!ws_take_at(sd->fields, i, &fc)) return E_INVALIDARG;
        const auto *f = &fc;
        if (f->mapping == WS_TYPE_ATTRIBUTE_FIELD_MAPPING) {
            if (f->type == WS_DESCRIPTION_TYPE && field_in_bounds(sd->size, f->offset, sizeof(const WS_STRUCT_DESCRIPTION *))) {
                if (!tt_poke_copy((BYTE *)dst + f->offset, &own, sizeof(own))) return E_INVALIDARG;
            }
        } else if (f->mapping == WS_ATTRIBUTE_FIELD_MAPPING || f->mapping == WS_XML_ATTRIBUTE_FIELD_MAPPING)
            attrFields.push_back(fc);
        else if (f->mapping == WS_TEXT_FIELD_MAPPING) {
            if (!hasText) textField = fc;   /* (the first one) */
            hasText = true;
        } else if (f->mapping == WS_ANY_ATTRIBUTES_FIELD_MAPPING) {
            anyAttrField = fc;
            hasAnyAttr = true;
        }
        else if (f->mapping != WS_NO_FIELD_MAPPING)
            elemFields.push_back(fc);
    }

    /* Read attributes from current start element BEFORE advancing into children (only when positioned on struct's own start element) */
    if (readStartElem && reader->curNode && !reader->atEndElement && reader->curNode->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) {
        for (const auto &fc : attrFields) {
            const auto *f = &fc;
            if (!f->localName) continue;
            WS_XML_STRING emptyNs{ 0, nullptr, nullptr, 0 };
            const WS_XML_STRING *ns = f->ns ? f->ns : &emptyNs;
            ULONG idx = 0;
            HRESULT hr = WsFindAttribute(reader, f->localName, ns, FALSE, &idx, error);
            if (hr == S_OK) {
                hr = WsReadStartAttribute(reader, idx, error);
                if (FAILED(hr)) return hr;
                ULONG fsz = ws_type_size(f->type, f->typeDescription);
                ULONG slotSz = (f->options & WS_FIELD_POINTER) ? (ULONG)sizeof(void *) : fsz;
                if (!field_in_bounds(sd->size, f->offset, slotSz)) { WsReadEndAttribute(reader, nullptr); return E_INVALIDARG; }
                void *target = (BYTE *)dst + f->offset;
                if (f->options & WS_FIELD_POINTER) {
                    void *alloc = heap_alloc_zero(heap, fsz);
                    if (!alloc) { WsReadEndAttribute(reader, nullptr); return WS_E_QUOTA_EXCEEDED; }
                    hr = read_content_value(reader, f->type, f->typeDescription, heap, alloc, fsz, error, recDepth + 1);
                    if (SUCCEEDED(hr) && !tt_poke_copy(target, &alloc, sizeof(void *))) hr = E_INVALIDARG;
                } else {
                    hr = read_content_value(reader, f->type, f->typeDescription, heap, target, fsz, error, recDepth + 1);
                }
                WsReadEndAttribute(reader, nullptr);
                if (FAILED(hr)) return hr;
            } else if (!(f->options & WS_FIELD_OPTIONAL)) {
                return WS_E_INVALID_FORMAT;
            } else if (WS_DEFAULT_VALUE dv; ws_take(f->defaultValue, &dv)) {
                if (dv.value && field_in_bounds(sd->size, f->offset, dv.valueSize) &&
                    probe_read(dv.value, dv.valueSize)) {
                    if (!tt_poke_copy((BYTE *)dst + f->offset, dv.value, dv.valueSize)) return E_INVALIDARG;
                }
            }
        }
        if (hasAnyAttr && heap && field_in_bounds(sd->size, anyAttrField.offset, sizeof(WS_ANY_ATTRIBUTES))) {
            std::vector<WS_ANY_ATTRIBUTE> collected;
            for (const auto *a : reader->curNode->attrs) {
                if (a->pub.isXmlNs) continue;
                WS_ANY_ATTRIBUTE aa{};
                heap_dup_xml_string(heap, *a->pub.localName, &aa.localName);
                heap_dup_xml_string(heap, *a->pub.ns, &aa.ns);
                std::string vs = xml_text_to_utf8(a->pub.value);
                auto *ut = (WS_XML_UTF8_TEXT *)heap_alloc_zero(heap, sizeof(WS_XML_UTF8_TEXT));
                if (ut) {
                    ut->text.textType = WS_XML_TEXT_TYPE_UTF8;
                    WS_XML_STRING vws = make_xml_string_view(vs);
                    heap_dup_xml_string(heap, vws, &ut->value);
                    aa.value = &ut->text;
                }
                collected.push_back(aa);
            }
            if (!collected.empty()) {
                size_t aaBytes = 0;
                if (!tt::checked_mul(collected.size(), sizeof(WS_ANY_ATTRIBUTE), &aaBytes))
                    return WS_E_QUOTA_EXCEEDED;
                WS_ANY_ATTRIBUTES aaOut{};
                aaOut.attributeCount = (ULONG)collected.size();
                aaOut.attributes = (WS_ANY_ATTRIBUTE *)heap_alloc_zero(heap, aaBytes);
                if (!aaOut.attributes) return WS_E_QUOTA_EXCEEDED;
                memcpy(aaOut.attributes, collected.data(), aaBytes);
                if (!tt_poke_copy((BYTE *)dst + anyAttrField.offset, &aaOut, sizeof(aaOut))) return E_INVALIDARG;
            }
        }
    }

    /* Advance past start element if we are positioned on the struct's own start element */
    if (readStartElem && reader->curNode && !reader->atEndElement && reader->curNode->pub.base.nodeType == WS_XML_NODE_TYPE_ELEMENT) {
        HRESULT hr = WsReadStartElement(reader, error);
        if (FAILED(hr)) return hr;
    }

    /* Text field mapping */
    if (hasText) {
        const auto *f = &textField;
        ULONG fsz = ws_type_size(f->type, f->typeDescription);
        ULONG slotSz = (f->options & WS_FIELD_POINTER) ? (ULONG)sizeof(void *) : fsz;
        if (!field_in_bounds(sd->size, f->offset, slotSz)) return E_INVALIDARG;
        void *target = (BYTE *)dst + f->offset;
        if (f->options & WS_FIELD_POINTER) {
            void *alloc = heap_alloc_zero(heap, fsz);
            if (!alloc) return WS_E_QUOTA_EXCEEDED;
            HRESULT hr = read_content_value(reader, f->type, f->typeDescription, heap, alloc, fsz, error, recDepth + 1);
            if (FAILED(hr)) return hr;
            if (!tt_poke_copy(target, &alloc, sizeof(void *))) return E_INVALIDARG;
        } else {
            HRESULT hr = read_content_value(reader, f->type, f->typeDescription, heap, target, fsz, error, recDepth + 1);
            if (FAILED(hr)) return hr;
        }
        return S_OK;
    }

    /* Element fields in sequence */
    for (const auto &fc : elemFields) {
        const auto *f = &fc;
        if (f->mapping == WS_ELEMENT_FIELD_MAPPING) {
            BOOL found = FALSE;
            HRESULT hr = WsReadToStartElement(reader, f->localName, f->ns, &found, error);
            if (FAILED(hr)) return hr;
            if (!found) {
                if (f->options & WS_FIELD_OPTIONAL) {
                    if (WS_DEFAULT_VALUE dv; ws_take(f->defaultValue, &dv)) {
                        if (dv.value) {
                            if (!field_in_bounds(sd->size, f->offset, dv.valueSize) ||
                                !probe_read(dv.value, dv.valueSize))
                                return E_INVALIDARG;
                            if (!tt_poke_copy((BYTE *)dst + f->offset, dv.value, dv.valueSize)) return E_INVALIDARG;
                        }
                    }
                    continue;
                }
                return WS_E_INVALID_FORMAT;
            }
            WS_READ_OPTION ropt = WS_READ_REQUIRED_VALUE;
            ULONG fsz = ws_type_size(f->type, f->typeDescription);
            if ((f->options & WS_FIELD_POINTER) || f->type == WS_WSZ_TYPE) {
                ropt = (f->options & WS_FIELD_NILLABLE) ? WS_READ_NILLABLE_POINTER : WS_READ_REQUIRED_POINTER;
                fsz = sizeof(void *);
            } else if (f->options & WS_FIELD_NILLABLE) {
                ropt = WS_READ_NILLABLE_VALUE;
            }
            if (!field_in_bounds(sd->size, f->offset, fsz)) return E_INVALIDARG;
            WS_ELEMENT_DESCRIPTION ed{ f->localName, f->ns, f->type, f->typeDescription };
            hr = read_element_internal(reader, &ed, ropt, heap, (BYTE *)dst + f->offset, fsz, error, recDepth + 1);
            if (FAILED(hr)) return hr;
        } else if (f->mapping == WS_REPEATING_ELEMENT_FIELD_MAPPING) {
            const WS_XML_STRING *itemLoc = f->itemLocalName ? f->itemLocalName : f->localName;
            const WS_XML_STRING *itemNs = f->itemNs ? f->itemNs : f->ns;
            bool wrapped = (f->localName != nullptr && f->itemLocalName != nullptr);
            if (wrapped) {
                BOOL found = FALSE;
                HRESULT hr = WsReadToStartElement(reader, f->localName, f->ns, &found, error);
                if (FAILED(hr)) return hr;
                if (!found) {
                    if (f->options & WS_FIELD_OPTIONAL) continue;
                    return WS_E_INVALID_FORMAT;
                }
                if (reader_current_elem_is_nil(reader)) {
                    hr = WsSkipNode(reader, error);
                    if (FAILED(hr)) return hr;
                    continue;
                }
                hr = WsReadStartElement(reader, error);
                if (FAILED(hr)) return hr;
            }
            ULONG itemSz = ws_type_size(f->type, f->typeDescription);
            if (!field_in_bounds(sd->size, f->countOffset, sizeof(ULONG)) ||
                !field_in_bounds(sd->size, f->offset, sizeof(void *)))
                return E_INVALIDARG;
            bool itemPtr = (f->options & (WS_FIELD_NILLABLE_ITEM | WS_FIELD_POINTER)) != 0;
            ULONG slotSz = itemPtr ? (ULONG)sizeof(void *) : itemSz;
            if (!slotSz) return E_INVALIDARG;
            WS_ITEM_RANGE range{};
            bool hasRange = ws_take(f->itemRange, &range);
            struct RepeatItemsBox {
                tt::TryBuf items;
                uint8_t *tmp = nullptr;
                ~RepeatItemsBox() { free(tmp); }
            };
            auto heap_avail = [](WS_HEAP *h) -> size_t {
                if (!h) return SIZE_MAX;
                pthread_mutex_lock(&h->lock);
                size_t avail = h->maxSize >= h->requestedSize ? (size_t)(h->maxSize - h->requestedSize) : 0;
                pthread_mutex_unlock(&h->lock);
                return avail;
            };
            auto *box = new (std::nothrow) RepeatItemsBox();
            if (!box) return E_OUTOFMEMORY;
            tt::UnwindUndo box_u(box, [](void *p) { delete static_cast<RepeatItemsBox *>(p); });
            ULONG count = 0;
            HRESULT repHr = S_OK;
            while (true) {
                BOOL found = FALSE;
                HRESULT hr = WsReadToStartElement(reader, itemLoc, itemNs, &found, error);
                if (FAILED(hr)) { repHr = hr; break; }
                if (!found) break;
                if (hasRange && range.maxItemCount && count >= range.maxItemCount) {
                    repHr = WS_E_INVALID_FORMAT;
                    break;
                }
                size_t nextSz = 0;
                if (count == ULONG_MAX || !tt::checked_add(box->items.size(), (size_t)slotSz, &nextSz) ||
                    nextSz > heap_avail(heap)) {
                    repHr = WS_E_QUOTA_EXCEEDED;
                    break;
                }
                if (!box->tmp) {
                    box->tmp = (uint8_t *)malloc(slotSz);
                    if (!box->tmp) { repHr = E_OUTOFMEMORY; break; }
                }
                memset(box->tmp, 0, slotSz);
                WS_ELEMENT_DESCRIPTION ed{ (WS_XML_STRING *)itemLoc, (WS_XML_STRING *)itemNs, f->type, f->typeDescription };
                WS_READ_OPTION ropt = (f->options & WS_FIELD_NILLABLE_ITEM) ? WS_READ_NILLABLE_POINTER
                    : ((f->options & WS_FIELD_POINTER) ? WS_READ_REQUIRED_POINTER : WS_READ_REQUIRED_VALUE);
                hr = read_element_internal(reader, &ed, ropt, heap, box->tmp, slotSz, error, recDepth + 1);
                if (FAILED(hr)) { repHr = hr; break; }
                if (!box->items.append(box->tmp, slotSz)) { repHr = E_OUTOFMEMORY; break; }
                ++count;
            }
            if (FAILED(repHr)) { box_u.end(); delete box; return repHr; }
            if (wrapped) {
                HRESULT hr = WsReadEndElement(reader, error);
                if (FAILED(hr)) { box_u.end(); delete box; return hr; }
            }
            if (hasRange && (count < range.minItemCount || (range.maxItemCount && count > range.maxItemCount))) {
                box_u.end(); delete box;
                return WS_E_INVALID_FORMAT;
            }
            if (!tt_poke_copy((BYTE *)dst + f->countOffset, &count, sizeof(ULONG))) { box_u.end(); delete box; return E_INVALIDARG; }
            void *arrPtr = nullptr;
            if (count > 0) {
                arrPtr = heap_alloc(heap, box->items.size());
                if (!arrPtr) { box_u.end(); delete box; return WS_E_QUOTA_EXCEEDED; }
                memcpy(arrPtr, box->items.data(), box->items.size());
            } else {
                arrPtr = heap_alloc(heap, 0);
            }
            box_u.end();
            delete box;
            if (!tt_poke_copy((BYTE *)dst + f->offset, &arrPtr, sizeof(void *))) return E_INVALIDARG;
        } else if (f->mapping == WS_ANY_ELEMENT_FIELD_MAPPING) {
            HRESULT hr = reader_skip_trivia(reader, error);
            if (FAILED(hr)) return hr;
            const WS_XML_NODE *node = nullptr;
            hr = WsGetReaderNode(reader, &node, error);
            if (FAILED(hr)) return hr;
            if (node->nodeType == WS_XML_NODE_TYPE_ELEMENT) {
                if (!field_in_bounds(sd->size, f->offset, sizeof(WS_XML_BUFFER *))) return E_INVALIDARG;
                WS_XML_BUFFER *buf = nullptr;
                hr = xml_reader_read_element_to_buffer(reader, heap, &buf);
                if (FAILED(hr)) return hr;
                if (!tt_poke_copy((BYTE *)dst + f->offset, &buf, sizeof(buf))) return E_INVALIDARG;
            }
        } else if (f->mapping == WS_ELEMENT_CHOICE_FIELD_MAPPING) {
            if (f->type != WS_UNION_TYPE || (f->options & (WS_FIELD_NILLABLE | WS_FIELD_POINTER))) return E_INVALIDARG;
            WS_UNION_DESCRIPTION uc;
            const auto *ud = &uc;
            if (!ws_take((const WS_UNION_DESCRIPTION *)f->typeDescription, &uc) || !field_in_bounds(sd->size, f->offset, ud->size))
                return E_INVALIDARG;
            HRESULT hr = read_union_content(reader, ud, (f->options & WS_FIELD_OPTIONAL) != 0, heap,
                                            (BYTE *)dst + f->offset, error, recDepth + 1);
            if (FAILED(hr)) return hr;
        } else if (f->mapping == WS_REPEATING_ELEMENT_CHOICE_FIELD_MAPPING) {
            if (f->type != WS_UNION_TYPE || (f->options & (WS_FIELD_NILLABLE | WS_FIELD_POINTER))) return E_INVALIDARG;
            WS_UNION_DESCRIPTION uc;
            const auto *ud = &uc;
            if (!ws_take((const WS_UNION_DESCRIPTION *)f->typeDescription, &uc) || !ud->size ||
                !field_in_bounds(ud->size, ud->enumOffset, sizeof(int)) ||
                !field_in_bounds(sd->size, f->countOffset, sizeof(ULONG)) ||
                !field_in_bounds(sd->size, f->offset, sizeof(void *)))
                return E_INVALIDARG;
            bool wrapped = (f->localName != nullptr);
            if (wrapped) {
                BOOL found = FALSE;
                HRESULT hr = WsReadToStartElement(reader, f->localName, f->ns, &found, error);
                if (FAILED(hr)) return hr;
                if (!found) {
                    if (f->options & WS_FIELD_OPTIONAL) continue;
                    return WS_E_INVALID_FORMAT;
                }
                if (reader_current_elem_is_nil(reader)) {
                    hr = WsSkipNode(reader, error);
                    if (FAILED(hr)) return hr;
                    continue;
                }
                hr = WsReadStartElement(reader, error);
                if (FAILED(hr)) return hr;
            }
            struct ChoiceItemsBox {
                tt::TryBuf items;
                uint8_t *tmp = nullptr;
                ~ChoiceItemsBox() { free(tmp); }
            };
            auto heap_avail = [](WS_HEAP *h) -> size_t {
                if (!h) return SIZE_MAX;
                pthread_mutex_lock(&h->lock);
                size_t avail = h->maxSize >= h->requestedSize ? (size_t)(h->maxSize - h->requestedSize) : 0;
                pthread_mutex_unlock(&h->lock);
                return avail;
            };
            auto *box = new (std::nothrow) ChoiceItemsBox();
            if (!box) return E_OUTOFMEMORY;
            box->tmp = (uint8_t *)malloc(ud->size);
            if (!box->tmp) { delete box; return E_OUTOFMEMORY; }
            tt::UnwindUndo box_u(box, [](void *p) { delete static_cast<ChoiceItemsBox *>(p); });
            ULONG count = 0;
            HRESULT choiceHr = S_OK;
            while (true) {
                memset(box->tmp, 0, ud->size);
                HRESULT hr = read_union_content(reader, ud, true, heap, box->tmp, error, recDepth + 1);
                if (FAILED(hr)) { choiceHr = hr; break; }
                int chosen = 0;
                memcpy(&chosen, box->tmp + ud->enumOffset, sizeof(int));
                if (chosen == ud->noneEnumValue) break;
                size_t nextSz = 0;
                if (count == ULONG_MAX || !tt::checked_add(box->items.size(), (size_t)ud->size, &nextSz) ||
                    nextSz > heap_avail(heap)) {
                    choiceHr = WS_E_QUOTA_EXCEEDED;
                    break;
                }
                if (!box->items.append(box->tmp, ud->size)) { choiceHr = E_OUTOFMEMORY; break; }
                ++count;
            }
            if (FAILED(choiceHr)) { box_u.end(); delete box; return choiceHr; }
            if (wrapped) {
                HRESULT hr = WsReadEndElement(reader, error);
                if (FAILED(hr)) { box_u.end(); delete box; return hr; }
            }
            if (WS_ITEM_RANGE range; ws_take(f->itemRange, &range)) {
                if (count < range.minItemCount || (range.maxItemCount && count > range.maxItemCount)) {
                    box_u.end(); delete box;
                    return WS_E_INVALID_FORMAT;
                }
            }
            if (!tt_poke_copy((BYTE *)dst + f->countOffset, &count, sizeof(ULONG))) { box_u.end(); delete box; return E_INVALIDARG; }
            void *arrPtr = nullptr;
            if (count > 0) {
                arrPtr = heap_alloc(heap, box->items.size());
                if (!arrPtr) { box_u.end(); delete box; return WS_E_QUOTA_EXCEEDED; }
                memcpy(arrPtr, box->items.data(), box->items.size());
            } else {
                arrPtr = heap_alloc(heap, 0);
            }
            box_u.end();
            delete box;
            if (!tt_poke_copy((BYTE *)dst + f->offset, &arrPtr, sizeof(void *))) return E_INVALIDARG;
        }
    }

    if (sd->structOptions & WS_STRUCT_IGNORE_TRAILING_ELEMENT_CONTENT) {
        while (true) {
            HRESULT hr = reader_skip_trivia(reader, error);
            if (FAILED(hr)) return hr;
            const WS_XML_NODE *node = nullptr;
            hr = WsGetReaderNode(reader, &node, error);
            if (FAILED(hr) || node->nodeType == WS_XML_NODE_TYPE_END_ELEMENT || node->nodeType == WS_XML_NODE_TYPE_EOF)
                break;
            hr = WsSkipNode(reader, error);
            if (FAILED(hr)) return hr;
        }
    }
    return S_OK;
}

static HRESULT read_content_value(WS_XML_READER *reader, WS_TYPE type, const void *typeDesc,
                                  WS_HEAP *heap, void *dst, ULONG dstSize, WS_ERROR *error,
                                  int recDepth, bool structStartElem) {
    if (tt_stack_ends(65536)) return WS_E_QUOTA_EXCEEDED;
    (void)recDepth;
    auto read_scalar = [&](WS_VALUE_TYPE vt) -> HRESULT {
        return WsReadValue(reader, vt, dst, dstSize, error);
    };
    switch (type) {
        case WS_BOOL_TYPE:     return read_scalar(WS_BOOL_VALUE_TYPE);
        case WS_INT8_TYPE:     return read_scalar(WS_INT8_VALUE_TYPE);
        case WS_INT16_TYPE:    return read_scalar(WS_INT16_VALUE_TYPE);
        case WS_INT32_TYPE:    return read_scalar(WS_INT32_VALUE_TYPE);
        case WS_INT64_TYPE:    return read_scalar(WS_INT64_VALUE_TYPE);
        case WS_UINT8_TYPE:    return read_scalar(WS_UINT8_VALUE_TYPE);
        case WS_UINT16_TYPE:   return read_scalar(WS_UINT16_VALUE_TYPE);
        case WS_UINT32_TYPE:   return read_scalar(WS_UINT32_VALUE_TYPE);
        case WS_UINT64_TYPE:   return read_scalar(WS_UINT64_VALUE_TYPE);
        case WS_FLOAT_TYPE:    return read_scalar(WS_FLOAT_VALUE_TYPE);
        case WS_DOUBLE_TYPE:   return read_scalar(WS_DOUBLE_VALUE_TYPE);
        case WS_DECIMAL_TYPE:  return read_scalar(WS_DECIMAL_VALUE_TYPE);
        case WS_DATETIME_TYPE: return read_scalar(WS_DATETIME_VALUE_TYPE);
        case WS_TIMESPAN_TYPE: return read_scalar(WS_TIMESPAN_VALUE_TYPE);
        case WS_GUID_TYPE:     return read_scalar(WS_GUID_VALUE_TYPE);
        case WS_DURATION_TYPE: return read_scalar(WS_DURATION_VALUE_TYPE);
        case WS_VOID_TYPE:     return S_OK;
        case WS_STRING_TYPE: {
            if (dstSize != sizeof(WS_STRING) || !heap) return E_INVALIDARG;
            std::string utf8;
            HRESULT hr = reader_collect_text_utf8(reader, utf8, true, error);
            if (FAILED(hr)) return hr;
            std::u16string u16 = utf8_to_utf16(utf8.data(), utf8.size());
            if (typeDesc && probe_read_t((const WS_STRING_DESCRIPTION *)typeDesc)) {
                const auto *d = (const WS_STRING_DESCRIPTION *)typeDesc;
                if (u16.size() < d->minCharCount || (d->maxCharCount && u16.size() > d->maxCharCount))
                    return WS_E_INVALID_FORMAT;
            }
            WS_STRING out{};
            out.length = (ULONG)u16.size();
            out.chars = heap_dup_wstr(heap, (const WCHAR *)u16.data(), out.length, false);
            if (!out.chars && out.length > 0) return WS_E_QUOTA_EXCEEDED;
            if (!tt_poke_copy(dst, &out, sizeof(out))) return E_INVALIDARG;
            return S_OK;
        }
        case WS_WSZ_TYPE: {
            if (dstSize != sizeof(WCHAR *) || !heap) return E_INVALIDARG;
            std::string utf8;
            HRESULT hr = reader_collect_text_utf8(reader, utf8, true, error);
            if (FAILED(hr)) return hr;
            std::u16string u16 = utf8_to_utf16(utf8.data(), utf8.size());
            if (typeDesc && probe_read_t((const WS_WSZ_DESCRIPTION *)typeDesc)) {
                const auto *d = (const WS_WSZ_DESCRIPTION *)typeDesc;
                if (u16.size() < d->minCharCount || (d->maxCharCount && u16.size() > d->maxCharCount))
                    return WS_E_INVALID_FORMAT;
            }
            WCHAR *p = heap_dup_wstr(heap, (const WCHAR *)u16.data(), (ULONG)u16.size(), true);
            if (!p) return WS_E_QUOTA_EXCEEDED;
            if (!tt_poke_copy(dst, &p, sizeof(p))) return E_INVALIDARG;
            return S_OK;
        }
        case WS_XML_STRING_TYPE: {
            if (dstSize != sizeof(WS_XML_STRING) || !heap) return E_INVALIDARG;
            std::string utf8;
            HRESULT hr = reader_collect_text_utf8(reader, utf8, true, error);
            if (FAILED(hr)) return hr;
            WS_XML_STRING out{};
            WS_XML_STRING view = make_xml_string_view(utf8);
            hr = heap_dup_xml_string(heap, view, &out);
            if (FAILED(hr)) return hr;
            if (!out.bytes) {
                out.bytes = (BYTE *)heap_alloc_zero(heap, 1);
                if (!out.bytes) return WS_E_QUOTA_EXCEEDED;
            }
            if (!tt_poke_copy(dst, &out, sizeof(out))) return E_INVALIDARG;
            return S_OK;
        }
        case WS_BYTES_TYPE: {
            if (dstSize != sizeof(WS_BYTES) || !heap) return E_INVALIDARG;
            std::vector<uint8_t> accum;
            BYTE chunk[1024];
            while (true) {
                ULONG got = 0;
                HRESULT hr = WsReadBytes(reader, chunk, sizeof(chunk), &got, error);
                if (FAILED(hr)) return hr;
                if (got == 0) break;
                accum.insert(accum.end(), chunk, chunk + got);
            }
            WS_BYTES out{};
            out.length = (ULONG)accum.size();
            out.bytes = accum.empty() ? (BYTE *)heap_alloc_zero(heap, 1) : heap_dup_bytes(heap, accum.data(), out.length);
            if (!out.bytes) return WS_E_QUOTA_EXCEEDED;
            if (!tt_poke_copy(dst, &out, sizeof(out))) return E_INVALIDARG;
            return S_OK;
        }
        case WS_UNIQUE_ID_TYPE: {
            if (dstSize != sizeof(WS_UNIQUE_ID) || !heap) return E_INVALIDARG;
            std::string utf8;
            HRESULT hr = reader_collect_text_utf8(reader, utf8, true, error);
            if (FAILED(hr)) return hr;
            if (trim_ascii(utf8).empty()) return WS_E_INVALID_FORMAT;
            WS_UNIQUE_ID uid{};
            if (parse_guid_str(utf8.data(), utf8.size(), &uid.guid)) {
                /* uuid parsed */
            } else {
                std::u16string u16 = utf8_to_utf16(utf8.data(), utf8.size());
                uid.uri.length = (ULONG)u16.size();
                uid.uri.chars = heap_dup_wstr(heap, (const WCHAR *)u16.data(), uid.uri.length, true);
                if (!uid.uri.chars && uid.uri.length > 0) return WS_E_QUOTA_EXCEEDED;
            }
            if (!tt_poke_copy(dst, &uid, sizeof(uid))) return E_INVALIDARG;
            return S_OK;
        }
        case WS_XML_QNAME_TYPE: {
            if (dstSize != sizeof(WS_XML_QNAME) || !heap) return E_INVALIDARG;
            WS_XML_QNAME qn{};
            HRESULT hr = WsReadQualifiedName(reader, heap, nullptr, &qn.localName, &qn.ns, error);
            if (FAILED(hr)) return hr;
            if (!tt_poke_copy(dst, &qn, sizeof(qn))) return E_INVALIDARG;
            return S_OK;
        }
        case WS_ENUM_TYPE: {
            WS_ENUM_DESCRIPTION ec;
            if (dstSize != sizeof(int) || !ws_take((const WS_ENUM_DESCRIPTION *)typeDesc, &ec)) return E_INVALIDARG;
            const auto *ed = &ec;
            if (ed->valueCount > 0 && (!ed->values || !probe_read_t(ed->values, ed->valueCount)))
                return E_INVALIDARG;
            std::string raw;
            HRESULT hr = reader_collect_text_utf8(reader, raw, true, error);
            if (FAILED(hr)) return hr;
            std::string s = trim_ascii(raw);
            WS_XML_STRING sv = make_xml_string_view(s);
            for (ULONG i = 0; i < ed->valueCount; ++i) {
                WS_ENUM_VALUE ev{};
                if (!ws_take(&ed->values[i], &ev)) return E_INVALIDARG;
                const WS_XML_STRING *name = ev.name;
                WS_XML_STRING nameCopy;
                if (name && take_xml_string(name, nameCopy) && xml_str_eq(name, &sv)) {
                    if (!tt_poke_copy(dst, &ev.value, sizeof(int))) return E_INVALIDARG;
                    return S_OK;
                }
            }
            return WS_E_INVALID_FORMAT;
        }
        case WS_XML_BUFFER_TYPE: {
            if (dstSize != sizeof(WS_XML_BUFFER *) || !heap) return E_INVALIDARG;
            WS_XML_BUFFER *buf = nullptr;
            HRESULT hr = xml_reader_read_element_to_buffer(reader, heap, &buf);
            if (FAILED(hr)) return hr;
            if (!tt_poke_copy(dst, &buf, sizeof(buf))) return E_INVALIDARG;
            return S_OK;
        }
        case WS_ENDPOINT_ADDRESS_TYPE: {
            if (dstSize != sizeof(WS_ENDPOINT_ADDRESS) || !heap) return E_INVALIDARG;
            WS_ENDPOINT_ADDRESS ep{};
            HRESULT hr = xml_read_endpoint_address_internal(reader, WS_ADDRESSING_VERSION_1_0, heap, &ep, error);
            if (FAILED(hr)) return hr;
            if (!tt_poke_copy(dst, &ep, sizeof(ep))) return E_INVALIDARG;
            return S_OK;
        }
        case WS_FAULT_TYPE: {
            if (dstSize != sizeof(WS_FAULT) || !heap) return E_INVALIDARG;
            WS_ENVELOPE_VERSION env = WS_ENVELOPE_VERSION_SOAP_1_2;
            if (typeDesc && probe_read_t((const WS_FAULT_DESCRIPTION *)typeDesc))
                env = ((const WS_FAULT_DESCRIPTION *)typeDesc)->envelopeVersion;
            WS_FAULT f{};
            HRESULT hr = xml_read_fault_internal(reader, env, heap, &f, error);
            if (FAILED(hr)) return hr;
            if (!tt_poke_copy(dst, &f, sizeof(f))) return E_INVALIDARG;
            return S_OK;
        }
        case WS_STRUCT_TYPE: {
            const auto *own = (const WS_STRUCT_DESCRIPTION *)typeDesc;
            WS_STRUCT_DESCRIPTION sd;
            if (!ws_take(own, &sd) || dstSize != sd.size) return E_INVALIDARG;
            return read_struct_content(reader, &sd, own, heap, dst, error, recDepth + 1, structStartElem);
        }
        case WS_UNION_TYPE: {
            WS_UNION_DESCRIPTION ud;
            if (!ws_take((const WS_UNION_DESCRIPTION *)typeDesc, &ud) || dstSize != ud.size) return E_INVALIDARG;
            if (!tt_poke_zero(dst, ud.size)) return E_INVALIDARG;
            return read_union_content(reader, &ud, true, heap, dst, error, recDepth + 1);
        }
        case WS_CUSTOM_TYPE: {
            WS_CUSTOM_TYPE_DESCRIPTION cd;
            if (!ws_take((const WS_CUSTOM_TYPE_DESCRIPTION *)typeDesc, &cd) || !cd.readCallback ||
                !tt_code_callable((const void *)cd.readCallback) || dstSize != cd.size)
                return E_INVALIDARG;
            tt::AppCall app;
            return cd.readCallback(reader, WS_ELEMENT_CONTENT_TYPE_MAPPING, cd.descriptionData, heap, dst, dstSize, error);
        }
        default:
            return E_INVALIDARG;
    }
}

/* sd: a copy, as in read_struct_content */
static HRESULT write_struct_content(WS_XML_WRITER *writer, const WS_STRUCT_DESCRIPTION *sd,
                                    const void *src, WS_ERROR *error, int recDepth) {
    if (tt_stack_ends(65536)) return WS_E_QUOTA_EXCEEDED;
    (void)recDepth;
    if (sd->fieldCount > 0 && !probe_read_t(sd->fields, sd->fieldCount)) return E_INVALIDARG;

    /* 1. Write attributes first while start tag is open */
    for (ULONG i = 0; i < sd->fieldCount; ++i) {
        WS_FIELD_DESCRIPTION fc;
        if (!ws_take_at(sd->fields, i, &fc)) return E_INVALIDARG;
        const auto *f = &fc;
        if (f->mapping == WS_ATTRIBUTE_FIELD_MAPPING || f->mapping == WS_XML_ATTRIBUTE_FIELD_MAPPING) {
            ULONG fsz = ws_type_size(f->type, f->typeDescription);
            ULONG slotSz = (f->options & WS_FIELD_POINTER) ? (ULONG)sizeof(void *) : fsz;
            if (!field_in_bounds(sd->size, f->offset, slotSz)) return E_INVALIDARG;
            const void *fptr = (const BYTE *)src + f->offset;
            if (f->options & WS_FIELD_POINTER) {
                const void *p = nullptr;
                memcpy(&p, fptr, sizeof(void *));
                if (!p) {
                    if (f->options & WS_FIELD_OPTIONAL) continue;
                    return E_INVALIDARG;
                }
                if (fsz > 0 && !probe_read(p, fsz)) return E_INVALIDARG;
                fptr = p;
            }
            WS_XML_STRING emptyNs{ 0, nullptr, nullptr, 0 };
            HRESULT hr = WsWriteStartAttribute(writer, nullptr, f->localName, f->ns ? f->ns : &emptyNs, FALSE, error);
            if (SUCCEEDED(hr)) hr = write_content_value(writer, f->type, f->typeDescription, fptr, fsz, error, recDepth + 1);
            if (SUCCEEDED(hr)) hr = WsWriteEndAttribute(writer, error);
            if (FAILED(hr)) return hr;
        } else if (f->mapping == WS_ANY_ATTRIBUTES_FIELD_MAPPING) {
            if (!field_in_bounds(sd->size, f->offset, sizeof(WS_ANY_ATTRIBUTES))) return E_INVALIDARG;
            WS_ANY_ATTRIBUTES anyAttrs;
            memcpy(&anyAttrs, (const BYTE *)src + f->offset, sizeof(anyAttrs));
            const auto *aa = &anyAttrs;
            if (aa->attributeCount > 0) {
                if (!aa->attributes || !probe_read_t(aa->attributes, aa->attributeCount)) return E_INVALIDARG;
            }
            for (ULONG k = 0; k < aa->attributeCount && aa->attributes; ++k) {
                WS_ANY_ATTRIBUTE a{};
                if (!ws_take(&aa->attributes[k], &a)) return E_INVALIDARG;
                HRESULT hr = WsWriteStartAttribute(writer, nullptr, &a.localName, &a.ns, FALSE, error);
                if (SUCCEEDED(hr) && a.value) hr = WsWriteText(writer, a.value, error);
                if (SUCCEEDED(hr)) hr = WsWriteEndAttribute(writer, error);
                if (FAILED(hr)) return hr;
            }
        }
    }

    /* 2. Write text or child element fields */
    for (ULONG i = 0; i < sd->fieldCount; ++i) {
        WS_FIELD_DESCRIPTION fc;
        if (!ws_take_at(sd->fields, i, &fc)) return E_INVALIDARG;
        const auto *f = &fc;
        if (f->mapping == WS_TEXT_FIELD_MAPPING) {
            ULONG fsz = ws_type_size(f->type, f->typeDescription);
            ULONG slotSz = (f->options & WS_FIELD_POINTER) ? (ULONG)sizeof(void *) : fsz;
            if (!field_in_bounds(sd->size, f->offset, slotSz)) return E_INVALIDARG;
            const void *fptr = (const BYTE *)src + f->offset;
            if (f->options & WS_FIELD_POINTER) {
                const void *p = nullptr;
                memcpy(&p, fptr, sizeof(void *));
                if (!p) continue;
                if (fsz > 0 && !probe_read(p, fsz)) return E_INVALIDARG;
                fptr = p;
            }
            HRESULT hr = write_content_value(writer, f->type, f->typeDescription, fptr, fsz, error, recDepth + 1);
            if (FAILED(hr)) return hr;
        } else if (f->mapping == WS_ELEMENT_FIELD_MAPPING) {
            ULONG fsz = ws_type_size(f->type, f->typeDescription);
            ULONG slotSz = (f->options & WS_FIELD_POINTER) ? (ULONG)sizeof(void *) : fsz;
            if (!field_in_bounds(sd->size, f->offset, slotSz)) return E_INVALIDARG;
            const void *fptr = (const BYTE *)src + f->offset;
            WS_WRITE_OPTION wopt = WS_WRITE_REQUIRED_VALUE;
            if ((f->options & WS_FIELD_POINTER) || f->type == WS_WSZ_TYPE) {
                const void *p = nullptr;
                memcpy(&p, fptr, sizeof(void *));
                if (!p) {
                    if (f->options & WS_FIELD_OPTIONAL) continue;
                    if (f->options & WS_FIELD_NILLABLE) {
                        wopt = WS_WRITE_NILLABLE_POINTER;
                    } else return E_INVALIDARG;
                } else {
                    wopt = (f->options & WS_FIELD_NILLABLE) ? WS_WRITE_NILLABLE_POINTER : WS_WRITE_REQUIRED_POINTER;
                }
                fsz = sizeof(void *);
            } else {
                if (f->options & WS_FIELD_OPTIONAL) {
                    bool isDefault = false;
                    bool checked_dv = false;
                    if (WS_DEFAULT_VALUE dv; ws_take(f->defaultValue, &dv)) {
                        if (dv.value && dv.valueSize == fsz && probe_read(dv.value, fsz)) {
                            isDefault = (memcmp(fptr, dv.value, fsz) == 0);
                            checked_dv = true;
                        }
                    }
                    if (!checked_dv && fsz > 0) {
                        isDefault = true;
                        const BYTE *bp = (const BYTE *)fptr;
                        for (ULONG z = 0; z < fsz; ++z) {
                            if (bp[z] != 0) { isDefault = false; break; }
                        }
                    }
                    if (isDefault) continue;
                }
                if (f->options & WS_FIELD_NILLABLE) {
                    wopt = WS_WRITE_NILLABLE_VALUE;
                }
            }
            WS_ELEMENT_DESCRIPTION ed{ f->localName, f->ns, f->type, f->typeDescription };
            HRESULT hr = write_element_internal(writer, &ed, wopt, fptr, fsz, error, recDepth + 1);
            if (FAILED(hr)) return hr;
        } else if (f->mapping == WS_REPEATING_ELEMENT_FIELD_MAPPING) {
            if (!field_in_bounds(sd->size, f->countOffset, sizeof(ULONG)) ||
                !field_in_bounds(sd->size, f->offset, sizeof(void *)))
                return E_INVALIDARG;
            ULONG count = 0;
            memcpy(&count, (const BYTE *)src + f->countOffset, sizeof(ULONG));
            const void *arrPtr = nullptr;
            memcpy(&arrPtr, (const BYTE *)src + f->offset, sizeof(void *));
            if (count == 0 && (f->options & WS_FIELD_OPTIONAL)) continue;
            ULONG itemSz = ws_type_size(f->type, f->typeDescription);
            bool itemPtr = (f->options & (WS_FIELD_NILLABLE_ITEM | WS_FIELD_POINTER)) != 0;
            ULONG slotSz = itemPtr ? (ULONG)sizeof(void *) : itemSz;
            size_t totalBytes = 0;
            if (!tt::checked_mul((size_t)count, (size_t)slotSz, &totalBytes))
                return E_INVALIDARG;
            if (count > 0 && (!arrPtr || (totalBytes > 0 && !probe_read(arrPtr, totalBytes))))
                return E_INVALIDARG;
            bool wrapped = (f->localName != nullptr && f->itemLocalName != nullptr);
            WS_XML_STRING emptyNs{ 0, nullptr, nullptr, 0 };
            if (wrapped) {
                HRESULT hr = WsWriteStartElement(writer, nullptr, f->localName, f->ns ? f->ns : &emptyNs, error);
                if (FAILED(hr)) return hr;
            }
            const WS_XML_STRING *itemLoc = f->itemLocalName ? f->itemLocalName : f->localName;
            const WS_XML_STRING *itemNs = f->itemNs ? f->itemNs : (f->ns ? f->ns : &emptyNs);
            for (ULONG k = 0; k < count && arrPtr; ++k) {
                WS_ELEMENT_DESCRIPTION ed{ (WS_XML_STRING *)itemLoc, (WS_XML_STRING *)itemNs, f->type, f->typeDescription };
                WS_WRITE_OPTION wopt = (f->options & WS_FIELD_NILLABLE_ITEM) ? WS_WRITE_NILLABLE_POINTER
                    : (((f->options & WS_FIELD_POINTER) || f->type == WS_WSZ_TYPE) ? WS_WRITE_REQUIRED_POINTER : WS_WRITE_REQUIRED_VALUE);
                HRESULT hr = write_element_internal(writer, &ed, wopt, (const BYTE *)arrPtr + (size_t)k * slotSz, slotSz, error, recDepth + 1);
                if (FAILED(hr)) return hr;
            }
            if (wrapped) {
                HRESULT hr = WsWriteEndElement(writer, error);
                if (FAILED(hr)) return hr;
            }
        } else if (f->mapping == WS_ANY_ELEMENT_FIELD_MAPPING) {
            if (!field_in_bounds(sd->size, f->offset, sizeof(WS_XML_BUFFER *))) return E_INVALIDARG;
            WS_XML_BUFFER *buf = nullptr;
            memcpy(&buf, (const BYTE *)src + f->offset, sizeof(buf));
            if (buf) {
                HRESULT hr = WsWriteXmlBuffer(writer, buf, error);
                if (FAILED(hr)) return hr;
            }
        } else if (f->mapping == WS_ELEMENT_CHOICE_FIELD_MAPPING) {
            if (f->type != WS_UNION_TYPE || (f->options & (WS_FIELD_NILLABLE | WS_FIELD_POINTER))) return E_INVALIDARG;
            WS_UNION_DESCRIPTION uc;
            const auto *ud = &uc;
            if (!ws_take((const WS_UNION_DESCRIPTION *)f->typeDescription, &uc) || !field_in_bounds(sd->size, f->offset, ud->size) ||
                !field_in_bounds(ud->size, ud->enumOffset, sizeof(int))) return E_INVALIDARG;
            if (ud->fieldCount > 0 && (!ud->fields || !probe_read_t(ud->fields, ud->fieldCount))) return E_INVALIDARG;
            const BYTE *ubase = (const BYTE *)src + f->offset;
            int chosen = 0;
            memcpy(&chosen, ubase + ud->enumOffset, sizeof(int));
            if ((f->options & WS_FIELD_OPTIONAL) && chosen == ud->noneEnumValue) continue;
            bool matched = false;
            for (ULONG k = 0; k < ud->fieldCount; ++k) {
                WS_UNION_FIELD_DESCRIPTION ufc;
                if (!ws_take_at(ud->fields, k, &ufc)) return E_INVALIDARG;
                const auto *uf = &ufc;
                if (uf->value != chosen) continue;
                matched = true;
                bool isPtr = ((uf->field.options & WS_FIELD_POINTER) != 0) || uf->field.type == WS_WSZ_TYPE;
                ULONG fsz = isPtr ? (ULONG)sizeof(void *) : ws_type_size(uf->field.type, uf->field.typeDescription);
                if (!field_in_bounds(ud->size, uf->field.offset, fsz)) return E_INVALIDARG;
                WS_WRITE_OPTION wopt = isPtr
                    ? ((uf->field.options & WS_FIELD_NILLABLE) ? WS_WRITE_NILLABLE_POINTER : WS_WRITE_REQUIRED_POINTER)
                    : ((uf->field.options & WS_FIELD_NILLABLE) ? WS_WRITE_NILLABLE_VALUE : WS_WRITE_REQUIRED_VALUE);
                WS_ELEMENT_DESCRIPTION ed{ uf->field.localName, uf->field.ns, uf->field.type, uf->field.typeDescription };
                HRESULT hr = write_element_internal(writer, &ed, wopt, ubase + uf->field.offset, fsz, error, recDepth + 1);
                if (FAILED(hr)) return hr;
                break;
            }
            if (!matched) return WS_E_INVALID_FORMAT;
        } else if (f->mapping == WS_REPEATING_ELEMENT_CHOICE_FIELD_MAPPING) {
            if (f->type != WS_UNION_TYPE || (f->options & (WS_FIELD_NILLABLE | WS_FIELD_POINTER))) return E_INVALIDARG;
            WS_UNION_DESCRIPTION uc;
            const auto *ud = &uc;
            if (!ws_take((const WS_UNION_DESCRIPTION *)f->typeDescription, &uc) || !ud->size ||
                !field_in_bounds(ud->size, ud->enumOffset, sizeof(int)) ||
                !field_in_bounds(sd->size, f->countOffset, sizeof(ULONG)) ||
                !field_in_bounds(sd->size, f->offset, sizeof(void *)))
                return E_INVALIDARG;
            if (ud->fieldCount > 0 && (!ud->fields || !probe_read_t(ud->fields, ud->fieldCount))) return E_INVALIDARG;
            ULONG count = 0;
            const void *arrPtr = nullptr;
            memcpy(&count, (const BYTE *)src + f->countOffset, sizeof(ULONG));
            memcpy(&arrPtr, (const BYTE *)src + f->offset, sizeof(void *));
            size_t totalBytes = 0;
            if (!tt::checked_mul((size_t)count, (size_t)ud->size, &totalBytes)) return E_INVALIDARG;
            if (count > 0 && (!arrPtr || (totalBytes > 0 && !probe_read(arrPtr, totalBytes)))) return E_INVALIDARG;
            if (count == 0 && (f->options & WS_FIELD_OPTIONAL)) continue;
            bool wrapped = (f->localName != nullptr);
            WS_XML_STRING emptyNs{ 0, nullptr, nullptr, 0 };
            if (wrapped) {
                HRESULT hr = WsWriteStartElement(writer, nullptr, f->localName, f->ns ? f->ns : &emptyNs, error);
                if (FAILED(hr)) return hr;
            }
            for (ULONG idx = 0; idx < count; ++idx) {
                const BYTE *ubase = (const BYTE *)arrPtr + (size_t)idx * ud->size;
                int chosen = 0;
                memcpy(&chosen, ubase + ud->enumOffset, sizeof(int));
                bool matched = false;
                for (ULONG k = 0; k < ud->fieldCount; ++k) {
                    WS_UNION_FIELD_DESCRIPTION ufc;
                    if (!ws_take_at(ud->fields, k, &ufc)) return E_INVALIDARG;
                    const auto *uf = &ufc;
                    if (uf->value != chosen) continue;
                    matched = true;
                    bool isPtr = ((uf->field.options & WS_FIELD_POINTER) != 0) || uf->field.type == WS_WSZ_TYPE;
                    ULONG fsz = isPtr ? (ULONG)sizeof(void *) : ws_type_size(uf->field.type, uf->field.typeDescription);
                    if (!field_in_bounds(ud->size, uf->field.offset, fsz)) return E_INVALIDARG;
                    WS_WRITE_OPTION wopt = isPtr
                        ? ((uf->field.options & WS_FIELD_NILLABLE) ? WS_WRITE_NILLABLE_POINTER : WS_WRITE_REQUIRED_POINTER)
                        : ((uf->field.options & WS_FIELD_NILLABLE) ? WS_WRITE_NILLABLE_VALUE : WS_WRITE_REQUIRED_VALUE);
                    WS_ELEMENT_DESCRIPTION ed{ uf->field.localName, uf->field.ns, uf->field.type, uf->field.typeDescription };
                    HRESULT hr = write_element_internal(writer, &ed, wopt, ubase + uf->field.offset, fsz, error, recDepth + 1);
                    if (FAILED(hr)) return hr;
                    break;
                }
                if (!matched) return WS_E_INVALID_FORMAT;
            }
            if (wrapped) {
                HRESULT hr = WsWriteEndElement(writer, error);
                if (FAILED(hr)) return hr;
            }
        }
    }
    return S_OK;
}

static HRESULT write_content_value(WS_XML_WRITER *writer, WS_TYPE type, const void *typeDesc,
                                   const void *src, ULONG srcSize, WS_ERROR *error, int recDepth) {
    if (tt_stack_ends(65536)) return WS_E_QUOTA_EXCEEDED;
    (void)recDepth;
    auto write_scalar = [&](WS_VALUE_TYPE vt) -> HRESULT {
        return WsWriteValue(writer, vt, src, srcSize, error);
    };
    switch (type) {
        case WS_BOOL_TYPE:     return write_scalar(WS_BOOL_VALUE_TYPE);
        case WS_INT8_TYPE:     return write_scalar(WS_INT8_VALUE_TYPE);
        case WS_INT16_TYPE:    return write_scalar(WS_INT16_VALUE_TYPE);
        case WS_INT32_TYPE:    return write_scalar(WS_INT32_VALUE_TYPE);
        case WS_INT64_TYPE:    return write_scalar(WS_INT64_VALUE_TYPE);
        case WS_UINT8_TYPE:    return write_scalar(WS_UINT8_VALUE_TYPE);
        case WS_UINT16_TYPE:   return write_scalar(WS_UINT16_VALUE_TYPE);
        case WS_UINT32_TYPE:   return write_scalar(WS_UINT32_VALUE_TYPE);
        case WS_UINT64_TYPE:   return write_scalar(WS_UINT64_VALUE_TYPE);
        case WS_FLOAT_TYPE:    return write_scalar(WS_FLOAT_VALUE_TYPE);
        case WS_DOUBLE_TYPE:   return write_scalar(WS_DOUBLE_VALUE_TYPE);
        case WS_DECIMAL_TYPE:  return write_scalar(WS_DECIMAL_VALUE_TYPE);
        case WS_DATETIME_TYPE: return write_scalar(WS_DATETIME_VALUE_TYPE);
        case WS_TIMESPAN_TYPE: return write_scalar(WS_TIMESPAN_VALUE_TYPE);
        case WS_GUID_TYPE:     return write_scalar(WS_GUID_VALUE_TYPE);
        case WS_DURATION_TYPE: return write_scalar(WS_DURATION_VALUE_TYPE);
        case WS_VOID_TYPE:     return S_OK;
        case WS_STRING_TYPE: {
            if (srcSize != sizeof(WS_STRING)) return E_INVALIDARG;
            const auto *s = (const WS_STRING *)src;
            if (!probe_ws_string(s)) return E_INVALIDARG;
            return WsWriteChars(writer, s->chars, s->length, error);
        }
        case WS_WSZ_TYPE: {
            if (srcSize != sizeof(WCHAR *)) return E_INVALIDARG;
            const WCHAR *wsz = nullptr;
            memcpy(&wsz, src, sizeof(wsz));
            if (!wsz) return S_OK;
            size_t len = 0;
            if (!tt_peek_len(wsz, &len) || len > (size_t)ULONG_MAX) return E_INVALIDARG;
            return WsWriteChars(writer, wsz, (ULONG)len, error);
        }
        case WS_XML_STRING_TYPE: {
            if (srcSize != sizeof(WS_XML_STRING)) return E_INVALIDARG;
            const auto *s = (const WS_XML_STRING *)src;
            if (!probe_xml_string(s)) return E_INVALIDARG;
            return WsWriteCharsUtf8(writer, s->bytes, s->length, error);
        }
        case WS_BYTES_TYPE: {
            if (srcSize != sizeof(WS_BYTES)) return E_INVALIDARG;
            const auto *b = (const WS_BYTES *)src;
            if (b->length > 0 && !probe_read(b->bytes, b->length)) return E_INVALIDARG;
            return WsWriteBytes(writer, b->bytes, b->length, error);
        }
        case WS_UNIQUE_ID_TYPE: {
            if (srcSize != sizeof(WS_UNIQUE_ID)) return E_INVALIDARG;
            const auto *uid = (const WS_UNIQUE_ID *)src;
            if (uid->uri.length > 0 && probe_ws_string(&uid->uri)) {
                return WsWriteChars(writer, uid->uri.chars, uid->uri.length, error);
            }
            WS_XML_UNIQUE_ID_TEXT t{ { WS_XML_TEXT_TYPE_UNIQUE_ID }, uid->guid };
            return WsWriteText(writer, &t.text, error);
        }
        case WS_XML_QNAME_TYPE: {
            if (srcSize != sizeof(WS_XML_QNAME)) return E_INVALIDARG;
            const auto *qn = (const WS_XML_QNAME *)src;
            return WsWriteQualifiedName(writer, nullptr, &qn->localName, &qn->ns, error);
        }
        case WS_ENUM_TYPE: {
            WS_ENUM_DESCRIPTION ec;
            if (srcSize != sizeof(int) || !ws_take((const WS_ENUM_DESCRIPTION *)typeDesc, &ec)) return E_INVALIDARG;
            const auto *ed = &ec;
            if (ed->valueCount > 0 && (!ed->values || !probe_read_t(ed->values, ed->valueCount)))
                return E_INVALIDARG;
            int v = 0; memcpy(&v, src, sizeof(int));
            for (ULONG i = 0; i < ed->valueCount; ++i) {
                WS_ENUM_VALUE ev{};
                if (!ws_take(&ed->values[i], &ev)) return E_INVALIDARG;
                WS_XML_STRING name;
                if (ev.value == v && ws_take(ev.name, &name)) return WsWriteCharsUtf8(writer, name.bytes, name.length, error);
            }
            return E_INVALIDARG;
        }
        case WS_XML_BUFFER_TYPE: {
            if (srcSize != sizeof(WS_XML_BUFFER *)) return E_INVALIDARG;
            WS_XML_BUFFER *buf = nullptr;
            memcpy(&buf, src, sizeof(buf));
            return buf ? WsWriteXmlBuffer(writer, buf, error) : S_OK;
        }
        case WS_ENDPOINT_ADDRESS_TYPE: {
            if (srcSize != sizeof(WS_ENDPOINT_ADDRESS)) return E_INVALIDARG;
            return xml_write_endpoint_address_internal(writer, WS_ADDRESSING_VERSION_1_0, (const WS_ENDPOINT_ADDRESS *)src, error);
        }
        case WS_FAULT_TYPE: {
            if (srcSize != sizeof(WS_FAULT)) return E_INVALIDARG;
            WS_ENVELOPE_VERSION env = WS_ENVELOPE_VERSION_SOAP_1_2;
            if (typeDesc && probe_read_t((const WS_FAULT_DESCRIPTION *)typeDesc))
                env = ((const WS_FAULT_DESCRIPTION *)typeDesc)->envelopeVersion;
            return xml_write_fault_internal(writer, env, (const WS_FAULT *)src, error);
        }
        case WS_STRUCT_TYPE: {
            WS_STRUCT_DESCRIPTION sd;
            if (!ws_take((const WS_STRUCT_DESCRIPTION *)typeDesc, &sd) || srcSize != sd.size) return E_INVALIDARG;
            return write_struct_content(writer, &sd, src, error, recDepth + 1);
        }
        case WS_UNION_TYPE: {
            WS_UNION_DESCRIPTION uc;
            const auto *ud = &uc;
            if (!ws_take((const WS_UNION_DESCRIPTION *)typeDesc, &uc) || srcSize != ud->size ||
                !field_in_bounds(ud->size, ud->enumOffset, sizeof(int))) return E_INVALIDARG;
            if (ud->fieldCount > 0 && (!ud->fields || !probe_read_t(ud->fields, ud->fieldCount)))
                return E_INVALIDARG;
            int tag = 0; memcpy(&tag, (const BYTE *)src + ud->enumOffset, sizeof(int));
            if (tag == ud->noneEnumValue) return S_OK;
            for (ULONG i = 0; i < ud->fieldCount; ++i) {
                WS_UNION_FIELD_DESCRIPTION ufc;
                if (!ws_take_at(ud->fields, i, &ufc)) return E_INVALIDARG;
                const auto *uf = &ufc;
                if (uf->value == tag) {
                    ULONG fsz = (uf->field.options & WS_FIELD_POINTER) ? (ULONG)sizeof(void *) : ws_type_size(uf->field.type, uf->field.typeDescription);
                    if (!field_in_bounds(ud->size, uf->field.offset, fsz)) return E_INVALIDARG;
                    WS_ELEMENT_DESCRIPTION ed{ uf->field.localName, uf->field.ns, uf->field.type, uf->field.typeDescription };
                    bool isPtr = ((uf->field.options & WS_FIELD_POINTER) != 0) || uf->field.type == WS_WSZ_TYPE;
                    WS_WRITE_OPTION wopt = isPtr
                        ? ((uf->field.options & WS_FIELD_NILLABLE) ? WS_WRITE_NILLABLE_POINTER : WS_WRITE_REQUIRED_POINTER)
                        : ((uf->field.options & WS_FIELD_NILLABLE) ? WS_WRITE_NILLABLE_VALUE : WS_WRITE_REQUIRED_VALUE);
                    return write_element_internal(writer, &ed, wopt, (const BYTE *)src + uf->field.offset, fsz, error, recDepth + 1);
                }
            }
            return E_INVALIDARG;
        }
        case WS_CUSTOM_TYPE: {
            WS_CUSTOM_TYPE_DESCRIPTION cd;
            if (!ws_take((const WS_CUSTOM_TYPE_DESCRIPTION *)typeDesc, &cd) || !cd.writeCallback ||
                !tt_code_callable((const void *)cd.writeCallback) || srcSize != cd.size)
                return E_INVALIDARG;
            tt::AppCall app;
            return cd.writeCallback(writer, WS_ELEMENT_CONTENT_TYPE_MAPPING, cd.descriptionData, src, srcSize, error);
        }
        default:
            return E_INVALIDARG;
    }
}

static HRESULT xml_read_type_internal_depth(WS_XML_READER *reader, WS_TYPE_MAPPING mapping, WS_TYPE type,
                                            const void *typeDesc, WS_READ_OPTION readOpt, WS_HEAP *heap,
                                            void *value, ULONG valueSize, WS_ERROR *error, int recDepth) {
    if (tt_stack_ends(65536)) return WS_E_QUOTA_EXCEEDED;
    (void)recDepth;
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    if (!rref || !value || !probe_write(value, valueSize)) return E_INVALIDARG;
    if (readOpt < WS_READ_REQUIRED_VALUE || readOpt > WS_READ_NILLABLE_POINTER) return E_INVALIDARG;
    bool isPtrOpt = (readOpt == WS_READ_REQUIRED_POINTER || readOpt == WS_READ_OPTIONAL_POINTER ||
                     readOpt == WS_READ_NILLABLE_POINTER);
    ULONG innerSize = ws_type_size(type, typeDesc);
    if (isPtrOpt) {
        if (valueSize != sizeof(void *) || !heap) return E_INVALIDARG;
    } else if (type != WS_VOID_TYPE && valueSize != innerSize) {
        return E_INVALIDARG;
    }

    if (type == WS_FAULT_TYPE && typeDesc) {
        if (!probe_read_t((const WS_FAULT_DESCRIPTION *)typeDesc)) return E_INVALIDARG;
        WS_ENVELOPE_VERSION env = ((const WS_FAULT_DESCRIPTION *)typeDesc)->envelopeVersion;
        if (env != WS_ENVELOPE_VERSION_SOAP_1_1 && env != WS_ENVELOPE_VERSION_SOAP_1_2)
            return E_INVALIDARG;
    }
    if (mapping == WS_ELEMENT_TYPE_MAPPING) {
        HRESULT hr = reader_skip_trivia(reader, error);
        if (FAILED(hr)) return hr;
        const WS_XML_NODE *node = nullptr;
        hr = WsGetReaderNode(reader, &node, error);
        if (FAILED(hr)) return hr;
        if (node->nodeType != WS_XML_NODE_TYPE_ELEMENT) {
            if (readOpt == WS_READ_OPTIONAL_POINTER) {
                void *nullp = nullptr;
                if (!tt_poke_copy(value, &nullp, sizeof(void *))) return E_INVALIDARG;
                return S_OK;
            }
            return WS_E_INVALID_FORMAT;
        }
        if (reader_current_elem_is_nil(reader)) {
            if (readOpt == WS_READ_NILLABLE_POINTER || readOpt == WS_READ_OPTIONAL_POINTER) {
                void *nullp = nullptr;
                if (!tt_poke_copy(value, &nullp, sizeof(void *))) return E_INVALIDARG;
                return WsSkipNode(reader, error);
            }
            if (readOpt == WS_READ_NILLABLE_VALUE) {
                if (!tt_poke_zero(value, valueSize)) return E_INVALIDARG;
                return WsSkipNode(reader, error);
            }
            return WS_E_INVALID_FORMAT;
        }
        if (type == WS_XML_BUFFER_TYPE) {
            WS_XML_BUFFER *buf = nullptr;
            hr = xml_reader_read_element_to_buffer(reader, heap, &buf);
            if (FAILED(hr)) return hr;
            if (isPtrOpt) {
                void *alloc = heap_alloc_zero(heap, sizeof(WS_XML_BUFFER *));
                if (!alloc) return WS_E_QUOTA_EXCEEDED;
                memcpy(alloc, &buf, sizeof(buf));
                if (!tt_poke_copy(value, &alloc, sizeof(void *))) return E_INVALIDARG;
            } else {
                if (!tt_poke_copy(value, &buf, sizeof(buf))) return E_INVALIDARG;
            }
            return S_OK;
        }
        /* For struct, read_struct_content reads attributes from current start elem then advances */
        if (type != WS_STRUCT_TYPE) {
            hr = WsReadStartElement(reader, error);
            if (FAILED(hr)) return hr;
        }
        if (isPtrOpt && type != WS_WSZ_TYPE) {
            void *alloc = heap_alloc_zero(heap, innerSize ? innerSize : 1);
            if (!alloc) return WS_E_QUOTA_EXCEEDED;
            hr = read_content_value(reader, type, typeDesc, heap, alloc, innerSize, error, recDepth);
            if (SUCCEEDED(hr)) hr = WsReadEndElement(reader, error);
            if (SUCCEEDED(hr) && !tt_poke_copy(value, &alloc, sizeof(void *))) return E_INVALIDARG;
            return hr;
        }
        hr = read_content_value(reader, type, typeDesc, heap, value, valueSize, error, recDepth);
        if (SUCCEEDED(hr)) hr = WsReadEndElement(reader, error);
        return hr;
    }

    if (isPtrOpt && type != WS_WSZ_TYPE) {
        void *alloc = heap_alloc_zero(heap, innerSize ? innerSize : 1);
        if (!alloc) return WS_E_QUOTA_EXCEEDED;
        HRESULT hr = read_content_value(reader, type, typeDesc, heap, alloc, innerSize, error, recDepth, false);
        if (SUCCEEDED(hr) && !tt_poke_copy(value, &alloc, sizeof(void *))) return E_INVALIDARG;
        return hr;
    }
    return read_content_value(reader, type, typeDesc, heap, value, valueSize, error, recDepth, false);
}

HRESULT xml_read_type_internal(WS_XML_READER *reader, WS_TYPE_MAPPING mapping, WS_TYPE type,
                               const void *typeDesc, WS_READ_OPTION readOpt, WS_HEAP *heap,
                               void *value, ULONG valueSize, WS_ERROR *error) {
    return xml_read_type_internal_depth(reader, mapping, type, typeDesc, readOpt, heap, value, valueSize, error, 0);
}

static HRESULT xml_write_type_internal_depth(WS_XML_WRITER *writer, WS_TYPE_MAPPING mapping, WS_TYPE type,
                                             const void *typeDesc, WS_WRITE_OPTION writeOpt, const void *value,
                                             ULONG valueSize, WS_ERROR *error, int recDepth) {
    if (tt_stack_ends(65536)) return WS_E_QUOTA_EXCEEDED;
    (void)recDepth;
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    if (!wref) return E_INVALIDARG;
    if (writeOpt < WS_WRITE_REQUIRED_VALUE || writeOpt > WS_WRITE_NILLABLE_POINTER) return E_INVALIDARG;
    bool isPtrOpt = (writeOpt == WS_WRITE_REQUIRED_POINTER || writeOpt == WS_WRITE_NILLABLE_POINTER);
    if (type == WS_WSZ_TYPE && !isPtrOpt) return E_INVALIDARG;
    if (writeOpt == WS_WRITE_NILLABLE_VALUE) {
        bool nillable_val = (type == WS_XML_STRING_TYPE || type == WS_STRING_TYPE || type == WS_BYTES_TYPE ||
                             type == WS_XML_QNAME_TYPE || type == WS_XML_BUFFER_TYPE || type == WS_STRUCT_TYPE ||
                             type == WS_CUSTOM_TYPE);
        if (!nillable_val) return E_INVALIDARG;
    }
    ULONG innerSize = ws_type_size(type, typeDesc);
    const void *dataPtr = value;
    if (isPtrOpt) {
        if (!value || valueSize != sizeof(void *) || !probe_read(value, sizeof(void *))) return E_INVALIDARG;
        memcpy(&dataPtr, value, sizeof(void *));
        if (!dataPtr) {
            if (writeOpt == WS_WRITE_NILLABLE_POINTER) {
                if (mapping == WS_ELEMENT_TYPE_MAPPING) return write_xsi_nil(writer, error);
                return S_OK;
            }
            return E_INVALIDARG;
        }
        if (type == WS_WSZ_TYPE) {
            /* WS_WSZ_TYPE expects src = &wsz_ptr in write_content_value. */
            dataPtr = value;
        } else if (innerSize > 0 && !probe_read(dataPtr, innerSize)) {
            return E_INVALIDARG;
        }
    } else if (type != WS_VOID_TYPE) {
        if (!value || valueSize != innerSize || !probe_read(value, valueSize)) return E_INVALIDARG;
        if (writeOpt == WS_WRITE_NILLABLE_VALUE) {
            bool is_nil = false;
            if (type == WS_XML_STRING_TYPE) {
                WS_XML_STRING s = {};
                memcpy(&s, value, sizeof(s));
                is_nil = (s.length == 0 && s.bytes == nullptr);
            } else if (type == WS_STRING_TYPE) {
                WS_STRING s = {};
                memcpy(&s, value, sizeof(s));
                is_nil = (s.length == 0 && s.chars == nullptr);
            } else if (type == WS_BYTES_TYPE) {
                WS_BYTES b = {};
                memcpy(&b, value, sizeof(b));
                is_nil = (b.length == 0 && b.bytes == nullptr);
            } else if (type == WS_XML_BUFFER_TYPE) {
                WS_XML_BUFFER *buf = nullptr;
                memcpy(&buf, value, sizeof(buf));
                is_nil = (buf == nullptr);
            } else if (type == WS_XML_QNAME_TYPE) {
                WS_XML_QNAME qn = {};
                memcpy(&qn, value, sizeof(qn));
                is_nil = (qn.localName.length == 0 && qn.localName.bytes == nullptr &&
                          qn.ns.length == 0 && qn.ns.bytes == nullptr);
            }
            if (is_nil) {
                if (mapping == WS_ELEMENT_TYPE_MAPPING) return write_xsi_nil(writer, error);
                return S_OK;
            }
        }
    }
    return write_content_value(writer, type, typeDesc, dataPtr, innerSize, error, recDepth);
}

HRESULT xml_write_type_internal(WS_XML_WRITER *writer, WS_TYPE_MAPPING mapping, WS_TYPE type,
                                const void *typeDesc, WS_WRITE_OPTION writeOpt, const void *value,
                                ULONG valueSize, WS_ERROR *error) {
    return xml_write_type_internal_depth(writer, mapping, type, typeDesc, writeOpt, value, valueSize, error, 0);
}

HRESULT WINAPI WsReadType(WS_XML_READER *reader, WS_TYPE_MAPPING typeMapping, WS_TYPE type,
                          const void *typeDescription, WS_READ_OPTION readOption, WS_HEAP *heap,
                          void *value, ULONG valueSize, WS_ERROR *error) {
    return xml_read_type_internal(reader, typeMapping, type, typeDescription, readOption, heap, value, valueSize, error);
}

HRESULT WINAPI WsWriteType(WS_XML_WRITER *writer, WS_TYPE_MAPPING typeMapping, WS_TYPE type,
                           const void *typeDescription, WS_WRITE_OPTION writeOption,
                           const void *value, ULONG valueSize, WS_ERROR *error) {
    return xml_write_type_internal(writer, typeMapping, type, typeDescription, writeOption, value, valueSize, error);
}

static HRESULT read_element_internal(WS_XML_READER *reader, const WS_ELEMENT_DESCRIPTION *elementDescription,
                                     WS_READ_OPTION readOption, WS_HEAP *heap, void *value, ULONG valueSize,
                                     WS_ERROR *error, int recDepth) {
    if (tt_stack_ends(65536)) return WS_E_QUOTA_EXCEEDED;
    (void)recDepth;
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    WS_ELEMENT_DESCRIPTION ed{};
    if (!rref || !ws_take(elementDescription, &ed) || !value || !probe_write(value, valueSize))
        return E_INVALIDARG;

    BOOL found = FALSE;
    HRESULT hr = WsReadToStartElement(reader, ed.elementLocalName,
                                      ed.elementNs, &found, error);
    if (FAILED(hr)) return hr;
    if (!found) {
        if (readOption == WS_READ_OPTIONAL_POINTER) {
            if (valueSize != sizeof(void *)) return E_INVALIDARG;
            void *nullp = nullptr;
            if (!tt_poke_copy(value, &nullp, sizeof(void *))) return E_INVALIDARG;
            return S_OK;
        }
        return WS_E_INVALID_FORMAT;
    }
    return xml_read_type_internal_depth(reader, WS_ELEMENT_TYPE_MAPPING, ed.type,
                                        ed.typeDescription, readOption, heap, value, valueSize, error, recDepth);
}

HRESULT WINAPI WsReadElement(WS_XML_READER *reader, const WS_ELEMENT_DESCRIPTION *elementDescription,
                             WS_READ_OPTION readOption, WS_HEAP *heap, void *value, ULONG valueSize,
                             WS_ERROR *error) {
    return read_element_internal(reader, elementDescription, readOption, heap, value, valueSize, error, 0);
}

static HRESULT write_element_internal(WS_XML_WRITER *writer, const WS_ELEMENT_DESCRIPTION *elementDescription,
                                      WS_WRITE_OPTION writeOption, const void *value, ULONG valueSize,
                                      WS_ERROR *error, int recDepth) {
    if (tt_stack_ends(65536)) return WS_E_QUOTA_EXCEEDED;
    (void)recDepth;
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    WS_ELEMENT_DESCRIPTION ed{};
    if (!wref || !ws_take(elementDescription, &ed)) return E_INVALIDARG;
    bool isPtrOpt = (writeOption == WS_WRITE_REQUIRED_POINTER || writeOption == WS_WRITE_NILLABLE_POINTER);
    const void *inner = value;
    if (isPtrOpt) {
        if (!value || valueSize != sizeof(void *) || !probe_read(value, sizeof(void *))) return E_INVALIDARG;
        memcpy(&inner, value, sizeof(void *));
        if (!inner && writeOption == WS_WRITE_REQUIRED_POINTER) return E_INVALIDARG;
    }

    WS_XML_STRING emptyNs{ 0, nullptr, nullptr, 0 };
    const WS_XML_STRING *ns = ed.elementNs ? ed.elementNs : &emptyNs;
    HRESULT hr = WsWriteStartElement(writer, nullptr, ed.elementLocalName, ns, error);
    if (FAILED(hr)) return hr;
    if (isPtrOpt && !inner) {
        hr = write_xsi_nil(writer, error);
    } else if (ed.type != WS_VOID_TYPE) {
        hr = xml_write_type_internal_depth(writer, WS_ELEMENT_TYPE_MAPPING, ed.type,
                                           ed.typeDescription, writeOption, value, valueSize, error, recDepth);
    }
    if (SUCCEEDED(hr)) hr = WsWriteEndElement(writer, error);
    return hr;
}

HRESULT WINAPI WsWriteElement(WS_XML_WRITER *writer, const WS_ELEMENT_DESCRIPTION *elementDescription,
                              WS_WRITE_OPTION writeOption, const void *value, ULONG valueSize,
                              WS_ERROR *error) {
    return write_element_internal(writer, elementDescription, writeOption, value, valueSize, error, 0);
}

HRESULT WINAPI WsReadAttribute(WS_XML_READER *reader, const WS_ATTRIBUTE_DESCRIPTION *attributeDescription,
                               WS_READ_OPTION readOption, WS_HEAP *heap, void *value, ULONG valueSize,
                               WS_ERROR *error) {
    if (!reader) return E_INVALIDARG;
    ReaderRef rref(reader);
    WS_ATTRIBUTE_DESCRIPTION ad{};
    if (!rref || !ws_take(attributeDescription, &ad) || !value || !probe_write(value, valueSize))
        return E_INVALIDARG;
    WS_XML_STRING emptyNs{ 0, nullptr, nullptr, 0 };
    const WS_XML_STRING *ns = ad.attributeNs ? ad.attributeNs : &emptyNs;
    ULONG idx = 0;
    HRESULT hr = WsFindAttribute(reader, ad.attributeLocalName, ns, FALSE, &idx, error);
    if (hr == S_FALSE) {
        if (readOption == WS_READ_OPTIONAL_POINTER) {
            if (valueSize != sizeof(void *)) return E_INVALIDARG;
            void *nullp = nullptr;
            if (!tt_poke_copy(value, &nullp, sizeof(void *))) return E_INVALIDARG;
            return S_OK;
        }
        return WS_E_INVALID_FORMAT;
    }
    if (FAILED(hr)) return hr;
    hr = WsReadStartAttribute(reader, idx, error);
    if (SUCCEEDED(hr)) {
        hr = xml_read_type_internal(reader, WS_ATTRIBUTE_TYPE_MAPPING, ad.type,
                                    ad.typeDescription, readOption, heap, value, valueSize, error);
        WsReadEndAttribute(reader, nullptr);
    }
    return hr;
}

HRESULT WINAPI WsWriteAttribute(WS_XML_WRITER *writer, const WS_ATTRIBUTE_DESCRIPTION *attributeDescription,
                                WS_WRITE_OPTION writeOption, const void *value, ULONG valueSize,
                                WS_ERROR *error) {
    if (!writer) return E_INVALIDARG;
    WriterRef wref(writer);
    WS_ATTRIBUTE_DESCRIPTION ad{};
    if (!wref || !ws_take(attributeDescription, &ad) || !value || !probe_read(value, valueSize))
        return E_INVALIDARG;
    WS_XML_STRING emptyNs{ 0, nullptr, nullptr, 0 };
    const WS_XML_STRING *ns = ad.attributeNs ? ad.attributeNs : &emptyNs;
    HRESULT hr = WsWriteStartAttribute(writer, nullptr, ad.attributeLocalName, ns, FALSE, error);
    if (SUCCEEDED(hr)) {
        hr = xml_write_type_internal(writer, WS_ATTRIBUTE_TYPE_MAPPING, ad.type,
                                     ad.typeDescription, writeOption, value, valueSize, error);
    }
    if (SUCCEEDED(hr)) hr = WsWriteEndAttribute(writer, error);
    return hr;
}

HRESULT WINAPI WsReadEndpointAddressExtension(WS_XML_READER *reader, WS_ENDPOINT_ADDRESS *endpointAddress,
                                              WS_ENDPOINT_ADDRESS_EXTENSION_TYPE extensionType,
                                              WS_READ_OPTION readOption, WS_HEAP *heap, void *value,
                                              ULONG valueSize, WS_ERROR *error) {
    WS_ENDPOINT_ADDRESS epSnap{};
    ReaderRef rref(reader);
    if (!ws_take(endpointAddress, &epSnap) || (reader && !rref) || !ws_obj_valid(heap, MAGIC_HEAP) ||
        !value || !probe_write(value, valueSize))
        return E_INVALIDARG;
    if (extensionType != WS_ENDPOINT_ADDRESS_EXTENSION_METADATA_ADDRESS) return E_INVALIDARG;
    if (!epSnap.extensions) {
        if (readOption == WS_READ_OPTIONAL_POINTER || readOption == WS_READ_NILLABLE_POINTER) {
            if (valueSize != sizeof(void *)) return E_INVALIDARG;
            void *nullp = nullptr; memcpy(value, &nullp, sizeof(void *));
            return S_OK;
        }
        return WS_E_INVALID_FORMAT;
    }
    XmlBufRef bref(epSnap.extensions);
    if (!bref) return E_INVALIDARG;
    WS_XML_READER *localR = nullptr;
    tt::UnwindUndo r_u((void *)nullptr, [](void *p) { if (p) WsFreeReader((WS_XML_READER *)p); });
    WS_XML_READER *r = reader;
    if (!r) {
        HRESULT hr = WsCreateReader(nullptr, 0, &localR, error);
        if (FAILED(hr)) return hr;
        r_u.held(localR);
        r = localR;
    }
    HRESULT hr = WsSetInputToBuffer(r, epSnap.extensions, nullptr, 0, error);
    if (SUCCEEDED(hr)) {
        static const BYTE kMeta[] = "Metadata";
        WS_XML_STRING metaWs{ 8, (BYTE *)kMeta, nullptr, 0 };
        BOOL found = FALSE;
        hr = WsReadToStartElement(r, &metaWs, nullptr, &found, error);
        if (SUCCEEDED(hr) && found) {
            hr = WsReadStartElement(r, error);
            if (SUCCEEDED(hr)) {
                hr = xml_read_type_internal(r, WS_ELEMENT_TYPE_MAPPING, WS_ENDPOINT_ADDRESS_TYPE, nullptr,
                                            readOption, heap, value, valueSize, error);
            }
        } else if (SUCCEEDED(hr)) {
            if (readOption == WS_READ_OPTIONAL_POINTER) {
                if (valueSize != sizeof(void *)) hr = E_INVALIDARG;
                else { void *nullp = nullptr; memcpy(value, &nullp, sizeof(void *)); }
            } else hr = WS_E_INVALID_FORMAT;
        }
    }
    r_u.end();
    if (localR) WsFreeReader(localR);
    return hr;
}

} /* namespace ws */
