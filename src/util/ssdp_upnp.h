/*
 * Shared SSDP UDP multicast discovery (239.255.255.250:1900), strict HTTP/1.1 client,
 * UPnP XML description parser, and UPnP IGD SOAP port-mapping client.
 * Shared by hnetcfg.dll (src/hnetcfg.cpp) and upnp.dll (src/upnp.cpp).
 *
 * Non-blocking with strictly bounded timeouts: returns immediately with 0 hang when
 * running offline or inside bwrap --unshare-net, and supports loopback-only testing
 * via TITANIA_TEST_HOOKS=1 + TITANIA_TEST_SSDP_PORT.
 */
#pragma once
#include "titania.h"
#include "ascii.h"
#include "poll_eintr.h"
#include "try_alloc.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

struct tt_upnp_url {
    std::string host;
    uint16_t port = 80;
    std::string path;
};

struct tt_ssdp_hit {
    std::string location;
    std::string usn;
    std::string st;
    std::string server;
};

struct tt_upnp_service_desc {
    std::string service_type;
    std::string service_id;
    std::string control_url;
    std::string event_sub_url;
    std::string scpd_url;
};

struct tt_upnp_device_desc {
    std::string location;
    std::string udn;
    std::string device_type;
    std::string friendly_name;
    std::string manufacturer;
    std::string manufacturer_url;
    std::string model_name;
    std::string model_number;
    std::string model_desc;
    std::string model_url;
    std::string serial_number;
    std::string presentation_url;
    std::string upc;
    std::vector<tt_upnp_service_desc> services;
};

struct tt_upnp_igd {
    tt_upnp_url control_url;
    std::string service_type;
    std::string external_ip;
    bool valid = false;
};

struct tt_upnp_port_mapping {
    int32_t ext_port = 0;
    int32_t int_port = 0;
    std::string protocol;
    std::string int_client;
    std::string description;
    bool enabled = true;
};

static inline int64_t tt_upnp_mono_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

/* Reject control chars, CRLF, NUL, and oversized values to prevent HTTP/SSDP header injection. */
static inline bool tt_ssdp_is_safe_token(std::string_view s, size_t max_len = 512)
{
    if (s.empty() || s.size() > max_len) return false;
    for (unsigned char c : s) {
        if (c < 0x20u || c == 0x7Fu) return false;
    }
    return true;
}

static inline std::string_view tt_upnp_trim(std::string_view s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n'))
        s.remove_suffix(1);
    return s;
}

static inline std::string tt_upnp_xml_escape(std::string_view s)
{
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if (c == '&') out += "&amp;";
        else if (c == '<') out += "&lt;";
        else if (c == '>') out += "&gt;";
        else if (c == '"') out += "&quot;";
        else if (c == '\'') out += "&apos;";
        else if (c >= 0x20u || c == '\t') out.push_back((char)c);
    }
    return out;
}

static inline std::string tt_upnp_xml_unescape(std::string_view s)
{
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '&') {
            std::string_view rem = s.substr(i);
            if (rem.rfind("&amp;", 0) == 0)  { out.push_back('&');  i += 4; continue; }
            if (rem.rfind("&lt;", 0) == 0)   { out.push_back('<');  i += 3; continue; }
            if (rem.rfind("&gt;", 0) == 0)   { out.push_back('>');  i += 3; continue; }
            if (rem.rfind("&quot;", 0) == 0) { out.push_back('"');  i += 5; continue; }
            if (rem.rfind("&apos;", 0) == 0) { out.push_back('\''); i += 5; continue; }
        }
        out.push_back(s[i]);
    }
    return out;
}

static inline bool tt_upnp_is_xml_ncname(std::string_view s)
{
    if (s.empty() || s.size() > 128) return false;
    unsigned char c0 = (unsigned char)s[0];
    if (!((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z') || c0 == '_')) return false;
    for (size_t i = 1; i < s.size(); i++) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'))
            return false;
    }
    return true;
}

static inline bool tt_upnp_is_safe_service_type(std::string_view s)
{
    if (s.empty() || s.size() > 256) return false;
    for (unsigned char c : s) {
        if (c <= 0x20u || c >= 0x7Fu || c == '"' || c == '\'' || c == '<' || c == '>' || c == '#' || c == '&')
            return false;
    }
    return true;
}

/* Strict http://host[:port][/path] parser rejecting control chars, spaces, userinfo, and bad ports. */
static inline bool tt_upnp_parse_http_url(std::string_view url, tt_upnp_url &out)
{
    out = {};
    url = tt_upnp_trim(url);
    if (url.size() < 8) return false;
    for (unsigned char c : url) {
        if (c <= 0x20u || c >= 0x7Fu) return false;
    }
    if (!tt_ascii_ieq(url.substr(0, 7), "http://")) return false;
    std::string_view rest = url.substr(7);
    size_t frag = rest.find('#');
    if (frag != std::string_view::npos) rest = rest.substr(0, frag);
    size_t slash = rest.find('/');
    std::string_view auth = (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
    std::string_view path = (slash == std::string_view::npos) ? std::string_view("/") : rest.substr(slash);
    if (auth.empty() || auth.find('@') != std::string_view::npos) return false;
    if (auth.find('?') != std::string_view::npos || auth.find('#') != std::string_view::npos) return false;

    std::string_view host = auth;
    uint16_t port = 80;
    size_t colon = auth.rfind(':');
    if (colon != std::string_view::npos) {
        host = auth.substr(0, colon);
        std::string_view pstr = auth.substr(colon + 1);
        if (pstr.empty() || pstr.size() > 5) return false;
        unsigned pval = 0;
        for (char ch : pstr) {
            if (ch < '0' || ch > '9') return false;
            pval = pval * 10u + (unsigned)(ch - '0');
        }
        if (pval == 0 || pval > 65535u) return false;
        port = (uint16_t)pval;
    }
    if (host.empty() || host.size() > 253) return false;
    for (unsigned char c : host) {
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '-'))
            return false;
    }
    if (!tt::try_str_reserve(out.host, host.size()) || !tt::try_str_reserve(out.path, path.size()))
        return false;
    out.host.assign(host.data(), host.size());
    out.port = port;
    out.path.assign(path.data(), path.size());
    return true;
}

static inline bool tt_upnp_resolve_rel_url(const tt_upnp_url &base, std::string_view rel, tt_upnp_url &out)
{
    rel = tt_upnp_trim(rel);
    if (rel.empty()) return false;
    for (unsigned char c : rel) {
        if (c <= 0x20u || c >= 0x7Fu) return false;
    }
    if (rel.size() >= 7 && tt_ascii_ieq(rel.substr(0, 7), "http://"))
        return tt_upnp_parse_http_url(rel, out);
    /* Reject protocol-relative //host/... and any non-http scheme (https:, file:, etc.). */
    if (rel.size() >= 2 && rel[0] == '/' && rel[1] == '/') return false;
    size_t frag = rel.find('#');
    if (frag != std::string_view::npos) rel = rel.substr(0, frag);
    if (rel.empty()) return false;
    size_t first_sep = rel.find_first_of("/?");
    size_t colon = rel.find(':');
    if (colon != std::string_view::npos && (first_sep == std::string_view::npos || colon < first_sep))
        return false;
    std::string next_host, next_path;
    if (!tt::try_str_reserve(next_host, base.host.size())) return false;
    next_host = base.host;
    if (rel.front() == '/') {
        if (!tt::try_str_reserve(next_path, rel.size())) return false;
        next_path.assign(rel.data(), rel.size());
    } else {
        std::string_view bp = base.path;
        size_t q = bp.find('?');
        if (q != std::string_view::npos) bp = bp.substr(0, q);
        size_t sl = bp.rfind('/');
        std::string_view dir = (sl == std::string_view::npos) ? std::string_view("/") : bp.substr(0, sl + 1);
        size_t total = 0;
        if (!tt::checked_add(dir.size(), rel.size(), &total) || !tt::try_str_reserve(next_path, total))
            return false;
        next_path.assign(dir.data(), dir.size());
        next_path.append(rel.data(), rel.size());
    }
    out.host = std::move(next_host);
    out.port = base.port;
    out.path = std::move(next_path);
    return true;
}

static inline uint16_t tt_upnp_test_ssdp_port()
{
    const char *h = getenv("TITANIA_TEST_HOOKS");
    if (!h || h[0] != '1') return 0;
    const char *ev = getenv("TITANIA_TEST_SSDP_PORT");
    char v[32] = {};
    if (ev && *ev) {
        snprintf(v, sizeof v, "%s", ev);
    } else if (tt_thread_has_teb()) {
        typedef DWORD (WINAPI *gev_t)(const char *, char *, DWORD);
        gev_t gev = (gev_t)tt_builtin_lookup("kernel32", "GetEnvironmentVariableA");
        DWORD n = gev ? gev("TITANIA_TEST_SSDP_PORT", v, sizeof v) : 0;
        if (!n || n >= sizeof v) return 0;
    } else {
        return 0;
    }
    long p = strtol(v, nullptr, 10);
    return (p > 0 && p <= 65535) ? (uint16_t)p : 0;
}

static inline bool tt_ssdp_parse_response(std::string_view resp, tt_ssdp_hit &out)
{
    out = {};
    size_t eol = resp.find('\n');
    if (eol == std::string_view::npos) return false;
    std::string_view status_line = tt_upnp_trim(resp.substr(0, eol));
    if (status_line.size() < 12 || !tt_ascii_ieq(status_line.substr(0, 5), "HTTP/")) return false;
    size_t sp = status_line.find(' ');
    if (sp == std::string_view::npos) return false;
    std::string_view code = tt_upnp_trim(status_line.substr(sp + 1));
    if (code.size() < 3 || code.substr(0, 3) != "200") return false;

    size_t pos = eol + 1;
    while (pos < resp.size()) {
        size_t next = resp.find('\n', pos);
        std::string_view line = (next == std::string_view::npos) ? resp.substr(pos) : resp.substr(pos, next - pos);
        pos = (next == std::string_view::npos) ? resp.size() : next + 1;
        line = tt_upnp_trim(line);
        if (line.empty()) break;
        size_t col = line.find(':');
        if (col == std::string_view::npos || col == 0) continue;
        std::string_view k = tt_upnp_trim(line.substr(0, col));
        std::string_view v = tt_upnp_trim(line.substr(col + 1));
        if (!tt_ssdp_is_safe_token(v, SIZE_MAX)) continue;
        auto assign_sv = [](std::string &dst, std::string_view sv) {
            if (tt::try_str_reserve(dst, sv.size())) dst.assign(sv.data(), sv.size());
        };
        if (tt_ascii_ieq(k, "LOCATION")) assign_sv(out.location, v);
        else if (tt_ascii_ieq(k, "USN")) assign_sv(out.usn, v);
        else if (tt_ascii_ieq(k, "ST")) assign_sv(out.st, v);
        else if (tt_ascii_ieq(k, "SERVER")) assign_sv(out.server, v);
    }
    tt_upnp_url parsed;
    if (out.location.empty() || !tt_upnp_parse_http_url(out.location, parsed)) return false;
    return true;
}

static inline void tt_ssdp_msearch(const std::vector<std::string> &targets, int timeout_ms,
                                   bool stop_on_first, std::vector<tt_ssdp_hit> &hits)
{
    hits.clear();
    if (targets.empty()) return;
    for (const auto &st : targets) {
        if (!tt_ssdp_is_safe_token(st, 256)) return;
    }

    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
    if (fd < 0) return;

    uint16_t test_port = tt_upnp_test_ssdp_port();
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    if (test_port) {
        dst.sin_port = htons(test_port);
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    } else {
        dst.sin_port = htons(1900);
        inet_pton(AF_INET, "239.255.255.250", &dst.sin_addr);
        unsigned char ttl = 2, loop = 1;
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl);
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof loop);
    }

    bool any_sent = false;
    for (const auto &st : targets) {
        std::string req =
            "M-SEARCH * HTTP/1.1\r\n"
            "HOST: 239.255.255.250:1900\r\n"
            "MAN: \"ssdp:discover\"\r\n"
            "MX: 1\r\n"
            "ST: " + st + "\r\n\r\n";
        ssize_t n;
        do { n = sendto(fd, req.data(), req.size(), MSG_DONTWAIT, (const sockaddr *)&dst, sizeof dst); } while (n < 0 && errno == EINTR);
        if (n > 0) any_sent = true;
    }
    if (!any_sent) {
        close(fd);
        return;
    }

    int cap_ms = timeout_ms < 20 ? 20 : (timeout_ms > 1500 ? 1500 : timeout_ms);
    int64_t deadline = tt_upnp_mono_ms() + cap_ms;
    char buf[2048];
    while (hits.size() < 64) {
        int64_t rem = deadline - tt_upnp_mono_ms();
        if (rem <= 0) break;
        pollfd pfd{ fd, POLLIN, 0 };
        int pr = tt_poll_eintr(&pfd, 1, (int)rem);
        if (pr <= 0 || !(pfd.revents & POLLIN)) break;
        for (int iter = 0; iter < 16 && hits.size() < 64; iter++) {
            ssize_t n;
            do { n = recvfrom(fd, buf, sizeof buf, MSG_DONTWAIT, nullptr, nullptr); } while (n < 0 && errno == EINTR);
            if (n <= 0) break;
            tt_ssdp_hit hit;
            if (!tt_ssdp_parse_response(std::string_view(buf, (size_t)n), hit)) continue;
            bool dup = false;
            for (const auto &ex : hits) {
                if (ex.location == hit.location && ex.usn == hit.usn) { dup = true; break; }
            }
            if (!dup) hits.push_back(std::move(hit));
        }
        if (stop_on_first && !hits.empty()) {
            int64_t grace = tt_upnp_mono_ms() + 30;
            if (grace < deadline) deadline = grace;
        }
    }
    close(fd);
}

static inline bool tt_upnp_is_allowed_ipv4(uint32_t ip_host_order, bool test_mode)
{
    uint32_t a = (ip_host_order >> 24) & 0xFFu;
    uint32_t b = (ip_host_order >> 16) & 0xFFu;
    if (test_mode) return a == 127u; /* loopback-only under TITANIA_TEST_HOOKS=1 */
    /* Normal LAN UPnP: private RFC 1918 or link-local (excluding cloud metadata 169.254.169.254). */
    if (a == 10u) return true;
    if (a == 172u && b >= 16u && b <= 31u) return true;
    if (a == 192u && b == 168u) return true;
    if (a == 169u && b == 254u && ip_host_order != 0xA9FEA9FEu) return true;
    return false;
}

static inline bool tt_upnp_http_exchange(const tt_upnp_url &url, const char *method,
                                         const std::string &extra_headers, const std::string &req_body,
                                         int timeout_ms, int &http_status, std::string &resp_body)
{
    http_status = 0;
    std::string().swap(resp_body);
    if (!tt_ssdp_is_safe_token(url.host, 253) || !tt_ssdp_is_safe_token(url.path, SIZE_MAX)) return false;

    /* Numeric IPv4 literals only: never block in getaddrinfo() and block SSRF to non-LAN/metadata targets. */
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(url.port);
    if (inet_pton(AF_INET, url.host.c_str(), &sa.sin_addr) != 1) return false;
    if (!tt_upnp_is_allowed_ipv4(ntohl(sa.sin_addr.s_addr), tt_upnp_test_ssdp_port() != 0))
        return false;

    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
    if (fd < 0) return false;

    int cap_ms = timeout_ms < 50 ? 50 : (timeout_ms > 2000 ? 2000 : timeout_ms);
    int64_t deadline = tt_upnp_mono_ms() + cap_ms;

    int cr = connect(fd, (const sockaddr *)&sa, sizeof sa);
    if (cr < 0) {
        if (errno != EINPROGRESS && errno != EINTR) { close(fd); return false; }
        int64_t rem = deadline - tt_upnp_mono_ms();
        if (rem <= 0) { close(fd); return false; }
        pollfd pfd{ fd, POLLOUT, 0 };
        if (tt_poll_eintr(&pfd, 1, (int)rem) <= 0) { close(fd); return false; }
        int soerr = 0; socklen_t slen = sizeof soerr;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) < 0 || soerr != 0) {
            close(fd);
            return false;
        }
    }

    std::string cl_hdr;
    if (!req_body.empty() || strcmp(method, "POST") == 0)
        cl_hdr = "Content-Length: " + std::to_string(req_body.size()) + "\r\n";
    std::string port_s = std::to_string(url.port);
    size_t req_len = 0;
    if (!tt::checked_add(strlen(method), url.path.size(), &req_len) ||
        !tt::checked_add(req_len, url.host.size(), &req_len) ||
        !tt::checked_add(req_len, port_s.size(), &req_len) ||
        !tt::checked_add(req_len, extra_headers.size(), &req_len) ||
        !tt::checked_add(req_len, cl_hdr.size(), &req_len) ||
        !tt::checked_add(req_len, req_body.size(), &req_len) ||
        !tt::checked_add(req_len, (size_t)64u, &req_len)) {
        close(fd);
        return false;
    }
    std::string req;
    if (!tt::try_str_reserve(req, req_len)) { close(fd); return false; }
    req.append(method);
    req.append(" ");
    req.append(url.path);
    req.append(" HTTP/1.1\r\nHost: ");
    req.append(url.host);
    req.append(":");
    req.append(port_s);
    req.append("\r\nConnection: close\r\n");
    req.append(extra_headers);
    req.append(cl_hdr);
    req.append("\r\n");
    req.append(req_body);

    size_t sent = 0;
    while (sent < req.size()) {
        ssize_t n = send(fd, req.data() + sent, req.size() - sent, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n > 0) { sent += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            int64_t rem = deadline - tt_upnp_mono_ms();
            if (rem <= 0) { close(fd); return false; }
            pollfd pfd{ fd, POLLOUT, 0 };
            if (tt_poll_eintr(&pfd, 1, (int)rem) <= 0) { close(fd); return false; }
            continue;
        }
        close(fd);
        return false;
    }

    tt::TryBuf raw;
    char buf[2048];
    for (;;) {
        int64_t rem = deadline - tt_upnp_mono_ms();
        if (rem <= 0) break;
        pollfd pfd{ fd, POLLIN, 0 };
        int pr = tt_poll_eintr(&pfd, 1, (int)rem);
        if (pr <= 0) break;
        ssize_t n = recv(fd, buf, sizeof buf, MSG_DONTWAIT);
        if (n > 0) {
            if (!raw.append(buf, (size_t)n)) { close(fd); return false; }
            continue;
        }
        if (n == 0) break;
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
        break;
    }
    close(fd);

    std::string_view raw_sv(raw.data() ? raw.data() : "", raw.size());
    size_t hdr_end = raw_sv.find("\r\n\r\n");
    size_t sep_len = 4;
    if (hdr_end == std::string_view::npos) {
        hdr_end = raw_sv.find("\n\n");
        sep_len = 2;
    }
    if (hdr_end == std::string_view::npos) return false;

    std::string_view hdrs = raw_sv.substr(0, hdr_end);
    size_t fl_end = hdrs.find('\n');
    std::string_view fl = (fl_end == std::string_view::npos) ? hdrs : hdrs.substr(0, fl_end);
    size_t sp = fl.find(' ');
    if (sp == std::string_view::npos) return false;
    http_status = atoi(std::string(tt_upnp_trim(fl.substr(sp + 1))).c_str());
    if (http_status < 100 || http_status > 599) return false;

    std::string_view body = raw_sv.substr(hdr_end + sep_len);
    bool chunked = false;
    for (size_t p = (fl_end == std::string_view::npos) ? hdrs.size() : fl_end + 1; p < hdrs.size(); ) {
        size_t nl = hdrs.find('\n', p);
        std::string_view ln = (nl == std::string_view::npos) ? hdrs.substr(p) : hdrs.substr(p, nl - p);
        p = (nl == std::string_view::npos) ? hdrs.size() : nl + 1;
        size_t col = ln.find(':');
        if (col != std::string_view::npos && tt_ascii_ieq(tt_upnp_trim(ln.substr(0, col)), "Transfer-Encoding")) {
            if (tt_ascii_lower_str(std::string(ln.substr(col + 1))).find("chunked") != std::string::npos)
                chunked = true;
        }
    }
    auto assign_resp = [&](const char *src, size_t n) -> bool {
        if (!n) return true;
        std::string().swap(resp_body);
        size_t need = 0;
        if (n > resp_body.max_size() || !tt::checked_add(n, (size_t)1, &need) || !tt::try_alloc_probe(need))
            return false;
        resp_body.assign(src, n);
        return true;
    };
    if (chunked) {
        tt::TryBuf dec;
        size_t off = 0;
        while (off < body.size()) {
            size_t nl = body.find('\n', off);
            if (nl == std::string_view::npos) break;
            std::string_view sz_s = tt_upnp_trim(body.substr(off, nl - off));
            size_t semi = sz_s.find(';');
            if (semi != std::string_view::npos) sz_s = sz_s.substr(0, semi);
            unsigned long csz = strtoul(std::string(sz_s).c_str(), nullptr, 16);
            off = nl + 1;
            if (csz == 0) break;
            if (csz > body.size() - off) csz = body.size() - off;
            if (!dec.append(body.data() + off, csz)) return false;
            off += csz;
            if (off < body.size() && body[off] == '\r') off++;
            if (off < body.size() && body[off] == '\n') off++;
        }
        raw = tt::TryBuf{};
        if (!assign_resp(dec.data(), dec.size())) return false;
    } else if (!body.empty()) {
        if (!assign_resp(body.data(), body.size())) return false;
    }
    return true;
}

/* Case-insensitive, namespace-prefix-tolerant XML element extractor (for UPnP description & SOAP). */
static inline bool tt_upnp_xml_find_tag(std::string_view xml, std::string_view local_tag,
                                        size_t start_pos, std::string &content_out, size_t *next_pos_out = nullptr,
                                        bool unescape = true)
{
    size_t pos = start_pos;
    while (pos < xml.size()) {
        size_t lt = xml.find('<', pos);
        if (lt == std::string_view::npos) return false;
        size_t gt = xml.find('>', lt + 1);
        if (gt == std::string_view::npos) return false;
        pos = gt + 1;
        if (lt + 1 >= gt || xml[lt + 1] == '/' || xml[lt + 1] == '!' || xml[lt + 1] == '?') continue;
        bool self_close = (xml[gt - 1] == '/');
        std::string_view open_inner = xml.substr(lt + 1, gt - lt - 1 - (self_close ? 1 : 0));
        size_t name_end = 0;
        while (name_end < open_inner.size() && open_inner[name_end] != ' ' && open_inner[name_end] != '\t' &&
               open_inner[name_end] != '\r' && open_inner[name_end] != '\n')
            name_end++;
        std::string_view tag_name = open_inner.substr(0, name_end);
        size_t colon = tag_name.rfind(':');
        if (colon != std::string_view::npos) tag_name = tag_name.substr(colon + 1);
        if (!tt_ascii_ieq(tag_name, local_tag)) continue;
        if (self_close) {
            content_out.clear();
            if (next_pos_out) *next_pos_out = gt + 1;
            return true;
        }
        /* Find matching closing tag </[ns:]local_tag> */
        size_t scan = gt + 1;
        while (scan < xml.size()) {
            size_t clt = xml.find("</", scan);
            if (clt == std::string_view::npos) return false;
            size_t cgt = xml.find('>', clt + 2);
            if (cgt == std::string_view::npos) return false;
            std::string_view cname = tt_upnp_trim(xml.substr(clt + 2, cgt - clt - 2));
            size_t ccol = cname.rfind(':');
            if (ccol != std::string_view::npos) cname = cname.substr(ccol + 1);
            if (tt_ascii_ieq(cname, local_tag)) {
                std::string_view inner = tt_upnp_trim(xml.substr(gt + 1, clt - (gt + 1)));
                content_out = unescape ? tt_upnp_xml_unescape(inner) : std::string(inner);
                if (next_pos_out) *next_pos_out = cgt + 1;
                return true;
            }
            scan = cgt + 1;
        }
        return false;
    }
    return false;
}

static inline bool tt_upnp_fetch_device_desc(const std::string &location, tt_upnp_device_desc &out)
{
    out = {};
    tt_upnp_url loc_url;
    if (!tt_upnp_parse_http_url(location, loc_url)) return false;
    int status = 0;
    std::string xml;
    if (!tt_upnp_http_exchange(loc_url, "GET", "", "", 500, status, xml) || status < 200 || status >= 300)
        return false;

    out.location = location;
    tt_upnp_url base_url = loc_url;
    std::string url_base;
    if (tt_upnp_xml_find_tag(xml, "URLBase", 0, url_base) && !url_base.empty()) {
        tt_upnp_url parsed_base;
        if (tt_upnp_parse_http_url(url_base, parsed_base)) base_url = parsed_base;
    }

    tt_upnp_xml_find_tag(xml, "UDN", 0, out.udn);
    tt_upnp_xml_find_tag(xml, "deviceType", 0, out.device_type);
    tt_upnp_xml_find_tag(xml, "friendlyName", 0, out.friendly_name);
    tt_upnp_xml_find_tag(xml, "manufacturer", 0, out.manufacturer);
    tt_upnp_xml_find_tag(xml, "manufacturerURL", 0, out.manufacturer_url);
    tt_upnp_xml_find_tag(xml, "modelName", 0, out.model_name);
    tt_upnp_xml_find_tag(xml, "modelNumber", 0, out.model_number);
    tt_upnp_xml_find_tag(xml, "modelDescription", 0, out.model_desc);
    tt_upnp_xml_find_tag(xml, "modelURL", 0, out.model_url);
    tt_upnp_xml_find_tag(xml, "serialNumber", 0, out.serial_number);
    tt_upnp_xml_find_tag(xml, "presentationURL", 0, out.presentation_url);
    tt_upnp_xml_find_tag(xml, "UPC", 0, out.upc);

    size_t pos = 0;
    std::string svc_blk;
    while (out.services.size() < 64 && tt_upnp_xml_find_tag(xml, "service", pos, svc_blk, &pos, false)) {
        tt_upnp_service_desc s;
        tt_upnp_xml_find_tag(svc_blk, "serviceType", 0, s.service_type);
        tt_upnp_xml_find_tag(svc_blk, "serviceId", 0, s.service_id);
        std::string raw_ctrl;
        if (tt_upnp_xml_find_tag(svc_blk, "controlURL", 0, raw_ctrl)) {
            tt_upnp_url resolved;
            if (tt_upnp_resolve_rel_url(base_url, raw_ctrl, resolved)) {
                s.control_url = "http://" + resolved.host + ":" + std::to_string(resolved.port) + resolved.path;
            }
        }
        tt_upnp_xml_find_tag(svc_blk, "eventSubURL", 0, s.event_sub_url);
        tt_upnp_xml_find_tag(svc_blk, "SCPDURL", 0, s.scpd_url);
        if (!s.service_type.empty() || !s.service_id.empty())
            out.services.push_back(std::move(s));
    }
    return !out.udn.empty() || !out.device_type.empty() || !out.services.empty();
}

static inline bool tt_upnp_soap_action(const tt_upnp_url &ctrl_url, const std::string &service_type,
                                       const std::string &action, const std::string &args_xml,
                                       int &http_status, std::string &resp_xml)
{
    if (!tt_upnp_is_safe_service_type(service_type) || !tt_upnp_is_xml_ncname(action)) return false;
    std::string body =
        "<?xml version=\"1.0\"?>\r\n"
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
        "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
        "<s:Body><u:" + action + " xmlns:u=\"" + tt_upnp_xml_escape(service_type) + "\">" +
        args_xml +
        "</u:" + action + "></s:Body></s:Envelope>";
    std::string hdrs =
        "Content-Type: text/xml; charset=\"utf-8\"\r\n"
        "SOAPACTION: \"" + service_type + "#" + action + "\"\r\n";
    return tt_upnp_http_exchange(ctrl_url, "POST", hdrs, body, 600, http_status, resp_xml);
}

static inline bool tt_upnp_igd_get_external_ip(const tt_upnp_igd &igd, std::string &ext_ip_out)
{
    ext_ip_out.clear();
    if (!igd.valid) return false;
    int status = 0;
    std::string resp;
    if (!tt_upnp_soap_action(igd.control_url, igd.service_type, "GetExternalIPAddress", "", status, resp))
        return false;
    if (status < 200 || status >= 300) return false;
    return tt_upnp_xml_find_tag(resp, "NewExternalIPAddress", 0, ext_ip_out);
}

static inline bool tt_upnp_igd_add_port_mapping(const tt_upnp_igd &igd, int32_t ext_port,
                                                const std::string &proto, int32_t int_port,
                                                const std::string &int_client, bool enabled,
                                                const std::string &desc)
{
    if (!igd.valid) return false;
    std::string args =
        "<NewRemoteHost></NewRemoteHost>"
        "<NewExternalPort>" + std::to_string(ext_port) + "</NewExternalPort>"
        "<NewProtocol>" + tt_upnp_xml_escape(proto) + "</NewProtocol>"
        "<NewInternalPort>" + std::to_string(int_port) + "</NewInternalPort>"
        "<NewInternalClient>" + tt_upnp_xml_escape(int_client) + "</NewInternalClient>"
        "<NewEnabled>" + std::string(enabled ? "1" : "0") + "</NewEnabled>"
        "<NewPortMappingDescription>" + tt_upnp_xml_escape(desc) + "</NewPortMappingDescription>"
        "<NewLeaseDuration>0</NewLeaseDuration>";
    int status = 0;
    std::string resp;
    return tt_upnp_soap_action(igd.control_url, igd.service_type, "AddPortMapping", args, status, resp) &&
           status >= 200 && status < 300;
}

static inline bool tt_upnp_igd_delete_port_mapping(const tt_upnp_igd &igd, int32_t ext_port,
                                                   const std::string &proto)
{
    if (!igd.valid) return false;
    std::string args =
        "<NewRemoteHost></NewRemoteHost>"
        "<NewExternalPort>" + std::to_string(ext_port) + "</NewExternalPort>"
        "<NewProtocol>" + tt_upnp_xml_escape(proto) + "</NewProtocol>";
    int status = 0;
    std::string resp;
    return tt_upnp_soap_action(igd.control_url, igd.service_type, "DeletePortMapping", args, status, resp) &&
           status >= 200 && status < 300;
}

static inline bool tt_upnp_igd_get_specific_port_mapping(const tt_upnp_igd &igd, int32_t ext_port,
                                                         const std::string &proto, tt_upnp_port_mapping &out)
{
    out = {};
    if (!igd.valid) return false;
    std::string args =
        "<NewRemoteHost></NewRemoteHost>"
        "<NewExternalPort>" + std::to_string(ext_port) + "</NewExternalPort>"
        "<NewProtocol>" + tt_upnp_xml_escape(proto) + "</NewProtocol>";
    int status = 0;
    std::string resp;
    if (!tt_upnp_soap_action(igd.control_url, igd.service_type, "GetSpecificPortMappingEntry", args, status, resp) ||
        status < 200 || status >= 300)
        return false;
    std::string ip_s, cl_s, en_s, desc_s;
    if (!tt_upnp_xml_find_tag(resp, "NewInternalPort", 0, ip_s) ||
        !tt_upnp_xml_find_tag(resp, "NewInternalClient", 0, cl_s))
        return false;
    tt_upnp_xml_find_tag(resp, "NewEnabled", 0, en_s);
    tt_upnp_xml_find_tag(resp, "NewPortMappingDescription", 0, desc_s);
    out.ext_port = ext_port;
    out.protocol = proto;
    out.int_port = atoi(ip_s.c_str());
    out.int_client = cl_s;
    out.enabled = (en_s.empty() || en_s == "1" || tt_ascii_ieq(en_s, "true"));
    out.description = desc_s;
    return true;
}

static inline bool tt_upnp_igd_get_generic_port_mapping(const tt_upnp_igd &igd, uint32_t idx,
                                                        tt_upnp_port_mapping &out)
{
    out = {};
    if (!igd.valid) return false;
    std::string args = "<NewPortMappingIndex>" + std::to_string(idx) + "</NewPortMappingIndex>";
    int status = 0;
    std::string resp;
    if (!tt_upnp_soap_action(igd.control_url, igd.service_type, "GetGenericPortMappingEntry", args, status, resp) ||
        status < 200 || status >= 300)
        return false;
    std::string ep_s, pr_s, ip_s, cl_s, en_s, desc_s;
    if (!tt_upnp_xml_find_tag(resp, "NewExternalPort", 0, ep_s) ||
        !tt_upnp_xml_find_tag(resp, "NewProtocol", 0, pr_s) ||
        !tt_upnp_xml_find_tag(resp, "NewInternalPort", 0, ip_s) ||
        !tt_upnp_xml_find_tag(resp, "NewInternalClient", 0, cl_s))
        return false;
    tt_upnp_xml_find_tag(resp, "NewEnabled", 0, en_s);
    tt_upnp_xml_find_tag(resp, "NewPortMappingDescription", 0, desc_s);
    out.ext_port = atoi(ep_s.c_str());
    out.protocol = pr_s;
    out.int_port = atoi(ip_s.c_str());
    out.int_client = cl_s;
    out.enabled = (en_s.empty() || en_s == "1" || tt_ascii_ieq(en_s, "true"));
    out.description = desc_s;
    return true;
}

static inline bool tt_upnp_igd_discover(tt_upnp_igd &out)
{
    out = {};
    std::vector<std::string> targets = {
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    };
    std::vector<tt_ssdp_hit> hits;
    tt_ssdp_msearch(targets, 250, true, hits);
    for (const auto &hit : hits) {
        tt_upnp_device_desc desc;
        if (!tt_upnp_fetch_device_desc(hit.location, desc)) continue;
        for (const auto &svc : desc.services) {
            bool is_wan =
                tt_ascii_ieq(svc.service_type, "urn:schemas-upnp-org:service:WANIPConnection:1") ||
                tt_ascii_ieq(svc.service_type, "urn:schemas-upnp-org:service:WANIPConnection:2") ||
                tt_ascii_ieq(svc.service_type, "urn:schemas-upnp-org:service:WANPPPConnection:1");
            if (!is_wan || svc.control_url.empty()) continue;
            if (!tt_upnp_parse_http_url(svc.control_url, out.control_url)) continue;
            out.service_type = svc.service_type;
            out.valid = true;
            tt_upnp_igd_get_external_ip(out, out.external_ip);
            return true;
        }
    }
    return false;
}
