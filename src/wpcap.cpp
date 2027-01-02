/*
 * WPCAP (src/wpcap.cpp):
 * WinPcap / Npcap compatible packet capture library (all 60 Wine-implemented
 * exports + pcap_open_dead / pcap_open_offline / pcap_offline_filter).
 *
 * Uses optional dlopen("libpcap.so.1" / "libpcap.so.0.8") backend with
 * SysV<->Win32 CDECL callback trampolines and Win32 32-bit timeval translation,
 * PLUS a complete self-contained offline/dead capture backend:
 *   - Real Linux network interface enumeration via getifaddrs()
 *   - Real standard libpcap .pcap file reader & writer (pcap_dump_open/pcap_dump/pcap_open_offline)
 *   - Real BPF bytecode VM + expression compiler (ip/ip6/arp/tcp/udp/icmp/port/host/ether proto/not/and/or)
 */
#include "titania.h"
#include "util/ascii.h"
#include "util/code_ptr.h"
#include "util/file_save.h"
#include "util/file_url.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_scratch.h"
#include "util/plain_lock.h"
#include "util/readlink_str.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <arpa/inet.h>
#include <atomic>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <algorithm>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace tt_wpcap {

static constexpr size_t PCAP_ERRBUF_SZ = 256;

/* Win32 / Winsock address families */
static constexpr uint16_t WIN_AF_INET  = 2;
static constexpr uint16_t WIN_AF_INET6 = 23;

/* Datalink types */
static constexpr int DLT_NULL       = 0;
static constexpr int DLT_EN10MB     = 1;
static constexpr int DLT_IEEE802    = 6;
static constexpr int DLT_PPP        = 9;
static constexpr int DLT_FDDI       = 10;
static constexpr int DLT_RAW        = 12;
static constexpr int DLT_IEEE802_11 = 105;
static constexpr int DLT_LOOP       = 108;
static constexpr int DLT_LINUX_SLL  = 113;

/* Timestamp types & precision */
static constexpr int PCAP_TSTAMP_HOST           = 0;
static constexpr int PCAP_TSTAMP_HOST_LOWPREC   = 1;
static constexpr int PCAP_TSTAMP_HOST_HIPREC    = 2;
static constexpr int PCAP_TSTAMP_ADAPTER        = 3;
static constexpr int PCAP_TSTAMP_ADAPTER_UNSYNC = 4;
static constexpr int PCAP_TSTAMP_PRECISION_MICRO = 0;
static constexpr int PCAP_TSTAMP_PRECISION_NANO  = 1;

/* Interface flags */
static constexpr uint32_t PCAP_IF_LOOPBACK = 0x00000001u;
static constexpr uint32_t PCAP_IF_UP       = 0x00000002u;
static constexpr uint32_t PCAP_IF_RUNNING  = 0x00000004u;

/* Status / error codes */
static constexpr int PCAP_ERROR                = -1;
static constexpr int PCAP_ERROR_BREAK          = -2;
static constexpr int PCAP_ERROR_NOT_ACTIVATED  = -3;
static constexpr int PCAP_ERROR_ACTIVATED      = -4;
static constexpr int PCAP_ERROR_NO_SUCH_DEVICE = -5;
static constexpr int PCAP_ERROR_RFMON_NOTSUP   = -6;
static constexpr int PCAP_ERROR_NOT_RFMON      = -7;
static constexpr int PCAP_ERROR_PERM_DENIED    = -8;
static constexpr int PCAP_ERROR_IFACE_NOT_UP   = -9;
static constexpr int PCAP_ERROR_CANTSET_TSTAMP_TYPE = -10;
static constexpr int PCAP_ERROR_PROMISC_PERM_DENIED = -11;
static constexpr int PCAP_ERROR_TSTAMP_PRECISION_NOTSUP = -12;
static constexpr int PCAP_WARNING              = 1;
static constexpr int PCAP_WARNING_PROMISC_NOTSUP = 2;
static constexpr int PCAP_WARNING_TSTAMP_TYPE_NOTSUP = 3;

/* Windows ABI structures */
struct win_timeval {
    int32_t tv_sec;
    int32_t tv_usec;
};

struct win_pcap_pkthdr {
    win_timeval ts;
    uint32_t caplen;
    uint32_t len;
};

struct win_pcap_stat {
    uint32_t ps_recv;
    uint32_t ps_drop;
    uint32_t ps_ifdrop;
    uint32_t ps_capt;
    uint32_t ps_sent;
    uint32_t ps_netdrop;
};

struct win_bpf_insn {
    uint16_t code;
    uint8_t jt;
    uint8_t jf;
    uint32_t k;
};

struct win_bpf_program {
    uint32_t bf_len;
    win_bpf_insn *bf_insns;
};

struct win_sockaddr_storage {
    uint16_t sa_family;
    uint8_t data[26]; /* covers sockaddr_in (16) and sockaddr_in6 (28) */
};

struct win_pcap_addr {
    win_pcap_addr *next;
    void *addr;
    void *netmask;
    void *broadaddr;
    void *dstaddr;
};

struct win_pcap_if {
    win_pcap_if *next;
    char *name;
    char *description;
    win_pcap_addr *addresses;
    uint32_t flags;
};

struct win_pcap_samp {
    int method;
    int value;
};

struct win_pcap_send_queue {
    uint32_t maxlen;
    uint32_t len;
    char *buffer;
};

struct win_pcap_etherent {
    uint8_t addr[6];
    char name[122];
};

struct win_eproto {
    const char *s;
    uint16_t p;
};

typedef void (CDECL *win_pcap_handler)(uint8_t *user, const win_pcap_pkthdr *h, const uint8_t *bytes);

/* Host libpcap ABI structs (Linux x86_64 uses 64-bit timeval, i386 uses 32-bit timeval) */
struct host_pcap_pkthdr {
    struct timeval ts;
    uint32_t caplen;
    uint32_t len;
};

struct host_pcap_stat {
    uint32_t ps_recv;
    uint32_t ps_drop;
    uint32_t ps_ifdrop;
};

typedef void (*host_pcap_handler)(uint8_t *user, const host_pcap_pkthdr *h, const uint8_t *bytes);

/* Optional host libpcap dynamic loader */
struct HostPcapApi {
    void *so = nullptr;
    bool loaded = false;
    void *(*create)(const char *, char *) = nullptr;
    void *(*open_live)(const char *, int, int, int, char *) = nullptr;
    int (*activate)(void *) = nullptr;
    void (*close_fn)(void *) = nullptr;
    void (*breakloop)(void *) = nullptr;
    int (*can_set_rfmon)(void *) = nullptr;
    int (*datalink)(void *) = nullptr;
    int (*set_datalink)(void *, int) = nullptr;
    int (*list_datalinks)(void *, int **) = nullptr;
    void (*free_datalinks)(int *) = nullptr;
    int (*list_tstamp_types)(void *, int **) = nullptr;
    void (*free_tstamp_types)(int *) = nullptr;
    int (*set_snaplen)(void *, int) = nullptr;
    int (*set_promisc)(void *, int) = nullptr;
    int (*set_rfmon)(void *, int) = nullptr;
    int (*set_timeout)(void *, int) = nullptr;
    int (*set_buffer_size)(void *, int) = nullptr;
    int (*set_immediate_mode)(void *, int) = nullptr;
    int (*set_tstamp_type)(void *, int) = nullptr;
    int (*set_tstamp_precision)(void *, int) = nullptr;
    int (*get_tstamp_precision)(void *) = nullptr;
    int (*snapshot)(void *) = nullptr;
    int (*getnonblock)(void *, char *) = nullptr;
    int (*setnonblock)(void *, int, char *) = nullptr;
    int (*compile)(void *, win_bpf_program *, const char *, int, uint32_t) = nullptr;
    int (*setfilter)(void *, win_bpf_program *) = nullptr;
    void (*freecode)(win_bpf_program *) = nullptr;
    int (*next_ex)(void *, host_pcap_pkthdr **, const uint8_t **) = nullptr;
    int (*dispatch)(void *, int, host_pcap_handler, uint8_t *) = nullptr;
    int (*loop)(void *, int, host_pcap_handler, uint8_t *) = nullptr;
    int (*sendpacket)(void *, const uint8_t *, int) = nullptr;
    int (*stats)(void *, host_pcap_stat *) = nullptr;
    int (*setdirection)(void *, int) = nullptr;
    int (*fileno_fn)(void *) = nullptr;
    char *(*geterr)(void *) = nullptr;
    const char *(*lib_version)(void) = nullptr;
};

static pthread_once_t g_host_once = PTHREAD_ONCE_INIT;
static HostPcapApi g_host;

static void init_host_pcap(void)
{
    g_host.so = dlopen("libpcap.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (!g_host.so) g_host.so = dlopen("libpcap.so.0.8", RTLD_LAZY | RTLD_LOCAL);
    if (!g_host.so) g_host.so = dlopen("libpcap.so", RTLD_LAZY | RTLD_LOCAL);
    if (!g_host.so) return;
#define LOAD(f, s) g_host.f = (decltype(g_host.f))dlsym(g_host.so, s)
    LOAD(create, "pcap_create");
    LOAD(open_live, "pcap_open_live");
    LOAD(activate, "pcap_activate");
    LOAD(close_fn, "pcap_close");
    LOAD(breakloop, "pcap_breakloop");
    LOAD(can_set_rfmon, "pcap_can_set_rfmon");
    LOAD(datalink, "pcap_datalink");
    LOAD(set_datalink, "pcap_set_datalink");
    LOAD(list_datalinks, "pcap_list_datalinks");
    LOAD(free_datalinks, "pcap_free_datalinks");
    LOAD(list_tstamp_types, "pcap_list_tstamp_types");
    LOAD(free_tstamp_types, "pcap_free_tstamp_types");
    LOAD(set_snaplen, "pcap_set_snaplen");
    LOAD(set_promisc, "pcap_set_promisc");
    LOAD(set_rfmon, "pcap_set_rfmon");
    LOAD(set_timeout, "pcap_set_timeout");
    LOAD(set_buffer_size, "pcap_set_buffer_size");
    LOAD(set_immediate_mode, "pcap_set_immediate_mode");
    LOAD(set_tstamp_type, "pcap_set_tstamp_type");
    LOAD(set_tstamp_precision, "pcap_set_tstamp_precision");
    LOAD(get_tstamp_precision, "pcap_get_tstamp_precision");
    LOAD(snapshot, "pcap_snapshot");
    LOAD(getnonblock, "pcap_getnonblock");
    LOAD(setnonblock, "pcap_setnonblock");
    LOAD(compile, "pcap_compile");
    LOAD(setfilter, "pcap_setfilter");
    LOAD(freecode, "pcap_freecode");
    LOAD(next_ex, "pcap_next_ex");
    LOAD(dispatch, "pcap_dispatch");
    LOAD(loop, "pcap_loop");
    LOAD(sendpacket, "pcap_sendpacket");
    LOAD(stats, "pcap_stats");
    LOAD(setdirection, "pcap_setdirection");
    LOAD(fileno_fn, "pcap_fileno");
    LOAD(geterr, "pcap_geterr");
    LOAD(lib_version, "pcap_lib_version");
#undef LOAD
    g_host.loaded = (g_host.create != nullptr && g_host.close_fn != nullptr);
}

static HostPcapApi &host_pcap(void)
{
    pthread_once(&g_host_once, init_host_pcap);
    return g_host;
}

/* ---- Standard cBPF virtual machine (classic BSD Packet Filter) ---- */
static constexpr uint16_t BPF_LD   = 0x00;
static constexpr uint16_t BPF_LDX  = 0x01;
static constexpr uint16_t BPF_ST   = 0x02;
static constexpr uint16_t BPF_STX  = 0x03;
static constexpr uint16_t BPF_ALU  = 0x04;
static constexpr uint16_t BPF_JMP  = 0x05;
static constexpr uint16_t BPF_RET  = 0x06;
static constexpr uint16_t BPF_MISC = 0x07;

static constexpr uint16_t BPF_W    = 0x00;
static constexpr uint16_t BPF_H    = 0x08;
static constexpr uint16_t BPF_B    = 0x10;
static constexpr uint16_t BPF_IMM  = 0x00;
static constexpr uint16_t BPF_ABS  = 0x20;
static constexpr uint16_t BPF_IND  = 0x40;
static constexpr uint16_t BPF_MEM  = 0x60;
static constexpr uint16_t BPF_LEN  = 0x80;
static constexpr uint16_t BPF_MSH  = 0xa0;

static constexpr uint16_t BPF_ADD  = 0x00;
static constexpr uint16_t BPF_SUB  = 0x10;
static constexpr uint16_t BPF_MUL  = 0x20;
static constexpr uint16_t BPF_DIV  = 0x30;
static constexpr uint16_t BPF_OR   = 0x40;
static constexpr uint16_t BPF_AND  = 0x50;
static constexpr uint16_t BPF_LSH  = 0x60;
static constexpr uint16_t BPF_RSH  = 0x70;
static constexpr uint16_t BPF_NEG  = 0x80;

static constexpr uint16_t BPF_JA   = 0x00;
static constexpr uint16_t BPF_JEQ  = 0x10;
static constexpr uint16_t BPF_JGT  = 0x20;
static constexpr uint16_t BPF_JGE  = 0x30;
static constexpr uint16_t BPF_JSET = 0x40;
static constexpr uint16_t BPF_K    = 0x00;
static constexpr uint16_t BPF_X    = 0x08;
static constexpr uint16_t BPF_A    = 0x10;

static constexpr uint32_t MAX_BPF_INSNS = 4096;

static uint32_t bpf_exec(const win_bpf_insn *pc, uint32_t len, const uint8_t *p, uint32_t wirelen, uint32_t buflen)
{
    if (!pc || len == 0) return 0xFFFFFFFFu;
    if (len > MAX_BPF_INSNS) return 0;
    if (buflen > 0 && !p) return 0;
    uint32_t A = 0, X = 0, mem[16] = {};
    uint32_t steps = 0;
    for (uint32_t ip = 0; ip < len; ) {
        if (++steps > len) return 0; /* strictly acyclic forward-only cBPF */
        const win_bpf_insn &ins = pc[ip++];
        if ((ins.code & 0xFF00u) != 0) return 0;
        uint16_t cls = ins.code & 0x07;
        switch (cls) {
        case BPF_RET:
            return (ins.code & 0x18) == BPF_A ? A : ins.k;
        case BPF_LD: {
            uint16_t mode = ins.code & 0xe0;
            uint16_t sz = ins.code & 0x18;
            if (mode == BPF_IMM) { A = ins.k; break; }
            if (mode == BPF_LEN) { A = wirelen; break; }
            if (mode == BPF_MEM) { A = mem[ins.k & 15]; break; }
            if (mode != BPF_ABS && mode != BPF_IND) return 0;
            uint64_t off = (mode == BPF_IND) ? ((uint64_t)X + (uint64_t)ins.k) : (uint64_t)ins.k;
            if (sz == BPF_W) {
                if (off > buflen || (uint64_t)buflen - off < 4) return 0;
                A = ((uint32_t)p[off] << 24) | ((uint32_t)p[off+1] << 16) | ((uint32_t)p[off+2] << 8) | p[off+3];
            } else if (sz == BPF_H) {
                if (off > buflen || (uint64_t)buflen - off < 2) return 0;
                A = ((uint32_t)p[off] << 8) | p[off+1];
            } else if (sz == BPF_B) {
                if (off >= buflen) return 0;
                A = p[off];
            } else return 0;
            break;
        }
        case BPF_LDX: {
            uint16_t mode = ins.code & 0xe0;
            if (mode == BPF_IMM) X = ins.k;
            else if (mode == BPF_LEN) X = wirelen;
            else if (mode == BPF_MEM) X = mem[ins.k & 15];
            else if (mode == BPF_MSH) {
                if (ins.k >= buflen) return 0;
                X = (uint32_t)(p[ins.k] & 0x0Fu) << 2;
            } else return 0;
            break;
        }
        case BPF_ST:  mem[ins.k & 15] = A; break;
        case BPF_STX: mem[ins.k & 15] = X; break;
        case BPF_ALU: {
            uint32_t rhs = (ins.code & BPF_X) ? X : ins.k;
            switch (ins.code & 0xf0) {
            case BPF_ADD: A += rhs; break;
            case BPF_SUB: A -= rhs; break;
            case BPF_MUL: A *= rhs; break;
            case BPF_DIV: if (!rhs) return 0; A /= rhs; break;
            case BPF_AND: A &= rhs; break;
            case BPF_OR:  A |= rhs; break;
            case BPF_LSH: A <<= (rhs & 31); break;
            case BPF_RSH: A >>= (rhs & 31); break;
            case BPF_NEG: A = (uint32_t)(-(int32_t)A); break;
            default: return 0;
            }
            break;
        }
        case BPF_JMP: {
            uint16_t op = ins.code & 0xf0;
            if (op == BPF_JA) {
                if (ins.k >= len - ip) return 0;
                ip += ins.k;
                break;
            }
            uint32_t rhs = (ins.code & BPF_X) ? X : ins.k;
            bool cond = false;
            if (op == BPF_JEQ)  cond = (A == rhs);
            else if (op == BPF_JGT) cond = (A > rhs);
            else if (op == BPF_JGE) cond = (A >= rhs);
            else if (op == BPF_JSET) cond = ((A & rhs) != 0);
            else return 0;
            uint32_t jmp = cond ? ins.jt : ins.jf;
            if (jmp >= len - ip) return 0;
            ip += jmp;
            break;
        }
        case BPF_MISC:
            if (ins.code == (BPF_MISC | 0x00)) X = A;
            else if (ins.code == (BPF_MISC | 0x80)) A = X;
            else return 0;
            break;
        }
    }
    return 0;
}

/* Built-in BPF compiler for Ethernet / Raw IP expressions */
static bool compile_builtin_bpf(int linktype, int snaplen, const char *expr, std::vector<win_bpf_insn> &out, std::string &err)
{
    out.clear();
    uint32_t cap = snaplen > 0 ? (uint32_t)snaplen : 65535u;
    std::string s = expr ? expr : "";
    auto trim = [](std::string &x) {
        size_t a = 0; while (a < x.size() && isspace((unsigned char)x[a])) a++;
        size_t b = x.size(); while (b > a && isspace((unsigned char)x[b-1])) b--;
        x = x.substr(a, b - a);
    };
    trim(s);
    if (s.empty()) {
        out.push_back({ BPF_RET | BPF_K, 0, 0, cap });
        return true;
    }

    /* Simple tokenizer */
    std::vector<std::string> toks;
    for (size_t i = 0; i < s.size(); ) {
        if (isspace((unsigned char)s[i])) { i++; continue; }
        size_t j = i;
        while (j < s.size() && !isspace((unsigned char)s[j])) j++;
        std::string t = s.substr(i, j - i);
        for (char &c : t) c = (char)tolower((unsigned char)c);
        toks.push_back(t);
        i = j;
    }

    bool negate = false;
    size_t idx = 0;
    if (idx < toks.size() && (toks[idx] == "not" || toks[idx] == "!")) { negate = true; idx++; }

    uint32_t l3 = (linktype == DLT_EN10MB) ? 14u : (linktype == DLT_LINUX_SLL) ? 16u : 0u;
    bool has_eth = (linktype == DLT_EN10MB);

    auto emit_ret = [&](bool match) -> win_bpf_insn {
        return { BPF_RET | BPF_K, 0, 0, (match ^ negate) ? cap : 0u };
    };
    auto emit_check_ethertype = [&](uint16_t etype, uint8_t jf_fail) {
        if (has_eth) {
            out.push_back({ BPF_LD | BPF_H | BPF_ABS, 0, 0, 12 });
            out.push_back({ BPF_JMP | BPF_JEQ | BPF_K, 0, jf_fail, etype });
        }
    };

    if (idx >= toks.size()) {
        err = "empty filter expression";
        return false;
    }

    const std::string &t0 = toks[idx];
    if (t0 == "ip") {
        if (has_eth) {
            out.push_back({ BPF_LD | BPF_H | BPF_ABS, 0, 0, 12 });
            out.push_back({ BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0x0800 });
            out.push_back(emit_ret(true));
            out.push_back(emit_ret(false));
        } else {
            out.push_back({ BPF_LD | BPF_B | BPF_ABS, 0, 0, 0 });
            out.push_back({ BPF_ALU | BPF_RSH | BPF_K, 0, 0, 4 });
            out.push_back({ BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 4 });
            out.push_back(emit_ret(true));
            out.push_back(emit_ret(false));
        }
        return true;
    }
    if (t0 == "ip6") {
        if (has_eth) {
            out.push_back({ BPF_LD | BPF_H | BPF_ABS, 0, 0, 12 });
            out.push_back({ BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0x86DD });
            out.push_back(emit_ret(true));
            out.push_back(emit_ret(false));
        } else {
            out.push_back({ BPF_LD | BPF_B | BPF_ABS, 0, 0, 0 });
            out.push_back({ BPF_ALU | BPF_RSH | BPF_K, 0, 0, 4 });
            out.push_back({ BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 6 });
            out.push_back(emit_ret(true));
            out.push_back(emit_ret(false));
        }
        return true;
    }
    if (t0 == "arp") {
        if (!has_eth) { err = "arp requires Ethernet datalink"; return false; }
        out.push_back({ BPF_LD | BPF_H | BPF_ABS, 0, 0, 12 });
        out.push_back({ BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0x0806 });
        out.push_back(emit_ret(true));
        out.push_back(emit_ret(false));
        return true;
    }
    if (t0 == "tcp" || t0 == "udp" || t0 == "icmp") {
        uint8_t proto = (t0 == "tcp") ? 6 : (t0 == "udp") ? 17 : 1;
        bool has_port = (idx + 2 < toks.size() && (toks[idx + 1] == "port" || (idx + 3 < toks.size() && toks[idx + 1] == "and" && toks[idx + 2] == "port")));
        if (!has_port) {
            emit_check_ethertype(0x0800, 3);
            out.push_back({ BPF_LD | BPF_B | BPF_ABS, 0, 0, l3 + 9 });
            out.push_back({ BPF_JMP | BPF_JEQ | BPF_K, 0, 1, proto });
            out.push_back(emit_ret(true));
            out.push_back(emit_ret(false));
            return true;
        }
        size_t pidx = (toks[idx + 1] == "port") ? idx + 2 : idx + 3;
        char *ep = nullptr;
        unsigned long port = strtoul(toks[pidx].c_str(), &ep, 10);
        if (!ep || *ep || port > 65535) { err = "invalid port"; return false; }
        /* Check IPv4 -> proto -> src/dst port */
        emit_check_ethertype(0x0800, 8);
        out.push_back({ BPF_LD | BPF_B | BPF_ABS, 0, 0, l3 + 9 });
        out.push_back({ BPF_JMP | BPF_JEQ | BPF_K, 0, 6, proto });
        out.push_back({ BPF_LDX | BPF_B | BPF_MSH, 0, 0, l3 });
        out.push_back({ BPF_LD | BPF_H | BPF_IND, 0, 0, l3 });
        out.push_back({ BPF_JMP | BPF_JEQ | BPF_K, 2, 0, (uint32_t)port });
        out.push_back({ BPF_LD | BPF_H | BPF_IND, 0, 0, l3 + 2 });
        out.push_back({ BPF_JMP | BPF_JEQ | BPF_K, 0, 1, (uint32_t)port });
        out.push_back(emit_ret(true));
        out.push_back(emit_ret(false));
        return true;
    }
    if (t0 == "port" && idx + 1 < toks.size()) {
        char *ep = nullptr;
        unsigned long port = strtoul(toks[idx + 1].c_str(), &ep, 10);
        if (!ep || *ep || port > 65535) { err = "invalid port"; return false; }
        emit_check_ethertype(0x0800, 9);
        out.push_back({ BPF_LD | BPF_B | BPF_ABS, 0, 0, l3 + 9 });
        out.push_back({ BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 6 });
        out.push_back({ BPF_JMP | BPF_JEQ | BPF_K, 0, 6, 17 });
        out.push_back({ BPF_LDX | BPF_B | BPF_MSH, 0, 0, l3 });
        out.push_back({ BPF_LD | BPF_H | BPF_IND, 0, 0, l3 });
        out.push_back({ BPF_JMP | BPF_JEQ | BPF_K, 2, 0, (uint32_t)port });
        out.push_back({ BPF_LD | BPF_H | BPF_IND, 0, 0, l3 + 2 });
        out.push_back({ BPF_JMP | BPF_JEQ | BPF_K, 0, 1, (uint32_t)port });
        out.push_back(emit_ret(true));
        out.push_back(emit_ret(false));
        return true;
    }
    if (t0 == "host" && idx + 1 < toks.size()) {
        struct in_addr ina{};
        if (inet_pton(AF_INET, toks[idx + 1].c_str(), &ina) != 1) {
            err = "invalid IPv4 host";
            return false;
        }
        uint32_t ip = ntohl(ina.s_addr);
        emit_check_ethertype(0x0800, 5);
        out.push_back({ BPF_LD | BPF_W | BPF_ABS, 0, 0, l3 + 12 });
        out.push_back({ BPF_JMP | BPF_JEQ | BPF_K, 2, 0, ip });
        out.push_back({ BPF_LD | BPF_W | BPF_ABS, 0, 0, l3 + 16 });
        out.push_back({ BPF_JMP | BPF_JEQ | BPF_K, 0, 1, ip });
        out.push_back(emit_ret(true));
        out.push_back(emit_ret(false));
        return true;
    }
    if (t0 == "ether" && idx + 2 < toks.size() && toks[idx + 1] == "proto" && has_eth) {
        char *ep = nullptr;
        unsigned long et = strtoul(toks[idx + 2].c_str(), &ep, 0);
        if (!ep || *ep || et > 0xFFFF) { err = "invalid ether proto"; return false; }
        out.push_back({ BPF_LD | BPF_H | BPF_ABS, 0, 0, 12 });
        out.push_back({ BPF_JMP | BPF_JEQ | BPF_K, 0, 1, (uint32_t)et });
        out.push_back(emit_ret(true));
        out.push_back(emit_ret(false));
        return true;
    }

    err = "syntax error in filter expression";
    return false;
}

/* ---- Handle representations ---- */
static pthread_mutex_t g_pcap_lock = PTHREAD_MUTEX_INITIALIZER;

struct PcapHandle {
    void *host = nullptr; /* non-null if backed by host libpcap live handle */
    bool is_dead = false;
    bool is_offline = false;
    bool activated = false;
    std::atomic<bool> break_loop{false};
    std::atomic<bool> host_break_pending{false};
    std::atomic<uint32_t> refs{1};
    std::atomic<bool> closed{false};
    bool swapped = false;
    bool nano = false;
    bool live_dump_active = false;
    int linktype = DLT_EN10MB;
    int snaplen = 65535;
    int promisc = 0;
    int rfmon = 0;
    int timeout_ms = 0;
    int bufsize = 2 * 1024 * 1024;
    int user_bufsize = 1000000;
    int immediate = 0;
    int tstamp_type = PCAP_TSTAMP_HOST;
    int tstamp_prec = PCAP_TSTAMP_PRECISION_MICRO;
    int nonblock = 0;
    int direction = 0;
    int mintocopy = 16000;
    int capture_mode = 0;
    int major_ver = 2;
    int minor_ver = 4;
    uint32_t packet_filter_oid = 0;
    std::string device;
    char errbuf[PCAP_ERRBUF_SZ] = {};
    FILE *fp = nullptr;
    void *win_fp = nullptr;
    HANDLE owned_osfd = nullptr;
    tt::Ref owned_osfd_obj;
    HANDLE event_handle = nullptr;
    tt::Ref event_obj;
    std::vector<win_bpf_insn> filter;
    win_pcap_pkthdr *guest_hdr = nullptr;
    uint8_t *guest_pkt = nullptr;
    size_t guest_pkt_cap = 0;
    char *guest_errbuf = nullptr;
    win_pcap_samp samp{ 0, 0 };
    win_pcap_samp *guest_samp = nullptr;
    win_pcap_stat last_stat{};
    win_pcap_stat *guest_last_stat = nullptr;
    uint32_t stat_recv = 0;
    uint32_t stat_drop = 0;
    PcapHandle *next_retired = nullptr;
    PcapHandle() = default;
    ~PcapHandle() {
        if (guest_hdr) tt_heap_free(guest_hdr);
        if (guest_pkt) tt_heap_free(guest_pkt);
        if (guest_errbuf) tt_heap_free(guest_errbuf);
        if (guest_samp) tt_heap_free(guest_samp);
        if (guest_last_stat) tt_heap_free(guest_last_stat);
    }
    PcapHandle(const PcapHandle &) = delete;
    PcapHandle &operator=(const PcapHandle &) = delete;
    win_pcap_pkthdr *ensure_guest_hdr() {
        if (!guest_hdr) guest_hdr = (win_pcap_pkthdr *)tt_heap_alloc(sizeof(win_pcap_pkthdr), true);
        return guest_hdr;
    }
    char *ensure_guest_errbuf() {
        char *p = __atomic_load_n(&guest_errbuf, __ATOMIC_ACQUIRE);
        if (p) return p;
        tt::SysvScopedLock l(g_pcap_lock);
        if (guest_errbuf) return guest_errbuf;
        p = (char *)tt_heap_alloc(PCAP_ERRBUF_SZ, true);
        if (p) __atomic_store_n(&guest_errbuf, p, __ATOMIC_RELEASE);
        return p;
    }
    win_pcap_samp *ensure_guest_samp() {
        win_pcap_samp *p = __atomic_load_n(&guest_samp, __ATOMIC_ACQUIRE);
        if (p) return p;
        tt::ScopedLock l(g_pcap_lock);
        if (guest_samp) return guest_samp;
        p = (win_pcap_samp *)tt_heap_alloc(sizeof(win_pcap_samp), true);
        if (p) {
            *p = samp;
            __atomic_store_n(&guest_samp, p, __ATOMIC_RELEASE);
        }
        return p;
    }
    win_pcap_stat *ensure_guest_last_stat() {
        win_pcap_stat *p = __atomic_load_n(&guest_last_stat, __ATOMIC_ACQUIRE);
        if (p) return p;
        tt::ScopedLock l(g_pcap_lock);
        if (guest_last_stat) return guest_last_stat;
        p = (win_pcap_stat *)tt_heap_alloc(sizeof(win_pcap_stat), true);
        if (p) __atomic_store_n(&guest_last_stat, p, __ATOMIC_RELEASE);
        return p;
    }
    uint8_t *ensure_guest_pkt(size_t need) {
        size_t sz = need ? need : 1;
        if (sz > guest_pkt_cap || !guest_pkt) {
            uint8_t *np = guest_pkt ? (uint8_t *)tt_heap_realloc(guest_pkt, sz, false)
                                    : (uint8_t *)tt_heap_alloc(sz, false);
            if (!np) return nullptr;
            guest_pkt = np;
            guest_pkt_cap = sz;
        }
        return guest_pkt;
    }
};

struct PcapDumper {
    FILE *fp = nullptr;
    void *win_fp = nullptr;
    HANDLE owned_osfd = nullptr;
    tt::Ref owned_osfd_obj;
};

static void set_err(char *errbuf, const char *msg)
{
    if (errbuf && tt_mem_writable(errbuf, PCAP_ERRBUF_SZ)) {
        snprintf(errbuf, PCAP_ERRBUF_SZ, "%s", msg ? msg : "");
    }
}

/* ---- Datalink / Tstamp tables ---- */
struct ValNameDesc { int val; const char *name; const char *desc; };
static const ValNameDesc kDatalinks[] = {
    { DLT_NULL,       "NULL",       "BSD loopback" },
    { DLT_EN10MB,     "EN10MB",     "Ethernet" },
    { DLT_IEEE802,    "IEEE802",    "Token ring" },
    { DLT_PPP,        "PPP",        "PPP" },
    { DLT_FDDI,       "FDDI",       "FDDI" },
    { DLT_RAW,        "RAW",        "Raw IP" },
    { DLT_IEEE802_11, "IEEE802_11", "802.11" },
    { DLT_LOOP,       "LOOP",       "OpenBSD loopback" },
    { DLT_LINUX_SLL,  "LINUX_SLL",  "Linux cooked" },
};

static const ValNameDesc kTstampTypes[] = {
    { PCAP_TSTAMP_HOST,           "host",           "Host" },
    { PCAP_TSTAMP_HOST_LOWPREC,   "host_lowprec",   "Host, low precision" },
    { PCAP_TSTAMP_HOST_HIPREC,    "host_hiprec",    "Host, high precision" },
    { PCAP_TSTAMP_ADAPTER,        "adapter",        "Adapter" },
    { PCAP_TSTAMP_ADAPTER_UNSYNC, "adapter_unsynced", "Adapter, not synced with system time" },
};

/* ---- Trampoline state for host libpcap_dispatch / pcap_loop ---- */
struct TrampolineCtx {
    win_pcap_handler cb;
    uint8_t *user;
};

/* Stage win_pcap_pkthdr + packet payload in < 2 GiB guest scratch + UnwindUndo before invoking guest callback. */
static bool invoke_pcap_cb(win_pcap_handler cb, uint8_t *user, const win_pcap_pkthdr &wh, const uint8_t *data)
{
    size_t hdr_al = (sizeof(win_pcap_pkthdr) + 15u) & ~(size_t)15u;
    size_t payload = data ? (size_t)wh.caplen : 0u;
    size_t total = 0;
    if (!tt::checked_add(hdr_al, payload, &total)) return false;
    tt::GuestScratchBuf gb(total);
    if (!gb) return false;
    auto *gh = reinterpret_cast<win_pcap_pkthdr *>(gb.get());
    *gh = wh;
    const uint8_t *gp = nullptr;
    if (data) {
        uint8_t *dst = gb.get() + hdr_al;
        if (payload) memcpy(dst, data, payload);
        gp = dst;
    }
    { tt::AppCall app; cb(user, gh, gp); }
    return true;
}

static void host_to_win_trampoline(uint8_t *ctx_raw, const host_pcap_pkthdr *h, const uint8_t *bytes)
{
    TrampolineCtx *ctx = (TrampolineCtx *)ctx_raw;
    win_pcap_pkthdr wh;
    wh.ts.tv_sec = (int32_t)h->ts.tv_sec;
    wh.ts.tv_usec = (int32_t)h->ts.tv_usec;
    wh.caplen = h->caplen;
    wh.len = h->len;
    (void)invoke_pcap_cb(ctx->cb, ctx->user, wh, bytes);
}

/* ---- Offline .pcap reader helper ---- */
static uint32_t maybe_swap32(uint32_t v, bool sw) { return sw ? __builtin_bswap32(v) : v; }

static int read_offline_packet(PcapHandle *p, win_pcap_pkthdr **hdr_out, const uint8_t **data_out)
{
    if (!p->fp) return PCAP_ERROR;
    for (;;) {
        uint32_t rec[4];
        size_t n = fread(rec, 4, 4, p->fp);
        if (n == 0 && feof(p->fp)) return -2; /* PCAP_ERROR_BREAK = EOF in pcap_next_ex */
        if (n != 4) { snprintf(p->errbuf, sizeof(p->errbuf), "truncated packet header"); return PCAP_ERROR; }
        uint32_t ts_sec  = maybe_swap32(rec[0], p->swapped);
        uint32_t ts_sub  = maybe_swap32(rec[1], p->swapped);
        uint32_t caplen  = maybe_swap32(rec[2], p->swapped);
        uint32_t origlen = maybe_swap32(rec[3], p->swapped);
        struct stat st{};
        if (fstat(fileno(p->fp), &st) == 0 && S_ISREG(st.st_mode)) {
            off_t cur = ftello(p->fp);
            if (cur >= 0 && st.st_size >= cur && (uint64_t)caplen > (uint64_t)(st.st_size - cur)) {
                snprintf(p->errbuf, sizeof(p->errbuf), "truncated packet payload");
                return PCAP_ERROR;
            }
        }
        uint8_t *pbuf = p->ensure_guest_pkt(caplen);
        win_pcap_pkthdr *ghdr = p->ensure_guest_hdr();
        if (!pbuf || !ghdr) {
            snprintf(p->errbuf, sizeof(p->errbuf), "out of memory");
            return PCAP_ERROR;
        }
        if (caplen && fread(pbuf, 1, caplen, p->fp) != caplen) {
            snprintf(p->errbuf, sizeof(p->errbuf), "truncated packet payload");
            return PCAP_ERROR;
        }
        p->stat_recv++;
        if (!p->filter.empty()) {
            uint32_t keep = bpf_exec(p->filter.data(), (uint32_t)p->filter.size(), pbuf, origlen, caplen);
            if (keep == 0) {
                p->stat_drop++;
                continue;
            }
            if (keep < caplen) caplen = keep;
        }
        ghdr->ts.tv_sec = (int32_t)ts_sec;
        uint32_t sub = ts_sub;
        if (p->nano && p->tstamp_prec == PCAP_TSTAMP_PRECISION_MICRO) sub = ts_sub / 1000u;
        else if (!p->nano && p->tstamp_prec == PCAP_TSTAMP_PRECISION_NANO) sub = (ts_sub <= 999999u) ? ts_sub * 1000u : 999999999u;
        ghdr->ts.tv_usec = (int32_t)sub;
        ghdr->caplen = caplen;
        ghdr->len = origlen;
        if (hdr_out) *hdr_out = ghdr;
        if (data_out) *data_out = pbuf;
        return 1;
    }
}

/* ---- Convert host sockaddr to Windows SOCKADDR allocation ---- */
static void *clone_win_sockaddr(const struct sockaddr *sa)
{
    if (!sa) return nullptr;
    if (sa->sa_family == AF_INET) {
        auto *out = (struct sockaddr_in *)tt_heap_alloc(sizeof(struct sockaddr_in), true);
        if (!out) return nullptr;
        memcpy(out, sa, sizeof(struct sockaddr_in));
        out->sin_family = WIN_AF_INET;
        return out;
    }
    if (sa->sa_family == AF_INET6) {
        auto *out = (struct sockaddr_in6 *)tt_heap_alloc(sizeof(struct sockaddr_in6), true);
        if (!out) return nullptr;
        memcpy(out, sa, sizeof(struct sockaddr_in6));
        out->sin6_family = WIN_AF_INET6;
        return out;
    }
    return nullptr;
}

static char *pcap_guest_strdup(const char *s)
{
    if (!s) return nullptr;
    size_t n = strlen(s) + 1;
    char *p = (char *)tt_heap_alloc(n, false);
    if (p) memcpy(p, s, n);
    return p;
}

static std::unordered_set<PcapHandle *> g_pcap_handles;
static std::unordered_set<PcapDumper *> g_pcap_dumpers;
static std::unordered_set<win_pcap_if *> g_pcap_if_nodes;
static std::unordered_set<void *> g_pcap_datalinks;
static std::unordered_set<void *> g_pcap_tstamptypes;
struct SendQueueMeta {
    char *buf;
    uint32_t alloc_cap;
};

static std::unordered_set<void *> g_pcap_bpf_insns;
static std::unordered_map<win_pcap_send_queue *, SendQueueMeta> g_pcap_sendqueues;
static std::vector<std::string> g_remoteact_hosts;
static std::atomic<uint32_t> g_fmt_ring_idx{0};
static std::atomic<uint32_t> g_etherent_idx{0};
static std::unordered_map<const char *, char *> g_const_str_guest;

struct PcapGuestRings {
    char lookupdev_ring[8][256];
    char strerror_ring[8][256];
    char bpf_img_ring[8][256];
    char dlt_desc_ring[8][64];
    win_pcap_etherent etherent_ring[4];
};
static PcapGuestRings *g_guest_rings = nullptr;

static PcapGuestRings *ensure_guest_rings()
{
    PcapGuestRings *r = __atomic_load_n(&g_guest_rings, __ATOMIC_ACQUIRE);
    if (r) return r;
    tt::SysvScopedLock l(g_pcap_lock);
    if (g_guest_rings) return g_guest_rings;
    r = (PcapGuestRings *)tt_heap_alloc(sizeof(PcapGuestRings), true);
    if (r) {
        for (auto &slot : r->lookupdev_ring) memcpy(slot, "lo", 3);
        __atomic_store_n(&g_guest_rings, r, __ATOMIC_RELEASE);
    }
    return r;
}

static const char *pcap_guest_const_str(const char *lit)
{
    if (!lit) return nullptr;
    tt::SysvScopedLock l(g_pcap_lock);
    auto it = g_const_str_guest.find(lit);
    if (it != g_const_str_guest.end()) return it->second;
    char *copy = pcap_guest_strdup(lit);
    if (!copy) return nullptr;
    if (!tt::try_hash_insert_probe(g_const_str_guest)) {
        tt_heap_free(copy);
        return nullptr;
    }
    g_const_str_guest.emplace(lit, copy);
    return copy;
}

static WINAPI __attribute__((no_stack_protector)) bool is_live_pcap(PcapHandle *p)
{
    if (!p) return false;
    tt::ScopedLock l(g_pcap_lock);
    return g_pcap_handles.count(p) != 0;
}

template <bool Sysv = false>
static inline bool is_live_dumper(PcapDumper *d)
{
    if (!d) return false;
    std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(g_pcap_lock);
    return g_pcap_dumpers.count(d) != 0;
}

static void *create_guest_fp_from_dupfd(int dupfd, const char *mode, bool write_mode)
{
    if (dupfd < 0) return nullptr;
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    if (!o) { ::close(dupfd); return nullptr; }
    o->u.file.fd = dupfd;
    tt::Ref hold(tt_object_try_ref(o) ? o : nullptr);
    HANDLE h = tt_handle_alloc(o);
    if (!h) { tt_object_release(o); return nullptr; }
    static void *s_open_osf = nullptr, *s_fdopen = nullptr, *s_close = nullptr;
    auto fn_osf = (int (CDECL *)(intptr_t, int))tt_cached_builtin(&s_open_osf, "msvcrt", "_open_osfhandle");
    auto fn_fdo = (void *(CDECL *)(int, const char *))tt_cached_builtin(&s_fdopen, "msvcrt", "_fdopen");
    auto fn_cls = (int (CDECL *)(int))tt_cached_builtin(&s_close, "msvcrt", "_close");
    if (!fn_osf || !fn_fdo) { tt_handle_close_if(h, hold.get()); return nullptr; }
    int crt_fd = fn_osf((intptr_t)h, (write_mode ? 1 : 0) | 0x8000 /* O_BINARY */);
    if (crt_fd < 0) { tt_handle_close_if(h, hold.get()); return nullptr; }
    void *gfp = fn_fdo(crt_fd, mode);
    if (!gfp) { if (fn_cls) fn_cls(crt_fd); return nullptr; }
    return gfp;
}

static void close_guest_fp(void *gfp)
{
    if (!gfp) return;
    static void *s_fclose = nullptr;
    auto fn_fclose = (int (CDECL *)(void *))tt_cached_builtin(&s_fclose, "msvcrt", "fclose");
    if (fn_fclose) fn_fclose(gfp);
}

static void *guest_malloc_bytes(size_t n)
{
    static void *s_malloc = nullptr;
    auto fn_m = (void *(CDECL *)(size_t))tt_cached_builtin(&s_malloc, "msvcrt", "malloc");
    return fn_m ? fn_m(n) : tt_heap_alloc(n ? n : 1, false);
}

static PcapHandle *open_offline_from_fp(FILE *fp, uint32_t precision, HANDLE owned_osfd, tt::Ref owned_osfd_obj, char *errbuf)
{
    uint32_t hdr[6];
    if (fread(hdr, 4, 6, fp) != 6) {
        fclose(fp);
        set_err(errbuf, "truncated pcap global header");
        return nullptr;
    }
    bool sw = false, nano = false;
    if (hdr[0] == 0xA1B2C3D4u) { sw = false; nano = false; }
    else if (hdr[0] == 0xD4C3B2A1u) { sw = true; nano = false; }
    else if (hdr[0] == 0xA1B23C4Du) { sw = false; nano = true; }
    else if (hdr[0] == 0x4D3CB2A1u) { sw = true; nano = true; }
    else {
        fclose(fp);
        set_err(errbuf, "bad pcap file magic");
        return nullptr;
    }
    uint16_t raw_maj = (uint16_t)(hdr[1] & 0xFFFFu);
    uint16_t raw_min = (uint16_t)((hdr[1] >> 16) & 0xFFFFu);
    uint16_t maj = sw ? __builtin_bswap16(raw_maj) : raw_maj;
    uint16_t min = sw ? __builtin_bswap16(raw_min) : raw_min;
    uint32_t snap = maybe_swap32(hdr[4], sw);
    uint32_t link = maybe_swap32(hdr[5], sw);
    PcapHandle *p = new (std::nothrow) PcapHandle();
    if (!p) { fclose(fp); set_err(errbuf, "out of memory"); return nullptr; }
    p->is_offline = true;
    p->activated = true;
    p->swapped = sw;
    p->nano = nano;
    p->tstamp_prec = (int)precision;
    p->major_ver = (int)maj;
    p->minor_ver = (int)min;
    p->snaplen = (int)snap;
    p->linktype = (int)link;
    p->fp = fp;
    p->owned_osfd = owned_osfd;
    p->owned_osfd_obj = std::move(owned_osfd_obj);
    {
        tt::SysvScopedLock l(g_pcap_lock);
        if (!tt::try_hash_insert_probe(g_pcap_handles)) {
            l.unlock();
            fclose(fp);
            delete p;
            set_err(errbuf, "out of memory");
            return nullptr;
        }
        g_pcap_handles.insert(p);
    }
    return p;
}

static bool parse_mac_str(const char *s, uint8_t out[6])
{
    if (!s) return false;
    const char *p = s;
    for (int i = 0; i < 6; i++) {
        if (!isxdigit((unsigned char)*p)) return false;
        unsigned val = 0;
        int digits = 0;
        while (digits < 2 && isxdigit((unsigned char)*p)) {
            char c = *p++;
            unsigned d = (c >= '0' && c <= '9') ? (unsigned)(c - '0')
                       : (c >= 'a' && c <= 'f') ? (unsigned)(c - 'a' + 10)
                       : (unsigned)(c - 'A' + 10);
            val = (val << 4) | d;
            digits++;
        }
        out[i] = (uint8_t)val;
        if (i < 5) {
            if (*p != ':' && *p != '-') return false;
            p++;
        }
    }
    return *p == '\0' || isspace((unsigned char)*p);
}

static const win_eproto tt_eproto_db[] = {
    { "pup",      0x0200 },
    { "xns",      0x0600 },
    { "ip",       0x0800 },
    { "arp",      0x0806 },
    { "rarp",     0x8035 },
    { "sprite",   0x0500 },
    { "atalk",    0x809b },
    { "aarp",     0x80f3 },
    { "vlan",     0x8100 },
    { "ipx",      0x8137 },
    { "ip6",      0x86dd },
    { "mpls",     0x8847 },
    { "pppoed",   0x8863 },
    { "pppoes",   0x8864 },
    { "loopback", 0x9000 },
    { "decnet",   0x6003 },
    { "lat",      0x6004 },
    { "sca",      0x6007 },
    { "mopdl",    0x6001 },
    { "moprc",    0x6002 },
    { nullptr,    0 }
};

static const char tt_pcap_version[] = "Npcap version 1.79, based on libpcap version 1.10.4";

static WINAPI void free_win_if_list(win_pcap_if *head)
{
    while (head) {
        { tt::SysvScopedLock l(g_pcap_lock); if (!g_pcap_if_nodes.erase(head)) break; }
        win_pcap_if *next = head->next;
        tt_heap_free(head->name);
        tt_heap_free(head->description);
        win_pcap_addr *a = head->addresses;
        while (a) {
            win_pcap_addr *na = a->next;
            tt_heap_free(a->addr);
            tt_heap_free(a->netmask);
            tt_heap_free(a->broadaddr);
            tt_heap_free(a->dstaddr);
            tt_heap_free(a);
            a = na;
        }
        tt_heap_free(head);
        head = next;
    }
}

static char *g_lib_ver_guest = nullptr;

} // namespace tt_wpcap

using namespace tt_wpcap;

/* ==================================================================
 * Exported WPCAP Functions (ALL CDECL matching wpcap.spec)
 * ================================================================== */

static CDECL int tt_pcap_init(unsigned int opts, char *errbuf)
{
    (void)opts;
    set_err(errbuf, "");
    (void)host_pcap();
    return 0;
}

static CDECL int tt_pcap_wsockinit(void) { return 0; }

static CDECL const char *tt_pcap_lib_version(void)
{
    const char *cached = __atomic_load_n(&g_lib_ver_guest, __ATOMIC_ACQUIRE);
    if (cached) return cached;
    HostPcapApi &h = host_pcap();
    const char *src = (h.loaded && h.lib_version) ? h.lib_version() : nullptr;
    if (!src) src = tt_pcap_version;
    tt::SysvScopedLock l(g_pcap_lock);
    if (g_lib_ver_guest) return g_lib_ver_guest;
    char *copy = pcap_guest_strdup(src);
    if (!copy) return nullptr;
    __atomic_store_n(&g_lib_ver_guest, copy, __ATOMIC_RELEASE);
    return copy;
}

static CDECL const char *tt_pcap_statustostr(int error)
{
    const char *msg = "Unknown error";
    switch (error) {
    case 0: msg = "No error"; break;
    case PCAP_ERROR: msg = "Generic error"; break;
    case PCAP_ERROR_BREAK: msg = "Loop terminated by pcap_breakloop"; break;
    case PCAP_ERROR_NOT_ACTIVATED: msg = "The pcap handle has not been activated"; break;
    case PCAP_ERROR_ACTIVATED: msg = "The setting can't be changed after the pcap handle is activated"; break;
    case PCAP_ERROR_NO_SUCH_DEVICE: msg = "No such device exists"; break;
    case PCAP_ERROR_RFMON_NOTSUP: msg = "That device doesn't support monitor mode"; break;
    case PCAP_ERROR_NOT_RFMON: msg = "That operation is supported only in monitor mode"; break;
    case PCAP_ERROR_PERM_DENIED: msg = "You don't have permission to capture on that device"; break;
    case PCAP_ERROR_IFACE_NOT_UP: msg = "That device is not up"; break;
    case PCAP_ERROR_CANTSET_TSTAMP_TYPE: msg = "This device doesn't support setting the time stamp type"; break;
    case PCAP_ERROR_PROMISC_PERM_DENIED: msg = "You don't have permission to capture in promiscuous mode"; break;
    case PCAP_ERROR_TSTAMP_PRECISION_NOTSUP: msg = "That device doesn't support that time stamp precision"; break;
    case PCAP_WARNING: msg = "Generic warning"; break;
    case PCAP_WARNING_PROMISC_NOTSUP: msg = "Promiscuous mode not supported"; break;
    case PCAP_WARNING_TSTAMP_TYPE_NOTSUP: msg = "Time stamp type not supported"; break;
    default: break;
    }
    return pcap_guest_const_str(msg);
}

static CDECL const char *tt_pcap_strerror(int error)
{
    PcapGuestRings *r = ensure_guest_rings();
    if (!r) return nullptr;
    char tmp[256] = {};
    const char *s = strerror_r(error, tmp, sizeof(tmp));
    uint32_t slot = g_fmt_ring_idx.fetch_add(1, std::memory_order_relaxed) & 7u;
    snprintf(r->strerror_ring[slot], sizeof(r->strerror_ring[slot]), "%s", s ? s : "Unknown error");
    return r->strerror_ring[slot];
}

static CDECL int tt_pcap_findalldevs(win_pcap_if **alldevsp, char *errbuf)
{
    if (!alldevsp || !tt_mem_writable(alldevsp, sizeof(win_pcap_if *))) {
        set_err(errbuf, "invalid alldevsp pointer");
        return PCAP_ERROR;
    }
    *alldevsp = nullptr;
    struct ifaddrs *ifap = nullptr;
    if (getifaddrs(&ifap) != 0) {
        set_err(errbuf, strerror(errno));
        return PCAP_ERROR;
    }

    win_pcap_if *head = nullptr, *tail = nullptr;
    for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name) continue;
        win_pcap_if *dev = nullptr;
        for (win_pcap_if *d = head; d; d = d->next) {
            if (!strcmp(d->name, ifa->ifa_name)) { dev = d; break; }
        }
        if (!dev) {
            dev = (win_pcap_if *)tt_heap_alloc(sizeof(win_pcap_if), true);
            if (!dev) { freeifaddrs(ifap); free_win_if_list(head); set_err(errbuf, "out of memory"); return PCAP_ERROR; }
            dev->name = pcap_guest_strdup(ifa->ifa_name);
            char desc[128];
            snprintf(desc, sizeof(desc), "Linux interface %s", ifa->ifa_name);
            dev->description = pcap_guest_strdup(desc);
            if (!dev->name || !dev->description) {
                tt_heap_free(dev->name);
                tt_heap_free(dev->description);
                tt_heap_free(dev);
                freeifaddrs(ifap);
                free_win_if_list(head);
                set_err(errbuf, "out of memory");
                return PCAP_ERROR;
            }
            {
                tt::SysvScopedLock l(g_pcap_lock);
                if (!tt::try_hash_insert_probe(g_pcap_if_nodes)) {
                    l.unlock();
                    tt_heap_free(dev->name);
                    tt_heap_free(dev->description);
                    tt_heap_free(dev);
                    freeifaddrs(ifap);
                    free_win_if_list(head);
                    set_err(errbuf, "out of memory");
                    return PCAP_ERROR;
                }
                g_pcap_if_nodes.insert(dev);
            }
            if (ifa->ifa_flags & IFF_LOOPBACK) dev->flags |= PCAP_IF_LOOPBACK;
            if (ifa->ifa_flags & IFF_UP)       dev->flags |= PCAP_IF_UP;
            if (ifa->ifa_flags & IFF_RUNNING)  dev->flags |= PCAP_IF_RUNNING;
            if (!head) head = tail = dev;
            else { tail->next = dev; tail = dev; }
        }
        if (ifa->ifa_addr && (ifa->ifa_addr->sa_family == AF_INET || ifa->ifa_addr->sa_family == AF_INET6)) {
            auto *a = (win_pcap_addr *)tt_heap_alloc(sizeof(win_pcap_addr), true);
            if (a) {
                a->addr = clone_win_sockaddr(ifa->ifa_addr);
                a->netmask = clone_win_sockaddr(ifa->ifa_netmask);
                if (ifa->ifa_flags & IFF_BROADCAST)
                    a->broadaddr = clone_win_sockaddr(ifa->ifa_broadaddr);
                else if (ifa->ifa_flags & IFF_POINTOPOINT)
                    a->dstaddr = clone_win_sockaddr(ifa->ifa_dstaddr);
                a->next = dev->addresses;
                dev->addresses = a;
            }
        }
    }
    freeifaddrs(ifap);
    *alldevsp = head;
    return 0;
}

static CDECL int tt_pcap_findalldevs_ex(char *source, void *auth, win_pcap_if **alldevs, char *errbuf)
{
    (void)source; (void)auth;
    return tt_pcap_findalldevs(alldevs, errbuf);
}

static CDECL void tt_pcap_freealldevs(win_pcap_if *alldevs) { free_win_if_list(alldevs); }

static CDECL char *tt_pcap_lookupdev(char *errbuf)
{
    win_pcap_if *devs = nullptr;
    if (tt_pcap_findalldevs(&devs, errbuf) != 0 || !devs) {
        set_err(errbuf, "no capture devices found");
        return nullptr;
    }
    win_pcap_if *pick = devs;
    for (win_pcap_if *d = devs; d; d = d->next) {
        if (!(d->flags & PCAP_IF_LOOPBACK) && (d->flags & PCAP_IF_UP)) { pick = d; break; }
    }
    PcapGuestRings *r = ensure_guest_rings();
    if (!r) {
        free_win_if_list(devs);
        set_err(errbuf, "out of memory");
        return nullptr;
    }
    uint32_t slot = g_fmt_ring_idx.fetch_add(1, std::memory_order_relaxed) & 7u;
    snprintf(r->lookupdev_ring[slot], sizeof(r->lookupdev_ring[slot]), "%s", pick->name ? pick->name : "lo");
    free_win_if_list(devs);
    return r->lookupdev_ring[slot];
}

static CDECL int tt_pcap_lookupnet(const char *device, uint32_t *netp, uint32_t *maskp, char *errbuf)
{
    std::string dev_copy;
    if (!device || !tt_peek_guest_astr(device, dev_copy)) { set_err(errbuf, "invalid device"); return PCAP_ERROR; }
    struct ifaddrs *ifap = nullptr;
    if (getifaddrs(&ifap) != 0) { set_err(errbuf, strerror(errno)); return PCAP_ERROR; }
    bool found = false;
    for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (ifa->ifa_name && dev_copy == ifa->ifa_name && ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_INET) {
            uint32_t addr = ((const struct sockaddr_in *)ifa->ifa_addr)->sin_addr.s_addr;
            uint32_t mask = ifa->ifa_netmask ? ((const struct sockaddr_in *)ifa->ifa_netmask)->sin_addr.s_addr : 0x00FFFFFFu;
            if (netp && tt_mem_writable(netp, 4)) *netp = addr & mask;
            if (maskp && tt_mem_writable(maskp, 4)) *maskp = mask;
            found = true;
            break;
        }
    }
    freeifaddrs(ifap);
    if (!found) {
        if (netp && tt_mem_writable(netp, 4)) *netp = 0;
        if (maskp && tt_mem_writable(maskp, 4)) *maskp = 0;
        set_err(errbuf, "no IPv4 address for device");
        return PCAP_ERROR;
    }
    return 0;
}

static CDECL PcapHandle *tt_pcap_open_dead(int linktype, int snaplen)
{
    PcapHandle *p = new (std::nothrow) PcapHandle();
    if (!p) return nullptr;
    p->is_dead = true;
    p->activated = true;
    p->linktype = linktype;
    p->snaplen = snaplen > 0 ? snaplen : 65535;
    {
        tt::SysvScopedLock l(g_pcap_lock);
        if (!tt::try_hash_insert_probe(g_pcap_handles)) {
            l.unlock();
            delete p;
            return nullptr;
        }
        g_pcap_handles.insert(p);
    }
    return p;
}

static CDECL PcapHandle *tt_pcap_open_offline_with_tstamp_precision(const char *fname, uint32_t precision, char *errbuf)
{
    if (precision != (uint32_t)PCAP_TSTAMP_PRECISION_MICRO && precision != (uint32_t)PCAP_TSTAMP_PRECISION_NANO) {
        set_err(errbuf, "unsupported timestamp precision");
        return nullptr;
    }
    std::string fcopy;
    if (!fname || !tt_peek_guest_astr(fname, fcopy)) { set_err(errbuf, "invalid filename"); return nullptr; }
    char *upath = tt_win_to_unix(fcopy.c_str());
    if (!upath) { set_err(errbuf, "invalid path"); return nullptr; }
    int fd;
    do { fd = ::open(upath, O_RDONLY | O_NONBLOCK | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    int e = fd < 0 ? errno : 0;
    free(upath);
    if (fd < 0) { set_err(errbuf, strerror(e)); return nullptr; }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        set_err(errbuf, "not a regular file");
        return nullptr;
    }
    int fl = ::fcntl(fd, F_GETFL, 0);
    if (fl >= 0) ::fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    FILE *fp = fdopen(fd, "rb");
    if (!fp) { e = errno; ::close(fd); set_err(errbuf, strerror(e)); return nullptr; }
    return open_offline_from_fp(fp, precision, nullptr, tt::Ref(), errbuf);
}

static CDECL PcapHandle *tt_pcap_open_offline(const char *fname, char *errbuf)
{
    return tt_pcap_open_offline_with_tstamp_precision(fname, PCAP_TSTAMP_PRECISION_MICRO, errbuf);
}

static CDECL PcapHandle *tt_pcap_hopen_offline_with_tstamp_precision(intptr_t osfd, uint32_t precision, char *errbuf)
{
    if (precision != (uint32_t)PCAP_TSTAMP_PRECISION_MICRO && precision != (uint32_t)PCAP_TSTAMP_PRECISION_NANO) {
        set_err(errbuf, "unsupported timestamp precision");
        return nullptr;
    }
    HANDLE h = (HANDLE)osfd;
    if (!h || h == INVALID_HANDLE_VALUE) { set_err(errbuf, "invalid file handle"); return nullptr; }
    tt::Ref obj(tt_handle_get(h, TT_OBJ_FILE));
    if (!obj) { set_err(errbuf, "invalid file handle"); return nullptr; }
    int host_fd = obj->u.file.fd;
    int dupfd = (host_fd >= 0) ? ::fcntl(host_fd, F_DUPFD_CLOEXEC, 0) : -1;
    int e = dupfd < 0 ? errno : 0;
    if (dupfd < 0) { set_err(errbuf, e ? strerror(e) : "invalid file descriptor"); return nullptr; }
    FILE *fp = fdopen(dupfd, "rb");
    if (!fp) { e = errno; ::close(dupfd); set_err(errbuf, strerror(e)); return nullptr; }
    return open_offline_from_fp(fp, precision, h, std::move(obj), errbuf);
}

static CDECL PcapHandle *tt_pcap_hopen_offline(intptr_t osfd, char *errbuf)
{
    return tt_pcap_hopen_offline_with_tstamp_precision(osfd, PCAP_TSTAMP_PRECISION_MICRO, errbuf);
}

static CDECL PcapHandle *tt_pcap_open_dead_with_tstamp_precision(int linktype, int snaplen, uint32_t precision)
{
    if (precision != (uint32_t)PCAP_TSTAMP_PRECISION_MICRO && precision != (uint32_t)PCAP_TSTAMP_PRECISION_NANO)
        return nullptr;
    PcapHandle *p = tt_pcap_open_dead(linktype, snaplen);
    if (!p) return nullptr;
    p->tstamp_prec = (int)precision;
    p->nano = (precision == (uint32_t)PCAP_TSTAMP_PRECISION_NANO);
    return p;
}

static CDECL PcapHandle *tt_pcap_create(const char *source, char *errbuf)
{
    std::string src;
    if (source && !tt_peek_guest_astr(source, src)) { set_err(errbuf, "invalid source"); return nullptr; }
    PcapHandle *p = new (std::nothrow) PcapHandle();
    if (!p) { set_err(errbuf, "out of memory"); return nullptr; }
    p->device = source ? src : "any";
    HostPcapApi &h = host_pcap();
    if (h.loaded && h.create) {
        char herr[PCAP_ERRBUF_SZ] = {};
        p->host = h.create(source ? src.c_str() : nullptr, herr);
        if (!p->host) {
            set_err(errbuf, herr);
            delete p;
            return nullptr;
        }
    }
    {
        tt::SysvScopedLock l(g_pcap_lock);
        if (!tt::try_hash_insert_probe(g_pcap_handles)) {
            l.unlock();
            if (p->host && h.close_fn) h.close_fn(p->host);
            delete p;
            set_err(errbuf, "out of memory");
            return nullptr;
        }
        g_pcap_handles.insert(p);
    }
    return p;
}

static CDECL PcapHandle *tt_pcap_open_live(const char *source, int snaplen, int promisc, int to_ms, char *errbuf)
{
    std::string src;
    if (source && !tt_peek_guest_astr(source, src)) { set_err(errbuf, "invalid source"); return nullptr; }
    HostPcapApi &h = host_pcap();
    if (h.loaded && h.open_live) {
        char herr[PCAP_ERRBUF_SZ] = {};
        void *hp = h.open_live(source ? src.c_str() : nullptr, snaplen, promisc, to_ms, herr);
        if (!hp) {
            set_err(errbuf, herr);
            return nullptr;
        }
        PcapHandle *p = new (std::nothrow) PcapHandle();
        if (!p) { h.close_fn(hp); set_err(errbuf, "out of memory"); return nullptr; }
        p->host = hp;
        p->activated = true;
        p->snaplen = snaplen;
        p->promisc = promisc;
        p->timeout_ms = to_ms;
        p->device = src;
        if (h.datalink) p->linktype = h.datalink(hp);
        {
            tt::SysvScopedLock l(g_pcap_lock);
            if (!tt::try_hash_insert_probe(g_pcap_handles)) {
                l.unlock();
                if (h.close_fn) h.close_fn(hp);
                delete p;
                set_err(errbuf, "out of memory");
                return nullptr;
            }
            g_pcap_handles.insert(p);
        }
        return p;
    }
    set_err(errbuf, "live capture requires libpcap and CAP_NET_RAW");
    return nullptr;
}

static CDECL PcapHandle *tt_pcap_open(const char *source, int snaplen, int flags, int read_timeout, void *auth, char *errbuf)
{
    (void)auth;
    std::string src;
    if (!source || !tt_peek_guest_astr(source, src)) { set_err(errbuf, "invalid source"); return nullptr; }
    std::string file_path;
    bool is_file = false;
    if (tt_file_url_to_win_path_u8(src, &file_path, nullptr, &is_file) && is_file)
        return tt_pcap_open_offline(file_path.c_str(), errbuf);
    const char *dev = src.c_str();
    if (!strncasecmp(dev, "rpcap://", 8)) dev += 8;
    return tt_pcap_open_live(dev, snaplen, (flags & 1) ? 1 : 0, read_timeout, errbuf);
}

static CDECL int tt_pcap_activate(PcapHandle *p)
{
    if (!p) return PCAP_ERROR;
    if (p->activated) return PCAP_ERROR_ACTIVATED;
    HostPcapApi &h = host_pcap();
    if (p->host && h.activate) {
        int r = h.activate(p->host);
        if (r >= 0) {
            p->activated = true;
            if (h.datalink) p->linktype = h.datalink(p->host);
        }
        return r;
    }
    snprintf(p->errbuf, sizeof(p->errbuf), "live capture not permitted");
    return PCAP_ERROR_PERM_DENIED;
}

static PcapHandle *g_retired_pcaps = nullptr;
static PcapHandle *g_deferred_winfp_pcaps = nullptr;

static void pcap_handle_close_host(PcapHandle *p)
{
    HostPcapApi &h = host_pcap();
    if (p->host && h.close_fn) { h.close_fn(p->host); p->host = nullptr; }
    if (p->fp) { fclose(p->fp); p->fp = nullptr; }
    if (p->owned_osfd) {
        if (p->owned_osfd_obj) tt_handle_close_if(p->owned_osfd, p->owned_osfd_obj.get());
        p->owned_osfd = nullptr;
        p->owned_osfd_obj = tt::Ref();
    }
    if (p->event_handle) {
        if (p->event_obj) tt_handle_close_if(p->event_handle, p->event_obj.get());
        p->event_handle = nullptr;
        p->event_obj = tt::Ref();
    }
}

static void pcap_handle_destroy(PcapHandle *p)
{
    pcap_handle_close_host(p);
    void *gfp = p->win_fp;
    p->win_fp = nullptr;
    delete p;
    if (gfp && !tt_unwind_ending && !tt_nosuspend && tt_thread_has_teb()) close_guest_fp(gfp);
}

static void reap_retired_pcaps_hook();
TT_RETIRE_DRAIN_HOOK(g_wpcap_drain_hook, reap_retired_pcaps_hook)

static void repush_retired_pcaps(void *p)
{
    auto *list = static_cast<PcapHandle *>(p);
    if (!list) return;
    PcapHandle *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    PcapHandle *h = __atomic_load_n(&g_retired_pcaps, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_pcaps, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_wpcap_drain_hook);
}

/* Host-only retire drain hook: never invokes guest CRT msvcrt!fclose inside tt_retire_obj_drain(). */
static void reap_retired_pcaps_hook()
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_pcaps, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_wpcap_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_pcaps, /*at_end=*/true);
    PcapHandle *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_pcaps, (PcapHandle *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        PcapHandle *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        pcap_handle_close_host(cur);
        if (cur->win_fp) {
            tt::SysvScopedLock l(g_pcap_lock);
            cur->next_retired = g_deferred_winfp_pcaps;
            __atomic_store_n(&g_deferred_winfp_pcaps, cur, __ATOMIC_RELEASE);
        } else {
            delete cur;
        }
    }
    repush.end();
}

static void reap_retired_pcaps()
{
    reap_retired_pcaps_hook();
    if (__builtin_expect(!__atomic_load_n(&g_deferred_winfp_pcaps, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_unwind_ending || tt_nosuspend != 0 || !tt_thread_has_teb(), 0)) return;
    for (;;) {
        PcapHandle *p = nullptr;
        {
            tt::SysvScopedLock l(g_pcap_lock);
            p = g_deferred_winfp_pcaps;
            if (p) __atomic_store_n(&g_deferred_winfp_pcaps, p->next_retired, __ATOMIC_RELEASE);
        }
        if (!p) break;
        void *gfp = p->win_fp;
        p->win_fp = nullptr;
        delete p;
        if (gfp) close_guest_fp(gfp);
    }
}

static void pcap_handle_release(void *vp)
{
    PcapHandle *p = (PcapHandle *)vp;
    if (!p) return;
    if (p->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
        if (tt_unwind_ending || tt_nosuspend) {
            PcapHandle *head = __atomic_load_n(&g_retired_pcaps, __ATOMIC_RELAXED);
            do { p->next_retired = head; }
            while (!__atomic_compare_exchange_n(&g_retired_pcaps, &head, p, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
            tt_retire_drain_mark(&g_wpcap_drain_hook);
        } else {
            pcap_handle_destroy(p);
        }
    }
}

static bool pcap_handle_pin(PcapHandle *p, tt::UnwindUndo &pin)
{
    reap_retired_pcaps();
    if (!p) return false;
    tt::SysvScopedLock l(g_pcap_lock);
    if (g_pcap_handles.find(p) == g_pcap_handles.end()) return false;
    p->refs.fetch_add(1, std::memory_order_relaxed);
    pin.held(p);
    return true;
}

struct PcapReleaseOnReturn {
    tt::UnwindUndo &undo;
    PcapHandle *p;
    ~PcapReleaseOnReturn() {
        tt_nosuspend_enter();
        undo.end();
        bool last = p->refs.fetch_sub(1, std::memory_order_acq_rel) == 1;
        tt_nosuspend_leave();
        if (last) pcap_handle_destroy(p);
    }
};

static CDECL void tt_pcap_close(PcapHandle *p)
{
    reap_retired_pcaps();
    if (!p) return;
    { tt::SysvScopedLock l(g_pcap_lock); if (!g_pcap_handles.erase(p)) return; }
    p->closed.store(true, std::memory_order_release);
    p->break_loop.store(true, std::memory_order_release);
    HostPcapApi &h = host_pcap();
    if (p->host && h.breakloop) {
        p->host_break_pending.store(true, std::memory_order_release);
        h.breakloop(p->host);
    }
    pcap_handle_release(p);
}

static CDECL void tt_pcap_breakloop(PcapHandle *p)
{
    if (!p) return;
    p->break_loop.store(true, std::memory_order_release);
    HostPcapApi &h = host_pcap();
    if (p->host && h.breakloop) {
        p->host_break_pending.store(true, std::memory_order_release);
        h.breakloop(p->host);
    }
}

static CDECL int tt_pcap_bufsize(PcapHandle *p) { return p ? p->bufsize : PCAP_ERROR; }

static CDECL int tt_pcap_can_set_rfmon(PcapHandle *p)
{
    if (!p) return PCAP_ERROR;
    HostPcapApi &h = host_pcap();
    if (p->host && h.can_set_rfmon) return h.can_set_rfmon(p->host);
    return 0;
}

static CDECL int tt_pcap_datalink(PcapHandle *p)
{
    if (!p) return PCAP_ERROR;
    HostPcapApi &h = host_pcap();
    if (p->host && h.datalink) return h.datalink(p->host);
    return p->linktype;
}

static CDECL int tt_pcap_set_datalink(PcapHandle *p, int dlt)
{
    if (!p) return PCAP_ERROR;
    HostPcapApi &h = host_pcap();
    if (p->host && h.set_datalink) {
        int r = h.set_datalink(p->host, dlt);
        if (r == 0) p->linktype = dlt;
        return r;
    }
    p->linktype = dlt;
    return 0;
}

static CDECL int tt_pcap_datalink_name_to_val(const char *name)
{
    size_t nlen = 0;
    char buf[256];
    if (!name || !tt_safe_cstrnlen(name, sizeof(buf), &nlen) || !tt_peek_copy(buf, name, nlen))
        return PCAP_ERROR;
    buf[nlen] = '\0';
    for (const auto &d : kDatalinks)
        if (!tt_ascii_strcasecmp(d.name, buf)) return d.val;
    return PCAP_ERROR;
}

static CDECL const char *tt_pcap_datalink_val_to_name(int dlt)
{
    for (const auto &d : kDatalinks)
        if (d.val == dlt) return pcap_guest_const_str(d.name);
    return nullptr;
}

static CDECL const char *tt_pcap_datalink_val_to_description(int dlt)
{
    for (const auto &d : kDatalinks)
        if (d.val == dlt) return pcap_guest_const_str(d.desc);
    return nullptr;
}

static CDECL int tt_pcap_list_datalinks(PcapHandle *p, int **dlt_buf)
{
    if (!p || !dlt_buf || !tt_mem_writable(dlt_buf, sizeof(int *))) return PCAP_ERROR;
    HostPcapApi &h = host_pcap();
    if (p->host && h.list_datalinks && h.free_datalinks) {
        int *hbuf = nullptr;
        int n = h.list_datalinks(p->host, &hbuf);
        if (n < 0) return n;
        int *copy = (int *)tt_heap_alloc((n > 0 ? (size_t)n : 1u) * sizeof(int), false);
        if (!copy) { h.free_datalinks(hbuf); return PCAP_ERROR; }
        if (n > 0 && hbuf) memcpy(copy, hbuf, (size_t)n * sizeof(int));
        h.free_datalinks(hbuf);
        {
            tt::SysvScopedLock l(g_pcap_lock);
            if (!tt::try_hash_insert_probe(g_pcap_datalinks)) {
                l.unlock();
                tt_heap_free(copy);
                return PCAP_ERROR;
            }
            g_pcap_datalinks.insert(copy);
        }
        if (!tt_probe_poke_copy(dlt_buf, &copy, sizeof copy)) {
            bool owned = false;
            { tt::SysvScopedLock l(g_pcap_lock); owned = g_pcap_datalinks.erase(copy) != 0; }
            if (owned) tt_heap_free(copy);
            return PCAP_ERROR;
        }
        return n;
    }
    int *copy = (int *)tt_heap_alloc(sizeof(int), false);
    if (!copy) return PCAP_ERROR;
    copy[0] = p->linktype;
    {
        tt::SysvScopedLock l(g_pcap_lock);
        if (!tt::try_hash_insert_probe(g_pcap_datalinks)) {
            l.unlock();
            tt_heap_free(copy);
            return PCAP_ERROR;
        }
        g_pcap_datalinks.insert(copy);
    }
    if (!tt_probe_poke_copy(dlt_buf, &copy, sizeof copy)) {
        bool owned = false;
        { tt::SysvScopedLock l(g_pcap_lock); owned = g_pcap_datalinks.erase(copy) != 0; }
        if (owned) tt_heap_free(copy);
        return PCAP_ERROR;
    }
    return 1;
}

static CDECL void tt_pcap_free_datalinks(int *dlt_list)
{
    if (!dlt_list) return;
    { tt::ScopedLock l(g_pcap_lock); if (!g_pcap_datalinks.erase(dlt_list)) return; }
    tt_heap_free(dlt_list);
}

static CDECL int tt_pcap_list_tstamp_types(PcapHandle *p, int **tstamp_typesp)
{
    if (!p || !tstamp_typesp || !tt_mem_writable(tstamp_typesp, sizeof(int *))) return PCAP_ERROR;
    HostPcapApi &h = host_pcap();
    if (p->host && h.list_tstamp_types && h.free_tstamp_types) {
        int *hbuf = nullptr;
        int n = h.list_tstamp_types(p->host, &hbuf);
        if (n < 0) return n;
        int *copy = (int *)tt_heap_alloc((n > 0 ? (size_t)n : 1u) * sizeof(int), false);
        if (!copy) { h.free_tstamp_types(hbuf); return PCAP_ERROR; }
        if (n > 0 && hbuf) memcpy(copy, hbuf, (size_t)n * sizeof(int));
        h.free_tstamp_types(hbuf);
        {
            tt::SysvScopedLock l(g_pcap_lock);
            if (!tt::try_hash_insert_probe(g_pcap_tstamptypes)) {
                l.unlock();
                tt_heap_free(copy);
                return PCAP_ERROR;
            }
            g_pcap_tstamptypes.insert(copy);
        }
        if (!tt_probe_poke_copy(tstamp_typesp, &copy, sizeof copy)) {
            bool owned = false;
            { tt::SysvScopedLock l(g_pcap_lock); owned = g_pcap_tstamptypes.erase(copy) != 0; }
            if (owned) tt_heap_free(copy);
            return PCAP_ERROR;
        }
        return n;
    }
    int *copy = (int *)tt_heap_alloc(sizeof(int), false);
    if (!copy) return PCAP_ERROR;
    copy[0] = PCAP_TSTAMP_HOST;
    {
        tt::SysvScopedLock l(g_pcap_lock);
        if (!tt::try_hash_insert_probe(g_pcap_tstamptypes)) {
            l.unlock();
            tt_heap_free(copy);
            return PCAP_ERROR;
        }
        g_pcap_tstamptypes.insert(copy);
    }
    if (!tt_probe_poke_copy(tstamp_typesp, &copy, sizeof copy)) {
        bool owned = false;
        { tt::SysvScopedLock l(g_pcap_lock); owned = g_pcap_tstamptypes.erase(copy) != 0; }
        if (owned) tt_heap_free(copy);
        return PCAP_ERROR;
    }
    return 1;
}

static CDECL void tt_pcap_free_tstamp_types(int *tstamp_types)
{
    if (!tstamp_types) return;
    { tt::ScopedLock l(g_pcap_lock); if (!g_pcap_tstamptypes.erase(tstamp_types)) return; }
    tt_heap_free(tstamp_types);
}

static CDECL int tt_pcap_tstamp_type_name_to_val(const char *name)
{
    size_t nlen = 0;
    char buf[256];
    if (!name || !tt_safe_cstrnlen(name, sizeof(buf), &nlen) || !tt_peek_copy(buf, name, nlen))
        return PCAP_ERROR;
    buf[nlen] = '\0';
    for (const auto &t : kTstampTypes)
        if (!tt_ascii_strcasecmp(t.name, buf)) return t.val;
    return PCAP_ERROR;
}

static CDECL const char *tt_pcap_tstamp_type_val_to_name(int tstamp_type)
{
    for (const auto &t : kTstampTypes)
        if (t.val == tstamp_type) return pcap_guest_const_str(t.name);
    return nullptr;
}

static CDECL const char *tt_pcap_tstamp_type_val_to_description(int tstamp_type)
{
    for (const auto &t : kTstampTypes)
        if (t.val == tstamp_type) return pcap_guest_const_str(t.desc);
    return nullptr;
}

static CDECL int tt_pcap_set_snaplen(PcapHandle *p, int snaplen)
{
    if (!p) return PCAP_ERROR;
    if (p->activated) return PCAP_ERROR_ACTIVATED;
    p->snaplen = snaplen;
    HostPcapApi &h = host_pcap();
    return (p->host && h.set_snaplen) ? h.set_snaplen(p->host, snaplen) : 0;
}

static CDECL int tt_pcap_set_promisc(PcapHandle *p, int promisc)
{
    if (!p) return PCAP_ERROR;
    if (p->activated) return PCAP_ERROR_ACTIVATED;
    p->promisc = promisc;
    HostPcapApi &h = host_pcap();
    return (p->host && h.set_promisc) ? h.set_promisc(p->host, promisc) : 0;
}

static CDECL int tt_pcap_set_rfmon(PcapHandle *p, int rfmon)
{
    if (!p) return PCAP_ERROR;
    if (p->activated) return PCAP_ERROR_ACTIVATED;
    p->rfmon = rfmon;
    HostPcapApi &h = host_pcap();
    return (p->host && h.set_rfmon) ? h.set_rfmon(p->host, rfmon) : 0;
}

static CDECL int tt_pcap_set_timeout(PcapHandle *p, int to_ms)
{
    if (!p) return PCAP_ERROR;
    if (p->activated) return PCAP_ERROR_ACTIVATED;
    p->timeout_ms = to_ms;
    HostPcapApi &h = host_pcap();
    return (p->host && h.set_timeout) ? h.set_timeout(p->host, to_ms) : 0;
}

static CDECL int tt_pcap_set_buffer_size(PcapHandle *p, int buffer_size)
{
    if (!p) return PCAP_ERROR;
    if (p->activated) return PCAP_ERROR_ACTIVATED;
    p->bufsize = buffer_size;
    HostPcapApi &h = host_pcap();
    return (p->host && h.set_buffer_size) ? h.set_buffer_size(p->host, buffer_size) : 0;
}

static CDECL int tt_pcap_setbuff(PcapHandle *p, int dim)
{
    if (!p || dim <= 0) return PCAP_ERROR;
    p->bufsize = dim;
    return 0;
}

static CDECL int tt_pcap_set_immediate_mode(PcapHandle *p, int mode)
{
    if (!p) return PCAP_ERROR;
    if (p->activated) return PCAP_ERROR_ACTIVATED;
    p->immediate = mode;
    HostPcapApi &h = host_pcap();
    return (p->host && h.set_immediate_mode) ? h.set_immediate_mode(p->host, mode) : 0;
}

static CDECL int tt_pcap_set_tstamp_type(PcapHandle *p, int tstamp_type)
{
    if (!p) return PCAP_ERROR;
    if (p->activated) return PCAP_ERROR_ACTIVATED;
    p->tstamp_type = tstamp_type;
    HostPcapApi &h = host_pcap();
    return (p->host && h.set_tstamp_type) ? h.set_tstamp_type(p->host, tstamp_type) : 0;
}

static CDECL int tt_pcap_set_tstamp_precision(PcapHandle *p, int precision)
{
    if (!p) return PCAP_ERROR;
    if (p->activated) return PCAP_ERROR_ACTIVATED;
    if (precision != PCAP_TSTAMP_PRECISION_MICRO && precision != PCAP_TSTAMP_PRECISION_NANO)
        return PCAP_ERROR_TSTAMP_PRECISION_NOTSUP;
    p->tstamp_prec = precision;
    HostPcapApi &h = host_pcap();
    return (p->host && h.set_tstamp_precision) ? h.set_tstamp_precision(p->host, precision) : 0;
}

static CDECL int tt_pcap_get_tstamp_precision(PcapHandle *p)
{
    if (!p) return PCAP_ERROR;
    HostPcapApi &h = host_pcap();
    if (p->host && h.get_tstamp_precision) return h.get_tstamp_precision(p->host);
    return p->tstamp_prec;
}

static CDECL int tt_pcap_snapshot(PcapHandle *p)
{
    if (!p) return PCAP_ERROR;
    HostPcapApi &h = host_pcap();
    if (p->host && h.snapshot) return h.snapshot(p->host);
    return p->snaplen;
}

static CDECL int tt_pcap_major_version(PcapHandle *p) { return p ? p->major_ver : 0; }
static CDECL int tt_pcap_minor_version(PcapHandle *p) { return p ? p->minor_ver : 0; }

static CDECL char *tt_pcap_geterr(PcapHandle *p)
{
    if (!p) return (char *)pcap_guest_const_str("null pcap handle");
    HostPcapApi &h = host_pcap();
    const char *src = (p->host && h.geterr) ? h.geterr(p->host) : p->errbuf;
    char *dst = p->ensure_guest_errbuf();
    if (!dst) return nullptr;
    snprintf(dst, PCAP_ERRBUF_SZ, "%s", src ? src : "");
    return dst;
}

static CDECL int tt_pcap_getnonblock(PcapHandle *p, char *errbuf)
{
    if (!p) { set_err(errbuf, "null handle"); return PCAP_ERROR; }
    HostPcapApi &h = host_pcap();
    if (p->host && h.getnonblock) {
        char herr[PCAP_ERRBUF_SZ] = {};
        int r = h.getnonblock(p->host, herr);
        if (r < 0) set_err(errbuf, herr);
        return r;
    }
    return p->nonblock;
}

static CDECL int tt_pcap_setnonblock(PcapHandle *p, int nonblock, char *errbuf)
{
    if (!p) { set_err(errbuf, "null handle"); return PCAP_ERROR; }
    p->nonblock = nonblock ? 1 : 0;
    HostPcapApi &h = host_pcap();
    if (p->host && h.setnonblock) {
        char herr[PCAP_ERRBUF_SZ] = {};
        int r = h.setnonblock(p->host, nonblock, herr);
        if (r < 0) set_err(errbuf, herr);
        return r;
    }
    return 0;
}

static CDECL int tt_pcap_compile(PcapHandle *p, win_bpf_program *fp, const char *str, int optimize, uint32_t netmask)
{
    if (!p || !fp || !tt_mem_writable(fp, sizeof(win_bpf_program))) return PCAP_ERROR;
    std::string expr;
    if (str && !tt_peek_guest_astr(str, expr)) return PCAP_ERROR;
    fp->bf_len = 0;
    fp->bf_insns = nullptr;
    HostPcapApi &h = host_pcap();
    if (p->host && h.compile && h.freecode) {
        win_bpf_program tmp = {};
        if (h.compile(p->host, &tmp, expr.c_str(), optimize, netmask) == 0) {
            if (tmp.bf_len <= MAX_BPF_INSNS) {
                win_bpf_insn *copy = (win_bpf_insn *)tt_heap_alloc((tmp.bf_len ? (size_t)tmp.bf_len : 1u) * sizeof(win_bpf_insn), false);
                if (copy) {
                    if (tmp.bf_len && tmp.bf_insns) memcpy(copy, tmp.bf_insns, (size_t)tmp.bf_len * sizeof(win_bpf_insn));
                    {
                        tt::SysvScopedLock l(g_pcap_lock);
                        if (!tt::try_hash_insert_probe(g_pcap_bpf_insns)) {
                            l.unlock();
                            tt_heap_free(copy);
                            h.freecode(&tmp);
                            return PCAP_ERROR;
                        }
                        g_pcap_bpf_insns.insert(copy);
                    }
                    fp->bf_len = tmp.bf_len;
                    fp->bf_insns = copy;
                    h.freecode(&tmp);
                    return 0;
                }
            }
            h.freecode(&tmp);
        }
    }
    std::vector<win_bpf_insn> insns;
    std::string err;
    if (!compile_builtin_bpf(p->linktype, p->snaplen, expr.c_str(), insns, err)) {
        snprintf(p->errbuf, sizeof(p->errbuf), "%s", err.c_str());
        return PCAP_ERROR;
    }
    win_bpf_insn *copy = (win_bpf_insn *)tt_heap_alloc((insns.empty() ? 1u : insns.size()) * sizeof(win_bpf_insn), false);
    if (!copy) return PCAP_ERROR;
    if (!insns.empty()) memcpy(copy, insns.data(), insns.size() * sizeof(win_bpf_insn));
    {
        tt::SysvScopedLock l(g_pcap_lock);
        if (!tt::try_hash_insert_probe(g_pcap_bpf_insns)) {
            l.unlock();
            tt_heap_free(copy);
            return PCAP_ERROR;
        }
        g_pcap_bpf_insns.insert(copy);
    }
    fp->bf_len = (uint32_t)insns.size();
    fp->bf_insns = copy;
    return 0;
}

static CDECL void tt_pcap_freecode(win_bpf_program *fp)
{
    win_bpf_program fp_snap{};
    if (!fp || !tt_mem_writable(fp, sizeof(win_bpf_program)) || !tt_peek_copy(&fp_snap, fp, sizeof(fp_snap))) return;
    void *insns = fp_snap.bf_insns;
    bool owned = false;
    if (insns) { tt::SysvScopedLock l(g_pcap_lock); owned = (g_pcap_bpf_insns.erase(insns) != 0); }
    if (owned) tt_heap_free(insns);
    win_bpf_program zero{};
    (void)tt_poke_copy(fp, &zero, sizeof(zero));
}

static CDECL int tt_pcap_setfilter(PcapHandle *p, win_bpf_program *fp)
{
    win_bpf_program fp_snap{};
    if (!p || !fp || !tt_mem_readable(fp, sizeof(win_bpf_program)) || !tt_peek_copy(&fp_snap, fp, sizeof(fp_snap)))
        return PCAP_ERROR;
    if (fp_snap.bf_len > MAX_BPF_INSNS) return PCAP_ERROR;
    std::vector<win_bpf_insn> filter_snap;
    if (fp_snap.bf_len) {
        size_t bytes = (size_t)fp_snap.bf_len * sizeof(win_bpf_insn);
        if (!fp_snap.bf_insns || !tt_mem_readable(fp_snap.bf_insns, bytes)) return PCAP_ERROR;
        if (!tt::try_vec_grow(filter_snap, fp_snap.bf_len)) return PCAP_ERROR;
        filter_snap.resize(fp_snap.bf_len);
        if (!tt_peek_copy(filter_snap.data(), fp_snap.bf_insns, bytes)) return PCAP_ERROR;
    }
    p->filter = std::move(filter_snap);
    HostPcapApi &h = host_pcap();
    if (p->host && h.setfilter) {
        win_bpf_program host_fp = { (uint32_t)p->filter.size(), p->filter.empty() ? nullptr : p->filter.data() };
        return h.setfilter(p->host, &host_fp);
    }
    return 0;
}

static CDECL int tt_pcap_offline_filter(const win_bpf_program *fp, const win_pcap_pkthdr *h, const uint8_t *pkt)
{
    if (!fp || !h || !tt_mem_readable(fp, sizeof(win_bpf_program)) || !tt_mem_readable(h, sizeof(win_pcap_pkthdr)))
        return 0;
    win_bpf_program fp_snap{};
    win_pcap_pkthdr h_snap{};
    memcpy(&fp_snap, fp, sizeof(fp_snap));
    memcpy(&h_snap, h, sizeof(h_snap));
    if (fp_snap.bf_len > MAX_BPF_INSNS) return 0;
    if (fp_snap.bf_len && (!fp_snap.bf_insns || !tt_mem_readable(fp_snap.bf_insns, (size_t)fp_snap.bf_len * sizeof(win_bpf_insn))))
        return 0;
    if (h_snap.caplen > 0 && (!pkt || !tt_mem_readable(pkt, h_snap.caplen)))
        return 0;
    return (int)bpf_exec(fp_snap.bf_insns, fp_snap.bf_len, pkt, h_snap.len, h_snap.caplen);
}

static CDECL int tt_pcap_next_ex(PcapHandle *p, win_pcap_pkthdr **pkt_header, const uint8_t **pkt_data)
{
    if (!p || !pkt_header || !pkt_data ||
        !tt_mem_writable(pkt_header, sizeof(win_pcap_pkthdr *)) ||
        !tt_mem_writable(pkt_data, sizeof(const uint8_t *)))
        return PCAP_ERROR;
    HostPcapApi &h = host_pcap();
    if (p->host && h.next_ex) {
        host_pcap_pkthdr *hh = nullptr;
        const uint8_t *hd = nullptr;
        int r;
        for (;;) {
            r = h.next_ex(p->host, &hh, &hd);
            if (r == -2 && !p->break_loop.load(std::memory_order_acquire) &&
                p->host_break_pending.exchange(false, std::memory_order_acq_rel))
                continue;
            break;
        }
        if (r == 1 && hh) {
            win_pcap_pkthdr *ghdr = p->ensure_guest_hdr();
            uint8_t *gb = p->ensure_guest_pkt(hh->caplen);
            if (!ghdr || !gb) return PCAP_ERROR;
            ghdr->ts.tv_sec = (int32_t)hh->ts.tv_sec;
            ghdr->ts.tv_usec = (int32_t)hh->ts.tv_usec;
            ghdr->caplen = hh->caplen;
            ghdr->len = hh->len;
            if (hh->caplen && hd) memcpy(gb, hd, hh->caplen);
            *pkt_header = ghdr;
            *pkt_data = gb;
        }
        return r;
    }
    if (p->is_offline) return read_offline_packet(p, pkt_header, pkt_data);
    return PCAP_ERROR;
}

static CDECL const uint8_t *tt_pcap_next(PcapHandle *p, win_pcap_pkthdr *h)
{
    if (!p || !h || !tt_mem_writable(h, sizeof(win_pcap_pkthdr))) return nullptr;
    win_pcap_pkthdr *hp = nullptr;
    const uint8_t *data = nullptr;
    if (tt_pcap_next_ex(p, &hp, &data) == 1 && hp) {
        *h = *hp;
        return data;
    }
    return nullptr;
}

static CDECL int tt_pcap_dispatch(PcapHandle *p, int cnt, win_pcap_handler callback, uint8_t *user)
{
    if (!p || !tt_code_callable((const void *)callback)) return PCAP_ERROR;
    tt::UnwindUndo pin(nullptr, pcap_handle_release, true);
    if (!pcap_handle_pin(p, pin)) return PCAP_ERROR;
    PcapReleaseOnReturn rel{ pin, p };
    p->break_loop.store(false, std::memory_order_release);
    if (p->closed.load(std::memory_order_acquire)) return PCAP_ERROR;
    HostPcapApi &h = host_pcap();
    if (p->host && h.next_ex) {
        int n = 0;
        int limit = cnt > 0 ? cnt : 64;
        while (n < limit) {
            if (p->break_loop.load(std::memory_order_acquire) || p->closed.load(std::memory_order_acquire))
                return n > 0 ? n : PCAP_ERROR_BREAK;
            host_pcap_pkthdr *hh = nullptr;
            const uint8_t *hd = nullptr;
            int r = h.next_ex(p->host, &hh, &hd);
            if (r == 0) break;
            if (r == -2) {
                if (p->break_loop.load(std::memory_order_acquire) || p->closed.load(std::memory_order_acquire)) {
                    p->host_break_pending.store(false, std::memory_order_release);
                    return n > 0 ? n : PCAP_ERROR_BREAK;
                }
                if (p->host_break_pending.exchange(false, std::memory_order_acq_rel))
                    continue;
                return n;
            }
            if (r < 0) return r;
            if (hh) {
                win_pcap_pkthdr wh;
                wh.ts.tv_sec = (int32_t)hh->ts.tv_sec;
                wh.ts.tv_usec = (int32_t)hh->ts.tv_usec;
                wh.caplen = hh->caplen;
                wh.len = hh->len;
                if (!invoke_pcap_cb(callback, user, wh, hd)) return PCAP_ERROR;
                n++;
            }
        }
        return n;
    }
    if (p->host && h.dispatch) {
        TrampolineCtx ctx = { callback, user };
        return h.dispatch(p->host, cnt, host_to_win_trampoline, (uint8_t *)&ctx);
    }
    if (p->is_offline) {
        int n = 0;
        while (cnt <= 0 || n < cnt) {
            if (p->break_loop.load(std::memory_order_acquire) || p->closed.load(std::memory_order_acquire))
                return n > 0 ? n : PCAP_ERROR_BREAK;
            win_pcap_pkthdr *hp = nullptr;
            const uint8_t *data = nullptr;
            int r = read_offline_packet(p, &hp, &data);
            if (r == -2) break;
            if (r < 0) return r;
            if (!hp || !invoke_pcap_cb(callback, user, *hp, data)) return PCAP_ERROR;
            n++;
        }
        return n;
    }
    return PCAP_ERROR;
}

static CDECL int tt_pcap_loop(PcapHandle *p, int cnt, win_pcap_handler callback, uint8_t *user)
{
    if (!p || !tt_code_callable((const void *)callback)) return PCAP_ERROR;
    tt::UnwindUndo pin(nullptr, pcap_handle_release, true);
    if (!pcap_handle_pin(p, pin)) return PCAP_ERROR;
    PcapReleaseOnReturn rel{ pin, p };
    p->break_loop.store(false, std::memory_order_release);
    if (p->closed.load(std::memory_order_acquire)) return PCAP_ERROR;
    HostPcapApi &h = host_pcap();
    if (p->host && h.next_ex) {
        int n = 0;
        while (cnt <= 0 || n < cnt) {
            if (p->break_loop.load(std::memory_order_acquire) || p->closed.load(std::memory_order_acquire)) return PCAP_ERROR_BREAK;
            host_pcap_pkthdr *hh = nullptr;
            const uint8_t *hd = nullptr;
            int r = h.next_ex(p->host, &hh, &hd);
            if (r == 0) continue;
            if (r == -2) {
                if (p->break_loop.load(std::memory_order_acquire) || p->closed.load(std::memory_order_acquire)) {
                    p->host_break_pending.store(false, std::memory_order_release);
                    return PCAP_ERROR_BREAK;
                }
                if (p->host_break_pending.exchange(false, std::memory_order_acq_rel))
                    continue;
                return 0;
            }
            if (r < 0) return r;
            if (hh) {
                win_pcap_pkthdr wh;
                wh.ts.tv_sec = (int32_t)hh->ts.tv_sec;
                wh.ts.tv_usec = (int32_t)hh->ts.tv_usec;
                wh.caplen = hh->caplen;
                wh.len = hh->len;
                if (!invoke_pcap_cb(callback, user, wh, hd)) return PCAP_ERROR;
                n++;
            }
        }
        return 0;
    }
    if (p->host && h.loop) {
        TrampolineCtx ctx = { callback, user };
        return h.loop(p->host, cnt, host_to_win_trampoline, (uint8_t *)&ctx);
    }
    if (p->is_offline) {
        int n = 0;
        while (cnt <= 0 || n < cnt) {
            if (p->break_loop.load(std::memory_order_acquire) || p->closed.load(std::memory_order_acquire)) return PCAP_ERROR_BREAK;
            win_pcap_pkthdr *hp = nullptr;
            const uint8_t *data = nullptr;
            int r = read_offline_packet(p, &hp, &data);
            if (r == -2) return 0;
            if (r < 0) return r;
            if (!hp || !invoke_pcap_cb(callback, user, *hp, data)) return PCAP_ERROR;
            n++;
        }
        return 0;
    }
    return PCAP_ERROR;
}

static CDECL PcapDumper *tt_pcap_dump_open(PcapHandle *p, const char *fname)
{
    std::string fcopy;
    if (!p || !fname || !tt_peek_guest_astr(fname, fcopy)) return nullptr;
    FILE *fp = nullptr;
    int e = 0;
    if (fcopy == "-") {
        fp = stdout;
    } else {
        char *upath = tt_win_to_unix(fcopy.c_str());
        if (!upath) { snprintf(p->errbuf, sizeof(p->errbuf), "invalid path"); return nullptr; }
        DWORD err;
        int fd = tt_save_open(fcopy.c_str(), upath, 0x40000000u /* GENERIC_WRITE */, 2 /* CREATE_ALWAYS */, &err);
        e = fd < 0 ? errno : 0;
        free(upath);
        if (fd >= 0) {
            struct stat st{};
            if (::fstat(fd, &st) != 0 || !(S_ISREG(st.st_mode) || S_ISCHR(st.st_mode) /* NUL, CON */)) {
                ::close(fd);
                snprintf(p->errbuf, sizeof(p->errbuf), "not a regular file");
                return nullptr;
            }
            fp = fdopen(fd, "wb");
            if (!fp) { e = errno; ::close(fd); }
        }
    }
    if (!fp) { snprintf(p->errbuf, sizeof(p->errbuf), "%s", strerror(e)); return nullptr; }
    uint32_t magic = (p->tstamp_prec == PCAP_TSTAMP_PRECISION_NANO) ? 0xA1B23C4Du : 0xA1B2C3D4u;
    uint32_t hdr[6] = {
        magic,
        (2u) | (4u << 16),
        0u,
        0u,
        (uint32_t)(p->snaplen > 0 ? p->snaplen : 65535),
        (uint32_t)p->linktype
    };
    if (fwrite(hdr, 4, 6, fp) != 6) {
        if (fp != stdout) fclose(fp);
        return nullptr;
    }
    PcapDumper *d = new (std::nothrow) PcapDumper();
    if (!d) { if (fp != stdout) fclose(fp); return nullptr; }
    d->fp = fp;
    {
        tt::SysvScopedLock l(g_pcap_lock);
        if (!tt::try_hash_insert_probe(g_pcap_dumpers)) {
            l.unlock();
            if (fp != stdout) fclose(fp);
            delete d;
            return nullptr;
        }
        g_pcap_dumpers.insert(d);
    }
    return d;
}

static CDECL void tt_pcap_dump(uint8_t *user, const win_pcap_pkthdr *h, const uint8_t *sp)
{
    PcapDumper *d = (PcapDumper *)user;
    if (!is_live_dumper<true>(d) || !d->fp || !h || !tt_mem_readable(h, sizeof(win_pcap_pkthdr))) return;
    win_pcap_pkthdr hdr{};
    memcpy(&hdr, h, sizeof(hdr));
    if (hdr.caplen && (!sp || !tt_mem_readable(sp, hdr.caplen))) return;
    uint32_t rec[4] = { (uint32_t)hdr.ts.tv_sec, (uint32_t)hdr.ts.tv_usec, hdr.caplen, hdr.len };
    fwrite(rec, 4, 4, d->fp);
    if (hdr.caplen) fwrite(sp, 1, hdr.caplen, d->fp);
    fflush(d->fp);
}

static CDECL void tt_pcap_dump_close(PcapDumper *d)
{
    if (!d) return;
    { tt::ScopedLock l(g_pcap_lock); if (!g_pcap_dumpers.erase(d)) return; }
    if (d->win_fp) close_guest_fp(d->win_fp);
    if (d->fp && d->fp != stdout) fclose(d->fp);
    if (d->owned_osfd && d->owned_osfd_obj) tt_handle_close_if(d->owned_osfd, d->owned_osfd_obj.get());
    delete d;
}

static CDECL int tt_pcap_sendpacket(PcapHandle *p, const uint8_t *buf, int size)
{
    if (!p || !buf || size < 0 || (size > 0 && !tt_mem_readable(buf, (size_t)size))) return PCAP_ERROR;
    HostPcapApi &h = host_pcap();
    if (p->host && h.sendpacket) return h.sendpacket(p->host, buf, size);
    snprintf(p->errbuf, sizeof(p->errbuf), "sendpacket not supported on dead/offline handle");
    return PCAP_ERROR;
}

static CDECL int tt_pcap_stats(PcapHandle *p, win_pcap_stat *ps)
{
    if (!p || !ps || !tt_mem_writable(ps, sizeof(win_pcap_stat))) return PCAP_ERROR;
    memset(ps, 0, sizeof(*ps));
    HostPcapApi &h = host_pcap();
    if (p->host && h.stats) {
        host_pcap_stat hs{};
        int r = h.stats(p->host, &hs);
        if (r == 0) {
            ps->ps_recv = hs.ps_recv;
            ps->ps_drop = hs.ps_drop;
            ps->ps_ifdrop = hs.ps_ifdrop;
        }
        return r;
    }
    ps->ps_recv = p->stat_recv;
    ps->ps_drop = p->stat_drop;
    return 0;
}

static CDECL int tt_pcap_parsesrcstr(const char *source, int *type, char *host, char *port, char *name, char *errbuf)
{
    std::string src;
    if (!source || !tt_peek_guest_astr(source, src)) { set_err(errbuf, "invalid source"); return PCAP_ERROR; }
    auto set_str = [](char *dst, const char *val) {
        if (dst && tt_mem_writable(dst, 256)) snprintf(dst, 256, "%s", val);
    };
    if (host && tt_mem_writable(host, 1)) host[0] = '\0';
    if (port && tt_mem_writable(port, 1)) port[0] = '\0';
    if (name && tt_mem_writable(name, 1)) name[0] = '\0';
    std::string file_path;
    bool is_file = false;
    if (tt_file_url_to_win_path_u8(src, &file_path, nullptr, &is_file) && is_file) {
        if (type && tt_mem_writable(type, sizeof(int))) *type = 1; /* PCAP_SRC_FILE */
        set_str(name, file_path.c_str());
        return 0;
    }
    if (!strncasecmp(src.c_str(), "rpcap://", 8)) {
        const char *rest = src.c_str() + 8;
        if (rest[0] == '/' || rest[0] == '\0' || (!strchr(rest, '/') && !strchr(rest, ':'))) {
            if (type && tt_mem_writable(type, sizeof(int))) *type = 2; /* PCAP_SRC_IFLOCAL */
            set_str(name, rest[0] == '/' ? rest + 1 : rest);
        } else {
            if (type && tt_mem_writable(type, sizeof(int))) *type = 3; /* PCAP_SRC_IFREMOTE */
            const char *slash = strchr(rest, '/');
            std::string hp = slash ? std::string(rest, (size_t)(slash - rest)) : std::string(rest);
            if (slash) set_str(name, slash + 1);
            size_t colon = hp.find(':');
            if (colon != std::string::npos) {
                std::string hpart = hp.substr(0, colon);
                set_str(host, hpart.c_str());
                set_str(port, hp.c_str() + colon + 1);
            } else {
                set_str(host, hp.c_str());
            }
        }
        return 0;
    }
    if (type && tt_mem_writable(type, sizeof(int))) *type = 2; /* PCAP_SRC_IFLOCAL */
    set_str(name, src.c_str());
    return 0;
}

static CDECL void *tt_pcap_get_airpcap_handle(PcapHandle *p)
{
    if (!p) return nullptr;
    snprintf(p->errbuf, sizeof(p->errbuf), "AirPcap adapter not available");
    return nullptr;
}

/* ==================================================================
 * Remaining 48 WPCAP / BPF / WinPcap / Npcap Exports (ALL CDECL)
 * ================================================================== */

static CDECL uint32_t tt_bpf_filter(const win_bpf_insn *pc, const uint8_t *p, uint32_t wirelen, uint32_t buflen)
{
    if (!pc) return 0xFFFFFFFFu;
    if (buflen > 0 && (!p || !tt_mem_readable(p, buflen))) return 0;
    /* Probe & copy instructions forward until we hit BPF_RET (or MAX_BPF_INSNS) so bpf_exec cannot fault */
    std::vector<win_bpf_insn> insns;
    insns.reserve(32);
    uint32_t max_target = 0;
    for (uint32_t i = 0; i < MAX_BPF_INSNS; i++) {
        if (!tt_mem_readable(pc + i, sizeof(win_bpf_insn))) break;
        win_bpf_insn ins{};
        memcpy(&ins, pc + i, sizeof(ins));
        insns.push_back(ins);
        uint16_t cls = ins.code & 0x07;
        if (cls == BPF_JMP) {
            uint16_t op = ins.code & 0xf0;
            if (op == BPF_JA) {
                uint64_t tgt = (uint64_t)i + 1u + ins.k;
                if (tgt < MAX_BPF_INSNS && tgt > max_target) max_target = (uint32_t)tgt;
            } else {
                uint64_t t1 = (uint64_t)i + 1u + ins.jt;
                uint64_t t2 = (uint64_t)i + 1u + ins.jf;
                if (t1 < MAX_BPF_INSNS && t1 > max_target) max_target = (uint32_t)t1;
                if (t2 < MAX_BPF_INSNS && t2 > max_target) max_target = (uint32_t)t2;
            }
        } else if (cls == BPF_RET && i >= max_target) {
            break;
        }
    }
    if (insns.empty()) return 0;
    return bpf_exec(insns.data(), (uint32_t)insns.size(), p, wirelen, buflen);
}

static CDECL int tt_bpf_validate(const win_bpf_insn *f, int len)
{
    if (!f || len < 1 || len > (int)MAX_BPF_INSNS) return 0;
    size_t bytes = (size_t)len * sizeof(win_bpf_insn);
    std::vector<win_bpf_insn> prog;
    if (!tt::try_vec_grow(prog, (size_t)len)) return 0;
    prog.resize((size_t)len);
    if (!tt_peek_copy(prog.data(), f, bytes)) return 0;
    for (int i = 0; i < len; i++) {
        const win_bpf_insn &p = prog[(size_t)i];
        if ((p.code & 0xFF00u) != 0) return 0;
        uint16_t cls = p.code & 0x07;
        switch (cls) {
        case BPF_LD:
        case BPF_LDX: {
            uint16_t mode = p.code & 0xe0;
            uint16_t sz = p.code & 0x18;
            if (cls == BPF_LD) {
                if (mode == BPF_IMM || mode == BPF_LEN) {
                    if (sz != BPF_W) return 0;
                } else if (mode == BPF_MEM) {
                    if (sz != BPF_W || p.k >= 16) return 0;
                } else if (mode == BPF_ABS || mode == BPF_IND) {
                    if (sz != BPF_W && sz != BPF_H && sz != BPF_B) return 0;
                } else return 0;
            } else {
                if (mode == BPF_IMM || mode == BPF_LEN) {
                    if (sz != BPF_W) return 0;
                } else if (mode == BPF_MEM) {
                    if (sz != BPF_W || p.k >= 16) return 0;
                } else if (mode == BPF_MSH) {
                    if (sz != BPF_B) return 0;
                } else return 0;
            }
            break;
        }
        case BPF_ST:
        case BPF_STX:
            if ((p.code & 0xf8) != 0 || p.k >= 16) return 0;
            break;
        case BPF_ALU: {
            uint16_t op = p.code & 0xf0;
            if (op == BPF_NEG) {
                if ((p.code & 0x08) != 0) return 0;
            } else if (op == BPF_ADD || op == BPF_SUB || op == BPF_MUL || op == BPF_DIV ||
                       op == BPF_OR || op == BPF_AND || op == BPF_LSH || op == BPF_RSH) {
                if (op == BPF_DIV && (p.code & BPF_X) == 0 && p.k == 0) return 0;
            } else return 0;
            break;
        }
        case BPF_JMP: {
            uint16_t op = p.code & 0xf0;
            int rem = len - i - 1;
            if (op == BPF_JA) {
                if ((p.code & 0x08) != 0 || p.k >= (uint32_t)rem) return 0;
            } else if (op == BPF_JEQ || op == BPF_JGT || op == BPF_JGE || op == BPF_JSET) {
                if (p.jt >= rem || p.jf >= rem) return 0;
            } else return 0;
            break;
        }
        case BPF_RET: {
            uint16_t rval = p.code & 0x18;
            if ((p.code & 0xe0) != 0) return 0;
            if (rval != BPF_K && rval != BPF_A) return 0;
            break;
        }
        case BPF_MISC:
            if (p.code != (BPF_MISC | 0x00) && p.code != (BPF_MISC | 0x80)) return 0;
            break;
        default:
            return 0;
        }
    }
    return ((prog[(size_t)(len - 1)].code & 0x07) == BPF_RET) ? 1 : 0;
}

static CDECL char *tt_bpf_image(const win_bpf_insn *p, int n)
{
    if (!p || !tt_mem_readable(p, sizeof(win_bpf_insn))) return nullptr;
    win_bpf_insn ins{};
    memcpy(&ins, p, sizeof(ins));
    PcapGuestRings *r = ensure_guest_rings();
    if (!r) return nullptr;
    uint32_t slot = g_fmt_ring_idx.fetch_add(1, std::memory_order_relaxed) & 7u;
    char *buf = r->bpf_img_ring[slot];
    const char *op = "unimp";
    char operand[128] = {};
    uint16_t cls = ins.code & 0x07;
    switch (cls) {
    case BPF_RET:
        op = "ret";
        if ((ins.code & 0x18) == BPF_A) operand[0] = '\0';
        else snprintf(operand, sizeof(operand), "#%u", ins.k);
        break;
    case BPF_LD: {
        uint16_t mode = ins.code & 0xe0;
        uint16_t sz = ins.code & 0x18;
        op = (sz == BPF_H) ? "ldh" : (sz == BPF_B) ? "ldb" : "ld";
        if (mode == BPF_IMM) snprintf(operand, sizeof(operand), "#0x%x", ins.k);
        else if (mode == BPF_LEN) snprintf(operand, sizeof(operand), "#pktlen");
        else if (mode == BPF_MEM) snprintf(operand, sizeof(operand), "M[%u]", ins.k & 15u);
        else if (mode == BPF_ABS) snprintf(operand, sizeof(operand), "[%u]", ins.k);
        else if (mode == BPF_IND) snprintf(operand, sizeof(operand), "[x + %u]", ins.k);
        break;
    }
    case BPF_LDX: {
        uint16_t mode = ins.code & 0xe0;
        op = (mode == BPF_MSH) ? "ldxb" : "ldx";
        if (mode == BPF_IMM) snprintf(operand, sizeof(operand), "#0x%x", ins.k);
        else if (mode == BPF_LEN) snprintf(operand, sizeof(operand), "#pktlen");
        else if (mode == BPF_MEM) snprintf(operand, sizeof(operand), "M[%u]", ins.k & 15u);
        else if (mode == BPF_MSH) snprintf(operand, sizeof(operand), "4*([%u]&0xf)", ins.k);
        break;
    }
    case BPF_ST:  op = "st";  snprintf(operand, sizeof(operand), "M[%u]", ins.k & 15u); break;
    case BPF_STX: op = "stx"; snprintf(operand, sizeof(operand), "M[%u]", ins.k & 15u); break;
    case BPF_ALU: {
        switch (ins.code & 0xf0) {
        case BPF_ADD: op = "add"; break; case BPF_SUB: op = "sub"; break;
        case BPF_MUL: op = "mul"; break; case BPF_DIV: op = "div"; break;
        case BPF_AND: op = "and"; break; case BPF_OR:  op = "or";  break;
        case BPF_LSH: op = "lsh"; break; case BPF_RSH: op = "rsh"; break;
        case BPF_NEG: op = "neg"; break;
        }
        if ((ins.code & 0xf0) != BPF_NEG) {
            if (ins.code & BPF_X) snprintf(operand, sizeof(operand), "x");
            else snprintf(operand, sizeof(operand), "#%u", ins.k);
        }
        break;
    }
    case BPF_JMP: {
        uint16_t jop = ins.code & 0xf0;
        if (jop == BPF_JA) {
            op = "ja";
            snprintf(operand, sizeof(operand), "%u", (unsigned)(n + 1 + (int)ins.k));
        } else {
            op = (jop == BPF_JEQ) ? "jeq" : (jop == BPF_JGT) ? "jgt" : (jop == BPF_JGE) ? "jge" : "jset";
            char rhs[32];
            if (ins.code & BPF_X) snprintf(rhs, sizeof(rhs), "x");
            else snprintf(rhs, sizeof(rhs), "#0x%x", ins.k);
            snprintf(operand, sizeof(operand), "%-16s jt %d\tjf %d", rhs, n + 1 + ins.jt, n + 1 + ins.jf);
        }
        break;
    }
    case BPF_MISC:
        op = (ins.code == (BPF_MISC | 0x80)) ? "txa" : "tax";
        break;
    }
    snprintf(buf, 256, "(%03d) %-8s %s", n, op, operand);
    return buf;
}

static CDECL void tt_bpf_dump(const win_bpf_program *p, int option)
{
    if (!p || !tt_mem_readable(p, sizeof(win_bpf_program))) return;
    win_bpf_program snap{};
    memcpy(&snap, p, sizeof(snap));
    if (snap.bf_len == 0 || snap.bf_len > MAX_BPF_INSNS || !snap.bf_insns) return;
    size_t bytes = (size_t)snap.bf_len * sizeof(win_bpf_insn);
    if (!tt_mem_readable(snap.bf_insns, bytes)) return;
    std::vector<win_bpf_insn> prog(snap.bf_len);
    memcpy(prog.data(), snap.bf_insns, bytes);
    if (option > 1) {
        if (option == 2) fprintf(stdout, "%u\n", snap.bf_len);
        for (uint32_t i = 0; i < snap.bf_len; i++) {
            const auto &ins = prog[i];
            if (option > 2)
                fprintf(stdout, "{ 0x%x, %u, %u, 0x%08x },\n", ins.code, ins.jt, ins.jf, ins.k);
            else
                fprintf(stdout, "%u %u %u %u\n", ins.code, ins.jt, ins.jf, ins.k);
        }
    } else {
        for (uint32_t i = 0; i < snap.bf_len; i++) {
            const char *line = tt_bpf_image(&prog[i], (int)i);
            if (line) fprintf(stdout, "%s\n", line);
        }
    }
    fflush(stdout);
}

static CDECL int tt_pcap_compile_nopcap(int snaplen_arg, int linktype_arg, win_bpf_program *program, const char *buf, int optimize, uint32_t mask)
{
    PcapHandle *p = tt_pcap_open_dead(linktype_arg, snaplen_arg);
    if (!p) return PCAP_ERROR;
    int r = tt_pcap_compile(p, program, buf, optimize, mask);
    tt_pcap_close(p);
    return r;
}

static CDECL int tt_pcap_createsrcstr(char *source, int type, const char *host, const char *port, const char *name, char *errbuf)
{
    if (!source) { set_err(errbuf, "invalid source buffer"); return PCAP_ERROR; }
    std::string shost, sport, sname;
    auto read_opt = [&](const char *s, std::string &dst) -> bool {
        if (!s) return true;
        return tt_peek_guest_astr(s, dst);
    };
    if (!read_opt(host, shost) || !read_opt(port, sport) || !read_opt(name, sname)) {
        set_err(errbuf, "invalid string argument");
        return PCAP_ERROR;
    }
    std::string out;
    if (type == 1 /* PCAP_SRC_FILE */) {
        if (sname.empty()) { set_err(errbuf, "file source requires name"); return PCAP_ERROR; }
        out = "file://" + sname;
    } else if (type == 2 /* PCAP_SRC_IFLOCAL */) {
        out = "rpcap://" + sname;
    } else if (type == 3 /* PCAP_SRC_IFREMOTE */) {
        if (shost.empty()) { set_err(errbuf, "remote source requires host"); return PCAP_ERROR; }
        out = "rpcap://" + shost;
        if (!sport.empty()) out += ":" + sport;
        out += "/";
        out += sname;
    } else {
        set_err(errbuf, "unsupported source type");
        return PCAP_ERROR;
    }
    if (!tt_mem_writable(source, out.size() + 1)) {
        set_err(errbuf, "source buffer not writable");
        return PCAP_ERROR;
    }
    memcpy(source, out.c_str(), out.size() + 1);
    return 0;
}

static CDECL int tt_pcap_datalink_ext(PcapHandle *p)
{
    if (!is_live_pcap(p)) return PCAP_ERROR;
    return tt_pcap_datalink(p);
}

static CDECL const char *tt_pcap_datalink_val_to_description_or_dlt(int dlt)
{
    const char *desc = tt_pcap_datalink_val_to_description(dlt);
    if (desc) return desc;
    PcapGuestRings *r = ensure_guest_rings();
    if (!r) return nullptr;
    uint32_t slot = g_fmt_ring_idx.fetch_add(1, std::memory_order_relaxed) & 7u;
    snprintf(r->dlt_desc_ring[slot], sizeof(r->dlt_desc_ring[slot]), "DLT %d", dlt);
    return r->dlt_desc_ring[slot];
}

static CDECL void *tt_pcap_dump_file(PcapDumper *p)
{
    int dupfd = -1;
    {
        tt::SysvScopedLock l(g_pcap_lock);
        if (!p || !g_pcap_dumpers.count(p) || !p->fp) return nullptr;
        if (p->win_fp) return p->win_fp;
        fflush(p->fp);
        dupfd = ::fcntl(fileno(p->fp), F_DUPFD_CLOEXEC, 0);
    }
    if (dupfd < 0) return nullptr;
    void *gfp = create_guest_fp_from_dupfd(dupfd, "wb", true);
    if (!gfp) return nullptr;
    void *result = nullptr;
    bool discard = false;
    {
        tt::SysvScopedLock l(g_pcap_lock);
        if (!g_pcap_dumpers.count(p)) {
            discard = true;
        } else if (p->win_fp) {
            result = p->win_fp;
            discard = true;
        } else {
            p->win_fp = gfp;
            result = gfp;
        }
    }
    if (discard) close_guest_fp(gfp);
    return result;
}

static CDECL int tt_pcap_dump_flush(PcapDumper *p)
{
    if (!is_live_dumper(p) || !p->fp) return PCAP_ERROR;
    return fflush(p->fp) == 0 ? 0 : PCAP_ERROR;
}

static CDECL int32_t tt_pcap_dump_ftell(PcapDumper *p)
{
    if (!is_live_dumper(p) || !p->fp) return -1;
    off_t pos = ftello(p->fp);
    if (pos < 0 || pos > INT32_MAX) return -1;
    return (int32_t)pos;
}

static CDECL int64_t tt_pcap_dump_ftell64(PcapDumper *p)
{
    if (!is_live_dumper(p) || !p->fp) return -1;
    off_t pos = ftello(p->fp);
    return pos < 0 ? -1 : (int64_t)pos;
}

static CDECL PcapDumper *tt_pcap_dump_hopen(PcapHandle *p, intptr_t osfd)
{
    if (!is_live_pcap(p)) return nullptr;
    HANDLE h = (HANDLE)osfd;
    if (!h || h == INVALID_HANDLE_VALUE) { snprintf(p->errbuf, sizeof(p->errbuf), "invalid file handle"); return nullptr; }
    tt::Ref obj(tt_handle_get(h, TT_OBJ_FILE));
    if (!obj) { snprintf(p->errbuf, sizeof(p->errbuf), "invalid file handle"); return nullptr; }
    int host_fd = obj->u.file.fd;
    int dupfd = (host_fd >= 0) ? ::fcntl(host_fd, F_DUPFD_CLOEXEC, 0) : -1;
    int e = dupfd < 0 ? errno : 0;
    if (dupfd < 0) { snprintf(p->errbuf, sizeof(p->errbuf), "%s", e ? strerror(e) : "invalid fd"); return nullptr; }
    FILE *fp = fdopen(dupfd, "wb");
    if (!fp) { e = errno; ::close(dupfd); snprintf(p->errbuf, sizeof(p->errbuf), "%s", strerror(e)); return nullptr; }
    uint32_t magic = (p->tstamp_prec == PCAP_TSTAMP_PRECISION_NANO) ? 0xA1B23C4Du : 0xA1B2C3D4u;
    uint32_t hdr[6] = {
        magic,
        (2u) | (4u << 16),
        0u,
        0u,
        (uint32_t)(p->snaplen > 0 ? p->snaplen : 65535),
        (uint32_t)p->linktype
    };
    if (fwrite(hdr, 4, 6, fp) != 6 || fflush(fp) != 0) {
        fclose(fp);
        snprintf(p->errbuf, sizeof(p->errbuf), "failed to write pcap header");
        return nullptr;
    }
    PcapDumper *d = new (std::nothrow) PcapDumper();
    if (!d) { fclose(fp); return nullptr; }
    d->fp = fp;
    d->owned_osfd = h;
    d->owned_osfd_obj = std::move(obj);
    {
        tt::SysvScopedLock l(g_pcap_lock);
        if (!tt::try_hash_insert_probe(g_pcap_dumpers)) {
            l.unlock();
            fclose(fp);
            delete d;
            return nullptr;
        }
        g_pcap_dumpers.insert(d);
    }
    return d;
}

static CDECL PcapDumper *tt_pcap_dump_open_append(PcapHandle *p, const char *fname)
{
    std::string fcopy;
    if (!is_live_pcap(p) || !fname || !tt_peek_guest_astr(fname, fcopy)) return nullptr;
    if (fcopy == "-") return tt_pcap_dump_open(p, fname);
    char *upath = tt_win_to_unix(fcopy.c_str());
    if (!upath) { snprintf(p->errbuf, sizeof(p->errbuf), "invalid path"); return nullptr; }
    DWORD err;
    int fd = tt_save_open(fcopy.c_str(), upath, 0xC0000000u /* GENERIC_READ | GENERIC_WRITE */, 4 /* OPEN_ALWAYS */, &err);
    int e = fd < 0 ? errno : 0;
    free(upath);
    if (fd < 0) { snprintf(p->errbuf, sizeof(p->errbuf), "%s", strerror(e)); return nullptr; }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !(S_ISREG(st.st_mode) || S_ISCHR(st.st_mode))) {
        ::close(fd);
        snprintf(p->errbuf, sizeof(p->errbuf), "not a regular file");
        return nullptr;
    }
    FILE *fp = fdopen(fd, "r+b");
    if (!fp) { e = errno; ::close(fd); snprintf(p->errbuf, sizeof(p->errbuf), "%s", strerror(e)); return nullptr; }
    uint32_t expected_magic = (p->tstamp_prec == PCAP_TSTAMP_PRECISION_NANO) ? 0xA1B23C4Du : 0xA1B2C3D4u;
    if (st.st_size == 0) {
        uint32_t hdr[6] = {
            expected_magic, (2u) | (4u << 16), 0u, 0u,
            (uint32_t)(p->snaplen > 0 ? p->snaplen : 65535),
            (uint32_t)p->linktype
        };
        if (fwrite(hdr, 4, 6, fp) != 6 || fflush(fp) != 0) {
            fclose(fp);
            snprintf(p->errbuf, sizeof(p->errbuf), "failed to write pcap header");
            return nullptr;
        }
    } else {
        uint32_t hdr[6];
        if (fread(hdr, 4, 6, fp) != 6 || hdr[0] != expected_magic) {
            fclose(fp);
            snprintf(p->errbuf, sizeof(p->errbuf), "existing file is not a compatible pcap savefile");
            return nullptr;
        }
        if ((int)hdr[5] != p->linktype) {
            fclose(fp);
            snprintf(p->errbuf, sizeof(p->errbuf), "linktype mismatch in existing pcap savefile");
            return nullptr;
        }
        if (fseeko(fp, 0, SEEK_END) != 0) {
            fclose(fp);
            snprintf(p->errbuf, sizeof(p->errbuf), "seek failed");
            return nullptr;
        }
    }
    PcapDumper *d = new (std::nothrow) PcapDumper();
    if (!d) { fclose(fp); return nullptr; }
    d->fp = fp;
    {
        tt::SysvScopedLock l(g_pcap_lock);
        if (!tt::try_hash_insert_probe(g_pcap_dumpers)) {
            l.unlock();
            fclose(fp);
            delete d;
            return nullptr;
        }
        g_pcap_dumpers.insert(d);
    }
    return d;
}

static CDECL uint8_t *tt_pcap_ether_aton(const char *s)
{
    std::string copy;
    if (!s || !tt_peek_guest_astr(s, copy)) return nullptr;
    uint8_t mac[6];
    if (!parse_mac_str(copy.c_str(), mac)) return nullptr;
    auto *out = (uint8_t *)guest_malloc_bytes(6);
    if (!out) return nullptr;
    memcpy(out, mac, 6);
    return out;
}

static CDECL win_pcap_etherent *tt_pcap_next_etherent(void *fp)
{
    if (!fp || !tt_mem_readable(fp, 16)) return nullptr;
    static void *s_fgets = nullptr;
    auto fn_fgets = (char *(CDECL *)(char *, int, void *))tt_cached_builtin(&s_fgets, "msvcrt", "fgets");
    if (!fn_fgets) return nullptr;
    char line[512];
    while (fn_fgets(line, (int)sizeof(line), fp) != nullptr) {
        char *p = line;
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '\0' || *p == '#') continue;
        uint8_t mac[6];
        if (!parse_mac_str(p, mac)) continue;
        while (*p && !isspace((unsigned char)*p)) p++;
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '\0' || *p == '#') continue;
        char *end = p;
        while (*end && !isspace((unsigned char)*end) && *end != '#') end++;
        size_t nlen = (size_t)(end - p);
        if (nlen == 0) continue;
        PcapGuestRings *r = ensure_guest_rings();
        if (!r) return nullptr;
        uint32_t slot = g_etherent_idx.fetch_add(1, std::memory_order_relaxed) & 3u;
        win_pcap_etherent *e = &r->etherent_ring[slot];
        memcpy(e->addr, mac, 6);
        if (nlen >= sizeof(e->name)) nlen = sizeof(e->name) - 1;
        memcpy(e->name, p, nlen);
        e->name[nlen] = '\0';
        return e;
    }
    return nullptr;
}

static CDECL uint8_t *tt_pcap_ether_hostton(const char *name)
{
    std::string target;
    if (!name || !tt_peek_guest_astr(name, target)) return nullptr;
    FILE *fp = fopen("/etc/ethers", "re");
    if (!fp) return nullptr;
    std::string line;
    uint8_t found_mac[6];
    bool found = false;
    while (tt_getline_str(fp, line)) {
        const char *p = line.c_str();
        while (*p && isspace((unsigned char)*p)) p++;
        if (*p == '\0' || *p == '#') continue;
        uint8_t mac[6];
        if (!parse_mac_str(p, mac)) continue;
        while (*p && !isspace((unsigned char)*p)) p++;
        while (*p && isspace((unsigned char)*p)) p++;
        const char *end = p;
        while (*end && !isspace((unsigned char)*end) && *end != '#') end++;
        std::string host(p, (size_t)(end - p));
        if (tt_ascii_ieq(host.c_str(), target.c_str())) {
            memcpy(found_mac, mac, 6);
            found = true;
            break;
        }
    }
    fclose(fp);
    if (!found) return nullptr;
    auto *out = (uint8_t *)guest_malloc_bytes(6);
    if (!out) return nullptr;
    memcpy(out, found_mac, 6);
    return out;
}

static CDECL void *tt_pcap_file(PcapHandle *p)
{
    int dupfd = -1;
    {
        tt::SysvScopedLock l(g_pcap_lock);
        if (!p || !g_pcap_handles.count(p) || !p->is_offline || !p->fp) return nullptr;
        if (p->win_fp) return p->win_fp;
        dupfd = ::fcntl(fileno(p->fp), F_DUPFD_CLOEXEC, 0);
    }
    if (dupfd < 0) return nullptr;
    void *gfp = create_guest_fp_from_dupfd(dupfd, "rb", false);
    if (!gfp) return nullptr;
    void *result = nullptr;
    bool discard = false;
    {
        tt::SysvScopedLock l(g_pcap_lock);
        if (!g_pcap_handles.count(p)) {
            discard = true;
        } else if (p->win_fp) {
            result = p->win_fp;
            discard = true;
        } else {
            p->win_fp = gfp;
            result = gfp;
        }
    }
    if (discard) close_guest_fp(gfp);
    return result;
}

static CDECL int tt_pcap_fileno(PcapHandle *p)
{
    if (!is_live_pcap(p)) return PCAP_ERROR;
    HostPcapApi &h = host_pcap();
    if (p->host && h.fileno_fn) return h.fileno_fn(p->host);
    if (p->is_offline && p->fp) return fileno(p->fp);
    return PCAP_ERROR;
}

static CDECL HANDLE tt_pcap_getevent(PcapHandle *p)
{
    bool is_off = false;
    {
        tt::SysvScopedLock l(g_pcap_lock);
        if (!p || !g_pcap_handles.count(p) || p->is_dead) return nullptr;
        if (p->event_handle) return p->event_handle;
        is_off = p->is_offline;
    }
    tt_object *ev_raw = tt_object_new(TT_OBJ_EVENT);
    if (!ev_raw) return nullptr;
    tt_evs(ev_raw)->manual = true;
    tt_evs(ev_raw)->signaled = is_off;
    tt::Ref hold(tt_object_try_ref(ev_raw) ? ev_raw : nullptr);
    HANDLE ev = tt_handle_alloc_access(ev_raw, 0x001F0003u /* EVENT_ALL_ACCESS */);
    if (!ev) { tt_object_release(ev_raw); return nullptr; }
    HANDLE result = nullptr;
    bool discard = false;
    {
        tt::SysvScopedLock l(g_pcap_lock);
        if (!g_pcap_handles.count(p)) {
            discard = true;
        } else if (p->event_handle) {
            result = p->event_handle;
            discard = true;
        } else {
            p->event_handle = ev;
            p->event_obj = std::move(hold);
            result = ev;
        }
    }
    if (discard) tt_handle_close_if(ev, hold.get());
    return result;
}

static CDECL int tt_pcap_inject(PcapHandle *p, const void *buf, size_t size)
{
    if (!is_live_pcap(p) || size > (size_t)INT_MAX) return PCAP_ERROR;
    int r = tt_pcap_sendpacket(p, (const uint8_t *)buf, (int)size);
    return r == 0 ? (int)size : PCAP_ERROR;
}

static CDECL int tt_pcap_is_swapped(PcapHandle *p)
{
    if (!is_live_pcap(p)) return PCAP_ERROR;
    if (!p->is_offline && !p->activated) return PCAP_ERROR_NOT_ACTIVATED;
    return p->swapped ? 1 : 0;
}

static CDECL int tt_pcap_live_dump(PcapHandle *p, char *filename, int maxsize, int maxpacks)
{
    (void)maxsize; (void)maxpacks;
    std::string fcopy;
    if (!is_live_pcap(p) || !filename || !tt_peek_guest_astr(filename, fcopy)) return PCAP_ERROR;
    p->live_dump_active = false;
    snprintf(p->errbuf, sizeof(p->errbuf), "live kernel dump is not supported");
    return PCAP_ERROR;
}

static CDECL int tt_pcap_live_dump_ended(PcapHandle *p, int sync)
{
    (void)sync;
    if (!is_live_pcap(p)) return PCAP_ERROR;
    return p->live_dump_active ? 0 : 1;
}

static CDECL int tt_pcap_oid_get_request(PcapHandle *p, uint32_t oid, void *data, size_t *lenp)
{
    if (!is_live_pcap(p) || !lenp || !tt_mem_writable(lenp, sizeof(size_t))) return PCAP_ERROR;
    size_t cap = *lenp;
    if (cap > 0 && (!data || !tt_mem_writable(data, cap))) return PCAP_ERROR;
    auto write_u32 = [&](uint32_t v) -> int {
        if (cap < 4) { *lenp = 4; snprintf(p->errbuf, sizeof(p->errbuf), "OID buffer too small"); return PCAP_ERROR; }
        memcpy(data, &v, 4);
        *lenp = 4;
        return 0;
    };
    switch (oid) {
    case 0x00010106u: /* OID_GEN_MAXIMUM_FRAME_SIZE */ return write_u32(1500u);
    case 0x00010111u: /* OID_GEN_MAXIMUM_TOTAL_SIZE */ return write_u32(1514u);
    case 0x00010107u: /* OID_GEN_LINK_SPEED */         return write_u32(10000000u);
    case 0x00010114u: /* OID_GEN_MEDIA_CONNECT_STATUS */ return write_u32(0u);
    case 0x0001010Eu: /* OID_GEN_CURRENT_PACKET_FILTER */ return write_u32(p->packet_filter_oid);
    case 0x01010101u: /* OID_802_3_PERMANENT_ADDRESS */
    case 0x01010102u: /* OID_802_3_CURRENT_ADDRESS */ {
        if (cap < 6) { *lenp = 6; snprintf(p->errbuf, sizeof(p->errbuf), "OID buffer too small"); return PCAP_ERROR; }
        uint8_t mac[6] = { 0x02, 0x54, 0x49, 0x54, 0x41, 0x01 };
        if (!p->device.empty() && p->device.find('/') == std::string::npos) {
            std::string sysp = "/sys/class/net/" + p->device + "/address";
            FILE *fp = fopen(sysp.c_str(), "re");
            if (fp) {
                std::string line;
                if (tt_getline_str(fp, line)) (void)parse_mac_str(line.c_str(), mac);
                fclose(fp);
            }
        }
        memcpy(data, mac, 6);
        *lenp = 6;
        return 0;
    }
    default:
        snprintf(p->errbuf, sizeof(p->errbuf), "OID 0x%08x not supported", oid);
        return PCAP_ERROR;
    }
}

static CDECL int tt_pcap_oid_set_request(PcapHandle *p, uint32_t oid, const void *data, size_t *lenp)
{
    if (!is_live_pcap(p) || !lenp || !tt_mem_writable(lenp, sizeof(size_t))) return PCAP_ERROR;
    size_t len = *lenp;
    if (len > 0 && (!data || !tt_mem_readable(data, len))) return PCAP_ERROR;
    if (oid == 0x0001010Eu /* OID_GEN_CURRENT_PACKET_FILTER */ && len >= 4) {
        uint32_t val = 0;
        memcpy(&val, data, 4);
        p->packet_filter_oid = val;
        *lenp = 4;
        return 0;
    }
    snprintf(p->errbuf, sizeof(p->errbuf), "OID set 0x%08x not supported", oid);
    return PCAP_ERROR;
}

static CDECL void tt_pcap_perror(PcapHandle *p, const char *prefix)
{
    const char *err = tt_pcap_geterr(p);
    std::string pre;
    if (prefix) (void)tt_peek_guest_astr(prefix, pre);
    if (!pre.empty()) fprintf(stderr, "%s: %s\n", pre.c_str(), err ? err : "");
    else fprintf(stderr, "%s\n", err ? err : "");
    fflush(stderr);
}

static CDECL uintptr_t tt_pcap_remoteact_accept_ex(const char *address, const char *port, const char *hostlist, char *connectinghost, void *auth, int uses_ssl, char *errbuf)
{
    (void)auth; (void)uses_ssl;
    std::string a_tmp, p_tmp, h_tmp;
    if (address && !tt_peek_guest_astr(address, a_tmp)) { set_err(errbuf, "invalid address"); return (uintptr_t)-1; }
    if (port && !tt_peek_guest_astr(port, p_tmp)) { set_err(errbuf, "invalid port"); return (uintptr_t)-1; }
    if (hostlist && !tt_peek_guest_astr(hostlist, h_tmp)) { set_err(errbuf, "invalid hostlist"); return (uintptr_t)-1; }
    if (connectinghost && tt_mem_writable(connectinghost, 1)) connectinghost[0] = '\0';
    set_err(errbuf, "RPCAP active mode remote capture not supported");
    return (uintptr_t)-1;
}

static CDECL uintptr_t tt_pcap_remoteact_accept(const char *address, const char *port, const char *hostlist, char *connectinghost, void *auth, char *errbuf)
{
    return tt_pcap_remoteact_accept_ex(address, port, hostlist, connectinghost, auth, 0, errbuf);
}

static CDECL int tt_pcap_remoteact_list(char *hostlist, char sep, int size, char *errbuf)
{
    if (!hostlist || size <= 0 || !tt_mem_writable(hostlist, (size_t)size)) {
        set_err(errbuf, "invalid hostlist buffer");
        return PCAP_ERROR;
    }
    std::string joined;
    bool oom = false;
    {
        tt::SysvScopedLock l(g_pcap_lock);
        size_t total = 0;
        for (size_t i = 0; i < g_remoteact_hosts.size(); i++) {
            size_t add = g_remoteact_hosts[i].size() + (i > 0 ? 1u : 0u);
            if (__builtin_add_overflow(total, add, &total)) { oom = true; break; }
        }
        if (!oom && total && !tt::try_str_reserve(joined, total)) oom = true;
        if (!oom) {
            for (size_t i = 0; i < g_remoteact_hosts.size(); i++) {
                if (i > 0) joined.push_back(sep ? sep : ',');
                joined += g_remoteact_hosts[i];
            }
        }
    }
    if (oom) {
        set_err(errbuf, "out of memory");
        return PCAP_ERROR;
    }
    if (joined.size() + 1 > (size_t)size) {
        set_err(errbuf, "hostlist buffer too small");
        return PCAP_ERROR;
    }
    memcpy(hostlist, joined.c_str(), joined.size() + 1);
    return 0;
}

static CDECL int tt_pcap_remoteact_close(const char *host, char *errbuf)
{
    std::string target;
    if (!host || !tt_peek_guest_astr(host, target)) {
        set_err(errbuf, "invalid host");
        return PCAP_ERROR;
    }
    {
        tt::SysvScopedLock l(g_pcap_lock);
        auto it = std::find(g_remoteact_hosts.begin(), g_remoteact_hosts.end(), target);
        if (it != g_remoteact_hosts.end()) {
            g_remoteact_hosts.erase(it);
            return 0;
        }
    }
    set_err(errbuf, "The host you want to close the active connection is not in the list");
    return PCAP_ERROR;
}

static CDECL void tt_pcap_remoteact_cleanup(void)
{
    tt::SysvScopedLock l(g_pcap_lock);
    g_remoteact_hosts.clear();
}

static CDECL win_pcap_send_queue *tt_pcap_sendqueue_alloc(uint32_t memsize)
{
    if (memsize == 0) return nullptr;
    auto *q = (win_pcap_send_queue *)tt_heap_alloc(sizeof(win_pcap_send_queue), true);
    if (!q) return nullptr;
    char *buf = (char *)tt_heap_alloc(memsize, false);
    if (!buf) { tt_heap_free(q); return nullptr; }
    q->buffer = buf;
    q->maxlen = memsize;
    q->len = 0;
    {
        tt::SysvScopedLock l(g_pcap_lock);
        if (!tt::try_hash_insert_probe(g_pcap_sendqueues)) {
            l.unlock();
            tt_heap_free(buf);
            tt_heap_free(q);
            return nullptr;
        }
        g_pcap_sendqueues[q] = { buf, memsize };
    }
    return q;
}

static CDECL void tt_pcap_sendqueue_destroy(win_pcap_send_queue *queue)
{
    if (!queue) return;
    SendQueueMeta meta{};
    {
        tt::SysvScopedLock l(g_pcap_lock);
        auto it = g_pcap_sendqueues.find(queue);
        if (it == g_pcap_sendqueues.end()) return;
        meta = it->second;
        g_pcap_sendqueues.erase(it);
    }
    tt_heap_free(meta.buf);
    tt_heap_free(queue);
}

static CDECL int tt_pcap_sendqueue_queue(win_pcap_send_queue *queue, const win_pcap_pkthdr *pkt_header, const uint8_t *pkt_data)
{
    if (!queue || !pkt_header || !tt_mem_readable(pkt_header, sizeof(win_pcap_pkthdr))) return PCAP_ERROR;
    win_pcap_pkthdr hdr{};
    memcpy(&hdr, pkt_header, sizeof(hdr));
    uint32_t max_cap = 0;
    {
        tt::SysvScopedLock l(g_pcap_lock);
        auto it = g_pcap_sendqueues.find(queue);
        if (it == g_pcap_sendqueues.end()) return PCAP_ERROR;
        uint32_t q_maxlen = 0;
        if (!tt_peek_copy(&q_maxlen, &queue->maxlen, sizeof(q_maxlen))) return PCAP_ERROR;
        max_cap = std::min(q_maxlen, it->second.alloc_cap);
    }
    if (hdr.caplen > max_cap) return PCAP_ERROR;
    uint8_t *payload = nullptr;
    if (hdr.caplen > 0) {
        if (!pkt_data || !tt_mem_readable(pkt_data, hdr.caplen)) return PCAP_ERROR;
        payload = (uint8_t *)malloc(hdr.caplen);
        if (!payload) return PCAP_ERROR;
        if (!tt_peek_copy(payload, pkt_data, hdr.caplen)) { free(payload); return PCAP_ERROR; }
    }
    int rc = 0;
    {
        tt::SysvScopedLock l(g_pcap_lock);
        auto it = g_pcap_sendqueues.find(queue);
        if (it == g_pcap_sendqueues.end()) {
            rc = PCAP_ERROR;
        } else {
            const SendQueueMeta &meta = it->second;
            uint32_t q_maxlen = 0, cur_len = 0;
            if (!tt_peek_copy(&q_maxlen, &queue->maxlen, sizeof(q_maxlen)) ||
                !tt_peek_copy(&cur_len, &queue->len, sizeof(cur_len))) {
                rc = PCAP_ERROR;
            } else {
                uint32_t cap = std::min(q_maxlen, meta.alloc_cap);
                uint64_t need = (uint64_t)cur_len + sizeof(win_pcap_pkthdr) + hdr.caplen;
                if (cur_len > cap || hdr.caplen > cap || need > cap) {
                    rc = PCAP_ERROR;
                } else if (!tt_poke_copy(meta.buf + cur_len, &hdr, sizeof(win_pcap_pkthdr)) ||
                           (hdr.caplen > 0 && !tt_poke_copy(meta.buf + cur_len + sizeof(win_pcap_pkthdr), payload, hdr.caplen))) {
                    rc = PCAP_ERROR;
                } else {
                    uint32_t new_len = (uint32_t)need;
                    if (!tt_poke_copy(&queue->len, &new_len, sizeof(new_len))) rc = PCAP_ERROR;
                }
            }
        }
    }
    free(payload);
    return rc;
}

static CDECL uint32_t tt_pcap_sendqueue_transmit(PcapHandle *p, win_pcap_send_queue *queue, int sync)
{
    (void)sync;
    if (!is_live_pcap(p) || !queue) return 0;
    uint8_t *snap = nullptr;
    uint32_t qlen = 0;
    {
        tt::SysvScopedLock l(g_pcap_lock);
        auto it = g_pcap_sendqueues.find(queue);
        if (it == g_pcap_sendqueues.end()) return 0;
        const SendQueueMeta &meta = it->second;
        uint32_t q_maxlen = 0, q_len = 0;
        if (!tt_peek_copy(&q_maxlen, &queue->maxlen, sizeof(q_maxlen)) ||
            !tt_peek_copy(&q_len, &queue->len, sizeof(q_len)))
            return 0;
        uint32_t cap = std::min(q_maxlen, meta.alloc_cap);
        qlen = std::min(q_len, cap);
        if (qlen == 0) return 0;
        snap = (uint8_t *)malloc(qlen);
        if (!snap) return 0;
        if (!tt_peek_copy(snap, meta.buf, qlen)) { free(snap); return 0; }
    }
    uint32_t pos = 0, sent_total = 0;
    while (qlen - pos >= sizeof(win_pcap_pkthdr)) {
        win_pcap_pkthdr hdr{};
        memcpy(&hdr, snap + pos, sizeof(win_pcap_pkthdr));
        if (hdr.caplen > (uint32_t)INT_MAX || hdr.caplen > qlen - pos - sizeof(win_pcap_pkthdr)) break;
        const uint8_t *payload = snap + pos + sizeof(win_pcap_pkthdr);
        if (tt_pcap_sendpacket(p, payload, (int)hdr.caplen) != 0) break;
        uint32_t rec_sz = (uint32_t)sizeof(win_pcap_pkthdr) + hdr.caplen;
        pos += rec_sz;
        sent_total += rec_sz;
    }
    free(snap);
    return sent_total;
}

static CDECL int tt_pcap_setdirection(PcapHandle *p, int d)
{
    if (!is_live_pcap(p)) return PCAP_ERROR;
    if (d < 0 || d > 2) { snprintf(p->errbuf, sizeof(p->errbuf), "invalid direction"); return PCAP_ERROR; }
    if (p->is_offline) { snprintf(p->errbuf, sizeof(p->errbuf), "setting direction is not implemented on savefiles"); return PCAP_ERROR; }
    p->direction = d;
    HostPcapApi &h = host_pcap();
    if (p->host && h.setdirection) return h.setdirection(p->host, d);
    return 0;
}

static CDECL int tt_pcap_setmintocopy(PcapHandle *p, int size)
{
    if (!is_live_pcap(p) || size < 0) return PCAP_ERROR;
    p->mintocopy = size;
    return 0;
}

static CDECL int tt_pcap_setmode(PcapHandle *p, int mode)
{
    if (!is_live_pcap(p) || mode < 0 || mode > 2) return PCAP_ERROR;
    p->capture_mode = mode;
    return 0;
}

static CDECL win_pcap_samp *tt_pcap_setsampling(PcapHandle *p)
{
    if (!is_live_pcap(p)) return nullptr;
    return p->ensure_guest_samp();
}

static CDECL int tt_pcap_setuserbuffer(PcapHandle *p, int size)
{
    if (!is_live_pcap(p) || size <= 0) return PCAP_ERROR;
    p->user_bufsize = size;
    return 0;
}

static CDECL win_pcap_stat *tt_pcap_stats_ex(PcapHandle *p, int *pcap_stat_size)
{
    if (!pcap_stat_size || !tt_mem_writable(pcap_stat_size, sizeof(int))) return nullptr;
    *pcap_stat_size = 0;
    if (!is_live_pcap(p)) return nullptr;
    if (tt_pcap_stats(p, &p->last_stat) != 0) return nullptr;
    win_pcap_stat *gs = p->ensure_guest_last_stat();
    if (!gs) return nullptr;
    *gs = p->last_stat;
    *pcap_stat_size = (int)sizeof(win_pcap_stat);
    return gs;
}

TT_EXPORTS("wpcap", wpcap,
    TT_X(bpf_dump), TT_X(bpf_filter), TT_X(bpf_image), TT_X(bpf_validate),
#ifdef __x86_64__
    { "eproto_db", (void *)tt_eproto_db },
#endif
    TT_X(pcap_activate), TT_X(pcap_breakloop), TT_X(pcap_bufsize), TT_X(pcap_can_set_rfmon),
    TT_X(pcap_close), TT_X(pcap_compile), TT_X(pcap_compile_nopcap), TT_X(pcap_create),
    TT_X(pcap_createsrcstr), TT_X(pcap_datalink), TT_X(pcap_datalink_ext),
    TT_X(pcap_datalink_name_to_val), TT_X(pcap_datalink_val_to_description),
    TT_X(pcap_datalink_val_to_description_or_dlt), TT_X(pcap_datalink_val_to_name),
    TT_X(pcap_dispatch), TT_X(pcap_dump), TT_X(pcap_dump_close), TT_X(pcap_dump_file),
    TT_X(pcap_dump_flush), TT_X(pcap_dump_ftell), TT_X(pcap_dump_ftell64), TT_X(pcap_dump_hopen),
    TT_X(pcap_dump_open), TT_X(pcap_dump_open_append), TT_X(pcap_ether_aton), TT_X(pcap_ether_hostton),
    TT_X(pcap_file), TT_X(pcap_fileno), TT_X(pcap_findalldevs), TT_X(pcap_findalldevs_ex),
    TT_X(pcap_free_datalinks), TT_X(pcap_free_tstamp_types), TT_X(pcap_freealldevs), TT_X(pcap_freecode),
    TT_X(pcap_get_airpcap_handle), TT_X(pcap_get_tstamp_precision), TT_X(pcap_geterr), TT_X(pcap_getevent),
    TT_X(pcap_getnonblock), TT_X(pcap_hopen_offline), TT_X(pcap_hopen_offline_with_tstamp_precision),
    TT_X(pcap_init), TT_X(pcap_inject), TT_X(pcap_is_swapped), TT_X(pcap_lib_version),
    TT_X(pcap_list_datalinks), TT_X(pcap_list_tstamp_types), TT_X(pcap_live_dump), TT_X(pcap_live_dump_ended),
    TT_X(pcap_lookupdev), TT_X(pcap_lookupnet), TT_X(pcap_loop), TT_X(pcap_major_version),
    TT_X(pcap_minor_version), TT_X(pcap_next), TT_X(pcap_next_etherent), TT_X(pcap_next_ex),
    TT_X(pcap_offline_filter), TT_X(pcap_oid_get_request), TT_X(pcap_oid_set_request), TT_X(pcap_open),
    TT_X(pcap_open_dead), TT_X(pcap_open_dead_with_tstamp_precision), TT_X(pcap_open_live),
    TT_X(pcap_open_offline), TT_X(pcap_open_offline_with_tstamp_precision), TT_X(pcap_parsesrcstr),
    TT_X(pcap_perror), TT_X(pcap_remoteact_accept), TT_X(pcap_remoteact_accept_ex),
    TT_X(pcap_remoteact_cleanup), TT_X(pcap_remoteact_close), TT_X(pcap_remoteact_list),
    TT_X(pcap_sendpacket), TT_X(pcap_sendqueue_alloc), TT_X(pcap_sendqueue_destroy),
    TT_X(pcap_sendqueue_queue), TT_X(pcap_sendqueue_transmit), TT_X(pcap_set_buffer_size),
    TT_X(pcap_set_datalink), TT_X(pcap_set_immediate_mode), TT_X(pcap_set_promisc), TT_X(pcap_set_rfmon),
    TT_X(pcap_set_snaplen), TT_X(pcap_set_timeout), TT_X(pcap_set_tstamp_precision),
    TT_X(pcap_set_tstamp_type), TT_X(pcap_setbuff), TT_X(pcap_setdirection), TT_X(pcap_setfilter),
    TT_X(pcap_setmintocopy), TT_X(pcap_setmode), TT_X(pcap_setnonblock), TT_X(pcap_setsampling),
    TT_X(pcap_setuserbuffer), TT_X(pcap_snapshot), TT_X(pcap_stats), TT_X(pcap_stats_ex),
    TT_X(pcap_statustostr), TT_X(pcap_strerror), TT_X(pcap_tstamp_type_name_to_val),
    TT_X(pcap_tstamp_type_val_to_description), TT_X(pcap_tstamp_type_val_to_name),
#ifdef __x86_64__
    { "pcap_version", (void *)tt_pcap_version },
#endif
    TT_X(pcap_wsockinit))

#ifndef __x86_64__
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
static tt_export wpcap_data_exp[2];
static tt_export_table wpcap_data_tab = { "wpcap", wpcap_data_exp, 2, NULL };
__attribute__((constructor)) static void wpcap_data_init(void)
{
    constexpr size_t N = sizeof(tt_eproto_db) / sizeof(tt_eproto_db[0]);
    size_t str_bytes = sizeof(tt_pcap_version);
    for (size_t i = 0; i < N; i++)
        if (tt_eproto_db[i].s) str_bytes += strlen(tt_eproto_db[i].s) + 1;
    auto *db = static_cast<win_eproto *>(tt_low_data_alloc(N * sizeof(win_eproto), alignof(win_eproto)));
    char *sb = db ? static_cast<char *>(tt_low_data_alloc(str_bytes, 1)) : nullptr;
    if (!db || !sb) return;
    char *cur = sb;
    char *ver = cur;
    memcpy(cur, tt_pcap_version, sizeof(tt_pcap_version));
    cur += sizeof(tt_pcap_version);
    for (size_t i = 0; i < N; i++) {
        if (tt_eproto_db[i].s) {
            size_t len = strlen(tt_eproto_db[i].s) + 1;
            memcpy(cur, tt_eproto_db[i].s, len);
            db[i].s = cur;
            cur += len;
        } else {
            db[i].s = nullptr;
        }
        db[i].p = tt_eproto_db[i].p;
    }
    wpcap_data_exp[0] = { "eproto_db",    (void *)db };
    wpcap_data_exp[1] = { "pcap_version", (void *)ver };
    tt_register_exports(&wpcap_data_tab);
}
#endif
