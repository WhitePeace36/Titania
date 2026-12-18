/* PDH performance counter path, instance name, and wildcard matcher parser (src/pdh.cpp):
 * exercises parse_counter_path_syntax, build_counter_path_str, wild_match_ci,
 * PdhParseCounterPathA/W, PdhParseInstanceNameA/W, PdhMakeCounterPathA/W, and
 * PdhValidatePathA/W on exact-sized heap buffers. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "pdh.cpp"

namespace tt_fp {
std::string computer_name() { return "FUZZ-PC"; }
}

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    if (in.n > 4096) in.n = 4096;

    std::string raw((const char *)in.p, in.n);
    /* Strip embedded NULs for C-string APIs */
    std::string s;
    s.reserve(raw.size());
    for (char c : raw) if (c) s.push_back(c);

    /* 1. Direct syntax parser & path builder */
    parsed_path pp{};
    if (parse_counter_path_syntax(s, pp)) {
        build_counter_path_str(pp.machine, pp.object, pp.parent, pp.instance, pp.instance_index, pp.counter);
    }

    /* 2. Wildcard matcher: split input into pattern + target */
    if (!s.empty()) {
        size_t sep = s.find('|');
        if (sep == std::string::npos) sep = s.size() / 2;
        std::string pat = s.substr(0, sep);
        std::string tgt = (sep < s.size()) ? s.substr(sep + (s[sep] == '|' ? 1 : 0)) : std::string();
        wild_match_ci(pat.c_str(), tgt.c_str());
    }

    /* 3. PdhParseCounterPathA/W & PdhParseInstanceNameA/W on exact-sized output buffers */
    if ((mode & 3) == 0) {
        DWORD sz = 0;
        if (tt_PdhParseCounterPathA(s.c_str(), nullptr, &sz, 0) == PDH_MORE_DATA_ && sz > 0 && sz <= 65536) {
            std::vector<BYTE> out(sz);
            DWORD sz2 = sz;
            tt_PdhParseCounterPathA(s.c_str(), (PDH_COUNTER_PATH_ELEMENTS_T<char> *)out.data(), &sz2, 0);
        }
    } else if ((mode & 3) == 1) {
        std::basic_string<WCHAR> ws = to_u16(s);
        DWORD sz = 0;
        if (tt_PdhParseCounterPathW(ws.c_str(), nullptr, &sz, 0) == PDH_MORE_DATA_ && sz > 0 && sz <= 65536) {
            std::vector<BYTE> out(sz);
            DWORD sz2 = sz;
            tt_PdhParseCounterPathW(ws.c_str(), (PDH_COUNTER_PATH_ELEMENTS_T<WCHAR> *)out.data(), &sz2, 0);
        }
    } else if ((mode & 3) == 2) {
        char ibuf[128]{}, pbuf[128]{};
        DWORD ilen = sizeof ibuf, plen = sizeof pbuf, idx = 0;
        tt_PdhParseInstanceNameA(s.c_str(), ibuf, &ilen, pbuf, &plen, &idx);
        WCHAR wibuf[128]{}, wpbuf[128]{};
        DWORD wilen = 128, wplen = 128, widx = 0;
        std::basic_string<WCHAR> ws = to_u16(s);
        tt_PdhParseInstanceNameW(ws.c_str(), wibuf, &wilen, wpbuf, &wplen, &widx);
    } else {
        tt_PdhValidatePathA(s.c_str());
        if (pp.object.size()) {
            PDH_COUNTER_PATH_ELEMENTS_T<char> el{};
            el.szMachineName = pp.machine.empty() ? nullptr : (char *)pp.machine.c_str();
            el.szObjectName = (char *)pp.object.c_str();
            el.szInstanceName = pp.instance.empty() ? nullptr : (char *)pp.instance.c_str();
            el.szParentInstance = pp.parent.empty() ? nullptr : (char *)pp.parent.c_str();
            el.dwInstanceIndex = pp.instance_index;
            el.szCounterName = (char *)pp.counter.c_str();
            DWORD cch = 0;
            if (tt_PdhMakeCounterPathA(&el, nullptr, &cch, 0) == PDH_MORE_DATA_ && cch > 0 && cch <= 65536) {
                std::vector<char> out(cch);
                tt_PdhMakeCounterPathA(&el, out.data(), &cch, 0);
            }
        }
    }
    return 0;
}
