/* Win32 PrivateProfile .ini text parser (src/profile.cpp):
 * exercises BOM detection (UTF-16LE, UTF-16BE, UTF-8 BOM, BOM-less UTF-8/ANSI),
 * utf8_nonascii, parse, parse_bytes, make_line, section_range, unquote, copy_names,
 * copy_keys, copy_value, and IniFileMapping target parsing (parse_map_target) on
 * exact-sized heap buffers. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "profile.cpp"

WCHAR tt_upcase16(WCHAR c) { return (c >= 'a' && c <= 'z') ? (WCHAR)(c - 32) : c; }

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    if (in.n > 32768) in.n = 32768;

    std::string raw((const char *)in.p, in.n);
    ini_file f;
    f.encoding = ENC_ANSI;

    /* 1. Exercise full encoding detection + parse / parse_bytes path matching load() */
    if ((mode & 3) == 0) {
        ws text;
        if (raw.size() >= 2 && (unsigned char)raw[0] == 0xFF && (unsigned char)raw[1] == 0xFE) {
            f.encoding = ENC_UTF16;
            text.assign((raw.size() - 2) / 2, u'\0');
            if (!text.empty()) memcpy(&text[0], raw.data() + 2, text.size() * 2);
            parse(f, text);
        } else if (raw.size() >= 2 && (unsigned char)raw[0] == 0xFE && (unsigned char)raw[1] == 0xFF) {
            f.encoding = ENC_UTF16BE;
            text.assign((raw.size() - 2) / 2, u'\0');
            for (size_t i = 0; i < text.size(); i++)
                text[i] = (char16_t)((unsigned char)raw[2 + 2 * i] << 8 | (unsigned char)raw[3 + 2 * i]);
            parse(f, text);
        } else {
            size_t off = 0;
            if (raw.size() >= 3 && (unsigned char)raw[0] == 0xEF &&
                (unsigned char)raw[1] == 0xBB && (unsigned char)raw[2] == 0xBF) {
                f.encoding = ENC_UTF8_BOM;
                off = 3;
            } else if (utf8_nonascii(raw)) {
                f.encoding = ENC_UTF8;
            }
            size_t blen = raw.size() - off;
            while (blen > 0 && raw[off + blen - 1] == '\0') blen--;
            parse_bytes(f, raw.data() + off, blen);
        }
    } else if ((mode & 3) == 1) {
        f.encoding = ENC_UTF8;
        parse_bytes(f, raw.data(), raw.size());
    } else if ((mode & 3) == 2) {
        f.encoding = ENC_ANSI;
        parse_bytes(f, raw.data(), raw.size());
    } else {
        f.encoding = ENC_UTF16;
        ws text(raw.size() / 2, u'\0');
        if (!text.empty()) memcpy(&text[0], raw.data(), text.size() * 2);
        parse(f, text);
    }

    /* 2. Exercise section lookup, key/value queries, unquoting, and buffer formatting */
    std::vector<ws> sections, keys;
    for (const auto &l : f.lines) {
        if (l.kind == 1) sections.push_back(l.name);
        else if (l.kind == 2) {
            keys.push_back(l.name);
            ws uq = unquote(l.value);
            ws out;
            copy_value(uq, &out, (DWORD)((mode & 63) + 1));
        }
    }
    if (!sections.empty()) {
        int b = -1, e = -1;
        section_range(f, sections[0], &b, &e);
        ws out;
        copy_names(sections, &out, (DWORD)((mode & 63) + 1));
    }
    if (!keys.empty()) {
        ws out;
        copy_keys(keys, &out, (DWORD)((mode & 63) + 1));
    }

    /* 3. Exercise IniFileMapping target spec parser */
    if (!raw.empty() && raw.size() <= 1024) {
        ws spec;
        spec.reserve(raw.size());
        for (unsigned char c : raw) spec.push_back((char16_t)c);
        IniMapTarget tgt{};
        parse_map_target(spec, tgt);
    }
    return 0;
}
