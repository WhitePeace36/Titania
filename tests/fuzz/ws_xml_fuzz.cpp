/* WebServices XML text & MC-NBFX binary XML parser + typed primitive parsers
 * (src/webservices_xml.cpp). */
#define FUZZ_NO_EXPORTS
#define FUZZ_NO_COM
#include "fuzz_common.h"
#include "webservices_xml.cpp"
#include <stdlib.h>

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t sel = in.byte();
    if (in.n > 65536) in.n = 65536;
    std::vector<BYTE> copy(in.p, in.p + in.n);

    using namespace ws;

    /* 1. Text XML decoder + tree parser */
    if ((sel & 3) == 0) {
        static const WS_CHARSET css[] = { WS_CHARSET_AUTO, WS_CHARSET_UTF8, WS_CHARSET_UTF16LE, WS_CHARSET_UTF16BE };
        WS_CHARSET detected = WS_CHARSET_UTF8;
        std::string utf8;
        if (SUCCEEDED(decode_text_to_utf8(copy.data(), copy.size(), css[(sel >> 2) & 3], &detected, utf8))) {
            XmlNode *bof = xmlnode_create(WS_XML_NODE_TYPE_BOF);
            if (bof) {
                parse_text_xml_to_tree(utf8, bof, 64, 128, 64, (sel & 0x10) != 0, (sel & 0x20) != 0);
                xmlnode_free_subtree(bof);
            }
        }
    }

    /* 2. MC-NBFX Binary XML parser */
    if ((sel & 3) == 1) {
        static WS_XML_STRING dict_strs[] = {
            { 4, (BYTE *)"root" }, { 4, (BYTE *)"item" }, { 2, (BYTE *)"ns" },
            { 20, (BYTE *)"http://example.com/a" }, { 4, (BYTE *)"attr" }, { 3, (BYTE *)"val" }
        };
        WS_XML_DICTIONARY dict{};
        dict.strings = dict_strs;
        dict.stringCount = 6;
        XmlNode *bof = xmlnode_create(WS_XML_NODE_TYPE_BOF);
        if (bof) {
            parse_binary_xml_to_tree(copy.data(), copy.size(), bof, &dict, (sel & 4) ? &dict : nullptr, 64, 128, 64);
            xmlnode_free_subtree(bof);
        }
    }

    /* 3. Typed XML scalar parsers (datetime, duration, timespan, decimal, guid, base64, entities) */
    if ((sel & 3) >= 2) {
        const char *s = (const char *)copy.data();
        size_t n = copy.size();
        bool ok = false;
        decode_xml_entities(s, n, (sel & 4) != 0, &ok);
        std::vector<uint8_t> b64;
        base64_decode(s, n, b64);
        GUID g{};
        parse_guid_str(s, n, &g);
        WS_DATETIME dt{};
        parse_datetime_str(s, n, &dt);
        WS_DURATION dur{};
        parse_duration_str(s, n, &dur);
        WS_TIMESPAN ts{};
        parse_timespan_str(s, n, &ts);
        WS_DECIMAL dec{};
        parse_decimal_str(s, n, &dec);
    }

    /* 4. Full WWSAPI streaming reader over Text, Binary (MC-NBFX), and MTOM MIME multipart */
    {
        WS_XML_READER *rdr = nullptr;
        if (SUCCEEDED(WsCreateReader(nullptr, 0, &rdr, nullptr)) && rdr) {
            WS_XML_READER_BUFFER_INPUT bi{};
            bi.input.inputType = WS_XML_READER_INPUT_TYPE_BUFFER;
            bi.encodedData = copy.empty() ? nullptr : copy.data();
            bi.encodedDataSize = (ULONG)copy.size();

            WS_XML_READER_TEXT_ENCODING te{};
            te.encoding.encodingType = WS_XML_READER_ENCODING_TYPE_TEXT;
            te.charSet = WS_CHARSET_AUTO;

            WS_XML_READER_BINARY_ENCODING be{};
            be.encoding.encodingType = WS_XML_READER_ENCODING_TYPE_BINARY;

            WS_XML_READER_MTOM_ENCODING me{};
            me.encoding.encodingType = WS_XML_READER_ENCODING_TYPE_MTOM;
            me.textEncoding = &te.encoding;
            me.readMimeHeader = TRUE;

            const WS_XML_READER_ENCODING *enc =
                (sel & 3) == 0 ? &te.encoding :
                (sel & 3) == 1 ? &be.encoding : &me.encoding;

            if (SUCCEEDED(WsSetInput(rdr, enc, &bi.input, nullptr, 0, nullptr))) {
                for (int step = 0; step < 128; step++) {
                    const WS_XML_NODE *node = nullptr;
                    if (FAILED(WsGetReaderNode(rdr, &node, nullptr)) || !node) break;
                    if (node->nodeType == WS_XML_NODE_TYPE_EOF) break;
                    if (node->nodeType == WS_XML_NODE_TYPE_TEXT) {
                        WCHAR cbuf[32]; ULONG got = 0;
                        if (step & 1) WsReadChars(rdr, cbuf, 32, &got, nullptr);
                        else { BYTE bbuf[32]; WsReadBytes(rdr, bbuf, 32, &got, nullptr); }
                    }
                    if (FAILED(WsReadNode(rdr, nullptr))) break;
                }
            }
            WsFreeReader(rdr);
        }
    }

    return 0;
}
