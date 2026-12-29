/*
 * Dual-arch regression test for Hunt 32 Code Unification wave w1440-h32-unify-fd2:
 *   - webservices_internal.h + webservices_xml.cpp: ws_parse_mbint31_buf (1/2/3/5-byte & malformed MBInt31)
 *   - cursoricon.cpp: tt_write_all_fd / tt_read_all_fd (.cur load, GetIconInfo, CopyIcon)
 *   - registry.cpp: tt_write_all_fd (hive log write, RegFlushKey, reopen & verify)
 *   - rasapi32_pbk.cpp: tt_open_eintr (phonebook create/read/enum/delete)
 *   - mshtml_script.cpp + mshtml_events.cpp: tt::try_make_shared (ScriptHost, EngineEntry, EventTargetStore, EventData)
 *   - p3_nobuiltin_a.cpp: tt_write_all_fd (feclient EfsClientWriteFileWithHeaderRaw / EfsClientReadFileRaw)
 *   - share.cpp: tt_open_eintr / tt_openat_eintr (CreateFileW share modes & DELETE_ON_CLOSE)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <mshtml.h>
#include <ras.h>
#include <webservices.h>
#ifndef WS_E_INVALID_FORMAT
#define WS_E_INVALID_FORMAT ((HRESULT)0x803d0000L)
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* ================================================================== 1. webservices MBInt31 */
static HRESULT feed_bin_xml(WS_XML_READER *reader, const BYTE *data, ULONG size,
                            WS_XML_DICTIONARY *static_dict)
{
    WS_XML_READER_BINARY_ENCODING enc;
    memset(&enc, 0, sizeof(enc));
    enc.encoding.encodingType = WS_XML_READER_ENCODING_TYPE_BINARY;
    enc.staticDictionary = static_dict;

    WS_XML_READER_BUFFER_INPUT inp;
    memset(&inp, 0, sizeof(inp));
    inp.input.inputType = WS_XML_READER_INPUT_TYPE_BUFFER;
    inp.encodedData = (void *)data;
    inp.encodedDataSize = size;

    HRESULT hr = WsSetInput(reader, &enc.encoding, &inp.input, NULL, 0, NULL);
    if (FAILED(hr)) return hr;
    return WsReadNode(reader, NULL);
}

static void test_webservices_mbint31(void)
{
    WS_XML_READER *reader = NULL;
    HRESULT hr = WsCreateReader(NULL, 0, &reader, NULL);
    CHECK(SUCCEEDED(hr) && reader != NULL, "WsCreateReader hr=0x%08lx", (unsigned long)hr);
    if (!reader) return;

    /* 1a. 1-byte MBInt31 element name + text */
    static const BYTE doc1[] = {
        0x40, 0x04, 'r', 'o', 'o', 't',
        0x98, 0x02, 'o', 'k',
        0x01
    };
    hr = feed_bin_xml(reader, doc1, (ULONG)sizeof(doc1), NULL);
    CHECK(SUCCEEDED(hr), "1-byte MBInt31 WsReadNode hr=0x%08lx", (unsigned long)hr);
    const WS_XML_NODE *node = NULL;
    CHECK(SUCCEEDED(WsGetReaderNode(reader, &node, NULL)) && node &&
          node->nodeType == WS_XML_NODE_TYPE_ELEMENT, "1-byte element node");
    if (node && node->nodeType == WS_XML_NODE_TYPE_ELEMENT) {
        const WS_XML_ELEMENT_NODE *en = (const WS_XML_ELEMENT_NODE *)node;
        CHECK(en->localName && en->localName->length == 4 &&
              memcmp(en->localName->bytes, "root", 4) == 0, "1-byte element name");
    }
    CHECK(SUCCEEDED(WsReadNode(reader, NULL)), "1-byte text node");
    WCHAR txt[16] = {0};
    ULONG got = 0;
    CHECK(SUCCEEDED(WsReadChars(reader, txt, 15, &got, NULL)) && got == 2 &&
          txt[0] == L'o' && txt[1] == L'k', "1-byte text chars got=%lu", (unsigned long)got);

    /* 1b. 2-byte MBInt31 element name (len = 130 => 0x82, 0x01) */
    BYTE doc2[1 + 2 + 130 + 1];
    doc2[0] = 0x40;
    doc2[1] = 0x82;
    doc2[2] = 0x01;
    memset(doc2 + 3, 'a', 130);
    doc2[3 + 130] = 0x01;
    hr = feed_bin_xml(reader, doc2, (ULONG)sizeof(doc2), NULL);
    CHECK(SUCCEEDED(hr), "2-byte MBInt31 WsReadNode hr=0x%08lx", (unsigned long)hr);
    node = NULL;
    CHECK(SUCCEEDED(WsGetReaderNode(reader, &node, NULL)) && node &&
          node->nodeType == WS_XML_NODE_TYPE_ELEMENT, "2-byte element node");
    if (node && node->nodeType == WS_XML_NODE_TYPE_ELEMENT) {
        const WS_XML_ELEMENT_NODE *en = (const WS_XML_ELEMENT_NODE *)node;
        CHECK(en->localName && en->localName->length == 130 &&
              en->localName->bytes[0] == 'a' && en->localName->bytes[129] == 'a',
              "2-byte element name len=%lu", en->localName ? (unsigned long)en->localName->length : 0ul);
    }

    /* 1c. 3-byte MBInt31 element name (len = 16385 => 0x81, 0x80, 0x01) */
    size_t sz3 = 1 + 3 + 16385 + 1;
    BYTE *doc3 = (BYTE *)malloc(sz3);
    CHECK(doc3 != NULL, "malloc doc3");
    if (doc3) {
        doc3[0] = 0x40;
        doc3[1] = 0x81;
        doc3[2] = 0x80;
        doc3[3] = 0x01;
        memset(doc3 + 4, 'b', 16385);
        doc3[4 + 16385] = 0x01;
        hr = feed_bin_xml(reader, doc3, (ULONG)sz3, NULL);
        CHECK(SUCCEEDED(hr), "3-byte MBInt31 WsReadNode hr=0x%08lx", (unsigned long)hr);
        node = NULL;
        CHECK(SUCCEEDED(WsGetReaderNode(reader, &node, NULL)) && node &&
              node->nodeType == WS_XML_NODE_TYPE_ELEMENT, "3-byte element node");
        if (node && node->nodeType == WS_XML_NODE_TYPE_ELEMENT) {
            const WS_XML_ELEMENT_NODE *en = (const WS_XML_ELEMENT_NODE *)node;
            CHECK(en->localName && en->localName->length == 16385 &&
                  en->localName->bytes[0] == 'b' && en->localName->bytes[16384] == 'b',
                  "3-byte element name len=%lu", en->localName ? (unsigned long)en->localName->length : 0ul);
        }
        free(doc3);
    }

    /* 1d. 2-byte MBInt31 dictionary ID (0x42 ShortDictionaryElement, rawId=260 => idx=130) */
    WS_XML_STRING dict_strs[140];
    char names[140][16];
    memset(dict_strs, 0, sizeof(dict_strs));
    WS_XML_DICTIONARY dict;
    memset(&dict, 0, sizeof(dict));
    dict.strings = dict_strs;
    dict.stringCount = 140;
    dict.isConst = TRUE;
    for (ULONG i = 0; i < 140; i++) {
        int n = snprintf(names[i], sizeof(names[i]), "tag%lu", (unsigned long)i);
        dict_strs[i].length = (ULONG)n;
        dict_strs[i].bytes = (BYTE *)names[i];
        dict_strs[i].dictionary = &dict;
        dict_strs[i].id = i;
    }
    static const BYTE doc_dict[] = { 0x42, 0x84, 0x02, 0x01 }; /* rawId = 260 => static idx 130 ("tag130") */
    hr = feed_bin_xml(reader, doc_dict, (ULONG)sizeof(doc_dict), &dict);
    CHECK(SUCCEEDED(hr), "dict MBInt31 WsReadNode hr=0x%08lx", (unsigned long)hr);
    node = NULL;
    CHECK(SUCCEEDED(WsGetReaderNode(reader, &node, NULL)) && node &&
          node->nodeType == WS_XML_NODE_TYPE_ELEMENT, "dict element node");
    if (node && node->nodeType == WS_XML_NODE_TYPE_ELEMENT) {
        const WS_XML_ELEMENT_NODE *en = (const WS_XML_ELEMENT_NODE *)node;
        CHECK(en->localName && en->localName->length == 6 &&
              memcmp(en->localName->bytes, "tag130", 6) == 0, "dict element name");
    }

    /* 1e. Malformed MBInt31: truncated, 5th-byte high-bits overflow, >5 bytes, 0x7FFFFFFF > len */
    static const BYTE bad_trunc[] = { 0x40, 0x80 };
    static const BYTE bad_ovf[]   = { 0x40, 0x80, 0x80, 0x80, 0x80, 0x08 };
    static const BYTE bad_6byte[] = { 0x40, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00 };
    static const BYTE bad_max[]   = { 0x40, 0xFF, 0xFF, 0xFF, 0xFF, 0x07 };
    CHECK(feed_bin_xml(reader, bad_trunc, (ULONG)sizeof(bad_trunc), NULL) == WS_E_INVALID_FORMAT, "truncated MBInt31");
    CHECK(feed_bin_xml(reader, bad_ovf,   (ULONG)sizeof(bad_ovf),   NULL) == WS_E_INVALID_FORMAT, "5th-byte overflow MBInt31");
    CHECK(feed_bin_xml(reader, bad_6byte, (ULONG)sizeof(bad_6byte), NULL) == WS_E_INVALID_FORMAT, "6-byte MBInt31");
    CHECK(feed_bin_xml(reader, bad_max,   (ULONG)sizeof(bad_max),   NULL) == WS_E_INVALID_FORMAT, "0x7FFFFFFF > len MBInt31");

    WsFreeReader(reader);
}

/* ================================================================== 2. cursoricon */
static void test_cursoricon(void)
{
    WCHAR tmp_dir[MAX_PATH] = {0}, cur_path[MAX_PATH] = {0};
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tmp_dir, L"cur", 0, cur_path) != 0, "GetTempFileNameW");

    /* Build a minimal valid 16x16 32-bpp .cur file (hotspot 3, 5) */
    const DWORD w = 16, h = 16;
    const DWORD xor_sz = w * h * 4;
    const DWORD and_stride = ((w + 31) / 32) * 4;
    const DWORD and_sz = and_stride * h;
    const DWORD dib_sz = sizeof(BITMAPINFOHEADER) + xor_sz + and_sz;
    const DWORD total_sz = 6 + 16 + dib_sz;
    BYTE *buf = (BYTE *)calloc(1, total_sz);
    CHECK(buf != NULL, "calloc .cur");
    if (buf) {
        /* ICONDIR */
        buf[2] = 2; /* type = cursor */
        buf[4] = 1; /* count = 1 */
        /* ICONDIRENTRY */
        buf[6] = (BYTE)w;
        buf[7] = (BYTE)h;
        *(WORD *)(buf + 10) = 3; /* xHotspot */
        *(WORD *)(buf + 12) = 5; /* yHotspot */
        *(DWORD *)(buf + 14) = dib_sz;
        *(DWORD *)(buf + 18) = 22; /* offset */
        BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)(buf + 22);
        bih->biSize = sizeof(BITMAPINFOHEADER);
        bih->biWidth = (LONG)w;
        bih->biHeight = (LONG)(h * 2);
        bih->biPlanes = 1;
        bih->biBitCount = 32;
        bih->biSizeImage = xor_sz + and_sz;
        DWORD *px = (DWORD *)(buf + 22 + sizeof(BITMAPINFOHEADER));
        for (DWORD i = 0; i < w * h; i++) px[i] = 0xFF336699u;

        HANDLE hf = CreateFileW(cur_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD written = 0;
        CHECK(hf != INVALID_HANDLE_VALUE && WriteFile(hf, buf, total_sz, &written, NULL) && written == total_sz,
              "write .cur file");
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        free(buf);

        HCURSOR hc = (HCURSOR)LoadImageW(NULL, cur_path, IMAGE_CURSOR, 16, 16, LR_LOADFROMFILE);
        CHECK(hc != NULL, "LoadImageW .cur gle=%lu", (unsigned long)GetLastError());
        if (hc) {
            ICONINFO ii;
            memset(&ii, 0, sizeof(ii));
            CHECK(GetIconInfo((HICON)hc, &ii) != 0, "GetIconInfo");
            CHECK(ii.fIcon == FALSE && ii.xHotspot == 3 && ii.yHotspot == 5 && ii.hbmMask != NULL,
                  "cursor info fIcon=%d hot=(%lu,%lu)", ii.fIcon,
                  (unsigned long)ii.xHotspot, (unsigned long)ii.yHotspot);
            if (ii.hbmMask) DeleteObject(ii.hbmMask);
            if (ii.hbmColor) DeleteObject(ii.hbmColor);

            HICON cp = CopyIcon((HICON)hc);
            CHECK(cp != NULL, "CopyIcon");
            if (cp) CHECK(DestroyIcon(cp) != 0, "DestroyIcon copy");
            CHECK(DestroyCursor(hc) != 0, "DestroyCursor");
        }
    }
    DeleteFileW(cur_path);
}

/* ================================================================== 3. registry */
static void test_registry_flush_reload(void)
{
    static const WCHAR kSubKey[] = L"Software\\TitaniaTest_H32_Unify_FD2";
    RegDeleteTreeW(HKEY_CURRENT_USER, kSubKey);

    HKEY hk = NULL;
    DWORD disp = 0;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, kSubKey, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, &disp);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW rc=%ld", rc);
    if (rc != ERROR_SUCCESS || !hk) return;

    const WCHAR sval[] = L"unify-fd2-value";
    DWORD dval = 0x1440CAFEu;
    BYTE blob[16384];
    for (size_t i = 0; i < sizeof(blob); i++) blob[i] = (BYTE)((i * 37u + 13u) & 0xFFu);

    CHECK(RegSetValueExW(hk, L"StrVal", 0, REG_SZ, (const BYTE *)sval, sizeof(sval)) == ERROR_SUCCESS, "Set StrVal");
    CHECK(RegSetValueExW(hk, L"DwordVal", 0, REG_DWORD, (const BYTE *)&dval, sizeof(dval)) == ERROR_SUCCESS, "Set DwordVal");
    CHECK(RegSetValueExW(hk, L"BigBin", 0, REG_BINARY, blob, (DWORD)sizeof(blob)) == ERROR_SUCCESS, "Set BigBin");
    CHECK(RegFlushKey(hk) == ERROR_SUCCESS, "RegFlushKey");
    RegCloseKey(hk);

    hk = NULL;
    rc = RegOpenKeyExW(HKEY_CURRENT_USER, kSubKey, 0, KEY_READ, &hk);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegOpenKeyExW rc=%ld", rc);
    if (rc == ERROR_SUCCESS && hk) {
        WCHAR sbuf[64] = {0};
        DWORD cb = sizeof(sbuf), typ = 0;
        CHECK(RegQueryValueExW(hk, L"StrVal", NULL, &typ, (BYTE *)sbuf, &cb) == ERROR_SUCCESS &&
              typ == REG_SZ && wcscmp(sbuf, sval) == 0, "Query StrVal");

        DWORD dgot = 0;
        cb = sizeof(dgot);
        CHECK(RegQueryValueExW(hk, L"DwordVal", NULL, &typ, (BYTE *)&dgot, &cb) == ERROR_SUCCESS &&
              typ == REG_DWORD && dgot == dval, "Query DwordVal");

        BYTE bgot[16384];
        memset(bgot, 0, sizeof(bgot));
        cb = (DWORD)sizeof(bgot);
        CHECK(RegQueryValueExW(hk, L"BigBin", NULL, &typ, bgot, &cb) == ERROR_SUCCESS &&
              typ == REG_BINARY && cb == sizeof(blob) && memcmp(bgot, blob, sizeof(blob)) == 0,
              "Query BigBin cb=%lu", (unsigned long)cb);
        RegCloseKey(hk);
    }
    CHECK(RegDeleteTreeW(HKEY_CURRENT_USER, kSubKey) == ERROR_SUCCESS, "RegDeleteTreeW cleanup");
}

/* ================================================================== 4. rasapi32 phonebook */
static void test_rasapi32_pbk(void)
{
    WCHAR tmp_dir[MAX_PATH] = {0}, pbk_path[MAX_PATH] = {0};
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "GetTempPathW");
    snprintf((char *)pbk_path, 1, ""); /* keep -Wall quiet if unused */
    lstrcpyW(pbk_path, tmp_dir);
    lstrcatW(pbk_path, L"h32_unify_fd2.pbk");
    DeleteFileW(pbk_path);

    DWORD cb = 0;
    RasGetEntryPropertiesW(NULL, NULL, NULL, &cb, NULL, NULL);
    if (cb < sizeof(RASENTRYW)) cb = sizeof(RASENTRYW);

    RASENTRYW *e = (RASENTRYW *)calloc(1, cb + 64);
    CHECK(e != NULL, "calloc RASENTRYW");
    if (e) {
        e->dwSize = cb;
        DWORD dcb = cb;
        CHECK(RasGetEntryPropertiesW(NULL, L"", e, &dcb, NULL, NULL) == 0, "default RASENTRYW");
        e->dwType = RASET_Vpn;
        e->dwfNetProtocols = RASNP_Ip;
        lstrcpyW(e->szLocalPhoneNumber, L"555-1440");
        lstrcpyW(e->szDeviceType, L"vpn");
        lstrcpyW(e->szDeviceName, L"WAN Miniport (IKEv2)");
        DWORD r = RasSetEntryPropertiesW(pbk_path, L"UnifyFd2Entry", e, cb, NULL, 0);
        CHECK(r == 0, "RasSetEntryPropertiesW r=%lu", (unsigned long)r);

        RASENTRYW *got = (RASENTRYW *)calloc(1, cb + 64);
        if (got) {
            got->dwSize = cb;
            DWORD gcb = cb;
            r = RasGetEntryPropertiesW(pbk_path, L"UnifyFd2Entry", got, &gcb, NULL, NULL);
            CHECK(r == 0 && wcscmp(got->szLocalPhoneNumber, L"555-1440") == 0,
                  "RasGetEntryPropertiesW r=%lu phone=%ls", (unsigned long)r, got->szLocalPhoneNumber);
            free(got);
        }

        RASENTRYNAMEW names[4];
        memset(names, 0, sizeof(names));
        names[0].dwSize = sizeof(RASENTRYNAMEW);
        DWORD ncb = sizeof(names), cnt = 0;
        r = RasEnumEntriesW(NULL, pbk_path, names, &ncb, &cnt);
        CHECK(r == 0 && cnt == 1 && wcscmp(names[0].szEntryName, L"UnifyFd2Entry") == 0,
              "RasEnumEntriesW r=%lu cnt=%lu", (unsigned long)r, (unsigned long)cnt);

        r = RasDeleteEntryW(pbk_path, L"UnifyFd2Entry");
        CHECK(r == 0, "RasDeleteEntryW r=%lu", (unsigned long)r);
        free(e);
    }
    DeleteFileW(pbk_path);
}

/* ================================================================== 5. mshtml script + events */
static const GUID kCLSID_HTMLDocument_t = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IDocumentEvent_t = { 0x305104BC, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

static void test_mshtml_script_events(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    IHTMLDocument2 *doc = NULL;
    hr = CoCreateInstance(&kCLSID_HTMLDocument_t, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IHTMLDocument2, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (doc) {
        IPersistStreamInit *psi = NULL;
        if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi)) && psi) {
            const char *html = "<!DOCTYPE html><html><body><script>window.unify_fd2 = 1440;</script><div id='d'>hi</div></body></html>";
            size_t len = strlen(html);
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len);
            if (hg) {
                void *p = GlobalLock(hg);
                if (p) memcpy(p, html, len);
                GlobalUnlock(hg);
                IStream *stm = NULL;
                if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm)) && stm) {
                    hr = IPersistStreamInit_Load(psi, stm);
                    CHECK(SUCCEEDED(hr), "IPersistStreamInit_Load hr=0x%08lx", (unsigned long)hr);
                    IStream_Release(stm);
                } else {
                    GlobalFree(hg);
                }
            }
            IPersistStreamInit_Release(psi);
        }

        /* Exercises tt::try_make_shared<EventData> via IHTMLDocument4::createEventObject */
        IHTMLDocument4 *doc4 = NULL;
        if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument4, (void **)&doc4)) && doc4) {
            IHTMLEventObj *ev = NULL;
            hr = IHTMLDocument4_createEventObject(doc4, NULL, &ev);
            CHECK(SUCCEEDED(hr) && ev != NULL, "createEventObject hr=0x%08lx", (unsigned long)hr);
            if (ev) IHTMLEventObj_Release(ev);
            IHTMLDocument4_Release(doc4);
        }

        /* Exercises tt::try_make_shared<EventData> via IDocumentEvent::createEvent */
        IDocumentEvent *docEv = NULL;
        if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &kIID_IDocumentEvent_t, (void **)&docEv)) && docEv) {
            IDOMEvent *de = NULL;
            BSTR btype = SysAllocString(L"Event");
            hr = IDocumentEvent_createEvent(docEv, btype, &de);
            CHECK(SUCCEEDED(hr) && de != NULL, "IDocumentEvent::createEvent hr=0x%08lx", (unsigned long)hr);
            SysFreeString(btype);
            if (de) IDOMEvent_Release(de);
            IDocumentEvent_Release(docEv);
        }

        /* Exercises tt::try_make_shared<ScriptHostImpl/EngineEntry/ScriptDispBox> via execScript */
        IHTMLWindow2 *win = NULL;
        if (SUCCEEDED(IHTMLDocument2_get_parentWindow(doc, &win)) && win) {
            BSTR code = SysAllocString(L"window.unify_fd2 = (window.unify_fd2 || 0) + 1;");
            BSTR lang = SysAllocString(L"JScript");
            VARIANT ret;
            VariantInit(&ret);
            hr = IHTMLWindow2_execScript(win, code, lang, &ret);
            CHECK(SUCCEEDED(hr), "IHTMLWindow2::execScript hr=0x%08lx", (unsigned long)hr);
            VariantClear(&ret);
            SysFreeString(code);
            SysFreeString(lang);
            IHTMLWindow2_Release(win);
        }

        IHTMLDocument2_Release(doc);
    }
    CoUninitialize();
}

/* ================================================================== 6. p3_nobuiltin_a (feclient) */
typedef struct {
    const BYTE *data;
    ULONG total;
    ULONG sent;
} FeImportCtx;

typedef struct {
    BYTE buf[16384];
    ULONG total;
} FeExportCtx;

static DWORD WINAPI fe_import_cb(BYTE *pbData, void *pvCtx, ULONG *ulLength)
{
    FeImportCtx *c = (FeImportCtx *)pvCtx;
    if (c->sent >= c->total) { *ulLength = 0; return ERROR_SUCCESS; }
    ULONG rem = c->total - c->sent;
    ULONG chunk = rem > 2048 ? 2048 : rem;
    if (chunk > *ulLength) chunk = *ulLength;
    memcpy(pbData, c->data + c->sent, chunk);
    c->sent += chunk;
    *ulLength = chunk;
    return ERROR_SUCCESS;
}

static DWORD WINAPI fe_export_cb(BYTE *pbData, void *pvCtx, ULONG ulLength)
{
    FeExportCtx *c = (FeExportCtx *)pvCtx;
    if (ulLength > 0 && c->total + ulLength <= sizeof(c->buf)) {
        memcpy(c->buf + c->total, pbData, ulLength);
        c->total += ulLength;
    }
    return ERROR_SUCCESS;
}

static void test_feclient_raw_io(void)
{
    HMODULE m = LoadLibraryA("feclient.dll");
    CHECK(m != NULL, "LoadLibraryA(feclient.dll)");
    if (!m) return;

    DWORD (WINAPI *pOpenRaw)(const WCHAR *, ULONG, void **) =
        (DWORD (WINAPI *)(const WCHAR *, ULONG, void **))(void *)GetProcAddress(m, "EfsClientOpenFileRaw");
    DWORD (WINAPI *pWriteHdrRaw)(void *, void *, void *, const void *, ULONG, ULONG, ULONG, ULONG) =
        (DWORD (WINAPI *)(void *, void *, void *, const void *, ULONG, ULONG, ULONG, ULONG))(void *)GetProcAddress(m, "EfsClientWriteFileWithHeaderRaw");
    DWORD (WINAPI *pReadRaw)(void *, void *, void *) =
        (DWORD (WINAPI *)(void *, void *, void *))(void *)GetProcAddress(m, "EfsClientReadFileRaw");
    void (WINAPI *pCloseRaw)(void *) =
        (void (WINAPI *)(void *))(void *)GetProcAddress(m, "EfsClientCloseFileRaw");

    CHECK(pOpenRaw && pWriteHdrRaw && pReadRaw && pCloseRaw, "feclient raw exports");
    if (pOpenRaw && pWriteHdrRaw && pReadRaw && pCloseRaw) {
        WCHAR tmp_dir[MAX_PATH] = {0}, tmp_file[MAX_PATH] = {0};
        GetTempPathW(MAX_PATH, tmp_dir);
        GetTempFileNameW(tmp_dir, L"fe2", 0, tmp_file);

        BYTE hdr[12] = "H32FD2HDR::";
        BYTE payload[9000];
        for (size_t i = 0; i < sizeof(payload); i++) payload[i] = (BYTE)((i * 19u + 7u) & 0xFFu);

        void *ctx = NULL;
        CHECK(pOpenRaw(tmp_file, 1 /* CREATE_FOR_IMPORT */, &ctx) == 0 && ctx != NULL, "EfsClientOpenFileRaw import");
        if (ctx) {
            FeImportCtx ictx = { payload, (ULONG)sizeof(payload), 0 };
            CHECK(pWriteHdrRaw((void *)fe_import_cb, &ictx, ctx, hdr, (ULONG)sizeof(hdr), 0, 0, 0) == 0,
                  "EfsClientWriteFileWithHeaderRaw");
            pCloseRaw(ctx);
        }

        ctx = NULL;
        CHECK(pOpenRaw(tmp_file, 0, &ctx) == 0 && ctx != NULL, "EfsClientOpenFileRaw export");
        if (ctx) {
            FeExportCtx ectx;
            memset(&ectx, 0, sizeof(ectx));
            CHECK(pReadRaw((void *)fe_export_cb, &ectx, ctx) == 0, "EfsClientReadFileRaw");
            pCloseRaw(ctx);
            CHECK(ectx.total == sizeof(hdr) + sizeof(payload) &&
                  memcmp(ectx.buf, hdr, sizeof(hdr)) == 0 &&
                  memcmp(ectx.buf + sizeof(hdr), payload, sizeof(payload)) == 0,
                  "feclient raw round-trip total=%lu", (unsigned long)ectx.total);
        }
        DeleteFileW(tmp_file);
    }
    FreeLibrary(m);
}

/* ================================================================== 7. share.cpp */
static void test_share_modes(void)
{
    WCHAR tmp_dir[MAX_PATH] = {0}, path[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"sh2", 0, path);

    HANDLE h1 = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE, "share h1 open");
    if (h1 != INVALID_HANDLE_VALUE) {
        HANDLE hbad = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hbad == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION,
              "share conflict gle=%lu", (unsigned long)GetLastError());
        if (hbad != INVALID_HANDLE_VALUE) CloseHandle(hbad);

        HANDLE hok = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hok != INVALID_HANDLE_VALUE, "share compatible reader");
        if (hok != INVALID_HANDLE_VALUE) CloseHandle(hok);
        CloseHandle(h1);
    }

    HANDLE hdel = CreateFileW(path, GENERIC_READ | GENERIC_WRITE | DELETE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(hdel != INVALID_HANDLE_VALUE, "DELETE_ON_CLOSE open");
    if (hdel != INVALID_HANDLE_VALUE) CloseHandle(hdel);
    CHECK(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES, "DELETE_ON_CLOSE removed file");
}

int main(void)
{
    test_webservices_mbint31();
    test_cursoricon();
    test_registry_flush_reload();
    test_rasapi32_pbk();
    test_mshtml_script_events();
    test_feclient_raw_io();
    test_share_modes();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H32_UNIFY_FD2_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H32_UNIFY_FD2_1440 OK (%d checks)\n", g_checks);
    return 0;
}
