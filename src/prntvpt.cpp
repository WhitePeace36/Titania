/*
 * prntvpt.dll: Print Ticket & Print Capabilities XML Provider API (14 exports).
 *
 * Implements full Print Schema v1 XML generation, parsing, merging/validation, and
 * bidirectional DEVMODEW <-> PrintTicket conversion backed by Titania's printers/forms.
 */
#include "print.h"
#include "com.h"
#include "util/oleaut_decl.h"
#include "util/code_ptr.h"
#include "util/guest_probe.h"
#include "util/istream_read.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "ui.h"
#include <mutex>
#include <new>
#include <set>
#include <stdio.h>
#include <stdlib.h>
#include <string>
#include <string.h>
#include <unordered_map>
#include <vector>

/* COM interfaces called across ABI boundary must NOT be in an anonymous namespace */
struct ISequentialStream_pt : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
};
struct IStream_pt : ISequentialStream_pt {
    virtual HRESULT WINAPI Seek(LONGLONG dlibMove, DWORD dwOrigin, ULONGLONG *plibNewPosition) = 0;
    virtual HRESULT WINAPI SetSize(ULONGLONG libNewSize) = 0;
    virtual HRESULT WINAPI CopyTo(IStream_pt *pstm, ULONGLONG cb, ULONGLONG *pcbRead, ULONGLONG *pcbWritten) = 0;
    virtual HRESULT WINAPI Commit(DWORD grfCommitFlags) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI LockRegion(ULONGLONG libOffset, ULONGLONG cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI UnlockRegion(ULONGLONG libOffset, ULONGLONG cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI Stat(void *pstatstg, DWORD grfStatFlag) = 0;
    virtual HRESULT WINAPI Clone(IStream_pt **ppstm) = 0;
};

namespace {

constexpr HRESULT HR_E_HANDLE = (HRESULT)0x80070006;
constexpr HRESULT HR_S_PT_NO_CONFLICT = (HRESULT)0x00040001;
constexpr HRESULT HR_E_PRINTTICKET_FORMAT = (HRESULT)0x80040003;
constexpr HRESULT HR_E_DELTA_PRINTTICKET_FORMAT = (HRESULT)0x80040005;
constexpr HRESULT HR_E_INVALID_PRINTER = (HRESULT)0x80070709; /* HRESULT_FROM_WIN32(ERROR_INVALID_PRINTER_NAME) */

bool probe_istream_readable(IStream_pt *s) { return s && tt_probe_com_slots(s, { 3 }); }
bool probe_istream_writable(IStream_pt *s) { return s && tt_probe_com_slots(s, { 4 }); }

enum : DWORD {
    DM_ORIENTATION_ = 0x1, DM_PAPERSIZE_ = 0x2, DM_PAPERLENGTH_ = 0x4, DM_PAPERWIDTH_ = 0x8,
    DM_SCALE_ = 0x10, DM_COPIES_ = 0x100, DM_PRINTQUALITY_ = 0x400, DM_COLOR_ = 0x800,
    DM_DUPLEX_ = 0x1000, DM_YRESOLUTION_ = 0x2000, DM_COLLATE_ = 0x8000, DM_FORMNAME_ = 0x10000,
};

struct pt_provider {
    tt_wstr printer_name;
    DWORD version = 1;
#if !TT_64
    uint64_t owner_serial = 0;
#endif
};

pthread_mutex_t pt_mu = PTHREAD_MUTEX_INITIALIZER;
std::set<pt_provider *> pt_providers;

bool get_provider(void *h, tt_wstr *printer_out)
{
    tt::ScopedLock g(pt_mu);
    if (!h || !pt_providers.count((pt_provider *)h)) return false;
    if (printer_out) {
        const tt_wstr &src = ((pt_provider *)h)->printer_name;
        if (!tt::try_str_reserve(*printer_out, src.size())) return false;
        *printer_out = src;
    }
    return true;
}

void set_bstr_err(WCHAR **pbstr, const char16_t *msg)
{
    if (!pbstr) return;
    NTSTATUS st = 0;
    if (!tt_probe_write_range(pbstr, sizeof(WCHAR *), &st)) return;
    if (!msg) { *pbstr = nullptr; return; }
    *pbstr = tt_SysAllocString((const WCHAR *)msg);
}

bool normalize_xml_bytes(const uint8_t *raw, size_t n, std::string &out)
{
    if (n >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF) {
        if (!tt::try_str_reset_resize(out, n - 3)) return false;
        if (n > 3) memcpy(&out[0], raw + 3, n - 3);
        return true;
    }
    if (n >= 2 && raw[0] == 0xFF && raw[1] == 0xFE) {
        size_t nw = (n - 2) / 2;
        out.clear();
        WCHAR chunk[4096];
        size_t off = 0;
        while (off < nw) {
            size_t k = std::min<size_t>(4096, nw - off);
            memcpy(chunk, raw + 2 + off * 2, k * 2);
            if (k == 4096 && off + k < nw && (chunk[k - 1] & 0xFC00u) == 0xD800u) k--;
            char *u8 = tt_w2u(chunk, (int)k);
            if (!u8) { out.clear(); return false; }
            size_t ulen = strlen(u8);
            size_t next_sz = 0;
            if (__builtin_add_overflow(out.size(), ulen, &next_sz) || !tt::try_str_reserve(out, next_sz)) {
                free(u8);
                out.clear();
                return false;
            }
            out.append(u8, ulen);
            free(u8);
            off += k;
        }
        return true;
    }
    if (!tt::try_str_reset_resize(out, n)) return false;
    if (n) memcpy(&out[0], raw, n);
    return true;
}

bool read_stream_all(IStream_pt *stm, std::string &out)
{
    tt::TryBuf raw;
    if (tt_istream_read_all(stm, raw) < 0) return false;
    return normalize_xml_bytes(raw.bytes(), raw.size(), out);
}

bool write_stream_consume(IStream_pt *stm, std::string &&data)
{
    if (!probe_istream_writable(stm)) return false;
    if (data.empty()) return true;
    tt::Box<std::string> owned;
    if (!owned) return false;
    owned->swap(data);
    return tt_istream_write_all(stm, owned->data(), owned->size()) >= 0;
}

struct psk_paper_map {
    short id;
    const char *psk_name;
};
const psk_paper_map paper_maps[] = {
    { 1, "NorthAmericaLetter" }, { 3, "NorthAmericaTabloid" }, { 5, "NorthAmericaLegal" },
    { 6, "NorthAmericaStatement" }, { 7, "NorthAmericaExecutive" }, { 8, "ISOA3" },
    { 9, "ISOA4" }, { 11, "ISOA5" }, { 12, "JISB4" }, { 13, "JISB5" },
    { 20, "NorthAmericaNumber10Envelope" }, { 27, "ISODLEnvelope" },
    { 28, "ISOC5Envelope" }, { 70, "ISOA6" },
};

const char *paper_id_to_psk(short id)
{
    for (const auto &m : paper_maps) if (m.id == id) return m.psk_name;
    return "ISOA4";
}

short psk_to_paper_id(const std::string &name)
{
    size_t colon = name.rfind(':');
    std::string bare = colon == std::string::npos ? name : name.substr(colon + 1);
    for (const auto &m : paper_maps) {
        if (bare == m.psk_name) return m.id;
    }
    return 0;
}

std::string build_print_ticket_xml(const tt_devmodew &dm, DWORD scope)
{
    std::string xml;
    xml.reserve(2048);
    xml += "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
           "<psf:PrintTicket xmlns:psf=\"http://schemas.microsoft.com/windows/2003/08/printing/printschemaframework\" "
           "xmlns:psk=\"http://schemas.microsoft.com/windows/2003/08/printing/printschemakeywords\" "
           "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" "
           "xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" version=\"1\">\n";

    /* Page scope features */
    const tt_form *fm = tt_form_by_id(dm.dmPaperSize);
    int w_um = (dm.dmPaperSize == 256 && dm.dmPaperWidth > 0) ? dm.dmPaperWidth * 100 : (fm ? fm->w : 210000);
    int h_um = (dm.dmPaperSize == 256 && dm.dmPaperLength > 0) ? dm.dmPaperLength * 100 : (fm ? fm->h : 297000);
    char num[64];

    xml += "  <psf:Feature name=\"psk:PageMediaSize\">\n";
    xml += "    <psf:Option name=\"psk:";
    xml += (dm.dmPaperSize == 256) ? "CustomMediaSize" : paper_id_to_psk(dm.dmPaperSize);
    xml += "\">\n";
    snprintf(num, sizeof num, "%d", w_um);
    xml += "      <psf:ScoredProperty name=\"psk:MediaSizeWidth\"><psf:Value xsi:type=\"xsd:integer\">";
    xml += num;
    xml += "</psf:Value></psf:ScoredProperty>\n";
    snprintf(num, sizeof num, "%d", h_um);
    xml += "      <psf:ScoredProperty name=\"psk:MediaSizeHeight\"><psf:Value xsi:type=\"xsd:integer\">";
    xml += num;
    xml += "</psf:Value></psf:ScoredProperty>\n";
    xml += "    </psf:Option>\n  </psf:Feature>\n";

    xml += "  <psf:Feature name=\"psk:PageOrientation\">\n    <psf:Option name=\"psk:";
    xml += (dm.dmOrientation == 2) ? "Landscape" : "Portrait";
    xml += "\" />\n  </psf:Feature>\n";

    xml += "  <psf:Feature name=\"psk:PageOutputColor\">\n    <psf:Option name=\"psk:";
    xml += (dm.dmColor == 1) ? "Monochrome" : "Color";
    xml += "\" />\n  </psf:Feature>\n";

    int rx = dm.dmPrintQuality > 0 ? dm.dmPrintQuality : 600;
    int ry = dm.dmYResolution > 0 ? dm.dmYResolution : rx;
    xml += "  <psf:Feature name=\"psk:PageResolution\">\n    <psf:Option>\n";
    snprintf(num, sizeof num, "%d", rx);
    xml += "      <psf:ScoredProperty name=\"psk:ResolutionX\"><psf:Value xsi:type=\"xsd:integer\">";
    xml += num;
    xml += "</psf:Value></psf:ScoredProperty>\n";
    snprintf(num, sizeof num, "%d", ry);
    xml += "      <psf:ScoredProperty name=\"psk:ResolutionY\"><psf:Value xsi:type=\"xsd:integer\">";
    xml += num;
    xml += "</psf:Value></psf:ScoredProperty>\n";
    xml += "    </psf:Option>\n  </psf:Feature>\n";

    if (dm.dmScale >= 10 && dm.dmScale <= 400 && dm.dmScale != 100) {
        snprintf(num, sizeof num, "%d", (int)dm.dmScale);
        xml += "  <psf:Feature name=\"psk:PageScaling\">\n    <psf:Option name=\"psk:CustomSquare\">\n"
               "      <psf:ScoredProperty name=\"psk:Scale\"><psf:Value xsi:type=\"xsd:integer\">";
        xml += num;
        xml += "</psf:Value></psf:ScoredProperty>\n    </psf:Option>\n  </psf:Feature>\n";
    }

    if (scope >= 1 /* kPTDocumentScope */) {
        xml += "  <psf:Feature name=\"psk:DocumentCollate\">\n    <psf:Option name=\"psk:";
        xml += dm.dmCollate ? "Collated" : "Uncollated";
        xml += "\" />\n  </psf:Feature>\n";
    }

    if (scope >= 2 /* kPTJobScope */) {
        int copies = dm.dmCopies > 0 ? dm.dmCopies : 1;
        snprintf(num, sizeof num, "%d", copies);
        xml += "  <psf:ParameterInit name=\"psk:JobCopiesAllDocuments\">\n"
               "    <psf:Value xsi:type=\"xsd:integer\">";
        xml += num;
        xml += "</psf:Value>\n  </psf:ParameterInit>\n";

        xml += "  <psf:Feature name=\"psk:JobDuplexAllDocumentsContiguously\">\n    <psf:Option name=\"psk:";
        xml += dm.dmDuplex == 2 ? "TwoSidedLongEdge" : dm.dmDuplex == 3 ? "TwoSidedShortEdge" : "OneSided";
        xml += "\" />\n  </psf:Feature>\n";
    }

    xml += "</psf:PrintTicket>\n";
    return xml;
}

std::string build_print_caps_xml(const tt_printer_desc &p, const tt_devmodew &dm)
{
    std::string xml;
    xml.reserve(4096);
    xml += "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
           "<psf:PrintCapabilities xmlns:psf=\"http://schemas.microsoft.com/windows/2003/08/printing/printschemaframework\" "
           "xmlns:psk=\"http://schemas.microsoft.com/windows/2003/08/printing/printschemakeywords\" "
           "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" "
           "xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" version=\"1\">\n";

    /* PageMediaSize options from Titania's forms */
    int nf = 0;
    const tt_form *fl = tt_forms(&nf);
    xml += "  <psf:Feature name=\"psk:PageMediaSize\">\n";
    for (int i = 0; i < nf; i++) {
        char bw[32], bh[32];
        snprintf(bw, sizeof bw, "%d", fl[i].w);
        snprintf(bh, sizeof bh, "%d", fl[i].h);
        xml += "    <psf:Option name=\"psk:";
        xml += paper_id_to_psk(fl[i].id);
        xml += "\">\n      <psf:ScoredProperty name=\"psk:MediaSizeWidth\"><psf:Value xsi:type=\"xsd:integer\">";
        xml += bw;
        xml += "</psf:Value></psf:ScoredProperty>\n      <psf:ScoredProperty name=\"psk:MediaSizeHeight\"><psf:Value xsi:type=\"xsd:integer\">";
        xml += bh;
        xml += "</psf:Value></psf:ScoredProperty>\n    </psf:Option>\n";
    }
    xml += "  </psf:Feature>\n";

    xml += "  <psf:Feature name=\"psk:PageOrientation\">\n"
           "    <psf:Option name=\"psk:Portrait\" />\n"
           "    <psf:Option name=\"psk:Landscape\" />\n"
           "  </psf:Feature>\n";

    xml += "  <psf:Feature name=\"psk:PageOutputColor\">\n"
           "    <psf:Option name=\"psk:Color\" />\n"
           "    <psf:Option name=\"psk:Monochrome\" />\n"
           "  </psf:Feature>\n";

    xml += "  <psf:Feature name=\"psk:PageResolution\">\n"
           "    <psf:Option>\n"
           "      <psf:ScoredProperty name=\"psk:ResolutionX\"><psf:Value xsi:type=\"xsd:integer\">600</psf:Value></psf:ScoredProperty>\n"
           "      <psf:ScoredProperty name=\"psk:ResolutionY\"><psf:Value xsi:type=\"xsd:integer\">600</psf:Value></psf:ScoredProperty>\n"
           "    </psf:Option>\n";
    if (!p.pdf) {
        xml += "    <psf:Option>\n"
               "      <psf:ScoredProperty name=\"psk:ResolutionX\"><psf:Value xsi:type=\"xsd:integer\">300</psf:Value></psf:ScoredProperty>\n"
               "      <psf:ScoredProperty name=\"psk:ResolutionY\"><psf:Value xsi:type=\"xsd:integer\">300</psf:Value></psf:ScoredProperty>\n"
               "    </psf:Option>\n";
    }
    xml += "  </psf:Feature>\n";

    xml += "  <psf:Feature name=\"psk:DocumentCollate\">\n"
           "    <psf:Option name=\"psk:Collated\" />\n"
           "    <psf:Option name=\"psk:Uncollated\" />\n"
           "  </psf:Feature>\n";

    xml += "  <psf:Feature name=\"psk:JobDuplexAllDocumentsContiguously\">\n"
           "    <psf:Option name=\"psk:OneSided\" />\n"
           "    <psf:Option name=\"psk:TwoSidedLongEdge\" />\n"
           "    <psf:Option name=\"psk:TwoSidedShortEdge\" />\n"
           "  </psf:Feature>\n";

    xml += "  <psf:ParameterDef name=\"psk:JobCopiesAllDocuments\">\n"
           "    <psf:Property name=\"psf:DataType\"><psf:Value xsi:type=\"xsd:QName\">xsd:integer</psf:Value></psf:Property>\n"
           "    <psf:Property name=\"psf:MinValue\"><psf:Value xsi:type=\"xsd:integer\">1</psf:Value></psf:Property>\n"
           "    <psf:Property name=\"psf:MaxValue\"><psf:Value xsi:type=\"xsd:integer\">";
    xml += p.pdf ? "1" : "999";
    xml += "</psf:Value></psf:Property>\n"
           "    <psf:Property name=\"psf:DefaultValue\"><psf:Value xsi:type=\"xsd:integer\">1</psf:Value></psf:Property>\n"
           "  </psf:ParameterDef>\n";

    /* PageImageableSize */
    tt_page_metrics m = {};
    tt_devmode_metrics(&dm, &m);
    char iw[32], ih[32];
    snprintf(iw, sizeof iw, "%d", (int)((long long)m.phys_w * 25400 / (m.dpi_x ? m.dpi_x : 600)));
    snprintf(ih, sizeof ih, "%d", (int)((long long)m.phys_h * 25400 / (m.dpi_y ? m.dpi_y : 600)));
    xml += "  <psf:Property name=\"psk:PageImageableSize\">\n"
           "    <psf:Property name=\"psk:ImageableSizeWidth\"><psf:Value xsi:type=\"xsd:integer\">";
    xml += iw;
    xml += "</psf:Value></psf:Property>\n"
           "    <psf:Property name=\"psk:ImageableSizeHeight\"><psf:Value xsi:type=\"xsd:integer\">";
    xml += ih;
    xml += "</psf:Value></psf:Property>\n  </psf:Property>\n";

    xml += "</psf:PrintCapabilities>\n";
    return xml;
}

/* Lightweight PrintTicket XML parser extracting standard psk:* features into DEVMODEW */
bool extract_tag_value(const std::string &xml, size_t start, size_t end, int *out_int)
{
    size_t v = xml.find("Value", start);
    if (v == std::string::npos || v >= end) return false;
    size_t gt = xml.find('>', v);
    if (gt == std::string::npos || gt >= end) return false;
    size_t lt = xml.find('<', gt + 1);
    if (lt == std::string::npos || lt > end) return false;
    std::string val = xml.substr(gt + 1, lt - gt - 1);
    char *ep = nullptr;
    long n = strtol(val.c_str(), &ep, 10);
    if (ep == val.c_str()) return false;
    *out_int = (int)n;
    return true;
}

std::string extract_option_name(const std::string &xml, size_t start, size_t end)
{
    size_t op = xml.find("Option", start);
    if (op == std::string::npos || op >= end) return "";
    size_t nm = xml.find("name=", op);
    if (nm == std::string::npos || nm + 6 >= end) return "";
    char q = xml[nm + 5];
    if (q != '"' && q != '\'') return "";
    size_t qend = xml.find(q, nm + 6);
    if (qend == std::string::npos || qend >= end) return "";
    std::string raw = xml.substr(nm + 6, qend - (nm + 6));
    size_t colon = raw.rfind(':');
    return colon == std::string::npos ? raw : raw.substr(colon + 1);
}

/* Namespace-agnostic closing tag search: matches </Feature> or </anyprefix:Feature> */
size_t find_close_tag(const std::string &xml, size_t start, const char *local_name)
{
    size_t nlen = strlen(local_name);
    for (size_t pos = start; (pos = xml.find("</", pos)) != std::string::npos; pos += 2) {
        size_t gt = xml.find('>', pos + 2);
        if (gt == std::string::npos) break;
        size_t tstart = pos + 2;
        size_t tend = gt;
        while (tend > tstart && (xml[tend - 1] == ' ' || xml[tend - 1] == '\t' || xml[tend - 1] == '\r' || xml[tend - 1] == '\n')) tend--;
        for (size_t k = tend; k > tstart; k--) {
            if (xml[k - 1] == ':') { tstart = k; break; }
        }
        if (tend - tstart == nlen && xml.compare(tstart, nlen, local_name) == 0) return pos;
    }
    return xml.size();
}

bool validate_print_ticket_xml(const std::string &xml)
{
    const size_t n = xml.size();
    if (n == 0) return false;
    /* 1. Valid UTF-8 + XML 1.0 legal character check (no NUL or illegal control chars) */
    for (size_t i = 0; i < n; ) {
        unsigned char c = (unsigned char)xml[i];
        if (c < 0x80u) {
            if (c < 0x20u && c != '\t' && c != '\n' && c != '\r') return false;
            i++;
        } else if (c >= 0xC2u && c <= 0xDFu) {
            if (i + 1 >= n || ((unsigned char)xml[i + 1] & 0xC0u) != 0x80u) return false;
            i += 2;
        } else if (c >= 0xE0u && c <= 0xEFu) {
            if (i + 2 >= n) return false;
            unsigned char c1 = (unsigned char)xml[i + 1], c2 = (unsigned char)xml[i + 2];
            if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u) return false;
            if (c == 0xE0u && c1 < 0xA0u) return false;
            if (c == 0xEDu && c1 >= 0xA0u) return false; /* UTF-16 surrogate */
            if (c == 0xEFu && c1 == 0xBFu && (c2 == 0xBEu || c2 == 0xBFu)) return false;
            i += 3;
        } else if (c >= 0xF0u && c <= 0xF4u) {
            if (i + 3 >= n) return false;
            unsigned char c1 = (unsigned char)xml[i + 1], c2 = (unsigned char)xml[i + 2], c3 = (unsigned char)xml[i + 3];
            if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u || (c3 & 0xC0u) != 0x80u) return false;
            if (c == 0xF0u && c1 < 0x90u) return false;
            if (c == 0xF4u && c1 >= 0x90u) return false;
            i += 4;
        } else {
            return false;
        }
    }

    auto is_ws = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    auto is_ns = [](unsigned char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || c >= 0x80u;
    };
    auto is_nc = [&](unsigned char c) {
        return is_ns(c) || (c >= '0' && c <= '9') || c == '-' || c == '.';
    };
    auto skip_ws = [&](size_t &p) { while (p < n && is_ws(xml[p])) p++; };
    auto read_qname = [&](size_t &p, std::string &full, std::string &pfx, std::string &local) -> bool {
        if (p >= n || !is_ns((unsigned char)xml[p])) return false;
        size_t s = p;
        size_t colon = std::string::npos;
        while (p < n) {
            unsigned char c = (unsigned char)xml[p];
            if (c == ':') {
                if (colon != std::string::npos) return false;
                colon = p;
                p++;
                if (p >= n || !is_ns((unsigned char)xml[p])) return false;
                continue;
            }
            if (!is_nc(c)) break;
            p++;
        }
        full.assign(xml, s, p - s);
        if (colon == std::string::npos) { pfx.clear(); local = full; }
        else { pfx.assign(xml, s, colon - s); local.assign(xml, colon + 1, p - (colon + 1)); }
        return !local.empty();
    };
    auto read_attr_val = [&](size_t &p, std::string &val) -> bool {
        if (p >= n || (xml[p] != '"' && xml[p] != '\'')) return false;
        char q = xml[p++];
        size_t s = p;
        while (p < n && xml[p] != q) {
            if (xml[p] == '<') return false;
            p++;
        }
        if (p >= n) return false;
        val.assign(xml, s, p - s);
        p++;
        return true;
    };

    size_t p = 0;
    bool seen_root = false;
    bool at_prolog_start = true;
    std::vector<std::string> stack;
    std::unordered_map<std::string, std::string> root_ns;
    auto find_ns = [&](const std::string &pfx) -> const std::string * {
        auto it = root_ns.find(pfx);
        return it == root_ns.end() ? nullptr : &it->second;
    };

    while (p < n) {
        if (stack.empty()) {
            skip_ws(p);
            if (p != 0) at_prolog_start = false;
            if (p >= n) break;
            if (xml[p] != '<') return false;
        } else if (xml[p] != '<') {
            while (p < n && xml[p] != '<') {
                if (xml[p] == ']' && p + 2 < n && xml[p + 1] == ']' && xml[p + 2] == '>') return false;
                p++;
            }
            if (p >= n) break;
        }

        /* xml[p] == '<' */
        if (p + 1 >= n) return false;
        if (xml[p + 1] == '?') {
            p += 2;
            std::string target, tp, tl;
            if (!read_qname(p, target, tp, tl) || !tp.empty()) return false;
            bool is_xml_ci = (target.size() == 3 &&
                              ((unsigned char)target[0] | 32u) == 'x' &&
                              ((unsigned char)target[1] | 32u) == 'm' &&
                              ((unsigned char)target[2] | 32u) == 'l');
            if (is_xml_ci) {
                if (!at_prolog_start || target != "xml") return false;
                bool has_ver = false;
                while (p < n) {
                    size_t ws0 = p;
                    skip_ws(p);
                    if (p + 1 < n && xml[p] == '?' && xml[p + 1] == '>') { p += 2; break; }
                    if (p == ws0) return false;
                    std::string an, ap, al, av;
                    if (!read_qname(p, an, ap, al) || !ap.empty()) return false;
                    skip_ws(p);
                    if (p >= n || xml[p] != '=') return false;
                    p++;
                    skip_ws(p);
                    if (!read_attr_val(p, av)) return false;
                    if (an == "version") { if (av != "1.0" && av != "1.1") return false; has_ver = true; }
                    else if (an != "encoding" && an != "standalone") return false;
                }
                if (!has_ver) return false;
                at_prolog_start = false;
                continue;
            }
            at_prolog_start = false;
            if (p < n && !is_ws(xml[p]) && !(p + 1 < n && xml[p] == '?' && xml[p + 1] == '>')) return false;
            size_t end = xml.find("?>", p);
            if (end == std::string::npos) return false;
            p = end + 2;
            continue;
        }
        at_prolog_start = false;
        if (xml.compare(p, 4, "<!--") == 0) {
            size_t end = xml.find("-->", p + 4);
            if (end == std::string::npos) return false;
            if (xml.find("--", p + 4) < end) return false;
            p = end + 3;
            continue;
        }
        if (xml.compare(p, 9, "<![CDATA[") == 0) {
            if (stack.empty()) return false;
            size_t end = xml.find("]]>", p + 9);
            if (end == std::string::npos) return false;
            p = end + 3;
            continue;
        }
        if (xml[p + 1] == '/') {
            if (stack.empty()) return false;
            p += 2;
            std::string cname, cp, cl;
            if (!read_qname(p, cname, cp, cl)) return false;
            skip_ws(p);
            if (p >= n || xml[p] != '>') return false;
            p++;
            if (stack.back() != cname) return false;
            stack.pop_back();
            continue;
        }

        /* Start tag */
        if (stack.empty() && seen_root) return false;
        bool is_root = !seen_root;
        p++;
        std::string tname, tpfx, tloc;
        if (!read_qname(p, tname, tpfx, tloc)) return false;
        if (is_root && tloc != "PrintTicket") return false;

        std::vector<std::pair<std::string, std::string>> attrs;
        bool self_close = false;
        for (;;) {
            size_t ws0 = p;
            skip_ws(p);
            if (p >= n) return false;
            if (xml[p] == '>') { p++; break; }
            if (xml[p] == '/' && p + 1 < n && xml[p + 1] == '>') { p += 2; self_close = true; break; }
            if (p == ws0) return false;
            std::string an, ap, al, av;
            if (!read_qname(p, an, ap, al)) return false;
            skip_ws(p);
            if (p >= n || xml[p] != '=') return false;
            p++;
            skip_ws(p);
            if (!read_attr_val(p, av)) return false;
            if (is_root) {
                if (ap == "xmlns") root_ns[al] = av;
                else if (an == "xmlns") root_ns[""] = av;
            }
            attrs.emplace_back(std::move(an), std::move(av));
        }

        if (is_root) {
            seen_root = true;
            if (const std::string *uri = find_ns(tpfx)) {
                if (*uri != "http://schemas.microsoft.com/windows/2003/08/printing/printschemaframework")
                    return false;
            }
        }
        if (tloc == "Value") {
            for (const auto &kv : attrs) {
                size_t c = kv.first.find(':');
                if (c != std::string::npos && kv.first.compare(c + 1, std::string::npos, "type") == 0) {
                    std::string apfx = kv.first.substr(0, c);
                    if (const std::string *uri = find_ns(apfx)) {
                        if (*uri != "http://www.w3.org/2001/XMLSchema-instance") return false;
                    }
                    size_t vc = kv.second.find(':');
                    if (vc != std::string::npos) {
                        std::string vpfx = kv.second.substr(0, vc);
                        if (const std::string *vuri = find_ns(vpfx)) {
                            if (*vuri != "http://www.w3.org/2001/XMLSchema") return false;
                        }
                    }
                }
            }
        }
        if (!self_close) stack.push_back(std::move(tname));
    }
    return seen_root && stack.empty();
}

bool apply_print_ticket_xml(const std::string &xml, tt_devmodew &dm, DWORD scope)
{
    if (!validate_print_ticket_xml(xml)) return false;

    auto find_block = [&](const char *key, size_t *bs, size_t *be, const char *close_local) -> bool {
        size_t pos = xml.find(key);
        if (pos == std::string::npos) return false;
        *bs = pos;
        *be = find_close_tag(xml, pos, close_local);
        return true;
    };

    size_t bs = 0, be = 0;
    if (find_block("PageMediaSize", &bs, &be, "Feature")) {
        std::string opt = extract_option_name(xml, bs, be);
        short pid = psk_to_paper_id(opt);
        if (pid > 0) {
            if (const tt_form *fm = tt_form_by_id(pid)) {
                dm.dmPaperSize = fm->id;
                dm.dmFields |= DM_PAPERSIZE_ | DM_FORMNAME_;
                dm.dmFields &= ~(DWORD)(DM_PAPERWIDTH_ | DM_PAPERLENGTH_);
                memset(dm.dmFormName, 0, sizeof dm.dmFormName);
                for (int i = 0; i < 31 && fm->name[i]; i++) dm.dmFormName[i] = fm->name[i];
            }
        } else if (opt == "CustomMediaSize") {
            int w_um = 0, h_um = 0;
            size_t pw = xml.find("MediaSizeWidth", bs), ph = xml.find("MediaSizeHeight", bs);
            if (pw != std::string::npos && pw < be && extract_tag_value(xml, pw, be, &w_um) &&
                ph != std::string::npos && ph < be && extract_tag_value(xml, ph, be, &h_um) &&
                w_um > 0 && h_um > 0) {
                int w_10mm = w_um / 100;
                int h_10mm = h_um / 100;
                if (w_10mm < 1) w_10mm = 1; else if (w_10mm > 32767) w_10mm = 32767;
                if (h_10mm < 1) h_10mm = 1; else if (h_10mm > 32767) h_10mm = 32767;
                dm.dmPaperSize = 256;
                dm.dmPaperWidth = (short)w_10mm;
                dm.dmPaperLength = (short)h_10mm;
                dm.dmFields |= DM_PAPERSIZE_ | DM_PAPERWIDTH_ | DM_PAPERLENGTH_;
            }
        }
    }

    if (find_block("PageOrientation", &bs, &be, "Feature")) {
        std::string opt = extract_option_name(xml, bs, be);
        if (opt == "Landscape" || opt == "ReverseLandscape") { dm.dmOrientation = 2; dm.dmFields |= DM_ORIENTATION_; }
        else if (opt == "Portrait" || opt == "ReversePortrait") { dm.dmOrientation = 1; dm.dmFields |= DM_ORIENTATION_; }
    }

    if (find_block("PageOutputColor", &bs, &be, "Feature")) {
        std::string opt = extract_option_name(xml, bs, be);
        if (opt == "Monochrome" || opt == "Grayscale") { dm.dmColor = 1; dm.dmFields |= DM_COLOR_; }
        else if (opt == "Color") { dm.dmColor = 2; dm.dmFields |= DM_COLOR_; }
    }

    if (find_block("PageResolution", &bs, &be, "Feature")) {
        int rx = 0, ry = 0;
        size_t px = xml.find("ResolutionX", bs), py = xml.find("ResolutionY", bs);
        if (px != std::string::npos && px < be && extract_tag_value(xml, px, be, &rx) && rx >= 72 && rx <= 1200) {
            dm.dmPrintQuality = (short)rx; dm.dmFields |= DM_PRINTQUALITY_;
            if (py == std::string::npos || py >= be) { dm.dmYResolution = (short)rx; dm.dmFields |= DM_YRESOLUTION_; }
        }
        if (py != std::string::npos && py < be && extract_tag_value(xml, py, be, &ry) && ry >= 72 && ry <= 1200) {
            dm.dmYResolution = (short)ry; dm.dmFields |= DM_YRESOLUTION_;
        }
    }

    if (find_block("PageScaling", &bs, &be, "Feature")) {
        int sc = 0;
        size_t ps = xml.find("Scale", bs);
        if (ps != std::string::npos && ps < be && extract_tag_value(xml, ps, be, &sc) && sc >= 10 && sc <= 400) {
            dm.dmScale = (short)sc; dm.dmFields |= DM_SCALE_;
        }
    }

    if (scope >= 1 && find_block("DocumentCollate", &bs, &be, "Feature")) {
        std::string opt = extract_option_name(xml, bs, be);
        if (opt == "Collated") { dm.dmCollate = 1; dm.dmFields |= DM_COLLATE_; }
        else if (opt == "Uncollated") { dm.dmCollate = 0; dm.dmFields |= DM_COLLATE_; }
    }

    if (scope >= 2) {
        if (find_block("JobCopiesAllDocuments", &bs, &be, "ParameterInit")) {
            int copies = 0;
            if (extract_tag_value(xml, bs, be, &copies) && copies >= 1 && copies <= 999) {
                dm.dmCopies = (short)copies; dm.dmFields |= DM_COPIES_;
            }
        }
        if (find_block("JobDuplexAllDocumentsContiguously", &bs, &be, "Feature")) {
            std::string opt = extract_option_name(xml, bs, be);
            if (opt == "TwoSidedLongEdge") { dm.dmDuplex = 2; dm.dmFields |= DM_DUPLEX_; }
            else if (opt == "TwoSidedShortEdge") { dm.dmDuplex = 3; dm.dmFields |= DM_DUPLEX_; }
            else if (opt == "OneSided") { dm.dmDuplex = 1; dm.dmFields |= DM_DUPLEX_; }
        }
    }
    return true;
}

} /* anonymous namespace */

static WINAPI HRESULT tt_PTQuerySchemaVersionSupport(const WCHAR *printer, DWORD *max_version)
{
    std::u16string wprinter;
    bool oom = false;
    if (!printer || !tt_peek_guest_wstr(printer, wprinter, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (!max_version || !tt_mem_writable(max_version, sizeof(DWORD))) return E_INVALIDARG;
    tt_printer_desc d;
    if (wprinter.empty() || !tt_printer_find((const WCHAR *)wprinter.c_str(), &d)) {
        tt_set_last_error(1801u /* ERROR_INVALID_PRINTER_NAME */);
        return HR_E_INVALID_PRINTER;
    }
    *max_version = 1;
    return S_OK;
}

static HRESULT pt_open_provider_impl(const WCHAR *printer, DWORD max_version, DWORD pref_version, void **provider, DWORD *used_version, bool probe_used, bool exact_version)
{
    std::u16string wprinter;
    bool oom = false;
    if (!printer || !tt_peek_guest_wstr(printer, wprinter, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (!provider || !tt_mem_writable(provider, sizeof(void *)) ||
        !used_version || (probe_used && !tt_mem_writable(used_version, sizeof(DWORD)))) return E_INVALIDARG;
    *provider = nullptr;
    *used_version = 0;
    if (max_version < 1 || pref_version < 1) {
        tt_set_last_error(ERROR_SUCCESS);
        return E_INVALIDARG;
    }
    tt_printer_desc d;
    if (wprinter.empty() || !tt_printer_find((const WCHAR *)wprinter.c_str(), &d)) {
        tt_set_last_error(ERROR_SUCCESS);
        return HR_E_INVALID_PRINTER;
    }
    if (exact_version && max_version > 1) {
        tt_set_last_error(ERROR_SUCCESS);
        return (HRESULT)0x80040001u; /* E_VERSION_NOT_SUPPORTED */
    }
    pt_provider *p = new (std::nothrow) pt_provider();
    if (!p) return E_OUTOFMEMORY;
    p->printer_name = d.name;
    p->version = 1;
#if !TT_64
    p->owner_serial = tt_issuer();
#endif
    {
        tt::ScopedLock g(pt_mu);
        if (!tt::try_alloc_probe(sizeof(pt_provider *) + 64u)) {
            delete p;
            return E_OUTOFMEMORY;
        }
        pt_providers.insert(p);
    }
    if ((probe_used && !tt_poke(used_version, (DWORD)1)) || !tt_poke(provider, (void *)p)) {
        bool owned = false;
        {
            tt::ScopedLock g(pt_mu);
            owned = pt_providers.erase(p) != 0;
        }
        if (owned) delete p;
        return E_INVALIDARG;
    }
    if (!probe_used) *used_version = 1;
    return S_OK;
}

static WINAPI HRESULT tt_PTOpenProviderEx(const WCHAR *printer, DWORD max_version, DWORD pref_version, void **provider, DWORD *used_version)
{
    return pt_open_provider_impl(printer, max_version, pref_version, provider, used_version, true, false);
}

static WINAPI HRESULT tt_PTOpenProvider(const WCHAR *printer, DWORD version, void **provider)
{
    DWORD used = 0;
    return pt_open_provider_impl(printer, version, version, provider, &used, false, true);
}

static WINAPI HRESULT tt_PTCloseProvider(void *provider)
{
    tt::ScopedLock g(pt_mu);
    auto it = pt_providers.find((pt_provider *)provider);
    if (it == pt_providers.end()) return HR_E_HANDLE;
#if !TT_64
    /* Win11 26100 WoW64 (32-bit prntvpt -> splwow64) rejects cross-thread PTCloseProvider with E_HANDLE;
     * native x86_64 prntvpt allows cross-thread close (S_OK). Use monotonic tt_issuer() to avoid pthread_t ABA. */
    uint64_t cur = tt_issuer();
    if (!(*it)->owner_serial || (*it)->owner_serial != cur) return HR_E_HANDLE;
#endif
    delete *it;
    pt_providers.erase(it);
    return S_OK;
}

static WINAPI HRESULT tt_PTReleaseMemory(void *p)
{
    if (!p || tt_heap_size(p) == (size_t)-1) return E_INVALIDARG;
    tt_heap_free(p);
    return S_OK;
}

static WINAPI HRESULT tt_PTConvertDevModeToPrintTicket(void *provider, ULONG cb_dm, tt_devmodew *dm, DWORD scope, IStream_pt *ticket)
{
    tt_wstr pname;
    if (!get_provider(provider, &pname)) return HR_E_HANDLE;
    NTSTATUS st = 0;
    if (!dm || !probe_istream_writable(ticket) || cb_dm < offsetof(tt_devmodew, dmFormName) || scope > 2 ||
        !tt_probe_read_range(dm, cb_dm, &st) || dm->dmSize < offsetof(tt_devmodew, dmFormName) || dm->dmSize > cb_dm)
        return E_INVALIDARG;
    tt_devmodew merged = {};
    if (!tt_printer_devmode(pname.c_str(), dm, true, &merged)) return E_FAIL;
    tt_wstr().swap(pname);
    return write_stream_consume(ticket, build_print_ticket_xml(merged, scope)) ? S_OK : E_FAIL;
}

static WINAPI HRESULT tt_PTConvertPrintTicketToDevMode(void *provider, IStream_pt *ticket, DWORD base_type, DWORD scope, ULONG *cb_dm, tt_devmodew **pp_dm, WCHAR **err)
{
    set_bstr_err(err, nullptr);
    tt_wstr pname;
    if (!get_provider(provider, &pname)) return HR_E_HANDLE;
    if (!probe_istream_readable(ticket) || !cb_dm || !pp_dm || base_type > 1 || scope > 2 ||
        !tt_poke_zero(cb_dm, sizeof(*cb_dm)) ||
        !tt_poke_zero(pp_dm, sizeof(*pp_dm))) return E_INVALIDARG;
    tt_devmodew dm = {};
    if (!tt_printer_devmode(pname.c_str(), nullptr, true, &dm)) return E_FAIL;
    tt_wstr().swap(pname);
    std::string xml;
    if (!read_stream_all(ticket, xml)) return E_FAIL;
    if (!apply_print_ticket_xml(xml, dm, scope)) {
        set_bstr_err(err, u"Invalid PrintTicket XML");
        return HR_E_PRINTTICKET_FORMAT;
    }
    tt_devmodew *out = (tt_devmodew *)tt_heap_alloc(sizeof(tt_devmodew), true);
    if (!out) return E_OUTOFMEMORY;
    *out = dm;
    ULONG out_cb = (ULONG)sizeof(tt_devmodew);
    if (!tt_probe_poke_copy(cb_dm, &out_cb, sizeof(out_cb)) ||
        !tt_probe_poke_copy(pp_dm, &out, sizeof(out))) {
        ULONG zero_cb = 0;
        (void)tt_probe_poke_copy(cb_dm, &zero_cb, sizeof(zero_cb));
        tt_heap_free(out);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_PTGetPrintCapabilities(void *provider, IStream_pt *ticket, IStream_pt *caps, WCHAR **err)
{
    set_bstr_err(err, nullptr);
    tt_wstr pname;
    if (!get_provider(provider, &pname)) return HR_E_HANDLE;
    if (!probe_istream_writable(caps)) return E_INVALIDARG;
    if (ticket && !probe_istream_readable(ticket)) return E_INVALIDARG;
    auto *p = new (std::nothrow) tt_printer_desc();
    if (!p) return E_OUTOFMEMORY;
    tt_devmodew dm = {};
    bool ok = tt_printer_find(pname.c_str(), p) && tt_printer_devmode(pname.c_str(), nullptr, true, &dm);
    tt_wstr().swap(pname);
    if (!ok) { delete p; return E_FAIL; }
    {
        tt::UnwindUndo p_undo(p, [](void *x) { delete static_cast<tt_printer_desc *>(x); });
        if (ticket) {
            std::string txml;
            if (!read_stream_all(ticket, txml)) { p_undo.end(); delete p; return E_FAIL; }
            if (!txml.empty() && !apply_print_ticket_xml(txml, dm, 2)) {
                p_undo.end(); delete p;
                set_bstr_err(err, u"Invalid PrintTicket XML");
                return HR_E_PRINTTICKET_FORMAT;
            }
        }
        std::string xml = build_print_caps_xml(*p, dm);
        p_undo.end();
        delete p;
        return write_stream_consume(caps, std::move(xml)) ? S_OK : E_FAIL;
    }
}

static WINAPI HRESULT tt_PTMergeAndValidatePrintTicket(void *provider, IStream_pt *base_ticket, IStream_pt *delta_ticket, DWORD scope, IStream_pt *result_ticket, WCHAR **err)
{
    set_bstr_err(err, nullptr);
    tt_wstr pname;
    if (!get_provider(provider, &pname)) return HR_E_HANDLE;
    if (!probe_istream_readable(base_ticket) || !probe_istream_writable(result_ticket) ||
        (delta_ticket && !probe_istream_readable(delta_ticket)) || scope > 2) return E_INVALIDARG;
    tt_devmodew dm = {};
    if (!tt_printer_devmode(pname.c_str(), nullptr, true, &dm)) return E_FAIL;
    tt_wstr().swap(pname);
    {
        std::string bxml;
        if (!read_stream_all(base_ticket, bxml) || !apply_print_ticket_xml(bxml, dm, scope)) {
            set_bstr_err(err, u"Invalid base PrintTicket XML");
            return HR_E_PRINTTICKET_FORMAT;
        }
    }
    if (delta_ticket) {
        std::string dxml;
        if (!read_stream_all(delta_ticket, dxml)) return E_FAIL;
        if (!dxml.empty() && !apply_print_ticket_xml(dxml, dm, scope)) {
            set_bstr_err(err, u"Invalid delta PrintTicket XML");
            return HR_E_DELTA_PRINTTICKET_FORMAT;
        }
    }
    return write_stream_consume(result_ticket, build_print_ticket_xml(dm, scope)) ? HR_S_PT_NO_CONFLICT : E_FAIL;
}

/* ---- Undocumented Thunk2 exports */

static WINAPI HRESULT tt_ConvertDevModeToPrintTicketThunk2(void *provider, BYTE *dm, ULONG size, DWORD scope, BYTE **ticket, INT *length)
{
    tt_wstr pname;
    if (!get_provider(provider, &pname)) {
        tt_set_last_error(ERROR_SUCCESS);
        return HR_E_HANDLE;
    }
    if (!dm || !ticket || !length || size < offsetof(tt_devmodew, dmFormName) || scope > 2 ||
        !tt_mem_readable(dm, size)) return E_INVALIDARG;
    WORD dm_size = 0;
    if (!tt_probe_peek_copy(&dm_size, dm + offsetof(tt_devmodew, dmSize), sizeof(dm_size)) ||
        dm_size < offsetof(tt_devmodew, dmFormName) || dm_size > size) return E_INVALIDARG;
    if (!tt_poke_zero(ticket, sizeof(*ticket)) ||
        !tt_poke_zero(length, sizeof(*length))) return E_INVALIDARG;
    tt_devmodew merged = {};
    if (!tt_printer_devmode(pname.c_str(), dm, true, &merged)) return E_FAIL;
    std::string xml = build_print_ticket_xml(merged, scope);
    BYTE *buf = (BYTE *)tt_heap_alloc(xml.size() + 1, false);
    if (!buf) return E_OUTOFMEMORY;
    memcpy(buf, xml.data(), xml.size());
    buf[xml.size()] = 0;
    INT out_len = (INT)xml.size();
    if (!tt_probe_poke_copy(length, &out_len, sizeof(out_len)) ||
        !tt_probe_poke_copy(ticket, &buf, sizeof(buf))) {
        INT zero_len = 0;
        (void)tt_probe_poke_copy(length, &zero_len, sizeof(zero_len));
        tt_heap_free(buf);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_ConvertPrintTicketToDevModeThunk2(void *provider, BYTE *ticket, ULONG ticket_size, DWORD base_type, DWORD scope, BYTE **pp_dm, ULONG *cb_dm, WCHAR **err)
{
    set_bstr_err(err, nullptr);
#if !TT_64
    if (ticket_size >= (16u << 20) && !tt::try_alloc_probe((size_t)ticket_size)) { tt_set_last_error(ERROR_SUCCESS); return E_OUTOFMEMORY; }
#endif
    if (!ticket || !ticket_size || !pp_dm || !cb_dm || base_type > 1 || scope > 2 ||
        !tt_poke_zero(pp_dm, sizeof(*pp_dm)) ||
        !tt_poke_zero(cb_dm, sizeof(*cb_dm))) return E_INVALIDARG;
    tt_wstr pname;
    if (!get_provider(provider, &pname)) return E_INVALIDARG;
    if (!tt_mem_readable(ticket, ticket_size)) return E_INVALIDARG;
    std::string xml;
    if (!normalize_xml_bytes(ticket, ticket_size, xml)) return E_OUTOFMEMORY;
    tt_devmodew dm = {};
    if (!tt_printer_devmode(pname.c_str(), nullptr, true, &dm)) return E_FAIL;
    if (!apply_print_ticket_xml(xml, dm, scope)) {
        set_bstr_err(err, u"Invalid PrintTicket XML");
        return HR_E_PRINTTICKET_FORMAT;
    }
    BYTE *out = (BYTE *)tt_heap_alloc(sizeof(tt_devmodew), true);
    if (!out) return E_OUTOFMEMORY;
    memcpy(out, &dm, sizeof(tt_devmodew));
    ULONG out_cb = (ULONG)sizeof(tt_devmodew);
    if (!tt_probe_poke_copy(cb_dm, &out_cb, sizeof(out_cb)) ||
        !tt_probe_poke_copy(pp_dm, &out, sizeof(out))) {
        ULONG zero_cb = 0;
        (void)tt_probe_poke_copy(cb_dm, &zero_cb, sizeof(zero_cb));
        tt_heap_free(out);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_GetPrintCapabilitiesThunk2(void *provider, BYTE *ticket, INT ticket_size, BYTE **caps, INT *caps_len, WCHAR **err)
{
    set_bstr_err(err, nullptr);
    if (!provider) {
        tt_set_last_error(ERROR_SUCCESS);
        return HR_E_HANDLE;
    }
#if !TT_64
    if (ticket && ticket_size >= (INT)(16u << 20) && !tt::try_alloc_probe((size_t)ticket_size)) { tt_set_last_error(ERROR_SUCCESS); return E_OUTOFMEMORY; }
#endif
    if (!caps || !caps_len ||
        !tt_poke_zero(caps, sizeof(*caps)) ||
        !tt_poke_zero(caps_len, sizeof(*caps_len))) return E_INVALIDARG;
    tt_wstr pname;
    if (!get_provider(provider, &pname)) return E_INVALIDARG;
    if (ticket && ticket_size < 0) return E_INVALIDARG;
    tt_printer_desc p;
    tt_devmodew dm = {};
    if (!tt_printer_find(pname.c_str(), &p) || !tt_printer_devmode(pname.c_str(), nullptr, true, &dm)) return E_FAIL;
    if (ticket && ticket_size > 0) {
        if (!tt_mem_readable(ticket, (size_t)ticket_size)) return E_INVALIDARG;
        std::string txml;
        if (!normalize_xml_bytes(ticket, (size_t)ticket_size, txml)) return E_OUTOFMEMORY;
        if (!apply_print_ticket_xml(txml, dm, 2)) {
            set_bstr_err(err, u"Invalid PrintTicket XML");
            return HR_E_PRINTTICKET_FORMAT;
        }
    }
    std::string xml = build_print_caps_xml(p, dm);
    BYTE *buf = (BYTE *)tt_heap_alloc(xml.size() + 1, false);
    if (!buf) return E_OUTOFMEMORY;
    memcpy(buf, xml.data(), xml.size());
    buf[xml.size()] = 0;
    INT out_len = (INT)xml.size();
    if (!tt_probe_poke_copy(caps_len, &out_len, sizeof(out_len)) ||
        !tt_probe_poke_copy(caps, &buf, sizeof(buf))) {
        INT zero_len = 0;
        (void)tt_probe_poke_copy(caps_len, &zero_len, sizeof(zero_len));
        tt_heap_free(buf);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI DWORD tt_GetSchemaVersionThunk(const WCHAR *printer)
{
    size_t len = 0;
    if (!printer || !tt_safe_wcsnlen(printer, 1024, &len) || len == 0) return 0;
    tt_wstr copy(printer, len);
    tt_printer_desc d;
    if (!tt_printer_find(copy.c_str(), &d)) return 0;
    return 1;
}

static WINAPI HRESULT tt_GetDeviceNamespacesThunk(void *provider, INT *pcb_namespaces, WCHAR **pbstr_namespaces)
{
    tt_wstr pname;
    if (!get_provider(provider, &pname)) return HR_E_HANDLE;
    if (!pcb_namespaces || !pbstr_namespaces ||
        !tt_poke_zero(pcb_namespaces, sizeof(*pcb_namespaces)) ||
        !tt_poke_zero(pbstr_namespaces, sizeof(*pbstr_namespaces))) return E_INVALIDARG;
    static const char16_t kNs[] = u"http://schemas.microsoft.com/windows/2003/08/printing/printschemakeywords\n";
    UINT len = (UINT)(sizeof(kNs) / sizeof(kNs[0]) - 1);
    WCHAR *bstr = tt_SysAllocStringLen((const WCHAR *)kNs, len);
    if (!bstr) return E_OUTOFMEMORY;
    INT out_cb = (INT)(len * sizeof(WCHAR));
    if (!tt_probe_poke_copy(pcb_namespaces, &out_cb, sizeof(out_cb)) ||
        !tt_probe_poke_copy(pbstr_namespaces, &bstr, sizeof(bstr))) {
        INT zero_cb = 0;
        (void)tt_probe_poke_copy(pcb_namespaces, &zero_cb, sizeof(zero_cb));
        tt_SysFreeString(bstr);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_GetDeviceDefaultPrintTicketThunk(void *provider, BYTE **ppb_ticket, INT *pcb_ticket)
{
    tt_wstr pname;
    if (!get_provider(provider, &pname)) return HR_E_HANDLE;
    if (!ppb_ticket || !pcb_ticket ||
        !tt_poke_zero(ppb_ticket, sizeof(*ppb_ticket)) ||
        !tt_poke_zero(pcb_ticket, sizeof(*pcb_ticket))) return E_INVALIDARG;
    tt_devmodew dm = {};
    if (!tt_printer_devmode(pname.c_str(), nullptr, true, &dm)) return E_FAIL;
    std::string xml = build_print_ticket_xml(dm, 2);
    BYTE *buf = (BYTE *)tt_heap_alloc(xml.size() + 1, false);
    if (!buf) return E_OUTOFMEMORY;
    memcpy(buf, xml.data(), xml.size());
    buf[xml.size()] = 0;
    INT out_len = (INT)xml.size();
    if (!tt_probe_poke_copy(pcb_ticket, &out_len, sizeof(out_len)) ||
        !tt_probe_poke_copy(ppb_ticket, &buf, sizeof(buf))) {
        INT zero_len = 0;
        (void)tt_probe_poke_copy(pcb_ticket, &zero_len, sizeof(zero_len));
        tt_heap_free(buf);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_ConvertDevModeToPrintTicketThunk(void *provider, BYTE *dm, ULONG size, DWORD scope, IStream_pt *result_ticket)
{
    return tt_PTConvertDevModeToPrintTicket(provider, size, (tt_devmodew *)dm, scope, result_ticket);
}

static WINAPI HRESULT tt_ConvertPrintTicketToDevModeThunk(void *provider, BYTE *ticket, ULONG ticket_size, DWORD base_type, DWORD scope, BYTE **pp_dm, ULONG *cb_dm)
{
    return tt_ConvertPrintTicketToDevModeThunk2(provider, ticket, ticket_size, base_type, scope, pp_dm, cb_dm, nullptr);
}

static WINAPI HRESULT tt_GetPrintCapabilitiesThunk(void *provider, BYTE *ticket, INT ticket_size, BYTE **caps, INT *caps_len)
{
    return tt_GetPrintCapabilitiesThunk2(provider, ticket, ticket_size, caps, caps_len, nullptr);
}

static WINAPI HRESULT tt_MergeAndValidatePrintTicketThunk2(void *provider, BYTE *base_ticket, INT base_size,
                                                           BYTE *delta_ticket, INT delta_size, DWORD scope,
                                                           BYTE **result_ticket, INT *result_size, WCHAR **err)
{
    set_bstr_err(err, nullptr);
    tt_wstr pname;
    if (!get_provider(provider, &pname)) return HR_E_HANDLE;
    NTSTATUS st = 0;
    if (!base_ticket || base_size <= 0 || scope > 2 ||
        !result_ticket || !result_size ||
        !tt_probe_write_range(result_ticket, sizeof(BYTE *), &st) ||
        !tt_probe_write_range(result_size, sizeof(INT), &st)) return E_INVALIDARG;
    *result_ticket = nullptr;
    *result_size = 0;
    if (!tt_probe_read_range(base_ticket, (size_t)base_size, &st)) return E_INVALIDARG;
    if (!delta_ticket && delta_size != 0) return E_INVALIDARG;
    if (delta_ticket && delta_size < 0) return E_INVALIDARG;
    if (delta_ticket && delta_size > 0 && !tt_probe_read_range(delta_ticket, (size_t)delta_size, &st)) return E_INVALIDARG;

    tt_devmodew dm = {};
    if (!tt_printer_devmode(pname.c_str(), nullptr, true, &dm)) return E_FAIL;
    std::string bxml;
    if (!normalize_xml_bytes(base_ticket, (size_t)base_size, bxml)) return E_OUTOFMEMORY;
    if (!apply_print_ticket_xml(bxml, dm, scope)) {
        set_bstr_err(err, u"Invalid base PrintTicket XML");
        return HR_E_PRINTTICKET_FORMAT;
    }
    if (delta_ticket && delta_size > 0) {
        std::string dxml;
        if (!normalize_xml_bytes(delta_ticket, (size_t)delta_size, dxml)) return E_OUTOFMEMORY;
        if (!dxml.empty() && !apply_print_ticket_xml(dxml, dm, scope)) {
            set_bstr_err(err, u"Invalid delta PrintTicket XML");
            return HR_E_DELTA_PRINTTICKET_FORMAT;
        }
    }
    std::string out_xml = build_print_ticket_xml(dm, scope);
    BYTE *buf = (BYTE *)tt_heap_alloc(out_xml.size() + 1, false);
    if (!buf) return E_OUTOFMEMORY;
    memcpy(buf, out_xml.data(), out_xml.size());
    buf[out_xml.size()] = 0;
    *result_ticket = buf;
    *result_size = (INT)out_xml.size();
    return HR_S_PT_NO_CONFLICT;
}

static WINAPI HRESULT tt_MergeAndValidatePrintTicketThunk(void *provider, BYTE *base_ticket, INT base_size,
                                                          BYTE *delta_ticket, INT delta_size, DWORD scope,
                                                          IStream_pt *result_stream)
{
    tt_wstr pname;
    if (!get_provider(provider, &pname)) return HR_E_HANDLE;
    NTSTATUS st = 0;
    if (!base_ticket || base_size <= 0 || scope > 2 || !probe_istream_writable(result_stream))
        return E_INVALIDARG;
    if (!tt_probe_read_range(base_ticket, (size_t)base_size, &st)) return E_INVALIDARG;
    if (!delta_ticket && delta_size != 0) return E_INVALIDARG;
    if (delta_ticket && delta_size < 0) return E_INVALIDARG;
    if (delta_ticket && delta_size > 0 && !tt_probe_read_range(delta_ticket, (size_t)delta_size, &st)) return E_INVALIDARG;

    tt_devmodew dm = {};
    if (!tt_printer_devmode(pname.c_str(), nullptr, true, &dm)) return E_FAIL;
    tt_wstr().swap(pname);
    {
        std::string bxml;
        if (!normalize_xml_bytes(base_ticket, (size_t)base_size, bxml)) return E_OUTOFMEMORY;
        if (!apply_print_ticket_xml(bxml, dm, scope)) return HR_E_PRINTTICKET_FORMAT;
    }
    if (delta_ticket && delta_size > 0) {
        std::string dxml;
        if (!normalize_xml_bytes(delta_ticket, (size_t)delta_size, dxml)) return E_OUTOFMEMORY;
        if (!dxml.empty() && !apply_print_ticket_xml(dxml, dm, scope)) return HR_E_DELTA_PRINTTICKET_FORMAT;
    }
    return write_stream_consume(result_stream, build_print_ticket_xml(dm, scope)) ? HR_S_PT_NO_CONFLICT : E_FAIL;
}

TT_EXPORTS("prntvpt", prntvpt_mod,
    TT_X(PTQuerySchemaVersionSupport),
    TT_X(PTOpenProvider),
    TT_X(PTOpenProviderEx),
    TT_X(PTCloseProvider),
    { "BindPTProviderThunk", (void *)tt_PTOpenProviderEx },
    { "UnbindPTProviderThunk", (void *)tt_PTCloseProvider },
    TT_X(PTGetPrintCapabilities),
    TT_X(PTMergeAndValidatePrintTicket),
    TT_X(PTConvertPrintTicketToDevMode),
    TT_X(PTConvertDevModeToPrintTicket),
    TT_X(PTReleaseMemory),
    TT_X(ConvertDevModeToPrintTicketThunk),
    TT_X(ConvertDevModeToPrintTicketThunk2),
    TT_X(ConvertPrintTicketToDevModeThunk),
    TT_X(ConvertPrintTicketToDevModeThunk2),
    TT_X(GetDeviceDefaultPrintTicketThunk),
    TT_X(GetDeviceNamespacesThunk),
    TT_X(GetPrintCapabilitiesThunk),
    TT_X(GetPrintCapabilitiesThunk2),
    TT_X(GetSchemaVersionThunk),
    TT_X(MergeAndValidatePrintTicketThunk),
    TT_X(MergeAndValidatePrintTicketThunk2))
