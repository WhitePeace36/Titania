/* Windows Authenticode Catalog (.cat PKCS#7/CTL/DER) and Catalog Definition File (.cdf)
 * parser (src/wintrust_cat.cpp): exercises decode_ctl_from_cat, load_catalog_into_store,
 * cr::is_catalog_bytes, cr::catalog_match_member, decode_cat_namevalue, decode_cat_memberinfo,
 * decode_spc_indirect, decode_bmpstring, parse_braced_guid, cdf_parse_u32, and
 * cdf_parse_attr_line on exact-sized heap buffers. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "wintrust_cat.cpp"

void tt_global_free(void *p) { free(p); }
char *tt_win_to_unix(const char *) { return nullptr; }
namespace cr {
FileView::~FileView() {}
std::vector<unsigned char> file_hash_auth(Bytes, const EVP_MD *) { return {}; }
bool indirect_digest_der(const std::vector<unsigned char> &, const EVP_MD **, std::vector<unsigned char> &) { return false; }
}

namespace {
struct MemCdfFile {
    const BYTE *data = nullptr;
    size_t size = 0;
    size_t pos = 0;
};
static MemCdfFile g_mem_cdf;
static const HANDLE kFakeCdfHandle = (HANDLE)(uintptr_t)0xCAFE0001u;

static WINAPI HANDLE fuzz_CreateFileW(const WCHAR *path, DWORD access, DWORD, void *, DWORD, DWORD, HANDLE)
{
    /* Allow only read-only open of our synthetic fuzz.cdf path; reject writes/other paths */
    if ((access & 0x40000000u) == 0 && path && path[0] == 'f' && path[1] == 'u' && path[2] == 'z' && path[3] == 'z') {
        g_mem_cdf.pos = 0;
        return kFakeCdfHandle;
    }
    tt_set_last_error(2);
    return (HANDLE)(intptr_t)-1;
}
static WINAPI BOOL fuzz_GetFileSizeEx(HANDLE h, int64_t *sz)
{
    if (h != kFakeCdfHandle || !sz) return FALSE;
    *sz = (int64_t)g_mem_cdf.size;
    return TRUE;
}
static WINAPI BOOL fuzz_ReadFile(HANDLE h, void *buf, DWORD to_read, DWORD *got, void *)
{
    if (h != kFakeCdfHandle || !got) return FALSE;
    size_t avail = g_mem_cdf.pos < g_mem_cdf.size ? g_mem_cdf.size - g_mem_cdf.pos : 0;
    size_t take = avail < to_read ? avail : to_read;
    if (take && buf) memcpy(buf, g_mem_cdf.data + g_mem_cdf.pos, take);
    g_mem_cdf.pos += take;
    *got = (DWORD)take;
    return TRUE;
}
static WINAPI BOOL fuzz_CloseHandle(HANDLE h) { return h == kFakeCdfHandle; }
} // namespace

void *fuzz_lookup_hook(const char *dll, const char *fn)
{
    if (!strcmp(dll, "kernel32")) {
        if (!strcmp(fn, "CreateFileW")) return (void *)fuzz_CreateFileW;
        if (!strcmp(fn, "GetFileSizeEx")) return (void *)fuzz_GetFileSizeEx;
        if (!strcmp(fn, "ReadFile")) return (void *)fuzz_ReadFile;
        if (!strcmp(fn, "CloseHandle")) return (void *)fuzz_CloseHandle;
    }
    return nullptr;
}

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    if (in.n > 65536) in.n = 65536;

    std::vector<BYTE> buf(in.p, in.p + in.n);
    Bytes bytes{ buf.data(), buf.size() };

    /* 1. Full catalog PKCS#7 / CTL decoder + CatStore population (raw AND wrapped in PKCS#7 CTL) */
    {
        CatStore store;
        load_catalog_into_store(&store, bytes);
        cr::is_catalog_bytes(bytes);
        BYTE dummy_hash[20] = { 1, 2, 3, 4 };
        cr::catalog_match_member(bytes, nullptr, dummy_hash, sizeof dummy_hash, nullptr);
        if (mode & 1) {
            static const WCHAR tag[] = { 'm', 'e', 'm', '1', 0 };
            cr::catalog_match_member(bytes, tag, nullptr, 0, &bytes);
        }
        if ((mode & 2) && !buf.empty()) {
            std::vector<BYTE> wrapped = wrap_ctl_in_pkcs7(buf);
            Bytes wb{ wrapped.data(), wrapped.size() };
            CatStore wstore;
            load_catalog_into_store(&wstore, wb);
            cr::catalog_match_member(wb, nullptr, dummy_hash, sizeof dummy_hash, nullptr);
        }
    }

    /* 2. Individual catalog ASN.1 DER sub-parsers */
    {
        std::vector<WCHAR> tag;
        DWORD flags = 0;
        std::vector<BYTE> val;
        decode_cat_namevalue(buf.data(), buf.size(), tag, flags, val);

        GUID_ subj{};
        DWORD cert_ver = 0;
        decode_cat_memberinfo(buf.data(), buf.size(), subj, cert_ver);

        OwnedIndirectData oid{};
        decode_spc_indirect(buf.data(), buf.size(), oid);

        tlv t{};
        DWORD derr = 0;
        if (der_read(buf.data(), buf.size(), t, &derr)) {
            std::vector<WCHAR> bmp;
            decode_bmpstring(t, bmp);
        }
    }

    /* 3. CDF text line / attribute / GUID / u32 parsers */
    if (!buf.empty() && buf.size() <= 4096) {
        std::string text((const char *)buf.data(), buf.size());
        GUID_ g{};
        parse_braced_guid(text, g);
        DWORD u = 0;
        cdf_parse_u32(text, u);
        cdf_is_abs_path(text);

        CdfRawAttr raw{};
        raw.value = text;
        raw.full_line = "ATTR1=" + text;
        std::vector<WCHAR> tag_w;
        DWORD attr_type = 0;
        std::vector<BYTE> val_bytes;
        cdf_parse_attr_line(raw, nullptr, tag_w, attr_type, val_bytes);

        /* Full CryptCATCDFOpen parser over in-memory .cdf file */
        g_mem_cdf = { buf.data(), buf.size(), 0 };
        WCHAR cdf_path[] = { 'f', 'u', 'z', 'z', '.', 'c', 'd', 'f', 0 };
        if (CRYPTCATCDF_ *cdf = tt_CryptCATCDFOpen(cdf_path, nullptr)) {
            CRYPTCATATTRIBUTE_ *attr = nullptr;
            for (int k = 0; k < 16; k++) {
                attr = tt_CryptCATCDFEnumCatAttributes(cdf, attr, nullptr);
                if (!attr) break;
            }
            tt_CryptCATCDFClose(cdf);
        }
    }
    return 0;
}
