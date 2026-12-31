/*
 * msisip.dll: Windows Installer Subject Interface Package (SIP) for Authenticode
 * verification of MSI / MSP / MST OLE compound files.
 *
 * Exports:
 *   MsiSIPIsMyTypeOfFile   — opens the compound file and matches root CLSID against
 *                            CLSID_MsiDatabase / CLSID_MsiPatch / CLSID_MsiTransform.
 *   MsiSIPGetSignedDataMsg — extracts the DER-encoded PKCS#7 SignedData blob from the
 *                            root "\005DigitalSignature" stream.
 *   DllRegisterServer / DllUnregisterServer — registers/unregisters the MSI SIP provider.
 */
#include "titania.h"
#include "cfb.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/guest_copy.h"
#include "util/keep_errno.h"
#include "util/peek_len.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include <openssl/evp.h>
#include <algorithm>
#include <climits>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#define MSISIP_CACHED_BUILTIN(dll, name) ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })

namespace {

constexpr DWORD ERROR_INSUFFICIENT_BUFFER_ = 122;
constexpr DWORD TRUST_E_NOSIGNATURE_ = 0x800B0100;
constexpr DWORD TRUST_E_BAD_DIGEST_ = 0x80096010;
constexpr DWORD NTE_BAD_ALGID_ = 0x80090008;
constexpr DWORD CRYPT_E_NO_MATCH_ = 0x80092009;
constexpr DWORD X509_PKCS7_ENCODING_ = 0x00010001; /* X509_ASN_ENCODING | PKCS_7_ASN_ENCODING */

struct MSISIP_GUID {
    DWORD Data1;
    WORD Data2;
    WORD Data3;
    BYTE Data4[8];
};
static_assert(sizeof(MSISIP_GUID) == 16, "GUID size");

/* MSI SIP subject GUID: {000C10F1-0000-0000-C000-000000000046} */
constexpr MSISIP_GUID GUID_MSI_SIP = { 0x000C10F1, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
/* MSI database / patch / transform storage CLSIDs */
constexpr BYTE CLSID_MSI_TRANSFORM[16] = { 0x82, 0x10, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 };
constexpr BYTE CLSID_MSI_DATABASE[16]  = { 0x84, 0x10, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 };
constexpr BYTE CLSID_MSI_PATCH[16]     = { 0x86, 0x10, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 };

struct MSISIP_BLOB { DWORD cbData; BYTE *pbData; };
struct MSISIP_ALGID { char *pszObjId; MSISIP_BLOB Parameters; };
struct MSISIP_ATTR_TV { char *pszObjId; MSISIP_BLOB Value; };
struct MSISIP_INDIRECT_DATA {
    MSISIP_ATTR_TV Data;
    MSISIP_ALGID DigestAlgorithm;
    MSISIP_BLOB Digest;
};

#pragma pack(push, 8)
struct MSISIP_SUBJECTINFO {
    DWORD cbSize;
    MSISIP_GUID *pgSubjectType;
    HANDLE hFile;
    const WCHAR *pwsFileName;
    const WCHAR *pwsDisplayName;
    DWORD dwReserved1;
    DWORD dwIntVersion;
    ULONG_PTR hProv;
    MSISIP_ALGID DigestAlgorithm;
    DWORD dwFlags;
    DWORD dwEncodingType;
    DWORD dwReserved2;
    DWORD fdwCAPISettings;
    DWORD fdwSecuritySettings;
    DWORD dwIndex;
    DWORD dwUnionChoice;
    void *psUnion;
    void *pClientData;
};

struct MSISIP_ADD_NEWPROVIDER {
    DWORD cbStruct;
    MSISIP_GUID *pgSubject;
    WCHAR *pwszDLLFileName;
    WCHAR *pwszMagicNumber;
    WCHAR *pwszIsFunctionName;
    WCHAR *pwszGetFuncName;
    WCHAR *pwszPutFuncName;
    WCHAR *pwszCreateFuncName;
    WCHAR *pwszVerifyFuncName;
    WCHAR *pwszRemoveFuncName;
    WCHAR *pwszIsFunctionNameFmt2;
    WCHAR *pwszGetCapFuncName;
};
#pragma pack(pop)

struct FdBacking final : cfb::Backing {
    int fd;
    uint64_t sz;
    bool writable;
    FdBacking(int f, uint64_t s, bool rw = false) : fd(f), sz(s), writable(rw) {}
    HRESULT read(uint64_t off, void *buf, size_t len, size_t *got) override {
        tt::KeepErrno keep_errno;
        if (off >= sz) { *got = 0; return S_OK; }
        uint64_t rem = sz - off;
        size_t want = len < rem ? len : (size_t)rem;
        ssize_t r = tt_pread_some(fd, buf, want, off);
        if (r < 0) { *got = 0; return cfb::STG_E_READFAULT; }
        *got = (size_t)r;
        return S_OK;
    }
    HRESULT write(uint64_t off, const void *buf, size_t len) override {
        tt::KeepErrno keep_errno;
        if (!writable) return cfb::STG_E_ACCESSDENIED;
        if (len && !tt_pwrite_all(fd, buf, len, off)) return cfb::STG_E_WRITEFAULT;
        if (off + len > sz) sz = off + len;
        return S_OK;
    }
    HRESULT size(uint64_t *len) override { *len = sz; return S_OK; }
    HRESULT set_size(uint64_t n) override {
        tt::KeepErrno keep_errno;
        if (!writable) return cfb::STG_E_ACCESSDENIED;
        int r;
        do { r = ftruncate(fd, (off_t)n); } while (r < 0 && errno == EINTR);
        if (r < 0) return cfb::STG_E_WRITEFAULT;
        sz = n;
        return S_OK;
    }
    HRESULT flush() override {
        tt::KeepErrno keep_errno;
        if (!writable) return S_OK;
        return tt_fd_sync(fd, false) == 0 ? S_OK : cfb::STG_E_WRITEFAULT;
    }
};

struct SubjectFd {
    int fd = -1;
    uint64_t size = 0;
    bool owned = false;
    tt::Ref handle_ref;
    SubjectFd() = default;
    SubjectFd(const SubjectFd &) = delete;
    SubjectFd &operator=(const SubjectFd &) = delete;
    ~SubjectFd() { tt::KeepErrno keep_errno; if (owned && fd >= 0) close(fd); }

    bool open_wname(const WCHAR *wname, bool rw = false) {
        tt::KeepErrno keep_errno;
        size_t wlen = 0, wbytes = 0;
        if (!wname || !tt_peek_len(wname, &wlen) || !wlen || !tt::checked_mul(wlen, sizeof(WCHAR), &wbytes))
            return false;
        tt::TryBuf wbuf;
        uint8_t chunk[512];
        size_t done = 0;
        while (done < wbytes) {
            size_t take = std::min(sizeof(chunk), wbytes - done);
            if (!tt_peek_copy(chunk, reinterpret_cast<const uint8_t *>(wname) + done, take) ||
                !wbuf.append(chunk, take))
                return false;
            done += take;
        }
        tt::TryBuf u8;
        if (!tt_u16_to_utf8_trybuf(reinterpret_cast<const WCHAR *>(wbuf.data()), wlen, u8)) return false;
        char *upath = tt_win_to_unix(u8.data());
        if (!upath) return false;
        struct stat st{};
        int f = -1;
        if (rw) {
            do { f = open(upath, O_RDWR | O_NOFOLLOW | O_CLOEXEC); } while (f < 0 && errno == EINTR);
            if (f >= 0 && (fstat(f, &st) != 0 || !S_ISREG(st.st_mode))) { close(f); f = -1; }
        } else {
            f = tt_open_regular_ro(upath, &st);
        }
        free(upath);
        if (f < 0 || st.st_size < 512) { if (f >= 0) close(f); return false; }
        fd = f;
        size = (uint64_t)st.st_size;
        owned = true;
        return true;
    }

    bool open_handle(HANDLE hFile, bool rw = false) {
        tt::KeepErrno keep_errno;
        if (!hFile || hFile == (HANDLE)(intptr_t)-1) return false;
        tt::Ref o = tt::handle(hFile, TT_OBJ_FILE);
        if (!o || o->u.file.fd < 0) return false;
        if (rw) {
            int fl = fcntl(o->u.file.fd, F_GETFL);
            if (fl < 0 || (fl & O_ACCMODE) == O_RDONLY) return false;
        }
        struct stat st{};
        if (fstat(o->u.file.fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 512)
            return false;
        handle_ref = std::move(o);
        fd = handle_ref->u.file.fd;
        size = (uint64_t)st.st_size;
        owned = false;
        return true;
    }
};

static const EVP_MD *md_for_oid(const char *oid)
{
    if (!oid || !*oid || !strcmp(oid, "1.3.14.3.2.26")) return EVP_sha1();
    if (!strcmp(oid, "2.16.840.1.101.3.4.2.1")) return EVP_sha256();
    if (!strcmp(oid, "2.16.840.1.101.3.4.2.2")) return EVP_sha384();
    if (!strcmp(oid, "2.16.840.1.101.3.4.2.3")) return EVP_sha512();
    if (!strcmp(oid, "1.2.840.113549.2.5")) return EVP_md5();
    return nullptr;
}

static std::vector<uint32_t> msi_sorted_children(cfb::File &cf, uint32_t idx)
{
    std::vector<uint32_t> kids;
    cf.kids(idx, kids);
    auto u16le_bytes = [&](uint32_t i) {
        std::string b;
        b.reserve((cf.dir[i].name.size() + 1) * 2);
        for (char16_t ch : cf.dir[i].name) {
            b.push_back((char)(ch & 0xFF));
            b.push_back((char)(ch >> 8));
        }
        b.append(2, '\0');
        return b;
    };
    std::sort(kids.begin(), kids.end(), [&](uint32_t x, uint32_t y) {
        std::string a = u16le_bytes(x), b = u16le_bytes(y);
        int d = memcmp(a.data(), b.data(), std::min(a.size(), b.size()));
        return d ? d < 0 : a.size() > b.size();
    });
    return kids;
}

static bool msi_hash_storage(cfb::File &cf, uint32_t root_idx, EVP_MD_CTX *ctx, size_t &budget, BYTE *chunk, size_t chunk_sz)
{
    if (root_idx >= cf.dir.size()) return false;
    static const char16_t kSigStream[] = u"\5DigitalSignature";
    std::vector<uint8_t> visited;
    if (!tt::try_vec_grow(visited, cf.dir.size())) return false;
    visited.assign(cf.dir.size(), 0);
    struct Frame { uint32_t idx; std::vector<uint32_t> kids; size_t pos; bool is_root; };
    std::vector<Frame> stack;
    if (!tt::try_vec_grow(stack, 1)) return false;
    visited[root_idx] = 1;
    stack.push_back({ root_idx, msi_sorted_children(cf, root_idx), 0, true });

    while (!stack.empty()) {
        const size_t top = stack.size() - 1;
        if (stack[top].pos >= stack[top].kids.size()) {
            if (EVP_DigestUpdate(ctx, cf.dir[stack[top].idx].clsid, 16) != 1) return false;
            stack.pop_back();
            continue;
        }
        uint32_t i = stack[top].kids[stack[top].pos++];
        bool is_root = stack[top].is_root;
        if (!budget-- || i >= cf.dir.size()) return false;
        if (is_root && cf.dir[i].name == kSigStream) continue;
        if (cf.dir[i].type == cfb::T_STREAM) {
            uint64_t rem = cf.dir[i].size, off = 0;
            while (rem > 0) {
                size_t want = rem < chunk_sz ? (size_t)rem : chunk_sz;
                size_t got = 0;
                if (cf.read(i, off, chunk, want, &got) < 0 || got == 0) return false;
                if (EVP_DigestUpdate(ctx, chunk, got) != 1) return false;
                off += got;
                rem -= got;
            }
        } else if (cf.dir[i].type == cfb::T_STORAGE) {
            if (visited[i]) return false;
            visited[i] = 1;
            if (!tt::try_vec_grow(stack, stack.size() + 1)) return false;
            stack.push_back({ i, msi_sorted_children(cf, i), 0, false });
        }
    }
    return true;
}

static bool msi_compute_digest(cfb::File &cf, const EVP_MD *md, std::vector<BYTE> &out)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return false;
    struct CtxGuard { EVP_MD_CTX *c; ~CtxGuard() { EVP_MD_CTX_free(c); } } cg{ ctx };
    if (EVP_DigestInit_ex(ctx, md, nullptr) != 1) return false;
    size_t budget = cf.dir.size() + 16;
    BYTE chunk[2048];
    if (!msi_hash_storage(cf, cf.root, ctx, budget, chunk, sizeof(chunk))) return false;
    BYTE dig[EVP_MAX_MD_SIZE];
    unsigned dlen = 0;
    if (EVP_DigestFinal_ex(ctx, dig, &dlen) != 1) return false;
    out.assign(dig, dig + dlen);
    return true;
}

constexpr size_t kMinSubjSize = offsetof(MSISIP_SUBJECTINFO, dwReserved2);
static_assert(kMinSubjSize == (sizeof(void *) == 8 ? 0x58u : 0x34u), "SIP_SUBJECTINFO min size");

static bool read_subject_info(const MSISIP_SUBJECTINFO *src, MSISIP_SUBJECTINFO &dst)
{
    if (!src) return false;
    DWORD cbSize = 0;
    if (!tt_peek_u32(src, &cbSize) || cbSize < kMinSubjSize) return false;
    size_t copy_len = std::min<size_t>(cbSize, sizeof(MSISIP_SUBJECTINFO));
    dst = {};
    if (!tt_peek_copy(&dst, src, copy_len)) return false;
    dst.cbSize = cbSize;
    return true;
}

static bool open_subject_fd(const MSISIP_SUBJECTINFO &subj, SubjectFd &sf, bool rw)
{
    if (subj.hFile && subj.hFile != (HANDLE)(intptr_t)-1 && sf.open_handle(subj.hFile, rw))
        return true;
    if (subj.pwsFileName && sf.open_wname(subj.pwsFileName, rw))
        return true;
    return false;
}

} // namespace

static bool msi_cfb_header_strict(int fd, uint64_t fsize)
{
    tt::KeepErrno keep_errno;
    uint8_t h[512];
    if (fsize < 512 || !tt_pread_all(fd, h, sizeof(h), 0))
        return false;
    auto rd16 = [&](size_t o) -> uint16_t { return (uint16_t)(h[o] | ((uint16_t)h[o + 1] << 8)); };
    auto rd32 = [&](size_t o) -> uint32_t {
        return (uint32_t)h[o] | ((uint32_t)h[o + 1] << 8) | ((uint32_t)h[o + 2] << 16) | ((uint32_t)h[o + 3] << 24);
    };
    uint16_t major = rd16(0x1A), shift = rd16(0x1E);
    if (!((major == 3 && shift == 9) || (major == 4 && shift == 12))) return false;
    uint32_t nfat = rd32(0x2C), dir_start = rd32(0x30);
    if (!nfat || dir_start >= 0xFFFFFFF0u) return false;
    /* Windows StgOpenStorage requires a full root directory sector and FREESECT in unused header DIFAT slots. */
    uint64_t dir_end = ((uint64_t)dir_start + 2ull) << shift;
    if (dir_end > fsize) return false;
    for (uint32_t i = nfat; i < 109u; ++i) {
        if (rd32(0x4C + i * 4u) != 0xFFFFFFFFu) return false;
    }
    return true;
}

static WINAPI BOOL tt_MsiSIPIsMyTypeOfFile(WCHAR *name, MSISIP_GUID *subject)
{
    tt::KeepErrno keep_errno;
    if (!name || !subject || !tt_mem_writable(subject, sizeof *subject)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(0);
    SubjectFd sf;
    if (!sf.open_wname(name)) return FALSE;
    if (!msi_cfb_header_strict(sf.fd, sf.size)) return FALSE;

    FdBacking fb(sf.fd, sf.size);
    cfb::File cf;
    if (cf.open(&fb, false) < 0) return FALSE;
    cfb::Info root_info{};
    if (cf.info(cf.root, root_info) < 0) return FALSE;

    if (!memcmp(root_info.clsid, CLSID_MSI_DATABASE, 16) ||
        !memcmp(root_info.clsid, CLSID_MSI_PATCH, 16) ||
        !memcmp(root_info.clsid, CLSID_MSI_TRANSFORM, 16)) {
        if (!tt_poke_copy(subject, &GUID_MSI_SIP, sizeof(GUID_MSI_SIP))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        return TRUE;
    }
    return FALSE;
}

static WINAPI BOOL tt_MsiSIPGetSignedDataMsg(MSISIP_SUBJECTINFO *pSubjectInfo,
                                             DWORD *pdwEncodingType, DWORD dwIndex,
                                             DWORD *pcbSignedDataMsg, BYTE *pbSignedDataMsg)
{
    tt::KeepErrno keep_errno;
    MSISIP_SUBJECTINFO subj{};
    if (!read_subject_info(pSubjectInfo, subj) ||
        !pcbSignedDataMsg || !tt_mem_writable(pcbSignedDataMsg, sizeof *pcbSignedDataMsg)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pdwEncodingType && !tt_mem_writable(pdwEncodingType, sizeof *pdwEncodingType)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD caller_cb = 0;
    if (pbSignedDataMsg && !tt_peek_u32(pcbSignedDataMsg, &caller_cb)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (dwIndex != 0) {
        tt_set_last_error(CRYPT_E_NO_MATCH_);
        return FALSE;
    }

    SubjectFd sf;
    bool loaded = false;
    if (subj.hFile && subj.hFile != (HANDLE)(intptr_t)-1)
        loaded = sf.open_handle(subj.hFile);
    if (!loaded && subj.pwsFileName)
        loaded = sf.open_wname(subj.pwsFileName);
    if (!loaded) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }

    FdBacking fb(sf.fd, sf.size);
    cfb::File cf;
    if (cf.open(&fb, false) < 0) {
        tt_set_last_error(TRUST_E_NOSIGNATURE_);
        return FALSE;
    }

    uint32_t sig_node = cfb::NOSTREAM;
    if (cf.find(cf.root, cfb::ustr(u"\5DigitalSignature"), &sig_node) < 0 || sig_node == cfb::NOSTREAM) {
        tt_set_last_error(TRUST_E_NOSIGNATURE_);
        return FALSE;
    }

    cfb::Info si{};
    if (cf.info(sig_node, si) < 0 || si.type != cfb::T_STREAM || si.size < 2) {
        tt_set_last_error(TRUST_E_NOSIGNATURE_);
        return FALSE;
    }

    BYTE hdr[2] = {};
    size_t got = 0;
    if (cf.read(sig_node, 0, hdr, 2, &got) < 0 || got != 2 || hdr[0] != 0x30 || hdr[1] == 0x80) {
        tt_set_last_error(TRUST_E_NOSIGNATURE_);
        return FALSE;
    }

    DWORD len_bytes = 0, data_bytes = 0;
    BYTE len_buf[4] = {};
    if (hdr[1] & 0x80) {
        len_bytes = hdr[1] & 0x7Fu;
        if (len_bytes == 0 || len_bytes > 4) {
            tt_set_last_error(TRUST_E_NOSIGNATURE_);
            return FALSE;
        }
        if (cf.read(sig_node, 2, len_buf, len_bytes, &got) < 0 || got != len_bytes) {
            tt_set_last_error(TRUST_E_NOSIGNATURE_);
            return FALSE;
        }
        for (DWORD i = 0; i < len_bytes; i++)
            data_bytes = (data_bytes << 8) | len_buf[i];
    } else {
        data_bytes = hdr[1];
    }

    DWORD total = 0;
    if (!tt::checked_add(2u + len_bytes, data_bytes, &total) || (uint64_t)total > si.size) {
        tt_set_last_error(TRUST_E_NOSIGNATURE_);
        return FALSE;
    }

    if (!pbSignedDataMsg) {
        if (!tt_mem_writable(pcbSignedDataMsg, sizeof *pcbSignedDataMsg) ||
            (pdwEncodingType && !tt_mem_writable(pdwEncodingType, sizeof *pdwEncodingType))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt_poke(pcbSignedDataMsg, total) ||
            (pdwEncodingType && !tt_poke(pdwEncodingType, X509_PKCS7_ENCODING_))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        return TRUE;
    }
    if (caller_cb < total) {
        if (!tt_poke(pcbSignedDataMsg, total)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_);
        return FALSE;
    }
    if (!tt_mem_writable(pbSignedDataMsg, total) ||
        !tt_mem_writable(pcbSignedDataMsg, sizeof *pcbSignedDataMsg) ||
        (pdwEncodingType && !tt_mem_writable(pdwEncodingType, sizeof *pdwEncodingType))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    BYTE chunk[2048];
    DWORD off = 0;
    while (off < total) {
        size_t want = (total - off) < sizeof(chunk) ? (size_t)(total - off) : sizeof(chunk);
        size_t read_got = 0;
        if (cf.read(sig_node, off, chunk, want, &read_got) < 0 || read_got != want) {
            tt_set_last_error(TRUST_E_NOSIGNATURE_);
            return FALSE;
        }
        if (!tt_poke_copy(pbSignedDataMsg + off, chunk, read_got)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        off += (DWORD)read_got;
    }
    if ((pdwEncodingType && !tt_mem_writable(pdwEncodingType, sizeof *pdwEncodingType)) ||
        !tt_mem_writable(pcbSignedDataMsg, sizeof *pcbSignedDataMsg)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((pdwEncodingType && !tt_poke(pdwEncodingType, X509_PKCS7_ENCODING_)) ||
        !tt_poke(pcbSignedDataMsg, total)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static constexpr DWORD ERROR_BAD_FORMAT_ = 11u;
static constexpr DWORD ERROR_WRITE_FAULT_ = 29u;

static WINAPI BOOL tt_MsiSIPPutSignedDataMsg(MSISIP_SUBJECTINFO *pSubjectInfo,
                                             DWORD dwEncodingType, DWORD *pdwIndex,
                                             DWORD cbSignedDataMsg, BYTE *pbSignedDataMsg)
{
    tt::KeepErrno keep_errno;
    (void)dwEncodingType;
    MSISIP_SUBJECTINFO subj{};
    if (!read_subject_info(pSubjectInfo, subj) ||
        !pdwIndex || !tt_mem_writable(pdwIndex, sizeof *pdwIndex) ||
        !cbSignedDataMsg || !pbSignedDataMsg || !tt_mem_readable(pbSignedDataMsg, cbSignedDataMsg)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    SubjectFd sf;
    if (!open_subject_fd(subj, sf, true)) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    tt::TryBuf sig_copy;
    BYTE chunk[2048];
    DWORD copied = 0;
    while (copied < cbSignedDataMsg) {
        size_t take = std::min<size_t>(sizeof(chunk), cbSignedDataMsg - copied);
        if (!tt_peek_copy(chunk, pbSignedDataMsg + copied, take) || !sig_copy.append(chunk, take)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        copied += (DWORD)take;
    }

    FdBacking fb(sf.fd, sf.size, true);
    cfb::File cf;
    if (cf.open(&fb, true) < 0) {
        tt_set_last_error(ERROR_BAD_FORMAT_);
        return FALSE;
    }
    uint32_t sig_node = cfb::NOSTREAM;
    if (cf.find(cf.root, cfb::ustr(u"\5DigitalSignature"), &sig_node) >= 0 && sig_node != cfb::NOSTREAM) {
        if (cf.destroy(sig_node) < 0) { tt_set_last_error(ERROR_WRITE_FAULT_); return FALSE; }
        sig_node = cfb::NOSTREAM;
    }
    if (cf.create(cf.root, cfb::ustr(u"\5DigitalSignature"), cfb::T_STREAM, &sig_node) < 0 ||
        cf.write(sig_node, 0, sig_copy.data(), sig_copy.size()) < 0 ||
        cf.flush() < 0) {
        tt_set_last_error(ERROR_WRITE_FAULT_);
        return FALSE;
    }
    if (!tt_poke(pdwIndex, (DWORD)0)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_MsiSIPRemoveSignedDataMsg(MSISIP_SUBJECTINFO *pSubjectInfo, DWORD dwIndex)
{
    tt::KeepErrno keep_errno;
    MSISIP_SUBJECTINFO subj{};
    if (!read_subject_info(pSubjectInfo, subj)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (dwIndex != 0) {
        tt_set_last_error(CRYPT_E_NO_MATCH_);
        return FALSE;
    }
    SubjectFd sf;
    if (!open_subject_fd(subj, sf, true)) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    FdBacking fb(sf.fd, sf.size, true);
    cfb::File cf;
    if (cf.open(&fb, true) < 0) {
        tt_set_last_error(TRUST_E_NOSIGNATURE_);
        return FALSE;
    }
    uint32_t sig_node = cfb::NOSTREAM;
    if (cf.find(cf.root, cfb::ustr(u"\5DigitalSignature"), &sig_node) < 0 || sig_node == cfb::NOSTREAM) {
        tt_set_last_error(TRUST_E_NOSIGNATURE_);
        return FALSE;
    }
    if (cf.destroy(sig_node) < 0 || cf.flush() < 0) {
        tt_set_last_error(ERROR_WRITE_FAULT_);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_MsiSIPCreateIndirectData(MSISIP_SUBJECTINFO *pSubjectInfo,
                                               DWORD *pcbIndirectData, void *pIndirectData)
{
    tt::KeepErrno keep_errno;
    MSISIP_SUBJECTINFO subj{};
    if (!pcbIndirectData || !tt_mem_writable(pcbIndirectData, sizeof *pcbIndirectData) ||
        !read_subject_info(pSubjectInfo, subj)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD caller_cb = 0;
    if (pIndirectData && !tt_peek_u32(pcbIndirectData, &caller_cb)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    /* Win11 26100 requires non-NULL DigestAlgorithm.pszObjId and pgSubjectType == GUID_MSI_SIP. */
    if (!subj.DigestAlgorithm.pszObjId) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t olen = 0;
    if (!tt_peek_len(subj.DigestAlgorithm.pszObjId, &olen) || olen == 0 || olen > 256) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string alg_oid(olen, '\0');
    if (!tt_peek_copy(alg_oid.data(), subj.DigestAlgorithm.pszObjId, olen)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!subj.pgSubjectType || !tt_mem_readable(subj.pgSubjectType, sizeof(MSISIP_GUID))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    MSISIP_GUID subj_guid{};
    if (!tt_peek_copy(&subj_guid, subj.pgSubjectType, sizeof(subj_guid)) ||
        memcmp(&subj_guid, &GUID_MSI_SIP, sizeof(GUID_MSI_SIP)) != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    const EVP_MD *md = nullptr;
    DWORD calg = 0;
    DWORD dig_len = 0;
    if (alg_oid == "1.3.14.3.2.26") { md = EVP_sha1(); calg = 0x8004u; dig_len = 20u; }
    else if (alg_oid == "2.16.840.1.101.3.4.2.1") { md = EVP_sha256(); calg = 0x800Cu; dig_len = 32u; }
    else if (alg_oid == "2.16.840.1.101.3.4.2.2") { md = EVP_sha384(); calg = 0x800Du; dig_len = 48u; }
    else if (alg_oid == "2.16.840.1.101.3.4.2.3") { md = EVP_sha512(); calg = 0x800Eu; dig_len = 64u; }
    else if (alg_oid == "1.2.840.113549.2.5") { md = EVP_md5(); calg = 0x8003u; dig_len = 16u; }
    else {
        tt_set_last_error(NTE_BAD_ALGID_);
        return FALSE;
    }

    /* Win11 26100 acquires default PROV_RSA_FULL when hProv == 0 and validates hash algid via CryptCreateHash. */
    typedef BOOL (WINAPI *cac_t)(ULONG_PTR *, const WCHAR *, const WCHAR *, DWORD, DWORD);
    typedef BOOL (WINAPI *crc_t)(ULONG_PTR, DWORD);
    typedef BOOL (WINAPI *cch_t)(ULONG_PTR, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
    typedef BOOL (WINAPI *cdh_t)(ULONG_PTR);
    auto pAcquire = (cac_t)MSISIP_CACHED_BUILTIN("advapi32", "CryptAcquireContextW");
    auto pRelease = (crc_t)MSISIP_CACHED_BUILTIN("advapi32", "CryptReleaseContext");
    auto pCreateHash = (cch_t)MSISIP_CACHED_BUILTIN("advapi32", "CryptCreateHash");
    auto pDestroyHash = (cdh_t)MSISIP_CACHED_BUILTIN("advapi32", "CryptDestroyHash");
    if (pAcquire && pRelease && pCreateHash && pDestroyHash) {
        ULONG_PTR prov = subj.hProv;
        bool own_prov = false;
        if (!prov) {
            if (!pAcquire(&prov, nullptr, nullptr, 1u /* PROV_RSA_FULL */, 0xF0000000u /* CRYPT_VERIFYCONTEXT */))
                return FALSE;
            own_prov = true;
        }
        ULONG_PTR hhash = 0;
        BOOL hok = pCreateHash(prov, calg, 0, 0, &hhash);
        DWORD herr = hok ? 0 : tt_get_last_error();
        if (hok && hhash) pDestroyHash(hhash);
        if (own_prov) pRelease(prov, 0);
        if (!hok) {
            tt_set_last_error(herr ? herr : NTE_BAD_ALGID_);
            return FALSE;
        }
    }

    if (tt_mem_writable(&pSubjectInfo->dwIntVersion, sizeof(DWORD))) {
        (void)tt_poke(&pSubjectInfo->dwIntVersion, (DWORD)0x200u);
    }

    static const char kDataOid[] = "1.3.6.1.4.1.311.2.1.30"; /* SPC_SIPINFO_OBJID */
    /* DER-encoded SPC_SIPINFO: dwSipVersion=2, gSubject=GUID_MSI_SIP, 5x dwReserved=0 (38 bytes). */
    static const BYTE kSipInfoDer[38] = {
        0x30, 0x24,
        0x02, 0x01, 0x02,
        0x04, 0x10,
        0xF1, 0x10, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
        0x02, 0x01, 0x00,
        0x02, 0x01, 0x00,
        0x02, 0x01, 0x00,
        0x02, 0x01, 0x00,
        0x02, 0x01, 0x00,
    };
    size_t off_doid = sizeof(MSISIP_INDIRECT_DATA);
    size_t off_dval = off_doid + sizeof(kDataOid);
    size_t off_aoid = off_dval + sizeof(kSipInfoDer);
    size_t off_dig  = off_aoid + alg_oid.size() + 1;
    size_t need     = off_dig + dig_len;
    if (need > 0xFFFFFFFFu) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    DWORD need32 = (DWORD)need;

    /* Size query succeeds without opening pwsFileName (Win11 26100). */
    if (!pIndirectData) {
        if (!tt_poke(pcbIndirectData, need32)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        tt_set_last_error(0);
        return TRUE;
    }

    if (caller_cb < need32) {
        if (!tt_poke(pcbIndirectData, need32)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_);
        return FALSE;
    }
    if (!tt_mem_writable(pIndirectData, need32)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    /* Fill requires pwsFileName (StgOpenStorage) and leaves output/cb untouched on error or empty CFB. */
    SubjectFd sf;
    if (!subj.pwsFileName || !sf.open_wname(subj.pwsFileName, false)) {
        tt_set_last_error(ERROR_BAD_FORMAT_);
        return FALSE;
    }
    FdBacking fb(sf.fd, sf.size, false);
    cfb::File cf;
    if (cf.open(&fb, false) < 0) {
        tt_set_last_error(ERROR_BAD_FORMAT_);
        return FALSE;
    }

    static const char16_t kSigStream[] = u"\5DigitalSignature";
    bool has_entries = false;
    for (uint32_t idx : msi_sorted_children(cf, cf.root)) {
        if (cf.dir[idx].name != kSigStream) { has_entries = true; break; }
    }
    if (!has_entries) {
        /* Empty CFB (0 non-DigitalSignature entries): Win11 returns TRUE, gle=0, cb & output untouched. */
        tt_set_last_error(0);
        return TRUE;
    }

    std::vector<BYTE> digest;
    if (!msi_compute_digest(cf, md, digest) || digest.size() != dig_len) {
        tt_set_last_error(ERROR_BAD_FORMAT_);
        return FALSE;
    }

    tt::TryBuf staged;
    if (!staged.resize(need32)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    BYTE *sbase = staged.bytes();
    BYTE *gbase = (BYTE *)pIndirectData;
    memcpy(sbase + off_doid, kDataOid, sizeof(kDataOid));
    memcpy(sbase + off_dval, kSipInfoDer, sizeof(kSipInfoDer));
    memcpy(sbase + off_aoid, alg_oid.c_str(), alg_oid.size() + 1);
    memcpy(sbase + off_dig, digest.data(), dig_len);

    MSISIP_INDIRECT_DATA ind{};
    ind.Data.pszObjId = (char *)(gbase + off_doid);
    ind.Data.Value.cbData = sizeof(kSipInfoDer);
    ind.Data.Value.pbData = gbase + off_dval;
    ind.DigestAlgorithm.pszObjId = (char *)(gbase + off_aoid);
    ind.Digest.cbData = dig_len;
    ind.Digest.pbData = gbase + off_dig;
    memcpy(sbase, &ind, sizeof(ind));
    if (!tt_mem_writable(pIndirectData, need32) || !tt_mem_writable(pcbIndirectData, sizeof(need32)) ||
        !tt_poke_copy(pIndirectData, sbase, need32) || !tt_poke(pcbIndirectData, need32)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_MsiSIPVerifyIndirectData(MSISIP_SUBJECTINFO *pSubjectInfo, void *pIndirectData)
{
    tt::KeepErrno keep_errno;
    MSISIP_SUBJECTINFO subj{};
    MSISIP_INDIRECT_DATA ind{};
    if (!read_subject_info(pSubjectInfo, subj) ||
        !pIndirectData || !tt_peek_copy(&ind, pIndirectData, sizeof ind)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    size_t olen = 0;
    if (!ind.DigestAlgorithm.pszObjId || !tt_peek_len(ind.DigestAlgorithm.pszObjId, &olen) ||
        olen == 0 || olen > 256 || !ind.Digest.pbData || !ind.Digest.cbData || ind.Digest.cbData > EVP_MAX_MD_SIZE ||
        !tt_mem_readable(ind.Digest.pbData, ind.Digest.cbData)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string alg_oid(olen, '\0');
    if (!tt_peek_copy(alg_oid.data(), ind.DigestAlgorithm.pszObjId, olen)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    const EVP_MD *md = md_for_oid(alg_oid.c_str());
    if (!md) {
        tt_set_last_error(NTE_BAD_ALGID_);
        return FALSE;
    }
    BYTE expected[EVP_MAX_MD_SIZE];
    if (!tt_peek_copy(expected, ind.Digest.pbData, ind.Digest.cbData)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    SubjectFd sf;
    if (!open_subject_fd(subj, sf, false)) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    FdBacking fb(sf.fd, sf.size, false);
    cfb::File cf;
    if (cf.open(&fb, false) < 0) {
        tt_set_last_error(ERROR_BAD_FORMAT_);
        return FALSE;
    }
    std::vector<BYTE> digest;
    if (!msi_compute_digest(cf, md, digest)) {
        tt_set_last_error(ERROR_BAD_FORMAT_);
        return FALSE;
    }
    if (digest.size() != ind.Digest.cbData || memcmp(digest.data(), expected, digest.size()) != 0) {
        tt_set_last_error(TRUST_E_BAD_DIGEST_);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI HRESULT tt_msisip_DllRegisterServer(void)
{
    typedef BOOL (WINAPI *add_fn)(MSISIP_ADD_NEWPROVIDER *);
    auto fn = (add_fn)MSISIP_CACHED_BUILTIN("crypt32", "CryptSIPAddProvider");
    if (!fn) return S_FALSE;
    static const char16_t dll_name[] = u"MSISIP.DLL";
    static const char16_t fn_get[] = u"MsiSIPGetSignedDataMsg";
    static const char16_t fn_put[] = u"MsiSIPPutSignedDataMsg";
    static const char16_t fn_create[] = u"MsiSIPCreateIndirectData";
    static const char16_t fn_verify[] = u"MsiSIPVerifyIndirectData";
    static const char16_t fn_remove[] = u"MsiSIPRemoveSignedDataMsg";
    static const char16_t fn_ismy[] = u"MsiSIPIsMyTypeOfFile";
    MSISIP_GUID subj = GUID_MSI_SIP;
    MSISIP_ADD_NEWPROVIDER prov{};
    prov.cbStruct = sizeof prov;
    prov.pgSubject = &subj;
    prov.pwszDLLFileName = (WCHAR *)dll_name;
    prov.pwszGetFuncName = (WCHAR *)fn_get;
    prov.pwszPutFuncName = (WCHAR *)fn_put;
    prov.pwszCreateFuncName = (WCHAR *)fn_create;
    prov.pwszVerifyFuncName = (WCHAR *)fn_verify;
    prov.pwszRemoveFuncName = (WCHAR *)fn_remove;
    prov.pwszIsFunctionNameFmt2 = (WCHAR *)fn_ismy;
    return fn(&prov) ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_msisip_DllUnregisterServer(void)
{
    typedef BOOL (WINAPI *rem_fn)(MSISIP_GUID *);
    auto fn = (rem_fn)MSISIP_CACHED_BUILTIN("crypt32", "CryptSIPRemoveProvider");
    MSISIP_GUID subj = GUID_MSI_SIP;
    if (fn) fn(&subj);
    return S_OK;
}

TT_EXPORTS("msisip", msisip,
    TT_X(MsiSIPIsMyTypeOfFile),
    TT_X(MsiSIPGetSignedDataMsg),
    TT_X(MsiSIPPutSignedDataMsg),
    TT_X(MsiSIPRemoveSignedDataMsg),
    TT_X(MsiSIPCreateIndirectData),
    TT_X(MsiSIPVerifyIndirectData),
    { "DllRegisterServer", (void *)tt_msisip_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_msisip_DllUnregisterServer })
