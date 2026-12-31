/*
 * Subject Interface Package (SIP) registration and dispatch for crypt32.dll, wintrust.dll & mssip32.dll:
 * CryptSIPRetrieveSubjectGuid(ForCatalogFile), CryptSIPLoad, CryptSIPAddProvider,
 * CryptSIPRemoveProvider, CryptSIPGetSignedDataMsg, CryptSIPPutSignedDataMsg,
 * CryptSIPRemoveSignedDataMsg, CryptSIPCreateIndirectData, CryptSIPVerifyIndirectData,
 * CryptSIPGetCaps, CryptSIPGetInfo, CryptSIPGetRegWorkingFlags, CryptSIPGetSealedDigest.
 *
 * Built-in handlers cover PE images, CAB archives, MSI/OLE compound files, Security Catalogs,
 * and flat files (reusing crypt_msg.cpp's Authenticode extraction & hashing).
 */
#include "crypt_int.h"
#include "util/code_ptr.h"
#include "util/fiber_tls.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/guest_copy.h"
#include "util/host_io.h"
#include "util/keep_errno.h"
#include "util/peek_len.h"
#include "util/reg_list.h"
#include "util/reg_set.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <new>

extern "C" const void *tt_builtin_thunk_target(const void *p);
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

using namespace cr;

namespace {

constexpr DWORD ERROR_INSUFFICIENT_BUFFER_ = 122;
constexpr DWORD ERROR_NOINTERFACE_ = 632;
constexpr DWORD ERROR_FILE_NOT_FOUND_ = 2;
constexpr DWORD TRUST_E_SUBJECT_FORM_UNKNOWN_ = 0x800B0003;
constexpr DWORD TRUST_E_BAD_DIGEST_ = 0x80096010;
constexpr DWORD TRUST_E_NOSIGNATURE_ = 0x800B0100;

const GUID_ GUID_SIP_PE   = { 0xC689AAB8, 0x8E78, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
const GUID_ GUID_SIP_CAB  = { 0xC689AABA, 0x8E78, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
const GUID_ GUID_SIP_CAT  = { 0xDE351A43, 0x8E59, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
const GUID_ GUID_SIP_FLAT = { 0xDE351A42, 0x8E59, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
const GUID_ GUID_SIP_MSI  = { 0x000C10F1, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

#pragma pack(push, 8)
struct MS_ADDINFO_BLOB_ {
    DWORD cbStruct;
    DWORD cbMemObject;
    BYTE *pbMemObject;
    DWORD cbMemSignedMsg;
    BYTE *pbMemSignedMsg;
};

struct SIP_SUBJECTINFO_ {
    DWORD cbSize;
    GUID_ *pgSubjectType;
    HANDLE hFile;
    const WCHAR *pwsFileName;
    const WCHAR *pwsDisplayName;
    DWORD dwReserved1;
    DWORD dwIntVersion;
    ULONG_PTR hProv;
    ALGID DigestAlgorithm;
    DWORD dwFlags;
    DWORD dwEncodingType;
    DWORD dwReserved2;
    DWORD fdwCAPISettings;
    DWORD fdwSecuritySettings;
    DWORD dwIndex;
    DWORD dwUnionChoice;
    union {
        void *psFlat;
        void *psCatMember;
        MS_ADDINFO_BLOB_ *psBlob;
    };
    void *pClientData;
};

struct SIP_INDIRECT_DATA_ {
    struct { char *pszObjId; BLOB Value; } Data;
    ALGID DigestAlgorithm;
    BLOB Digest;
};

struct SIP_DISPATCH_INFO_ {
    DWORD cbSize;
    HANDLE hSIP;
    BOOL (WINAPI *pfGet)(SIP_SUBJECTINFO_ *, DWORD *, DWORD, DWORD *, BYTE *);
    BOOL (WINAPI *pfPut)(SIP_SUBJECTINFO_ *, DWORD, DWORD *, DWORD, BYTE *);
    BOOL (WINAPI *pfCreate)(SIP_SUBJECTINFO_ *, DWORD *, SIP_INDIRECT_DATA_ *);
    BOOL (WINAPI *pfVerify)(SIP_SUBJECTINFO_ *, SIP_INDIRECT_DATA_ *);
    BOOL (WINAPI *pfRemove)(SIP_SUBJECTINFO_ *, DWORD);
};

struct SIP_ADD_NEWPROVIDER_ {
    DWORD cbStruct;
    GUID_ *pgSubject;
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

struct SIP_CAP_SET_V3_ {
    DWORD cbSize;
    DWORD dwVersion;
    BOOL isMultiSign;
    DWORD dwFlags;
};
#pragma pack(pop)

static_assert(sizeof(MS_ADDINFO_BLOB_) == (sizeof(void *) == 8 ? 32 : 20), "MS_ADDINFO_BLOB size");
static_assert(sizeof(SIP_SUBJECTINFO_) == (sizeof(void *) == 8 ? 128 : 80), "SIP_SUBJECTINFO size");
constexpr size_t SIP_SUBJECTINFO_V1_SIZE = offsetof(SIP_SUBJECTINFO_, dwReserved2);
static_assert(SIP_SUBJECTINFO_V1_SIZE == (sizeof(void *) == 8 ? 88 : 52), "SIP_SUBJECTINFO V1 size");
static_assert(sizeof(SIP_INDIRECT_DATA_) == (sizeof(void *) == 8 ? 64 : 32), "SIP_INDIRECT_DATA size");
static_assert(sizeof(SIP_DISPATCH_INFO_) == (sizeof(void *) == 8 ? 56 : 28), "SIP_DISPATCH_INFO size");
static_assert(sizeof(SIP_ADD_NEWPROVIDER_) == (sizeof(void *) == 8 ? 96 : 48), "SIP_ADD_NEWPROVIDER size");
static_assert(sizeof(SIP_CAP_SET_V3_) == 16, "SIP_CAP_SET_V3 size");

typedef LONG (WINAPI *reg_create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
typedef LONG (WINAPI *reg_open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *reg_set_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *reg_query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *reg_close_t)(HANDLE);
typedef LONG (WINAPI *reg_delete_t)(HANDLE, const WCHAR *);

const char SIP_REG_PREFIX[] = "Software\\Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptSIPDll";

struct SipCacheEntry {
    GUID_ guid;
    SIP_DISPATCH_INFO_ disp;
    BOOL (WINAPI *pfGetCaps)(SIP_SUBJECTINFO_ *, SIP_CAP_SET_V3_ *);
    BOOL (WINAPI *pfGetSealedDigest)(SIP_SUBJECTINFO_ *, const BYTE *, DWORD, BYTE *, DWORD *);
};

pthread_mutex_t sip_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<SipCacheEntry> *g_sip_cache;

/* Per-fiber cycle & stack guard for custom SIP delegation (catches relay-trampoline self-recursion too) */
struct SipFrame {
    const void *op;
    GUID_ guid;
    SipFrame *prev;
};
static tt::FiberVal<SipFrame *> tls_sip_head;
struct SipDepthGuard {
    tt::UnwindUndo undo;
    SipFrame frame;
    bool ok;
    static void restore(void *v) { tls_sip_head.set(static_cast<SipFrame *>(v)); }
    __attribute__((always_inline)) SipDepthGuard(const void *op, const GUID_ &g)
        : undo([]() -> void * { return tls_sip_head.get(); }, restore),
          frame{ op, g, tls_sip_head.get() },
          ok(!tt_stack_ends(65536))
    {
        for (SipFrame *f = frame.prev; ok && f; f = f->prev) {
            if (f->op == op && guid_eq(f->guid, g)) ok = false;
        }
        if (ok && !tls_sip_head.set(&frame)) ok = false;
        if (!ok) undo.end();
    }
    __attribute__((always_inline)) ~SipDepthGuard()
    {
        if (ok) { undo.back(); tls_sip_head.set(frame.prev); }
    }
    SipDepthGuard(const SipDepthGuard &) = delete;
    SipDepthGuard &operator=(const SipDepthGuard &) = delete;
};

void sip_cache_invalidate(GUID_ g)
{
    tt::ScopedLock l(sip_lock);
    if (!g_sip_cache) return;
    for (auto it = g_sip_cache->begin(); it != g_sip_cache->end(); ++it) {
        if (guid_eq(it->guid, g)) { g_sip_cache->erase(it); return; }
    }
}

bool read_reg_wstr_try(HANDLE key, const WCHAR *val_name, tt::TryBuf &out)
{
    tt::KeepErrno keep_errno;
    out = {};
    if (!key || !val_name) return false;
    auto rquery = (reg_query_t)tt_builtin_lookup("advapi32", "RegQueryValueExW");
    if (!rquery) return false;
    DWORD type = 0, sz = 0;
    if (rquery(key, val_name, nullptr, &type, nullptr, &sz) != 0) return false;
    if ((type != 1 /* REG_SZ */ && type != 2 /* REG_EXPAND_SZ */) || sz < sizeof(WCHAR)) return false;
    for (int attempt = 0; attempt < 4; attempt++) {
        size_t alloc_sz = 0;
        if (!tt::checked_add((size_t)sz, sizeof(WCHAR), &alloc_sz)) return false;
        BYTE *raw = (BYTE *)malloc(alloc_sz);
        if (!raw) return false;
        DWORD qsz = sz;
        LONG r = rquery(key, val_name, nullptr, &type, raw, &qsz);
        if (r == 234 /* ERROR_MORE_DATA */) {
            free(raw);
            sz = qsz;
            continue;
        }
        if (r != 0 || (type != 1 && type != 2) || qsz < sizeof(WCHAR)) {
            free(raw);
            return false;
        }
        size_t chars = qsz / sizeof(WCHAR);
        WCHAR *w = (WCHAR *)raw;
        w[chars] = 0;
        bool ok = w[0] != 0 && out.append(w, (chars + 1) * sizeof(WCHAR));
        free(raw);
        return ok;
    }
    return false;
}

void *load_sip_reg_func(const GUID_ &g, const char *func_subkey,
                        std::vector<std::pair<std::string, HANDLE>> &loaded_mods, HANDLE *out_mod = nullptr)
{
    std::vector<WCHAR> path = u2w(std::string(SIP_REG_PREFIX) + func_subkey + "\\" + guid_to_braced_upper(g));
    auto ropen = (reg_open_t)tt_builtin_lookup("advapi32", "RegOpenKeyExW");
    auto rclose = (reg_close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    HANDLE k = nullptr;
    if (ropen((HANDLE)(ULONG_PTR)0x80000002 /* HKLM */, path.data(), 0, 0x20019 /* KEY_READ */, &k) != 0) return nullptr;
    tt::TryBuf dll_buf, fn_buf;
    bool ok1 = read_reg_wstr_try(k, (const WCHAR *)u"Dll", dll_buf);
    bool ok2 = read_reg_wstr_try(k, (const WCHAR *)u"FuncName", fn_buf);
    rclose(k);
    if (!ok1 || !ok2) return nullptr;
    const WCHAR *dll = (const WCHAR *)dll_buf.data();
    const WCHAR *fn = (const WCHAR *)fn_buf.data();

    std::string dll8 = w2u(dll);
    HANDLE mod = nullptr;
    bool fresh = false;
    for (const auto &entry : loaded_mods) {
        if (!strcasecmp(entry.first.c_str(), dll8.c_str())) { mod = entry.second; break; }
    }
    if (!mod) {
        typedef HANDLE (WINAPI *loadlib_t)(const WCHAR *);
        mod = ((loadlib_t)tt_builtin_lookup("kernel32", "LoadLibraryW"))(dll);
        if (!mod) return nullptr;
        fresh = true;
    }
    typedef void *(WINAPI *getproc_t)(HANDLE, const char *);
    std::string fn8 = w2u(fn);
    void *p = ((getproc_t)tt_builtin_lookup("kernel32", "GetProcAddress"))(mod, fn8.c_str());
    if (!p) {
        if (fresh) ((BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "FreeLibrary"))(mod);
        return nullptr;
    }
    if (fresh) loaded_mods.emplace_back(std::move(dll8), mod);
    if (out_mod) *out_mod = mod;
    return p;
}

bool is_builtin_sip(const GUID_ &g)
{
    return guid_eq(g, GUID_SIP_PE) || guid_eq(g, GUID_SIP_CAB) || guid_eq(g, GUID_SIP_CAT) ||
           guid_eq(g, GUID_SIP_MSI) || guid_eq(g, GUID_SIP_FLAT);
}

/* Versioned SIP_SUBJECTINFO copy: read cbSize first so V1 callers (88 B x64 / 52 B i386) abutting a guard
 * page are never over-read; zero-pad any omitted V2 tail fields. */
bool peek_subject_info(const void *pSubjectInfo, SIP_SUBJECTINFO_ &out)
{
    out = {};
    DWORD cb = 0;
    if (!pSubjectInfo || !tt_peek_u32(pSubjectInfo, &cb) || cb < SIP_SUBJECTINFO_V1_SIZE)
        return false;
    size_t n = std::min<size_t>(cb, sizeof out);
    if (!tt_peek_copy(&out, pSubjectInfo, n))
        return false;
    return out.cbSize >= SIP_SUBJECTINFO_V1_SIZE;
}

bool open_subject_source(const SIP_SUBJECTINFO_ *sis, SubjectFd &sf, FileView &out, bool *is_fd)
{
    tt::KeepErrno keep_errno;
    *is_fd = false;
    if (!sis) return false;
    if (sis->dwUnionChoice == 3 /* MSSIP_ADDINFO_BLOB */ && sis->psBlob) {
        MS_ADDINFO_BLOB_ blob{};
        if (!tt_peek_copy(&blob, sis->psBlob, sizeof blob) ||
            blob.cbStruct < sizeof blob ||
            !blob.pbMemObject || !blob.cbMemObject ||
            !tt_mem_readable(blob.pbMemObject, blob.cbMemObject)) return false;
        out.borrow(Bytes(blob.pbMemObject, blob.cbMemObject));
        return true;
    }
    if (sis->hFile && sis->hFile != (HANDLE)(intptr_t)-1) {
        *is_fd = true;
        return sf.open_handle(sis->hFile);
    }
    size_t fn_len = 0;
    if (sis->pwsFileName && tt_peek_len(sis->pwsFileName, &fn_len) && fn_len > 0) {
        *is_fd = true;
        return sf.open_w(sis->pwsFileName);
    }
    return false;
}

/* n bytes at off through the handle (WriteFile: the handle's access applies); n == 0 only moves there.
 * Guest source buffers are staged in small chunks via tt_peek_copy so untrusted pointers never enter host I/O. */
bool write_at(HANDLE hf, uint64_t off, const void *p, size_t n, bool is_guest = false)
{
    tt::KeepErrno keep_errno;
    typedef BOOL (WINAPI *seek_t)(HANDLE, int64_t, int64_t *, DWORD);
    auto pseek = (seek_t)tt_builtin_lookup("kernel32", "SetFilePointerEx");
    if (off > (uint64_t)INT64_MAX || !pseek(hf, (int64_t)off, nullptr, 0 /* FILE_BEGIN */)) return false;
    if (is_guest) {
        unsigned char stage[4096];
        for (size_t pos = 0; pos < n;) {
            size_t take = std::min<size_t>(n - pos, sizeof stage);
            if (!tt_peek_copy(stage, (const unsigned char *)p + pos, take)) {
                tt_set_last_error(ERROR_NOACCESS);
                return false;
            }
            for (size_t sub = 0; sub < take;) {
                DWORD wrote = 0;
                if (!tt_file_write_host(hf, stage + sub, (DWORD)(take - sub), &wrote, nullptr) || !wrote) return false;
                sub += wrote;
            }
            pos += take;
        }
        return true;
    }
    for (size_t pos = 0; pos < n;) {
        DWORD chunk = (DWORD)std::min<size_t>(n - pos, 1u << 20), wrote = 0;
        if (!tt_file_write_host(hf, (const unsigned char *)p + pos, chunk, &wrote, nullptr) || !wrote) return false;
        pos += wrote;
    }
    return true;
}
bool truncate_at(HANDLE hf, uint64_t off)
{
    return write_at(hf, off, nullptr, 0) && ((BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "SetEndOfFile"))(hf);
}
/* the subject file for an in-place edit: the caller's handle, or the named file opened for reading and writing
 * (*opened: close_subject closes it); nullptr with the last error set */
HANDLE open_subject_rw(const SIP_SUBJECTINFO_ *si, bool *opened)
{
    tt::KeepErrno keep_errno;
    *opened = false;
    if (si->hFile && si->hFile != (HANDLE)(intptr_t)-1) return si->hFile;
    size_t fn_len = 0;
    if (!si->pwsFileName || !tt_peek_len(si->pwsFileName, &fn_len) || fn_len == 0) {
        tt_set_last_error(3 /* ERROR_PATH_NOT_FOUND */);
        return nullptr;
    }
    tt::TryBuf path_snap;
    WCHAR chunk[1024];
    for (size_t off = 0; off < fn_len;) {
        size_t take = std::min<size_t>(fn_len - off, sizeof(chunk) / sizeof(WCHAR));
        if (!tt_peek_copy(chunk, si->pwsFileName + off, take * sizeof(WCHAR))) {
            tt_set_last_error(3 /* ERROR_PATH_NOT_FOUND */);
            return nullptr;
        }
        if (!path_snap.append(chunk, take * sizeof(WCHAR))) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        off += take;
    }
    WCHAR z = 0;
    if (!path_snap.append(&z, sizeof z)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    HANDLE h = ((cf_t)tt_builtin_lookup("kernel32", "CreateFileW"))((const WCHAR *)path_snap.data(), 0xC0000000 /* GENERIC_READ|GENERIC_WRITE */,
                                                                    3 /* FILE_SHARE_READ|FILE_SHARE_WRITE */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    if (!h || h == (HANDLE)(intptr_t)-1) return nullptr;
    *opened = true;
    return h;
}
void close_subject(HANDLE h, bool opened)
{
    tt::KeepErrno keep_errno;
    if (opened) ((BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "CloseHandle"))(h);
}

uint32_t rd32_s(Bytes f, size_t o)
{
    return o + 4 <= f.size() ? (uint32_t)f[o] | (uint32_t)f[o + 1] << 8 | (uint32_t)f[o + 2] << 16 | (uint32_t)f[o + 3] << 24 : 0;
}

bool compute_subject_digest(const SIP_SUBJECTINFO_ *si, Bytes f, const EVP_MD *md,
                            std::vector<unsigned char> &digest, const char **data_oid_out)
{
    GUID_ subj{};
    bool has_subj = si->pgSubjectType && tt_peek_copy(&subj, si->pgSubjectType, sizeof subj);

    bool want_pe   = (has_subj && guid_eq(subj, GUID_SIP_PE)) || (!has_subj && is_pe_file(f));
    bool want_cab  = (has_subj && guid_eq(subj, GUID_SIP_CAB)) || (!has_subj && is_cab_file(f));
    bool want_msi  = (has_subj && guid_eq(subj, GUID_SIP_MSI)) || (!has_subj && is_cfb_file(f));

    if (want_pe) {
        if (!pe_image_hash_any(f, md, digest, false)) return false;
        if (data_oid_out) *data_oid_out = "1.3.6.1.4.1.311.2.1.15"; /* SPC_PE_IMAGE_DATA_OBJID */
        return true;
    }
    if (want_cab) {
        if (!cab_image_hash(f, md, digest)) {
            unsigned char b[EVP_MAX_MD_SIZE]; unsigned l = 0;
            EVP_Digest(f.data(), f.size(), b, &l, md, nullptr);
            digest.assign(b, b + l);
        }
        if (data_oid_out) *data_oid_out = "1.3.6.1.4.1.311.2.1.25"; /* SPC_CAB_DATA_OBJID */
        return true;
    }
    if (want_msi) {
        if (!cfb_image_hash(f, md, digest)) return false;
        if (data_oid_out) *data_oid_out = "1.3.6.1.4.1.311.2.1.19"; /* SPC_STRUCTURED_STORAGE_DATA_OBJID */
        return true;
    }
    unsigned char b[EVP_MAX_MD_SIZE]; unsigned l = 0;
    EVP_Digest(f.data(), f.size(), b, &l, md, nullptr);
    digest.assign(b, b + l);
    if (data_oid_out) *data_oid_out = "1.3.6.1.4.1.311.2.1.18"; /* SPC_RAW_FILE_DATA_OBJID */
    return true;
}

bool compute_subject_digest_fd(const SIP_SUBJECTINFO_ *si, int fd, uint64_t fsize, const EVP_MD *md,
                               std::vector<unsigned char> &digest, const char **data_oid_out)
{
    GUID_ subj{};
    bool has_subj = si->pgSubjectType && tt_peek_copy(&subj, si->pgSubjectType, sizeof subj);

    bool want_pe = (has_subj && guid_eq(subj, GUID_SIP_PE)) || (!has_subj && is_pe_fd(fd, fsize));
    if (want_pe) {
        if (!pe_image_hash_fd(fd, fsize, md, digest, false)) return false;
        if (data_oid_out) *data_oid_out = "1.3.6.1.4.1.311.2.1.15"; /* SPC_PE_IMAGE_DATA_OBJID */
        return true;
    }
    bool want_cab = has_subj && guid_eq(subj, GUID_SIP_CAB);
    bool want_msi = has_subj && guid_eq(subj, GUID_SIP_MSI);
    if (!has_subj) {
        unsigned char head[8] = {};
        size_t hn = (size_t)std::min<uint64_t>(fsize, sizeof head);
        if (hn >= 4 && tt_pread_all(fd, head, hn, 0)) {
            static const unsigned char cfb_magic[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
            want_cab = (fsize >= 36 && memcmp(head, "MSCF", 4) == 0);
            want_msi = (fsize >= 512 && hn == 8 && memcmp(head, cfb_magic, 8) == 0);
        }
    }
    if (want_cab || want_msi) {
        FileView f;
        if (!f.map_fd(fd)) return false;
        return compute_subject_digest(si, f, md, digest, data_oid_out);
    }
    if (!raw_file_hash_fd(fd, fsize, md, digest)) return false;
    if (data_oid_out) *data_oid_out = "1.3.6.1.4.1.311.2.1.18"; /* SPC_RAW_FILE_DATA_OBJID */
    return true;
}

/* 0 or the error */
LONG write_sip_reg_entry(tt::RegSet &reg, const GUID_ &g, const char *func_subkey, const WCHAR *dll, const WCHAR *func_name)
{
    tt::KeepErrno keep_errno;
    size_t dl = 0, fl = 0, dl_elems = 0, fl_elems = 0, dl_bytes = 0, fl_bytes = 0;
    if (!func_name) return 0;
    if (!tt_peek_len(func_name, &fl)) return ERROR_ACCESS_DENIED;
    if (fl == 0) return 0;
    if (!dll || !tt_peek_len(dll, &dl) || dl == 0) return ERROR_ACCESS_DENIED;
    if (!tt::checked_add(dl, (size_t)1, &dl_elems) || !tt::checked_mul(dl_elems, sizeof(WCHAR), &dl_bytes) ||
        !tt::checked_add(fl, (size_t)1, &fl_elems) || !tt::checked_mul(fl_elems, sizeof(WCHAR), &fl_bytes) ||
        dl_bytes > UINT32_MAX || fl_bytes > UINT32_MAX)
        return ERROR_NOT_ENOUGH_MEMORY;
    tt::TryBuf dll_snap, fn_snap;
    WCHAR chunk[1024];
    for (size_t off = 0; off < dl;) {
        size_t take = std::min<size_t>(dl - off, sizeof(chunk) / sizeof(WCHAR));
        if (!tt_peek_copy(chunk, dll + off, take * sizeof(WCHAR))) return ERROR_ACCESS_DENIED;
        if (!dll_snap.append(chunk, take * sizeof(WCHAR))) return ERROR_NOT_ENOUGH_MEMORY;
        off += take;
    }
    for (size_t off = 0; off < fl;) {
        size_t take = std::min<size_t>(fl - off, sizeof(chunk) / sizeof(WCHAR));
        if (!tt_peek_copy(chunk, func_name + off, take * sizeof(WCHAR))) return ERROR_ACCESS_DENIED;
        if (!fn_snap.append(chunk, take * sizeof(WCHAR))) return ERROR_NOT_ENOUGH_MEMORY;
        off += take;
    }
    WCHAR z = 0;
    if (!dll_snap.append(&z, sizeof z) || !fn_snap.append(&z, sizeof z)) return ERROR_NOT_ENOUGH_MEMORY;
    LONG r = reg.open((HANDLE)(ULONG_PTR)0x80000002, u2w(std::string(SIP_REG_PREFIX) + func_subkey + "\\" + guid_to_braced_upper(g)));
    if (!r) r = reg.set(u"Dll", 1, dll_snap.data(), dl_bytes);
    if (!r) r = reg.set(u"FuncName", 1, fn_snap.data(), fl_bytes);
    return r;
}

bool delete_sip_reg_entry(const GUID_ &g, const char *func_subkey)
{
    tt::KeepErrno keep_errno;
    std::vector<WCHAR> path = u2w(std::string(SIP_REG_PREFIX) + func_subkey + "\\" + guid_to_braced_upper(g));
    auto rdel = (reg_delete_t)tt_builtin_lookup("advapi32", "RegDeleteKeyW");
    return rdel && rdel((HANDLE)(ULONG_PTR)0x80000002, path.data()) == 0;
}

bool try_custom_is_my_file_type(const char *subkey, bool by_name, HANDLE hFile, const WCHAR *fileName, GUID_ *pgSubject)
{
    auto ropen = (reg_open_t)tt_builtin_lookup("advapi32", "RegOpenKeyExW");
    auto rclose = (reg_close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    typedef HANDLE (WINAPI *loadlib_t)(const WCHAR *);
    typedef void *(WINAPI *getproc_t)(HANDLE, const char *);
    typedef BOOL (WINAPI *freelib_t)(HANDLE);
    auto pload = (loadlib_t)tt_builtin_lookup("kernel32", "LoadLibraryW");
    auto pget = (getproc_t)tt_builtin_lookup("kernel32", "GetProcAddress");
    auto pfree = (freelib_t)tt_builtin_lookup("kernel32", "FreeLibrary");
    HANDLE k = nullptr;
    {
        std::vector<WCHAR> path = u2w(std::string(SIP_REG_PREFIX) + subkey);
        if (ropen((HANDLE)(ULONG_PTR)0x80000002, path.data(), 0, 0x20019, &k) != 0) return false;
    }
    tt::UnwindUndo k_undo(k, [](void *h) {
        if (auto rc = (reg_close_t)tt_builtin_lookup("advapi32", "RegCloseKey")) rc((HANDLE)h);
    });
    bool found = false;
    auto *subs = new (std::nothrow) std::vector<std::u16string>();
    if (!subs) { k_undo.end(); rclose(k); return false; }
    tt::UnwindUndo subs_undo(subs, [](void *p) { delete (std::vector<std::u16string> *)p; });
    tt_reg_list_keys(k, *subs);
    for (size_t i = 0; !found && i < subs->size(); i++) {
        HANDLE sk = nullptr;
        if (ropen(k, (const WCHAR *)(*subs)[i].c_str(), 0, 0x20019, &sk) != 0) continue;
        struct SipLoadBufs { tt::TryBuf dll, fn; };
        auto *bufs = new (std::nothrow) SipLoadBufs();
        if (!bufs) { rclose(sk); continue; }
        bool ok1 = read_reg_wstr_try(sk, (const WCHAR *)u"Dll", bufs->dll);
        bool ok2 = read_reg_wstr_try(sk, (const WCHAR *)u"FuncName", bufs->fn);
        rclose(sk);
        if (!ok1 || !ok2) { delete bufs; continue; }
        tt::UnwindUndo bufs_undo(bufs, [](void *p) { delete static_cast<SipLoadBufs *>(p); });
        const WCHAR *dll = (const WCHAR *)bufs->dll.data();
        const WCHAR *fn = (const WCHAR *)bufs->fn.data();
        HANDLE mod = pload(dll);
        bufs->dll = {};
        if (!mod) { bufs_undo.end(); delete bufs; continue; }
        /* FreeLibrary runs guest DllMain(DLL_PROCESS_DETACH), so at_end must stay false. */
        tt::UnwindUndo mod_undo(mod, [](void *h) {
            if (auto pf = (freelib_t)tt_builtin_lookup("kernel32", "FreeLibrary")) pf((HANDLE)h);
        });
        void *p = nullptr;
        {
            std::string fn8 = w2u(fn);
            bufs_undo.end();
            delete bufs;
            p = pget(mod, fn8.c_str());
        }
        if (p && tt_code_callable(p)) {
            if (by_name) {
                typedef BOOL (WINAPI *fn2_t)(WCHAR *, GUID_ *);
                if (fileName) { tt::AppCall app; if (((fn2_t)p)((WCHAR *)fileName, pgSubject)) found = true; }
            } else {
                typedef BOOL (WINAPI *fn1_t)(HANDLE, GUID_ *);
                if (hFile && hFile != (HANDLE)(intptr_t)-1) { tt::AppCall app; if (((fn1_t)p)(hFile, pgSubject)) found = true; }
            }
        }
        mod_undo.end();
        pfree(mod);
    }
    subs_undo.end();
    delete subs;
    k_undo.end();
    rclose(k);
    return found;
}

} // namespace

/* Forward declarations for CryptSIPLoad built-in dispatch */
static WINAPI BOOL tt_CryptSIPGetSignedDataMsg(SIP_SUBJECTINFO_ *pSubjectInfo, DWORD *pdwEncodingType, DWORD dwIndex, DWORD *pcbSignedDataMsg, BYTE *pbSignedDataMsg);
static WINAPI BOOL tt_CryptSIPPutSignedDataMsg(SIP_SUBJECTINFO_ *pSubjectInfo, DWORD dwEncodingType, DWORD *pdwIndex, DWORD cbSignedDataMsg, BYTE *pbSignedDataMsg);
static WINAPI BOOL tt_CryptSIPCreateIndirectData(SIP_SUBJECTINFO_ *pSubjectInfo, DWORD *pcbIndirectData, SIP_INDIRECT_DATA_ *pIndirectData);
static WINAPI BOOL tt_CryptSIPVerifyIndirectData(SIP_SUBJECTINFO_ *pSubjectInfo, SIP_INDIRECT_DATA_ *pIndirectData);
static WINAPI BOOL tt_CryptSIPRemoveSignedDataMsg(SIP_SUBJECTINFO_ *pSubjectInfo, DWORD dwIndex);
static WINAPI BOOL tt_CryptSIPGetCaps(SIP_SUBJECTINFO_ *pSubjInfo, SIP_CAP_SET_V3_ *pCaps);

static bool valid_nonempty_wstr(const WCHAR *s)
{
    size_t n = 0;
    return s && tt_peek_len(s, &n) && n > 0;
}

static WINAPI BOOL tt_CryptSIPAddProvider(SIP_ADD_NEWPROVIDER_ *psNewProv)
{
    tt::KeepErrno keep_errno;
    constexpr size_t MIN_PROV_SZ = offsetof(SIP_ADD_NEWPROVIDER_, pwszIsFunctionNameFmt2);
    DWORD cb_struct = 0;
    if (!psNewProv || !tt_peek_u32(&psNewProv->cbStruct, &cb_struct) || cb_struct < MIN_PROV_SZ)
        return fail(ERROR_INVALID_PARAMETER);
    SIP_ADD_NEWPROVIDER_ prov{};
    size_t copy_sz = std::min<size_t>(cb_struct, sizeof prov);
    if (!tt_peek_copy(&prov, psNewProv, copy_sz)) return fail(ERROR_INVALID_PARAMETER);
    prov.cbStruct = cb_struct;
    if (!prov.pgSubject ||
        !valid_nonempty_wstr(prov.pwszDLLFileName) ||
        !valid_nonempty_wstr(prov.pwszGetFuncName) || !valid_nonempty_wstr(prov.pwszPutFuncName) ||
        !valid_nonempty_wstr(prov.pwszCreateFuncName) || !valid_nonempty_wstr(prov.pwszVerifyFuncName) ||
        !valid_nonempty_wstr(prov.pwszRemoveFuncName))
        return fail(ERROR_INVALID_PARAMETER);

    GUID_ g{};
    if (!tt_peek_copy(&g, prov.pgSubject, sizeof g)) return fail(ERROR_INVALID_PARAMETER);
    tt::RegSet reg;
    LONG r = write_sip_reg_entry(reg, g, "PutSignedDataMsg", prov.pwszDLLFileName, prov.pwszPutFuncName);
    if (!r) r = write_sip_reg_entry(reg, g, "GetSignedDataMsg", prov.pwszDLLFileName, prov.pwszGetFuncName);
    if (!r) r = write_sip_reg_entry(reg, g, "RemoveSignedDataMsg", prov.pwszDLLFileName, prov.pwszRemoveFuncName);
    if (!r) r = write_sip_reg_entry(reg, g, "CreateIndirectData", prov.pwszDLLFileName, prov.pwszCreateFuncName);
    if (!r) r = write_sip_reg_entry(reg, g, "VerifyIndirectData", prov.pwszDLLFileName, prov.pwszVerifyFuncName);
    if (!r && prov.pwszIsFunctionName)
        r = write_sip_reg_entry(reg, g, "IsMyFileType", prov.pwszDLLFileName, prov.pwszIsFunctionName);
    constexpr size_t FMT2_END = offsetof(SIP_ADD_NEWPROVIDER_, pwszGetCapFuncName);
    if (prov.cbStruct >= FMT2_END && prov.pwszIsFunctionNameFmt2 && !r)
        r = write_sip_reg_entry(reg, g, "IsMyFileType2", prov.pwszDLLFileName, prov.pwszIsFunctionNameFmt2);
    if (prov.cbStruct >= sizeof(SIP_ADD_NEWPROVIDER_) && prov.pwszGetCapFuncName && !r)
        r = write_sip_reg_entry(reg, g, "GetCaps", prov.pwszDLLFileName, prov.pwszGetCapFuncName);

    if (r) reg.undo();   /* not half a provider */
    sip_cache_invalidate(g);
    return !r || fail((DWORD)r);
}

static WINAPI BOOL tt_CryptSIPRemoveProvider(GUID_ *pgProv)
{
    GUID_ g{};
    if (!pgProv || !tt_mem_readable(pgProv, sizeof g) || !tt_peek_copy(&g, pgProv, sizeof g)) return fail(ERROR_INVALID_PARAMETER);
    static const char *const keys[] = {
        "PutSignedDataMsg", "GetSignedDataMsg", "RemoveSignedDataMsg",
        "CreateIndirectData", "VerifyIndirectData", "IsMyFileType", "IsMyFileType2", "GetCaps"
    };
    bool all_ok = true;
    for (const char *k : keys) {
        if (!delete_sip_reg_entry(g, k)) all_ok = false;
    }
    sip_cache_invalidate(g);
    if (!all_ok) { tt_set_last_error(ERROR_FILE_NOT_FOUND_); return FALSE; }
    return TRUE;
}

static bool retrieve_subject_guid_impl(const WCHAR *fileName, HANDLE hFileIn, GUID_ *pgSubject, bool for_catalog)
{
    if (!pgSubject || !tt_mem_writable(pgSubject, sizeof *pgSubject) ||
        !tt_poke_zero(pgSubject, sizeof *pgSubject)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return false;
    }
    bool have_handle = hFileIn && hFileIn != (HANDLE)(intptr_t)-1;
    size_t fn_len = 0;
    bool have_name = fileName && tt_peek_len(fileName, &fn_len) && fn_len > 0;
    if (!have_handle && !have_name) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return false;
    }

    auto write_guid = [&](const GUID_ &g) -> bool {
        if (!tt_poke_copy(pgSubject, &g, sizeof g)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return false;
        }
        return true;
    };
    {
        tt::KeepErrno keep_errno;
        SubjectFd sf;
        bool ok = have_handle ? sf.open_handle(hFileIn) : sf.open_w(fileName);
        if (!ok) {
            tt_set_last_error(have_handle ? ERROR_INVALID_PARAMETER : ERROR_FILE_NOT_FOUND_);
            return false;
        }

        if (!for_catalog && sf.size < 4) {
            tt_set_last_error(sf.size == 0 ? 1006 /* ERROR_FILE_INVALID */ : ERROR_INVALID_PARAMETER);
            return false;
        }
        if (is_pe_fd(sf.fd, sf.size)) return write_guid(GUID_SIP_PE);

        uint8_t hdr[512];   /* sniff CAB (36 B), DER (2 B), and CFB (512 B) without mapping non-catalogs */
        size_t hlen = sf.size < sizeof(hdr) ? (size_t)sf.size : sizeof(hdr);
        if (hlen && !tt_pread_all(sf.fd, hdr, hlen, 0)) {
            tt_set_last_error(have_handle ? ERROR_INVALID_PARAMETER : ERROR_FILE_NOT_FOUND_);
            return false;
        }
        Bytes head(hdr, hlen);
        if (is_cab_file(head) || (head.size() >= 4 && !memcmp(head.data(), "MSCF", 4))) return write_guid(GUID_SIP_CAB);
        if (!for_catalog && head.size() >= 2 && head[0] == 0x30) {
            FileView full;
            if (full.map_fd(sf.fd) && is_catalog_bytes(full)) return write_guid(GUID_SIP_CAT);
        }
        if (is_cfb_file(head)) return write_guid(GUID_SIP_MSI);
    }

    /* Custom SIP providers */
    HANDLE open_h = hFileIn;
    bool opened = false;
    if (!have_handle && have_name) {
        tt::KeepErrno keep_errno;
        typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
        open_h = ((cf_t)tt_builtin_lookup("kernel32", "CreateFileW"))(fileName, 0x80000000 /* GENERIC_READ */, 1 /* FILE_SHARE_READ */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
        opened = (open_h != (HANDLE)(intptr_t)-1);
    }
    bool custom = false;
    if (open_h && open_h != (HANDLE)(intptr_t)-1)
        custom = try_custom_is_my_file_type("IsMyFileType", false, open_h, fileName, pgSubject);
    if (!custom && have_name)
        custom = try_custom_is_my_file_type("IsMyFileType2", true, open_h, fileName, pgSubject);
    if (opened) {
        tt::KeepErrno keep_errno;
        ((BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "CloseHandle"))(open_h);
    }
    if (custom) return true;

    if (for_catalog) return write_guid(GUID_SIP_FLAT);
    tt_set_last_error(TRUST_E_SUBJECT_FORM_UNKNOWN_);
    return false;
}

static WINAPI BOOL tt_CryptSIPRetrieveSubjectGuid(const WCHAR *fileName, HANDLE hFileIn, GUID_ *pgSubject)
{
    return retrieve_subject_guid_impl(fileName, hFileIn, pgSubject, false) ? TRUE : FALSE;
}

static WINAPI BOOL tt_CryptSIPRetrieveSubjectGuidForCatalogFile(const WCHAR *fileName, HANDLE hFileIn, GUID_ *pgSubject)
{
    return retrieve_subject_guid_impl(fileName, hFileIn, pgSubject, true) ? TRUE : FALSE;
}

static WINAPI BOOL tt_CryptSIPLoad(const GUID_ *pgSubject, DWORD dwFlags, SIP_DISPATCH_INFO_ *pSipDispatch)
{
    GUID_ subj{};
    DWORD saved_sz = 0;
    if (!pgSubject || !tt_mem_readable(pgSubject, sizeof subj) || !tt_peek_copy(&subj, pgSubject, sizeof subj) || dwFlags ||
        !pSipDispatch || !tt_mem_writable(pSipDispatch, sizeof *pSipDispatch) ||
        !tt_peek_copy(&saved_sz, &pSipDispatch->cbSize, sizeof saved_sz) ||
        saved_sz < sizeof *pSipDispatch)
        return fail(ERROR_INVALID_PARAMETER);

    SIP_DISPATCH_INFO_ cached{};
    bool hit = false;
    {
        tt::ScopedLock l(sip_lock);
        if (g_sip_cache) {
            for (const auto &e : *g_sip_cache) {
                if (guid_eq(e.guid, subj)) {
                    cached = e.disp;
                    hit = true;
                    break;
                }
            }
        }
    }
    if (hit) {
        cached.cbSize = saved_sz;
        if (!tt_poke_copy(pSipDispatch, &cached, sizeof cached)) return fail(ERROR_INVALID_PARAMETER);
        return TRUE;
    }

    SIP_DISPATCH_INFO_ d{};
    d.cbSize = sizeof d;
    HANDLE mod = nullptr;
    std::vector<std::pair<std::string, HANDLE>> loaded_mods;
    d.pfGet    = (BOOL (WINAPI *)(SIP_SUBJECTINFO_ *, DWORD *, DWORD, DWORD *, BYTE *))load_sip_reg_func(subj, "GetSignedDataMsg", loaded_mods, &mod);
    d.pfPut    = (BOOL (WINAPI *)(SIP_SUBJECTINFO_ *, DWORD, DWORD *, DWORD, BYTE *))load_sip_reg_func(subj, "PutSignedDataMsg", loaded_mods, &mod);
    d.pfCreate = (BOOL (WINAPI *)(SIP_SUBJECTINFO_ *, DWORD *, SIP_INDIRECT_DATA_ *))load_sip_reg_func(subj, "CreateIndirectData", loaded_mods, &mod);
    d.pfVerify = (BOOL (WINAPI *)(SIP_SUBJECTINFO_ *, SIP_INDIRECT_DATA_ *))load_sip_reg_func(subj, "VerifyIndirectData", loaded_mods, &mod);
    d.pfRemove = (BOOL (WINAPI *)(SIP_SUBJECTINFO_ *, DWORD))load_sip_reg_func(subj, "RemoveSignedDataMsg", loaded_mods, &mod);
    auto pfCaps = (BOOL (WINAPI *)(SIP_SUBJECTINFO_ *, SIP_CAP_SET_V3_ *))load_sip_reg_func(subj, "GetCaps", loaded_mods, &mod);
    auto pfSealed = (BOOL (WINAPI *)(SIP_SUBJECTINFO_ *, const BYTE *, DWORD, BYTE *, DWORD *))load_sip_reg_func(subj, "GetSealedDigest", loaded_mods, &mod);

    auto free_loaded = [&]() {
        if (auto pf = (BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "FreeLibrary")) {
            for (const auto &m : loaded_mods) pf(m.second);
        }
    };

    bool custom = d.pfGet || d.pfPut || d.pfCreate || d.pfVerify || d.pfRemove;
    if (custom) {
        d.hSIP = mod ? mod : (HANDLE)(uintptr_t)0x53495001;
    } else if (is_builtin_sip(subj)) {
        typedef HANDLE (WINAPI *getmod_t)(const WCHAR *);
        typedef void *(WINAPI *gpa_t)(HANDLE, const char *);
        auto getmod = (getmod_t)tt_builtin_lookup("kernel32", "GetModuleHandleW");
        auto gpa = (gpa_t)tt_builtin_lookup("kernel32", "GetProcAddress");
        HANDLE wt = getmod ? getmod((const WCHAR *)u"wintrust.dll") : nullptr;
        HANDLE c32 = getmod ? getmod((const WCHAR *)u"crypt32.dll") : nullptr;
        d.hSIP = wt ? wt : (HANDLE)(uintptr_t)0x53495002;
        auto p_get = (c32 && gpa) ? (decltype(d.pfGet))gpa(c32, "CryptSIPGetSignedDataMsg") : nullptr;
        auto p_put = (c32 && gpa) ? (decltype(d.pfPut))gpa(c32, "CryptSIPPutSignedDataMsg") : nullptr;
        auto p_cre = (c32 && gpa) ? (decltype(d.pfCreate))gpa(c32, "CryptSIPCreateIndirectData") : nullptr;
        auto p_ver = (c32 && gpa) ? (decltype(d.pfVerify))gpa(c32, "CryptSIPVerifyIndirectData") : nullptr;
        auto p_rem = (c32 && gpa) ? (decltype(d.pfRemove))gpa(c32, "CryptSIPRemoveSignedDataMsg") : nullptr;
        d.pfGet = p_get ? p_get : tt_CryptSIPGetSignedDataMsg;
        d.pfPut = p_put ? p_put : tt_CryptSIPPutSignedDataMsg;
        d.pfCreate = p_cre ? p_cre : tt_CryptSIPCreateIndirectData;
        d.pfVerify = p_ver ? p_ver : tt_CryptSIPVerifyIndirectData;
        d.pfRemove = p_rem ? p_rem : tt_CryptSIPRemoveSignedDataMsg;
    } else {
        free_loaded();
        return fail(TRUST_E_SUBJECT_FORM_UNKNOWN_);
    }

    {
        tt::ScopedLock l(sip_lock);
        if (!g_sip_cache) {
            g_sip_cache = new (std::nothrow) std::vector<SipCacheEntry>();
            if (!g_sip_cache) { l.unlock(); free_loaded(); return fail(ERROR_NOT_ENOUGH_MEMORY); }
        }
        bool exists = false;
        for (auto &e : *g_sip_cache) if (guid_eq(e.guid, subj)) { e.disp = d; e.pfGetCaps = pfCaps; e.pfGetSealedDigest = pfSealed; exists = true; break; }
        if (!exists) {
            if (!tt::try_vec_grow(*g_sip_cache, g_sip_cache->size() + 1)) {
                l.unlock();
                free_loaded();
                return fail(ERROR_NOT_ENOUGH_MEMORY);
            }
            g_sip_cache->push_back(SipCacheEntry{ subj, d, pfCaps, pfSealed });
        }
    }
    d.cbSize = saved_sz;
    if (!tt_poke_copy(pSipDispatch, &d, sizeof d)) return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}

static bool pe_get_cert_entry(Bytes f, DWORD index,
                              uint32_t *entry_len_out, tt::TryBuf *payload_out,
                              bool *has_table_out = nullptr, bool *oom_out = nullptr)
{
    if (has_table_out) *has_table_out = false;
    if (oom_out) *oom_out = false;
    size_t dir = 0;
    if (!pe_sec_dir_offset(f, nullptr, nullptr, &dir)) return false;
    uint32_t off = rd32_s(f, dir), len = rd32_s(f, dir + 4);
    if (!off || len < 8 || len > f.size() || (size_t)off != f.size() - len || off < dir + 8) return false;
    if (has_table_out) *has_table_out = true;
    size_t cur = off, end = (size_t)off + len;
    DWORD idx = 0;
    while (cur + 8 <= end) {
        uint32_t wl = rd32_s(f, cur);
        if (wl < 8 || wl > end - cur) return false;
        size_t adv = ((size_t)wl + 7u) & ~7u;
        if (adv > end - cur) adv = end - cur;
        if (idx == index) {
            uint16_t ctype = (uint16_t)(f[cur + 6] | ((uint16_t)f[cur + 7] << 8));
            if (ctype != 2 /* WIN_CERT_TYPE_PKCS_SIGNED_DATA */) return false;
            if (entry_len_out) *entry_len_out = (uint32_t)(((size_t)wl + 7u) & ~7u);
            if (payload_out && wl > 8 && !payload_out->append(f.data() + cur + 8, wl - 8)) {
                if (oom_out) *oom_out = true;
                return false;
            }
            return true;
        }
        cur += adv;
        idx++;
    }
    return false;
}

static bool pe_get_cert_entry_fd(int fd, uint64_t fsize, DWORD index,
                                 uint32_t *entry_len_out, tt::TryBuf *payload_out,
                                 bool *has_table_out = nullptr, bool *oom_out = nullptr)
{
    if (has_table_out) *has_table_out = false;
    if (oom_out) *oom_out = false;
    uint64_t dir = 0;
    if (!pe_sec_dir_offset_fd(fd, fsize, nullptr, nullptr, &dir)) return false;
    unsigned char dir_buf[8];
    if (!tt_pread_all(fd, dir_buf, sizeof dir_buf, dir)) return false;
    uint32_t off = tt_rd32_le(dir_buf), len = tt_rd32_le(dir_buf + 4);
    if (!off || len < 8 || (uint64_t)len > fsize || (uint64_t)off != fsize - (uint64_t)len || (uint64_t)off < dir + 8) return false;
    if (has_table_out) *has_table_out = true;
    uint64_t cur = (uint64_t)off, end = (uint64_t)off + (uint64_t)len;
    DWORD idx = 0;
    while (cur + 8 <= end) {
        unsigned char wc[8];
        if (!tt_pread_all(fd, wc, sizeof wc, cur)) return false;
        uint32_t wl = tt_rd32_le(wc);
        if (wl < 8 || (uint64_t)wl > end - cur) return false;
        uint64_t adv = ((uint64_t)wl + 7u) & ~7ull;
        if (adv > end - cur) adv = end - cur;
        if (idx == index) {
            uint16_t ctype = tt_rd16_le(wc + 6);
            if (ctype != 2 /* WIN_CERT_TYPE_PKCS_SIGNED_DATA */) return false;
            uint64_t aligned_wl = ((uint64_t)wl + 7u) & ~7ull;
            if (aligned_wl > UINT32_MAX) return false;
            if (entry_len_out) *entry_len_out = (uint32_t)aligned_wl;
            if (payload_out && wl > 8) {
                uint32_t rem = wl - 8;
                uint64_t pos = cur + 8;
                unsigned char chunk[2048];
                while (rem > 0) {
                    size_t n = rem < sizeof chunk ? rem : sizeof chunk;
                    if (!tt_pread_all(fd, chunk, n, pos)) return false;
                    if (!payload_out->append(chunk, n)) {
                        if (oom_out) *oom_out = true;
                        return false;
                    }
                    pos += n;
                    rem -= (uint32_t)n;
                }
            }
            struct stat st2{};
            tt::KeepErrno keep_errno;
            return fstat(fd, &st2) == 0 && st2.st_size >= 0 && (uint64_t)st2.st_size >= fsize;
        }
        cur += adv;
        idx++;
    }
    return false;
}

static WINAPI BOOL tt_CryptSIPGetSignedDataMsg(SIP_SUBJECTINFO_ *pSubjectInfo, DWORD *pdwEncodingType, DWORD dwIndex, DWORD *pcbSignedDataMsg, BYTE *pbSignedDataMsg)
{
    SIP_SUBJECTINFO_ sis{};
    if (!peek_subject_info(pSubjectInfo, sis) ||
        !pdwEncodingType || !tt_mem_writable(pdwEncodingType, sizeof *pdwEncodingType) ||
        !pcbSignedDataMsg || !tt_mem_writable(pcbSignedDataMsg, sizeof *pcbSignedDataMsg))
        return fail(ERROR_INVALID_PARAMETER);

    /* Custom SIP provider delegation (avoid recursing into our own builtin) */
    GUID_ subj{};
    if (sis.pgSubjectType && tt_peek_copy(&subj, sis.pgSubjectType, sizeof subj) && !is_builtin_sip(subj)) {
        SipDepthGuard guard((const void *)tt_CryptSIPGetSignedDataMsg, subj);
        if (!guard.ok) return fail(TRUST_E_SUBJECT_FORM_UNKNOWN_);
        SIP_DISPATCH_INFO_ d{}; d.cbSize = sizeof d;
        if (tt_CryptSIPLoad(&subj, 0, &d) && d.pfGet && tt_code_callable((const void *)d.pfGet) &&
            tt_builtin_thunk_target((const void *)d.pfGet) != (const void *)tt_CryptSIPGetSignedDataMsg) {
            tt::AppCall app;
            return d.pfGet(pSubjectInfo, pdwEncodingType, dwIndex, pcbSignedDataMsg, pbSignedDataMsg);
        }
        return fail(TRUST_E_SUBJECT_FORM_UNKNOWN_);
    }

    tt::KeepErrno keep_errno;
    std::vector<unsigned char> sig;
    tt::TryBuf blob_sig;
    bool has_sig = false;
    bool is_pe = false;
    uint32_t pe_entry_len = 0;
    SubjectFd sf;
    FileView f;
    bool is_fd = false;
    bool has_file = open_subject_source(&sis, sf, f, &is_fd);
    if (has_file) {
        if (is_fd) {
            if (is_pe_fd(sf.fd, sf.size)) {
                is_pe = true;
                bool has_table = false, oom = false;
                has_sig = pe_get_cert_entry_fd(sf.fd, sf.size, dwIndex, &pe_entry_len, &blob_sig, &has_table, &oom);
                if (oom) return fail(ERROR_NOT_ENOUGH_MEMORY);
                if (!has_sig) return fail(has_table && dwIndex > 0 ? E_NO_MATCH : TRUST_E_NOSIGNATURE_);
            } else if (dwIndex != 0) {
                return fail(E_NO_MATCH);
            } else if (!f.map_fd(sf.fd)) {
                has_file = false;
            } else if (is_catalog_bytes(f)) {
                if (!blob_sig.append(f.data(), f.size())) return fail(ERROR_NOT_ENOUGH_MEMORY);
                has_sig = true;
            } else {
                has_sig = file_signature(f, &sig);
            }
        } else if (is_pe_file(f)) {
            is_pe = true;
            bool has_table = false, oom = false;
            has_sig = pe_get_cert_entry(f, dwIndex, &pe_entry_len, &blob_sig, &has_table, &oom);
            if (oom) return fail(ERROR_NOT_ENOUGH_MEMORY);
            if (!has_sig) return fail(has_table && dwIndex > 0 ? E_NO_MATCH : TRUST_E_NOSIGNATURE_);
        } else if (dwIndex != 0) {
            return fail(E_NO_MATCH);
        } else if (is_catalog_bytes(f)) {
            if (!blob_sig.append(f.data(), f.size())) return fail(ERROR_NOT_ENOUGH_MEMORY);
            has_sig = true;
        } else {
            has_sig = file_signature(f, &sig);
        }
    } else if (dwIndex != 0) {
        return fail(E_NO_MATCH);
    }
    const BYTE *borrowed_sig = nullptr;
    size_t borrowed_sz = 0;
    if (!has_sig && sis.dwUnionChoice == 3 /* MSSIP_ADDINFO_BLOB */ && sis.psBlob) {
        MS_ADDINFO_BLOB_ blob{};
        if (tt_peek_copy(&blob, sis.psBlob, sizeof blob) &&
            blob.cbStruct >= sizeof blob &&
            blob.pbMemSignedMsg && blob.cbMemSignedMsg &&
            tt_mem_readable(blob.pbMemSignedMsg, blob.cbMemSignedMsg)) {
            borrowed_sig = blob.pbMemSignedMsg;
            borrowed_sz = blob.cbMemSignedMsg;
            has_sig = true;
        }
    }
    const BYTE *sig_ptr = borrowed_sig ? borrowed_sig : (blob_sig.size() ? (const BYTE *)blob_sig.data() : sig.data());
    size_t sig_sz = borrowed_sig ? borrowed_sz : (blob_sig.size() ? blob_sig.size() : sig.size());
    if (!has_file && !has_sig) return fail(ERROR_FILE_NOT_FOUND_);
    if (!has_sig || !sig_sz) return fail(TRUST_E_NOSIGNATURE_);

    if (sig_sz > UINT32_MAX) return fail(ERROR_INVALID_DATA);
    DWORD need = (DWORD)sig_sz;
    DWORD report_sz = is_pe ? pe_entry_len : need;
    if (!pbSignedDataMsg) {
        /* Windows ImageGetCertificateData size query returns the aligned WIN_CERTIFICATE size and leaves *pdwEncodingType untouched. */
        if (!tt_poke(pcbSignedDataMsg, report_sz)) return fail(ERROR_INVALID_PARAMETER);
        return TRUE;
    }
    DWORD caller_cb = 0;
    if (!tt_peek_u32(pcbSignedDataMsg, &caller_cb)) return fail(ERROR_INVALID_PARAMETER);
    if (caller_cb < need) {
        if (!tt_poke(pcbSignedDataMsg, report_sz)) return fail(ERROR_INVALID_PARAMETER);
        return fail(ERROR_INSUFFICIENT_BUFFER_);
    }
    if (!tt_mem_writable(pbSignedDataMsg, need) ||
        !tt_mem_writable(pdwEncodingType, sizeof *pdwEncodingType) ||
        !tt_mem_writable(pcbSignedDataMsg, sizeof *pcbSignedDataMsg))
        return fail(ERROR_INVALID_PARAMETER);
    if (borrowed_sig) {
        tt::TryBuf snap;
        BYTE chunk[4096];
        for (size_t off = 0; off < need;) {
            size_t take = std::min<size_t>(sizeof chunk, need - off);
            if (!tt_peek_copy(chunk, borrowed_sig + off, take)) return fail(ERROR_INVALID_PARAMETER);
            if (!snap.append(chunk, take)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            off += take;
        }
        if (!tt_poke_copy(pbSignedDataMsg, snap.data(), need)) return fail(ERROR_INVALID_PARAMETER);
    } else if (!tt_poke_copy(pbSignedDataMsg, sig_ptr, need)) {
        return fail(ERROR_INVALID_PARAMETER);
    }
    if (!tt_poke(pdwEncodingType, (DWORD)0x10001u /* X509_ASN_ENCODING | PKCS_7_ASN_ENCODING */) ||
        !tt_poke(pcbSignedDataMsg, need))
        return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}

static WINAPI BOOL tt_CryptSIPPutSignedDataMsg(SIP_SUBJECTINFO_ *pSubjectInfo, DWORD dwEncodingType, DWORD *pdwIndex, DWORD cbSignedDataMsg, BYTE *pbSignedDataMsg)
{
    (void)dwEncodingType;
    SIP_SUBJECTINFO_ sis{};
    if (!peek_subject_info(pSubjectInfo, sis) ||
        !pdwIndex || !tt_mem_writable(pdwIndex, sizeof *pdwIndex) ||
        !cbSignedDataMsg ||
        !pbSignedDataMsg || !tt_mem_readable(pbSignedDataMsg, cbSignedDataMsg))
        return fail(ERROR_INVALID_PARAMETER);

    GUID_ subj{};
    bool has_subj = sis.pgSubjectType && tt_peek_copy(&subj, sis.pgSubjectType, sizeof subj);
    if (has_subj && !is_builtin_sip(subj)) {
        SipDepthGuard guard((const void *)tt_CryptSIPPutSignedDataMsg, subj);
        if (!guard.ok) return fail(TRUST_E_SUBJECT_FORM_UNKNOWN_);
        SIP_DISPATCH_INFO_ d{}; d.cbSize = sizeof d;
        if (tt_CryptSIPLoad(&subj, 0, &d) && d.pfPut && tt_code_callable((const void *)d.pfPut) &&
            tt_builtin_thunk_target((const void *)d.pfPut) != (const void *)tt_CryptSIPPutSignedDataMsg) {
            tt::AppCall app;
            return d.pfPut(pSubjectInfo, dwEncodingType, pdwIndex, cbSignedDataMsg, pbSignedDataMsg);
        }
        return fail(TRUST_E_SUBJECT_FORM_UNKNOWN_);
    }

    tt::KeepErrno keep_errno;
    bool opened = false;
    HANDLE target_h = open_subject_rw(&sis, &opened);
    if (!target_h) return FALSE;
    SubjectFd sf;
    if (!sf.open_handle(target_h)) {
        DWORD err = tt_get_last_error();
        close_subject(target_h, opened);
        return fail(err ? err : ERROR_FILE_NOT_FOUND_);
    }

    if (is_pe_fd(sf.fd, sf.size)) {
        uint64_t dir = 0;
        if (!pe_sec_dir_offset_fd(sf.fd, sf.size, nullptr, nullptr, &dir)) {
            sf.reset();
            close_subject(target_h, opened);
            return fail(ERROR_INVALID_DATA);
        }
        unsigned char dir_buf[8];
        if (!tt_pread_all(sf.fd, dir_buf, sizeof dir_buf, dir)) {
            sf.reset();
            close_subject(target_h, opened);
            return fail(ERROR_INVALID_DATA);
        }
        uint32_t old_off = tt_rd32_le(dir_buf), old_len = tt_rd32_le(dir_buf + 4);
        uint32_t cert_table_off = 0;
        DWORD new_index = 0;
        bool append_existing = (old_off && old_len >= 8 && (uint64_t)old_len <= sf.size &&
                                (uint64_t)old_off == sf.size - (uint64_t)old_len && (uint64_t)old_off >= dir + 8);
        if (append_existing) {
            uint64_t cur = (uint64_t)old_off, end = (uint64_t)old_off + (uint64_t)old_len;
            while (cur + 8 <= end) {
                unsigned char wc[8];
                if (!tt_pread_all(sf.fd, wc, sizeof wc, cur)) { append_existing = false; break; }
                uint32_t wl = tt_rd32_le(wc);
                if (wl < 8 || (uint64_t)wl > end - cur) { append_existing = false; break; }
                uint64_t adv = ((uint64_t)wl + 7u) & ~7ull;
                if (adv > end - cur) adv = end - cur;
                cur += adv;
                new_index++;
            }
            if (cur != end) append_existing = false;
            if (append_existing) cert_table_off = old_off;
        }
        if (!append_existing) new_index = 0;
        /* the new WIN_CERTIFICATE starts 8-byte aligned in the table (a new table: in the file) */
        uint64_t old_size = sf.size;
        sf.reset();
        size_t pad = (size_t)((8 - ((old_size - cert_table_off) & 7)) & 7);
        uint64_t entry_len64 = ((uint64_t)8 + cbSignedDataMsg + 7) & ~7ull;
        uint64_t cert_off = old_size + pad;
        if (entry_len64 > UINT32_MAX || cert_off > (uint64_t)UINT32_MAX - entry_len64) {
            close_subject(target_h, opened);
            return fail(ERROR_INVALID_DATA);
        }
        uint32_t entry_len = (uint32_t)entry_len64;
        uint32_t table_off = append_existing ? cert_table_off : (uint32_t)cert_off;
        uint32_t dir_entry[2] = { table_off, (uint32_t)(cert_off + entry_len - table_off) };
        /* WIN_CERTIFICATE: dwLength (8-byte aligned), WIN_CERT_REVISION_2_0, WIN_CERT_TYPE_PKCS_SIGNED_DATA */
        uint32_t hdr[2] = { entry_len, 0x0200u | 2u << 16 };
        unsigned char head[16] = {};   /* the padding, then the header */
        memcpy(head + pad, hdr, sizeof hdr);
        static const unsigned char zeros[8] = {};
        /* only the new bytes, appended first; the security directory entry changes last, so a failed write
         * (a full disk) never leaves the directory pointing past the end of the file */
        bool ok = write_at(target_h, old_size, head, pad + 8) &&
                  write_at(target_h, cert_off + 8, pbSignedDataMsg, cbSignedDataMsg, true) &&
                  write_at(target_h, cert_off + 8 + cbSignedDataMsg, zeros, entry_len - 8 - cbSignedDataMsg) &&
                  write_at(target_h, dir, dir_entry, sizeof dir_entry);
        if (!ok) {
            DWORD err = tt_get_last_error();
            truncate_at(target_h, old_size);   /* the file as it was */
            close_subject(target_h, opened);
            return fail(!opened && err == ERROR_ACCESS_DENIED ? ERROR_INVALID_PARAMETER : (err ? err : ERROR_ACCESS_DENIED));
        }
        close_subject(target_h, opened);
        if (!tt_poke(pdwIndex, new_index)) return fail(ERROR_INVALID_PARAMETER);
        return TRUE;
    }

    FileView f;
    bool is_cat = (has_subj && guid_eq(subj, GUID_SIP_CAT)) ||
                  (f.map_fd(sf.fd) && is_catalog_bytes(f));
    sf.reset();
    if (is_cat) {
        /* a catalog is the signed message itself */
        if (!write_at(target_h, 0, pbSignedDataMsg, cbSignedDataMsg, true) || !truncate_at(target_h, cbSignedDataMsg)) {
            DWORD err = tt_get_last_error();
            close_subject(target_h, opened);
            return fail(err ? err : ERROR_ACCESS_DENIED);
        }
        close_subject(target_h, opened);
        if (!tt_poke(pdwIndex, (DWORD)0)) return fail(ERROR_INVALID_PARAMETER);
        return TRUE;
    }

    close_subject(target_h, opened);
    return fail(TRUST_E_SUBJECT_FORM_UNKNOWN_);
}

static WINAPI BOOL tt_CryptSIPRemoveSignedDataMsg(SIP_SUBJECTINFO_ *pSubjectInfo, DWORD dwIndex)
{
    SIP_SUBJECTINFO_ sis{};
    if (!peek_subject_info(pSubjectInfo, sis))
        return fail(ERROR_INVALID_PARAMETER);

    GUID_ subj{};
    if (sis.pgSubjectType && tt_peek_copy(&subj, sis.pgSubjectType, sizeof subj) && !is_builtin_sip(subj)) {
        SipDepthGuard guard((const void *)tt_CryptSIPRemoveSignedDataMsg, subj);
        if (!guard.ok) return fail(TRUST_E_SUBJECT_FORM_UNKNOWN_);
        SIP_DISPATCH_INFO_ d{}; d.cbSize = sizeof d;
        if (tt_CryptSIPLoad(&subj, 0, &d) && d.pfRemove && tt_code_callable((const void *)d.pfRemove) &&
            tt_builtin_thunk_target((const void *)d.pfRemove) != (const void *)tt_CryptSIPRemoveSignedDataMsg) {
            tt::AppCall app;
            return d.pfRemove(pSubjectInfo, dwIndex);
        }
        return fail(TRUST_E_SUBJECT_FORM_UNKNOWN_);
    }

    tt::KeepErrno keep_errno;
    /* in place, as ImageRemoveCertificate, on the file it reads: the entries after it move down, the file ends
     * with the table, the security directory entry changes last (no copy of the file) */
    bool opened = false;
    HANDLE h = open_subject_rw(&sis, &opened);
    if (!h) return fail(tt_get_last_error() == ERROR_ACCESS_DENIED ? ERROR_ACCESS_DENIED : ERROR_FILE_NOT_FOUND_);
    SubjectFd sf;
    DWORD err = 0;
    uint64_t dir = 0;
    uint32_t off = 0, len = 0;
    if (!sf.open_handle(h)) err = ERROR_FILE_NOT_FOUND_;
    else if (!is_pe_fd(sf.fd, sf.size)) err = TRUST_E_SUBJECT_FORM_UNKNOWN_;
    else if (!pe_sec_dir_offset_fd(sf.fd, sf.size, nullptr, nullptr, &dir)) err = TRUST_E_NOSIGNATURE_;
    else {
        unsigned char dir_buf[8];
        if (!tt_pread_all(sf.fd, dir_buf, sizeof dir_buf, dir)) {
            err = TRUST_E_NOSIGNATURE_;
        } else {
            off = tt_rd32_le(dir_buf);
            len = tt_rd32_le(dir_buf + 4);
            if (!off || len < 8 || (uint64_t)len > sf.size || (uint64_t)off != sf.size - (uint64_t)len || (uint64_t)off < dir + 8)
                err = TRUST_E_NOSIGNATURE_;
        }
    }
    uint64_t end = (uint64_t)off + (uint64_t)len, rm = 0, rm_len = 0;
    DWORD idx = 0;
    for (uint64_t cur = off; !err && cur + 8 <= end; idx++) {
        unsigned char wc[8];
        if (!tt_pread_all(sf.fd, wc, sizeof wc, cur)) { err = TRUST_E_NOSIGNATURE_; break; }
        uint32_t wl = tt_rd32_le(wc);
        if (wl < 8 || (uint64_t)wl > end - cur) { err = TRUST_E_NOSIGNATURE_; break; }
        uint64_t adv = ((uint64_t)wl + 7u) & ~7ull;
        if (adv > end - cur) adv = end - cur;
        if (idx == dwIndex) { rm = cur; rm_len = adv; }
        cur += adv;
    }
    if (!err && !rm_len) err = E_NO_MATCH;
    unsigned char buf[2048];   /* moves down through a copy: the source is the file being written */
    for (uint64_t src = rm + rm_len, dst = rm; !err && src < end; src += sizeof buf, dst += sizeof buf) {
        size_t n = (size_t)std::min<uint64_t>(end - src, sizeof buf);
        if (!tt_pread_all(sf.fd, buf, n, src) || !write_at(h, dst, buf, n)) err = ERROR_ACCESS_DENIED;
    }
    sf.reset();
    uint32_t new_len = (uint32_t)(len - rm_len), dir_entry[2] = { new_len ? off : 0, new_len };
    if (!err && (!truncate_at(h, (uint64_t)off + new_len) || !write_at(h, dir, dir_entry, sizeof dir_entry))) err = ERROR_ACCESS_DENIED;
    close_subject(h, opened);
    return err ? fail(err) : TRUE;
}

static WINAPI BOOL tt_CryptSIPCreateIndirectData(SIP_SUBJECTINFO_ *pSubjectInfo, DWORD *pcbIndirectData, SIP_INDIRECT_DATA_ *pIndirectData)
{
    SIP_SUBJECTINFO_ sis{};
    if (!peek_subject_info(pSubjectInfo, sis) ||
        !pcbIndirectData || !tt_mem_writable(pcbIndirectData, sizeof *pcbIndirectData))
        return fail(ERROR_INVALID_PARAMETER);

    GUID_ subj{};
    if (sis.pgSubjectType && tt_peek_copy(&subj, sis.pgSubjectType, sizeof subj) && !is_builtin_sip(subj)) {
        SipDepthGuard guard((const void *)tt_CryptSIPCreateIndirectData, subj);
        if (!guard.ok) return fail(TRUST_E_SUBJECT_FORM_UNKNOWN_);
        SIP_DISPATCH_INFO_ d{}; d.cbSize = sizeof d;
        if (tt_CryptSIPLoad(&subj, 0, &d) && d.pfCreate && tt_code_callable((const void *)d.pfCreate) &&
            tt_builtin_thunk_target((const void *)d.pfCreate) != (const void *)tt_CryptSIPCreateIndirectData) {
            tt::AppCall app;
            return d.pfCreate(pSubjectInfo, pcbIndirectData, pIndirectData);
        }
        return fail(TRUST_E_SUBJECT_FORM_UNKNOWN_);
    }

    std::string alg_oid_buf = "1.3.14.3.2.26"; /* szOID_OIWSEC_sha1 */
    if (sis.DigestAlgorithm.pszObjId) {
        size_t oid_len = 0;
        if (!tt_safe_cstrnlen(sis.DigestAlgorithm.pszObjId, 256, &oid_len))
            return fail(ERROR_INVALID_PARAMETER);
        if (oid_len > 0) {
            char oid_tmp[256];
            if (!tt_peek_copy(oid_tmp, sis.DigestAlgorithm.pszObjId, oid_len))
                return fail(ERROR_INVALID_PARAMETER);
            alg_oid_buf.assign(oid_tmp, oid_len);
        }
    }
    const char *alg_oid = alg_oid_buf.c_str();
    const EVP_MD *md = md_of_oid(alg_oid);
    if (!md) return fail(NTE_BAD_ALGID_);

    tt::KeepErrno keep_errno;
    SubjectFd sf;
    FileView f;
    bool is_fd = false;
    if (!open_subject_source(&sis, sf, f, &is_fd)) return fail(ERROR_FILE_NOT_FOUND_);

    std::vector<unsigned char> digest;
    const char *data_oid = nullptr;
    bool ok = is_fd
        ? compute_subject_digest_fd(&sis, sf.fd, sf.size, md, digest, &data_oid)
        : compute_subject_digest(&sis, f, md, digest, &data_oid);
    if (!ok) return fail(TRUST_E_SUBJECT_FORM_UNKNOWN_);

    static const BYTE der_null[2] = { 0x05, 0x00 };
    auto build = [&](packer &pk) -> size_t {
        SIP_INDIRECT_DATA_ *out = pk.alloc<SIP_INDIRECT_DATA_>();
        char *d_oid = pk.str(data_oid);
        char *a_oid = pk.str(alg_oid);
        BYTE *a_par = pk.bytes(der_null, sizeof der_null);
        BYTE *dig   = pk.bytes(digest.data(), digest.size());
        if (out) {
            out->Data.pszObjId = d_oid;
            out->Data.Value.cbData = 0;
            out->Data.Value.pbData = nullptr;
            out->DigestAlgorithm.pszObjId = a_oid;
            out->DigestAlgorithm.Parameters.cbData = sizeof der_null;
            out->DigestAlgorithm.Parameters.pbData = a_par;
            out->Digest.cbData = (DWORD)digest.size();
            out->Digest.pbData = dig;
        }
        return pk.pos;
    };

    packer sz{ nullptr, 0 };
    size_t need_sz = build(sz);
    if (sz.overflow || need_sz > 0xFFFFFFFFu) return fail(ERROR_NOT_ENOUGH_MEMORY);
    DWORD need = (DWORD)need_sz;
    if (!pIndirectData) {
        if (!tt_poke(pcbIndirectData, need)) return fail(ERROR_INVALID_PARAMETER);
        return TRUE;
    }
    DWORD caller_cb = 0;
    if (!tt_peek_u32(pcbIndirectData, &caller_cb)) return fail(ERROR_INVALID_PARAMETER);
    if (caller_cb < need) {
        if (!tt_poke(pcbIndirectData, need)) return fail(ERROR_INVALID_PARAMETER);
        return fail(ERROR_INSUFFICIENT_BUFFER_);
    }
    if (!tt_mem_writable(pIndirectData, need) || !tt_mem_writable(pcbIndirectData, sizeof need))
        return fail(ERROR_INVALID_PARAMETER);
    tt::TryBuf staged;
    if (!staged.resize(need)) return fail(ERROR_NOT_ENOUGH_MEMORY);
    packer pk{ staged.bytes(), need };
    build(pk);
    if (pk.overflow) return fail(ERROR_NOT_ENOUGH_MEMORY);
    /* Relocate embedded host pointers in staged SIP_INDIRECT_DATA_ to guest pIndirectData base. */
    auto *ind = reinterpret_cast<SIP_INDIRECT_DATA_ *>(staged.bytes());
    auto reloc = [&](void *p) -> void * {
        return p ? (BYTE *)pIndirectData + ((BYTE *)p - staged.bytes()) : nullptr;
    };
    ind->Data.pszObjId = (char *)reloc(ind->Data.pszObjId);
    ind->DigestAlgorithm.pszObjId = (char *)reloc(ind->DigestAlgorithm.pszObjId);
    ind->DigestAlgorithm.Parameters.pbData = (BYTE *)reloc(ind->DigestAlgorithm.Parameters.pbData);
    ind->Digest.pbData = (BYTE *)reloc(ind->Digest.pbData);
    if (!tt_poke_copy(pIndirectData, staged.data(), need) || !tt_poke(pcbIndirectData, need))
        return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}

static WINAPI BOOL tt_CryptSIPVerifyIndirectData(SIP_SUBJECTINFO_ *pSubjectInfo, SIP_INDIRECT_DATA_ *pIndirectData)
{
    SIP_SUBJECTINFO_ sis{};
    SIP_INDIRECT_DATA_ ids{};
    size_t oid_len = 0;
    if (!peek_subject_info(pSubjectInfo, sis) ||
        !pIndirectData || !tt_peek_copy(&ids, pIndirectData, sizeof ids) ||
        !ids.DigestAlgorithm.pszObjId ||
        !tt_safe_cstrnlen(ids.DigestAlgorithm.pszObjId, 256, &oid_len) || oid_len == 0 ||
        !ids.Digest.pbData || !ids.Digest.cbData ||
        !tt_mem_readable(ids.Digest.pbData, std::min<DWORD>(ids.Digest.cbData, 256)))
        return fail(ERROR_INVALID_PARAMETER);

    GUID_ subj{};
    if (sis.pgSubjectType && tt_peek_copy(&subj, sis.pgSubjectType, sizeof subj) && !is_builtin_sip(subj)) {
        SipDepthGuard guard((const void *)tt_CryptSIPVerifyIndirectData, subj);
        if (!guard.ok) return fail(TRUST_E_SUBJECT_FORM_UNKNOWN_);
        SIP_DISPATCH_INFO_ d{}; d.cbSize = sizeof d;
        if (tt_CryptSIPLoad(&subj, 0, &d) && d.pfVerify && tt_code_callable((const void *)d.pfVerify) &&
            tt_builtin_thunk_target((const void *)d.pfVerify) != (const void *)tt_CryptSIPVerifyIndirectData) {
            tt::AppCall app;
            return d.pfVerify(pSubjectInfo, pIndirectData);
        }
        return fail(TRUST_E_SUBJECT_FORM_UNKNOWN_);
    }

    char oid_tmp[256];
    if (!tt_peek_copy(oid_tmp, ids.DigestAlgorithm.pszObjId, oid_len)) return fail(ERROR_INVALID_PARAMETER);
    std::string alg_oid(oid_tmp, oid_len);
    const EVP_MD *md = md_of_oid(alg_oid.c_str());
    if (!md) return fail(NTE_BAD_ALGID_);

    tt::KeepErrno keep_errno;
    SubjectFd sf;
    FileView f;
    bool is_fd = false;
    if (!open_subject_source(&sis, sf, f, &is_fd)) return fail(ERROR_FILE_NOT_FOUND_);

    std::vector<unsigned char> digest;
    bool ok = is_fd
        ? compute_subject_digest_fd(&sis, sf.fd, sf.size, md, digest, nullptr)
        : compute_subject_digest(&sis, f, md, digest, nullptr);
    if (!ok) return fail(TRUST_E_SUBJECT_FORM_UNKNOWN_);

    if (digest.size() != ids.Digest.cbData || digest.size() > EVP_MAX_MD_SIZE)
        return fail(TRUST_E_BAD_DIGEST_);
    BYTE expected[EVP_MAX_MD_SIZE];
    if (!tt_peek_copy(expected, ids.Digest.pbData, digest.size()))
        return fail(ERROR_INVALID_PARAMETER);
    if (memcmp(digest.data(), expected, digest.size()) != 0)
        return fail(TRUST_E_BAD_DIGEST_);
    return TRUE;
}

static WINAPI BOOL tt_CryptSIPGetCaps(SIP_SUBJECTINFO_ *pSubjInfo, SIP_CAP_SET_V3_ *pCaps)
{
    SIP_SUBJECTINFO_ sis{};
    DWORD caps_cb = 0;
    if (!peek_subject_info(pSubjInfo, sis) ||
        !pCaps || !tt_mem_writable(pCaps, sizeof *pCaps) ||
        !tt_peek_u32(pCaps, &caps_cb) || caps_cb < sizeof *pCaps)
        return fail(ERROR_INVALID_PARAMETER);

    GUID_ subj{};
    if (sis.pgSubjectType && tt_peek_copy(&subj, sis.pgSubjectType, sizeof subj)) {
        typedef BOOL (WINAPI *caps_t)(SIP_SUBJECTINFO_ *, SIP_CAP_SET_V3_ *);
        caps_t custom_caps = nullptr;
        HANDLE temp_mod = nullptr;
        bool in_cache = false;
        {
            tt::ScopedLock l(sip_lock);
            if (g_sip_cache) {
                for (const auto &e : *g_sip_cache) {
                    if (guid_eq(e.guid, subj)) { custom_caps = e.pfGetCaps; in_cache = true; break; }
                }
            }
        }
        if (!in_cache) {
            SIP_DISPATCH_INFO_ d{}; d.cbSize = sizeof d;
            if (tt_CryptSIPLoad(&subj, 0, &d)) {
                tt::ScopedLock l(sip_lock);
                if (g_sip_cache) {
                    for (const auto &e : *g_sip_cache) {
                        if (guid_eq(e.guid, subj)) { custom_caps = e.pfGetCaps; break; }
                    }
                }
            } else {
                std::vector<std::pair<std::string, HANDLE>> mods;
                custom_caps = (caps_t)load_sip_reg_func(subj, "GetCaps", mods);
                if (!mods.empty()) temp_mod = mods[0].second;
            }
        }
        auto free_temp = [](void *h) {
            if (auto pf = (BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "FreeLibrary")) pf((HANDLE)h);
        };
        /* FreeLibrary runs guest DllMain(DLL_PROCESS_DETACH), so at_end must stay false. */
        tt::UnwindUndo mod_undo(temp_mod, free_temp);
        if (!temp_mod) mod_undo.end();
        if (custom_caps && tt_code_callable((const void *)custom_caps) &&
            tt_builtin_thunk_target((const void *)custom_caps) != (const void *)tt_CryptSIPGetCaps) {
            SipDepthGuard guard((const void *)tt_CryptSIPGetCaps, subj);
            if (!guard.ok) {
                if (temp_mod) { mod_undo.end(); free_temp(temp_mod); }
                return fail(TRUST_E_SUBJECT_FORM_UNKNOWN_);
            }
            BOOL r;
            { tt::AppCall app; r = custom_caps(pSubjInfo, pCaps); }
            if (temp_mod) {
                DWORD err = tt_get_last_error();
                mod_undo.end();
                free_temp(temp_mod);
                tt_set_last_error(err);
            }
            return r;
        }
        if (temp_mod) { mod_undo.end(); free_temp(temp_mod); }
    }

    SIP_CAP_SET_V3_ out = { caps_cb, 2, TRUE, 0 };
    if (!tt_mem_writable(pCaps, sizeof *pCaps) || !tt_poke_copy(pCaps, &out, sizeof out))
        return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}

static WINAPI BOOL tt_CryptSIPGetInfo(void *pInfo)
{
    DWORD cb = 0;
    if (!pInfo || !tt_peek_u32(pInfo, &cb)) {
        ULONG_PTR info[2] = { 0u, (ULONG_PTR)pInfo };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return fail(ERROR_INVALID_PARAMETER);
    }
    if (cb < sizeof(DWORD)) return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}

static WINAPI BOOL tt_CryptSIPGetRegWorkingFlags(DWORD *pdwState)
{
    if (!pdwState || !tt_poke(pdwState, (DWORD)0)) {
        ULONG_PTR info[2] = { 1u, (ULONG_PTR)pdwState };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}

static WINAPI BOOL tt_CryptSIPGetSealedDigest(void *pSubjectInfo, const BYTE *pSig, DWORD dwSig,
                                              BYTE *pbDigest, DWORD *pcbDigest)
{
    SIP_SUBJECTINFO_ sis{};
    if (!peek_subject_info(pSubjectInfo, sis) ||
        !pcbDigest || !tt_mem_writable(pcbDigest, sizeof(DWORD)))
        return fail(ERROR_INVALID_PARAMETER);
    if (dwSig > 0 && (!pSig || !tt_mem_readable(pSig, dwSig))) return fail(ERROR_INVALID_PARAMETER);
    DWORD avail = 0;
    if (!tt_peek_copy(&avail, pcbDigest, sizeof avail)) return fail(ERROR_INVALID_PARAMETER);
    if (pbDigest && avail > 0 && !tt_mem_writable(pbDigest, avail)) return fail(ERROR_INVALID_PARAMETER);

    /* Dispatch to custom registered SIP's pfnGetSealedDigest if present */
    GUID_ subj{};
    if (!sis.pgSubjectType || !tt_peek_copy(&subj, sis.pgSubjectType, sizeof subj))
        return fail(ERROR_INVALID_PARAMETER);
    if (!is_builtin_sip(subj)) {
        typedef BOOL (WINAPI *sealed_t)(SIP_SUBJECTINFO_ *, const BYTE *, DWORD, BYTE *, DWORD *);
        sealed_t custom_sealed = nullptr;
        HANDLE temp_mod = nullptr;
        bool in_cache = false;
        bool loaded_sip = false;
        {
            tt::ScopedLock l(sip_lock);
            if (g_sip_cache) {
                for (const auto &e : *g_sip_cache) {
                    if (guid_eq(e.guid, subj)) { custom_sealed = e.pfGetSealedDigest; in_cache = true; loaded_sip = true; break; }
                }
            }
        }
        if (!in_cache) {
            SIP_DISPATCH_INFO_ d{}; d.cbSize = sizeof d;
            if (tt_CryptSIPLoad(&subj, 0, &d)) {
                loaded_sip = true;
                tt::ScopedLock l(sip_lock);
                if (g_sip_cache) {
                    for (const auto &e : *g_sip_cache) {
                        if (guid_eq(e.guid, subj)) { custom_sealed = e.pfGetSealedDigest; break; }
                    }
                }
            } else {
                std::vector<std::pair<std::string, HANDLE>> mods;
                custom_sealed = (sealed_t)load_sip_reg_func(subj, "GetSealedDigest", mods);
                if (!mods.empty()) temp_mod = mods[0].second;
            }
        }
        auto free_temp = [](void *h) {
            if (auto pf = (BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "FreeLibrary")) pf((HANDLE)h);
        };
        tt::UnwindUndo mod_undo(temp_mod, free_temp);
        if (!temp_mod) mod_undo.end();
        if (custom_sealed && tt_code_callable((const void *)custom_sealed) &&
            tt_builtin_thunk_target((const void *)custom_sealed) != (const void *)tt_CryptSIPGetSealedDigest) {
            SipDepthGuard guard((const void *)tt_CryptSIPGetSealedDigest, subj);
            if (!guard.ok) {
                if (temp_mod) { mod_undo.end(); free_temp(temp_mod); }
                return fail(TRUST_E_SUBJECT_FORM_UNKNOWN_);
            }
            BOOL r;
            { tt::AppCall app; r = custom_sealed((SIP_SUBJECTINFO_ *)pSubjectInfo, pSig, dwSig, pbDigest, pcbDigest); }
            if (temp_mod) {
                DWORD err = tt_get_last_error();
                mod_undo.end();
                free_temp(temp_mod);
                tt_set_last_error(err);
            }
            return r;
        }
        if (temp_mod) { mod_undo.end(); free_temp(temp_mod); }
        if (loaded_sip) return fail(ERROR_NOINTERFACE_);
        DWORD zero = 0;
        if (!tt_poke_copy(pcbDigest, &zero, sizeof zero)) return fail(ERROR_INVALID_PARAMETER);
        return fail(TRUST_E_SUBJECT_FORM_UNKNOWN_);
    }
    /* Win11 26100: Flat/CAT/CAB/MSI built-in SIPs do not implement sealing -> ERROR_NOINTERFACE (632), *pcbDigest untouched. */
    if (!guid_eq(subj, GUID_SIP_PE))
        return fail(ERROR_NOINTERFACE_);

    /* Built-in SIPs (PE, CAB, MSI, CAT, FLAT): compute Authenticode subject digest (+ sealing signature if supplied) */
    std::string alg_oid_buf = "2.16.840.1.101.3.4.2.1"; /* SHA-256 default for sealing */
    if (sis.DigestAlgorithm.pszObjId) {
        size_t oid_len = 0;
        if (!tt_safe_cstrnlen(sis.DigestAlgorithm.pszObjId, 256, &oid_len))
            return fail(ERROR_INVALID_PARAMETER);
        if (oid_len > 0) {
            char oid_tmp[256];
            if (!tt_peek_copy(oid_tmp, sis.DigestAlgorithm.pszObjId, oid_len))
                return fail(ERROR_INVALID_PARAMETER);
            alg_oid_buf.assign(oid_tmp, oid_len);
        }
    }
    const EVP_MD *md = md_of_oid(alg_oid_buf.c_str());
    if (!md) return fail(NTE_BAD_ALGID_);

    tt::KeepErrno keep_errno;
    SubjectFd sf;
    FileView f;
    bool is_fd = false;
    if (!open_subject_source(&sis, sf, f, &is_fd)) return fail(ERROR_FILE_NOT_FOUND_);

    std::vector<unsigned char> subj_digest;
    bool ok = is_fd
        ? compute_subject_digest_fd(&sis, sf.fd, sf.size, md, subj_digest, nullptr)
        : compute_subject_digest(&sis, f, md, subj_digest, nullptr);
    if (!ok) return fail(TRUST_E_SUBJECT_FORM_UNKNOWN_);

    unsigned char final_dig[EVP_MAX_MD_SIZE];
    unsigned int final_len = 0;
    if (dwSig > 0) {
        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        if (!ctx) return fail(ERROR_NOT_ENOUGH_MEMORY);
        bool hok = EVP_DigestInit_ex(ctx, md, nullptr) == 1 &&
                   EVP_DigestUpdate(ctx, subj_digest.data(), subj_digest.size()) == 1;
        unsigned char sig_chunk[4096];
        for (DWORD soff = 0; hok && soff < dwSig;) {
            size_t take = std::min<size_t>(sizeof sig_chunk, dwSig - soff);
            if (!tt_peek_copy(sig_chunk, pSig + soff, take)) {
                EVP_MD_CTX_free(ctx);
                return fail(ERROR_INVALID_PARAMETER);
            }
            hok = EVP_DigestUpdate(ctx, sig_chunk, take) == 1;
            soff += (DWORD)take;
        }
        if (hok) hok = EVP_DigestFinal_ex(ctx, final_dig, &final_len) == 1;
        EVP_MD_CTX_free(ctx);
        if (!hok) return fail(E_BAD_ENCODE);
    } else {
        if (subj_digest.size() > sizeof final_dig) return fail(E_BAD_ENCODE);
        memcpy(final_dig, subj_digest.data(), subj_digest.size());
        final_len = (unsigned int)subj_digest.size();
    }

    if (!pbDigest) {
        if (!tt_poke_copy(pcbDigest, &final_len, sizeof final_len)) return fail(ERROR_INVALID_PARAMETER);
        return TRUE;
    }
    if (avail < final_len) {
        if (!tt_poke_copy(pcbDigest, &final_len, sizeof final_len)) return fail(ERROR_INVALID_PARAMETER);
        return fail(ERROR_INSUFFICIENT_BUFFER_);
    }
    if (!tt_mem_writable(pbDigest, final_len) || !tt_mem_writable(pcbDigest, sizeof final_len))
        return fail(ERROR_INVALID_PARAMETER);
    if (!tt_poke_copy(pbDigest, final_dig, final_len) || !tt_poke_copy(pcbDigest, &final_len, sizeof final_len))
        return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}

static WINAPI LONG tt_mssip32_DllRegisterServer(void)
{
    typedef LONG (WINAPI *reg_t)(void);
    auto fn = (reg_t)tt_builtin_lookup("wintrust", "mssip32DllRegisterServer");
    return fn ? fn() : 0 /* S_OK */;
}

static WINAPI LONG tt_mssip32_DllUnregisterServer(void)
{
    typedef LONG (WINAPI *reg_t)(void);
    auto fn = (reg_t)tt_builtin_lookup("wintrust", "mssip32DllUnregisterServer");
    return fn ? fn() : 0 /* S_OK */;
}

TT_EXPORTS("crypt32", crypt32_sip,
    TT_X(CryptSIPRetrieveSubjectGuid), TT_X(CryptSIPRetrieveSubjectGuidForCatalogFile),
    TT_X(CryptSIPLoad), TT_X(CryptSIPAddProvider), TT_X(CryptSIPRemoveProvider),
    TT_X(CryptSIPGetSignedDataMsg), TT_X(CryptSIPPutSignedDataMsg), TT_X(CryptSIPRemoveSignedDataMsg),
    TT_X(CryptSIPCreateIndirectData), TT_X(CryptSIPVerifyIndirectData), TT_X(CryptSIPGetCaps))

TT_EXPORTS("wintrust", wintrust_sip,
    TT_X(CryptSIPGetSignedDataMsg), TT_X(CryptSIPPutSignedDataMsg), TT_X(CryptSIPRemoveSignedDataMsg),
    TT_X(CryptSIPCreateIndirectData), TT_X(CryptSIPVerifyIndirectData), TT_X(CryptSIPGetCaps),
    TT_X(CryptSIPGetInfo), TT_X(CryptSIPGetRegWorkingFlags), TT_X(CryptSIPGetSealedDigest))

TT_EXPORTS("mssip32", mssip32,
    TT_X(CryptSIPCreateIndirectData), TT_X(CryptSIPGetInfo), TT_X(CryptSIPGetRegWorkingFlags),
    TT_X(CryptSIPGetSignedDataMsg), TT_X(CryptSIPPutSignedDataMsg),
    TT_X(CryptSIPRemoveSignedDataMsg), TT_X(CryptSIPVerifyIndirectData),
    { "DllRegisterServer", (void *)tt_mssip32_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mssip32_DllUnregisterServer })
