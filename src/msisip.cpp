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
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {

constexpr DWORD ERROR_INSUFFICIENT_BUFFER_ = 122;
constexpr DWORD TRUST_E_NOSIGNATURE_ = 0x800B0100;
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

constexpr size_t MAX_MSI_FILE_BYTES = 512u * 1024u * 1024u;

bool read_file_by_wname(const WCHAR *wname, std::vector<uint8_t> &out)
{
    size_t wlen = 0;
    if (!tt_safe_wcsnlen(wname, 32768, &wlen) || !wlen) return false;
    char *u8 = tt_w2u(wname, (int)wlen);
    if (!u8) return false;
    char *upath = tt_win_to_unix(u8);
    free(u8);
    if (!upath) return false;
    int fd = open(upath, O_RDONLY | O_CLOEXEC);
    free(upath);
    if (fd < 0) return false;
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > MAX_MSI_FILE_BYTES) {
        close(fd);
        return false;
    }
    size_t sz = (size_t)st.st_size;
    out.resize(sz);
    size_t pos = 0;
    while (pos < sz) {
        ssize_t n = read(fd, out.data() + pos, sz - pos);
        if (n < 0) { if (errno == EINTR) continue; close(fd); return false; }
        if (n == 0) break;
        pos += (size_t)n;
    }
    close(fd);
    out.resize(pos);
    return pos >= 512;
}

bool read_file_by_handle(HANDLE hFile, std::vector<uint8_t> &out)
{
    if (!hFile || hFile == (HANDLE)(intptr_t)-1) return false;
    tt::Ref o = tt::handle(hFile, TT_OBJ_FILE);
    if (!o || o->u.file.fd < 0) return false;
    int fd = o->u.file.fd;
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > MAX_MSI_FILE_BYTES)
        return false;
    size_t sz = (size_t)st.st_size;
    out.resize(sz);
    size_t pos = 0;
    while (pos < sz) {
        ssize_t n = pread(fd, out.data() + pos, sz - pos, (off_t)pos);
        if (n < 0) { if (errno == EINTR) continue; return false; }
        if (n == 0) break;
        pos += (size_t)n;
    }
    out.resize(pos);
    return pos >= 512;
}

} // namespace

static WINAPI BOOL tt_MsiSIPIsMyTypeOfFile(WCHAR *name, MSISIP_GUID *subject)
{
    if (!name || !subject || !tt_mem_writable(subject, sizeof *subject)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<uint8_t> bytes;
    if (!read_file_by_wname(name, bytes)) return FALSE;

    cfb::MemBacking mb(bytes.data(), bytes.size());
    cfb::File cf;
    if (cf.open(&mb, false) < 0) return FALSE;
    cfb::Info root_info{};
    if (cf.info(cf.root, root_info) < 0) return FALSE;

    if (!memcmp(root_info.clsid, CLSID_MSI_DATABASE, 16) ||
        !memcmp(root_info.clsid, CLSID_MSI_PATCH, 16) ||
        !memcmp(root_info.clsid, CLSID_MSI_TRANSFORM, 16)) {
        *subject = GUID_MSI_SIP;
        return TRUE;
    }
    return FALSE;
}

static WINAPI BOOL tt_MsiSIPGetSignedDataMsg(MSISIP_SUBJECTINFO *pSubjectInfo,
                                             DWORD *pdwEncodingType, DWORD dwIndex,
                                             DWORD *pcbSignedDataMsg, BYTE *pbSignedDataMsg)
{
    if (!pSubjectInfo || !tt_mem_readable(pSubjectInfo, sizeof *pSubjectInfo) ||
        !pcbSignedDataMsg || !tt_mem_writable(pcbSignedDataMsg, sizeof *pcbSignedDataMsg)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pdwEncodingType && !tt_mem_writable(pdwEncodingType, sizeof *pdwEncodingType)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (dwIndex != 0) {
        tt_set_last_error(CRYPT_E_NO_MATCH_);
        return FALSE;
    }

    std::vector<uint8_t> bytes;
    bool loaded = false;
    if (pSubjectInfo->hFile && pSubjectInfo->hFile != (HANDLE)(intptr_t)-1)
        loaded = read_file_by_handle(pSubjectInfo->hFile, bytes);
    if (!loaded && pSubjectInfo->pwsFileName)
        loaded = read_file_by_wname(pSubjectInfo->pwsFileName, bytes);
    if (!loaded) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }

    cfb::MemBacking mb(bytes.data(), bytes.size());
    cfb::File cf;
    if (cf.open(&mb, false) < 0) {
        tt_set_last_error(TRUST_E_NOSIGNATURE_);
        return FALSE;
    }

    uint32_t sig_node = cfb::NOSTREAM;
    if (cf.find(cf.root, cfb::ustr(u"\5DigitalSignature"), &sig_node) < 0 || sig_node == cfb::NOSTREAM) {
        tt_set_last_error(TRUST_E_NOSIGNATURE_);
        return FALSE;
    }

    cfb::Info si{};
    if (cf.info(sig_node, si) < 0 || si.type != cfb::T_STREAM || si.size < 2 || si.size > MAX_MSI_FILE_BYTES) {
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
        *pcbSignedDataMsg = total;
        if (pdwEncodingType) *pdwEncodingType = X509_PKCS7_ENCODING_;
        return TRUE;
    }
    if (*pcbSignedDataMsg < total) {
        *pcbSignedDataMsg = total;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_);
        return FALSE;
    }
    if (!tt_mem_writable(pbSignedDataMsg, total)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    size_t read_got = 0;
    if (cf.read(sig_node, 0, pbSignedDataMsg, total, &read_got) < 0 || read_got != total) {
        tt_set_last_error(TRUST_E_NOSIGNATURE_);
        return FALSE;
    }
    if (pdwEncodingType) *pdwEncodingType = X509_PKCS7_ENCODING_;
    *pcbSignedDataMsg = total;
    return TRUE;
}

static WINAPI BOOL tt_MsiSIPPutSignedDataMsg(MSISIP_SUBJECTINFO *pSubjectInfo,
                                             DWORD dwEncodingType, DWORD *pdwIndex,
                                             DWORD cbSignedDataMsg, BYTE *pbSignedDataMsg)
{
    (void)dwEncodingType;
    if (!pSubjectInfo || !tt_mem_readable(pSubjectInfo, sizeof *pSubjectInfo) ||
        !pdwIndex || !tt_mem_writable(pdwIndex, sizeof *pdwIndex) ||
        !cbSignedDataMsg || !pbSignedDataMsg || !tt_mem_readable(pbSignedDataMsg, cbSignedDataMsg)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOL tt_MsiSIPRemoveSignedDataMsg(MSISIP_SUBJECTINFO *pSubjectInfo, DWORD dwIndex)
{
    if (!pSubjectInfo || !tt_mem_readable(pSubjectInfo, sizeof *pSubjectInfo)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(dwIndex != 0 ? CRYPT_E_NO_MATCH_ : TRUST_E_NOSIGNATURE_);
    return FALSE;
}

static WINAPI BOOL tt_MsiSIPCreateIndirectData(MSISIP_SUBJECTINFO *pSubjectInfo,
                                               DWORD *pcbIndirectData, void *pIndirectData)
{
    if (!pSubjectInfo || !tt_mem_readable(pSubjectInfo, sizeof *pSubjectInfo) ||
        !pcbIndirectData || !tt_mem_writable(pcbIndirectData, sizeof *pcbIndirectData)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pIndirectData && *pcbIndirectData && !tt_mem_writable(pIndirectData, *pcbIndirectData)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *pcbIndirectData = 0;
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOL tt_MsiSIPVerifyIndirectData(MSISIP_SUBJECTINFO *pSubjectInfo, void *pIndirectData)
{
    if (!pSubjectInfo || !tt_mem_readable(pSubjectInfo, sizeof *pSubjectInfo) ||
        !pIndirectData || !tt_mem_readable(pIndirectData, sizeof(DWORD) * 4)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<uint8_t> bytes;
    bool loaded = false;
    if (pSubjectInfo->hFile && pSubjectInfo->hFile != (HANDLE)(intptr_t)-1)
        loaded = read_file_by_handle(pSubjectInfo->hFile, bytes);
    if (!loaded && pSubjectInfo->pwsFileName)
        loaded = read_file_by_wname(pSubjectInfo->pwsFileName, bytes);
    tt_set_last_error(loaded ? TRUST_E_NOSIGNATURE_ : ERROR_FILE_NOT_FOUND);
    return FALSE;
}

static WINAPI HRESULT tt_msisip_DllRegisterServer(void)
{
    typedef BOOL (WINAPI *add_fn)(MSISIP_ADD_NEWPROVIDER *);
    auto fn = (add_fn)tt_builtin_lookup("crypt32", "CryptSIPAddProvider");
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
    auto fn = (rem_fn)tt_builtin_lookup("crypt32", "CryptSIPRemoveProvider");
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
