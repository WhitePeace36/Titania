/*
 * sweep13_oracle.c - Sweep Pack 13: Encoding / Compression / XML / Symbol Demangling / Version Info
 *
 * Covers 6 deterministic, CI-safe Windows 11 10.0.26100 matrices:
 *   1. Base64 / Hex / PEM (crypt32.dll: CryptBinaryToStringW/A, CryptStringToBinaryW/A)
 *   2. ASN.1 DER Encoding/Decoding (crypt32.dll: CryptEncodeObjectEx, CryptDecodeObjectEx)
 *   3. NT Compression (ntdll.dll: RtlGetCompressionWorkSpaceSize, RtlCompressBuffer,
 *      RtlDecompressBuffer, RtlDecompressBufferEx)
 *   4. XML Lite (xmllite.dll + ole32.dll: CreateXmlReader, CreateXmlWriter,
 *      CreateXmlReaderInputWithEncodingName, IXmlReader, IXmlWriter)
 *   5. Symbol Demangling (dbghelp.dll: UnDecorateSymbolName, UnDecorateSymbolNameW)
 *   6. Version Info Parsing (version.dll: VerQueryValueW/A, GetFileVersionInfoSizeW/ExW)
 *
 * Imports ONLY KERNEL32.dll + CRT; compiles cleanly with both MSVC (cl /O2 /std:c11)
 * and MinGW GCC (x86_64/i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra -Werror).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objidl.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef _MSC_VER
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

#define CNT(a)       (sizeof(a) / sizeof((a)[0]))
#define GLE_SENTINEL 0x55AA1234u
#define FILL_BYTE    0xA5u
#define SENT_U32     0xDEADBEEFu

/* =========================================================================
 * Minimal manual ABI types & constants (zero extra import libraries/headers)
 * ========================================================================= */
typedef LONG SW_NTSTATUS;

/* crypt32: CryptBinaryToString / CryptStringToBinary flags */
#define SW_CRYPT_STRING_BASE64HEADER        0x00000000u
#define SW_CRYPT_STRING_BASE64              0x00000001u
#define SW_CRYPT_STRING_BASE64REQUESTHEADER 0x00000003u
#define SW_CRYPT_STRING_HEX                 0x00000004u
#define SW_CRYPT_STRING_HEXASCII            0x00000005u
#define SW_CRYPT_STRING_BASE64_ANY          0x00000006u
#define SW_CRYPT_STRING_ANY                 0x00000007u
#define SW_CRYPT_STRING_HEX_ANY             0x00000008u
#define SW_CRYPT_STRING_BASE64X509CRLHEADER 0x00000009u
#define SW_CRYPT_STRING_HEXADDR             0x0000000Au
#define SW_CRYPT_STRING_HEXASCIIADDR        0x0000000Bu
#define SW_CRYPT_STRING_HEXRAW              0x0000000Cu
#define SW_CRYPT_STRING_BASE64URI           0x0000000Du
#define SW_CRYPT_STRING_STRICT              0x20000000u
#define SW_CRYPT_STRING_NOCRLF              0x40000000u
#define SW_CRYPT_STRING_NOCR                0x80000000u

/* crypt32: ASN.1 encoding/decoding types & structs */
#define SW_X509_ASN_ENCODING     0x00000001u
#define SW_PKCS_7_ASN_ENCODING   0x00010000u
#define SW_CRYPT_ENCODE_ALLOC    0x00008000u
#define SW_CRYPT_DECODE_ALLOC    0x00008000u

#define SW_X509_CERT_TO_BE_SIGNED    ((LPCSTR)(uintptr_t)2u)
#define SW_X509_NAME                 ((LPCSTR)(uintptr_t)7u)
#define SW_X509_ALTERNATE_NAME       ((LPCSTR)(uintptr_t)12u)
#define SW_X509_KEY_USAGE            ((LPCSTR)(uintptr_t)14u)
#define SW_X509_BASIC_CONSTRAINTS2   ((LPCSTR)(uintptr_t)15u)
#define SW_X509_UNICODE_NAME         ((LPCSTR)(uintptr_t)20u)
#define SW_X509_OCTET_STRING         ((LPCSTR)(uintptr_t)25u)
#define SW_X509_INTEGER              ((LPCSTR)(uintptr_t)27u)
#define SW_X509_MULTI_BYTE_INTEGER   ((LPCSTR)(uintptr_t)28u)
#define SW_X509_ENHANCED_KEY_USAGE   ((LPCSTR)(uintptr_t)36u)

#define SW_CERT_RDN_PRINTABLE_STRING 4u
#define SW_CERT_RDN_UTF8_STRING      13u

#define SW_CERT_ALT_NAME_RFC822_NAME 2u
#define SW_CERT_ALT_NAME_DNS_NAME    3u
#define SW_CERT_ALT_NAME_URL         7u
#define SW_CERT_ALT_NAME_IP_ADDRESS  8u

typedef struct {
    DWORD cbData;
    BYTE *pbData;
} SW_CRYPTOAPI_BLOB;

typedef struct {
    DWORD cbData;
    BYTE *pbData;
    DWORD cUnusedBits;
} SW_CRYPT_BIT_BLOB;

typedef struct {
    LPSTR             pszObjId;
    SW_CRYPTOAPI_BLOB Parameters;
} SW_CRYPT_ALGORITHM_IDENTIFIER;

typedef struct {
    LPSTR             pszObjId;
    BOOL              fCritical;
    SW_CRYPTOAPI_BLOB Value;
} SW_CERT_EXTENSION;

typedef struct {
    LPSTR             pszObjId;
    DWORD             dwValueType;
    SW_CRYPTOAPI_BLOB Value;
} SW_CERT_RDN_ATTR;

typedef struct {
    DWORD             cRDNAttr;
    SW_CERT_RDN_ATTR *rgRDNAttr;
} SW_CERT_RDN;

typedef struct {
    DWORD        cRDN;
    SW_CERT_RDN *rgRDN;
} SW_CERT_NAME_INFO;

typedef struct {
    BOOL  fCA;
    BOOL  fPathLenConstraint;
    DWORD dwPathLenConstraint;
} SW_CERT_BASIC_CONSTRAINTS2_INFO;

typedef struct {
    DWORD  cUsageIdentifier;
    LPSTR *rgpszUsageIdentifier;
} SW_CERT_ENHKEY_USAGE;

typedef struct {
    DWORD dwAltNameChoice;
    union {
        void             *pOtherName;
        LPWSTR            pwszRfc822Name;
        LPWSTR            pwszDNSName;
        SW_CRYPTOAPI_BLOB DirectoryName;
        LPWSTR            pwszURL;
        SW_CRYPTOAPI_BLOB IPAddress;
        LPSTR             pszRegisteredID;
    } u;
} SW_CERT_ALT_NAME_ENTRY;

typedef struct {
    DWORD                   cAltEntry;
    SW_CERT_ALT_NAME_ENTRY *rgAltEntry;
} SW_CERT_ALT_NAME_INFO;

typedef struct {
    SW_CRYPT_ALGORITHM_IDENTIFIER Algorithm;
    SW_CRYPT_BIT_BLOB             PublicKey;
} SW_CERT_PUBLIC_KEY_INFO;

typedef struct {
    DWORD                         dwVersion;
    SW_CRYPTOAPI_BLOB             SerialNumber;
    SW_CRYPT_ALGORITHM_IDENTIFIER SignatureAlgorithm;
    SW_CRYPTOAPI_BLOB             Issuer;
    FILETIME                      NotBefore;
    FILETIME                      NotAfter;
    SW_CRYPTOAPI_BLOB             Subject;
    SW_CERT_PUBLIC_KEY_INFO       SubjectPublicKeyInfo;
    SW_CRYPT_BIT_BLOB             IssuerUniqueId;
    SW_CRYPT_BIT_BLOB             SubjectUniqueId;
    DWORD                         cExtension;
    SW_CERT_EXTENSION            *rgExtension;
} SW_CERT_INFO;

_Static_assert(sizeof(SW_CRYPTOAPI_BLOB) == (sizeof(void *) == 8 ? 16u : 8u), "BLOB ABI");
_Static_assert(sizeof(SW_CRYPT_BIT_BLOB) == (sizeof(void *) == 8 ? 24u : 12u), "BIT_BLOB ABI");
_Static_assert(sizeof(SW_CERT_RDN_ATTR) == (sizeof(void *) == 8 ? 32u : 16u), "RDN_ATTR ABI");
_Static_assert(sizeof(SW_CERT_ALT_NAME_ENTRY) == (sizeof(void *) == 8 ? 24u : 12u), "ALT_NAME_ENTRY ABI");
_Static_assert(sizeof(SW_CERT_INFO) == (sizeof(void *) == 8 ? 208u : 112u), "CERT_INFO ABI");

/* ntdll compression constants */
#define SW_COMP_NONE        0x0000u
#define SW_COMP_DEFAULT     0x0001u
#define SW_COMP_LZNT1       0x0002u
#define SW_COMP_XPRESS      0x0003u
#define SW_COMP_XPRESS_HUFF 0x0004u
#define SW_ENG_STANDARD     0x0000u
#define SW_ENG_MAXIMUM      0x0100u

/* xmllite COM interfaces (exact vtable order from xmllite.h) */
static const GUID SW_IID_IUnknown   = { 0x00000000u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID SW_IID_IXmlReader = { 0x7279FC81u, 0x709Du, 0x4095u, { 0xB6, 0x3D, 0x69, 0xFE, 0x4B, 0x0D, 0x90, 0x30 } };
static const GUID SW_IID_IXmlWriter = { 0x7279FC88u, 0x709Du, 0x4095u, { 0xB6, 0x3D, 0x69, 0xFE, 0x4B, 0x0D, 0x90, 0x30 } };

typedef struct SW_IXmlReader SW_IXmlReader;
typedef struct SW_IXmlWriter SW_IXmlWriter;

typedef struct SW_IXmlReaderVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(SW_IXmlReader *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(SW_IXmlReader *);
    ULONG   (STDMETHODCALLTYPE *Release)(SW_IXmlReader *);
    HRESULT (STDMETHODCALLTYPE *SetInput)(SW_IXmlReader *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *GetProperty)(SW_IXmlReader *, UINT, LONG_PTR *);
    HRESULT (STDMETHODCALLTYPE *SetProperty)(SW_IXmlReader *, UINT, LONG_PTR);
    HRESULT (STDMETHODCALLTYPE *Read)(SW_IXmlReader *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetNodeType)(SW_IXmlReader *, UINT *);
    HRESULT (STDMETHODCALLTYPE *MoveToFirstAttribute)(SW_IXmlReader *);
    HRESULT (STDMETHODCALLTYPE *MoveToNextAttribute)(SW_IXmlReader *);
    HRESULT (STDMETHODCALLTYPE *MoveToAttributeByName)(SW_IXmlReader *, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *MoveToElement)(SW_IXmlReader *);
    HRESULT (STDMETHODCALLTYPE *GetQualifiedName)(SW_IXmlReader *, LPCWSTR *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetNamespaceUri)(SW_IXmlReader *, LPCWSTR *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetLocalName)(SW_IXmlReader *, LPCWSTR *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetPrefix)(SW_IXmlReader *, LPCWSTR *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetValue)(SW_IXmlReader *, LPCWSTR *, UINT *);
    HRESULT (STDMETHODCALLTYPE *ReadValueChunk)(SW_IXmlReader *, WCHAR *, UINT, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetBaseUri)(SW_IXmlReader *, LPCWSTR *, UINT *);
    BOOL    (STDMETHODCALLTYPE *IsDefault)(SW_IXmlReader *);
    BOOL    (STDMETHODCALLTYPE *IsEmptyElement)(SW_IXmlReader *);
    HRESULT (STDMETHODCALLTYPE *GetLineNumber)(SW_IXmlReader *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetLinePosition)(SW_IXmlReader *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetAttributeCount)(SW_IXmlReader *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetDepth)(SW_IXmlReader *, UINT *);
    BOOL    (STDMETHODCALLTYPE *IsEOF)(SW_IXmlReader *);
} SW_IXmlReaderVtbl;

struct SW_IXmlReader { const SW_IXmlReaderVtbl *lpVtbl; };

typedef struct SW_IXmlWriterVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(SW_IXmlWriter *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(SW_IXmlWriter *);
    ULONG   (STDMETHODCALLTYPE *Release)(SW_IXmlWriter *);
    HRESULT (STDMETHODCALLTYPE *SetOutput)(SW_IXmlWriter *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *GetProperty)(SW_IXmlWriter *, UINT, LONG_PTR *);
    HRESULT (STDMETHODCALLTYPE *SetProperty)(SW_IXmlWriter *, UINT, LONG_PTR);
    HRESULT (STDMETHODCALLTYPE *WriteAttributes)(SW_IXmlWriter *, SW_IXmlReader *, BOOL);
    HRESULT (STDMETHODCALLTYPE *WriteAttributeString)(SW_IXmlWriter *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteCData)(SW_IXmlWriter *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteCharEntity)(SW_IXmlWriter *, WCHAR);
    HRESULT (STDMETHODCALLTYPE *WriteChars)(SW_IXmlWriter *, const WCHAR *, UINT);
    HRESULT (STDMETHODCALLTYPE *WriteComment)(SW_IXmlWriter *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteDocType)(SW_IXmlWriter *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteElementString)(SW_IXmlWriter *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteEndDocument)(SW_IXmlWriter *);
    HRESULT (STDMETHODCALLTYPE *WriteEndElement)(SW_IXmlWriter *);
    HRESULT (STDMETHODCALLTYPE *WriteEntityRef)(SW_IXmlWriter *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteFullEndElement)(SW_IXmlWriter *);
    HRESULT (STDMETHODCALLTYPE *WriteName)(SW_IXmlWriter *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteNmToken)(SW_IXmlWriter *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteNode)(SW_IXmlWriter *, SW_IXmlReader *, BOOL);
    HRESULT (STDMETHODCALLTYPE *WriteNodeShallow)(SW_IXmlWriter *, SW_IXmlReader *, BOOL);
    HRESULT (STDMETHODCALLTYPE *WriteProcessingInstruction)(SW_IXmlWriter *, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteQualifiedName)(SW_IXmlWriter *, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteRaw)(SW_IXmlWriter *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteRawChars)(SW_IXmlWriter *, const WCHAR *, UINT);
    HRESULT (STDMETHODCALLTYPE *WriteStartDocument)(SW_IXmlWriter *, UINT);
    HRESULT (STDMETHODCALLTYPE *WriteStartElement)(SW_IXmlWriter *, LPCWSTR, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteString)(SW_IXmlWriter *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *WriteSurrogateCharEntity)(SW_IXmlWriter *, WCHAR, WCHAR);
    HRESULT (STDMETHODCALLTYPE *WriteWhitespace)(SW_IXmlWriter *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *Flush)(SW_IXmlWriter *);
} SW_IXmlWriterVtbl;

struct SW_IXmlWriter { const SW_IXmlWriterVtbl *lpVtbl; };

/* dbghelp UNDNAME flags */
#define SW_UNDNAME_COMPLETE               0x0000u
#define SW_UNDNAME_NO_LEADING_UNDERSCORES 0x0001u
#define SW_UNDNAME_NO_MS_KEYWORDS         0x0002u
#define SW_UNDNAME_NO_FUNCTION_RETURNS    0x0004u
#define SW_UNDNAME_NO_ALLOCATION_MODEL    0x0008u
#define SW_UNDNAME_NO_THISTYPE            0x0060u
#define SW_UNDNAME_NO_ACCESS_SPECIFIERS   0x0080u
#define SW_UNDNAME_NO_RETURN_UDT_MODEL    0x0400u
#define SW_UNDNAME_NAME_ONLY              0x1000u
#define SW_UNDNAME_NO_ARGUMENTS           0x2000u

/* version.dll VS_FIXEDFILEINFO */
typedef struct {
    DWORD dwSignature;
    DWORD dwStrucVersion;
    DWORD dwFileVersionMS;
    DWORD dwFileVersionLS;
    DWORD dwProductVersionMS;
    DWORD dwProductVersionLS;
    DWORD dwFileFlagsMask;
    DWORD dwFileFlags;
    DWORD dwFileOS;
    DWORD dwFileType;
    DWORD dwFileSubtype;
    DWORD dwFileDateMS;
    DWORD dwFileDateLS;
} SW_VS_FIXEDFILEINFO;

_Static_assert(sizeof(SW_VS_FIXEDFILEINFO) == 52u, "VS_FIXEDFILEINFO ABI");

/* =========================================================================
 * Harness: dynamic loader, SEH/VEH guard, TSV emission, privilege drop
 * ========================================================================= */
static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void __cdecl noop_iph(const wchar_t *e, const wchar_t *f, const wchar_t *fi, unsigned int l, uintptr_t r)
{
    (void)e; (void)f; (void)fi; (void)l; (void)r;
}

static void install_noop_iph(void)
{
    typedef void (__cdecl *fn_iph_t)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
    typedef fn_iph_t (__cdecl *fn_set_iph_t)(fn_iph_t);
    typedef unsigned int (__cdecl *fn_set_abort_t)(unsigned int, unsigned int);
    fn_set_iph_t p_uiph = (fn_set_iph_t)gpa(L"ucrtbase.dll", "_set_invalid_parameter_handler");
    fn_set_iph_t p_miph = (fn_set_iph_t)gpa(L"msvcrt.dll", "_set_invalid_parameter_handler");
    fn_set_abort_t p_uab = (fn_set_abort_t)gpa(L"ucrtbase.dll", "_set_abort_behavior");
    fn_set_abort_t p_mab = (fn_set_abort_t)gpa(L"msvcrt.dll", "_set_abort_behavior");
    if (p_uiph) p_uiph(noop_iph);
    if (p_miph) p_miph(noop_iph);
    if (p_uab) p_uab(0, 3u);
    if (p_mab) p_mab(0, 3u);
#ifdef _MSC_VER
    _set_invalid_parameter_handler(noop_iph);
    _set_abort_behavior(0, 3u);
#endif
}

#ifndef _MSC_VER
static volatile int   g_veh_armed = 0;
static jmp_buf        g_veh_jmp;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK probe_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c != 0x40010006u && c != 0x4001000Au && c != 0x406D1388u &&
            c != EXCEPTION_STACK_OVERFLOW) {
            g_veh_armed = 0;
            g_veh_code = c;
            longjmp(g_veh_jmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

#ifdef _MSC_VER
#define probe_try_begin() do { int _exc = 0; DWORD _exc_code = 0; __try {
#define probe_try_end()   } __except (EXCEPTION_EXECUTE_HANDLER) { _exc = 1; _exc_code = GetExceptionCode(); }
#define probe_try_done()  (void)_exc; (void)_exc_code; } while (0)
#else
#define probe_try_begin() do { volatile int _exc = 0; volatile DWORD _exc_code = 0; \
                               if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1;
#define probe_try_end()   g_veh_armed = 0; } else { _exc = 1; _exc_code = g_veh_code; }
#define probe_try_done()  (void)_exc; (void)_exc_code; } while (0)
#endif

static void drop_dangerous_privileges(void)
{
    typedef BOOL (WINAPI *fn_OPT)(HANDLE, DWORD, PHANDLE);
    typedef BOOL (WINAPI *fn_LPV)(LPCWSTR, LPCWSTR, PLUID);
    typedef BOOL (WINAPI *fn_ATP)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD, PTOKEN_PRIVILEGES, PDWORD);
    static const WCHAR *const privs[] = {
        L"SeDebugPrivilege", L"SeSystemEnvironmentPrivilege", L"SeSystemtimePrivilege",
        L"SeLoadDriverPrivilege", L"SeShutdownPrivilege", L"SeTcbPrivilege",
        L"SeIncreaseBasePriorityPrivilege", L"SeProfileSingleProcessPrivilege",
        L"SeIncreaseQuotaPrivilege", L"SeSystemProfilePrivilege", L"SeSecurityPrivilege",
        L"SeTakeOwnershipPrivilege", L"SeManageVolumePrivilege", L"SeBackupPrivilege",
        L"SeRestorePrivilege", L"SeTimeZonePrivilege", L"SeRemoteShutdownPrivilege",
        L"SeAuditPrivilege", L"SeImpersonatePrivilege", L"SeAssignPrimaryTokenPrivilege",
        L"SeCreateTokenPrivilege", L"SeIncreaseWorkingSetPrivilege", L"SeLockMemoryPrivilege"
    };
    fn_OPT pOPT = (fn_OPT)gpa(L"advapi32.dll", "OpenProcessToken");
    fn_LPV pLPV = (fn_LPV)gpa(L"advapi32.dll", "LookupPrivilegeValueW");
    fn_ATP pATP = (fn_ATP)gpa(L"advapi32.dll", "AdjustTokenPrivileges");
    HANDLE tok = NULL;
    if (!pOPT || !pLPV || !pATP) return;
    if (!pOPT(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    for (size_t i = 0; i < CNT(privs); i++) {
        TOKEN_PRIVILEGES tp;
        memset(&tp, 0, sizeof(tp));
        if (pLPV(NULL, privs[i], &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            pATP(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
        }
    }
    CloseHandle(tok);
}

static uint32_t fnv1a(const void *p, size_t n)
{
    const BYTE *b = (const BYTE *)p;
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) {
        h ^= b[i];
        h *= 16777619u;
    }
    return h;
}

static int buf_mutated(const void *p, size_t n)
{
    const BYTE *b = (const BYTE *)p;
    for (size_t i = 0; i < n; i++)
        if (b[i] != FILL_BYTE) return 1;
    return 0;
}

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) snprintf(dst, cap, "UNCHANGED");
    else snprintf(dst, cap, "0x%08lx", (unsigned long)gle);
}

static void esc_bytes(const BYTE *src, size_t n, char *dst, size_t cap)
{
    size_t o = 0;
    if (!cap) return;
    if (!src) { snprintf(dst, cap, "<NULL>"); return; }
    for (size_t i = 0; i < n && o + 5 < cap; i++) {
        unsigned c = src[i];
        if (c == '\r') { dst[o++] = '\\'; dst[o++] = 'r'; }
        else if (c == '\n') { dst[o++] = '\\'; dst[o++] = 'n'; }
        else if (c == '\t') { dst[o++] = '\\'; dst[o++] = 't'; }
        else if (c == '\\') { dst[o++] = '\\'; dst[o++] = '\\'; }
        else if (c >= 0x20u && c <= 0x7Eu) { dst[o++] = (char)c; }
        else {
            int k = snprintf(dst + o, cap - o, "\\x%02x", c);
            if (k > 0) o += (size_t)k;
        }
    }
    dst[o] = '\0';
}

static void esc_wstr(const WCHAR *s, size_t n, char *dst, size_t cap)
{
    size_t o = 0;
    if (!cap) return;
    if (!s) { snprintf(dst, cap, "<NULL>"); return; }
    for (size_t i = 0; i < n && o + 7 < cap; i++) {
        unsigned c = (unsigned)s[i];
        if (c == '\r') { dst[o++] = '\\'; dst[o++] = 'r'; }
        else if (c == '\n') { dst[o++] = '\\'; dst[o++] = 'n'; }
        else if (c == '\t') { dst[o++] = '\\'; dst[o++] = 't'; }
        else if (c == '\\') { dst[o++] = '\\'; dst[o++] = '\\'; }
        else if (c >= 0x20u && c <= 0x7Eu) { dst[o++] = (char)c; }
        else {
            int k = snprintf(dst + o, cap - o, "\\u%04x", c & 0xFFFFu);
            if (k > 0) o += (size_t)k;
        }
    }
    dst[o] = '\0';
}

static void hex_bytes(const BYTE *src, size_t n, char *dst, size_t cap)
{
    static const char hx[] = "0123456789abcdef";
    size_t o = 0;
    if (!cap) return;
    for (size_t i = 0; i < n && o + 2 < cap; i++) {
        dst[o++] = hx[src[i] >> 4];
        dst[o++] = hx[src[i] & 0xFu];
    }
    dst[o] = '\0';
}

static void emit(const char *key, const char *ret, const char *gle, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, ret, gle, (extra && extra[0]) ? extra : "-");
}

static void emit_exc(const char *key, DWORD code)
{
    char rb[24];
    snprintf(rb, sizeof(rb), "EXC:0x%08lx", (unsigned long)code);
    emit(key, rb, "-", "-");
}

static void emit_bool(const char *key, BOOL ok, DWORD gle, const char *extra)
{
    char gb[24];
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, ok ? "1" : "0", gb, extra);
}

static void emit_hex32(const char *key, uint32_t v, const char *gle, const char *extra)
{
    char rb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)v);
    emit(key, rb, gle, extra);
}

/* =========================================================================
 * Section 1: Base64 / Hex / PEM (crypt32.dll)
 * ========================================================================= */
static void probe_sec1_crypt_string(void)
{
    typedef BOOL (WINAPI *fn_B2SW)(const BYTE *, DWORD, DWORD, LPWSTR, DWORD *);
    typedef BOOL (WINAPI *fn_B2SA)(const BYTE *, DWORD, DWORD, LPSTR, DWORD *);
    typedef BOOL (WINAPI *fn_S2BW)(LPCWSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);
    typedef BOOL (WINAPI *fn_S2BA)(LPCSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);

    fn_B2SW pB2SW = (fn_B2SW)gpa(L"crypt32.dll", "CryptBinaryToStringW");
    fn_B2SA pB2SA = (fn_B2SA)gpa(L"crypt32.dll", "CryptBinaryToStringA");
    fn_S2BW pS2BW = (fn_S2BW)gpa(L"crypt32.dll", "CryptStringToBinaryW");
    fn_S2BA pS2BA = (fn_S2BA)gpa(L"crypt32.dll", "CryptStringToBinaryA");

    static const BYTE p16[16] = {
        0x00, 0x11, 0x22, 0x33, 0x41, 0x42, 0x43, 0x44,
        0x55, 0x66, 0x7E, 0x7F, 0x80, 0xAA, 0xFE, 0xFF
    };
    static const BYTE p3[3] = { 'A', 'B', 'C' };
    BYTE p54[54];
    for (size_t i = 0; i < sizeof(p54); i++) p54[i] = (BYTE)(0x30u + (i % 64u));

    static const struct { const char *name; DWORD flags; } b2s_flags[] = {
        { "BASE64",              SW_CRYPT_STRING_BASE64 },
        { "BASE64_NOCRLF",       SW_CRYPT_STRING_BASE64 | SW_CRYPT_STRING_NOCRLF },
        { "BASE64_NOCR",         SW_CRYPT_STRING_BASE64 | SW_CRYPT_STRING_NOCR },
        { "BASE64HEADER",        SW_CRYPT_STRING_BASE64HEADER },
        { "BASE64HEADER_NOCRLF", SW_CRYPT_STRING_BASE64HEADER | SW_CRYPT_STRING_NOCRLF },
        { "BASE64REQHDR",        SW_CRYPT_STRING_BASE64REQUESTHEADER },
        { "BASE64CRLHDR",        SW_CRYPT_STRING_BASE64X509CRLHEADER },
        { "HEX",                 SW_CRYPT_STRING_HEX },
        { "HEX_NOCRLF",          SW_CRYPT_STRING_HEX | SW_CRYPT_STRING_NOCRLF },
        { "HEX_NOCR",            SW_CRYPT_STRING_HEX | SW_CRYPT_STRING_NOCR },
        { "HEXASCII",            SW_CRYPT_STRING_HEXASCII },
        { "HEXADDR",             SW_CRYPT_STRING_HEXADDR },
        { "HEXASCIIADDR",        SW_CRYPT_STRING_HEXASCIIADDR },
        { "HEXRAW",              SW_CRYPT_STRING_HEXRAW },
        { "HEXRAW_NOCRLF",       SW_CRYPT_STRING_HEXRAW | SW_CRYPT_STRING_NOCRLF },
        { "BASE64URI",           SW_CRYPT_STRING_BASE64URI },
        { "INVALID99",           0x00000099u }
    };

    char k[128], ex[512], esc[256];

    /* 1a. CryptBinaryToStringW & A across all flags on 16-byte payload */
    for (size_t i = 0; i < CNT(b2s_flags); i++) {
        /* W */
        snprintf(k, sizeof(k), "b64.b2sw.%s", b2s_flags[i].name);
        if (!pB2SW) { emit(k, "SKIP", "-", "-"); }
        else {
            WCHAR out[512];
            volatile DWORD qlen = SENT_U32, elen = (DWORD)CNT(out), g = 0;
            volatile BOOL qok = FALSE, eok = FALSE;
            memset(out, FILL_BYTE, sizeof(out));
            probe_try_begin();
                DWORD tmp = SENT_U32;
                qok = pB2SW(p16, sizeof(p16), b2s_flags[i].flags, NULL, &tmp);
                qlen = tmp;
                SetLastError(GLE_SENTINEL);
                tmp = (DWORD)CNT(out);
                eok = pB2SW(p16, sizeof(p16), b2s_flags[i].flags, out, &tmp);
                g = GetLastError();
                elen = tmp;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                if (eok) {
                    size_t sl = (elen < CNT(out)) ? elen : CNT(out) - 1;
                    esc_wstr(out, sl, esc, sizeof(esc));
                    snprintf(ex, sizeof(ex), "qok=%d;qlen=%lu;elen=%lu;hash=0x%08lx;out=%s",
                             qok ? 1 : 0, (unsigned long)qlen, (unsigned long)elen,
                             (unsigned long)fnv1a(out, sl * sizeof(WCHAR)), esc);
                } else {
                    snprintf(ex, sizeof(ex), "qok=%d;qlen=%lu;elen=%lu;mut=%d",
                             qok ? 1 : 0, (unsigned long)qlen, (unsigned long)elen,
                             buf_mutated(out, sizeof(out)));
                }
                emit_bool(k, eok, g, ex);
            }
            probe_try_done();
        }
        /* A */
        snprintf(k, sizeof(k), "b64.b2sa.%s", b2s_flags[i].name);
        if (!pB2SA) { emit(k, "SKIP", "-", "-"); }
        else {
            char out[512];
            volatile DWORD qlen = SENT_U32, elen = (DWORD)sizeof(out), g = 0;
            volatile BOOL qok = FALSE, eok = FALSE;
            memset(out, FILL_BYTE, sizeof(out));
            probe_try_begin();
                DWORD tmp = SENT_U32;
                qok = pB2SA(p16, sizeof(p16), b2s_flags[i].flags, NULL, &tmp);
                qlen = tmp;
                SetLastError(GLE_SENTINEL);
                tmp = (DWORD)sizeof(out);
                eok = pB2SA(p16, sizeof(p16), b2s_flags[i].flags, out, &tmp);
                g = GetLastError();
                elen = tmp;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                if (eok) {
                    size_t sl = (elen < sizeof(out)) ? elen : sizeof(out) - 1;
                    esc_bytes((const BYTE *)out, sl, esc, sizeof(esc));
                    snprintf(ex, sizeof(ex), "qok=%d;qlen=%lu;elen=%lu;hash=0x%08lx;out=%s",
                             qok ? 1 : 0, (unsigned long)qlen, (unsigned long)elen,
                             (unsigned long)fnv1a(out, sl), esc);
                } else {
                    snprintf(ex, sizeof(ex), "qok=%d;qlen=%lu;elen=%lu;mut=%d",
                             qok ? 1 : 0, (unsigned long)qlen, (unsigned long)elen,
                             buf_mutated(out, sizeof(out)));
                }
                emit_bool(k, eok, g, ex);
            }
            probe_try_done();
        }
    }

    /* 1b. Length/padding edge payloads (0, 1, 2, 3, 54 bytes) */
    {
        struct { const char *name; const BYTE *p; DWORD n; } pls[] = {
            { "len0",  p3,  0u },
            { "len1",  p3,  1u },
            { "len2",  p3,  2u },
            { "len3",  p3,  3u },
            { "len54", p54, 54u }
        };
        static const struct { const char *name; DWORD f; } fls[] = {
            { "B64",    SW_CRYPT_STRING_BASE64 },
            { "B64NC",  SW_CRYPT_STRING_BASE64 | SW_CRYPT_STRING_NOCRLF },
            { "HEXRAW", SW_CRYPT_STRING_HEXRAW | SW_CRYPT_STRING_NOCRLF }
        };
        for (size_t p = 0; p < CNT(pls); p++) {
            for (size_t f = 0; f < CNT(fls); f++) {
                snprintf(k, sizeof(k), "b64.b2sw.%s.%s", fls[f].name, pls[p].name);
                if (!pB2SW) { emit(k, "SKIP", "-", "-"); continue; }
                WCHAR out[256];
                volatile DWORD elen = (DWORD)CNT(out), g = 0;
                volatile BOOL ok = FALSE;
                memset(out, FILL_BYTE, sizeof(out));
                probe_try_begin();
                    DWORD tmp = (DWORD)CNT(out);
                    SetLastError(GLE_SENTINEL);
                    ok = pB2SW(pls[p].p, pls[p].n, fls[f].f, out, &tmp);
                    g = GetLastError();
                    elen = tmp;
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    size_t sl = (ok && elen < CNT(out)) ? elen : 0;
                    esc_wstr(out, sl, esc, sizeof(esc));
                    snprintf(ex, sizeof(ex), "len=%lu;out=%s", (unsigned long)elen, ok ? esc : "-");
                    emit_bool(k, ok, g, ex);
                }
                probe_try_done();
            }
        }
    }

    /* 1c. CryptBinaryToStringW/A buffer-sizing and NULL-arg edge cases */
    {
        static const struct {
            const char *name; const BYTE *pb; DWORD cb; DWORD fl; int null_buf; DWORD cap; int null_pcch;
        } b2s_edge[] = {
            { "q_b64",       p3,   3u, SW_CRYPT_STRING_BASE64 | SW_CRYPT_STRING_NOCRLF, 1, 0u, 0 },
            { "exact_b64",   p3,   3u, SW_CRYPT_STRING_BASE64 | SW_CRYPT_STRING_NOCRLF, 0, 5u, 0 },
            { "short4_b64",  p3,   3u, SW_CRYPT_STRING_BASE64 | SW_CRYPT_STRING_NOCRLF, 0, 4u, 0 },
            { "short0_b64",  p3,   3u, SW_CRYPT_STRING_BASE64 | SW_CRYPT_STRING_NOCRLF, 0, 0u, 0 },
            { "short2_hex",  p3,   3u, SW_CRYPT_STRING_HEXRAW | SW_CRYPT_STRING_NOCRLF, 0, 2u, 0 },
            { "null_pb_cb0", NULL, 0u, SW_CRYPT_STRING_BASE64,                          0, 32u, 0 },
            { "null_pb_cb4", NULL, 4u, SW_CRYPT_STRING_BASE64,                          0, 32u, 0 },
            { "null_pcch",   p3,   3u, SW_CRYPT_STRING_BASE64,                          0, 32u, 1 }
        };
        for (size_t i = 0; i < CNT(b2s_edge); i++) {
            /* W */
            snprintf(k, sizeof(k), "b64.b2sw.edge.%s", b2s_edge[i].name);
            if (!pB2SW) { emit(k, "SKIP", "-", "-"); }
            else {
                WCHAR out[64];
                volatile DWORD cap = b2s_edge[i].cap, g = 0;
                volatile BOOL ok = FALSE;
                memset(out, FILL_BYTE, sizeof(out));
                probe_try_begin();
                    DWORD tmp = b2s_edge[i].cap;
                    SetLastError(GLE_SENTINEL);
                    ok = pB2SW(b2s_edge[i].pb, b2s_edge[i].cb, b2s_edge[i].fl,
                               b2s_edge[i].null_buf ? NULL : out,
                               b2s_edge[i].null_pcch ? NULL : &tmp);
                    g = GetLastError();
                    cap = tmp;
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "cch=%lu;mut=%d", (unsigned long)cap, buf_mutated(out, sizeof(out)));
                    emit_bool(k, ok, g, ex);
                }
                probe_try_done();
            }
            /* A */
            snprintf(k, sizeof(k), "b64.b2sa.edge.%s", b2s_edge[i].name);
            if (!pB2SA) { emit(k, "SKIP", "-", "-"); }
            else {
                char out[64];
                volatile DWORD cap = b2s_edge[i].cap, g = 0;
                volatile BOOL ok = FALSE;
                memset(out, FILL_BYTE, sizeof(out));
                probe_try_begin();
                    DWORD tmp = b2s_edge[i].cap;
                    SetLastError(GLE_SENTINEL);
                    ok = pB2SA(b2s_edge[i].pb, b2s_edge[i].cb, b2s_edge[i].fl,
                               b2s_edge[i].null_buf ? NULL : out,
                               b2s_edge[i].null_pcch ? NULL : &tmp);
                    g = GetLastError();
                    cap = tmp;
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "cch=%lu;mut=%d", (unsigned long)cap, buf_mutated(out, sizeof(out)));
                    emit_bool(k, ok, g, ex);
                }
                probe_try_done();
            }
        }
    }

    /* 1d. CryptStringToBinaryW & A format, whitespace, padding, error & NULL matrix */
    {
        static const struct {
            const char *name;
            const char *in;
            DWORD cch; /* 0 = auto strlen */
            DWORD flags;
        } s2b_cases[] = {
            /* Standard formats */
            { "b64_ok",          "QUJD", 0, SW_CRYPT_STRING_BASE64 },
            { "b64_pad1",        "QUI=", 0, SW_CRYPT_STRING_BASE64 },
            { "b64_pad2",        "QQ==", 0, SW_CRYPT_STRING_BASE64 },
            { "b64_ws_crlf",     "  QU\r\nJD \t\n", 0, SW_CRYPT_STRING_BASE64 },
            { "b64_nopad1",      "QUI",  0, SW_CRYPT_STRING_BASE64 },
            { "b64_nopad2",      "QQ",   0, SW_CRYPT_STRING_BASE64 },
            { "b64_1char",       "Q",    0, SW_CRYPT_STRING_BASE64 },
            { "b64_extrapad",    "QQ===", 0, SW_CRYPT_STRING_BASE64 },
            { "b64_midpad",      "Q=Q=", 0, SW_CRYPT_STRING_BASE64 },
            { "b64_badchar",     "QU!D", 0, SW_CRYPT_STRING_BASE64 },
            { "b64_empty",       "",     0, SW_CRYPT_STRING_BASE64 },
            { "b64_partial_cch", "QUJDXXXX", 4, SW_CRYPT_STRING_BASE64 },
            { "b64_strict_ws",   "QU JD", 0, SW_CRYPT_STRING_BASE64 | SW_CRYPT_STRING_STRICT },
            /* PEM headers & skip */
            { "pem_cert",
              "-----BEGIN CERTIFICATE-----\r\nQUJD\r\n-----END CERTIFICATE-----\r\n",
              0, SW_CRYPT_STRING_BASE64HEADER },
            { "pem_cert_junk",
              "JUNK_PREFIX\r\n-----BEGIN CERTIFICATE-----\r\nQUJD\r\n-----END CERTIFICATE-----\r\n",
              0, SW_CRYPT_STRING_BASE64HEADER },
            { "pem_req",
              "-----BEGIN NEW CERTIFICATE REQUEST-----\r\nQUJD\r\n-----END NEW CERTIFICATE REQUEST-----\r\n",
              0, SW_CRYPT_STRING_BASE64REQUESTHEADER },
            { "pem_crl",
              "-----BEGIN X509 CRL-----\r\nQUJD\r\n-----END X509 CRL-----\r\n",
              0, SW_CRYPT_STRING_BASE64X509CRLHEADER },
            { "b64_any_raw",     "QUJD", 0, SW_CRYPT_STRING_BASE64_ANY },
            { "b64_any_pem",
              "PRE\r\n-----BEGIN CERTIFICATE-----\r\nQUI=\r\n-----END CERTIFICATE-----\r\n",
              0, SW_CRYPT_STRING_BASE64_ANY },
            /* Hex formats */
            { "hex_ok",          "41 42 43\r\n", 0, SW_CRYPT_STRING_HEX },
            { "hex_odd",         "41 4", 0, SW_CRYPT_STRING_HEX },
            { "hex_bad",         "41 ZZ 43", 0, SW_CRYPT_STRING_HEX },
            { "hexascii_ok",     "41 42 43   ABC\r\n", 0, SW_CRYPT_STRING_HEXASCII },
            { "hexaddr_ok",      "0000\t41 42 43\r\n", 0, SW_CRYPT_STRING_HEXADDR },
            { "hexasciiaddr_ok", "0000\t41 42 43   ABC\r\n", 0, SW_CRYPT_STRING_HEXASCIIADDR },
            { "hexraw_ok",       "414243", 0, SW_CRYPT_STRING_HEXRAW },
            { "hexraw_odd",      "414", 0, SW_CRYPT_STRING_HEXRAW },
            { "hexraw_ws",       "41 42", 0, SW_CRYPT_STRING_HEXRAW },
            { "hex_any_raw",     "41 42 43", 0, SW_CRYPT_STRING_HEX_ANY },
            { "hex_any_addr",    "0000\t41 42 43   ABC\r\n", 0, SW_CRYPT_STRING_HEX_ANY },
            /* ANY autodetect */
            { "any_b64",         "QUJD", 0, SW_CRYPT_STRING_ANY },
            { "any_pem",
              "-----BEGIN CERTIFICATE-----\r\nQUJD\r\n-----END CERTIFICATE-----\r\n",
              0, SW_CRYPT_STRING_ANY },
            { "any_hex",         "41 42 43", 0, SW_CRYPT_STRING_ANY },
            { "invalid_flag",    "QUJD", 0, 0x00000099u }
        };
        for (size_t i = 0; i < CNT(s2b_cases); i++) {
            WCHAR win[256];
            size_t ilen = strlen(s2b_cases[i].in);
            for (size_t j = 0; j <= ilen && j < CNT(win); j++) win[j] = (WCHAR)(unsigned char)s2b_cases[i].in[j];
            /* W */
            snprintf(k, sizeof(k), "b64.s2bw.%s", s2b_cases[i].name);
            if (!pS2BW) { emit(k, "SKIP", "-", "-"); }
            else {
                BYTE out[64];
                volatile DWORD cb = (DWORD)sizeof(out), sk = SENT_U32, fl = SENT_U32, g = 0;
                volatile BOOL ok = FALSE;
                memset(out, FILL_BYTE, sizeof(out));
                probe_try_begin();
                    DWORD tcb = (DWORD)sizeof(out), tsk = SENT_U32, tfl = SENT_U32;
                    SetLastError(GLE_SENTINEL);
                    ok = pS2BW(win, s2b_cases[i].cch, s2b_cases[i].flags, out, &tcb, &tsk, &tfl);
                    g = GetLastError();
                    cb = tcb; sk = tsk; fl = tfl;
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    char hx[132];
                    hex_bytes(out, (ok && cb <= sizeof(out)) ? cb : 0, hx, sizeof(hx));
                    snprintf(ex, sizeof(ex), "cb=%lu;skip=%lu;fl=0x%lx;hex=%s",
                             (unsigned long)cb, (unsigned long)sk, (unsigned long)fl, ok ? hx : "-");
                    emit_bool(k, ok, g, ex);
                }
                probe_try_done();
            }
            /* A */
            snprintf(k, sizeof(k), "b64.s2ba.%s", s2b_cases[i].name);
            if (!pS2BA) { emit(k, "SKIP", "-", "-"); }
            else {
                BYTE out[64];
                volatile DWORD cb = (DWORD)sizeof(out), sk = SENT_U32, fl = SENT_U32, g = 0;
                volatile BOOL ok = FALSE;
                memset(out, FILL_BYTE, sizeof(out));
                probe_try_begin();
                    DWORD tcb = (DWORD)sizeof(out), tsk = SENT_U32, tfl = SENT_U32;
                    SetLastError(GLE_SENTINEL);
                    ok = pS2BA(s2b_cases[i].in, s2b_cases[i].cch, s2b_cases[i].flags, out, &tcb, &tsk, &tfl);
                    g = GetLastError();
                    cb = tcb; sk = tsk; fl = tfl;
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    char hx[132];
                    hex_bytes(out, (ok && cb <= sizeof(out)) ? cb : 0, hx, sizeof(hx));
                    snprintf(ex, sizeof(ex), "cb=%lu;skip=%lu;fl=0x%lx;hex=%s",
                             (unsigned long)cb, (unsigned long)sk, (unsigned long)fl, ok ? hx : "-");
                    emit_bool(k, ok, g, ex);
                }
                probe_try_done();
            }
        }
    }

    /* 1e. CryptStringToBinaryW & A buffer/NULL edge cases */
    {
        static const struct {
            const char *name; int null_in; int null_out; DWORD cb; int null_pcb; int null_opt;
        } s2b_edge[] = {
            { "size_query", 0, 1, 0u,  0, 0 },
            { "short2",     0, 0, 2u,  0, 0 },
            { "short0",     0, 0, 0u,  0, 0 },
            { "null_opt",   0, 0, 16u, 0, 1 },
            { "null_in",    1, 0, 16u, 0, 0 },
            { "null_pcb",   0, 0, 16u, 1, 0 }
        };
        for (size_t i = 0; i < CNT(s2b_edge); i++) {
            snprintf(k, sizeof(k), "b64.s2bw.edge.%s", s2b_edge[i].name);
            if (!pS2BW) { emit(k, "SKIP", "-", "-"); }
            else {
                BYTE out[32];
                volatile DWORD cb = s2b_edge[i].cb, sk = SENT_U32, fl = SENT_U32, g = 0;
                volatile BOOL ok = FALSE;
                memset(out, FILL_BYTE, sizeof(out));
                probe_try_begin();
                    DWORD tcb = s2b_edge[i].cb, tsk = SENT_U32, tfl = SENT_U32;
                    SetLastError(GLE_SENTINEL);
                    ok = pS2BW(s2b_edge[i].null_in ? NULL : L"QUJD", 0, SW_CRYPT_STRING_BASE64,
                               s2b_edge[i].null_out ? NULL : out,
                               s2b_edge[i].null_pcb ? NULL : &tcb,
                               s2b_edge[i].null_opt ? NULL : &tsk,
                               s2b_edge[i].null_opt ? NULL : &tfl);
                    g = GetLastError();
                    cb = tcb; sk = tsk; fl = tfl;
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "cb=%lu;skip=%lu;fl=0x%lx;mut=%d",
                             (unsigned long)cb, (unsigned long)sk, (unsigned long)fl,
                             buf_mutated(out, sizeof(out)));
                    emit_bool(k, ok, g, ex);
                }
                probe_try_done();
            }
            snprintf(k, sizeof(k), "b64.s2ba.edge.%s", s2b_edge[i].name);
            if (!pS2BA) { emit(k, "SKIP", "-", "-"); }
            else {
                BYTE out[32];
                volatile DWORD cb = s2b_edge[i].cb, sk = SENT_U32, fl = SENT_U32, g = 0;
                volatile BOOL ok = FALSE;
                memset(out, FILL_BYTE, sizeof(out));
                probe_try_begin();
                    DWORD tcb = s2b_edge[i].cb, tsk = SENT_U32, tfl = SENT_U32;
                    SetLastError(GLE_SENTINEL);
                    ok = pS2BA(s2b_edge[i].null_in ? NULL : "QUJD", 0, SW_CRYPT_STRING_BASE64,
                               s2b_edge[i].null_out ? NULL : out,
                               s2b_edge[i].null_pcb ? NULL : &tcb,
                               s2b_edge[i].null_opt ? NULL : &tsk,
                               s2b_edge[i].null_opt ? NULL : &tfl);
                    g = GetLastError();
                    cb = tcb; sk = tsk; fl = tfl;
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "cb=%lu;skip=%lu;fl=0x%lx;mut=%d",
                             (unsigned long)cb, (unsigned long)sk, (unsigned long)fl,
                             buf_mutated(out, sizeof(out)));
                    emit_bool(k, ok, g, ex);
                }
                probe_try_done();
            }
        }
    }
}

/* =========================================================================
 * Section 2: ASN.1 Encoding/Decoding (crypt32.dll)
 * ========================================================================= */
typedef BOOL (WINAPI *fn_CryptEncodeObjectEx)(DWORD, LPCSTR, const void *, DWORD, void *, void *, DWORD *);
typedef BOOL (WINAPI *fn_CryptDecodeObjectEx)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, void *, void *, DWORD *);

static int asn1_encode_buf(fn_CryptEncodeObjectEx pEnc, LPCSTR stype, const void *pv,
                           BYTE *der, DWORD *cb, DWORD *gle_out, DWORD *exc_out)
{
    volatile BOOL ok = FALSE;
    volatile DWORD g = 0, tcb = *cb;
    int r = 0;
    *exc_out = 0;
    probe_try_begin();
        DWORD tmp = tcb;
        SetLastError(GLE_SENTINEL);
        ok = pEnc(SW_X509_ASN_ENCODING, stype, pv, 0, NULL, der, &tmp);
        g = GetLastError();
        tcb = tmp;
    probe_try_end();
    if (_exc) { *exc_out = _exc_code; r = -1; }
    else { *cb = tcb; *gle_out = g; r = ok ? 1 : 0; }
    probe_try_done();
    return r;
}

static void probe_sec2_asn1(void)
{
    fn_CryptEncodeObjectEx pEnc = (fn_CryptEncodeObjectEx)gpa(L"crypt32.dll", "CryptEncodeObjectEx");
    fn_CryptDecodeObjectEx pDec = (fn_CryptDecodeObjectEx)gpa(L"crypt32.dll", "CryptDecodeObjectEx");
    char k[128], ex[512], hx[256];
    BYTE der[1024], dec[2048];

    /* 2a. X509_INTEGER round-trip */
    {
        static const struct { const char *name; int32_t v; } ivals[] = {
            { "zero", 0 }, { "one", 1 }, { "p127", 127 }, { "p128", 128 },
            { "m1", -1 }, { "m128", -128 }, { "m129", -129 },
            { "imax", 0x7FFFFFFF }, { "imin", (int32_t)0x80000000u }
        };
        for (size_t i = 0; i < CNT(ivals); i++) {
            int32_t val = ivals[i].v, dval = 0x12345678;
            DWORD cb = sizeof(der), dcb = sizeof(dval), g = 0, ec = 0;
            snprintf(k, sizeof(k), "asn1.int.enc.%s", ivals[i].name);
            if (!pEnc || !pDec) {
                emit(k, "SKIP", "-", "-");
                snprintf(k, sizeof(k), "asn1.int.dec.%s", ivals[i].name);
                emit(k, "SKIP", "-", "-");
                continue;
            }
            int er = asn1_encode_buf(pEnc, SW_X509_INTEGER, &val, der, &cb, &g, &ec);
            BOOL ok = (er == 1);
            if (er < 0) emit_exc(k, ec);
            else {
                hex_bytes(der, ok && cb <= 64 ? cb : 0, hx, sizeof(hx));
                snprintf(ex, sizeof(ex), "cb=%lu;der=%s", (unsigned long)cb, ok ? hx : "-");
                emit_bool(k, ok, g, ex);
            }

            snprintf(k, sizeof(k), "asn1.int.dec.%s", ivals[i].name);
            volatile BOOL dok = FALSE;
            volatile DWORD dg = 0, tdcb = dcb;
            probe_try_begin();
                DWORD tmp = dcb;
                SetLastError(GLE_SENTINEL);
                dok = pDec(SW_X509_ASN_ENCODING, SW_X509_INTEGER, der, ok ? cb : 0, 0, NULL, &dval, &tmp);
                dg = GetLastError();
                tdcb = tmp;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "cb=%lu;val=%" PRId32 ";match=%d",
                         (unsigned long)tdcb, dval, (dok && dval == val) ? 1 : 0);
                emit_bool(k, dok, dg, ex);
            }
            probe_try_done();
        }
    }

    /* 2b. X509_MULTI_BYTE_INTEGER round-trip */
    {
        static const BYTE mb0[] = { 0x00 };
        static const BYTE mb1[] = { 0x7F };
        static const BYTE mb2[] = { 0x80, 0x00 };
        static const BYTE mb3[] = { 0x01, 0x02, 0x03, 0x04, 0x00 };
        static const BYTE mb4[] = { 0xFE, 0xFF };
        static const struct { const char *name; const BYTE *b; DWORD n; } mbs[] = {
            { "z", mb0, 1 }, { "p7f", mb1, 1 }, { "p80", mb2, 2 },
            { "pos5", mb3, 5 }, { "neg2", mb4, 2 }
        };
        for (size_t i = 0; i < CNT(mbs); i++) {
            SW_CRYPTOAPI_BLOB in = { mbs[i].n, (BYTE *)mbs[i].b };
            DWORD cb = sizeof(der), g = 0, ec = 0;
            snprintf(k, sizeof(k), "asn1.mbint.enc.%s", mbs[i].name);
            if (!pEnc || !pDec) { emit(k, "SKIP", "-", "-"); snprintf(k, sizeof(k), "asn1.mbint.dec.%s", mbs[i].name); emit(k, "SKIP", "-", "-"); continue; }
            int er = asn1_encode_buf(pEnc, SW_X509_MULTI_BYTE_INTEGER, &in, der, &cb, &g, &ec);
            BOOL ok = (er == 1);
            if (er < 0) emit_exc(k, ec);
            else {
                hex_bytes(der, ok && cb <= 64 ? cb : 0, hx, sizeof(hx));
                snprintf(ex, sizeof(ex), "cb=%lu;der=%s", (unsigned long)cb, ok ? hx : "-");
                emit_bool(k, ok, g, ex);
            }

            snprintf(k, sizeof(k), "asn1.mbint.dec.%s", mbs[i].name);
            volatile BOOL dok = FALSE;
            volatile DWORD dg = 0;
            memset(dec, 0, sizeof(dec));
            probe_try_begin();
                DWORD tmp = sizeof(dec);
                SetLastError(GLE_SENTINEL);
                dok = pDec(SW_X509_ASN_ENCODING, SW_X509_MULTI_BYTE_INTEGER, der, ok ? cb : 0, 0, NULL, dec, &tmp);
                dg = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                const SW_CRYPTOAPI_BLOB *db = (const SW_CRYPTOAPI_BLOB *)dec;
                hex_bytes(dok && db->pbData ? db->pbData : NULL,
                          (dok && db->pbData && db->cbData <= 32) ? db->cbData : 0, hx, sizeof(hx));
                snprintf(ex, sizeof(ex), "dlen=%lu;hex=%s",
                         dok ? (unsigned long)db->cbData : 0ul, dok ? hx : "-");
                emit_bool(k, dok, dg, ex);
            }
            probe_try_done();
        }
    }

    /* 2c. X509_OCTET_STRING round-trip (0, 7, 130 bytes for long-form DER length) */
    {
        BYTE long130[130];
        for (size_t i = 0; i < sizeof(long130); i++) long130[i] = (BYTE)(i & 0xFFu);
        static const BYTE oct7[] = "Titania";
        struct { const char *name; const BYTE *b; DWORD n; } octs[] = {
            { "empty", oct7, 0u }, { "short7", oct7, 7u }, { "long130", long130, 130u }
        };
        for (size_t i = 0; i < CNT(octs); i++) {
            SW_CRYPTOAPI_BLOB in = { octs[i].n, (BYTE *)octs[i].b };
            DWORD cb = sizeof(der), g = 0, ec = 0;
            snprintf(k, sizeof(k), "asn1.octet.enc.%s", octs[i].name);
            if (!pEnc || !pDec) { emit(k, "SKIP", "-", "-"); snprintf(k, sizeof(k), "asn1.octet.dec.%s", octs[i].name); emit(k, "SKIP", "-", "-"); continue; }
            int er = asn1_encode_buf(pEnc, SW_X509_OCTET_STRING, &in, der, &cb, &g, &ec);
            BOOL ok = (er == 1);
            if (er < 0) emit_exc(k, ec);
            else {
                snprintf(ex, sizeof(ex), "cb=%lu;b0=0x%02x;b1=0x%02x;hash=0x%08lx",
                         (unsigned long)cb, ok && cb > 0 ? der[0] : 0u, ok && cb > 1 ? der[1] : 0u,
                         ok ? (unsigned long)fnv1a(der, cb) : 0ul);
                emit_bool(k, ok, g, ex);
            }

            snprintf(k, sizeof(k), "asn1.octet.dec.%s", octs[i].name);
            volatile BOOL dok = FALSE;
            volatile DWORD dg = 0;
            memset(dec, 0, sizeof(dec));
            probe_try_begin();
                DWORD tmp = sizeof(dec);
                SetLastError(GLE_SENTINEL);
                dok = pDec(SW_X509_ASN_ENCODING, SW_X509_OCTET_STRING, der, ok ? cb : 0, 0, NULL, dec, &tmp);
                dg = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                const SW_CRYPTOAPI_BLOB *db = (const SW_CRYPTOAPI_BLOB *)dec;
                int eq = (dok && db->cbData == octs[i].n &&
                          (octs[i].n == 0 || (db->pbData && memcmp(db->pbData, octs[i].b, octs[i].n) == 0)));
                snprintf(ex, sizeof(ex), "dlen=%lu;match=%d", dok ? (unsigned long)db->cbData : 0ul, eq);
                emit_bool(k, dok, dg, ex);
            }
            probe_try_done();
        }
    }

    /* 2d. X509_NAME & X509_UNICODE_NAME (also keep encoded name DER for X509_CERT_TO_BE_SIGNED) */
    BYTE saved_name_der[256];
    DWORD saved_name_cb = 0;
    {
        char cn_a[] = "Titania", o_a[] = "Sweep13", c_a[] = "US";
        SW_CERT_RDN_ATTR a1 = { "2.5.4.3", SW_CERT_RDN_PRINTABLE_STRING, { 7u, (BYTE *)cn_a } };
        SW_CERT_RDN_ATTR a2 = { "2.5.4.10", SW_CERT_RDN_PRINTABLE_STRING, { 7u, (BYTE *)o_a } };
        SW_CERT_RDN_ATTR a3 = { "2.5.4.6", SW_CERT_RDN_PRINTABLE_STRING, { 2u, (BYTE *)c_a } };
        SW_CERT_RDN rdn1[1] = { { 1u, &a1 } };
        SW_CERT_RDN rdn3[3] = { { 1u, &a3 }, { 1u, &a2 }, { 1u, &a1 } };
        SW_CERT_NAME_INFO n_cases[3] = {
            { 1u, rdn1 }, { 3u, rdn3 }, { 0u, NULL }
        };
        static const char *const n_names[3] = { "single", "multi", "empty" };
        for (size_t i = 0; i < 3; i++) {
            DWORD cb = sizeof(der), g = 0, ec = 0;
            snprintf(k, sizeof(k), "asn1.name.enc.%s", n_names[i]);
            if (!pEnc || !pDec) { emit(k, "SKIP", "-", "-"); snprintf(k, sizeof(k), "asn1.name.dec.%s", n_names[i]); emit(k, "SKIP", "-", "-"); continue; }
            int er = asn1_encode_buf(pEnc, SW_X509_NAME, &n_cases[i], der, &cb, &g, &ec);
            BOOL ok = (er == 1);
            if (ok && i == 0 && cb <= sizeof(saved_name_der)) {
                memcpy(saved_name_der, der, cb);
                saved_name_cb = cb;
            }
            if (er < 0) emit_exc(k, ec);
            else {
                hex_bytes(der, ok && cb <= 64 ? cb : 0, hx, sizeof(hx));
                snprintf(ex, sizeof(ex), "cb=%lu;der=%s", (unsigned long)cb, ok ? hx : "-");
                emit_bool(k, ok, g, ex);
            }

            snprintf(k, sizeof(k), "asn1.name.dec.%s", n_names[i]);
            volatile BOOL dok = FALSE;
            volatile DWORD dg = 0;
            memset(dec, 0, sizeof(dec));
            probe_try_begin();
                DWORD tmp = sizeof(dec);
                SetLastError(GLE_SENTINEL);
                dok = pDec(SW_X509_ASN_ENCODING, SW_X509_NAME, der, ok ? cb : 0, 0, NULL, dec, &tmp);
                dg = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                const SW_CERT_NAME_INFO *dn = (const SW_CERT_NAME_INFO *)dec;
                const char *oid0 = (dok && dn->cRDN > 0 && dn->rgRDN[0].cRDNAttr > 0 &&
                                    dn->rgRDN[0].rgRDNAttr[0].pszObjId)
                                   ? dn->rgRDN[0].rgRDNAttr[0].pszObjId : "-";
                snprintf(ex, sizeof(ex), "crdn=%lu;oid0=%s", dok ? (unsigned long)dn->cRDN : 0ul, oid0);
                emit_bool(k, dok, dg, ex);
            }
            probe_try_done();
        }

        /* X509_UNICODE_NAME */
        WCHAR cn_w[] = L"Titania", c_w[] = L"US";
        SW_CERT_RDN_ATTR u1 = { "2.5.4.3", SW_CERT_RDN_PRINTABLE_STRING, { 14u, (BYTE *)cn_w } };
        SW_CERT_RDN_ATTR u2 = { "2.5.4.6", SW_CERT_RDN_PRINTABLE_STRING, { 4u, (BYTE *)c_w } };
        SW_CERT_RDN urdn1[1] = { { 1u, &u1 } };
        SW_CERT_RDN urdn2[2] = { { 1u, &u2 }, { 1u, &u1 } };
        SW_CERT_NAME_INFO u_cases[3] = { { 1u, urdn1 }, { 2u, urdn2 }, { 0u, NULL } };
        for (size_t i = 0; i < 3; i++) {
            DWORD cb = sizeof(der), g = 0, ec = 0;
            snprintf(k, sizeof(k), "asn1.uname.enc.%s", n_names[i]);
            if (!pEnc || !pDec) { emit(k, "SKIP", "-", "-"); snprintf(k, sizeof(k), "asn1.uname.dec.%s", n_names[i]); emit(k, "SKIP", "-", "-"); continue; }
            int er = asn1_encode_buf(pEnc, SW_X509_UNICODE_NAME, &u_cases[i], der, &cb, &g, &ec);
            BOOL ok = (er == 1);
            if (er < 0) emit_exc(k, ec);
            else {
                hex_bytes(der, ok && cb <= 64 ? cb : 0, hx, sizeof(hx));
                snprintf(ex, sizeof(ex), "cb=%lu;der=%s", (unsigned long)cb, ok ? hx : "-");
                emit_bool(k, ok, g, ex);
            }

            snprintf(k, sizeof(k), "asn1.uname.dec.%s", n_names[i]);
            volatile BOOL dok = FALSE;
            volatile DWORD dg = 0;
            memset(dec, 0, sizeof(dec));
            probe_try_begin();
                DWORD tmp = sizeof(dec);
                SetLastError(GLE_SENTINEL);
                dok = pDec(SW_X509_ASN_ENCODING, SW_X509_UNICODE_NAME, der, ok ? cb : 0, 0, NULL, dec, &tmp);
                dg = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                const SW_CERT_NAME_INFO *dn = (const SW_CERT_NAME_INFO *)dec;
                char v0[64];
                if (dok && dn->cRDN > 0 && dn->rgRDN[0].cRDNAttr > 0 && dn->rgRDN[0].rgRDNAttr[0].Value.pbData) {
                    const SW_CRYPTOAPI_BLOB *vb = &dn->rgRDN[0].rgRDNAttr[0].Value;
                    esc_wstr((const WCHAR *)vb->pbData, vb->cbData / sizeof(WCHAR), v0, sizeof(v0));
                } else snprintf(v0, sizeof(v0), "-");
                snprintf(ex, sizeof(ex), "crdn=%lu;v0=%s", dok ? (unsigned long)dn->cRDN : 0ul, v0);
                emit_bool(k, dok, dg, ex);
            }
            probe_try_done();
        }
    }

    /* 2e. X509_BASIC_CONSTRAINTS2 (keep CA DER for TBS cert extension) */
    BYTE saved_bc_der[64];
    DWORD saved_bc_cb = 0;
    {
        static const struct { const char *name; SW_CERT_BASIC_CONSTRAINTS2_INFO bc; } bcs[] = {
            { "end_entity", { FALSE, FALSE, 0u } },
            { "ca_nolim",   { TRUE,  FALSE, 0u } },
            { "ca_path3",   { TRUE,  TRUE,  3u } }
        };
        for (size_t i = 0; i < CNT(bcs); i++) {
            DWORD cb = sizeof(der), g = 0, ec = 0;
            snprintf(k, sizeof(k), "asn1.bc2.enc.%s", bcs[i].name);
            if (!pEnc || !pDec) { emit(k, "SKIP", "-", "-"); snprintf(k, sizeof(k), "asn1.bc2.dec.%s", bcs[i].name); emit(k, "SKIP", "-", "-"); continue; }
            int er = asn1_encode_buf(pEnc, SW_X509_BASIC_CONSTRAINTS2, &bcs[i].bc, der, &cb, &g, &ec);
            BOOL ok = (er == 1);
            if (ok && i == 2 && cb <= sizeof(saved_bc_der)) {
                memcpy(saved_bc_der, der, cb);
                saved_bc_cb = cb;
            }
            if (er < 0) emit_exc(k, ec);
            else {
                hex_bytes(der, ok && cb <= 32 ? cb : 0, hx, sizeof(hx));
                snprintf(ex, sizeof(ex), "cb=%lu;der=%s", (unsigned long)cb, ok ? hx : "-");
                emit_bool(k, ok, g, ex);
            }

            snprintf(k, sizeof(k), "asn1.bc2.dec.%s", bcs[i].name);
            SW_CERT_BASIC_CONSTRAINTS2_INFO dbc;
            memset(&dbc, 0, sizeof(dbc));
            volatile BOOL dok = FALSE;
            volatile DWORD dg = 0;
            probe_try_begin();
                DWORD tmp = sizeof(dbc);
                SetLastError(GLE_SENTINEL);
                dok = pDec(SW_X509_ASN_ENCODING, SW_X509_BASIC_CONSTRAINTS2, der, ok ? cb : 0, 0, NULL, &dbc, &tmp);
                dg = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "ca=%d;haslim=%d;lim=%lu",
                         dbc.fCA ? 1 : 0, dbc.fPathLenConstraint ? 1 : 0,
                         (unsigned long)dbc.dwPathLenConstraint);
                emit_bool(k, dok, dg, ex);
            }
            probe_try_done();
        }
    }

    /* 2f. X509_ENHANCED_KEY_USAGE */
    {
        LPSTR oids1[1] = { "1.3.6.1.5.5.7.3.1" };
        LPSTR oids2[2] = { "1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2" };
        SW_CERT_ENHKEY_USAGE ekus[3] = {
            { 1u, oids1 }, { 2u, oids2 }, { 0u, NULL }
        };
        static const char *const enames[3] = { "one", "two", "empty" };
        for (size_t i = 0; i < 3; i++) {
            DWORD cb = sizeof(der), g = 0, ec = 0;
            snprintf(k, sizeof(k), "asn1.eku.enc.%s", enames[i]);
            if (!pEnc || !pDec) { emit(k, "SKIP", "-", "-"); snprintf(k, sizeof(k), "asn1.eku.dec.%s", enames[i]); emit(k, "SKIP", "-", "-"); continue; }
            int er = asn1_encode_buf(pEnc, SW_X509_ENHANCED_KEY_USAGE, &ekus[i], der, &cb, &g, &ec);
            BOOL ok = (er == 1);
            if (er < 0) emit_exc(k, ec);
            else {
                hex_bytes(der, ok && cb <= 64 ? cb : 0, hx, sizeof(hx));
                snprintf(ex, sizeof(ex), "cb=%lu;der=%s", (unsigned long)cb, ok ? hx : "-");
                emit_bool(k, ok, g, ex);
            }

            snprintf(k, sizeof(k), "asn1.eku.dec.%s", enames[i]);
            volatile BOOL dok = FALSE;
            volatile DWORD dg = 0;
            memset(dec, 0, sizeof(dec));
            probe_try_begin();
                DWORD tmp = sizeof(dec);
                SetLastError(GLE_SENTINEL);
                dok = pDec(SW_X509_ASN_ENCODING, SW_X509_ENHANCED_KEY_USAGE, der, ok ? cb : 0, 0, NULL, dec, &tmp);
                dg = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                const SW_CERT_ENHKEY_USAGE *de = (const SW_CERT_ENHKEY_USAGE *)dec;
                const char *o0 = (dok && de->cUsageIdentifier > 0 && de->rgpszUsageIdentifier[0])
                                 ? de->rgpszUsageIdentifier[0] : "-";
                snprintf(ex, sizeof(ex), "cnt=%lu;o0=%s", dok ? (unsigned long)de->cUsageIdentifier : 0ul, o0);
                emit_bool(k, dok, dg, ex);
            }
            probe_try_done();
        }
    }

    /* 2g. X509_KEY_USAGE */
    {
        static const BYTE ku1[] = { 0x80 };
        static const BYTE ku2[] = { 0xA0 };
        static const BYTE ku3[] = { 0x86, 0x01 };
        SW_CRYPT_BIT_BLOB kus[3] = {
            { 1u, (BYTE *)ku1, 7u }, { 1u, (BYTE *)ku2, 5u }, { 2u, (BYTE *)ku3, 0u }
        };
        static const char *const knames[3] = { "digsig", "ds_ke", "two_byte" };
        for (size_t i = 0; i < 3; i++) {
            DWORD cb = sizeof(der), g = 0, ec = 0;
            snprintf(k, sizeof(k), "asn1.ku.enc.%s", knames[i]);
            if (!pEnc || !pDec) { emit(k, "SKIP", "-", "-"); snprintf(k, sizeof(k), "asn1.ku.dec.%s", knames[i]); emit(k, "SKIP", "-", "-"); continue; }
            int er = asn1_encode_buf(pEnc, SW_X509_KEY_USAGE, &kus[i], der, &cb, &g, &ec);
            BOOL ok = (er == 1);
            if (er < 0) emit_exc(k, ec);
            else {
                hex_bytes(der, ok && cb <= 32 ? cb : 0, hx, sizeof(hx));
                snprintf(ex, sizeof(ex), "cb=%lu;der=%s", (unsigned long)cb, ok ? hx : "-");
                emit_bool(k, ok, g, ex);
            }

            snprintf(k, sizeof(k), "asn1.ku.dec.%s", knames[i]);
            volatile BOOL dok = FALSE;
            volatile DWORD dg = 0;
            memset(dec, 0, sizeof(dec));
            probe_try_begin();
                DWORD tmp = sizeof(dec);
                SetLastError(GLE_SENTINEL);
                dok = pDec(SW_X509_ASN_ENCODING, SW_X509_KEY_USAGE, der, ok ? cb : 0, 0, NULL, dec, &tmp);
                dg = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                const SW_CRYPT_BIT_BLOB *db = (const SW_CRYPT_BIT_BLOB *)dec;
                hex_bytes(dok && db->pbData ? db->pbData : NULL,
                          (dok && db->pbData && db->cbData <= 16) ? db->cbData : 0, hx, sizeof(hx));
                snprintf(ex, sizeof(ex), "cb=%lu;unused=%lu;hex=%s",
                         dok ? (unsigned long)db->cbData : 0ul,
                         dok ? (unsigned long)db->cUnusedBits : 0ul, dok ? hx : "-");
                emit_bool(k, dok, dg, ex);
            }
            probe_try_done();
        }
    }

    /* 2h. X509_ALTERNATE_NAME */
    {
        WCHAR dns[] = L"example.com", mail[] = L"a@b.c", url[] = L"https://example.com";
        BYTE ip4[4] = { 127, 0, 0, 1 };
        SW_CERT_ALT_NAME_ENTRY e_dns, e_mail, e_url, e_ip, e_pair[2];
        memset(&e_dns, 0, sizeof(e_dns));   e_dns.dwAltNameChoice = SW_CERT_ALT_NAME_DNS_NAME;    e_dns.u.pwszDNSName = dns;
        memset(&e_mail, 0, sizeof(e_mail)); e_mail.dwAltNameChoice = SW_CERT_ALT_NAME_RFC822_NAME; e_mail.u.pwszRfc822Name = mail;
        memset(&e_url, 0, sizeof(e_url));   e_url.dwAltNameChoice = SW_CERT_ALT_NAME_URL;         e_url.u.pwszURL = url;
        memset(&e_ip, 0, sizeof(e_ip));     e_ip.dwAltNameChoice = SW_CERT_ALT_NAME_IP_ADDRESS;   e_ip.u.IPAddress.cbData = 4u; e_ip.u.IPAddress.pbData = ip4;
        e_pair[0] = e_dns; e_pair[1] = e_ip;

        SW_CERT_ALT_NAME_INFO alts[5] = {
            { 1u, &e_dns }, { 1u, &e_mail }, { 1u, &e_url }, { 1u, &e_ip }, { 2u, e_pair }
        };
        static const char *const anames[5] = { "dns", "rfc822", "url", "ip4", "pair" };
        for (size_t i = 0; i < 5; i++) {
            DWORD cb = sizeof(der), g = 0, ec = 0;
            snprintf(k, sizeof(k), "asn1.alt.enc.%s", anames[i]);
            if (!pEnc || !pDec) { emit(k, "SKIP", "-", "-"); snprintf(k, sizeof(k), "asn1.alt.dec.%s", anames[i]); emit(k, "SKIP", "-", "-"); continue; }
            int er = asn1_encode_buf(pEnc, SW_X509_ALTERNATE_NAME, &alts[i], der, &cb, &g, &ec);
            BOOL ok = (er == 1);
            if (er < 0) emit_exc(k, ec);
            else {
                hex_bytes(der, ok && cb <= 64 ? cb : 0, hx, sizeof(hx));
                snprintf(ex, sizeof(ex), "cb=%lu;der=%s", (unsigned long)cb, ok ? hx : "-");
                emit_bool(k, ok, g, ex);
            }

            snprintf(k, sizeof(k), "asn1.alt.dec.%s", anames[i]);
            volatile BOOL dok = FALSE;
            volatile DWORD dg = 0;
            memset(dec, 0, sizeof(dec));
            probe_try_begin();
                DWORD tmp = sizeof(dec);
                SetLastError(GLE_SENTINEL);
                dok = pDec(SW_X509_ASN_ENCODING, SW_X509_ALTERNATE_NAME, der, ok ? cb : 0, 0, NULL, dec, &tmp);
                dg = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                const SW_CERT_ALT_NAME_INFO *da = (const SW_CERT_ALT_NAME_INFO *)dec;
                DWORD ch0 = (dok && da->cAltEntry > 0) ? da->rgAltEntry[0].dwAltNameChoice : 0u;
                snprintf(ex, sizeof(ex), "cnt=%lu;ch0=%lu", dok ? (unsigned long)da->cAltEntry : 0ul, (unsigned long)ch0);
                emit_bool(k, dok, dg, ex);
            }
            probe_try_done();
        }
    }

    /* 2i. X509_CERT_TO_BE_SIGNED (v1 & v3 with extension) */
    {
        BYTE serial[4] = { 0x04, 0x03, 0x02, 0x01 };
        BYTE der_null[2] = { 0x05, 0x00 };
        BYTE pubkey[16] = { 0x30, 0x0E, 0x02, 0x07, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x02, 0x03, 0x01, 0x00, 0x01 };
        SW_CERT_EXTENSION ext;
        memset(&ext, 0, sizeof(ext));
        ext.pszObjId = "2.5.29.19";
        ext.fCritical = TRUE;
        ext.Value.cbData = saved_bc_cb;
        ext.Value.pbData = saved_bc_der;

        for (int ver = 0; ver < 2; ver++) {
            SW_CERT_INFO ci;
            memset(&ci, 0, sizeof(ci));
            ci.dwVersion = (ver == 0) ? 0u : 2u; /* CERT_V1 vs CERT_V3 */
            ci.SerialNumber.cbData = sizeof(serial);
            ci.SerialNumber.pbData = serial;
            ci.SignatureAlgorithm.pszObjId = "1.2.840.113549.1.1.11";
            ci.SignatureAlgorithm.Parameters.cbData = sizeof(der_null);
            ci.SignatureAlgorithm.Parameters.pbData = der_null;
            ci.Issuer.cbData = saved_name_cb;
            ci.Issuer.pbData = saved_name_der;
            ci.Subject.cbData = saved_name_cb;
            ci.Subject.pbData = saved_name_der;
            /* Fixed deterministic timestamps: 2025-01-01T00:00:00Z -> 2026-01-01T00:00:00Z */
            ci.NotBefore.dwLowDateTime = 0x935E8000u; ci.NotBefore.dwHighDateTime = 0x01DB5BDFu;
            ci.NotAfter.dwLowDateTime  = 0xC9E18000u; ci.NotAfter.dwHighDateTime  = 0x01DC7AC7u;
            ci.SubjectPublicKeyInfo.Algorithm.pszObjId = "1.2.840.113549.1.1.1";
            ci.SubjectPublicKeyInfo.Algorithm.Parameters.cbData = sizeof(der_null);
            ci.SubjectPublicKeyInfo.Algorithm.Parameters.pbData = der_null;
            ci.SubjectPublicKeyInfo.PublicKey.cbData = sizeof(pubkey);
            ci.SubjectPublicKeyInfo.PublicKey.pbData = pubkey;
            if (ver == 1 && saved_bc_cb > 0) {
                ci.cExtension = 1u;
                ci.rgExtension = &ext;
            }

            DWORD cb = sizeof(der), g = 0, ec = 0;
            snprintf(k, sizeof(k), "asn1.tbs.enc.%s", ver == 0 ? "v1" : "v3");
            if (!pEnc || !pDec) { emit(k, "SKIP", "-", "-"); snprintf(k, sizeof(k), "asn1.tbs.dec.%s", ver == 0 ? "v1" : "v3"); emit(k, "SKIP", "-", "-"); continue; }
            int er = asn1_encode_buf(pEnc, SW_X509_CERT_TO_BE_SIGNED, &ci, der, &cb, &g, &ec);
            BOOL ok = (er == 1);
            if (er < 0) emit_exc(k, ec);
            else {
                snprintf(ex, sizeof(ex), "cb=%lu;hash=0x%08lx", (unsigned long)cb, ok ? (unsigned long)fnv1a(der, cb) : 0ul);
                emit_bool(k, ok, g, ex);
            }

            snprintf(k, sizeof(k), "asn1.tbs.dec.%s", ver == 0 ? "v1" : "v3");
            volatile BOOL dok = FALSE;
            volatile DWORD dg = 0;
            memset(dec, 0, sizeof(dec));
            probe_try_begin();
                DWORD tmp = sizeof(dec);
                SetLastError(GLE_SENTINEL);
                dok = pDec(SW_X509_ASN_ENCODING, SW_X509_CERT_TO_BE_SIGNED, der, ok ? cb : 0, 0, NULL, dec, &tmp);
                dg = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                const SW_CERT_INFO *dci = (const SW_CERT_INFO *)dec;
                snprintf(ex, sizeof(ex), "ver=%lu;serlen=%lu;cext=%lu;nb_hi=0x%08lx",
                         dok ? (unsigned long)dci->dwVersion : 0ul,
                         dok ? (unsigned long)dci->SerialNumber.cbData : 0ul,
                         dok ? (unsigned long)dci->cExtension : 0ul,
                         dok ? (unsigned long)dci->NotBefore.dwHighDateTime : 0ul);
                emit_bool(k, dok, dg, ex);
            }
            probe_try_done();
        }
    }

    /* 2j. CRYPT_ENCODE_ALLOC_FLAG & CRYPT_DECODE_ALLOC_FLAG round-trip */
    {
        int32_t v42 = 42;
        BYTE oct3[] = { 1, 2, 3 };
        SW_CRYPTOAPI_BLOB b3 = { 3u, oct3 };
        SW_CERT_BASIC_CONSTRAINTS2_INFO bc = { TRUE, TRUE, 1u };
        struct { const char *name; LPCSTR stype; const void *pv; } allocs[] = {
            { "int",   SW_X509_INTEGER,            &v42 },
            { "octet", SW_X509_OCTET_STRING,       &b3 },
            { "bc2",   SW_X509_BASIC_CONSTRAINTS2, &bc }
        };
        for (size_t i = 0; i < CNT(allocs); i++) {
            BYTE *enc_p = NULL;
            void *dec_p = NULL;
            volatile DWORD ecb = 0, dcb = 0, eg = 0, dg = 0;
            volatile BOOL eok = FALSE, dok = FALSE;
            snprintf(k, sizeof(k), "asn1.alloc.enc.%s", allocs[i].name);
            if (!pEnc || !pDec) { emit(k, "SKIP", "-", "-"); snprintf(k, sizeof(k), "asn1.alloc.dec.%s", allocs[i].name); emit(k, "SKIP", "-", "-"); continue; }
            probe_try_begin();
                DWORD tmp = 0;
                SetLastError(GLE_SENTINEL);
                eok = pEnc(SW_X509_ASN_ENCODING, allocs[i].stype, allocs[i].pv,
                           SW_CRYPT_ENCODE_ALLOC, NULL, &enc_p, &tmp);
                eg = GetLastError();
                ecb = tmp;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                hex_bytes(eok && enc_p ? enc_p : NULL, (eok && enc_p && ecb <= 32) ? ecb : 0, hx, sizeof(hx));
                snprintf(ex, sizeof(ex), "nonnull=%d;cb=%lu;der=%s", enc_p != NULL, (unsigned long)ecb, eok ? hx : "-");
                emit_bool(k, eok, eg, ex);
            }
            probe_try_done();

            snprintf(k, sizeof(k), "asn1.alloc.dec.%s", allocs[i].name);
            probe_try_begin();
                DWORD tmp = 0;
                SetLastError(GLE_SENTINEL);
                dok = pDec(SW_X509_ASN_ENCODING, allocs[i].stype, enc_p, eok ? ecb : 0,
                           SW_CRYPT_DECODE_ALLOC, NULL, &dec_p, &tmp);
                dg = GetLastError();
                dcb = tmp;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "nonnull=%d;cb_gt0=%d", dec_p != NULL, dcb > 0u);
                emit_bool(k, dok, dg, ex);
            }
            probe_try_done();
            if (enc_p) LocalFree(enc_p);
            if (dec_p) LocalFree(dec_p);
        }
    }

    /* 2k. ASN.1 error & edge cases (corrupt DER, unknown type, bad encoding, NULL/undersized) */
    {
        int32_t v7 = 7;
        static const BYTE good_int[]  = { 0x02, 0x01, 0x07 };
        static const BYTE trunc1[]    = { 0x02 };
        static const BYTE trunc_len[] = { 0x02, 0x05, 0x01 };
        static const BYTE wrong_tag[] = { 0x04, 0x01, 0x07 };
        static const BYTE trail_garb[]= { 0x02, 0x01, 0x07, 0xFF };
        static const BYTE bad_seq[]   = { 0x30, 0x05, 0x01, 0x01 };

        struct { const char *name; DWORD enc; LPCSTR stype; const void *pv; int null_out; DWORD cb; int null_pcb; } eerrs[] = {
            { "bad_enc0",     0u,                  SW_X509_INTEGER,     &v7,  0, 32u, 0 },
            { "bad_enc_dead", 0xDEADBEEFu,         SW_X509_INTEGER,     &v7,  0, 32u, 0 },
            { "unk_type_int", SW_X509_ASN_ENCODING,(LPCSTR)(uintptr_t)9999u, &v7, 0, 32u, 0 },
            { "unk_type_oid", SW_X509_ASN_ENCODING,"1.2.3.4.5.9999",    &v7,  0, 32u, 0 },
            { "size_query",   SW_X509_ASN_ENCODING,SW_X509_INTEGER,     &v7,  1, 0u,  0 },
            { "short1",       SW_X509_ASN_ENCODING,SW_X509_INTEGER,     &v7,  0, 1u,  0 },
            { "null_pv",      SW_X509_ASN_ENCODING,SW_X509_INTEGER,     NULL, 0, 32u, 0 },
            { "null_pcb",     SW_X509_ASN_ENCODING,SW_X509_INTEGER,     &v7,  0, 32u, 1 }
        };
        for (size_t i = 0; i < CNT(eerrs); i++) {
            snprintf(k, sizeof(k), "asn1.enc.err.%s", eerrs[i].name);
            if (!pEnc) { emit(k, "SKIP", "-", "-"); continue; }
            BYTE out[32];
            volatile DWORD cb = eerrs[i].cb, g = 0;
            volatile BOOL ok = FALSE;
            memset(out, FILL_BYTE, sizeof(out));
            probe_try_begin();
                DWORD tmp = eerrs[i].cb;
                SetLastError(GLE_SENTINEL);
                ok = pEnc(eerrs[i].enc, eerrs[i].stype, eerrs[i].pv, 0, NULL,
                          eerrs[i].null_out ? NULL : out, eerrs[i].null_pcb ? NULL : &tmp);
                g = GetLastError();
                cb = tmp;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "cb=%lu;mut=%d", (unsigned long)cb, buf_mutated(out, sizeof(out)));
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }

        struct { const char *name; DWORD enc; LPCSTR stype; const BYTE *in; DWORD in_cb; int null_out; DWORD out_cb; } derrs[] = {
            { "bad_enc0",     0u,                  SW_X509_INTEGER,           good_int,   3, 0, 64 },
            { "unk_type_int", SW_X509_ASN_ENCODING,(LPCSTR)(uintptr_t)9999u,  good_int,   3, 0, 64 },
            { "size_query",   SW_X509_ASN_ENCODING,SW_X509_INTEGER,           good_int,   3, 1, 0  },
            { "short1",       SW_X509_ASN_ENCODING,SW_X509_INTEGER,           good_int,   3, 0, 1  },
            { "empty_der",    SW_X509_ASN_ENCODING,SW_X509_INTEGER,           good_int,   0, 0, 64 },
            { "trunc1",       SW_X509_ASN_ENCODING,SW_X509_INTEGER,           trunc1,     1, 0, 64 },
            { "trunc_len",    SW_X509_ASN_ENCODING,SW_X509_INTEGER,           trunc_len,  3, 0, 64 },
            { "wrong_tag",    SW_X509_ASN_ENCODING,SW_X509_INTEGER,           wrong_tag,  3, 0, 64 },
            { "trail_garb",   SW_X509_ASN_ENCODING,SW_X509_INTEGER,           trail_garb, 4, 0, 64 },
            { "bad_seq_bc2",  SW_X509_ASN_ENCODING,SW_X509_BASIC_CONSTRAINTS2,bad_seq,    4, 0, 64 },
            { "bad_seq_tbs",  SW_X509_ASN_ENCODING,SW_X509_CERT_TO_BE_SIGNED, bad_seq,    4, 0, 256 },
            { "null_in",      SW_X509_ASN_ENCODING,SW_X509_INTEGER,           NULL,       3, 0, 64 }
        };
        for (size_t i = 0; i < CNT(derrs); i++) {
            snprintf(k, sizeof(k), "asn1.dec.err.%s", derrs[i].name);
            if (!pDec) { emit(k, "SKIP", "-", "-"); continue; }
            BYTE out[256];
            volatile DWORD cb = derrs[i].out_cb, g = 0;
            volatile BOOL ok = FALSE;
            memset(out, FILL_BYTE, sizeof(out));
            probe_try_begin();
                DWORD tmp = derrs[i].out_cb;
                SetLastError(GLE_SENTINEL);
                ok = pDec(derrs[i].enc, derrs[i].stype, derrs[i].in, derrs[i].in_cb, 0, NULL,
                          derrs[i].null_out ? NULL : out, &tmp);
                g = GetLastError();
                cb = tmp;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "cb=%lu;mut=%d", (unsigned long)cb, buf_mutated(out, sizeof(out)));
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }
    }
}

/* =========================================================================
 * Section 3: NT Compression (ntdll.dll)
 * ========================================================================= */
static void probe_sec3_compression(void)
{
    typedef SW_NTSTATUS (WINAPI *fn_GetWS)(USHORT, PULONG, PULONG);
    typedef SW_NTSTATUS (WINAPI *fn_Comp)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, ULONG, PULONG, PVOID);
    typedef SW_NTSTATUS (WINAPI *fn_Decomp)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG);
    typedef SW_NTSTATUS (WINAPI *fn_DecompEx)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, PVOID);

    fn_GetWS    pGetWS    = (fn_GetWS)gpa(L"ntdll.dll", "RtlGetCompressionWorkSpaceSize");
    fn_Comp     pComp     = (fn_Comp)gpa(L"ntdll.dll", "RtlCompressBuffer");
    fn_Decomp   pDecomp   = (fn_Decomp)gpa(L"ntdll.dll", "RtlDecompressBuffer");
    fn_DecompEx pDecompEx = (fn_DecompEx)gpa(L"ntdll.dll", "RtlDecompressBufferEx");

    char k[128], ex[256];

    /* 3a. RtlGetCompressionWorkSpaceSize format x engine matrix */
    static const struct { const char *name; USHORT fmt; } ws_cases[] = {
        { "NONE_STD",        SW_COMP_NONE | SW_ENG_STANDARD },
        { "NONE_MAX",        SW_COMP_NONE | SW_ENG_MAXIMUM },
        { "DEF_STD",         SW_COMP_DEFAULT | SW_ENG_STANDARD },
        { "DEF_MAX",         SW_COMP_DEFAULT | SW_ENG_MAXIMUM },
        { "LZNT1_STD",       SW_COMP_LZNT1 | SW_ENG_STANDARD },
        { "LZNT1_MAX",       SW_COMP_LZNT1 | SW_ENG_MAXIMUM },
        { "XPRESS_STD",      SW_COMP_XPRESS | SW_ENG_STANDARD },
        { "XPRESS_MAX",      SW_COMP_XPRESS | SW_ENG_MAXIMUM },
        { "XPRESS_HUFF_STD", SW_COMP_XPRESS_HUFF | SW_ENG_STANDARD },
        { "XPRESS_HUFF_MAX", SW_COMP_XPRESS_HUFF | SW_ENG_MAXIMUM },
        { "INV99_STD",       99u | SW_ENG_STANDARD },
        { "INV99_MAX",       99u | SW_ENG_MAXIMUM },
        { "LZNT1_BADENG",    SW_COMP_LZNT1 | 0x0200u }
    };
    for (size_t i = 0; i < CNT(ws_cases); i++) {
        snprintf(k, sizeof(k), "comp.ws.%s", ws_cases[i].name);
        if (!pGetWS) { emit(k, "SKIP", "-", "-"); continue; }
        volatile ULONG cbws = SENT_U32, cfws = SENT_U32;
        volatile SW_NTSTATUS st = 0;
        probe_try_begin();
            ULONG a = SENT_U32, b = SENT_U32;
            st = pGetWS(ws_cases[i].fmt, &a, &b);
            cbws = a; cfws = b;
        probe_try_end();
        if (_exc) emit_exc(k, _exc_code);
        else {
            snprintf(ex, sizeof(ex), "cbws_nz=%d;cfws_nz=%d",
                     (st == 0 && cbws > 0u) ? 1 : 0, (st == 0 && cfws > 0u) ? 1 : 0);
            emit_hex32(k, (uint32_t)st, "-", ex);
        }
        probe_try_done();
    }

    /* NULL out-params for RtlGetCompressionWorkSpaceSize */
    for (int which = 0; which < 2; which++) {
        snprintf(k, sizeof(k), "comp.ws.null_%s", which == 0 ? "cbws" : "cfws");
        if (!pGetWS) { emit(k, "SKIP", "-", "-"); continue; }
        ULONG dummy = 0;
        volatile SW_NTSTATUS st = 0;
        probe_try_begin();
            st = pGetWS(SW_COMP_LZNT1, which == 0 ? NULL : &dummy, which == 1 ? NULL : &dummy);
        probe_try_end();
        if (_exc) emit_exc(k, _exc_code);
        else emit_hex32(k, (uint32_t)st, "-", "-");
        probe_try_done();
    }

    /* Deterministic payloads */
    BYTE pl_tiny[1] = { 0x42 };
    BYTE pl_small[17] = "0123456789ABCDEF";
    BYTE pl_rep[1024];
    memset(pl_rep, 'A', sizeof(pl_rep));
    BYTE pl_pat[512];
    {
        static const char pat[] = "TitaniaWin11!";
        for (size_t i = 0; i < sizeof(pl_pat); i++) pl_pat[i] = (BYTE)pat[i % 13u];
    }
    BYTE pl_prng[256];
    {
        uint32_t s = 0x13579BDFu;
        for (size_t i = 0; i < sizeof(pl_prng); i++) {
            s ^= s << 13; s ^= s >> 17; s ^= s << 5;
            pl_prng[i] = (BYTE)(s & 0xFFu);
        }
    }
    struct { const char *name; BYTE *buf; ULONG len; } payloads[] = {
        { "empty",   pl_tiny,  0u },
        { "tiny1",   pl_tiny,  1u },
        { "small16", pl_small, 16u },
        { "rep1k",   pl_rep,   1024u },
        { "pat512",  pl_pat,   512u },
        { "prng256", pl_prng,  256u }
    };

    /* 3b. Compress + DecompressEx round-trip across valid format/engine pairs */
    static const struct { const char *name; USHORT fmt_eng; USHORT fmt; } rt_fmts[] = {
        { "LZNT1_STD",       SW_COMP_LZNT1 | SW_ENG_STANDARD,       SW_COMP_LZNT1 },
        { "LZNT1_MAX",       SW_COMP_LZNT1 | SW_ENG_MAXIMUM,        SW_COMP_LZNT1 },
        { "XPRESS_STD",      SW_COMP_XPRESS | SW_ENG_STANDARD,      SW_COMP_XPRESS },
        { "XPRESS_MAX",      SW_COMP_XPRESS | SW_ENG_MAXIMUM,       SW_COMP_XPRESS },
        { "XPRESS_HUFF_STD", SW_COMP_XPRESS_HUFF | SW_ENG_STANDARD, SW_COMP_XPRESS_HUFF },
        { "XPRESS_HUFF_MAX", SW_COMP_XPRESS_HUFF | SW_ENG_MAXIMUM,  SW_COMP_XPRESS_HUFF }
    };

    BYTE saved_comp[3][2048]; /* LZNT1, XPRESS, XPRESS_HUFF compressed rep1k for error tests */
    ULONG saved_clen[3] = { 0, 0, 0 };

    for (size_t f = 0; f < CNT(rt_fmts); f++) {
        ULONG cbws = 0, cfws = 0;
        void *ws = NULL;
        if (pGetWS && pGetWS(rt_fmts[f].fmt_eng, &cbws, &cfws) == 0) {
            ULONG sz = (cbws > cfws) ? cbws : cfws;
            if (sz < 4096u) sz = 4096u;
            ws = malloc(sz);
        }
        for (size_t p = 0; p < CNT(payloads); p++) {
            BYTE cbuf[2048], dbuf[2048];
            volatile ULONG clen = SENT_U32, dlen = SENT_U32;
            volatile SW_NTSTATUS cst = 0, dst = 0;

            snprintf(k, sizeof(k), "comp.enc.%s.%s", rt_fmts[f].name, payloads[p].name);
            if (!pComp || !ws) { emit(k, "SKIP", "-", "-"); }
            else {
                memset(cbuf, FILL_BYTE, sizeof(cbuf));
                probe_try_begin();
                    ULONG outn = SENT_U32;
                    cst = pComp(rt_fmts[f].fmt_eng, payloads[p].buf, payloads[p].len,
                                cbuf, sizeof(cbuf), 4096u, &outn, ws);
                    clen = outn;
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    if (cst == 0 && p == 3 && (f == 0 || f == 2 || f == 4) && clen <= sizeof(saved_comp[0])) {
                        size_t slot = f / 2;
                        memcpy(saved_comp[slot], cbuf, clen);
                        saved_clen[slot] = clen;
                    }
                    snprintf(ex, sizeof(ex), "clen_nz=%d;shrunk=%d",
                             (cst == 0 && clen > 0u) ? 1 : 0,
                             (cst == 0 && payloads[p].len > 0 && clen < payloads[p].len) ? 1 : 0);
                    emit_hex32(k, (uint32_t)cst, "-", ex);
                }
                probe_try_done();
            }

            snprintf(k, sizeof(k), "comp.decx.%s.%s", rt_fmts[f].name, payloads[p].name);
            if (!pDecompEx || !ws || cst != 0) {
                emit(k, (!pDecompEx || !ws) ? "SKIP" : "SKIP_ENC_FAIL", "-", "-");
            } else {
                memset(dbuf, FILL_BYTE, sizeof(dbuf));
                probe_try_begin();
                    ULONG outn = SENT_U32;
                    dst = pDecompEx(rt_fmts[f].fmt, dbuf, sizeof(dbuf), cbuf, clen, &outn, ws);
                    dlen = outn;
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    int eq = (dst == 0 && dlen == payloads[p].len &&
                              (payloads[p].len == 0 || memcmp(dbuf, payloads[p].buf, payloads[p].len) == 0));
                    snprintf(ex, sizeof(ex), "dlen=%lu;match=%d", (unsigned long)dlen, eq);
                    emit_hex32(k, (uint32_t)dst, "-", ex);
                }
                probe_try_done();
            }
        }
        free(ws);
    }

    /* 3c. RtlDecompressBuffer (non-Ex) format support matrix */
    {
        static const struct { const char *name; USHORT fmt; int slot; } dec_cases[] = {
            { "NONE",        SW_COMP_NONE,        0 },
            { "DEFAULT",     SW_COMP_DEFAULT,     0 },
            { "LZNT1",       SW_COMP_LZNT1,       0 },
            { "XPRESS",      SW_COMP_XPRESS,      1 },
            { "XPRESS_HUFF", SW_COMP_XPRESS_HUFF, 2 },
            { "INV99",       99u,                 0 }
        };
        for (size_t i = 0; i < CNT(dec_cases); i++) {
            snprintf(k, sizeof(k), "comp.dec.%s", dec_cases[i].name);
            if (!pDecomp) { emit(k, "SKIP", "-", "-"); continue; }
            BYTE dbuf[2048];
            volatile ULONG dlen = SENT_U32;
            volatile SW_NTSTATUS st = 0;
            memset(dbuf, FILL_BYTE, sizeof(dbuf));
            probe_try_begin();
                ULONG outn = SENT_U32;
                st = pDecomp(dec_cases[i].fmt, dbuf, sizeof(dbuf),
                             saved_comp[dec_cases[i].slot], saved_clen[dec_cases[i].slot], &outn);
                dlen = outn;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                int eq = (st == 0 && dlen == sizeof(pl_rep) && memcmp(dbuf, pl_rep, sizeof(pl_rep)) == 0);
                snprintf(ex, sizeof(ex), "dlen=%lu;match=%d", (unsigned long)dlen, eq);
                emit_hex32(k, (uint32_t)st, "-", ex);
            }
            probe_try_done();
        }
    }

    /* 3d. Error cases: invalid format, undersized buffer, corrupt stream, NULL args */
    {
        ULONG cbws = 0, cfws = 0;
        if (pGetWS) pGetWS(SW_COMP_XPRESS_HUFF | SW_ENG_MAXIMUM, &cbws, &cfws);
        ULONG wsz = (cbws > cfws ? cbws : cfws);
        if (wsz < 65536u) wsz = 65536u;
        void *ws = malloc(wsz);
        BYTE out[128];

        /* Compress invalid formats */
        static const struct { const char *name; USHORT fmt; } bad_cf[] = {
            { "NONE", SW_COMP_NONE }, { "DEFAULT", SW_COMP_DEFAULT }, { "INV99", 99u }
        };
        for (size_t i = 0; i < CNT(bad_cf); i++) {
            snprintf(k, sizeof(k), "comp.enc.err.%s", bad_cf[i].name);
            if (!pComp || !ws) { emit(k, "SKIP", "-", "-"); continue; }
            volatile SW_NTSTATUS st = 0;
            probe_try_begin();
                ULONG outn = SENT_U32;
                st = pComp(bad_cf[i].fmt, pl_rep, 64u, out, sizeof(out), 4096u, &outn, ws);
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else emit_hex32(k, (uint32_t)st, "-", "-");
            probe_try_done();
        }

        /* Undersized output buffer on Compress & Decompress/Ex */
        static const struct { const char *name; USHORT fmt; int slot; } sf[] = {
            { "LZNT1", SW_COMP_LZNT1, 0 }, { "XPRESS", SW_COMP_XPRESS, 1 }, { "XPRESS_HUFF", SW_COMP_XPRESS_HUFF, 2 }
        };
        for (size_t i = 0; i < CNT(sf); i++) {
            snprintf(k, sizeof(k), "comp.enc.toosmall.%s", sf[i].name);
            if (!pComp || !ws) { emit(k, "SKIP", "-", "-"); }
            else {
                volatile SW_NTSTATUS st = 0;
                probe_try_begin();
                    ULONG outn = SENT_U32;
                    st = pComp(sf[i].fmt, pl_prng, sizeof(pl_prng), out, 4u, 4096u, &outn, ws);
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else emit_hex32(k, (uint32_t)st, "-", "-");
                probe_try_done();
            }

            snprintf(k, sizeof(k), "comp.decx.toosmall.%s", sf[i].name);
            if (!pDecompEx || !ws) { emit(k, "SKIP", "-", "-"); }
            else {
                volatile SW_NTSTATUS st = 0;
                probe_try_begin();
                    ULONG outn = SENT_U32;
                    st = pDecompEx(sf[i].fmt, out, 8u, saved_comp[sf[i].slot], saved_clen[sf[i].slot], &outn, ws);
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else emit_hex32(k, (uint32_t)st, "-", "-");
                probe_try_done();
            }

            /* Corrupt compressed streams */
            static const BYTE bad_ff[16] = {
                0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
            };
            static const BYTE bad_1[1] = { 0xAB };
            struct { const char *tag; const BYTE *b; ULONG n; } cor[] = {
                { "allff", bad_ff, 16u },
                { "one",   bad_1,  1u },
                { "zero",  bad_1,  0u },
                { "trunc", saved_comp[sf[i].slot], saved_clen[sf[i].slot] > 2u ? saved_clen[sf[i].slot] / 2u : 1u }
            };
            for (size_t c = 0; c < CNT(cor); c++) {
                BYTE dbuf[2048];
                snprintf(k, sizeof(k), "comp.decx.corrupt.%s.%s", sf[i].name, cor[c].tag);
                if (!pDecompEx || !ws) { emit(k, "SKIP", "-", "-"); continue; }
                volatile SW_NTSTATUS st = 0;
                probe_try_begin();
                    ULONG outn = SENT_U32;
                    st = pDecompEx(sf[i].fmt, dbuf, sizeof(dbuf), (PUCHAR)cor[c].b, cor[c].n, &outn, ws);
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else emit_hex32(k, (uint32_t)st, "-", "-");
                probe_try_done();
            }
        }

        /* NULL arg probes */
        for (int c = 0; c < 4; c++) {
            static const char *const ntags[4] = { "enc_null_in", "enc_null_out", "dec_null_in", "dec_null_out" };
            snprintf(k, sizeof(k), "comp.null.%s", ntags[c]);
            if (!pComp || !pDecomp || !ws) { emit(k, "SKIP", "-", "-"); continue; }
            volatile SW_NTSTATUS st = 0;
            probe_try_begin();
                ULONG outn = SENT_U32;
                if (c == 0) st = pComp(SW_COMP_LZNT1, NULL, 16u, out, sizeof(out), 4096u, &outn, ws);
                else if (c == 1) st = pComp(SW_COMP_LZNT1, pl_small, 16u, NULL, 64u, 4096u, &outn, ws);
                else if (c == 2) st = pDecomp(SW_COMP_LZNT1, out, sizeof(out), NULL, 16u, &outn);
                else st = pDecomp(SW_COMP_LZNT1, NULL, 64u, saved_comp[0], saved_clen[0], &outn);
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else emit_hex32(k, (uint32_t)st, "-", "-");
            probe_try_done();
        }
        free(ws);
    }
}

/* =========================================================================
 * Section 4: XML Lite (xmllite.dll + ole32.dll CreateStreamOnHGlobal)
 * ========================================================================= */
typedef HRESULT (STDAPICALLTYPE *fn_CreateStreamOnHGlobal)(HGLOBAL, BOOL, IStream **);
typedef HRESULT (STDAPICALLTYPE *fn_GetHGlobalFromStream)(IStream *, HGLOBAL *);

static IStream *make_mem_stream(fn_CreateStreamOnHGlobal pCS, const void *data, size_t len)
{
    IStream *stm = NULL;
    if (!pCS || FAILED(pCS(NULL, TRUE, &stm)) || !stm) return NULL;
    if (data && len > 0) {
        ULONG wr = 0;
        stm->lpVtbl->Write(stm, data, (ULONG)len, &wr);
        LARGE_INTEGER z; z.QuadPart = 0;
        stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
    }
    return stm;
}

static void probe_sec4_xmllite(void)
{
    typedef HRESULT (STDAPICALLTYPE *fn_CreateReader)(REFIID, void **, void *);
    typedef HRESULT (STDAPICALLTYPE *fn_CreateWriter)(REFIID, void **, void *);
    typedef HRESULT (STDAPICALLTYPE *fn_CreateEncIn)(IUnknown *, void *, LPCWSTR, BOOL, LPCWSTR, IUnknown **);

    fn_CreateStreamOnHGlobal pCS  = (fn_CreateStreamOnHGlobal)gpa(L"ole32.dll", "CreateStreamOnHGlobal");
    fn_GetHGlobalFromStream  pGHG = (fn_GetHGlobalFromStream)gpa(L"ole32.dll", "GetHGlobalFromStream");
    fn_CreateReader pCReader = (fn_CreateReader)gpa(L"xmllite.dll", "CreateXmlReader");
    fn_CreateWriter pCWriter = (fn_CreateWriter)gpa(L"xmllite.dll", "CreateXmlWriter");
    fn_CreateEncIn  pCEncIn  = (fn_CreateEncIn)gpa(L"xmllite.dll", "CreateXmlReaderInputWithEncodingName");

    char k[128], ex[512];

    /* 4a. Factory probes */
    {
        static const struct { const char *name; const GUID *iid; int null_out; } fac[] = {
            { "valid",    &SW_IID_IXmlReader, 0 },
            { "iunknown", &SW_IID_IUnknown,   0 },
            { "wrongiid", &SW_IID_IXmlWriter, 0 },
            { "nullout",  &SW_IID_IXmlReader, 1 }
        };
        for (size_t i = 0; i < CNT(fac); i++) {
            snprintf(k, sizeof(k), "xml.create_reader.%s", fac[i].name);
            if (!pCReader) { emit(k, "SKIP", "-", "-"); }
            else {
                IUnknown *obj = NULL;
                volatile HRESULT hr = 0;
                probe_try_begin();
                    hr = pCReader(fac[i].iid, fac[i].null_out ? NULL : (void **)&obj, NULL);
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "nonnull=%d", obj != NULL);
                    emit_hex32(k, (uint32_t)hr, "-", ex);
                }
                if (obj) obj->lpVtbl->Release(obj);
                probe_try_done();
            }
        }
        static const struct { const char *name; const GUID *iid; int null_out; } wfac[] = {
            { "valid",    &SW_IID_IXmlWriter, 0 },
            { "iunknown", &SW_IID_IUnknown,   0 },
            { "wrongiid", &SW_IID_IXmlReader, 0 },
            { "nullout",  &SW_IID_IXmlWriter, 1 }
        };
        for (size_t i = 0; i < CNT(wfac); i++) {
            snprintf(k, sizeof(k), "xml.create_writer.%s", wfac[i].name);
            if (!pCWriter) { emit(k, "SKIP", "-", "-"); }
            else {
                IUnknown *obj = NULL;
                volatile HRESULT hr = 0;
                probe_try_begin();
                    hr = pCWriter(wfac[i].iid, wfac[i].null_out ? NULL : (void **)&obj, NULL);
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "nonnull=%d", obj != NULL);
                    emit_hex32(k, (uint32_t)hr, "-", ex);
                }
                if (obj) obj->lpVtbl->Release(obj);
                probe_try_done();
            }
        }
        /* CreateXmlReaderInputWithEncodingName */
        static const struct { const char *name; int null_stm; LPCWSTR enc; int null_out; } ein[] = {
            { "utf8",     0, L"utf-8",        0 },
            { "utf16",    0, L"utf-16",       0 },
            { "bad_enc",  0, L"no-such-enc",  0 },
            { "null_stm", 1, L"utf-8",        0 },
            { "null_out", 0, L"utf-8",        1 }
        };
        for (size_t i = 0; i < CNT(ein); i++) {
            snprintf(k, sizeof(k), "xml.create_enc_in.%s", ein[i].name);
            if (!pCEncIn || !pCS) { emit(k, "SKIP", "-", "-"); continue; }
            IStream *stm = ein[i].null_stm ? NULL : make_mem_stream(pCS, "<a/>", 4);
            IUnknown *inp = NULL;
            volatile HRESULT hr = 0;
            probe_try_begin();
                hr = pCEncIn((IUnknown *)stm, NULL, ein[i].enc, FALSE, NULL, ein[i].null_out ? NULL : &inp);
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "nonnull=%d", inp != NULL);
                emit_hex32(k, (uint32_t)hr, "-", ex);
            }
            if (inp) inp->lpVtbl->Release(inp);
            if (stm) stm->lpVtbl->Release(stm);
            probe_try_done();
        }
    }

#define XML_HR(key_, expr_) do { \
    volatile HRESULT _xhr = 0; \
    probe_try_begin(); \
        _xhr = (expr_); \
    probe_try_end(); \
    if (_exc) emit_exc((key_), _exc_code); \
    else emit_hex32((key_), (uint32_t)_xhr, "-", "-"); \
    probe_try_done(); \
} while (0)

    /* 4b. Well-formed XML document walk + attributes + lines/depth */
    {
        static const char doc[] =
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
            "<!-- hi -->"
            "<ns:root xmlns:ns=\"urn:test\" id=\"42\" empty=\"\">"
            "<item>&lt;a&amp;b&gt;&#65;</item>"
            "<raw><![CDATA[<not&xml>]]></raw>"
            "<empty a=\"1\" b=\"2\"/>"
            "<?pi data?>"
            "</ns:root>";
        SW_IXmlReader *rd = NULL;
        IStream *stm = make_mem_stream(pCS, doc, sizeof(doc) - 1);
        if (pCReader && stm && SUCCEEDED(pCReader(&SW_IID_IXmlReader, (void **)&rd, NULL)) && rd) {
            /* Edge: Read before SetInput */
            {
                volatile UINT nt = SENT_U32;
                volatile HRESULT hr = 0;
                probe_try_begin();
                    UINT tnt = SENT_U32;
                    hr = rd->lpVtbl->Read(rd, &tnt);
                    nt = tnt;
                probe_try_end();
                if (_exc) emit_exc("xml.rd.before_input", _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "nt=%u", (unsigned)nt);
                    emit_hex32("xml.rd.before_input", (uint32_t)hr, "-", ex);
                }
                probe_try_done();
            }
            XML_HR("xml.rd.set_input", rd->lpVtbl->SetInput(rd, (IUnknown *)stm));

            int idx = 0;
            for (int step = 0; step < 18; step++) {
                volatile UINT nt = SENT_U32, gnt = SENT_U32, ac = 0, dp = 0, ln = 0, lp = 0;
                volatile BOOL emp = FALSE, is_eof = FALSE;
                volatile HRESULT hr = 0;
                int stop = 0;
                char sl[48], sp[24], sn[48], sv[64];
                sl[0] = sp[0] = sn[0] = sv[0] = '\0';
                snprintf(k, sizeof(k), "xml.rd.node.%02d", idx++);
                probe_try_begin();
                    UINT tnt = SENT_U32, tgnt = SENT_U32, tac = 0, tdp = 0, tln = 0, tlp = 0;
                    LPCWSTR lnm = NULL, pfx = NULL, nsu = NULL, val = NULL;
                    UINT lnml = 0, pfxl = 0, nsul = 0, vall = 0;
                    hr = rd->lpVtbl->Read(rd, &tnt);
                    nt = tnt;
                    if (hr != S_OK) {
                        is_eof = rd->lpVtbl->IsEOF(rd);
                    } else {
                        rd->lpVtbl->GetNodeType(rd, &tgnt);
                        rd->lpVtbl->GetLocalName(rd, &lnm, &lnml);
                        rd->lpVtbl->GetPrefix(rd, &pfx, &pfxl);
                        rd->lpVtbl->GetNamespaceUri(rd, &nsu, &nsul);
                        rd->lpVtbl->GetValue(rd, &val, &vall);
                        rd->lpVtbl->GetAttributeCount(rd, &tac);
                        rd->lpVtbl->GetDepth(rd, &tdp);
                        rd->lpVtbl->GetLineNumber(rd, &tln);
                        rd->lpVtbl->GetLinePosition(rd, &tlp);
                        emp = rd->lpVtbl->IsEmptyElement(rd);
                        gnt = tgnt; ac = tac; dp = tdp; ln = tln; lp = tlp;
                        esc_wstr(lnm, lnml, sl, sizeof(sl));
                        esc_wstr(pfx, pfxl, sp, sizeof(sp));
                        esc_wstr(nsu, nsul, sn, sizeof(sn));
                        esc_wstr(val, vall, sv, sizeof(sv));
                    }
                probe_try_end();
                if (_exc) {
                    emit_exc(k, _exc_code);
                    stop = 1;
                } else if (hr != S_OK) {
                    snprintf(ex, sizeof(ex), "nt=%u;eof=%d", (unsigned)nt, is_eof ? 1 : 0);
                    emit_hex32(k, (uint32_t)hr, "-", ex);
                    stop = 1;
                } else {
                    snprintf(ex, sizeof(ex), "nt=%u;gnt=%u;ln=%s;pfx=%s;ns=%s;val=%s;ac=%u;emp=%d;dp=%u;pos=%u:%u",
                             (unsigned)nt, (unsigned)gnt, sl, sp, sn, sv, (unsigned)ac, emp ? 1 : 0, (unsigned)dp,
                             (unsigned)ln, (unsigned)lp);
                    emit_hex32(k, (uint32_t)hr, "-", ex);
                }
                probe_try_done();
                if (stop) break;

                /* Inspect attributes on <ns:root> (step 2) and <empty> (step 9) */
                if (nt == 1u && ac > 0u) {
                    int ai = 0, aexc = 0;
                    DWORD acode = 0;
                    volatile HRESULT ahr = E_FAIL;
                    probe_try_begin();
                        ahr = rd->lpVtbl->MoveToFirstAttribute(rd);
                    probe_try_end();
                    aexc = _exc;
                    acode = _exc_code;
                    probe_try_done();
                    if (aexc) {
                        snprintf(k, sizeof(k), "xml.rd.attr.n%02d.end", idx - 1);
                        emit_exc(k, acode);
                    } else {
                        while (ahr == S_OK && ai < 5) {
                            volatile UINT adp = 0;
                            volatile HRESULT next_ahr = E_FAIL;
                            int astop = 0;
                            sl[0] = sp[0] = sv[0] = '\0';
                            snprintf(k, sizeof(k), "xml.rd.attr.n%02d.a%d", idx - 1, ai);
                            probe_try_begin();
                                LPCWSTR aln = NULL, apfx = NULL, ans = NULL, aval = NULL;
                                UINT alnl = 0, apfxl = 0, ansl = 0, avall = 0, tadp = 0;
                                rd->lpVtbl->GetLocalName(rd, &aln, &alnl);
                                rd->lpVtbl->GetPrefix(rd, &apfx, &apfxl);
                                rd->lpVtbl->GetNamespaceUri(rd, &ans, &ansl);
                                rd->lpVtbl->GetValue(rd, &aval, &avall);
                                rd->lpVtbl->GetDepth(rd, &tadp);
                                adp = tadp;
                                esc_wstr(aln, alnl, sl, sizeof(sl));
                                esc_wstr(apfx, apfxl, sp, sizeof(sp));
                                esc_wstr(aval, avall, sv, sizeof(sv));
                                next_ahr = rd->lpVtbl->MoveToNextAttribute(rd);
                            probe_try_end();
                            if (_exc) {
                                emit_exc(k, _exc_code);
                                astop = 1;
                            } else {
                                snprintf(ex, sizeof(ex), "ln=%s;pfx=%s;val=%s;dp=%u", sl, sp, sv, (unsigned)adp);
                                emit_hex32(k, (uint32_t)ahr, "-", ex);
                                ahr = next_ahr;
                            }
                            probe_try_done();
                            ai++;
                            if (astop) break;
                        }
                        snprintf(k, sizeof(k), "xml.rd.attr.n%02d.end", idx - 1);
                        emit_hex32(k, (uint32_t)ahr, "-", "-");
                    }
                    if (step == 2) {
                        volatile HRESULT bhr = 0;
                        sv[0] = '\0';
                        probe_try_begin();
                            bhr = rd->lpVtbl->MoveToAttributeByName(rd, L"id", NULL);
                            LPCWSTR aval = NULL; UINT avall = 0;
                            if (bhr == S_OK) rd->lpVtbl->GetValue(rd, &aval, &avall);
                            esc_wstr(aval, avall, sv, sizeof(sv));
                        probe_try_end();
                        if (_exc) emit_exc("xml.rd.attr.byname_id", _exc_code);
                        else {
                            snprintf(ex, sizeof(ex), "val=%s", bhr == S_OK ? sv : "-");
                            emit_hex32("xml.rd.attr.byname_id", (uint32_t)bhr, "-", ex);
                        }
                        probe_try_done();
                        XML_HR("xml.rd.attr.byname_miss", rd->lpVtbl->MoveToAttributeByName(rd, L"nope", NULL));
                    }
                    snprintf(k, sizeof(k), "xml.rd.attr.n%02d.movetoel", idx - 1);
                    XML_HR(k, rd->lpVtbl->MoveToElement(rd));
                }
            }
            /* Edge: MoveToElement when already at EOF, SetInput(NULL) */
            XML_HR("xml.rd.movetoel_eof", rd->lpVtbl->MoveToElement(rd));
            XML_HR("xml.rd.set_input_null", rd->lpVtbl->SetInput(rd, NULL));
            rd->lpVtbl->Release(rd);
        } else {
            emit("xml.rd.walk_skip", "SKIP", "-", "-");
        }
        if (stm) stm->lpVtbl->Release(stm);
    }

    /* 4c. Encoded reader input (UTF-16LE via CreateXmlReaderInputWithEncodingName) */
    {
        static const WCHAR wdoc[] = L"<u16 k=\"ok\">hi</u16>";
        SW_IXmlReader *rd = NULL;
        IStream *stm = make_mem_stream(pCS, wdoc, (sizeof(wdoc) - sizeof(WCHAR)));
        IUnknown *inp = NULL;
        if (pCReader && pCEncIn && stm &&
            SUCCEEDED(pCReader(&SW_IID_IXmlReader, (void **)&rd, NULL)) &&
            SUCCEEDED(pCEncIn((IUnknown *)stm, NULL, L"utf-16", TRUE, NULL, &inp))) {
            volatile HRESULT hr = 0, r1 = 0, r2 = 0;
            volatile UINT nt1 = 0, nt2 = 0;
            char sl[32], sv[32];
            sl[0] = '\0'; sv[0] = '\0';
            probe_try_begin();
                UINT tnt1 = 0, tnt2 = 0;
                LPCWSTR ln = NULL, val = NULL; UINT lnl = 0, vall = 0;
                hr = rd->lpVtbl->SetInput(rd, inp);
                r1 = rd->lpVtbl->Read(rd, &tnt1);
                nt1 = tnt1;
                if (r1 == S_OK) {
                    rd->lpVtbl->GetLocalName(rd, &ln, &lnl);
                    esc_wstr(ln, lnl, sl, sizeof(sl));
                }
                r2 = rd->lpVtbl->Read(rd, &tnt2);
                nt2 = tnt2;
                if (r2 == S_OK) {
                    rd->lpVtbl->GetValue(rd, &val, &vall);
                    esc_wstr(val, vall, sv, sizeof(sv));
                }
            probe_try_end();
            if (_exc) emit_exc("xml.rd.utf16_enc_input", _exc_code);
            else {
                snprintf(ex, sizeof(ex), "r1=0x%08lx;nt1=%u;ln=%s;r2=0x%08lx;nt2=%u;val=%s",
                         (unsigned long)(uint32_t)r1, (unsigned)nt1, sl,
                         (unsigned long)(uint32_t)r2, (unsigned)nt2, sv);
                emit_hex32("xml.rd.utf16_enc_input", (uint32_t)hr, "-", ex);
            }
            probe_try_done();
        } else {
            emit("xml.rd.utf16_enc_input", "SKIP", "-", "-");
        }
        if (inp) inp->lpVtbl->Release(inp);
        if (rd) rd->lpVtbl->Release(rd);
        if (stm) stm->lpVtbl->Release(stm);
    }

    /* 4d. Malformed XML error code matrix */
    {
        static const struct { const char *name; const char *xml; } bad_xml[] = {
            { "empty",         "" },
            { "unclosed",      "<a><b></a>" },
            { "mismatch",      "<a></b>" },
            { "dup_attr",      "<a x=\"1\" x=\"2\"/>" },
            { "unquoted_attr", "<a x=1/>" },
            { "bad_name",      "<1a/>" },
            { "unterm_comm",   "<a><!-- oops</a>" },
            { "unterm_cdata",  "<a><![CDATA[oops</a>" },
            { "unk_entity",    "<a>&bogus;</a>" },
            { "zero_charref",  "<a>&#x0;</a>" },
            { "two_roots",     "<a/><b/>" },
            { "stray_cdata",   "<a>]]></a>" },
            { "unbound_pfx",   "<p:a/>" },
            { "junk_before",   "hello<a/>" },
            { "bad_ver",       "<?xml version=\"2.0\"?><a/>" }
        };
        for (size_t i = 0; i < CNT(bad_xml); i++) {
            snprintf(k, sizeof(k), "xml.malformed.%s", bad_xml[i].name);
            SW_IXmlReader *rd = NULL;
            IStream *stm = make_mem_stream(pCS, bad_xml[i].xml, strlen(bad_xml[i].xml));
            if (!pCReader || !stm || FAILED(pCReader(&SW_IID_IXmlReader, (void **)&rd, NULL)) || !rd) {
                emit(k, "SKIP", "-", "-");
                if (stm) stm->lpVtbl->Release(stm);
                continue;
            }
            volatile HRESULT hr = S_OK;
            volatile int nodes = 0;
            probe_try_begin();
                UINT nt = 0;
                rd->lpVtbl->SetInput(rd, (IUnknown *)stm);
                for (int step = 0; step < 32 && hr == S_OK; step++) {
                    hr = rd->lpVtbl->Read(rd, &nt);
                    if (hr == S_OK) nodes++;
                }
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "nodes=%d", (int)nodes);
                emit_hex32(k, (uint32_t)hr, "-", ex);
            }
            probe_try_done();
            rd->lpVtbl->Release(rd);
            stm->lpVtbl->Release(stm);
        }
    }

    /* 4e. IXmlWriter serialization & exact bytes verification + error cases */
    {
        SW_IXmlWriter *wr = NULL;
        IStream *stm = make_mem_stream(pCS, NULL, 0);
        if (pCWriter && stm && SUCCEEDED(pCWriter(&SW_IID_IXmlWriter, (void **)&wr, NULL)) && wr) {
            XML_HR("xml.wr.before_output", wr->lpVtbl->WriteStartDocument(wr, 0));
            XML_HR("xml.wr.set_output", wr->lpVtbl->SetOutput(wr, (IUnknown *)stm));
            /* XmlWriterProperty_ByteOrderMark = 2 -> FALSE so exact UTF-8 bytes */
            XML_HR("xml.wr.prop_bom0", wr->lpVtbl->SetProperty(wr, 2u, 0));
            XML_HR("xml.wr.start_doc", wr->lpVtbl->WriteStartDocument(wr, 0u));
            XML_HR("xml.wr.comment", wr->lpVtbl->WriteComment(wr, L"gen"));
            XML_HR("xml.wr.start_root", wr->lpVtbl->WriteStartElement(wr, L"ns", L"root", L"urn:test"));
            XML_HR("xml.wr.attr", wr->lpVtbl->WriteAttributeString(wr, NULL, L"k", NULL, L"v&\"<"));
            XML_HR("xml.wr.start_child", wr->lpVtbl->WriteStartElement(wr, NULL, L"child", NULL));
            XML_HR("xml.wr.string", wr->lpVtbl->WriteString(wr, L"hi <w> & all"));
            XML_HR("xml.wr.cdata", wr->lpVtbl->WriteCData(wr, L"raw<>&"));
            XML_HR("xml.wr.end_child", wr->lpVtbl->WriteEndElement(wr));
            XML_HR("xml.wr.start_emp", wr->lpVtbl->WriteStartElement(wr, NULL, L"empty", NULL));
            XML_HR("xml.wr.end_emp", wr->lpVtbl->WriteEndElement(wr));
            XML_HR("xml.wr.start_full", wr->lpVtbl->WriteStartElement(wr, NULL, L"full", NULL));
            XML_HR("xml.wr.end_full", wr->lpVtbl->WriteFullEndElement(wr));
            XML_HR("xml.wr.end_doc", wr->lpVtbl->WriteEndDocument(wr));
            XML_HR("xml.wr.flush", wr->lpVtbl->Flush(wr));

            /* Read exact bytes from IStream */
            {
                volatile ULONG rdn = 0;
                char esc[400];
                esc[0] = '\0';
                probe_try_begin();
                    STATSTG st;
                    memset(&st, 0, sizeof(st));
                    stm->lpVtbl->Stat(stm, &st, STATFLAG_NONAME);
                    size_t len = (size_t)st.cbSize.QuadPart;
                    BYTE buf[512];
                    ULONG trdn = 0;
                    LARGE_INTEGER z; z.QuadPart = 0;
                    stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
                    stm->lpVtbl->Read(stm, buf, len < sizeof(buf) ? (ULONG)len : (ULONG)sizeof(buf), &trdn);
                    rdn = trdn;
                    esc_bytes(buf, trdn, esc, sizeof(esc));
                probe_try_end();
                if (_exc) emit_exc("xml.wr.exact_bytes", _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "len=%lu;out=%s", (unsigned long)rdn, esc);
                    emit("xml.wr.exact_bytes", "1", "-", ex);
                }
                probe_try_done();

                /* Re-parse serialized bytes with IXmlReader to verify well-formed round-trip */
                volatile int cnt = 0;
                volatile HRESULT rhr = E_FAIL;
                probe_try_begin();
                    SW_IXmlReader *rd2 = NULL;
                    LARGE_INTEGER z; z.QuadPart = 0;
                    stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
                    if (pCReader && SUCCEEDED(pCReader(&SW_IID_IXmlReader, (void **)&rd2, NULL)) && rd2) {
                        rd2->lpVtbl->SetInput(rd2, (IUnknown *)stm);
                        UINT nt = 0;
                        while ((rhr = rd2->lpVtbl->Read(rd2, &nt)) == S_OK && cnt < 64) cnt++;
                        rd2->lpVtbl->Release(rd2);
                    }
                probe_try_end();
                if (_exc) emit_exc("xml.wr.roundtrip_read", _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "nodes=%d", (int)cnt);
                    emit_hex32("xml.wr.roundtrip_read", (uint32_t)rhr, "-", ex);
                }
                probe_try_done();
            }

            /* Writer error cases on fresh output */
            IStream *stm2 = make_mem_stream(pCS, NULL, 0);
            if (stm2) {
                probe_try_begin();
                    wr->lpVtbl->SetOutput(wr, (IUnknown *)stm2);
                probe_try_end();
                probe_try_done();
                XML_HR("xml.wr.err.end_no_open", wr->lpVtbl->WriteEndElement(wr));
                XML_HR("xml.wr.err.attr_no_el", wr->lpVtbl->WriteAttributeString(wr, NULL, L"a", NULL, L"1"));
                XML_HR("xml.wr.err.bad_comment", wr->lpVtbl->WriteComment(wr, L"a--b"));
                XML_HR("xml.wr.set_output_null", wr->lpVtbl->SetOutput(wr, NULL));
                stm2->lpVtbl->Release(stm2);
            }
            /* Avoid unused pGHG warning if needed; also verify GetHGlobalFromStream on stm */
            if (pGHG) {
                volatile HRESULT ghr = 0;
                volatile int nn = 0;
                probe_try_begin();
                    HGLOBAL hg = NULL;
                    ghr = pGHG(stm, &hg);
                    nn = (hg != NULL);
                probe_try_end();
                if (_exc) emit_exc("xml.wr.get_hglobal", _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "nonnull=%d", (int)nn);
                    emit_hex32("xml.wr.get_hglobal", (uint32_t)ghr, "-", ex);
                }
                probe_try_done();
            } else {
                emit("xml.wr.get_hglobal", "SKIP", "-", "-");
            }
            wr->lpVtbl->Release(wr);
        } else {
            emit("xml.wr.skip", "SKIP", "-", "-");
        }
        if (stm) stm->lpVtbl->Release(stm);
    }
#undef XML_HR
}

/* =========================================================================
 * Section 5: Symbol Demangling (dbghelp.dll)
 * ========================================================================= */
static void probe_sec5_dbghelp(void)
{
    typedef DWORD (WINAPI *fn_UndecA)(LPCSTR, LPSTR, DWORD, DWORD);
    typedef DWORD (WINAPI *fn_UndecW)(LPCWSTR, LPWSTR, DWORD, DWORD);

    fn_UndecA pUndecA = (fn_UndecA)gpa(L"dbghelp.dll", "UnDecorateSymbolName");
    fn_UndecW pUndecW = (fn_UndecW)gpa(L"dbghelp.dll", "UnDecorateSymbolNameW");

    static const struct { const char *name; const char *sym; } syms[] = {
        { "cdecl_fn",    "?foo@@YAHH@Z" },
        { "stdcall_fn",  "?bar@@YGXPB_W@Z" },
        { "fastcall_fn", "?baz@@YIXNH@Z" },
        { "ns_x64ptr",   "?fn@ns2@ns1@@YA_NPEBD@Z" },
        { "method_pub",  "?get@MyClass@ns@@QBEHXZ" },
        { "method_priv", "?init@MyClass@@CAXXZ" },
        { "method_virt", "?run@Base@@MAEXH@Z" },
        { "ctor",        "??0Widget@@QAE@HH@Z" },
        { "dtor",        "??1Widget@@UAE@XZ" },
        { "copy_ctor",   "??0Widget@@QAE@ABV0@@Z" },
        { "move_ctor",   "??0Widget@@QAE@$$QAV0@@Z" },
        { "op_eq",       "??8Widget@@QBE_NABV0@@Z" },
        { "op_idx",      "??AVec@@QAEAAHI@Z" },
        { "op_new",      "??2@YAPAXI@Z" },
        { "op_del",      "??3@YAXPAX@Z" },
        { "tmpl_fn",     "??$max@H@@YAHHH@Z" },
        { "tmpl_cls",    "?size@?$vector@HV?$alloc@H@@@std@@QBEIXZ" },
        { "volatile_cv", "?poke@Reg@@QCEIXZ" },
        { "static_data", "?s_count@Widget@@0HA" },
        { "vtable",      "??_7Derived@@6B@" },
        { "scalar_dtor", "??_GWidget@@UAEPAXI@Z" },
        { "anon_ns",     "?helper@?A0x12345678@@YAXXZ" },
        { "plain_c",     "printf" },
        { "stdcall_c",   "_CreateFileW@28" },
        { "mal_q1",      "?" },
        { "mal_q2",      "??" },
        { "mal_bad",     "?foo@@INVALID" },
        { "empty",       "" }
    };

    char k[128], ex[512], esc[256];

    /* 5a. Complete demangling A & W across all 28 symbols */
    for (size_t i = 0; i < CNT(syms); i++) {
        WCHAR wsym[128];
        size_t sl = strlen(syms[i].sym);
        for (size_t j = 0; j <= sl && j < CNT(wsym); j++) wsym[j] = (WCHAR)(unsigned char)syms[i].sym[j];

        snprintf(k, sizeof(k), "undec.a.%s", syms[i].name);
        if (!pUndecA) { emit(k, "SKIP", "-", "-"); }
        else {
            char out[256];
            volatile DWORD r = 0, g = 0;
            memset(out, FILL_BYTE, sizeof(out));
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                r = pUndecA(syms[i].sym, out, sizeof(out), SW_UNDNAME_COMPLETE);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char rb[24], gb[24];
                snprintf(rb, sizeof(rb), "%lu", (unsigned long)r);
                fmt_gle(gb, sizeof(gb), g);
                esc_bytes((const BYTE *)out, r < sizeof(out) ? r : 0, esc, sizeof(esc));
                snprintf(ex, sizeof(ex), "out=%s", r ? esc : "-");
                emit(k, rb, gb, ex);
            }
            probe_try_done();
        }

        snprintf(k, sizeof(k), "undec.w.%s", syms[i].name);
        if (!pUndecW) { emit(k, "SKIP", "-", "-"); }
        else {
            WCHAR out[256];
            volatile DWORD r = 0, g = 0;
            memset(out, FILL_BYTE, sizeof(out));
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                r = pUndecW(wsym, out, (DWORD)CNT(out), SW_UNDNAME_COMPLETE);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char rb[24], gb[24];
                snprintf(rb, sizeof(rb), "%lu", (unsigned long)r);
                fmt_gle(gb, sizeof(gb), g);
                esc_wstr(out, r < CNT(out) ? r : 0, esc, sizeof(esc));
                snprintf(ex, sizeof(ex), "out=%s", r ? esc : "-");
                emit(k, rb, gb, ex);
            }
            probe_try_done();
        }
    }

    /* 5b. UNDNAME_* flags matrix on representative symbols */
    {
        static const struct { const char *name; DWORD fl; } uflags[] = {
            { "NAME_ONLY",        SW_UNDNAME_NAME_ONLY },
            { "NO_LEAD_US",       SW_UNDNAME_NO_LEADING_UNDERSCORES },
            { "NO_MS_KW",         SW_UNDNAME_NO_MS_KEYWORDS },
            { "NO_RET",           SW_UNDNAME_NO_FUNCTION_RETURNS },
            { "NO_ALLOC_MOD",     SW_UNDNAME_NO_ALLOCATION_MODEL },
            { "NO_ACCESS",        SW_UNDNAME_NO_ACCESS_SPECIFIERS },
            { "NO_THISTYPE",      SW_UNDNAME_NO_THISTYPE },
            { "NO_RET_UDT",       SW_UNDNAME_NO_RETURN_UDT_MODEL },
            { "NO_ARGS",          SW_UNDNAME_NO_ARGUMENTS },
            { "CLEAN_COMBO",      SW_UNDNAME_NO_MS_KEYWORDS | SW_UNDNAME_NO_ACCESS_SPECIFIERS | SW_UNDNAME_NO_THISTYPE }
        };
        static const struct { const char *tag; const char *sym; } reps[] = {
            { "meth",   "?get@MyClass@ns@@QBEHXZ" },
            { "std",    "?bar@@YGXPB_W@Z" },
            { "tmpl",   "?size@?$vector@HV?$alloc@H@@@std@@QBEIXZ" },
            { "vtable", "??_7Derived@@6B@" }
        };
        for (size_t s = 0; s < CNT(reps); s++) {
            for (size_t f = 0; f < CNT(uflags); f++) {
                snprintf(k, sizeof(k), "undec.fl.%s.%s", reps[s].tag, uflags[f].name);
                if (!pUndecA) { emit(k, "SKIP", "-", "-"); continue; }
                char out[256];
                volatile DWORD r = 0, g = 0;
                memset(out, FILL_BYTE, sizeof(out));
                probe_try_begin();
                    SetLastError(GLE_SENTINEL);
                    r = pUndecA(reps[s].sym, out, sizeof(out), uflags[f].fl);
                    g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    char rb[24], gb[24];
                    snprintf(rb, sizeof(rb), "%lu", (unsigned long)r);
                    fmt_gle(gb, sizeof(gb), g);
                    esc_bytes((const BYTE *)out, r < sizeof(out) ? r : 0, esc, sizeof(esc));
                    snprintf(ex, sizeof(ex), "out=%s", r ? esc : "-");
                    emit(k, rb, gb, ex);
                }
                probe_try_done();
            }
        }
        /* Wide flag verification on method */
        for (size_t f = 0; f < CNT(uflags); f++) {
            snprintf(k, sizeof(k), "undec.flw.meth.%s", uflags[f].name);
            if (!pUndecW) { emit(k, "SKIP", "-", "-"); continue; }
            WCHAR out[256];
            volatile DWORD r = 0, g = 0;
            memset(out, FILL_BYTE, sizeof(out));
            probe_try_begin();
                SetLastError(GLE_SENTINEL);
                r = pUndecW(L"?get@MyClass@ns@@QBEHXZ", out, (DWORD)CNT(out), uflags[f].fl);
                g = GetLastError();
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char rb[24], gb[24];
                snprintf(rb, sizeof(rb), "%lu", (unsigned long)r);
                fmt_gle(gb, sizeof(gb), g);
                esc_wstr(out, r < CNT(out) ? r : 0, esc, sizeof(esc));
                snprintf(ex, sizeof(ex), "out=%s", r ? esc : "-");
                emit(k, rb, gb, ex);
            }
            probe_try_done();
        }
    }

    /* 5c. Truncation, zero-size, and NULL-arg edge cases (A & W) */
    {
        /* "?foo@@YAHH@Z" -> "int __cdecl foo(int)" (20 chars) */
        static const struct { const char *name; int null_in; int null_out; DWORD cap; } uedges[] = {
            { "exact21",   0, 0, 21u },
            { "trunc20",   0, 0, 20u },
            { "trunc8",    0, 0, 8u },
            { "cap1",      0, 0, 1u },
            { "cap0",      0, 0, 0u },
            { "null_in",   1, 0, 64u },
            { "null_out",  0, 1, 64u },
            { "null_both", 1, 1, 0u }
        };
        for (size_t i = 0; i < CNT(uedges); i++) {
            snprintf(k, sizeof(k), "undec.a.edge.%s", uedges[i].name);
            if (!pUndecA) { emit(k, "SKIP", "-", "-"); }
            else {
                char out[64];
                volatile DWORD r = 0, g = 0;
                memset(out, FILL_BYTE, sizeof(out));
                probe_try_begin();
                    SetLastError(GLE_SENTINEL);
                    r = pUndecA(uedges[i].null_in ? NULL : "?foo@@YAHH@Z",
                                uedges[i].null_out ? NULL : out, uedges[i].cap, SW_UNDNAME_COMPLETE);
                    g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    char rb[24], gb[24];
                    snprintf(rb, sizeof(rb), "%lu", (unsigned long)r);
                    fmt_gle(gb, sizeof(gb), g);
                    esc_bytes((const BYTE *)out, (r > 0 && r < sizeof(out)) ? r : 0, esc, sizeof(esc));
                    snprintf(ex, sizeof(ex), "out=%s;mut=%d", r ? esc : "-", buf_mutated(out, sizeof(out)));
                    emit(k, rb, gb, ex);
                }
                probe_try_done();
            }

            snprintf(k, sizeof(k), "undec.w.edge.%s", uedges[i].name);
            if (!pUndecW) { emit(k, "SKIP", "-", "-"); }
            else {
                WCHAR out[64];
                volatile DWORD r = 0, g = 0;
                memset(out, FILL_BYTE, sizeof(out));
                probe_try_begin();
                    SetLastError(GLE_SENTINEL);
                    r = pUndecW(uedges[i].null_in ? NULL : L"?foo@@YAHH@Z",
                                uedges[i].null_out ? NULL : out, uedges[i].cap, SW_UNDNAME_COMPLETE);
                    g = GetLastError();
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    char rb[24], gb[24];
                    snprintf(rb, sizeof(rb), "%lu", (unsigned long)r);
                    fmt_gle(gb, sizeof(gb), g);
                    esc_wstr(out, (r > 0 && r < CNT(out)) ? r : 0, esc, sizeof(esc));
                    snprintf(ex, sizeof(ex), "out=%s;mut=%d", r ? esc : "-", buf_mutated(out, sizeof(out)));
                    emit(k, rb, gb, ex);
                }
                probe_try_done();
            }
        }
    }
}

/* =========================================================================
 * Section 6: Version Info Parsing (version.dll)
 * ========================================================================= */
typedef struct {
    BYTE  *buf;
    size_t pos;
    size_t cap;
} ver_builder;

static void vb_align4(ver_builder *vb)
{
    while ((vb->pos & 3u) != 0 && vb->pos < vb->cap) vb->buf[vb->pos++] = 0;
}

static void vb_u16(ver_builder *vb, WORD v)
{
    if (vb->pos + 2 <= vb->cap) {
        vb->buf[vb->pos++] = (BYTE)(v & 0xFFu);
        vb->buf[vb->pos++] = (BYTE)(v >> 8);
    }
}

static void vb_bytes(ver_builder *vb, const void *p, size_t n)
{
    if (vb->pos + n <= vb->cap) {
        memcpy(vb->buf + vb->pos, p, n);
        vb->pos += n;
    }
}

static size_t vb_begin_w(ver_builder *vb, WORD vlen, WORD type, const WCHAR *wkey)
{
    vb_align4(vb);
    size_t start = vb->pos;
    vb_u16(vb, 0);    /* wLength placeholder */
    vb_u16(vb, vlen);
    vb_u16(vb, type);
    size_t kl = (wcslen(wkey) + 1u) * sizeof(WCHAR);
    vb_bytes(vb, wkey, kl);
    vb_align4(vb);
    return start;
}

static void vb_end(ver_builder *vb, size_t start)
{
    WORD len = (WORD)(vb->pos - start);
    vb->buf[start]     = (BYTE)(len & 0xFFu);
    vb->buf[start + 1] = (BYTE)(len >> 8);
}

static void vb_add_str_w(ver_builder *vb, const WCHAR *wkey, const WCHAR *wval)
{
    WORD vlen = (WORD)(wcslen(wval) + 1u);
    size_t st = vb_begin_w(vb, vlen, 1u, wkey);
    vb_bytes(vb, wval, (size_t)vlen * sizeof(WCHAR));
    vb_end(vb, st);
}

static size_t vb_begin_a(ver_builder *vb, WORD vlen, const char *akey)
{
    vb_align4(vb);
    size_t start = vb->pos;
    vb_u16(vb, 0);    /* wLength placeholder */
    vb_u16(vb, vlen); /* 16-bit ANSI VS_VERSIONINFO has no wType field */
    vb_bytes(vb, akey, strlen(akey) + 1u);
    vb_align4(vb);
    return start;
}

static void vb_add_str_a(ver_builder *vb, const char *akey, const char *aval)
{
    WORD vlen = (WORD)(strlen(aval) + 1u);
    size_t st = vb_begin_a(vb, vlen, akey);
    vb_bytes(vb, aval, vlen);
    vb_end(vb, st);
}

static size_t build_ver_unicode(BYTE *buf, size_t cap)
{
    memset(buf, 0, cap);
    ver_builder vb = { buf, 0, cap };
    SW_VS_FIXEDFILEINFO ffi;
    memset(&ffi, 0, sizeof(ffi));
    ffi.dwSignature        = 0xFEEF04BDu;
    ffi.dwStrucVersion     = 0x00010000u;
    ffi.dwFileVersionMS    = 0x00010002u;
    ffi.dwFileVersionLS    = 0x00030004u;
    ffi.dwProductVersionMS = 0x00050006u;
    ffi.dwProductVersionLS = 0x00070008u;
    ffi.dwFileFlagsMask    = 0x0000003Fu;
    ffi.dwFileFlags        = 0x00000001u;
    ffi.dwFileOS           = 0x00040004u;
    ffi.dwFileType         = 0x00000001u;

    size_t root = vb_begin_w(&vb, (WORD)sizeof(ffi), 0u, L"VS_VERSION_INFO");
    vb_bytes(&vb, &ffi, sizeof(ffi));

    size_t sfi = vb_begin_w(&vb, 0u, 1u, L"StringFileInfo");
    size_t st  = vb_begin_w(&vb, 0u, 1u, L"040904b0");
    vb_add_str_w(&vb, L"CompanyName", L"Titania Corp");
    vb_add_str_w(&vb, L"FileVersion", L"1.2.3.4");
    vb_add_str_w(&vb, L"ProductName", L"Sweep13Oracle");
    vb_add_str_w(&vb, L"EmptyVal",    L"");
    vb_end(&vb, st);
    vb_end(&vb, sfi);

    size_t vfi = vb_begin_w(&vb, 0u, 1u, L"VarFileInfo");
    size_t var = vb_begin_w(&vb, 4u, 0u, L"Translation");
    WORD trans[2] = { 0x0409u, 0x04B0u };
    vb_bytes(&vb, trans, sizeof(trans));
    vb_end(&vb, var);
    vb_end(&vb, vfi);

    vb_end(&vb, root);
    return vb.pos;
}

static size_t build_ver_ansi16(BYTE *buf, size_t cap)
{
    memset(buf, 0, cap);
    ver_builder vb = { buf, 0, cap };
    SW_VS_FIXEDFILEINFO ffi;
    memset(&ffi, 0, sizeof(ffi));
    ffi.dwSignature        = 0xFEEF04BDu;
    ffi.dwStrucVersion     = 0x00010000u;
    ffi.dwFileVersionMS    = 0x00010002u;
    ffi.dwFileVersionLS    = 0x00030004u;
    ffi.dwProductVersionMS = 0x00050006u;
    ffi.dwProductVersionLS = 0x00070008u;

    size_t root = vb_begin_a(&vb, (WORD)sizeof(ffi), "VS_VERSION_INFO");
    vb_bytes(&vb, &ffi, sizeof(ffi));

    size_t sfi = vb_begin_a(&vb, 0u, "StringFileInfo");
    size_t st  = vb_begin_a(&vb, 0u, "040904b0");
    vb_add_str_a(&vb, "CompanyName", "Titania Corp");
    vb_add_str_a(&vb, "FileVersion", "1.2.3.4");
    vb_end(&vb, st);
    vb_end(&vb, sfi);

    size_t vfi = vb_begin_a(&vb, 0u, "VarFileInfo");
    size_t var = vb_begin_a(&vb, 4u, "Translation");
    WORD trans[2] = { 0x0409u, 0x04B0u };
    vb_bytes(&vb, trans, sizeof(trans));
    vb_end(&vb, var);
    vb_end(&vb, vfi);

    vb_end(&vb, root);
    return vb.pos;
}

static void probe_sec6_version(void)
{
    typedef BOOL  (WINAPI *fn_VQV_W)(LPCVOID, LPCWSTR, LPVOID *, PUINT);
    typedef BOOL  (WINAPI *fn_VQV_A)(LPCVOID, LPCSTR,  LPVOID *, PUINT);
    typedef DWORD (WINAPI *fn_GFVIS_W)(LPCWSTR, LPDWORD);
    typedef DWORD (WINAPI *fn_GFVISEx_W)(DWORD, LPCWSTR, LPDWORD);

    fn_VQV_W     pVQVW    = (fn_VQV_W)gpa(L"version.dll", "VerQueryValueW");
    fn_VQV_A     pVQVA    = (fn_VQV_A)gpa(L"version.dll", "VerQueryValueA");
    fn_GFVIS_W   pGFVISW  = (fn_GFVIS_W)gpa(L"version.dll", "GetFileVersionInfoSizeW");
    fn_GFVISEx_W pGFVISEx = (fn_GFVISEx_W)gpa(L"version.dll", "GetFileVersionInfoSizeExW");

    /* Large zero-padded buffers so any Windows FE2X tail probe never touches unmapped memory */
    BYTE ver_w[4096], ver_a[4096];
    build_ver_unicode(ver_w, sizeof(ver_w));
    build_ver_ansi16(ver_a, sizeof(ver_a));

    char k[128], ex[256], esc[128];

    /* 6a. VerQueryValueW against synthetic Unicode VS_VERSIONINFO */
    {
        static const struct { const char *name; LPCWSTR sub; int kind; /* 0=ffi,1=trans,2=wstr,3=raw */ } qws[] = {
            { "root",          L"\\",                                         0 },
            { "empty",         L"",                                           0 },
            { "translation",   L"\\VarFileInfo\\Translation",                 1 },
            { "trans_nolead",  L"VarFileInfo\\Translation",                   1 },
            { "company",       L"\\StringFileInfo\\040904b0\\CompanyName",    2 },
            { "company_upper", L"\\StringFileInfo\\040904B0\\CompanyName",    2 },
            { "filever",       L"\\StringFileInfo\\040904b0\\FileVersion",    2 },
            { "prodname",      L"\\StringFileInfo\\040904b0\\ProductName",    2 },
            { "emptyval",      L"\\StringFileInfo\\040904b0\\EmptyVal",       2 },
            { "missing_key",   L"\\StringFileInfo\\040904b0\\NoSuchKey",      3 },
            { "wrong_lang",    L"\\StringFileInfo\\040704b0\\CompanyName",    3 },
            { "table_node",    L"\\StringFileInfo\\040904b0",                 3 },
            { "sfi_node",      L"\\StringFileInfo",                           3 },
            { "nonexistent",   L"\\NonExistent\\Path",                        3 },
            { "double_bs",     L"\\\\",                                       0 },
            { "trailing_path", L"\\StringFileInfo\\040904b0\\CompanyName\\X", 3 }
        };
        for (size_t i = 0; i < CNT(qws); i++) {
            snprintf(k, sizeof(k), "ver.vqvw.%s", qws[i].name);
            if (!pVQVW) { emit(k, "SKIP", "-", "-"); continue; }
            LPVOID ptr = NULL;
            volatile UINT len = SENT_U32;
            volatile DWORD g = 0;
            volatile BOOL ok = FALSE;
            probe_try_begin();
                UINT tl = SENT_U32;
                SetLastError(GLE_SENTINEL);
                ok = pVQVW(ver_w, qws[i].sub, &ptr, &tl);
                g = GetLastError();
                len = tl;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                if (ok && ptr && qws[i].kind == 0 && len >= sizeof(SW_VS_FIXEDFILEINFO)) {
                    const SW_VS_FIXEDFILEINFO *f = (const SW_VS_FIXEDFILEINFO *)ptr;
                    snprintf(ex, sizeof(ex), "len=%u;sig=0x%08lx;fv=%08lx.%08lx",
                             len, (unsigned long)f->dwSignature,
                             (unsigned long)f->dwFileVersionMS, (unsigned long)f->dwFileVersionLS);
                } else if (ok && ptr && qws[i].kind == 1 && len >= 4u) {
                    const WORD *tr = (const WORD *)ptr;
                    snprintf(ex, sizeof(ex), "len=%u;lang=0x%04x;cp=0x%04x", len, tr[0], tr[1]);
                } else if (ok && ptr && qws[i].kind == 2) {
                    size_t sl = len > 0 ? len - 1 : 0;
                    esc_wstr((const WCHAR *)ptr, sl, esc, sizeof(esc));
                    snprintf(ex, sizeof(ex), "len=%u;val=%s", len, esc);
                } else {
                    snprintf(ex, sizeof(ex), "len=%u;nonnull=%d", len, ptr != NULL);
                }
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }
    }

    /* 6b. VerQueryValueA against synthetic 16-bit ANSI blob AND raw Unicode blob */
    {
        static const struct { const char *name; LPCSTR sub; int kind; } qas[] = {
            { "root",        "\\",                                      0 },
            { "empty",       "",                                        0 },
            { "translation", "\\VarFileInfo\\Translation",              1 },
            { "company",     "\\StringFileInfo\\040904b0\\CompanyName", 2 },
            { "filever",     "\\StringFileInfo\\040904b0\\FileVersion", 2 },
            { "missing_key", "\\StringFileInfo\\040904b0\\NoSuchKey",   3 }
        };
        for (int blob = 0; blob < 2; blob++) {
            const BYTE *blk = (blob == 0) ? ver_a : ver_w;
            const char *btag = (blob == 0) ? "ansi16" : "uniblk";
            for (size_t i = 0; i < CNT(qas); i++) {
                snprintf(k, sizeof(k), "ver.vqva.%s.%s", btag, qas[i].name);
                if (!pVQVA) { emit(k, "SKIP", "-", "-"); continue; }
                LPVOID ptr = NULL;
                volatile UINT len = SENT_U32;
                volatile DWORD g = 0;
                volatile BOOL ok = FALSE;
                probe_try_begin();
                    UINT tl = SENT_U32;
                    SetLastError(GLE_SENTINEL);
                    ok = pVQVA(blk, qas[i].sub, &ptr, &tl);
                    g = GetLastError();
                    len = tl;
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    if (ok && ptr && qas[i].kind == 0 && len >= sizeof(SW_VS_FIXEDFILEINFO)) {
                        const SW_VS_FIXEDFILEINFO *f = (const SW_VS_FIXEDFILEINFO *)ptr;
                        snprintf(ex, sizeof(ex), "len=%u;sig=0x%08lx", len, (unsigned long)f->dwSignature);
                    } else if (ok && ptr && qas[i].kind == 1 && len >= 4u) {
                        const WORD *tr = (const WORD *)ptr;
                        snprintf(ex, sizeof(ex), "len=%u;lang=0x%04x;cp=0x%04x", len, tr[0], tr[1]);
                    } else if (ok && ptr && qas[i].kind == 2) {
                        size_t sl = len > 0 ? len - 1 : 0;
                        esc_bytes((const BYTE *)ptr, sl, esc, sizeof(esc));
                        snprintf(ex, sizeof(ex), "len=%u;val=%s", len, esc);
                    } else {
                        snprintf(ex, sizeof(ex), "len=%u;nonnull=%d", len, ptr != NULL);
                    }
                    emit_bool(k, ok, g, ex);
                }
                probe_try_done();
            }
        }
    }

    /* 6c. NULL args & corrupt/truncated VS_VERSIONINFO headers */
    {
        static const struct { const char *name; int np; int ns; int nb; int nl; } vnulls[] = {
            { "null_pblock", 1, 0, 0, 0 },
            { "null_sub",    0, 1, 0, 0 },
            { "null_outbuf", 0, 0, 1, 0 },
            { "null_pulen",  0, 0, 0, 1 }
        };
        for (size_t i = 0; i < CNT(vnulls); i++) {
            snprintf(k, sizeof(k), "ver.vqvw.edge.%s", vnulls[i].name);
            if (!pVQVW) { emit(k, "SKIP", "-", "-"); }
            else {
                LPVOID ptr = NULL;
                volatile UINT len = SENT_U32;
                volatile DWORD g = 0;
                volatile BOOL ok = FALSE;
                probe_try_begin();
                    UINT tl = SENT_U32;
                    SetLastError(GLE_SENTINEL);
                    ok = pVQVW(vnulls[i].np ? NULL : ver_w,
                               vnulls[i].ns ? NULL : L"\\",
                               vnulls[i].nb ? NULL : &ptr,
                               vnulls[i].nl ? NULL : &tl);
                    g = GetLastError();
                    len = tl;
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "len=%u;nonnull=%d", len, ptr != NULL);
                    emit_bool(k, ok, g, ex);
                }
                probe_try_done();
            }

            snprintf(k, sizeof(k), "ver.vqva.edge.%s", vnulls[i].name);
            if (!pVQVA) { emit(k, "SKIP", "-", "-"); }
            else {
                LPVOID ptr = NULL;
                volatile UINT len = SENT_U32;
                volatile DWORD g = 0;
                volatile BOOL ok = FALSE;
                probe_try_begin();
                    UINT tl = SENT_U32;
                    SetLastError(GLE_SENTINEL);
                    ok = pVQVA(vnulls[i].np ? NULL : ver_a,
                               vnulls[i].ns ? NULL : "\\",
                               vnulls[i].nb ? NULL : &ptr,
                               vnulls[i].nl ? NULL : &tl);
                    g = GetLastError();
                    len = tl;
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    snprintf(ex, sizeof(ex), "len=%u;nonnull=%d", len, ptr != NULL);
                    emit_bool(k, ok, g, ex);
                }
                probe_try_done();
            }
        }

        /* Corrupt headers (safe: never zero child wLength to avoid parser loops) */
        BYTE bad[512];
        for (int c = 0; c < 4; c++) {
            static const char *const cnames[4] = { "wlen0", "wlen4", "bad_key", "bad_vlen" };
            memset(bad, 0, sizeof(bad));
            memcpy(bad, ver_w, sizeof(bad));
            if (c == 0) { bad[0] = 0; bad[1] = 0; }
            else if (c == 1) { bad[0] = 4; bad[1] = 0; }
            else if (c == 2) { bad[6] = 'X'; }
            else { bad[2] = 0xFF; bad[3] = 0x0F; } /* wValueLength > wLength */

            snprintf(k, sizeof(k), "ver.vqvw.corrupt.%s", cnames[c]);
            if (!pVQVW) { emit(k, "SKIP", "-", "-"); continue; }
            LPVOID ptr = NULL;
            volatile UINT len = SENT_U32;
            volatile DWORD g = 0;
            volatile BOOL ok = FALSE;
            probe_try_begin();
                UINT tl = SENT_U32;
                SetLastError(GLE_SENTINEL);
                ok = pVQVW(bad, L"\\", &ptr, &tl);
                g = GetLastError();
                len = tl;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                snprintf(ex, sizeof(ex), "len=%u;nonnull=%d", len, ptr != NULL);
                emit_bool(k, ok, g, ex);
            }
            probe_try_done();
        }
    }

    /* 6d. GetFileVersionInfoSizeW & GetFileVersionInfoSizeExW on nonexistent & empty paths */
    {
        static const WCHAR nofile[] = L"C:\\__titania_no_such_file_sweep13__.dll";
        static const struct { const char *name; LPCWSTR path; int null_h; } gf_cases[] = {
            { "nofile",        nofile, 0 },
            { "nofile_nullh",  nofile, 1 },
            { "empty",         L"",    0 },
            { "null_path",     NULL,   0 }
        };
        for (size_t i = 0; i < CNT(gf_cases); i++) {
            snprintf(k, sizeof(k), "ver.gfvisw.%s", gf_cases[i].name);
            if (!pGFVISW) { emit(k, "SKIP", "-", "-"); }
            else {
                volatile DWORD r = SENT_U32, h = SENT_U32, g = 0;
                probe_try_begin();
                    DWORD th = SENT_U32;
                    SetLastError(GLE_SENTINEL);
                    r = pGFVISW(gf_cases[i].path, gf_cases[i].null_h ? NULL : &th);
                    g = GetLastError();
                    h = th;
                probe_try_end();
                if (_exc) emit_exc(k, _exc_code);
                else {
                    char rb[24], gb[24];
                    snprintf(rb, sizeof(rb), "%lu", (unsigned long)r);
                    fmt_gle(gb, sizeof(gb), g);
                    snprintf(ex, sizeof(ex), "h=0x%08lx", (unsigned long)h);
                    emit(k, rb, gb, ex);
                }
                probe_try_done();
            }
        }
        static const struct { const char *name; DWORD fl; LPCWSTR path; } gfex[] = {
            { "loc_nofile",  1u,          nofile },
            { "neut_nofile", 2u,          nofile },
            { "badfl_nofile",0xFFFFFFFFu, nofile },
            { "loc_empty",   1u,          L"" },
            { "loc_null",    1u,          NULL }
        };
        for (size_t i = 0; i < CNT(gfex); i++) {
            snprintf(k, sizeof(k), "ver.gfvisexw.%s", gfex[i].name);
            if (!pGFVISEx) { emit(k, "SKIP", "-", "-"); continue; }
            volatile DWORD r = SENT_U32, h = SENT_U32, g = 0;
            probe_try_begin();
                DWORD th = SENT_U32;
                SetLastError(GLE_SENTINEL);
                r = pGFVISEx(gfex[i].fl, gfex[i].path, &th);
                g = GetLastError();
                h = th;
            probe_try_end();
            if (_exc) emit_exc(k, _exc_code);
            else {
                char rb[24], gb[24];
                snprintf(rb, sizeof(rb), "%lu", (unsigned long)r);
                fmt_gle(gb, sizeof(gb), g);
                snprintf(ex, sizeof(ex), "h=0x%08lx", (unsigned long)h);
                emit(k, rb, gb, ex);
            }
            probe_try_done();
        }
    }
}

int main(void)
{
    typedef HRESULT (STDAPICALLTYPE *fn_CoInitEx)(LPVOID, DWORD);
    typedef void    (STDAPICALLTYPE *fn_CoUninit)(void);

    setvbuf(stdout, NULL, _IONBF, 0);
    install_noop_iph();
    drop_dangerous_privileges();
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, probe_veh);
#endif

    fn_CoInitEx pCoInit   = (fn_CoInitEx)gpa(L"ole32.dll", "CoInitializeEx");
    fn_CoUninit pCoUninit = (fn_CoUninit)gpa(L"ole32.dll", "CoUninitialize");
    int com_ok = (pCoInit && SUCCEEDED(pCoInit(NULL, 0 /* COINIT_MULTITHREADED */)));

    printf("key\tret\tgle\textra\n");

    probe_sec1_crypt_string();
    probe_sec2_asn1();
    probe_sec3_compression();
    probe_sec4_xmllite();
    probe_sec5_dbghelp();
    probe_sec6_version();

    if (com_ok && pCoUninit) pCoUninit();
    fflush(stdout);
    return 0;
}
