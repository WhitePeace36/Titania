/*
 * sweep20_oracle.c - Sweep Pack 20: WinRT/HSTRING, PropertySystem (PropSys),
 *                    DPAPI/Crypt32/Cert/WinTrust, CredMan, LZ32 & Cabinet
 *                    (FCI/FDI), DbgHelp/ImageHlp & PSAPI, and MSI
 *
 * Strictly OFFLINE, headless, and CI-safe (no network calls, no UI prompts,
 * isolated temp directory cleaned up on exit, CredMan target always deleted).
 *
 * Covers 7 deterministic Windows 11 10.0.26100 matrices (~550 probes):
 *   1. WinRT / HSTRING (combase.dll): Create/Reference/Duplicate/Delete,
 *      Len/Empty/RawBuffer, Compare/Concat/Substring/Trim/HasEmbeddedNull,
 *      RoInitialize/RoUninitialize/RoGetActivationFactory
 *   2. PropertySystem (propsys.dll + ole32.dll): InitPropVariantFrom*,
 *      PropVariantTo*, PropVariantCompareEx, PropVariantChangeType,
 *      PSCreateMemoryPropertyStore, PSPropertyKeyFrom/ToString,
 *      PSGetPropertyDescriptionByName
 *   3. DPAPI / Cert / Store / WinTrust (crypt32.dll, wintrust.dll):
 *      CryptProtectData/UnprotectData, CryptProtectMemory/UnprotectMemory,
 *      CertOpenStore/AddEncoded/CreateContext/Enum/NameToStr/StrToName/
 *      FindExtension/OIDToAlgId/AlgIdToOID/FindOIDInfo, WinVerifyTrust (offline)
 *   4. CredMan (advapi32.dll): CredWriteW/ReadW/EnumerateW/DeleteW,
 *      CredIsMarshaledCredentialW, CredFree
 *   5. LZ32 & Cabinet (lz32.dll, cabinet.dll): LZOpenFileW/A, LZSeek/Read/
 *      Copy/Close, GetExpandedNameW/A; FCI create/add/flush/destroy +
 *      FDI create/isCabinet/copy/destroy roundtrip & error matrix
 *   6. DbgHelp/ImageHlp & PSAPI (dbghelp.dll, imagehlp.dll, psapi.dll):
 *      ImageNtHeader, ImageRvaToVa, ImageDirectoryEntryToData(Ex),
 *      CheckSumMappedFile, MakeSureDirectoryPathExists, SymInitialize/
 *      Cleanup/Options, UnDecorateSymbolName, EnumProcessModules(Ex),
 *      GetModuleInformation, GetModuleBaseNameW/A, GetProcessMemoryInfo,
 *      GetMappedFileNameW
 *   7. MSI (msi.dll): MsiCreateRecord, MsiRecord*, MsiFormatRecordW,
 *      MsiOpenDatabaseW (CREATE/READONLY), CREATE TABLE/INSERT/SELECT/UPDATE/
 *      DELETE via MsiDatabaseOpenViewW/MsiViewExecute/MsiViewFetch/Commit
 *
 * Imports ONLY KERNEL32.dll + CRT; compiles cleanly with both MSVC
 * (cl /nologo /O2 /std:c11) and MinGW GCC (-O2 -std=c11 -Wall -Wextra -Werror).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <inttypes.h>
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

#ifndef STDMETHODCALLTYPE
#define STDMETHODCALLTYPE __stdcall
#endif

#define CNT(a)       (sizeof(a) / sizeof((a)[0]))
#define GLE_SENTINEL 0x55AA1234u
#define COM_VT(obj)  (*(const uintptr_t *const *)(obj))
#define COM_FN(fn_t, obj, slot) ((fn_t)(COM_VT(obj)[(slot)]))

/* =========================================================================
 * Manual ABI types & _Static_assert checks (verified against x64 & x86 SDK)
 * ========================================================================= */
typedef void *SW_HSTRING;
typedef struct {
    uintptr_t reserved1;
    char      reserved2[16];
} SW_HSTRING_HEADER;

typedef struct {
    GUID  fmtid;
    DWORD pid;
} SW_PROPERTYKEY;

typedef struct {
    WORD vt;
    WORD wReserved1;
    WORD wReserved2;
    WORD wReserved3;
    union {
        LONG      lVal;
        ULONG     ulVal;
        LONGLONG  hVal;
        double    dblVal;
        SHORT     boolVal;
        LPWSTR    pwszVal;
        GUID     *puuid;
        struct { ULONG cb; BYTE *pElems; } caub;
        struct { ULONG cElems; LPWSTR *pElems; } calpwstr;
        BYTE      raw[sizeof(void *) == 8 ? 16 : 8];
    } u;
} SW_PROPVARIANT;

typedef struct {
    DWORD cbData;
    BYTE *pbData;
} SW_DATA_BLOB;

typedef struct {
    LPSTR        pszObjId;
    BOOL         fCritical;
    SW_DATA_BLOB Value;
} SW_CERT_EXTENSION;

typedef struct {
    LPSTR        pszObjId;
    SW_DATA_BLOB Parameters;
} SW_CRYPT_ALGID;

typedef struct {
    DWORD cbData;
    BYTE *pbData;
    DWORD cUnusedBits;
} SW_CRYPT_BIT_BLOB;

typedef struct {
    SW_CRYPT_ALGID    Algorithm;
    SW_CRYPT_BIT_BLOB PublicKey;
} SW_CERT_PUBKEY_INFO;

typedef struct {
    DWORD               dwVersion;
    SW_DATA_BLOB        SerialNumber;
    SW_CRYPT_ALGID      SignatureAlgorithm;
    SW_DATA_BLOB        Issuer;
    FILETIME            NotBefore;
    FILETIME            NotAfter;
    SW_DATA_BLOB        Subject;
    SW_CERT_PUBKEY_INFO SubjectPublicKeyInfo;
    SW_CRYPT_BIT_BLOB   IssuerUniqueId;
    SW_CRYPT_BIT_BLOB   SubjectUniqueId;
    DWORD               cExtension;
    SW_CERT_EXTENSION  *rgExtension;
} SW_CERT_INFO;

typedef struct {
    DWORD         dwCertEncodingType;
    BYTE         *pbCertEncoded;
    DWORD         cbCertEncoded;
    SW_CERT_INFO *pCertInfo;
    void         *hCertStore;
} SW_CERT_CONTEXT;

typedef struct {
    DWORD        cbSize;
    LPCSTR       pszOID;
    LPCWSTR      pwszName;
    DWORD        dwGroupId;
    DWORD        dwValue;
    SW_DATA_BLOB ExtraInfo;
} SW_CRYPT_OID_INFO;

typedef struct {
    DWORD   cbStruct;
    LPCWSTR pcwszFilePath;
    HANDLE  hFile;
    GUID   *pgKnownSubject;
} SW_WINTRUST_FILE_INFO;

typedef struct {
    DWORD                  cbStruct;
    LPVOID                 pPolicyCallbackData;
    LPVOID                 pSIPClientData;
    DWORD                  dwUIChoice;
    DWORD                  fdwRevocationChecks;
    DWORD                  dwUnionChoice;
    SW_WINTRUST_FILE_INFO *pFile;
    DWORD                  dwStateAction;
    HANDLE                 hWVTStateData;
    WCHAR                 *pwszURLReference;
    DWORD                  dwProvFlags;
    DWORD                  dwUIContext;
    void                  *pSignatureSettings;
} SW_WINTRUST_DATA;

typedef struct {
    DWORD    Flags;
    DWORD    Type;
    LPWSTR   TargetName;
    LPWSTR   Comment;
    FILETIME LastWritten;
    DWORD    CredentialBlobSize;
    LPBYTE   CredentialBlob;
    DWORD    Persist;
    DWORD    AttributeCount;
    void    *Attributes;
    LPWSTR   TargetAlias;
    LPWSTR   UserName;
} SW_CREDENTIALW;

typedef struct {
    int  erfOper;
    int  erfType;
    BOOL fError;
} SW_ERF;

typedef struct {
    ULONG  cb;
    ULONG  cbFolderThresh;
    UINT   cbReserveCFHeader;
    UINT   cbReserveCFFolder;
    UINT   cbReserveCFData;
    int    iCab;
    int    iDisk;
    int    fFailOnIncompressible;
    USHORT setID;
    char   szDisk[256];
    char   szCab[256];
    char   szCabPath[256];
} SW_CCAB;

typedef struct {
    LONG   cbCabinet;
    USHORT cFolders;
    USHORT cFiles;
    USHORT setID;
    USHORT iCabinet;
    BOOL   fReserve;
    BOOL   hasprev;
    BOOL   hasnext;
} SW_FDICABINETINFO;

typedef struct {
    LONG    cb;
    char   *psz1;
    char   *psz2;
    char   *psz3;
    void   *pv;
    INT_PTR hf;
    USHORT  date;
    USHORT  time;
    USHORT  attribs;
    USHORT  setID;
    USHORT  iCabinet;
    USHORT  iFolder;
    int     fdie;
} SW_FDINOTIFICATION;

typedef struct {
    LPVOID lpBaseOfDll;
    DWORD  SizeOfImage;
    LPVOID EntryPoint;
} SW_MODULEINFO;

typedef struct {
    DWORD  cb;
    DWORD  PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
} SW_PROCESS_MEMORY_COUNTERS;

typedef ULONG SW_MSIHANDLE;

/* Compile-time ABI checks for both x64 and x86 */
_Static_assert(sizeof(SW_HSTRING_HEADER) == (sizeof(void *) == 8 ? 24u : 20u), "HSTRING_HEADER ABI");
_Static_assert(sizeof(SW_PROPERTYKEY) == 20u, "PROPERTYKEY ABI");
_Static_assert(sizeof(SW_PROPVARIANT) == (sizeof(void *) == 8 ? 24u : 16u), "PROPVARIANT ABI");
_Static_assert(sizeof(SW_DATA_BLOB) == (sizeof(void *) == 8 ? 16u : 8u), "DATA_BLOB ABI");
_Static_assert(sizeof(SW_CERT_EXTENSION) == (sizeof(void *) == 8 ? 32u : 16u), "CERT_EXTENSION ABI");
_Static_assert(sizeof(SW_CERT_INFO) == (sizeof(void *) == 8 ? 208u : 112u), "CERT_INFO ABI");
_Static_assert(offsetof(SW_CERT_INFO, Subject) == (sizeof(void *) == 8 ? 80u : 48u), "CERT_INFO.Subject ABI");
_Static_assert(offsetof(SW_CERT_INFO, cExtension) == (sizeof(void *) == 8 ? 192u : 104u), "CERT_INFO.cExt ABI");
_Static_assert(offsetof(SW_CERT_INFO, rgExtension) == (sizeof(void *) == 8 ? 200u : 108u), "CERT_INFO.rgExt ABI");
_Static_assert(sizeof(SW_CERT_CONTEXT) == (sizeof(void *) == 8 ? 40u : 20u), "CERT_CONTEXT ABI");
_Static_assert(offsetof(SW_CERT_CONTEXT, pCertInfo) == (sizeof(void *) == 8 ? 24u : 12u), "CERT_CONTEXT.pCertInfo ABI");
_Static_assert(sizeof(SW_WINTRUST_FILE_INFO) == (sizeof(void *) == 8 ? 32u : 16u), "WINTRUST_FILE_INFO ABI");
_Static_assert(sizeof(SW_WINTRUST_DATA) == (sizeof(void *) == 8 ? 88u : 52u), "WINTRUST_DATA ABI");
_Static_assert(offsetof(SW_WINTRUST_DATA, pFile) == (sizeof(void *) == 8 ? 40u : 24u), "WINTRUST_DATA.pFile ABI");
_Static_assert(sizeof(SW_CREDENTIALW) == (sizeof(void *) == 8 ? 80u : 52u), "CREDENTIALW ABI");
_Static_assert(offsetof(SW_CREDENTIALW, CredentialBlob) == (sizeof(void *) == 8 ? 40u : 28u), "CREDENTIALW.Blob ABI");
_Static_assert(sizeof(SW_ERF) == 12u, "ERF ABI");
_Static_assert(sizeof(SW_CCAB) == 804u, "CCAB ABI");
_Static_assert(offsetof(SW_CCAB, szCab) == 290u, "CCAB.szCab ABI");
_Static_assert(offsetof(SW_CCAB, szCabPath) == 546u, "CCAB.szCabPath ABI");
_Static_assert(sizeof(SW_FDICABINETINFO) == 24u, "FDICABINETINFO ABI");
_Static_assert(sizeof(SW_FDINOTIFICATION) == (sizeof(void *) == 8 ? 64u : 40u), "FDINOTIFICATION ABI");
_Static_assert(offsetof(SW_FDINOTIFICATION, pv) == (sizeof(void *) == 8 ? 32u : 16u), "FDINOTIFICATION.pv ABI");
_Static_assert(offsetof(SW_FDINOTIFICATION, hf) == (sizeof(void *) == 8 ? 40u : 20u), "FDINOTIFICATION.hf ABI");
_Static_assert(sizeof(SW_MODULEINFO) == (sizeof(void *) == 8 ? 24u : 12u), "MODULEINFO ABI");
_Static_assert(sizeof(SW_PROCESS_MEMORY_COUNTERS) == (sizeof(void *) == 8 ? 72u : 40u), "PROCESS_MEMORY_COUNTERS ABI");

/* =========================================================================
 * Harness: dynamic loader, SEH/VEH guard, TSV emission, temp directory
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
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    /* Catch only NTSTATUS faults (0xC0xxxxxx), never internal C++ exceptions */
    if (g_veh_armed && (c & 0xF0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW) {
        g_veh_armed = 0;
        g_veh_code = c;
        longjmp(g_veh_jmp, 1);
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

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) snprintf(dst, cap, "UNCHANGED");
    else snprintf(dst, cap, "0x%08lx", (unsigned long)gle);
}

static void emit(const char *key, const char *ret, const char *gle, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, ret, gle, (extra && extra[0]) ? extra : "-");
}

static void emit_exc(const char *key, DWORD code)
{
    char rb[32];
    snprintf(rb, sizeof(rb), "EXC:0x%08lx", (unsigned long)code);
    emit(key, rb, "-", "-");
}

static void emit_hr(const char *key, HRESULT hr, const char *extra)
{
    char rb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)(uint32_t)hr);
    emit(key, rb, "-", extra);
}

static void emit_bool_fn(const char *key, BOOL ok, DWORD gle, const char *extra)
{
    char gb[24];
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, ok ? "1" : "0", gb, extra);
}

static void emit_u32_fn(const char *key, DWORD v, DWORD gle, const char *extra)
{
    char rb[24], gb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static void emit_int_fn(const char *key, long long v, DWORD gle, const char *extra)
{
    char rb[32], gb[24];
    snprintf(rb, sizeof(rb), "%lld", v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static void emit_ptr_fn(const char *key, const void *p, DWORD gle, const char *extra)
{
    char gb[24];
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, p ? "NONNULL" : "NULL", gb, extra);
}

#define TRY_HR(k_, expr_) do { volatile HRESULT _th = 0; \
    probe_try_begin(); _th = (expr_); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_hr((k_), _th, "-"); probe_try_done(); } while (0)

#define TRY_BOOL(k_, expr_) do { volatile BOOL _tb = FALSE; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _tb = (expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_bool_fn((k_), _tb, _tg, "-"); probe_try_done(); } while (0)

#define TRY_U32(k_, expr_) do { volatile DWORD _tu = 0; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _tu = (expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_u32_fn((k_), _tu, _tg, "-"); probe_try_done(); } while (0)

#define TRY_INT(k_, expr_) do { volatile long long _ti = 0; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _ti = (long long)(expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_int_fn((k_), _ti, _tg, "-"); probe_try_done(); } while (0)

#define TRY_PTR(k_, expr_) do { void *volatile _tp = NULL; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _tp = (void *)(uintptr_t)(expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_ptr_fn((k_), _tp, _tg, "-"); probe_try_done(); } while (0)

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
            int r = snprintf(dst + o, cap - o, "\\u%04x", c & 0xFFFFu);
            if (r > 0) o += (size_t)r;
        }
    }
    dst[o] = '\0';
}

static void com_release(void *p)
{
    if (!p) return;
    typedef ULONG (STDMETHODCALLTYPE *fn_Rel)(void *);
    COM_FN(fn_Rel, p, 2)(p);
}

static WCHAR g_tmpdir_w[MAX_PATH];
static char  g_tmpdir_a[200];

static void init_tmpdir(void)
{
    WCHAR base[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, base);
    if (!n || n >= MAX_PATH - 40) wcscpy(base, L".\\");
    swprintf(g_tmpdir_w, MAX_PATH, L"%stitania_sw20_%lu", base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_tmpdir_w, NULL);
    WideCharToMultiByte(CP_ACP, 0, g_tmpdir_w, -1, g_tmpdir_a, (int)sizeof(g_tmpdir_a), NULL, NULL);
    g_tmpdir_a[sizeof(g_tmpdir_a) - 1] = '\0';
}

static void rmtree_w(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH], child[MAX_PATH];
    WIN32_FIND_DATAW fd;
    swprintf(pat, MAX_PATH, L"%s\\*", dir);
    HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            swprintf(child, MAX_PATH, L"%s\\%s", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) rmtree_w(child);
            else DeleteFileW(child);
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    RemoveDirectoryW(dir);
}

static BOOL write_file_bytes_w(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, data, len, &wr, NULL);
    CloseHandle(h);
    return ok && wr == len;
}

/* =========================================================================
 * Section 1: WinRT / HSTRING (combase.dll)
 * ========================================================================= */
static const GUID SW_IID_IUnknown =
    { 0x00000000u, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID SW_IID_BAD =
    { 0x11223344u, 0x5566u, 0x7788u, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };

static void probe_sec1_winrt(void)
{
    typedef HRESULT (WINAPI *fn_WCS)(LPCWSTR, UINT32, SW_HSTRING *);
    typedef HRESULT (WINAPI *fn_WCSR)(LPCWSTR, UINT32, SW_HSTRING_HEADER *, SW_HSTRING *);
    typedef HRESULT (WINAPI *fn_WDS)(SW_HSTRING);
    typedef HRESULT (WINAPI *fn_WDup)(SW_HSTRING, SW_HSTRING *);
    typedef PCWSTR  (WINAPI *fn_WBuf)(SW_HSTRING, UINT32 *);
    typedef UINT32  (WINAPI *fn_WLen)(SW_HSTRING);
    typedef BOOL    (WINAPI *fn_WEmpty)(SW_HSTRING);
    typedef HRESULT (WINAPI *fn_WCmp)(SW_HSTRING, SW_HSTRING, INT32 *);
    typedef HRESULT (WINAPI *fn_WCat)(SW_HSTRING, SW_HSTRING, SW_HSTRING *);
    typedef HRESULT (WINAPI *fn_WSub)(SW_HSTRING, UINT32, SW_HSTRING *);
    typedef HRESULT (WINAPI *fn_WSubL)(SW_HSTRING, UINT32, UINT32, SW_HSTRING *);
    typedef HRESULT (WINAPI *fn_WTrim)(SW_HSTRING, SW_HSTRING, SW_HSTRING *);
    typedef HRESULT (WINAPI *fn_WEmb)(SW_HSTRING, BOOL *);
    typedef HRESULT (WINAPI *fn_RoInit)(int);
    typedef void    (WINAPI *fn_RoUninit)(void);
    typedef HRESULT (WINAPI *fn_RoGetAF)(SW_HSTRING, const GUID *, void **);

    fn_WCS      pWCS    = (fn_WCS)gpa(L"combase.dll", "WindowsCreateString");
    fn_WCSR     pWCSR   = (fn_WCSR)gpa(L"combase.dll", "WindowsCreateStringReference");
    fn_WDS      pWDS    = (fn_WDS)gpa(L"combase.dll", "WindowsDeleteString");
    fn_WDup     pWDup   = (fn_WDup)gpa(L"combase.dll", "WindowsDuplicateString");
    fn_WBuf     pWBuf   = (fn_WBuf)gpa(L"combase.dll", "WindowsGetStringRawBuffer");
    fn_WLen     pWLen   = (fn_WLen)gpa(L"combase.dll", "WindowsGetStringLen");
    fn_WEmpty   pWEmpty = (fn_WEmpty)gpa(L"combase.dll", "WindowsIsStringEmpty");
    fn_WCmp     pWCmp   = (fn_WCmp)gpa(L"combase.dll", "WindowsCompareStringOrdinal");
    fn_WCat     pWCat   = (fn_WCat)gpa(L"combase.dll", "WindowsConcatString");
    fn_WSub     pWSub   = (fn_WSub)gpa(L"combase.dll", "WindowsSubstring");
    fn_WSubL    pWSubL  = (fn_WSubL)gpa(L"combase.dll", "WindowsSubstringWithSpecifiedLength");
    fn_WTrim    pWTrimS = (fn_WTrim)gpa(L"combase.dll", "WindowsTrimStringStart");
    fn_WTrim    pWTrimE = (fn_WTrim)gpa(L"combase.dll", "WindowsTrimStringEnd");
    fn_WEmb     pWEmb   = (fn_WEmb)gpa(L"combase.dll", "WindowsStringHasEmbeddedNull");
    fn_RoInit   pRoInit = (fn_RoInit)gpa(L"combase.dll", "RoInitialize");
    fn_RoUninit pRoUnin = (fn_RoUninit)gpa(L"combase.dll", "RoUninitialize");
    fn_RoGetAF  pRoAF   = (fn_RoGetAF)gpa(L"combase.dll", "RoGetActivationFactory");

    char ex[192], sb[128];
    HRESULT hr;
    if (!pWCS || !pWDS || !pWBuf || !pWLen) {
        emit("winrt.init", "SKIP", "-", "missing_combase");
        return;
    }

    /* 1A. WindowsCreateString */
    SW_HSTRING hs_hello = NULL, hs_world = NULL, hs_empty = NULL, hs_nul = NULL, hs_tmp = NULL;
    hr = pWCS(L"Hello", 5, &hs_hello);
    emit_hr("winrt.wcs.hello", hr, hs_hello ? "NONNULL" : "NULL");
    hr = pWCS(L"World", 5, &hs_world);
    emit_hr("winrt.wcs.world", hr, hs_world ? "NONNULL" : "NULL");
    hr = pWCS(L"", 0, &hs_empty);
    emit_hr("winrt.wcs.empty", hr, hs_empty ? "NONNULL" : "NULL");
    hr = pWCS(NULL, 0, &hs_tmp);
    emit_hr("winrt.wcs.null_len0", hr, hs_tmp ? "NONNULL" : "NULL");
    if (hs_tmp) { pWDS(hs_tmp); hs_tmp = NULL; }
    hr = pWCS(NULL, 3, &hs_tmp);
    emit_hr("winrt.wcs.null_len3", hr, hs_tmp ? "NONNULL" : "NULL");
    static const WCHAR w_emb[4] = { 'a', 0, 'b', 0 };
    hr = pWCS(w_emb, 3, &hs_nul);
    emit_hr("winrt.wcs.embedded_nul", hr, hs_nul ? "NONNULL" : "NULL");
    TRY_HR("winrt.wcs.null_out", pWCS(L"abc", 3, NULL));

    /* 1B. WindowsCreateStringReference */
    if (pWCSR) {
        SW_HSTRING_HEADER hdr;
        SW_HSTRING href = NULL;
        hr = pWCSR(L"RefStr", 6, &hdr, &href);
        emit_hr("winrt.wcsr.ok", hr, href ? "NONNULL" : "NULL");
        if (SUCCEEDED(hr) && href) {
            UINT32 l = 0;
            PCWSTR b = pWBuf(href, &l);
            esc_wstr(b, l, sb, sizeof(sb));
            snprintf(ex, sizeof(ex), "len=%u,txt=%s", l, sb);
            emit("winrt.wcsr.rawbuf", "ok", "-", ex);
            emit_hr("winrt.wcsr.delete_noop", pWDS(href), "-");
        }
        SW_HSTRING_HEADER hdr2;
        SW_HSTRING href2 = NULL;
        hr = pWCSR(L"", 0, &hdr2, &href2);
        emit_hr("winrt.wcsr.empty", hr, href2 ? "NONNULL" : "NULL");
        hr = pWCSR(NULL, 0, &hdr2, &href2);
        emit_hr("winrt.wcsr.null_len0", hr, href2 ? "NONNULL" : "NULL");
        hr = pWCSR(NULL, 3, &hdr2, &href2);
        emit_hr("winrt.wcsr.null_len3", hr, href2 ? "NONNULL" : "NULL");
        static const WCHAR non_nul[3] = { 'X', 'Y', 'Z' };
        hr = pWCSR(non_nul, 2, &hdr2, &href2);
        emit_hr("winrt.wcsr.non_nul_term", hr, href2 ? "NONNULL" : "NULL");
        hr = pWCSR(w_emb, 3, &hdr2, &href2);
        emit_hr("winrt.wcsr.emb_nul", hr, href2 ? "NONNULL" : "NULL");
        if (SUCCEEDED(hr) && href2) {
            if (pWEmb) {
                BOOL he = FALSE;
                HRESULT hre = pWEmb(href2, &he);
                snprintf(ex, sizeof(ex), "has=%d", he ? 1 : 0);
                emit_hr("winrt.wcsr.emb_nul.check", hre, ex);
            }
            if (pWDup) {
                SW_HSTRING hdupr = NULL;
                HRESULT hrd = pWDup(href2, &hdupr);
                emit_hr("winrt.wcsr.dup", hrd, hdupr ? "NONNULL" : "NULL");
                if (hdupr) pWDS(hdupr);
            }
            pWDS(href2);
        }
        TRY_HR("winrt.wcsr.null_hdr", pWCSR(L"ok", 2, NULL, &href2));
        TRY_HR("winrt.wcsr.null_out", pWCSR(L"ok", 2, &hdr2, NULL));
    }

    /* 1C. Duplicate / Delete / Len / Empty / RawBuffer / HasEmbeddedNull */
    if (pWDup) {
        SW_HSTRING hdup = NULL;
        hr = pWDup(hs_hello, &hdup);
        emit_hr("winrt.dup.ok", hr, hdup ? "NONNULL" : "NULL");
        if (hdup) emit_hr("winrt.del.dup", pWDS(hdup), "-");
        hdup = (SW_HSTRING)(uintptr_t)1;
        hr = pWDup(NULL, &hdup);
        emit_hr("winrt.dup.null_in", hr, hdup ? "NONNULL" : "NULL");
        TRY_HR("winrt.dup.null_out", pWDup(hs_hello, NULL));
    }
    emit_hr("winrt.del.null", pWDS(NULL), "-");

    snprintf(ex, sizeof(ex), "hello=%u,null=%u,emb=%u", pWLen(hs_hello), pWLen(NULL), pWLen(hs_nul));
    emit("winrt.len", "ok", "-", ex);

    if (pWEmpty) {
        snprintf(ex, sizeof(ex), "null=%d,empty=%d,hello=%d",
                 pWEmpty(NULL) ? 1 : 0, pWEmpty(hs_empty) ? 1 : 0, pWEmpty(hs_hello) ? 1 : 0);
        emit("winrt.isempty", "ok", "-", ex);
    }

    {
        UINT32 l = 99;
        PCWSTR b = pWBuf(hs_hello, &l);
        esc_wstr(b, l, sb, sizeof(sb));
        snprintf(ex, sizeof(ex), "len=%u,txt=%s", l, sb);
        emit("winrt.rawbuf.hello", "ok", "-", ex);

        l = 99;
        b = pWBuf(NULL, &l);
        snprintf(ex, sizeof(ex), "nonnull=%d,len=%u,c0=%u", b != NULL ? 1 : 0, l, b ? (unsigned)b[0] : 999u);
        emit("winrt.rawbuf.null", "ok", "-", ex);

        b = pWBuf(hs_hello, NULL);
        emit("winrt.rawbuf.null_lenptr", (b && wcscmp(b, L"Hello") == 0) ? "1" : "0", "-", "-");
    }

    if (pWEmb) {
        BOOL has = FALSE;
        hr = pWEmb(hs_hello, &has);
        snprintf(ex, sizeof(ex), "has=%d", has ? 1 : 0);
        emit_hr("winrt.embnul.no", hr, ex);
        hr = pWEmb(hs_nul, &has);
        snprintf(ex, sizeof(ex), "has=%d", has ? 1 : 0);
        emit_hr("winrt.embnul.yes", hr, ex);
        hr = pWEmb(NULL, &has);
        snprintf(ex, sizeof(ex), "has=%d", has ? 1 : 0);
        emit_hr("winrt.embnul.null_hs", hr, ex);
        TRY_HR("winrt.embnul.null_out", pWEmb(hs_hello, NULL));
    }

    /* 1D. CompareStringOrdinal */
    if (pWCmp) {
        INT32 r = 99;
        SW_HSTRING hs_hello_lo = NULL;
        pWCS(L"hello", 5, &hs_hello_lo);
        hr = pWCmp(hs_hello, hs_hello, &r);
        snprintf(ex, sizeof(ex), "r=%d", (int)r);
        emit_hr("winrt.cmp.eq", hr, ex);
        hr = pWCmp(hs_hello, hs_world, &r);
        snprintf(ex, sizeof(ex), "r=%d", (int)r);
        emit_hr("winrt.cmp.lt", hr, ex);
        hr = pWCmp(hs_world, hs_hello, &r);
        snprintf(ex, sizeof(ex), "r=%d", (int)r);
        emit_hr("winrt.cmp.gt", hr, ex);
        hr = pWCmp(hs_hello, hs_hello_lo, &r);
        snprintf(ex, sizeof(ex), "r=%d", (int)r);
        emit_hr("winrt.cmp.case", hr, ex);
        hr = pWCmp(NULL, NULL, &r);
        snprintf(ex, sizeof(ex), "r=%d", (int)r);
        emit_hr("winrt.cmp.null_null", hr, ex);
        hr = pWCmp(NULL, hs_hello, &r);
        snprintf(ex, sizeof(ex), "r=%d", (int)r);
        emit_hr("winrt.cmp.null_str", hr, ex);
        hr = pWCmp(hs_hello, NULL, &r);
        snprintf(ex, sizeof(ex), "r=%d", (int)r);
        emit_hr("winrt.cmp.str_null", hr, ex);
        SW_HSTRING hs_ab = NULL, hs_abc = NULL, hs_e2 = NULL;
        pWCS(L"ab", 2, &hs_ab);
        pWCS(L"abc", 3, &hs_abc);
        static const WCHAR w_e2[4] = { 'a', 0, 'c', 0 };
        pWCS(w_e2, 3, &hs_e2);
        hr = pWCmp(hs_ab, hs_abc, &r);
        snprintf(ex, sizeof(ex), "r=%d", (int)r);
        emit_hr("winrt.cmp.prefix_lt", hr, ex);
        hr = pWCmp(hs_abc, hs_ab, &r);
        snprintf(ex, sizeof(ex), "r=%d", (int)r);
        emit_hr("winrt.cmp.prefix_gt", hr, ex);
        hr = pWCmp(hs_nul, hs_e2, &r);
        snprintf(ex, sizeof(ex), "r=%d", (int)r);
        emit_hr("winrt.cmp.emb_lt", hr, ex);
        if (hs_ab) pWDS(hs_ab);
        if (hs_abc) pWDS(hs_abc);
        if (hs_e2) pWDS(hs_e2);
        TRY_HR("winrt.cmp.null_out", pWCmp(hs_hello, hs_world, NULL));
        if (hs_hello_lo) pWDS(hs_hello_lo);
    }

    /* 1E. Concat / Substring / Trim */
    if (pWCat) {
        SW_HSTRING out = NULL;
        hr = pWCat(hs_hello, hs_world, &out);
        UINT32 l = 0;
        PCWSTR b = out ? pWBuf(out, &l) : NULL;
        esc_wstr(b, l, sb, sizeof(sb));
        emit_hr("winrt.cat.ab", hr, sb);
        if (out) { pWDS(out); out = NULL; }

        hr = pWCat(hs_hello, NULL, &out);
        l = 0; b = out ? pWBuf(out, &l) : NULL;
        esc_wstr(b, l, sb, sizeof(sb));
        emit_hr("winrt.cat.a_null", hr, sb);
        if (out) { pWDS(out); out = NULL; }

        hr = pWCat(NULL, hs_world, &out);
        l = 0; b = out ? pWBuf(out, &l) : NULL;
        esc_wstr(b, l, sb, sizeof(sb));
        emit_hr("winrt.cat.null_b", hr, sb);
        if (out) { pWDS(out); out = NULL; }

            hr = pWCat(NULL, NULL, &out);
            emit_hr("winrt.cat.null_null", hr, out ? "NONNULL" : "NULL");
            if (out) { pWDS(out); out = NULL; }
            hr = pWCat(hs_hello, hs_empty, &out);
            l = 0; b = out ? pWBuf(out, &l) : NULL;
            esc_wstr(b, l, sb, sizeof(sb));
            emit_hr("winrt.cat.a_empty", hr, sb);
            if (out) { pWDS(out); out = NULL; }
            hr = pWCat(hs_empty, hs_world, &out);
            l = 0; b = out ? pWBuf(out, &l) : NULL;
            esc_wstr(b, l, sb, sizeof(sb));
            emit_hr("winrt.cat.empty_b", hr, sb);
            if (out) { pWDS(out); out = NULL; }
            TRY_HR("winrt.cat.null_out", pWCat(hs_hello, hs_world, NULL));
    }

    if (pWSub) {
        SW_HSTRING out = NULL;
        UINT32 l = 0;
        PCWSTR b = NULL;
        hr = pWSub(hs_hello, 0, &out);
        l = 0; b = out ? pWBuf(out, &l) : NULL;
        esc_wstr(b, l, sb, sizeof(sb));
        emit_hr("winrt.sub.0", hr, sb);
        if (out) { pWDS(out); out = NULL; }

        hr = pWSub(hs_hello, 2, &out);
        l = 0; b = out ? pWBuf(out, &l) : NULL;
        esc_wstr(b, l, sb, sizeof(sb));
        emit_hr("winrt.sub.mid", hr, sb);
        if (out) { pWDS(out); out = NULL; }

        hr = pWSub(hs_hello, 5, &out);
        emit_hr("winrt.sub.end", hr, out ? "NONNULL" : "NULL");
        if (out) { pWDS(out); out = NULL; }

        hr = pWSub(hs_hello, 6, &out);
        emit_hr("winrt.sub.oob", hr, out ? "NONNULL" : "NULL");
        hr = pWSub(NULL, 0, &out);
        emit_hr("winrt.sub.null_0", hr, out ? "NONNULL" : "NULL");
        hr = pWSub(NULL, 1, &out);
        emit_hr("winrt.sub.null_1", hr, out ? "NONNULL" : "NULL");
        TRY_HR("winrt.sub.null_out", pWSub(hs_hello, 0, NULL));
    }

    if (pWSubL) {
        SW_HSTRING out = NULL;
        UINT32 l = 0;
        PCWSTR b = NULL;
        hr = pWSubL(hs_hello, 0, 5, &out);
        l = 0; b = out ? pWBuf(out, &l) : NULL;
        esc_wstr(b, l, sb, sizeof(sb));
        emit_hr("winrt.subl.full", hr, sb);
        if (out) { pWDS(out); out = NULL; }

        hr = pWSubL(hs_hello, 1, 3, &out);
        l = 0; b = out ? pWBuf(out, &l) : NULL;
        esc_wstr(b, l, sb, sizeof(sb));
        emit_hr("winrt.subl.1_3", hr, sb);
        if (out) { pWDS(out); out = NULL; }

        hr = pWSubL(hs_hello, 2, 0, &out);
        emit_hr("winrt.subl.len0", hr, out ? "NONNULL" : "NULL");
        if (out) { pWDS(out); out = NULL; }

        hr = pWSubL(hs_hello, 5, 0, &out);
        emit_hr("winrt.subl.end_len0", hr, out ? "NONNULL" : "NULL");
        if (out) { pWDS(out); out = NULL; }

        hr = pWSubL(hs_hello, 6, 0, &out);
        emit_hr("winrt.subl.oob_len0", hr, out ? "NONNULL" : "NULL");

        hr = pWSubL(hs_hello, 3, 5, &out);
        emit_hr("winrt.subl.oob", hr, out ? "NONNULL" : "NULL");
        hr = pWSubL(NULL, 0, 0, &out);
        emit_hr("winrt.subl.null_0_0", hr, out ? "NONNULL" : "NULL");
        hr = pWSubL(NULL, 0, 1, &out);
        emit_hr("winrt.subl.null_0_1", hr, out ? "NONNULL" : "NULL");
        TRY_HR("winrt.subl.null_out", pWSubL(hs_hello, 0, 2, NULL));
    }

    if (pWTrimS && pWTrimE) {
        SW_HSTRING hs_src = NULL, hs_ab = NULL, hs_zz = NULL, out = NULL;
        UINT32 l = 0;
        PCWSTR b = NULL;
        pWCS(L"ababHelloabab", 13, &hs_src);
        pWCS(L"ab", 2, &hs_ab);
        pWCS(L"zz", 2, &hs_zz);

        hr = pWTrimS(hs_src, hs_ab, &out);
        l = 0; b = out ? pWBuf(out, &l) : NULL;
        esc_wstr(b, l, sb, sizeof(sb));
        emit_hr("winrt.trims.ok", hr, sb);
        if (out) { pWDS(out); out = NULL; }

        hr = pWTrimE(hs_src, hs_ab, &out);
        l = 0; b = out ? pWBuf(out, &l) : NULL;
        esc_wstr(b, l, sb, sizeof(sb));
        emit_hr("winrt.trime.ok", hr, sb);
        if (out) { pWDS(out); out = NULL; }

        hr = pWTrimS(hs_src, hs_zz, &out);
        l = 0; b = out ? pWBuf(out, &l) : NULL;
        esc_wstr(b, l, sb, sizeof(sb));
        emit_hr("winrt.trims.nomatch", hr, sb);
        if (out) { pWDS(out); out = NULL; }

        hr = pWTrimE(hs_src, hs_zz, &out);
        l = 0; b = out ? pWBuf(out, &l) : NULL;
        esc_wstr(b, l, sb, sizeof(sb));
        emit_hr("winrt.trime.nomatch", hr, sb);
        if (out) { pWDS(out); out = NULL; }

        emit_hr("winrt.trims.null_trim", pWTrimS(hs_src, NULL, &out), "-");
        emit_hr("winrt.trime.null_trim", pWTrimE(hs_src, NULL, &out), "-");
        hr = pWTrimS(NULL, hs_ab, &out);
        emit_hr("winrt.trims.null_src", hr, out ? "NONNULL" : "NULL");
        hr = pWTrimE(NULL, hs_ab, &out);
        emit_hr("winrt.trime.null_src", hr, out ? "NONNULL" : "NULL");
        hr = pWTrimS(hs_ab, hs_ab, &out);
        emit_hr("winrt.trims.full", hr, out ? "NONNULL" : "NULL");
        if (out) { pWDS(out); out = NULL; }
        hr = pWTrimE(hs_ab, hs_ab, &out);
        emit_hr("winrt.trime.full", hr, out ? "NONNULL" : "NULL");
        if (out) { pWDS(out); out = NULL; }
        TRY_HR("winrt.trims.null_out", pWTrimS(hs_src, hs_ab, NULL));
        TRY_HR("winrt.trime.null_out", pWTrimE(hs_src, hs_ab, NULL));
        if (hs_src) pWDS(hs_src);
        if (hs_ab) pWDS(hs_ab);
        if (hs_zz) pWDS(hs_zz);
    }

    /* 1F. RoInitialize / RoGetActivationFactory / RoUninitialize */
    if (pRoInit && pRoUnin) {
        HRESULT hr1 = pRoInit(1 /* RO_INIT_MULTITHREADED */);
        emit_hr("winrt.roinit.mta1", hr1, "-");
        HRESULT hr2 = pRoInit(1);
        emit_hr("winrt.roinit.mta2", hr2, "-");
        HRESULT hr3 = pRoInit(0 /* RO_INIT_SINGLETHREADED */);
        emit_hr("winrt.roinit.sta_conflict", hr3, "-");
        HRESULT hr4 = pRoInit(99);
        emit_hr("winrt.roinit.bad_type", hr4, "-");

        if (pRoAF) {
            SW_HSTRING hs_bad = NULL;
            void *fac = NULL;
            pWCS(L"Windows.NonExistent.Sweep20Class", 32, &hs_bad);
            hr = pRoAF(hs_bad, &SW_IID_IUnknown, &fac);
            emit_hr("winrt.roaf.bad_class", hr, fac ? "NONNULL" : "NULL");
            if (fac) { com_release(fac); fac = NULL; }
            hr = pRoAF(NULL, &SW_IID_IUnknown, &fac);
            emit_hr("winrt.roaf.null_cls", hr, fac ? "NONNULL" : "NULL");
        hr = pRoAF(hs_bad, &SW_IID_BAD, &fac);
        emit_hr("winrt.roaf.bad_iid", hr, fac ? "NONNULL" : "NULL");
        SW_HSTRING hs_emp2 = NULL;
        pWCS(L"", 0, &hs_emp2);
        hr = pRoAF(hs_emp2, &SW_IID_IUnknown, &fac);
        emit_hr("winrt.roaf.empty_cls", hr, fac ? "NONNULL" : "NULL");
        TRY_HR("winrt.roaf.null_out", pRoAF(hs_bad, &SW_IID_IUnknown, NULL));
        if (hs_bad) pWDS(hs_bad);
        if (hs_emp2) pWDS(hs_emp2);
        }

        if (SUCCEEDED(hr2)) pRoUnin();
        if (SUCCEEDED(hr1)) pRoUnin();
        emit("winrt.rouninit.ok", "void", "-", "-");
    }

    if (hs_hello) pWDS(hs_hello);
    if (hs_world) pWDS(hs_world);
    if (hs_empty) pWDS(hs_empty);
    if (hs_nul) pWDS(hs_nul);
}

/* =========================================================================
 * Section 2: PropertySystem (propsys.dll + ole32.dll)
 * ========================================================================= */
static const GUID SW_IID_IPropertyStore =
    { 0x886d8eebu, 0x8cf2u, 0x4446u, { 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99 } };
static const GUID SW_IID_IPropertyDescription =
    { 0x6f79d558u, 0x3e96u, 0x4549u, { 0xa1, 0xd1, 0x7d, 0x75, 0xd2, 0x28, 0x88, 0x14 } };
static const GUID SW_FMTID_SummaryInfo =
    { 0xF29F85E0u, 0x4FF9u, 0x1068u, { 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9 } };

static void probe_sec2_propsys(void)
{
    typedef HRESULT (WINAPI *fn_PvClear)(SW_PROPVARIANT *);
    typedef void    (WINAPI *fn_CoFree)(LPVOID);
    typedef HRESULT (WINAPI *fn_InitCLSID)(const GUID *, SW_PROPVARIANT *);
    typedef HRESULT (WINAPI *fn_InitBuf)(const void *, UINT, SW_PROPVARIANT *);
    typedef HRESULT (WINAPI *fn_InitGuidStr)(const GUID *, SW_PROPVARIANT *);
    typedef HRESULT (WINAPI *fn_InitStrVec)(const WCHAR *const *, ULONG, SW_PROPVARIANT *);
    typedef HRESULT (WINAPI *fn_ToI32)(const SW_PROPVARIANT *, LONG *);
    typedef HRESULT (WINAPI *fn_ToU32)(const SW_PROPVARIANT *, ULONG *);
    typedef HRESULT (WINAPI *fn_ToI64)(const SW_PROPVARIANT *, LONGLONG *);
    typedef HRESULT (WINAPI *fn_ToDbl)(const SW_PROPVARIANT *, double *);
    typedef HRESULT (WINAPI *fn_ToBool)(const SW_PROPVARIANT *, BOOL *);
    typedef HRESULT (WINAPI *fn_ToStr)(const SW_PROPVARIANT *, PWSTR, UINT);
    typedef HRESULT (WINAPI *fn_ToStrAlloc)(const SW_PROPVARIANT *, WCHAR **);
    typedef HRESULT (WINAPI *fn_ToBuf)(const SW_PROPVARIANT *, void *, UINT);
    typedef HRESULT (WINAPI *fn_ToGuid)(const SW_PROPVARIANT *, GUID *);
    typedef int     (WINAPI *fn_CmpEx)(const SW_PROPVARIANT *, const SW_PROPVARIANT *, int, int);
    typedef HRESULT (WINAPI *fn_ChgType)(SW_PROPVARIANT *, const SW_PROPVARIANT *, USHORT, WORD);
    typedef HRESULT (WINAPI *fn_CreateMemPS)(const GUID *, void **);
    typedef HRESULT (WINAPI *fn_PKFromStr)(LPCWSTR, SW_PROPERTYKEY *);
    typedef HRESULT (WINAPI *fn_StrFromPK)(const SW_PROPERTYKEY *, LPWSTR, UINT);
    typedef HRESULT (WINAPI *fn_GetPDByName)(LPCWSTR, const GUID *, void **);
    typedef LONG    (WINAPI *fn_ToI32Def)(const SW_PROPVARIANT *, LONG);
    typedef PCWSTR  (WINAPI *fn_ToStrDef)(const SW_PROPVARIANT *, PCWSTR);
    typedef HRESULT (WINAPI *fn_PKFromName)(LPCWSTR, SW_PROPERTYKEY *);
    typedef HRESULT (WINAPI *fn_NameFromPK)(const SW_PROPERTYKEY *, LPWSTR *);

    /* IPropertyStore vtable: 3 GetCount, 4 GetAt, 5 GetValue, 6 SetValue, 7 Commit */
    typedef HRESULT (STDMETHODCALLTYPE *fn_PSGetCnt)(void *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_PSGetAt)(void *, DWORD, SW_PROPERTYKEY *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_PSGetVal)(void *, const SW_PROPERTYKEY *, SW_PROPVARIANT *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_PSSetVal)(void *, const SW_PROPERTYKEY *, const SW_PROPVARIANT *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_PSCommit)(void *);
    /* IPropertyDescription vtable: 3 GetPropertyKey, 4 GetCanonicalName, 5 GetPropertyType */
    typedef HRESULT (STDMETHODCALLTYPE *fn_PDGetPK)(void *, SW_PROPERTYKEY *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_PDGetName)(void *, LPWSTR *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_PDGetVT)(void *, WORD *);

    fn_PvClear     pPvClear   = (fn_PvClear)gpa(L"ole32.dll", "PropVariantClear");
    fn_CoFree      pCoFree    = (fn_CoFree)gpa(L"ole32.dll", "CoTaskMemFree");
    fn_InitCLSID   pInitClsid = (fn_InitCLSID)gpa(L"propsys.dll", "InitPropVariantFromCLSID");
    fn_InitBuf     pInitBuf   = (fn_InitBuf)gpa(L"propsys.dll", "InitPropVariantFromBuffer");
    fn_InitGuidStr pInitGStr  = (fn_InitGuidStr)gpa(L"propsys.dll", "InitPropVariantFromGUIDAsString");
    fn_InitStrVec  pInitSVec  = (fn_InitStrVec)gpa(L"propsys.dll", "InitPropVariantFromStringVector");
    fn_ToI32       pToI32     = (fn_ToI32)gpa(L"propsys.dll", "PropVariantToInt32");
    fn_ToU32       pToU32     = (fn_ToU32)gpa(L"propsys.dll", "PropVariantToUInt32");
    fn_ToI64       pToI64     = (fn_ToI64)gpa(L"propsys.dll", "PropVariantToInt64");
    fn_ToDbl       pToDbl     = (fn_ToDbl)gpa(L"propsys.dll", "PropVariantToDouble");
    fn_ToBool      pToBool    = (fn_ToBool)gpa(L"propsys.dll", "PropVariantToBoolean");
    fn_ToStr       pToStr     = (fn_ToStr)gpa(L"propsys.dll", "PropVariantToString");
    fn_ToStrAlloc  pToStrAll  = (fn_ToStrAlloc)gpa(L"propsys.dll", "PropVariantToStringAlloc");
    fn_ToBuf       pToBuf     = (fn_ToBuf)gpa(L"propsys.dll", "PropVariantToBuffer");
    fn_ToGuid      pToGuid    = (fn_ToGuid)gpa(L"propsys.dll", "PropVariantToGUID");
    fn_CmpEx       pCmpEx     = (fn_CmpEx)gpa(L"propsys.dll", "PropVariantCompareEx");
    fn_ChgType     pChgType   = (fn_ChgType)gpa(L"propsys.dll", "PropVariantChangeType");
    fn_CreateMemPS pCreatePS  = (fn_CreateMemPS)gpa(L"propsys.dll", "PSCreateMemoryPropertyStore");
    fn_PKFromStr   pPKFromStr = (fn_PKFromStr)gpa(L"propsys.dll", "PSPropertyKeyFromString");
    fn_StrFromPK   pStrFromPK = (fn_StrFromPK)gpa(L"propsys.dll", "PSStringFromPropertyKey");
    fn_GetPDByName pGetPD     = (fn_GetPDByName)gpa(L"propsys.dll", "PSGetPropertyDescriptionByName");
    fn_ToI32Def    pToI32Def  = (fn_ToI32Def)gpa(L"propsys.dll", "PropVariantToInt32WithDefault");
    fn_ToStrDef    pToStrDef  = (fn_ToStrDef)gpa(L"propsys.dll", "PropVariantToStringWithDefault");
    fn_PKFromName  pPKFromNm  = (fn_PKFromName)gpa(L"propsys.dll", "PSGetPropertyKeyFromName");
    fn_NameFromPK  pNmFromPK  = (fn_NameFromPK)gpa(L"propsys.dll", "PSGetNameFromPropertyKey");

    char ex[192], sb[128];
    HRESULT hr;
    if (!pPvClear || !pToI32 || !pCreatePS) {
        emit("ps.init", "SKIP", "-", "missing_propsys");
        return;
    }

    /* 2A. Exported InitPropVariantFrom* + PropVariantTo* */
    SW_PROPVARIANT pv_empty = {0};
    SW_PROPVARIANT pv_i4 = {0};   pv_i4.vt = 3 /* VT_I4 */;     pv_i4.u.lVal = -42;
    SW_PROPVARIANT pv_u4 = {0};   pv_u4.vt = 19 /* VT_UI4 */;   pv_u4.u.ulVal = 12345u;
    SW_PROPVARIANT pv_i8 = {0};   pv_i8.vt = 20 /* VT_I8 */;    pv_i8.u.hVal = 9876543210LL;
    SW_PROPVARIANT pv_r8 = {0};   pv_r8.vt = 5 /* VT_R8 */;     pv_r8.u.dblVal = 3.25;
    SW_PROPVARIANT pv_bl = {0};   pv_bl.vt = 11 /* VT_BOOL */;  pv_bl.u.boolVal = -1;
    SW_PROPVARIANT pv_str = {0};  pv_str.vt = 31 /* VT_LPWSTR */; pv_str.u.pwszVal = (LPWSTR)L"789";
    SW_PROPVARIANT pv_txt = {0};  pv_txt.vt = 31;                 pv_txt.u.pwszVal = (LPWSTR)L"HelloPS";
    SW_PROPVARIANT pv_txt2 = {0}; pv_txt2.vt = 31;                pv_txt2.u.pwszVal = (LPWSTR)L"hellops";

    if (pInitClsid && pToGuid) {
        SW_PROPVARIANT pv = {0};
        hr = pInitClsid(&SW_FMTID_SummaryInfo, &pv);
        GUID g = {0};
        HRESULT hr2 = (SUCCEEDED(hr)) ? pToGuid(&pv, &g) : E_FAIL;
        snprintf(ex, sizeof(ex), "vt=%u,eq=%d", pv.vt, (SUCCEEDED(hr2) && memcmp(&g, &SW_FMTID_SummaryInfo, sizeof(g)) == 0) ? 1 : 0);
        emit_hr("ps.init.clsid", hr, ex);
        pPvClear(&pv);
        TRY_HR("ps.init.clsid_null", pInitClsid(NULL, &pv));
    }
    if (pInitGStr && pToGuid) {
        SW_PROPVARIANT pv = {0};
        hr = pInitGStr(&SW_FMTID_SummaryInfo, &pv);
        GUID g = {0};
        HRESULT hr2 = (SUCCEEDED(hr)) ? pToGuid(&pv, &g) : E_FAIL;
        snprintf(ex, sizeof(ex), "vt=%u,eq=%d", pv.vt, (SUCCEEDED(hr2) && memcmp(&g, &SW_FMTID_SummaryInfo, sizeof(g)) == 0) ? 1 : 0);
        emit_hr("ps.init.guidstr", hr, ex);
        pPvClear(&pv);
    }
    if (pInitBuf && pToBuf) {
        static const BYTE raw[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        SW_PROPVARIANT pv = {0};
        hr = pInitBuf(raw, 4, &pv);
        BYTE out[4] = {0};
        HRESULT hr2 = (SUCCEEDED(hr)) ? pToBuf(&pv, out, 4) : E_FAIL;
        snprintf(ex, sizeof(ex), "vt=%u,eq=%d", pv.vt, (SUCCEEDED(hr2) && memcmp(out, raw, 4) == 0) ? 1 : 0);
        emit_hr("ps.init.buf4", hr, ex);
        HRESULT hr_short = pToBuf(&pv, out, 2);
        emit_hr("ps.tobuf.short2", hr_short, "-");
        pPvClear(&pv);

        hr = pInitBuf(NULL, 0, &pv);
        snprintf(ex, sizeof(ex), "vt=%u", pv.vt);
        emit_hr("ps.init.buf0", hr, ex);
        pPvClear(&pv);
    }
    if (pInitSVec) {
        static const WCHAR *const vec[2] = { L"one", L"two" };
        SW_PROPVARIANT pv = {0};
        hr = pInitSVec(vec, 2, &pv);
        snprintf(ex, sizeof(ex), "vt=0x%x,cnt=%lu", pv.vt, (unsigned long)pv.u.calpwstr.cElems);
        emit_hr("ps.init.strvec", hr, ex);
        pPvClear(&pv);
        hr = pInitSVec(NULL, 0, &pv);
        snprintf(ex, sizeof(ex), "vt=0x%x,cnt=%lu", pv.vt, (unsigned long)pv.u.calpwstr.cElems);
        emit_hr("ps.init.strvec0", hr, ex);
        pPvClear(&pv);
    }
    if (pToGuid) {
        GUID g = {0};
        emit_hr("ps.toguid.empty", pToGuid(&pv_empty, &g), "-");
        emit_hr("ps.toguid.badstr", pToGuid(&pv_txt, &g), "-");
    }

    /* PropVariantTo* conversions */
    {
        LONG li = 0; ULONG lu = 0; LONGLONG l64 = 0; double d = 0.0; BOOL b = FALSE;
        WCHAR wbuf[32] = {0};

        hr = pToI32(&pv_i4, &li);
        snprintf(ex, sizeof(ex), "v=%ld", (long)li);
        emit_hr("ps.toi32.i4", hr, ex);

        hr = pToI32(&pv_u4, &li);
        snprintf(ex, sizeof(ex), "v=%ld", (long)li);
        emit_hr("ps.toi32.u4", hr, ex);

        hr = pToI32(&pv_r8, &li);
        snprintf(ex, sizeof(ex), "v=%ld", (long)li);
        emit_hr("ps.toi32.r8", hr, ex);

        hr = pToI32(&pv_bl, &li);
        snprintf(ex, sizeof(ex), "v=%ld", (long)li);
        emit_hr("ps.toi32.bool", hr, ex);

        hr = pToI32(&pv_str, &li);
        snprintf(ex, sizeof(ex), "v=%ld", (long)li);
        emit_hr("ps.toi32.str", hr, ex);

        emit_hr("ps.toi32.empty", pToI32(&pv_empty, &li), "-");
        emit_hr("ps.toi32.badstr", pToI32(&pv_txt, &li), "-");

        if (pToU32) {
            SW_PROPVARIANT pv_pos = {0}; pv_pos.vt = 3; pv_pos.u.lVal = 55;
            hr = pToU32(&pv_u4, &lu);
            snprintf(ex, sizeof(ex), "v=%lu", (unsigned long)lu);
            emit_hr("ps.tou32.u4", hr, ex);
            hr = pToU32(&pv_pos, &lu);
            snprintf(ex, sizeof(ex), "v=%lu", (unsigned long)lu);
            emit_hr("ps.tou32.pos_i4", hr, ex);
            hr = pToU32(&pv_str, &lu);
            snprintf(ex, sizeof(ex), "v=%lu", (unsigned long)lu);
            emit_hr("ps.tou32.str", hr, ex);
            emit_hr("ps.tou32.neg_i4", pToU32(&pv_i4, &lu), "-");
            emit_hr("ps.tou32.empty", pToU32(&pv_empty, &lu), "-");
        }
        if (pToI64) {
            hr = pToI64(&pv_i8, &l64);
            snprintf(ex, sizeof(ex), "v=%lld", (long long)l64);
            emit_hr("ps.toi64.i8", hr, ex);
            hr = pToI64(&pv_i4, &l64);
            snprintf(ex, sizeof(ex), "v=%lld", (long long)l64);
            emit_hr("ps.toi64.i4", hr, ex);
            hr = pToI64(&pv_u4, &l64);
            snprintf(ex, sizeof(ex), "v=%lld", (long long)l64);
            emit_hr("ps.toi64.u4", hr, ex);
            hr = pToI64(&pv_str, &l64);
            snprintf(ex, sizeof(ex), "v=%lld", (long long)l64);
            emit_hr("ps.toi64.str", hr, ex);
            emit_hr("ps.toi64.badstr", pToI64(&pv_txt, &l64), "-");
            emit_hr("ps.toi64.empty", pToI64(&pv_empty, &l64), "-");
        }
        if (pToDbl) {
            hr = pToDbl(&pv_r8, &d);
            snprintf(ex, sizeof(ex), "v100=%ld", (long)(d * 100.0 + 0.5));
            emit_hr("ps.todbl.r8", hr, ex);
            hr = pToDbl(&pv_i4, &d);
            snprintf(ex, sizeof(ex), "v=%ld", (long)d);
            emit_hr("ps.todbl.i4", hr, ex);
            hr = pToDbl(&pv_u4, &d);
            snprintf(ex, sizeof(ex), "v=%ld", (long)d);
            emit_hr("ps.todbl.u4", hr, ex);
            hr = pToDbl(&pv_i8, &d);
            snprintf(ex, sizeof(ex), "gt0=%d", d > 1e9 ? 1 : 0);
            emit_hr("ps.todbl.i8", hr, ex);
            hr = pToDbl(&pv_str, &d);
            snprintf(ex, sizeof(ex), "v=%ld", (long)d);
            emit_hr("ps.todbl.str", hr, ex);
            emit_hr("ps.todbl.badstr", pToDbl(&pv_txt, &d), "-");
            emit_hr("ps.todbl.empty", pToDbl(&pv_empty, &d), "-");
        }
        if (pToBool) {
            SW_PROPVARIANT pv_z = {0}; pv_z.vt = 3; pv_z.u.lVal = 0;
            SW_PROPVARIANT pv_tr = {0}; pv_tr.vt = 31; pv_tr.u.pwszVal = (LPWSTR)L"true";
            SW_PROPVARIANT pv_fa = {0}; pv_fa.vt = 31; pv_fa.u.pwszVal = (LPWSTR)L"false";
            hr = pToBool(&pv_bl, &b);
            snprintf(ex, sizeof(ex), "v=%d", b ? 1 : 0);
            emit_hr("ps.tobool.bool", hr, ex);
            hr = pToBool(&pv_i4, &b);
            snprintf(ex, sizeof(ex), "v=%d", b ? 1 : 0);
            emit_hr("ps.tobool.i4", hr, ex);
            hr = pToBool(&pv_z, &b);
            snprintf(ex, sizeof(ex), "v=%d", b ? 1 : 0);
            emit_hr("ps.tobool.i4_0", hr, ex);
            hr = pToBool(&pv_tr, &b);
            snprintf(ex, sizeof(ex), "v=%d", b ? 1 : 0);
            emit_hr("ps.tobool.str_true", hr, ex);
            hr = pToBool(&pv_fa, &b);
            snprintf(ex, sizeof(ex), "v=%d", b ? 1 : 0);
            emit_hr("ps.tobool.str_false", hr, ex);
            emit_hr("ps.tobool.empty", pToBool(&pv_empty, &b), "-");
        }
        if (pToI32Def) {
            emit_int_fn("ps.toi32def.i4", pToI32Def(&pv_i4, 99), GLE_SENTINEL, "-");
            emit_int_fn("ps.toi32def.empty", pToI32Def(&pv_empty, 99), GLE_SENTINEL, "-");
            emit_int_fn("ps.toi32def.badstr", pToI32Def(&pv_txt, 99), GLE_SENTINEL, "-");
        }
        if (pToStrDef) {
            PCWSTR s1 = pToStrDef(&pv_txt, L"DEF");
            esc_wstr(s1, s1 ? wcslen(s1) : 0, sb, sizeof(sb));
            emit("ps.tostrdef.str", "ok", "-", sb);
            PCWSTR s2 = pToStrDef(&pv_empty, L"DEF");
            esc_wstr(s2, s2 ? wcslen(s2) : 0, sb, sizeof(sb));
            emit("ps.tostrdef.empty", "ok", "-", sb);
        }
        if (pToStr) {
            hr = pToStr(&pv_txt, wbuf, CNT(wbuf));
            esc_wstr(wbuf, wcslen(wbuf), sb, sizeof(sb));
            emit_hr("ps.tostr.str", hr, sb);

            hr = pToStr(&pv_i4, wbuf, CNT(wbuf));
            esc_wstr(wbuf, wcslen(wbuf), sb, sizeof(sb));
            emit_hr("ps.tostr.i4", hr, sb);

            hr = pToStr(&pv_u4, wbuf, CNT(wbuf));
            esc_wstr(wbuf, wcslen(wbuf), sb, sizeof(sb));
            emit_hr("ps.tostr.u4", hr, sb);

            hr = pToStr(&pv_bl, wbuf, CNT(wbuf));
            esc_wstr(wbuf, wcslen(wbuf), sb, sizeof(sb));
            emit_hr("ps.tostr.bool", hr, sb);

            hr = pToStr(&pv_empty, wbuf, CNT(wbuf));
            emit_hr("ps.tostr.empty", hr, wbuf[0] == 0 ? "empty" : "nonempty");

            hr = pToStr(&pv_txt, wbuf, 4);
            esc_wstr(wbuf, wcslen(wbuf), sb, sizeof(sb));
            emit_hr("ps.tostr.small4", hr, sb);
        }
        if (pToStrAll && pCoFree) {
            WCHAR *al = NULL;
            hr = pToStrAll(&pv_i4, &al);
            esc_wstr(al, al ? wcslen(al) : 0, sb, sizeof(sb));
            emit_hr("ps.tostralloc.i4", hr, sb);
            if (al) { pCoFree(al); al = NULL; }
            hr = pToStrAll(&pv_empty, &al);
            emit_hr("ps.tostralloc.empty", hr, al ? "NONNULL" : "NULL");
            if (al) pCoFree(al);
        }
    }

    /* 2B. PropVariantCompareEx & PropVariantChangeType */
    if (pCmpEx) {
        SW_PROPVARIANT pv_10 = {0}; pv_10.vt = 3; pv_10.u.lVal = 10;
        SW_PROPVARIANT pv_20 = {0}; pv_20.vt = 3; pv_20.u.lVal = 20;
        int r;
        r = pCmpEx(&pv_10, &pv_10, 0, 0);
        emit_int_fn("ps.cmp.i4_eq", r, GLE_SENTINEL, "-");
        r = pCmpEx(&pv_10, &pv_20, 0, 0);
        emit_int_fn("ps.cmp.i4_lt", r < 0 ? -1 : (r > 0 ? 1 : 0), GLE_SENTINEL, "-");
        r = pCmpEx(&pv_20, &pv_10, 0, 0);
        emit_int_fn("ps.cmp.i4_gt", r < 0 ? -1 : (r > 0 ? 1 : 0), GLE_SENTINEL, "-");
        r = pCmpEx(&pv_empty, &pv_10, 0, 0);
        emit_int_fn("ps.cmp.empty_lt", r < 0 ? -1 : (r > 0 ? 1 : 0), GLE_SENTINEL, "-");
        r = pCmpEx(&pv_empty, &pv_10, 0, 1 /* PVCF_TREATEMPTYASGREATERTHAN */);
        emit_int_fn("ps.cmp.empty_gt_flag", r < 0 ? -1 : (r > 0 ? 1 : 0), GLE_SENTINEL, "-");
        r = pCmpEx(&pv_txt, &pv_txt2, 0, 0x00000008 /* PVCF_USESTRCMPI */);
        emit_int_fn("ps.cmp.str_nocase", r, GLE_SENTINEL, "-");
        r = pCmpEx(&pv_txt, &pv_txt2, 0, 0x00000004 /* PVCF_USESTRCMP */);
        emit_int_fn("ps.cmp.str_case", r < 0 ? -1 : (r > 0 ? 1 : 0), GLE_SENTINEL, "-");
        r = pCmpEx(&pv_empty, &pv_empty, 0, 0);
        emit_int_fn("ps.cmp.empty_empty", r, GLE_SENTINEL, "-");
        r = pCmpEx(&pv_i4, &pv_u4, 0, 0);
        emit_int_fn("ps.cmp.i4_u4", r < 0 ? -1 : (r > 0 ? 1 : 0), GLE_SENTINEL, "-");
        r = pCmpEx(&pv_i4, &pv_i8, 0, 0);
        emit_int_fn("ps.cmp.i4_i8", r < 0 ? -1 : (r > 0 ? 1 : 0), GLE_SENTINEL, "-");
        SW_PROPVARIANT pv_bf = {0}; pv_bf.vt = 11; pv_bf.u.boolVal = 0;
        r = pCmpEx(&pv_bf, &pv_bl, 0, 0);
        emit_int_fn("ps.cmp.bool_f_t", r < 0 ? -1 : (r > 0 ? 1 : 0), GLE_SENTINEL, "-");
        r = pCmpEx(&pv_r8, &pv_10, 0, 0);
        emit_int_fn("ps.cmp.r8_i4", r < 0 ? -1 : (r > 0 ? 1 : 0), GLE_SENTINEL, "-");
    }

    if (pChgType) {
        SW_PROPVARIANT dst = {0};
        hr = pChgType(&dst, &pv_i4, 0, 31 /* VT_LPWSTR */);
        esc_wstr(SUCCEEDED(hr) ? dst.u.pwszVal : NULL, (SUCCEEDED(hr) && dst.u.pwszVal) ? wcslen(dst.u.pwszVal) : 0, sb, sizeof(sb));
        emit_hr("ps.chg.i4_to_str", hr, sb);
        pPvClear(&dst);

        hr = pChgType(&dst, &pv_str, 0, 3 /* VT_I4 */);
        snprintf(ex, sizeof(ex), "v=%ld", (long)dst.u.lVal);
        emit_hr("ps.chg.str_to_i4", hr, ex);
        pPvClear(&dst);

        emit_hr("ps.chg.badstr_to_i4", pChgType(&dst, &pv_txt, 0, 3), "-");
        pPvClear(&dst);

        hr = pChgType(&dst, &pv_i4, 0, 11 /* VT_BOOL */);
        snprintf(ex, sizeof(ex), "v=%d", (int)dst.u.boolVal);
        emit_hr("ps.chg.i4_to_bool", hr, ex);
        pPvClear(&dst);

        hr = pChgType(&dst, &pv_empty, 0, 3);
        snprintf(ex, sizeof(ex), "vt=%u", dst.vt);
        emit_hr("ps.chg.empty_to_i4", hr, ex);
        pPvClear(&dst);

        hr = pChgType(&dst, &pv_i4, 0, 5 /* VT_R8 */);
        snprintf(ex, sizeof(ex), "vt=%u,v=%ld", dst.vt, (long)dst.u.dblVal);
        emit_hr("ps.chg.i4_to_r8", hr, ex);
        pPvClear(&dst);

        hr = pChgType(&dst, &pv_bl, 0, 3 /* VT_I4 */);
        snprintf(ex, sizeof(ex), "vt=%u,v=%ld", dst.vt, (long)dst.u.lVal);
        emit_hr("ps.chg.bool_to_i4", hr, ex);
        pPvClear(&dst);

        emit_hr("ps.chg.neg_i4_to_u4", pChgType(&dst, &pv_i4, 0, 19), "-");
        pPvClear(&dst);
        emit_hr("ps.chg.bad_vt", pChgType(&dst, &pv_i4, 0, 0x7FFF), "-");
        pPvClear(&dst);
    }

    /* 2C. PSCreateMemoryPropertyStore + IPropertyStore CRUD */
    {
        void *ps = NULL, *ps_bad = NULL;
        hr = pCreatePS(&SW_IID_IPropertyStore, &ps);
        emit_hr("ps.memstore.create", hr, ps ? "NONNULL" : "NULL");
        hr = pCreatePS(&SW_IID_BAD, &ps_bad);
        emit_hr("ps.memstore.bad_iid", hr, ps_bad ? "NONNULL" : "NULL");
        if (ps_bad) com_release(ps_bad);
        TRY_HR("ps.memstore.null_out", pCreatePS(&SW_IID_IPropertyStore, NULL));

        if (ps) {
            SW_PROPERTYKEY pk1 = { SW_FMTID_SummaryInfo, 2 };
            SW_PROPERTYKEY pk2 = { SW_FMTID_SummaryInfo, 3 };
            SW_PROPERTYKEY pk_miss = { SW_FMTID_SummaryInfo, 99 };
            DWORD cnt = 99;
            hr = COM_FN(fn_PSGetCnt, ps, 3)(ps, &cnt);
            snprintf(ex, sizeof(ex), "cnt=%lu", (unsigned long)cnt);
            emit_hr("ps.store.cnt.0", hr, ex);

            emit_hr("ps.store.set.k1", COM_FN(fn_PSSetVal, ps, 6)(ps, &pk1, &pv_txt), "-");
            emit_hr("ps.store.set.k2", COM_FN(fn_PSSetVal, ps, 6)(ps, &pk2, &pv_i4), "-");

            hr = COM_FN(fn_PSGetCnt, ps, 3)(ps, &cnt);
            snprintf(ex, sizeof(ex), "cnt=%lu", (unsigned long)cnt);
            emit_hr("ps.store.cnt.2", hr, ex);

            SW_PROPERTYKEY pk_at = {0};
            hr = COM_FN(fn_PSGetAt, ps, 4)(ps, 0, &pk_at);
            snprintf(ex, sizeof(ex), "pid=%lu", (unsigned long)pk_at.pid);
            emit_hr("ps.store.getat.0", hr, ex);
            emit_hr("ps.store.getat.oob", COM_FN(fn_PSGetAt, ps, 4)(ps, 5, &pk_at), "-");

            SW_PROPVARIANT got = {0};
            hr = COM_FN(fn_PSGetVal, ps, 5)(ps, &pk2, &got);
            snprintf(ex, sizeof(ex), "vt=%u,v=%ld", got.vt, (long)got.u.lVal);
            emit_hr("ps.store.get.k2", hr, ex);
            pPvClear(&got);

            hr = COM_FN(fn_PSGetVal, ps, 5)(ps, &pk_miss, &got);
            snprintf(ex, sizeof(ex), "vt=%u", got.vt);
            emit_hr("ps.store.get.miss", hr, ex);
            pPvClear(&got);

            emit_hr("ps.store.del.k1", COM_FN(fn_PSSetVal, ps, 6)(ps, &pk1, &pv_empty), "-");
            COM_FN(fn_PSGetCnt, ps, 3)(ps, &cnt);
            snprintf(ex, sizeof(ex), "cnt=%lu", (unsigned long)cnt);
            emit_hr("ps.store.cnt.after_del", S_OK, ex);
            emit_hr("ps.store.commit", COM_FN(fn_PSCommit, ps, 7)(ps), "-");
            TRY_HR("ps.store.get.null_pk", COM_FN(fn_PSGetVal, ps, 5)(ps, NULL, &got));
            TRY_HR("ps.store.get.null_pv", COM_FN(fn_PSGetVal, ps, 5)(ps, &pk2, NULL));
            TRY_HR("ps.store.set.null_pk", COM_FN(fn_PSSetVal, ps, 6)(ps, NULL, &pv_i4));
            TRY_HR("ps.store.set.null_pv", COM_FN(fn_PSSetVal, ps, 6)(ps, &pk2, NULL));
            TRY_HR("ps.store.cnt.null_out", COM_FN(fn_PSGetCnt, ps, 3)(ps, NULL));
            com_release(ps);
        }
    }

    /* 2D. PSPropertyKeyFromString / PSStringFromPropertyKey / PSGetPropertyDescriptionByName */
    if (pPKFromStr && pStrFromPK) {
        SW_PROPERTYKEY pk = {0};
        SW_PROPERTYKEY pk_valid = { SW_FMTID_SummaryInfo, 2 };
        WCHAR buf[64] = {0};
        hr = pPKFromStr(L"{F29F85E0-4FF9-1068-AB91-08002B27B3D9} 2", &pk);
        snprintf(ex, sizeof(ex), "pid=%lu,eq=%d", (unsigned long)pk.pid,
                 memcmp(&pk.fmtid, &SW_FMTID_SummaryInfo, sizeof(GUID)) == 0 ? 1 : 0);
        emit_hr("ps.pk.from_str.ok", hr, ex);
        emit_hr("ps.pk.from_str.no_pid", pPKFromStr(L"{F29F85E0-4FF9-1068-AB91-08002B27B3D9}", &pk), "-");
        emit_hr("ps.pk.from_str.bad", pPKFromStr(L"not-a-key", &pk), "-");
        TRY_HR("ps.pk.from_str.null", pPKFromStr(NULL, &pk));

        hr = pStrFromPK(&pk_valid, buf, CNT(buf));
        esc_wstr(buf, wcslen(buf), sb, sizeof(sb));
        emit_hr("ps.pk.to_str.ok", hr, sb);
        emit_hr("ps.pk.to_str.short", pStrFromPK(&pk_valid, buf, 10), "-");
        emit_hr("ps.pk.to_str.cap0", pStrFromPK(&pk_valid, buf, 0), "-");
    }

    if (pPKFromNm && pNmFromPK && pCoFree) {
        SW_PROPERTYKEY pk = {0};
        LPWSTR nm = NULL;
        hr = pPKFromNm(L"System.Title", &pk);
        snprintf(ex, sizeof(ex), "pid=%lu,eq=%d", (unsigned long)pk.pid,
                 memcmp(&pk.fmtid, &SW_FMTID_SummaryInfo, sizeof(GUID)) == 0 ? 1 : 0);
        emit_hr("ps.pk.from_name.title", hr, ex);
        emit_hr("ps.pk.from_name.miss", pPKFromNm(L"System.__NoSuchProp20__", &pk), "-");

        SW_PROPERTYKEY pk_t = { SW_FMTID_SummaryInfo, 2 };
        hr = pNmFromPK(&pk_t, &nm);
        esc_wstr(nm, nm ? wcslen(nm) : 0, sb, sizeof(sb));
        emit_hr("ps.pk.name_from_pk.title", hr, sb);
        if (nm) { pCoFree(nm); nm = NULL; }
        SW_PROPERTYKEY pk_z = { SW_IID_BAD, 999 };
        emit_hr("ps.pk.name_from_pk.miss", pNmFromPK(&pk_z, &nm), "-");
        if (nm) pCoFree(nm);
    }

    if (pGetPD) {
        void *pd = NULL;
        hr = pGetPD(L"System.Title", &SW_IID_IPropertyDescription, &pd);
        emit_hr("ps.pd.title", hr, pd ? "NONNULL" : "NULL");
        if (SUCCEEDED(hr) && pd) {
            SW_PROPERTYKEY pk = {0};
            LPWSTR cname = NULL;
            WORD vt = 0;
            COM_FN(fn_PDGetPK, pd, 3)(pd, &pk);
            COM_FN(fn_PDGetName, pd, 4)(pd, &cname);
            COM_FN(fn_PDGetVT, pd, 5)(pd, &vt);
            esc_wstr(cname, cname ? wcslen(cname) : 0, sb, sizeof(sb));
            snprintf(ex, sizeof(ex), "pid=%lu,vt=%u,name=%s", (unsigned long)pk.pid, (unsigned)vt, sb);
            emit("ps.pd.title.info", "ok", "-", ex);
            if (cname && pCoFree) pCoFree(cname);
            com_release(pd);
            pd = NULL;
        }
        hr = pGetPD(L"System.Size", &SW_IID_IPropertyDescription, &pd);
        emit_hr("ps.pd.size", hr, pd ? "NONNULL" : "NULL");
        if (SUCCEEDED(hr) && pd) {
            WORD vt = 0;
            COM_FN(fn_PDGetVT, pd, 5)(pd, &vt);
            snprintf(ex, sizeof(ex), "vt=%u", (unsigned)vt);
            emit("ps.pd.size.vt", "ok", "-", ex);
            com_release(pd);
            pd = NULL;
        }
        hr = pGetPD(L"System.__NoSuchProp20__", &SW_IID_IPropertyDescription, &pd);
        emit_hr("ps.pd.missing", hr, pd ? "NONNULL" : "NULL");
        if (pd) { com_release(pd); pd = NULL; }
        hr = pGetPD(L"System.Title", &SW_IID_BAD, &pd);
        emit_hr("ps.pd.bad_iid", hr, pd ? "NONNULL" : "NULL");
        if (pd) { com_release(pd); pd = NULL; }
        TRY_HR("ps.pd.null_name", pGetPD(NULL, &SW_IID_IPropertyDescription, &pd));
    }
}

/* =========================================================================
 * Section 3: DPAPI, Cert/Store & WinTrust (crypt32.dll, wintrust.dll)
 * ========================================================================= */
/* Minimal RFC 5280 X.509 v3 DER cert: O=Titania, CN=Sweep20Test, ext 2.5.29.19 */
static const BYTE k_test_cert_der[] = {
    0x30, 0x82, 0x01, 0x52, 0x30, 0x81, 0xFD, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x03, 0x12, 0x34,
    0x56, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
    0x30, 0x28, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x13, 0x07, 0x54, 0x69, 0x74,
    0x61, 0x6E, 0x69, 0x61, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x0B, 0x53,
    0x77, 0x65, 0x65, 0x70, 0x32, 0x30, 0x54, 0x65, 0x73, 0x74, 0x30, 0x1E, 0x17, 0x0D, 0x32, 0x35,
    0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5A, 0x17, 0x0D, 0x33, 0x35, 0x30,
    0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5A, 0x30, 0x28, 0x31, 0x10, 0x30, 0x0E,
    0x06, 0x03, 0x55, 0x04, 0x0A, 0x13, 0x07, 0x54, 0x69, 0x74, 0x61, 0x6E, 0x69, 0x61, 0x31, 0x14,
    0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x0B, 0x53, 0x77, 0x65, 0x65, 0x70, 0x32, 0x30,
    0x54, 0x65, 0x73, 0x74, 0x30, 0x5C, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
    0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x4B, 0x00, 0x30, 0x48, 0x02, 0x41, 0x00, 0x80, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF1, 0x02, 0x03, 0x01,
    0x00, 0x01, 0xA3, 0x10, 0x30, 0x0E, 0x30, 0x0C, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF,
    0x04, 0x02, 0x30, 0x00, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01,
    0x0B, 0x05, 0x00, 0x03, 0x41, 0x00, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
    0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
    0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
    0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
    0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA
};

static const GUID SW_WINTRUST_ACTION_GENERIC_VERIFY_V2 =
    { 0x00AAC56Bu, 0xCD44u, 0x11d0u, { 0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };

static void probe_sec3_dpapi_cert_wintrust(void)
{
    typedef BOOL   (WINAPI *fn_ProtData)(SW_DATA_BLOB *, LPCWSTR, SW_DATA_BLOB *, void *, void *, DWORD, SW_DATA_BLOB *);
    typedef BOOL   (WINAPI *fn_UnprotData)(SW_DATA_BLOB *, LPWSTR *, SW_DATA_BLOB *, void *, void *, DWORD, SW_DATA_BLOB *);
    typedef BOOL   (WINAPI *fn_ProtMem)(void *, DWORD, DWORD);
    typedef void  *(WINAPI *fn_CertOpenStore)(LPCSTR, DWORD, ULONG_PTR, DWORD, const void *);
    typedef BOOL   (WINAPI *fn_CertCloseStore)(void *, DWORD);
    typedef const SW_CERT_CONTEXT *(WINAPI *fn_CertCreateCtx)(DWORD, const BYTE *, DWORD);
    typedef BOOL   (WINAPI *fn_CertAddEnc)(void *, DWORD, const BYTE *, DWORD, DWORD, const SW_CERT_CONTEXT **);
    typedef const SW_CERT_CONTEXT *(WINAPI *fn_CertEnum)(void *, const SW_CERT_CONTEXT *);
    typedef BOOL   (WINAPI *fn_CertFreeCtx)(const SW_CERT_CONTEXT *);
    typedef DWORD  (WINAPI *fn_CertNameToStrW)(DWORD, SW_DATA_BLOB *, DWORD, LPWSTR, DWORD);
    typedef BOOL   (WINAPI *fn_CertStrToNameW)(DWORD, LPCWSTR, DWORD, void *, BYTE *, DWORD *, LPCWSTR *);
    typedef SW_CERT_EXTENSION *(WINAPI *fn_CertFindExt)(LPCSTR, DWORD, SW_CERT_EXTENSION *);
    typedef UINT   (WINAPI *fn_OIDToAlg)(LPCSTR);
    typedef LPCSTR (WINAPI *fn_AlgToOID)(UINT);
    typedef const SW_CRYPT_OID_INFO *(WINAPI *fn_FindOID)(DWORD, void *, DWORD);
    typedef LONG   (WINAPI *fn_WVT)(HWND, GUID *, void *);

    fn_ProtData      pProtD   = (fn_ProtData)gpa(L"crypt32.dll", "CryptProtectData");
    fn_UnprotData    pUnprotD = (fn_UnprotData)gpa(L"crypt32.dll", "CryptUnprotectData");
    fn_ProtMem       pProtM   = (fn_ProtMem)gpa(L"crypt32.dll", "CryptProtectMemory");
    fn_ProtMem       pUnprotM = (fn_ProtMem)gpa(L"crypt32.dll", "CryptUnprotectMemory");
    fn_CertOpenStore pCOpen   = (fn_CertOpenStore)gpa(L"crypt32.dll", "CertOpenStore");
    fn_CertCloseStore pCClose = (fn_CertCloseStore)gpa(L"crypt32.dll", "CertCloseStore");
    fn_CertCreateCtx pCCreate = (fn_CertCreateCtx)gpa(L"crypt32.dll", "CertCreateCertificateContext");
    fn_CertAddEnc    pCAddEnc = (fn_CertAddEnc)gpa(L"crypt32.dll", "CertAddEncodedCertificateToStore");
    fn_CertEnum      pCEnum   = (fn_CertEnum)gpa(L"crypt32.dll", "CertEnumCertificatesInStore");
    fn_CertFreeCtx   pCFree   = (fn_CertFreeCtx)gpa(L"crypt32.dll", "CertFreeCertificateContext");
    fn_CertNameToStrW pN2S    = (fn_CertNameToStrW)gpa(L"crypt32.dll", "CertNameToStrW");
    fn_CertStrToNameW pS2N    = (fn_CertStrToNameW)gpa(L"crypt32.dll", "CertStrToNameW");
    fn_CertFindExt   pFindExt = (fn_CertFindExt)gpa(L"crypt32.dll", "CertFindExtension");
    fn_OIDToAlg      pO2A     = (fn_OIDToAlg)gpa(L"crypt32.dll", "CertOIDToAlgId");
    fn_AlgToOID      pA2O     = (fn_AlgToOID)gpa(L"crypt32.dll", "CertAlgIdToOID");
    fn_FindOID       pFindOID = (fn_FindOID)gpa(L"crypt32.dll", "CryptFindOIDInfo");
    fn_WVT           pWVT     = (fn_WVT)gpa(L"wintrust.dll", "WinVerifyTrust");

    char ex[192], sb[128];

    /* 3A. DPAPI CryptProtectData / CryptUnprotectData */
    if (pProtD && pUnprotD) {
        BYTE plain[] = "DPAPI_Secret_20";
        BYTE ent[] = "Ent20";
        BYTE bad_ent[] = "Wrong";
        SW_DATA_BLOB in = { (DWORD)sizeof(plain), plain };
        SW_DATA_BLOB eb = { (DWORD)sizeof(ent), ent };
        SW_DATA_BLOB beb = { (DWORD)sizeof(bad_ent), bad_ent };
        SW_DATA_BLOB enc = {0}, dec = {0};
        LPWSTR desc = NULL;
        BOOL ok; DWORD g;

        SetLastError(GLE_SENTINEL);
        ok = pProtD(&in, L"Sw20Desc", NULL, NULL, NULL, 1u /* UI_FORBIDDEN */, &enc);
        g = GetLastError();
        snprintf(ex, sizeof(ex), "gt0=%d", enc.cbData > 0 ? 1 : 0);
        emit_bool_fn("dpapi.prot.noent", ok, g, ex);
        if (ok) {
            SetLastError(GLE_SENTINEL);
            ok = pUnprotD(&enc, &desc, NULL, NULL, NULL, 1u, &dec);
            g = GetLastError();
            int eq = (ok && dec.cbData == in.cbData && memcmp(dec.pbData, in.pbData, in.cbData) == 0);
            int deq = (desc && wcscmp(desc, L"Sw20Desc") == 0);
            snprintf(ex, sizeof(ex), "eq=%d,desc_eq=%d", eq, deq);
            emit_bool_fn("dpapi.unprot.noent", ok, g, ex);
            if (dec.pbData) LocalFree(dec.pbData);
            if (desc) { LocalFree(desc); desc = NULL; }

            /* Corrupted blob */
            enc.pbData[enc.cbData / 2] ^= 0xFFu;
            memset(&dec, 0, sizeof(dec));
            SetLastError(GLE_SENTINEL);
            ok = pUnprotD(&enc, NULL, NULL, NULL, NULL, 1u, &dec);
            g = GetLastError();
            emit_bool_fn("dpapi.unprot.corrupt", ok, g, "-");
            if (dec.pbData) LocalFree(dec.pbData);
            LocalFree(enc.pbData);
            memset(&enc, 0, sizeof(enc));
        }

        /* With entropy */
        SetLastError(GLE_SENTINEL);
        ok = pProtD(&in, NULL, &eb, NULL, NULL, 1u, &enc);
        g = GetLastError();
        emit_bool_fn("dpapi.prot.ent", ok, g, enc.cbData > 0 ? "gt0=1" : "gt0=0");
        if (ok) {
            memset(&dec, 0, sizeof(dec));
            SetLastError(GLE_SENTINEL);
            ok = pUnprotD(&enc, NULL, &beb, NULL, NULL, 1u, &dec);
            g = GetLastError();
            emit_bool_fn("dpapi.unprot.wrong_ent", ok, g, "-");
            if (dec.pbData) LocalFree(dec.pbData);

            memset(&dec, 0, sizeof(dec));
            SetLastError(GLE_SENTINEL);
            ok = pUnprotD(&enc, NULL, &eb, NULL, NULL, 1u, &dec);
            g = GetLastError();
            int eq = (ok && dec.cbData == in.cbData && memcmp(dec.pbData, in.pbData, in.cbData) == 0);
            snprintf(ex, sizeof(ex), "eq=%d", eq);
            emit_bool_fn("dpapi.unprot.ent_ok", ok, g, ex);
            if (dec.pbData) LocalFree(dec.pbData);
            LocalFree(enc.pbData);
            memset(&enc, 0, sizeof(enc));
        }

        SW_DATA_BLOB emp_ent = { 0, ent };
        memset(&enc, 0, sizeof(enc));
        SetLastError(GLE_SENTINEL);
        ok = pProtD(&in, NULL, &emp_ent, NULL, NULL, 1u, &enc);
        g = GetLastError();
        emit_bool_fn("dpapi.prot.empty_ent", ok, g, enc.cbData > 0 ? "gt0=1" : "gt0=0");
        if (ok && enc.pbData) LocalFree(enc.pbData);
        memset(&enc, 0, sizeof(enc));

        SW_DATA_BLOB emp = { 0, plain };
        SetLastError(GLE_SENTINEL);
        ok = pProtD(&emp, NULL, NULL, NULL, NULL, 1u, &enc);
        g = GetLastError();
        emit_bool_fn("dpapi.prot.empty", ok, g, "-");
        if (ok && enc.pbData) LocalFree(enc.pbData);
        memset(&enc, 0, sizeof(enc));

        TRY_BOOL("dpapi.prot.null_in", pProtD(NULL, NULL, NULL, NULL, NULL, 1u, &enc));
        TRY_BOOL("dpapi.prot.null_out", pProtD(&in, NULL, NULL, NULL, NULL, 1u, NULL));
        TRY_BOOL("dpapi.unprot.null_in", pUnprotD(NULL, NULL, NULL, NULL, NULL, 1u, &dec));
        TRY_BOOL("dpapi.unprot.null_out", pUnprotD(&in, NULL, NULL, NULL, NULL, 1u, NULL));
        BYTE one[1] = { 0x5A };
        SW_DATA_BLOB b1 = { 1, one };
        memset(&enc, 0, sizeof(enc));
        SetLastError(GLE_SENTINEL);
        ok = pProtD(&b1, L"", NULL, NULL, NULL, 1u, &enc);
        g = GetLastError();
        emit_bool_fn("dpapi.prot.1byte", ok, g, enc.cbData > 0 ? "gt0=1" : "gt0=0");
        if (ok) {
            memset(&dec, 0, sizeof(dec));
            SetLastError(GLE_SENTINEL);
            ok = pUnprotD(&enc, NULL, NULL, NULL, NULL, 1u, &dec);
            g = GetLastError();
            snprintf(ex, sizeof(ex), "eq=%d", (ok && dec.cbData == 1 && dec.pbData[0] == 0x5A) ? 1 : 0);
            emit_bool_fn("dpapi.unprot.1byte", ok, g, ex);
            if (dec.pbData) LocalFree(dec.pbData);
            LocalFree(enc.pbData);
        }
    }

    /* 3B. CryptProtectMemory / CryptUnprotectMemory */
    if (pProtM && pUnprotM) {
        BYTE orig[32], buf[32];
        for (int i = 0; i < 32; i++) orig[i] = (BYTE)(0x30 + i);
        memcpy(buf, orig, 32);
        SetLastError(GLE_SENTINEL);
        BOOL ok = pProtM(buf, 32, 0 /* SAME_PROCESS */);
        DWORD g = GetLastError();
        int changed = (memcmp(buf, orig, 32) != 0);
        snprintf(ex, sizeof(ex), "chg=%d", changed);
        emit_bool_fn("dpapi.protmem.32", ok, g, ex);
        if (ok) {
            SetLastError(GLE_SENTINEL);
            ok = pUnprotM(buf, 32, 0);
            g = GetLastError();
            snprintf(ex, sizeof(ex), "eq=%d", memcmp(buf, orig, 32) == 0 ? 1 : 0);
            emit_bool_fn("dpapi.unprotmem.32", ok, g, ex);
        }
        TRY_BOOL("dpapi.protmem.unaligned15", pProtM(buf, 15, 0));
        TRY_BOOL("dpapi.protmem.unaligned17", pProtM(buf, 17, 0));
        TRY_BOOL("dpapi.protmem.len0", pProtM(buf, 0, 0));
        TRY_BOOL("dpapi.protmem.null", pProtM(NULL, 16, 0));
        BYTE b16[16], o16[16];
        for (int i = 0; i < 16; i++) o16[i] = (BYTE)(0x60 + i);
        memcpy(b16, o16, 16);
        SetLastError(GLE_SENTINEL);
        BOOL ok16 = pProtM(b16, 16, 0);
        DWORD g16 = GetLastError();
        emit_bool_fn("dpapi.protmem.16", ok16, g16, memcmp(b16, o16, 16) != 0 ? "chg=1" : "chg=0");
        if (ok16) {
            SetLastError(GLE_SENTINEL);
            ok16 = pUnprotM(b16, 16, 0);
            g16 = GetLastError();
            emit_bool_fn("dpapi.unprotmem.16", ok16, g16, memcmp(b16, o16, 16) == 0 ? "eq=1" : "eq=0");
        }
        TRY_BOOL("dpapi.protmem.bad_flags", pProtM(b16, 16, 0xFFu));
        TRY_BOOL("dpapi.unprotmem.unaligned1", pUnprotM(buf, 1, 0));
        TRY_BOOL("dpapi.unprotmem.unaligned15", pUnprotM(buf, 15, 0));
        TRY_BOOL("dpapi.unprotmem.len0", pUnprotM(buf, 0, 0));
        TRY_BOOL("dpapi.unprotmem.null", pUnprotM(NULL, 16, 0));
    }

    /* 3C. CertOpenStore / CertAddEncoded / CertCreateContext / Name / Ext / OID */
    if (pCOpen && pCClose && pCCreate && pCFree) {
        SetLastError(GLE_SENTINEL);
        void *st = pCOpen((LPCSTR)(uintptr_t)2 /* CERT_STORE_PROV_MEMORY */, 0, 0, 0, NULL);
        DWORD g = GetLastError();
        emit_ptr_fn("cert.store.open_mem", st, g, "-");

        SetLastError(GLE_SENTINEL);
        void *badst = pCOpen((LPCSTR)(uintptr_t)9999, 0, 0, 0, NULL);
        g = GetLastError();
        emit_ptr_fn("cert.store.open_bad", badst, g, "-");

        SetLastError(GLE_SENTINEL);
        const SW_CERT_CONTEXT *ctx = pCCreate(1 /* X509_ASN_ENCODING */, k_test_cert_der, (DWORD)sizeof(k_test_cert_der));
        g = GetLastError();
        emit_ptr_fn("cert.ctx.create_ok", ctx, g, "-");

        BYTE garb[8] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
        SetLastError(GLE_SENTINEL);
        const SW_CERT_CONTEXT *badc = pCCreate(1, garb, 8);
        g = GetLastError();
        emit_ptr_fn("cert.ctx.create_bad_der", badc, g, "-");

        SetLastError(GLE_SENTINEL);
        badc = pCCreate(1, k_test_cert_der, 16);
        g = GetLastError();
        emit_ptr_fn("cert.ctx.create_trunc", badc, g, "-");

        SetLastError(GLE_SENTINEL);
        badc = pCCreate(0, k_test_cert_der, (DWORD)sizeof(k_test_cert_der));
        g = GetLastError();
        emit_ptr_fn("cert.ctx.create_enc0", badc, g, "-");

        TRY_PTR("cert.ctx.create_null", pCCreate(1, NULL, 0));

        if (st && pCAddEnc) {
            SetLastError(GLE_SENTINEL);
            BOOL ok = pCAddEnc(st, 1, k_test_cert_der, (DWORD)sizeof(k_test_cert_der), 1 /* ADD_NEW */, NULL);
            g = GetLastError();
            emit_bool_fn("cert.store.add_new", ok, g, "-");

            SetLastError(GLE_SENTINEL);
            ok = pCAddEnc(st, 1, k_test_cert_der, (DWORD)sizeof(k_test_cert_der), 1 /* ADD_NEW dup */, NULL);
            g = GetLastError();
            emit_bool_fn("cert.store.add_dup", ok, g, "-");

            SetLastError(GLE_SENTINEL);
            ok = pCAddEnc(st, 1, k_test_cert_der, (DWORD)sizeof(k_test_cert_der), 3 /* REPLACE */, NULL);
            g = GetLastError();
            emit_bool_fn("cert.store.add_replace", ok, g, "-");

            SetLastError(GLE_SENTINEL);
            ok = pCAddEnc(st, 1, garb, 8, 1, NULL);
            g = GetLastError();
            emit_bool_fn("cert.store.add_bad", ok, g, "-");

            if (pCEnum) {
                int cnt = 0;
                const SW_CERT_CONTEXT *cur = NULL;
                while ((cur = pCEnum(st, cur)) != NULL) cnt++;
                emit_int_fn("cert.store.enum_cnt", cnt, GLE_SENTINEL, "-");
            }
        }

        if (ctx && ctx->pCertInfo) {
            if (pN2S) {
                WCHAR nb[128] = {0};
                DWORD l = pN2S(1, &ctx->pCertInfo->Subject, 1 /* SIMPLE */, nb, CNT(nb));
                esc_wstr(nb, l > 0 ? l - 1 : 0, sb, sizeof(sb));
                emit_int_fn("cert.name2str.simple", l, GLE_SENTINEL, sb);

                l = pN2S(1, &ctx->pCertInfo->Subject, 3 /* X500 */, nb, CNT(nb));
                esc_wstr(nb, l > 0 ? l - 1 : 0, sb, sizeof(sb));
                emit_int_fn("cert.name2str.x500", l, GLE_SENTINEL, sb);

                l = pN2S(1, &ctx->pCertInfo->Subject, 2 /* OID */, nb, CNT(nb));
                esc_wstr(nb, l > 0 ? l - 1 : 0, sb, sizeof(sb));
                emit_int_fn("cert.name2str.oid", l, GLE_SENTINEL, sb);

                l = pN2S(1, &ctx->pCertInfo->Subject, 1, nb, 6);
                esc_wstr(nb, l > 0 ? l - 1 : 0, sb, sizeof(sb));
                emit_int_fn("cert.name2str.trunc6", l, GLE_SENTINEL, sb);

                l = pN2S(1, &ctx->pCertInfo->Subject, 1, NULL, 0);
                emit_int_fn("cert.name2str.szquery", l, GLE_SENTINEL, "-");
            }
        if (pFindExt) {
            SW_CERT_EXTENSION *e1 = pFindExt("2.5.29.19", ctx->pCertInfo->cExtension, ctx->pCertInfo->rgExtension);
            snprintf(ex, sizeof(ex), "crit=%d", e1 ? (e1->fCritical ? 1 : 0) : -1);
            emit_ptr_fn("cert.findext.hit", e1, GLE_SENTINEL, ex);
            SW_CERT_EXTENSION *e2 = pFindExt("1.2.3.4.5", ctx->pCertInfo->cExtension, ctx->pCertInfo->rgExtension);
            emit_ptr_fn("cert.findext.miss", e2, GLE_SENTINEL, "-");
            emit_ptr_fn("cert.findext.cnt0", pFindExt("2.5.29.19", 0, NULL), GLE_SENTINEL, "-");
            TRY_PTR("cert.findext.null_oid", pFindExt(NULL, ctx->pCertInfo->cExtension, ctx->pCertInfo->rgExtension));
        }
            pCFree(ctx);
        }

        if (pS2N && pN2S) {
            BYTE enc_name[256];
            DWORD cb = 0;
            SetLastError(GLE_SENTINEL);
            BOOL ok = pS2N(1, L"CN=Sweep20, O=Titania", 3 /* X500 */, NULL, NULL, &cb, NULL);
            g = GetLastError();
            snprintf(ex, sizeof(ex), "cb_gt0=%d", cb > 0 ? 1 : 0);
            emit_bool_fn("cert.str2name.szquery", ok, g, ex);

            cb = sizeof(enc_name);
            SetLastError(GLE_SENTINEL);
            ok = pS2N(1, L"CN=Sweep20, O=Titania", 3 /* X500 */, NULL, enc_name, &cb, NULL);
            g = GetLastError();
            snprintf(ex, sizeof(ex), "cb_gt0=%d", cb > 0 ? 1 : 0);
            emit_bool_fn("cert.str2name.ok", ok, g, ex);
            if (ok) {
                SW_DATA_BLOB nb_blob = { cb, enc_name };
                WCHAR outw[128] = {0};
                DWORD l = pN2S(1, &nb_blob, 3, outw, CNT(outw));
                esc_wstr(outw, l > 0 ? l - 1 : 0, sb, sizeof(sb));
                emit_int_fn("cert.str2name.roundtrip", l, GLE_SENTINEL, sb);
            }
            cb = 2;
            SetLastError(GLE_SENTINEL);
            ok = pS2N(1, L"CN=Sweep20", 3, NULL, enc_name, &cb, NULL);
            g = GetLastError();
            emit_bool_fn("cert.str2name.short2", ok, g, "-");

            cb = sizeof(enc_name);
            SetLastError(GLE_SENTINEL);
            ok = pS2N(1, L"INVALID_OID_BAD=1", 3, NULL, enc_name, &cb, NULL);
            g = GetLastError();
            emit_bool_fn("cert.str2name.bad", ok, g, "-");
        }

        if (pO2A) {
            emit_u32_fn("cert.oid2alg.sha1", pO2A("1.3.14.3.2.26"), GLE_SENTINEL, "-");
            emit_u32_fn("cert.oid2alg.sha256", pO2A("2.16.840.1.101.3.4.2.1"), GLE_SENTINEL, "-");
            emit_u32_fn("cert.oid2alg.sha384", pO2A("2.16.840.1.101.3.4.2.2"), GLE_SENTINEL, "-");
            emit_u32_fn("cert.oid2alg.sha512", pO2A("2.16.840.1.101.3.4.2.3"), GLE_SENTINEL, "-");
            emit_u32_fn("cert.oid2alg.md5", pO2A("1.2.840.113549.2.5"), GLE_SENTINEL, "-");
            emit_u32_fn("cert.oid2alg.rsa", pO2A("1.2.840.113549.1.1.1"), GLE_SENTINEL, "-");
            emit_u32_fn("cert.oid2alg.unknown", pO2A("1.2.3.4.99999"), GLE_SENTINEL, "-");
            TRY_U32("cert.oid2alg.null", pO2A(NULL));
        }
        if (pA2O) {
            LPCSTR o1 = pA2O(0x00008004u /* CALG_SHA1 */);
            emit("cert.alg2oid.sha1", o1 ? o1 : "NULL", "-", "-");
            LPCSTR o2 = pA2O(0x0000800Cu /* CALG_SHA_256 */);
            emit("cert.alg2oid.sha256", o2 ? o2 : "NULL", "-", "-");
            LPCSTR o384 = pA2O(0x0000800Du /* CALG_SHA_384 */);
            emit("cert.alg2oid.sha384", o384 ? o384 : "NULL", "-", "-");
            LPCSTR o512 = pA2O(0x0000800Eu /* CALG_SHA_512 */);
            emit("cert.alg2oid.sha512", o512 ? o512 : "NULL", "-", "-");
            LPCSTR o3 = pA2O(0x00008003u /* CALG_MD5 */);
            emit("cert.alg2oid.md5", o3 ? o3 : "NULL", "-", "-");
            LPCSTR ob = pA2O(0xFFFFu);
            emit("cert.alg2oid.bad", ob ? ob : "NULL", "-", "-");
            LPCSTR o0 = pA2O(0);
            emit("cert.alg2oid.zero", o0 ? o0 : "NULL", "-", "-");
        }
        if (pFindOID) {
            const SW_CRYPT_OID_INFO *oi = pFindOID(1 /* OID_KEY */, (void *)"2.16.840.1.101.3.4.2.1", 0);
            snprintf(ex, sizeof(ex), "alg=0x%04lx,grp=%lu", oi ? (unsigned long)oi->dwValue : 0ul, oi ? (unsigned long)oi->dwGroupId : 0ul);
            emit_ptr_fn("cert.findoid.sha256", oi, GLE_SENTINEL, ex);
            DWORD alg256 = 0x0000800Cu;
            const SW_CRYPT_OID_INFO *oia = pFindOID(3 /* ALGID_KEY */, &alg256, 0);
            snprintf(ex, sizeof(ex), "oid=%s", (oia && oia->pszOID) ? oia->pszOID : "NULL");
            emit_ptr_fn("cert.findoid.by_algid", oia, GLE_SENTINEL, ex);
            const SW_CRYPT_OID_INFO *oin = pFindOID(2 /* NAME_KEY */, (void *)L"sha256", 0);
            snprintf(ex, sizeof(ex), "oid=%s", (oin && oin->pszOID) ? oin->pszOID : "NULL");
            emit_ptr_fn("cert.findoid.by_name", oin, GLE_SENTINEL, ex);
            const SW_CRYPT_OID_INFO *oi2 = pFindOID(1, (void *)"1.2.3.4.99999", 0);
            emit_ptr_fn("cert.findoid.unknown", oi2, GLE_SENTINEL, "-");
            TRY_PTR("cert.findoid.null", pFindOID(1, NULL, 0));
        }

        if (st) {
            SetLastError(GLE_SENTINEL);
            BOOL ok = pCClose(st, 0);
            g = GetLastError();
            emit_bool_fn("cert.store.close", ok, g, "-");
        }
        TRY_BOOL("cert.store.close_null", pCClose(NULL, 0));
    }

    /* 3D. WinVerifyTrust (strictly offline: WTD_UI_NONE + WTD_REVOKE_NONE + CACHE_ONLY) */
    if (pWVT) {
        WCHAR fpath[MAX_PATH], miss[MAX_PATH];
        swprintf(fpath, MAX_PATH, L"%s\\unsigned.bin", g_tmpdir_w);
        swprintf(miss, MAX_PATH, L"%s\\does_not_exist_20.bin", g_tmpdir_w);
        write_file_bytes_w(fpath, "NotSignedPayload", 16);

        GUID act = SW_WINTRUST_ACTION_GENERIC_VERIFY_V2;
        GUID bad_act = SW_IID_BAD;
        SW_WINTRUST_FILE_INFO fi;
        SW_WINTRUST_DATA wd;

        memset(&fi, 0, sizeof(fi));
        fi.cbStruct = sizeof(fi);
        fi.pcwszFilePath = fpath;
        memset(&wd, 0, sizeof(wd));
        wd.cbStruct = sizeof(wd);
        wd.dwUIChoice = 2 /* WTD_UI_NONE */;
        wd.fdwRevocationChecks = 0 /* WTD_REVOKE_NONE */;
        wd.dwUnionChoice = 1 /* WTD_CHOICE_FILE */;
        wd.pFile = &fi;
        wd.dwStateAction = 0 /* WTD_STATEACTION_IGNORE */;
        wd.dwProvFlags = 0x00001000u | 0x00000010u; /* WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE */

        emit_hr("wvt.unsigned_file", (HRESULT)pWVT((HWND)(uintptr_t)-1, &act, &wd), "-");
        fi.pcwszFilePath = miss;
        emit_hr("wvt.missing_file", (HRESULT)pWVT((HWND)(uintptr_t)-1, &act, &wd), "-");
        fi.pcwszFilePath = fpath;
        emit_hr("wvt.bad_action", (HRESULT)pWVT((HWND)(uintptr_t)-1, &bad_act, &wd), "-");
        wd.cbStruct = 4;
        emit_hr("wvt.bad_cbstruct", (HRESULT)pWVT((HWND)(uintptr_t)-1, &act, &wd), "-");
        wd.cbStruct = sizeof(wd);
        wd.dwUnionChoice = 99;
        emit_hr("wvt.bad_union", (HRESULT)pWVT((HWND)(uintptr_t)-1, &act, &wd), "-");
        wd.dwUnionChoice = 1;
        wd.dwStateAction = 2 /* WTD_STATEACTION_CLOSE */;
        emit_hr("wvt.state_close", (HRESULT)pWVT((HWND)(uintptr_t)-1, &act, &wd), "-");
        TRY_HR("wvt.null_data", (HRESULT)pWVT((HWND)(uintptr_t)-1, &act, NULL));
        TRY_HR("wvt.null_action", (HRESULT)pWVT((HWND)(uintptr_t)-1, NULL, &wd));
        DeleteFileW(fpath);
    }
}

/* =========================================================================
 * Section 4: CredMan (advapi32.dll)
 * ========================================================================= */
static void probe_sec4_credman(void)
{
    typedef BOOL (WINAPI *fn_CredWriteW)(SW_CREDENTIALW *, DWORD);
    typedef BOOL (WINAPI *fn_CredReadW)(LPCWSTR, DWORD, DWORD, SW_CREDENTIALW **);
    typedef BOOL (WINAPI *fn_CredEnumW)(LPCWSTR, DWORD, DWORD *, SW_CREDENTIALW ***);
    typedef BOOL (WINAPI *fn_CredDelW)(LPCWSTR, DWORD, DWORD);
    typedef BOOL (WINAPI *fn_CredIsMarsh)(LPCWSTR);
    typedef void (WINAPI *fn_CredFree)(void *);

    fn_CredWriteW  pWrite  = (fn_CredWriteW)gpa(L"advapi32.dll", "CredWriteW");
    fn_CredReadW   pRead   = (fn_CredReadW)gpa(L"advapi32.dll", "CredReadW");
    fn_CredEnumW   pEnum   = (fn_CredEnumW)gpa(L"advapi32.dll", "CredEnumerateW");
    fn_CredDelW    pDel    = (fn_CredDelW)gpa(L"advapi32.dll", "CredDeleteW");
    fn_CredIsMarsh pIsM    = (fn_CredIsMarsh)gpa(L"advapi32.dll", "CredIsMarshaledCredentialW");
    fn_CredFree    pFree   = (fn_CredFree)gpa(L"advapi32.dll", "CredFree");

    char ex[192];
    if (!pWrite || !pRead || !pDel || !pFree) {
        emit("cred.init", "SKIP", "-", "missing_credman");
        return;
    }

    static const WCHAR k_target[] = L"TitaniaSweep20_CredTest_A7E2";
    static const WCHAR k_miss[]   = L"TitaniaSweep20_NoSuch_A7E2";
    /* Ensure clean state before starting */
    pDel(k_target, 1, 0);

    BYTE secret[] = "Sw20SecretBlob";
    SW_CREDENTIALW cr;
    memset(&cr, 0, sizeof(cr));
    cr.Type = 1 /* CRED_TYPE_GENERIC */;
    cr.TargetName = (LPWSTR)k_target;
    cr.CredentialBlobSize = (DWORD)sizeof(secret);
    cr.CredentialBlob = secret;
    cr.Persist = 1 /* CRED_PERSIST_SESSION */;
    cr.UserName = (LPWSTR)L"sw20user";

    SetLastError(GLE_SENTINEL);
    BOOL ok = pWrite(&cr, 0);
    DWORD g = GetLastError();
    emit_bool_fn("cred.write.ok", ok, g, "-");

    /* Overwrite same target with updated secret */
    BYTE secret2[] = "UpdatedSw20";
    cr.CredentialBlobSize = (DWORD)sizeof(secret2);
    cr.CredentialBlob = secret2;
    SetLastError(GLE_SENTINEL); ok = pWrite(&cr, 0); g = GetLastError();
    emit_bool_fn("cred.write.overwrite", ok, g, "-");

    /* Restore original secret for read check */
    cr.CredentialBlobSize = (DWORD)sizeof(secret);
    cr.CredentialBlob = secret;
    pWrite(&cr, 0);

    /* Invalid write probes */
    SW_CREDENTIALW bad = cr;
    bad.Type = 0;
    SetLastError(GLE_SENTINEL); ok = pWrite(&bad, 0); g = GetLastError();
    emit_bool_fn("cred.write.type0", ok, g, "-");
    bad.Type = 99;
    SetLastError(GLE_SENTINEL); ok = pWrite(&bad, 0); g = GetLastError();
    emit_bool_fn("cred.write.type99", ok, g, "-");
    bad.Type = 1; bad.Persist = 0;
    SetLastError(GLE_SENTINEL); ok = pWrite(&bad, 0); g = GetLastError();
    emit_bool_fn("cred.write.persist0", ok, g, "-");
    bad.Persist = 99;
    SetLastError(GLE_SENTINEL); ok = pWrite(&bad, 0); g = GetLastError();
    emit_bool_fn("cred.write.bad_persist", ok, g, "-");
    bad.Persist = 1; bad.TargetName = NULL;
    SetLastError(GLE_SENTINEL); ok = pWrite(&bad, 0); g = GetLastError();
    emit_bool_fn("cred.write.null_target", ok, g, "-");
    bad.TargetName = (LPWSTR)L"";
    SetLastError(GLE_SENTINEL); ok = pWrite(&bad, 0); g = GetLastError();
    emit_bool_fn("cred.write.empty_target", ok, g, "-");
    SetLastError(GLE_SENTINEL); ok = pWrite(&cr, 0xFFFFu); g = GetLastError();
    emit_bool_fn("cred.write.bad_flags", ok, g, "-");
    TRY_BOOL("cred.write.null_cred", pWrite(NULL, 0));

    /* CredReadW */
    SW_CREDENTIALW *out = NULL;
    SetLastError(GLE_SENTINEL);
    ok = pRead(k_target, 1, 0, &out);
    g = GetLastError();
    if (ok && out) {
        int eq = (out->Type == 1 && out->Persist == 1 && out->CredentialBlobSize == sizeof(secret) &&
                  out->CredentialBlob && memcmp(out->CredentialBlob, secret, sizeof(secret)) == 0 &&
                  out->UserName && wcscmp(out->UserName, L"sw20user") == 0);
        snprintf(ex, sizeof(ex), "eq=%d,sz=%lu", eq, (unsigned long)out->CredentialBlobSize);
        emit_bool_fn("cred.read.ok", ok, g, ex);
        pFree(out); out = NULL;
    } else {
        emit_bool_fn("cred.read.ok", ok, g, "-");
    }

    SetLastError(GLE_SENTINEL); ok = pRead(k_miss, 1, 0, &out); g = GetLastError();
    emit_bool_fn("cred.read.miss", ok, g, "-");
    if (out) { pFree(out); out = NULL; }

    SetLastError(GLE_SENTINEL); ok = pRead(L"", 1, 0, &out); g = GetLastError();
    emit_bool_fn("cred.read.empty", ok, g, "-");
    if (out) { pFree(out); out = NULL; }

    SetLastError(GLE_SENTINEL); ok = pRead(k_target, 99, 0, &out); g = GetLastError();
    emit_bool_fn("cred.read.bad_type", ok, g, "-");
    SetLastError(GLE_SENTINEL); ok = pRead(k_target, 1, 0xFFFFu, &out); g = GetLastError();
    emit_bool_fn("cred.read.bad_flags", ok, g, "-");
    TRY_BOOL("cred.read.null_target", pRead(NULL, 1, 0, &out));
    TRY_BOOL("cred.read.null_out", pRead(k_target, 1, 0, NULL));

    /* CredEnumerateW */
        if (pEnum) {
            DWORD cnt = 0;
            SW_CREDENTIALW **arr = NULL;
            SetLastError(GLE_SENTINEL);
            ok = pEnum(L"TitaniaSweep20_CredTest_*", 0, &cnt, &arr);
            g = GetLastError();
            snprintf(ex, sizeof(ex), "cnt=%lu", (unsigned long)cnt);
            emit_bool_fn("cred.enum.match", ok, g, ex);
            if (arr) { pFree(arr); arr = NULL; }

            cnt = 99;
            SetLastError(GLE_SENTINEL);
            ok = pEnum(L"TitaniaSweep20_NoSuch_*", 0, &cnt, &arr);
            g = GetLastError();
            emit_bool_fn("cred.enum.miss", ok, g, "-");
            if (arr) { pFree(arr); arr = NULL; }

            SetLastError(GLE_SENTINEL);
            ok = pEnum(L"TitaniaSweep20_*", 0xFFFFu, &cnt, &arr);
            g = GetLastError();
            emit_bool_fn("cred.enum.bad_flags", ok, g, "-");
            if (arr) { pFree(arr); arr = NULL; }

            TRY_BOOL("cred.enum.null_out", pEnum(L"TitaniaSweep20_*", 0, &cnt, NULL));
        }

    /* CredDeleteW (always cleans up!) */
    SetLastError(GLE_SENTINEL); ok = pDel(k_target, 1, 0); g = GetLastError();
    emit_bool_fn("cred.del.ok", ok, g, "-");
    SetLastError(GLE_SENTINEL); ok = pDel(k_target, 1, 0); g = GetLastError();
    emit_bool_fn("cred.del.again", ok, g, "-");
    SetLastError(GLE_SENTINEL); ok = pDel(k_target, 99, 0); g = GetLastError();
    emit_bool_fn("cred.del.bad_type", ok, g, "-");
    SetLastError(GLE_SENTINEL); ok = pDel(k_target, 1, 0xFFFFu); g = GetLastError();
    emit_bool_fn("cred.del.bad_flags", ok, g, "-");
    SetLastError(GLE_SENTINEL); ok = pDel(L"", 1, 0); g = GetLastError();
    emit_bool_fn("cred.del.empty", ok, g, "-");
    TRY_BOOL("cred.del.null_target", pDel(NULL, 1, 0));

    if (pIsM) {
        emit_bool_fn("cred.ismarsh.normal", pIsM(L"plain_user"), GLE_SENTINEL, "-");
        emit_bool_fn("cred.ismarsh.empty", pIsM(L""), GLE_SENTINEL, "-");
        emit_bool_fn("cred.ismarsh.fake_prefix", pIsM(L"@@B12345"), GLE_SENTINEL, "-");
        TRY_BOOL("cred.ismarsh.null", pIsM(NULL));
    }
    probe_try_begin();
    pFree(NULL);
    probe_try_end();
    if (_exc) emit_exc("cred.free.null", _exc_code);
    else emit("cred.free.null", "void", "-", "-");
    probe_try_done();
}

/* =========================================================================
 * Section 5: LZ32 & Cabinet FCI/FDI (lz32.dll, cabinet.dll)
 * ========================================================================= */
/* FCI/FDI callbacks MUST be __cdecl (DIAMONDAPI)! */
typedef struct {
    char tmpdir[MAX_PATH];
    int  tmp_seq;
    int  fdi_files;
    char fdi_names[2][64];
    char fdi_data[2][64];
    int  fdi_lens[2];
    int  cur_slot;
} SW_CAB_CTX;

static void *__cdecl cab_alloc(ULONG cb) { return malloc(cb); }
static void  __cdecl cab_free(void *p)   { free(p); }

static INT_PTR cab_open_common(const char *path, int oflag, int *err)
{
    DWORD acc = GENERIC_READ;
    DWORD disp = OPEN_EXISTING;
    if ((oflag & 3) == 1) acc = GENERIC_WRITE;
    else if ((oflag & 3) == 2) acc = GENERIC_READ | GENERIC_WRITE;
    if ((oflag & 0x0100) && (oflag & 0x0200)) disp = CREATE_ALWAYS;
    else if (oflag & 0x0100) disp = OPEN_ALWAYS;
    else if (oflag & 0x0200) disp = TRUNCATE_EXISTING;
    HANDLE h = CreateFileA(path, acc, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, disp, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        if (err) *err = (int)GetLastError();
        return -1;
    }
    return (INT_PTR)h;
}

static INT_PTR __cdecl fci_open(char *p, int of, int pm, int *err, void *pv)
{
    (void)pm; (void)pv;
    return cab_open_common(p, of, err);
}

static UINT __cdecl fci_read(INT_PTR hf, void *mem, UINT cb, int *err, void *pv)
{
    (void)pv;
    DWORD rd = 0;
    if (!ReadFile((HANDLE)hf, mem, cb, &rd, NULL)) { if (err) *err = (int)GetLastError(); return (UINT)-1; }
    return (UINT)rd;
}

static UINT __cdecl fci_write(INT_PTR hf, void *mem, UINT cb, int *err, void *pv)
{
    (void)pv;
    DWORD wr = 0;
    if (!WriteFile((HANDLE)hf, mem, cb, &wr, NULL)) { if (err) *err = (int)GetLastError(); return (UINT)-1; }
    return (UINT)wr;
}

static int __cdecl fci_close(INT_PTR hf, int *err, void *pv)
{
    (void)pv;
    if (!CloseHandle((HANDLE)hf)) { if (err) *err = (int)GetLastError(); return -1; }
    return 0;
}

static LONG __cdecl fci_seek(INT_PTR hf, LONG dist, int st, int *err, void *pv)
{
    (void)pv;
    DWORD mv = (st == 1) ? FILE_CURRENT : (st == 2 ? FILE_END : FILE_BEGIN);
    DWORD r = SetFilePointer((HANDLE)hf, dist, NULL, mv);
    if (r == INVALID_SET_FILE_POINTER && GetLastError() != NO_ERROR) { if (err) *err = (int)GetLastError(); return -1; }
    return (LONG)r;
}

static int __cdecl fci_delete(char *p, int *err, void *pv)
{
    (void)pv;
    if (!DeleteFileA(p)) { if (err) *err = (int)GetLastError(); return -1; }
    return 0;
}

static BOOL __cdecl fci_get_temp(char *out, int cb, void *pv)
{
    SW_CAB_CTX *ctx = (SW_CAB_CTX *)pv;
    int n = snprintf(out, (size_t)cb, "%s\\fci_t%d.tmp", ctx->tmpdir, ++ctx->tmp_seq);
    return (n > 0 && n < cb) ? TRUE : FALSE;
}

static int __cdecl fci_file_placed(SW_CCAB *pccab, char *pszFile, LONG cbFile, BOOL fCont, void *pv)
{
    (void)pccab; (void)pszFile; (void)cbFile; (void)fCont; (void)pv;
    return 0;
}

static BOOL __cdecl fci_next_cab(SW_CCAB *pccab, ULONG cbPrev, void *pv)
{
    (void)pccab; (void)cbPrev; (void)pv;
    return FALSE;
}

static LONG __cdecl fci_status(UINT ts, ULONG cb1, ULONG cb2, void *pv)
{
    (void)ts; (void)cb1; (void)cb2; (void)pv;
    return 0;
}

static INT_PTR __cdecl fci_get_open_info(char *name, USHORT *date, USHORT *time, USHORT *attr, int *err, void *pv)
{
    (void)pv;
    *date = 0x5A21u; *time = 0; *attr = 0x20u;
    return cab_open_common(name, 0, err);
}

/* FDI callbacks */
static INT_PTR __cdecl fdi_open(char *p, int of, int pm) { (void)pm; return cab_open_common(p, of, NULL); }
static UINT __cdecl fdi_read(INT_PTR hf, void *pv, UINT cb)
{
    DWORD rd = 0;
    return ReadFile((HANDLE)hf, pv, cb, &rd, NULL) ? (UINT)rd : (UINT)-1;
}
static UINT __cdecl fdi_write(INT_PTR hf, void *pv, UINT cb)
{
    if ((uintptr_t)hf >= 0x10000001u && (uintptr_t)hf <= 0x10000002u) {
        /* Virtual in-memory sink used during FDICopy verification */
        return cb;
    }
    DWORD wr = 0;
    return WriteFile((HANDLE)hf, pv, cb, &wr, NULL) ? (UINT)wr : (UINT)-1;
}
static int __cdecl fdi_close(INT_PTR hf)
{
    if ((uintptr_t)hf >= 0x10000001u && (uintptr_t)hf <= 0x10000002u) return 0;
    return CloseHandle((HANDLE)hf) ? 0 : -1;
}
static LONG __cdecl fdi_seek(INT_PTR hf, LONG dist, int st)
{
    DWORD mv = (st == 1) ? FILE_CURRENT : (st == 2 ? FILE_END : FILE_BEGIN);
    DWORD r = SetFilePointer((HANDLE)hf, dist, NULL, mv);
    return (r == INVALID_SET_FILE_POINTER && GetLastError() != NO_ERROR) ? -1 : (LONG)r;
}

static SW_CAB_CTX *g_fdi_ctx = NULL;
static UINT __cdecl fdi_write_cap(INT_PTR hf, void *pv, UINT cb)
{
    if (g_fdi_ctx && hf >= 0x10000001 && hf <= 0x10000002) {
        int slot = (int)(hf - 0x10000001);
        int space = (int)sizeof(g_fdi_ctx->fdi_data[slot]) - 1 - g_fdi_ctx->fdi_lens[slot];
        int n = ((int)cb < space) ? (int)cb : space;
        if (n > 0) {
            memcpy(g_fdi_ctx->fdi_data[slot] + g_fdi_ctx->fdi_lens[slot], pv, (size_t)n);
            g_fdi_ctx->fdi_lens[slot] += n;
            g_fdi_ctx->fdi_data[slot][g_fdi_ctx->fdi_lens[slot]] = '\0';
        }
        return cb;
    }
    return fdi_write(hf, pv, cb);
}

static INT_PTR __cdecl fdi_notify(int fdint, SW_FDINOTIFICATION *p)
{
    SW_CAB_CTX *ctx = (SW_CAB_CTX *)p->pv;
    if (fdint == 2 /* fdintCOPY_FILE */) {
        if (ctx && ctx->fdi_files < 2) {
            int slot = ctx->fdi_files++;
            snprintf(ctx->fdi_names[slot], sizeof(ctx->fdi_names[slot]), "%s", p->psz1 ? p->psz1 : "");
            ctx->fdi_lens[slot] = 0;
            return (INT_PTR)(0x10000001 + slot);
        }
        return 0;
    }
    if (fdint == 3 /* fdintCLOSE_FILE_INFO */) {
        return 1; /* TRUE */
    }
    return 0;
}

static void probe_sec5_lz32_cabinet(void)
{
    typedef INT  (WINAPI *fn_LZOpenW)(LPWSTR, OFSTRUCT *, WORD);
    typedef INT  (WINAPI *fn_LZOpenA)(LPSTR, OFSTRUCT *, WORD);
    typedef LONG (WINAPI *fn_LZSeek)(INT, LONG, INT);
    typedef INT  (WINAPI *fn_LZRead)(INT, LPSTR, INT);
    typedef LONG (WINAPI *fn_LZCopy)(INT, INT);
    typedef void (WINAPI *fn_LZClose)(INT);
    typedef INT  (WINAPI *fn_GetExpW)(LPWSTR, LPWSTR);
    typedef INT  (WINAPI *fn_GetExpA)(LPSTR, LPSTR);

    fn_LZOpenW pLZOpenW = (fn_LZOpenW)gpa(L"lz32.dll", "LZOpenFileW");
    fn_LZOpenA pLZOpenA = (fn_LZOpenA)gpa(L"lz32.dll", "LZOpenFileA");
    fn_LZSeek  pLZSeek  = (fn_LZSeek)gpa(L"lz32.dll", "LZSeek");
    fn_LZRead  pLZRead  = (fn_LZRead)gpa(L"lz32.dll", "LZRead");
    fn_LZCopy  pLZCopy  = (fn_LZCopy)gpa(L"lz32.dll", "LZCopy");
    fn_LZClose pLZClose = (fn_LZClose)gpa(L"lz32.dll", "LZClose");
    fn_GetExpW pExpW    = (fn_GetExpW)gpa(L"lz32.dll", "GetExpandedNameW");
    fn_GetExpA pExpA    = (fn_GetExpA)gpa(L"lz32.dll", "GetExpandedNameA");

    char ex[192];

    /* 5A. LZ32 */
    if (pLZOpenW && pLZOpenA && pLZSeek && pLZRead && pLZCopy && pLZClose) {
        WCHAR w_raw[MAX_PATH], w_szdd[MAX_PATH], w_dst[MAX_PATH], w_miss[MAX_PATH];
        char  a_raw[MAX_PATH], a_szdd[MAX_PATH], a_miss[MAX_PATH];
        swprintf(w_raw,  MAX_PATH, L"%s\\plain.txt", g_tmpdir_w);
        swprintf(w_szdd, MAX_PATH, L"%s\\comp.tx_", g_tmpdir_w);
        swprintf(w_dst,  MAX_PATH, L"%s\\out.txt", g_tmpdir_w);
        swprintf(w_miss, MAX_PATH, L"%s\\no_such_lz.txt", g_tmpdir_w);
        snprintf(a_raw,  MAX_PATH, "%s\\plain.txt", g_tmpdir_a);
        snprintf(a_szdd, MAX_PATH, "%s\\comp.tx_", g_tmpdir_a);
        snprintf(a_miss, MAX_PATH, "%s\\no_such_lz.txt", g_tmpdir_a);

        static const char raw_payload[] = "Hello LZ32 World!";
        /* Valid 20-byte SZDD file: last char='t', unpacked size=5, literal mask 0xFF, "hello" */
        static const BYTE szdd_bytes[20] = {
            'S','Z','D','D', 0x88,0xF0,0x27,0x33, 0x41, 't',
            0x05,0x00,0x00,0x00,
            0xFF, 'h','e','l','l','o'
        };
        write_file_bytes_w(w_raw, raw_payload, (DWORD)strlen(raw_payload));
        write_file_bytes_w(w_szdd, szdd_bytes, (DWORD)sizeof(szdd_bytes));

        OFSTRUCT ofs;
        memset(&ofs, 0, sizeof(ofs));
        INT h1 = pLZOpenW(w_raw, &ofs, 0 /* OF_READ */);
        emit_int_fn("lz.openw.raw", h1 >= 0 ? 1 : h1, GLE_SENTINEL, "-");
        if (h1 >= 0) {
            char rb[32] = {0};
            INT n = pLZRead(h1, rb, 5);
            snprintf(ex, sizeof(ex), "txt=%s", rb);
            emit_int_fn("lz.read.raw5", n, GLE_SENTINEL, ex);
            emit_int_fn("lz.seek.set6", pLZSeek(h1, 6, 0), GLE_SENTINEL, "-");
            memset(rb, 0, sizeof(rb));
            n = pLZRead(h1, rb, 4);
            snprintf(ex, sizeof(ex), "txt=%s", rb);
            emit_int_fn("lz.read.after_seek", n, GLE_SENTINEL, ex);
            emit_int_fn("lz.seek.cur2", pLZSeek(h1, 2, 1), GLE_SENTINEL, "-");
            emit_int_fn("lz.seek.end0", pLZSeek(h1, 0, 2), GLE_SENTINEL, "-");
            emit_int_fn("lz.read.at_eof", pLZRead(h1, rb, 4), GLE_SENTINEL, "-");
            emit_int_fn("lz.seek.end_m4", pLZSeek(h1, -4, 2), GLE_SENTINEL, "-");
            memset(rb, 0, sizeof(rb));
            n = pLZRead(h1, rb, 4);
            snprintf(ex, sizeof(ex), "txt=%s", rb);
            emit_int_fn("lz.read.end_m4", n, GLE_SENTINEL, ex);
            emit_int_fn("lz.seek.past_eof", pLZSeek(h1, 100, 0), GLE_SENTINEL, "-");
            emit_int_fn("lz.seek.neg_oob", pLZSeek(h1, -5, 0), GLE_SENTINEL, "-");
            emit_int_fn("lz.read.len0", pLZRead(h1, rb, 0), GLE_SENTINEL, "-");
            emit_int_fn("lz.read.neg", pLZRead(h1, rb, -1), GLE_SENTINEL, "-");
            pLZSeek(h1, 0, 0);
            OFSTRUCT ofs_cp;
            memset(&ofs_cp, 0, sizeof(ofs_cp));
            WCHAR w_dst2[MAX_PATH];
            swprintf(w_dst2, MAX_PATH, L"%s\\out_raw.txt", g_tmpdir_w);
            INT hd2 = pLZOpenW(w_dst2, &ofs_cp, 0x1000 | 0x0001);
            if (hd2 >= 0) {
                emit_int_fn("lz.copy.raw", pLZCopy(h1, hd2), GLE_SENTINEL, "-");
                pLZClose(hd2);
            }
            pLZClose(h1);
        }
        memset(&ofs, 0, sizeof(ofs));
        emit_int_fn("lz.openw.exist_hit", pLZOpenW(w_raw, &ofs, 0x4000 /* OF_EXIST */) >= 0 ? 1 : -1, GLE_SENTINEL, "-");
        memset(&ofs, 0, sizeof(ofs));
        emit_int_fn("lz.openw.exist_miss", pLZOpenW(w_miss, &ofs, 0x4000), GLE_SENTINEL, "-");

        memset(&ofs, 0, sizeof(ofs));
        INT h2 = pLZOpenW(w_szdd, &ofs, 0);
        emit_int_fn("lz.openw.szdd", h2 >= 0 ? 1 : h2, GLE_SENTINEL, "-");
        if (h2 >= 0) {
            char rb[16] = {0};
            INT n = pLZRead(h2, rb, 10);
            snprintf(ex, sizeof(ex), "txt=%s", rb);
            emit_int_fn("lz.read.szdd", n, GLE_SENTINEL, ex);
            emit_int_fn("lz.seek.szdd_set0", pLZSeek(h2, 0, 0), GLE_SENTINEL, "-");

            OFSTRUCT ofs_d;
            memset(&ofs_d, 0, sizeof(ofs_d));
            INT hd = pLZOpenW(w_dst, &ofs_d, 0x1000 /* OF_CREATE */ | 0x0001 /* OF_WRITE */);
            if (hd >= 0) {
                LONG cp = pLZCopy(h2, hd);
                emit_int_fn("lz.copy.szdd", cp, GLE_SENTINEL, "-");
                pLZClose(hd);
            }
            pLZClose(h2);
        }

        memset(&ofs, 0, sizeof(ofs));
        emit_int_fn("lz.openw.miss", pLZOpenW(w_miss, &ofs, 0), GLE_SENTINEL, "-");
        memset(&ofs, 0, sizeof(ofs));
        INT ha = pLZOpenA(a_raw, &ofs, 0);
        emit_int_fn("lz.opena.raw", ha >= 0 ? 1 : ha, GLE_SENTINEL, "-");
        if (ha >= 0) pLZClose(ha);
        memset(&ofs, 0, sizeof(ofs));
        emit_int_fn("lz.opena.miss", pLZOpenA(a_miss, &ofs, 0), GLE_SENTINEL, "-");

        emit_int_fn("lz.seek.badh", pLZSeek(-1, 0, 0), GLE_SENTINEL, "-");
        char rb2[8];
        emit_int_fn("lz.read.badh", pLZRead(-1, rb2, 4), GLE_SENTINEL, "-");
        emit_int_fn("lz.copy.badh", pLZCopy(-1, -1), GLE_SENTINEL, "-");

        if (pExpW && pExpA) {
            WCHAR expw[MAX_PATH] = {0};
            char  expa[MAX_PATH] = {0};
            INT r = pExpW(w_szdd, expw);
            size_t el = wcslen(expw);
            int ends_txt = (el >= 8 && wcscmp(expw + el - 8, L"comp.txt") == 0);
            snprintf(ex, sizeof(ex), "ends_txt=%d", ends_txt);
            emit_int_fn("lz.expw.szdd", r, GLE_SENTINEL, ex);

            r = pExpW(w_raw, expw);
            el = wcslen(expw);
            int ends_raw = (el >= 9 && wcscmp(expw + el - 9, L"plain.txt") == 0);
            snprintf(ex, sizeof(ex), "ends_raw=%d", ends_raw);
            emit_int_fn("lz.expw.raw", r, GLE_SENTINEL, ex);

            emit_int_fn("lz.expw.miss", pExpW(w_miss, expw), GLE_SENTINEL, "-");

            r = pExpA(a_szdd, expa);
            size_t al = strlen(expa);
            int ends_txta = (al >= 8 && strcmp(expa + al - 8, "comp.txt") == 0);
            snprintf(ex, sizeof(ex), "ends_txt=%d", ends_txta);
            emit_int_fn("lz.expa.szdd", r, GLE_SENTINEL, ex);
            emit_int_fn("lz.expa.miss", pExpA(a_miss, expa), GLE_SENTINEL, "-");
        }
    }

    /* 5B. Cabinet FCI / FDI (ALL __cdecl / DIAMONDAPI!) */
    {
        typedef void *(__cdecl *fn_FCICreate)(SW_ERF *, void *, void *, void *, void *, void *, void *, void *, void *, void *, void *, SW_CCAB *, void *);
        typedef BOOL  (__cdecl *fn_FCIAdd)(void *, char *, char *, BOOL, void *, void *, void *, USHORT);
        typedef BOOL  (__cdecl *fn_FCIFlush)(void *, BOOL, void *, void *);
        typedef BOOL  (__cdecl *fn_FCIDestroy)(void *);
        typedef void *(__cdecl *fn_FDICreate)(void *, void *, void *, void *, void *, void *, void *, int, SW_ERF *);
        typedef BOOL  (__cdecl *fn_FDIIsCab)(void *, INT_PTR, SW_FDICABINETINFO *);
        typedef BOOL  (__cdecl *fn_FDICopy)(void *, char *, char *, int, void *, void *, void *);
        typedef BOOL  (__cdecl *fn_FDIDestroy)(void *);

        fn_FCICreate  pFCICre  = (fn_FCICreate)gpa(L"cabinet.dll", "FCICreate");
        fn_FCIAdd     pFCIAdd  = (fn_FCIAdd)gpa(L"cabinet.dll", "FCIAddFile");
        fn_FCIFlush   pFCIFl   = (fn_FCIFlush)gpa(L"cabinet.dll", "FCIFlushCabinet");
        fn_FCIDestroy pFCIDel  = (fn_FCIDestroy)gpa(L"cabinet.dll", "FCIDestroy");
        fn_FDICreate  pFDICre  = (fn_FDICreate)gpa(L"cabinet.dll", "FDICreate");
        fn_FDIIsCab   pFDIIs   = (fn_FDIIsCab)gpa(L"cabinet.dll", "FDIIsCabinet");
        fn_FDICopy    pFDICp   = (fn_FDICopy)gpa(L"cabinet.dll", "FDICopy");
        fn_FDIDestroy pFDIDel  = (fn_FDIDestroy)gpa(L"cabinet.dll", "FDIDestroy");

        if (pFCICre && pFCIAdd && pFCIFl && pFCIDel && pFDICre && pFDIIs && pFDICp && pFDIDel) {
            SW_CAB_CTX ctx;
            memset(&ctx, 0, sizeof(ctx));
            snprintf(ctx.tmpdir, sizeof(ctx.tmpdir), "%s", g_tmpdir_a);

            WCHAR wf1[MAX_PATH], wf2[MAX_PATH];
            char  af1[MAX_PATH], af2[MAX_PATH], cab_dir[240], cab_full[MAX_PATH];
            swprintf(wf1, MAX_PATH, L"%s\\a.txt", g_tmpdir_w);
            swprintf(wf2, MAX_PATH, L"%s\\b.txt", g_tmpdir_w);
            snprintf(af1, sizeof(af1), "%s\\a.txt", g_tmpdir_a);
            snprintf(af2, sizeof(af2), "%s\\b.txt", g_tmpdir_a);
            snprintf(cab_dir, sizeof(cab_dir), "%s\\", g_tmpdir_a);
            snprintf(cab_full, sizeof(cab_full), "%s\\sw20.cab", g_tmpdir_a);

            write_file_bytes_w(wf1, "AlphaCabPayload", 15);
            write_file_bytes_w(wf2, "BetaCab0123456789", 17);

            SW_ERF erf;
            memset(&erf, 0, sizeof(erf));
            SW_CCAB ccab;
            memset(&ccab, 0, sizeof(ccab));
            ccab.cb = 0x7FFFFFFFu;
            ccab.cbFolderThresh = 0x7FFFFFFFu;
            ccab.iCab = 1;
            ccab.iDisk = 1;
            ccab.setID = 0x2020u;
            snprintf(ccab.szCab, sizeof(ccab.szCab), "sw20.cab");
            snprintf(ccab.szCabPath, sizeof(ccab.szCabPath), "%s", cab_dir);

            void *hfci = pFCICre(&erf, (void *)(uintptr_t)fci_file_placed, (void *)(uintptr_t)cab_alloc,
                                 (void *)(uintptr_t)cab_free, (void *)(uintptr_t)fci_open,
                                 (void *)(uintptr_t)fci_read, (void *)(uintptr_t)fci_write,
                                 (void *)(uintptr_t)fci_close, (void *)(uintptr_t)fci_seek,
                                 (void *)(uintptr_t)fci_delete, (void *)(uintptr_t)fci_get_temp, &ccab, &ctx);
            emit_ptr_fn("cab.fci.create", hfci, GLE_SENTINEL, "-");
            if (hfci) {
                BOOL ok1 = pFCIAdd(hfci, af1, "a.txt", FALSE, (void *)(uintptr_t)fci_next_cab,
                                   (void *)(uintptr_t)fci_status, (void *)(uintptr_t)fci_get_open_info, 0 /* NONE */);
                emit_bool_fn("cab.fci.add_none", ok1, GLE_SENTINEL, "-");
                BOOL ok2 = pFCIAdd(hfci, af2, "b.txt", FALSE, (void *)(uintptr_t)fci_next_cab,
                                   (void *)(uintptr_t)fci_status, (void *)(uintptr_t)fci_get_open_info, 1 /* MSZIP */);
                emit_bool_fn("cab.fci.add_mszip", ok2, GLE_SENTINEL, "-");
                BOOL okf = pFCIFl(hfci, FALSE, (void *)(uintptr_t)fci_next_cab, (void *)(uintptr_t)fci_status);
                emit_bool_fn("cab.fci.flush", okf, GLE_SENTINEL, "-");
                emit_bool_fn("cab.fci.destroy", pFCIDel(hfci), GLE_SENTINEL, "-");
            }
            /* Run missing-source FCIAddFile on a separate hfci2 so it cannot poison sw20.cab */
            {
                SW_ERF erf2;
                memset(&erf2, 0, sizeof(erf2));
                SW_CCAB ccab2 = ccab;
                snprintf(ccab2.szCab, sizeof(ccab2.szCab), "sw20_miss.cab");
                void *hfci2 = pFCICre(&erf2, (void *)(uintptr_t)fci_file_placed, (void *)(uintptr_t)cab_alloc,
                                      (void *)(uintptr_t)cab_free, (void *)(uintptr_t)fci_open,
                                      (void *)(uintptr_t)fci_read, (void *)(uintptr_t)fci_write,
                                      (void *)(uintptr_t)fci_close, (void *)(uintptr_t)fci_seek,
                                      (void *)(uintptr_t)fci_delete, (void *)(uintptr_t)fci_get_temp, &ccab2, &ctx);
                if (hfci2) {
                    char amiss_cab[MAX_PATH];
                    snprintf(amiss_cab, sizeof(amiss_cab), "%s\\no_such_src.txt", g_tmpdir_a);
                    BOOL ok_miss = pFCIAdd(hfci2, amiss_cab, "miss.txt", FALSE, (void *)(uintptr_t)fci_next_cab,
                                           (void *)(uintptr_t)fci_status, (void *)(uintptr_t)fci_get_open_info, 0);
                    emit_bool_fn("cab.fci.add_miss_src", ok_miss, GLE_SENTINEL, "-");
                    pFCIDel(hfci2);
                }
            }
            TRY_BOOL("cab.fci.destroy_null", pFCIDel(NULL));
            TRY_PTR("cab.fci.create_null_ccab", pFCICre(&erf, (void *)(uintptr_t)fci_file_placed, (void *)(uintptr_t)cab_alloc,
                    (void *)(uintptr_t)cab_free, (void *)(uintptr_t)fci_open, (void *)(uintptr_t)fci_read,
                    (void *)(uintptr_t)fci_write, (void *)(uintptr_t)fci_close, (void *)(uintptr_t)fci_seek,
                    (void *)(uintptr_t)fci_delete, (void *)(uintptr_t)fci_get_temp, NULL, &ctx));
            TRY_PTR("cab.fci.create_null_alloc", pFCICre(&erf, (void *)(uintptr_t)fci_file_placed, NULL,
                    (void *)(uintptr_t)cab_free, (void *)(uintptr_t)fci_open, (void *)(uintptr_t)fci_read,
                    (void *)(uintptr_t)fci_write, (void *)(uintptr_t)fci_close, (void *)(uintptr_t)fci_seek,
                    (void *)(uintptr_t)fci_delete, (void *)(uintptr_t)fci_get_temp, &ccab, &ctx));

            /* FDI verification */
            memset(&erf, 0, sizeof(erf));
            g_fdi_ctx = &ctx;
            void *hfdi = pFDICre((void *)(uintptr_t)cab_alloc, (void *)(uintptr_t)cab_free,
                                 (void *)(uintptr_t)fdi_open, (void *)(uintptr_t)fdi_read,
                                 (void *)(uintptr_t)fdi_write_cap, (void *)(uintptr_t)fdi_close,
                                 (void *)(uintptr_t)fdi_seek, -1 /* cpuUNKNOWN */, &erf);
            emit_ptr_fn("cab.fdi.create", hfdi, GLE_SENTINEL, "-");
            if (hfdi) {
                INT_PTR hcab = fdi_open(cab_full, 0, 0);
                if (hcab != -1) {
                    SW_FDICABINETINFO ci;
                    memset(&ci, 0, sizeof(ci));
                    BOOL isc = pFDIIs(hfdi, hcab, &ci);
                    snprintf(ex, sizeof(ex), "f=%u,fld=%u,set=0x%x,sz_gt0=%d",
                             ci.cFiles, ci.cFolders, ci.setID, ci.cbCabinet > 0 ? 1 : 0);
                    emit_bool_fn("cab.fdi.iscab.yes", isc, GLE_SENTINEL, ex);
                    fdi_close(hcab);
                }
                INT_PTR hnon = fdi_open(af1, 0, 0);
                if (hnon != -1) {
                    SW_FDICABINETINFO ci;
                    memset(&ci, 0, sizeof(ci));
                    emit_bool_fn("cab.fdi.iscab.no", pFDIIs(hfdi, hnon, &ci), GLE_SENTINEL, "-");
                    fdi_close(hnon);
                }
                BOOL okc = pFDICp(hfdi, "sw20.cab", cab_dir, 0, (void *)(uintptr_t)fdi_notify, NULL, &ctx);
                int match = (ctx.fdi_files == 2 &&
                             strcmp(ctx.fdi_names[0], "a.txt") == 0 && strcmp(ctx.fdi_data[0], "AlphaCabPayload") == 0 &&
                             strcmp(ctx.fdi_names[1], "b.txt") == 0 && strcmp(ctx.fdi_data[1], "BetaCab0123456789") == 0);
                snprintf(ex, sizeof(ex), "cnt=%d,match=%d", ctx.fdi_files, match);
                emit_bool_fn("cab.fdi.copy.ok", okc, GLE_SENTINEL, ex);

                BOOL okm = pFDICp(hfdi, "no_such_20.cab", cab_dir, 0, (void *)(uintptr_t)fdi_notify, NULL, &ctx);
                snprintf(ex, sizeof(ex), "op=%d", erf.erfOper);
                emit_bool_fn("cab.fdi.copy.miss", okm, GLE_SENTINEL, ex);

                SW_FDICABINETINFO ci_bad;
                memset(&ci_bad, 0, sizeof(ci_bad));
                emit_bool_fn("cab.fdi.iscab.badh", pFDIIs(hfdi, -1, &ci_bad), GLE_SENTINEL, "-");
                TRY_BOOL("cab.fdi.iscab.null_hfdi", pFDIIs(NULL, -1, &ci_bad));
                TRY_BOOL("cab.fdi.copy.null_hfdi", pFDICp(NULL, "sw20.cab", cab_dir, 0, (void *)(uintptr_t)fdi_notify, NULL, &ctx));

                emit_bool_fn("cab.fdi.destroy", pFDIDel(hfdi), GLE_SENTINEL, "-");
            }
            g_fdi_ctx = NULL;
            TRY_BOOL("cab.fdi.destroy_null", pFDIDel(NULL));
            TRY_PTR("cab.fdi.create_null_alloc", pFDICre(NULL, (void *)(uintptr_t)cab_free,
                    (void *)(uintptr_t)fdi_open, (void *)(uintptr_t)fdi_read,
                    (void *)(uintptr_t)fdi_write_cap, (void *)(uintptr_t)fdi_close,
                    (void *)(uintptr_t)fdi_seek, -1, &erf));
        }
    }
}

/* =========================================================================
 * Section 6: DbgHelp / ImageHlp & PSAPI
 * ========================================================================= */
static void probe_sec6_dbghelp_psapi(void)
{
    typedef PIMAGE_NT_HEADERS (WINAPI *fn_ImgNtHdr)(void *);
    typedef void *            (WINAPI *fn_ImgRvaToVa)(PIMAGE_NT_HEADERS, void *, ULONG, PIMAGE_SECTION_HEADER *);
    typedef void *            (WINAPI *fn_ImgDirData)(void *, BOOLEAN, USHORT, PULONG);
    typedef void *            (WINAPI *fn_ImgDirDataEx)(void *, BOOLEAN, USHORT, PULONG, PIMAGE_SECTION_HEADER *);
    typedef PIMAGE_NT_HEADERS (WINAPI *fn_CheckSum)(void *, DWORD, DWORD *, DWORD *);
    typedef BOOL              (WINAPI *fn_MakeDir)(LPCSTR);
    typedef DWORD             (WINAPI *fn_SymGetOpt)(void);
    typedef DWORD             (WINAPI *fn_SymSetOpt)(DWORD);
    typedef BOOL              (WINAPI *fn_SymInit)(HANDLE, LPCSTR, BOOL);
    typedef BOOL              (WINAPI *fn_SymClean)(HANDLE);
    typedef DWORD             (WINAPI *fn_UnDec)(LPCSTR, LPSTR, DWORD, DWORD);

    typedef BOOL  (WINAPI *fn_EnumMods)(HANDLE, HMODULE *, DWORD, LPDWORD);
    typedef BOOL  (WINAPI *fn_EnumModsEx)(HANDLE, HMODULE *, DWORD, LPDWORD, DWORD);
    typedef BOOL  (WINAPI *fn_GetModInfo)(HANDLE, HMODULE, SW_MODULEINFO *, DWORD);
    typedef DWORD (WINAPI *fn_GetModBaseW)(HANDLE, HMODULE, LPWSTR, DWORD);
    typedef DWORD (WINAPI *fn_GetModBaseA)(HANDLE, HMODULE, LPSTR, DWORD);
    typedef BOOL  (WINAPI *fn_GetProcMem)(HANDLE, SW_PROCESS_MEMORY_COUNTERS *, DWORD);
    typedef DWORD (WINAPI *fn_GetMapFileW)(HANDLE, LPVOID, LPWSTR, DWORD);

    fn_ImgNtHdr     pNtHdr   = (fn_ImgNtHdr)gpa(L"dbghelp.dll", "ImageNtHeader");
    fn_ImgRvaToVa   pRvaVa   = (fn_ImgRvaToVa)gpa(L"dbghelp.dll", "ImageRvaToVa");
    fn_ImgDirData   pDirData = (fn_ImgDirData)gpa(L"dbghelp.dll", "ImageDirectoryEntryToData");
    fn_ImgDirDataEx pDirEx   = (fn_ImgDirDataEx)gpa(L"dbghelp.dll", "ImageDirectoryEntryToDataEx");
    fn_CheckSum     pChkSum  = (fn_CheckSum)gpa(L"imagehlp.dll", "CheckSumMappedFile");
    fn_MakeDir      pMakeDir = (fn_MakeDir)gpa(L"dbghelp.dll", "MakeSureDirectoryPathExists");
    fn_SymGetOpt    pSymGOpt = (fn_SymGetOpt)gpa(L"dbghelp.dll", "SymGetOptions");
    fn_SymSetOpt    pSymSOpt = (fn_SymSetOpt)gpa(L"dbghelp.dll", "SymSetOptions");
    fn_SymInit      pSymInit = (fn_SymInit)gpa(L"dbghelp.dll", "SymInitialize");
    fn_SymClean     pSymCln  = (fn_SymClean)gpa(L"dbghelp.dll", "SymCleanup");
    fn_UnDec        pUnDec   = (fn_UnDec)gpa(L"dbghelp.dll", "UnDecorateSymbolName");

    fn_EnumMods     pEnumM   = (fn_EnumMods)gpa(L"psapi.dll", "EnumProcessModules");
    fn_EnumModsEx   pEnumMEx = (fn_EnumModsEx)gpa(L"psapi.dll", "EnumProcessModulesEx");
    fn_GetModInfo   pModInfo = (fn_GetModInfo)gpa(L"psapi.dll", "GetModuleInformation");
    fn_GetModBaseW  pModBW   = (fn_GetModBaseW)gpa(L"psapi.dll", "GetModuleBaseNameW");
    fn_GetModBaseA  pModBA   = (fn_GetModBaseA)gpa(L"psapi.dll", "GetModuleBaseNameA");
    fn_GetProcMem   pProcMem = (fn_GetProcMem)gpa(L"psapi.dll", "GetProcessMemoryInfo");
    fn_GetMapFileW  pMapFW   = (fn_GetMapFileW)gpa(L"psapi.dll", "GetMappedFileNameW");

    char ex[192];
    HMODULE self = GetModuleHandleW(NULL);
    HANDLE hproc = GetCurrentProcess();
    HANDLE badh = (HANDLE)(uintptr_t)0xDEADBEE0u;

    /* 6A. DbgHelp / ImageHlp */
    PIMAGE_NT_HEADERS nth = NULL;
    if (pNtHdr) {
        SetLastError(GLE_SENTINEL);
        nth = pNtHdr(self);
        DWORD g = GetLastError();
        snprintf(ex, sizeof(ex), "sig=0x%lx", nth ? (unsigned long)nth->Signature : 0ul);
        emit_ptr_fn("dbg.nthdr.self", nth, g, ex);

        BYTE nonpe[128];
        memset(nonpe, 0x41, sizeof(nonpe));
        SetLastError(GLE_SENTINEL);
        void *r = pNtHdr(nonpe);
        g = GetLastError();
        emit_ptr_fn("dbg.nthdr.nonpe", r, g, "-");
        TRY_PTR("dbg.nthdr.null", pNtHdr(NULL));
    }

    if (pRvaVa && nth) {
        ULONG ep_rva = nth->OptionalHeader.AddressOfEntryPoint;
        void *va = pRvaVa(nth, self, ep_rva, NULL);
        emit_ptr_fn("dbg.rvatova.ep", va, GLE_SENTINEL, "-");
        emit_ptr_fn("dbg.rvatova.rva0", pRvaVa(nth, self, 0, NULL), GLE_SENTINEL, "-");
        emit_ptr_fn("dbg.rvatova.huge", pRvaVa(nth, self, 0x7FFF0000u, NULL), GLE_SENTINEL, "-");
    }

    if (pDirData) {
        ULONG sz = 0;
        void *d = pDirData(self, TRUE, 1 /* IMPORT */, &sz);
        snprintf(ex, sizeof(ex), "sz_gt0=%d", sz > 0 ? 1 : 0);
        emit_ptr_fn("dbg.dirdata.import", d, GLE_SENTINEL, ex);
        HMODULE hk32 = GetModuleHandleW(L"kernel32.dll");
        sz = 0;
        d = pDirData(hk32, TRUE, 0 /* EXPORT */, &sz);
        snprintf(ex, sizeof(ex), "sz_gt0=%d", sz > 0 ? 1 : 0);
        emit_ptr_fn("dbg.dirdata.k32_export", d, GLE_SENTINEL, ex);
        sz = 0;
        d = pDirData(self, TRUE, 12 /* IAT */, &sz);
        snprintf(ex, sizeof(ex), "sz_gt0=%d", sz > 0 ? 1 : 0);
        emit_ptr_fn("dbg.dirdata.iat", d, GLE_SENTINEL, ex);
        sz = 99;
        d = pDirData(self, TRUE, 99, &sz);
        emit_ptr_fn("dbg.dirdata.bad99", d, GLE_SENTINEL, "-");
        TRY_PTR("dbg.dirdata.null", pDirData(NULL, TRUE, 1, &sz));
    }
    if (pDirEx) {
        ULONG sz = 0;
        PIMAGE_SECTION_HEADER sec = NULL;
        void *d = pDirEx(self, TRUE, 1, &sz, &sec);
        snprintf(ex, sizeof(ex), "sz_gt0=%d,sec_nz=%d", sz > 0 ? 1 : 0, sec != NULL ? 1 : 0);
        emit_ptr_fn("dbg.dirdataex.import", d, GLE_SENTINEL, ex);
    }

        if (pChkSum) {
            /* Fixed deterministic synthetic PE32 buffer for exact checksum parity */
            BYTE syn[512];
            memset(syn, 0, sizeof(syn));
            syn[0] = 'M'; syn[1] = 'Z';
            syn[0x3C] = 0x40; /* e_lfanew = 64 */
            syn[0x40] = 'P'; syn[0x41] = 'E';
            syn[0x44] = 0x4C; syn[0x45] = 0x01; /* IMAGE_FILE_MACHINE_I386 */
            syn[0x54] = 0xE0; /* SizeOfOptionalHeader = 224 */
            syn[0x58] = 0x0B; syn[0x59] = 0x01; /* PE32 magic 0x010B */
            syn[0x98] = 0x34; syn[0x99] = 0x12; /* Header CheckSum = 0x1234 */
            DWORD hsum = 0, csum = 0;
            SetLastError(GLE_SENTINEL);
            PIMAGE_NT_HEADERS r = pChkSum(syn, sizeof(syn), &hsum, &csum);
            DWORD g = GetLastError();
            snprintf(ex, sizeof(ex), "hdr=0x%lx,chk=0x%lx", (unsigned long)hsum, (unsigned long)csum);
            emit_ptr_fn("dbg.chksum.syn_pe", r, g, ex);

            /* Fixed synthetic PE32+ (64-bit) buffer */
            BYTE syn64[512];
            memset(syn64, 0, sizeof(syn64));
            syn64[0] = 'M'; syn64[1] = 'Z';
            syn64[0x3C] = 0x40;
            syn64[0x40] = 'P'; syn64[0x41] = 'E';
            syn64[0x44] = 0x64; syn64[0x45] = 0x86; /* IMAGE_FILE_MACHINE_AMD64 */
            syn64[0x54] = 0xF0;
            syn64[0x58] = 0x0B; syn64[0x59] = 0x02; /* PE32+ magic 0x020B */
            syn64[0x98] = 0x78; syn64[0x99] = 0x56; /* Header CheckSum = 0x5678 */
            hsum = 0; csum = 0;
            SetLastError(GLE_SENTINEL);
            r = pChkSum(syn64, sizeof(syn64), &hsum, &csum);
            g = GetLastError();
            snprintf(ex, sizeof(ex), "hdr=0x%lx,chk=0x%lx", (unsigned long)hsum, (unsigned long)csum);
            emit_ptr_fn("dbg.chksum.syn_pe64", r, g, ex);

        BYTE nonpe[128];
        memset(nonpe, 0x55, sizeof(nonpe));
        hsum = 99; csum = 99;
        SetLastError(GLE_SENTINEL);
        r = pChkSum(nonpe, sizeof(nonpe), &hsum, &csum);
        g = GetLastError();
        snprintf(ex, sizeof(ex), "hdr=0x%lx,chk_nz=%d", (unsigned long)hsum, csum != 0 ? 1 : 0);
        emit_ptr_fn("dbg.chksum.nonpe", r, g, ex);

        hsum = 0; csum = 0;
        SetLastError(GLE_SENTINEL);
        r = pChkSum(syn, 0, &hsum, &csum);
        g = GetLastError();
        emit_ptr_fn("dbg.chksum.len0", r, g, "-");
    }

    if (pMakeDir) {
        char mdp[MAX_PATH];
        snprintf(mdp, sizeof(mdp), "%s\\mkd1\\mkd2\\", g_tmpdir_a);
        SetLastError(GLE_SENTINEL);
        BOOL ok = pMakeDir(mdp);
        DWORD g = GetLastError();
        DWORD attr = GetFileAttributesA(mdp);
        snprintf(ex, sizeof(ex), "isdir=%d", (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) ? 1 : 0);
        emit_bool_fn("dbg.makedir.nested", ok, g, ex);

        char mdf[MAX_PATH], mdf_parent[MAX_PATH];
        snprintf(mdf, sizeof(mdf), "%s\\mkd3\\file.txt", g_tmpdir_a);
        snprintf(mdf_parent, sizeof(mdf_parent), "%s\\mkd3", g_tmpdir_a);
        SetLastError(GLE_SENTINEL);
        ok = pMakeDir(mdf);
        g = GetLastError();
        DWORD ap = GetFileAttributesA(mdf_parent);
        DWORD af = GetFileAttributesA(mdf);
        snprintf(ex, sizeof(ex), "par=%d,file=%d",
                 (ap != INVALID_FILE_ATTRIBUTES && (ap & FILE_ATTRIBUTE_DIRECTORY)) ? 1 : 0,
                 (af != INVALID_FILE_ATTRIBUTES) ? 1 : 0);
        emit_bool_fn("dbg.makedir.file_leaf", ok, g, ex);

        SetLastError(GLE_SENTINEL);
        ok = pMakeDir(mdp);
        g = GetLastError();
        emit_bool_fn("dbg.makedir.exists", ok, g, "-");

        SetLastError(GLE_SENTINEL);
        ok = pMakeDir("");
        g = GetLastError();
        emit_bool_fn("dbg.makedir.empty", ok, g, "-");
        TRY_BOOL("dbg.makedir.null", pMakeDir(NULL));
    }

    if (pSymGOpt && pSymSOpt && pSymInit && pSymCln) {
        DWORD orig_opt = pSymGOpt();
        DWORD new_opt = pSymSOpt(orig_opt | 0x00000002u /* SYMOPT_UNDNAME */);
        snprintf(ex, sizeof(ex), "has_und=%d", (new_opt & 2u) ? 1 : 0);
        emit("dbg.sym.setopt", "ok", "-", ex);
        pSymSOpt(orig_opt);

        SetLastError(GLE_SENTINEL);
        BOOL ok = pSymInit(hproc, NULL, FALSE);
        DWORD g = GetLastError();
        emit_bool_fn("dbg.sym.init.ok", ok, g, "-");

        SetLastError(GLE_SENTINEL);
        BOOL ok2 = pSymInit(hproc, NULL, FALSE);
        g = GetLastError();
        emit_bool_fn("dbg.sym.init.twice", ok2, g, "-");

        SetLastError(GLE_SENTINEL);
        BOOL okc = pSymCln(hproc);
        g = GetLastError();
        emit_bool_fn("dbg.sym.cleanup.ok", okc, g, "-");

        SetLastError(GLE_SENTINEL);
        BOOL okc2 = pSymCln(badh);
        g = GetLastError();
        emit_bool_fn("dbg.sym.cleanup.badh", okc2, g, "-");
    }

    if (pUnDec) {
        char dbuf[128] = {0};
        SetLastError(GLE_SENTINEL);
        DWORD n = pUnDec("?Foo@Bar@@SAHH@Z", dbuf, sizeof(dbuf), 0);
        DWORD g = GetLastError();
        emit_int_fn("dbg.undec.cpp", n, g, dbuf);

        memset(dbuf, 0, sizeof(dbuf));
        SetLastError(GLE_SENTINEL);
        n = pUnDec("plain_sym", dbuf, sizeof(dbuf), 0);
        g = GetLastError();
        emit_int_fn("dbg.undec.plain", n, g, dbuf);

        SetLastError(GLE_SENTINEL);
        n = pUnDec("?Foo@Bar@@SAHH@Z", dbuf, 4, 0);
        g = GetLastError();
        emit_int_fn("dbg.undec.short4", n, g, "-");

        memset(dbuf, 0, sizeof(dbuf));
        SetLastError(GLE_SENTINEL);
        n = pUnDec("?Foo@Bar@@SAHH@Z", dbuf, sizeof(dbuf), 0x1000u /* UNDNAME_NAME_ONLY */);
        g = GetLastError();
        emit_int_fn("dbg.undec.name_only", n, g, dbuf);

        memset(dbuf, 0, sizeof(dbuf));
        SetLastError(GLE_SENTINEL);
        n = pUnDec("?Foo@Bar@@SAHH@Z", dbuf, sizeof(dbuf), 0x0080u /* UNDNAME_NO_ACCESS_SPECIFIERS */);
        g = GetLastError();
        emit_int_fn("dbg.undec.no_access", n, g, dbuf);
        TRY_U32("dbg.undec.null_name", pUnDec(NULL, dbuf, sizeof(dbuf), 0));
    }

    /* 6B. PSAPI */
    if (pEnumM) {
        HMODULE mods[64];
        DWORD need = 0;
        SetLastError(GLE_SENTINEL);
        BOOL ok = pEnumM(hproc, mods, sizeof(mods), &need);
        DWORD g = GetLastError();
        snprintf(ex, sizeof(ex), "need_ge1=%d,first_self=%d",
                 need >= sizeof(HMODULE) ? 1 : 0, (ok && need >= sizeof(HMODULE) && mods[0] == self) ? 1 : 0);
        emit_bool_fn("psapi.enum.ok", ok, g, ex);

        need = 0;
        SetLastError(GLE_SENTINEL);
        ok = pEnumM(hproc, mods, 0, &need);
        g = GetLastError();
        snprintf(ex, sizeof(ex), "need_gt0=%d", need > 0 ? 1 : 0);
        emit_bool_fn("psapi.enum.cb0", ok, g, ex);

        SetLastError(GLE_SENTINEL);
        ok = pEnumM(badh, mods, sizeof(mods), &need);
        g = GetLastError();
        emit_bool_fn("psapi.enum.badh", ok, g, "-");
        TRY_BOOL("psapi.enum.null_need", pEnumM(hproc, mods, sizeof(mods), NULL));
    }
        if (pEnumMEx) {
            HMODULE mods[64];
            DWORD need = 0;
            SetLastError(GLE_SENTINEL);
            BOOL ok = pEnumMEx(hproc, mods, sizeof(mods), &need, 3 /* LIST_MODULES_ALL */);
            DWORD g = GetLastError();
            snprintf(ex, sizeof(ex), "need_gt0=%d", need > 0 ? 1 : 0);
            emit_bool_fn("psapi.enumex.all", ok, g, ex);

            need = 0;
            SetLastError(GLE_SENTINEL);
            ok = pEnumMEx(hproc, mods, sizeof(mods), &need, 0 /* DEFAULT */);
            g = GetLastError();
            snprintf(ex, sizeof(ex), "need_gt0=%d", need > 0 ? 1 : 0);
            emit_bool_fn("psapi.enumex.default", ok, g, ex);

            need = 0;
            SetLastError(GLE_SENTINEL);
            ok = pEnumMEx(hproc, mods, sizeof(mods), &need, 1 /* 32BIT */);
            g = GetLastError();
            emit_bool_fn("psapi.enumex.32bit", ok, g, "-");

            need = 0;
            SetLastError(GLE_SENTINEL);
            ok = pEnumMEx(hproc, mods, sizeof(mods), &need, 2 /* 64BIT */);
            g = GetLastError();
            emit_bool_fn("psapi.enumex.64bit", ok, g, "-");

            SetLastError(GLE_SENTINEL);
            ok = pEnumMEx(badh, mods, sizeof(mods), &need, 0);
            g = GetLastError();
            emit_bool_fn("psapi.enumex.badh", ok, g, "-");
        }
    if (pModInfo) {
        SW_MODULEINFO mi;
        memset(&mi, 0, sizeof(mi));
        SetLastError(GLE_SENTINEL);
        BOOL ok = pModInfo(hproc, self, &mi, sizeof(mi));
        DWORD g = GetLastError();
        snprintf(ex, sizeof(ex), "base_eq=%d,sz_gt0=%d", mi.lpBaseOfDll == (void *)self ? 1 : 0, mi.SizeOfImage > 0 ? 1 : 0);
        emit_bool_fn("psapi.modinfo.ok", ok, g, ex);

        SetLastError(GLE_SENTINEL);
        ok = pModInfo(hproc, self, &mi, 4);
        g = GetLastError();
        emit_bool_fn("psapi.modinfo.short_cb", ok, g, "-");

        SetLastError(GLE_SENTINEL);
        ok = pModInfo(badh, self, &mi, sizeof(mi));
        g = GetLastError();
        emit_bool_fn("psapi.modinfo.badh", ok, g, "-");

        SetLastError(GLE_SENTINEL);
        ok = pModInfo(hproc, (HMODULE)(uintptr_t)0x12340000u, &mi, sizeof(mi));
        g = GetLastError();
        emit_bool_fn("psapi.modinfo.badmod", ok, g, "-");
    }
    if (pModBW && pModBA) {
        WCHAR wbn[MAX_PATH] = {0};
        char  abn[MAX_PATH] = {0};
        SetLastError(GLE_SENTINEL);
        DWORD n = pModBW(hproc, self, wbn, CNT(wbn));
        DWORD g = GetLastError();
        int ends_exe = (n >= 4 && _wcsicmp(wbn + n - 4, L".exe") == 0);
        snprintf(ex, sizeof(ex), "gt0=%d,exe=%d", n > 0 ? 1 : 0, ends_exe);
        emit_bool_fn("psapi.basew.self", n > 0, g, ex);

        SetLastError(GLE_SENTINEL);
        n = pModBW(hproc, self, wbn, 3);
        g = GetLastError();
        emit_int_fn("psapi.basew.trunc3", n, g, "-");

        SetLastError(GLE_SENTINEL);
        n = pModBW(hproc, self, wbn, 0);
        g = GetLastError();
        emit_int_fn("psapi.basew.sz0", n, g, "-");

        SetLastError(GLE_SENTINEL);
        n = pModBW(badh, self, wbn, CNT(wbn));
        g = GetLastError();
        emit_int_fn("psapi.basew.badh", n, g, "-");

        SetLastError(GLE_SENTINEL);
        n = pModBW(hproc, (HMODULE)(uintptr_t)0x12340000u, wbn, CNT(wbn));
        g = GetLastError();
        emit_int_fn("psapi.basew.badmod", n, g, "-");

        SetLastError(GLE_SENTINEL);
        n = pModBA(hproc, self, abn, sizeof(abn));
        g = GetLastError();
        int ends_exea = (n >= 4 && _stricmp(abn + n - 4, ".exe") == 0);
        snprintf(ex, sizeof(ex), "gt0=%d,exe=%d", n > 0 ? 1 : 0, ends_exea);
        emit_bool_fn("psapi.basea.self", n > 0, g, ex);

        SetLastError(GLE_SENTINEL); n = pModBA(hproc, self, abn, 3); g = GetLastError();
        emit_int_fn("psapi.basea.trunc3", n, g, "-");
        SetLastError(GLE_SENTINEL); n = pModBA(hproc, self, abn, 0); g = GetLastError();
        emit_int_fn("psapi.basea.sz0", n, g, "-");
        SetLastError(GLE_SENTINEL); n = pModBA(badh, self, abn, sizeof(abn)); g = GetLastError();
        emit_int_fn("psapi.basea.badh", n, g, "-");
    }
    if (pProcMem) {
        SW_PROCESS_MEMORY_COUNTERS pmc;
        memset(&pmc, 0, sizeof(pmc));
        pmc.cb = sizeof(pmc);
        SetLastError(GLE_SENTINEL);
        BOOL ok = pProcMem(hproc, &pmc, sizeof(pmc));
        DWORD g = GetLastError();
        snprintf(ex, sizeof(ex), "ws_gt0=%d", pmc.WorkingSetSize > 0 ? 1 : 0);
        emit_bool_fn("psapi.procmem.ok", ok, g, ex);

        SetLastError(GLE_SENTINEL);
        ok = pProcMem(hproc, &pmc, 4);
        g = GetLastError();
        emit_bool_fn("psapi.procmem.short_cb", ok, g, "-");

        SetLastError(GLE_SENTINEL);
        ok = pProcMem(badh, &pmc, sizeof(pmc));
        g = GetLastError();
        emit_bool_fn("psapi.procmem.badh", ok, g, "-");
        TRY_BOOL("psapi.procmem.null", pProcMem(hproc, NULL, sizeof(pmc)));
    }
    if (pMapFW) {
        WCHAR mfn[MAX_PATH] = {0};
        int stack_var = 0;
        SetLastError(GLE_SENTINEL);
        DWORD n = pMapFW(hproc, (void *)self, mfn, CNT(mfn));
        DWORD g = GetLastError();
        snprintf(ex, sizeof(ex), "gt0=%d", n > 0 ? 1 : 0);
        emit_bool_fn("psapi.mapfn.self", n > 0, g, ex);

        SetLastError(GLE_SENTINEL);
        n = pMapFW(hproc, (void *)self, mfn, 4);
        g = GetLastError();
        emit_int_fn("psapi.mapfn.short4", n, g, "-");

        SetLastError(GLE_SENTINEL);
        n = pMapFW(hproc, &stack_var, mfn, CNT(mfn));
        g = GetLastError();
        emit_int_fn("psapi.mapfn.stack", n, g, "-");

        SetLastError(GLE_SENTINEL);
        n = pMapFW(hproc, NULL, mfn, CNT(mfn));
        g = GetLastError();
        emit_int_fn("psapi.mapfn.null_addr", n, g, "-");

        SetLastError(GLE_SENTINEL);
        n = pMapFW(badh, (void *)self, mfn, CNT(mfn));
        g = GetLastError();
        emit_int_fn("psapi.mapfn.badh", n, g, "-");
    }
}

/* =========================================================================
 * Section 7: MSI (msi.dll)
 * ========================================================================= */
static void probe_sec7_msi(void)
{
    typedef SW_MSIHANDLE (WINAPI *fn_MsiCreateRec)(UINT);
    typedef UINT         (WINAPI *fn_MsiRecFieldCnt)(SW_MSIHANDLE);
    typedef BOOL         (WINAPI *fn_MsiRecIsNull)(SW_MSIHANDLE, UINT);
    typedef UINT         (WINAPI *fn_MsiRecSetInt)(SW_MSIHANDLE, UINT, int);
    typedef int          (WINAPI *fn_MsiRecGetInt)(SW_MSIHANDLE, UINT);
    typedef UINT         (WINAPI *fn_MsiRecSetStrW)(SW_MSIHANDLE, UINT, LPCWSTR);
    typedef UINT         (WINAPI *fn_MsiRecGetStrW)(SW_MSIHANDLE, UINT, LPWSTR, DWORD *);
    typedef UINT         (WINAPI *fn_MsiFmtRecW)(SW_MSIHANDLE, SW_MSIHANDLE, LPWSTR, DWORD *);
    typedef UINT         (WINAPI *fn_MsiOpenDbW)(LPCWSTR, LPCWSTR, SW_MSIHANDLE *);
    typedef UINT         (WINAPI *fn_MsiDbOpenViewW)(SW_MSIHANDLE, LPCWSTR, SW_MSIHANDLE *);
    typedef UINT         (WINAPI *fn_MsiViewExec)(SW_MSIHANDLE, SW_MSIHANDLE);
    typedef UINT         (WINAPI *fn_MsiViewFetch)(SW_MSIHANDLE, SW_MSIHANDLE *);
    typedef UINT         (WINAPI *fn_MsiViewClose)(SW_MSIHANDLE);
    typedef UINT         (WINAPI *fn_MsiDbCommit)(SW_MSIHANDLE);
    typedef UINT         (WINAPI *fn_MsiClose)(SW_MSIHANDLE);

    fn_MsiCreateRec   pCreRec   = (fn_MsiCreateRec)gpa(L"msi.dll", "MsiCreateRecord");
    fn_MsiRecFieldCnt pFldCnt   = (fn_MsiRecFieldCnt)gpa(L"msi.dll", "MsiRecordGetFieldCount");
    fn_MsiRecIsNull   pIsNull   = (fn_MsiRecIsNull)gpa(L"msi.dll", "MsiRecordIsNull");
    fn_MsiRecSetInt   pSetInt   = (fn_MsiRecSetInt)gpa(L"msi.dll", "MsiRecordSetInteger");
    fn_MsiRecGetInt   pGetInt   = (fn_MsiRecGetInt)gpa(L"msi.dll", "MsiRecordGetInteger");
    fn_MsiRecSetStrW  pSetStr   = (fn_MsiRecSetStrW)gpa(L"msi.dll", "MsiRecordSetStringW");
    fn_MsiRecGetStrW  pGetStr   = (fn_MsiRecGetStrW)gpa(L"msi.dll", "MsiRecordGetStringW");
    fn_MsiFmtRecW     pFmtRec   = (fn_MsiFmtRecW)gpa(L"msi.dll", "MsiFormatRecordW");
    fn_MsiOpenDbW     pOpenDb   = (fn_MsiOpenDbW)gpa(L"msi.dll", "MsiOpenDatabaseW");
    fn_MsiDbOpenViewW pOpenView = (fn_MsiDbOpenViewW)gpa(L"msi.dll", "MsiDatabaseOpenViewW");
    fn_MsiViewExec    pViewExec = (fn_MsiViewExec)gpa(L"msi.dll", "MsiViewExecute");
    fn_MsiViewFetch   pViewFtch = (fn_MsiViewFetch)gpa(L"msi.dll", "MsiViewFetch");
    fn_MsiViewClose   pViewCls  = (fn_MsiViewClose)gpa(L"msi.dll", "MsiViewClose");
    fn_MsiDbCommit    pDbCommit = (fn_MsiDbCommit)gpa(L"msi.dll", "MsiDatabaseCommit");
    fn_MsiClose       pClose    = (fn_MsiClose)gpa(L"msi.dll", "MsiCloseHandle");

    char ex[192], sb[128];
    if (!pCreRec || !pOpenDb || !pOpenView || !pClose) {
        emit("msi.init", "SKIP", "-", "missing_msi");
        return;
    }

    /* 7A. Records & MsiFormatRecordW */
    {
        SW_MSIHANDLE r0 = pCreRec(0);
        emit_int_fn("msi.rec.create0", r0 != 0 ? 1 : 0, GLE_SENTINEL, "-");
        if (r0) {
            emit_u32_fn("msi.rec.cnt0", pFldCnt(r0), GLE_SENTINEL, "-");
            pClose(r0);
        }
        SW_MSIHANDLE r10 = pCreRec(10);
        emit_int_fn("msi.rec.create10", r10 != 0 ? 1 : 0, GLE_SENTINEL, "-");
        if (r10) {
            emit_u32_fn("msi.rec.cnt10", pFldCnt(r10), GLE_SENTINEL, "-");
            pClose(r10);
        }

        SW_MSIHANDLE r = pCreRec(3);
        emit_int_fn("msi.rec.create3", r != 0 ? 1 : 0, GLE_SENTINEL, "-");
        if (r) {
            emit_u32_fn("msi.rec.cnt3", pFldCnt(r), GLE_SENTINEL, "-");
            emit_int_fn("msi.rec.isnull.init1", pIsNull(r, 1), GLE_SENTINEL, "-");
            emit_u32_fn("msi.rec.setint.1", pSetInt(r, 1, 42), GLE_SENTINEL, "-");
            emit_int_fn("msi.rec.isnull.after1", pIsNull(r, 1), GLE_SENTINEL, "-");
            emit_int_fn("msi.rec.getint.1", pGetInt(r, 1), GLE_SENTINEL, "-");
            emit_u32_fn("msi.rec.setint.null", pSetInt(r, 1, (int)0x80000000u), GLE_SENTINEL, "-");
            emit_int_fn("msi.rec.isnull.after_nullint", pIsNull(r, 1), GLE_SENTINEL, "-");
            emit_u32_fn("msi.rec.setint.oob", pSetInt(r, 9, 1), GLE_SENTINEL, "-");

            emit_u32_fn("msi.rec.setstr.2", pSetStr(r, 2, L"MsiValue"), GLE_SENTINEL, "-");
            WCHAR wbuf[64] = {0}, dummy_empty[2] = {0};
            DWORD cch = 0;
            UINT u = pGetStr(r, 2, dummy_empty, &cch);
            snprintf(ex, sizeof(ex), "cch=%lu", (unsigned long)cch);
            emit_u32_fn("msi.rec.getstr.szquery", u, GLE_SENTINEL, ex);

            cch = 4;
            u = pGetStr(r, 2, wbuf, &cch);
            snprintf(ex, sizeof(ex), "cch=%lu", (unsigned long)cch);
            emit_u32_fn("msi.rec.getstr.short4", u, GLE_SENTINEL, ex);

            cch = CNT(wbuf);
            u = pGetStr(r, 2, wbuf, &cch);
            esc_wstr(wbuf, cch, sb, sizeof(sb));
            emit_u32_fn("msi.rec.getstr.ok", u, GLE_SENTINEL, sb);

            emit_u32_fn("msi.rec.setstr.empty", pSetStr(r, 3, L""), GLE_SENTINEL, "-");
            emit_int_fn("msi.rec.isnull.empty_str", pIsNull(r, 3), GLE_SENTINEL, "-");
            emit_u32_fn("msi.rec.setstr.oob", pSetStr(r, 9, L"x"), GLE_SENTINEL, "-");
            emit_int_fn("msi.rec.getint.null_fld", pGetInt(r, 3), GLE_SENTINEL, "-");
            emit_int_fn("msi.rec.getint.str_nonnum", pGetInt(r, 2), GLE_SENTINEL, "-");
            pSetStr(r, 3, L"123");
            emit_int_fn("msi.rec.getint.str_num", pGetInt(r, 3), GLE_SENTINEL, "-");
            pSetInt(r, 1, 77);
            cch = CNT(wbuf);
            u = pGetStr(r, 1, wbuf, &cch);
            esc_wstr(wbuf, cch, sb, sizeof(sb));
            emit_u32_fn("msi.rec.getstr.from_int", u, GLE_SENTINEL, sb);
            emit_int_fn("msi.rec.isnull.oob", pIsNull(r, 9), GLE_SENTINEL, "-");

            /* MsiFormatRecordW */
            emit_int_fn("msi.rec.isnull.fld0_init", pIsNull(r, 0), GLE_SENTINEL, "-");
            pSetStr(r, 0, L"Item=[2], Num=[1]");
            emit_int_fn("msi.rec.isnull.fld0_set", pIsNull(r, 0), GLE_SENTINEL, "-");
            cch = CNT(wbuf);
            u = pFmtRec(0, r, wbuf, &cch);
            esc_wstr(wbuf, cch, sb, sizeof(sb));
            emit_u32_fn("msi.fmt.ok", u, GLE_SENTINEL, sb);

            pSetStr(r, 0, L"");
            cch = CNT(wbuf);
            u = pFmtRec(0, r, wbuf, &cch);
            snprintf(ex, sizeof(ex), "cch=%lu", (unsigned long)cch);
            emit_u32_fn("msi.fmt.empty_tpl", u, GLE_SENTINEL, ex);
            pSetStr(r, 0, L"Item=[2], Num=[1]");

            cch = 4;
            u = pFmtRec(0, r, wbuf, &cch);
            snprintf(ex, sizeof(ex), "cch=%lu", (unsigned long)cch);
            emit_u32_fn("msi.fmt.short4", u, GLE_SENTINEL, ex);

            cch = CNT(wbuf);
            emit_u32_fn("msi.fmt.null_rec", pFmtRec(0, 0, wbuf, &cch), GLE_SENTINEL, "-");
            emit_u32_fn("msi.fmt.bad_rec", pFmtRec(0, 0xDEADu, wbuf, &cch), GLE_SENTINEL, "-");

            emit_u32_fn("msi.rec.close", pClose(r), GLE_SENTINEL, "-");
        }
        emit_int_fn("msi.rec.create_huge", pCreRec(65536) != 0 ? 1 : 0, GLE_SENTINEL, "-");
        emit_int_fn("msi.rec.getint_badh", pGetInt(0xDEADu, 1), GLE_SENTINEL, "-");
        emit_int_fn("msi.rec.isnull_badh", pIsNull(0xDEADu, 1), GLE_SENTINEL, "-");
        emit_u32_fn("msi.rec.cnt_badh", pFldCnt(0xDEADu), GLE_SENTINEL, "-");
        emit_u32_fn("msi.close.zero", pClose(0), GLE_SENTINEL, "-");
        emit_u32_fn("msi.close.bad", pClose(0xDEADu), GLE_SENTINEL, "-");
    }

    /* 7B. Database CREATE / SQL CRUD / Commit / Error matrix */
    {
        WCHAR dbp[MAX_PATH], missp[MAX_PATH];
        swprintf(dbp,   MAX_PATH, L"%s\\sw20_test.msi", g_tmpdir_w);
        swprintf(missp, MAX_PATH, L"%s\\no_such_20.msi", g_tmpdir_w);
        DeleteFileW(dbp);

        SW_MSIHANDLE hdb = 0, hbad = 0;
        UINT u = pOpenDb(missp, (LPCWSTR)(uintptr_t)0 /* READONLY */, &hbad);
        emit_u32_fn("msi.db.open_miss", u, GLE_SENTINEL, "-");
        emit_u32_fn("msi.db.open_null_path", pOpenDb(NULL, (LPCWSTR)(uintptr_t)0, &hbad), GLE_SENTINEL, "-");
        TRY_U32("msi.db.open_null_out", pOpenDb(dbp, (LPCWSTR)(uintptr_t)3, NULL));

        u = pOpenDb(dbp, (LPCWSTR)(uintptr_t)3 /* MSIDBOPEN_CREATE */, &hdb);
        emit_u32_fn("msi.db.create", u, GLE_SENTINEL, hdb ? "NONNULL" : "NULL");
        if (u == 0 && hdb) {
            SW_MSIHANDLE hv = 0;
            u = pOpenView(hdb, L"CREATE TABLE `TestTbl` (`Id` SHORT NOT NULL, `Name` CHAR(64) PRIMARY KEY `Id`)", &hv);
            emit_u32_fn("msi.sql.create_tbl.open", u, GLE_SENTINEL, "-");
            if (u == 0 && hv) {
                emit_u32_fn("msi.sql.create_tbl.exec", pViewExec(hv, 0), GLE_SENTINEL, "-");
                emit_u32_fn("msi.sql.create_tbl.close", pViewCls(hv), GLE_SENTINEL, "-");
                pClose(hv); hv = 0;
            }

            /* INSERT literal */
            u = pOpenView(hdb, L"INSERT INTO `TestTbl` (`Id`, `Name`) VALUES (1, 'Alpha')", &hv);
            if (u == 0 && hv) {
                emit_u32_fn("msi.sql.ins1.exec", pViewExec(hv, 0), GLE_SENTINEL, "-");
                pViewCls(hv); pClose(hv); hv = 0;
            }

            /* Parameterized INSERT */
            u = pOpenView(hdb, L"INSERT INTO `TestTbl` (`Id`, `Name`) VALUES (?, ?)", &hv);
            if (u == 0 && hv) {
                SW_MSIHANDLE pr = pCreRec(2);
                pSetInt(pr, 1, 2);
                pSetStr(pr, 2, L"Beta");
                emit_u32_fn("msi.sql.ins2_param.exec", pViewExec(hv, pr), GLE_SENTINEL, "-");
                pClose(pr);
                pViewCls(hv); pClose(hv); hv = 0;
            }

            /* SELECT + Fetch */
            u = pOpenView(hdb, L"SELECT `Id`, `Name` FROM `TestTbl` ORDER BY `Id`", &hv);
            emit_u32_fn("msi.sql.sel.open", u, GLE_SENTINEL, "-");
            if (u == 0 && hv) {
                SW_MSIHANDLE hr_f = 0;
                /* Fetch before execute */
                emit_u32_fn("msi.sql.sel.fetch_before_exec", pViewFtch(hv, &hr_f), GLE_SENTINEL, "-");
                emit_u32_fn("msi.sql.sel.exec", pViewExec(hv, 0), GLE_SENTINEL, "-");

                for (int row = 1; row <= 3; row++) {
                    hr_f = 0;
                    u = pViewFtch(hv, &hr_f);
                    char k[48];
                    snprintf(k, sizeof(k), "msi.sql.sel.row%d", row);
                    if (u == 0 && hr_f) {
                        int idv = pGetInt(hr_f, 1);
                        WCHAR nm[64] = {0}; DWORD nc = CNT(nm);
                        pGetStr(hr_f, 2, nm, &nc);
                        esc_wstr(nm, nc, sb, sizeof(sb));
                        snprintf(ex, sizeof(ex), "id=%d,name=%s", idv, sb);
                        emit_u32_fn(k, u, GLE_SENTINEL, ex);
                        pClose(hr_f);
                    } else {
                        emit_u32_fn(k, u, GLE_SENTINEL, "-");
                    }
                }
                pViewCls(hv); pClose(hv); hv = 0;
            }

            /* UPDATE + DELETE */
            u = pOpenView(hdb, L"UPDATE `TestTbl` SET `Name` = 'Gamma' WHERE `Id` = 2", &hv);
            if (u == 0 && hv) {
                emit_u32_fn("msi.sql.upd.exec", pViewExec(hv, 0), GLE_SENTINEL, "-");
                pViewCls(hv); pClose(hv); hv = 0;
            }
            u = pOpenView(hdb, L"DELETE FROM `TestTbl` WHERE `Id` = 1", &hv);
            if (u == 0 && hv) {
                emit_u32_fn("msi.sql.del.exec", pViewExec(hv, 0), GLE_SENTINEL, "-");
                pViewCls(hv); pClose(hv); hv = 0;
            }
            u = pOpenView(hdb, L"SELECT `Id`, `Name` FROM `TestTbl`", &hv);
            if (u == 0 && hv) {
                pViewExec(hv, 0);
                SW_MSIHANDLE hr_f = 0;
                u = pViewFtch(hv, &hr_f);
                if (u == 0 && hr_f) {
                    int idv = pGetInt(hr_f, 1);
                    WCHAR nm[64] = {0}; DWORD nc = CNT(nm);
                    pGetStr(hr_f, 2, nm, &nc);
                    esc_wstr(nm, nc, sb, sizeof(sb));
                    snprintf(ex, sizeof(ex), "id=%d,name=%s", idv, sb);
                    emit_u32_fn("msi.sql.after_upd_del", u, GLE_SENTINEL, ex);
                    pClose(hr_f);
                } else {
                    emit_u32_fn("msi.sql.after_upd_del", u, GLE_SENTINEL, "-");
                }
                pViewCls(hv); pClose(hv); hv = 0;
            }

            /* INSERT duplicate primary key (Id=2 still exists after deleting Id=1) */
            u = pOpenView(hdb, L"INSERT INTO `TestTbl` (`Id`, `Name`) VALUES (2, 'Dup')", &hv);
            if (u == 0 && hv) {
                emit_u32_fn("msi.sql.ins_dup_pk.exec", pViewExec(hv, 0), GLE_SENTINEL, "-");
                pViewCls(hv); pClose(hv); hv = 0;
            }

            /* Negative SQL probes */
            emit_u32_fn("msi.sql.bad_syntax", pOpenView(hdb, L"NOT VALID SQL", &hv), GLE_SENTINEL, "-");
            emit_u32_fn("msi.sql.bad_table", pOpenView(hdb, L"SELECT * FROM `NoSuchTbl`", &hv), GLE_SENTINEL, "-");
            emit_u32_fn("msi.sql.bad_db", pOpenView(0xDEADu, L"SELECT * FROM `TestTbl`", &hv), GLE_SENTINEL, "-");
            emit_u32_fn("msi.sql.null_query", pOpenView(hdb, NULL, &hv), GLE_SENTINEL, "-");
            TRY_U32("msi.sql.null_out", pOpenView(hdb, L"SELECT * FROM `TestTbl`", NULL));
            emit_u32_fn("msi.sql.exec_badv", pViewExec(0xDEADu, 0), GLE_SENTINEL, "-");
            SW_MSIHANDLE hr_b = 0;
            emit_u32_fn("msi.sql.fetch_badv", pViewFtch(0xDEADu, &hr_b), GLE_SENTINEL, "-");
            emit_u32_fn("msi.sql.close_badv", pViewCls(0xDEADu), GLE_SENTINEL, "-");
            emit_u32_fn("msi.db.commit_bad", pDbCommit(0xDEADu), GLE_SENTINEL, "-");
            emit_u32_fn("msi.db.commit", pDbCommit(hdb), GLE_SENTINEL, "-");
            emit_u32_fn("msi.db.close", pClose(hdb), GLE_SENTINEL, "-");
        }
        DeleteFileW(dbp);
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    install_noop_iph();
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, probe_veh);
#endif

    init_tmpdir();
    printf("key\tret\tgle\textra\n");

    probe_sec1_winrt();
    probe_sec2_propsys();
    probe_sec3_dpapi_cert_wintrust();
    probe_sec4_credman();
    probe_sec5_lz32_cabinet();
    probe_sec6_dbghelp_psapi();
    probe_sec7_msi();

    rmtree_w(g_tmpdir_w);
    fflush(stdout);
    return 0;
}
