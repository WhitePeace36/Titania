/* Wave 1423 (Hunt-5) dual-arch regression tests:
 *  1. toolbar: TB_BUTTONSTRUCTSIZE with step=16 at end of page-guarded buffer (no OOB read!) & step=20
 *  2. cryptxml: UTF-8 overlong/surrogate/valid handling in CryptXmlEncode & XML decode + strict Base64 roundtrip
 *  3. msvcrt: _is*_l (all 12), _tolower_l/_toupper_l, _get_errno/_set_errno, _freea/_freea_s, strstr (short/long/adversarial)
 *  4. kernel32/ntdll/oleaut32/user32/gdi32/xinput hot paths:
 *     RtlInitString, LocalAlloc/LocalFree/GlobalAlloc/GlobalFree, VariantClear/VariantCopy/SafeArray*,
 *     SetFilePointer/GetFileSize, GetPropA/SetPropA/RemovePropA, SetCursor/ShowCursor/GetCursor,
 *     MapVirtualKeyA/ExA/W, SelectObject/SetBkMode/SetTextColor/SetBkColor/SelectPalette,
 *     PostThreadMessageW/A, XInputGetKeystroke/XInputSetState, GDI text metrics/DrawTextEx/GetGlyphIndices
 *  5. TEB.LastStatusValue: Wow64Disable/Revert/EnableWow64FsRedirection & GetProcessHeaps
 *  6. msi: non-PK-order inserts/deletes + ordered SELECT query + commit/reopen persistence
 *  7. xaudio2: voice create/SetOutputVoices send-refcount guard/destroy churn
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <windows.h>
#include <initguid.h>
#include <commctrl.h>
#include <oleauto.h>
#include <xaudio2.h>
#include <xapo.h>
#include <msi.h>
#include <msiquery.h>

static int g_fails;
static int g_checks;

#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

/* ================================================================== 1. Toolbar step=16 / step=20 OOB guard */
static void test_toolbar_step_bounds(void)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "comctl32.dll");
    if (!cc) return;
    typedef BOOL (WINAPI *icce_t)(const INITCOMMONCONTROLSEX *);
    icce_t pInit = (icce_t)GetProcAddress(cc, "InitCommonControlsEx");
    if (pInit) {
        INITCOMMONCONTROLSEX ic = { sizeof(ic), ICC_BAR_CLASSES };
        pInit(&ic);
    }

    HWND parent = CreateWindowExA(0, "STATIC", "tb_parent", WS_OVERLAPPEDWINDOW,
                                  0, 0, 200, 100, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(parent != NULL, "parent hwnd");
    if (!parent) return;

    /* Allocate 2 pages: page 0 RW, page 1 PAGE_NOACCESS, place a 16-byte buffer at exact end of page 0 */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    DWORD ps = si.dwPageSize;
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, ps * 2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc guard pages");
    if (mem) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(mem + ps, ps, PAGE_NOACCESS, &oldp) != 0, "VirtualProtect PAGE_NOACCESS");

        /* step = 16: must NOT read bytes 16..19 (which lie in PAGE_NOACCESS)! */
        HWND tb16 = CreateWindowExA(0, TOOLBARCLASSNAMEA, "", WS_CHILD,
                                    0, 0, 200, 32, parent, NULL, GetModuleHandleA(NULL), NULL);
        CHECK(tb16 != NULL, "tb16 create");
        if (tb16) {
            SendMessageA(tb16, TB_BUTTONSTRUCTSIZE, 16, 0);
            BYTE *b16 = mem + ps - 16;
            memset(b16, 0, 16);
            *(int *)(b16 + 0) = 1;       /* iBitmap */
            *(int *)(b16 + 4) = 101;     /* idCommand */
            b16[8] = TBSTATE_ENABLED;    /* fsState */
            b16[9] = TBSTYLE_BUTTON;     /* fsStyle */
            LRESULT ok16 = SendMessageA(tb16, TB_ADDBUTTONSA, 1, (LPARAM)b16);
            CHECK(ok16 != 0, "TB_ADDBUTTONSA step=16 ok=%ld", (long)ok16);
            CHECK(SendMessageA(tb16, TB_BUTTONCOUNT, 0, 0) == 1, "tb16 count=1");
            TBBUTTON got;
            memset(&got, 0, sizeof(got));
            SendMessageA(tb16, TB_GETBUTTON, 0, (LPARAM)&got);
            CHECK(got.idCommand == 101 && got.iBitmap == 1, "tb16 button cmd=%d bmp=%d", got.idCommand, got.iBitmap);
            DestroyWindow(tb16);
        }

        /* step = 20: exact 20-byte old 32-bit TBBUTTON layout at end of page 0 */
        HWND tb20 = CreateWindowExA(0, TOOLBARCLASSNAMEA, "", WS_CHILD,
                                    0, 0, 200, 32, parent, NULL, GetModuleHandleA(NULL), NULL);
        CHECK(tb20 != NULL, "tb20 create");
        if (tb20) {
            SendMessageA(tb20, TB_BUTTONSTRUCTSIZE, 20, 0);
            BYTE *b20 = mem + ps - 20;
            memset(b20, 0, 20);
            *(int *)(b20 + 0) = 2;          /* iBitmap */
            *(int *)(b20 + 4) = 202;        /* idCommand */
            b20[8] = TBSTATE_ENABLED;
            b20[9] = TBSTYLE_BUTTON;
            *(DWORD *)(b20 + 12) = 0x12345678u; /* dwData */
            *(LONG *)(b20 + 16) = -1;           /* iString = -1 */
            LRESULT ok20 = SendMessageA(tb20, TB_ADDBUTTONSA, 1, (LPARAM)b20);
            CHECK(ok20 != 0, "TB_ADDBUTTONSA step=20 ok=%ld", (long)ok20);
            TBBUTTON got;
            memset(&got, 0, sizeof(got));
            SendMessageA(tb20, TB_GETBUTTON, 0, (LPARAM)&got);
            CHECK(got.idCommand == 202 && (DWORD)got.dwData == 0x12345678u,
                  "tb20 cmd=%d dwData=%#lx", got.idCommand, (unsigned long)got.dwData);
            DestroyWindow(tb20);
        }

        VirtualFree(mem, 0, MEM_RELEASE);
    }
    DestroyWindow(parent);
}

/* ================================================================== 2. CryptXML UTF-8 & Base64 */
typedef void *HCRYPTXML_T;
typedef struct { DWORD dwCharset; ULONG cbData; BYTE *pbData; } CXML_BLOB;
typedef HRESULT (WINAPI *PFN_CXML_WRITE)(void *pvState, const BYTE *pbData, ULONG cbData);

typedef struct {
    BYTE buf[4096];
    ULONG len;
} cxml_out_t;

static HRESULT WINAPI cxml_write_cb(void *pv, const BYTE *pb, ULONG cb)
{
    cxml_out_t *o = (cxml_out_t *)pv;
    if (o->len + cb <= sizeof(o->buf)) {
        memcpy(o->buf + o->len, pb, cb);
        o->len += cb;
    }
    return S_OK;
}

static void test_cryptxml_utf8_base64(void)
{
    HMODULE cx = LoadLibraryA("cryptxml.dll");
    CHECK(cx != NULL, "cryptxml.dll");
    if (!cx) return;

    typedef HRESULT (WINAPI *open_dec_t)(const void *, DWORD, const void *, ULONG, const CXML_BLOB *, HCRYPTXML_T *);
    typedef HRESULT (WINAPI *open_enc_t)(const void *, DWORD, const WCHAR *, const void *, ULONG, const CXML_BLOB *, HCRYPTXML_T *);
    typedef HRESULT (WINAPI *encode_t)(HCRYPTXML_T, DWORD, const void *, ULONG, void *, PFN_CXML_WRITE);
    typedef HRESULT (WINAPI *close_t)(HCRYPTXML_T);

    open_dec_t pOpenDec = (open_dec_t)GetProcAddress(cx, "CryptXmlOpenToDecode");
    open_enc_t pOpenEnc = (open_enc_t)GetProcAddress(cx, "CryptXmlOpenToEncode");
    encode_t   pEncode  = (encode_t)GetProcAddress(cx, "CryptXmlEncode");
    close_t    pClose   = (close_t)GetProcAddress(cx, "CryptXmlClose");
    CHECK(pOpenDec && pOpenEnc && pEncode && pClose, "cryptxml exports");
    if (!pOpenDec || !pOpenEnc || !pEncode || !pClose) return;

    /* Valid XML with UTF-8 multi-byte (é = C3 A9, 😀 = F0 9F 98 80) + whitespace-padded valid Base64 */
    static const char valid_xml[] =
        "<Root>"
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"Sig\xC3\xA9\xF0\x9F\x98\x80\">"
        "<SignedInfo>"
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/>"
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/>"
        "<Reference URI=\"#d1\">"
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>"
        "<DigestValue>  AAAA\nBBBB  </DigestValue>"
        "</Reference>"
        "</SignedInfo>"
        "<SignatureValue> Q29kZQ== </SignatureValue>"
        "</Signature>"
        "</Root>";

    CXML_BLOB b = { 1 /* UTF8 */, (ULONG)(sizeof(valid_xml) - 1), (BYTE *)valid_xml };
    HCRYPTXML_T h = NULL;
    HRESULT hr = pOpenDec(NULL, 0, NULL, 0, &b, &h);
    CHECK(SUCCEEDED(hr) && h != NULL, "CryptXmlOpenToDecode valid hr=%#lx", (unsigned long)hr);
    if (h) {
        cxml_out_t o16le = { {0}, 0 }, o16be = { {0}, 0 };
        CHECK(SUCCEEDED(pEncode(h, 2 /* UTF16LE */, NULL, 0, &o16le, cxml_write_cb)), "CryptXmlEncode UTF16LE");
        CHECK(SUCCEEDED(pEncode(h, 3 /* UTF16BE */, NULL, 0, &o16be, cxml_write_cb)), "CryptXmlEncode UTF16BE");
        CHECK(o16le.len > 0 && o16le.len == o16be.len && (o16le.len % 2) == 0,
              "UTF16LE/BE lengths match: %lu vs %lu", (unsigned long)o16le.len, (unsigned long)o16be.len);
        /* Verify byte-swapped equality and presence of surrogate pair D83D DE00 in UTF-16LE */
        int found_pair = 0;
        for (ULONG i = 0; i + 1 < o16le.len; i += 2) {
            CHECK(o16le.buf[i] == o16be.buf[i + 1] && o16le.buf[i + 1] == o16be.buf[i],
                  "UTF16LE/BE byte swap at %lu", (unsigned long)i);
            WORD w0 = (WORD)(o16le.buf[i] | (o16le.buf[i + 1] << 8));
            if (i + 3 < o16le.len) {
                WORD w1 = (WORD)(o16le.buf[i + 2] | (o16le.buf[i + 3] << 8));
                if (w0 == 0xD83D && w1 == 0xDE00) found_pair = 1;
            }
        }
        CHECK(found_pair == 1, "UTF16LE contains supplementary surrogate pair D83D DE00");
        pClose(h);
    }

    /* Invalid Base64 (unpadded 3-char quantum in DigestValue) must fail decode */
    static const char bad_b64_xml[] =
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"
        "<SignedInfo>"
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/>"
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/>"
        "<Reference URI=\"#d1\">"
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>"
        "<DigestValue>ABC</DigestValue>"
        "</Reference>"
        "</SignedInfo>"
        "<SignatureValue>Q29kZQ==</SignatureValue>"
        "</Signature>";
    CXML_BLOB bb = { 1, (ULONG)(sizeof(bad_b64_xml) - 1), (BYTE *)bad_b64_xml };
    HCRYPTXML_T hb = NULL;
    HRESULT hrb = pOpenDec(NULL, 0, NULL, 0, &bb, &hb);
    CHECK(FAILED(hrb), "CryptXmlOpenToDecode bad base64 must fail, got hr=%#lx", (unsigned long)hrb);
    if (hb) pClose(hb);

    /* Overlong UTF-8 (0xC0 0xAF) and UTF-8 surrogate (0xED 0xA0 0x80) rejected by XML parser */
    static const char overlong_xml[] = "<Root attr=\"\xC0\xAF\"/>";
    CXML_BLOB bo = { 1, (ULONG)(sizeof(overlong_xml) - 1), (BYTE *)overlong_xml };
    HCRYPTXML_T ho = NULL;
    CHECK(FAILED(pOpenDec(NULL, 0, NULL, 0, &bo, &ho)), "overlong UTF-8 must fail OpenToDecode");
    if (ho) pClose(ho);

    static const char surr_xml[] = "<Root attr=\"\xED\xA0\x80\"/>";
    CXML_BLOB bs = { 1, (ULONG)(sizeof(surr_xml) - 1), (BYTE *)surr_xml };
    HCRYPTXML_T hs = NULL;
    CHECK(FAILED(pOpenDec(NULL, 0, NULL, 0, &bs, &hs)), "surrogate UTF-8 must fail OpenToDecode");
    if (hs) pClose(hs);
}

/* ================================================================== 3. MSVCRT hot exports */
static void test_msvcrt_hot(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    CHECK(crt != NULL, "msvcrt.dll");
    if (!crt) return;

    typedef int (__cdecl *get_errno_t)(int *);
    typedef int (__cdecl *set_errno_t)(int);
    typedef int (__cdecl *is_l_t)(int, void *);
    typedef void (__cdecl *freea_t)(void *);
    typedef char *(__cdecl *strstr_t)(const char *, const char *);

    get_errno_t pGetErrno = (get_errno_t)GetProcAddress(crt, "_get_errno");
    set_errno_t pSetErrno = (set_errno_t)GetProcAddress(crt, "_set_errno");
    CHECK(pGetErrno && pSetErrno, "_get_errno/_set_errno");
    if (pGetErrno && pSetErrno) {
        int e = 0;
        CHECK(pSetErrno(17) == 0, "_set_errno(17)");
        CHECK(pGetErrno(&e) == 0 && e == 17, "_get_errno -> 17 (got %d)", e);
        CHECK(pSetErrno(0) == 0 && pGetErrno(&e) == 0 && e == 0, "_set_errno(0)");
    }

    static const struct { const char *name; int yes; int no; } is_cases[] = {
        { "_isalnum_l",  'a', '!' },
        { "_isalpha_l",  'Z', '5' },
        { "_iscntrl_l",  '\n', 'A' },
        { "_isdigit_l",  '9', 'a' },
        { "_isgraph_l",  '!', ' ' },
        { "_islower_l",  'z', 'Z' },
        { "_isprint_l",  ' ', '\x01' },
        { "_isspace_l",  ' ', 'x' },
        { "_isupper_l",  'A', 'a' },
        { "_isxdigit_l", 'f', 'g' },
        { "_ispunct_l",  '!', 'A' },
    };
    for (size_t i = 0; i < sizeof(is_cases) / sizeof(is_cases[0]); i++) {
        is_l_t fn = (is_l_t)GetProcAddress(crt, is_cases[i].name);
        CHECK(fn != NULL, "export %s", is_cases[i].name);
        if (fn) {
            CHECK(fn(is_cases[i].yes, NULL) != 0, "%s('%c', NULL) != 0", is_cases[i].name, is_cases[i].yes);
            CHECK(fn(is_cases[i].no, NULL) == 0, "%s('%c', NULL) == 0", is_cases[i].name, is_cases[i].no);
            CHECK(fn(-1, NULL) == 0 && fn(300, NULL) == 0, "%s out-of-range == 0", is_cases[i].name);
        }
    }

    is_l_t pTol = (is_l_t)GetProcAddress(crt, "_tolower_l");
    is_l_t pTou = (is_l_t)GetProcAddress(crt, "_toupper_l");
    CHECK(pTol && pTou, "_tolower_l/_toupper_l");
    if (pTol && pTou) {
        CHECK(pTol('G', NULL) == 'g' && pTol('g', NULL) == 'g' && pTol(-1, NULL) == -1, "_tolower_l");
        CHECK(pTou('g', NULL) == 'G' && pTou('G', NULL) == 'G' && pTou(-1, NULL) == -1, "_toupper_l");
    }

    freea_t pFreea = (freea_t)GetProcAddress(crt, "_freea");
    CHECK(pFreea != NULL, "_freea");
    if (pFreea) {
        pFreea(NULL);
        /* Stack marker 0xCCCC: must not free or crash */
        BYTE stk[32];
        memset(stk, 0, sizeof(stk));
        size_t hdr = sizeof(void *) == 8 ? 16 : 8;
        *(DWORD *)stk = 0xCCCCu;
        pFreea(stk + hdr);
        /* Heap marker 0xDDDD: allocated on process heap, must free cleanly */
        BYTE *hp = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 64);
        CHECK(hp != NULL, "HeapAlloc for _freea");
        if (hp) {
            *(DWORD *)hp = 0xDDDDu;
            pFreea(hp + hdr);
        }
        /* Unreadable pointer below 0x1000: must safely no-op via tt_peek_u32 */
        pFreea((void *)(uintptr_t)4);
    }

    strstr_t pStrstr = (strstr_t)GetProcAddress(crt, "strstr");
    CHECK(pStrstr != NULL, "strstr");
    if (pStrstr) {
        const char *hay = "hello world, quick brown fox jumps over the lazy dog!";
        CHECK(pStrstr(hay, "") == hay, "strstr empty needle");
        CHECK(pStrstr(hay, "w") == hay + 6, "strstr 1-char");
        CHECK(pStrstr(hay, "z") == hay + 46, "strstr 1-char near end");
        CHECK(pStrstr(hay, "Q") == NULL, "strstr 1-char miss");
        CHECK(pStrstr(hay, "quick brown") == hay + 13, "strstr short hit");
        CHECK(pStrstr(hay, "quick green") == NULL, "strstr short miss");
        /* Long >32-char needle -> slow path fallback */
        const char *long_n = "quick brown fox jumps over the lazy dog!";
        CHECK(pStrstr(hay, long_n) == hay + 13, "strstr long needle hit");
        /* Adversarial >32 partial matches -> slow path fallback */
        char adv_h[128];
        memset(adv_h, 'a', 100);
        adv_h[100] = 'b'; adv_h[101] = 0;
        CHECK(pStrstr(adv_h, "aaaaab") == adv_h + 95, "strstr adversarial hit");
        CHECK(pStrstr(adv_h, "aaaaac") == NULL, "strstr adversarial miss");
    }
}

/* ================================================================== 4. Kernel32/Ntdll/OLEAUT/User32/GDI/XInput */
static void test_hot_win32_paths(void)
{
    /* RtlInitString */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef struct { USHORT Length, MaximumLength; char *Buffer; } ANSI_STR;
    typedef void (WINAPI *rtl_init_str_t)(ANSI_STR *, const char *);
    typedef LONG (WINAPI *rtl_last_nt_t)(void);
    rtl_init_str_t pInitStr = (rtl_init_str_t)GetProcAddress(nt, "RtlInitString");
    rtl_last_nt_t pLastNt = (rtl_last_nt_t)GetProcAddress(nt, "RtlGetLastNtStatus");
    CHECK(pInitStr && pLastNt, "ntdll RtlInitString/RtlGetLastNtStatus");
    if (pInitStr) {
        ANSI_STR s = { 99, 99, (char *)1 };
        pInitStr(&s, "hello");
        CHECK(s.Length == 5 && s.MaximumLength == 6 && strcmp(s.Buffer, "hello") == 0, "RtlInitString normal");
        pInitStr(&s, NULL);
        CHECK(s.Length == 0 && s.MaximumLength == 0 && s.Buffer == NULL, "RtlInitString NULL");
        pInitStr(NULL, "ignored");
    }

    /* LocalAlloc/LocalFree/GlobalAlloc/GlobalFree */
    void *lf = LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, 128);
    CHECK(lf != NULL && ((BYTE *)lf)[0] == 0 && ((BYTE *)lf)[127] == 0, "LocalAlloc fixed zero");
    CHECK(LocalFree(lf) == NULL, "LocalFree fixed");
    HGLOBAL gm = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 64);
    CHECK(gm != NULL, "GlobalAlloc moveable");
    void *gp = GlobalLock(gm);
    CHECK(gp != NULL, "GlobalLock moveable");
    GlobalUnlock(gm);
    CHECK(GlobalFree(gm) == NULL, "GlobalFree moveable");
    void *gf0 = GlobalAlloc(GMEM_FIXED, 0);
    CHECK(gf0 != NULL && GlobalFree(gf0) == NULL, "GlobalAlloc(FIXED, 0)");
    void *bad_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad_page != NULL, "VirtualAlloc bad_page");
    if (bad_page) {
        void *bad_local = (char *)bad_page + 64; /* keep p - sizeof(size_t) inside PAGE_NOACCESS */
        SetLastError(0);
        CHECK(LocalFree(bad_local) == bad_local &&
              GetLastError() == ERROR_NOACCESS, "LocalFree bad ptr -> ERROR_NOACCESS (gle=%lu)", (unsigned long)GetLastError());
    }

    /* GetProcessHeaps TEB.LastStatusValue on bad pointer */
    if (pLastNt) {
        if (bad_page) {
            SetLastError(0);
            DWORD hn = GetProcessHeaps(64, (PHANDLE)bad_page);
            CHECK(hn == 0 && GetLastError() == ERROR_NOACCESS && (DWORD)pLastNt() == 0xC0000005u,
                  "GetProcessHeaps bad ptr hn=%lu gle=%lu nt=%#lx",
                  (unsigned long)hn, (unsigned long)GetLastError(), (unsigned long)pLastNt());
        }

        /* Wow64Disable/Revert/EnableWow64FsRedirection TEB.LastStatusValue */
        typedef BOOL (WINAPI *w64_dis_t)(PVOID *);
        typedef BOOL (WINAPI *w64_rev_t)(PVOID);
        typedef BOOLEAN (WINAPI *w64_en_t)(BOOLEAN);
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        w64_dis_t pDis = (w64_dis_t)GetProcAddress(k32, "Wow64DisableWow64FsRedirection");
        w64_rev_t pRev = (w64_rev_t)GetProcAddress(k32, "Wow64RevertWow64FsRedirection");
        w64_en_t  pEn  = (w64_en_t)GetProcAddress(k32, "Wow64EnableWow64FsRedirection");
        CHECK(pDis && pRev && pEn, "Wow64FsRedirection exports");
        if (pDis && pRev && pEn) {
            PVOID oldv = (PVOID)(uintptr_t)0xBEEF;
            BOOL ok = pDis(&oldv);
#ifdef _WIN64
            CHECK(!ok && GetLastError() == ERROR_INVALID_FUNCTION && (DWORD)pLastNt() == 0xC0000002u,
                  "x64 Wow64Disable -> STATUS_NOT_IMPLEMENTED ok=%d gle=%lu nt=%#lx",
                  ok, (unsigned long)GetLastError(), (unsigned long)pLastNt());
            CHECK(!pRev(NULL) && (DWORD)pLastNt() == 0xC0000002u, "x64 Wow64Revert nt");
            CHECK(!pEn(TRUE) && (DWORD)pLastNt() == 0xC0000002u, "x64 Wow64Enable nt");
#else
            CHECK(ok && pRev(oldv), "i386 Wow64Disable/Revert ok");
            CHECK(!pDis(NULL) && GetLastError() == ERROR_NOACCESS && (DWORD)pLastNt() == 0xC0000005u,
                  "i386 Wow64Disable(NULL) -> STATUS_ACCESS_VIOLATION gle=%lu nt=%#lx",
                  (unsigned long)GetLastError(), (unsigned long)pLastNt());
#endif
        }
    }
    if (bad_page) VirtualFree(bad_page, 0, MEM_RELEASE);

    /* VariantClear / VariantCopy / SafeArrayCreateVector */
    VARIANT v1, v2;
    VariantInit(&v1); VariantInit(&v2);
    v1.vt = VT_I4; v1.lVal = 42;
    CHECK(VariantCopy(&v2, &v1) == S_OK && v2.vt == VT_I4 && v2.lVal == 42, "VariantCopy VT_I4");
    CHECK(VariantClear(&v2) == S_OK && v2.vt == VT_EMPTY, "VariantClear VT_I4");
    v1.vt = VT_BSTR; v1.bstrVal = SysAllocString(L"Titania");
    CHECK(VariantCopy(&v2, &v1) == S_OK && v2.vt == VT_BSTR && wcscmp(v2.bstrVal, L"Titania") == 0, "VariantCopy VT_BSTR");
    CHECK(VariantClear(&v1) == S_OK && VariantClear(&v2) == S_OK, "VariantClear VT_BSTR");
    SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, 0, 8);
    CHECK(sa != NULL && SafeArrayGetDim(sa) == 1 && SafeArrayGetElemsize(sa) == 4, "SafeArrayCreateVector");
    if (sa) {
        v1.vt = VT_ARRAY | VT_I4; v1.parray = sa;
        CHECK(VariantCopy(&v2, &v1) == S_OK && v2.vt == (VT_ARRAY | VT_I4) && v2.parray != sa, "VariantCopy SAFEARRAY");
        CHECK(VariantClear(&v1) == S_OK && VariantClear(&v2) == S_OK, "VariantClear SAFEARRAY");
    }
    v1.vt = 15; /* invalid VARTYPE */
    CHECK(VariantClear(&v1) == DISP_E_BADVARTYPE, "VariantClear invalid VT");

    /* SetFilePointer / GetFileSize */
    char tmpdir[MAX_PATH], tmpf[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    GetTempFileNameA(tmpdir, "h5t", 0, tmpf);
    HANDLE fh = CreateFileA(tmpf, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE, "CreateFileA temp");
    if (fh != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(fh, "0123456789ABCDEF", 16, &wr, NULL);
        DWORD hi = 99;
        DWORD sz = GetFileSize(fh, &hi);
        CHECK(sz == 16 && hi == 0, "GetFileSize=%lu hi=%lu", (unsigned long)sz, (unsigned long)hi);
        LONG phi = 0;
        DWORD pos = SetFilePointer(fh, 5, &phi, FILE_BEGIN);
        CHECK(pos == 5 && phi == 0, "SetFilePointer=%lu", (unsigned long)pos);
        CloseHandle(fh);
    }
    DeleteFileA(tmpf);

    /* User32: GetPropA/SetPropA/RemovePropA, SetCursor/ShowCursor/GetCursor, MapVirtualKeyA/ExA, PostThreadMessage */
    HWND hw = CreateWindowExA(0, "STATIC", "h5prop", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(hw != NULL, "prop hwnd");
    if (hw) {
        CHECK(SetPropA(hw, "ShortProp", (HANDLE)(uintptr_t)0x1111) != 0, "SetPropA short");
        CHECK(GetPropA(hw, "shortprop") == (HANDLE)(uintptr_t)0x1111, "GetPropA case-insensitive");
        CHECK(RemovePropA(hw, "SHORTPROP") == (HANDLE)(uintptr_t)0x1111, "RemovePropA short");
        CHECK(GetPropA(hw, "ShortProp") == NULL, "GetPropA after remove");

        char longname[200];
        memset(longname, 'P', 180); longname[180] = 0;
        CHECK(SetPropA(hw, longname, (HANDLE)(uintptr_t)0x2222) != 0, "SetPropA >128");
        CHECK(GetPropA(hw, longname) == (HANDLE)(uintptr_t)0x2222, "GetPropA >128");
        CHECK(RemovePropA(hw, longname) == (HANDLE)(uintptr_t)0x2222, "RemovePropA >128");

        CHECK(SetPropA(hw, (LPCSTR)(uintptr_t)42, (HANDLE)(uintptr_t)0x3333) != 0, "SetPropA atom");
        CHECK(GetPropA(hw, (LPCSTR)(uintptr_t)42) == (HANDLE)(uintptr_t)0x3333, "GetPropA atom");
        CHECK(RemovePropA(hw, (LPCSTR)(uintptr_t)42) == (HANDLE)(uintptr_t)0x3333, "RemovePropA atom");
        DestroyWindow(hw);
    }

    HCURSOR cur1 = LoadCursorA(NULL, IDC_ARROW);
    HCURSOR cur2 = LoadCursorA(NULL, IDC_IBEAM);
    SetCursor(cur1);
    CHECK(GetCursor() == cur1, "GetCursor == IDC_ARROW");
    CHECK(SetCursor(cur1) == cur1 && GetCursor() == cur1, "SetCursor repeat same");
    CHECK(SetCursor(cur2) == cur1 && GetCursor() == cur2, "SetCursor switch");
    int sc0 = ShowCursor(FALSE);
    int sc1 = ShowCursor(TRUE);
    CHECK(sc1 == sc0 + 1, "ShowCursor delta %d -> %d", sc0, sc1);

    /* 2-thread AttachThreadInput + TLS GetCursor invalidation */
    {
        struct cursor_sync_s {
            HANDLE ev_ready, ev_check;
            HCURSOR cur_init, cur_seen;
            DWORD tid_b;
        };
        /* thread proc declared below via helper */
        extern DWORD WINAPI cursor_attach_thread_b(LPVOID param);
        struct cursor_sync_s cs;
        cs.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        cs.ev_check = CreateEventW(NULL, TRUE, FALSE, NULL);
        cs.cur_init = cur1;
        cs.cur_seen = NULL;
        cs.tid_b = 0;
        HANDLE th = CreateThread(NULL, 0, cursor_attach_thread_b, &cs, 0, &cs.tid_b);
        CHECK(th != NULL, "CreateThread cursor_attach_thread_b");
        if (th) {
            CHECK(WaitForSingleObject(cs.ev_ready, 5000) == WAIT_OBJECT_0, "thread B ready");
            HCURSOR cur_hand = LoadCursorA(NULL, IDC_HAND);
            CHECK(AttachThreadInput(GetCurrentThreadId(), cs.tid_b, TRUE) != 0, "AttachThreadInput TRUE");
            SetCursor(cur_hand);
            CHECK(GetCursor() == cur_hand, "thread A GetCursor == IDC_HAND");
            SetEvent(cs.ev_check);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "thread B exit");
            CHECK(cs.cur_seen == cur_hand, "thread B GetCursor after AttachThreadInput+SetCursor: got=%p want=%p",
                  (void *)cs.cur_seen, (void *)cur_hand);
            AttachThreadInput(GetCurrentThreadId(), cs.tid_b, FALSE);
            CloseHandle(th);
        }
        CloseHandle(cs.ev_ready);
        CloseHandle(cs.ev_check);
    }

    CHECK(MapVirtualKeyA('A', MAPVK_VK_TO_CHAR) == 'A', "MapVirtualKeyA('A')");
    CHECK(MapVirtualKeyW('A', MAPVK_VK_TO_CHAR) == 'A', "MapVirtualKeyW('A')");

    /* PostThreadMessageW/A to self */
    MSG msg;
    PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE); /* ensure queue exists */
    CHECK(PostThreadMessageW(GetCurrentThreadId(), WM_USER + 77, 11, 22) != 0, "PostThreadMessageW self");
    CHECK(PostThreadMessageA(GetCurrentThreadId(), WM_USER + 78, 33, 44) != 0, "PostThreadMessageA self");
    CHECK(PeekMessageW(&msg, NULL, WM_USER + 77, WM_USER + 78, PM_REMOVE) && msg.message == WM_USER + 77 && msg.wParam == 11, "Peek posted W");
    CHECK(PeekMessageW(&msg, NULL, WM_USER + 77, WM_USER + 78, PM_REMOVE) && msg.message == WM_USER + 78 && msg.wParam == 33, "Peek posted A");

    /* GDI: SelectObject, SetBkMode, SetTextColor, SetBkColor, SelectPalette (change + repeat no-op fast path) */
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (dc) {
        HBRUSH br1 = CreateSolidBrush(RGB(10, 20, 30));
        HBRUSH br2 = CreateSolidBrush(RGB(40, 50, 60));
        HGDIOBJ oldb = SelectObject(dc, br1);
        CHECK(oldb != NULL, "SelectObject br1");
        CHECK(SelectObject(dc, br1) == br1, "SelectObject br1 repeat no-op");
        CHECK(SelectObject(dc, br2) == br1, "SelectObject br2 switch");
        CHECK(SelectObject(dc, oldb) == br2, "SelectObject restore");

        int om = SetBkMode(dc, TRANSPARENT);
        CHECK(om != 0 && GetBkMode(dc) == TRANSPARENT, "SetBkMode TRANSPARENT");
        CHECK(SetBkMode(dc, TRANSPARENT) == TRANSPARENT, "SetBkMode repeat no-op");
        CHECK(SetBkMode(dc, OPAQUE) == TRANSPARENT && GetBkMode(dc) == OPAQUE, "SetBkMode OPAQUE");

        COLORREF otc = SetTextColor(dc, RGB(1, 2, 3));
        CHECK(otc != CLR_INVALID && GetTextColor(dc) == RGB(1, 2, 3), "SetTextColor");
        CHECK(SetTextColor(dc, RGB(1, 2, 3)) == RGB(1, 2, 3), "SetTextColor repeat no-op");
        COLORREF obc = SetBkColor(dc, RGB(4, 5, 6));
        CHECK(obc != CLR_INVALID && GetBkColor(dc) == RGB(4, 5, 6), "SetBkColor");
        CHECK(SetBkColor(dc, RGB(4, 5, 6)) == RGB(4, 5, 6), "SetBkColor repeat no-op");

        HPALETTE pal = (HPALETTE)GetStockObject(DEFAULT_PALETTE);
        CHECK(SelectPalette(dc, pal, FALSE) == pal, "SelectPalette default");
        CHECK(SelectPalette(dc, pal, FALSE) == pal, "SelectPalette repeat no-op");

        /* GDI text factored cores: GetTextMetricsA/W, DrawTextExA/W, GetGlyphIndicesA/W */
        TEXTMETRICA tma; TEXTMETRICW tmw;
        CHECK(GetTextMetricsW(dc, &tmw) && GetTextMetricsA(dc, &tma) && tma.tmHeight == tmw.tmHeight, "GetTextMetricsA/W");
        RECT rc = { 0, 0, 200, 40 };
        CHECK(DrawTextExA(dc, (LPSTR)"&Hello", -1, &rc, DT_CALCRECT, NULL) > 0, "DrawTextExA");
        WORD giA[4] = {0}, giW[4] = {0};
        CHECK(GetGlyphIndicesA(dc, "Test", 4, giA, 0) == 4 &&
              GetGlyphIndicesW(dc, L"Test", 4, giW, 0) == 4 &&
              memcmp(giA, giW, sizeof(giA)) == 0, "GetGlyphIndicesA/W match");

        DeleteObject(br1);
        DeleteObject(br2);
        DeleteDC(dc);
    }

    /* XInputGetKeystroke / XInputSetState fast paths */
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    if (xi) {
        typedef DWORD (WINAPI *xiks_t)(DWORD, DWORD, void *);
        typedef DWORD (WINAPI *xiss_t)(DWORD, void *);
        xiks_t pKS = (xiks_t)GetProcAddress(xi, "XInputGetKeystroke");
        xiss_t pSS = (xiss_t)GetProcAddress(xi, "XInputSetState");
        CHECK(pKS && pSS, "XInputGetKeystroke/SetState");
        if (pKS) {
            BYTE ks[16];
            CHECK(pKS(0, 0, NULL) == ERROR_BAD_ARGUMENTS, "XInputGetKeystroke NULL");
            CHECK(pKS(5, 0, ks) == ERROR_BAD_ARGUMENTS, "XInputGetKeystroke idx=5");
            DWORD r0 = pKS(0, 0, ks);
            CHECK(r0 == ERROR_DEVICE_NOT_CONNECTED || r0 == ERROR_EMPTY, "XInputGetKeystroke(0)=%lu", (unsigned long)r0);
            DWORD rff = pKS(0xFF, 0, ks);
            CHECK(rff == ERROR_EMPTY, "XInputGetKeystroke(0xFF)=%lu", (unsigned long)rff);
        }
        if (pSS) {
            WORD vib[2] = { 0, 0 };
            CHECK(pSS(0, NULL) == ERROR_BAD_ARGUMENTS, "XInputSetState NULL");
            CHECK(pSS(4, vib) == ERROR_BAD_ARGUMENTS, "XInputSetState idx=4");
            DWORD rs = pSS(0, vib);
            CHECK(rs == ERROR_DEVICE_NOT_CONNECTED || rs == ERROR_SUCCESS, "XInputSetState(0)=%lu", (unsigned long)rs);
        }
    }
}

/* ================================================================== 5. MSI lazy PK sort */
static void test_msi_lazy_pk_sort(void)
{
    HMODULE msi = LoadLibraryA("msi.dll");
    CHECK(msi != NULL, "msi.dll");
    if (!msi) return;

    typedef UINT (WINAPI *open_db_t)(LPCWSTR, LPCWSTR, MSIHANDLE *);
    typedef UINT (WINAPI *open_view_t)(MSIHANDLE, LPCWSTR, MSIHANDLE *);
    typedef UINT (WINAPI *view_exec_t)(MSIHANDLE, MSIHANDLE);
    typedef UINT (WINAPI *view_fetch_t)(MSIHANDLE, MSIHANDLE *);
    typedef UINT (WINAPI *view_mod_t)(MSIHANDLE, MSIMODIFY, MSIHANDLE);
    typedef MSIHANDLE (WINAPI *create_rec_t)(UINT);
    typedef UINT (WINAPI *set_int_t)(MSIHANDLE, UINT, int);
    typedef UINT (WINAPI *set_str_t)(MSIHANDLE, UINT, LPCWSTR);
    typedef int  (WINAPI *get_int_t)(MSIHANDLE, UINT);
    typedef UINT (WINAPI *commit_t)(MSIHANDLE);
    typedef UINT (WINAPI *export_t)(MSIHANDLE, LPCWSTR, LPCWSTR, LPCWSTR);
    typedef UINT (WINAPI *close_h_t)(MSIHANDLE);

    open_db_t    pOpenDb    = (open_db_t)GetProcAddress(msi, "MsiOpenDatabaseW");
    open_view_t  pOpenView  = (open_view_t)GetProcAddress(msi, "MsiDatabaseOpenViewW");
    view_exec_t  pExec      = (view_exec_t)GetProcAddress(msi, "MsiViewExecute");
    view_fetch_t pFetch     = (view_fetch_t)GetProcAddress(msi, "MsiViewFetch");
    view_mod_t   pMod       = (view_mod_t)GetProcAddress(msi, "MsiViewModify");
    create_rec_t pCreateRec = (create_rec_t)GetProcAddress(msi, "MsiCreateRecord");
    set_int_t    pSetInt    = (set_int_t)GetProcAddress(msi, "MsiRecordSetInteger");
    set_str_t    pSetStr    = (set_str_t)GetProcAddress(msi, "MsiRecordSetStringW");
    get_int_t    pGetInt    = (get_int_t)GetProcAddress(msi, "MsiRecordGetInteger");
    commit_t     pCommit    = (commit_t)GetProcAddress(msi, "MsiDatabaseCommit");
    export_t     pExport    = (export_t)GetProcAddress(msi, "MsiDatabaseExportW");
    close_h_t    pClose     = (close_h_t)GetProcAddress(msi, "MsiCloseHandle");
    CHECK(pOpenDb && pOpenView && pExec && pFetch && pMod && pCreateRec && pSetInt && pSetStr && pGetInt && pCommit && pExport && pClose,
          "msi.dll exports");
    if (!pOpenDb || !pOpenView || !pExec || !pFetch || !pMod || !pCreateRec || !pSetInt || !pSetStr || !pGetInt || !pCommit || !pExport || !pClose)
        return;

    WCHAR tmpdir[MAX_PATH], dbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    GetTempFileNameW(tmpdir, L"h5m", 0, dbpath);
    DeleteFileW(dbpath);

    MSIHANDLE db = 0;
    UINT r = pOpenDb(dbpath, (LPCWSTR)MSIDBOPEN_CREATEDIRECT, &db);
    CHECK(r == ERROR_SUCCESS && db != 0, "MsiOpenDatabaseW create r=%u", r);
    if (r != ERROR_SUCCESS) return;

    MSIHANDLE v = 0;
    CHECK(pOpenView(db, L"CREATE TABLE `Items` (`Id` SHORT NOT NULL, `Val` CHAR(32) PRIMARY KEY `Id`)", &v) == ERROR_SUCCESS &&
          pExec(v, 0) == ERROR_SUCCESS, "CREATE TABLE Items");
    pClose(v);

    /* Insert 200 rows in reverse / scrambled non-PK order */
    CHECK(pOpenView(db, L"INSERT INTO `Items` (`Id`, `Val`) VALUES (?, ?)", &v) == ERROR_SUCCESS, "open INSERT view");
    for (int i = 0; i < 200; i++) {
        int id = ((i * 73) % 200) + 1; /* bijection on 1..200 in scrambled order */
        MSIHANDLE rec = pCreateRec(2);
        pSetInt(rec, 1, id);
        WCHAR val[32];
        wsprintfW(val, L"v%d", id);
        pSetStr(rec, 2, val);
        CHECK(pExec(v, rec) == ERROR_SUCCESS, "INSERT id=%d", id);
        pClose(rec);
    }
    pClose(v);

    /* Delete some rows via SQL DELETE */
    CHECK(pOpenView(db, L"DELETE FROM `Items` WHERE `Id` = 10", &v) == ERROR_SUCCESS &&
          pExec(v, 0) == ERROR_SUCCESS, "DELETE id=10");
    pClose(v);

    /* Delete via MsiViewModify(MSIMODIFY_DELETE) exercising Table::remove_row */
    CHECK(pOpenView(db, L"SELECT `Id`, `Val` FROM `Items` WHERE `Id` = 20", &v) == ERROR_SUCCESS &&
          pExec(v, 0) == ERROR_SUCCESS, "SELECT id=20");
    MSIHANDLE delrec = 0;
    CHECK(pFetch(v, &delrec) == ERROR_SUCCESS &&
          pMod(v, MSIMODIFY_DELETE, delrec) == ERROR_SUCCESS, "MSIMODIFY_DELETE id=20");
    pClose(delrec);
    pClose(v);

    /* Unordered SELECT must return rows in ascending PK order! */
    CHECK(pOpenView(db, L"SELECT `Id`, `Val` FROM `Items`", &v) == ERROR_SUCCESS &&
          pExec(v, 0) == ERROR_SUCCESS, "SELECT * Items");
    int count = 0, prev_id = 0;
    MSIHANDLE rec = 0;
    while (pFetch(v, &rec) == ERROR_SUCCESS) {
        int id = pGetInt(rec, 1);
        CHECK(id > prev_id && id != 10 && id != 20, "PK order id=%d prev=%d", id, prev_id);
        prev_id = id;
        count++;
        pClose(rec);
    }
    CHECK(count == 198, "expected 198 rows, got %d", count);
    pClose(v);

    /* Out-of-order inserts followed directly by MsiDatabaseExportW (no prior SELECT!) must export in ascending PK order */
    CHECK(pOpenView(db, L"CREATE TABLE `ExpItems` (`Id` SHORT NOT NULL, `Val` CHAR(32) PRIMARY KEY `Id`)", &v) == ERROR_SUCCESS &&
          pExec(v, 0) == ERROR_SUCCESS, "CREATE TABLE ExpItems");
    pClose(v);
    CHECK(pOpenView(db, L"INSERT INTO `ExpItems` (`Id`, `Val`) VALUES (2, 'b')", &v) == ERROR_SUCCESS &&
          pExec(v, 0) == ERROR_SUCCESS, "INSERT ExpItems (2,b)");
    pClose(v);
    CHECK(pOpenView(db, L"INSERT INTO `ExpItems` (`Id`, `Val`) VALUES (1, 'a')", &v) == ERROR_SUCCESS &&
          pExec(v, 0) == ERROR_SUCCESS, "INSERT ExpItems (1,a)");
    pClose(v);
    CHECK(pOpenView(db, L"INSERT INTO `ExpItems` (`Id`, `Val`) VALUES (3, 'c')", &v) == ERROR_SUCCESS &&
          pExec(v, 0) == ERROR_SUCCESS, "INSERT ExpItems (3,c)");
    pClose(v);

    {
        WCHAR expdir[MAX_PATH], expfile[MAX_PATH];
        GetTempPathW(MAX_PATH, expdir);
        wsprintfW(expfile, L"%sexp_h5_1.idt", expdir);
        DeleteFileW(expfile);
        CHECK(pExport(db, L"ExpItems", expdir, L"exp_h5_1.idt") == ERROR_SUCCESS, "MsiDatabaseExportW #1");
        HANDLE ef = CreateFileW(expfile, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(ef != INVALID_HANDLE_VALUE, "open exported idt #1");
        if (ef != INVALID_HANDLE_VALUE) {
            char buf[512];
            DWORD rd = 0;
            memset(buf, 0, sizeof(buf));
            ReadFile(ef, buf, sizeof(buf) - 1, &rd, NULL);
            CloseHandle(ef);
            char *p1 = strstr(buf, "1\ta");
            char *p2 = strstr(buf, "2\tb");
            char *p3 = strstr(buf, "3\tc");
            CHECK(p1 && p2 && p3 && p1 < p2 && p2 < p3,
                  "MsiDatabaseExportW #1 PK order: got:\n%s", buf);
        }
        DeleteFileW(expfile);

        /* Delete Id=1 via MSIMODIFY_DELETE (triggers swap-pop dirty) + insert Id=0, then export directly without SELECT */
        CHECK(pOpenView(db, L"SELECT `Id`, `Val` FROM `ExpItems` WHERE `Id` = 1", &v) == ERROR_SUCCESS &&
              pExec(v, 0) == ERROR_SUCCESS, "SELECT ExpItems id=1");
        MSIHANDLE dr = 0;
        CHECK(pFetch(v, &dr) == ERROR_SUCCESS && pMod(v, MSIMODIFY_DELETE, dr) == ERROR_SUCCESS, "MSIMODIFY_DELETE ExpItems id=1");
        pClose(dr);
        pClose(v);
        CHECK(pOpenView(db, L"INSERT INTO `ExpItems` (`Id`, `Val`) VALUES (0, 'z')", &v) == ERROR_SUCCESS &&
              pExec(v, 0) == ERROR_SUCCESS, "INSERT ExpItems (0,z)");
        pClose(v);

        wsprintfW(expfile, L"%sexp_h5_2.idt", expdir);
        DeleteFileW(expfile);
        CHECK(pExport(db, L"ExpItems", expdir, L"exp_h5_2.idt") == ERROR_SUCCESS, "MsiDatabaseExportW #2");
        ef = CreateFileW(expfile, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(ef != INVALID_HANDLE_VALUE, "open exported idt #2");
        if (ef != INVALID_HANDLE_VALUE) {
            char buf[512];
            DWORD rd = 0;
            memset(buf, 0, sizeof(buf));
            ReadFile(ef, buf, sizeof(buf) - 1, &rd, NULL);
            CloseHandle(ef);
            char *p0 = strstr(buf, "0\tz");
            char *p2 = strstr(buf, "2\tb");
            char *p3 = strstr(buf, "3\tc");
            CHECK(p0 && p2 && p3 && !strstr(buf, "1\ta") && p0 < p2 && p2 < p3,
                  "MsiDatabaseExportW #2 post-delete PK order: got:\n%s", buf);
        }
        DeleteFileW(expfile);
    }

    /* Insert one more out-of-order row right before Commit & verify persisted PK order after reopen */
    CHECK(pOpenView(db, L"INSERT INTO `Items` (`Id`, `Val`) VALUES (10, 'readded')", &v) == ERROR_SUCCESS &&
          pExec(v, 0) == ERROR_SUCCESS, "re-INSERT id=10");
    pClose(v);
    CHECK(pCommit(db) == ERROR_SUCCESS, "MsiDatabaseCommit");
    pClose(db);

    db = 0;
    CHECK(pOpenDb(dbpath, (LPCWSTR)MSIDBOPEN_READONLY, &db) == ERROR_SUCCESS && db != 0, "reopen MSI");
    if (db) {
        CHECK(pOpenView(db, L"SELECT `Id` FROM `Items`", &v) == ERROR_SUCCESS &&
              pExec(v, 0) == ERROR_SUCCESS, "reopen SELECT");
        count = 0; prev_id = 0;
        while (pFetch(v, &rec) == ERROR_SUCCESS) {
            int id = pGetInt(rec, 1);
            CHECK(id > prev_id, "persisted PK order id=%d prev=%d", id, prev_id);
            prev_id = id; count++;
            pClose(rec);
        }
        CHECK(count == 199, "persisted count=%d", count);
        pClose(v);
        pClose(db);
    }
    DeleteFileW(dbpath);
}

/* ================================================================== 6. XAudio2 voice/send/destroy churn */
static void test_xaudio2_churn(void)
{
    HMODULE xa = LoadLibraryA("xaudio2_9.dll");
    CHECK(xa != NULL, "xaudio2_9.dll");
    if (!xa) return;

    typedef HRESULT (WINAPI *xa2_create_t)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
    xa2_create_t pCreate = (xa2_create_t)GetProcAddress(xa, "XAudio2Create");
    CHECK(pCreate != NULL, "XAudio2Create");
    if (!pCreate) return;

    IXAudio2 *eng = NULL;
    HRESULT hr = pCreate(&eng, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(SUCCEEDED(hr) && eng != NULL, "XAudio2Create hr=%#lx", (unsigned long)hr);
    if (!eng) return;

    IXAudio2MasteringVoice *master = NULL;
    hr = IXAudio2_CreateMasteringVoice(eng, &master, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects);
    CHECK(SUCCEEDED(hr) && master != NULL, "CreateMasteringVoice hr=%#lx", (unsigned long)hr);
    if (!master) { IXAudio2_Release(eng); return; }

    IXAudio2SubmixVoice *sub = NULL;
    hr = IXAudio2_CreateSubmixVoice(eng, &sub, 2, 48000, 0, 0, NULL, NULL);
    CHECK(SUCCEEDED(hr) && sub != NULL, "CreateSubmixVoice hr=%#lx", (unsigned long)hr);

    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof(wf));
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 48000;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 48000 * 4;

    XAUDIO2_SEND_DESCRIPTOR sd = { 0, (IXAudio2Voice *)sub };
    XAUDIO2_VOICE_SENDS sends = { 1, &sd };
    XAUDIO2_VOICE_SENDS empty_sends = { 0, NULL };

    /* Create 64 source voices sending to submix, verify send_refcount blocks premature submix destroy,
     * swap sends / destroy in scrambled order (testing voice_idx swap-pop + send_refcount decrement) */
    IXAudio2SourceVoice *srcs[64];
    memset(srcs, 0, sizeof(srcs));
    for (int i = 0; i < 64; i++) {
        hr = IXAudio2_CreateSourceVoice(eng, &srcs[i], &wf, 0, 2.0f, NULL, sub ? &sends : NULL, NULL);
        CHECK(SUCCEEDED(hr) && srcs[i] != NULL, "CreateSourceVoice[%d] hr=%#lx", i, (unsigned long)hr);
    }
    /* Re-target half to empty sends, then destroy in scrambled order */
    for (int i = 0; i < 32; i++) {
        if (srcs[i]) CHECK(IXAudio2SourceVoice_SetOutputVoices(srcs[i], &empty_sends) == S_OK, "clear sends[%d]", i);
    }
    /* Remaining 32 still send to sub: sub->DestroyVoice() must be ignored (voice stays valid) */
    if (sub) {
        IXAudio2SubmixVoice_DestroyVoice(sub);
        XAUDIO2_VOICE_DETAILS det;
        memset(&det, 0, sizeof(det));
        IXAudio2SubmixVoice_GetVoiceDetails(sub, &det);
        CHECK(det.InputChannels == 2 && det.InputSampleRate == 48000, "submix survived blocked DestroyVoice");
    }
    /* Destroy all 64 sources in scrambled order to exercise VoiceList::swap_pop thoroughly */
    for (int i = 0; i < 64; i++) {
        int idx = (i * 29) & 63;
        if (srcs[idx]) { IXAudio2SourceVoice_DestroyVoice(srcs[idx]); srcs[idx] = NULL; }
    }
    /* Now send_refcount == 0: submix and master destroy cleanly */
    if (sub) IXAudio2SubmixVoice_DestroyVoice(sub);

    /* Rollback target-voice destroy liveness test (pins VoiceList::contains against freed Voice* UAF):
     * source voice has an XAPO that succeeds at 48000 Hz, and when relocked at 44100 Hz during
     * SetOutputVoices(&sub44), destroys sub48 (while Engine::lock is dropped!) and fails LockForProcess,
     * forcing SetOutputVoices rollback to call en->alive(sub48) on the freed Voice*! */
    {
        extern IXAPO *xa2_make_rollback_xapo(IXAudio2SubmixVoice **victim_slot, LONG *destroyed_flag);
        IXAudio2SubmixVoice *sub48 = NULL, *sub44 = NULL;
        CHECK(SUCCEEDED(IXAudio2_CreateSubmixVoice(eng, &sub48, 2, 48000, 0, 0, NULL, NULL)) && sub48, "create sub48");
        CHECK(SUCCEEDED(IXAudio2_CreateSubmixVoice(eng, &sub44, 2, 44100, 0, 0, NULL, NULL)) && sub44, "create sub44");
        if (sub48 && sub44) {
            IXAudio2SubmixVoice *victim = sub48;
            LONG victim_destroyed = 0;
            IXAPO *xapo = xa2_make_rollback_xapo(&victim, &victim_destroyed);
            XAUDIO2_EFFECT_DESCRIPTOR ed = { (IUnknown *)xapo, TRUE, 2 };
            XAUDIO2_EFFECT_CHAIN chain = { 1, &ed };
            XAUDIO2_SEND_DESCRIPTOR sd48 = { 0, (IXAudio2Voice *)sub48 };
            XAUDIO2_VOICE_SENDS vs48 = { 1, &sd48 };
            XAUDIO2_SEND_DESCRIPTOR sd44 = { 0, (IXAudio2Voice *)sub44 };
            XAUDIO2_VOICE_SENDS vs44 = { 1, &sd44 };
            IXAudio2SourceVoice *sv = NULL;
            hr = IXAudio2_CreateSourceVoice(eng, &sv, &wf, 0, 2.0f, NULL, &vs48, &chain);
            CHECK(SUCCEEDED(hr) && sv != NULL, "CreateSourceVoice with rollback XAPO hr=%#lx", (unsigned long)hr);
            if (sv) {
                /* Triggers off-lock LockForProcess(44100) -> destroys sub48 -> returns E_FAIL ->
                 * rollback calls en->alive(freed_sub48) via VoiceList::contains without UAF! */
                hr = IXAudio2SourceVoice_SetOutputVoices(sv, &vs44);
                CHECK(FAILED(hr) && victim_destroyed == 1 && victim == NULL,
                      "SetOutputVoices rollback after victim destroy hr=%#lx destroyed=%ld",
                      (unsigned long)hr, (long)victim_destroyed);
                IXAudio2SourceVoice_DestroyVoice(sv);
            }
            if (victim) IXAudio2SubmixVoice_DestroyVoice(victim);
            IXAudio2SubmixVoice_DestroyVoice(sub44);
        }
    }

    IXAudio2MasteringVoice_DestroyVoice(master);
    IXAudio2_Release(eng);
}

/* Helper thread for 2-thread AttachThreadInput + TLS GetCursor invalidation test */
struct cursor_sync_helper_s {
    HANDLE ev_ready, ev_check;
    HCURSOR cur_init, cur_seen;
    DWORD tid_b;
};
DWORD WINAPI cursor_attach_thread_b(LPVOID param)
{
    struct cursor_sync_helper_s *cs = (struct cursor_sync_helper_s *)param;
    MSG m;
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    SetCursor(cs->cur_init);
    (void)GetCursor();
    (void)GetCursor(); /* warm TLS tls_cursor */
    SetEvent(cs->ev_ready);
    WaitForSingleObject(cs->ev_check, 5000);
    cs->cur_seen = GetCursor();
    return 0;
}

/* Minimal XAPO for XAudio2 SetOutputVoices rollback UAF test */
typedef struct {
    IXAPO iface;
    IXAudio2SubmixVoice **victim_slot;
    LONG *destroyed_flag;
} RollbackXapo;

static HRESULT WINAPI rx_qi(IXAPO *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IXAPO)) { *out = This; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rx_ref(IXAPO *This) { (void)This; return 1; }
static HRESULT WINAPI rx_props(IXAPO *This, XAPO_REGISTRATION_PROPERTIES **p)
{
    (void)This;
    *p = (XAPO_REGISTRATION_PROPERTIES *)CoTaskMemAlloc(sizeof **p);
    memset(*p, 0, sizeof **p);
    (*p)->Flags = XAPO_FLAG_INPLACE_REQUIRED | XAPO_FLAG_CHANNELS_MUST_MATCH;
    (*p)->MinInputBufferCount = (*p)->MaxInputBufferCount = 1;
    (*p)->MinOutputBufferCount = (*p)->MaxOutputBufferCount = 1;
    return S_OK;
}
static HRESULT WINAPI rx_fmt(IXAPO *This, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **c)
{ (void)This; (void)a; (void)b; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI rx_init(IXAPO *This, const void *d, UINT32 n) { (void)This; (void)d; (void)n; return S_OK; }
static void WINAPI rx_reset(IXAPO *This) { (void)This; }
static HRESULT WINAPI rx_lock(IXAPO *This, UINT32 ni, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *in,
                              UINT32 no, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *out)
{
    RollbackXapo *r = (RollbackXapo *)This;
    (void)no; (void)out;
    if (ni == 1 && in && in->pFormat && in->pFormat->nSamplesPerSec == 44100) {
        if (r->victim_slot && *r->victim_slot) {
            IXAudio2SubmixVoice *v = *r->victim_slot;
            *r->victim_slot = NULL;
            IXAudio2SubmixVoice_DestroyVoice(v);
            if (r->destroyed_flag) *r->destroyed_flag = 1;
        }
        return E_FAIL;
    }
    return S_OK;
}
static void WINAPI rx_unlock(IXAPO *This) { (void)This; }
static void WINAPI rx_proc(IXAPO *This, UINT32 ni, const XAPO_PROCESS_BUFFER_PARAMETERS *in,
                           UINT32 no, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL en)
{ (void)This; (void)ni; (void)no; (void)en; if (in && out) out->ValidFrameCount = in->ValidFrameCount; }
static UINT32 WINAPI rx_calc(IXAPO *This, UINT32 n) { (void)This; return n; }

static IXAPOVtbl g_rx_vtbl = {
    rx_qi, rx_ref, rx_ref, rx_props, rx_fmt, rx_fmt, rx_init, rx_reset, rx_lock, rx_unlock, rx_proc, rx_calc, rx_calc
};
static RollbackXapo g_rx_inst;

IXAPO *xa2_make_rollback_xapo(IXAudio2SubmixVoice **victim_slot, LONG *destroyed_flag)
{
    g_rx_inst.iface.lpVtbl = &g_rx_vtbl;
    g_rx_inst.victim_slot = victim_slot;
    g_rx_inst.destroyed_flag = destroyed_flag;
    return &g_rx_inst.iface;
}

int main(void)
{
    test_toolbar_step_bounds();
    test_cryptxml_utf8_base64();
    test_msvcrt_hot();
    test_hot_win32_paths();
    test_msi_lazy_pk_sort();
    test_xaudio2_churn();

    if (g_fails == 0) {
        printf("TEST_HUNT5_HOT_MISC OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_HUNT5_HOT_MISC FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
