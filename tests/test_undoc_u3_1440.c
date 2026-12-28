/*
 * Regression test for Undocumented API Wave U3 (Win11 10.0.26100 oracle parity):
 *   1. #11 iertutil!FastMimeLookupKnownType (@4) & FastMimeGetFileExtension (@20 ANSI)
 *   2. #12 iertutil!UriFromHostAndScheme (@32 8-arg)
 *   3. #13 bcp47langs!Bcp47BufferFromLcid (@12 by-value DWORD cchBuf, minimal tags, truncation)
 *   4. #10 windows.networking.connectivity!TeredoExtAcquireTeredoConsumerHandle (@8) & Release (@4)
 *   5. #95d rasapi32!RasRegisterEntryChangeNotification (@24 swapped dwFlags/pfnCallback, 623, callback+inotify)
 *   6. #63 wevtapi!EvtIntCreateBinXMLFromCustomXML (@32 8-arg returning DWORD error, no GLE clobber)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

#ifdef __i386__
/* Measure exact i386 __stdcall callee stack pop (@N) while keeping caller ESP intact. */
__attribute__((noinline, noipa))
static DWORD call8_pop_i386(void *fn, DWORD a1, DWORD a2, DWORD a3, DWORD a4,
                            DWORD a5, DWORD a6, DWORD a7, DWORD a8, int *out_pop)
{
    DWORD args[8] = { a1, a2, a3, a4, a5, a6, a7, a8 };
    DWORD ret = 0;
    DWORD pop = 0;
    __asm__ __volatile__(
        "pushl %%ebx\n\t"
        "pushl %%esi\n\t"
        "movl %%esp, %%ebx\n\t"
        "andl $-16, %%esp\n\t"
        "subl $32, %%esp\n\t"
        "movl 28(%%ecx), %%eax\n\t" "movl %%eax, 28(%%esp)\n\t"
        "movl 24(%%ecx), %%eax\n\t" "movl %%eax, 24(%%esp)\n\t"
        "movl 20(%%ecx), %%eax\n\t" "movl %%eax, 20(%%esp)\n\t"
        "movl 16(%%ecx), %%eax\n\t" "movl %%eax, 16(%%esp)\n\t"
        "movl 12(%%ecx), %%eax\n\t" "movl %%eax, 12(%%esp)\n\t"
        "movl  8(%%ecx), %%eax\n\t" "movl %%eax,  8(%%esp)\n\t"
        "movl  4(%%ecx), %%eax\n\t" "movl %%eax,  4(%%esp)\n\t"
        "movl  0(%%ecx), %%eax\n\t" "movl %%eax,  0(%%esp)\n\t"
        "movl %%esp, %%esi\n\t"
        "call *%%edx\n\t"
        "movl %%esp, %%edx\n\t"
        "subl %%esi, %%edx\n\t"
        "movl %%ebx, %%esp\n\t"
        "popl %%esi\n\t"
        "popl %%ebx\n\t"
        : "=a"(ret), "=d"(pop)
        : "d"(fn), "c"(args)
        : "memory", "cc"
    );
    if (out_pop) *out_pop = (int)pop;
    return ret;
}
#endif

static void test_iertutil_fastmime_and_uri(void)
{
    HMODULE hiert = LoadLibraryA("iertutil.dll");
    CHECK(hiert != NULL, "LoadLibraryA(iertutil.dll)");
    if (!hiert) return;

    typedef const WCHAR *(WINAPI *fn_lookup_t)(const WCHAR *);
    typedef BOOL (WINAPI *fn_getext_t)(const char *, DWORD, char *, DWORD, DWORD *);
    typedef HRESULT (WINAPI *fn_uhs_t)(const WCHAR *, DWORD, DWORD, DWORD, const WCHAR *, DWORD, DWORD, void **);

    void *rawLookup = (void *)GetProcAddress(hiert, "FastMimeLookupKnownType");
    void *rawGetExt = (void *)GetProcAddress(hiert, "FastMimeGetFileExtension");
    void *rawUhs    = (void *)GetProcAddress(hiert, "UriFromHostAndScheme");
    CHECK(rawLookup && rawGetExt && rawUhs, "iertutil exports present");

    if (rawLookup) {
        fn_lookup_t pLookup = (fn_lookup_t)rawLookup;
#ifdef __i386__
        int pop = -1;
        DWORD r = call8_pop_i386(rawLookup, (DWORD)(uintptr_t)L"text/html", 0, 0, 0, 0, 0, 0, 0, &pop);
        CHECK(pop == 4 && r != 0 && wcscmp((const WCHAR *)(uintptr_t)r, L"text/html") == 0,
              "i386 FastMimeLookupKnownType pop=%d r=0x%lx", pop, (unsigned long)r);
#endif
        SetLastError(0x55aa1234u);
        const WCHAR *m_html = pLookup(L"text/html");
        CHECK(m_html != NULL && wcscmp(m_html, L"text/html") == 0 && GetLastError() == 0x55aa1234u,
              "FastMimeLookupKnownType(text/html)");
        if (m_html) {
            CHECK(pLookup(m_html) == m_html, "FastMimeLookupKnownType pointer-identity fast path");
        }
        const WCHAR *m_semi = pLookup(L"text/html; charset=utf-8");
        CHECK(m_semi != NULL && m_semi == m_html, "FastMimeLookupKnownType strips ;params");
        const WCHAR *m_txt = pLookup(L"text/plain");
        const WCHAR *m_png = pLookup(L"image/png");
        CHECK(m_txt != NULL && wcscmp(m_txt, L"text/plain") == 0, "FastMimeLookupKnownType(text/plain)");
        CHECK(m_png != NULL && wcscmp(m_png, L"image/png") == 0, "FastMimeLookupKnownType(image/png)");
        CHECK(pLookup(L"application/octet-stream") == NULL, "FastMimeLookupKnownType(octet-stream)==NULL");
        CHECK(pLookup(L"no/such-mime") == NULL, "FastMimeLookupKnownType(unknown)==NULL");
        CHECK(pLookup(NULL) == NULL, "FastMimeLookupKnownType(NULL)==NULL guardrail");
    }

    if (rawGetExt) {
        fn_getext_t pGetExt = (fn_getext_t)rawGetExt;
#ifdef __i386__
        int pop = -1;
        DWORD r = call8_pop_i386(rawGetExt, 0, 0, 0, 0, 0, 0, 0, 0, &pop);
        CHECK(pop == 20 && r == 0, "i386 FastMimeGetFileExtension pop=%d r=%lu", pop, (unsigned long)r);
#endif
        char ext[32];
        DWORD out_len = 0x33333333u;
        memset(ext, 'A', sizeof(ext));
        SetLastError(0x55aa1234u);
        CHECK(pGetExt("text/html", 9, ext, sizeof(ext), &out_len) == TRUE &&
              out_len == 4 && strcmp(ext, ".htm") == 0 && GetLastError() == 0x55aa1234u,
              "FastMimeGetFileExtension(text/html) ext=%s len=%lu", ext, (unsigned long)out_len);
        out_len = 0;
        CHECK(pGetExt("text/plain; charset=utf-8", 25, ext, sizeof(ext), &out_len) == TRUE &&
              out_len == 4 && strcmp(ext, ".txt") == 0,
              "FastMimeGetFileExtension(text/plain;...) ext=%s len=%lu", ext, (unsigned long)out_len);
        out_len = 0;
        CHECK(pGetExt("image/png", 9, ext, sizeof(ext), &out_len) == TRUE &&
              out_len == 4 && strcmp(ext, ".png") == 0,
              "FastMimeGetFileExtension(image/png) ext=%s len=%lu", ext, (unsigned long)out_len);
        /* Buffer too small for NUL terminator (needs 5 for ".htm\0") -> FALSE, *pcchExtOut untouched */
        out_len = 0x44444444u;
        CHECK(pGetExt("text/html", 9, ext, 4, &out_len) == FALSE && out_len == 0x44444444u,
              "FastMimeGetFileExtension(short buf) returns FALSE without touching out_len");
        CHECK(pGetExt("application/octet-stream", 24, ext, sizeof(ext), &out_len) == FALSE,
              "FastMimeGetFileExtension(octet-stream)==FALSE");
        CHECK(pGetExt((const char *)L"text/html", 18, ext, sizeof(ext), &out_len) == FALSE,
              "FastMimeGetFileExtension(wide input)==FALSE");
        CHECK(pGetExt(NULL, 0, ext, sizeof(ext), &out_len) == FALSE,
              "FastMimeGetFileExtension(NULL)==FALSE");
    }

    if (rawUhs) {
        fn_uhs_t pUhs = (fn_uhs_t)rawUhs;
#ifdef __i386__
        int pop = -1;
        DWORD r = call8_pop_i386(rawUhs, 0, 0, 0, 0, 0, 0, 0, 0, &pop);
        CHECK(pop == 32 && r == (DWORD)0x80070057u, "i386 UriFromHostAndScheme pop=%d r=0x%08lx", pop, (unsigned long)r);
#endif
        SetLastError(0x55aa1234u);
        CHECK(pUhs(L"sub.example.com", 15, 0, 2, L"http", 4, 0, NULL) == (HRESULT)0x80070057u &&
              GetLastError() == 0x55aa1234u, "UriFromHostAndScheme(NULL ppUri) -> E_INVALIDARG");
        void *u = (void *)(uintptr_t)0x1234u;
        CHECK(pUhs(NULL, 0, 0, 2, L"http", 4, 0, &u) == (HRESULT)0x80070057u && u == NULL,
              "UriFromHostAndScheme(NULL host) -> E_INVALIDARG and nulls out");
        u = NULL;
        HRESULT hr = pUhs(L"sub.example.com:8080", 20, 0, 2, L"http", 4, 0, &u);
        CHECK(hr == S_OK && u != NULL, "UriFromHostAndScheme(http) hr=0x%08lx", (unsigned long)hr);
        if (u) {
            BSTR abs = NULL;
            typedef HRESULT (WINAPI *get_abs_t)(void *, BSTR *);
            void **vt = *(void ***)u;
            ((get_abs_t)vt[7])(u, &abs);
            CHECK(abs != NULL && wcsstr(abs, L"http://sub.example.com:8080") != NULL,
                  "UriFromHostAndScheme abs=%ls", abs ? abs : L"(null)");
            if (abs) SysFreeString(abs);
            ((IUnknown *)u)->lpVtbl->Release((IUnknown *)u);
        }
        u = NULL;
        hr = pUhs(L"example.org", 0, 0, 11 /* HTTPS */, NULL, 0, 0, &u);
        CHECK(hr == S_OK && u != NULL, "UriFromHostAndScheme(dwScheme=HTTPS, pszScheme=NULL) hr=0x%08lx", (unsigned long)hr);
        if (u) {
            BSTR abs = NULL;
            typedef HRESULT (WINAPI *get_abs_t)(void *, BSTR *);
            void **vt = *(void ***)u;
            ((get_abs_t)vt[7])(u, &abs);
            CHECK(abs != NULL && wcsstr(abs, L"https://example.org") != NULL,
                  "UriFromHostAndScheme(HTTPS) abs=%ls", abs ? abs : L"(null)");
            if (abs) SysFreeString(abs);
            ((IUnknown *)u)->lpVtbl->Release((IUnknown *)u);
        }
    }
    FreeLibrary(hiert);
}

static void test_bcp47_buffer_from_lcid(void)
{
    HMODULE hb = LoadLibraryA("bcp47langs.dll");
    CHECK(hb != NULL, "LoadLibraryA(bcp47langs.dll)");
    if (!hb) return;

    typedef HRESULT (WINAPI *fn_buf_t)(DWORD, WCHAR *, DWORD);
    void *raw = (void *)GetProcAddress(hb, "Bcp47BufferFromLcid");
    CHECK(raw != NULL, "Bcp47BufferFromLcid present");
    if (!raw) { FreeLibrary(hb); return; }
    fn_buf_t pBuf = (fn_buf_t)raw;

#ifdef __i386__
    int pop = -1;
    DWORD r = call8_pop_i386(raw, 0, 0, 0, 0, 0, 0, 0, 0, &pop);
    CHECK(pop == 12 && r == (DWORD)0x80070057u, "i386 Bcp47BufferFromLcid pop=%d r=0x%08lx", pop, (unsigned long)r);
#endif

    WCHAR buf[64];
    SetLastError(0x55aa1234u);
    CHECK(pBuf(0x0409, buf, 64) == S_OK && wcscmp(buf, L"en-US") == 0 && GetLastError() == 0x55aa1234u,
          "Bcp47BufferFromLcid(0x0409)=%ls", buf);
    CHECK(pBuf(0x0407, buf, 64) == S_OK && wcscmp(buf, L"de-DE") == 0,
          "Bcp47BufferFromLcid(0x0407)=%ls", buf);
    CHECK(pBuf(0x0411, buf, 64) == S_OK && wcscmp(buf, L"ja") == 0,
          "Bcp47BufferFromLcid(0x0411)=%ls (want minimal ja)", buf);

    /* Short buffer writes truncated NUL-terminated prefix + 0x8007007A */
    memset(buf, 0xCC, sizeof(buf));
    CHECK(pBuf(0x0409, buf, 1) == (HRESULT)0x8007007Au && buf[0] == 0,
          "Bcp47BufferFromLcid(cch=1) writes empty NUL + 0x8007007A");
    memset(buf, 0xCC, sizeof(buf));
    CHECK(pBuf(0x0409, buf, 2) == (HRESULT)0x8007007Au && wcscmp(buf, L"e") == 0,
          "Bcp47BufferFromLcid(cch=2)=%ls", buf);
    memset(buf, 0xCC, sizeof(buf));
    CHECK(pBuf(0x0409, buf, 5) == (HRESULT)0x8007007Au && wcscmp(buf, L"en-U") == 0,
          "Bcp47BufferFromLcid(cch=5)=%ls", buf);
    memset(buf, 0xCC, sizeof(buf));
    CHECK(pBuf(0x0409, buf, 6) == S_OK && wcscmp(buf, L"en-US") == 0,
          "Bcp47BufferFromLcid(cch=6)=%ls", buf);

    /* Invalid LCIDs & zero/NULL buffer checks */
    SetLastError(0x55aa1234u);
    CHECK(pBuf(0x0000, buf, 64) == (HRESULT)0x80070057u && GetLastError() == 0x55aa1234u, "LCID 0 -> E_INVALIDARG");
    CHECK(pBuf(0x007F, buf, 64) == (HRESULT)0x80070057u, "LCID 0x7F -> E_INVALIDARG");
    CHECK(pBuf(0x1400, buf, 64) == (HRESULT)0x80070057u, "LCID 0x1400 -> E_INVALIDARG");
    CHECK(pBuf(0xFFFF, buf, 64) == (HRESULT)0x80070057u, "LCID 0xFFFF -> E_INVALIDARG");
    CHECK(pBuf(0x0409, buf, 0) == (HRESULT)0x80070057u, "cchBuf==0 -> E_INVALIDARG");
    CHECK(pBuf(0x0409, buf, 0x80000000u) == (HRESULT)0x80070057u, "cchBuf>STRSAFE_MAX_CCH -> E_INVALIDARG");
    CHECK(pBuf(0x0409, NULL, 0) == (HRESULT)0x80070057u, "NULL,0 -> E_INVALIDARG");
    CHECK(pBuf(0x0409, NULL, 64) == (HRESULT)0x80070057u, "NULL,64 guardrail -> E_INVALIDARG");

    FreeLibrary(hb);
}

static void test_teredo_consumer_handle(void)
{
    HMODULE hw = LoadLibraryA("windows.networking.connectivity.dll");
    CHECK(hw != NULL, "LoadLibraryA(windows.networking.connectivity.dll)");
    if (!hw) return;

    typedef HRESULT (WINAPI *fn_acq_t)(DWORD, HANDLE *);
    typedef HRESULT (WINAPI *fn_rel_t)(HANDLE);
    void *rawAcq = (void *)GetProcAddress(hw, "TeredoExtAcquireTeredoConsumerHandle");
    void *rawRel = (void *)GetProcAddress(hw, "TeredoExtReleaseTeredoConsumerHandle");
    CHECK(rawAcq && rawRel, "TeredoExt* exports present");
    if (!rawAcq || !rawRel) { FreeLibrary(hw); return; }

#ifdef __i386__
    int pop_a = -1, pop_r = -1;
    DWORD ra = call8_pop_i386(rawAcq, 0, 0, 0, 0, 0, 0, 0, 0, &pop_a);
    DWORD rr = call8_pop_i386(rawRel, 0, 0, 0, 0, 0, 0, 0, 0, &pop_r);
    CHECK(pop_a == 8 && ra == (DWORD)0x800706F4u, "i386 TeredoAcq pop=%d r=0x%08lx", pop_a, (unsigned long)ra);
    CHECK(pop_r == 4 && rr == (DWORD)0x800706F4u, "i386 TeredoRel pop=%d r=0x%08lx", pop_r, (unsigned long)rr);
#endif

    fn_acq_t pAcq = (fn_acq_t)rawAcq;
    fn_rel_t pRel = (fn_rel_t)rawRel;

    CHECK(pAcq(0, NULL) == (HRESULT)0x800706F4u, "Acq(0, NULL) -> 0x800706F4");
    CHECK(pAcq(99, NULL) == (HRESULT)0x800706F4u, "Acq(99, NULL) -> 0x800706F4 (NULL before enum)");
    HANDLE h0 = NULL, h1 = NULL, h2 = NULL, hbad = NULL;
    CHECK(pAcq(3, &hbad) == (HRESULT)0x800706F5u && hbad == NULL, "Acq(3, &h) -> 0x800706F5");
    CHECK(pAcq(0x12345u, &hbad) == (HRESULT)0x800706F5u, "Acq(0x12345, &h) -> 0x800706F5");
    CHECK(pAcq(0, &h0) == S_OK && h0 != NULL, "Acq(0, &h0)");
    CHECK(pAcq(1, &h1) == S_OK && h1 != NULL && h1 != h0, "Acq(1, &h1)");
    CHECK(pAcq(2, &h2) == S_OK && h2 != NULL && h2 != h1, "Acq(2, &h2)");
    CHECK(pRel(NULL) == (HRESULT)0x800706F4u, "Rel(NULL) -> 0x800706F4");
    CHECK(pRel(h0) == S_OK && pRel(h0) == (HRESULT)0x80070057u, "Rel(h0) ok + double-release E_INVALIDARG");
    CHECK(pRel(h1) == S_OK && pRel(h2) == S_OK, "Rel(h1/h2) ok");
    CHECK(pRel((HANDLE)(uintptr_t)0xCAFEBABEu) == (HRESULT)0x80070057u, "Rel(bogus) -> E_INVALIDARG");

    FreeLibrary(hw);
}

#pragma pack(push, 4)
typedef struct {
    DWORD dwSize;
    DWORD dwfOptions;
    DWORD dwCountryID;
    DWORD dwCountryCode;
    WCHAR szAreaCode[11];
    WCHAR szLocalPhoneNumber[129];
    DWORD dwAlternateOffset;
    BYTE  ipaddr[4];
    BYTE  ipaddrDns[4];
    BYTE  ipaddrDnsAlt[4];
    BYTE  ipaddrWins[4];
    BYTE  ipaddrWinsAlt[4];
    DWORD dwFrameSize;
    DWORD dwfNetProtocols;
    DWORD dwFramingProtocol;
    WCHAR szScript[MAX_PATH];
    WCHAR szAutodialDll[MAX_PATH];
    WCHAR szAutodialFunc[MAX_PATH];
    WCHAR szDeviceType[17];
    WCHAR szDeviceName[129];
    WCHAR szX25PadType[33];
    WCHAR szX25Address[201];
    WCHAR szX25Facilities[201];
    WCHAR szX25UserData[201];
    DWORD dwChannels;
    DWORD dwReserved1;
    DWORD dwReserved2;
} RASENTRYW_U3_;
#pragma pack(pop)

typedef struct {
    HANDLE ev;
    volatile LONG calls;
} RasCbState;

static void WINAPI u3_ras_cb(void *ctx)
{
    RasCbState *st = (RasCbState *)ctx;
    if (st) {
        InterlockedIncrement(&st->calls);
        if (st->ev) SetEvent(st->ev);
    }
}

static void test_ras_entry_change_notification(void)
{
    HMODULE hr = LoadLibraryA("rasapi32.dll");
    CHECK(hr != NULL, "LoadLibraryA(rasapi32.dll)");
    if (!hr) return;

    typedef DWORD (WINAPI *fn_reg_t)(LPCWSTR, LPCWSTR, DWORD, void *, void *, HANDLE *);
    typedef DWORD (WINAPI *fn_unr_t)(HANDLE);
    typedef DWORD (WINAPI *fn_set_t)(LPCWSTR, LPCWSTR, void *, DWORD, BYTE *, DWORD);
    void *rawReg = (void *)GetProcAddress(hr, "RasRegisterEntryChangeNotification");
    void *rawUnr = (void *)GetProcAddress(hr, "RasUnregisterEntryChangeNotification");
    fn_set_t pSet = (fn_set_t)(void *)GetProcAddress(hr, "RasSetEntryPropertiesW");
    CHECK(rawReg && rawUnr && pSet, "rasapi32 exports present");
    if (!rawReg || !rawUnr || !pSet) { FreeLibrary(hr); return; }

#ifdef __i386__
    int pop_r = -1, pop_u = -1;
    DWORD rr = call8_pop_i386(rawReg, 0, 0, 0, 0, 0, 0, 0, 0, &pop_r);
    DWORD ru = call8_pop_i386(rawUnr, 0, 0, 0, 0, 0, 0, 0, 0, &pop_u);
    CHECK(pop_r == 24 && rr == ERROR_INVALID_PARAMETER, "i386 RasReg pop=%d r=%lu", pop_r, (unsigned long)rr);
    CHECK(pop_u == 4 && ru == ERROR_INVALID_PARAMETER, "i386 RasUnreg pop=%d r=%lu", pop_u, (unsigned long)ru);
#endif

    fn_reg_t pReg = (fn_reg_t)rawReg;
    fn_unr_t pUnr = (fn_unr_t)rawUnr;

    WCHAR tdir[MAX_PATH], pbk[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    _snwprintf(pbk, MAX_PATH, L"%lsu3_ras_%lu.pbk", tdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(pbk);

    HANDLE hn = NULL;
    /* Required non-NULL args: pbk, pfnCallback, phNotif */
    CHECK(pReg(NULL, NULL, 0, (void *)u3_ras_cb, NULL, &hn) == ERROR_INVALID_PARAMETER, "RasReg(NULL pbk) -> 87");
    CHECK(pReg(pbk, NULL, 0, NULL, NULL, &hn) == ERROR_INVALID_PARAMETER, "RasReg(NULL cb) -> 87");
    CHECK(pReg(pbk, NULL, 0, (void *)u3_ras_cb, NULL, NULL) == ERROR_INVALID_PARAMETER, "RasReg(NULL out) -> 87");
    /* Non-NULL missing entry -> 623 (ERROR_CANNOT_FIND_PHONEBOOK_ENTRY) */
    CHECK(pReg(pbk, L"NoSuchEntryU3", 1, (void *)u3_ras_cb, NULL, &hn) == 623u, "RasReg(missing entry) -> 623");
    CHECK(pUnr(NULL) == ERROR_INVALID_PARAMETER, "RasUnreg(NULL) -> 87");

    /* Live callback + local write + external inotify + unregister */
    RasCbState st;
    st.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    st.calls = 0;
    CHECK(pReg(pbk, NULL, 0, (void *)u3_ras_cb, &st, &hn) == 0 && hn != NULL, "RasReg(pbk, NULL, cb) -> 0");
    if (st.ev && hn) {
        CHECK(WaitForSingleObject(st.ev, 50) == WAIT_TIMEOUT && st.calls == 0, "no spurious callback before write");
        RASENTRYW_U3_ e;
        memset(&e, 0, sizeof(e));
        e.dwSize = sizeof(e);
        wcscpy(e.szLocalPhoneNumber, L"5550100");
        wcscpy(e.szDeviceType, L"vpn");
        wcscpy(e.szDeviceName, L"WAN Miniport (IKEv2)");
        CHECK(pSet(pbk, L"U3Entry", &e, sizeof(e), NULL, 0) == 0, "RasSetEntryPropertiesW");
        CHECK(WaitForSingleObject(st.ev, 2000) == WAIT_OBJECT_0 && st.calls >= 1,
              "local write invoked RAS callback calls=%ld", (long)st.calls);

        /* Now registering specifically for existing entry L"U3Entry" succeeds */
        HANDLE hn_ent = NULL;
        CHECK(pReg(pbk, L"U3Entry", 1, (void *)(uintptr_t)1, NULL, &hn_ent) == 0 && hn_ent != NULL,
              "RasReg(existing entry) -> 0");
        if (hn_ent) CHECK(pUnr(hn_ent) == 0, "RasUnreg(existing entry) -> 0");

        /* External modification triggers inotify -> callback */
        ResetEvent(st.ev);
        LONG before_ext = st.calls;
        HANDLE f = CreateFileW(pbk, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(f, "\r\n; u3_ext\r\n", 12, &wr, NULL);
            CloseHandle(f);
        }
        CHECK(WaitForSingleObject(st.ev, 2000) == WAIT_OBJECT_0 && st.calls > before_ext,
              "external write invoked RAS callback via inotify");

        /* Review regression (#7322): readable non-executable data buffer as pfnCallback must not crash on write */
        {
            BYTE non_exec_data[16];
            memset(non_exec_data, 0xCC, sizeof(non_exec_data));
            HANDLE hn_nx = NULL;
            CHECK(pReg(pbk, NULL, 0, non_exec_data, NULL, &hn_nx) == 0 && hn_nx != NULL,
                  "RasReg(non-exec data ptr) -> 0");
            if (hn_nx) {
                ResetEvent(st.ev);
                wcscpy(e.szLocalPhoneNumber, L"5550102");
                CHECK(pSet(pbk, L"U3Entry", &e, sizeof(e), NULL, 0) == 0, "RasSetEntryPropertiesW with non-exec cb");
                CHECK(WaitForSingleObject(st.ev, 2000) == WAIT_OBJECT_0, "real cb fired alongside non-exec cb");
                Sleep(30);
                CHECK(pUnr(hn_nx) == 0, "RasUnreg(non-exec data ptr) -> 0 without NX crash");
            }
        }

        CHECK(pUnr(hn) == 0, "RasUnreg -> 0");
        CHECK(pUnr(hn) == ERROR_INVALID_HANDLE, "RasUnreg double -> 6");
        ResetEvent(st.ev);
        LONG after_unreg = st.calls;
        wcscpy(e.szLocalPhoneNumber, L"5550101");
        CHECK(pSet(pbk, L"U3Entry", &e, sizeof(e), NULL, 0) == 0, "post-unreg write");
        CHECK(WaitForSingleObject(st.ev, 100) == WAIT_TIMEOUT && st.calls == after_unreg,
              "no callback after unregister");
    }
    if (st.ev) CloseHandle(st.ev);
    DeleteFileW(pbk);
    FreeLibrary(hr);
}

static void test_wevtapi_binxml(void)
{
    HMODULE hw = LoadLibraryA("wevtapi.dll");
    CHECK(hw != NULL, "LoadLibraryA(wevtapi.dll)");
    if (!hw) return;

    typedef DWORD (WINAPI *fn_bx_t)(LPCWSTR, const void *, DWORD, void *, DWORD, BYTE *, DWORD *, DWORD *);
    void *raw = (void *)GetProcAddress(hw, "EvtIntCreateBinXMLFromCustomXML");
    CHECK(raw != NULL, "EvtIntCreateBinXMLFromCustomXML present");
    if (!raw) { FreeLibrary(hw); return; }
    fn_bx_t pBX = (fn_bx_t)raw;

#ifdef __i386__
    {
        BYTE z1[32] = {0}, z2[32] = {0}, z3[32] = {0}, z4[32] = {0};
        BYTE z5[32] = {0}, z6[32] = {0}, z7[32] = {0}, z8[32] = {0};
        int pop1 = -1, pop2 = -1;
        DWORD r1 = call8_pop_i386(raw, (DWORD)(uintptr_t)L"<Event/>", 0, 1024, (DWORD)(uintptr_t)z4,
                                  (DWORD)(uintptr_t)z5, 0, 0, 0, &pop1);
        DWORD r2 = call8_pop_i386(raw, (DWORD)(uintptr_t)z1, (DWORD)(uintptr_t)z2, (DWORD)(uintptr_t)z3,
                                  (DWORD)(uintptr_t)z4, (DWORD)(uintptr_t)z5, (DWORD)(uintptr_t)z6,
                                  (DWORD)(uintptr_t)z7, (DWORD)(uintptr_t)z8, &pop2);
        CHECK(pop1 == 32 && r1 == ERROR_INVALID_PARAMETER,
              "i386 EvtIntCreateBinXML(5arg/NULL trailing) pop=%d r=%lu", pop1, (unsigned long)r1);
        CHECK(pop2 == 32 && r2 == 15008u,
              "i386 EvtIntCreateBinXML(empty xml ptrs) pop=%d r=%lu", pop2, (unsigned long)r2);
    }
#endif

    DWORD used = 0x1111u, err_off = 0x2222u;
    SetLastError(0x55aa1234u);
    CHECK(pBX(L"<Event/>", NULL, 1024, NULL, 0, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER &&
          GetLastError() == 0x55aa1234u, "EvtIntCreateBinXML(NULL out) -> 87, GLE untouched");
    CHECK(pBX(NULL, NULL, 0, NULL, 0, NULL, &used, &err_off) == ERROR_INVALID_PARAMETER &&
          GetLastError() == 0x55aa1234u, "EvtIntCreateBinXML(NULL xml) -> 87, GLE untouched");
    CHECK(pBX(L"", NULL, 0, NULL, 0, NULL, &used, &err_off) == 15008u &&
          GetLastError() == 0x55aa1234u, "EvtIntCreateBinXML(empty xml) -> 15008, GLE untouched");
    CHECK(pBX(L"<Event><System></Wrong></Event>", NULL, 0, NULL, 0, NULL, &used, &err_off) == 15008u &&
          GetLastError() == 0x55aa1234u, "EvtIntCreateBinXML(malformed xml) -> 15008, GLE untouched");

    const WCHAR *xml = L"<Event><System><EventID>100</EventID></System><EventData><Data Name='k'>v</Data></EventData></Event>";
    used = 0;
    CHECK(pBX(xml, NULL, 0, NULL, 0, NULL, &used, &err_off) == ERROR_INSUFFICIENT_BUFFER &&
          used >= 16 && GetLastError() == 0x55aa1234u,
          "EvtIntCreateBinXML size query used=%lu", (unsigned long)used);
    if (used > 0 && used < 65536) {
        BYTE *buf = (BYTE *)calloc(1, used);
        DWORD used2 = 0;
        CHECK(pBX(xml, NULL, 0, NULL, used, buf, &used2, &err_off) == ERROR_SUCCESS &&
              used2 == used && buf[0] == 0x0F && buf[1] == 0x01 && buf[2] == 0x01 && buf[3] == 0x00 &&
              GetLastError() == 0x55aa1234u,
              "EvtIntCreateBinXML encode used=%lu hdr=%02x%02x%02x%02x",
              (unsigned long)used2, buf[0], buf[1], buf[2], buf[3]);
        free(buf);
    }

    FreeLibrary(hw);
}

int main(void)
{
    test_iertutil_fastmime_and_uri();
    test_bcp47_buffer_from_lcid();
    test_teredo_consumer_handle();
    test_ras_entry_change_notification();
    test_wevtapi_binxml();

    if (g_fail) {
        printf("TEST_UNDOC_U3_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_UNDOC_U3_1440 OK (%d passed)\n", g_pass);
    return 0;
}
