/*
 * Focused dual-arch regression test for Bug Hunt 84 Wave 2:
 *   - H84-PRF-07: ntdll_crt _strlwr_s/_strupr_s & msvcrt_str strtok/strtok_s edge cases + 0-spill XMM6-15
 *   - H84-PRF-08 & H84-PRF-11: msxml ISupportErrorInfo::InterfaceSupportsErrorInfo & IDispatchEx props/name/next
 *   - H84-WSI-05: audio PropertyStore::GetValue & mfsinks SinkTimeSource::GetProperties / Services::GetService probes
 *   - H84-PRF-04 & H84-PRF-05: rtworkq, threadpool (timer_arm + timer_arm_sysv + SimplePairPool), dinput, xinput, ws2_32_afd
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
static __thread xmm128_t g_xs[10];
#define XMM_BEGIN() load_xmm_canary(g_xs)
#define XMM_END(tag) CHECK(check_xmm_canary(g_xs), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_BEGIN() ((void)0)
#define XMM_END(tag) ((void)0)
#endif

/* ================================================================== H84-PRF-07: ntdll_crt + msvcrt_str */
static volatile LONG g_ucrt_inv = 0;
static void __cdecl ucrt_inv_handler(const WCHAR *expr, const WCHAR *func, const WCHAR *file, unsigned line, uintptr_t res)
{
    (void)expr; (void)func; (void)file; (void)line; (void)res;
    InterlockedIncrement(&g_ucrt_inv);
}

static void test_prf07_crt(void)
{
    /* ntdll _strlwr_s / _strupr_s */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    int (__cdecl *pLwrS)(char *, size_t) = (int (__cdecl *)(char *, size_t))GetProcAddress(nt, "_strlwr_s");
    int (__cdecl *pUprS)(char *, size_t) = (int (__cdecl *)(char *, size_t))GetProcAddress(nt, "_strupr_s");
    CHECK(pLwrS && pUprS, "ntdll _strlwr_s/_strupr_s exports");
    if (pLwrS && pUprS) {
        char buf[16] = "AbC\xe9Z";
        char empty[4] = "";
        char sz0_a[4] = "XyZ";
        char sz0_b[4] = "XyZ";
        char unterm[8] = "HeLLo";

        XMM_BEGIN();
        int r1 = pLwrS(buf, sizeof buf);
        int r2 = pUprS(buf, 6);
        int r_emp = pLwrS(empty, 1);
        int r_null0 = pLwrS(NULL, 0);
        int r_null4 = pUprS(NULL, 4);
        int r_sz0_a = pLwrS(sz0_a, 0);
        int r_sz0_b = pUprS(sz0_b, 0);
        int r_unt = pLwrS(unterm, 5);
        XMM_END("ntdll _strlwr_s/_strupr_s");

        CHECK(r1 == 0 && r2 == 0 && strcmp(buf, "ABC\xe9Z") == 0, "ntdll case fold + Latin-1 byte preserved (%d %d %s)", r1, r2, buf);
        CHECK(r_emp == 0 && empty[0] == '\0', "ntdll _strlwr_s empty string");
        CHECK(r_null0 == 22 && r_null4 == 22, "ntdll NULL -> EINVAL(22)");
        CHECK(r_sz0_a == 22 && sz0_a[0] == '\0' && sz0_a[1] == 'y', "ntdll _strlwr_s size 0 empties s[0]");
        CHECK(r_sz0_b == 22 && sz0_b[0] == '\0' && sz0_b[1] == 'y', "ntdll _strupr_s size 0 empties s[0]");
        CHECK(r_unt == 22 && unterm[0] == '\0' && unterm[1] == 'e', "ntdll _strlwr_s unterminated empties s[0]");

        char exact[6] = "AbCdE";
        CHECK(pLwrS(exact, 6) == 0 && strcmp(exact, "abcde") == 0, "ntdll _strlwr_s exact fit");
        CHECK(pUprS(exact, 5) == 22 && exact[0] == '\0' && exact[1] == 'b', "ntdll _strupr_s off-by-one unterminated");
    }

    /* msvcrt.dll and ucrtbase.dll strtok / strtok_s */
    const char *dlls[2] = { "msvcrt.dll", "ucrtbase.dll" };
    for (int d = 0; d < 2; d++) {
        HMODULE m = LoadLibraryA(dlls[d]);
        CHECK(m != NULL, "load %s", dlls[d]);
        if (!m) continue;
        char *(__cdecl *pTok)(char *, const char *) = (char *(__cdecl *)(char *, const char *))GetProcAddress(m, "strtok");
        char *(__cdecl *pTokS)(char *, const char *, char **) = (char *(__cdecl *)(char *, const char *, char **))GetProcAddress(m, "strtok_s");
        int *(__cdecl *pErrno)(void) = (int *(__cdecl *)(void))GetProcAddress(m, "_errno");
        typedef void (__cdecl *inv_fn)(const WCHAR *, const WCHAR *, const WCHAR *, unsigned, uintptr_t);
        inv_fn (__cdecl *pSetInv)(inv_fn) = (inv_fn (__cdecl *)(inv_fn))GetProcAddress(m, "_set_invalid_parameter_handler");
        CHECK(pTok && pTokS && pErrno, "%s strtok/strtok_s/_errno", dlls[d]);
        if (!pTok || !pTokS || !pErrno) continue;

        inv_fn prev_inv = (d == 1 && pSetInv) ? pSetInv(ucrt_inv_handler) : NULL;
        g_ucrt_inv = 0;
        *pErrno() = 0;

        /* Normal strtok with leading/consecutive/trailing delimiters + high-byte delimiter */
        char s1[] = ",, alpha ;;\x80 beta,,";
        XMM_BEGIN();
        char *a1 = pTok(s1, ", ;\x80");
        char *a2 = pTok(NULL, ", ;\x80");
        char *a3 = pTok(NULL, ", ;\x80");
        char *a4 = pTok(NULL, ", ;\x80");
        XMM_END("strtok");
        CHECK(a1 && strcmp(a1, "alpha") == 0 && a2 && strcmp(a2, "beta") == 0 && !a3 && !a4 && *pErrno() == 0,
              "%s strtok normal/eof (errno=%d)", dlls[d], *pErrno());

        /* strtok all-delimiters & empty delimiter string */
        char s_all[] = ";;;";
        char s_nod[] = "whole";
        CHECK(pTok(s_all, ";") == NULL && pTok(NULL, ";") == NULL, "%s strtok all-delims", dlls[d]);
        CHECK(strcmp(pTok(s_nod, ""), "whole") == 0 && pTok(NULL, "") == NULL, "%s strtok empty delim", dlls[d]);

        /* strtok_s normal + repeated NULL after end (must NOT trigger EINVAL or invalid handler) */
        char s2[] = "  one\t\ttwo  ";
        char *ctx = NULL;
        *pErrno() = 0;
        XMM_BEGIN();
        char *b1 = pTokS(s2, " \t", &ctx);
        char *b2 = pTokS(NULL, " \t", &ctx);
        char *b3 = pTokS(NULL, " \t", &ctx);
        char *b4 = pTokS(NULL, " \t", &ctx);
        XMM_END("strtok_s");
        CHECK(b1 && strcmp(b1, "one") == 0 && b2 && strcmp(b2, "two") == 0 && !b3 && !b4 && *pErrno() == 0,
              "%s strtok_s normal/eof (errno=%d)", dlls[d], *pErrno());
        if (d == 1) CHECK(g_ucrt_inv == 0, "ucrtbase strtok_s normal EOF did not invoke invalid handler");

        /* strtok_s all-delimiters -> ctx set to NUL, follow-up NULL returns NULL cleanly */
        char s3[] = "   ";
        ctx = NULL;
        CHECK(pTokS(s3, " ", &ctx) == NULL && ctx == s3 + 3 && pTokS(NULL, " ", &ctx) == NULL && *pErrno() == 0,
              "%s strtok_s all-delims", dlls[d]);

        /* Invalid parameter cases */
        char s4[] = "abc";
        char *null_ctx = NULL;
        *pErrno() = 0;
        CHECK(pTokS(s4, " ", NULL) == NULL && *pErrno() == EINVAL, "%s strtok_s(ctx=NULL)", dlls[d]);
        *pErrno() = 0;
        CHECK(pTokS(s4, NULL, &null_ctx) == NULL && *pErrno() == EINVAL, "%s strtok_s(d=NULL)", dlls[d]);
        *pErrno() = 0;
        CHECK(pTokS(NULL, " ", &null_ctx) == NULL && *pErrno() == EINVAL, "%s strtok_s(NULL, *ctx=NULL)", dlls[d]);
        *pErrno() = 0;
        CHECK(pTok(s4, NULL) == NULL && *pErrno() == EINVAL, "%s strtok(d=NULL)", dlls[d]);
        if (d == 1 && pSetInv) {
            CHECK(g_ucrt_inv >= 3, "ucrtbase invalid handler called (%ld)", (long)g_ucrt_inv);
            pSetInv(prev_inv);
        }
    }
}

/* ================================================================== H84-PRF-08 & 11: msxml */
typedef struct IDispatchEx_ {
    const struct IDispatchExVtbl_ *lpVtbl;
} IDispatchEx_;
typedef struct IDispatchExVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IDispatchEx_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDispatchEx_ *);
    ULONG   (WINAPI *Release)(IDispatchEx_ *);
    HRESULT (WINAPI *GetTypeInfoCount)(IDispatchEx_ *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IDispatchEx_ *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IDispatchEx_ *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IDispatchEx_ *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetDispID)(IDispatchEx_ *, BSTR, DWORD, DISPID *);
    HRESULT (WINAPI *InvokeEx)(IDispatchEx_ *, DISPID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, void *);
    HRESULT (WINAPI *DeleteMemberByName)(IDispatchEx_ *, BSTR, DWORD);
    HRESULT (WINAPI *DeleteMemberByDispID)(IDispatchEx_ *, DISPID);
    HRESULT (WINAPI *GetMemberProperties)(IDispatchEx_ *, DISPID, DWORD, DWORD *);
    HRESULT (WINAPI *GetMemberName)(IDispatchEx_ *, DISPID, BSTR *);
    HRESULT (WINAPI *GetNextDispID)(IDispatchEx_ *, DWORD, DISPID, DISPID *);
    HRESULT (WINAPI *GetNameSpaceParent)(IDispatchEx_ *, IUnknown **);
} IDispatchExVtbl_;

static void test_prf08_11_msxml(void)
{
    static const GUID CLSID_DOMDocument60_ = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
    static const GUID IID_IXMLDOMDocument_ = { 0x2933bf81, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
    static const GUID IID_IDispatchEx_ = { 0xa6ef9860, 0xc720, 0x11d0, { 0x93, 0x37, 0x00, 0xa0, 0xc9, 0x0d, 0xca, 0xa9 } };
    static const GUID IID_ISupportErrorInfo_ = { 0xdf0b3d60, 0x548f, 0x101b, { 0x8e, 0x65, 0x08, 0x00, 0x2b, 0x2b, 0xd1, 0x19 } };

    IUnknown *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DOMDocument60_, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument_, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(DOMDocument60) hr=0x%lx", (unsigned long)hr);
    if (!doc) return;

    /* H84-PRF-08: DomSupportErrorInfo::InterfaceSupportsErrorInfo (0-spill + bad ptr safety) */
    ISupportErrorInfo *sei = NULL;
    hr = IUnknown_QueryInterface(doc, &IID_ISupportErrorInfo_, (void **)&sei);
    CHECK(hr == S_OK && sei != NULL, "QI(ISupportErrorInfo) on DOMDocument");
    if (sei) {
        const GUID *bad_iid = (const GUID *)(uintptr_t)0x1000;
        XMM_BEGIN();
        HRESULT h_ok1 = ISupportErrorInfo_InterfaceSupportsErrorInfo(sei, &IID_IXMLDOMDocument_);
        HRESULT h_ok2 = ISupportErrorInfo_InterfaceSupportsErrorInfo(sei, &IID_IDispatch);
        HRESULT h_no  = ISupportErrorInfo_InterfaceSupportsErrorInfo(sei, &IID_IUnknown);
        HRESULT h_bad = ISupportErrorInfo_InterfaceSupportsErrorInfo(sei, bad_iid);
        XMM_END("DomSupportErrorInfo::InterfaceSupportsErrorInfo");
        CHECK(h_ok1 == S_OK && h_ok2 == S_OK && h_no == S_FALSE && h_bad == S_FALSE,
              "InterfaceSupportsErrorInfo results (0x%lx 0x%lx 0x%lx 0x%lx)",
              (unsigned long)h_ok1, (unsigned long)h_ok2, (unsigned long)h_no, (unsigned long)h_bad);
        ISupportErrorInfo_Release(sei);
    }

    /* H84-PRF-11: IDispatchEx GetMemberProperties / GetMemberName / GetNextDispID (0-heap-vec + probes) */
    IDispatchEx_ *dx = NULL;
    hr = IUnknown_QueryInterface(doc, &IID_IDispatchEx_, (void **)&dx);
    CHECK(hr == S_OK && dx != NULL, "QI(IDispatchEx) on DOMDocument");
    if (dx) {
        BSTR b_load = SysAllocString(L"loadXML");
        DISPID id_load = -1;
        CHECK(dx->lpVtbl->GetDispID(dx, b_load, 0, &id_load) == S_OK && id_load != -1, "GetDispID(loadXML)");
        SysFreeString(b_load);

        DWORD props = 0;
        BSTR nm = NULL;
        CHECK(dx->lpVtbl->GetMemberProperties(dx, id_load, 0xFFFFu, &props) == S_OK && (props & 0x0100u) != 0,
              "GetMemberProperties(loadXML) props=0x%lx", (unsigned long)props);
        CHECK(dx->lpVtbl->GetMemberName(dx, id_load, &nm) == S_OK && nm && wcscmp(nm, L"loadXML") == 0,
              "GetMemberName(loadXML)");
        if (nm) SysFreeString(nm);

        /* Missing DISPID */
        DWORD p2 = 0xdead;
        BSTR nm2 = (BSTR)(uintptr_t)0xdead;
        CHECK(dx->lpVtbl->GetMemberProperties(dx, 0x7fff1234, 0xFFFFu, &p2) == DISP_E_MEMBERNOTFOUND && p2 == 0,
              "GetMemberProperties(missing)");
        CHECK(dx->lpVtbl->GetMemberName(dx, 0x7fff1234, &nm2) == DISP_E_MEMBERNOTFOUND && nm2 == NULL,
              "GetMemberName(missing)");

        /* Bad out pointers -> E_POINTER */
        CHECK(dx->lpVtbl->GetMemberProperties(dx, id_load, 0xFFFFu, (DWORD *)(uintptr_t)0x1000) == E_POINTER,
              "GetMemberProperties(bad ptr)");
        CHECK(dx->lpVtbl->GetMemberName(dx, id_load, (BSTR *)(uintptr_t)0x1000) == E_POINTER,
              "GetMemberName(bad ptr)");
        CHECK(dx->lpVtbl->GetNextDispID(dx, 0, -1, (DISPID *)(uintptr_t)0x1000) == E_NOTIMPL,
              "DOMDocument GetNextDispID -> E_NOTIMPL (Win11)");
        dx->lpVtbl->Release(dx);
    }

    /* NodeList IDispatchEx::GetNextDispID (msx_dispex_next: 0-heap-vec + unique + bad ptr E_POINTER) */
    {
        /* IXMLDOMDocument::loadXML = slot 65, get_childNodes = slot 12 (on IXMLDOMNode: IUnknown(3)+IDispatch(4)+nodeName(7)+nodeValue(8,9)+nodeType(10)+parentNode(11)+childNodes(12)) */
        void **dvt = *(void ***)doc;
        typedef HRESULT (WINAPI *get_nodes_t)(void *, IUnknown **);
        IUnknown *nl = NULL;
        if (((get_nodes_t)dvt[12])(doc, &nl) == S_OK && nl) {
            IDispatchEx_ *ndx = NULL;
            if (IUnknown_QueryInterface(nl, &IID_IDispatchEx_, (void **)&ndx) == S_OK && ndx) {
                CHECK(ndx->lpVtbl->GetNextDispID(ndx, 0, -1, (DISPID *)(uintptr_t)0x1000) == E_POINTER,
                      "NodeList GetNextDispID(bad ptr) -> E_POINTER");
                DISPID seen[64];
                int nseen = 0, dup = 0;
                DISPID cur = -1, nxt = -1;
                while (nseen < 64 && ndx->lpVtbl->GetNextDispID(ndx, 0, cur, &nxt) == S_OK) {
                    for (int i = 0; i < nseen; i++) if (seen[i] == nxt) dup = 1;
                    seen[nseen++] = nxt;
                    cur = nxt;
                }
                CHECK(nseen >= 2 && !dup, "NodeList GetNextDispID enum n=%d dup=%d", nseen, dup);
                ndx->lpVtbl->Release(ndx);
            } else {
                CHECK(0, "QI(IDispatchEx) on NodeList");
            }
            IUnknown_Release(nl);
        } else {
            CHECK(0, "get_childNodes on DOMDocument");
        }
    }

    IUnknown_Release(doc);
}

/* ================================================================== H84-WSI-05: audio + mfsinks probes */
typedef struct { GUID fmtid; DWORD pid; } PKEY_;
typedef struct { WORD vt, r1, r2, r3; union { ULONG ulVal; WCHAR *pwszVal; void *ptr; uint64_t raw[2]; }; } PV_;

typedef struct IPropStore_ IPropStore_;
typedef struct IPropStoreVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IPropStore_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IPropStore_ *);
    ULONG   (WINAPI *Release)(IPropStore_ *);
    HRESULT (WINAPI *GetCount)(IPropStore_ *, DWORD *);
    HRESULT (WINAPI *GetAt)(IPropStore_ *, DWORD, PKEY_ *);
    HRESULT (WINAPI *GetValue)(IPropStore_ *, const PKEY_ *, PV_ *);
    HRESULT (WINAPI *SetValue)(IPropStore_ *, const PKEY_ *, const PV_ *);
    HRESULT (WINAPI *Commit)(IPropStore_ *);
} IPropStoreVtbl_;
struct IPropStore_ { const IPropStoreVtbl_ *lpVtbl; };

static void test_wsi05_audio_mfsinks(void)
{
    /* Readonly page to test fault-safe tt_poke_copy */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc PAGE_READONLY");

    /* audio.cpp PropertyStore::GetValue */
    static const GUID CLSID_MMDeviceEnumerator_ = { 0xbcde0395, 0xe52f, 0x467c, { 0x8e, 0x3d, 0xc4, 0x57, 0x92, 0x91, 0x69, 0x2e } };
    static const GUID IID_IMMDeviceEnumerator_ = { 0xa95664d2, 0x9614, 0x4f35, { 0xa7, 0x46, 0xde, 0x8d, 0xb6, 0x36, 0x17, 0xe6 } };
    static const PKEY_ PKEY_Friendly = { { 0xa45c254e, 0xdf1c, 0x4efd, { 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 } }, 14 };
    static const PKEY_ PKEY_FormFactor = { { 0x1da5d803, 0xd492, 0x4edd, { 0x8c, 0x23, 0xe0, 0xc0, 0xff, 0xee, 0x7f, 0x0e } }, 0 };

    IUnknown *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator_, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator_, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "MMDeviceEnumerator hr=0x%lx", (unsigned long)hr);
    if (en) {
        void **evt = *(void ***)en;
        typedef HRESULT (WINAPI *get_def_t)(void *, int, int, IUnknown **);
        IUnknown *dev = NULL;
        hr = ((get_def_t)evt[4])(en, 0 /* eRender */, 0 /* eConsole */, &dev);
        CHECK(hr == S_OK && dev != NULL, "GetDefaultAudioEndpoint hr=0x%lx", (unsigned long)hr);
        if (dev) {
            void **dvt = *(void ***)dev;
            typedef HRESULT (WINAPI *open_ps_t)(void *, DWORD, IPropStore_ **);
            IPropStore_ *ps = NULL;
            hr = ((open_ps_t)dvt[4])(dev, 0 /* STGM_READ */, &ps);
            CHECK(hr == S_OK && ps != NULL, "OpenPropertyStore hr=0x%lx", (unsigned long)hr);
            if (ps) {
                PV_ pv;
                memset(&pv, 0, sizeof pv);
                CHECK(ps->lpVtbl->GetValue(ps, &PKEY_Friendly, &pv) == S_OK && pv.vt == 31 /* VT_LPWSTR */ && pv.pwszVal,
                      "PropertyStore::GetValue(FriendlyName) ok");
                if (pv.vt == 31 && pv.pwszVal) CoTaskMemFree(pv.pwszVal);
                memset(&pv, 0, sizeof pv);
                CHECK(ps->lpVtbl->GetValue(ps, &PKEY_FormFactor, &pv) == S_OK && pv.vt == 19 /* VT_UI4 */,
                      "PropertyStore::GetValue(FormFactor) ok");
                CHECK(ps->lpVtbl->GetValue(ps, (const PKEY_ *)(uintptr_t)0x1000, &pv) == E_POINTER,
                      "PropertyStore::GetValue(bad pk) -> E_POINTER");
                CHECK(ps->lpVtbl->GetValue(ps, &PKEY_Friendly, (PV_ *)(uintptr_t)0x1000) == E_POINTER,
                      "PropertyStore::GetValue(bad pv) -> E_POINTER");
                if (ro_page) {
                    CHECK(ps->lpVtbl->GetValue(ps, &PKEY_Friendly, (PV_ *)ro_page) == E_POINTER,
                          "PropertyStore::GetValue(readonly pv) -> E_POINTER");
                }
                ps->lpVtbl->Release(ps);
            }
            IUnknown_Release(dev);
        }
        IUnknown_Release(en);
    }

    /* mfsinks.cpp SinkTimeSource::GetProperties & Services::GetService */
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    HMODULE mf = LoadLibraryA("mf.dll");
    CHECK(mfp != NULL && mf != NULL, "load mfplat.dll & mf.dll");
    if (mfp && mf) {
        HRESULT (WINAPI *pStart)(ULONG, DWORD) = (HRESULT (WINAPI *)(ULONG, DWORD))GetProcAddress(mfp, "MFStartup");
        HRESULT (WINAPI *pShut)(void) = (HRESULT (WINAPI *)(void))GetProcAddress(mfp, "MFShutdown");
        HRESULT (WINAPI *pCreateAR)(IUnknown *, IUnknown **) = (HRESULT (WINAPI *)(IUnknown *, IUnknown **))GetProcAddress(mf, "MFCreateAudioRenderer");
        CHECK(pStart && pShut && pCreateAR, "MFStartup/MFShutdown/MFCreateAudioRenderer");
        if (pStart && pShut && pCreateAR && pStart(0x20070, 0) == S_OK) {
            IUnknown *sink = NULL;
            hr = pCreateAR(NULL, &sink);
            CHECK(hr == S_OK && sink != NULL, "MFCreateAudioRenderer hr=0x%lx", (unsigned long)hr);
            if (sink) {
                static const GUID IID_IMFPresentationTimeSource_ = { 0x7ff12cce, 0xf76f, 0x41c2, { 0x86, 0x3b, 0x16, 0x66, 0xc8, 0xe5, 0xe1, 0x39 } };
                static const GUID IID_IMFGetService_ = { 0xfa993888, 0x4383, 0x415a, { 0xa9, 0x30, 0xdd, 0x47, 0x2a, 0x8c, 0xf6, 0xf7 } };
                static const GUID MF_RATE_CONTROL_SERVICE_ = { 0x866fa297, 0xb802, 0x4bf8, { 0x9d, 0xc9, 0x5e, 0x3b, 0x6a, 0x9f, 0x53, 0xc9 } };
                static const GUID IID_IMFRateSupport_ = { 0x0a9ccdbc, 0xd797, 0x4563, { 0x96, 0x67, 0x94, 0xec, 0x5d, 0x79, 0x29, 0x2d } };
                static const GUID MR_POLICY_VOLUME_SERVICE_ = { 0x1abaa2ac, 0x9d3b, 0x47c6, { 0xab, 0x48, 0xc5, 0x95, 0x06, 0xde, 0x78, 0x4d } };
                static const GUID IID_IMFSimpleAudioVolume_ = { 0x089edf13, 0xcf71, 0x4338, { 0x8d, 0x13, 0x9e, 0x56, 0x9d, 0xbd, 0xc3, 0x19 } };

                IUnknown *ts = NULL;
                if (IUnknown_QueryInterface(sink, &IID_IMFPresentationTimeSource_, (void **)&ts) == S_OK && ts) {
                    typedef struct { ULONGLONG qwCorrelationRate; GUID guidClockId; DWORD dwClockFlags; ULONGLONG qwClockFrequency; DWORD dwClockTolerance; DWORD dwClockJitter; } MFCLOCK_PROPS_;
                    void **tvt = *(void ***)ts;
                    /* IUnknown(3) + IMFClock(6): GetClockCharacteristics=3, GetCorrelatedTime=4, GetContinuityKey=5, GetState=6, GetProperties=7 */
                    typedef HRESULT (WINAPI *get_props_t)(void *, MFCLOCK_PROPS_ *);
                    MFCLOCK_PROPS_ props;
                    memset(&props, 0xaa, sizeof props);
                    CHECK(((get_props_t)tvt[7])(ts, &props) == S_OK && props.qwCorrelationRate == 0 && props.qwClockFrequency == 10000000ULL && props.dwClockTolerance == 50000 && props.dwClockJitter == 1,
                          "SinkTimeSource::GetProperties valid (freq=%llu tol=%lu jit=%lu)",
                          (unsigned long long)props.qwClockFrequency, (unsigned long)props.dwClockTolerance, (unsigned long)props.dwClockJitter);
                    CHECK(((get_props_t)tvt[7])(ts, NULL) == E_POINTER, "SinkTimeSource::GetProperties(NULL)");
                    CHECK(((get_props_t)tvt[7])(ts, (MFCLOCK_PROPS_ *)(uintptr_t)0x1000) == E_POINTER,
                          "SinkTimeSource::GetProperties(bad ptr)");
                    if (ro_page) {
                        CHECK(((get_props_t)tvt[7])(ts, (MFCLOCK_PROPS_ *)ro_page) == E_POINTER,
                              "SinkTimeSource::GetProperties(readonly)");
                    }
                    IUnknown_Release(ts);
                } else {
                    CHECK(0, "QI(IMFPresentationTimeSource) on audio renderer");
                }

                IUnknown *gs = NULL;
                if (IUnknown_QueryInterface(sink, &IID_IMFGetService_, (void **)&gs) == S_OK && gs) {
                    void **gvt = *(void ***)gs;
                    typedef HRESULT (WINAPI *get_svc_t)(void *, REFGUID, REFIID, void **);
                    IUnknown *rs = NULL;
                    CHECK(((get_svc_t)gvt[3])(gs, &MF_RATE_CONTROL_SERVICE_, &IID_IMFRateSupport_, (void **)&rs) == S_OK && rs,
                          "Services::GetService(RATE_CONTROL)");
                    if (rs) IUnknown_Release(rs);
                    IUnknown *sv = NULL;
                    CHECK(((get_svc_t)gvt[3])(gs, &MR_POLICY_VOLUME_SERVICE_, &IID_IMFSimpleAudioVolume_, (void **)&sv) == S_OK && sv,
                          "Services::GetService(POLICY_VOLUME)");
                    if (sv) IUnknown_Release(sv);
                    CHECK(((get_svc_t)gvt[3])(gs, &MF_RATE_CONTROL_SERVICE_, &IID_IMFRateSupport_, (void **)(uintptr_t)0x1000) == E_POINTER,
                          "Services::GetService(bad out) -> E_POINTER");
                    if (ro_page) {
                        CHECK(((get_svc_t)gvt[3])(gs, &MF_RATE_CONTROL_SERVICE_, &IID_IMFRateSupport_, (void **)ro_page) == E_POINTER,
                              "Services::GetService(readonly out) -> E_POINTER");
                        CHECK(((get_svc_t)gvt[3])(gs, &MR_POLICY_VOLUME_SERVICE_, &IID_IMFSimpleAudioVolume_, (void **)ro_page) == E_POINTER,
                              "Services::GetService(POLICY_VOLUME readonly out) -> E_POINTER");
                    }
                    void *tmp = (void *)(uintptr_t)0x1234;
                    CHECK(((get_svc_t)gvt[3])(gs, (const GUID *)(uintptr_t)0x1000, &IID_IMFRateSupport_, &tmp) == E_INVALIDARG && tmp == NULL,
                          "Services::GetService(bad svc) -> E_INVALIDARG");
                    tmp = (void *)(uintptr_t)0x1234;
                    CHECK(((get_svc_t)gvt[3])(gs, &MF_RATE_CONTROL_SERVICE_, (const GUID *)(uintptr_t)0x1000, &tmp) == E_INVALIDARG && tmp == NULL,
                          "Services::GetService(bad iid) -> E_INVALIDARG");
                    IUnknown_Release(gs);
                } else {
                    CHECK(0, "QI(IMFGetService) on audio renderer");
                }

                /* IMFMediaSink::Shutdown = slot 11 */
                void **svt = *(void ***)sink;
                ((HRESULT (WINAPI *)(void *))svt[11])(sink);
                IUnknown_Release(sink);
            }
            pShut();
        }
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
}

/* ================================================================== H84-PRF-04 & 05: rtworkq, threadpool, dinput, xinput, ws2_32_afd */
typedef struct RtwqCb RtwqCb;
typedef struct RtwqCbVtbl {
    HRESULT (WINAPI *QueryInterface)(RtwqCb *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(RtwqCb *);
    ULONG   (WINAPI *Release)(RtwqCb *);
    HRESULT (WINAPI *GetParameters)(RtwqCb *, DWORD *, DWORD *);
    HRESULT (WINAPI *Invoke)(RtwqCb *, IUnknown *);
} RtwqCbVtbl;
struct RtwqCb { const RtwqCbVtbl *lpVtbl; volatile LONG refs, hits; HANDLE ev; };
static HRESULT WINAPI rtwq_qi(RtwqCb *s, REFIID iid, void **o) { (void)iid; if (!o) return E_POINTER; *o = s; InterlockedIncrement(&s->refs); return S_OK; }
static ULONG WINAPI rtwq_add(RtwqCb *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI rtwq_rel(RtwqCb *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI rtwq_gp(RtwqCb *s, DWORD *f, DWORD *q) { (void)s; if (f) *f = 0; if (q) *q = 0; return S_OK; }
static HRESULT WINAPI rtwq_inv(RtwqCb *s, IUnknown *ar) { (void)ar; if (InterlockedIncrement(&s->hits) == 8) SetEvent(s->ev); return S_OK; }
static const RtwqCbVtbl k_rtwq_vtbl = { rtwq_qi, rtwq_add, rtwq_rel, rtwq_gp, rtwq_inv };

static volatile LONG g_timer_hits = 0;
static HANDLE g_timer_ev = NULL;
static void CALLBACK tp_timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER t)
{
    (void)inst; (void)ctx; (void)t;
    if (InterlockedIncrement(&g_timer_hits) == 1 && g_timer_ev) SetEvent(g_timer_ev);
}
static void CALLBACK tp_simple_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    (void)inst;
    SetEvent((HANDLE)ctx);
}

static void test_prf04_05_subsystems(void)
{
    /* rtworkq: NodePool::alloc/free + keep-ms lock/unlock platform & queue */
    HMODULE rtw = LoadLibraryA("rtworkq.dll");
    CHECK(rtw != NULL, "load rtworkq.dll");
    if (rtw) {
        HRESULT (WINAPI *pStart)(void) = (HRESULT (WINAPI *)(void))GetProcAddress(rtw, "RtwqStartup");
        HRESULT (WINAPI *pShut)(void) = (HRESULT (WINAPI *)(void))GetProcAddress(rtw, "RtwqShutdown");
        HRESULT (WINAPI *pLockP)(void) = (HRESULT (WINAPI *)(void))GetProcAddress(rtw, "RtwqLockPlatform");
        HRESULT (WINAPI *pUnlockP)(void) = (HRESULT (WINAPI *)(void))GetProcAddress(rtw, "RtwqUnlockPlatform");
        HRESULT (WINAPI *pLockQ)(DWORD) = (HRESULT (WINAPI *)(DWORD))GetProcAddress(rtw, "RtwqLockWorkQueue");
        HRESULT (WINAPI *pUnlockQ)(DWORD) = (HRESULT (WINAPI *)(DWORD))GetProcAddress(rtw, "RtwqUnlockWorkQueue");
        HRESULT (WINAPI *pCreateAR)(IUnknown *, void *, IUnknown *, IUnknown **) =
            (HRESULT (WINAPI *)(IUnknown *, void *, IUnknown *, IUnknown **))GetProcAddress(rtw, "RtwqCreateAsyncResult");
        HRESULT (WINAPI *pPut)(DWORD, LONG, IUnknown *) =
            (HRESULT (WINAPI *)(DWORD, LONG, IUnknown *))GetProcAddress(rtw, "RtwqPutWorkItem");
        if (pStart && pShut && pLockP && pUnlockP && pLockQ && pUnlockQ && pCreateAR && pPut) {
            CHECK(pStart() == S_OK, "RtwqStartup");
            XMM_BEGIN();
            HRESULT hlp = pLockP(), hup = pUnlockP(), hlq = pLockQ(1), huq = pUnlockQ(1);
            XMM_END("rtworkq lock/unlock platform & queue");
            CHECK(hlp == S_OK && hup == S_OK && hlq == S_OK && huq == S_OK, "rtworkq keep-ms locks");

            RtwqCb cb = { &k_rtwq_vtbl, 1, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
            IUnknown *ar = NULL;
            CHECK(pCreateAR(NULL, &cb, NULL, &ar) == S_OK && ar != NULL, "RtwqCreateAsyncResult");
            if (ar) {
                for (int i = 0; i < 8; i++) CHECK(pPut(1, 0, ar) == S_OK, "RtwqPutWorkItem %d", i);
                CHECK(WaitForSingleObject(cb.ev, 5000) == WAIT_OBJECT_0 && cb.hits == 8, "rtworkq 8 items ran");
                IUnknown_Release(ar);
            }
            CloseHandle(cb.ev);
            CHECK(pShut() == S_OK, "RtwqShutdown");
        }
    }

    /* threadpool: timer_arm_sysv + keep-ms timer_arm + SimplePairPool */
    g_timer_hits = 0;
    g_timer_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    PTP_TIMER t1 = CreateThreadpoolTimer(tp_timer_cb, NULL, NULL);
    PTP_TIMER t2 = CreateThreadpoolTimer(tp_timer_cb, NULL, NULL);
    CHECK(t1 != NULL && t2 != NULL, "CreateThreadpoolTimer");
    if (t1 && t2) {
        FILETIME ft_soon = { (DWORD)(-100000LL & 0xffffffffu), (DWORD)((-100000LL) >> 32) }; /* 10ms */
        FILETIME ft_far  = { (DWORD)(-500000000LL & 0xffffffffu), (DWORD)((-500000000LL) >> 32) }; /* 50s */
        XMM_BEGIN();
        SetThreadpoolTimer(t1, &ft_soon, 0, 0);
        SetThreadpoolTimer(t2, &ft_far, 0, 0);
        WaitForThreadpoolTimerCallbacks(t2, TRUE); /* exercises keep-ms WINAPI timer_arm */
        XMM_END("threadpool Set/WaitForThreadpoolTimerCallbacks");
        CHECK(WaitForSingleObject(g_timer_ev, 5000) == WAIT_OBJECT_0 && g_timer_hits == 1, "tp timer fired");
        WaitForThreadpoolTimerCallbacks(t1, FALSE);
        CloseThreadpoolTimer(t1);
        CloseThreadpoolTimer(t2);
    }
    CloseHandle(g_timer_ev);
    HANDLE sev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(TrySubmitThreadpoolCallback(tp_simple_cb, sev, NULL) && WaitForSingleObject(sev, 5000) == WAIT_OBJECT_0,
          "TrySubmitThreadpoolCallback (SimplePairPool)");
    CloseHandle(sev);

    /* dinput: DirectInput8Create + SysKeyboard Acquire/Poll/Unacquire */
    HMODULE di8 = LoadLibraryA("dinput8.dll");
    CHECK(di8 != NULL, "load dinput8.dll");
    if (di8) {
        static const GUID IID_IDirectInput8A_ = { 0xbf798030, 0x483a, 0x4da2, { 0xaa, 0x99, 0x5d, 0x64, 0xed, 0x36, 0x97, 0x00 } };
        static const GUID GUID_SysKeyboard_ = { 0x6f1d2b61, 0xd5a0, 0x11cf, { 0xbf, 0xc7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
        HRESULT (WINAPI *pDICreate)(HINSTANCE, DWORD, REFIID, void **, IUnknown *) =
            (HRESULT (WINAPI *)(HINSTANCE, DWORD, REFIID, void **, IUnknown *))GetProcAddress(di8, "DirectInput8Create");
        IUnknown *di = NULL;
        CHECK(pDICreate && pDICreate(GetModuleHandleW(NULL), 0x0800, &IID_IDirectInput8A_, (void **)&di, NULL) == S_OK && di,
              "DirectInput8Create");
        if (di) {
            void **dvt = *(void ***)di;
            typedef HRESULT (WINAPI *create_dev_t)(void *, REFGUID, IUnknown **, IUnknown *);
            IUnknown *kb = NULL;
            CHECK(((create_dev_t)dvt[3])(di, &GUID_SysKeyboard_, &kb, NULL) == S_OK && kb, "DI8::CreateDevice(SysKeyboard)");
            if (kb) {
                void **kvt = *(void ***)kb;
                /* Acquire=7, Unacquire=8, Poll=25 */
                ((HRESULT (WINAPI *)(void *))kvt[7])(kb);
                ((HRESULT (WINAPI *)(void *))kvt[25])(kb);
                ((HRESULT (WINAPI *)(void *))kvt[8])(kb);
                IUnknown_Release(kb);
            }
            IUnknown_Release(di);
        }
    }

    /* xinput: XInputGetState / XInputSetState / XInputGetCapabilities / XInputGetAudioDeviceIds / XInputEnable */
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    CHECK(xi != NULL, "load xinput1_4.dll");
    if (xi) {
        DWORD (WINAPI *pGetSt)(DWORD, void *) = (DWORD (WINAPI *)(DWORD, void *))GetProcAddress(xi, "XInputGetState");
        DWORD (WINAPI *pSetSt)(DWORD, void *) = (DWORD (WINAPI *)(DWORD, void *))GetProcAddress(xi, "XInputSetState");
        DWORD (WINAPI *pGetCap)(DWORD, DWORD, void *) = (DWORD (WINAPI *)(DWORD, DWORD, void *))GetProcAddress(xi, "XInputGetCapabilities");
        DWORD (WINAPI *pAudio)(DWORD, WCHAR *, UINT *, WCHAR *, UINT *) =
            (DWORD (WINAPI *)(DWORD, WCHAR *, UINT *, WCHAR *, UINT *))GetProcAddress(xi, "XInputGetAudioDeviceIds");
        void (WINAPI *pEn)(BOOL) = (void (WINAPI *)(BOOL))GetProcAddress(xi, "XInputEnable");
        if (pGetSt && pSetSt && pGetCap && pAudio && pEn) {
            BYTE st[32] = {0}, vib[8] = {0}, cap[64] = {0};
            UINT rn = 0, cn = 0;
            XMM_BEGIN();
            pEn(TRUE);
            DWORD r1 = pGetSt(3, st);
            DWORD r2 = pSetSt(3, vib);
            DWORD r3 = pGetCap(3, 0, cap);
            DWORD r4 = pAudio(3, NULL, &rn, NULL, &cn);
            XMM_END("xinput1_4 calls");
            CHECK((r1 == ERROR_SUCCESS || r1 == ERROR_DEVICE_NOT_CONNECTED) &&
                  (r2 == ERROR_SUCCESS || r2 == ERROR_DEVICE_NOT_CONNECTED) &&
                  (r3 == ERROR_SUCCESS || r3 == ERROR_DEVICE_NOT_CONNECTED) &&
                  (r4 == ERROR_SUCCESS || r4 == ERROR_DEVICE_NOT_CONNECTED),
                  "xinput1_4 return codes (%lu %lu %lu %lu)", (unsigned long)r1, (unsigned long)r2, (unsigned long)r3, (unsigned long)r4);
        }
    }

    /* ws2_32_afd: select() / WSAPoll() on loopback TCP pair */
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls != INVALID_SOCKET) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int slen = sizeof sa;
        if (bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(ls, 2) == 0 &&
            getsockname(ls, (struct sockaddr *)&sa, &slen) == 0) {
            SOCKET cs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (cs != INVALID_SOCKET && connect(cs, (struct sockaddr *)&sa, sizeof sa) == 0) {
                SOCKET as = accept(ls, NULL, NULL);
                if (as != INVALID_SOCKET) {
                    CHECK(send(cs, "ok", 2, 0) == 2, "send");
                    fd_set rfds;
                    FD_ZERO(&rfds);
                    FD_SET(as, &rfds);
                    struct timeval tv = { 1, 0 };
                    int sr = select(0, &rfds, NULL, NULL, &tv);
                    char buf[4] = {0};
                    CHECK(sr == 1 && FD_ISSET(as, &rfds) && recv(as, buf, 2, 0) == 2 && memcmp(buf, "ok", 2) == 0,
                          "ws2_32_afd select+recv");
                    closesocket(as);
                }
                closesocket(cs);
            }
        }
        closesocket(ls);
    }
    WSACleanup();
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_prf07_crt();
    test_prf08_11_msxml();
    test_wsi05_audio_mfsinks();
    test_prf04_05_subsystems();
    CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_H84_P1_PERF2_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H84_P1_PERF2_1440 FAILED (%ld/%ld)\n", (long)g_fails, (long)g_checks);
    return 1;
}
