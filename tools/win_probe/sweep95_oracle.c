/*
 * sweep95_oracle.c - Sweep Pack 95: RichEdit-RTF-TOM/ComCtl-Cal-Link-PropSheet/
 *                    UIAutomation-MSCTF/KTMW32-Transactions/OLE32-ComCat-Dispatch Fuzzer #61
 *
 * Five stateful domains (200 x 5 = 1,000 steps), completely headless and offline:
 *   1. fuzz.richedit_rtf      (200 steps): riched20.dll/msftedit.dll (EM_STREAMIN/EM_STREAMOUT text+RTF round-trips,
 *                                EM_SETTEXTEX/GETTEXTEX/GETTEXTLENGTHEX, EM_SETCHARFORMAT/GETCHARFORMAT,
 *                                EM_SETPARAFORMAT/GETPARAFORMAT, EM_FINDTEXTEXW, EM_EXSETSEL/EM_EXGETSEL/
 *                                EM_GETTEXTRANGE/EM_REPLACESEL, EM_UNDO/EM_REDO/EM_SETUNDOLIMIT/EMPTYUNDOBUFFER,
 *                                EM_FINDWORDBREAK, EM_SETZOOM/GETZOOM, EM_GETOLEINTERFACE -> ITextDocument/ITextRange/
 *                                ITextSelection/ITextFont/ITextPara)
 *   2. fuzz.comctl_cal_link_ps(200 steps): comctl32.dll (SysMonthCal32 cursel/range/today/color/maxsel/selrange/fdow,
 *                                SysDateTimePick32 systemtime/range/format/mccolor, SysLink HTML/LM_GETITEM/SETITEM,
 *                                CreatePropertySheetPageW/DestroyPropertySheetPage + modeless hidden PropertySheetW
 *                                PSM_ADDPAGE/REMOVEPAGE/SETCURSEL/HWNDTOINDEX/INDEXTOHWND/CHANGED/SETTITLE,
 *                                ReBarWindow32 bands/move/show/colors, msctls_hotkey32, SysIPAddress32)
 *   3. fuzz.uiautomation_msctf(200 steps): uiautomationcore.dll (UiaLookupId, UiaClientsAreListening,
 *                                UiaHostProviderFromHwnd, UiaGetReservedNotSupportedValue/MixedAttributeValue,
 *                                IUIAutomation conditions/walkers/cache requests/runtime IDs/programmatic names) +
 *                                msctf.dll (TF_CreateThreadMgr, ITfThreadMgr/ITfDocumentMgr/ITfContext lifecycle,
 *                                TF_CreateCategoryMgr GUID atoms, TF_CreateDisplayAttributeMgr,
 *                                TF_CreateInputProcessorProfiles read-only queries)
 *   4. fuzz.ktmw32_tx         (200 steps): ktmw32.dll (CreateTransaction, CommitTransaction/Async, RollbackTransaction/
 *                                Async, Get/SetTransactionInformation, GetTransactionId consistency, volatile
 *                                CreateTransactionManager/RecoverTransactionManager, CreateResourceManager/Recover,
 *                                CreateEnlistment, non-blocking GetNotificationResourceManager, PrePrepare/Prepare/
 *                                Commit/RollbackComplete, ReadOnlyEnlistment, SinglePhaseReject, invalid handles/flags)
 *   5. fuzz.ole32_comcat_disp (200 steps): ole32.dll (CoGetMalloc/IMalloc, ICatInformation/ICatRegister read-only &
 *                                error paths, CreateDataCache/IOleCache2/IPersistStorage on ILockBytes,
 *                                CreateGenericComposite/Item/Anti/Class/Pointer/File moniker edge cases) +
 *                                oleaut32.dll (CreateDispTypeInfo/CreateStdDispatch/DispGetIDsOfNames/DispInvoke,
 *                                SafeArray* edge cases, VarFormat/VarBstrFrom* locale-invariant)
 *
 * Static imports: ONLY kernel32.dll + CRT (everything else via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "no*" rows so the pack always emits exactly 1,000 rows. Only deterministic fields are
 * logged: never pointers, handles, random GUIDs/atoms, wall-clock dates, host-specific counts or uninitialized padding.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oaidl.h>
#include <oleauto.h>
#include <comcat.h>
#include <richedit.h>
#include <tom.h>
#include <commctrl.h>
#include <prsht.h>
#include <uiautomation.h>
#include <msctf.h>
#include <ktmw32.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 1;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    size_t i;
    for (i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

static uint32_t afnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }

static int step_catch(DWORD c)
{
    return (c & 0xE0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#define SAFE_CALL(tag, expr) do { __try { expr; } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { fprintf(stderr, "[sweep95] exc %08lX in %s\n", (unsigned long)GetExceptionCode(), (tag)); fflush(stderr); } } while (0)
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static DWORD g_main_tid;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c) || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#define SAFE_CALL(tag, expr) do { (void)(tag); expr; } while (0)
#endif

#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)

#define H(x) ((unsigned long)(x))

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }
static void com_clear(void **o) { com_rel(*o); *o = NULL; }

static void w2a(const WCHAR *s, size_t n, char *o, size_t on)
{
    size_t i = 0;
    for (; s && i < n && s[i] && i + 1 < on; i++) o[i] = (s[i] >= 0x20 && s[i] < 0x7F && s[i] != '\t') ? (char)s[i] : '?';
    o[i] = 0;
}

typedef void (*SW_STEPFN)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, char *, size_t);

static void run_domain(const char *dom, uint64_t seed, uint32_t nops, int ok, const char *stage, SW_STEPFN fn)
{
    volatile int step;
    for (step = 0; step < 200; step++) {
        char k[48], v[360];
        snprintf(k, sizeof(k), "fuzz.%s.%03d", dom, step);
        step_seed(seed, step);
        {
            volatile uint32_t op = rng_u32(nops), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
            STEP_TRY
            if (!ok) { emit(k, stage, "0", "-"); continue; }
            fn(op, a, b, c, d, v, sizeof(v));
            emit(k, v, "0", "-");
            STEP_END(k)
        }
    }
}

/* Shared dynamic user32 / ole32 / oleaut32 pointers (only kernel32 + CRT are statically imported). */
static HMODULE g_user32, g_ole32, g_oleaut;

static ATOM (WINAPI *p_RegisterClassExW)(const WNDCLASSEXW *);
static BOOL (WINAPI *p_UnregisterClassW)(LPCWSTR, HINSTANCE);
static HWND (WINAPI *p_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static BOOL (WINAPI *p_DestroyWindow)(HWND);
static LRESULT (WINAPI *p_DefWindowProcW)(HWND, UINT, WPARAM, LPARAM);
static LRESULT (WINAPI *p_SendMessageW)(HWND, UINT, WPARAM, LPARAM);
static BOOL (WINAPI *p_IsWindow)(HWND);

static HRESULT (WINAPI *p_CoInitializeEx)(LPVOID, DWORD);
static void (WINAPI *p_CoUninitialize)(void);
static HRESULT (WINAPI *p_CoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);
static HRESULT (WINAPI *p_CoGetMalloc)(DWORD, LPMALLOC *);
static void (WINAPI *p_CoTaskMemFree)(LPVOID);
static HRESULT (WINAPI *p_CreateBindCtx)(DWORD, LPBC *);
static HRESULT (WINAPI *p_CreateDataCache)(LPUNKNOWN, REFCLSID, REFIID, LPVOID *);
static HRESULT (WINAPI *p_CreateILockBytesOnHGlobal)(HGLOBAL, BOOL, LPLOCKBYTES *);
static HRESULT (WINAPI *p_StgCreateDocfileOnILockBytes)(ILockBytes *, DWORD, DWORD, IStorage **);
static HRESULT (WINAPI *p_CreateItemMoniker)(LPCOLESTR, LPCOLESTR, LPMONIKER *);
static HRESULT (WINAPI *p_CreateGenericComposite)(LPMONIKER, LPMONIKER, LPMONIKER *);
static HRESULT (WINAPI *p_CreateAntiMoniker)(LPMONIKER *);
static HRESULT (WINAPI *p_CreateClassMoniker)(REFCLSID, LPMONIKER *);
static HRESULT (WINAPI *p_CreatePointerMoniker)(LPUNKNOWN, LPMONIKER *);
static HRESULT (WINAPI *p_CreateFileMoniker)(LPCOLESTR, LPMONIKER *);

static BSTR (WINAPI *p_SysAllocString)(const OLECHAR *);
static void (WINAPI *p_SysFreeString)(BSTR);
static UINT (WINAPI *p_SysStringLen)(BSTR);
static void (WINAPI *p_VariantInit)(VARIANTARG *);
static HRESULT (WINAPI *p_VariantClear)(VARIANTARG *);

static void common_init(void)
{
    g_user32 = LoadLibraryA("user32.dll");
    g_ole32 = LoadLibraryA("ole32.dll");
    g_oleaut = LoadLibraryA("oleaut32.dll");
    LOAD(g_user32, RegisterClassExW); LOAD(g_user32, UnregisterClassW);
    LOAD(g_user32, CreateWindowExW); LOAD(g_user32, DestroyWindow);
    LOAD(g_user32, DefWindowProcW); LOAD(g_user32, SendMessageW);
    LOAD(g_user32, IsWindow);
    LOAD(g_ole32, CoInitializeEx); LOAD(g_ole32, CoUninitialize);
    LOAD(g_ole32, CoCreateInstance); LOAD(g_ole32, CoGetMalloc); LOAD(g_ole32, CoTaskMemFree);
    LOAD(g_ole32, CreateBindCtx); LOAD(g_ole32, CreateDataCache);
    LOAD(g_ole32, CreateILockBytesOnHGlobal); LOAD(g_ole32, StgCreateDocfileOnILockBytes);
    LOAD(g_ole32, CreateItemMoniker); LOAD(g_ole32, CreateGenericComposite);
    LOAD(g_ole32, CreateAntiMoniker); LOAD(g_ole32, CreateClassMoniker);
    LOAD(g_ole32, CreatePointerMoniker); LOAD(g_ole32, CreateFileMoniker);
    LOAD(g_oleaut, SysAllocString); LOAD(g_oleaut, SysFreeString); LOAD(g_oleaut, SysStringLen);
    LOAD(g_oleaut, VariantInit); LOAD(g_oleaut, VariantClear);
}

static void bstr_a(BSTR b, char *o, size_t on)
{
    char t[48];
    if (!b) { snprintf(o, on, "-"); return; }
    w2a(b, 44, t, sizeof(t));
    snprintf(o, on, "%u:%s", p_SysStringLen ? p_SysStringLen(b) : 0u, t);
}

static void bstr_free(BSTR *b)
{
    if (*b && p_SysFreeString) p_SysFreeString(*b);
    *b = NULL;
}

static LRESULT CALLBACK hidden_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return p_DefWindowProcW ? p_DefWindowProcW(h, m, wp, lp) : 0;
}

static HWND make_hidden_host(const WCHAR *cls)
{
    WNDCLASSEXW wc;
    if (!p_RegisterClassExW || !p_CreateWindowExW) return NULL;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = hidden_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = cls;
    p_RegisterClassExW(&wc);
    return p_CreateWindowExW(0, cls, L"sw95host", WS_OVERLAPPEDWINDOW, 0, 0, 480, 320, NULL, NULL, wc.hInstance, NULL);
}

/* =========================================================================
 * 1. fuzz.richedit_rtf: hidden RICHEDIT50W (msftedit.dll) and RichEdit20W
 *    (riched20.dll) controls plus a scratch RTF round-trip control. All
 *    controls use ES_AUTOHSCROLL | ES_MULTILINE and EM_SETTARGETDEVICE(0, 1)
 *    so line breaks depend strictly on explicit CR/LF, never DPI/fonts.
 * ========================================================================= */
static const GUID G_IID_ITextDocument = { 0x8CC497C0u, 0xA1DFu, 0x11CEu, { 0x80u, 0x98u, 0x00u, 0xAAu, 0x00u, 0x47u, 0xBEu, 0x5Du } };

typedef struct {
    const BYTE *src;
    LONG len;
    LONG pos;
    BYTE *dst;
    LONG cap;
    LONG written;
    int err_after;
} R1_STREAM;

static DWORD CALLBACK r1_stream_in(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    R1_STREAM *st = (R1_STREAM *)cookie;
    LONG rem = st->len - st->pos;
    if (st->err_after >= 0 && st->pos >= st->err_after) { *pcb = 0; return 77; }
    if (rem <= 0) { *pcb = 0; return 0; }
    if (cb > rem) cb = rem;
    memcpy(buf, st->src + st->pos, (size_t)cb);
    st->pos += cb;
    *pcb = cb;
    return 0;
}

static DWORD CALLBACK r1_stream_out(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    R1_STREAM *st = (R1_STREAM *)cookie;
    LONG space = st->cap - st->written;
    if (st->err_after >= 0 && st->written >= st->err_after) { *pcb = 0; return 88; }
    if (cb > space) cb = space;
    if (cb > 0) memcpy(st->dst + st->written, buf, (size_t)cb);
    st->written += cb;
    *pcb = cb;
    return 0;
}

static struct {
    HWND host;
    HWND re[2];
    HWND scratch;
    ITextDocument *doc[2];
    int has_re[2];
} R1;

static void r1_init_ctrl(HWND h)
{
    CHARFORMAT2W cf;
    PARAFORMAT2 pf;
    if (!h || !p_SendMessageW) return;
    p_SendMessageW(h, EM_SETTARGETDEVICE, 0, 1);
    p_SendMessageW(h, EM_SETUNDOLIMIT, 16, 0);
    memset(&cf, 0, sizeof(cf));
    cf.cbSize = sizeof(cf);
    cf.dwMask = CFM_BOLD | CFM_ITALIC | CFM_UNDERLINE | CFM_STRIKEOUT | CFM_SIZE | CFM_COLOR | CFM_FACE;
    cf.dwEffects = 0;
    cf.yHeight = 240;
    cf.crTextColor = RGB(0x10, 0x20, 0x30);
    wcscpy(cf.szFaceName, L"Arial");
    p_SendMessageW(h, EM_SETCHARFORMAT, SCF_DEFAULT, (LPARAM)&cf);
    memset(&pf, 0, sizeof(pf));
    pf.cbSize = sizeof(pf);
    pf.dwMask = PFM_ALIGNMENT | PFM_STARTINDENT | PFM_RIGHTINDENT | PFM_OFFSET;
    pf.wAlignment = PFA_LEFT;
    p_SendMessageW(h, EM_SETPARAFORMAT, 0, (LPARAM)&pf);
    p_SendMessageW(h, WM_SETTEXT, 0, (LPARAM)L"Alpha beta gamma\r\nDelta epsilon zeta\r\nEta theta");
    p_SendMessageW(h, EM_EMPTYUNDOBUFFER, 0, 0);
}

static HWND r1_pick(uint32_t x, int *idx)
{
    int i = (int)(x & 1u);
    if (!R1.has_re[i]) i ^= 1;
    *idx = i;
    return R1.re[i];
}

static void r1_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int idx = 0;
    HWND h = r1_pick(a, &idx);
    if (!h) { snprintf(v, vn, "noctrl"); return; }

    switch (op) {
    case 0: {
        static const char *const rtfs[4] = {
            "{\\rtf1\\ansi{\\colortbl;\\red200\\green10\\blue20;}\\b Bold\\b0  plain\\par \\i Ital\\i0  end}",
            "{\\rtf1\\ansi\\qc Center line\\par \\qr Right \\cf0 text\\par Third}",
            "{\\rtf1\\ansi\\ul Under\\ulnone \\strike Strike\\strike0  num123}",
            "{\\rtf1\\ansi broken_rtf_missing_brace"
        };
        static const WCHAR *const wtxts[3] = {
            L"StreamOne\r\nLineTwo",
            L"Hello RichEdit World 42!",
            L"A\r\nB\r\nC\r\nD"
        };
        R1_STREAM st;
        EDITSTREAM es;
        UINT fmt;
        LRESULT res;
        int mode = (int)(b % 4);
        memset(&st, 0, sizeof(st));
        st.err_after = ((c % 9) == 0) ? 12 : -1;
        if (mode == 0) {
            const char *s = rtfs[d % 4];
            st.src = (const BYTE *)s;
            st.len = (LONG)strlen(s);
            fmt = SF_RTF | ((c & 1) ? SFF_SELECTION : 0u);
        } else if (mode == 1) {
            const WCHAR *w = wtxts[d % 3];
            st.src = (const BYTE *)w;
            st.len = (LONG)(wcslen(w) * sizeof(WCHAR));
            fmt = SF_TEXT | SF_UNICODE | ((c & 1) ? SFF_SELECTION : 0u);
        } else if (mode == 2) {
            const char *s = "AnsiStream\r\nSecondRow";
            st.src = (const BYTE *)s;
            st.len = (LONG)strlen(s);
            fmt = SF_TEXT | ((c & 1) ? SFF_SELECTION : 0u);
        } else {
            st.src = (const BYTE *)"";
            st.len = 0;
            fmt = SF_TEXT;
        }
        es.dwCookie = (DWORD_PTR)&st;
        es.dwError = 0;
        es.pfnCallback = r1_stream_in;
        res = p_SendMessageW(h, EM_STREAMIN, fmt, (LPARAM)&es);
        {
            GETTEXTLENGTHEX gtl = { GTL_NUMCHARS, 1200 };
            LRESULT len = p_SendMessageW(h, EM_GETTEXTLENGTHEX, (WPARAM)&gtl, 0);
            snprintf(v, vn, "sin:%d,m%d,s%u,e%d:r%ld,err%lu,len%ld",
                     idx, mode, c & 1u, st.err_after, (long)res, H(es.dwError), (long)len);
        }
        break;
    }
    case 1: {
        BYTE out[4096];
        R1_STREAM st;
        EDITSTREAM es;
        int is_rtf = (int)(b & 1u);
        LRESULT res;
        memset(out, 0, sizeof(out));
        memset(&st, 0, sizeof(st));
        st.dst = out;
        st.cap = (LONG)sizeof(out);
        st.err_after = ((c % 11) == 0) ? 16 : -1;
        es.dwCookie = (DWORD_PTR)&st;
        es.dwError = 0;
        es.pfnCallback = r1_stream_out;
        res = p_SendMessageW(h, EM_STREAMOUT, is_rtf ? SF_RTF : (SF_TEXT | SF_UNICODE), (LPARAM)&es);
        if (is_rtf) {
            uint32_t rt_hash = 0;
            LRESULT rt_len = -1;
            if (R1.scratch && es.dwError == 0 && st.written > 0) {
                R1_STREAM sin;
                EDITSTREAM esin;
                WCHAR plain[256];
                memset(&sin, 0, sizeof(sin));
                sin.src = out;
                sin.len = st.written;
                sin.err_after = -1;
                esin.dwCookie = (DWORD_PTR)&sin;
                esin.dwError = 0;
                esin.pfnCallback = r1_stream_in;
                p_SendMessageW(R1.scratch, EM_STREAMIN, SF_RTF, (LPARAM)&esin);
                memset(plain, 0, sizeof(plain));
                rt_len = p_SendMessageW(R1.scratch, WM_GETTEXT, 255, (LPARAM)plain);
                if (rt_len > 0) rt_hash = afnv(plain, (size_t)rt_len * sizeof(WCHAR));
            }
            snprintf(v, vn, "sout_rtf:%d,ea%d:r%d,err%lu,nz%d,rt%ld,h%08lX",
                     idx, st.err_after, res > 0 ? 1 : 0, H(es.dwError), st.written > 0 ? 1 : 0, (long)rt_len, H(rt_hash));
        } else {
            uint32_t h1 = st.written > 0 ? afnv(out, (size_t)st.written) : 0;
            snprintf(v, vn, "sout_txt:%d,ea%d:r%ld,err%lu,w%ld,h%08lX",
                     idx, st.err_after, (long)res, H(es.dwError), (long)st.written, H(h1));
        }
        break;
    }
    case 2: {
        static const WCHAR *const wtxts[4] = {
            L"One two three\r\nFour five",
            L"Quick brown fox",
            L"",
            L"X\rY\r\nZ"
        };
        SETTEXTEX ste;
        GETTEXTLENGTHEX gtl;
        GETTEXTEX gte;
        WCHAR buf[128];
        LRESULT r1, l1, l2, g1;
        ste.flags = (b & 1) ? ST_SELECTION : ((b & 2) ? ST_KEEPUNDO : ST_DEFAULT);
        ste.codepage = 1200;
        r1 = p_SendMessageW(h, EM_SETTEXTEX, (WPARAM)&ste, (LPARAM)wtxts[c % 4]);
        gtl.flags = GTL_NUMCHARS; gtl.codepage = 1200;
        l1 = p_SendMessageW(h, EM_GETTEXTLENGTHEX, (WPARAM)&gtl, 0);
        gtl.flags = GTL_USECRLF | GTL_NUMCHARS; gtl.codepage = 1200;
        l2 = p_SendMessageW(h, EM_GETTEXTLENGTHEX, (WPARAM)&gtl, 0);
        memset(&gte, 0, sizeof(gte));
        gte.cb = sizeof(buf);
        gte.flags = (d & 1) ? GT_USECRLF : GT_DEFAULT;
        gte.codepage = 1200;
        memset(buf, 0, sizeof(buf));
        g1 = p_SendMessageW(h, EM_GETTEXTEX, (WPARAM)&gte, (LPARAM)buf);
        snprintf(v, vn, "stex:%d,f%lu:r%ld,l%ld/%ld,g%ld,h%08lX",
                 idx, H(ste.flags), (long)r1, (long)l1, (long)l2, (long)g1,
                 H(g1 > 0 ? afnv(buf, (size_t)(g1 < 127 ? g1 : 127) * sizeof(WCHAR)) : 0));
        break;
    }
    case 3: {
        CHARRANGE cr, got;
        WCHAR sel[512];
        LRESULT rset, stype, slen = -2;
        LONG p1 = (LONG)(b % 40) - 2;
        LONG p2 = (c % 5 == 0) ? -1 : ((LONG)(c % 40) - 2);
        cr.cpMin = p1; cr.cpMax = p2;
        rset = p_SendMessageW(h, EM_EXSETSEL, 0, (LPARAM)&cr);
        got.cpMin = -9; got.cpMax = -9;
        p_SendMessageW(h, EM_EXGETSEL, 0, (LPARAM)&got);
        stype = p_SendMessageW(h, EM_SELECTIONTYPE, 0, 0);
        memset(sel, 0, sizeof(sel));
        if (got.cpMax >= got.cpMin && (got.cpMax - got.cpMin) < 200) {
            slen = p_SendMessageW(h, EM_GETSELTEXT, 0, (LPARAM)sel);
        }
        snprintf(v, vn, "sel:%d,(%ld,%ld):r%ld,(%ld,%ld),t%ld,n%ld,h%08lX",
                 idx, (long)p1, (long)p2, (long)rset, (long)got.cpMin, (long)got.cpMax, (long)stype, (long)slen,
                 H(slen > 0 ? afnv(sel, (size_t)(slen < 511 ? slen : 511) * sizeof(WCHAR)) : 0));
        break;
    }
    case 4: {
        TEXTRANGEW tr;
        GETTEXTLENGTHEX gtl = { GTL_NUMCHARS, 1200 };
        LRESULT tot = p_SendMessageW(h, EM_GETTEXTLENGTHEX, (WPARAM)&gtl, 0);
        WCHAR buf[512];
        LRESULT n;
        memset(buf, 0, sizeof(buf));
        tr.chrg.cpMin = (LONG)(b % 30);
        if (c % 4 == 0) tr.chrg.cpMax = (tot >= 0 && tot <= 200) ? -1 : (tr.chrg.cpMin + 64);
        else tr.chrg.cpMax = (LONG)(c % 35);
        tr.lpstrText = buf;
        n = p_SendMessageW(h, EM_GETTEXTRANGE, 0, (LPARAM)&tr);
        snprintf(v, vn, "trng:%d,(%ld,%ld):n%ld,h%08lX",
                 idx, (long)tr.chrg.cpMin, (long)tr.chrg.cpMax, (long)n,
                 H(n > 0 ? afnv(buf, (size_t)(n < 511 ? n : 511) * sizeof(WCHAR)) : 0));
        break;
    }
    case 5: {
        static const WCHAR *const reps[4] = { L"[INS]", L"", L"LineA\r\nLineB", L"word " };
        LRESULT r1, m1, m2;
        p_SendMessageW(h, EM_SETMODIFY, (b & 1) ? TRUE : FALSE, 0);
        r1 = p_SendMessageW(h, EM_REPLACESEL, (c & 1) ? TRUE : FALSE, (LPARAM)reps[d % 4]);
        m1 = p_SendMessageW(h, EM_GETMODIFY, 0, 0);
        p_SendMessageW(h, EM_SETMODIFY, FALSE, 0);
        m2 = p_SendMessageW(h, EM_GETMODIFY, 0, 0);
        snprintf(v, vn, "rep:%d,u%u:r%ld,m%ld/%ld", idx, c & 1u, (long)r1, (long)m1, (long)m2);
        break;
    }
    case 6: {
        CHARFORMAT2W cf, got;
        UINT scf = (b % 3 == 0) ? SCF_ALL : ((b % 3 == 1) ? SCF_SELECTION : SCF_DEFAULT);
        DWORD req = CFM_BOLD | CFM_ITALIC | CFM_UNDERLINE | CFM_STRIKEOUT | CFM_SIZE | CFM_COLOR;
        LRESULT rset, rget;
        memset(&cf, 0, sizeof(cf));
        cf.cbSize = sizeof(cf);
        cf.dwMask = req;
        cf.dwEffects = ((c & 1) ? CFE_BOLD : 0u) | ((c & 2) ? CFE_ITALIC : 0u) |
                       ((c & 4) ? CFE_UNDERLINE : 0u) | ((c & 8) ? CFE_STRIKEOUT : 0u);
        cf.yHeight = 160 + (LONG)(d % 6) * 40;
        cf.crTextColor = RGB((c * 17) & 0xFF, (d * 31) & 0xFF, (b * 13) & 0xFF);
        rset = p_SendMessageW(h, EM_SETCHARFORMAT, scf, (LPARAM)&cf);
        memset(&got, 0, sizeof(got));
        got.cbSize = sizeof(got);
        rget = p_SendMessageW(h, EM_GETCHARFORMAT, (scf == SCF_DEFAULT) ? SCF_DEFAULT : SCF_SELECTION, (LPARAM)&got);
        snprintf(v, vn, "cf:%d,s%u:r%ld,m%08lX,ef%08lX,yh%ld,col%06lX",
                 idx, scf, (long)rset, H((DWORD)rget & req), H(got.dwEffects & (CFE_BOLD | CFE_ITALIC | CFE_UNDERLINE | CFE_STRIKEOUT)),
                 (long)got.yHeight, H(got.crTextColor & 0xFFFFFFu));
        break;
    }
    case 7: {
        PARAFORMAT2 pf, got;
        LRESULT rset, rget;
        static const WORD aligns[3] = { PFA_LEFT, PFA_RIGHT, PFA_CENTER };
        memset(&pf, 0, sizeof(pf));
        pf.cbSize = sizeof(pf);
        pf.dwMask = PFM_ALIGNMENT | PFM_STARTINDENT | PFM_RIGHTINDENT | PFM_OFFSET | PFM_NUMBERING | PFM_TABSTOPS;
        pf.wAlignment = aligns[b % 3];
        pf.dxStartIndent = (LONG)(c % 5) * 180;
        pf.dxRightIndent = (LONG)(d % 4) * 120;
        pf.dxOffset = (LONG)((b >> 2) % 3) * 90;
        pf.wNumbering = (c & 8) ? PFN_BULLET : 0;
        pf.cTabCount = 2;
        pf.rgxTabs[0] = 720;
        pf.rgxTabs[1] = 1440;
        rset = p_SendMessageW(h, EM_SETPARAFORMAT, 0, (LPARAM)&pf);
        memset(&got, 0, sizeof(got));
        got.cbSize = sizeof(got);
        rget = p_SendMessageW(h, EM_GETPARAFORMAT, 0, (LPARAM)&got);
        snprintf(v, vn, "pf:%d:r%ld,m%08lX,al%u,in%ld/%ld/%ld,num%u,tab%d",
                 idx, (long)rset, H((DWORD)rget & pf.dwMask), (unsigned)got.wAlignment,
                 (long)got.dxStartIndent, (long)got.dxRightIndent, (long)got.dxOffset,
                 (unsigned)got.wNumbering, (int)got.cTabCount);
        break;
    }
    case 8: {
        static const WCHAR *const needles[5] = { L"beta", L"ALPHA", L"Line", L"missing_xyz", L"a" };
        FINDTEXTEXW ft;
        WPARAM fl = ((b & 1) ? 0x1u /* FR_DOWN */ : 0u) | ((b & 2) ? 0x4u /* FR_MATCHCASE */ : 0u) | ((b & 4) ? 0x2u /* FR_WHOLEWORD */ : 0u);
        LRESULT pos;
        memset(&ft, 0, sizeof(ft));
        ft.chrg.cpMin = (fl & 0x1u) ? (LONG)(c % 10) : (LONG)(20 + (c % 20));
        ft.chrg.cpMax = (fl & 0x1u) ? -1 : 0;
        ft.lpstrText = needles[d % 5];
        ft.chrgText.cpMin = -5; ft.chrgText.cpMax = -5;
        pos = p_SendMessageW(h, EM_FINDTEXTEXW, fl, (LPARAM)&ft);
        snprintf(v, vn, "find:%d,f%lu,n%u:p%ld,(%ld,%ld)",
                 idx, H(fl), d % 5u, (long)pos, (long)ft.chrgText.cpMin, (long)ft.chrgText.cpMax);
        break;
    }
    case 9: {
        LRESULT cu1 = p_SendMessageW(h, EM_CANUNDO, 0, 0);
        LRESULT cr1 = p_SendMessageW(h, EM_CANREDO, 0, 0);
        LRESULT act = (b & 1) ? p_SendMessageW(h, EM_UNDO, 0, 0) : p_SendMessageW(h, EM_REDO, 0, 0);
        LRESULT cu2 = p_SendMessageW(h, EM_CANUNDO, 0, 0);
        LRESULT cr2 = p_SendMessageW(h, EM_CANREDO, 0, 0);
        GETTEXTLENGTHEX gtl = { GTL_NUMCHARS, 1200 };
        LRESULT len = p_SendMessageW(h, EM_GETTEXTLENGTHEX, (WPARAM)&gtl, 0);
        snprintf(v, vn, "undo:%d,w%u:b%ld/%ld,r%ld,a%ld/%ld,len%ld",
                 idx, b & 1u, (long)cu1, (long)cr1, (long)act, (long)cu2, (long)cr2, (long)len);
        break;
    }
    case 10: {
        LRESULT rlim = p_SendMessageW(h, EM_SETUNDOLIMIT, (b % 4 == 0) ? 0 : (4 + (b % 20)), 0);
        if (c & 1) p_SendMessageW(h, EM_EMPTYUNDOBUFFER, 0, 0);
        p_SendMessageW(h, EM_STOPGROUPTYPING, 0, 0);
        snprintf(v, vn, "ulim:%d,e%u:r%ld,cu%ld,cr%ld",
                 idx, c & 1u, (long)rlim,
                 (long)p_SendMessageW(h, EM_CANUNDO, 0, 0),
                 (long)p_SendMessageW(h, EM_CANREDO, 0, 0));
        break;
    }
    case 11: {
        LRESULT lc = p_SendMessageW(h, EM_GETLINECOUNT, 0, 0);
        LRESULT li = p_SendMessageW(h, EM_LINEINDEX, (WPARAM)(b % 5), 0);
        LRESULT ll = p_SendMessageW(h, EM_LINELENGTH, (WPARAM)(c % 24), 0);
        LRESULT lf = p_SendMessageW(h, EM_EXLINEFROMCHAR, 0, (LPARAM)(d % 30));
        snprintf(v, vn, "line:%d:cnt%ld,idx%ld,len%ld,from%ld", idx, (long)lc, (long)li, (long)ll, (long)lf);
        break;
    }
    case 12: {
        LRESULT prev_bg = p_SendMessageW(h, EM_SETBKGNDCOLOR, 0, (LPARAM)RGB(0xF0, 0xF4, (b & 0xFF)));
        LRESULT ro1 = p_SendMessageW(h, EM_SETREADONLY, (c & 1) ? TRUE : FALSE, 0);
        p_SendMessageW(h, EM_SETREADONLY, FALSE, 0);
        p_SendMessageW(h, EM_EXLIMITTEXT, 0, (LPARAM)(2048 + (d % 4) * 1024));
        LRESULT lim = p_SendMessageW(h, EM_GETLIMITTEXT, 0, 0);
        LRESULT em1 = p_SendMessageW(h, EM_SETEVENTMASK, 0, (LPARAM)(ENM_CHANGE | ENM_SELCHANGE));
        LRESULT em2 = p_SendMessageW(h, EM_GETEVENTMASK, 0, 0);
        snprintf(v, vn, "opt:%d:bg%06lX,ro%ld,lim%ld,em%lX/%lX",
                 idx, H(prev_bg & 0xFFFFFFu), (long)ro1, (long)lim, H(em1), H(em2));
        break;
    }
    case 13: {
        static const int nums[5] = { 0, 1, 3, 2, 100 };
        static const int dens[5] = { 0, 2, 2, 1, 1 };
        int k = (int)(b % 5);
        LRESULT rset = p_SendMessageW(h, EM_SETZOOM, (WPARAM)nums[k], (LPARAM)dens[k]);
        LONG gn = -1, gd = -1;
        LRESULT rget = p_SendMessageW(h, EM_GETZOOM, (WPARAM)&gn, (LPARAM)&gd);
        snprintf(v, vn, "zoom:%d,%d/%d:s%ld,g%ld,%ld/%ld", idx, nums[k], dens[k], (long)rset, (long)rget, (long)gn, (long)gd);
        break;
    }
    case 14: {
        static const WPARAM wb[6] = { WB_LEFT, WB_RIGHT, WB_MOVEWORDLEFT, WB_MOVEWORDRIGHT, WB_ISDELIMITER, WB_CLASSIFY };
        LRESULT r = p_SendMessageW(h, EM_FINDWORDBREAK, wb[b % 6], (LPARAM)(c % 20));
        snprintf(v, vn, "wb:%d,o%u,p%u:r%ld", idx, b % 6u, c % 20u, (long)r);
        break;
    }
    case 15: {
        ITextDocument *doc = R1.doc[idx];
        ITextRange *rng = NULL;
        HRESULT hr;
        long s = 0, e = 0;
        BSTR txt = NULL;
        char s1[64] = "-";
        if (!doc) { snprintf(v, vn, "tom_rng:%d:nodoc", idx); break; }
        hr = ITextDocument_Range(doc, (long)(b % 12), (long)(c % 25), &rng);
        if (SUCCEEDED(hr) && rng) {
            ITextRange_GetStart(rng, &s);
            ITextRange_GetEnd(rng, &e);
            ITextRange_GetText(rng, &txt);
            bstr_a(txt, s1, sizeof(s1));
            bstr_free(&txt);
            ITextRange_Release(rng);
        }
        snprintf(v, vn, "tom_rng:%d:hr%08lX,(%ld,%ld),'%s'", idx, H(hr), s, e, s1);
        break;
    }
    case 16: {
        ITextDocument *doc = R1.doc[idx];
        ITextRange *rng = NULL;
        HRESULT hr, hr2 = E_FAIL, hr3 = E_FAIL;
        long moved = 0, s = -1, e = -1;
        if (!doc) { snprintf(v, vn, "tom_mv:%d:nodoc", idx); break; }
        hr = ITextDocument_Range(doc, 0, (long)(b % 10), &rng);
        if (SUCCEEDED(hr) && rng) {
            BSTR bs = p_SysAllocString ? p_SysAllocString((c & 1) ? L"TOM" : L"Edit") : NULL;
            if (bs && (c & 2)) { hr2 = ITextRange_SetText(rng, bs); bstr_free(&bs); }
            else { bstr_free(&bs); hr2 = ITextRange_Collapse(rng, (c & 1) ? tomEnd : tomStart); }
            hr3 = ITextRange_Move(rng, (d & 1) ? tomCharacter : tomWord, (long)((d % 7) - 3), &moved);
            ITextRange_GetStart(rng, &s);
            ITextRange_GetEnd(rng, &e);
            ITextRange_Release(rng);
        }
        snprintf(v, vn, "tom_mv:%d:hr%08lX/%08lX/%08lX,m%ld,(%ld,%ld)", idx, H(hr), H(hr2), H(hr3), moved, s, e);
        break;
    }
    case 17: {
        ITextDocument *doc = R1.doc[idx];
        ITextRange *rng = NULL;
        HRESULT hr, hrf = E_FAIL;
        long flen = -1, slen = -1, ch = -1;
        if (!doc) { snprintf(v, vn, "tom_fnd:%d:nodoc", idx); break; }
        hr = ITextDocument_Range(doc, 0, 0, &rng);
        if (SUCCEEDED(hr) && rng) {
            BSTR pat = p_SysAllocString ? p_SysAllocString((b & 1) ? L"beta" : L"e") : NULL;
            if (pat) {
                hrf = ITextRange_FindText(rng, pat, tomForward, (c & 1) ? tomMatchCase : 0, &flen);
                bstr_free(&pat);
            }
            ITextRange_GetStoryLength(rng, &slen);
            ITextRange_GetChar(rng, &ch);
            ITextRange_Release(rng);
        }
        snprintf(v, vn, "tom_fnd:%d:hr%08lX/%08lX,fl%ld,sl%ld,ch%ld", idx, H(hr), H(hrf), flen, slen, ch);
        break;
    }
    case 18: {
        ITextDocument *doc = R1.doc[idx];
        ITextSelection *sel = NULL;
        HRESULT hr, hf1 = E_FAIL, hf2 = E_FAIL;
        long cnt1 = -1, cnt2 = -1, s = -1, e = -1;
        if (!doc) { snprintf(v, vn, "tom_sel:%d:nodoc", idx); break; }
        hf1 = ITextDocument_Freeze(doc, &cnt1);
        hr = ITextDocument_GetSelection(doc, &sel);
        if (SUCCEEDED(hr) && sel) {
            ITextSelection_SetRange(sel, (long)(b % 8), (long)(8 + (c % 8)));
            ITextSelection_GetStart(sel, &s);
            ITextSelection_GetEnd(sel, &e);
            ITextSelection_Release(sel);
        }
        hf2 = ITextDocument_Unfreeze(doc, &cnt2);
        snprintf(v, vn, "tom_sel:%d:frz%08lX/%ld,%08lX/%ld,hr%08lX,(%ld,%ld)",
                 idx, H(hf1), cnt1, H(hf2), cnt2, H(hr), s, e);
        break;
    }
    case 19: {
        ITextDocument *doc = R1.doc[idx];
        ITextRange *rng = NULL;
        ITextFont *fnt = NULL;
        ITextPara *par = NULL;
        HRESULT hr, hrf = E_FAIL, hrp = E_FAIL;
        long bold = 0, ital = 0, align = 0;
        float fsz = 0.0f;
        if (!doc) { snprintf(v, vn, "tom_fmt:%d:nodoc", idx); break; }
        hr = ITextDocument_Range(doc, 0, 4, &rng);
        if (SUCCEEDED(hr) && rng) {
            hrf = ITextRange_GetFont(rng, &fnt);
            if (SUCCEEDED(hrf) && fnt) {
                ITextFont_SetBold(fnt, (b & 1) ? tomTrue : tomFalse);
                ITextFont_SetItalic(fnt, (c & 1) ? tomTrue : tomFalse);
                ITextFont_SetSize(fnt, (float)(10 + (d % 8)));
                ITextFont_GetBold(fnt, &bold);
                ITextFont_GetItalic(fnt, &ital);
                ITextFont_GetSize(fnt, &fsz);
                ITextFont_Release(fnt);
            }
            hrp = ITextRange_GetPara(rng, &par);
            if (SUCCEEDED(hrp) && par) {
                ITextPara_SetAlignment(par, (long)(b % 3));
                ITextPara_GetAlignment(par, &align);
                ITextPara_Release(par);
            }
            ITextRange_Release(rng);
        }
        snprintf(v, vn, "tom_fmt:%d:hr%08lX/%08lX/%08lX,b%ld,i%ld,sz%d,al%ld",
                 idx, H(hr), H(hrf), H(hrp), bold, ital, (int)fsz, align);
        break;
    }
    }
}

static void fuzz_richedit_rtf(void)
{
    const uint64_t seed = 0x9501524943480001ULL;
    HMODULE m50 = LoadLibraryA("msftedit.dll");
    HMODULE m20 = LoadLibraryA("riched20.dll");
    int ok = 0, co = 0;
    memset(&R1, 0, sizeof(R1));
    if (p_CoInitializeEx) co = SUCCEEDED(p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED));
    R1.host = make_hidden_host(L"SW95RichHost");
    if (R1.host && p_CreateWindowExW) {
        DWORD sty = WS_CHILD | ES_MULTILINE | ES_AUTOHSCROLL | ES_AUTOVSCROLL;
        if (m50) {
            R1.re[0] = p_CreateWindowExW(0, L"RICHEDIT50W", L"", sty, 0, 0, 400, 200, R1.host, (HMENU)101, GetModuleHandleW(NULL), NULL);
            R1.scratch = p_CreateWindowExW(0, L"RICHEDIT50W", L"", sty, 0, 0, 400, 200, R1.host, (HMENU)103, GetModuleHandleW(NULL), NULL);
        }
        if (m20) {
            R1.re[1] = p_CreateWindowExW(0, L"RichEdit20W", L"", sty, 0, 0, 400, 200, R1.host, (HMENU)102, GetModuleHandleW(NULL), NULL);
            if (!R1.scratch) R1.scratch = p_CreateWindowExW(0, L"RichEdit20W", L"", sty, 0, 0, 400, 200, R1.host, (HMENU)103, GetModuleHandleW(NULL), NULL);
        }
        for (int i = 0; i < 2; i++) {
            if (R1.re[i]) {
                IUnknown *unk = NULL;
                R1.has_re[i] = 1;
                r1_init_ctrl(R1.re[i]);
                if (p_SendMessageW(R1.re[i], EM_GETOLEINTERFACE, 0, (LPARAM)&unk) && unk) {
                    void *doc = NULL;
                    if (SUCCEEDED(VCALL(unk, 0, PFN_QI)(unk, &G_IID_ITextDocument, &doc))) R1.doc[i] = (ITextDocument *)doc;
                    com_rel(unk);
                }
                ok = 1;
            }
        }
        if (R1.scratch) r1_init_ctrl(R1.scratch);
    }
    run_domain("richedit_rtf", seed, 20, ok, (m50 || m20) ? "noctrl" : "nodll", r1_step);
    SAFE_CALL("r1_rel_doc0", com_clear((void **)&R1.doc[0]));
    SAFE_CALL("r1_rel_doc1", com_clear((void **)&R1.doc[1]));
    if (R1.host && p_DestroyWindow) SAFE_CALL("r1_destroy_host", p_DestroyWindow(R1.host));
    if (p_UnregisterClassW) SAFE_CALL("r1_unreg", p_UnregisterClassW(L"SW95RichHost", GetModuleHandleW(NULL)));
    if (co && p_CoUninitialize) SAFE_CALL("r1_couninit", p_CoUninitialize());
}

/* =========================================================================
 * 2. fuzz.comctl_cal_link_ps: SysMonthCal32, SysDateTimePick32, SysLink,
 *    modeless hidden PropertySheetW + CreatePropertySheetPageW,
 *    ReBarWindow32, msctls_hotkey32, SysIPAddress32.
 *    Fixed synthetic dates (2025-06-15) are applied immediately on creation
 *    so wall-clock dates never leak into any row.
 * ========================================================================= */
static BOOL (WINAPI *p_InitCommonControlsEx)(const INITCOMMONCONTROLSEX *);
static HPROPSHEETPAGE (WINAPI *p_CreatePropertySheetPageW)(LPCPROPSHEETPAGEW);
static BOOL (WINAPI *p_DestroyPropertySheetPage)(HPROPSHEETPAGE);
static INT_PTR (WINAPI *p_PropertySheetW)(LPCPROPSHEETHEADERW);

typedef struct {
    DLGTEMPLATE dt;
    WORD menu;
    WORD cls;
    WORD title;
} C2_DLG;

static const C2_DLG g_c2_dlg = {
    { WS_CHILD | WS_CAPTION, 0, 0, 0, 0, 140, 80 }, 0, 0, 0
};

static INT_PTR CALLBACK c2_page_dlgproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)h; (void)wp; (void)lp;
    if (m == WM_INITDIALOG) return TRUE;
    return FALSE;
}

static int CALLBACK c2_ps_cb(HWND h, UINT msg, LPARAM lp)
{
    /* Note: PSCB_PRECREATE passes comctl32.dll's read-only .rsrc template on Win11 v5;
     * never write to lp without copying/protecting it (causes 0xC0000005). */
    (void)h; (void)msg; (void)lp;
    return 0;
}

static struct {
    HWND host;
    HWND cal;
    HWND dtp;
    HWND lnk;
    HWND rbr;
    HWND rchild[3];
    HWND hk;
    HWND ip;
    HWND ps;
    int ps_pages;
} C2;

static HPROPSHEETPAGE c2_make_page(const WCHAR *title, int bad_size)
{
    PROPSHEETPAGEW psp;
    memset(&psp, 0, sizeof(psp));
    psp.dwSize = bad_size ? 4u : (DWORD)sizeof(psp);
    psp.dwFlags = PSP_DLGINDIRECT | PSP_USETITLE;
    psp.pResource = (LPCDLGTEMPLATEW)&g_c2_dlg;
    psp.pszTitle = title;
    psp.pfnDlgProc = c2_page_dlgproc;
    return p_CreatePropertySheetPageW(&psp);
}

static void c2_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    switch (op) {
    case 0: {
        SYSTEMTIME st, got;
        LRESULT r1, r2;
        if (!C2.cal) { snprintf(v, vn, "cal_sel:no"); break; }
        memset(&st, 0, sizeof(st));
        st.wYear = (WORD)(2022 + (a % 6));
        st.wMonth = (WORD)(1 + (b % 12));
        st.wDay = (WORD)(1 + (c % 28));
        r1 = p_SendMessageW(C2.cal, MCM_SETCURSEL, 0, (LPARAM)&st);
        memset(&got, 0, sizeof(got));
        r2 = p_SendMessageW(C2.cal, MCM_GETCURSEL, 0, (LPARAM)&got);
        snprintf(v, vn, "cal_sel:%u-%02u-%02u:s%ld,g%ld,%u-%02u-%02u",
                 st.wYear, st.wMonth, st.wDay, (long)r1, (long)r2, got.wYear, got.wMonth, got.wDay);
        break;
    }
    case 1: {
        SYSTEMTIME rng[2], got[2];
        LRESULT r1, r2;
        if (!C2.cal) { snprintf(v, vn, "cal_rng:no"); break; }
        memset(rng, 0, sizeof(rng));
        rng[0].wYear = 2020; rng[0].wMonth = 1; rng[0].wDay = (WORD)(1 + (a % 15));
        rng[1].wYear = 2028; rng[1].wMonth = 12; rng[1].wDay = (WORD)(1 + (b % 28));
        r1 = p_SendMessageW(C2.cal, MCM_SETRANGE, (c & 1) ? (GDTR_MIN | GDTR_MAX) : GDTR_MIN, (LPARAM)rng);
        memset(got, 0, sizeof(got));
        r2 = p_SendMessageW(C2.cal, MCM_GETRANGE, 0, (LPARAM)got);
        snprintf(v, vn, "cal_rng:s%ld,g%lX,%u/%u,%u/%u",
                 (long)r1, H(r2), got[0].wYear, got[0].wDay, got[1].wYear, got[1].wDay);
        break;
    }
    case 2: {
        SYSTEMTIME td, got, sr[2], srg[2];
        LRESULT rtd, rgt, rms, gms, rsr, gsr;
        if (!C2.cal) { snprintf(v, vn, "cal_ms:no"); break; }
        memset(&td, 0, sizeof(td));
        td.wYear = 2025; td.wMonth = (WORD)(1 + (a % 12)); td.wDay = (WORD)(1 + (b % 20));
        rtd = p_SendMessageW(C2.cal, MCM_SETTODAY, 0, (LPARAM)&td);
        memset(&got, 0, sizeof(got));
        rgt = p_SendMessageW(C2.cal, MCM_GETTODAY, 0, (LPARAM)&got);
        rms = p_SendMessageW(C2.cal, MCM_SETMAXSELCOUNT, (WPARAM)(1 + (c % 14)), 0);
        gms = p_SendMessageW(C2.cal, MCM_GETMAXSELCOUNT, 0, 0);
        memset(sr, 0, sizeof(sr));
        sr[0].wYear = 2025; sr[0].wMonth = 6; sr[0].wDay = 10;
        sr[1].wYear = 2025; sr[1].wMonth = 6; sr[1].wDay = (WORD)(10 + (d % 8));
        rsr = p_SendMessageW(C2.cal, MCM_SETSELRANGE, 0, (LPARAM)sr);
        memset(srg, 0, sizeof(srg));
        gsr = p_SendMessageW(C2.cal, MCM_GETSELRANGE, 0, (LPARAM)srg);
        snprintf(v, vn, "cal_ms:td%ld/%ld,%u-%u,mx%ld/%ld,sr%ld/%ld,%u-%u",
                 (long)rtd, (long)rgt, got.wMonth, got.wDay, (long)rms, (long)gms,
                 (long)rsr, (long)gsr, srg[0].wDay, srg[1].wDay);
        break;
    }
    case 3: {
        LRESULT fd1, fd2, c1, c2;
        int col_idx = (int)(a % 6);
        COLORREF col = RGB((b * 19) & 0xFF, (c * 29) & 0xFF, (d * 37) & 0xFF);
        if (!C2.cal) { snprintf(v, vn, "cal_opt:no"); break; }
        fd1 = p_SendMessageW(C2.cal, MCM_SETFIRSTDAYOFWEEK, 0, (LPARAM)(a % 7));
        fd2 = p_SendMessageW(C2.cal, MCM_GETFIRSTDAYOFWEEK, 0, 0);
        c1 = p_SendMessageW(C2.cal, MCM_SETCOLOR, (WPARAM)col_idx, (LPARAM)col);
        c2 = p_SendMessageW(C2.cal, MCM_GETCOLOR, (WPARAM)col_idx, 0);
        snprintf(v, vn, "cal_opt:fd%u/%u,c%d,%d/%06lX",
                 (unsigned)LOWORD(fd1), (unsigned)LOWORD(fd2), col_idx, c1 != -1 ? 1 : 0, H(c2 & 0xFFFFFFu));
        break;
    }
    case 4: {
        SYSTEMTIME st, got;
        LRESULT r1, r2;
        int none = (int)(a % 4 == 0);
        if (!C2.dtp) { snprintf(v, vn, "dtp_tm:no"); break; }
        memset(&st, 0, sizeof(st));
        st.wYear = (WORD)(2021 + (b % 7));
        st.wMonth = (WORD)(1 + (c % 12));
        st.wDay = (WORD)(1 + (d % 28));
        st.wHour = (WORD)(a % 24);
        st.wMinute = (WORD)(b % 60);
        st.wSecond = (WORD)(c % 60);
        r1 = p_SendMessageW(C2.dtp, DTM_SETSYSTEMTIME, none ? GDT_NONE : GDT_VALID, (LPARAM)&st);
        memset(&got, 0, sizeof(got));
        r2 = p_SendMessageW(C2.dtp, DTM_GETSYSTEMTIME, 0, (LPARAM)&got);
        if (r2 == GDT_VALID) {
            snprintf(v, vn, "dtp_tm:n%d:s%ld,g%ld,%u-%02u-%02uT%02u:%02u",
                     none, (long)r1, (long)r2, got.wYear, got.wMonth, got.wDay, got.wHour, got.wMinute);
        } else {
            snprintf(v, vn, "dtp_tm:n%d:s%ld,g%ld", none, (long)r1, (long)r2);
        }
        break;
    }
    case 5: {
        SYSTEMTIME rng[2], got[2];
        static const WCHAR *const fmts[4] = { L"yyyy-MM-dd", L"HH:mm:ss", L"dd/MM/yyyy", NULL };
        LRESULT rr, gr, rf, c1, c2;
        if (!C2.dtp) { snprintf(v, vn, "dtp_opt:no"); break; }
        memset(rng, 0, sizeof(rng));
        rng[0].wYear = 2020; rng[0].wMonth = 1; rng[0].wDay = 1;
        rng[1].wYear = 2030; rng[1].wMonth = 12; rng[1].wDay = 31;
        rr = p_SendMessageW(C2.dtp, DTM_SETRANGE, GDTR_MIN | GDTR_MAX, (LPARAM)rng);
        memset(got, 0, sizeof(got));
        gr = p_SendMessageW(C2.dtp, DTM_GETRANGE, 0, (LPARAM)got);
        rf = p_SendMessageW(C2.dtp, DTM_SETFORMATW, 0, (LPARAM)fmts[a % 4]);
        c1 = p_SendMessageW(C2.dtp, DTM_SETMCCOLOR, MCSC_TEXT, (LPARAM)RGB((b & 0xFF), 0x40, 0x80));
        c2 = p_SendMessageW(C2.dtp, DTM_GETMCCOLOR, MCSC_TEXT, 0);
        snprintf(v, vn, "dtp_opt:r%ld/%lX,%u-%u,f%ld,c%d/%06lX",
                 (long)rr, H(gr), got[0].wYear, got[1].wYear, (long)rf, c1 != -1 ? 1 : 0, H(c2 & 0xFFFFFFu));
        break;
    }
    case 6: {
        static const WCHAR *const htmls[4] = {
            L"Visit <a id=\"k0\" href=\"https://ex.test/0\">Zero</a> and <a id=\"k1\" href=\"https://ex.test/1\">One</a>",
            L"<a id=\"solo\" href=\"mailto:a@b.c\">Mail</a>",
            L"Plain text without anchor",
            L"<a href=\"http://noid\">NoId</a> <a id=\"x\">NoHref</a>"
        };
        LITEM li;
        LRESULT rst, rg0, rg1;
        char id0[32] = "-", url0[48] = "-";
        if (!C2.lnk) { snprintf(v, vn, "lnk_txt:no"); break; }
        rst = p_SendMessageW(C2.lnk, WM_SETTEXT, 0, (LPARAM)htmls[a % 4]);
        memset(&li, 0, sizeof(li));
        li.mask = LIF_ITEMINDEX | LIF_STATE | LIF_ITEMID | LIF_URL;
        li.iLink = (int)(b % 3);
        li.stateMask = LIS_ENABLED | LIS_FOCUSED | LIS_VISITED;
        rg0 = p_SendMessageW(C2.lnk, LM_GETITEM, 0, (LPARAM)&li);
        if (rg0) { w2a(li.szID, 30, id0, sizeof(id0)); w2a(li.szUrl, 44, url0, sizeof(url0)); }
        memset(&li, 0, sizeof(li));
        li.mask = LIF_ITEMINDEX | LIF_STATE;
        li.iLink = 0;
        li.stateMask = LIS_VISITED | LIS_ENABLED;
        li.state = ((c & 1) ? LIS_VISITED : 0u) | LIS_ENABLED;
        rg1 = p_SendMessageW(C2.lnk, LM_SETITEM, 0, (LPARAM)&li);
        snprintf(v, vn, "lnk_txt:h%u,i%u:st%ld,g%ld,'%s','%s',set%ld",
                 a % 4u, b % 3u, (long)rst, (long)rg0, id0, url0, (long)rg1);
        break;
    }
    case 7: {
        LITEM li, got;
        LRESULT rs, rg;
        char u[48] = "-";
        if (!C2.lnk) { snprintf(v, vn, "lnk_it:no"); break; }
        memset(&li, 0, sizeof(li));
        li.mask = LIF_ITEMINDEX | LIF_STATE | LIF_URL;
        li.iLink = (int)(a % 3);
        li.stateMask = LIS_ENABLED | LIS_VISITED;
        li.state = ((b & 1) ? LIS_ENABLED : 0u) | ((b & 2) ? LIS_VISITED : 0u);
        _snwprintf(li.szUrl, 64, L"https://sw95/%u", c % 100);
        rs = p_SendMessageW(C2.lnk, LM_SETITEM, 0, (LPARAM)&li);
        memset(&got, 0, sizeof(got));
        got.mask = LIF_ITEMINDEX | LIF_STATE | LIF_URL;
        got.iLink = li.iLink;
        got.stateMask = LIS_ENABLED | LIS_VISITED;
        rg = p_SendMessageW(C2.lnk, LM_GETITEM, 0, (LPARAM)&got);
        if (rg) w2a(got.szUrl, 44, u, sizeof(u));
        snprintf(v, vn, "lnk_it:i%d:s%ld,g%ld,st%lX,'%s'", li.iLink, (long)rs, (long)rg, H(got.state), u);
        break;
    }
    case 8: {
        HPROPSHEETPAGE p = c2_make_page(L"ExtraPage", (a % 5 == 0));
        BOOL d_ok = FALSE;
        if (p) {
            if (C2.ps && C2.ps_pages < 5 && (b & 1)) {
                LRESULT radd = p_SendMessageW(C2.ps, PSM_ADDPAGE, 0, (LPARAM)p);
                if (radd) C2.ps_pages++;
                else p_DestroyPropertySheetPage(p);
                snprintf(v, vn, "ps_add:bad%u:p1,add%ld,cnt%d", a % 5 == 0 ? 1u : 0u, (long)radd, C2.ps_pages);
            } else {
                d_ok = p_DestroyPropertySheetPage(p);
                snprintf(v, vn, "ps_add:bad%u:p1,dst%d", a % 5 == 0 ? 1u : 0u, (int)d_ok);
            }
        } else {
            snprintf(v, vn, "ps_add:bad%u:p0,e%lu", a % 5 == 0 ? 1u : 0u, H(GetLastError()));
        }
        break;
    }
    case 9: {
        LRESULT rsel, cur_idx = -2, i2h_ok = 0, tc_cnt = -1;
        HWND cur, tc;
        int want = (int)(a % 4);
        if (!C2.ps) { snprintf(v, vn, "ps_sel:no"); break; }
        if (C2.ps_pages > 2 && (b % 5 == 0)) {
            p_SendMessageW(C2.ps, PSM_REMOVEPAGE, (WPARAM)(C2.ps_pages - 1), 0);
            C2.ps_pages--;
        }
        rsel = p_SendMessageW(C2.ps, PSM_SETCURSEL, (WPARAM)want, 0);
        cur = (HWND)p_SendMessageW(C2.ps, PSM_GETCURRENTPAGEHWND, 0, 0);
        if (cur) cur_idx = p_SendMessageW(C2.ps, PSM_HWNDTOINDEX, (WPARAM)cur, 0);
        i2h_ok = p_SendMessageW(C2.ps, PSM_INDEXTOHWND, (WPARAM)(c % 3), 0) != 0 ? 1 : 0;
        tc = (HWND)p_SendMessageW(C2.ps, PSM_GETTABCONTROL, 0, 0);
        if (tc) tc_cnt = p_SendMessageW(tc, TCM_GETITEMCOUNT, 0, 0);
        snprintf(v, vn, "ps_sel:w%d:r%ld,cur%d,idx%ld,i2h%ld,tc%ld",
                 want, (long)rsel, cur != NULL ? 1 : 0, (long)cur_idx, (long)i2h_ok, (long)tc_cnt);
        break;
    }
    case 10: {
        HWND cur;
        static const WCHAR *const titles[3] = { L"SheetA", L"SheetB", L"SheetC" };
        if (!C2.ps) { snprintf(v, vn, "ps_chg:no"); break; }
        cur = (HWND)p_SendMessageW(C2.ps, PSM_GETCURRENTPAGEHWND, 0, 0);
        p_SendMessageW(C2.ps, (a & 1) ? PSM_CHANGED : PSM_UNCHANGED, (WPARAM)cur, 0);
        p_SendMessageW(C2.ps, PSM_SETTITLEW, (b & 1) ? PSH_PROPTITLE : 0, (LPARAM)titles[c % 3]);
        {
            WCHAR tbuf[48];
            LRESULT tl;
            char ta[48];
            memset(tbuf, 0, sizeof(tbuf));
            tl = p_SendMessageW(C2.ps, WM_GETTEXT, 47, (LPARAM)tbuf);
            w2a(tbuf, 44, ta, sizeof(ta));
            snprintf(v, vn, "ps_chg:c%u,pt%u:tl%ld,'%s'", a & 1u, b & 1u, (long)tl, ta);
        }
        break;
    }
    case 11: {
        REBARBANDINFOW rbi;
        WCHAR txt[24];
        LRESULT cnt1, r1, cnt2;
        if (!C2.rbr) { snprintf(v, vn, "rb_ins:no"); break; }
        cnt1 = p_SendMessageW(C2.rbr, RB_GETBANDCOUNT, 0, 0);
        if (cnt1 < 4 && (a & 1)) {
            memset(&rbi, 0, sizeof(rbi));
            rbi.cbSize = REBARBANDINFOW_V6_SIZE;
            rbi.fMask = RBBIM_STYLE | RBBIM_TEXT | RBBIM_ID | RBBIM_SIZE | RBBIM_CHILD | RBBIM_CHILDSIZE;
            rbi.fStyle = RBBS_GRIPPERALWAYS | ((b & 1) ? RBBS_BREAK : 0u);
            _snwprintf(txt, 24, L"Band%u", c % 10);
            rbi.lpText = txt;
            rbi.wID = 100u + (c % 20u);
            rbi.cx = 80 + (d % 100);
            rbi.hwndChild = C2.rchild[cnt1 % 3];
            rbi.cxMinChild = 40;
            rbi.cyMinChild = 20;
            r1 = p_SendMessageW(C2.rbr, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi);
        } else if (cnt1 > 1) {
            r1 = p_SendMessageW(C2.rbr, RB_DELETEBAND, (WPARAM)(b % (uint32_t)cnt1), 0);
        } else {
            r1 = -1;
        }
        cnt2 = p_SendMessageW(C2.rbr, RB_GETBANDCOUNT, 0, 0);
        snprintf(v, vn, "rb_ins:%ld->%ld:r%ld", (long)cnt1, (long)cnt2, (long)r1);
        break;
    }
    case 12: {
        REBARBANDINFOW rbi;
        WCHAR buf[32];
        char ta[32] = "-";
        LRESULT cnt, rg, idx, mv = -1, sh = -1;
        if (!C2.rbr) { snprintf(v, vn, "rb_qry:no"); break; }
        cnt = p_SendMessageW(C2.rbr, RB_GETBANDCOUNT, 0, 0);
        memset(&rbi, 0, sizeof(rbi));
        memset(buf, 0, sizeof(buf));
        rbi.cbSize = REBARBANDINFOW_V6_SIZE;
        rbi.fMask = RBBIM_ID | RBBIM_STYLE | RBBIM_TEXT | RBBIM_SIZE;
        rbi.lpText = buf;
        rbi.cch = 31;
        rg = p_SendMessageW(C2.rbr, RB_GETBANDINFOW, (WPARAM)(a % 5), (LPARAM)&rbi);
        if (rg) w2a(buf, 28, ta, sizeof(ta));
        idx = p_SendMessageW(C2.rbr, RB_IDTOINDEX, (WPARAM)(rg ? rbi.wID : 999u), 0);
        if (cnt >= 2) mv = p_SendMessageW(C2.rbr, RB_MOVEBAND, 0, (LPARAM)(cnt - 1));
        if (cnt >= 1) sh = p_SendMessageW(C2.rbr, RB_SHOWBAND, 0, (LPARAM)(b & 1));
        snprintf(v, vn, "rb_qry:c%ld:g%ld,id%u,'%s',i%ld,mv%ld,sh%ld",
                 (long)cnt, (long)rg, rg ? rbi.wID : 0u, ta, (long)idx, (long)mv, (long)sh);
        break;
    }
    case 13: {
        COLORREF bk = RGB((a & 0xFF), 0x22, 0x44);
        COLORREF fg = RGB(0xEE, (b & 0xFF), 0x11);
        LRESULT rbk, rfg, rows;
        if (!C2.rbr) { snprintf(v, vn, "rb_col:no"); break; }
        p_SendMessageW(C2.rbr, RB_SETBKCOLOR, 0, (LPARAM)bk);
        rbk = p_SendMessageW(C2.rbr, RB_GETBKCOLOR, 0, 0);
        p_SendMessageW(C2.rbr, RB_SETTEXTCOLOR, 0, (LPARAM)fg);
        rfg = p_SendMessageW(C2.rbr, RB_GETTEXTCOLOR, 0, 0);
        rows = p_SendMessageW(C2.rbr, RB_GETROWCOUNT, 0, 0);
        snprintf(v, vn, "rb_col:bk%06lX,fg%06lX,rows%ld", H(rbk & 0xFFFFFFu), H(rfg & 0xFFFFFFu), (long)rows);
        break;
    }
    case 14: {
        WORD vk = (WORD)((a % 3 == 0) ? 0 : ('A' + (a % 26)));
        BYTE mod = (BYTE)(b & (HOTKEYF_SHIFT | HOTKEYF_CONTROL | HOTKEYF_ALT | HOTKEYF_EXT));
        LRESULT got;
        if (!C2.hk) { snprintf(v, vn, "hk:no"); break; }
        p_SendMessageW(C2.hk, HKM_SETRULES, (WPARAM)(c & (HKCOMB_NONE | HKCOMB_S | HKCOMB_C | HKCOMB_A)),
                       MAKELPARAM(HOTKEYF_CONTROL | HOTKEYF_ALT, 0));
        p_SendMessageW(C2.hk, HKM_SETHOTKEY, MAKEWPARAM(MAKEWORD(vk, mod), 0), 0);
        got = p_SendMessageW(C2.hk, HKM_GETHOTKEY, 0, 0);
        snprintf(v, vn, "hk:in%04X->%04X", (unsigned)MAKEWORD(vk, mod), (unsigned)(got & 0xFFFFu));
        break;
    }
    case 15: {
        DWORD ip = MAKEIPADDRESS(a & 0xFF, b & 0xFF, c & 0xFF, d & 0xFF);
        DWORD got = 0;
        LRESULT rcnt, blk1, blk2;
        if (!C2.ip) { snprintf(v, vn, "ip:no"); break; }
        p_SendMessageW(C2.ip, IPM_SETRANGE, (WPARAM)(a % 4), MAKEIPRANGE(0, 255));
        if ((b % 5) == 0) {
            p_SendMessageW(C2.ip, IPM_CLEARADDRESS, 0, 0);
            blk1 = p_SendMessageW(C2.ip, IPM_ISBLANK, 0, 0);
            rcnt = p_SendMessageW(C2.ip, IPM_GETADDRESS, 0, (LPARAM)&got);
            snprintf(v, vn, "ip_clr:blk%ld,n%ld,v%08lX", (long)blk1, (long)rcnt, H(got));
        } else {
            p_SendMessageW(C2.ip, IPM_SETADDRESS, 0, (LPARAM)ip);
            blk2 = p_SendMessageW(C2.ip, IPM_ISBLANK, 0, 0);
            rcnt = p_SendMessageW(C2.ip, IPM_GETADDRESS, 0, (LPARAM)&got);
            snprintf(v, vn, "ip_set:%08lX:blk%ld,n%ld,v%08lX", H(ip), (long)blk2, (long)rcnt, H(got));
        }
        break;
    }
    case 16: {
        DWORD ip = MAKEIPADDRESS(10, 250, 128, 5);
        DWORD got = 0;
        LRESULT rr, rcnt;
        if (!C2.ip) { snprintf(v, vn, "ip_rng:no"); break; }
        rr = p_SendMessageW(C2.ip, IPM_SETRANGE, (WPARAM)(a % 4), MAKEIPRANGE(10 + (b % 50), 100 + (c % 100)));
        p_SendMessageW(C2.ip, IPM_SETADDRESS, 0, (LPARAM)ip);
        rcnt = p_SendMessageW(C2.ip, IPM_GETADDRESS, 0, (LPARAM)&got);
        p_SendMessageW(C2.ip, IPM_SETRANGE, (WPARAM)(a % 4), MAKEIPRANGE(0, 255));
        snprintf(v, vn, "ip_rng:f%u:r%ld,n%ld,v%08lX", a % 4u, (long)rr, (long)rcnt, H(got));
        break;
    }
    }
}

static void fuzz_comctl_cal_link_ps(void)
{
    const uint64_t seed = 0x95024343544C0002ULL;
    HMODULE m = LoadLibraryA("comctl32.dll");
    int ok = 0;
    memset(&C2, 0, sizeof(C2));
    LOAD(m, InitCommonControlsEx);
    LOAD(m, CreatePropertySheetPageW);
    LOAD(m, DestroyPropertySheetPage);
    LOAD(m, PropertySheetW);
    if (m && p_InitCommonControlsEx && p_CreatePropertySheetPageW && p_DestroyPropertySheetPage && p_PropertySheetW) {
        INITCOMMONCONTROLSEX icc;
        HINSTANCE hi = GetModuleHandleW(NULL);
        SYSTEMTIME st0;
        icc.dwSize = sizeof(icc);
        icc.dwICC = ICC_DATE_CLASSES | ICC_LINK_CLASS | ICC_COOL_CLASSES | ICC_HOTKEY_CLASS | ICC_INTERNET_CLASSES | ICC_TAB_CLASSES;
        p_InitCommonControlsEx(&icc);
        C2.host = make_hidden_host(L"SW95ComCtlHost");
        if (C2.host && p_CreateWindowExW) {
            memset(&st0, 0, sizeof(st0));
            st0.wYear = 2025; st0.wMonth = 6; st0.wDay = 15; st0.wHour = 10; st0.wMinute = 20; st0.wSecond = 30;
            C2.cal = p_CreateWindowExW(0, MONTHCAL_CLASSW, L"", WS_CHILD | MCS_MULTISELECT, 0, 0, 260, 200, C2.host, (HMENU)201, hi, NULL);
            if (C2.cal) {
                SYSTEMTIME sr0[2];
                sr0[0] = st0; sr0[1] = st0;
                p_SendMessageW(C2.cal, MCM_SETTODAY, 0, (LPARAM)&st0);
                p_SendMessageW(C2.cal, MCM_SETCURSEL, 0, (LPARAM)&st0);
                p_SendMessageW(C2.cal, MCM_SETSELRANGE, 0, (LPARAM)sr0);
            }
            C2.dtp = p_CreateWindowExW(0, DATETIMEPICK_CLASSW, L"", WS_CHILD | DTS_SHOWNONE, 0, 0, 200, 28, C2.host, (HMENU)202, hi, NULL);
            if (C2.dtp) p_SendMessageW(C2.dtp, DTM_SETSYSTEMTIME, GDT_VALID, (LPARAM)&st0);
            C2.lnk = p_CreateWindowExW(0, WC_LINK, L"<a id=\"k0\" href=\"https://a.test\">A</a>", WS_CHILD, 0, 0, 200, 30, C2.host, (HMENU)203, hi, NULL);
            C2.rbr = p_CreateWindowExW(0, REBARCLASSNAMEW, L"", WS_CHILD | RBS_VARHEIGHT | CCS_NODIVIDER, 0, 0, 400, 60, C2.host, (HMENU)204, hi, NULL);
            for (int i = 0; i < 3; i++) {
                C2.rchild[i] = p_CreateWindowExW(0, L"STATIC", L"S", WS_CHILD, 0, 0, 60, 20, C2.rbr ? C2.rbr : C2.host, (HMENU)(UINT_PTR)(210 + i), hi, NULL);
            }
            C2.hk = p_CreateWindowExW(0, HOTKEY_CLASSW, L"", WS_CHILD, 0, 0, 120, 24, C2.host, (HMENU)205, hi, NULL);
            C2.ip = p_CreateWindowExW(0, WC_IPADDRESSW, L"", WS_CHILD, 0, 0, 160, 24, C2.host, (HMENU)206, hi, NULL);
            {
                HPROPSHEETPAGE pages[2];
                PROPSHEETHEADERW psh;
                pages[0] = c2_make_page(L"Page0", 0);
                pages[1] = c2_make_page(L"Page1", 0);
                if (pages[0] && pages[1]) {
                    memset(&psh, 0, sizeof(psh));
                    psh.dwSize = sizeof(psh);
                    psh.dwFlags = PSH_MODELESS | PSH_USECALLBACK;
                    psh.hwndParent = C2.host;
                    psh.hInstance = hi;
                    psh.pszCaption = L"SW95Sheet";
                    psh.nPages = 2;
                    psh.phpage = pages;
                    psh.pfnCallback = c2_ps_cb;
                    SAFE_CALL("c2_PropertySheetW", C2.ps = (HWND)p_PropertySheetW(&psh));
                    if (C2.ps && p_IsWindow && p_IsWindow(C2.ps)) {
                        C2.ps_pages = 2;
                    } else {
                        C2.ps = NULL;
                    }
                } else {
                    if (pages[0]) p_DestroyPropertySheetPage(pages[0]);
                    if (pages[1]) p_DestroyPropertySheetPage(pages[1]);
                }
            }
            ok = 1;
        }
    }
    run_domain("comctl_cal_link_ps", seed, 17, ok, m ? "noapi" : "nodll", c2_step);
    if (C2.ps && p_DestroyWindow) SAFE_CALL("c2_destroy_ps", p_DestroyWindow(C2.ps));
    if (C2.host && p_DestroyWindow) SAFE_CALL("c2_destroy_host", p_DestroyWindow(C2.host));
    if (p_UnregisterClassW) SAFE_CALL("c2_unreg", p_UnregisterClassW(L"SW95ComCtlHost", GetModuleHandleW(NULL)));
}

/* =========================================================================
 * 3. fuzz.uiautomation_msctf: uiautomationcore.dll (UiaLookupId,
 *    UiaHostProviderFromHwnd, reserved values, IUIAutomation conditions/
 *    walkers/cache requests/programmatic names/runtime IDs) + msctf.dll
 *    (TF_CreateThreadMgr, ITfThreadMgr/ITfDocumentMgr/ITfContext,
 *    TF_CreateCategoryMgr, TF_CreateDisplayAttributeMgr,
 *    TF_CreateInputProcessorProfiles). No desktop enumeration, no global
 *    registry writes, no raw TfClientId/TfGuidAtom logged.
 * ========================================================================= */
static const GUID G_CLSID_CUIAutomation = { 0xFF48DBA4u, 0x60EFu, 0x4201u, { 0xAAu, 0x87u, 0x54u, 0x10u, 0x3Eu, 0xEFu, 0x59u, 0x4Eu } };
static const GUID G_IID_IUIAutomation   = { 0x30CBE57Du, 0xD9D0u, 0x452Au, { 0xABu, 0x13u, 0x7Au, 0xC5u, 0xACu, 0x48u, 0x25u, 0xEEu } };
static const GUID G_IID_IUIAPropCond    = { 0x99EBF2CBu, 0x5578u, 0x4267u, { 0x9Bu, 0xB4u, 0xDCu, 0xD6u, 0x9Au, 0xA2u, 0xA4u, 0x0Au } };
static const GUID G_IID_IUIAAndCond     = { 0xA7D0AF36u, 0xB912u, 0x450Eu, { 0x98u, 0x14u, 0x89u, 0x26u, 0xDCu, 0xA3u, 0x9Cu, 0xE1u } };
static const GUID G_IID_IUIANotCond     = { 0xF528B657u, 0x847Bu, 0x498Cu, { 0x88u, 0x96u, 0xD5u, 0x2Bu, 0x56u, 0x54u, 0x13u, 0xA1u } };

/* Known UIA property/pattern/control GUIDs for UiaLookupId */
static const GUID G_UIA_NameProp        = { 0xC309B725u, 0xA641u, 0x4C5Bu, { 0xB2u, 0xD4u, 0x6Du, 0x49u, 0xB9u, 0x9Eu, 0x9Au, 0x42u } };
static const GUID G_UIA_InvokePat       = { 0xD976C2FCu, 0x66EAu, 0x4A6Eu, { 0xB2u, 0x8Fu, 0xC2u, 0x4Cu, 0x75u, 0x46u, 0xADu, 0x37u } };
static const GUID G_UIA_ButtonCtl       = { 0x5E6299C9u, 0xF056u, 0x475Cu, { 0x9Eu, 0x50u, 0xD4u, 0xF5u, 0xB1u, 0x95u, 0x4Eu, 0x05u } };
static const GUID G_UIA_Bogus           = { 0x11223344u, 0x5566u, 0x7788u, { 0x99u, 0xAAu, 0xBBu, 0xCCu, 0xDDu, 0xEEu, 0xFFu, 0x01u } };

static int (WINAPI *p_UiaLookupId)(enum AutomationIdentifierType, const GUID *);
static BOOL (WINAPI *p_UiaClientsAreListening)(void);
static HRESULT (WINAPI *p_UiaHostProviderFromHwnd)(HWND, IRawElementProviderSimple **);
static HRESULT (WINAPI *p_UiaGetReservedNotSupportedValue)(IUnknown **);
static HRESULT (WINAPI *p_UiaGetReservedMixedAttributeValue)(IUnknown **);

static HRESULT (WINAPI *p_TF_CreateThreadMgr)(ITfThreadMgr **);
static HRESULT (WINAPI *p_TF_CreateInputProcessorProfiles)(ITfInputProcessorProfiles **);
static HRESULT (WINAPI *p_TF_CreateCategoryMgr)(ITfCategoryMgr **);
static HRESULT (WINAPI *p_TF_CreateDisplayAttributeMgr)(ITfDisplayAttributeMgr **);

static struct {
    HWND host;
    IUIAutomation *uia;
    IUIAutomationCondition *cond[4];
    ITfThreadMgr *tm;
    ITfDocumentMgr *dm[2];
    ITfContext *ctx[2];
    ITfCategoryMgr *cat;
    ITfDisplayAttributeMgr *dam;
    ITfInputProcessorProfiles *ipp;
    TfClientId cid;
    int active;
} U3;

static void u3_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    switch (op) {
    case 0: {
        static const GUID *const gs[4] = { &G_UIA_NameProp, &G_UIA_InvokePat, &G_UIA_ButtonCtl, &G_UIA_Bogus };
        static const enum AutomationIdentifierType ts[4] = {
            AutomationIdentifierType_Property, AutomationIdentifierType_Pattern,
            AutomationIdentifierType_ControlType, AutomationIdentifierType_Event
        };
        int id = p_UiaLookupId ? p_UiaLookupId(ts[a % 4], gs[b % 4]) : -99;
        int id_null = p_UiaLookupId ? p_UiaLookupId(ts[c % 4], NULL) : -99;
        int lst = p_UiaClientsAreListening ? (p_UiaClientsAreListening() ? 1 : 0) : -1;
        snprintf(v, vn, "uia_id:t%u,g%u:%d,n%d,l%d", a % 4u, b % 4u, id, id_null, lst);
        break;
    }
    case 1: {
        IRawElementProviderSimple *prov = NULL;
        HRESULT hr1 = E_NOTIMPL, hr2 = E_NOTIMPL;
        int opt = -1;
        if (p_UiaHostProviderFromHwnd) {
            hr1 = p_UiaHostProviderFromHwnd((a & 1) ? U3.host : NULL, (a & 2) ? &prov : NULL);
            if (SUCCEEDED(hr1) && prov) {
                enum ProviderOptions po = 0;
                hr2 = IRawElementProviderSimple_get_ProviderOptions(prov, &po);
                opt = (int)po;
                IRawElementProviderSimple_Release(prov);
            }
        }
        snprintf(v, vn, "uia_host:m%u:hr%08lX/%08lX,o%d", a & 3u, H(hr1), H(hr2), opt);
        break;
    }
    case 2: {
        IUnknown *u1 = NULL, *u2 = NULL;
        HRESULT hr1 = p_UiaGetReservedNotSupportedValue ? p_UiaGetReservedNotSupportedValue(&u1) : E_NOTIMPL;
        HRESULT hr2 = p_UiaGetReservedMixedAttributeValue ? p_UiaGetReservedMixedAttributeValue(&u2) : E_NOTIMPL;
        BOOL is_ns = FALSE, is_ns2 = FALSE;
        HRESULT hrc1 = E_NOTIMPL, hrc2 = E_NOTIMPL;
        if (U3.uia && p_VariantInit) {
            VARIANT var;
            p_VariantInit(&var);
            if (u1) {
                var.vt = VT_UNKNOWN;
                var.punkVal = u1;
                hrc1 = IUIAutomation_CheckNotSupported(U3.uia, var, &is_ns);
            }
            var.vt = VT_I4;
            var.lVal = 42;
            hrc2 = IUIAutomation_CheckNotSupported(U3.uia, var, &is_ns2);
        }
        com_rel(u1);
        com_rel(u2);
        snprintf(v, vn, "uia_res:hr%08lX/%08lX,chk%08lX:%d/%08lX:%d",
                 H(hr1), H(hr2), H(hrc1), (int)is_ns, H(hrc2), (int)is_ns2);
        break;
    }
    case 3: {
        IUIAutomationCondition *co = NULL;
        HRESULT hr;
        int sl = (int)(a % 4);
        if (!U3.uia) { snprintf(v, vn, "uia_cnd:nouia"); break; }
        if ((b % 3) == 0) hr = IUIAutomation_CreateTrueCondition(U3.uia, &co);
        else if ((b % 3) == 1) hr = IUIAutomation_CreateFalseCondition(U3.uia, &co);
        else {
            VARIANT val;
            p_VariantInit(&val);
            if (c & 1) {
                val.vt = VT_I4;
                val.lVal = (LONG)(50000 + (d % 10));
                hr = IUIAutomation_CreatePropertyCondition(U3.uia, UIA_ControlTypePropertyId, val, &co);
            } else {
                val.vt = VT_BSTR;
                val.bstrVal = p_SysAllocString(L"TestBtn");
                hr = IUIAutomation_CreatePropertyConditionEx(U3.uia, UIA_NamePropertyId, val,
                                                             (d & 1) ? PropertyConditionFlags_IgnoreCase : PropertyConditionFlags_None, &co);
                p_VariantClear(&val);
            }
        }
        if (SUCCEEDED(hr) && co) {
            int pid = -1;
            void *pc = NULL;
            if (SUCCEEDED(VCALL(co, 0, PFN_QI)(co, &G_IID_IUIAPropCond, &pc)) && pc) {
                IUIAutomationPropertyCondition_get_PropertyId((IUIAutomationPropertyCondition *)pc, &pid);
                com_rel(pc);
            }
            com_clear((void **)&U3.cond[sl]);
            U3.cond[sl] = co;
            snprintf(v, vn, "uia_cnd:s%d,k%u:hr%08lX,pid%d", sl, b % 3u, H(hr), pid);
        } else {
            snprintf(v, vn, "uia_cnd:s%d,k%u:hr%08lX", sl, b % 3u, H(hr));
        }
        break;
    }
    case 4: {
        IUIAutomationCondition *co = NULL;
        HRESULT hr;
        int s1 = (int)(a % 4), s2 = (int)(b % 4);
        if (!U3.uia) { snprintf(v, vn, "uia_bool:nouia"); break; }
        if ((c % 3) == 0) hr = IUIAutomation_CreateAndCondition(U3.uia, U3.cond[s1], U3.cond[s2], &co);
        else if ((c % 3) == 1) hr = IUIAutomation_CreateOrCondition(U3.uia, U3.cond[s1], U3.cond[s2], &co);
        else hr = IUIAutomation_CreateNotCondition(U3.uia, U3.cond[s1], &co);
        if (SUCCEEDED(hr) && co) {
            int cc = -1, has_child = 0;
            void *ac = NULL, *nc = NULL;
            if (SUCCEEDED(VCALL(co, 0, PFN_QI)(co, &G_IID_IUIAAndCond, &ac)) && ac) {
                IUIAutomationAndCondition_get_ChildCount((IUIAutomationAndCondition *)ac, &cc);
                com_rel(ac);
            }
            if (SUCCEEDED(VCALL(co, 0, PFN_QI)(co, &G_IID_IUIANotCond, &nc)) && nc) {
                IUIAutomationCondition *ch = NULL;
                if (SUCCEEDED(IUIAutomationNotCondition_GetChild((IUIAutomationNotCondition *)nc, &ch)) && ch) {
                    has_child = 1;
                    IUIAutomationCondition_Release(ch);
                }
                com_rel(nc);
            }
            com_clear((void **)&U3.cond[d % 4]);
            U3.cond[d % 4] = co;
            snprintf(v, vn, "uia_bool:op%u:hr%08lX,cc%d,nc%d", c % 3u, H(hr), cc, has_child);
        } else {
            snprintf(v, vn, "uia_bool:op%u:hr%08lX", c % 3u, H(hr));
        }
        break;
    }
    case 5: {
        IUIAutomationTreeWalker *tw = NULL;
        IUIAutomationCondition *tc = NULL;
        HRESULT hr, hr2 = E_FAIL;
        if (!U3.uia) { snprintf(v, vn, "uia_tw:nouia"); break; }
        if ((a % 4) == 0) hr = IUIAutomation_get_RawViewWalker(U3.uia, &tw);
        else if ((a % 4) == 1) hr = IUIAutomation_get_ControlViewWalker(U3.uia, &tw);
        else if ((a % 4) == 2) hr = IUIAutomation_get_ContentViewWalker(U3.uia, &tw);
        else hr = IUIAutomation_CreateTreeWalker(U3.uia, U3.cond[b % 4], &tw);
        if (SUCCEEDED(hr) && tw) {
            hr2 = IUIAutomationTreeWalker_get_Condition(tw, &tc);
            if (tc) IUIAutomationCondition_Release(tc);
            IUIAutomationTreeWalker_Release(tw);
        }
        snprintf(v, vn, "uia_tw:k%u:hr%08lX/%08lX,c%d", a % 4u, H(hr), H(hr2), tc != NULL ? 1 : 0);
        break;
    }
    case 6: {
        IUIAutomationCacheRequest *cr = NULL, *cl = NULL;
        HRESULT hr, h1 = E_FAIL, h2 = E_FAIL, h3 = E_FAIL, h4 = E_FAIL;
        enum TreeScope ts = (enum TreeScope)0;
        enum AutomationElementMode am = AutomationElementMode_None;
        if (!U3.uia) { snprintf(v, vn, "uia_cr:nouia"); break; }
        hr = IUIAutomation_CreateCacheRequest(U3.uia, &cr);
        if (SUCCEEDED(hr) && cr) {
            static const enum TreeScope scopes[4] = { TreeScope_Element, TreeScope_Children, TreeScope_Descendants, TreeScope_Subtree };
            h1 = IUIAutomationCacheRequest_AddProperty(cr, (a & 1) ? UIA_NamePropertyId : UIA_ControlTypePropertyId);
            h2 = IUIAutomationCacheRequest_AddPattern(cr, (b & 1) ? UIA_InvokePatternId : UIA_ValuePatternId);
            IUIAutomationCacheRequest_put_TreeScope(cr, scopes[c % 4]);
            IUIAutomationCacheRequest_get_TreeScope(cr, &ts);
            IUIAutomationCacheRequest_put_AutomationElementMode(cr, (d & 1) ? AutomationElementMode_None : AutomationElementMode_Full);
            IUIAutomationCacheRequest_get_AutomationElementMode(cr, &am);
            if (U3.cond[0]) h3 = IUIAutomationCacheRequest_put_TreeFilter(cr, U3.cond[0]);
            h4 = IUIAutomationCacheRequest_Clone(cr, &cl);
            if (cl) IUIAutomationCacheRequest_Release(cl);
            IUIAutomationCacheRequest_Release(cr);
        }
        snprintf(v, vn, "uia_cr:hr%08lX,p%08lX,pt%08lX,ts%d,am%d,f%08lX,cl%08lX",
                 H(hr), H(h1), H(h2), (int)ts, (int)am, H(h3), H(h4));
        break;
    }
    case 7: {
        const int pids[4] = { UIA_NamePropertyId, UIA_ControlTypePropertyId, UIA_AutomationIdPropertyId, 99999 };
        const int pats[4] = { UIA_InvokePatternId, UIA_ValuePatternId, UIA_SelectionPatternId, 99999 };
        BSTR pn = NULL, ptn = NULL;
        char s1[40] = "-", s2[40] = "-";
        HRESULT h1, h2, h3 = E_FAIL;
        BOOL same = -1;
        if (!U3.uia) { snprintf(v, vn, "uia_nm:nouia"); break; }
        h1 = IUIAutomation_GetPropertyProgrammaticName(U3.uia, pids[a % 4], &pn);
        h2 = IUIAutomation_GetPatternProgrammaticName(U3.uia, pats[b % 4], &ptn);
        if (pn) { bstr_a(pn, s1, sizeof(s1)); bstr_free(&pn); }
        if (ptn) { bstr_a(ptn, s2, sizeof(s2)); bstr_free(&ptn); }
        {
            int r1[2] = { 42, (int)(c % 3) };
            int r2[2] = { 42, (int)(d % 3) };
            SAFEARRAY *sa1 = NULL, *sa2 = NULL;
            if (SUCCEEDED(IUIAutomation_IntNativeArrayToSafeArray(U3.uia, r1, 2, &sa1)) &&
                SUCCEEDED(IUIAutomation_IntNativeArrayToSafeArray(U3.uia, r2, 2, &sa2))) {
                h3 = IUIAutomation_CompareRuntimeIds(U3.uia, sa1, sa2, &same);
            }
            if (sa1) {
                HRESULT (WINAPI *p_SafeArrayDestroy)(SAFEARRAY *) = NULL;
                LOAD(g_oleaut, SafeArrayDestroy);
                if (p_SafeArrayDestroy) p_SafeArrayDestroy(sa1);
            }
            if (sa2) {
                HRESULT (WINAPI *p_SafeArrayDestroy)(SAFEARRAY *) = NULL;
                LOAD(g_oleaut, SafeArrayDestroy);
                if (p_SafeArrayDestroy) p_SafeArrayDestroy(sa2);
            }
        }
        snprintf(v, vn, "uia_nm:%08lX/'%s',%08lX/'%s',cmp%08lX:%d", H(h1), s1, H(h2), s2, H(h3), (int)same);
        break;
    }
    case 8: {
        HRESULT hr;
        if (!U3.tm) { snprintf(v, vn, "ctf_act:notm"); break; }
        if ((a & 1) && !U3.active) {
            TfClientId cid = 0;
            hr = ITfThreadMgr_Activate(U3.tm, &cid);
            if (SUCCEEDED(hr)) { U3.cid = cid; U3.active = 1; }
            snprintf(v, vn, "ctf_act:on:hr%08lX,nz%d", H(hr), cid != 0 ? 1 : 0);
        } else if (!(a & 1) && U3.active) {
            hr = ITfThreadMgr_Deactivate(U3.tm);
            if (SUCCEEDED(hr)) U3.active = 0;
            snprintf(v, vn, "ctf_act:off:hr%08lX", H(hr));
        } else {
            BOOL f = FALSE;
            hr = ITfThreadMgr_IsThreadFocus(U3.tm, &f);
            snprintf(v, vn, "ctf_act:foc:hr%08lX,f%d,act%d", H(hr), (int)f, U3.active);
        }
        break;
    }
    case 9: {
        int sl = (int)(a & 1u);
        HRESULT hr;
        if (!U3.tm) { snprintf(v, vn, "ctf_dm:notm"); break; }
        if (!U3.dm[sl] || (b % 4 == 0)) {
            ITfDocumentMgr *dm = NULL;
            hr = ITfThreadMgr_CreateDocumentMgr(U3.tm, &dm);
            if (SUCCEEDED(hr) && dm) {
                com_clear((void **)&U3.ctx[sl]);
                com_clear((void **)&U3.dm[sl]);
                U3.dm[sl] = dm;
            }
            snprintf(v, vn, "ctf_dm:mk%d:hr%08lX,ok%d", sl, H(hr), U3.dm[sl] != NULL ? 1 : 0);
        } else {
            ITfDocumentMgr *prev = NULL, *got = NULL;
            HRESULT hr2;
            hr = ITfThreadMgr_AssociateFocus(U3.tm, U3.host, (c & 1) ? U3.dm[sl] : NULL, &prev);
            hr2 = ITfThreadMgr_GetFocus(U3.tm, &got);
            {
                int eq = (got && got == U3.dm[sl]) ? 1 : 0;
                int had_p = prev != NULL ? 1 : 0;
                com_rel(prev);
                com_rel(got);
                snprintf(v, vn, "ctf_dm:af%d,s%u:hr%08lX/%08lX,p%d,eq%d", sl, c & 1u, H(hr), H(hr2), had_p, eq);
            }
        }
        break;
    }
    case 10: {
        int sl = (int)(a & 1u);
        HRESULT hr;
        if (!U3.dm[sl]) { snprintf(v, vn, "ctf_ctx:nodm%d", sl); break; }
        if ((b % 3) == 0) {
            ITfContext *ctx = NULL;
            TfEditCookie ec = 0;
            hr = ITfDocumentMgr_CreateContext(U3.dm[sl], U3.cid, 0, NULL, &ctx, &ec);
            if (SUCCEEDED(hr) && ctx) {
                HRESULT hrp = ITfDocumentMgr_Push(U3.dm[sl], ctx);
                com_clear((void **)&U3.ctx[sl]);
                U3.ctx[sl] = ctx;
                snprintf(v, vn, "ctf_ctx:push%d:hr%08lX/%08lX,ec%d", sl, H(hr), H(hrp), ec != 0 ? 1 : 0);
            } else {
                snprintf(v, vn, "ctf_ctx:mk%d:hr%08lX", sl, H(hr));
            }
        } else if ((b % 3) == 1) {
            ITfContext *top = NULL, *base = NULL;
            HRESULT h1 = ITfDocumentMgr_GetTop(U3.dm[sl], &top);
            HRESULT h2 = ITfDocumentMgr_GetBase(U3.dm[sl], &base);
            int te = (top && top == U3.ctx[sl]) ? 1 : 0;
            int be = (base && base == U3.ctx[sl]) ? 1 : 0;
            com_rel(top);
            com_rel(base);
            snprintf(v, vn, "ctf_ctx:tb%d:hr%08lX/%08lX,t%d,b%d", sl, H(h1), H(h2), te, be);
        } else {
            hr = ITfDocumentMgr_Pop(U3.dm[sl], (c & 1) ? TF_POPF_ALL : 0);
            snprintf(v, vn, "ctf_ctx:pop%d,a%u:hr%08lX", sl, c & 1u, H(hr));
        }
        break;
    }
    case 11: {
        int sl = (int)(a & 1u);
        ITfContext *ctx = U3.ctx[sl];
        TF_STATUS st;
        BOOL inws = FALSE;
        ITfDocumentMgr *dm = NULL;
        HRESULT h1, h2, h3, h4, hr_ses = E_FAIL;
        if (!ctx) { snprintf(v, vn, "ctf_cq:noctx%d", sl); break; }
        memset(&st, 0, sizeof(st));
        h1 = ITfContext_GetStatus(ctx, &st);
        h2 = ITfContext_InWriteSession(ctx, U3.cid, &inws);
        h3 = ITfContext_GetDocumentMgr(ctx, &dm);
        h4 = ITfContext_RequestEditSession(ctx, U3.cid, NULL, TF_ES_READ, &hr_ses);
        {
            int eq = (dm && dm == U3.dm[sl]) ? 1 : 0;
            com_rel(dm);
            snprintf(v, vn, "ctf_cq:%d:st%08lX/%lX/%lX,ws%08lX:%d,dm%08lX:%d,es%08lX",
                     sl, H(h1), H(st.dwDynamicFlags), H(st.dwStaticFlags), H(h2), (int)inws, H(h3), eq, H(h4));
        }
        break;
    }
    case 12: {
        GUID g, g2;
        TfGuidAtom atom = 0;
        BOOL eq = FALSE;
        HRESULT h1, h2 = E_FAIL, h3 = E_FAIL;
        if (!U3.cat) { snprintf(v, vn, "ctf_cat:nocat"); break; }
        g = G_UIA_Bogus;
        g.Data1 = 0x55AA0000u + (a % 8u);
        h1 = ITfCategoryMgr_RegisterGUID(U3.cat, &g, &atom);
        memset(&g2, 0, sizeof(g2));
        if (SUCCEEDED(h1)) {
            h2 = ITfCategoryMgr_GetGUID(U3.cat, atom, &g2);
            h3 = ITfCategoryMgr_IsEqualTfGuidAtom(U3.cat, atom, &g, &eq);
        }
        snprintf(v, vn, "ctf_cat:%u:r%08lX,nz%d,g%08lX,m%d,eq%08lX:%d",
                 a % 8u, H(h1), atom != 0 ? 1 : 0, H(h2),
                 memcmp(&g, &g2, sizeof(g)) == 0 ? 1 : 0, H(h3), (int)eq);
        break;
    }
    case 13: {
        GUID g = G_UIA_Bogus, cat_out;
        ITfDisplayAttributeInfo *info = NULL;
        HRESULT h1 = E_NOTIMPL, h2 = E_NOTIMPL;
        g.Data1 = 0xDEAD1000u + (a % 4u);
        if (U3.cat) {
            static const GUID cat0 = { 0x34745C63u, 0xB2F0u, 0x4784u, { 0x8Bu, 0x67u, 0x5Eu, 0x12u, 0xC8u, 0x70u, 0x1Au, 0x31u } };
            const GUID *cat_list[1];
            cat_list[0] = &cat0;
            memset(&cat_out, 0, sizeof(cat_out));
            h1 = ITfCategoryMgr_FindClosestCategory(U3.cat, &g, &cat_out, cat_list, (b & 1) ? 1u : 0u);
        }
        if (U3.dam) {
            h2 = ITfDisplayAttributeMgr_GetDisplayAttributeInfo(U3.dam, &g, &info, NULL);
            if (info) ITfDisplayAttributeInfo_Release(info);
        }
        snprintf(v, vn, "ctf_dam:fc%08lX,da%08lX,p%d", H(h1), H(h2), info != NULL ? 1 : 0);
        break;
    }
    case 14: {
        GUID clsid = G_UIA_Bogus, prof = G_UIA_Bogus;
        BOOL en = -1;
        LANGID lid = 0;
        HRESULT h1 = E_NOTIMPL, h2 = E_NOTIMPL, h3 = E_NOTIMPL;
        if (!U3.ipp) { snprintf(v, vn, "ctf_ipp:noipp"); break; }
        clsid.Data1 = 0xBEEF0000u + (a % 4u);
        prof.Data1 = 0xCAFE0000u + (b % 4u);
        h1 = ITfInputProcessorProfiles_IsEnabledLanguageProfile(U3.ipp, &clsid, 0x0409, &prof, &en);
        h2 = ITfInputProcessorProfiles_GetCurrentLanguage(U3.ipp, &lid);
        h3 = ITfInputProcessorProfiles_ChangeCurrentLanguage(U3.ipp, 0);
        snprintf(v, vn, "ctf_ipp:en%08lX:%d,cur%08lX:%d,chg0:%08lX", H(h1), (int)en, H(h2), lid != 0 ? 1 : 0, H(h3));
        break;
    }
    }
}

static void fuzz_uiautomation_msctf(void)
{
    const uint64_t seed = 0x9503554941430003ULL;
    HMODULE mu = LoadLibraryA("uiautomationcore.dll");
    HMODULE mc = LoadLibraryA("msctf.dll");
    int ok = 0, co = 0;
    memset(&U3, 0, sizeof(U3));
    LOAD(mu, UiaLookupId); LOAD(mu, UiaClientsAreListening);
    LOAD(mu, UiaHostProviderFromHwnd);
    LOAD(mu, UiaGetReservedNotSupportedValue); LOAD(mu, UiaGetReservedMixedAttributeValue);
    LOAD(mc, TF_CreateThreadMgr); LOAD(mc, TF_CreateInputProcessorProfiles);
    LOAD(mc, TF_CreateCategoryMgr); LOAD(mc, TF_CreateDisplayAttributeMgr);
    if (p_CoInitializeEx) co = SUCCEEDED(p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED));
    U3.host = make_hidden_host(L"SW95UiaHost");
    if (p_CoCreateInstance) {
        void *p = NULL;
        if (SUCCEEDED(p_CoCreateInstance(&G_CLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER, &G_IID_IUIAutomation, &p))) {
            U3.uia = (IUIAutomation *)p;
            IUIAutomation_CreateTrueCondition(U3.uia, &U3.cond[0]);
            IUIAutomation_CreateFalseCondition(U3.uia, &U3.cond[1]);
        }
    }
    if (p_TF_CreateThreadMgr) {
        if (SUCCEEDED(p_TF_CreateThreadMgr(&U3.tm)) && U3.tm) {
            if (SUCCEEDED(ITfThreadMgr_Activate(U3.tm, &U3.cid))) U3.active = 1;
            ITfThreadMgr_CreateDocumentMgr(U3.tm, &U3.dm[0]);
        }
    }
    if (p_TF_CreateCategoryMgr) p_TF_CreateCategoryMgr(&U3.cat);
    if (p_TF_CreateDisplayAttributeMgr) p_TF_CreateDisplayAttributeMgr(&U3.dam);
    if (p_TF_CreateInputProcessorProfiles) p_TF_CreateInputProcessorProfiles(&U3.ipp);
    ok = (mu != NULL || mc != NULL);
    run_domain("uiautomation_msctf", seed, 15, ok, "nodll", u3_step);
    for (int i = 0; i < 4; i++) com_clear((void **)&U3.cond[i]);
    com_clear((void **)&U3.uia);
    for (int i = 0; i < 2; i++) {
        com_clear((void **)&U3.ctx[i]);
        com_clear((void **)&U3.dm[i]);
    }
    if (U3.tm && U3.active) ITfThreadMgr_Deactivate(U3.tm);
    com_clear((void **)&U3.tm);
    com_clear((void **)&U3.cat);
    com_clear((void **)&U3.dam);
    com_clear((void **)&U3.ipp);
    if (U3.host && p_DestroyWindow) p_DestroyWindow(U3.host);
    if (p_UnregisterClassW) p_UnregisterClassW(L"SW95UiaHost", GetModuleHandleW(NULL));
    if (co && p_CoUninitialize) p_CoUninitialize();
}

/* =========================================================================
 * 4. fuzz.ktmw32_tx: ktmw32.dll kernel transactions, volatile transaction
 *    managers, volatile resource managers, enlistments, non-blocking
 *    notifications, and invalid-handle/flag error paths. Zero disk files,
 *    zero raw random GUIDs logged (only consistency checks).
 * ========================================================================= */
static HANDLE (WINAPI *p_CreateTransaction)(LPSECURITY_ATTRIBUTES, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR);
static BOOL (WINAPI *p_CommitTransaction)(HANDLE);
static BOOL (WINAPI *p_CommitTransactionAsync)(HANDLE);
static BOOL (WINAPI *p_RollbackTransaction)(HANDLE);
static BOOL (WINAPI *p_RollbackTransactionAsync)(HANDLE);
static BOOL (WINAPI *p_GetTransactionId)(HANDLE, LPGUID);
static BOOL (WINAPI *p_GetTransactionInformation)(HANDLE, PDWORD, PDWORD, PDWORD, PDWORD, DWORD, LPWSTR);
static BOOL (WINAPI *p_SetTransactionInformation)(HANDLE, DWORD, DWORD, DWORD, LPWSTR);
static HANDLE (WINAPI *p_CreateTransactionManager)(LPSECURITY_ATTRIBUTES, LPWSTR, ULONG, ULONG);
static BOOL (WINAPI *p_RecoverTransactionManager)(HANDLE);
static BOOL (WINAPI *p_GetTransactionManagerId)(HANDLE, LPGUID);
static HANDLE (WINAPI *p_CreateResourceManager)(LPSECURITY_ATTRIBUTES, LPGUID, DWORD, HANDLE, LPWSTR);
static BOOL (WINAPI *p_RecoverResourceManager)(HANDLE);
static HANDLE (WINAPI *p_CreateEnlistment)(LPSECURITY_ATTRIBUTES, HANDLE, HANDLE, NOTIFICATION_MASK, DWORD, PVOID);
static BOOL (WINAPI *p_GetNotificationResourceManager)(HANDLE, PTRANSACTION_NOTIFICATION, ULONG, DWORD, PULONG);
static BOOL (WINAPI *p_PrePrepareComplete)(HANDLE, PLARGE_INTEGER);
static BOOL (WINAPI *p_PrepareComplete)(HANDLE, PLARGE_INTEGER);
static BOOL (WINAPI *p_CommitComplete)(HANDLE, PLARGE_INTEGER);
static BOOL (WINAPI *p_RollbackComplete)(HANDLE, PLARGE_INTEGER);
static BOOL (WINAPI *p_ReadOnlyEnlistment)(HANDLE, PLARGE_INTEGER);
static BOOL (WINAPI *p_SinglePhaseReject)(HANDLE, PLARGE_INTEGER);

#define K4_TX 4
#define K4_EN 4

static struct {
    HANDLE tx[K4_TX];
    int tx_en[K4_TX];
    HANDLE tm;
    HANDLE rm;
    HANDLE en[K4_EN];
    int en_tx[K4_EN];
} K4;

static int k4_guid_nz(const GUID *g)
{
    static const GUID z = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
    return memcmp(g, &z, sizeof(GUID)) != 0;
}

static void k4_close(HANDLE *h)
{
    if (*h && *h != INVALID_HANDLE_VALUE) CloseHandle(*h);
    *h = NULL;
}

static void k4_close_en(int es)
{
    int ts = K4.en_tx[es];
    k4_close(&K4.en[es]);
    if (ts >= 0 && ts < K4_TX && K4.tx_en[ts] > 0) K4.tx_en[ts]--;
    K4.en_tx[es] = -1;
}

static void k4_close_tx(int sl)
{
    int i;
    k4_close(&K4.tx[sl]);
    K4.tx_en[sl] = 0;
    for (i = 0; i < K4_EN; i++) {
        if (K4.en_tx[i] == sl) K4.en_tx[i] = -1;
    }
}

static void k4_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    switch (op) {
    case 0: {
        int sl = (int)(a % K4_TX);
        WCHAR desc[32];
        DWORD opts = (b % 7 == 0) ? 0x80000000u : 0u;
        DWORD iso = (b % 7 == 1) ? 0x1234u : 0u;
        DWORD to = (c % 3 == 0) ? 0u : ((c % 3 == 1) ? 2000u : 5000u);
        HANDLE h;
        _snwprintf(desc, 32, L"tx_%u", d % 100u);
        SetLastError(0);
        h = p_CreateTransaction(NULL, NULL, opts, iso, 0, to, (c & 4) ? desc : NULL);
        if (h != INVALID_HANDLE_VALUE && h != NULL) {
            k4_close_tx(sl);
            K4.tx[sl] = h;
            snprintf(v, vn, "tx_mk:%d,o%lX,i%lX:ok", sl, H(opts), H(iso));
        } else {
            snprintf(v, vn, "tx_mk:%d,o%lX,i%lX:err%lu", sl, H(opts), H(iso), H(GetLastError()));
        }
        break;
    }
    case 1: {
        int sl = (int)(a % K4_TX);
        HANDLE h = (b % 6 == 0) ? NULL : ((b % 6 == 1) ? INVALID_HANDLE_VALUE : K4.tx[sl]);
        DWORD out = 99, iso = 99, isof = 99, to = 99;
        WCHAR buf[32];
        DWORD blen = (c % 3 == 0) ? 0u : ((c % 3 == 1) ? 4u : 32u);
        BOOL ok;
        char da[32] = "-";
        memset(buf, 0, sizeof(buf));
        SetLastError(0);
        ok = p_GetTransactionInformation(h, &out, &iso, &isof, &to, blen, blen ? buf : NULL);
        if (ok && blen) w2a(buf, blen - 1, da, sizeof(da));
        snprintf(v, vn, "tx_get:%d,k%u,bl%lu:ok%d,e%lu,out%lu,iso%lu/%lu,to%lu,'%s'",
                 sl, b % 6u, H(blen), (int)ok, ok ? 0UL : H(GetLastError()),
                 ok ? H(out) : 0UL, ok ? H(iso) : 0UL, ok ? H(isof) : 0UL, ok ? H(to) : 0UL, da);
        break;
    }
    case 2: {
        int sl = (int)(a % K4_TX);
        HANDLE h = (b % 7 == 0) ? INVALID_HANDLE_VALUE : K4.tx[sl];
        WCHAR desc[32];
        DWORD to = 1000u + (c % 5000u);
        BOOL ok;
        _snwprintf(desc, 32, L"upd_%u", d % 50u);
        SetLastError(0);
        ok = p_SetTransactionInformation(h, 0, 0, to, (b & 1) ? desc : NULL);
        snprintf(v, vn, "tx_set:%d,k%u:ok%d,e%lu", sl, b % 7u, (int)ok, ok ? 0UL : H(GetLastError()));
        break;
    }
    case 3: {
        int sl = (int)(a % K4_TX);
        HANDLE h = (b % 6 == 0) ? NULL : K4.tx[sl];
        GUID g1, g2;
        BOOL ok1, ok2 = FALSE;
        memset(&g1, 0, sizeof(g1));
        memset(&g2, 0, sizeof(g2));
        SetLastError(0);
        ok1 = p_GetTransactionId(h, &g1);
        if (ok1) ok2 = p_GetTransactionId(h, &g2);
        snprintf(v, vn, "tx_id:%d,n%u:ok%d/%d,e%lu,nz%d,eq%d",
                 sl, b % 6 == 0 ? 1u : 0u, (int)ok1, (int)ok2, ok1 ? 0UL : H(GetLastError()),
                 ok1 ? k4_guid_nz(&g1) : 0, (ok1 && ok2 && memcmp(&g1, &g2, sizeof(GUID)) == 0) ? 1 : 0);
        break;
    }
    case 4: {
        int sl = (int)(a % K4_TX);
        HANDLE h = (b % 8 == 0) ? INVALID_HANDLE_VALUE : K4.tx[sl];
        int use_async = ((c & 1) || (h == K4.tx[sl] && K4.tx_en[sl] > 0)) ? 1 : 0;
        BOOL ok;
        SetLastError(0);
        ok = use_async ? p_CommitTransactionAsync(h) : p_CommitTransaction(h);
        snprintf(v, vn, "tx_com:%d,as%d:ok%d,e%lu", sl, use_async, (int)ok, ok ? 0UL : H(GetLastError()));
        break;
    }
    case 5: {
        int sl = (int)(a % K4_TX);
        HANDLE h = (b % 8 == 0) ? NULL : K4.tx[sl];
        int use_async = ((c & 1) || (h == K4.tx[sl] && K4.tx_en[sl] > 0)) ? 1 : 0;
        BOOL ok;
        SetLastError(0);
        ok = use_async ? p_RollbackTransactionAsync(h) : p_RollbackTransaction(h);
        snprintf(v, vn, "tx_rb:%d,as%d:ok%d,e%lu", sl, use_async, (int)ok, ok ? 0UL : H(GetLastError()));
        break;
    }
    case 6: {
        int sl = (int)(a % K4_TX);
        int had = K4.tx[sl] != NULL;
        k4_close_tx(sl);
        snprintf(v, vn, "tx_cls:%d:had%d", sl, had);
        break;
    }
    case 7: {
        DWORD opts = (a % 3 == 0) ? TRANSACTION_MANAGER_VOLATILE : 0x40000000u;
        HANDLE tm;
        SetLastError(0);
        tm = p_CreateTransactionManager(NULL, NULL, opts, 0);
        if (tm != INVALID_HANDLE_VALUE && tm != NULL) {
            GUID g1, g2;
            BOOL r1 = p_RecoverTransactionManager(tm);
            BOOL id1 = p_GetTransactionManagerId(tm, &g1);
            BOOL id2 = p_GetTransactionManagerId(tm, &g2);
            CloseHandle(tm);
            snprintf(v, vn, "tm_mk:o%lX:ok,rec%d,id%d,eq%d",
                     H(opts), (int)r1, (int)id1, (id1 && id2 && memcmp(&g1, &g2, sizeof(GUID)) == 0) ? 1 : 0);
        } else {
            snprintf(v, vn, "tm_mk:o%lX:err%lu", H(opts), H(GetLastError()));
        }
        break;
    }
    case 8: {
        GUID rmg = { 0x95040000u + (a % 8u), 0x1234u, 0x5678u, { 0x10u, 0x20u, 0x30u, 0x40u, 0x50u, 0x60u, 0x70u, 0x80u } };
        HANDLE tm = (b % 4 == 0) ? INVALID_HANDLE_VALUE : K4.tm;
        DWORD opts = (b % 4 == 1) ? 0x80000000u : RESOURCE_MANAGER_VOLATILE;
        HANDLE rm;
        SetLastError(0);
        rm = p_CreateResourceManager(NULL, &rmg, opts, tm, L"sw95rm");
        if (rm != INVALID_HANDLE_VALUE && rm != NULL) {
            BOOL rec = p_RecoverResourceManager(rm);
            CloseHandle(rm);
            snprintf(v, vn, "rm_mk:k%u:ok,rec%d", b % 4u, (int)rec);
        } else {
            snprintf(v, vn, "rm_mk:k%u:err%lu", b % 4u, H(GetLastError()));
        }
        break;
    }
    case 9: {
        int ts = (int)(a % K4_TX), es = (int)(b % K4_EN);
        NOTIFICATION_MASK mask = (c % 5 == 0) ? 0u : (TRANSACTION_NOTIFY_PREPREPARE | TRANSACTION_NOTIFY_PREPARE | TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK);
        HANDLE en;
        if (!K4.rm || !K4.tx[ts]) { snprintf(v, vn, "en_mk:%d/%d:no", ts, es); break; }
        SetLastError(0);
        en = p_CreateEnlistment(NULL, K4.rm, K4.tx[ts], mask, 0, (PVOID)(ULONG_PTR)(0x100u + (unsigned)es));
        if (en != INVALID_HANDLE_VALUE && en != NULL) {
            k4_close_en(es);
            K4.en[es] = en;
            K4.en_tx[es] = ts;
            K4.tx_en[ts]++;
            snprintf(v, vn, "en_mk:%d/%d,m%lX:ok", ts, es, H(mask));
        } else {
            snprintf(v, vn, "en_mk:%d/%d,m%lX:err%lu", ts, es, H(mask), H(GetLastError()));
        }
        break;
    }
    case 10: {
        BYTE nbuf[128];
        PTRANSACTION_NOTIFICATION tn = (PTRANSACTION_NOTIFICATION)nbuf;
        ULONG retlen = 0;
        BOOL ok;
        if (!K4.rm) { snprintf(v, vn, "rm_ntf:norm"); break; }
        memset(nbuf, 0, sizeof(nbuf));
        SetLastError(0);
        ok = p_GetNotificationResourceManager(K4.rm, tn, (ULONG)sizeof(nbuf), 0, &retlen);
        if (ok) {
            snprintf(v, vn, "rm_ntf:ok,n%lX,k%lu,l%lu",
                     H(tn->TransactionNotification), H((ULONG_PTR)tn->TransactionKey), H(retlen));
        } else {
            snprintf(v, vn, "rm_ntf:err%lu", H(GetLastError()));
        }
        break;
    }
    case 11: {
        int es = (int)(a % K4_EN);
        HANDLE en = (b % 5 == 0) ? INVALID_HANDLE_VALUE : K4.en[es];
        BOOL ok;
        SetLastError(0);
        switch (c % 6) {
        case 0: ok = p_PrePrepareComplete(en, NULL); break;
        case 1: ok = p_PrepareComplete(en, NULL); break;
        case 2: ok = p_CommitComplete(en, NULL); break;
        case 3: ok = p_RollbackComplete(en, NULL); break;
        case 4: ok = p_ReadOnlyEnlistment(en, NULL); break;
        default: ok = p_SinglePhaseReject(en, NULL); break;
        }
        snprintf(v, vn, "en_op:%d,o%u:ok%d,e%lu", es, c % 6u, (int)ok, ok ? 0UL : H(GetLastError()));
        break;
    }
    case 12: {
        /* Full synchronous volatile 2-phase commit or rollback cycle on a dedicated local TX+EN */
        HANDLE tx = p_CreateTransaction(NULL, NULL, 0, 0, 0, 5000, L"cycle");
        int do_commit = (int)(a & 1u);
        if (!tx || tx == INVALID_HANDLE_VALUE || !K4.rm) {
            if (tx && tx != INVALID_HANDLE_VALUE) CloseHandle(tx);
            snprintf(v, vn, "tx_cyc:no");
            break;
        }
        {
            HANDLE en = p_CreateEnlistment(NULL, K4.rm, tx,
                TRANSACTION_NOTIFY_PREPREPARE | TRANSACTION_NOTIFY_PREPARE | TRANSACTION_NOTIFY_COMMIT | TRANSACTION_NOTIFY_ROLLBACK,
                0, (PVOID)(ULONG_PTR)0x777u);
            BOOL ra = FALSE, r1 = FALSE, r2 = FALSE, r3 = FALSE;
            DWORD out = 99;
            if (en && en != INVALID_HANDLE_VALUE) {
                ra = do_commit ? p_CommitTransactionAsync(tx) : p_RollbackTransactionAsync(tx);
                if (do_commit) {
                    r1 = p_PrePrepareComplete(en, NULL);
                    r2 = p_PrepareComplete(en, NULL);
                    r3 = p_CommitComplete(en, NULL);
                } else {
                    r3 = p_RollbackComplete(en, NULL);
                }
                CloseHandle(en);
            }
            p_GetTransactionInformation(tx, &out, NULL, NULL, NULL, 0, NULL);
            CloseHandle(tx);
            snprintf(v, vn, "tx_cyc:c%d:a%d,p%d/%d/%d,out%lu", do_commit, (int)ra, (int)r1, (int)r2, (int)r3, H(out));
        }
        break;
    }
    case 13: {
        int es = (int)(a % K4_EN);
        int had = K4.en[es] != NULL;
        k4_close_en(es);
        snprintf(v, vn, "en_cls:%d:had%d", es, had);
        break;
    }
    }
}

static void fuzz_ktmw32_tx(void)
{
    const uint64_t seed = 0x95044B544D570004ULL;
    HMODULE m = LoadLibraryA("ktmw32.dll");
    int ok = 0;
    memset(&K4, 0, sizeof(K4));
    for (int i = 0; i < K4_EN; i++) K4.en_tx[i] = -1;
    LOAD(m, CreateTransaction); LOAD(m, CommitTransaction); LOAD(m, CommitTransactionAsync);
    LOAD(m, RollbackTransaction); LOAD(m, RollbackTransactionAsync); LOAD(m, GetTransactionId);
    LOAD(m, GetTransactionInformation); LOAD(m, SetTransactionInformation);
    LOAD(m, CreateTransactionManager); LOAD(m, RecoverTransactionManager); LOAD(m, GetTransactionManagerId);
    LOAD(m, CreateResourceManager); LOAD(m, RecoverResourceManager);
    LOAD(m, CreateEnlistment); LOAD(m, GetNotificationResourceManager);
    LOAD(m, PrePrepareComplete); LOAD(m, PrepareComplete); LOAD(m, CommitComplete);
    LOAD(m, RollbackComplete); LOAD(m, ReadOnlyEnlistment); LOAD(m, SinglePhaseReject);
    if (m && p_CreateTransaction && p_CommitTransaction && p_CommitTransactionAsync &&
        p_RollbackTransaction && p_RollbackTransactionAsync && p_GetTransactionId &&
        p_GetTransactionInformation && p_SetTransactionInformation &&
        p_CreateTransactionManager && p_RecoverTransactionManager && p_GetTransactionManagerId &&
        p_CreateResourceManager && p_RecoverResourceManager && p_CreateEnlistment &&
        p_GetNotificationResourceManager && p_PrePrepareComplete && p_PrepareComplete &&
        p_CommitComplete && p_RollbackComplete && p_ReadOnlyEnlistment && p_SinglePhaseReject) {
        static const GUID rm_guid = { 0x95049999u, 0xAAAAu, 0xBBBBu, { 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u, 0x08u } };
        K4.tm = p_CreateTransactionManager(NULL, NULL, TRANSACTION_MANAGER_VOLATILE, 0);
        if (K4.tm == INVALID_HANDLE_VALUE) K4.tm = NULL;
        if (K4.tm) {
            p_RecoverTransactionManager(K4.tm);
            K4.rm = p_CreateResourceManager(NULL, (LPGUID)&rm_guid, RESOURCE_MANAGER_VOLATILE, K4.tm, L"sw95_main_rm");
            if (K4.rm == INVALID_HANDLE_VALUE) K4.rm = NULL;
            if (K4.rm) p_RecoverResourceManager(K4.rm);
        }
        K4.tx[0] = p_CreateTransaction(NULL, NULL, 0, 0, 0, 5000, L"init0");
        if (K4.tx[0] == INVALID_HANDLE_VALUE) K4.tx[0] = NULL;
        ok = 1;
    }
    run_domain("ktmw32_tx", seed, 14, ok, m ? "noapi" : "nodll", k4_step);
    for (int i = 0; i < K4_EN; i++) k4_close(&K4.en[i]);
    for (int i = 0; i < K4_TX; i++) k4_close(&K4.tx[i]);
    k4_close(&K4.rm);
    k4_close(&K4.tm);
}

/* =========================================================================
 * 5. fuzz.ole32_comcat_disp: ole32.dll (CoGetMalloc/IMalloc, ICatInformation/
 *    ICatRegister read-only & invalid-arg checks, CreateDataCache/IOleCache2/
 *    IPersistStorage on ILockBytes, CreateGenericComposite/Item/Anti/Class/
 *    Pointer/File monikers) + oleaut32.dll (CreateDispTypeInfo/
 *    CreateStdDispatch/DispGetIDsOfNames/DispInvoke, SafeArray* edge cases,
 *    VarFormat/VarBstrFrom* locale-invariant).
 * ========================================================================= */
static const GUID G_CLSID_StdCompCatMgr = { 0x0002E005u, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u } };
static const GUID G_IID_ICatInformation = { 0x0002E013u, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u } };
static const GUID G_IID_ICatRegister    = { 0x0002E012u, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u } };
static const GUID G_IID_IOleCache2      = { 0x00000128u, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u } };
static const GUID G_IID_IPersistStorage = { 0x0000010Au, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u } };
static const GUID G_IID_IDispatch       = { 0x00020400u, 0x0000u, 0x0000u, { 0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u } };
static const GUID G_IID_NULL            = { 0x00000000u, 0x0000u, 0x0000u, { 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u } };
static const GUID G_SW95_DUMMY_CLSID    = { 0x95051111u, 0x2222u, 0x3333u, { 0x44u, 0x55u, 0x66u, 0x77u, 0x88u, 0x99u, 0xAAu, 0xBBu } };
static const GUID G_SW95_DUMMY_CAT      = { 0x9505CCCCu, 0xDDDDu, 0xEEEEu, { 0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u, 0x88u } };

/* Local C target object exposed through CreateDispTypeInfo + CreateStdDispatch */
typedef struct O5_OBJ O5_OBJ;
typedef struct {
    LONG (STDMETHODCALLTYPE *Add)(O5_OBJ *, LONG, LONG);
    LONG (STDMETHODCALLTYPE *GetProp)(O5_OBJ *);
    void (STDMETHODCALLTYPE *PutProp)(O5_OBJ *, LONG);
    BSTR (STDMETHODCALLTYPE *Echo)(O5_OBJ *, BSTR);
} O5_VTBL;

struct O5_OBJ {
    const O5_VTBL *vtbl;
    LONG prop;
};

static LONG STDMETHODCALLTYPE o5_add(O5_OBJ *self, LONG x, LONG y) { (void)self; return x + y * 3; }
static LONG STDMETHODCALLTYPE o5_get_prop(O5_OBJ *self) { return self->prop; }
static void STDMETHODCALLTYPE o5_put_prop(O5_OBJ *self, LONG v) { self->prop = v; }
static BSTR STDMETHODCALLTYPE o5_echo(O5_OBJ *self, BSTR in)
{
    WCHAR buf[64];
    (void)self;
    _snwprintf(buf, 64, L"<%ls>", in ? in : L"");
    buf[63] = 0;
    return p_SysAllocString ? p_SysAllocString(buf) : NULL;
}

static const O5_VTBL g_o5_vtbl = { o5_add, o5_get_prop, o5_put_prop, o5_echo };
static O5_OBJ g_o5_obj = { &g_o5_vtbl, 7 };

static WCHAR g_o5_n_add[] = L"Add";
static WCHAR g_o5_n_x[] = L"x";
static WCHAR g_o5_n_y[] = L"y";
static WCHAR g_o5_n_prop[] = L"Prop";
static WCHAR g_o5_n_val[] = L"val";
static WCHAR g_o5_n_echo[] = L"Echo";
static WCHAR g_o5_n_s[] = L"s";
static PARAMDATA g_o5_p_add[2] = { { g_o5_n_x, VT_I4 }, { g_o5_n_y, VT_I4 } };
static PARAMDATA g_o5_p_put[1] = { { g_o5_n_val, VT_I4 } };
static PARAMDATA g_o5_p_echo[1] = { { g_o5_n_s, VT_BSTR } };
static METHODDATA g_o5_methods[4] = {
    { g_o5_n_add,  g_o5_p_add,  10, 0, CC_STDCALL, 2, DISPATCH_METHOD,      VT_I4 },
    { g_o5_n_prop, NULL,        20, 1, CC_STDCALL, 0, DISPATCH_PROPERTYGET, VT_I4 },
    { g_o5_n_prop, g_o5_p_put,  20, 2, CC_STDCALL, 1, DISPATCH_PROPERTYPUT, VT_EMPTY },
    { g_o5_n_echo, g_o5_p_echo, 30, 3, CC_STDCALL, 1, DISPATCH_METHOD,      VT_BSTR }
};
static INTERFACEDATA g_o5_ifdata = { g_o5_methods, 4 };

static HRESULT (WINAPI *p_CreateDispTypeInfo)(INTERFACEDATA *, LCID, ITypeInfo **);
static HRESULT (WINAPI *p_CreateStdDispatch)(IUnknown *, void *, ITypeInfo *, IUnknown **);
static HRESULT (WINAPI *p_DispGetIDsOfNames)(ITypeInfo *, OLECHAR **, UINT, DISPID *);
static HRESULT (WINAPI *p_DispInvoke)(void *, ITypeInfo *, DISPID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
static SAFEARRAY *(WINAPI *p_SafeArrayCreate)(VARTYPE, UINT, SAFEARRAYBOUND *);
static SAFEARRAY *(WINAPI *p_SafeArrayCreateVector)(VARTYPE, LONG, ULONG);
static HRESULT (WINAPI *p_SafeArrayAllocDescriptorEx)(VARTYPE, UINT, SAFEARRAY **);
static HRESULT (WINAPI *p_SafeArrayAllocData)(SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayDestroyData)(SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayDestroyDescriptor)(SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayDestroy)(SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayLock)(SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayUnlock)(SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayRedim)(SAFEARRAY *, SAFEARRAYBOUND *);
static HRESULT (WINAPI *p_SafeArrayPutElement)(SAFEARRAY *, LONG *, void *);
static HRESULT (WINAPI *p_SafeArrayGetElement)(SAFEARRAY *, LONG *, void *);
static HRESULT (WINAPI *p_SafeArrayCopy)(SAFEARRAY *, SAFEARRAY **);
static HRESULT (WINAPI *p_SafeArrayCopyData)(SAFEARRAY *, SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayGetVartype)(SAFEARRAY *, VARTYPE *);
static HRESULT (WINAPI *p_SafeArrayGetLBound)(SAFEARRAY *, UINT, LONG *);
static HRESULT (WINAPI *p_SafeArrayGetUBound)(SAFEARRAY *, UINT, LONG *);
static HRESULT (WINAPI *p_SafeArraySetIID)(SAFEARRAY *, REFGUID);
static HRESULT (WINAPI *p_SafeArrayGetIID)(SAFEARRAY *, GUID *);
static HRESULT (WINAPI *p_VarFormat)(LPVARIANT, LPOLESTR, int, int, ULONG, BSTR *);
static HRESULT (WINAPI *p_VarBstrFromI4)(LONG, LCID, ULONG, BSTR *);
static HRESULT (WINAPI *p_VarBstrFromI8)(LONG64, LCID, ULONG, BSTR *);
static HRESULT (WINAPI *p_VarBstrFromR8)(DOUBLE, LCID, ULONG, BSTR *);
static HRESULT (WINAPI *p_VarBstrFromBool)(VARIANT_BOOL, LCID, ULONG, BSTR *);
static HRESULT (WINAPI *p_VarBstrFromDate)(DATE, LCID, ULONG, BSTR *);

static struct {
    IMalloc *mal;
    ICatInformation *cat_i;
    ICatRegister *cat_r;
    IOleCache2 *cache;
    DWORD conn[3];
    ITypeInfo *ti;
    IDispatch *disp;
    SAFEARRAY *sa[3];
    int sa_locks[3];
    IMoniker *mk[4];
} O5;

static void o5_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    switch (op) {
    case 0: {
        IMalloc *bad = NULL;
        HRESULT hbad = p_CoGetMalloc((a & 1) ? 0u : 2u, &bad);
        void *p = NULL, *p2 = NULL;
        SIZE_T req = (SIZE_T)(16 + (b % 256));
        SIZE_T req2 = (SIZE_T)(32 + (c % 512));
        int did1 = -2, did2 = -2, sz1_ok = 0, sz2_ok = 0;
        if (bad) IMalloc_Release(bad);
        if (O5.mal) {
            p = IMalloc_Alloc(O5.mal, req);
            if (p) {
                SIZE_T s1 = IMalloc_GetSize(O5.mal, p);
                memset(p, 0x5A, req);
                did1 = IMalloc_DidAlloc(O5.mal, p);
                sz1_ok = (s1 != (SIZE_T)-1 && s1 >= req) ? 1 : 0;
                p2 = IMalloc_Realloc(O5.mal, p, req2);
                if (p2) {
                    SIZE_T s2 = IMalloc_GetSize(O5.mal, p2);
                    did2 = IMalloc_DidAlloc(O5.mal, p2);
                    sz2_ok = (s2 != (SIZE_T)-1 && s2 >= req2) ? 1 : 0;
                    IMalloc_Free(O5.mal, p2);
                } else {
                    IMalloc_Free(O5.mal, p);
                }
            }
            IMalloc_HeapMinimize(O5.mal);
        }
        snprintf(v, vn, "mal:b%08lX,d%d/%d,sz%d/%d,dn%d",
                 H(hbad), did1, did2, sz1_ok, sz2_ok, O5.mal ? IMalloc_DidAlloc(O5.mal, NULL) : -9);
        break;
    }
    case 1: {
        HRESULT h1 = E_NOTIMPL, h2 = E_NOTIMPL, h3 = E_NOTIMPL;
        LPWSTR desc = NULL;
        if (O5.cat_i) {
            CATID cat = G_SW95_DUMMY_CAT;
            h1 = ICatInformation_IsClassOfCategories(O5.cat_i, &G_SW95_DUMMY_CLSID,
                                                     (a & 1) ? 1u : 0u, (a & 1) ? &cat : NULL,
                                                     (b & 1) ? 1u : 0u, (b & 1) ? &cat : NULL);
            h2 = ICatInformation_GetCategoryDesc(O5.cat_i, &cat, 0x0409, (c & 1) ? &desc : NULL);
            if (desc && p_CoTaskMemFree) p_CoTaskMemFree(desc);
            {
                IEnumGUID *eg = NULL;
                h3 = (d & 1) ? ICatInformation_EnumImplCategoriesOfClass(O5.cat_i, &G_SW95_DUMMY_CLSID, &eg)
                             : ICatInformation_EnumReqCategoriesOfClass(O5.cat_i, &G_SW95_DUMMY_CLSID, &eg);
                if (SUCCEEDED(h3) && eg) {
                    GUID g;
                    ULONG got = 99;
                    HRESULT hn = IEnumGUID_Next(eg, 1, &g, &got);
                    IEnumGUID_Reset(eg);
                    IEnumGUID_Release(eg);
                    snprintf(v, vn, "cat_i:%u/%u:ic%08lX,gd%08lX,en%08lX,nx%08lX/%lu",
                             a & 1u, b & 1u, H(h1), H(h2), H(h3), H(hn), H(got));
                    break;
                }
            }
        }
        snprintf(v, vn, "cat_i:%u/%u:ic%08lX,gd%08lX,en%08lX", a & 1u, b & 1u, H(h1), H(h2), H(h3));
        break;
    }
    case 2: {
        HRESULT h1 = E_NOTIMPL, h2 = E_NOTIMPL, h3 = E_NOTIMPL;
        if (O5.cat_r) {
            h1 = ICatRegister_RegisterCategories(O5.cat_r, 0, NULL);
            h2 = ICatRegister_UnRegisterCategories(O5.cat_r, 0, NULL);
            h3 = ICatRegister_RegisterClassImplCategories(O5.cat_r, &G_SW95_DUMMY_CLSID, (a & 1) ? 1u : 0u, NULL);
        }
        snprintf(v, vn, "cat_r:a%u:%08lX,%08lX,%08lX", a & 1u, H(h1), H(h2), H(h3));
        break;
    }
    case 3: {
        FORMATETC fe;
        DWORD conn = 0;
        int sl = (int)(a % 3);
        HRESULT hr;
        if (!O5.cache) { snprintf(v, vn, "cache:no"); break; }
        memset(&fe, 0, sizeof(fe));
        fe.cfFormat = (CLIPFORMAT)((sl == 0) ? CF_TEXT : ((sl == 1) ? CF_UNICODETEXT : CF_DIB));
        fe.dwAspect = DVASPECT_CONTENT;
        fe.lindex = -1;
        fe.tymed = TYMED_HGLOBAL;
        if ((b % 3) == 0) {
            hr = IOleCache2_Cache(O5.cache, &fe, (c & 1) ? ADVF_PRIMEFIRST : ADVF_NODATA, &conn);
            if (SUCCEEDED(hr)) O5.conn[sl] = conn;
            snprintf(v, vn, "cache_add:%d:hr%08lX,nz%d", sl, H(hr), conn != 0 ? 1 : 0);
        } else if ((b % 3) == 1) {
            hr = IOleCache2_Uncache(O5.cache, (c & 1) ? O5.conn[sl] : 0xDEADu);
            if (SUCCEEDED(hr) && (c & 1)) O5.conn[sl] = 0;
            snprintf(v, vn, "cache_unc:%d,v%u:hr%08lX", sl, c & 1u, H(hr));
        } else {
            IEnumSTATDATA *es = NULL;
            ULONG cnt = 0;
            hr = IOleCache2_EnumCache(O5.cache, &es);
            if (SUCCEEDED(hr) && es) {
                STATDATA sd;
                ULONG got = 0;
                while (IEnumSTATDATA_Next(es, 1, &sd, &got) == S_OK && cnt < 16) {
                    if (sd.pAdvSink) IAdviseSink_Release(sd.pAdvSink);
                    cnt++;
                }
                IEnumSTATDATA_Reset(es);
                IEnumSTATDATA_Release(es);
            }
            snprintf(v, vn, "cache_en:hr%08lX,cnt%lu", H(hr), H(cnt));
        }
        break;
    }
    case 4: {
        FORMATETC fe;
        STGMEDIUM sm;
        HRESULT h1 = E_FAIL, h2 = E_FAIL, h3 = E_FAIL;
        if (!O5.cache) { snprintf(v, vn, "cache_io:no"); break; }
        memset(&fe, 0, sizeof(fe));
        fe.cfFormat = CF_TEXT;
        fe.dwAspect = DVASPECT_CONTENT;
        fe.lindex = -1;
        fe.tymed = TYMED_HGLOBAL;
        memset(&sm, 0, sizeof(sm));
        sm.tymed = TYMED_HGLOBAL;
        sm.hGlobal = GlobalAlloc(GMEM_MOVEABLE, 16);
        if (sm.hGlobal) {
            char *p = (char *)GlobalLock(sm.hGlobal);
            if (p) { memcpy(p, "HelloCache", 11); GlobalUnlock(sm.hGlobal); }
            h1 = IOleCache2_SetData(O5.cache, &fe, &sm, TRUE);
            if (FAILED(h1)) GlobalFree(sm.hGlobal);
        }
        {
            void *ps = NULL;
            if (SUCCEEDED(VCALL(O5.cache, 0, PFN_QI)(O5.cache, &G_IID_IPersistStorage, &ps)) && ps) {
                ILockBytes *lb = NULL;
                IStorage *stg = NULL;
                if (p_CreateILockBytesOnHGlobal && p_StgCreateDocfileOnILockBytes &&
                    SUCCEEDED(p_CreateILockBytesOnHGlobal(NULL, TRUE, &lb)) && lb) {
                    if (SUCCEEDED(p_StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg)) && stg) {
                        h2 = IPersistStorage_Save((IPersistStorage *)ps, stg, FALSE);
                        IPersistStorage_SaveCompleted((IPersistStorage *)ps, NULL);
                        IStorage_Release(stg);
                    }
                    ILockBytes_Release(lb);
                }
                com_rel(ps);
            }
        }
        h3 = IOleCache2_DiscardCache(O5.cache, (a & 1) ? DISCARDCACHE_NOSAVE : DISCARDCACHE_SAVEIFDIRTY);
        snprintf(v, vn, "cache_io:set%08lX,sav%08lX,dsc%08lX", H(h1), H(h2), H(h3));
        break;
    }
    case 5: {
        IMoniker *m1 = NULL, *m2 = NULL, *comp = NULL;
        HRESULT h1, h2 = E_FAIL, h3 = E_FAIL;
        DWORD sys = 99;
        static const WCHAR *const items[3] = { L"PartA", L"PartB", L"Leaf" };
        if (!p_CreateItemMoniker || !p_CreateGenericComposite) { snprintf(v, vn, "mk_cmp:no"); break; }
        h1 = p_CreateItemMoniker(L"!", items[a % 3], &m1);
        if ((b % 3) == 0) h2 = p_CreateItemMoniker(L"!", items[c % 3], &m2);
        else if ((b % 3) == 1 && p_CreateAntiMoniker) h2 = p_CreateAntiMoniker(&m2);
        else if (p_CreateClassMoniker) h2 = p_CreateClassMoniker(&G_SW95_DUMMY_CLSID, &m2);
        if (m1 && m2) {
            h3 = p_CreateGenericComposite(m1, m2, &comp);
            if (comp) {
                IMoniker_IsSystemMoniker(comp, &sys);
                com_clear((void **)&O5.mk[d % 4]);
                O5.mk[d % 4] = comp;
            }
        }
        com_rel(m1);
        com_rel(m2);
        snprintf(v, vn, "mk_cmp:k%u:%08lX,%08lX,%08lX,sys%lu", b % 3u, H(h1), H(h2), H(h3), H(sys));
        break;
    }
    case 6: {
        IMoniker *ma = O5.mk[a % 4], *mb = O5.mk[b % 4];
        IMoniker *out = NULL;
        HRESULT h1 = E_FAIL, h2 = E_FAIL, h3 = E_FAIL;
        DWORD hval = 0;
        char dn[48] = "-";
        if (!ma || !mb) { snprintf(v, vn, "mk_op:no"); break; }
        if ((c % 4) == 0) h1 = IMoniker_CommonPrefixWith(ma, mb, &out);
        else if ((c % 4) == 1) h1 = IMoniker_RelativePathTo(ma, mb, &out);
        else if ((c % 4) == 2) h1 = IMoniker_Inverse(ma, &out);
        else h1 = IMoniker_ComposeWith(ma, mb, (d & 1) ? TRUE : FALSE, &out);
        h2 = IMoniker_IsEqual(ma, mb);
        if (out) {
            IBindCtx *bc = NULL;
            LPOLESTR s = NULL;
            h3 = IMoniker_Hash(out, &hval);
            if (p_CreateBindCtx && SUCCEEDED(p_CreateBindCtx(0, &bc)) && bc) {
                if (SUCCEEDED(IMoniker_GetDisplayName(out, bc, NULL, &s)) && s) {
                    w2a(s, 44, dn, sizeof(dn));
                    if (p_CoTaskMemFree) p_CoTaskMemFree(s);
                }
                IBindCtx_Release(bc);
            }
            IMoniker_Release(out);
        }
        snprintf(v, vn, "mk_op:o%u:%08lX,eq%08lX,h%08lX/%08lX,'%s'", c % 4u, H(h1), H(h2), H(h3), H(hval), dn);
        break;
    }
    case 7: {
        static const WCHAR *const names[5] = { L"Add", L"Prop", L"Echo", L"UnknownXYZ", L"add" };
        OLECHAR *nm = (OLECHAR *)names[a % 5];
        DISPID id = -99;
        HRESULT h1 = E_FAIL, h2 = E_FAIL;
        DISPID id2 = -99;
        if (!O5.ti || !O5.disp) { snprintf(v, vn, "disp_id:no"); break; }
        h1 = p_DispGetIDsOfNames(O5.ti, &nm, 1, &id);
        h2 = IDispatch_GetIDsOfNames(O5.disp, &G_IID_NULL, &nm, 1, 0x0409, &id2);
        snprintf(v, vn, "disp_id:%u:ti%08lX/%ld,dp%08lX/%ld", a % 5u, H(h1), (long)id, H(h2), (long)id2);
        break;
    }
    case 8: {
        DISPPARAMS dp;
        VARIANT args[2], res;
        EXCEPINFO ex;
        UINT argerr = 99;
        HRESULT hr;
        int m = (int)(a % 5);
        if (!O5.ti || !O5.disp) { snprintf(v, vn, "disp_inv:no"); break; }
        memset(&dp, 0, sizeof(dp));
        memset(&ex, 0, sizeof(ex));
        p_VariantInit(&args[0]); p_VariantInit(&args[1]); p_VariantInit(&res);
        if (m == 0) {
            /* Add(x, y): DISPPARAMS args are in reverse order (y at [0], x at [1]) */
            args[0].vt = (b & 1) ? VT_I2 : VT_I4;
            if (args[0].vt == VT_I2) args[0].iVal = (SHORT)(c % 20);
            else args[0].lVal = (LONG)(c % 20);
            args[1].vt = VT_I4;
            args[1].lVal = (LONG)(d % 50);
            dp.rgvarg = args; dp.cArgs = 2;
            hr = p_DispInvoke(&g_o5_obj, O5.ti, 10, DISPATCH_METHOD, &dp, &res, &ex, &argerr);
            snprintf(v, vn, "disp_add:%08lX,vt%u,v%ld", H(hr), (unsigned)res.vt, res.vt == VT_I4 ? (long)res.lVal : -1L);
        } else if (m == 1) {
            DISPID named = DISPID_PROPERTYPUT;
            args[0].vt = VT_I4; args[0].lVal = (LONG)(b % 1000);
            dp.rgvarg = args; dp.cArgs = 1; dp.rgdispidNamedArgs = &named; dp.cNamedArgs = 1;
            hr = IDispatch_Invoke(O5.disp, 20, &G_IID_NULL, 0x0409, DISPATCH_PROPERTYPUT, &dp, NULL, &ex, &argerr);
            snprintf(v, vn, "disp_put:%08lX,p%ld", H(hr), (long)g_o5_obj.prop);
        } else if (m == 2) {
            hr = IDispatch_Invoke(O5.disp, 20, &G_IID_NULL, 0x0409, DISPATCH_PROPERTYGET, &dp, &res, &ex, &argerr);
            snprintf(v, vn, "disp_get:%08lX,vt%u,v%ld", H(hr), (unsigned)res.vt, res.vt == VT_I4 ? (long)res.lVal : -1L);
        } else if (m == 3) {
            args[0].vt = VT_BSTR;
            args[0].bstrVal = p_SysAllocString(L"hi");
            dp.rgvarg = args; dp.cArgs = 1;
            hr = IDispatch_Invoke(O5.disp, 30, &G_IID_NULL, 0x0409, DISPATCH_METHOD, &dp, &res, &ex, &argerr);
            {
                char s1[48] = "-";
                if (res.vt == VT_BSTR) bstr_a(res.bstrVal, s1, sizeof(s1));
                snprintf(v, vn, "disp_ech:%08lX,vt%u,'%s'", H(hr), (unsigned)res.vt, s1);
            }
        } else {
            /* Error path: wrong arg count or unknown dispid */
            DISPID bad_id = (b & 1) ? 10 : 999;
            args[0].vt = VT_BSTR; args[0].bstrVal = p_SysAllocString(L"not_a_num");
            dp.rgvarg = args; dp.cArgs = (b & 2) ? 1u : 2u;
            hr = p_DispInvoke(&g_o5_obj, O5.ti, bad_id, DISPATCH_METHOD, &dp, &res, &ex, &argerr);
            snprintf(v, vn, "disp_err:%ld,c%u:%08lX,ae%u", (long)bad_id, dp.cArgs, H(hr), argerr);
        }
        p_VariantClear(&args[0]); p_VariantClear(&args[1]); p_VariantClear(&res);
        break;
    }
    case 9: {
        int sl = (int)(a % 3);
        SAFEARRAY *sa = NULL;
        HRESULT hvt = E_FAIL;
        VARTYPE vt = 0;
        if (!p_SafeArrayCreateVector || !p_SafeArrayCreate) { snprintf(v, vn, "sa_mk:no"); break; }
        if ((b % 3) == 0) {
            sa = p_SafeArrayCreateVector(VT_I4, (LONG)(c % 5) - 2, (ULONG)(1 + (d % 8)));
        } else if ((b % 3) == 1) {
            SAFEARRAYBOUND bnd[2];
            bnd[0].lLbound = 0; bnd[0].cElements = 2;
            bnd[1].lLbound = -1; bnd[1].cElements = 3;
            sa = p_SafeArrayCreate(VT_I4, 2, bnd);
        } else if (p_SafeArrayAllocDescriptorEx && p_SafeArrayAllocData) {
            HRESULT hd = p_SafeArrayAllocDescriptorEx(VT_BSTR, 1, &sa);
            if (SUCCEEDED(hd) && sa) {
                sa->rgsabound[0].lLbound = 0;
                sa->rgsabound[0].cElements = 3;
                if (FAILED(p_SafeArrayAllocData(sa))) {
                    p_SafeArrayDestroyDescriptor(sa);
                    sa = NULL;
                }
            }
        }
        if (sa) {
            if (O5.sa[sl]) {
                while (O5.sa_locks[sl] > 0) { p_SafeArrayUnlock(O5.sa[sl]); O5.sa_locks[sl]--; }
                p_SafeArrayDestroy(O5.sa[sl]);
            }
            O5.sa[sl] = sa;
            O5.sa_locks[sl] = 0;
            hvt = p_SafeArrayGetVartype(sa, &vt);
            snprintf(v, vn, "sa_mk:%d,k%u:ok,d%u,es%lu,vt%08lX:%u",
                     sl, b % 3u, (unsigned)sa->cDims, H(sa->cbElements), H(hvt), (unsigned)vt);
        } else {
            snprintf(v, vn, "sa_mk:%d,k%u:null", sl, b % 3u);
        }
        break;
    }
    case 10: {
        int sl = (int)(a % 3);
        SAFEARRAY *sa = O5.sa[sl];
        LONG lb = -99, ub = -99;
        HRESULT hlb, hub, hp = E_FAIL, hg = E_FAIL;
        VARTYPE vt = 0;
        if (!sa) { snprintf(v, vn, "sa_el:%d:no", sl); break; }
        p_SafeArrayGetVartype(sa, &vt);
        hlb = p_SafeArrayGetLBound(sa, 1, &lb);
        hub = p_SafeArrayGetUBound(sa, 1, &ub);
        if (sa->cDims == 1 && vt == VT_I4) {
            LONG idx = lb + (LONG)(b % 6) - 1;
            LONG val = (LONG)(c % 1000), got = -1;
            hp = p_SafeArrayPutElement(sa, &idx, &val);
            hg = p_SafeArrayGetElement(sa, &idx, &got);
            snprintf(v, vn, "sa_el:%d,i%ld:[%ld..%ld],p%08lX,g%08lX,v%ld",
                     sl, (long)idx, (long)lb, (long)ub, H(hp), H(hg), (long)got);
        } else if (sa->cDims == 1 && vt == VT_BSTR) {
            LONG idx = lb + (LONG)(b % 4);
            BSTR bs = p_SysAllocString(L"sa_str"), got = NULL;
            char s1[32] = "-";
            hp = p_SafeArrayPutElement(sa, &idx, bs);
            hg = p_SafeArrayGetElement(sa, &idx, &got);
            if (got) { bstr_a(got, s1, sizeof(s1)); bstr_free(&got); }
            bstr_free(&bs);
            snprintf(v, vn, "sa_elb:%d,i%ld:p%08lX,g%08lX,'%s'", sl, (long)idx, H(hp), H(hg), s1);
        } else {
            LONG idx[2];
            LONG val = (LONG)(c % 500), got = -1;
            idx[0] = (LONG)(b % 3); idx[1] = (LONG)(d % 4) - 1;
            hp = p_SafeArrayPutElement(sa, idx, &val);
            hg = p_SafeArrayGetElement(sa, idx, &got);
            snprintf(v, vn, "sa_el2:%d,(%ld,%ld):%08lX/%08lX,p%08lX,g%08lX,v%ld",
                     sl, (long)idx[0], (long)idx[1], H(hlb), H(hub), H(hp), H(hg), (long)got);
        }
        break;
    }
    case 11: {
        int sl = (int)(a % 3);
        SAFEARRAY *sa = O5.sa[sl];
        HRESULT hr;
        if (!sa) { snprintf(v, vn, "sa_lk:%d:no", sl); break; }
        if ((b % 4) == 0 && O5.sa_locks[sl] < 3) {
            hr = p_SafeArrayLock(sa);
            if (SUCCEEDED(hr)) O5.sa_locks[sl]++;
            snprintf(v, vn, "sa_lk:%d:inc:%08lX,l%d", sl, H(hr), O5.sa_locks[sl]);
        } else if ((b % 4) == 1) {
            hr = p_SafeArrayUnlock(sa);
            if (SUCCEEDED(hr) && O5.sa_locks[sl] > 0) O5.sa_locks[sl]--;
            snprintf(v, vn, "sa_lk:%d:dec:%08lX,l%d", sl, H(hr), O5.sa_locks[sl]);
        } else if ((b % 4) == 2) {
            SAFEARRAYBOUND nb;
            nb.lLbound = 0; nb.cElements = (ULONG)(1 + (c % 6));
            hr = p_SafeArrayRedim(sa, &nb);
            snprintf(v, vn, "sa_rdm:%d,n%lu:l%d,%08lX", sl, H(nb.cElements), O5.sa_locks[sl], H(hr));
        } else {
            /* Attempt destroy while possibly locked (tests DISP_E_ARRAYISLOCKED) */
            if (O5.sa_locks[sl] > 0) {
                hr = p_SafeArrayDestroy(sa);
                snprintf(v, vn, "sa_dlk:%d:l%d,%08lX", sl, O5.sa_locks[sl], H(hr));
            } else {
                SAFEARRAY *cp = NULL;
                HRESULT hc = p_SafeArrayCopy(sa, &cp);
                HRESULT hcd = (cp && O5.sa[(sl + 1) % 3]) ? p_SafeArrayCopyData(cp, O5.sa[(sl + 1) % 3]) : E_POINTER;
                if (cp) p_SafeArrayDestroy(cp);
                snprintf(v, vn, "sa_cp:%d:c%08lX,cd%08lX", sl, H(hc), H(hcd));
            }
        }
        break;
    }
    case 12: {
        SAFEARRAY *sa = NULL;
        HRESULT h1 = E_FAIL, h2 = E_FAIL, h3 = E_FAIL;
        GUID got;
        memset(&got, 0, sizeof(got));
        if (p_SafeArrayAllocDescriptorEx && p_SafeArraySetIID && p_SafeArrayGetIID) {
            h1 = p_SafeArrayAllocDescriptorEx(VT_UNKNOWN, 1, &sa);
            if (SUCCEEDED(h1) && sa) {
                h2 = p_SafeArraySetIID(sa, &G_IID_IDispatch);
                h3 = p_SafeArrayGetIID(sa, &got);
                p_SafeArrayDestroyDescriptor(sa);
            }
        }
        snprintf(v, vn, "sa_iid:%08lX,%08lX,%08lX,eq%d",
                 H(h1), H(h2), H(h3), memcmp(&got, &G_IID_IDispatch, sizeof(GUID)) == 0 ? 1 : 0);
        break;
    }
    case 13: {
        BSTR b1 = NULL, b2 = NULL, b3 = NULL, b4 = NULL;
        HRESULT h1 = E_NOTIMPL, h2 = E_NOTIMPL, h3 = E_NOTIMPL, h4 = E_NOTIMPL;
        char s1[32] = "-", s2[32] = "-", s3[32] = "-", s4[32] = "-";
        LCID lc = 0x0409; /* en-US, locale-invariant across hosts */
        if (p_VarBstrFromI4) h1 = p_VarBstrFromI4((LONG)((int)(a % 2001) - 1000), lc, 0, &b1);
        if (p_VarBstrFromR8) h2 = p_VarBstrFromR8(((double)(b % 100) - 50.0) / 4.0, lc, 0, &b2);
        if (p_VarBstrFromBool) h3 = p_VarBstrFromBool((c & 1) ? VARIANT_TRUE : VARIANT_FALSE, lc, (d & 1) ? VAR_LOCALBOOL : 0u, &b3);
        if ((d & 2) && p_VarBstrFromI8) h4 = p_VarBstrFromI8((LONG64)10000000000LL + (LONG64)(a % 999), lc, 0, &b4);
        else if (p_VarBstrFromDate) h4 = p_VarBstrFromDate(45658.5 + (double)(c % 10), lc, 0, &b4);
        if (b1) { bstr_a(b1, s1, sizeof(s1)); bstr_free(&b1); }
        if (b2) { bstr_a(b2, s2, sizeof(s2)); bstr_free(&b2); }
        if (b3) { bstr_a(b3, s3, sizeof(s3)); bstr_free(&b3); }
        if (b4) { bstr_a(b4, s4, sizeof(s4)); bstr_free(&b4); }
        snprintf(v, vn, "vbstr:%08lX/'%s',%08lX/'%s',%08lX/'%s',%08lX/'%s'", H(h1), s1, H(h2), s2, H(h3), s3, H(h4), s4);
        break;
    }
    case 14: {
        VARIANT var;
        BSTR out = NULL;
        HRESULT hr = E_NOTIMPL;
        char s1[48] = "-";
        static WCHAR fmt0[] = L"0000";
        static WCHAR fmt1[] = L"0.00";
        static WCHAR fmt2[] = L"yyyy-mm-dd";
        static WCHAR fmt3[] = L">";
        static WCHAR fmt4[] = L"<";
        WCHAR *fmts[5];
        fmts[0] = fmt0; fmts[1] = fmt1; fmts[2] = fmt2; fmts[3] = fmt3; fmts[4] = fmt4;
        p_VariantInit(&var);
        if ((a % 5) == 0) { var.vt = VT_I4; var.lVal = (LONG)(b % 999); }
        else if ((a % 5) == 1) { var.vt = VT_R8; var.dblVal = ((double)(b % 200)) / 8.0; }
        else if ((a % 5) == 2) { var.vt = VT_DATE; var.date = 45658.0 + (double)(b % 30); }
        else { var.vt = VT_BSTR; var.bstrVal = p_SysAllocString(L"AbCdEf"); }
        if (p_VarFormat) hr = p_VarFormat(&var, fmts[a % 5], 0, 0, 0, &out);
        if (out) { bstr_a(out, s1, sizeof(s1)); bstr_free(&out); }
        p_VariantClear(&var);
        snprintf(v, vn, "vfmt:k%u:%08lX,'%s'", a % 5u, H(hr), s1);
        break;
    }
    }
}

static void fuzz_ole32_comcat_disp(void)
{
    const uint64_t seed = 0x95054F4C45430005ULL;
    int ok = 0, co = 0;
    memset(&O5, 0, sizeof(O5));
    LOAD(g_oleaut, CreateDispTypeInfo); LOAD(g_oleaut, CreateStdDispatch);
    LOAD(g_oleaut, DispGetIDsOfNames); LOAD(g_oleaut, DispInvoke);
    LOAD(g_oleaut, SafeArrayCreate); LOAD(g_oleaut, SafeArrayCreateVector);
    LOAD(g_oleaut, SafeArrayAllocDescriptorEx); LOAD(g_oleaut, SafeArrayAllocData);
    LOAD(g_oleaut, SafeArrayDestroyData); LOAD(g_oleaut, SafeArrayDestroyDescriptor);
    LOAD(g_oleaut, SafeArrayDestroy); LOAD(g_oleaut, SafeArrayLock); LOAD(g_oleaut, SafeArrayUnlock);
    LOAD(g_oleaut, SafeArrayRedim); LOAD(g_oleaut, SafeArrayPutElement); LOAD(g_oleaut, SafeArrayGetElement);
    LOAD(g_oleaut, SafeArrayCopy); LOAD(g_oleaut, SafeArrayCopyData);
    LOAD(g_oleaut, SafeArrayGetVartype); LOAD(g_oleaut, SafeArrayGetLBound); LOAD(g_oleaut, SafeArrayGetUBound);
    LOAD(g_oleaut, SafeArraySetIID); LOAD(g_oleaut, SafeArrayGetIID);
    LOAD(g_oleaut, VarFormat); LOAD(g_oleaut, VarBstrFromI4); LOAD(g_oleaut, VarBstrFromI8);
    LOAD(g_oleaut, VarBstrFromR8); LOAD(g_oleaut, VarBstrFromBool); LOAD(g_oleaut, VarBstrFromDate);
    if (p_CoInitializeEx) co = SUCCEEDED(p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED));
    if (g_ole32 && g_oleaut && p_CoGetMalloc && p_CoCreateInstance && p_CreateDataCache &&
        p_CreateDispTypeInfo && p_CreateStdDispatch && p_DispGetIDsOfNames && p_DispInvoke &&
        p_SafeArrayCreateVector && p_SafeArrayDestroy) {
        void *p = NULL;
        p_CoGetMalloc(1, &O5.mal);
        if (SUCCEEDED(p_CoCreateInstance(&G_CLSID_StdCompCatMgr, NULL, CLSCTX_INPROC_SERVER, &G_IID_ICatInformation, &p)) && p) {
            O5.cat_i = (ICatInformation *)p;
            p = NULL;
            if (SUCCEEDED(VCALL(O5.cat_i, 0, PFN_QI)(O5.cat_i, &G_IID_ICatRegister, &p))) O5.cat_r = (ICatRegister *)p;
        }
        p = NULL;
        if (SUCCEEDED(p_CreateDataCache(NULL, &G_SW95_DUMMY_CLSID, &G_IID_IOleCache2, &p))) O5.cache = (IOleCache2 *)p;
        if (SUCCEEDED(p_CreateDispTypeInfo(&g_o5_ifdata, 0x0409, &O5.ti)) && O5.ti) {
            IUnknown *du = NULL;
            if (SUCCEEDED(p_CreateStdDispatch(NULL, &g_o5_obj, O5.ti, &du)) && du) {
                p = NULL;
                if (SUCCEEDED(VCALL(du, 0, PFN_QI)(du, &G_IID_IDispatch, &p))) O5.disp = (IDispatch *)p;
                com_rel(du);
            }
        }
        if (p_CreateItemMoniker) {
            p_CreateItemMoniker(L"!", L"Root", &O5.mk[0]);
            p_CreateItemMoniker(L"!", L"Child", &O5.mk[1]);
        }
        if (p_CreateFileMoniker) p_CreateFileMoniker(L"C:\\sw95\\a.txt", &O5.mk[2]);
        if (p_CreateClassMoniker) p_CreateClassMoniker(&G_SW95_DUMMY_CLSID, &O5.mk[3]);
        O5.sa[0] = p_SafeArrayCreateVector(VT_I4, 0, 4);
        ok = 1;
    }
    run_domain("ole32_comcat_disp", seed, 15, ok, "noapi", o5_step);
    for (int i = 0; i < 4; i++) com_clear((void **)&O5.mk[i]);
    for (int i = 0; i < 3; i++) {
        if (O5.sa[i]) {
            while (O5.sa_locks[i] > 0) { p_SafeArrayUnlock(O5.sa[i]); O5.sa_locks[i]--; }
            p_SafeArrayDestroy(O5.sa[i]);
            O5.sa[i] = NULL;
        }
    }
    com_clear((void **)&O5.disp);
    com_clear((void **)&O5.ti);
    com_clear((void **)&O5.cache);
    com_clear((void **)&O5.cat_r);
    com_clear((void **)&O5.cat_i);
    com_clear((void **)&O5.mal);
    if (co && p_CoUninitialize) p_CoUninitialize();
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    common_init();
    printf("# sweep95_oracle: 5 stateful RichEdit-RTF/ComCtl-Cal-Link-PS/UIA-MSCTF/KTMW32/OLE32-ComCat-Disp fuzzers x 200 steps = 1000 transitions\n");
    SAFE_CALL("dom_richedit_rtf", fuzz_richedit_rtf());
    SAFE_CALL("dom_comctl_cal_link_ps", fuzz_comctl_cal_link_ps());
    SAFE_CALL("dom_uiautomation_msctf", fuzz_uiautomation_msctf());
    SAFE_CALL("dom_ktmw32_tx", fuzz_ktmw32_tx());
    SAFE_CALL("dom_ole32_comcat_disp", fuzz_ole32_comcat_disp());
    fflush(stdout);
    return 0;
}
