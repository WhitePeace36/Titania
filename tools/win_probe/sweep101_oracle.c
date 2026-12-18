/*
 * sweep101_oracle.c - Wave #21 Sweep Pack 101:
 *                     Pure COM P1+P2 DLLs (XML/Script, WMI/TaskSchd, DShow/MFT, Audio/DMusic, Shell/Net/UIA6/DComp/DWrite/D2D1)
 *                     (5 domains x 200 steps = 1,000 stateful transitions)
 *
 * Five stateful domains (200 x 5 = 1,000 steps), headless, offline, deterministic:
 *   1. fuzz.s101_xml_script_com  (200 steps): msxml3, msxml6, vbscript, jscript, jscript9,
 *                                scrrun, wshom.ocx, msscript.ocx.
 *   2. fuzz.s101_wmi_wbem_task   (200 steps): wbemprox, wbemdisp, wbemsvc, fastprox, wmiutils,
 *                                taskschd, mstask (100% read-only / in-memory, ZERO persistent tasks).
 *   3. fuzz.s101_media_dshow_com (200 steps): quartz, qcap, qedit, qasf, qdvd, devenum, amstream,
 *                                mciqtz32, msdmo, l3codeca.acm, msmpeg2vdec, msauddecmft,
 *                                mfh264enc, mfmediaengine, mfksproxy, mfsensorgroup.
 *   4. fuzz.s101_audio_dmusic_com (200 steps): dmusic, dmband, dmcompos, dmime, dmloader, dmscript,
 *                                dmstyle, dmsynth, dswave, dsdmo, midimap, msacm32, wdmaud.drv.
 *   5. fuzz.s101_shell_net_com   (200 steps): explorerframe, thumbcache, netprofm, hnetcfg, qmgr,
 *                                qmgrprxy, dispex, oleacc, uiautomationcore (IUIAutomation6 + patterns),
 *                                dcomp (IDCompositionDevice3 + all 13 filter effects),
 *                                dwrite (IDWriteFactory5..8), d2d1 (ID2D1Factory8).
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress).
 * Compiles cleanly with MSVC (/O2 /std:c11) and MinGW-w64 (x64 & x86, -O2 -Wall -Wextra -Werror).
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <objidl.h>
#include <oaidl.h>
#include <ocidl.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <math.h>

#if defined(_MSC_VER) && defined(_M_IX86)
/* Keep frame pointers on x86 so any undocumented stdcall delta cannot corrupt caller ESP on return. */
#pragma optimize("y", off)
#endif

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

static int step_catch(DWORD c)
{
    if (c == EXCEPTION_STACK_OVERFLOW || c == EXCEPTION_BREAKPOINT ||
        c == EXCEPTION_SINGLE_STEP || c == EXCEPTION_GUARD_PAGE)
        return 0;
    if ((c & 0xE0000000u) == 0xC0000000u) return 1;
    if ((c & 0xF0000000u) == 0x80000000u) return 1;
    if (c >= 1u && c <= 0xFFFFu) return 1;
    return 0;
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
#define GUARD_TRY __try { for (int gonce_ = 1; gonce_; gonce_ = 0) {
#define GUARD_END } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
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
#define GUARD_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int gonce_ = 1; gonce_; gonce_ = 0) {
#define GUARD_END } g_step_armed = 0; }
#endif

#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)
#define H(x) ((unsigned long)(x))
#define VSLOT(obj, idx) ((*(void ***)(obj))[(idx)])

/* ---- Common GUIDs ---- */
static const GUID G_IUnknown  = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_IClassFac = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_IDispatch = { 0x00020400, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_IDispEx   = { 0xA6EF9860, 0xC720, 0x11D0, { 0x93,0x37,0x00,0xA0,0xC9,0x0D,0xCA,0xA9 } };
static const GUID G_IPersist  = { 0x0000010C, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_IPersStrm = { 0x00000109, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_IPersInit = { 0x7FD52380, 0x4E07, 0x101B, { 0xAE,0x2D,0x08,0x00,0x2B,0x2E,0xC7,0x13 } };
static const GUID G_IObjSafe  = { 0xCB5BDC81, 0x93C1, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
static const GUID G_ICPC      = { 0xB196B284, 0xBAB4, 0x101A, { 0xB6,0x9C,0x00,0xAA,0x00,0x34,0x1D,0x07 } };
static const GUID G_IOleWin   = { 0x00000114, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_NULL      = { 0x00000000, 0x0000, 0x0000, { 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00 } };
static const GUID G_BOGUS     = { 0xDEADBEEF, 0x1234, 0x5678, { 0x9A,0xBC,0xDE,0xF0,0x11,0x22,0x33,0x44 } };

/* ---- Shared dynamic imports ---- */
static WCHAR   g_tmp[MAX_PATH];
static HMODULE g_user32;
static HMODULE g_ole32;
static HMODULE g_oleaut32;

static HHOOK   (WINAPI *p_SetWindowsHookExW)(int, HOOKPROC, HINSTANCE, DWORD);
static BOOL    (WINAPI *p_UnhookWindowsHookEx)(HHOOK);
static LRESULT (WINAPI *p_CallNextHookEx)(HHOOK, int, WPARAM, LPARAM);
static HRESULT (WINAPI *p_CoInitializeEx)(LPVOID, DWORD);
static void    (WINAPI *p_CoUninitialize)(void);
static HRESULT (WINAPI *p_CoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);
static HRESULT (WINAPI *p_CoGetClassObject)(REFCLSID, DWORD, LPVOID, REFIID, LPVOID *);
static void    (WINAPI *p_CoTaskMemFree)(LPVOID);
static HRESULT (WINAPI *p_CLSIDFromProgID)(LPCOLESTR, LPCLSID);
static HRESULT (WINAPI *p_CoSetProxyBlanket)(IUnknown *, DWORD, DWORD, OLECHAR *, DWORD, DWORD, RPC_AUTH_IDENTITY_HANDLE, DWORD);
static BSTR    (WINAPI *p_SysAllocString)(const OLECHAR *);
static void    (WINAPI *p_SysFreeString)(BSTR);
static UINT    (WINAPI *p_SysStringLen)(BSTR);
static HRESULT (WINAPI *p_VariantClear)(VARIANTARG *);
static HRESULT (WINAPI *p_SafeArrayDestroy)(SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayGetUBound)(SAFEARRAY *, UINT, LONG *);
static HRESULT (WINAPI *p_SafeArrayGetLBound)(SAFEARRAY *, UINT, LONG *);

static HHOOK g_cbt_hook;

static LRESULT CALLBACK sw101_cbt_block(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND) return 1;
    return p_CallNextHookEx ? p_CallNextHookEx(g_cbt_hook, code, wp, lp) : 0;
}

static void cbt_arm(void)
{
    if (!g_cbt_hook && p_SetWindowsHookExW)
        g_cbt_hook = p_SetWindowsHookExW(WH_CBT, sw101_cbt_block, NULL, GetCurrentThreadId());
}

static void cbt_disarm(void)
{
    if (g_cbt_hook && p_UnhookWindowsHookEx) {
        p_UnhookWindowsHookEx(g_cbt_hook);
        g_cbt_hook = NULL;
    }
}

static void common_init(void)
{
    DWORD n = GetTempPathW(MAX_PATH, g_tmp);
    if (!n || n >= MAX_PATH - 64) g_tmp[0] = 0;
    else if (g_tmp[n - 1] != L'\\') { g_tmp[n] = L'\\'; g_tmp[n + 1] = 0; }

    g_user32   = LoadLibraryA("user32.dll");
    g_ole32    = LoadLibraryA("ole32.dll");
    g_oleaut32 = LoadLibraryA("oleaut32.dll");

    LOAD(g_user32,   SetWindowsHookExW);
    LOAD(g_user32,   UnhookWindowsHookEx);
    LOAD(g_user32,   CallNextHookEx);
    LOAD(g_ole32,    CoInitializeEx);
    LOAD(g_ole32,    CoUninitialize);
    LOAD(g_ole32,    CoCreateInstance);
    LOAD(g_ole32,    CoGetClassObject);
    LOAD(g_ole32,    CoTaskMemFree);
    LOAD(g_ole32,    CLSIDFromProgID);
    LOAD(g_ole32,    CoSetProxyBlanket);
    LOAD(g_oleaut32, SysAllocString);
    LOAD(g_oleaut32, SysFreeString);
    LOAD(g_oleaut32, SysStringLen);
    LOAD(g_oleaut32, VariantClear);
    LOAD(g_oleaut32, SafeArrayDestroy);
    LOAD(g_oleaut32, SafeArrayGetUBound);
    LOAD(g_oleaut32, SafeArrayGetLBound);

    if (p_CoInitializeEx) p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
}

static void common_cleanup(void)
{
    cbt_disarm();
    if (p_CoUninitialize) p_CoUninitialize();
}

/* ---- Reusable COM helpers ---- */
typedef HRESULT (WINAPI *PFN_DllGetClassObject)(REFCLSID, REFIID, LPVOID *);
typedef HRESULT (WINAPI *PFN_DllCanUnloadNow)(void);

static void com_release(void *p)
{
    if (p) IUnknown_Release((IUnknown *)p);
}

static HRESULT com_qi(void *p, const GUID *iid, void **out)
{
    *out = NULL;
    if (!p) return E_POINTER;
    return IUnknown_QueryInterface((IUnknown *)p, iid, out);
}

static unsigned com_qi_mask(void *p, const GUID *const *iids, int count)
{
    unsigned mask = 0;
    int i;
    if (!p) return 0;
    for (i = 0; i < count && i < 16; i++) {
        void *q = NULL;
        if (SUCCEEDED(com_qi(p, iids[i], &q)) && q) {
            mask |= (1u << i);
            com_release(q);
        }
    }
    return mask;
}

static HRESULT dll_can_unload(HMODULE m)
{
    PFN_DllCanUnloadNow fn = NULL;
    FARPROC fp;
    if (!m) return (HRESULT)0x8007007E; /* ERROR_MOD_NOT_FOUND */
    fp = GetProcAddress(m, "DllCanUnloadNow");
    if (!fp) return (HRESULT)0x8007007F; /* ERROR_PROC_NOT_FOUND */
    memcpy(&fn, &fp, sizeof(fp));
    return fn();
}

static HRESULT dll_gco(HMODULE m, const GUID *clsid, const GUID *iid, void **out)
{
    PFN_DllGetClassObject fn = NULL;
    FARPROC fp;
    *out = NULL;
    if (!m) return (HRESULT)0x8007007E;
    fp = GetProcAddress(m, "DllGetClassObject");
    if (!fp) return (HRESULT)0x8007007F;
    memcpy(&fn, &fp, sizeof(fp));
    return fn(clsid, iid, out);
}

static HRESULT disp_invoke_name(IDispatch *disp, const WCHAR *name, WORD flags,
                                VARIANT *args, UINT nargs, VARIANT *res)
{
    LPOLESTR nm = (LPOLESTR)name;
    DISPID id = DISPID_UNKNOWN;
    DISPPARAMS dp;
    HRESULT hr;
    if (!disp) return E_POINTER;
    hr = IDispatch_GetIDsOfNames(disp, &G_NULL, &nm, 1, LOCALE_USER_DEFAULT, &id);
    if (FAILED(hr)) return hr;
    memset(&dp, 0, sizeof(dp));
    dp.rgvarg = args;
    dp.cArgs = nargs;
    if (flags & (DISPATCH_PROPERTYPUT | DISPATCH_PROPERTYPUTREF)) {
        static DISPID put_id = DISPID_PROPERTYPUT;
        dp.rgdispidNamedArgs = &put_id;
        dp.cNamedArgs = 1;
    }
    return IDispatch_Invoke(disp, id, &G_NULL, LOCALE_USER_DEFAULT, flags, &dp, res, NULL, NULL);
}

static void var_clear(VARIANT *v)
{
    if (p_VariantClear) p_VariantClear(v);
    else memset(v, 0, sizeof(*v));
}

static BSTR bstr_new(const WCHAR *s) { return p_SysAllocString ? p_SysAllocString(s) : NULL; }
static void bstr_free(BSTR b) { if (b && p_SysFreeString) p_SysFreeString(b); }
static UINT bstr_len(BSTR b) { return (b && p_SysStringLen) ? p_SysStringLen(b) : 0; }

typedef void (*SW_STEPFN)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, char *, size_t);

static void run_domain(const char *dom, uint64_t seed, uint32_t nops, int ok, const char *stage, SW_STEPFN fn)
{
    volatile int step;
    for (step = 0; step < 200; step++) {
        char k[64], v[360];
        snprintf(k, sizeof(k), "fuzz.%s.%03d", dom, step);
        step_seed(seed, step);
        {
            volatile uint32_t op = rng_u32(nops), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
            STEP_TRY
            if (!ok) { emit(k, stage, "0", "-"); continue; }
            fn(op, a, b, c, d, v, sizeof(v));
            emit(k, v, "0", "-");
            STEP_END(k)
            cbt_disarm();
        }
    }
}

/* ============================================================================
 * DOMAIN 1: fuzz.s101_xml_script_com (200 steps)
 * msxml3, msxml6, vbscript, jscript, jscript9, scrrun, wshom.ocx, msscript.ocx
 * ============================================================================ */

static const GUID CLSID_DOMDoc30     = { 0xF5078F32, 0xC551, 0x11D3, { 0x89,0xB9,0x00,0x00,0xF8,0x1F,0xE2,0x21 } };
static const GUID CLSID_FTDOMDoc30   = { 0xF5078F33, 0xC551, 0x11D3, { 0x89,0xB9,0x00,0x00,0xF8,0x1F,0xE2,0x21 } };
static const GUID CLSID_Schema30     = { 0xF5078F34, 0xC551, 0x11D3, { 0x89,0xB9,0x00,0x00,0xF8,0x1F,0xE2,0x21 } };
static const GUID CLSID_XSLTmpl30    = { 0xF5078F36, 0xC551, 0x11D3, { 0x89,0xB9,0x00,0x00,0xF8,0x1F,0xE2,0x21 } };
static const GUID CLSID_SAXXML30     = { 0x3124C396, 0xFB13, 0x4836, { 0xA6,0xAD,0x13,0x17,0xF1,0x71,0x36,0x88 } };
static const GUID CLSID_MXXML30      = { 0x3D813DFE, 0x6C91, 0x4A4E, { 0x8F,0x41,0x04,0x34,0x6A,0x84,0x1D,0x9C } };
static const GUID CLSID_DOMDoc60     = { 0x88D96A05, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID CLSID_FTDOMDoc60   = { 0x88D96A06, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID CLSID_Schema60     = { 0x88D96A07, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID CLSID_XSLTmpl60    = { 0x88D96A08, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID CLSID_SAXXML60     = { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID CLSID_MXXML60      = { 0x88D96A0F, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID IID_IXMLDOMDoc     = { 0x2933BF81, 0x7B36, 0x11D2, { 0xB2,0x0E,0x00,0xC0,0x4F,0x98,0x3E,0x60 } };
static const GUID IID_IXMLDOMDoc2    = { 0x2933BF95, 0x7B36, 0x11D2, { 0xB2,0x0E,0x00,0xC0,0x4F,0x98,0x3E,0x60 } };
static const GUID IID_IXMLDOMDoc3    = { 0x2933BF96, 0x7B36, 0x11D2, { 0xB2,0x0E,0x00,0xC0,0x4F,0x98,0x3E,0x60 } };
static const GUID IID_IXMLSchemaCol  = { 0x373984C8, 0xB845, 0x449B, { 0x91,0xE7,0x45,0xAC,0x83,0x03,0x6A,0xDE } };
static const GUID IID_ISAXXMLReader  = { 0xA4F96ED0, 0xF829, 0x476E, { 0x81,0xC0,0xCD,0xC7,0xBD,0x2A,0x08,0x02 } };
static const GUID IID_IMXWriter      = { 0x4D7FF4BA, 0x1565, 0x4EA8, { 0x94,0xE1,0x6E,0x72,0x4A,0x46,0xF9,0x8D } };

static const GUID CLSID_VBScript     = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4,0xB0,0x00,0xAA,0x00,0x4A,0x55,0xE8 } };
static const GUID CLSID_VBRegExp     = { 0x3F4DACA4, 0x160D, 0x11D2, { 0xA8,0xE9,0x00,0x10,0x4B,0x36,0x5C,0x9F } };
static const GUID CLSID_JScript      = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6,0xD1,0x00,0xAA,0x00,0xBB,0xBB,0x58 } };
static const GUID CLSID_JScriptEnc   = { 0xF414C262, 0x6AC0, 0x11CF, { 0xB6,0xD1,0x00,0xAA,0x00,0xBB,0xBB,0x58 } };
static const GUID CLSID_JScript9     = { 0x16D51579, 0xA30B, 0x4C8B, { 0xA2,0x76,0x0F,0xF4,0xDC,0x41,0xE7,0x55 } };
static const GUID IID_IActiveScript  = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
static const GUID IID_IActiveSite    = { 0xDB01A1E3, 0xA42B, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
#ifdef _WIN64
static const GUID IID_IActiveParse   = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97,0xEA,0xD5,0x2C,0xB4,0xD7,0x6D,0x17 } };
#else
static const GUID IID_IActiveParse   = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
#endif

static const GUID CLSID_Dictionary   = { 0xEE09B103, 0x97E0, 0x11CF, { 0x97,0x8F,0x00,0xA0,0x24,0x63,0xE0,0x6F } };
static const GUID CLSID_FSO          = { 0x0D43FE01, 0xF093, 0x11CF, { 0x89,0x40,0x00,0xA0,0xC9,0x05,0x42,0x28 } };
static const GUID CLSID_WshShell     = { 0x72C24DD5, 0xD70A, 0x438B, { 0x8A,0x42,0x98,0x42,0x4B,0x88,0xAF,0xB8 } };
static const GUID CLSID_WshNetwork   = { 0x093FF999, 0x1EA0, 0x4079, { 0x95,0x25,0x96,0x14,0xC3,0x50,0x4B,0x74 } };
static const GUID CLSID_ScriptCtrl   = { 0x0E59F1D5, 0x1FBE, 0x11D0, { 0x8F,0xF2,0x00,0xA0,0xD1,0x00,0x38,0xBC } };
static const GUID IID_IDictionary    = { 0x42C642C1, 0x97E1, 0x11CF, { 0x97,0x8F,0x00,0xA0,0x24,0x63,0xE0,0x6F } };
static const GUID IID_IFileSystem    = { 0x0AB5A3D0, 0xE5B6, 0x11D0, { 0xAB,0xF5,0x00,0xA0,0xC9,0x0F,0xFF,0xC0 } };
static const GUID IID_IWshShell3     = { 0x41904400, 0xBE18, 0x11D3, { 0xA2,0x8B,0x00,0x10,0x4B,0xD3,0x50,0x90 } };
static const GUID IID_IScriptCtrl    = { 0x0E59F1D3, 0x1FBE, 0x11D0, { 0x8F,0xF2,0x00,0xA0,0xD1,0x00,0x38,0xBC } };

/* Minimal IActiveScriptSite for pure offline expression evaluation */
typedef struct MiniSite {
    const void *vtbl;
    LONG ref;
} MiniSite;

static HRESULT STDMETHODCALLTYPE ms_qi(void *self, REFIID riid, void **out)
{
    MiniSite *s = (MiniSite *)self;
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &G_IUnknown) || IsEqualGUID(riid, &IID_IActiveSite)) {
        *out = s;
        InterlockedIncrement(&s->ref);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ms_addref(void *self) { return (ULONG)InterlockedIncrement(&((MiniSite *)self)->ref); }
static ULONG STDMETHODCALLTYPE ms_rel(void *self) { return (ULONG)InterlockedDecrement(&((MiniSite *)self)->ref); }
static HRESULT STDMETHODCALLTYPE ms_lcid(void *self, LCID *l) { (void)self; if (!l) return E_POINTER; *l = 0x0409; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_item(void *self, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t)
{ (void)self; (void)n; (void)m; if (u) *u = NULL; if (t) *t = NULL; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT STDMETHODCALLTYPE ms_docver(void *self, BSTR *v) { (void)self; if (v) *v = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE ms_term(void *self, const VARIANT *r, const EXCEPINFO *e) { (void)self; (void)r; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_state(void *self, DWORD st) { (void)self; (void)st; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_err(void *self, void *err) { (void)self; (void)err; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_enter(void *self) { (void)self; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_leave(void *self) { (void)self; return S_OK; }

static const void *const g_mini_site_vtbl[] = {
    (const void *)ms_qi, (const void *)ms_addref, (const void *)ms_rel,
    (const void *)ms_lcid, (const void *)ms_item, (const void *)ms_docver,
    (const void *)ms_term, (const void *)ms_state, (const void *)ms_err,
    (const void *)ms_enter, (const void *)ms_leave
};

static struct {
    HMODULE m_msxml3, m_msxml6, m_vbs, m_js, m_js9, m_scrrun, m_wshom, m_msscr;
    IUnknown *doc30;
    IUnknown *doc60;
    IDispatch *dict;
    IDispatch *fso;
    IDispatch *wsh;
} D1;

/* Direct IXMLDOMDocument slot calls (verified against msxml6.h) */
typedef HRESULT (STDMETHODCALLTYPE *PFN_XML_LoadXML)(void *, BSTR, VARIANT_BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_XML_PutBool)(void *, VARIANT_BOOL);
typedef HRESULT (STDMETHODCALLTYPE *PFN_XML_GetBool)(void *, VARIANT_BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_XML_GetLong)(void *, LONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_XML_GetBstr)(void *, BSTR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_XML_SelectSingle)(void *, BSTR, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_XML_SelectNodes)(void *, BSTR, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_XML_CreateElem)(void *, BSTR, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_XML_GetDocElem)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_XML_AppendChild)(void *, void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_XML_GetParseErr)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AS_SetSite)(void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AS_SetState)(void *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AS_GetState)(void *, DWORD *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AS_Close)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_ASP_InitNew)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_ASP_ParseText)(void *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);

static void d1_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* MSXML3 vs MSXML6 DOM loadXML + XPath selectSingleNode/selectNodes + get_xml */
        IUnknown *doc = (a & 1) ? D1.doc60 : D1.doc30;
        if (!doc) { snprintf(v, vn, "xml_nodoc:%u", a & 1); break; }
        {
            const WCHAR *xmls[3] = {
                L"<root k=\"v\"><item id=\"1\">alpha</item><item id=\"2\">beta</item></root>",
                L"<cfg><val>42</val></cfg>",
                L"<broken><unclosed>"
            };
            BSTR bx = bstr_new(xmls[b % 3]);
            VARIANT_BOOL ok = 0;
            LONG rs = -1;
            HRESULT hr_async = ((PFN_XML_PutBool)VSLOT(doc, 63))(doc, VARIANT_FALSE);
            HRESULT hr_load = ((PFN_XML_LoadXML)VSLOT(doc, 65))(doc, bx, &ok);
            HRESULT hr_rs = ((PFN_XML_GetLong)VSLOT(doc, 59))(doc, &rs);
            HRESULT hr_sel = E_FAIL;
            int got_node = 0;
            BSTR out_xml = NULL;
            HRESULT hr_xml = ((PFN_XML_GetBstr)VSLOT(doc, 34))(doc, &out_xml);
            if (ok == VARIANT_TRUE) {
                BSTR xp = bstr_new((b % 3 == 0) ? L"//item[@id='2']" : L"/cfg/val");
                void *node = NULL;
                hr_sel = ((PFN_XML_SelectSingle)VSLOT(doc, 37))(doc, xp, &node);
                if (node) { got_node = 1; com_release(node); }
                bstr_free(xp);
            } else {
                void *perr = NULL;
                hr_sel = ((PFN_XML_GetParseErr)VSLOT(doc, 60))(doc, &perr);
                if (perr) { got_node = 1; com_release(perr); }
            }
            snprintf(v, vn, "xml_dom%u:%u:a=%08lX:l=%08lX:%d:rs=%08lX:%ld:s=%08lX:%d:x=%08lX:%u",
                     (a & 1) ? 6u : 3u, b % 3, H(hr_async), H(hr_load), ok ? 1 : 0, H(hr_rs), (long)rs,
                     H(hr_sel), got_node, H(hr_xml), bstr_len(out_xml) > 0 ? 1u : 0u);
            bstr_free(out_xml);
            bstr_free(bx);
        }
        break;
    }
    case 1: { /* MSXML3/6 createElement + appendChild + QI matrix */
        IUnknown *doc = (a & 1) ? D1.doc60 : D1.doc30;
        if (!doc) { snprintf(v, vn, "xml_qi_nodoc:%u", a & 1); break; }
        {
            static const GUID *const qi_list[] = { &IID_IXMLDOMDoc, &IID_IXMLDOMDoc2, &IID_IXMLDOMDoc3, &G_IDispatch, &G_IPersInit, &G_IObjSafe, &G_BOGUS };
            unsigned mask = com_qi_mask(doc, qi_list, 7);
            BSTR bx = bstr_new(L"<r/>");
            BSTR bn = bstr_new(L"child");
            VARIANT_BOOL ok = 0;
            void *root = NULL, *elem = NULL, *app = NULL;
            HRESULT hr_l = ((PFN_XML_LoadXML)VSLOT(doc, 65))(doc, bx, &ok);
            HRESULT hr_r = ((PFN_XML_GetDocElem)VSLOT(doc, 45))(doc, &root);
            HRESULT hr_c = ((PFN_XML_CreateElem)VSLOT(doc, 47))(doc, bn, &elem);
            HRESULT hr_a = (root && elem) ? ((PFN_XML_AppendChild)VSLOT(root, 21))(root, elem, &app) : E_FAIL;
            com_release(app); com_release(elem); com_release(root);
            bstr_free(bn); bstr_free(bx);
            snprintf(v, vn, "xml_mut%u:m=%02X:l=%08lX:r=%08lX:c=%08lX:a=%08lX",
                     (a & 1) ? 6u : 3u, mask, H(hr_l), H(hr_r), H(hr_c), H(hr_a));
        }
        break;
    }
    case 2: { /* MSXML3/6 secondary coclasses: FreeThreaded, SchemaCache, XSLTemplate, SAX, MXXMLWriter */
        static const GUID *const cls[10] = {
            &CLSID_FTDOMDoc30, &CLSID_Schema30, &CLSID_XSLTmpl30, &CLSID_SAXXML30, &CLSID_MXXML30,
            &CLSID_FTDOMDoc60, &CLSID_Schema60, &CLSID_XSLTmpl60, &CLSID_SAXXML60, &CLSID_MXXML60
        };
        uint32_t idx = a % 10;
        IUnknown *u = NULL;
        HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(cls[idx], NULL, CLSCTX_INPROC_SERVER, &G_IUnknown, (void **)&u) : E_FAIL;
        static const GUID *const qi_list[] = { &IID_IXMLDOMDoc2, &IID_IXMLSchemaCol, &IID_ISAXXMLReader, &IID_IMXWriter, &G_IDispatch };
        unsigned mask = com_qi_mask(u, qi_list, 5);
        com_release(u);
        snprintf(v, vn, "xml_aux:%u:hr=%08lX:m=%02X", idx, H(hr), mask);
        break;
    }
    case 3: { /* ActiveScript engines: VBScript, JScript, JScript9, JScriptEncode */
        static const GUID *const engs[4] = { &CLSID_VBScript, &CLSID_JScript, &CLSID_JScript9, &CLSID_JScriptEnc };
        uint32_t idx = a % 4;
        IUnknown *u = NULL;
        HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(engs[idx], NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&u) : E_FAIL;
        DWORD st0 = 99, st1 = 99;
        HRESULT hr_gs = E_FAIL, hr_site = E_FAIL, hr_init = E_FAIL, hr_parse = E_FAIL, hr_close = E_FAIL;
        unsigned pmask = 0;
        if (SUCCEEDED(hr) && u) {
            MiniSite site;
            void *asp = NULL;
            site.vtbl = g_mini_site_vtbl;
            site.ref = 1;
            hr_gs = ((PFN_AS_GetState)VSLOT(u, 6))(u, &st0);
            hr_site = ((PFN_AS_SetSite)VSLOT(u, 3))(u, &site);
            if (SUCCEEDED(com_qi(u, &IID_IActiveParse, &asp)) && asp) pmask |= 1;
            if (asp) {
                VARIANT vr;
                EXCEPINFO ei;
                const WCHAR *expr = (idx == 0) ? L"1 + 2 * 3" : L"(1 + 2 * 3)";
                memset(&vr, 0, sizeof(vr));
                memset(&ei, 0, sizeof(ei));
                hr_init = ((PFN_ASP_InitNew)VSLOT(asp, 3))(asp);
                if (idx != 3) {
                    hr_parse = ((PFN_ASP_ParseText)VSLOT(asp, 5))(asp, expr, NULL, NULL, NULL, 0, 0, 0x20 /* SCRIPTTEXT_ISEXPRESSION */, &vr, &ei);
                    if (ei.bstrSource) bstr_free(ei.bstrSource);
                    if (ei.bstrDescription) bstr_free(ei.bstrDescription);
                    if (ei.bstrHelpFile) bstr_free(ei.bstrHelpFile);
                }
                var_clear(&vr);
                com_release(asp);
            }
            ((PFN_AS_GetState)VSLOT(u, 6))(u, &st1);
            hr_close = ((PFN_AS_Close)VSLOT(u, 7))(u);
            com_release(u);
        }
        snprintf(v, vn, "actscr:%u:hr=%08lX:gs=%08lX:%lu->%lu:s=%08lX:pm=%u:i=%08lX:p=%08lX:c=%08lX",
                 idx, H(hr), H(hr_gs), (unsigned long)st0, (unsigned long)st1,
                 H(hr_site), pmask, H(hr_init), H(hr_parse), H(hr_close));
        break;
    }
    case 4: { /* VBScript RegExp + msscript.ocx ScriptControl */
        if (a & 1) {
            IDispatch *re = NULL;
            HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_VBRegExp, NULL, CLSCTX_INPROC_SERVER, &G_IDispatch, (void **)&re) : E_FAIL;
            HRESULT hr_p = E_FAIL, hr_t = E_FAIL;
            int matched = -1;
            if (SUCCEEDED(hr) && re) {
                VARIANT arg, res;
                memset(&arg, 0, sizeof(arg)); memset(&res, 0, sizeof(res));
                arg.vt = VT_BSTR; arg.bstrVal = bstr_new(L"^[a-z]+[0-9]+$");
                hr_p = disp_invoke_name(re, L"Pattern", DISPATCH_PROPERTYPUT, &arg, 1, NULL);
                var_clear(&arg);
                arg.vt = VT_BSTR; arg.bstrVal = bstr_new((b & 1) ? L"abc123" : L"123abc");
                hr_t = disp_invoke_name(re, L"Test", DISPATCH_METHOD, &arg, 1, &res);
                if (SUCCEEDED(hr_t) && res.vt == VT_BOOL) matched = (res.boolVal != 0) ? 1 : 0;
                var_clear(&arg); var_clear(&res);
                IDispatch_Release(re);
            }
            snprintf(v, vn, "vbregexp:%u:hr=%08lX:p=%08lX:t=%08lX:%d", b & 1, H(hr), H(hr_p), H(hr_t), matched);
        } else {
            cbt_arm();
            IUnknown *sc = NULL;
            HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_ScriptCtrl, NULL, CLSCTX_INPROC_SERVER, &G_IUnknown, (void **)&sc) : E_FAIL;
            static const GUID *const qi_list[] = { &IID_IScriptCtrl, &G_IDispatch, &G_IPersInit, &G_ICPC };
            unsigned mask = com_qi_mask(sc, qi_list, 4);
            com_release(sc);
            cbt_disarm();
            snprintf(v, vn, "msscript:hr=%08lX:m=%02X:dl=%d", H(hr), mask, D1.m_msscr != NULL);
        }
        break;
    }
    case 5: { /* scrrun.dll Scripting.Dictionary stateful Add/Exists/Count/Remove */
        if (!D1.dict) { snprintf(v, vn, "dict_none"); break; }
        {
            WCHAR kbuf[24];
            VARIANT args[2], res;
            HRESULT hr1 = E_FAIL, hr2 = E_FAIL, hr3 = E_FAIL;
            int ex = -1;
            LONG cnt = -1;
            _snwprintf(kbuf, 24, L"k%u", b % 8);
            kbuf[23] = 0;
            memset(args, 0, sizeof(args)); memset(&res, 0, sizeof(res));
            /* Check Exists */
            args[0].vt = VT_BSTR; args[0].bstrVal = bstr_new(kbuf);
            hr1 = disp_invoke_name(D1.dict, L"Exists", DISPATCH_METHOD, &args[0], 1, &res);
            if (SUCCEEDED(hr1) && res.vt == VT_BOOL) ex = res.boolVal ? 1 : 0;
            var_clear(&res);
            if (ex == 0) {
                /* Add(key, val) — IDispatch args in reverse order! */
                VARIANT add_args[2];
                memset(add_args, 0, sizeof(add_args));
                add_args[0].vt = VT_I4;   add_args[0].lVal = (LONG)(b % 100);
                add_args[1].vt = VT_BSTR; add_args[1].bstrVal = bstr_new(kbuf);
                hr2 = disp_invoke_name(D1.dict, L"Add", DISPATCH_METHOD, add_args, 2, NULL);
                var_clear(&add_args[1]);
            } else if (ex == 1 && (a & 1)) {
                hr2 = disp_invoke_name(D1.dict, L"Remove", DISPATCH_METHOD, &args[0], 1, NULL);
            } else {
                hr2 = S_OK;
            }
            var_clear(&args[0]);
            hr3 = disp_invoke_name(D1.dict, L"Count", DISPATCH_PROPERTYGET, NULL, 0, &res);
            if (SUCCEEDED(hr3) && res.vt == VT_I4) cnt = res.lVal;
            var_clear(&res);
            {
                static const GUID *const dqi[] = { &IID_IDictionary, &G_IDispatch };
                unsigned dm = com_qi_mask(D1.dict, dqi, 2);
                snprintf(v, vn, "dict:%u:m=%X:ex=%08lX:%d:op=%08lX:cnt=%08lX:%ld", b % 8, dm, H(hr1), ex, H(hr2), H(hr3), (long)cnt);
            }
        }
        break;
    }
    case 6: { /* scrrun.dll FileSystemObject read-only path/exists queries */
        if (!D1.fso) { snprintf(v, vn, "fso_none"); break; }
        {
            VARIANT args[2], res;
            HRESULT hr = E_FAIL;
            int ok_flag = -1;
            memset(args, 0, sizeof(args)); memset(&res, 0, sizeof(res));
            if ((a % 3) == 0) {
                args[0].vt = VT_BSTR; args[0].bstrVal = bstr_new(L"C:\\dir\\sub\\sample.txt");
                hr = disp_invoke_name(D1.fso, L"GetExtensionName", DISPATCH_METHOD, &args[0], 1, &res);
                ok_flag = (SUCCEEDED(hr) && res.vt == VT_BSTR && res.bstrVal && _wcsicmp(res.bstrVal, L"txt") == 0) ? 1 : 0;
            } else if ((a % 3) == 1) {
                args[0].vt = VT_BSTR; args[0].bstrVal = bstr_new(L"C:\\dir\\sub\\sample.txt");
                hr = disp_invoke_name(D1.fso, L"GetFileName", DISPATCH_METHOD, &args[0], 1, &res);
                ok_flag = (SUCCEEDED(hr) && res.vt == VT_BSTR && res.bstrVal && _wcsicmp(res.bstrVal, L"sample.txt") == 0) ? 1 : 0;
            } else {
                args[0].vt = VT_BSTR; args[0].bstrVal = bstr_new(g_tmp[0] ? g_tmp : L"C:\\Windows");
                hr = disp_invoke_name(D1.fso, L"FolderExists", DISPATCH_METHOD, &args[0], 1, &res);
                ok_flag = (SUCCEEDED(hr) && res.vt == VT_BOOL) ? (res.boolVal ? 1 : 0) : -1;
            }
            var_clear(&args[0]); var_clear(&res);
            {
                static const GUID *const fqi[] = { &IID_IFileSystem, &G_IDispatch };
                unsigned fm = com_qi_mask(D1.fso, fqi, 2);
                snprintf(v, vn, "fso:%u:m=%X:hr=%08lX:ok=%d", a % 3, fm, H(hr), ok_flag);
            }
        }
        break;
    }
    case 7: { /* wshom.ocx WshShell (read-only ExpandEnvironmentStrings) + WshNetwork QI */
        if (a & 1) {
            HRESULT hr = E_FAIL;
            int non_empty = 0;
            if (D1.wsh) {
                VARIANT arg, res;
                memset(&arg, 0, sizeof(arg)); memset(&res, 0, sizeof(res));
                arg.vt = VT_BSTR; arg.bstrVal = bstr_new(L"%SystemRoot%");
                hr = disp_invoke_name(D1.wsh, L"ExpandEnvironmentStrings", DISPATCH_METHOD, &arg, 1, &res);
                if (SUCCEEDED(hr) && res.vt == VT_BSTR && bstr_len(res.bstrVal) > 2) non_empty = 1;
                var_clear(&arg); var_clear(&res);
            }
            {
                static const GUID *const wqi[] = { &IID_IWshShell3, &G_IDispatch };
                unsigned wm = com_qi_mask(D1.wsh, wqi, 2);
                snprintf(v, vn, "wsh_exp:m=%X:hr=%08lX:ne=%d", wm, H(hr), non_empty);
            }
        } else {
            IUnknown *net = NULL;
            HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_WshNetwork, NULL, CLSCTX_INPROC_SERVER, &G_IUnknown, (void **)&net) : E_FAIL;
            static const GUID *const qi_list[] = { &G_IDispatch, &G_IDispEx, &G_BOGUS };
            unsigned mask = com_qi_mask(net, qi_list, 3);
            com_release(net);
            snprintf(v, vn, "wsh_net:hr=%08lX:m=%02X", H(hr), mask);
        }
        break;
    }
    case 8: { /* ProgID resolution across XML & Scripting */
        static const WCHAR *const progs[8] = {
            L"Msxml2.DOMDocument.3.0", L"Msxml2.DOMDocument.6.0", L"Msxml2.XMLSchemaCache.6.0",
            L"Scripting.Dictionary", L"Scripting.FileSystemObject", L"WScript.Shell",
            L"VBScript", L"JScript"
        };
        uint32_t idx = a % 8;
        CLSID clsid;
        HRESULT hr = p_CLSIDFromProgID ? p_CLSIDFromProgID(progs[idx], &clsid) : E_FAIL;
        snprintf(v, vn, "progid:%u:hr=%08lX:nz=%d", idx, H(hr), SUCCEEDED(hr) && !IsEqualGUID(&clsid, &G_NULL));
        break;
    }
    default: { /* Direct DllGetClassObject + DllCanUnloadNow across all 8 Domain 1 DLLs */
        HMODULE mods[8] = { D1.m_msxml3, D1.m_msxml6, D1.m_vbs, D1.m_js, D1.m_js9, D1.m_scrrun, D1.m_wshom, D1.m_msscr };
        static const GUID *const cls[8] = {
            &CLSID_DOMDoc30, &CLSID_DOMDoc60, &CLSID_VBScript, &CLSID_JScript,
            &CLSID_JScript9, &CLSID_Dictionary, &CLSID_WshShell, &CLSID_ScriptCtrl
        };
        uint32_t idx = a % 8;
        void *cf1 = NULL, *cf2 = NULL;
        HRESULT hr_g = dll_gco(mods[idx], cls[idx], &G_IClassFac, &cf1);
        HRESULT hr_bad = dll_gco(mods[idx], &G_BOGUS, &G_IClassFac, &cf2);
        HRESULT hr_u;
        com_release(cf1);
        com_release(cf2);
        hr_u = dll_can_unload(mods[idx]);
        snprintf(v, vn, "d1_dll:%u:m=%d:g=%08lX:b=%08lX:u=%d",
                 idx, mods[idx] != NULL, H(hr_g), H(hr_bad),
                 (hr_u == S_OK || hr_u == S_FALSE) ? 1 : (int)H(hr_u));
        break;
    }
    }
}

static void fuzz_s101_xml_script_com(void)
{
    int ok = 0;
    GUARD_TRY
    memset(&D1, 0, sizeof(D1));
    D1.m_msxml3 = LoadLibraryA("msxml3.dll");
    D1.m_msxml6 = LoadLibraryA("msxml6.dll");
    D1.m_vbs    = LoadLibraryA("vbscript.dll");
    D1.m_js     = LoadLibraryA("jscript.dll");
    D1.m_js9    = LoadLibraryA("jscript9.dll");
    D1.m_scrrun = LoadLibraryA("scrrun.dll");
    D1.m_wshom  = LoadLibraryA("wshom.ocx");
    D1.m_msscr  = LoadLibraryA("msscript.ocx");
    if (p_CoCreateInstance) {
        p_CoCreateInstance(&CLSID_DOMDoc30, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDoc, (void **)&D1.doc30);
        p_CoCreateInstance(&CLSID_DOMDoc60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDoc, (void **)&D1.doc60);
        p_CoCreateInstance(&CLSID_Dictionary, NULL, CLSCTX_INPROC_SERVER, &G_IDispatch, (void **)&D1.dict);
        p_CoCreateInstance(&CLSID_FSO, NULL, CLSCTX_INPROC_SERVER, &G_IDispatch, (void **)&D1.fso);
        p_CoCreateInstance(&CLSID_WshShell, NULL, CLSCTX_INPROC_SERVER, &G_IDispatch, (void **)&D1.wsh);
    }
    GUARD_END

    ok = (D1.m_msxml3 || D1.m_msxml6 || D1.m_vbs || D1.m_js || D1.m_scrrun || D1.m_wshom);
    run_domain("s101_xml_script_com", 0x1010101ULL, 10, ok, "nodll", d1_step);

    GUARD_TRY
    com_release(D1.wsh);
    com_release(D1.fso);
    com_release(D1.dict);
    com_release(D1.doc60);
    com_release(D1.doc30);
    GUARD_END
}

/* ============================================================================
 * DOMAIN 2: fuzz.s101_wmi_wbem_task (200 steps)
 * wbemprox, wbemdisp, wbemsvc, fastprox, wmiutils, taskschd, mstask
 * ============================================================================ */

static const GUID CLSID_WbemLocator    = { 0x4590F811, 0x1D3A, 0x11D0, { 0x89,0x1F,0x00,0xAA,0x00,0x4B,0x2E,0x24 } };
static const GUID CLSID_WbemAdminLoc   = { 0xCB8555CC, 0x9128, 0x11D1, { 0xAD,0x9B,0x00,0xC0,0x4F,0xD8,0xFD,0xFF } };
static const GUID CLSID_WbemContext    = { 0x674B6698, 0xEE92, 0x11D0, { 0xAD,0x71,0x00,0xC0,0x4F,0xD8,0xFD,0xFF } };
static const GUID CLSID_WbemDefPath    = { 0xCF4CC405, 0xE2C5, 0x4DDD, { 0xB3,0xCE,0x5E,0x75,0x82,0xD8,0xC9,0xFA } };
static const GUID CLSID_WbemStatusTxt  = { 0xEB87E1BD, 0x3233, 0x11D2, { 0xAE,0xC9,0x00,0xC0,0x4F,0xB6,0x88,0x20 } };
static const GUID CLSID_SWbemLocator   = { 0x76A64158, 0xCB41, 0x11D1, { 0x8B,0x02,0x00,0x60,0x08,0x06,0xD9,0xB6 } };
static const GUID CLSID_SWbemNVS       = { 0x9AED384E, 0xCE8B, 0x11D1, { 0x8B,0x05,0x00,0x60,0x08,0x06,0xD9,0xB6 } };
static const GUID CLSID_SWbemObjPath   = { 0x5791BC26, 0xCE9C, 0x11D1, { 0x97,0xBF,0x00,0x00,0xF8,0x1E,0x84,0x9C } };
static const GUID CLSID_TaskScheduler  = { 0x0F87369F, 0xA4E5, 0x4CFC, { 0xBD,0x3E,0x73,0xE6,0x15,0x45,0x72,0xDD } };
static const GUID CLSID_CTaskSched     = { 0x148BD52A, 0xA2AB, 0x11CE, { 0xB1,0x1F,0x00,0xAA,0x00,0x53,0x05,0x03 } };

static const GUID IID_IWbemLocator     = { 0xDC12A687, 0x737F, 0x11CF, { 0x88,0x4D,0x00,0xAA,0x00,0x4B,0x2E,0x24 } };
static const GUID IID_IWbemServices    = { 0x9556DC99, 0x828C, 0x11CF, { 0xA3,0x7E,0x00,0xAA,0x00,0x32,0x40,0xC7 } };
static const GUID IID_IWbemContext     = { 0x44ACA674, 0xE8FC, 0x11D0, { 0xA0,0x7C,0x00,0xC0,0x4F,0xB6,0x88,0x20 } };
static const GUID IID_IWbemClassObject = { 0xDC12A681, 0x737F, 0x11CF, { 0x88,0x4D,0x00,0xAA,0x00,0x4B,0x2E,0x24 } };
static const GUID IID_IWbemPath        = { 0x3BC15AF2, 0x736C, 0x477E, { 0x9E,0x51,0x23,0x8A,0xF8,0x66,0x7D,0xCC } };
static const GUID IID_IWbemStatusTxt   = { 0xEB87E1BC, 0x3233, 0x11D2, { 0xAE,0xC9,0x00,0xC0,0x4F,0xB6,0x88,0x20 } };
static const GUID IID_ISWbemLocator    = { 0x76A6415B, 0xCB41, 0x11D1, { 0x8B,0x02,0x00,0x60,0x08,0x06,0xD9,0xB6 } };
static const GUID IID_ISWbemNVS        = { 0xCF2376EA, 0xCE8C, 0x11D1, { 0x8B,0x05,0x00,0x60,0x08,0x06,0xD9,0xB6 } };
static const GUID IID_ITaskService     = { 0x2FABA4C7, 0x4DA9, 0x4013, { 0x96,0x97,0x20,0xCC,0x3F,0xD4,0x0F,0x85 } };
static const GUID IID_ITaskDefinition  = { 0xF5BC8FC5, 0x536D, 0x4F77, { 0xB8,0x52,0xFB,0xC1,0x35,0x6F,0xDE,0xB6 } };
static const GUID IID_ITaskSched1      = { 0x148BD527, 0xA2AB, 0x11CE, { 0xB1,0x1F,0x00,0xAA,0x00,0x53,0x05,0x03 } };

/* Verified vtable signatures from wbemcli.h, wmiutils.h, taskschd.h */
typedef HRESULT (STDMETHODCALLTYPE *PFN_WbemConnect)(void *, const BSTR, const BSTR, const BSTR, const BSTR, LONG, const BSTR, void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WbemGetObj)(void *, const BSTR, LONG, void *, void **, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WbemExecQuery)(void *, const BSTR, const BSTR, LONG, void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WbemEnumNext)(void *, LONG, ULONG, void **, ULONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WbemObjGet)(void *, LPCWSTR, LONG, VARIANT *, LONG *, LONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WbemObjGetQS)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WbemObjClone)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WbemObjText)(void *, LONG, BSTR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WbemCtxSet)(void *, LPCWSTR, LONG, VARIANT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WbemCtxGet)(void *, LPCWSTR, LONG, VARIANT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WbemCtxDel)(void *, LPCWSTR, LONG);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WbemCtxDelAll)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WbemCtxClone)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WPathSetText)(void *, ULONG, LPCWSTR);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WPathGetText)(void *, LONG, ULONG *, LPWSTR);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WPathGetCnt)(void *, ULONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WPathGetStr)(void *, ULONG *, LPWSTR);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WPathGetNsAt)(void *, ULONG, ULONG *, LPWSTR);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WPathGetKL)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WPathIsLocal)(void *, LPCWSTR);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WPathSameCls)(void *, LPCWSTR);
typedef HRESULT (STDMETHODCALLTYPE *PFN_TS_Connect)(void *, VARIANT, VARIANT, VARIANT, VARIANT);
typedef HRESULT (STDMETHODCALLTYPE *PFN_TS_GetConn)(void *, VARIANT_BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_TS_GetVer)(void *, DWORD *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_TS_NewTask)(void *, DWORD, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_TS_GetFolder)(void *, BSTR, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_TD_GetObj)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_TD_GetBstr)(void *, BSTR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_TD_PutBstr)(void *, BSTR);

static struct {
    HMODULE m_wprox, m_wdisp, m_wsvc, m_fprox, m_wutil, m_tschd, m_mstask;
    IUnknown *wloc;
    IUnknown *wsvc;
    IUnknown *wctx;
    IUnknown *wpath;
    IUnknown *ts;
    HRESULT hr_ts_conn;
} D2;

static void d2_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* IWbemContext SetValue / GetValue / Clone / DeleteValue / DeleteAll */
        if (!D2.wctx) { snprintf(v, vn, "wctx_none"); break; }
        {
            WCHAR kn[16];
            VARIANT in, out;
            HRESULT hr_s, hr_g, hr_cl, hr_d;
            void *cl = NULL;
            _snwprintf(kn, 16, L"ctx%u", b % 6);
            kn[15] = 0;
            memset(&in, 0, sizeof(in)); memset(&out, 0, sizeof(out));
            in.vt = VT_I4; in.lVal = (LONG)(a & 0xFF);
            hr_s = ((PFN_WbemCtxSet)VSLOT(D2.wctx, 8))(D2.wctx, kn, 0, &in);
            hr_g = ((PFN_WbemCtxGet)VSLOT(D2.wctx, 9))(D2.wctx, kn, 0, &out);
            hr_cl = ((PFN_WbemCtxClone)VSLOT(D2.wctx, 3))(D2.wctx, &cl);
            com_release(cl);
            if (a & 1) hr_d = ((PFN_WbemCtxDel)VSLOT(D2.wctx, 10))(D2.wctx, kn, 0);
            else       hr_d = ((PFN_WbemCtxDelAll)VSLOT(D2.wctx, 11))(D2.wctx);
            snprintf(v, vn, "wctx:s=%08lX:g=%08lX:%ld:cl=%08lX:d=%08lX",
                     H(hr_s), H(hr_g), (out.vt == VT_I4) ? (long)out.lVal : -1L, H(hr_cl), H(hr_d));
            var_clear(&out);
        }
        break;
    }
    case 1: { /* IWbemPath full stateful parsing & query round-trip */
        if (!D2.wpath) { snprintf(v, vn, "wpath_none"); break; }
        {
            static const WCHAR *const paths[3] = {
                L"\\\\.\\root\\cimv2:Win32_Process.Handle=\"0\"",
                L"root\\default:StdRegProv",
                L"Win32_OperatingSystem=@"
            };
            WCHAR cls[64], txt[128], ns0[64];
            ULONG csz = 64, tsz = 128, nsz = 64, nsc = 0;
            void *kl = NULL;
            HRESULT hr_st = ((PFN_WPathSetText)VSLOT(D2.wpath, 3))(D2.wpath, 2 /* WBEMPATH_CREATE_ACCEPT_ALL */, paths[a % 3]);
            HRESULT hr_nc = ((PFN_WPathGetCnt)VSLOT(D2.wpath, 8))(D2.wpath, &nsc);
            HRESULT hr_cn = ((PFN_WPathGetStr)VSLOT(D2.wpath, 21))(D2.wpath, &csz, cls);
            HRESULT hr_ns = ((PFN_WPathGetNsAt)VSLOT(D2.wpath, 10))(D2.wpath, 0, &nsz, ns0);
            HRESULT hr_kl = ((PFN_WPathGetKL)VSLOT(D2.wpath, 22))(D2.wpath, &kl);
            HRESULT hr_gt = ((PFN_WPathGetText)VSLOT(D2.wpath, 4))(D2.wpath, 0, &tsz, txt);
            HRESULT hr_sm = ((PFN_WPathSameCls)VSLOT(D2.wpath, 28))(D2.wpath, L"Win32_Process");
            com_release(kl);
            snprintf(v, vn, "wpath:%u:st=%08lX:nc=%08lX:%lu:cn=%08lX:%d:ns=%08lX:kl=%08lX:gt=%08lX:sm=%d",
                     a % 3, H(hr_st), H(hr_nc), (unsigned long)nsc, H(hr_cn), (SUCCEEDED(hr_cn) && csz > 1),
                     H(hr_ns), H(hr_kl), H(hr_gt), (hr_sm == S_OK) ? 1 : 0);
        }
        break;
    }
    case 2: { /* IWbemServices::GetObject (valid class + invalid class) + Clone + QualifierSet */
        if (!D2.wsvc) { snprintf(v, vn, "wsvc_none"); break; }
        {
            static const WCHAR *const names[3] = { L"Win32_OperatingSystem", L"Win32_ComputerSystem", L"NoSuchClass_W21" };
            BSTR bn = bstr_new(names[a % 3]);
            void *obj = NULL, *qs = NULL, *cl = NULL;
            BSTR mof = NULL;
            HRESULT hr = ((PFN_WbemGetObj)VSLOT(D2.wsvc, 6))(D2.wsvc, bn, 0, NULL, &obj, NULL);
            HRESULT hr_qs = E_FAIL, hr_cl = E_FAIL, hr_tx = E_FAIL;
            if (SUCCEEDED(hr) && obj) {
                static const GUID *const oqi[] = { &IID_IWbemClassObject, &G_IUnknown };
                (void)com_qi_mask(obj, oqi, 2);
                hr_qs = ((PFN_WbemObjGetQS)VSLOT(obj, 3))(obj, &qs);
                hr_cl = ((PFN_WbemObjClone)VSLOT(obj, 12))(obj, &cl);
                hr_tx = ((PFN_WbemObjText)VSLOT(obj, 13))(obj, 0, &mof);
                com_release(cl); com_release(qs); com_release(obj);
            }
            snprintf(v, vn, "wmi_get:%u:hr=%08lX:qs=%08lX:cl=%08lX:tx=%08lX:%u",
                     a % 3, H(hr), H(hr_qs), H(hr_cl), H(hr_tx), bstr_len(mof) > 10 ? 1u : 0u);
            bstr_free(mof);
            bstr_free(bn);
        }
        break;
    }
    case 3: { /* IWbemServices::ExecQuery (WQL read-only + invalid WQL error path) */
        if (!D2.wsvc) { snprintf(v, vn, "wql_none"); break; }
        {
            BSTR lang = bstr_new(L"WQL");
            BSTR q = bstr_new((a & 1) ? L"SELECT Caption FROM Win32_OperatingSystem" : L"SELECT * FROM NoSuchTable_W21");
            void *en = NULL;
            HRESULT hr = ((PFN_WbemExecQuery)VSLOT(D2.wsvc, 20))(D2.wsvc, lang, q, 0x30 /* FORWARD_ONLY|RETURN_IMMEDIATELY */, NULL, &en);
            HRESULT hr_n = E_FAIL, hr_p = E_FAIL;
            ULONG got = 0;
            int has_cap = 0;
            if (SUCCEEDED(hr) && en) {
                void *obj = NULL;
                hr_n = ((PFN_WbemEnumNext)VSLOT(en, 4))(en, 5000, 1, &obj, &got);
                if (SUCCEEDED(hr_n) && got == 1 && obj) {
                    VARIANT val;
                    memset(&val, 0, sizeof(val));
                    hr_p = ((PFN_WbemObjGet)VSLOT(obj, 4))(obj, L"Caption", 0, &val, NULL, NULL);
                    if (SUCCEEDED(hr_p) && val.vt == VT_BSTR && bstr_len(val.bstrVal) > 0) has_cap = 1;
                    var_clear(&val);
                    com_release(obj);
                }
                com_release(en);
            }
            snprintf(v, vn, "wmi_wql:%u:hr=%08lX:n=%08lX:%lu:p=%08lX:%d",
                     a & 1, H(hr), H(hr_n), (unsigned long)got, H(hr_p), has_cap);
            bstr_free(q); bstr_free(lang);
        }
        break;
    }
    case 4: { /* IWbemLocator invalid namespace error path + WbemStatusCodeText */
        if (a & 1) {
            HRESULT hr = E_FAIL;
            if (D2.wloc) {
                BSTR bad = bstr_new(L"ROOT\\NoSuchNamespace_W21");
                void *s = NULL;
                hr = ((PFN_WbemConnect)VSLOT(D2.wloc, 3))(D2.wloc, bad, NULL, NULL, NULL, 0, NULL, NULL, &s);
                com_release(s);
                bstr_free(bad);
            }
            snprintf(v, vn, "wmi_badns:hr=%08lX", H(hr));
        } else {
            IUnknown *st = NULL;
            HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_WbemStatusTxt, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemStatusTxt, (void **)&st) : E_FAIL;
            BSTR txt = NULL;
            HRESULT hr_t = E_FAIL;
            if (SUCCEEDED(hr) && st) {
                typedef HRESULT (STDMETHODCALLTYPE *PFN_GetErrText)(void *, HRESULT, LCID, LONG, BSTR *);
                hr_t = ((PFN_GetErrText)VSLOT(st, 3))(st, (HRESULT)0x80041002, 0, 0, &txt);
                com_release(st);
            }
            snprintf(v, vn, "wmi_stxt:hr=%08lX:t=%08lX:%u", H(hr), H(hr_t), bstr_len(txt) > 0 ? 1u : 0u);
            bstr_free(txt);
        }
        break;
    }
    case 5: { /* wbemdisp.dll: SWbemLocator, SWbemNamedValueSet, SWbemObjectPath */
        if ((a % 3) == 0) {
            IUnknown *u = NULL;
            HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_SWbemLocator, NULL, CLSCTX_INPROC_SERVER, &G_IUnknown, (void **)&u) : E_FAIL;
            static const GUID *const qis[] = { &IID_ISWbemLocator, &G_IDispatch, &G_IObjSafe, &G_BOGUS };
            unsigned mask = com_qi_mask(u, qis, 4);
            com_release(u);
            snprintf(v, vn, "swbem_loc:hr=%08lX:m=%02X", H(hr), mask);
        } else if ((a % 3) == 1) {
            IDispatch *nvs = NULL;
            HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_SWbemNVS, NULL, CLSCTX_INPROC_SERVER, &G_IDispatch, (void **)&nvs) : E_FAIL;
            HRESULT hr_c = E_FAIL;
            LONG cnt = -1;
            unsigned nm = 0;
            if (SUCCEEDED(hr) && nvs) {
                static const GUID *const nqi[] = { &IID_ISWbemNVS, &G_IDispatch };
                VARIANT res;
                memset(&res, 0, sizeof(res));
                nm = com_qi_mask(nvs, nqi, 2);
                hr_c = disp_invoke_name(nvs, L"Count", DISPATCH_PROPERTYGET, NULL, 0, &res);
                if (SUCCEEDED(hr_c) && res.vt == VT_I4) cnt = res.lVal;
                var_clear(&res);
                IDispatch_Release(nvs);
            }
            snprintf(v, vn, "swbem_nvs:hr=%08lX:m=%X:c=%08lX:%ld", H(hr), nm, H(hr_c), (long)cnt);
        } else {
            IUnknown *op = NULL;
            HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_SWbemObjPath, NULL, CLSCTX_INPROC_SERVER, &G_IUnknown, (void **)&op) : E_FAIL;
            static const GUID *const qis[] = { &G_IDispatch, &G_BOGUS };
            unsigned mask = com_qi_mask(op, qis, 2);
            com_release(op);
            snprintf(v, vn, "swbem_path:hr=%08lX:m=%02X", H(hr), mask);
        }
        break;
    }
    case 6: { /* taskschd.dll: ITaskService read-only status + GetFolder(\) */
        if (!D2.ts) { snprintf(v, vn, "ts_none"); break; }
        {
            VARIANT_BOOL conn = 0;
            DWORD ver = 0;
            HRESULT hr_c = ((PFN_TS_GetConn)VSLOT(D2.ts, 11))(D2.ts, &conn);
            HRESULT hr_v = ((PFN_TS_GetVer)VSLOT(D2.ts, 15))(D2.ts, &ver);
            BSTR root = bstr_new((a & 1) ? L"\\" : L"\\NoSuchFolder_W21");
            void *fld = NULL;
            HRESULT hr_f = ((PFN_TS_GetFolder)VSLOT(D2.ts, 7))(D2.ts, root, &fld);
            int got_f = (fld != NULL);
            com_release(fld);
            bstr_free(root);
            snprintf(v, vn, "ts_svc:%u:ic=%08lX:c=%08lX:%d:v=%08lX:%d:f=%08lX:%d",
                     a & 1, H(D2.hr_ts_conn), H(hr_c), conn ? 1 : 0, H(hr_v), ver > 0 ? 1 : 0, H(hr_f), got_f);
        }
        break;
    }
    case 7: { /* taskschd.dll: ITaskDefinition in-memory ONLY (NEVER registered!) */
        if (!D2.ts) { snprintf(v, vn, "td_none"); break; }
        {
            void *td = NULL;
            HRESULT hr = ((PFN_TS_NewTask)VSLOT(D2.ts, 9))(D2.ts, 0, &td);
            HRESULT hr_ri = E_FAIL, hr_tr = E_FAIL, hr_ac = E_FAIL, hr_se = E_FAIL, hr_pr = E_FAIL, hr_pd = E_FAIL, hr_gd = E_FAIL, hr_xml = E_FAIL;
            int data_ok = 0, xml_ok = 0;
            if (SUCCEEDED(hr) && td) {
                static const GUID *const tqi[] = { &IID_ITaskDefinition, &G_IDispatch };
                void *ri = NULL, *tr = NULL, *ac = NULL, *se = NULL, *pr = NULL;
                BSTR dset = bstr_new(L"w21_probe_data"), dget = NULL, xml = NULL;
                (void)com_qi_mask(td, tqi, 2);
                hr_ri = ((PFN_TD_GetObj)VSLOT(td, 7))(td, &ri);
                hr_tr = ((PFN_TD_GetObj)VSLOT(td, 9))(td, &tr);
                hr_se = ((PFN_TD_GetObj)VSLOT(td, 11))(td, &se);
                hr_pr = ((PFN_TD_GetObj)VSLOT(td, 15))(td, &pr);
                hr_ac = ((PFN_TD_GetObj)VSLOT(td, 17))(td, &ac);
                hr_pd = ((PFN_TD_PutBstr)VSLOT(td, 14))(td, dset);
                hr_gd = ((PFN_TD_GetBstr)VSLOT(td, 13))(td, &dget);
                if (SUCCEEDED(hr_gd) && dget && wcscmp(dget, L"w21_probe_data") == 0) data_ok = 1;
                hr_xml = ((PFN_TD_GetBstr)VSLOT(td, 19))(td, &xml);
                if (SUCCEEDED(hr_xml) && bstr_len(xml) > 20) xml_ok = 1;
                bstr_free(xml); bstr_free(dget); bstr_free(dset);
                com_release(ac); com_release(pr); com_release(se); com_release(tr); com_release(ri);
                com_release(td);
            }
            snprintf(v, vn, "ts_def:hr=%08lX:sub=%d%d%d%d%d:d=%08lX/%08lX:%d:x=%08lX:%d",
                     H(hr), SUCCEEDED(hr_ri), SUCCEEDED(hr_tr), SUCCEEDED(hr_se), SUCCEEDED(hr_pr), SUCCEEDED(hr_ac),
                     H(hr_pd), H(hr_gd), data_ok, H(hr_xml), xml_ok);
        }
        break;
    }
    case 8: { /* mstask.dll: legacy ITaskScheduler read-only QI + Enum (ZERO mutations) */
        IUnknown *ms = NULL;
        HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_CTaskSched, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskSched1, (void **)&ms) : E_FAIL;
        HRESULT hr_tc = E_FAIL, hr_en = E_FAIL;
        int tc_ok = 0, en_ok = 0;
        if (SUCCEEDED(hr) && ms) {
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetTC)(void *, LPWSTR *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Enum)(void *, void **);
            LPWSTR tc = NULL;
            void *en = NULL;
            hr_tc = ((PFN_GetTC)VSLOT(ms, 4))(ms, &tc);
            if (SUCCEEDED(hr_tc) && tc) { tc_ok = (tc[0] != 0); if (p_CoTaskMemFree) p_CoTaskMemFree(tc); }
            hr_en = ((PFN_Enum)VSLOT(ms, 5))(ms, &en);
            if (SUCCEEDED(hr_en) && en) { en_ok = 1; com_release(en); }
            com_release(ms);
        }
        snprintf(v, vn, "mstask:hr=%08lX:tc=%08lX:%d:en=%08lX:%d", H(hr), H(hr_tc), tc_ok, H(hr_en), en_ok);
        break;
    }
    default: { /* Direct DllGetClassObject + DllCanUnloadNow across all 7 Domain 2 DLLs */
        HMODULE mods[7] = { D2.m_wprox, D2.m_wdisp, D2.m_wsvc, D2.m_fprox, D2.m_wutil, D2.m_tschd, D2.m_mstask };
        static const GUID *const cls[7] = {
            &CLSID_WbemLocator, &CLSID_SWbemLocator, &CLSID_WbemAdminLoc, &CLSID_WbemContext,
            &CLSID_WbemDefPath, &CLSID_TaskScheduler, &CLSID_CTaskSched
        };
        uint32_t idx = a % 7;
        void *cf = NULL;
        HRESULT hr_g = dll_gco(mods[idx], cls[idx], &G_IClassFac, &cf);
        com_release(cf);
        {
            HRESULT hr_u = dll_can_unload(mods[idx]);
            snprintf(v, vn, "d2_dll:%u:m=%d:g=%08lX:u=%d",
                     idx, mods[idx] != NULL, H(hr_g), (hr_u == S_OK || hr_u == S_FALSE) ? 1 : (int)H(hr_u));
        }
        break;
    }
    }
}

static void fuzz_s101_wmi_wbem_task(void)
{
    int ok = 0;
    GUARD_TRY
    memset(&D2, 0, sizeof(D2));
    D2.m_wprox  = LoadLibraryA("wbemprox.dll");
    D2.m_wdisp  = LoadLibraryA("wbemdisp.dll");
    D2.m_wsvc   = LoadLibraryA("wbemsvc.dll");
    D2.m_fprox  = LoadLibraryA("fastprox.dll");
    D2.m_wutil  = LoadLibraryA("wmiutils.dll");
    D2.m_tschd  = LoadLibraryA("taskschd.dll");
    D2.m_mstask = LoadLibraryA("mstask.dll");
    D2.hr_ts_conn = E_FAIL;
    if (p_CoCreateInstance) {
        if (SUCCEEDED(p_CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&D2.wloc)) && D2.wloc) {
            BSTR ns = bstr_new(L"ROOT\\CIMV2");
            if (SUCCEEDED(((PFN_WbemConnect)VSLOT(D2.wloc, 3))(D2.wloc, ns, NULL, NULL, NULL, 0, NULL, NULL, (void **)&D2.wsvc)) && D2.wsvc) {
                void *svc_q = NULL;
                if (SUCCEEDED(com_qi(D2.wsvc, &IID_IWbemServices, &svc_q))) com_release(svc_q);
                if (p_CoSetProxyBlanket)
                    p_CoSetProxyBlanket(D2.wsvc, 10 /* RPC_C_AUTHN_WINNT */, 0, NULL, 3 /* CALL */, 3 /* IMPERSONATE */, NULL, 0);
            }
            bstr_free(ns);
        }
        p_CoCreateInstance(&CLSID_WbemContext, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemContext, (void **)&D2.wctx);
        p_CoCreateInstance(&CLSID_WbemDefPath, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemPath, (void **)&D2.wpath);
        if (SUCCEEDED(p_CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&D2.ts)) && D2.ts) {
            VARIANT empty;
            memset(&empty, 0, sizeof(empty));
            D2.hr_ts_conn = ((PFN_TS_Connect)VSLOT(D2.ts, 10))(D2.ts, empty, empty, empty, empty);
        }
    }
    GUARD_END

    ok = (D2.m_wprox || D2.m_wdisp || D2.m_wutil || D2.m_tschd || D2.m_mstask);
    run_domain("s101_wmi_wbem_task", 0x1010202ULL, 10, ok, "nodll", d2_step);

    GUARD_TRY
    com_release(D2.ts);
    com_release(D2.wpath);
    com_release(D2.wctx);
    com_release(D2.wsvc);
    com_release(D2.wloc);
    GUARD_END
}

/* ============================================================================
 * DOMAIN 3: fuzz.s101_media_dshow_com (200 steps)
 * quartz, qcap, qedit, qasf, qdvd, devenum, amstream, mciqtz32, msdmo,
 * l3codeca.acm, msmpeg2vdec, msauddecmft, mfh264enc, mfmediaengine, mfksproxy, mfsensorgroup
 * ============================================================================ */

static const GUID CLSID_FilterGraph     = { 0xE436EBB3, 0x524F, 0x11CE, { 0x9F,0x53,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID CLSID_FilterGraphNT   = { 0xE436EBB8, 0x524F, 0x11CE, { 0x9F,0x53,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID CLSID_SystemClock     = { 0xE436EBB1, 0x524F, 0x11CE, { 0x9F,0x53,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID CLSID_SampleGrabber   = { 0xC1F400A0, 0x3F08, 0x11D3, { 0x9F,0x0B,0x00,0x60,0x08,0x03,0x9E,0x37 } };
static const GUID CLSID_NullRenderer    = { 0xC1F400A4, 0x3F08, 0x11D3, { 0x9F,0x0B,0x00,0x60,0x08,0x03,0x9E,0x37 } };
static const GUID CLSID_CaptureGraph2   = { 0xBF87B6E1, 0x8C27, 0x11D0, { 0xB3,0xF0,0x00,0xAA,0x00,0x37,0x61,0xC5 } };
static const GUID CLSID_AviDest         = { 0xE2510970, 0xF137, 0x11CE, { 0x8B,0x67,0x00,0xAA,0x00,0xA3,0xF1,0xA6 } };
static const GUID CLSID_WMAsfReader     = { 0x187463A0, 0x5BB7, 0x11D3, { 0xAC,0xBE,0x00,0x80,0xC7,0x5E,0x24,0x6E } };
static const GUID CLSID_DMOWrapper      = { 0x94297043, 0xBD82, 0x4DFD, { 0xB0,0xDE,0x81,0x77,0x73,0x9C,0x6D,0x20 } };
static const GUID CLSID_DVDGraph        = { 0xFCC152B7, 0xF372, 0x11D0, { 0x8E,0x00,0x00,0xC0,0x4F,0xD7,0xC0,0x8B } };
static const GUID CLSID_SysDevEnum      = { 0x62BE5D10, 0x60EB, 0x11D0, { 0xBD,0x3B,0x00,0xA0,0xC9,0x11,0xCE,0x86 } };
static const GUID CLSID_AMMultiStream   = { 0x49C47CE5, 0x9BA4, 0x11D0, { 0x82,0x12,0x00,0xC0,0x4F,0xC3,0x2C,0x45 } };
static const GUID CLSID_AMAudioData     = { 0xF2468580, 0xAF8A, 0x11D0, { 0x82,0x12,0x00,0xC0,0x4F,0xC3,0x2C,0x45 } };
static const GUID CLSID_MSH264DecMFT    = { 0x62CE7E72, 0x4C71, 0x4D20, { 0xB1,0x5D,0x45,0x28,0x31,0xA8,0x7D,0x9D } };
static const GUID CLSID_CMSAACDecMFT    = { 0x32D186A7, 0x218F, 0x4C75, { 0x88,0x76,0xDD,0x77,0x27,0x3A,0x89,0x99 } };
static const GUID CLSID_CMSH264EncMFT   = { 0x6CA50344, 0x051A, 0x4DED, { 0x97,0x79,0xA4,0x33,0x05,0x16,0x5E,0x35 } };
static const GUID CLSID_MFMediaEngFac   = { 0xB44392DA, 0x499B, 0x446B, { 0xA4,0xCB,0x00,0x5F,0xEA,0xD0,0xE6,0xD5 } };

static const GUID CAT_AudioRender       = { 0xE0F158E1, 0xCB04, 0x11D0, { 0xBD,0x4E,0x00,0xA0,0xC9,0x11,0xCE,0x86 } };
static const GUID CAT_LegacyAmFilter    = { 0x083863F1, 0x70DE, 0x11D0, { 0xBD,0x40,0x00,0xA0,0xC9,0x11,0xCE,0x86 } };
static const GUID CAT_VideoInput        = { 0x860BB310, 0x5D01, 0x11D0, { 0xBD,0x3B,0x00,0xA0,0xC9,0x11,0xCE,0x86 } };
static const GUID DMOCAT_AudioEffect    = { 0xF3602B3F, 0x0592, 0x48DF, { 0xA4,0xCD,0x67,0x47,0x21,0xE7,0xEB,0xEB } };

static const GUID IID_IGraphBuilder     = { 0x56A868A9, 0x0AD4, 0x11CE, { 0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID IID_IMediaControl     = { 0x56A868B1, 0x0AD4, 0x11CE, { 0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID IID_IMediaEvent       = { 0x56A868B6, 0x0AD4, 0x11CE, { 0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID IID_IMediaSeeking     = { 0x36B73880, 0xC2C8, 0x11CF, { 0x8B,0x46,0x00,0x80,0x5F,0x6C,0xEF,0x60 } };
static const GUID IID_IBaseFilter       = { 0x56A86895, 0x0AD4, 0x11CE, { 0xB0,0x3A,0x00,0x20,0xAF,0x0B,0xA7,0x70 } };
static const GUID IID_ICreateDevEnum    = { 0x29840822, 0x5B84, 0x11D0, { 0xBD,0x3B,0x00,0xA0,0xC9,0x11,0xCE,0x86 } };
static const GUID IID_IAMMultiStream    = { 0xBEBE595C, 0x9A6F, 0x11D0, { 0x8F,0xDE,0x00,0xC0,0x4F,0xD9,0x18,0x9D } };
static const GUID IID_IMFTransform      = { 0xBF94C121, 0x5B05, 0x4E6F, { 0x80,0x00,0xBA,0x59,0x89,0x61,0x41,0x4D } };
static const GUID IID_IMFMediaEngFac    = { 0x4D645ACE, 0x26AA, 0x4688, { 0x9B,0xE1,0xDF,0x35,0x16,0x99,0x0B,0x93 } };
static const GUID IID_IMFMediaEngFacEx  = { 0xC56156C6, 0xEA5B, 0x48A5, { 0x9D,0xF8,0xFB,0xE0,0x35,0xD0,0x92,0x9E } };

typedef struct DMO_MT_RAW {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} DMO_MT_RAW;

static HRESULT (WINAPI *p_DMOEnum)(REFGUID, DWORD, DWORD, const void *, DWORD, const void *, void **);
static HRESULT (WINAPI *p_MoInitMediaType)(DMO_MT_RAW *, DWORD);
static HRESULT (WINAPI *p_MoFreeMediaType)(DMO_MT_RAW *);
static HRESULT (WINAPI *p_MoCopyMediaType)(DMO_MT_RAW *, const DMO_MT_RAW *);
static HRESULT (WINAPI *p_MoCreateMediaType)(DMO_MT_RAW **, DWORD);
static HRESULT (WINAPI *p_MoDeleteMediaType)(DMO_MT_RAW *);
static HRESULT (WINAPI *p_MoDuplicateMediaType)(DMO_MT_RAW **, const DMO_MT_RAW *);

static struct {
    HMODULE m_quartz, m_qcap, m_qedit, m_qasf, m_qdvd, m_devenum, m_amstrm;
    HMODULE m_mciqtz, m_msdmo, m_l3, m_mpeg2, m_aac, m_h264e, m_mfeng, m_ksprx, m_sens;
    IUnknown *devenum;
    IUnknown *mfeng_fac;
} D3;

static void d3_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* quartz FilterGraph + qedit NullRenderer/SampleGrabber AddFilter/EnumFilters/RemoveFilter */
        IUnknown *fg = NULL;
        HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance((a & 1) ? &CLSID_FilterGraph : &CLSID_FilterGraphNT,
                                                             NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&fg) : E_FAIL;
        static const GUID *const qis[] = { &IID_IGraphBuilder, &IID_IMediaControl, &IID_IMediaEvent, &IID_IMediaSeeking, &G_BOGUS };
        unsigned mask = com_qi_mask(fg, qis, 5);
        HRESULT hr_add = E_FAIL, hr_find = E_FAIL, hr_rem = E_FAIL;
        if (SUCCEEDED(hr) && fg) {
            void *flt = NULL;
            if (SUCCEEDED(p_CoCreateInstance((b & 1) ? &CLSID_NullRenderer : &CLSID_SampleGrabber,
                                             NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, &flt)) && flt) {
                typedef HRESULT (STDMETHODCALLTYPE *PFN_AddF)(void *, void *, LPCWSTR);
                typedef HRESULT (STDMETHODCALLTYPE *PFN_RemF)(void *, void *);
                typedef HRESULT (STDMETHODCALLTYPE *PFN_FindF)(void *, LPCWSTR, void **);
                void *found = NULL;
                hr_add  = ((PFN_AddF)VSLOT(fg, 3))(fg, flt, L"W21Filter");
                hr_find = ((PFN_FindF)VSLOT(fg, 6))(fg, L"W21Filter", &found);
                com_release(found);
                hr_rem  = ((PFN_RemF)VSLOT(fg, 4))(fg, flt);
                com_release(flt);
            }
            com_release(fg);
        }
        snprintf(v, vn, "dshow_fg:%u:%u:hr=%08lX:m=%02X:a=%08lX:f=%08lX:r=%08lX",
                 a & 1, b & 1, H(hr), mask, H(hr_add), H(hr_find), H(hr_rem));
        break;
    }
    case 1: { /* devenum.dll SystemDeviceEnum across 4 categories */
        if (!D3.devenum) { snprintf(v, vn, "devenum_none"); break; }
        {
            static const GUID *const cats[4] = { &CAT_AudioRender, &CAT_LegacyAmFilter, &CAT_VideoInput, &G_BOGUS };
            typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateCE)(void *, REFCLSID, void **, DWORD);
            void *en = NULL;
            HRESULT hr = ((PFN_CreateCE)VSLOT(D3.devenum, 3))(D3.devenum, cats[a % 4], &en, 0);
            int got = (en != NULL);
            com_release(en);
            snprintf(v, vn, "devenum:%u:hr=%08lX:got=%d", a % 4, H(hr), got);
        }
        break;
    }
    case 2: { /* amstream.dll AMMultiMediaStream + AMAudioData */
        const GUID *cl = (a & 1) ? &CLSID_AMMultiStream : &CLSID_AMAudioData;
        IUnknown *u = NULL;
        HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(cl, NULL, CLSCTX_INPROC_SERVER, &G_IUnknown, (void **)&u) : E_FAIL;
        static const GUID *const qis[] = { &IID_IAMMultiStream, &G_IPersist, &G_BOGUS };
        unsigned mask = com_qi_mask(u, qis, 3);
        com_release(u);
        snprintf(v, vn, "amstream:%u:hr=%08lX:m=%02X", a & 1, H(hr), mask);
        break;
    }
    case 3: { /* qcap, qasf, qdvd, quartz SystemClock CoCreateInstance + QI */
        static const GUID *const cls[6] = {
            &CLSID_CaptureGraph2, &CLSID_AviDest, &CLSID_WMAsfReader,
            &CLSID_DMOWrapper, &CLSID_DVDGraph, &CLSID_SystemClock
        };
        uint32_t idx = a % 6;
        IUnknown *u = NULL;
        HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(cls[idx], NULL, CLSCTX_INPROC_SERVER, &G_IUnknown, (void **)&u) : E_FAIL;
        static const GUID *const qis[] = { &IID_IBaseFilter, &G_IPersist, &G_BOGUS };
        unsigned mask = com_qi_mask(u, qis, 3);
        com_release(u);
        snprintf(v, vn, "dshow_cls:%u:hr=%08lX:m=%02X", idx, H(hr), mask);
        break;
    }
    case 4: { /* msdmo.dll MoInitMediaType/Copy/Create/Duplicate/Free + DMOEnum */
        if (a & 1) {
            DMO_MT_RAW mt1, mt2;
            DMO_MT_RAW *pmt = NULL, *pdup = NULL;
            HRESULT h1 = E_FAIL, h2 = E_FAIL, h3 = E_FAIL, h4 = E_FAIL, h5 = E_FAIL, h6 = E_FAIL;
            memset(&mt1, 0, sizeof(mt1)); memset(&mt2, 0, sizeof(mt2));
            if (p_MoInitMediaType) h1 = p_MoInitMediaType(&mt1, 16 + (b % 32));
            if (SUCCEEDED(h1) && mt1.pbFormat) mt1.pbFormat[0] = (BYTE)(b & 0xFF);
            if (p_MoCopyMediaType) h2 = p_MoCopyMediaType(&mt2, &mt1);
            if (p_MoCreateMediaType) h3 = p_MoCreateMediaType(&pmt, 24);
            if (p_MoDuplicateMediaType && pmt) h4 = p_MoDuplicateMediaType(&pdup, pmt);
            if (p_MoDeleteMediaType && pdup) h5 = p_MoDeleteMediaType(pdup);
            if (p_MoDeleteMediaType && pmt)  p_MoDeleteMediaType(pmt);
            if (p_MoFreeMediaType) { h6 = p_MoFreeMediaType(&mt2); p_MoFreeMediaType(&mt1); }
            snprintf(v, vn, "msdmo_mt:%08lX:%08lX:%08lX:%08lX:%08lX:%08lX", H(h1), H(h2), H(h3), H(h4), H(h5), H(h6));
        } else {
            void *en = NULL;
            HRESULT hr = p_DMOEnum ? p_DMOEnum((b & 1) ? &DMOCAT_AudioEffect : &G_BOGUS, 0, 0, NULL, 0, NULL, &en) : E_FAIL;
            int got = (en != NULL);
            com_release(en);
            snprintf(v, vn, "msdmo_enum:%u:hr=%08lX:got=%d", b & 1, H(hr), got);
        }
        break;
    }
    case 5: { /* MFT activation & IMFTransform stream queries: msmpeg2vdec, msauddecmft, mfh264enc */
        static const GUID *const mfts[3] = { &CLSID_MSH264DecMFT, &CLSID_CMSAACDecMFT, &CLSID_CMSH264EncMFT };
        uint32_t idx = a % 3;
        IUnknown *u = NULL;
        HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(mfts[idx], NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&u) : E_FAIL;
        DWORD in_min = 0, in_max = 0, out_min = 0, out_max = 0, in_cnt = 0, out_cnt = 0;
        HRESULT hr_l = E_FAIL, hr_c = E_FAIL;
        if (SUCCEEDED(hr) && u) {
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetLim)(void *, DWORD *, DWORD *, DWORD *, DWORD *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetCnt)(void *, DWORD *, DWORD *);
            hr_l = ((PFN_GetLim)VSLOT(u, 3))(u, &in_min, &in_max, &out_min, &out_max);
            hr_c = ((PFN_GetCnt)VSLOT(u, 4))(u, &in_cnt, &out_cnt);
            com_release(u);
        }
        snprintf(v, vn, "mft:%u:hr=%08lX:l=%08lX:%lu/%lu:c=%08lX:%lu/%lu",
                 idx, H(hr), H(hr_l), (unsigned long)in_min, (unsigned long)out_min,
                 H(hr_c), (unsigned long)in_cnt, (unsigned long)out_cnt);
        break;
    }
    case 6: { /* mfmediaengine.dll: IMFMediaEngineClassFactory CreateTimeRange + CreateError */
        if (!D3.mfeng_fac) { snprintf(v, vn, "mfeng_none"); break; }
        {
            static const GUID *const qis[] = { &IID_IMFMediaEngFac, &IID_IMFMediaEngFacEx, &G_BOGUS };
            unsigned mask = com_qi_mask(D3.mfeng_fac, qis, 3);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateTR)(void *, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateErr)(void *, void **);
            void *tr = NULL, *me = NULL;
            HRESULT hr_tr = ((PFN_CreateTR)VSLOT(D3.mfeng_fac, 4))(D3.mfeng_fac, &tr);
            HRESULT hr_er = ((PFN_CreateErr)VSLOT(D3.mfeng_fac, 5))(D3.mfeng_fac, &me);
            com_release(tr); com_release(me);
            snprintf(v, vn, "mfeng:m=%02X:tr=%08lX:er=%08lX", mask, H(hr_tr), H(hr_er));
        }
        break;
    }
    case 7: { /* mciqtz32.dll + l3codeca.acm safe module/export probes */
        HMODULE m = (a & 1) ? D3.m_mciqtz : D3.m_l3;
        int has_dp = (m && GetProcAddress(m, "DriverProc") != NULL);
        snprintf(v, vn, "drv_media:%u:m=%d:dp=%d", a & 1, m != NULL, has_dp);
        break;
    }
    case 8: { /* mfksproxy.dll + mfsensorgroup.dll safe LoadLibrary/DllCanUnloadNow */
        HMODULE m = (a & 1) ? D3.m_ksprx : D3.m_sens;
        void *cf = NULL;
        HRESULT hr_b = dll_gco(m, &G_BOGUS, &G_IClassFac, &cf);
        HRESULT hr_u = dll_can_unload(m);
        com_release(cf);
        snprintf(v, vn, "mf_aux:%u:m=%d:b=%08lX:u=%d", a & 1, m != NULL, H(hr_b),
                 (hr_u == S_OK || hr_u == S_FALSE) ? 1 : (int)H(hr_u));
        break;
    }
    default: { /* DllGetClassObject + DllCanUnloadNow sweep across Media/DShow DLLs */
        HMODULE mods[10] = { D3.m_quartz, D3.m_qcap, D3.m_qedit, D3.m_qasf, D3.m_qdvd,
                             D3.m_devenum, D3.m_amstrm, D3.m_mpeg2, D3.m_aac, D3.m_h264e };
        static const GUID *const cls[10] = {
            &CLSID_FilterGraph, &CLSID_CaptureGraph2, &CLSID_SampleGrabber, &CLSID_WMAsfReader, &CLSID_DVDGraph,
            &CLSID_SysDevEnum, &CLSID_AMMultiStream, &CLSID_MSH264DecMFT, &CLSID_CMSAACDecMFT, &CLSID_CMSH264EncMFT
        };
        uint32_t idx = a % 10;
        void *cf = NULL;
        HRESULT hr_g = dll_gco(mods[idx], cls[idx], &G_IClassFac, &cf);
        com_release(cf);
        {
            HRESULT hr_u = dll_can_unload(mods[idx]);
            snprintf(v, vn, "d3_dll:%u:m=%d:g=%08lX:u=%d",
                     idx, mods[idx] != NULL, H(hr_g), (hr_u == S_OK || hr_u == S_FALSE) ? 1 : (int)H(hr_u));
        }
        break;
    }
    }
}

static void fuzz_s101_media_dshow_com(void)
{
    int ok = 0;
    GUARD_TRY
    memset(&D3, 0, sizeof(D3));
    D3.m_quartz  = LoadLibraryA("quartz.dll");
    D3.m_qcap    = LoadLibraryA("qcap.dll");
    D3.m_qedit   = LoadLibraryA("qedit.dll");
    D3.m_qasf    = LoadLibraryA("qasf.dll");
    D3.m_qdvd    = LoadLibraryA("qdvd.dll");
    D3.m_devenum = LoadLibraryA("devenum.dll");
    D3.m_amstrm  = LoadLibraryA("amstream.dll");
    D3.m_mciqtz  = LoadLibraryA("mciqtz32.dll");
    D3.m_msdmo   = LoadLibraryA("msdmo.dll");
    D3.m_l3      = LoadLibraryA("l3codeca.acm");
    D3.m_mpeg2   = LoadLibraryA("msmpeg2vdec.dll");
    D3.m_aac     = LoadLibraryA("msauddecmft.dll");
    D3.m_h264e   = LoadLibraryA("mfh264enc.dll");
    D3.m_mfeng   = LoadLibraryA("mfmediaengine.dll");
    D3.m_ksprx   = LoadLibraryA("mfksproxy.dll");
    D3.m_sens    = LoadLibraryA("mfsensorgroup.dll");

    LOAD(D3.m_msdmo, DMOEnum);
    LOAD(D3.m_msdmo, MoInitMediaType);
    LOAD(D3.m_msdmo, MoFreeMediaType);
    LOAD(D3.m_msdmo, MoCopyMediaType);
    LOAD(D3.m_msdmo, MoCreateMediaType);
    LOAD(D3.m_msdmo, MoDeleteMediaType);
    LOAD(D3.m_msdmo, MoDuplicateMediaType);

    if (p_CoCreateInstance) {
        p_CoCreateInstance(&CLSID_SysDevEnum, NULL, CLSCTX_INPROC_SERVER, &IID_ICreateDevEnum, (void **)&D3.devenum);
        p_CoCreateInstance(&CLSID_MFMediaEngFac, NULL, CLSCTX_INPROC_SERVER, &IID_IMFMediaEngFac, (void **)&D3.mfeng_fac);
    }
    GUARD_END

    ok = (D3.m_quartz || D3.m_devenum || D3.m_msdmo || D3.m_mfeng || D3.m_amstrm);
    run_domain("s101_media_dshow_com", 0x1010303ULL, 10, ok, "nodll", d3_step);

    GUARD_TRY
    com_release(D3.mfeng_fac);
    com_release(D3.devenum);
    GUARD_END
}

/* ============================================================================
 * DOMAIN 4: fuzz.s101_audio_dmusic_com (200 steps)
 * dmusic, dmband, dmcompos, dmime, dmloader, dmscript, dmstyle, dmsynth,
 * dswave, dsdmo, midimap, msacm32, wdmaud.drv
 * ============================================================================ */

static const GUID CLSID_DM_Main     = { 0x636B9F10, 0x0C7D, 0x11D1, { 0x95,0xB2,0x00,0x20,0xAF,0xDC,0x74,0x21 } };
static const GUID CLSID_DM_Coll     = { 0x480FF4B0, 0x28B2, 0x11D1, { 0xBE,0xF7,0x00,0xC0,0x4F,0xBF,0x8F,0xEF } };
static const GUID CLSID_DM_Band     = { 0x79BA9E00, 0xB6EE, 0x11D1, { 0x86,0xBE,0x00,0xC0,0x4F,0xBF,0x8F,0xEF } };
static const GUID CLSID_DM_Compos   = { 0xD2AC2890, 0xB39B, 0x11D1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xB1,0xBD } };
static const GUID CLSID_DM_Perf     = { 0xD2AC2881, 0xB39B, 0x11D1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xB1,0xBD } };
static const GUID CLSID_DM_Seg      = { 0xD2AC2882, 0xB39B, 0x11D1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xB1,0xBD } };
static const GUID CLSID_DM_Loader   = { 0xD2AC2892, 0xB39B, 0x11D1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xB1,0xBD } };
static const GUID CLSID_DM_Script   = { 0x810B5013, 0xE88D, 0x11D2, { 0x8B,0xC1,0x00,0x60,0x08,0x93,0xB1,0xB6 } };
static const GUID CLSID_DM_Style    = { 0xD2AC288A, 0xB39B, 0x11D1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xB1,0xBD } };
static const GUID CLSID_DM_Synth    = { 0x58C2B4D0, 0x46E7, 0x11D1, { 0x89,0xAC,0x00,0xA0,0xC9,0x05,0x41,0x29 } };
static const GUID CLSID_DM_Wave     = { 0x8A667154, 0xF9CB, 0x11D2, { 0xAD,0x8A,0x00,0x60,0xB0,0x57,0x5A,0xBC } };

static const GUID IID_IDM_Object    = { 0xD2AC28B5, 0xB39B, 0x11D1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xB1,0xBD } };
static const GUID IID_IDM_Seg       = { 0xF96029A2, 0x4282, 0x11D2, { 0x87,0x17,0x00,0x60,0x08,0x93,0xB1,0xBD } };
static const GUID IID_IDM_Seg8      = { 0xC6784488, 0x41A3, 0x418F, { 0xAA,0x15,0xB3,0x50,0x93,0xBA,0x42,0xD4 } };
static const GUID IID_IDM_Loader    = { 0x2FFAACA2, 0x5DCA, 0x11D2, { 0xAF,0xA6,0x00,0xAA,0x00,0x24,0xD8,0xB6 } };
static const GUID IID_IDM_Loader8   = { 0x19E7C08C, 0x0A44, 0x4E6A, { 0xA1,0x16,0x59,0x5A,0x7C,0xD5,0xDE,0x8C } };

static const GUID CLSID_FX_Gargle   = { 0xDAFD8210, 0x5711, 0x4B91, { 0x9F,0xE3,0xF7,0x5B,0x7A,0xE2,0x79,0xBF } };
static const GUID CLSID_FX_Chorus   = { 0xEFE6629C, 0x81F7, 0x4281, { 0xBD,0x91,0xC9,0xD6,0x04,0xA9,0x5A,0xF6 } };
static const GUID CLSID_FX_Flanger  = { 0xEFCA3D92, 0xDFD8, 0x4672, { 0xA6,0x03,0x74,0x20,0x89,0x4B,0xAD,0x98 } };
static const GUID CLSID_FX_Echo     = { 0xEF3E932C, 0xD40B, 0x4F51, { 0x8C,0xCF,0x3F,0x98,0xF1,0xB2,0x9D,0x5D } };
static const GUID CLSID_FX_Distort  = { 0xEF114C90, 0xCD1D, 0x484E, { 0x96,0xE5,0x09,0xCF,0xAF,0x91,0x2A,0x21 } };
static const GUID CLSID_FX_Compress = { 0xEF011F79, 0x4000, 0x406D, { 0x87,0xAF,0xBF,0xFB,0x3F,0xC3,0x9D,0x57 } };
static const GUID CLSID_FX_ParamEq  = { 0x120CED89, 0x3BF4, 0x4173, { 0xA1,0x32,0x3C,0xB4,0x06,0xCF,0x32,0x31 } };
static const GUID CLSID_FX_WavesRev = { 0x87FC0268, 0x9A55, 0x4360, { 0x95,0xAA,0x00,0x4A,0x1D,0x9D,0xE2,0x6C } };
static const GUID IID_IMediaObject  = { 0xD8AD0F58, 0x5494, 0x4102, { 0x97,0xC5,0xEC,0x79,0x8E,0x59,0xBC,0xF4 } };
static const GUID IID_IDSFX_Gargle  = { 0xD616F352, 0xD622, 0x11CE, { 0xAA,0xC5,0x00,0x20,0xAF,0x0B,0x99,0xA3 } };
static const GUID IID_IDSFX_Echo    = { 0x8BD28EDF, 0x50DB, 0x4E92, { 0xA2,0xBD,0x44,0x54,0x88,0xD1,0xED,0x42 } };

static DWORD (WINAPI *p_acmGetVersion)(void);
static DWORD (WINAPI *p_acmMetrics)(void *, UINT, LPVOID);
static DWORD (WINAPI *p_acmStreamSize)(void *, DWORD, LPDWORD, DWORD);
static DWORD (WINAPI *p_acmStreamOpen)(void **, void *, void *, void *, void *, DWORD_PTR, DWORD_PTR, DWORD);
static DWORD (WINAPI *p_acmStreamClose)(void *, DWORD);
static DWORD (WINAPI *p_midimap_mod)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);
static DWORD (WINAPI *p_wdmaud_wod)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);

static struct {
    HMODULE m_dm[10]; /* dmusic, dmband, dmcompos, dmime, dmloader, dmscript, dmstyle, dmsynth, dswave, dsdmo */
    HMODULE m_midimap, m_msacm, m_wdmaud;
} D4;

static void d4_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    (void)c; (void)d;
    switch (op) {
    case 0: case 1: { /* DirectMusic COM activation & QI matrix across all 11 DM classes */
        static const GUID *const cls[11] = {
            &CLSID_DM_Main, &CLSID_DM_Coll, &CLSID_DM_Band, &CLSID_DM_Compos,
            &CLSID_DM_Perf, &CLSID_DM_Seg, &CLSID_DM_Loader, &CLSID_DM_Script,
            &CLSID_DM_Style, &CLSID_DM_Synth, &CLSID_DM_Wave
        };
        uint32_t idx = (op * 6 + a) % 11;
        IUnknown *u = NULL;
        HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(cls[idx], NULL, CLSCTX_INPROC_SERVER, &G_IUnknown, (void **)&u) : E_FAIL;
        static const GUID *const qis[] = { &IID_IDM_Object, &G_IPersStrm, &IID_IDM_Seg, &IID_IDM_Seg8, &IID_IDM_Loader, &IID_IDM_Loader8 };
        unsigned mask = com_qi_mask(u, qis, 6);
        com_release(u);
        snprintf(v, vn, "dmusic:%u:hr=%08lX:m=%02X", idx, H(hr), mask);
        break;
    }
    case 2: { /* DirectMusicSegment stateful GetLength/SetLength/GetRepeats/SetRepeats */
        IUnknown *seg = NULL;
        HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_DM_Seg, NULL, CLSCTX_INPROC_SERVER, &IID_IDM_Seg, (void **)&seg) : E_FAIL;
        HRESULT h1 = E_FAIL, h2 = E_FAIL, h3 = E_FAIL, h4 = E_FAIL;
        LONG len = 0;
        DWORD rep = 0;
        if (SUCCEEDED(hr) && seg) {
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetL)(void *, LONG *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_SetL)(void *, LONG);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetR)(void *, DWORD *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_SetR)(void *, DWORD);
            h1 = ((PFN_SetL)VSLOT(seg, 4))(seg, (LONG)(768 + (b % 512)));
            h2 = ((PFN_GetL)VSLOT(seg, 3))(seg, &len);
            h3 = ((PFN_SetR)VSLOT(seg, 6))(seg, b % 5);
            h4 = ((PFN_GetR)VSLOT(seg, 5))(seg, &rep);
            com_release(seg);
        }
        snprintf(v, vn, "dm_seg:hr=%08lX:sl=%08lX:gl=%08lX:%ld:sr=%08lX:gr=%08lX:%lu",
                 H(hr), H(h1), H(h2), (long)len, H(h3), H(h4), (unsigned long)rep);
        break;
    }
    case 3: { /* DirectMusicLoader EnableCache / ClearCache */
        IUnknown *ld = NULL;
        HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_DM_Loader, NULL, CLSCTX_INPROC_SERVER, &IID_IDM_Loader, (void **)&ld) : E_FAIL;
        HRESULT h1 = E_FAIL, h2 = E_FAIL;
        if (SUCCEEDED(hr) && ld) {
            typedef HRESULT (STDMETHODCALLTYPE *PFN_EnCache)(void *, REFGUID, BOOL);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_ClrCache)(void *, REFGUID);
            /* IDirectMusicLoader: slot 9 = ClearCache(REFGUID), slot 10 = EnableCache(REFGUID, BOOL) */
            h1 = ((PFN_EnCache)VSLOT(ld, 10))(ld, &CLSID_DM_Seg, (a & 1) ? TRUE : FALSE);
            h2 = ((PFN_ClrCache)VSLOT(ld, 9))(ld, &CLSID_DM_Seg);
            com_release(ld);
        }
        snprintf(v, vn, "dm_ldr:hr=%08lX:en=%08lX:clr=%08lX", H(hr), H(h1), H(h2));
        break;
    }
    case 4: case 5: { /* dsdmo.dll DirectSound FX DMOs: IMediaObject GetStreamCount/Flush/Lock + FX params */
        static const GUID *const fx[8] = {
            &CLSID_FX_Gargle, &CLSID_FX_Chorus, &CLSID_FX_Flanger, &CLSID_FX_Echo,
            &CLSID_FX_Distort, &CLSID_FX_Compress, &CLSID_FX_ParamEq, &CLSID_FX_WavesRev
        };
        uint32_t idx = (op * 4 + a) % 8;
        IUnknown *dmo = NULL;
        HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(fx[idx], NULL, CLSCTX_INPROC_SERVER, &IID_IMediaObject, (void **)&dmo) : E_FAIL;
        DWORD nin = 0, nout = 0;
        HRESULT hc = E_FAIL, hf = E_FAIL, hl1 = E_FAIL, hl0 = E_FAIL, hp = S_OK;
        if (SUCCEEDED(hr) && dmo) {
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetSC)(void *, DWORD *, DWORD *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Flush)(void *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Lock)(void *, LONG);
            hc  = ((PFN_GetSC)VSLOT(dmo, 3))(dmo, &nin, &nout);
            hf  = ((PFN_Flush)VSLOT(dmo, 16))(dmo);
            hl1 = ((PFN_Lock)VSLOT(dmo, 23))(dmo, 1);
            hl0 = ((PFN_Lock)VSLOT(dmo, 23))(dmo, 0);
            if (idx == 0) {
                void *garg = NULL;
                if (SUCCEEDED(com_qi(dmo, &IID_IDSFX_Gargle, &garg)) && garg) {
                    struct { DWORD rate; DWORD shape; } gp = { 20, 0 }, gp2 = { 0, 0 };
                    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetG)(void *, const void *);
                    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetG)(void *, void *);
                    hp = ((PFN_SetG)VSLOT(garg, 3))(garg, &gp);
                    if (SUCCEEDED(hp)) hp = ((PFN_GetG)VSLOT(garg, 4))(garg, &gp2);
                    com_release(garg);
                }
            } else if (idx == 3) {
                void *echo = NULL;
                if (SUCCEEDED(com_qi(dmo, &IID_IDSFX_Echo, &echo)) && echo) {
                    struct { float wet, fb, ld, rd; LONG pan; } ep = { 50.0f, 50.0f, 500.0f, 500.0f, 0 }, ep2;
                    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetE)(void *, const void *);
                    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetE)(void *, void *);
                    hp = ((PFN_SetE)VSLOT(echo, 3))(echo, &ep);
                    if (SUCCEEDED(hp)) hp = ((PFN_GetE)VSLOT(echo, 4))(echo, &ep2);
                    com_release(echo);
                }
            }
            com_release(dmo);
        }
        snprintf(v, vn, "dsdmo:%u:hr=%08lX:sc=%08lX:%lu/%lu:fl=%08lX:lk=%08lX/%08lX:p=%08lX",
                 idx, H(hr), H(hc), (unsigned long)nin, (unsigned long)nout, H(hf), H(hl1), H(hl0), H(hp));
        break;
    }
    case 6: { /* msacm32.dll acmGetVersion + acmMetrics + PCM->PCM acmStreamOpen/Size/Close */
        if (!D4.m_msacm) { snprintf(v, vn, "msacm_none"); break; }
        {
            DWORD ver = p_acmGetVersion ? p_acmGetVersion() : 0;
            DWORD max_fmt = 0;
            DWORD mm_m = p_acmMetrics ? p_acmMetrics(NULL, 50 /* ACM_METRIC_MAX_SIZE_FORMAT */, &max_fmt) : 1;
            struct { WORD tag, ch; DWORD sps, bps; WORD ba, bits, cb; } src = { 1, 2, 44100, 176400, 4, 16, 0 },
                                                                         dst = { 1, 2, 22050,  88200, 4, 16, 0 };
            void *has = NULL;
            DWORD mm_o = p_acmStreamOpen ? p_acmStreamOpen(&has, NULL, &src, &dst, NULL, 0, 0, 0) : 1;
            DWORD out_sz = 0, mm_s = 1, mm_c = 1;
            if (mm_o == 0 && has) {
                mm_s = p_acmStreamSize ? p_acmStreamSize(has, 4096, &out_sz, 0 /* ACM_STREAMSIZEF_SOURCE */) : 1;
                mm_c = p_acmStreamClose ? p_acmStreamClose(has, 0) : 1;
            }
            snprintf(v, vn, "msacm:v=%d:m=%lu:%d:o=%lu:s=%lu:%d:c=%lu",
                     ver > 0 ? 1 : 0, (unsigned long)mm_m, max_fmt >= 18 ? 1 : 0,
                     (unsigned long)mm_o, (unsigned long)mm_s, out_sz > 0 ? 1 : 0, (unsigned long)mm_c);
        }
        break;
    }
    case 7: { /* midimap.dll + wdmaud.drv GETNUMDEVS queries */
        DWORD r_mid = p_midimap_mod ? p_midimap_mod(0, 1 /* MODM_GETNUMDEVS */, 0, 0, 0) : 0xFFFFFFFFu;
        DWORD r_wod = p_wdmaud_wod  ? p_wdmaud_wod(0, 3 /* WODM_GETNUMDEVS */, 0, 0, 0) : 0xFFFFFFFFu;
        snprintf(v, vn, "aud_drv:mm=%d:%d:wd=%d:%d",
                 D4.m_midimap != NULL, r_mid != 0xFFFFFFFFu,
                 D4.m_wdmaud != NULL,  r_wod != 0xFFFFFFFFu);
        break;
    }
    default: { /* Direct DllGetClassObject + DllCanUnloadNow across all 10 DM/DSDMO DLLs */
        static const GUID *const cls[10] = {
            &CLSID_DM_Main, &CLSID_DM_Band, &CLSID_DM_Compos, &CLSID_DM_Perf, &CLSID_DM_Loader,
            &CLSID_DM_Script, &CLSID_DM_Style, &CLSID_DM_Synth, &CLSID_DM_Wave, &CLSID_FX_Gargle
        };
        uint32_t idx = a % 10;
        void *cf = NULL;
        HRESULT hr_g = dll_gco(D4.m_dm[idx], cls[idx], &G_IClassFac, &cf);
        com_release(cf);
        {
            HRESULT hr_u = dll_can_unload(D4.m_dm[idx]);
            snprintf(v, vn, "d4_dll:%u:m=%d:g=%08lX:u=%d",
                     idx, D4.m_dm[idx] != NULL, H(hr_g), (hr_u == S_OK || hr_u == S_FALSE) ? 1 : (int)H(hr_u));
        }
        break;
    }
    }
}

static void fuzz_s101_audio_dmusic_com(void)
{
    static const char *const dm_names[10] = {
        "dmusic.dll", "dmband.dll", "dmcompos.dll", "dmime.dll", "dmloader.dll",
        "dmscript.dll", "dmstyle.dll", "dmsynth.dll", "dswave.dll", "dsdmo.dll"
    };
    int i;
    volatile int ok = 0;
    GUARD_TRY
    memset(&D4, 0, sizeof(D4));
    for (i = 0; i < 10; i++) D4.m_dm[i] = LoadLibraryA(dm_names[i]);
    D4.m_midimap = LoadLibraryA("midimap.dll");
    D4.m_msacm   = LoadLibraryA("msacm32.dll");
    D4.m_wdmaud  = LoadLibraryA("wdmaud.drv");

    LOAD(D4.m_msacm, acmGetVersion);
    LOAD(D4.m_msacm, acmMetrics);
    LOAD(D4.m_msacm, acmStreamSize);
    LOAD(D4.m_msacm, acmStreamOpen);
    LOAD(D4.m_msacm, acmStreamClose);
    if (D4.m_midimap) {
        FARPROC fp = GetProcAddress(D4.m_midimap, "modMessage");
        if (fp) memcpy(&p_midimap_mod, &fp, sizeof(fp));
    }
    if (D4.m_wdmaud) {
        FARPROC fp = GetProcAddress(D4.m_wdmaud, "wodMessage");
        if (fp) memcpy(&p_wdmaud_wod, &fp, sizeof(fp));
    }
    GUARD_END

    for (i = 0; i < 10; i++) if (D4.m_dm[i]) ok = 1;
    if (D4.m_msacm || D4.m_midimap || D4.m_wdmaud) ok = 1;
    run_domain("s101_audio_dmusic_com", 0x1010404ULL, 10, ok, "nodll", d4_step);
}

/* ============================================================================
 * DOMAIN 5: fuzz.s101_shell_net_com (200 steps)
 * explorerframe, thumbcache, netprofm, hnetcfg, qmgr, qmgrprxy, dispex, oleacc,
 * uiautomationcore (IUIAutomation6 + patterns), dcomp (Device3 + 13 filter effects),
 * dwrite (Factory5..8), d2d1 (Factory8)
 * ============================================================================ */

static const GUID CLSID_ExplorerBrw   = { 0x71F96385, 0xDDD6, 0x48D3, { 0xA0,0xC1,0xAE,0x06,0xE8,0xB0,0x55,0xFB } };
static const GUID CLSID_ThumbCache    = { 0x50EF4544, 0xAC9F, 0x4A8E, { 0xB2,0x1B,0x8A,0x26,0x18,0x0D,0xB1,0x3F } };
static const GUID CLSID_NetListMgr    = { 0xDCB00C01, 0x570F, 0x4A9B, { 0x8D,0x69,0x19,0x9F,0xDB,0xA5,0x72,0x3B } };
static const GUID CLSID_NetFwPolicy2  = { 0xE2B3C97F, 0x6AE1, 0x41AC, { 0x81,0x7A,0xF6,0xF9,0x21,0x66,0xD7,0xDD } };
static const GUID CLSID_NetFwRule     = { 0x2C5BC43E, 0x3369, 0x4C33, { 0xAB,0x0C,0xBE,0x94,0x69,0x67,0x7A,0xF4 } };
static const GUID CLSID_NetFwMgr      = { 0x304CE942, 0x6E39, 0x40D8, { 0x94,0x3A,0xB9,0x13,0xC4,0x0C,0x9C,0xD4 } };
static const GUID CLSID_BitsMgr       = { 0x4991D34B, 0x80A1, 0x4291, { 0x83,0xB6,0x33,0x28,0x36,0x6B,0x90,0x97 } };
static const GUID CLSID_AccPropSvc    = { 0xB5F8350B, 0x0548, 0x48B1, { 0xA6,0xEE,0x88,0xBD,0x00,0xB4,0xA5,0xE7 } };
static const GUID CLSID_CUIAuto       = { 0xFF48DBA4, 0x60EF, 0x4201, { 0xAA,0x87,0x54,0x10,0x3E,0xEF,0x59,0x4E } };
static const GUID CLSID_CUIAuto8      = { 0xE22AD333, 0xB25F, 0x460C, { 0x83,0xD0,0x05,0x81,0x10,0x73,0x95,0xC9 } };

static const GUID IID_IExplorerBrw    = { 0xDFD3B6B5, 0xC10C, 0x4BE9, { 0x85,0xF6,0xA6,0x69,0x69,0xF4,0x02,0xF6 } };
static const GUID IID_IThumbCache     = { 0xF676C15D, 0x596A, 0x4CE2, { 0x82,0x34,0x33,0x99,0x6F,0x44,0x5D,0xB1 } };
static const GUID IID_INetListMgr     = { 0xDCB00000, 0x570F, 0x4A9B, { 0x8D,0x69,0x19,0x9F,0xDB,0xA5,0x72,0x3B } };
static const GUID IID_INetCostMgr     = { 0xDCB00008, 0x570F, 0x4A9B, { 0x8D,0x69,0x19,0x9F,0xDB,0xA5,0x72,0x3B } };
static const GUID IID_INetFwPolicy2   = { 0x98325047, 0xC671, 0x4174, { 0x8D,0x81,0xDE,0xFC,0xD3,0xF0,0x31,0x86 } };
static const GUID IID_INetFwRule      = { 0xAF230D27, 0xBABA, 0x4E42, { 0xAC,0xED,0xF5,0x24,0xF2,0x2C,0xFC,0xE2 } };
static const GUID IID_IBitsMgr        = { 0x5CE34C0D, 0x0DC9, 0x4C1F, { 0x89,0x7C,0xDA,0xA1,0xB7,0x8C,0xEE,0x7C } };
static const GUID IID_IAccPropSvc     = { 0x6E26E776, 0x04F0, 0x495D, { 0x80,0xE4,0x33,0x30,0x35,0x2E,0x31,0x69 } };

static const GUID IID_IUIA1           = { 0x30CBE57D, 0xD9D0, 0x452A, { 0xAB,0x13,0x7A,0xC5,0xAC,0x48,0x25,0xEE } };
static const GUID IID_IUIA2           = { 0x34723AFF, 0x0C9D, 0x49D0, { 0x98,0x96,0x7A,0xB5,0x2D,0xF8,0xCD,0x8A } };
static const GUID IID_IUIA3           = { 0x73D768DA, 0x9B51, 0x4B89, { 0x93,0x6E,0xC2,0x09,0x29,0x09,0x73,0xE7 } };
static const GUID IID_IUIA4           = { 0x1189C02A, 0x05F8, 0x4319, { 0x8E,0x21,0xE8,0x17,0xE3,0xDB,0x28,0x60 } };
static const GUID IID_IUIA5           = { 0x25F700C8, 0xD816, 0x4057, { 0xA9,0xDC,0x3C,0xBD,0xEE,0x77,0xE2,0x56 } };
static const GUID IID_IUIA6           = { 0xAAE072DA, 0x29E3, 0x413D, { 0x87,0xA7,0x19,0x2D,0xBF,0x81,0xED,0x10 } };

static const GUID IID_IDXGIDevice     = { 0x54EC77FA, 0x1377, 0x44E6, { 0x8C,0x32,0x88,0xFD,0x5F,0x44,0xC8,0x4C } };
static const GUID IID_IDCompDev1      = { 0xC37EA93A, 0xE7AA, 0x450D, { 0xB1,0x6F,0x97,0x46,0xCB,0x04,0x07,0xF3 } };
static const GUID IID_IDCompDev2      = { 0x75F6468D, 0x1B8E, 0x447C, { 0x9B,0xC6,0x75,0xFE,0xA8,0x0B,0x5B,0x25 } };
static const GUID IID_IDCompDeskDev   = { 0x5F4633FE, 0x1E08, 0x4CB8, { 0x8C,0x75,0xCE,0x24,0x33,0x3F,0x56,0x02 } };
static const GUID IID_IDCompDev3      = { 0x0987CB06, 0xF916, 0x48BF, { 0x8D,0x35,0xCE,0x76,0x41,0x78,0x1B,0xD9 } };
static const GUID IID_IDCompFilter    = { 0x30C421D5, 0x8CB2, 0x4E9F, { 0xB1,0x33,0x37,0xBE,0x27,0x0D,0x4A,0xC2 } };
static const GUID IID_IDCompBlur      = { 0x45D4D0B7, 0x1BD4, 0x454E, { 0x88,0x94,0x2B,0xFA,0x68,0x44,0x30,0x33 } };
static const GUID IID_IDCompColorMat  = { 0xC1170A22, 0x3CE2, 0x4966, { 0x90,0xD4,0x55,0x40,0x8B,0xFC,0x84,0xC4 } };

static const GUID IID_IDWriteF0       = { 0xB859EE5A, 0xD838, 0x4B5B, { 0xA2,0xE8,0x1A,0xDC,0x7D,0x93,0xDB,0x48 } };
static const GUID IID_IDWriteF5       = { 0x958DB99A, 0xBE2A, 0x4F09, { 0xAF,0x7D,0x65,0x18,0x98,0x03,0xD1,0xD3 } };
static const GUID IID_IDWriteF6       = { 0xF3744D80, 0x21F7, 0x42EB, { 0xB3,0x5D,0x99,0x5B,0xC7,0x2F,0xC2,0x23 } };
static const GUID IID_IDWriteF7       = { 0x35D0E0B3, 0x9076, 0x4D2E, { 0xA0,0x16,0xA9,0x1B,0x56,0x8A,0x06,0xB4 } };
static const GUID IID_IDWriteF8       = { 0xEE0A7FB5, 0xDEF4, 0x4C23, { 0xA4,0x54,0xC9,0xC7,0xDC,0x87,0x83,0x98 } };

static const GUID IID_ID2D1F0         = { 0x06152247, 0x6F50, 0x465A, { 0x92,0x45,0x11,0x8B,0xFD,0x3B,0x60,0x07 } };
static const GUID IID_ID2D1F1         = { 0xBB12D362, 0xDAEE, 0x4B9A, { 0xAA,0x1D,0x14,0xBA,0x40,0x1C,0xFA,0x1F } };
static const GUID IID_ID2D1F7         = { 0xBDC2BDD3, 0xB96C, 0x4DE6, { 0xBD,0xF7,0x99,0xD4,0x74,0x54,0x54,0xDE } };
static const GUID IID_ID2D1F8         = { 0x677C9311, 0xF36D, 0x4B1F, { 0xAE,0x86,0x86,0xD1,0x22,0x3F,0xFD,0x3A } };
static const GUID IID_ID2D1MT         = { 0x31E6E7BC, 0xE0FF, 0x4D46, { 0x8C,0x64,0xA0,0xA8,0xC4,0x1C,0x15,0xD3 } };

static HRESULT (WINAPI *p_D3D11CreateDevice)(void *, UINT, HMODULE, UINT, const UINT *, UINT, UINT, void **, UINT *, void **);
static HRESULT (WINAPI *p_DCompositionCreateDevice2)(IUnknown *, REFIID, void **);
static HRESULT (WINAPI *p_DCompositionCreateDevice3)(IUnknown *, REFIID, void **);
static HRESULT (WINAPI *p_DWriteCreateFactory)(UINT, REFIID, IUnknown **);
static HRESULT (WINAPI *p_D2D1CreateFactory)(UINT, REFIID, const void *, void **);
static void    (WINAPI *p_GetOleaccVersionInfo)(DWORD *, DWORD *);
static UINT    (WINAPI *p_GetRoleTextW)(DWORD, LPWSTR, UINT);
static UINT    (WINAPI *p_GetStateTextW)(DWORD, LPWSTR, UINT);

static struct {
    HMODULE m_expf, m_thumb, m_netp, m_hnet, m_qmgr, m_qmgrpx, m_dispex, m_oleacc;
    HMODULE m_uia, m_dcomp, m_dwrite, m_d2d1, m_d3d11;
    IUnknown *nlm;
    IUnknown *fwp2;
    IUnknown *bits;
    IUnknown *uia6;
    IUnknown *d3d_dev;
    IUnknown *dxgi_dev;
    IUnknown *dcomp3;
    IUnknown *dw8;
    IUnknown *d2d8;
} D5;

static void d5_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* explorerframe + thumbcache + dispex + oleacc */
        uint32_t sub = a % 4;
        if (sub == 0) {
            IUnknown *eb = NULL;
            HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_ExplorerBrw, NULL, CLSCTX_INPROC_SERVER, &G_IUnknown, (void **)&eb) : E_FAIL;
            static const GUID *const qis[] = { &IID_IExplorerBrw, &G_IOleWin, &G_BOGUS };
            unsigned mask = com_qi_mask(eb, qis, 3);
            com_release(eb);
            snprintf(v, vn, "expframe:hr=%08lX:m=%02X", H(hr), mask);
        } else if (sub == 1) {
            IUnknown *tc = NULL;
            HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_ThumbCache, NULL, CLSCTX_INPROC_SERVER, &G_IUnknown, (void **)&tc) : E_FAIL;
            static const GUID *const qis[] = { &IID_IThumbCache, &G_BOGUS };
            unsigned mask = com_qi_mask(tc, qis, 2);
            com_release(tc);
            snprintf(v, vn, "thumbc:hr=%08lX:m=%02X", H(hr), mask);
        } else if (sub == 2) {
            void *cf = NULL;
            HRESULT hr_b = dll_gco(D5.m_dispex, &G_BOGUS, &G_IClassFac, &cf);
            HRESULT hr_u = dll_can_unload(D5.m_dispex);
            com_release(cf);
            snprintf(v, vn, "dispex:m=%d:b=%08lX:u=%d", D5.m_dispex != NULL, H(hr_b),
                     (hr_u == S_OK || hr_u == S_FALSE) ? 1 : (int)H(hr_u));
        } else {
            DWORD ver = 0, bld = 0;
            WCHAR rbuf[48], sbuf[48];
            UINT rl = 0, sl = 0;
            IUnknown *ap = NULL;
            HRESULT hr = E_FAIL;
            if (p_GetOleaccVersionInfo) p_GetOleaccVersionInfo(&ver, &bld);
            if (p_GetRoleTextW) rl = p_GetRoleTextW(0x2B /* ROLE_SYSTEM_PUSHBUTTON */, rbuf, 48);
            if (p_GetStateTextW) sl = p_GetStateTextW(0x0010 /* STATE_SYSTEM_CHECKED */, sbuf, 48);
            if (p_CoCreateInstance) hr = p_CoCreateInstance(&CLSID_AccPropSvc, NULL, CLSCTX_INPROC_SERVER, &IID_IAccPropSvc, (void **)&ap);
            com_release(ap);
            snprintf(v, vn, "oleacc:v=%d:rl=%d:sl=%d:ap=%08lX", ver > 0 ? 1 : 0, rl > 0 ? 1 : 0, sl > 0 ? 1 : 0, H(hr));
        }
        break;
    }
    case 1: { /* netprofm.dll INetworkListManager read-only (normalized) */
        if (!D5.nlm) { snprintf(v, vn, "nlm_none"); break; }
        {
            static const GUID *const qis[] = { &IID_INetListMgr, &IID_INetCostMgr, &G_ICPC, &G_IDispatch };
            unsigned mask = com_qi_mask(D5.nlm, qis, 4);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetNets)(void *, DWORD, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetBool)(void *, VARIANT_BOOL *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetConn)(void *, DWORD *);
            void *en = NULL;
            VARIANT_BOOL ic = 0, ii = 0;
            DWORD conn = 0;
            HRESULT h1 = ((PFN_GetNets)VSLOT(D5.nlm, 7))(D5.nlm, 3 /* NLM_ENUM_NETWORK_ALL */, &en);
            HRESULT h2 = ((PFN_GetBool)VSLOT(D5.nlm, 12))(D5.nlm, &ic);
            HRESULT h3 = ((PFN_GetBool)VSLOT(D5.nlm, 11))(D5.nlm, &ii);
            HRESULT h4 = ((PFN_GetConn)VSLOT(D5.nlm, 13))(D5.nlm, &conn);
            int got_en = (en != NULL);
            com_release(en);
            /* Normalize live connectivity state to HRESULTs + structural presence only */
            snprintf(v, vn, "netprofm:m=%02X:en=%08lX:%d:ic=%08lX:ii=%08lX:cn=%08lX",
                     mask, H(h1), got_en, H(h2), H(h3), H(h4));
        }
        break;
    }
    case 2: { /* hnetcfg.dll read-only Policy2 + standalone in-memory INetFwRule round-trip */
        if (a & 1) {
            if (!D5.fwp2) { snprintf(v, vn, "hnet_none"); break; }
            {
                typedef HRESULT (STDMETHODCALLTYPE *PFN_GetProf)(void *, LONG *);
                typedef HRESULT (STDMETHODCALLTYPE *PFN_GetRules)(void *, void **);
                LONG prof = 0;
                void *rules = NULL;
                HRESULT h1 = ((PFN_GetProf)VSLOT(D5.fwp2, 7))(D5.fwp2, &prof);
                HRESULT h2 = ((PFN_GetRules)VSLOT(D5.fwp2, 18))(D5.fwp2, &rules);
                int got_r = (rules != NULL);
                com_release(rules);
                snprintf(v, vn, "hnet_pol:p=%08lX:%d:r=%08lX:%d", H(h1), prof != 0, H(h2), got_r);
            }
        } else {
            IDispatch *rule = NULL;
            HRESULT hr = p_CoCreateInstance ? p_CoCreateInstance(&CLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &G_IDispatch, (void **)&rule) : E_FAIL;
            HRESULT hp = E_FAIL, hg = E_FAIL;
            int eq = 0;
            if (SUCCEEDED(hr) && rule) {
                static const GUID *const rqi[] = { &IID_INetFwRule, &G_IDispatch };
                VARIANT arg, res;
                memset(&arg, 0, sizeof(arg)); memset(&res, 0, sizeof(res));
                (void)com_qi_mask(rule, rqi, 2);
                arg.vt = VT_BSTR; arg.bstrVal = bstr_new(L"W21MemOnlyRule");
                hp = disp_invoke_name(rule, L"Name", DISPATCH_PROPERTYPUT, &arg, 1, NULL);
                var_clear(&arg);
                hg = disp_invoke_name(rule, L"Name", DISPATCH_PROPERTYGET, NULL, 0, &res);
                if (SUCCEEDED(hg) && res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"W21MemOnlyRule") == 0) eq = 1;
                var_clear(&res);
                IDispatch_Release(rule);
            }
            snprintf(v, vn, "hnet_rule:hr=%08lX:p=%08lX:g=%08lX:%d", H(hr), H(hp), H(hg), eq);
        }
        break;
    }
    case 3: { /* BITS qmgr + qmgrprxy read-only GetErrorDescription / EnumJobs / GetJob(bogus) */
        if (!D5.bits) {
            snprintf(v, vn, "bits_none:m=%d/%d", D5.m_qmgr != NULL, D5.m_qmgrpx != NULL);
            break;
        }
        {
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetJob)(void *, REFGUID, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_EnumJobs)(void *, DWORD, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetErr)(void *, HRESULT, DWORD, LPWSTR *);
            void *job = NULL, *en = NULL;
            LPWSTR desc = NULL;
            HRESULT h_bad = ((PFN_GetJob)VSLOT(D5.bits, 4))(D5.bits, &G_BOGUS, &job);
            HRESULT h_en  = ((PFN_EnumJobs)VSLOT(D5.bits, 5))(D5.bits, 0, &en);
            HRESULT h_ed  = ((PFN_GetErr)VSLOT(D5.bits, 6))(D5.bits, (HRESULT)0x80200001, 0x0409, &desc);
            int d_ok = (SUCCEEDED(h_ed) && desc && desc[0] != 0);
            if (desc && p_CoTaskMemFree) p_CoTaskMemFree(desc);
            com_release(en); com_release(job);
            snprintf(v, vn, "bits:bad=%08lX:en=%08lX:ed=%08lX:%d", H(h_bad), H(h_en), H(h_ed), d_ok);
        }
        break;
    }
    case 4: { /* uiautomationcore: CUIAutomation/CUIAutomation8 QI chain + IUIAutomation6 methods! */
        if (!D5.uia6) { snprintf(v, vn, "uia6_none"); break; }
        {
            static const GUID *const qis[] = { &IID_IUIA1, &IID_IUIA2, &IID_IUIA3, &IID_IUIA4, &IID_IUIA5, &IID_IUIA6 };
            unsigned mask = com_qi_mask(D5.uia6, qis, 6);
            /* Verified slots in uiautomationclient.h:
             * 70=CreateEventHandlerGroup, 73=get_ConnectionRecoveryBehavior, 74=put_ConnectionRecoveryBehavior,
             * 75=get_CoalesceEvents, 76=put_CoalesceEvents */
            typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateEHG)(void *, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetInt)(void *, int *);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_PutInt)(void *, int);
            void *ehg = NULL;
            int crb0 = -1, crb1 = -1, ce0 = -1, ce1 = -1;
            HRESULT h_ehg = ((PFN_CreateEHG)VSLOT(D5.uia6, 70))(D5.uia6, &ehg);
            HRESULT h_g1  = ((PFN_GetInt)VSLOT(D5.uia6, 73))(D5.uia6, &crb0);
            HRESULT h_p1  = ((PFN_PutInt)VSLOT(D5.uia6, 74))(D5.uia6, (int)(a & 1));
            HRESULT h_g2  = ((PFN_GetInt)VSLOT(D5.uia6, 73))(D5.uia6, &crb1);
            HRESULT h_g3  = ((PFN_GetInt)VSLOT(D5.uia6, 75))(D5.uia6, &ce0);
            HRESULT h_p2  = ((PFN_PutInt)VSLOT(D5.uia6, 76))(D5.uia6, (int)(b & 1));
            HRESULT h_g4  = ((PFN_GetInt)VSLOT(D5.uia6, 75))(D5.uia6, &ce1);
            /* Restore defaults */
            ((PFN_PutInt)VSLOT(D5.uia6, 74))(D5.uia6, 0);
            ((PFN_PutInt)VSLOT(D5.uia6, 76))(D5.uia6, 0);
            com_release(ehg);
            snprintf(v, vn, "uia6:m=%02X:ehg=%08lX:crb=%08lX/%08lX/%08lX:%d->%d:ce=%08lX/%08lX/%08lX:%d->%d",
                     mask, H(h_ehg), H(h_g1), H(h_p1), H(h_g2), crb0, crb1,
                     H(h_g3), H(h_p2), H(h_g4), ce0, ce1);
        }
        break;
    }
    case 5: { /* uiautomationcore: conditions, cache request, walkers, pattern programmatic names */
        if (!D5.uia6) { snprintf(v, vn, "uia_pat_none"); break; }
        {
            /* IUIAutomation slots: 20=CreateCacheRequest, 21=CreateTrueCondition, 22=CreateFalseCondition,
             * 25=CreateAndCondition, 31=CreateNotCondition, 50=GetPatternProgrammaticName */
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Create1)(void *, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Create2)(void *, void *, void *, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateNot)(void *, void *, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_PatName)(void *, int, BSTR *);
            void *ct = NULL, *cf = NULL, *cand = NULL, *cnot = NULL, *cr = NULL;
            BSTR pname = NULL;
            HRESULT h1 = ((PFN_Create1)VSLOT(D5.uia6, 21))(D5.uia6, &ct);
            HRESULT h2 = ((PFN_Create1)VSLOT(D5.uia6, 22))(D5.uia6, &cf);
            HRESULT h3 = (ct && cf) ? ((PFN_Create2)VSLOT(D5.uia6, 25))(D5.uia6, ct, cf, &cand) : E_FAIL;
            HRESULT h4 = ct ? ((PFN_CreateNot)VSLOT(D5.uia6, 31))(D5.uia6, ct, &cnot) : E_FAIL;
            HRESULT h5 = ((PFN_Create1)VSLOT(D5.uia6, 20))(D5.uia6, &cr);
            int pat_id = 10000 + (int)(a % 34); /* UIA_InvokePatternId..UIA_CustomNavigationPatternId */
            HRESULT h6 = ((PFN_PatName)VSLOT(D5.uia6, 50))(D5.uia6, pat_id, &pname);
            com_release(cr); com_release(cnot); com_release(cand); com_release(cf); com_release(ct);
            snprintf(v, vn, "uia_ops:%d:c=%08lX/%08lX/%08lX/%08lX/%08lX:pn=%08lX:%u",
                     pat_id, H(h1), H(h2), H(h3), H(h4), H(h5), H(h6), bstr_len(pname));
            bstr_free(pname);
        }
        break;
    }
    case 6: { /* dcomp.dll: IDCompositionDevice3 all 13 filter effects + SetInput + Blur/ColorMatrix! */
        if (!D5.dcomp3) { snprintf(v, vn, "dcomp3_none"); break; }
        {
            /* IDCompositionDevice3 slots 24..36 = 13 filter effects (verified against dcomp.cpp) */
            typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateEff)(void *, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_SetInput)(void *, UINT, IUnknown *, UINT);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_SetBlurF)(void *, float);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_SetMode)(void *, UINT);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_SetMat)(void *, const float *);
            static const GUID *const dqi[] = { &IID_IDCompDev1, &IID_IDCompDev2, &IID_IDCompDeskDev, &IID_IDCompDev3 };
            unsigned dm = com_qi_mask(D5.dcomp3, dqi, 4);
            uint32_t eff_idx = a % 13;
            void *eff = NULL;
            HRESULT hr = ((PFN_CreateEff)VSLOT(D5.dcomp3, 24 + eff_idx))(D5.dcomp3, &eff);
            HRESULT h_in0 = E_FAIL, h_inbad = E_FAIL, h_cyc = E_FAIL, h_p1 = S_OK, h_p2 = S_OK;
            unsigned qm = 0;
            if (SUCCEEDED(hr) && eff) {
                static const GUID *const qis[] = { &IID_IDCompFilter, &IID_IDCompBlur, &IID_IDCompColorMat, &G_BOGUS };
                qm = com_qi_mask(eff, qis, 4);
                h_in0   = ((PFN_SetInput)VSLOT(eff, 3))(eff, 0, NULL, 0);
                h_inbad = ((PFN_SetInput)VSLOT(eff, 3))(eff, 99, NULL, 0);
                h_cyc   = ((PFN_SetInput)VSLOT(eff, 3))(eff, 0, (IUnknown *)eff, 0); /* self-cycle must reject */
                if (eff_idx == 0) { /* GaussianBlurEffect: slot 5 = SetStandardDeviation(float), slot 6 = SetBorderMode */
                    h_p1 = ((PFN_SetBlurF)VSLOT(eff, 5))(eff, (b & 1) ? 4.5f : -1.0f);
                    h_p2 = ((PFN_SetMode)VSLOT(eff, 6))(eff, (b & 2) ? 1u : 99u);
                } else if (eff_idx == 2) { /* ColorMatrixEffect: slot 4 = SetMatrix, slot 7 = SetAlphaMode */
                    float mat[20] = { 1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1, 0,0,0,0 };
                    h_p1 = ((PFN_SetMat)VSLOT(eff, 4))(eff, mat);
                    h_p2 = ((PFN_SetMode)VSLOT(eff, 7))(eff, (b & 1) ? 1u : 99u);
                }
                com_release(eff);
            }
            snprintf(v, vn, "dcomp_fx:%u:dm=%X:hr=%08lX:q=%02X:in=%08lX/%08lX/%08lX:p=%08lX/%08lX",
                     eff_idx, dm, H(hr), qm, H(h_in0), H(h_inbad), H(h_cyc), H(h_p1), H(h_p2));
        }
        break;
    }
    case 7: { /* dwrite.dll: IDWriteFactory5..8 QI chain + methods! */
        if (!D5.dw8) { snprintf(v, vn, "dw8_none"); break; }
        {
            static const GUID *const qis[] = { &IID_IDWriteF0, &IID_IDWriteF5, &IID_IDWriteF6, &IID_IDWriteF7, &IID_IDWriteF8 };
            unsigned mask = com_qi_mask(D5.dw8, qis, 5);
            /* Verified slots in dwrite_3.h:
             * 43=F5::CreateFontSetBuilder, 44=F5::CreateInMemoryFontFileLoader, 46=F5::AnalyzeContainerType,
             * 50=F6::GetSystemFontSet, 55=F7::GetSystemFontSet, 56=F7::GetSystemFontCollection */
            typedef HRESULT (STDMETHODCALLTYPE *PFN_Out1)(void *, void **);
            typedef UINT32  (STDMETHODCALLTYPE *PFN_Analyze)(void *, const void *, UINT32);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetFS)(void *, BOOL, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_GetFC)(void *, BOOL, UINT32, void **);
            static const BYTE woff_hdr[8]  = { 'w','O','F','F', 0,1,0,0 };
            static const BYTE woff2_hdr[8] = { 'w','O','F','2', 0,1,0,0 };
            static const BYTE bad_hdr[8]   = { 'X','Y','Z','!', 0,0,0,0 };
            const BYTE *hdrs[3] = { woff_hdr, woff2_hdr, bad_hdr };
            UINT32 ctype = ((PFN_Analyze)VSLOT(D5.dw8, 46))(D5.dw8, hdrs[a % 3], 8);
            void *ldr = NULL, *fsb = NULL, *fs7 = NULL, *fc7 = NULL;
            HRESULT h_ldr = ((PFN_Out1)VSLOT(D5.dw8, 44))(D5.dw8, &ldr);
            HRESULT h_fsb = ((PFN_Out1)VSLOT(D5.dw8, 43))(D5.dw8, &fsb);
            HRESULT h_fs7 = (mask & 8) ? ((PFN_GetFS)VSLOT(D5.dw8, 55))(D5.dw8, FALSE, &fs7) : E_NOINTERFACE;
            HRESULT h_fc7 = (mask & 8) ? ((PFN_GetFC)VSLOT(D5.dw8, 56))(D5.dw8, FALSE, 0, &fc7) : E_NOINTERFACE;
            com_release(fc7); com_release(fs7); com_release(fsb); com_release(ldr);
            snprintf(v, vn, "dw58:%u:m=%02X:ct=%u:l=%08lX:b=%08lX:fs7=%08lX:fc7=%08lX",
                     a % 3, mask, (unsigned)ctype, H(h_ldr), H(h_fsb), H(h_fs7), H(h_fc7));
        }
        break;
    }
    case 8: { /* d2d1.dll: ID2D1Factory8 QI chain + geometries + CreateDevice7(NULL / WARP DXGI) */
        if (!D5.d2d8) { snprintf(v, vn, "d2d8_none"); break; }
        {
            static const GUID *const qis[] = { &IID_ID2D1F0, &IID_ID2D1F1, &IID_ID2D1F7, &IID_ID2D1F8, &IID_ID2D1MT };
            unsigned mask = com_qi_mask(D5.d2d8, qis, 5);
            /* ID2D1Factory slots: 5=CreateRectangleGeometry, 10=CreatePathGeometry */
            typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateRect)(void *, const float *, void **);
            typedef HRESULT (STDMETHODCALLTYPE *PFN_CreatePath)(void *, void **);
            float rc[4] = { 0.0f, 0.0f, 100.0f, 50.0f };
            void *rg = NULL, *pg = NULL;
            HRESULT h_r = ((PFN_CreateRect)VSLOT(D5.d2d8, 5))(D5.d2d8, rc, &rg);
            HRESULT h_p = ((PFN_CreatePath)VSLOT(D5.d2d8, 10))(D5.d2d8, &pg);
            HRESULT h_d7n = E_NOINTERFACE;
            if (mask & 8) {
                /* ID2D1Factory8::CreateDevice7 is slot 33 (IUnknown 3 + F0 14 + F1 10 + F2..F7 6 = 33) */
                typedef HRESULT (STDMETHODCALLTYPE *PFN_CreateDev)(void *, IUnknown *, void **);
                void *dev7 = NULL;
                h_d7n = ((PFN_CreateDev)VSLOT(D5.d2d8, 33))(D5.d2d8, NULL, &dev7);
                com_release(dev7);
            }
            com_release(pg); com_release(rg);
            snprintf(v, vn, "d2d8:m=%02X:r=%08lX:p=%08lX:d7n=%08lX", mask, H(h_r), H(h_p), H(h_d7n));
        }
        break;
    }
    default: { /* DllGetClassObject / DllCanUnloadNow sweep across Domain 5 COM DLLs */
        HMODULE mods[8] = { D5.m_expf, D5.m_thumb, D5.m_netp, D5.m_hnet, D5.m_hnet, D5.m_qmgr, D5.m_qmgrpx, D5.m_uia };
        static const GUID *const cls[8] = {
            &CLSID_ExplorerBrw, &CLSID_ThumbCache, &CLSID_NetListMgr, &CLSID_NetFwPolicy2,
            &CLSID_NetFwMgr, &CLSID_BitsMgr, &CLSID_BitsMgr, &CLSID_CUIAuto8
        };
        uint32_t idx = a % 8;
        void *cf = NULL;
        HRESULT hr_g = dll_gco(mods[idx], cls[idx], &G_IClassFac, &cf);
        com_release(cf);
        {
            HRESULT hr_u = dll_can_unload(mods[idx]);
            snprintf(v, vn, "d5_dll:%u:m=%d:g=%08lX:u=%d",
                     idx, mods[idx] != NULL, H(hr_g), (hr_u == S_OK || hr_u == S_FALSE) ? 1 : (int)H(hr_u));
        }
        break;
    }
    }
}

static void fuzz_s101_shell_net_com(void)
{
    int ok = 0;
    GUARD_TRY
    memset(&D5, 0, sizeof(D5));
    D5.m_expf   = LoadLibraryA("explorerframe.dll");
    D5.m_thumb  = LoadLibraryA("thumbcache.dll");
    D5.m_netp   = LoadLibraryA("netprofm.dll");
    D5.m_hnet   = LoadLibraryA("hnetcfg.dll");
    D5.m_qmgr   = LoadLibraryA("qmgr.dll");
    D5.m_qmgrpx = LoadLibraryA("qmgrprxy.dll");
    D5.m_dispex = LoadLibraryA("dispex.dll");
    D5.m_oleacc = LoadLibraryA("oleacc.dll");
    D5.m_uia    = LoadLibraryA("uiautomationcore.dll");
    D5.m_dcomp  = LoadLibraryA("dcomp.dll");
    D5.m_dwrite = LoadLibraryA("dwrite.dll");
    D5.m_d2d1   = LoadLibraryA("d2d1.dll");
    D5.m_d3d11  = LoadLibraryA("d3d11.dll");

    LOAD(D5.m_d3d11,  D3D11CreateDevice);
    LOAD(D5.m_dcomp,  DCompositionCreateDevice2);
    LOAD(D5.m_dcomp,  DCompositionCreateDevice3);
    LOAD(D5.m_dwrite, DWriteCreateFactory);
    LOAD(D5.m_d2d1,   D2D1CreateFactory);
    LOAD(D5.m_oleacc, GetOleaccVersionInfo);
    LOAD(D5.m_oleacc, GetRoleTextW);
    LOAD(D5.m_oleacc, GetStateTextW);

    if (p_CoCreateInstance) {
        p_CoCreateInstance(&CLSID_NetListMgr, NULL, CLSCTX_INPROC_SERVER, &IID_INetListMgr, (void **)&D5.nlm);
        p_CoCreateInstance(&CLSID_NetFwPolicy2, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwPolicy2, (void **)&D5.fwp2);
        p_CoCreateInstance(&CLSID_BitsMgr, NULL, CLSCTX_LOCAL_SERVER | CLSCTX_INPROC_SERVER, &IID_IBitsMgr, (void **)&D5.bits);
        if (FAILED(p_CoCreateInstance(&CLSID_CUIAuto8, NULL, CLSCTX_INPROC_SERVER, &IID_IUIA6, (void **)&D5.uia6)))
            p_CoCreateInstance(&CLSID_CUIAuto, NULL, CLSCTX_INPROC_SERVER, &IID_IUIA6, (void **)&D5.uia6);
    }
    if (p_D3D11CreateDevice) {
        UINT fl = 0;
        if (SUCCEEDED(p_D3D11CreateDevice(NULL, 5 /* WARP */, NULL, 0x20 /* BGRA */, NULL, 0, 7 /* SDK_VER */, (void **)&D5.d3d_dev, &fl, NULL)) && D5.d3d_dev) {
            com_qi(D5.d3d_dev, &IID_IDXGIDevice, (void **)&D5.dxgi_dev);
        }
    }
    if (p_DCompositionCreateDevice3) {
        if (!D5.dxgi_dev || FAILED(p_DCompositionCreateDevice3(D5.dxgi_dev, &IID_IDCompDev3, (void **)&D5.dcomp3))) {
            IUnknown *desk = NULL;
            if (SUCCEEDED(p_DCompositionCreateDevice3(NULL, &IID_IDCompDeskDev, (void **)&desk)) && desk) {
                com_qi(desk, &IID_IDCompDev3, (void **)&D5.dcomp3);
                com_release(desk);
            }
        }
    }
    if (p_DWriteCreateFactory) {
        if (FAILED(p_DWriteCreateFactory(0 /* SHARED */, &IID_IDWriteF8, &D5.dw8)))
            p_DWriteCreateFactory(0, &IID_IDWriteF5, &D5.dw8);
    }
    if (p_D2D1CreateFactory) {
        if (FAILED(p_D2D1CreateFactory(0 /* SINGLE_THREADED */, &IID_ID2D1F8, NULL, (void **)&D5.d2d8)))
            p_D2D1CreateFactory(0, &IID_ID2D1F0, NULL, (void **)&D5.d2d8);
    }
    GUARD_END

    ok = (D5.m_uia || D5.m_dcomp || D5.m_dwrite || D5.m_d2d1 || D5.m_netp || D5.m_hnet || D5.m_oleacc);
    run_domain("s101_shell_net_com", 0x1010505ULL, 10, ok, "nodll", d5_step);

    GUARD_TRY
    com_release(D5.d2d8);
    com_release(D5.dw8);
    com_release(D5.dcomp3);
    com_release(D5.dxgi_dev);
    com_release(D5.d3d_dev);
    com_release(D5.uia6);
    com_release(D5.bits);
    com_release(D5.fwp2);
    com_release(D5.nlm);
    GUARD_END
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
    printf("# sweep101_oracle: 5 stateful Wave #21 COM domains x 200 steps = 1000 transitions\n");
    fuzz_s101_xml_script_com();
    fuzz_s101_wmi_wbem_task();
    fuzz_s101_media_dshow_com();
    fuzz_s101_audio_dmusic_com();
    fuzz_s101_shell_net_com();
    common_cleanup();
    fflush(stdout);
    return 0;
}
