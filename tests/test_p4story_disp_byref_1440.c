/*
 * test_p4story_disp_byref_1440.c: Regression test for P4Story launcher (4Story.exe)
 * MFC CWebBrowser2::Navigate VT_BYREF|VT_VARIANT NULL E_INVALIDARG abort, read-only
 * [in] VARIANT*, VT_BYREF|VT_BSTR Navigate2 unwrap, and [out] VARIANT* garbage/NULL/RO
 * safety in tt::disp_invoke (src/util/disp_table.h & src/ieframe_webbrowser.cpp).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <olectl.h>
#include <exdisp.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static const GUID kCLSID_WebBrowser = { 0x8856f961, 0x340a, 0x11d0, { 0xa9,0x6b,0x00,0xc0,0x4f,0xd7,0x05,0xa2 } };
static const GUID kCLSID_NetFwMgr   = { 0x304ce942, 0x6e39, 0x40d8, { 0x94,0x3a,0xb9,0x13,0xc4,0x0c,0x9c,0xd4 } };

static void set_byref_var(VARIANT *dst, VARIANT *pvar)
{
    VariantInit(dst);
    dst->vt = VT_BYREF | VT_VARIANT;
    dst->pvarVal = pvar;
}

static void test_webbrowser_invoke(void)
{
    IDispatch *disp = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&disp);
    CHECK(SUCCEEDED(hr) && disp != NULL, "CoCreateInstance(CLSID_WebBrowser, IDispatch) failed: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !disp) return;

    BSTR url = SysAllocString(L"about:blank");
    CHECK(url != NULL, "SysAllocString failed");

    /* 1. Exact MFC CWebBrowser2::Navigate(url, NULL, NULL, NULL, NULL) call from 4Story.exe:
     *    DISPID 104, cArgs=5, rgvarg[4]=VT_BSTR, rgvarg[0..3]={VT_BYREF|VT_VARIANT, pvarVal=NULL}. */
    {
        VARIANT args[5];
        for (int i = 0; i < 4; i++) set_byref_var(&args[i], NULL);
        VariantInit(&args[4]);
        args[4].vt = VT_BSTR;
        args[4].bstrVal = url;

        DISPPARAMS dp = { args, NULL, 5, 0 };
        EXCEPINFO ei;
        UINT argerr = 0xDEADu;
        memset(&ei, 0, sizeof(ei));
        hr = IDispatch_Invoke(disp, 104, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, NULL, &ei, &argerr);
        CHECK(hr == S_OK, "Navigate(104) with 4x VT_BYREF|VT_VARIANT NULL returned 0x%08lx (scode=0x%08lx argerr=%u)",
              (unsigned long)hr, (unsigned long)ei.scode, argerr);
    }

    /* 2. Navigate(104) with VT_BYREF|VT_VARIANT pointing to optional missing sentinel {VT_ERROR, DISP_E_PARAMNOTFOUND}. */
    {
        VARIANT opt_missing;
        VariantInit(&opt_missing);
        opt_missing.vt = VT_ERROR;
        opt_missing.scode = DISP_E_PARAMNOTFOUND;

        VARIANT args[5];
        for (int i = 0; i < 4; i++) set_byref_var(&args[i], &opt_missing);
        VariantInit(&args[4]);
        args[4].vt = VT_BSTR;
        args[4].bstrVal = url;

        DISPPARAMS dp = { args, NULL, 5, 0 };
        EXCEPINFO ei;
        memset(&ei, 0, sizeof(ei));
        hr = IDispatch_Invoke(disp, 104, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, NULL, &ei, NULL);
        CHECK(hr == S_OK, "Navigate(104) with VT_BYREF|VT_VARIANT missing sentinel returned 0x%08lx", (unsigned long)hr);
    }

    /* Prepare a PAGE_READONLY page holding read-only VARIANTs and a read-only BSTR pointer. */
    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc(4096) failed");
    if (ro_page) {
        VARIANT *ro_url_var = (VARIANT *)ro_page;
        VARIANT *ro_byref_bstr_var = (VARIANT *)(ro_page + 64);
        BSTR *ro_bstr_slot = (BSTR *)(ro_page + 128);
        VariantInit(ro_url_var);
        ro_url_var->vt = VT_BSTR;
        ro_url_var->bstrVal = url;
        *ro_bstr_slot = url;
        VariantInit(ro_byref_bstr_var);
        ro_byref_bstr_var->vt = VT_BYREF | VT_BSTR;
        ro_byref_bstr_var->pbstrVal = ro_bstr_slot;

        DWORD old_prot = 0;
        CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect(PAGE_READONLY) failed");

        /* 3. Navigate2(500) with PAGE_READONLY [in] VARIANT* URL + 4x VT_BYREF|VT_VARIANT NULL. */
        {
            VARIANT args[5];
            for (int i = 0; i < 4; i++) set_byref_var(&args[i], NULL);
            set_byref_var(&args[4], ro_url_var);

            DISPPARAMS dp = { args, NULL, 5, 0 };
            EXCEPINFO ei;
            UINT argerr = 0xDEADu;
            memset(&ei, 0, sizeof(ei));
            hr = IDispatch_Invoke(disp, 500, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, NULL, &ei, &argerr);
            CHECK(hr == S_OK, "Navigate2(500) with PAGE_READONLY VARIANT* returned 0x%08lx (scode=0x%08lx argerr=%u)",
                  (unsigned long)hr, (unsigned long)ei.scode, argerr);
        }

        /* 4. Navigate2(500) with direct VT_BYREF|VT_BSTR URL arg. */
        {
            VARIANT args[1];
            VariantInit(&args[0]);
            args[0].vt = VT_BYREF | VT_BSTR;
            args[0].pbstrVal = ro_bstr_slot;

            DISPPARAMS dp = { args, NULL, 1, 0 };
            EXCEPINFO ei;
            memset(&ei, 0, sizeof(ei));
            hr = IDispatch_Invoke(disp, 500, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, NULL, &ei, NULL);
            CHECK(hr == S_OK, "Navigate2(500) with direct VT_BYREF|VT_BSTR returned 0x%08lx (scode=0x%08lx)",
                  (unsigned long)hr, (unsigned long)ei.scode);
        }

        /* 5. Navigate2(500) with VT_BYREF|VT_VARIANT -> PAGE_READONLY VT_BYREF|VT_BSTR (tests Navigate2 unwrap). */
        {
            VARIANT args[1];
            set_byref_var(&args[0], ro_byref_bstr_var);

            DISPPARAMS dp = { args, NULL, 1, 0 };
            EXCEPINFO ei;
            memset(&ei, 0, sizeof(ei));
            hr = IDispatch_Invoke(disp, 500, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, NULL, &ei, NULL);
            CHECK(hr == S_OK, "Navigate2(500) with VT_BYREF|VT_VARIANT -> VT_BYREF|VT_BSTR returned 0x%08lx (scode=0x%08lx)",
                  (unsigned long)hr, (unsigned long)ei.scode);
        }

        VirtualFree(ro_page, 0, MEM_RELEASE);
    }

    /* 6. Navigate2(500) with NULL pvarVal on required URL -> DISP_E_EXCEPTION with ei.scode == E_INVALIDARG. */
    {
        VARIANT args[1];
        set_byref_var(&args[0], NULL);

        DISPPARAMS dp = { args, NULL, 1, 0 };
        EXCEPINFO ei;
        memset(&ei, 0, sizeof(ei));
        hr = IDispatch_Invoke(disp, 500, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, NULL, &ei, NULL);
        CHECK(hr == DISP_E_EXCEPTION && ei.scode == E_INVALIDARG,
              "Navigate2(500) with NULL URL expected DISP_E_EXCEPTION/E_INVALIDARG, got hr=0x%08lx scode=0x%08lx",
              (unsigned long)hr, (unsigned long)ei.scode);
    }

    /* 7. Navigate(104) & Navigate2(500) with invalid unmapped non-null pvarVal -> E_POINTER (no crash!). */
    {
        VARIANT args[5];
        for (int i = 0; i < 4; i++) set_byref_var(&args[i], NULL);
        set_byref_var(&args[2], (VARIANT *)(ULONG_PTR)0x1000);
        VariantInit(&args[4]);
        args[4].vt = VT_BSTR;
        args[4].bstrVal = url;

        DISPPARAMS dp = { args, NULL, 5, 0 };
        UINT argerr = 0xDEADu;
        hr = IDispatch_Invoke(disp, 104, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, NULL, NULL, &argerr);
        CHECK(hr == E_POINTER && argerr == 2u,
              "Navigate(104) with bad pvarVal expected E_POINTER/argerr=2, got hr=0x%08lx argerr=%u",
              (unsigned long)hr, argerr);

        VARIANT args2[1];
        set_byref_var(&args2[0], (VARIANT *)(ULONG_PTR)0x1000);
        DISPPARAMS dp2 = { args2, NULL, 1, 0 };
        argerr = 0xDEADu;
        hr = IDispatch_Invoke(disp, 500, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp2, NULL, NULL, &argerr);
        CHECK(hr == E_POINTER && argerr == 0u,
              "Navigate2(500) with bad pvarVal expected E_POINTER/argerr=0, got hr=0x%08lx argerr=%u",
              (unsigned long)hr, argerr);
    }

    SysFreeString(url);
    IDispatch_Release(disp);
}

static void setup_isportallowed_args(VARIANT args[7], BSTR app, VARIANT *p_allowed, VARIANT *p_restricted)
{
    /* DISPID 4: IsPortAllowed(imageFileName, ipVersion, portNumber, localAddress, ipProtocol, allowed, restricted)
     * DISPPARAMS::rgvarg is in reverse order: [6]=imageFileName .. [1]=allowed, [0]=restricted. */
    set_byref_var(&args[0], p_restricted);
    set_byref_var(&args[1], p_allowed);
    VariantInit(&args[2]); args[2].vt = VT_I4; args[2].lVal = 6;   /* NET_FW_IP_PROTOCOL_TCP */
    VariantInit(&args[3]); args[3].vt = VT_BSTR; args[3].bstrVal = NULL;
    VariantInit(&args[4]); args[4].vt = VT_I4; args[4].lVal = 8080;
    VariantInit(&args[5]); args[5].vt = VT_I4; args[5].lVal = 0;   /* NET_FW_IP_VERSION_V4 */
    VariantInit(&args[6]); args[6].vt = VT_BSTR; args[6].bstrVal = app;
}

static void test_netfwmgr_out_variants(void)
{
    IDispatch *disp = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_NetFwMgr, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&disp);
    CHECK(SUCCEEDED(hr) && disp != NULL, "CoCreateInstance(CLSID_NetFwMgr, IDispatch) failed: 0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !disp) return;

    BSTR app = SysAllocString(L"C:\\test\\app.exe");
    CHECK(app != NULL, "SysAllocString failed");

    /* 1. Uninitialized garbage stack VARIANTs (invalid vt 0xDEAD & bogus BSTR ptr, plus VT_ERROR/DISP_E_PARAMNOTFOUND)
     *    passed via VT_BYREF|VT_VARIANT to required [out] VARIANT* params -> S_OK + VT_BOOL written back. */
    {
        VARIANT out_allowed, out_restricted;
        memset(&out_allowed, 0xCC, sizeof(out_allowed));
        out_allowed.vt = 0xDEAD;
        memset(&out_restricted, 0xCC, sizeof(out_restricted));
        out_restricted.vt = VT_ERROR;
        out_restricted.scode = DISP_E_PARAMNOTFOUND;

        VARIANT args[7];
        setup_isportallowed_args(args, app, &out_allowed, &out_restricted);
        DISPPARAMS dp = { args, NULL, 7, 0 };
        EXCEPINFO ei;
        memset(&ei, 0, sizeof(ei));
        hr = IDispatch_Invoke(disp, 4, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, NULL, &ei, NULL);
        CHECK(hr == S_OK, "IsPortAllowed with garbage [out] VARIANTs returned 0x%08lx (scode=0x%08lx)",
              (unsigned long)hr, (unsigned long)ei.scode);
        CHECK(out_allowed.vt == VT_BOOL, "out_allowed.vt expected VT_BOOL, got 0x%x", out_allowed.vt);
        CHECK(out_restricted.vt == VT_BOOL, "out_restricted.vt expected VT_BOOL, got 0x%x", out_restricted.vt);
    }

    /* 2. NULL pvarVal on [out] VARIANT* -> DISP_E_EXCEPTION with ei.scode == E_POINTER. */
    {
        VARIANT out_restricted;
        VariantInit(&out_restricted);
        VARIANT args[7];
        setup_isportallowed_args(args, app, NULL, &out_restricted);
        DISPPARAMS dp = { args, NULL, 7, 0 };
        EXCEPINFO ei;
        memset(&ei, 0, sizeof(ei));
        hr = IDispatch_Invoke(disp, 4, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, NULL, &ei, NULL);
        CHECK(hr == DISP_E_EXCEPTION && ei.scode == E_POINTER,
              "IsPortAllowed with NULL [out] expected DISP_E_EXCEPTION/E_POINTER, got hr=0x%08lx scode=0x%08lx",
              (unsigned long)hr, (unsigned long)ei.scode);
    }

    /* 3. PAGE_READONLY pvarVal on [out] VARIANT* -> DISP_E_EXCEPTION with ei.scode == E_POINTER (no crash!). */
    {
        VARIANT *ro_var = (VARIANT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro_var != NULL, "VirtualAlloc(4096) failed");
        if (ro_var) {
            VariantInit(ro_var);
            DWORD old_prot = 0;
            CHECK(VirtualProtect(ro_var, 4096, PAGE_READONLY, &old_prot), "VirtualProtect(PAGE_READONLY) failed");

            VARIANT out_restricted;
            VariantInit(&out_restricted);
            VARIANT args[7];
            setup_isportallowed_args(args, app, ro_var, &out_restricted);
            DISPPARAMS dp = { args, NULL, 7, 0 };
            EXCEPINFO ei;
            memset(&ei, 0, sizeof(ei));
            hr = IDispatch_Invoke(disp, 4, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, NULL, &ei, NULL);
            CHECK(hr == DISP_E_EXCEPTION && ei.scode == E_POINTER,
                  "IsPortAllowed with PAGE_READONLY [out] expected DISP_E_EXCEPTION/E_POINTER, got hr=0x%08lx scode=0x%08lx",
                  (unsigned long)hr, (unsigned long)ei.scode);

            VirtualFree(ro_var, 0, MEM_RELEASE);
        }
    }

    /* 4. Bogus unmapped non-null pvarVal on [out] VARIANT* -> E_POINTER (no crash!). */
    {
        VARIANT out_restricted;
        VariantInit(&out_restricted);
        VARIANT args[7];
        setup_isportallowed_args(args, app, (VARIANT *)(ULONG_PTR)0x1000, &out_restricted);
        DISPPARAMS dp = { args, NULL, 7, 0 };
        UINT argerr = 0xDEADu;
        hr = IDispatch_Invoke(disp, 4, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, NULL, NULL, &argerr);
        CHECK(hr == E_POINTER && argerr == 1u,
              "IsPortAllowed with bad pvarVal expected E_POINTER/argerr=1, got hr=0x%08lx argerr=%u",
              (unsigned long)hr, argerr);
    }

    SysFreeString(app);
    IDispatch_Release(disp);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed: 0x%08lx", (unsigned long)hr);

    test_webbrowser_invoke();
    test_netfwmgr_out_variants();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_P4STORY_DISP_BYREF_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_P4STORY_DISP_BYREF_1440 OK\n");
    return 0;
}
