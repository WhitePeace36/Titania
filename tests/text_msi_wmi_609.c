/*
 * Regression tests for Topic 609 Wine conformance crashes in dwrite, riched20, msi, and wbemprox:
 *  1. dwrite:analyzer - CreateNumberSubstitution(NONE, NULL/dummy)
 *  2. dwrite:font     - IDWriteGdiInterop::CreateBitmapRenderTarget & CreateFontFaceFromHdc
 *  3. dwrite:layout   - CreateGdiCompatibleTextLayout with singular transforms & <=0 pixelsPerDip
 *  4. riched20:editor - EM_GETOLEINTERFACE, GetClientSite, InsertObject, EM_SELECTIONTYPE
 *  5. riched20:richole- IRichEditOle, ITextDocument/ITextDocument2Old, ITypeInfo, ITextSelection,
 *                       ITextRange, ITextFont, ITextPara, safe detachment on DestroyWindow
 *  6. riched20:txtsrv - windowless CreateTextServices -> IRichEditOle::GetClientSite & InsertObject -> TxGetText
 *  7. msi:db          - empty MsiOpenDatabaseW(MSIDBOPEN_CREATE) + MsiDatabaseCommit has 3 streams (no _Columns)
 *  8. msi:action      - custom action DLL exception caught by SEH (ERROR_INSTALL_FAILURE / continue flag -> ERROR_SUCCESS)
 *  9. wbemprox:query  - ExecQuery(WBEM_FLAG_RETURN_IMMEDIATELY) on invalid class + Win32_LocalTime + storage/default ns
 * 10. wbemprox:services - IWbemServices::QueryInterface(IID_IClientSecurity) distinct pointer & shared refcount
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleidl.h>
#include <richedit.h>
#include <richole.h>
#include <tom.h>
#include <dwrite_1.h>
#include <wbemcli.h>
#include <msi.h>
#include <msiquery.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond) do { if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); g_fail++; } } while (0)

static const GUID MY_GUID_NULL = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
DEFINE_GUID(MY_IID_ITextDocument,     0x8cc497c0, 0xa1df, 0x11ce, 0x80, 0x98, 0x00, 0xaa, 0x00, 0x47, 0xbe, 0x5d);
DEFINE_GUID(MY_IID_ITextDocument2Old, 0x01c25500, 0x4268, 0x11d1, 0x88, 0x3a, 0x3c, 0x8b, 0x00, 0xc1, 0x00, 0x00);
DEFINE_GUID(MY_IID_ITextSelection,    0x8cc497c1, 0xa1df, 0x11ce, 0x80, 0x98, 0x00, 0xaa, 0x00, 0x47, 0xbe, 0x5d);
DEFINE_GUID(MY_IID_ITextRange,        0x8cc497c2, 0xa1df, 0x11ce, 0x80, 0x98, 0x00, 0xaa, 0x00, 0x47, 0xbe, 0x5d);
DEFINE_GUID(MY_IID_ITextFont,         0x8cc497c3, 0xa1df, 0x11ce, 0x80, 0x98, 0x00, 0xaa, 0x00, 0x47, 0xbe, 0x5d);
DEFINE_GUID(MY_IID_ITextPara,         0x8cc497c4, 0xa1df, 0x11ce, 0x80, 0x98, 0x00, 0xaa, 0x00, 0x47, 0xbe, 0x5d);

/* ------------------------------------------------------------------ 1-3: DirectWrite */

static void test_dwrite(void)
{
    IDWriteFactory *factory = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, &IID_IDWriteFactory, (IUnknown **)&factory);
    CHECK(hr == S_OK && factory != NULL);
    if (!factory) return;

    /* 1. dwrite:analyzer - CreateNumberSubstitution(NONE, NULL / dummy) */
    IDWriteNumberSubstitution *subst = NULL;
    hr = IDWriteFactory_CreateNumberSubstitution(factory, DWRITE_NUMBER_SUBSTITUTION_METHOD_NONE, NULL, FALSE, &subst);
    CHECK(hr == S_OK && subst != NULL);
    if (subst) IDWriteNumberSubstitution_Release(subst);

    subst = NULL;
    hr = IDWriteFactory_CreateNumberSubstitution(factory, DWRITE_NUMBER_SUBSTITUTION_METHOD_NONE, L"dummy", FALSE, &subst);
    CHECK(hr == S_OK && subst != NULL);
    if (subst) IDWriteNumberSubstitution_Release(subst);

    subst = (void *)0xdeadbeef;
    hr = IDWriteFactory_CreateNumberSubstitution(factory, DWRITE_NUMBER_SUBSTITUTION_METHOD_TRADITIONAL, NULL, FALSE, &subst);
    CHECK(hr == E_INVALIDARG && subst == NULL);
    hr = IDWriteFactory_CreateNumberSubstitution(factory, DWRITE_NUMBER_SUBSTITUTION_METHOD_TRADITIONAL, L"dummy", FALSE, &subst);
    CHECK(hr == E_INVALIDARG && subst == NULL);
    hr = IDWriteFactory_CreateNumberSubstitution(factory, (DWRITE_NUMBER_SUBSTITUTION_METHOD)99, NULL, FALSE, &subst);
    CHECK(hr == E_INVALIDARG && subst == NULL);

    /* 3. dwrite:layout - CreateGdiCompatibleTextLayout with singular transforms & <=0 ppdip */
    IDWriteTextFormat *fmt = NULL;
    hr = IDWriteFactory_CreateTextFormat(factory, L"Tahoma", NULL, DWRITE_FONT_WEIGHT_NORMAL,
                                         DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 12.0f, L"en-us", &fmt);
    CHECK(hr == S_OK && fmt != NULL);
    if (fmt) {
        static const DWRITE_MATRIX singular[] = {
            { 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f },
            { 1.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f },
            { 1.0f, 2.0f, 0.5f, 1.0f, 0.0f, 0.0f },
        };
        IDWriteTextLayout *layout = NULL;
        hr = IDWriteFactory_CreateGdiCompatibleTextLayout(factory, L"abc", 3, fmt, 100.0f, 100.0f, -1.0f, NULL, FALSE, &layout);
        CHECK(hr == S_OK && layout != NULL);
        if (layout) IDWriteTextLayout_Release(layout);
        for (size_t i = 0; i < sizeof(singular) / sizeof(singular[0]); i++) {
            layout = NULL;
            hr = IDWriteFactory_CreateGdiCompatibleTextLayout(factory, L"abc", 3, fmt, 100.0f, 100.0f, 1.0f, &singular[i], FALSE, &layout);
            CHECK(hr == S_OK && layout != NULL);
            if (layout) IDWriteTextLayout_Release(layout);
        }
        IDWriteTextFormat_Release(fmt);
    }

    /* 2. dwrite:font - CreateBitmapRenderTarget & CreateFontFaceFromHdc */
    IDWriteGdiInterop *interop = NULL;
    hr = IDWriteFactory_GetGdiInterop(factory, &interop);
    CHECK(hr == S_OK && interop != NULL);
    if (interop) {
        IDWriteBitmapRenderTarget *rt = NULL;
        hr = IDWriteGdiInterop_CreateBitmapRenderTarget(interop, NULL, 0, 0, &rt);
        CHECK(hr == S_OK && rt != NULL);
        if (rt) {
            SIZE sz = { -1, -1 };
            CHECK(IDWriteBitmapRenderTarget_GetSize(rt, &sz) == S_OK && sz.cx == 0 && sz.cy == 0);
            HDC hdc = IDWriteBitmapRenderTarget_GetMemoryDC(rt);
            CHECK(hdc != NULL && GetGraphicsMode(hdc) == GM_ADVANCED);
            HBITMAP hbm0 = GetCurrentObject(hdc, OBJ_BITMAP);
            DIBSECTION ds;
            CHECK(hbm0 != NULL && GetObjectW(hbm0, sizeof(ds), &ds) == sizeof(BITMAP) && ds.dsBm.bmBitsPixel == 1 && !ds.dsBm.bmBits);

            CHECK(IDWriteBitmapRenderTarget_Resize(rt, 10, 5) == S_OK);
            CHECK(IDWriteBitmapRenderTarget_GetSize(rt, &sz) == S_OK && sz.cx == 10 && sz.cy == 5);
            HBITMAP hbm1 = GetCurrentObject(hdc, OBJ_BITMAP);
            CHECK(GetObjectW(hbm1, sizeof(ds), &ds) == sizeof(ds) && ds.dsBm.bmWidth == 10 && ds.dsBm.bmHeight == 5 && ds.dsBm.bmBitsPixel == 32 && ds.dsBm.bmBits != NULL);
            CHECK(IDWriteBitmapRenderTarget_Resize(rt, 10, 5) == S_OK && GetCurrentObject(hdc, OBJ_BITMAP) == hbm1);

            CHECK(IDWriteBitmapRenderTarget_SetPixelsPerDip(rt, 0.0f) == E_INVALIDARG);
            CHECK(IDWriteBitmapRenderTarget_SetPixelsPerDip(rt, -1.0f) == E_INVALIDARG);
            CHECK(IDWriteBitmapRenderTarget_SetPixelsPerDip(rt, 2.0f) == S_OK);
            CHECK(IDWriteBitmapRenderTarget_GetPixelsPerDip(rt) == 2.0f);

            DWRITE_MATRIX m = { 2.0f, 0.0f, 0.0f, 3.0f, 1.0f, 2.0f }, m2 = { 0 };
            CHECK(IDWriteBitmapRenderTarget_SetCurrentTransform(rt, &m) == S_OK);
            CHECK(IDWriteBitmapRenderTarget_GetCurrentTransform(rt, &m2) == S_OK && m2.m11 == 2.0f && m2.m22 == 3.0f);
            CHECK(IDWriteBitmapRenderTarget_SetCurrentTransform(rt, NULL) == S_OK);
            CHECK(IDWriteBitmapRenderTarget_GetCurrentTransform(rt, &m2) == S_OK && m2.m11 == 1.0f && m2.m22 == 1.0f);

            IDWriteBitmapRenderTarget1 *rt1 = NULL;
            CHECK(IDWriteBitmapRenderTarget_QueryInterface(rt, &IID_IDWriteBitmapRenderTarget1, (void **)&rt1) == S_OK && rt1 != NULL);
            if (rt1) {
                CHECK(IDWriteBitmapRenderTarget1_GetTextAntialiasMode(rt1) == DWRITE_TEXT_ANTIALIAS_MODE_CLEARTYPE);
                CHECK(IDWriteBitmapRenderTarget1_SetTextAntialiasMode(rt1, DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE + 1) == E_INVALIDARG);
                CHECK(IDWriteBitmapRenderTarget1_SetTextAntialiasMode(rt1, DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE) == S_OK);
                CHECK(IDWriteBitmapRenderTarget1_GetTextAntialiasMode(rt1) == DWRITE_TEXT_ANTIALIAS_MODE_GRAYSCALE);
                IDWriteBitmapRenderTarget1_Release(rt1);
            }

            /* Zero-sized DrawGlyphRun returns S_OK early even with NULL params */
            CHECK(IDWriteBitmapRenderTarget_Resize(rt, 0, 5) == S_OK);
            DWRITE_GLYPH_RUN dummy_run;
            memset(&dummy_run, 0, sizeof(dummy_run));
            CHECK(IDWriteBitmapRenderTarget_DrawGlyphRun(rt, 0.0f, 0.0f, DWRITE_MEASURING_MODE_NATURAL, &dummy_run, NULL, 0, NULL) == S_OK);
            IDWriteBitmapRenderTarget_Release(rt);
        }

        IDWriteFontFace *ff = (void *)0xdeadbeef;
        CHECK(IDWriteGdiInterop_CreateFontFaceFromHdc(interop, NULL, &ff) == E_INVALIDARG && ff == NULL);
        ff = (void *)0xdeadbeef;
        CHECK(IDWriteGdiInterop_CreateFontFaceFromHdc(interop, (HDC)(ULONG_PTR)0xdeadbeef, &ff) == E_FAIL && ff == NULL);

        HDC dc = CreateCompatibleDC(NULL);
        LOGFONTW lf;
        memset(&lf, 0, sizeof(lf));
        lf.lfHeight = 12;
        lf.lfWeight = FW_NORMAL;
        lstrcpyW(lf.lfFaceName, L"Tahoma");
        HFONT hf = CreateFontIndirectW(&lf);
        HGDIOBJ old = SelectObject(dc, hf);
        ff = NULL;
        hr = IDWriteGdiInterop_CreateFontFaceFromHdc(interop, dc, &ff);
        CHECK(hr == S_OK && ff != NULL);
        if (ff) {
            UINT32 cnt = 1;
            IDWriteFontFile *file = NULL;
            CHECK(IDWriteFontFace_GetFiles(ff, &cnt, &file) == S_OK && file != NULL);
            if (file) IDWriteFontFile_Release(file);
            IDWriteFontFace_Release(ff);
        }
        SelectObject(dc, old);
        DeleteObject(hf);
        DeleteDC(dc);
        IDWriteGdiInterop_Release(interop);
    }
    IDWriteFactory_Release(factory);
}

/* ------------------------------------------------------------------ 4-6: RichEdit OLE / TOM */

static void test_richedit(void)
{
    HMODULE hm = LoadLibraryA("riched20.dll");
    CHECK(hm != NULL);
    if (!hm) return;

    HWND hwnd = CreateWindowExW(0, L"RichEdit20W", L"", WS_POPUP | ES_MULTILINE, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL);
    if (hwnd) {
        SendMessageA(hwnd, WM_SETTEXT, 0, (LPARAM)"abcdefg");

        IRichEditOle *reole = NULL, *reole2 = NULL;
        CHECK(SendMessageA(hwnd, EM_GETOLEINTERFACE, 0, (LPARAM)&reole) == 1 && reole != NULL);
        CHECK(SendMessageA(hwnd, EM_GETOLEINTERFACE, 0, (LPARAM)&reole2) == 1 && reole2 == reole);
        if (reole2) reole2->lpVtbl->Release(reole2);

        if (reole) {
            /* Client site & IOleWindow / IOleInPlaceSite */
            IOleClientSite *site = NULL;
            CHECK(reole->lpVtbl->GetClientSite(reole, &site) == S_OK && site != NULL);
            if (site) {
                IOleWindow *ow = NULL;
                HWND w = NULL;
                CHECK(IOleClientSite_QueryInterface(site, &IID_IOleWindow, (void **)&ow) == S_OK && ow != NULL);
                if (ow) {
                    CHECK(IOleWindow_GetWindow(ow, &w) == S_OK && w == hwnd);
                    IOleWindow_Release(ow);
                }
                /* InsertObject + EM_SELECTIONTYPE */
                SendMessageA(hwnd, EM_SETSEL, 0, 1);
                REOBJECT reo;
                memset(&reo, 0, sizeof(reo));
                reo.cbStruct = sizeof(reo);
                reo.cp = REO_CP_SELECTION;
                reo.polesite = site;
                reo.dvaspect = DVASPECT_CONTENT;
                reo.dwUser = 42;
                CHECK(reole->lpVtbl->InsertObject(reole, &reo) == S_OK);
                CHECK(reole->lpVtbl->GetObjectCount(reole) == 1);
                SendMessageA(hwnd, EM_SETSEL, 0, 1);
                CHECK(SendMessageA(hwnd, EM_SELECTIONTYPE, 0, 0) == SEL_OBJECT);
                SendMessageA(hwnd, EM_SETSEL, 0, 2);
                CHECK(SendMessageA(hwnd, EM_SELECTIONTYPE, 0, 0) == (SEL_TEXT | SEL_OBJECT));
                SendMessageA(hwnd, EM_SETSEL, 0, 3);
                CHECK(SendMessageA(hwnd, EM_SELECTIONTYPE, 0, 0) == (SEL_TEXT | SEL_MULTICHAR | SEL_OBJECT));

                REOBJECT got;
                memset(&got, 0, sizeof(got));
                got.cbStruct = sizeof(got);
                CHECK(reole->lpVtbl->GetObject(reole, 0, &got, REO_GETOBJ_NO_INTERFACES) == S_OK && got.dwUser == 42 && got.cp == 0);
                IOleClientSite_Release(site);
            }

            /* ITextDocument + ITypeInfo + ITextSelection + ITextRange + detachment */
            ITextDocument *doc = NULL;
            CHECK(reole->lpVtbl->QueryInterface(reole, &MY_IID_ITextDocument, (void **)&doc) == S_OK && doc != NULL);
            IUnknown *doc2 = NULL;
            CHECK(reole->lpVtbl->QueryInterface(reole, &MY_IID_ITextDocument2Old, (void **)&doc2) == S_OK && doc2 != NULL);
            if (doc2) IUnknown_Release(doc2);

            ITextRange *range = NULL;
            if (doc) {
                UINT tic = 0;
                ITypeInfo *ti = NULL;
                TYPEATTR *ta = NULL;
                CHECK(ITextDocument_GetTypeInfoCount(doc, &tic) == S_OK && tic == 1);
                CHECK(ITextDocument_GetTypeInfo(doc, 0, LOCALE_SYSTEM_DEFAULT, &ti) == S_OK && ti != NULL);
                if (ti) {
                    CHECK(ITypeInfo_GetTypeAttr(ti, &ta) == S_OK && ta != NULL && IsEqualGUID(&ta->guid, &MY_IID_ITextDocument));
                    if (ta) ITypeInfo_ReleaseTypeAttr(ti, ta);
                    ITypeInfo_Release(ti);
                }

                ITextSelection *sel1 = NULL, *sel2 = NULL;
                CHECK(ITextDocument_GetSelection(doc, NULL) == E_INVALIDARG);
                CHECK(ITextDocument_GetSelection(doc, &sel1) == S_OK && sel1 != NULL);
                CHECK(ITextDocument_GetSelection(doc, &sel2) == S_OK && sel2 == sel1);
                if (sel2) ITextSelection_Release(sel2);
                if (sel1) ITextSelection_Release(sel1);

                CHECK(ITextDocument_Range(doc, 1, 4, &range) == S_OK && range != NULL);
                if (range) {
                    BSTR txt = NULL;
                    CHECK(ITextRange_GetText(range, &txt) == S_OK && txt != NULL && wcscmp(txt, L"bcd") == 0);
                    if (txt) SysFreeString(txt);

                    ITextFont *font = NULL;
                    CHECK(ITextRange_GetFont(range, &font) == S_OK && font != NULL);
                    if (font) ITextFont_Release(font);

                    ITextPara *para = NULL;
                    CHECK(ITextRange_GetPara(range, &para) == S_OK && para != NULL);
                    if (para) ITextPara_Release(para);

                    WCHAR text_name[] = L"Text";
                    WCHAR *nm = text_name;
                    DISPID id = 99;
                    CHECK(ITextRange_GetIDsOfNames(range, &MY_GUID_NULL, &nm, 1, LOCALE_USER_DEFAULT, &id) == S_OK && id == DISPID_VALUE);
                }
                ITextDocument_Release(doc);
            }
            reole->lpVtbl->Release(reole);

            /* Destroy window while range is still held: must detach cleanly (CO_E_RELEASED, no UAF) */
            DestroyWindow(hwnd);
            if (range) {
                LONG st = 0;
                UINT tic = 0;
                CHECK(ITextRange_GetStart(range, &st) == CO_E_RELEASED);
                CHECK(ITextRange_GetTypeInfoCount(range, &tic) == S_OK && tic == 1);
                ITextRange_Release(range);
            }
        } else {
            DestroyWindow(hwnd);
        }
    }
    FreeLibrary(hm);
}

/* ------------------------------------------------------------------ 7: MSI empty database commit */

static void test_msi_default_db(void)
{
    HMODULE hm = LoadLibraryA("msi.dll");
    CHECK(hm != NULL);
    if (!hm) return;

    typedef UINT (WINAPI *pMsiOpenDatabaseW)(LPCWSTR, LPCWSTR, MSIHANDLE *);
    typedef UINT (WINAPI *pMsiDatabaseCommit)(MSIHANDLE);
    typedef UINT (WINAPI *pMsiCloseHandle)(MSIHANDLE);
    pMsiOpenDatabaseW open_db = (pMsiOpenDatabaseW)(void *)GetProcAddress(hm, "MsiOpenDatabaseW");
    pMsiDatabaseCommit commit_db = (pMsiDatabaseCommit)(void *)GetProcAddress(hm, "MsiDatabaseCommit");
    pMsiCloseHandle close_h = (pMsiCloseHandle)(void *)GetProcAddress(hm, "MsiCloseHandle");
    CHECK(open_db && commit_db && close_h);
    if (!open_db || !commit_db || !close_h) { FreeLibrary(hm); return; }

    WCHAR tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(path, L"%s\\tt_609_empty_%lu.msi", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileW(path);

    MSIHANDLE hdb = 0;
    CHECK(open_db(path, (LPCWSTR)(ULONG_PTR)3 /* MSIDBOPEN_CREATE */, &hdb) == ERROR_SUCCESS && hdb != 0);
    if (hdb) {
        CHECK(commit_db(hdb) == ERROR_SUCCESS);
        CHECK(close_h(hdb) == ERROR_SUCCESS);
    }

    IStorage *stg = NULL;
    CHECK(StgOpenStorage(path, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg) == S_OK && stg != NULL);
    if (stg) {
        static const WCHAR s_tables[] = { 0x4840, 0x3f7f, 0x4164, 0x422f, 0x4836, 0 };
        static const WCHAR s_strdata[] = { 0x4840, 0x3f3f, 0x4577, 0x446c, 0x3b6a, 0x45e4, 0x4824, 0 };
        static const WCHAR s_strpool[] = { 0x4840, 0x3f3f, 0x4577, 0x446c, 0x3e6a, 0x44b2, 0x482f, 0 };
        static const WCHAR *expected_names[3] = { s_tables, s_strdata, s_strpool };
        static const DWORD expected_sizes[3] = { 0, 0, 4 };

        IEnumSTATSTG *en = NULL;
        CHECK(IStorage_EnumElements(stg, 0, NULL, 0, &en) == S_OK && en != NULL);
        if (en) {
            ULONG n = 0, got = 0;
            STATSTG st;
            while (IEnumSTATSTG_Next(en, 1, &st, &got) == S_OK && got == 1) {
                CHECK(n < 3);
                if (n < 3) {
                    CHECK(lstrcmpW(st.pwcsName, expected_names[n]) == 0);
                    IStream *stm = NULL;
                    CHECK(IStorage_OpenStream(stg, st.pwcsName, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm) == S_OK && stm != NULL);
                    if (stm) {
                        BYTE buf[16];
                        ULONG rd = 0;
                        CHECK(IStream_Read(stm, buf, sizeof(buf), &rd) == S_OK && rd == expected_sizes[n]);
                        IStream_Release(stm);
                    }
                }
                CoTaskMemFree(st.pwcsName);
                n++;
            }
            CHECK(n == 3);
            IEnumSTATSTG_Release(en);
        }
        IStorage_Release(stg);
    }
    DeleteFileW(path);
    FreeLibrary(hm);
}

/* ------------------------------------------------------------------ 9-10: WMI / wbemprox */

static void test_wmi(void)
{
    IWbemLocator *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL);
    if (!loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices *svc = NULL;
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    CHECK(hr == S_OK && svc != NULL);
    SysFreeString(ns);

    if (svc) {
        /* 10. wbemprox:services - IClientSecurity distinct pointer & shared refcount */
        IClientSecurity *sec = NULL;
        hr = IWbemServices_QueryInterface(svc, &IID_IClientSecurity, (void **)&sec);
        CHECK(hr == S_OK && sec != NULL && (void *)sec != (void *)svc);
        if (sec) {
            DWORD authn = 0;
            CHECK(IClientSecurity_QueryBlanket(sec, (IUnknown *)svc, &authn, NULL, NULL, NULL, NULL, NULL, NULL) == S_OK);
            CHECK(IClientSecurity_SetBlanket(sec, (IUnknown *)svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL,
                                             RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE) == S_OK);
            CHECK(IClientSecurity_Release(sec) == 1);
        }

        /* 9. wbemprox:query - semi-sync ExecQuery on invalid class returns S_OK + deferred error on Next */
        BSTR wql = SysAllocString(L"WQL");
        BSTR badq = SysAllocString(L"SELECT * FROM Win32_Dummy");
        IEnumWbemClassObject *en = NULL;
        hr = IWbemServices_ExecQuery(svc, wql, badq, WBEM_FLAG_RETURN_IMMEDIATELY | WBEM_FLAG_FORWARD_ONLY, NULL, &en);
        CHECK(hr == S_OK && en != NULL);
        if (en) {
            IWbemClassObject *obj = (IWbemClassObject *)(ULONG_PTR)0xdeadbeef;
            ULONG cnt = 1;
            hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &cnt);
            CHECK(hr == (HRESULT)WBEM_E_INVALID_CLASS && cnt == 0 && obj == (IWbemClassObject *)(ULONG_PTR)0xdeadbeef);
            IEnumWbemClassObject_Release(en);
        }
        SysFreeString(badq);

        /* Win32_LocalTime returns a valid instance */
        BSTR ltq = SysAllocString(L"SELECT * FROM Win32_LocalTime");
        en = NULL;
        hr = IWbemServices_ExecQuery(svc, wql, ltq, 0, NULL, &en);
        CHECK(hr == S_OK && en != NULL);
        if (en) {
            IWbemClassObject *obj = NULL;
            ULONG cnt = 0;
            CHECK(IEnumWbemClassObject_Next(en, 10000, 1, &obj, &cnt) == S_OK && cnt == 1 && obj != NULL);
            if (obj) {
                VARIANT v;
                VariantInit(&v);
                CHECK(IWbemClassObject_Get(obj, L"Year", 0, &v, NULL, NULL) == S_OK && V_VT(&v) == VT_I4 && V_I4(&v) >= 2020);
                VariantClear(&v);
                IWbemClassObject_Release(obj);
            }
            IEnumWbemClassObject_Release(en);
        }
        SysFreeString(ltq);
        SysFreeString(wql);
        CHECK(IWbemServices_Release(svc) == 0);
    }

    /* ROOT\DEFAULT and ROOT\Microsoft\Windows\Storage namespaces */
    BSTR ns_def = SysAllocString(L"ROOT\\DEFAULT");
    svc = NULL;
    CHECK(IWbemLocator_ConnectServer(loc, ns_def, NULL, NULL, NULL, 0, NULL, NULL, &svc) == S_OK && svc != NULL);
    if (svc) IWbemServices_Release(svc);
    SysFreeString(ns_def);

    BSTR ns_st = SysAllocString(L"ROOT\\Microsoft\\Windows\\Storage");
    svc = NULL;
    CHECK(IWbemLocator_ConnectServer(loc, ns_st, NULL, NULL, NULL, 0, NULL, NULL, &svc) == S_OK && svc != NULL);
    if (svc) {
        BSTR wql = SysAllocString(L"WQL"), q = SysAllocString(L"SELECT * FROM MSFT_PhysicalDisk");
        IEnumWbemClassObject *en = NULL;
        CHECK(IWbemServices_ExecQuery(svc, wql, q, 0, NULL, &en) == S_OK && en != NULL);
        if (en) IEnumWbemClassObject_Release(en);
        SysFreeString(q); SysFreeString(wql);
        IWbemServices_Release(svc);
    }
    SysFreeString(ns_st);

    IWbemLocator_Release(loc);
}

int main(void)
{
    CoInitialize(NULL);
    test_dwrite();
    test_richedit();
    test_msi_default_db();
    test_wmi();
    CoUninitialize();
    if (g_fail) {
        printf("TEXT_MSI_WMI_609 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEXT_MSI_WMI_609 OK\n");
    return 0;
}
