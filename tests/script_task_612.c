/*
 * Regression tests for topic 612 (Wine conformance crash sweep: xmllite, mstask, scrrun, jscript, vbscript):
 *   1. xmllite: invalid XML 1.0 char ref rejection (&#xfffe;, &#0;, &#a;, &#12a;, &#xg;, &#x12g;, < in attr)
 *               and deferred invalid writer encoding errors (CreateXmlWriterOutputWithEncodingName/CodePage)
 *   2. mstask:  ITask IPersistFile (COM identity, IsDirty, GetClassID, GetCurFile, Load, Save),
 *               deferred registration in NewWorkItem vs AddWorkItem/Save, invalid extension rejection,
 *               Activate untouched out-param on ERROR_FILE_NOT_FOUND, IEnumWorkItems::Next validation
 *   3. scrrun:  IProvideClassInfo + COM identity + TYPEATTR.guid on Dictionary, FileSystemObject, Folder, Drives
 *   4. jscript: IDispatchEx on GetScriptDispatch & ParseProcedureText, IVariantChangeType,
 *               ITypeInfo/ITypeComp snapshot, new Date()/Object/IIFE evaluation & closed-engine E_UNEXPECTED
 *   5. vbscript: ParseProcedureText(NULL) & BOM rejection, IDispatchEx, ITypeInfo/ITypeComp,
 *               Option Explicit & Err.Raise IActiveScriptError delivery
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <olectl.h>
#include <initguid.h>
#include <dispex.h>
#include <activscp.h>
#include <xmllite.h>
#include <mstask.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s\n", __LINE__, (msg)); \
        g_fails++; \
    } \
} while (0)

static const GUID kCLSID_Dictionary       = { 0xEE09B103, 0x97E0, 0x11CF, { 0x97, 0x8F, 0x00, 0xA0, 0x24, 0x63, 0xE0, 0x6F } };
static const GUID kCLSID_FileSystemObject = { 0x0D43FE01, 0xF093, 0x11CF, { 0x89, 0x40, 0x00, 0xA0, 0xC9, 0x05, 0x42, 0x28 } };
static const GUID kCLSID_Folder           = { 0xC7C3F5B3, 0x88A3, 0x11D0, { 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0 } };
static const GUID kCLSID_Drives           = { 0xC7C3F5B2, 0x88A3, 0x11D0, { 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0 } };
static const GUID kCLSID_JScript          = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } };
static const GUID kCLSID_VBScript         = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } };
static const GUID kIID_IVariantChangeType = { 0xA6EF9862, 0xC720, 0x11D0, { 0x93, 0x37, 0x00, 0xA0, 0xC9, 0x0D, 0xCA, 0xA9 } };
static const GUID kIID_IScriptTypeInfo    = { 0xC59C6B12, 0xF6C1, 0x11CF, { 0x88, 0x35, 0x00, 0xA0, 0xC9, 0x11, 0xE8, 0xB2 } };

#ifdef _WIN64
#define ASP_InitNew IActiveScriptParse64_InitNew
#define ASP_ParseScriptText IActiveScriptParse64_ParseScriptText
#define ASP_Release IActiveScriptParse64_Release
#define ASPP2_ParseProcedureText IActiveScriptParseProcedure2_64_ParseProcedureText
#define ASPP2_Release IActiveScriptParseProcedure2_64_Release
#else
#define ASP_InitNew IActiveScriptParse32_InitNew
#define ASP_ParseScriptText IActiveScriptParse32_ParseScriptText
#define ASP_Release IActiveScriptParse32_Release
#define ASPP2_ParseProcedureText IActiveScriptParseProcedure2_32_ParseProcedureText
#define ASPP2_Release IActiveScriptParseProcedure2_32_Release
#endif

/* ================================================================== 1. xmllite */

static IStream *make_mem_stream(const char *s)
{
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, strlen(s));
    if (!hg) return NULL;
    void *p = GlobalLock(hg);
    memcpy(p, s, strlen(s));
    GlobalUnlock(hg);
    IStream *stm = NULL;
    if (FAILED(CreateStreamOnHGlobal(hg, TRUE, &stm))) {
        GlobalFree(hg);
        return NULL;
    }
    return stm;
}

static void test_xmllite(void)
{
    HMODULE h = LoadLibraryA("xmllite.dll");
    CHECK(h != NULL, "LoadLibrary(xmllite.dll)");
    if (!h) return;

    HRESULT (WINAPI *pCreateReader)(REFIID, void **, IMalloc *) = (void *)GetProcAddress(h, "CreateXmlReader");
    HRESULT (WINAPI *pCreateWriter)(REFIID, void **, IMalloc *) = (void *)GetProcAddress(h, "CreateXmlWriter");
    HRESULT (WINAPI *pCreateOutName)(IUnknown *, IMalloc *, LPCWSTR, IXmlWriterOutput **) =
        (void *)GetProcAddress(h, "CreateXmlWriterOutputWithEncodingName");
    HRESULT (WINAPI *pCreateOutCp)(IUnknown *, IMalloc *, UINT, IXmlWriterOutput **) =
        (void *)GetProcAddress(h, "CreateXmlWriterOutputWithEncodingCodePage");
    CHECK(pCreateReader && pCreateWriter && pCreateOutName && pCreateOutCp, "xmllite exports");
    if (!pCreateReader || !pCreateWriter || !pCreateOutName || !pCreateOutCp) return;

    IXmlReader *reader = NULL;
    CHECK(pCreateReader(&IID_IXmlReader, (void **)&reader, NULL) == S_OK && reader != NULL, "CreateXmlReader");
    if (reader) {
        static const struct { const char *xml; HRESULT expect; } bad_cases[] = {
            { "<a attr1=\"val&#xfffe;\"/>", (HRESULT)0xC00CEE2B },
            { "<a attr1=\"val&#xffff;\"/>", (HRESULT)0xC00CEE2B },
            { "<a attr1=\"val&#x0;\"/>",    (HRESULT)0xC00CEE2B },
            { "<a attr1=\"val &#a;\"/>",    (HRESULT)0xC00CEE28 },
            { "<a attr1=\"val &#12a;\"/>",  (HRESULT)0xC00CEE22 },
            { "<a attr1=\"val &#xg;\"/>",   (HRESULT)0xC00CEE27 },
            { "<a attr1=\"val &#x12g;\"/>", (HRESULT)0xC00CEE22 },
            { "<a attr1=\"val&#X41;\"/>",    (HRESULT)0xC00CEE28 },
            { "<a attr1=\"attr<value\"/>",  (HRESULT)0xC00CEE26 },
        };
        for (size_t i = 0; i < sizeof(bad_cases) / sizeof(bad_cases[0]); i++) {
            IStream *stm = make_mem_stream(bad_cases[i].xml);
            CHECK(stm != NULL, "make_mem_stream");
            if (stm) {
                CHECK(IXmlReader_SetInput(reader, (IUnknown *)stm) == S_OK, "SetInput");
                HRESULT hr = IXmlReader_Read(reader, NULL);
                CHECK(hr == bad_cases[i].expect, "invalid xml char ref/attr rejected with exact WC_E_*");
                IStream_Release(stm);
            }
        }
        IStream *good = make_mem_stream("<a attr1=\"val&#x20;&#32;\"/>");
        if (good) {
            CHECK(IXmlReader_SetInput(reader, (IUnknown *)good) == S_OK, "SetInput good");
            CHECK(IXmlReader_Read(reader, NULL) == S_OK, "Read good");
            CHECK(IXmlReader_MoveToFirstAttribute(reader) == S_OK, "MoveToFirstAttribute");
            const WCHAR *val = NULL;
            CHECK(IXmlReader_GetValue(reader, &val, NULL) == S_OK && val && wcscmp(val, L"val  ") == 0,
                  "valid char refs decoded");
            IStream_Release(good);
        }
        IXmlReader_Release(reader);
    }

    IXmlWriter *writer = NULL;
    CHECK(pCreateWriter(&IID_IXmlWriter, (void **)&writer, NULL) == S_OK && writer != NULL, "CreateXmlWriter");
    if (writer) {
        for (int mode = 0; mode < 2; mode++) {
            IStream *stm = NULL;
            IXmlWriterOutput *out = NULL;
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK, "CreateStreamOnHGlobal");
            HRESULT hr = mode == 0
                ? pCreateOutName((IUnknown *)stm, NULL, L"dummy", &out)
                : pCreateOutCp((IUnknown *)stm, NULL, ~0u, &out);
            CHECK(hr == S_OK && out != NULL, "CreateXmlWriterOutput accepts unknown encoding");
            if (out) {
                CHECK(IXmlWriter_SetOutput(writer, (IUnknown *)out) == S_OK, "SetOutput unknown encoding");
                CHECK(IXmlWriter_WriteStartDocument(writer, XmlStandalone_Yes) == (HRESULT)0xC00CEE02, "WriteStartDocument MX_E_ENCODING");
                CHECK(IXmlWriter_WriteStartElement(writer, NULL, L"a", NULL) == (HRESULT)0xC00CEE02, "WriteStartElement MX_E_ENCODING");
                CHECK(IXmlWriter_WriteString(writer, L"x") == (HRESULT)0xC00CEE02, "WriteString MX_E_ENCODING");
                CHECK(IXmlWriter_Flush(writer) == S_OK, "Flush on invalid encoding returns S_OK");
                STATSTG st;
                memset(&st, 0, sizeof(st));
                CHECK(IStream_Stat(stm, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == 0,
                      "invalid encoding wrote 0 bytes");
                IUnknown_Release(out);
            }
            if (stm) IStream_Release(stm);
        }
        IXmlWriter_Release(writer);
    }
    FreeLibrary(h);
}

/* ================================================================== 2. mstask */

static void test_mstask(void)
{
    ITaskScheduler *sched = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CTaskScheduler, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_ITaskScheduler, (void **)&sched);
    CHECK(hr == S_OK && sched != NULL, "CoCreateInstance(CLSID_CTaskScheduler)");
    if (FAILED(hr) || !sched) return;

    const WCHAR *t1 = L"tt612_task1";
    const WCHAR *t2 = L"tt612_task2";
    ITaskScheduler_Delete(sched, t1);
    ITaskScheduler_Delete(sched, t2);

    CHECK(ITaskScheduler_Delete(sched, L"tt612.ext") == E_INVALIDARG, "Delete rejects .ext");
    ITask *task = NULL, *task2 = NULL;
    CHECK(ITaskScheduler_NewWorkItem(sched, L"tt612.ext", &CLSID_CTask, &IID_ITask, (IUnknown **)&task) == E_INVALIDARG,
          "NewWorkItem rejects .ext");

    CHECK(ITaskScheduler_NewWorkItem(sched, t1, &CLSID_CTask, &IID_ITask, (IUnknown **)&task) == S_OK && task != NULL,
          "NewWorkItem #1");
    CHECK(ITaskScheduler_NewWorkItem(sched, t1, &CLSID_CTask, &IID_ITask, (IUnknown **)&task2) == S_OK && task2 != NULL && task2 != task,
          "NewWorkItem #2 same unsaved name succeeds with distinct ITask");

    /* Activate before Save/AddWorkItem must fail without clobbering *pp */
    ITask *sentinel = (ITask *)(uintptr_t)0xdeadbeef;
    hr = ITaskScheduler_Activate(sched, t1, &IID_ITask, (IUnknown **)&sentinel);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), "Activate unsaved returns ERROR_FILE_NOT_FOUND");
    CHECK(sentinel == (ITask *)(uintptr_t)0xdeadbeef, "Activate error leaves *pp untouched");

    /* IPersistFile on ITask */
    IPersistFile *pf = NULL;
    CHECK(ITask_QueryInterface(task, &IID_IPersistFile, (void **)&pf) == S_OK && pf != NULL, "ITask QI IPersistFile");
    if (pf) {
        IUnknown *u1 = NULL, *u2 = NULL;
        CHECK(ITask_QueryInterface(task, &IID_IUnknown, (void **)&u1) == S_OK, "ITask QI IUnknown");
        CHECK(IPersistFile_QueryInterface(pf, &IID_IUnknown, (void **)&u2) == S_OK, "IPersistFile QI IUnknown");
        CHECK(u1 == u2, "IPersistFile COM identity");
        if (u1) IUnknown_Release(u1);
        if (u2) IUnknown_Release(u2);

        CLSID cid = { 0 };
        CHECK(IPersistFile_GetClassID(pf, &cid) == S_OK && IsEqualCLSID(&cid, &CLSID_CTask), "GetClassID CLSID_CTask");
        CHECK(IPersistFile_IsDirty(pf) == S_FALSE, "IsDirty initially S_FALSE");
        CHECK(ITask_SetComment(task, L"hello") == S_OK, "SetComment");
        CHECK(IPersistFile_IsDirty(pf) == S_OK, "IsDirty S_OK after SetComment");

        WCHAR *cur = NULL;
        CHECK(IPersistFile_GetCurFile(pf, &cur) == S_OK && cur && cur[0], "GetCurFile");
        if (cur) {
            CHECK(IPersistFile_Load(pf, cur, STGM_READ) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND),
                  "Load unsaved curfile returns ERROR_FILE_NOT_FOUND");
            /* Save Copy As (fRemember=FALSE) must not clear IsDirty or register cur_file */
            WCHAR copy_path[MAX_PATH];
            GetTempPathW(MAX_PATH, copy_path);
            wcscat(copy_path, L"tt612_save_copy.job");
            DeleteFileW(copy_path);
            CHECK(IPersistFile_Save(pf, copy_path, FALSE) == S_OK, "Save(copy, FALSE) succeeds");
            CHECK(IPersistFile_IsDirty(pf) == S_OK, "Save(copy, FALSE) keeps IsDirty S_OK");
            DeleteFileW(copy_path);
            CHECK(IPersistFile_Save(pf, NULL, FALSE) == S_OK, "Save(NULL) creates job file");
            CHECK(IPersistFile_IsDirty(pf) == S_FALSE, "IsDirty cleared after Save");
            CHECK(IPersistFile_Load(pf, cur, STGM_READ) == S_OK, "Load after Save returns S_OK");
            CHECK(IPersistFile_Save(pf, cur, FALSE) == HRESULT_FROM_WIN32(ERROR_FILE_EXISTS),
                  "Save(existing_curfile) returns ERROR_FILE_EXISTS");
            CoTaskMemFree(cur);
        }
        /* Wild non-NULL REFIID must fail cleanly with E_INVALIDARG */
        void *bad_out = (void *)(uintptr_t)0xdeadbeef;
        CHECK(ITask_QueryInterface(task, (REFIID)(uintptr_t)0xdeadbeef, &bad_out) == E_INVALIDARG && bad_out == NULL,
              "ITask QI wild REFIID returns E_INVALIDARG");
        IPersistFile_Release(pf);
    }

    ITask *act = NULL;
    CHECK(ITaskScheduler_Activate(sched, t1, &IID_ITask, (IUnknown **)&act) == S_OK && act != NULL, "Activate saved task");
    if (act) ITask_Release(act);

    CHECK(ITaskScheduler_AddWorkItem(sched, t2, (IScheduledWorkItem *)task2) == S_OK, "AddWorkItem t2");
    CHECK(ITaskScheduler_AddWorkItem(sched, t2, (IScheduledWorkItem *)task2) == HRESULT_FROM_WIN32(ERROR_FILE_EXISTS),
          "AddWorkItem duplicate returns ERROR_FILE_EXISTS");

    IEnumWorkItems *en = NULL;
    CHECK(ITaskScheduler_Enum(sched, &en) == S_OK && en != NULL, "Enum");
    if (en) {
        WCHAR **names = (WCHAR **)(uintptr_t)0xdeadbeef;
        ULONG fetched = 0xdeadbeef;
        CHECK(IEnumWorkItems_Next(en, 0, &names, &fetched) == E_INVALIDARG, "Enum Next(0) E_INVALIDARG");
        CHECK(names == (WCHAR **)(uintptr_t)0xdeadbeef && fetched == 0xdeadbeef, "Enum Next(0) untouched");
        CHECK(IEnumWorkItems_Next(en, 2, &names, NULL) == E_INVALIDARG, "Enum Next(2, NULL) E_INVALIDARG");
        names = NULL;
        CHECK(IEnumWorkItems_Next(en, 1, &names, NULL) == S_OK && names && names[0], "Enum Next(1) S_OK");
        if (names) { CoTaskMemFree(names[0]); CoTaskMemFree(names); }
        IEnumWorkItems_Release(en);
    }

    CHECK(ITaskScheduler_Delete(sched, t1) == S_OK, "Delete t1");
    CHECK(ITaskScheduler_Delete(sched, t2) == S_OK, "Delete t2");
    if (task2) ITask_Release(task2);
    if (task) ITask_Release(task);
    ITaskScheduler_Release(sched);
}

/* ================================================================== 3. scrrun */

static void check_provide_class_info(IUnknown *obj, const GUID *expect_clsid, const char *label)
{
    IProvideClassInfo *pci = NULL;
    HRESULT hr = IUnknown_QueryInterface(obj, &IID_IProvideClassInfo, (void **)&pci);
    CHECK(hr == S_OK && pci != NULL, label);
    if (FAILED(hr) || !pci) return;

    ITypeInfo *ti = NULL;
    hr = IProvideClassInfo_GetClassInfo(pci, &ti);
    CHECK(hr == S_OK && ti != NULL, "GetClassInfo");
    if (SUCCEEDED(hr) && ti) {
        TYPEATTR *attr = NULL;
        hr = ITypeInfo_GetTypeAttr(ti, &attr);
        CHECK(hr == S_OK && attr != NULL, "GetTypeAttr");
        if (SUCCEEDED(hr) && attr) {
            CHECK(IsEqualGUID(&attr->guid, expect_clsid), "TYPEATTR.guid matches CLSID");
            ITypeInfo_ReleaseTypeAttr(ti, attr);
        }
        ITypeInfo_Release(ti);
    }
    IUnknown *u1 = NULL, *u2 = NULL;
    CHECK(IUnknown_QueryInterface(obj, &IID_IUnknown, (void **)&u1) == S_OK, "obj QI IUnknown");
    CHECK(IProvideClassInfo_QueryInterface(pci, &IID_IUnknown, (void **)&u2) == S_OK, "pci QI IUnknown");
    CHECK(u1 == u2, "IProvideClassInfo COM identity");
    if (u1) IUnknown_Release(u1);
    if (u2) IUnknown_Release(u2);
    IProvideClassInfo_Release(pci);
}

static void test_scrrun(void)
{
    IDispatch *dict = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_Dictionary, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&dict);
    CHECK(hr == S_OK && dict != NULL, "CoCreateInstance(Dictionary)");
    if (dict) {
        check_provide_class_info((IUnknown *)dict, &kCLSID_Dictionary, "Dictionary IProvideClassInfo");
        IDispatch_Release(dict);
    }

    IDispatch *fso = NULL;
    hr = CoCreateInstance(&kCLSID_FileSystemObject, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&fso);
    CHECK(hr == S_OK && fso != NULL, "CoCreateInstance(FileSystemObject)");
    if (fso) {
        check_provide_class_info((IUnknown *)fso, &kCLSID_FileSystemObject, "FileSystemObject IProvideClassInfo");

        /* Check Drives and Folder sub-objects via IDispatch::Invoke */
        LPOLESTR nm_drives = L"Drives";
        DISPID id = -1;
        if (SUCCEEDED(IDispatch_GetIDsOfNames(fso, &IID_NULL, &nm_drives, 1, 0, &id))) {
            DISPPARAMS dp = { 0 };
            VARIANT v;
            VariantInit(&v);
            if (SUCCEEDED(IDispatch_Invoke(fso, id, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &v, NULL, NULL)) &&
                V_VT(&v) == VT_DISPATCH && V_DISPATCH(&v)) {
                check_provide_class_info((IUnknown *)V_DISPATCH(&v), &kCLSID_Drives, "Drives IProvideClassInfo");
            }
            VariantClear(&v);
        }

        LPOLESTR nm_getfolder = L"GetFolder";
        if (SUCCEEDED(IDispatch_GetIDsOfNames(fso, &IID_NULL, &nm_getfolder, 1, 0, &id))) {
            WCHAR sysdir[MAX_PATH];
            GetSystemDirectoryW(sysdir, MAX_PATH);
            VARIANT arg, v;
            VariantInit(&arg);
            VariantInit(&v);
            V_VT(&arg) = VT_BSTR;
            V_BSTR(&arg) = SysAllocString(sysdir);
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            if (SUCCEEDED(IDispatch_Invoke(fso, id, &IID_NULL, 0, DISPATCH_METHOD, &dp, &v, NULL, NULL)) &&
                V_VT(&v) == VT_DISPATCH && V_DISPATCH(&v)) {
                check_provide_class_info((IUnknown *)V_DISPATCH(&v), &kCLSID_Folder, "Folder IProvideClassInfo");
            }
            VariantClear(&arg);
            VariantClear(&v);
        }
        IDispatch_Release(fso);
    }
}

/* ================================================================== 4 & 5. JScript & VBScript */

static int g_err_count = 0;
static HRESULT g_last_err_scode = S_OK;
static WCHAR g_last_err_desc[256];

static HRESULT WINAPI site_QI(IActiveScriptSite *s, REFIID riid, void **out)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IActiveScriptSite)) {
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI site_AddRef(IActiveScriptSite *s) { (void)s; return 2; }
static ULONG WINAPI site_Release(IActiveScriptSite *s) { (void)s; return 1; }
static HRESULT WINAPI site_GetLCID(IActiveScriptSite *s, LCID *p) { (void)s; *p = LOCALE_USER_DEFAULT; return S_OK; }
static HRESULT WINAPI site_GetItemInfo(IActiveScriptSite *s, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t)
{ (void)s; (void)n; (void)m; if (u) *u = NULL; if (t) *t = NULL; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT WINAPI site_GetDocVersion(IActiveScriptSite *s, BSTR *v) { (void)s; *v = NULL; return E_NOTIMPL; }
static HRESULT WINAPI site_OnTerminate(IActiveScriptSite *s, const VARIANT *r, const EXCEPINFO *e) { (void)s; (void)r; (void)e; return S_OK; }
static HRESULT WINAPI site_OnStateChange(IActiveScriptSite *s, SCRIPTSTATE st) { (void)s; (void)st; return S_OK; }
static HRESULT WINAPI site_OnScriptError(IActiveScriptSite *s, IActiveScriptError *err)
{
    (void)s;
    g_err_count++;
    if (err) {
        EXCEPINFO ei;
        memset(&ei, 0, sizeof(ei));
        if (SUCCEEDED(IActiveScriptError_GetExceptionInfo(err, &ei))) {
            g_last_err_scode = ei.scode;
            g_last_err_desc[0] = 0;
            if (ei.bstrDescription) wcsncpy(g_last_err_desc, ei.bstrDescription, 255);
            SysFreeString(ei.bstrSource);
            SysFreeString(ei.bstrDescription);
            SysFreeString(ei.bstrHelpFile);
        }
    }
    return S_OK;
}
static HRESULT WINAPI site_OnEnter(IActiveScriptSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI site_OnLeave(IActiveScriptSite *s) { (void)s; return S_OK; }

static const IActiveScriptSiteVtbl kSiteVtbl = {
    site_QI, site_AddRef, site_Release, site_GetLCID, site_GetItemInfo,
    site_GetDocVersion, site_OnTerminate, site_OnStateChange, site_OnScriptError,
    site_OnEnter, site_OnLeave
};
static IActiveScriptSite g_site = { (IActiveScriptSiteVtbl *)&kSiteVtbl };

/* Foreign guest IDispatchEx object for H1 type-confusion regression check */
static HRESULT WINAPI fdx_QI(IDispatchEx *d, REFIID riid, void **out)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch) || IsEqualGUID(riid, &IID_IDispatchEx)) {
        *out = d;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fdx_AddRef(IDispatchEx *d) { (void)d; return 2; }
static ULONG WINAPI fdx_Release(IDispatchEx *d) { (void)d; return 1; }
static HRESULT WINAPI fdx_GetTypeInfoCount(IDispatchEx *d, UINT *n) { (void)d; *n = 0; return S_OK; }
static HRESULT WINAPI fdx_GetTypeInfo(IDispatchEx *d, UINT i, LCID l, ITypeInfo **t) { (void)d; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fdx_GetIDsOfNames(IDispatchEx *d, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)d; (void)r; (void)n; (void)c; (void)l; (void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI fdx_Invoke(IDispatchEx *d, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *ae) { (void)d; (void)id; (void)r; (void)l; (void)f; (void)p; (void)res; (void)e; (void)ae; return DISP_E_MEMBERNOTFOUND; }
static HRESULT WINAPI fdx_GetDispID(IDispatchEx *d, BSTR n, DWORD f, DISPID *id) { (void)d; (void)n; (void)f; *id = -1; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI fdx_InvokeEx(IDispatchEx *d, DISPID id, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, IServiceProvider *sp) { (void)d; (void)id; (void)l; (void)f; (void)p; (void)res; (void)e; (void)sp; return DISP_E_MEMBERNOTFOUND; }
static HRESULT WINAPI fdx_DeleteByName(IDispatchEx *d, BSTR n, DWORD f) { (void)d; (void)n; (void)f; return S_OK; }
static HRESULT WINAPI fdx_DeleteByID(IDispatchEx *d, DISPID id) { (void)d; (void)id; return S_OK; }
static HRESULT WINAPI fdx_GetProps(IDispatchEx *d, DISPID id, DWORD f, DWORD *p) { (void)d; (void)id; (void)f; *p = 0; return DISP_E_MEMBERNOTFOUND; }
static HRESULT WINAPI fdx_GetName(IDispatchEx *d, DISPID id, BSTR *n) { (void)d; (void)id; *n = NULL; return DISP_E_MEMBERNOTFOUND; }
static HRESULT WINAPI fdx_GetNext(IDispatchEx *d, DWORD f, DISPID id, DISPID *nid) { (void)d; (void)f; (void)id; *nid = -1; return S_FALSE; }
static HRESULT WINAPI fdx_GetParent(IDispatchEx *d, IUnknown **u) { (void)d; *u = NULL; return E_NOTIMPL; }

static const IDispatchExVtbl kForeignDispExVtbl = {
    fdx_QI, fdx_AddRef, fdx_Release, fdx_GetTypeInfoCount, fdx_GetTypeInfo, fdx_GetIDsOfNames, fdx_Invoke,
    fdx_GetDispID, fdx_InvokeEx, fdx_DeleteByName, fdx_DeleteByID, fdx_GetProps, fdx_GetName, fdx_GetNext, fdx_GetParent
};
static IDispatchEx g_foreign_dispex = { (IDispatchExVtbl *)&kForeignDispExVtbl };

static void test_jscript(void)
{
    IActiveScript *sc = NULL;
    IActiveScriptParse *parse = NULL;
    IActiveScriptParseProcedure2 *pproc = NULL;
    IVariantChangeType *vct = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_JScript, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&sc);
    CHECK(hr == S_OK && sc != NULL, "CoCreateInstance(JScript)");
    if (FAILED(hr) || !sc) return;

    CHECK(IActiveScript_QueryInterface(sc, &IID_IActiveScriptParse, (void **)&parse) == S_OK && parse, "JS QI Parse");
    CHECK(IActiveScript_QueryInterface(sc, &IID_IActiveScriptParseProcedure2, (void **)&pproc) == S_OK && pproc, "JS QI ParseProc2");
    CHECK(IActiveScript_QueryInterface(sc, &kIID_IVariantChangeType, (void **)&vct) == S_OK && vct, "JS QI IVariantChangeType");
    CHECK(IActiveScript_SetScriptSite(sc, &g_site) == S_OK, "JS SetScriptSite");
    CHECK(ASP_InitNew(parse) == S_OK, "JS InitNew");
    CHECK(IActiveScript_SetScriptState(sc, SCRIPTSTATE_CONNECTED) == S_OK, "JS CONNECTED");

    /* IVariantChangeType conversion */
    if (vct) {
        VARIANT src, dst;
        VariantInit(&src); VariantInit(&dst);
        V_VT(&src) = VT_I4; V_I4(&src) = 42;
        CHECK(IVariantChangeType_ChangeType(vct, &dst, &src, 0, VT_BSTR) == S_OK &&
              V_VT(&dst) == VT_BSTR && wcscmp(V_BSTR(&dst), L"42") == 0, "IVariantChangeType I4->BSTR");
        VariantClear(&dst);
        IVariantChangeType_Release(vct);
    }

    /* ParseProcedureText returns IDispatchEx */
    if (pproc) {
        IDispatch *d = NULL;
        IDispatchEx *dex = NULL;
        CHECK(ASPP2_ParseProcedureText(pproc, L"return 7;", NULL, NULL, NULL, NULL, NULL, 0, 0, 0, &d) == S_OK && d,
              "JS ParseProcedureText");
        if (d) {
            CHECK(IDispatch_QueryInterface(d, &IID_IDispatchEx, (void **)&dex) == S_OK && dex, "JS proc QI IDispatchEx");
            if (dex) {
                DISPPARAMS dp = { 0 };
                VARIANT res;
                VariantInit(&res);
                CHECK(IDispatchEx_InvokeEx(dex, DISPID_VALUE, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL) == S_OK &&
                      V_VT(&res) == VT_I4 && V_I4(&res) == 7, "JS proc InvokeEx returns 7");
                VariantClear(&res);
                IDispatchEx_Release(dex);
            }
            IDispatch_Release(d);
        }
        ASPP2_Release(pproc);
    }

    /* Declarations + prototype + ITypeInfo/ITypeComp + IIFE + new Date() */
    CHECK(ASP_ParseScriptText(parse,
            L"var aBc; function Foo() {} Foo.prototype.foo = 13; var Bar = new Foo(); Bar.Foo = 42;",
            NULL, NULL, NULL, 0, 0, 0, NULL, NULL) == S_OK, "JS ParseScriptText decls");

    IDispatch *sd = NULL;
    IDispatchEx *sdex = NULL;
    CHECK(IActiveScript_GetScriptDispatch(sc, NULL, &sd) == S_OK && sd, "JS GetScriptDispatch");
    if (sd) {
        CHECK(IDispatch_QueryInterface(sd, &IID_IDispatchEx, (void **)&sdex) == S_OK && sdex, "JS disp QI IDispatchEx");
        IDispatch_Release(sd);
    }
    if (sdex) {
        BSTR bbar = SysAllocString(L"Bar");
        DISPID id = -1;
        CHECK(IDispatchEx_GetDispID(sdex, bbar, 0, &id) == S_OK, "JS GetDispID(Bar)");
        SysFreeString(bbar);
        DISPPARAMS dp = { 0 };
        VARIANT v;
        VariantInit(&v);
        CHECK(IDispatchEx_InvokeEx(sdex, id, 0, DISPATCH_PROPERTYGET, &dp, &v, NULL, NULL) == S_OK &&
              V_VT(&v) == VT_DISPATCH && V_DISPATCH(&v) != NULL, "JS Bar is VT_DISPATCH");
        if (V_VT(&v) == VT_DISPATCH && V_DISPATCH(&v)) {
            IDispatchEx *bdex = NULL;
            CHECK(IDispatch_QueryInterface(V_DISPATCH(&v), &IID_IDispatchEx, (void **)&bdex) == S_OK && bdex, "JS Bar QI IDispatchEx");
            if (bdex) IDispatchEx_Release(bdex);
        }
        VariantClear(&v);

        /* ITypeInfo + ITypeComp */
        ITypeInfo *ti = NULL;
        CHECK(IDispatchEx_GetTypeInfo(sdex, 0, LOCALE_USER_DEFAULT, &ti) == S_OK && ti, "JS GetTypeInfo(0)");
        if (ti) {
            BSTR name = NULL;
            CHECK(ITypeInfo_GetDocumentation(ti, MEMBERID_NIL, &name, NULL, NULL, NULL) == S_OK &&
                  name && wcscmp(name, L"JScriptTypeInfo") == 0, "JScriptTypeInfo name");
            SysFreeString(name);
            TYPEATTR *ta = NULL;
            CHECK(ITypeInfo_GetTypeAttr(ti, &ta) == S_OK && ta && IsEqualGUID(&ta->guid, &kIID_IScriptTypeInfo) &&
                  ta->cFuncs == 1 && ta->cVars == 2, "JS TYPEATTR counts");
            if (ta) ITypeInfo_ReleaseTypeAttr(ti, ta);
            ITypeComp *tc1 = NULL, *tc2 = NULL;
            CHECK(ITypeInfo_QueryInterface(ti, &IID_ITypeComp, (void **)&tc1) == S_OK && tc1, "JS TI QI ITypeComp");
            CHECK(ITypeInfo_GetTypeComp(ti, &tc2) == S_OK && tc2 == tc1, "JS GetTypeComp == QI");
            if (tc2) ITypeComp_Release(tc2);
            if (tc1) ITypeComp_Release(tc1);
            /* H4: ReleaseFuncDesc(NULL) is a safe no-op */
            ITypeInfo_ReleaseFuncDesc(ti, NULL);
            /* H5: GetIDsOfNames initializes all memids[1..] to -1 */
            LPOLESTR qnames[2] = { L"Foo", L"extra" };
            MEMBERID qids[2] = { 123, 456 };
            CHECK(ITypeInfo_GetIDsOfNames(ti, qnames, 2, qids) == S_OK && qids[0] > 0 && qids[1] == -1,
                  "ITypeInfo::GetIDsOfNames initializes trailing memids");
            /* M2: wild non-NULL REFIID rejected cleanly */
            void *bad_ti = (void *)(uintptr_t)0xdeadbeef;
            CHECK(ITypeInfo_QueryInterface(ti, (REFIID)(uintptr_t)0xdeadbeef, &bad_ti) == E_INVALIDARG && bad_ti == NULL,
                  "ITypeInfo QI wild REFIID");
            ITypeInfo_Release(ti);
        }
        /* H1: foreign IDispatchEx assigned to Foo.prototype must not cause type confusion on new Foo() */
        BSTR bfoo = SysAllocString(L"Foo");
        DISPID fid = -1;
        if (SUCCEEDED(IDispatchEx_GetDispID(sdex, bfoo, 0, &fid))) {
            DISPPARAMS dp0 = { 0 };
            VARIANT fv;
            VariantInit(&fv);
            if (SUCCEEDED(IDispatchEx_InvokeEx(sdex, fid, 0, DISPATCH_PROPERTYGET, &dp0, &fv, NULL, NULL)) &&
                V_VT(&fv) == VT_DISPATCH && V_DISPATCH(&fv)) {
                IDispatchEx *fdex = NULL;
                if (SUCCEEDED(IDispatch_QueryInterface(V_DISPATCH(&fv), &IID_IDispatchEx, (void **)&fdex)) && fdex) {
                    BSTR bproto = SysAllocString(L"prototype");
                    DISPID pid = -1;
                    if (SUCCEEDED(IDispatchEx_GetDispID(fdex, bproto, fdexNameEnsure, &pid))) {
                        VARIANT pv;
                        VariantInit(&pv);
                        V_VT(&pv) = VT_DISPATCH;
                        V_DISPATCH(&pv) = (IDispatch *)&g_foreign_dispex;
                        DISPID putid = DISPID_PROPERTYPUT;
                        DISPPARAMS pdp = { &pv, &putid, 1, 1 };
                        CHECK(IDispatchEx_InvokeEx(fdex, pid, 0, DISPATCH_PROPERTYPUT, &pdp, NULL, NULL, NULL) == S_OK,
                              "assign foreign IDispatchEx to Foo.prototype");
                    }
                    SysFreeString(bproto);
                    IDispatchEx_Release(fdex);
                }
            }
            VariantClear(&fv);
        }
        SysFreeString(bfoo);
        VARIANT nfv;
        VariantInit(&nfv);
        CHECK(ASP_ParseScriptText(parse, L"new Foo()", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &nfv, NULL) == S_OK &&
              V_VT(&nfv) == VT_DISPATCH && V_DISPATCH(&nfv) != NULL, "new Foo() with foreign prototype safe");
        VariantClear(&nfv);

        /* M6 + L3: InvokeEx with pdp=NULL & DISPATCH_METHOD|PROPERTYGET, and formal param binding */
        CHECK(ASP_ParseScriptText(parse, L"function add2(x, y) { return x + y; } function ret9() { return 9; }",
                NULL, NULL, NULL, 0, 0, 0, NULL, NULL) == S_OK, "JS add2/ret9 decl");
        BSTR br9 = SysAllocString(L"ret9");
        DISPID r9id = -1;
        if (SUCCEEDED(IDispatchEx_GetDispID(sdex, br9, 0, &r9id))) {
            VARIANT r9v;
            VariantInit(&r9v);
            CHECK(IDispatchEx_InvokeEx(sdex, r9id, 0, DISPATCH_METHOD | DISPATCH_PROPERTYGET, NULL, &r9v, NULL, NULL) == S_OK &&
                  V_VT(&r9v) == VT_I4 && V_I4(&r9v) == 9, "InvokeEx METHOD|PROPERTYGET with pdp=NULL invokes function");
            VariantClear(&r9v);
        }
        SysFreeString(br9);
        BSTR badd = SysAllocString(L"add2");
        DISPID addid = -1;
        if (SUCCEEDED(IDispatchEx_GetDispID(sdex, badd, 0, &addid))) {
            VARIANT args[2], res;
            VariantInit(&args[0]); VariantInit(&args[1]); VariantInit(&res);
            V_VT(&args[0]) = VT_I4; V_I4(&args[0]) = 30; /* y */
            V_VT(&args[1]) = VT_I4; V_I4(&args[1]) = 12; /* x */
            DISPPARAMS dp2 = { args, NULL, 2, 0 };
            CHECK(IDispatchEx_InvokeEx(sdex, addid, 0, DISPATCH_METHOD, &dp2, &res, NULL, NULL) == S_OK &&
                  V_VT(&res) == VT_I4 && V_I4(&res) == 42, "JS formal param binding add2(12, 30) == 42");
            VariantClear(&res);
        }
        SysFreeString(badd);

        /* H2/H3/M3/L2: recursion depth guard, empty parens, overflow double->R8, unclosed block comment */
        VARIANT ev;
        VariantInit(&ev);
        CHECK(ASP_ParseScriptText(parse, L"()", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &ev, NULL) == S_OK, "JS () no OOB");
        VariantClear(&ev);
        CHECK(ASP_ParseScriptText(parse, L"(   )", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &ev, NULL) == S_OK, "JS ( ) no OOB");
        VariantClear(&ev);
        CHECK(ASP_ParseScriptText(parse, L"2000000000 + 2000000000", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &ev, NULL) == S_OK &&
              V_VT(&ev) == VT_R8 && V_R8(&ev) == 4000000000.0, "JS out-of-range int32 promoted to VT_R8");
        VariantClear(&ev);
        /* Wave 828: radix digits with a fraction, a denormal in radix 2 (scaling overflowed), lastIndex on a
         * non-global exec, RegExp statics empty before any match */
        CHECK(ASP_ParseScriptText(parse, L"typeof RegExp.$1 + RegExp.lastMatch", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &ev, NULL) == S_OK &&
              V_VT(&ev) == VT_BSTR && !wcscmp(V_BSTR(&ev), L"string"), "JS RegExp statics empty");
        VariantClear(&ev);
        CHECK(ASP_ParseScriptText(parse, L"(255.5).toString(16)", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &ev, NULL) == S_OK &&
              V_VT(&ev) == VT_BSTR && !wcscmp(V_BSTR(&ev), L"ff.8"), "JS toString(16) fraction");
        VariantClear(&ev);
        CHECK(ASP_ParseScriptText(parse, L"(5e-324).toString(2).length > 0", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &ev, NULL) == S_OK &&
              V_VT(&ev) == VT_BOOL && V_BOOL(&ev), "JS denormal toString(2)");
        VariantClear(&ev);
        CHECK(ASP_ParseScriptText(parse, L"(function(){ var r = /a/; r.exec('xa'); var x = r.lastIndex; r.test('b'); return x * 10 + r.lastIndex; })()",
              NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &ev, NULL) == S_OK && V_VT(&ev) == VT_I4 && V_I4(&ev) == 20, "JS non-global lastIndex");
        VariantClear(&ev);
        CHECK(ASP_ParseScriptText(parse, L"/* unclosed comment", NULL, NULL, NULL, 0, 0, 0, NULL, NULL) == S_OK, "JS unclosed /* safe");
        CHECK(FAILED(ASP_ParseScriptText(parse, L"function rec() { rec(); } rec();", NULL, NULL, NULL, 0, 0, 0, NULL, NULL)),
              "JS infinite recursion capped cleanly without stack overflow");

        /* H5: Math.max with bogus rgvarg must not fault */
        VARIANT mm;
        VariantInit(&mm);
        if (SUCCEEDED(ASP_ParseScriptText(parse, L"Math.max", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &mm, NULL)) &&
            V_VT(&mm) == VT_DISPATCH && V_DISPATCH(&mm)) {
            DISPPARAMS bad_dp = { (VARIANT *)(uintptr_t)0xdeadbeef, NULL, 1, 0 };
            VARIANT mr;
            VariantInit(&mr);
            CHECK(IDispatch_Invoke(V_DISPATCH(&mm), DISPID_VALUE, &IID_NULL, 0, DISPATCH_METHOD, &bad_dp, &mr, NULL, NULL) == S_OK,
                  "Math.max ignores unreadable rgvarg cleanly");
            VariantClear(&mr);
        }
        VariantClear(&mm);

        /* M2: wild non-NULL REFIID on ActiveScript and ScriptDispatch */
        void *bad_as = (void *)(uintptr_t)0xdeadbeef;
        CHECK(IActiveScript_QueryInterface(sc, (REFIID)(uintptr_t)0xdeadbeef, &bad_as) == E_INVALIDARG && bad_as == NULL,
              "ActiveScript QI wild REFIID");
        bad_as = (void *)(uintptr_t)0xdeadbeef;
        CHECK(IDispatchEx_QueryInterface(sdex, (REFIID)(uintptr_t)0xdeadbeef, &bad_as) == E_INVALIDARG && bad_as == NULL,
              "ScriptDispatch QI wild REFIID");
        IDispatchEx_Release(sdex);
    }

    /* IIFE + Math.ref + new Date() + closed-engine E_UNEXPECTED */
    VARIANT v;
    VariantInit(&v);
    CHECK(ASP_ParseScriptText(parse, L"(function() { Math.ref = { x: 1 }; })(), true",
            NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &v, NULL) == S_OK && V_VT(&v) == VT_BOOL, "JS IIFE");
    VariantClear(&v);
    CHECK(ASP_ParseScriptText(parse, L"Math.ref",
            NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &v, NULL) == S_OK &&
          V_VT(&v) == VT_DISPATCH && V_DISPATCH(&v) != NULL, "JS Math.ref non-NULL VT_DISPATCH");
    VariantClear(&v);

    CHECK(ASP_ParseScriptText(parse, L"new Date()",
            NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &v, NULL) == S_OK &&
          V_VT(&v) == VT_DISPATCH && V_DISPATCH(&v) != NULL, "JS new Date() VT_DISPATCH");
    if (V_VT(&v) == VT_DISPATCH && V_DISPATCH(&v)) {
        DISPPARAMS dp = { 0 };
        VARIANT dv;
        VariantInit(&dv);
        CHECK(IDispatch_Invoke(V_DISPATCH(&v), DISPID_VALUE, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &dv, NULL, NULL) == S_OK &&
              V_VT(&dv) == VT_BSTR, "JS Date default value VT_BSTR");
        VariantClear(&dv);
        IActiveScript_Close(sc);
        CHECK(IDispatch_Invoke(V_DISPATCH(&v), DISPID_VALUE, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &dv, NULL, NULL) == E_UNEXPECTED,
              "JS Date default value after Close returns E_UNEXPECTED");
    } else {
        IActiveScript_Close(sc);
    }
    VariantClear(&v);
    ASP_Release(parse);
    IActiveScript_Release(sc);
}

static void test_vbscript(void)
{
    IActiveScript *sc = NULL;
    IActiveScriptParse *parse = NULL;
    IActiveScriptParseProcedure2 *pproc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_VBScript, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&sc);
    CHECK(hr == S_OK && sc != NULL, "CoCreateInstance(VBScript)");
    if (FAILED(hr) || !sc) return;

    CHECK(IActiveScript_QueryInterface(sc, &IID_IActiveScriptParse, (void **)&parse) == S_OK && parse, "VBS QI Parse");
    CHECK(IActiveScript_QueryInterface(sc, &IID_IActiveScriptParseProcedure2, (void **)&pproc) == S_OK && pproc, "VBS QI ParseProc2");
    CHECK(IActiveScript_SetScriptSite(sc, &g_site) == S_OK, "VBS SetScriptSite");
    CHECK(ASP_InitNew(parse) == S_OK, "VBS InitNew");
    CHECK(IActiveScript_SetScriptState(sc, SCRIPTSTATE_CONNECTED) == S_OK, "VBS CONNECTED");

    /* ParseProcedureText(NULL) succeeds and returns IDispatchEx */
    if (pproc) {
        IDispatch *d = NULL;
        IDispatchEx *dex = NULL;
        CHECK(ASPP2_ParseProcedureText(pproc, NULL, NULL, L"", NULL, NULL, NULL, 0, 0, 0, &d) == S_OK && d,
              "VBS ParseProcedureText(NULL) succeeds");
        if (d) {
            CHECK(IDispatch_QueryInterface(d, &IID_IDispatchEx, (void **)&dex) == S_OK && dex, "VBS proc QI IDispatchEx");
            if (dex) IDispatchEx_Release(dex);
            IDispatch_Release(d);
        }
        g_err_count = 0;
        CHECK(ASPP2_ParseProcedureText(pproc, L"\xfeff""dim x\n", NULL, L"", NULL, NULL, NULL, 0, 0, 0, &d)
              == (HRESULT)0x800A0408 && g_err_count == 1, "VBS ParseProcedureText BOM error 1032");
        ASPP2_Release(pproc);
    }

    /* Option Explicit & Err.Raise deliver IActiveScriptError */
    g_err_count = 0;
    hr = ASP_ParseScriptText(parse, L"Option Explicit\nx = 1", NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
    /* reported to the site, so SCRIPT_E_REPORTED (Windows 26100, oracle p14.xml.vbs.div0) */
    CHECK(hr == (HRESULT)0x80020101 && g_err_count == 1 && g_last_err_scode == (HRESULT)0x800A01F4 &&
          wcscmp(g_last_err_desc, L"Variable is undefined: 'x'") == 0,
          "VBS Option Explicit error 500");

    g_err_count = 0;
    hr = ASP_ParseScriptText(parse, L"err.raise 2\n", NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
    CHECK(hr == (HRESULT)0x80020101 && g_err_count == 1 && g_last_err_scode == (HRESULT)0x800A0002,
          "VBS err.raise 2");

    /* GetScriptDispatch -> IDispatchEx -> VBScriptTypeInfo */
    CHECK(ASP_ParseScriptText(parse, L"dim foo\nfoo = 42\nfunction add(x, y)\nend function\n",
            NULL, NULL, NULL, 0, 0, 0, NULL, NULL) == S_OK, "VBS decls");
    VARIANT expr;
    VariantInit(&expr);
    CHECK(ASP_ParseScriptText(parse, L"\"foo is \" & CStr(foo)", NULL, NULL, NULL, 0, 0,
            SCRIPTTEXT_ISEXPRESSION, &expr, NULL) == S_OK &&
          V_VT(&expr) == VT_BSTR && wcscmp(V_BSTR(&expr), L"foo is 42") == 0, "VBS CStr & concat");
    VariantClear(&expr);

    IDispatch *sd = NULL;
    IDispatchEx *sdex = NULL;
    CHECK(IActiveScript_GetScriptDispatch(sc, NULL, &sd) == S_OK && sd, "VBS GetScriptDispatch");
    if (sd) {
        CHECK(IDispatch_QueryInterface(sd, &IID_IDispatchEx, (void **)&sdex) == S_OK && sdex, "VBS disp QI IDispatchEx");
        IDispatch_Release(sd);
    }
    if (sdex) {
        ITypeInfo *ti = NULL;
        CHECK(IDispatchEx_GetTypeInfo(sdex, 0, LOCALE_USER_DEFAULT, &ti) == S_OK && ti, "VBS GetTypeInfo(0)");
        if (ti) {
            BSTR name = NULL;
            CHECK(ITypeInfo_GetDocumentation(ti, MEMBERID_NIL, &name, NULL, NULL, NULL) == S_OK &&
                  name && wcscmp(name, L"VBScriptTypeInfo") == 0, "VBScriptTypeInfo name");
            SysFreeString(name);
            ITypeInfo_Release(ti);
        }
        IDispatchEx_Release(sdex);
    }

    IActiveScript_Close(sc);
    ASP_Release(parse);
    IActiveScript_Release(sc);
}

int main(void)
{
    CoInitialize(NULL);
    test_xmllite();
    test_mstask();
    test_scrrun();
    test_jscript();
    test_vbscript();
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "SCRIPT_TASK_612 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("SCRIPT_TASK_612 OK\n");
    return 0;
}
