/* Values of the program that change while a call works on them (scan-read-twice: T2, T3, T5, T8). A callback of the program
 * changes them where the call has one, else a second thread does all the time. The result must belong to one of the states, or be
 * an error; nothing may be written behind a block, and the program must not end.
 *   safearray, cells, variant, byref: a record's or an object's methods change the array or the VARIANT they are called for
 *   env, rtlenv, convert, expand: SetEnvironmentStringsW, RtlSetCurrentEnvironment, string conversion, ExpandEnvironmentStringsA
 *   script: DISPPARAMS.cArgs    setup: INFCONTEXT.Section    patch: PATCH_IGNORE_RANGE    mapi: SPropValue
 *   trust: the counts in CRYPT_PROVIDER_DATA    stretch, decode: biBitCount of a DIB header */
#define COBJMACROS
#include <windows.h>
#include <initguid.h>
#include <oleauto.h>
#include <activscp.h>
#include <setupapi.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdlib.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

/* ------------------------------------------------------------------ the other thread */
static volatile LONG racing; static int hold_state = 40;   /* how long each state lasts */
static void (*flip)(int);
static DWORD WINAPI racer(void *u) { (void)u; for (int k = 0; racing; k ^= 1) { flip(k); for (volatile int i = 0; i < hold_state; i++) { } } return 0; }
static HANDLE race_start(void (*f)(int)) { flip = f; f(0); racing = 1; return CreateThread(NULL, 0, racer, NULL, 0, NULL); }
static void race_end(HANDLE h) { racing = 0; CHECK(WaitForSingleObject(h, 20000) == WAIT_OBJECT_0); CloseHandle(h); flip(0); }
/* (a scheduler can stop the other thread in one state for the whole race: that a call succeeds is checked after it, in state 0) */
#define RACE(f, ms) for (HANDLE race_ = race_start(f), one_ = race_; one_; race_end(race_), one_ = NULL) for (ULONGLONG t_ = GetTickCount64() + (ms); GetTickCount64() < t_;)
/* size bytes that end where an inaccessible page begins */
static BYTE *guarded(SIZE_T size)
{
    SIZE_T pages = (size + 0xFFF) & ~(SIZE_T)0xFFF; DWORD old;
    BYTE *p = VirtualAlloc(NULL, pages + 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p && VirtualProtect(p + pages, 0x1000, PAGE_NOACCESS, &old));
    return p + pages - size;
}

/* ------------------------------------------------------------------ a record of the program: 16 bytes */
static void (*on_call)(const char *what);   /* called once, in the middle of the runtime's call */
static void call(const char *what) { void (*f)(const char *) = on_call; if (f) { on_call = NULL; f(what); on_call = f; } }
static LONG ri_refs = 1; static int ri_clears; static void *ri_cleared;
static HRESULT WINAPI ri_qi(IRecordInfo *t, REFIID r, void **o) { (void)r; *o = t; ri_refs++; return S_OK; }
static ULONG WINAPI ri_addref(IRecordInfo *t) { (void)t; ri_refs++; call("AddRef"); return ri_refs; }
static ULONG WINAPI ri_release(IRecordInfo *t) { (void)t; ri_refs--; call("Release"); return ri_refs; }
static HRESULT WINAPI ri_init(IRecordInfo *t, void *p) { (void)t; memset(p, 0, 16); return S_OK; }
static HRESULT WINAPI ri_clear(IRecordInfo *t, void *p) { (void)t; ri_clears++; ri_cleared = p; call("RecordClear"); return S_OK; }
static HRESULT WINAPI ri_copy(IRecordInfo *t, void *s, void *d) { (void)t; call("RecordCopy"); memcpy(d, s, 16); return S_OK; }
static HRESULT WINAPI ri_guid(IRecordInfo *t, GUID *g) { (void)t; memset(g, 7, sizeof *g); return S_OK; }
static HRESULT WINAPI ri_name(IRecordInfo *t, BSTR *b) { (void)t; *b = NULL; return S_OK; }
static HRESULT WINAPI ri_size(IRecordInfo *t, ULONG *s) { (void)t; *s = 16; call("GetSize"); return S_OK; }
static HRESULT WINAPI ri_info(IRecordInfo *t, ITypeInfo **i) { (void)t; *i = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ri_no(void) { return E_NOTIMPL; }
static IRecordInfoVtbl ri_vtbl = { ri_qi, ri_addref, ri_release, ri_init, ri_clear, ri_copy, ri_guid, ri_name, ri_size, ri_info,
    (void *)ri_no, (void *)ri_no, (void *)ri_no, (void *)ri_no, (void *)ri_no, (void *)ri_no, (void *)ri_no, (void *)ri_no, (void *)ri_no };
static IRecordInfo rinfo = { &ri_vtbl };

/* an object */
typedef struct { IUnknownVtbl *v; LONG refs; } Obj;
static HRESULT WINAPI ob_qi(IUnknown *t, REFIID r, void **o) { (void)r; ((Obj *)t)->refs++; *o = t; return S_OK; }
static ULONG WINAPI ob_addref(IUnknown *t) { ULONG n = ++((Obj *)t)->refs; call("AddRef"); return n; }
static ULONG WINAPI ob_release(IUnknown *t) { ULONG n = --((Obj *)t)->refs; call("Release"); return n; }
static IUnknownVtbl ob_vtbl = { ob_qi, ob_addref, ob_release };
static Obj ob[4] = { { &ob_vtbl, 1 }, { &ob_vtbl, 1 }, { &ob_vtbl, 1 }, { &ob_vtbl, 1 } };

/* ------------------------------------------------------------------ SAFEARRAY */
static SAFEARRAY *arr; static int asked; static SAFEARRAYBOUND nb; static SAFEARRAY saved;
static void more_dims(const char *w) { if (!strcmp(w, "AddRef")) { arr->cDims = 0xFFFF; asked++; } }
static void other_cells(const char *w) { if (!strcmp(w, "AddRef")) { arr->cbElements = 4000; arr->fFeatures = FADF_BSTR; arr->rgsabound[0].cElements = 100000; asked++; } }
static void take_away(const char *w)   /* what frees the cells must fail while the runtime uses them */
{
    (void)w;
    SAFEARRAYBOUND one = { 1, 0 };
    CHECK(SafeArrayRedim(arr, &one) == DISP_E_ARRAYISLOCKED);
    CHECK(SafeArrayDestroyData(arr) == DISP_E_ARRAYISLOCKED);
    CHECK(SafeArrayDestroy(arr) == DISP_E_ARRAYISLOCKED);
    asked++;
}
static void other_bound(const char *w) { (void)w; nb.cElements = 1000000; asked++; }
static void records(void)   /* arr: 4 records in a descriptor of the program, with memory for 65535 bounds behind it */
{
    static BYTE cells[4 * 16];
    static BYTE *block;
    if (!block) block = VirtualAlloc(NULL, 1 << 20, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    memset(block, 0, 64);
    for (int i = 0; i < 64; i++) cells[i] = (BYTE)(i + 1);
    arr = (SAFEARRAY *)(block + 64);
    ((IRecordInfo **)arr)[-1] = &rinfo;
    arr->cDims = 1; arr->fFeatures = FADF_RECORD | FADF_STATIC; arr->cbElements = 16; arr->cLocks = 0; arr->pvData = cells;
    for (int i = 0; i < 65535; i++) { arr->rgsabound[i].cElements = 1; arr->rgsabound[i].lLbound = 0; }
    arr->rgsabound[0].cElements = 4; arr->rgsabound[0].lLbound = 3;
    saved = *arr;
}
static void safearray(void)
{
    void (*change[])(const char *) = { more_dims, other_cells };
    for (int i = 0; i < 2; i++) {
        records();
        SAFEARRAY *copy = NULL; asked = 0; on_call = change[i];
        HRESULT hr = SafeArrayCopy(arr, &copy);
        on_call = NULL;
        CHECK(asked == 1 && hr == S_OK && copy);
        *arr = saved;
        if (copy) {   /* the array as it was when the call began */
            LONG lo = 0;
            CHECK(copy->cDims == 1 && copy->cbElements == 16 && copy->rgsabound[0].cElements == 4 && copy->cLocks == 0);
            CHECK(SafeArrayGetLBound(copy, 1, &lo) == S_OK && lo == 3 && !memcmp(copy->pvData, arr->pvData, 64));
            CHECK(SafeArrayDestroy(copy) == S_OK);
        }
        CHECK(ri_refs == 1);
    }
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL));
}
static void cells(void)
{
    /* records: copy, get, clear */
    SAFEARRAYBOUND b = { 4, 0 }; BYTE rec[16]; LONG ix = 2;
    arr = SafeArrayCreateEx(VT_RECORD, 1, &b, &rinfo);
    CHECK(arr); if (!arr) return;
    for (int i = 0; i < 64; i++) ((BYTE *)arr->pvData)[i] = (BYTE)(i + 1);
    SAFEARRAY *copy = NULL; asked = 0; on_call = take_away;
    CHECK(SafeArrayCopy(arr, &copy) == S_OK && copy && asked == 5 && arr->cLocks == 0);   /* AddRef, 4 RecordCopy */
    if (copy) {
        CHECK(!memcmp(copy->pvData, arr->pvData, 64));
        asked = 0;
        CHECK(SafeArrayCopyData(arr, copy) == S_OK && asked == 4 && arr->cLocks == 0 && copy->cLocks == 0);
        CHECK(!memcmp(copy->pvData, arr->pvData, 64));
    }
    asked = 0;
    CHECK(SafeArrayGetElement(arr, &ix, rec) == S_OK && asked == 1 && arr->cLocks == 0 && rec[0] == 33);
    on_call = NULL;
    if (copy) CHECK(SafeArrayDestroy(copy) == S_OK);
    asked = 0; ri_clears = 0; on_call = take_away;
    CHECK(SafeArrayDestroyData(arr) == S_OK && asked == 4 && ri_clears == 4);
    on_call = NULL;
    CHECK(SafeArrayDestroy(arr) == S_OK && ri_refs == 1);

    /* objects in VARIANTs and alone */
    for (int vt = 0; vt < 2; vt++) {
        arr = SafeArrayCreateVector(vt ? VT_VARIANT : VT_UNKNOWN, 0, 4);
        CHECK(arr); if (!arr) return;
        for (LONG i = 0; i < 4; i++) {
            VARIANT v; V_VT(&v) = VT_UNKNOWN; V_UNKNOWN(&v) = (IUnknown *)&ob[i];
            CHECK(SafeArrayPutElement(arr, &i, vt ? (void *)&v : (void *)&ob[i]) == S_OK);
        }
        asked = 0; on_call = take_away; ix = 1;
        VARIANT v; V_VT(&v) = VT_UNKNOWN; V_UNKNOWN(&v) = (IUnknown *)&ob[2];
        CHECK(SafeArrayPutElement(arr, &ix, vt ? (void *)&v : (void *)&ob[2]) == S_OK && asked == 2 && arr->cLocks == 0);   /* AddRef, Release */
        CHECK(ob[1].refs == 1 && ob[2].refs == 3);
        asked = 0; nb.cElements = 3; nb.lLbound = 0;
        CHECK(SafeArrayRedim(arr, &nb) == S_OK && asked == 1 && arr->cLocks == 0 && ob[3].refs == 1);
        asked = 0; nb.cElements = 2; on_call = other_bound;   /* the new bound changes in Release */
        CHECK(SafeArrayRedim(arr, &nb) == S_OK && asked == 1);
        on_call = NULL;
        CHECK(arr->rgsabound[0].cElements == 2 && ob[2].refs == 2);
        arr->rgsabound[0].cElements = 2;
        CHECK(SafeArrayDestroy(arr) == S_OK);
        for (int i = 0; i < 4; i++) CHECK(ob[i].refs == 1);
    }
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL));
}

/* ------------------------------------------------------------------ VARIANT */
static VARIANT var; static BYTE rec_b[16];
static void other_record(const char *w) { if (!strcmp(w, "GetSize") || !strcmp(w, "RecordClear")) { V_RECORD(&var) = rec_b; asked++; } }
static VARIANT ind; static LONG ind_val = 0x12345678; static BYTE *ind_bad;
static void other_ref(int k) { *(void *volatile *)&V_BYREF(&ind) = k ? (void *)ind_bad : (void *)&ind_val; }
static void variant(void)
{
    VARIANT out; VariantInit(&out);
    BYTE *rec_a = CoTaskMemAlloc(16);
    memset(rec_a, 0xA1, 16); memset(rec_b, 0xB2, 16);
    V_VT(&var) = VT_RECORD; V_RECORD(&var) = rec_a; V_RECORDINFO(&var) = &rinfo; ri_refs = 2;
    asked = 0; on_call = other_record;
    CHECK(VariantCopy(&out, &var) == S_OK && asked == 1);   /* the record that was there when the call began */
    CHECK(V_VT(&out) == VT_RECORD && V_RECORD(&out) && ((BYTE *)V_RECORD(&out))[0] == 0xA1);
    V_RECORD(&var) = rec_a; asked = 0; ri_cleared = NULL;
    CHECK(VariantClear(&var) == S_OK && asked == 1 && ri_cleared == rec_a);   /* frees rec_a, not rec_b */
    on_call = NULL;
    CHECK(VariantClear(&out) == S_OK && ri_refs == 1);
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL));
}
static void byref(void)
{
    VARIANT out; VariantInit(&out);
    /* a by-reference VARIANT whose pointer changes between a value and an inaccessible page: the value or an error */
    ind_bad = guarded(0x1000) + 0x1000; V_VT(&ind) = VT_BYREF | VT_I4;
    RACE(other_ref, 400) {
        HRESULT hr = VariantCopyInd(&out, &ind);
        if (hr == S_OK) { if (V_VT(&out) != VT_I4 || V_I4(&out) != ind_val) { CHECK(!"the value"); break; } }
        else if (hr != E_INVALIDARG) { CHECK(!"E_INVALIDARG"); break; }
        VariantClear(&out);
    }
    CHECK(VariantCopyInd(&out, &ind) == S_OK && V_VT(&out) == VT_I4 && V_I4(&out) == ind_val);
}

/* ------------------------------------------------------------------ environment */
static WCHAR *block, *middle;
static void longer(int k) { *(volatile WCHAR *)middle = k ? 'Z' : 0; }
static WCHAR val[1001];
static void letters(int k) { for (int i = 0; i < 1000; i++) ((volatile WCHAR *)val)[i] = k ? 0x4E00 : 'a'; }
static WCHAR longv[3001];
static void variable(int k) { SetEnvironmentVariableW(L"TT_RT", k ? longv : L"short"); }
static WCHAR *make_block(WCHAR *p)   /* 2 entries, and 3000 more unless middle is 0 */
{
    p += wsprintfW(p, L"A=1") + 1; p += wsprintfW(p, L"TT_RT=2") + 1;
    middle = p;
    for (int i = 0; i < 3000; i++) p += wsprintfW(p, L"Z%d=x", i) + 1;
    *p = 0;
    return p;
}
static int env_sane(void)
{
    WCHAR b[16]; DWORD a = GetEnvironmentVariableW(L"A", b, 16), z = GetEnvironmentVariableW(L"Z2999", b, 16);
    return a == 1 && (z == 1 || (z == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND));
}
static void env(void)
{
    WCHAR *keep = GetEnvironmentStringsW();
    block = calloc(1 << 16, sizeof(WCHAR));
    make_block(block);
    RACE(longer, 300) {
        CHECK(SetEnvironmentStringsW(block));
        if (!env_sane()) { CHECK(!"the environment is one of both"); break; }
    }
    CHECK(SetEnvironmentStringsW(keep));
    FreeEnvironmentStringsW(keep);
}
/* the same through ntdll: the block becomes the environment, the old one comes back */
static void rtlenv(void)
{
    NTSTATUS (WINAPI *create)(BOOLEAN, WCHAR **) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "RtlCreateEnvironment");
    NTSTATUS (WINAPI *set)(WCHAR *, WCHAR **) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "RtlSetCurrentEnvironment");
    WCHAR *mine = NULL, *old = NULL;
    CHECK(create && set && create(TRUE, &mine) == 0 && mine);
    if (mine) {
        SIZE_T room = HeapSize(GetProcessHeap(), 0, mine);
        WCHAR *big = room != (SIZE_T)-1 && room < 60000 * sizeof(WCHAR) ? HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, mine, 60000 * sizeof(WCHAR)) : NULL;
        CHECK(big);
        if (big) {
            make_block(big);
            RACE(longer, 300) {
                CHECK(set(big, &old) == 0);
                WCHAR *b = NULL; CHECK(set(old, &b) == 0); CHECK(b == big);
                if (b != big) break;
            }
        }
    }
}
/* converted by the runtime: always 1000 characters, only these two; no byte of the runtime's memory */
static void convert(void)
{
    static WCHAR got[4096];
    RACE(letters, 300) {
        CHECK(SetEnvironmentVariableW(L"TT_RT", val));
        DWORD n = GetEnvironmentVariableW(L"TT_RT", got, 4096);
        int bad = n != 1000;
        for (DWORD i = 0; i < n && !bad; i++) bad = got[i] != 'a' && got[i] != 0x4E00;
        if (bad) { printf("length %lu\n", n); CHECK(!"one of both characters everywhere"); break; }
    }
}
/* a variable that gets longer while it is expanded: one of both values, never the beginning of one */
static void expand(void)
{
    for (int i = 0; i < 3000; i++) longv[i] = 'L';
    static char ea[8192];
    RACE(variable, 300) {
        DWORD n = ExpandEnvironmentStringsA("%TT_RT%", ea, sizeof ea); size_t l = strlen(ea);
        if (!n || !(l == 5 ? !strcmp(ea, "short") : l == 3000 && ea[0] == 'L')) { printf("n %lu length %lu\n", n, (unsigned long)l); CHECK(!"one of both values"); break; }
    }
    /* a buffer that only the short value fits: that value or an error */
    BOOL (WINAPI *user)(HANDLE, const WCHAR *, WCHAR *, DWORD) = (void *)GetProcAddress(LoadLibraryA("userenv.dll"), "ExpandEnvironmentStringsForUserW");
    static WCHAR ew[1000];
    CHECK(user); if (!user) return;
    RACE(variable, 300) {
        if (!user(NULL, L"%TT_RT%", ew, 1000)) { if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) { CHECK(!"ERROR_INSUFFICIENT_BUFFER"); break; } }
        else if (wcscmp(ew, L"short")) { CHECK(!"the short value"); break; }
    }
    CHECK(user(NULL, L"%TT_RT%", ew, 1000) && !wcscmp(ew, L"short"));
}

/* ------------------------------------------------------------------ script */
static HRESULT WINAPI ms_qi(IActiveScriptSite *s, REFIID r, void **o) { if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IActiveScriptSite)) { *o = s; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ms_ref(IActiveScriptSite *s) { (void)s; return 2; }
static HRESULT WINAPI ms_lcid(IActiveScriptSite *s, LCID *l) { (void)s; *l = LOCALE_USER_DEFAULT; return S_OK; }
static HRESULT WINAPI ms_item(IActiveScriptSite *s, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t) { (void)s; (void)n; (void)m; (void)u; (void)t; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT WINAPI ms_doc(IActiveScriptSite *s, BSTR *p) { (void)s; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ms_term(IActiveScriptSite *s, const VARIANT *v, const EXCEPINFO *e) { (void)s; (void)v; (void)e; return S_OK; }
static HRESULT WINAPI ms_state(IActiveScriptSite *s, SCRIPTSTATE st) { (void)s; (void)st; return S_OK; }
static HRESULT WINAPI ms_err(IActiveScriptSite *s, IActiveScriptError *e) { (void)s; (void)e; return S_OK; }
static HRESULT WINAPI ms_ok(IActiveScriptSite *s) { (void)s; return S_OK; }
static IActiveScriptSiteVtbl ms_vtbl = { ms_qi, ms_ref, ms_ref, ms_lcid, ms_item, ms_doc, ms_term, ms_state, ms_err, ms_ok, ms_ok };
static IActiveScriptSite site = { &ms_vtbl };
static DISPPARAMS dp; static VARIANT args[4001];
static void more_args(int k) { *(volatile UINT *)&dp.cArgs = k ? 4001 : 2; }
static void script(void)
{
    static const GUID vbs = { 0xb54f3741, 0x5b07, 0x11cf, { 0xa4, 0xb0, 0x00, 0xaa, 0x00, 0x4a, 0x55, 0xe8 } };
    IActiveScript *as = NULL; IActiveScriptParse *parse = NULL; IDispatch *d = NULL;
    CoInitialize(NULL);
    CHECK(CoCreateInstance(&vbs, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as) == S_OK && as);
    if (!as) return;
    CHECK(IActiveScript_QueryInterface(as, &IID_IActiveScriptParse, (void **)&parse) == S_OK && parse);
    if (!parse) return;
    CHECK(IActiveScript_SetScriptSite(as, &site) == S_OK && parse->lpVtbl->InitNew(parse) == S_OK);
    CHECK(parse->lpVtbl->ParseScriptText(parse, L"Class C\nPublic a(5)\nPublic Function f(x)\nf = 7\nEnd Function\nEnd Class\n", NULL, NULL, NULL, 0, 0, 0, NULL, NULL) == S_OK);
    CHECK(IActiveScript_SetScriptState(as, SCRIPTSTATE_CONNECTED) == S_OK);
    VARIANT inst; VariantInit(&inst);
    CHECK(parse->lpVtbl->ParseScriptText(parse, L"New C", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &inst, NULL) == S_OK && V_VT(&inst) == VT_DISPATCH);
    if (V_VT(&inst) == VT_DISPATCH) d = V_DISPATCH(&inst);
    if (d) {
        DISPID a = 0, f = 0, put = DISPID_PROPERTYPUT; WCHAR *na = L"a", *nf = L"f";
        CHECK(IDispatch_GetIDsOfNames(d, &IID_NULL, &na, 1, 0, &a) == S_OK && IDispatch_GetIDsOfNames(d, &IID_NULL, &nf, 1, 0, &f) == S_OK);
        for (int i = 0; i < 4001; i++) { V_VT(&args[i]) = VT_I4; V_I4(&args[i]) = 1; }
        dp.rgvarg = args; dp.rgdispidNamedArgs = &put; dp.cNamedArgs = 1; dp.cArgs = 2;
        CHECK(IDispatch_Invoke(d, a, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL) == S_OK);   /* a(1) = 1 */
        hold_state = 400;
        RACE(more_args, 500) IDispatch_Invoke(d, a, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
        CHECK(IDispatch_Invoke(d, a, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL) == S_OK);
        dp.cNamedArgs = 0; dp.rgdispidNamedArgs = NULL;
        RACE(more_args, 300) {
            VARIANT r; VariantInit(&r);
            if (IDispatch_Invoke(d, a, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &r, NULL, NULL) == S_OK) VariantClear(&r);
            IDispatch_Invoke(d, f, &IID_NULL, 0, DISPATCH_METHOD, &dp, &r, NULL, NULL);
            VariantClear(&r);
        }
        hold_state = 40;
        IDispatch_Release(d);
    }
    parse->lpVtbl->Release(parse);
    CHECK(IActiveScript_Close(as) == S_OK);
    IActiveScript_Release(as);
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL));
}

/* ------------------------------------------------------------------ setupapi */
static INFCONTEXT ctx, first;
static void other_section(int k) { *(volatile UINT *)&ctx.Section = k ? 0x7FFFFFF0u : first.Section; }
static void setup(void)
{
    char dir[MAX_PATH], path[MAX_PATH + 32]; DWORD n;
    GetTempPathA(MAX_PATH, dir); snprintf(path, sizeof path, "%s\\tt_read_twice.inf", dir);
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    static const char text[] = "[Version]\r\nSignature=\"$Chicago$\"\r\n[s]\r\nk=1,2,3\r\nl=4\r\nk=5\r\n";
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, text, sizeof text - 1, &n, NULL)); CloseHandle(f);
    HINF inf = SetupOpenInfFileA(path, NULL, INF_STYLE_WIN4, NULL);
    CHECK(inf != INVALID_HANDLE_VALUE && SetupFindFirstLineA(inf, "s", "k", &first));
    if (inf == INVALID_HANDLE_VALUE) return;
    ctx = first;
    int bad = 0; INFCONTEXT next;
    RACE(other_section, 400) {
        INFCONTEXT out; INT v = 0; char b[32]; BYTE bin[8];
        if (SetupFindNextLine(&ctx, &out)) bad += out.Section != first.Section || out.Line != first.Line + 1;
        if (SetupFindNextMatchLineA(&ctx, "k", &out)) bad += out.Section != first.Section || out.Line != first.Line + 2;
        if (SetupGetIntField(&ctx, 2, &v)) bad += v != 2;
        if (SetupGetStringFieldA(&ctx, 1, b, sizeof b, NULL)) bad += strcmp(b, "1") != 0;
        if (SetupGetMultiSzFieldA(&ctx, 1, b, sizeof b, &n)) bad += memcmp(b, "1\0002\0003\0", 7) != 0;
        if (SetupGetBinaryField(&ctx, 1, bin, sizeof bin, &n)) bad += n != 3 || bin[2] != 3;
        n = SetupGetFieldCount(&ctx); bad += n != 0 && n != 3;
    }
    CHECK(!bad && SetupFindNextLine(&ctx, &next) && next.Line == first.Line + 1);
    SetupCloseInfFile(inf); DeleteFileA(path);
}

/* ------------------------------------------------------------------ mspatcha */
static struct { ULONG OffsetInOldFile, LengthInBytes; } ignore = { 0, 4096 };
static void other_offset(int k) { *(volatile ULONG *)&ignore.OffsetInOldFile = k ? 4096 : 0; }
static void patch(void)
{
    INT (WINAPI *norm)(void *, ULONG, ULONG, void *, ULONG, ULONG, ULONG, void *, ULONG, void *) = (void *)GetProcAddress(LoadLibraryA("mspatcha.dll"), "NormalizeFileForPatchSignature");
    static BYTE buf[8192];
    CHECK(norm); if (!norm) return;
    RACE(other_offset, 300) {
        memset(buf, 0xEE, sizeof buf);
        norm(buf, 4096, 0, NULL, 0, 0, 1, &ignore, 0, NULL);
        int over = 0;
        for (int i = 4096; i < 8192; i++) over += buf[i] != 0xEE;
        if (over) { printf("%d bytes behind the buffer\n", over); CHECK(!"nothing is written behind the buffer"); break; }
    }
}

/* ------------------------------------------------------------------ mapi32 */
typedef struct { ULONG tag, pad; union { char *a; struct { ULONG cb; BYTE *lpb; } bin; LONGLONG ll; } v; } Prop;
static char text[8192]; static Prop prop; static BYTE *dup_mem; static ULONG dup_size;
static LONG WINAPI grow_alloc(ULONG cb, void **out)   /* the string gets longer after it was counted */
{
    dup_size = cb; dup_mem = guarded(cb);
    memset(text, 'x', 6000); text[6000] = 0;
    *out = dup_mem;
    return S_OK;
}
static void other_cb(int k) { *(volatile ULONG *)&prop.v.bin.cb = k ? 4096 : 8; }
static void mapi(void)
{
    HMODULE m = LoadLibraryA("mapi32.dll");
    LONG (WINAPI *dup)(INT, Prop *, void *, Prop **) = (void *)GetProcAddress(m, "ScDupPropset@16");
    LONG (WINAPI *copy)(INT, Prop *, void *, ULONG *) = (void *)GetProcAddress(m, "ScCopyProps@16");
    LONG (WINAPI *count)(INT, Prop *, ULONG *) = (void *)GetProcAddress(m, "ScCountProps@12");
    CHECK(dup && copy && count); if (!dup || !copy || !count) return;
    Prop *out = NULL; ULONG cb = 0;
    strcpy(text, "short"); prop.tag = 0x3001001E; prop.v.a = text;
    CHECK(count(1, &prop, &cb) == S_OK);
    CHECK(dup(1, &prop, grow_alloc, &out) != S_OK && dup_size == cb);
    prop.tag = 0x30010102; prop.v.bin.cb = 8; prop.v.bin.lpb = (BYTE *)text;
    CHECK(count(1, &prop, &cb) == S_OK);
    BYTE *dst = guarded(cb);
    RACE(other_cb, 300) if (copy(1, &prop, dst, NULL) == S_OK && ((Prop *)dst)->v.bin.cb != 8) { CHECK(!"8 bytes were copied"); break; }
    CHECK(copy(1, &prop, dst, NULL) == S_OK && ((Prop *)dst)->v.bin.cb == 8);
}

/* ------------------------------------------------------------------ wintrust */
typedef struct { DWORD cbStruct; void *f[22]; } Funcs;
static BYTE pd[1024]; static DWORD *privs;
static void other_count(int k) { *(volatile DWORD *)privs = k ? 0xFFFF0 : 1; }
static void trust(void)
{
    BOOL (WINAPI *load)(GUID *, Funcs *) = (void *)GetProcAddress(LoadLibraryA("wintrust.dll"), "WintrustLoadFunctionPointers");
    static GUID g = { 0xaac56b, 0xcd44, 0x11d0, { 0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };
    static Funcs fn = { sizeof fn };
    CHECK(load && load(&g, &fn) && fn.f[5]); if (fails) return;
    BOOL (WINAPI *add)(void *, void *) = fn.f[5];   /* pfnAddPrivData2Chain */
    static struct { DWORD cb; GUID provider; DWORD cbData; void *data; } priv = { sizeof priv };
    CHECK(add(pd, &priv));
    for (int i = 0; i + 8 <= (int)sizeof pd && !privs; i += 4) if (*(DWORD *)(pd + i) == 1) privs = (DWORD *)(pd + i);   /* the count */
    CHECK(privs); if (!privs) return;
    RACE(other_count, 300) add(pd, &priv);
    CHECK(add(pd, &priv) && *privs == 2 && HeapValidate(GetProcessHeap(), 0, NULL));
}

/* ------------------------------------------------------------------ video for windows */
static BITMAPINFOHEADER out8; static HMODULE vfw; static BYTE pic_in[64 * 64 * 4];
static void other_depth(int k) { *(volatile WORD *)&out8.biBitCount = k ? 32 : 8; }
static BITMAPINFOHEADER depth8(void)
{
    BITMAPINFOHEADER h = { sizeof h, 64, 64, 1, 8, BI_RGB, 64 * 64 };
    out8 = h; vfw = LoadLibraryA("msvfw32.dll"); memset(pic_in, 0x40, sizeof pic_in);
    return h;
}
static void stretch(void)
{
    depth8();
    void (WINAPI *str)(BITMAPINFOHEADER *, void *, int, int, int, int, BITMAPINFOHEADER *, void *, int, int, int, int) = (void *)GetProcAddress(vfw, "StretchDIB");
    BYTE *dst = guarded(64 * 64);
    CHECK(str); if (!str) return;
    RACE(other_depth, 300) str(&out8, dst, 0, 0, 64, 64, &out8, pic_in, 0, 0, 64, 64);   /* (32 bits do not fit: nothing) */
    memset(dst, 0, 64 * 64); str(&out8, dst, 0, 0, 64, 64, &out8, pic_in, 0, 0, 64, 64);
    CHECK(dst[0] == 0x40 && dst[64 * 64 - 1] == 0x40);
}
static void decode(void)
{
    static struct { BITMAPINFOHEADER h; RGBQUAD pal[256]; } from; from.h = depth8();
    HANDLE (WINAPI *open)(DWORD, DWORD, UINT) = (void *)GetProcAddress(vfw, "ICOpen");
    DWORD (WINAPIV *dec)(HANDLE, DWORD, BITMAPINFOHEADER *, void *, BITMAPINFOHEADER *, void *) = (void *)GetProcAddress(vfw, "ICDecompress");
    LRESULT (WINAPI *closeic)(HANDLE) = (void *)GetProcAddress(vfw, "ICClose");
    CHECK(open && dec && closeic); if (fails) return;
    HANDLE ic = open(mmioFOURCC('v', 'i', 'd', 'c'), mmioFOURCC('D', 'I', 'B', ' '), 2 /* ICMODE_DECOMPRESS */);
    CHECK(ic);
    /* the source has 8 bits, the destination 8 or 32: one of both pictures, never 32-bit pixels in 8-bit rows */
    static BYTE pic[64 * 64 * 4];
    RACE(other_depth, 400) {
        memset(pic, 0xEE, sizeof pic);
        dec(ic, 0, &from.h, pic_in, &out8, pic);
        int more = 0;
        for (int i = 64 * 64; i < (int)sizeof pic; i++) more += pic[i] != 0xEE;
        if (more && more != 64 * 64 * 3) { printf("%d bytes behind an 8-bit picture\n", more); CHECK(!"one of both pictures"); break; }
    }
    CHECK(dec(ic, 0, &from.h, pic_in, &out8, pic) == 0 && closeic(ic) == 0);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); } parts[] = {
        { "safearray", safearray }, { "cells", cells }, { "variant", variant }, { "byref", byref },
        { "env", env }, { "rtlenv", rtlenv }, { "convert", convert }, { "expand", expand }, { "script", script }, { "setup", setup },
        { "patch", patch }, { "mapi", mapi }, { "trust", trust }, { "stretch", stretch }, { "decode", decode } };
    setvbuf(stdout, NULL, _IONBF, 0);
    int ran = 0;
    for (int a = argc < 2 ? 0 : 1; a < argc; a++)   /* no name: all */
        for (size_t i = 0; i < sizeof parts / sizeof *parts; i++) if (!a || !strcmp(argv[a], parts[i].name)) { parts[i].f(); ran++; }
    if (ran < argc - 1 || !ran) { printf("unknown part\n"); return 2; }
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("TEST_READ_TWICE_1440 OK\n");
    return 0;
}
