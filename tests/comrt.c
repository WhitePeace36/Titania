/* COM activation and binding (src/com_runtime.cpp): in-process servers from the registry (HKCU
 * Software\Classes, TreatAs, aggregation, CoFreeUnusedLibraries), CoRegisterClassObject per
 * apartment, CoLockObjectExternal, MTA usage cookies, bind contexts and the running object table.
 * At least one successful and one failing case each. */
#define COBJMACROS
#include <stdio.h>
#include <windows.h>
#include <objbase.h>
#include <objidl.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(e, want) do { HRESULT h_ = (e); if (h_ != (HRESULT)(want)) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, (unsigned long)h_, (unsigned long)(want)); fails++; } } while (0)

static const GUID CLSID_TestAdd = { 0x6d1f4a60, 0x3c2b, 0x4e59, { 0x9a, 0x1e, 0x2b, 0x7c, 0x5d, 0x9e, 0x0f, 0x11 } };
static const GUID IID_ITestAdd = { 0x6d1f4a61, 0x3c2b, 0x4e59, { 0x9a, 0x1e, 0x2b, 0x7c, 0x5d, 0x9e, 0x0f, 0x11 } };
static const GUID CLSID_Alias = { 0x6d1f4a62, 0x3c2b, 0x4e59, { 0x9a, 0x1e, 0x2b, 0x7c, 0x5d, 0x9e, 0x0f, 0x11 } };
static const GUID CLSID_Missing = { 0x6d1f4a63, 0x3c2b, 0x4e59, { 0x9a, 0x1e, 0x2b, 0x7c, 0x5d, 0x9e, 0x0f, 0x11 } };
static const GUID CLSID_NoExport = { 0x6d1f4a64, 0x3c2b, 0x4e59, { 0x9a, 0x1e, 0x2b, 0x7c, 0x5d, 0x9e, 0x0f, 0x11 } };
static const GUID CLSID_Local = { 0x6d1f4a65, 0x3c2b, 0x4e59, { 0x9a, 0x1e, 0x2b, 0x7c, 0x5d, 0x9e, 0x0f, 0x11 } };
static const GUID CLSID_Mine = { 0x6d1f4a66, 0x3c2b, 0x4e59, { 0x9a, 0x1e, 0x2b, 0x7c, 0x5d, 0x9e, 0x0f, 0x11 } };
static const GUID CLSID_Unknown = { 0x6d1f4a6f, 0x3c2b, 0x4e59, { 0x9a, 0x1e, 0x2b, 0x7c, 0x5d, 0x9e, 0x0f, 0x11 } };

typedef struct { HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *);
                 int (WINAPI *Add)(void *, int, int); } add_vtbl;
typedef struct { const add_vtbl *vt; } ITestAdd;

static void set_class_value(const GUID *clsid, const char *sub, const char *value)
{
    WCHAR g[40]; char key[200], ga[40];
    StringFromGUID2(clsid, g, 40);
    WideCharToMultiByte(CP_ACP, 0, g, -1, ga, sizeof ga, NULL, NULL);
    snprintf(key, sizeof key, "Software\\Classes\\CLSID\\%s\\%s", ga, sub);
    HKEY k;
    CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, key, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == ERROR_SUCCESS);
    CHECK(RegSetValueExA(k, NULL, 0, REG_SZ, (const BYTE *)value, (DWORD)strlen(value) + 1) == ERROR_SUCCESS);
    RegCloseKey(k);
}
static void delete_class(const GUID *clsid)
{
    WCHAR g[40]; char key[200], ga[40];
    StringFromGUID2(clsid, g, 40);
    WideCharToMultiByte(CP_ACP, 0, g, -1, ga, sizeof ga, NULL, NULL);
    snprintf(key, sizeof key, "Software\\Classes\\CLSID\\%s", ga);
    RegDeleteTreeA(HKEY_CURRENT_USER, key);
}

/* ---- an aggregating outer object ---- */
static LONG outer_refs;
static IUnknown *outer_inner;
static HRESULT WINAPI outer_qi(IUnknown *u, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown)) { *out = u; IUnknown_AddRef(u); return S_OK; }
    return IUnknown_QueryInterface(outer_inner, iid, out);
}
static ULONG WINAPI outer_addref(IUnknown *u) { (void)u; return InterlockedIncrement(&outer_refs); }
static ULONG WINAPI outer_release(IUnknown *u) { (void)u; return InterlockedDecrement(&outer_refs); }
static const IUnknownVtbl outer_vt = { outer_qi, outer_addref, outer_release };
static IUnknown outer_obj = { (IUnknownVtbl *)&outer_vt };

/* ---- a class factory the program registers itself ---- */
static LONG my_refs, my_created;
static HRESULT WINAPI my_qi(IClassFactory *f, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IClassFactory)) { *out = f; IClassFactory_AddRef(f); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI my_addref(IClassFactory *f) { (void)f; return InterlockedIncrement(&my_refs); }
static ULONG WINAPI my_release(IClassFactory *f) { (void)f; return InterlockedDecrement(&my_refs); }
static HRESULT WINAPI my_create(IClassFactory *f, IUnknown *outer, REFIID iid, void **out)
{
    (void)outer; (void)iid;
    InterlockedIncrement(&my_created);
    *out = &outer_obj;                                   /* any object will do */
    IUnknown_AddRef(&outer_obj);
    (void)f;
    return S_OK;
}
static HRESULT WINAPI my_lock(IClassFactory *f, BOOL l) { (void)f; (void)l; return S_OK; }
static const IClassFactoryVtbl my_vt = { my_qi, my_addref, my_release, my_create, my_lock };
static IClassFactory my_factory = { (IClassFactoryVtbl *)&my_vt };

static DWORD shared_cookie;
static HRESULT other_get, other_revoke, other_register_mta;
static DWORD WINAPI other_sta(void *arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IClassFactory *cf = (IClassFactory *)1;
    other_get = CoGetClassObject(&CLSID_Mine, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
    if (cf && cf != (IClassFactory *)1) IClassFactory_Release(cf);
    other_revoke = CoRevokeClassObject(shared_cookie);
    CoUninitialize();
    return 0;
}
static DWORD WINAPI no_com_thread(void *arg)
{
    (void)arg;                                            /* never calls CoInitializeEx: uses the MTA kept by a cookie */
    DWORD c = 0;
    other_register_mta = CoRegisterClassObject(&CLSID_Unknown, (IUnknown *)&my_factory, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &c);
    if (other_register_mta == S_OK) CoRevokeClassObject(c);
    return 0;
}

/* ---- a moniker that compares by name, for the running object table ---- */
typedef struct { IMoniker iface; LONG refs; const WCHAR *name; } name_moniker;
static HRESULT WINAPI nm_qi(IMoniker *m, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMoniker)) { *out = m; IMoniker_AddRef(m); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI nm_addref(IMoniker *m) { return InterlockedIncrement(&((name_moniker *)m)->refs); }
static ULONG WINAPI nm_release(IMoniker *m) { return InterlockedDecrement(&((name_moniker *)m)->refs); }
static HRESULT WINAPI nm_isequal(IMoniker *m, IMoniker *o)
{
    return o && o->lpVtbl == m->lpVtbl && !lstrcmpW(((name_moniker *)m)->name, ((name_moniker *)o)->name) ? S_OK : S_FALSE;
}
static HRESULT WINAPI nm_fail() { return E_NOTIMPL; }
static IMonikerVtbl nm_vt;
static void nm_init(name_moniker *m, const WCHAR *name)
{
    void **slots = (void **)&nm_vt;
    for (size_t i = 0; i < sizeof nm_vt / sizeof(void *); i++) slots[i] = (void *)nm_fail;
    nm_vt.QueryInterface = nm_qi; nm_vt.AddRef = nm_addref; nm_vt.Release = nm_release; nm_vt.IsEqual = nm_isequal;
    m->iface.lpVtbl = &nm_vt; m->refs = 1; m->name = name;
}

static void test_inproc_servers(void)
{
    char path[MAX_PATH];
    GetModuleFileNameA(NULL, path, sizeof path);
    *strrchr(path, '\\') = 0;
    strcat(path, "\\comserver.dll");
    ITestAdd *a = (ITestAdd *)1;

    /* not registered anywhere */
    CHECK_HR(CoCreateInstance(&CLSID_TestAdd, NULL, CLSCTX_INPROC_SERVER, &IID_ITestAdd, (void **)&a), REGDB_E_CLASSNOTREG);
    CHECK(a == NULL);
    CHECK_HR(CoCreateInstance(&CLSID_TestAdd, NULL, CLSCTX_INPROC_SERVER, &IID_ITestAdd, NULL), E_POINTER);
    CHECK_HR(CoGetClassObject(&CLSID_TestAdd, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, NULL), E_INVALIDARG);

    /* a per-user registration (what non-elevated installers write) */
    set_class_value(&CLSID_TestAdd, "InprocServer32", path);
    CHECK_HR(CoCreateInstance(&CLSID_TestAdd, NULL, CLSCTX_INPROC_SERVER, &IID_ITestAdd, (void **)&a), S_OK);
    HMODULE srv = GetModuleHandleA("comserver.dll");
    CHECK(a && srv);
    if (a) { CHECK(a->vt->Add(a, 2, 3) == 5); a->vt->Release(a); }
    LONG (WINAPI *objects)(void) = srv ? (void *)GetProcAddress(srv, "TestServerObjects") : NULL;
    CHECK(objects && objects() == 0);
    /* only an out-of-process server was asked for: the in-process registration does not answer */
    CHECK_HR(CoCreateInstance(&CLSID_TestAdd, NULL, CLSCTX_LOCAL_SERVER, &IID_ITestAdd, (void **)&a), REGDB_E_CLASSNOTREG);

    /* CoCreateInstanceEx: several interfaces at once, one missing */
    MULTI_QI mq[2] = { { &IID_ITestAdd, NULL, 0 }, { &IID_IDispatch, NULL, 0 } };
    CHECK_HR(CoCreateInstanceEx(&CLSID_TestAdd, NULL, CLSCTX_INPROC_SERVER, NULL, 2, mq), CO_S_NOTALLINTERFACES);
    CHECK(mq[0].hr == S_OK && mq[0].pItf && mq[1].hr == E_NOINTERFACE && !mq[1].pItf);
    if (mq[0].pItf) IUnknown_Release(mq[0].pItf);
    CHECK_HR(CoCreateInstanceEx(&CLSID_TestAdd, NULL, CLSCTX_INPROC_SERVER, NULL, 0, mq), E_INVALIDARG);

    /* aggregation: only IUnknown may be asked for; the inner object delegates to the outer one */
    CHECK_HR(CoCreateInstance(&CLSID_TestAdd, &outer_obj, CLSCTX_INPROC_SERVER, &IID_ITestAdd, (void **)&a), CLASS_E_NOAGGREGATION);
    CHECK(a == NULL);
    CHECK_HR(CoCreateInstance(&CLSID_TestAdd, &outer_obj, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&outer_inner), S_OK);
    if (outer_inner) {
        ITestAdd *via = NULL;
        LONG before = outer_refs;
        CHECK_HR(IUnknown_QueryInterface(&outer_obj, &IID_ITestAdd, (void **)&via), S_OK);
        CHECK(via && via->vt->Add(via, 40, 2) == 42);
        CHECK(outer_refs == before + 1);                   /* ITestAdd's AddRef went to the controlling unknown */
        if (via) via->vt->Release(via);
        CHECK(outer_refs == before);
        IUnknown_Release(outer_inner);
        outer_inner = NULL;
    }

    /* CoGetClassObject, then CoFreeUnusedLibraries once the server agrees */
    IClassFactory *cf = NULL;
    CHECK_HR(CoGetClassObject(&CLSID_TestAdd, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf), S_OK);
    CHECK(cf != NULL);
    CoFreeUnusedLibraries();
    CHECK(GetModuleHandleA("comserver.dll") != NULL);       /* the factory is still referenced */
    if (cf) IClassFactory_Release(cf);
    CoFreeUnusedLibraries();                               /* the server agrees: COM drops its reference */
    a = NULL;                                              /* (Titania's FreeLibrary keeps images mapped) */
    CHECK_HR(CoCreateInstance(&CLSID_TestAdd, NULL, CLSCTX_INPROC_SERVER, &IID_ITestAdd, (void **)&a), S_OK);
    if (a) { CHECK(a->vt->Add(a, 7, 8) == 15); a->vt->Release(a); }

    /* TreatAs: the alias activates the emulating class */
    set_class_value(&CLSID_Alias, "TreatAs", "{6D1F4A60-3C2B-4E59-9A1E-2B7C5D9E0F11}");
    a = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_Alias, NULL, CLSCTX_INPROC_SERVER, &IID_ITestAdd, (void **)&a), S_OK);
    if (a) { CHECK(a->vt->Add(a, -1, 1) == 0); a->vt->Release(a); }

    /* broken registrations */
    set_class_value(&CLSID_Missing, "InprocServer32", "C:\\no\\such\\server.dll");
    CHECK_HR(CoCreateInstance(&CLSID_Missing, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&a), HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND));
    set_class_value(&CLSID_NoExport, "InprocServer32", "kernel32.dll");
    CHECK_HR(CoCreateInstance(&CLSID_NoExport, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&a), CO_E_ERRORINDLL);
    set_class_value(&CLSID_Local, "LocalServer32", "C:\\windows\\server.exe");
    CHECK_HR(CoCreateInstance(&CLSID_Local, NULL, CLSCTX_LOCAL_SERVER, &IID_IUnknown, (void **)&a), CO_E_SERVER_EXEC_FAILURE);
    CHECK_HR(CoCreateInstance(&CLSID_Local, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&a), REGDB_E_CLASSNOTREG);

    CoFreeUnusedLibraries();
    delete_class(&CLSID_TestAdd); delete_class(&CLSID_Alias); delete_class(&CLSID_Missing);
    delete_class(&CLSID_NoExport); delete_class(&CLSID_Local);
}

static void test_registered_class_objects(void)
{
    DWORD cookie = 0, c2 = 0;
    IClassFactory *cf = NULL;
    LONG base = my_refs;
    CHECK_HR(CoRegisterClassObject(&CLSID_Mine, (IUnknown *)&my_factory, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, NULL), E_INVALIDARG);
    CHECK_HR(CoRegisterClassObject(&CLSID_Mine, NULL, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie), E_INVALIDARG);
    CHECK_HR(CoRegisterClassObject(&CLSID_Mine, (IUnknown *)&my_factory, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie), S_OK);
    CHECK(cookie != 0 && my_refs == base + 1);              /* the table holds a reference */
    CHECK_HR(CoRegisterClassObject(&CLSID_Mine, (IUnknown *)&my_factory, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &c2), CO_E_OBJISREG);
    CHECK(c2 == 0);
    CHECK_HR(CoGetClassObject(&CLSID_Mine, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf), S_OK);
    CHECK(cf == &my_factory);
    if (cf) IClassFactory_Release(cf);
    IUnknown *made = NULL;
    my_created = 0;
    CHECK_HR(CoCreateInstance(&CLSID_Mine, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&made), S_OK);
    CHECK(made == &outer_obj && my_created == 1);
    if (made) IUnknown_Release(made);

    /* another STA neither sees the registration nor can revoke it */
    shared_cookie = cookie;
    HANDLE t = CreateThread(NULL, 0, other_sta, NULL, 0, NULL);
    WaitForSingleObject(t, INFINITE); CloseHandle(t);
    CHECK(other_get == REGDB_E_CLASSNOTREG);
    CHECK(other_revoke == RPC_E_WRONG_THREAD);

    CHECK_HR(CoRevokeClassObject(cookie), S_OK);
    CHECK(my_refs == base);
    CHECK_HR(CoRevokeClassObject(cookie), E_INVALIDARG);
    CHECK_HR(CoGetClassObject(&CLSID_Mine, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf), REGDB_E_CLASSNOTREG);

    /* suspended until CoResumeClassObjects */
    CHECK_HR(CoRegisterClassObject(&CLSID_Mine, (IUnknown *)&my_factory, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE | REGCLS_SUSPENDED, &cookie), S_OK);
    CHECK_HR(CoGetClassObject(&CLSID_Mine, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf), REGDB_E_CLASSNOTREG);
    CHECK_HR(CoResumeClassObjects(), S_OK);
    CHECK_HR(CoGetClassObject(&CLSID_Mine, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf), S_OK);
    if (cf) IClassFactory_Release(cf);

    /* a registration dies with its apartment */
    CoUninitialize();
    CHECK(my_refs == base);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK_HR(CoGetClassObject(&CLSID_Mine, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf), REGDB_E_CLASSNOTREG);

    /* CoLockObjectExternal */
    LONG r = outer_refs;
    CHECK_HR(CoLockObjectExternal(&outer_obj, TRUE, FALSE), S_OK);
    CHECK(outer_refs == r + 1);
    CHECK_HR(CoLockObjectExternal(&outer_obj, FALSE, TRUE), S_OK);
    CHECK(outer_refs == r);
    CHECK_HR(CoLockObjectExternal(NULL, TRUE, FALSE), E_INVALIDARG);
}

static void test_mta_usage(void)
{
    CO_MTA_USAGE_COOKIE c = NULL;
    CHECK_HR(CoIncrementMTAUsage(NULL), E_INVALIDARG);
    CHECK_HR(CoIncrementMTAUsage(&c), S_OK);
    CHECK(c != NULL);
    HANDLE t = CreateThread(NULL, 0, no_com_thread, NULL, 0, NULL);
    WaitForSingleObject(t, INFINITE); CloseHandle(t);
    CHECK(other_register_mta == S_OK);                    /* the implicit MTA exists */
    CHECK_HR(CoDecrementMTAUsage(c), S_OK);
    t = CreateThread(NULL, 0, no_com_thread, NULL, 0, NULL);
    WaitForSingleObject(t, INFINITE); CloseHandle(t);
    CHECK(other_register_mta == CO_E_NOTINITIALIZED);     /* no MTA left */
}

static void test_bind_ctx(void)
{
    IBindCtx *b = (IBindCtx *)1;
    CHECK_HR(CreateBindCtx(1, &b), E_INVALIDARG);
    CHECK_HR(CreateBindCtx(0, NULL), E_INVALIDARG);
    CHECK_HR(CreateBindCtx(0, &b), S_OK);
    if (!b || b == (IBindCtx *)1) return;
    BIND_OPTS o = { sizeof o };
    CHECK_HR(IBindCtx_GetBindOptions(b, &o), S_OK);
    CHECK(o.cbStruct == sizeof o && o.grfMode == STGM_READWRITE && o.grfFlags == 0 && o.dwTickCountDeadline == 0);
    BIND_OPTS2 o2 = { sizeof o2 };
    CHECK_HR(IBindCtx_GetBindOptions(b, (BIND_OPTS *)&o2), S_OK);
    CHECK(o2.cbStruct == sizeof o2 && o2.dwClassContext == CLSCTX_SERVER && o2.locale == GetThreadLocale());
    o.grfFlags = BIND_MAYBOTHERUSER; o.grfMode = STGM_READ; o.dwTickCountDeadline = 500;
    CHECK_HR(IBindCtx_SetBindOptions(b, &o), S_OK);
    o2.cbStruct = sizeof o2;
    CHECK_HR(IBindCtx_GetBindOptions(b, (BIND_OPTS *)&o2), S_OK);
    CHECK(o2.grfFlags == BIND_MAYBOTHERUSER && o2.grfMode == STGM_READ && o2.dwTickCountDeadline == 500 && o2.dwClassContext == CLSCTX_SERVER);
    struct { BIND_OPTS3 o; char extra[64]; } big = { { sizeof big } };
    CHECK_HR(IBindCtx_SetBindOptions(b, (BIND_OPTS *)&big), E_INVALIDARG);

    IUnknown *got = NULL;
    CHECK_HR(IBindCtx_RegisterObjectParam(b, (LPOLESTR)L"key", &outer_obj), S_OK);
    CHECK_HR(IBindCtx_GetObjectParam(b, (LPOLESTR)L"key", &got), S_OK);
    CHECK(got == &outer_obj);
    if (got) IUnknown_Release(got);
    CHECK_HR(IBindCtx_GetObjectParam(b, (LPOLESTR)L"other", &got), E_FAIL);
    CHECK(got == NULL);
    IEnumString *es = NULL;
    CHECK_HR(IBindCtx_EnumObjectParam(b, &es), S_OK);
    if (es) {
        LPOLESTR s = NULL; ULONG n = 0;
        CHECK_HR(IEnumString_Next(es, 1, &s, &n), S_OK);
        CHECK(n == 1 && s && !lstrcmpW(s, L"key"));
        CoTaskMemFree(s);
        CHECK_HR(IEnumString_Next(es, 1, &s, &n), S_FALSE);
        CHECK(n == 0);
        IEnumString_Release(es);
    }
    CHECK_HR(IBindCtx_RevokeObjectParam(b, (LPOLESTR)L"key"), S_OK);
    CHECK_HR(IBindCtx_RevokeObjectParam(b, (LPOLESTR)L"key"), E_FAIL);

    LONG r = outer_refs;
    CHECK_HR(IBindCtx_RegisterObjectBound(b, &outer_obj), S_OK);
    CHECK(outer_refs == r + 1);
    CHECK_HR(IBindCtx_RevokeObjectBound(b, &outer_obj), S_OK);
    CHECK_HR(IBindCtx_RevokeObjectBound(b, &outer_obj), MK_E_NOTBOUND);
    CHECK_HR(IBindCtx_RegisterObjectBound(b, &outer_obj), S_OK);
    CHECK_HR(IBindCtx_ReleaseBoundObjects(b), S_OK);
    CHECK(outer_refs == r);
    CHECK_HR(IBindCtx_RegisterObjectBound(b, NULL), E_INVALIDARG);

    IRunningObjectTable *rot = NULL;
    CHECK_HR(IBindCtx_GetRunningObjectTable(b, &rot), S_OK);
    CHECK(rot != NULL);
    if (rot) IRunningObjectTable_Release(rot);
    IBindCtx_Release(b);
}

static void test_rot(void)
{
    IRunningObjectTable *rot = (IRunningObjectTable *)1;
    CHECK_HR(GetRunningObjectTable(1, &rot), E_UNEXPECTED);
    CHECK_HR(GetRunningObjectTable(0, &rot), S_OK);
    if (!rot || rot == (IRunningObjectTable *)1) return;
    name_moniker m1, m1b, m2;
    nm_init(&m1, L"doc1"); nm_init(&m1b, L"doc1"); nm_init(&m2, L"doc2");
    DWORD k1 = 0, k2 = 0;
    LONG r = outer_refs;
    CHECK_HR(IRunningObjectTable_IsRunning(rot, &m1.iface), S_FALSE);
    CHECK_HR(IRunningObjectTable_Register(rot, 0, &outer_obj, &m1.iface, &k1), S_OK);
    CHECK(k1 != 0 && outer_refs == r + 1 && m1.refs == 2);
    CHECK_HR(IRunningObjectTable_Register(rot, 0, &outer_obj, &m1b.iface, &k2), MK_S_MONIKERALREADYREGISTERED);
    CHECK(k2 != 0 && k2 != k1);
    CHECK_HR(IRunningObjectTable_Revoke(rot, k2), S_OK);
    CHECK_HR(IRunningObjectTable_IsRunning(rot, &m1b.iface), S_OK);          /* equal names match */
    CHECK_HR(IRunningObjectTable_IsRunning(rot, &m2.iface), S_FALSE);
    IUnknown *got = NULL;
    CHECK_HR(IRunningObjectTable_GetObject(rot, &m1b.iface, &got), S_OK);
    CHECK(got == &outer_obj);
    if (got) IUnknown_Release(got);
    CHECK_HR(IRunningObjectTable_GetObject(rot, &m2.iface, &got), MK_E_UNAVAILABLE);
    CHECK(got == NULL);
    FILETIME ft = { 1234, 5678 }, back = { 0, 0 };
    CHECK_HR(IRunningObjectTable_NoteChangeTime(rot, k1, &ft), S_OK);
    CHECK_HR(IRunningObjectTable_GetTimeOfLastChange(rot, &m1.iface, &back), S_OK);
    CHECK(back.dwLowDateTime == 1234 && back.dwHighDateTime == 5678);
    CHECK_HR(IRunningObjectTable_GetTimeOfLastChange(rot, &m2.iface, &back), MK_E_UNAVAILABLE);
    CHECK_HR(IRunningObjectTable_NoteChangeTime(rot, 0xdead, &ft), E_INVALIDARG);
    IEnumMoniker *en = NULL;
    CHECK_HR(IRunningObjectTable_EnumRunning(rot, &en), S_OK);
    if (en) {
        IMoniker *ms[4] = { 0 }; ULONG n = 0;
        CHECK_HR(IEnumMoniker_Next(en, 4, ms, &n), S_FALSE);
        CHECK(n == 1 && ms[0] == &m1.iface);
        for (ULONG i = 0; i < n; i++) IMoniker_Release(ms[i]);
        CHECK_HR(IEnumMoniker_Reset(en), S_OK);
        CHECK_HR(IEnumMoniker_Skip(en, 2), S_FALSE);
        IEnumMoniker_Release(en);
    }
    CHECK_HR(IRunningObjectTable_Revoke(rot, k1), S_OK);
    CHECK(outer_refs == r && m1.refs == 1);
    CHECK_HR(IRunningObjectTable_Revoke(rot, k1), E_INVALIDARG);
    CHECK_HR(IRunningObjectTable_IsRunning(rot, &m1.iface), S_FALSE);
    CHECK_HR(IRunningObjectTable_Register(rot, 0, NULL, &m1.iface, &k1), E_INVALIDARG);
    IRunningObjectTable_Release(rot);
}

/* COM server helpers MicrosoftEdgeUpdate.exe delay-loads (0xC06D007F while missing): call context
 * (no call in progress), server process references, class streams, OleLockRunning, CoGetObject */
static void test_server_helpers(void)
{
    IUnknown *ctx = (IUnknown *)1;
    CHECK_HR(CoGetCallContext(&IID_IUnknown, (void **)&ctx), RPC_E_CALL_COMPLETE);
    CHECK(ctx == NULL);
    CHECK_HR(CoImpersonateClient(), RPC_E_CALL_COMPLETE);
    CHECK_HR(CoRevertToSelf(), RPC_E_CALL_COMPLETE);
    CHECK(CoAddRefServerProcess() == 1 && CoAddRefServerProcess() == 2);
    CHECK(CoReleaseServerProcess() == 1 && CoReleaseServerProcess() == 0 && CoReleaseServerProcess() == 0);
    /* WriteClassStm / ReadClassStm / OleSaveToStream */
    IStream *s = NULL;
    CHECK_HR(CreateStreamOnHGlobal(NULL, TRUE, &s), S_OK);
    if (s) {
        CLSID got;
        LARGE_INTEGER zero = { 0 };
        CHECK_HR(WriteClassStm(s, &CLSID_Mine), S_OK);
        CHECK_HR(OleSaveToStream(NULL, s), S_OK);   /* no object: CLSID_NULL */
        IStream_Seek(s, zero, STREAM_SEEK_SET, NULL);
        CHECK_HR(ReadClassStm(s, &got), S_OK);
        CHECK(IsEqualGUID(&got, &CLSID_Mine));
        CHECK_HR(ReadClassStm(s, &got), S_OK);
        CHECK(IsEqualGUID(&got, &CLSID_NULL));
        CHECK_HR(ReadClassStm(s, &got), STG_E_READFAULT);   /* the end of the stream */
        CHECK_HR(WriteClassStm(NULL, &CLSID_Mine), E_INVALIDARG);
        CHECK_HR(OleSaveToStream(NULL, NULL), E_INVALIDARG);
        IStream_Release(s);
    }
    /* OleLockRunning: an object without IRunnableObject is fine */
    CHECK_HR(OleLockRunning((IUnknown *)&my_factory, TRUE, FALSE), S_OK);
    CHECK_HR(OleLockRunning(NULL, TRUE, FALSE), E_INVALIDARG);
    /* CoGetObject: class monikers create the object, other names do not parse */
    DWORD cookie = 0;
    CHECK_HR(CoRegisterClassObject(&CLSID_Mine, (IUnknown *)&my_factory, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie), S_OK);
    IUnknown *made = NULL;
    CHECK_HR(CoGetObject(L"new:{6D1F4A66-3C2B-4E59-9A1E-2B7C5D9E0F11}", NULL, &IID_IUnknown, (void **)&made), S_OK);
    CHECK(made == &outer_obj);
    if (made) IUnknown_Release(made);
    made = NULL;
    CHECK_HR(CoGetObject(L"Elevation:Administrator!new:{6D1F4A66-3C2B-4E59-9A1E-2B7C5D9E0F11}", NULL, &IID_IUnknown, (void **)&made), S_OK);
    if (made) IUnknown_Release(made);
    CoRevokeClassObject(cookie);
    CHECK_HR(CoGetObject(L"winmgmts:\\\\.\\root\\nothing", NULL, &IID_IUnknown, (void **)&made), MK_E_SYNTAX);
    CHECK_HR(CoGetObject(L"new:{6D1F4A66-3C2B-4E59-9A1E-2B7C5D9E0F11}", NULL, &IID_IUnknown, NULL), E_POINTER);
}

int main(void)
{
    DWORD c;
    /* no apartment and no MTA yet */
    CHECK_HR(CoRegisterClassObject(&CLSID_Mine, (IUnknown *)&my_factory, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &c), CO_E_NOTINITIALIZED);
    CHECK_HR(CoRevokeClassObject(1), CO_E_NOTINITIALIZED);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_inproc_servers();
    test_registered_class_objects();
    test_mta_usage();
    test_bind_ctx();
    test_rot();
    test_server_helpers();
    CoUninitialize();
    if (!fails) printf("COMRT OK\n");
    return fails;
}
