/* COM activation and binding (src/com_runtime.cpp): in-process servers from the registry (HKCU
 * Software\Classes, TreatAs, aggregation, CoFreeUnusedLibraries), CoRegisterClassObject per
 * apartment, CoLockObjectExternal, MTA usage cookies, bind contexts and the running object table.
 * At least one successful and one failing case each. */
#define COBJMACROS
#include <stdio.h>
#include <windows.h>
#include <objbase.h>
#include <objidl.h>
#include <ole2.h>
#include <oleidl.h>
#include <wchar.h>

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
    if (!outer_inner) { *out = NULL; return E_NOINTERFACE; }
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
static HRESULT WINAPI nm_issys_ptr(IMoniker *m, DWORD *out)
{ (void)m; if (!out) return E_POINTER; *out = MKSYS_POINTERMONIKER; return S_OK; }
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
    CHECK_HR(CoCreateInstance(&CLSID_TestAdd, NULL, CLSCTX_INPROC_SERVER, &IID_ITestAdd, NULL), E_INVALIDARG);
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
    /* a redistributable's class (XAudio2 2.7) whose registered server does not load: the load error, as Windows
     * (review 120 R2: REGDB_E_CLASSNOTREG) */
    {
        static const GUID CLSID_XAudio27 = { 0x5a508685, 0xa254, 0x4fba, { 0x9b, 0x82, 0x9a, 0x24, 0xb0, 0x03, 0x06, 0xaf } };
        set_class_value(&CLSID_XAudio27, "InprocServer32", "C:\\no\\such\\xaudio2_7.dll");
        CHECK_HR(CoCreateInstance(&CLSID_XAudio27, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&a), HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND));
        delete_class(&CLSID_XAudio27);
    }

    /* HKCR's merged view (review K2.6): the per-user registration hides a broken machine one, and a ProgID
     * registered per user (HKCU\Software\Classes\<ProgID>\CLSID) resolves (before: HKCR was HKLM's alone) */
    {
        WCHAR g[40]; char key[200], ga[40]; CLSID c;
        StringFromGUID2(&CLSID_TestAdd, g, 40);
        WideCharToMultiByte(CP_ACP, 0, g, -1, ga, sizeof ga, NULL, NULL);
        snprintf(key, sizeof key, "Software\\Classes\\CLSID\\%s\\InprocServer32", ga);
        CHECK(RegSetKeyValueA(HKEY_LOCAL_MACHINE, key, NULL, REG_SZ, "C:\\no\\such\\machine.dll", 24) == ERROR_SUCCESS);
        a = NULL;
        CHECK_HR(CoCreateInstance(&CLSID_TestAdd, NULL, CLSCTX_INPROC_SERVER, &IID_ITestAdd, (void **)&a), S_OK);
        if (a) { CHECK(a->vt->Add(a, 20, 22) == 42); a->vt->Release(a); }
        CHECK(RegSetKeyValueA(HKEY_CURRENT_USER, "Software\\Classes\\Titania.TestAdd.1\\CLSID", NULL, REG_SZ, ga, (DWORD)strlen(ga) + 1) == ERROR_SUCCESS);
        memset(&c, 0, sizeof c);
        CHECK_HR(CLSIDFromProgID(L"Titania.TestAdd.1", &c), S_OK);
        CHECK(IsEqualGUID(&c, &CLSID_TestAdd));
        a = NULL;
        CHECK_HR(CoCreateInstance(&c, NULL, CLSCTX_INPROC_SERVER, &IID_ITestAdd, (void **)&a), S_OK);
        if (a) a->vt->Release(a);
        CHECK_HR(CLSIDFromProgID(L"Titania.NoSuchProgId.1", &c), CO_E_CLASSSTRING);
        snprintf(key, sizeof key, "Software\\Classes\\CLSID\\%s", ga);
        RegDeleteTreeA(HKEY_LOCAL_MACHINE, key);
        RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\Classes\\Titania.TestAdd.1");
    }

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
    CHECK_HR(CoRegisterClassObject(&CLSID_Mine, (IUnknown *)&my_factory, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &c2), S_OK);
    CHECK(c2 != 0 && c2 != cookie && my_refs == base + 2);   /* the same class twice: two registrations (Windows 11, comrt:256/257) */
    CHECK_HR(CoGetClassObject(&CLSID_Mine, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf), S_OK);
    CHECK(cf == &my_factory);
    if (cf) IClassFactory_Release(cf);
    IUnknown *made = NULL;
    my_created = 0;
    CHECK_HR(CoCreateInstance(&CLSID_Mine, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&made), S_OK);
    CHECK(made == &outer_obj && my_created == 1);
    if (made) IUnknown_Release(made);

    /* another STA does not see the registration, but may revoke it (Win8+; XP said RPC_E_WRONG_THREAD) */
    shared_cookie = cookie;
    HANDLE t = CreateThread(NULL, 0, other_sta, NULL, 0, NULL);
    WaitForSingleObject(t, INFINITE); CloseHandle(t);
    CHECK(other_get == REGDB_E_CLASSNOTREG);
    CHECK(other_revoke == S_OK);

    CHECK_HR(CoRevokeClassObject(cookie), S_OK);
    CHECK(my_refs == base + 1);                             /* the second one is still there (Windows 11, comrt:275) */
    CHECK_HR(CoRevokeClassObject(cookie), S_OK); /* Win10 26100: revoking an already-revoked cookie returns S_OK */
    CHECK_HR(CoGetClassObject(&CLSID_Mine, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf), S_OK);   /* comrt:277 */
    CHECK(cf == &my_factory);
    if (cf) IClassFactory_Release(cf);

    /* suspended until CoResumeClassObjects */
    CHECK_HR(CoRegisterClassObject(&CLSID_Mine, (IUnknown *)&my_factory, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE | REGCLS_SUSPENDED, &cookie), S_OK);
    CHECK_HR(CoGetClassObject(&CLSID_Mine, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf), REGDB_E_CLASSNOTREG);
    /* it resumes classes registered for other processes only (Windows 11, comrt:282/283) */
    CHECK_HR(CoResumeClassObjects(), 0x800706c6);
    CHECK_HR(CoGetClassObject(&CLSID_Mine, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf), REGDB_E_CLASSNOTREG);
    CHECK(cf == NULL);
    DWORD c3 = 0;
    CHECK_HR(CoRegisterClassObject(&CLSID_Mine, (IUnknown *)&my_factory, CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE | REGCLS_SUSPENDED, &c3), S_OK);
    CHECK_HR(CoGetClassObject(&CLSID_Mine, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf), REGDB_E_CLASSNOTREG);
    CHECK_HR(CoResumeClassObjects(), S_OK);
    CHECK_HR(CoGetClassObject(&CLSID_Mine, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf), S_OK);
    CHECK(cf == &my_factory);
    if (cf) IClassFactory_Release(cf);
    CHECK_HR(CoRevokeClassObject(c3), S_OK);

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
    CHECK_HR(CreateBindCtx(1, &b), S_OK);   /* Windows 26100 takes 1; other bits are still E_INVALIDARG */
    if (b && b != (IBindCtx *)1) IBindCtx_Release(b);
    CHECK_HR(CreateBindCtx(0xdeadbeef, &b), E_INVALIDARG);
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
    IEnumString *es = (IEnumString *)(uintptr_t)0x1;
    CHECK_HR(IBindCtx_EnumObjectParam(b, &es), E_NOTIMPL);
    CHECK(es == NULL);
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
    CHECK_HR(IBindCtx_RegisterObjectBound(b, NULL), S_OK);

    IRunningObjectTable *rot = NULL;
    CHECK_HR(IBindCtx_GetRunningObjectTable(b, &rot), S_OK);
    CHECK(rot != NULL);
    if (rot) IRunningObjectTable_Release(rot);
    IBindCtx_Release(b);
}

static void test_rot(void)
{
    IRunningObjectTable *rot = (IRunningObjectTable *)1;
    CHECK_HR(GetRunningObjectTable(1, &rot), S_OK);         /* Windows 11, comrt:372 */
    CHECK(rot != NULL && rot != (IRunningObjectTable *)1);
    if (rot && rot != (IRunningObjectTable *)1) IRunningObjectTable_Release(rot);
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
    CHECK(ctx == (IUnknown *)1);   /* left alone (Windows 11, comrt:424) */
    CHECK_HR(CoGetCallContext(&IID_IUnknown, NULL), E_INVALIDARG);
    CHECK_HR(CoImpersonateClient(), RPC_E_CALL_COMPLETE);
    CHECK_HR(CoRevertToSelf(), RPC_E_CALL_COMPLETE);
    CHECK(CoAddRefServerProcess() == 1 && CoAddRefServerProcess() == 2);
    /* Win11 26100: CoReleaseServerProcess is an unclamped InterlockedDecrement (returns 0xFFFFFFFF below 0) */
    CHECK(CoReleaseServerProcess() == 1 && CoReleaseServerProcess() == 0 && CoReleaseServerProcess() == (ULONG)-1);
    CHECK(CoAddRefServerProcess() == 0); /* restore refcount to 0 */
    /* WriteClassStm / ReadClassStm / OleSaveToStream */
    IStream *s = NULL;
    CHECK_HR(CreateStreamOnHGlobal(NULL, TRUE, &s), S_OK);
    if (s) {
        CLSID got;
        LARGE_INTEGER zero = { 0 };
        CHECK_HR(WriteClassStm(s, &CLSID_Mine), S_OK);
        CHECK_HR(OleSaveToStream(NULL, s), E_INVALIDARG);   /* and nothing is written (Windows 11, comrt:439/443) */
        IStream_Seek(s, zero, STREAM_SEEK_SET, NULL);
        CHECK_HR(ReadClassStm(s, &got), S_OK);
        CHECK(IsEqualGUID(&got, &CLSID_Mine));
        CHECK_HR(ReadClassStm(s, &got), STG_E_READFAULT);   /* the end of the stream */
        CHECK(IsEqualGUID(&got, &CLSID_NULL));
        CHECK_HR(ReadClassStm(s, &got), STG_E_READFAULT);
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
    /* winmgmts: now parses through CLSID_WinMGMTS (wbemdisp) and rejects an invalid namespace */
    CHECK_HR(CoGetObject(L"winmgmts:\\\\.\\root\\nothing", NULL, &IID_IUnknown, (void **)&made), (HRESULT)0x8004100E);
    CHECK_HR(CoGetObject(L"nosuchmoniker:foo", NULL, &IID_IUnknown, (void **)&made), MK_E_SYNTAX);
    CHECK_HR(CoGetObject(L"new:{6D1F4A66-3C2B-4E59-9A1E-2B7C5D9E0F11}", NULL, &IID_IUnknown, NULL), E_INVALIDARG);   /* Windows 11, comrt:467 */

    /* CoGetObject M2 regressions: Elevation: stripped for non-new: monikers + BIND_OPTS validated */
    made = NULL;
    CHECK_HR(CoGetObject(L"Elevation:Administrator!winmgmts:\\\\.\\root\\cimv2", NULL, &IID_IUnknown, (void **)&made), S_OK);
    CHECK(made != NULL);
    if (made) IUnknown_Release(made);
    BIND_OPTS bad_bo = { 9999, 0, 0, 0 };
    made = NULL;
    CHECK_HR(CoGetObject(L"winmgmts:\\\\.\\root\\cimv2", &bad_bo, &IID_IUnknown, (void **)&made), E_INVALIDARG);
    BIND_OPTS ok_bo = { sizeof(BIND_OPTS), 0, STGM_READ, 0 };
    made = NULL;
    CHECK_HR(CoGetObject(L"winmgmts:\\\\.\\root\\cimv2", &ok_bo, &IID_IUnknown, (void **)&made), S_OK);
    CHECK(made != NULL);
    if (made) IUnknown_Release(made);

    /* PointerMoniker H5 + L5 regressions: foreign IMoniker claiming MKSYS_POINTERMONIKER & anti-moniker cancellation */
    {
        IMoniker *pm1 = NULL, *pm2 = NULL, *anti = NULL, *comp = (IMoniker *)1;
        CHECK_HR(CreatePointerMoniker(&outer_obj, &pm1), S_OK);
        CHECK_HR(CreatePointerMoniker(&outer_obj, &pm2), S_OK);
        CHECK_HR(IMoniker_IsEqual(pm1, pm2), S_OK);

        name_moniker fake_pm;
        nm_init(&fake_pm, L"fake");
        IMonikerVtbl fake_vt = nm_vt;
        fake_vt.IsSystemMoniker = nm_issys_ptr;
        fake_pm.iface.lpVtbl = &fake_vt;
        CHECK_HR(IMoniker_IsEqual(pm1, &fake_pm.iface), S_FALSE);

        CHECK_HR(CreateAntiMoniker(&anti), S_OK);
        CHECK_HR(IMoniker_ComposeWith(pm1, anti, FALSE, &comp), S_OK);
        CHECK(comp == NULL);
        IMoniker_Release(anti);
        IMoniker_Release(pm2);
        IMoniker_Release(pm1);
    }
}


/* ---- OLE document helpers (src/ole32_ole.cpp) ---- */
/* an in-memory IStorage: named HGLOBAL streams and a class id */
typedef struct { IStorage iface; LONG ref; CLSID clsid; WCHAR names[4][32]; IStream *streams[4]; } mem_stg;
static HRESULT WINAPI ms_qi(IStorage *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IStorage)) { *out = s; IStorage_AddRef(s); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(IStorage *s) { return InterlockedIncrement(&((mem_stg *)s)->ref); }
static ULONG WINAPI ms_release(IStorage *s) { return InterlockedDecrement(&((mem_stg *)s)->ref); }
static HRESULT WINAPI ms_create(IStorage *s, LPCOLESTR name, DWORD mode, DWORD r1, DWORD r2, IStream **out)
{
    mem_stg *m = (mem_stg *)s; (void)mode; (void)r1; (void)r2;
    int slot = -1;
    for (int i = 0; i < 4; i++) if (m->streams[i] && !wcscmp(m->names[i], name)) slot = i;
    if (slot < 0) for (int i = 0; i < 4; i++) if (!m->streams[i]) { slot = i; break; }
    if (slot < 0) return STG_E_INSUFFICIENTMEMORY;
    if (m->streams[slot]) IStream_Release(m->streams[slot]);
    CreateStreamOnHGlobal(NULL, TRUE, &m->streams[slot]);
    lstrcpyW(m->names[slot], name);
    IStream_Clone(m->streams[slot], out);
    return S_OK;
}
static HRESULT WINAPI ms_open(IStorage *s, LPCOLESTR name, void *r1, DWORD mode, DWORD r2, IStream **out)
{
    mem_stg *m = (mem_stg *)s; (void)r1; (void)mode; (void)r2;
    for (int i = 0; i < 4; i++) if (m->streams[i] && !wcscmp(m->names[i], name)) {
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Clone(m->streams[i], out); IStream_Seek(*out, z, STREAM_SEEK_SET, NULL);
        return S_OK;
    }
    *out = NULL;
    return STG_E_FILENOTFOUND;
}
static HRESULT WINAPI ms_notimpl() { return E_NOTIMPL; }
static HRESULT WINAPI ms_setclass(IStorage *s, REFCLSID c) { ((mem_stg *)s)->clsid = *c; return S_OK; }
static HRESULT WINAPI ms_stat(IStorage *s, STATSTG *st, DWORD flags) { (void)flags; memset(st, 0, sizeof *st); st->type = STGTY_STORAGE; st->clsid = ((mem_stg *)s)->clsid; return S_OK; }
static IStorageVtbl ms_vtbl = { ms_qi, ms_addref, ms_release, ms_create, (void *)ms_open, (void *)ms_notimpl, (void *)ms_notimpl, (void *)ms_notimpl,
    (void *)ms_notimpl, (void *)ms_notimpl, (void *)ms_notimpl, (void *)ms_notimpl, (void *)ms_notimpl, (void *)ms_notimpl, (void *)ms_notimpl,
    ms_setclass, (void *)ms_notimpl, ms_stat };
static void mem_stg_free(mem_stg *m) { for (int i = 0; i < 4; i++) if (m->streams[i]) IStream_Release(m->streams[i]); }

/* an IAdviseSink that counts */
typedef struct { IAdviseSink iface; LONG ref; int data, save, close, rename; } count_sink;
static HRESULT WINAPI cs_qi(IAdviseSink *s, REFIID iid, void **out) { if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IAdviseSink)) { *out = s; IAdviseSink_AddRef(s); return S_OK; } *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI cs_addref(IAdviseSink *s) { return InterlockedIncrement(&((count_sink *)s)->ref); }
static ULONG WINAPI cs_release(IAdviseSink *s) { return InterlockedDecrement(&((count_sink *)s)->ref); }
static void WINAPI cs_data(IAdviseSink *s, FORMATETC *f, STGMEDIUM *m) { (void)f; (void)m; ((count_sink *)s)->data++; }
static void WINAPI cs_view(IAdviseSink *s, DWORD a, LONG i) { (void)s; (void)a; (void)i; }
static void WINAPI cs_rename(IAdviseSink *s, IMoniker *mk) { (void)mk; ((count_sink *)s)->rename++; }
static void WINAPI cs_save(IAdviseSink *s) { ((count_sink *)s)->save++; }
static void WINAPI cs_close(IAdviseSink *s) { ((count_sink *)s)->close++; }
static IAdviseSinkVtbl cs_vtbl = { cs_qi, cs_addref, cs_release, cs_data, cs_view, cs_rename, cs_save, cs_close };

/* in-place frame stub: TranslateAccelerator records the command */
static WORD frame_cmd;
static HRESULT WINAPI fr_qi(IOleInPlaceFrame *f, REFIID iid, void **out) { (void)f; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fr_ref(IOleInPlaceFrame *f) { (void)f; return 1; }
static HRESULT WINAPI fr_ta(IOleInPlaceFrame *f, LPMSG m, WORD id) { (void)f; (void)m; frame_cmd = id; return S_OK; }
static IOleInPlaceFrameVtbl fr_vtbl = { fr_qi, fr_ref, fr_ref, (void *)ms_notimpl, (void *)ms_notimpl, (void *)ms_notimpl, (void *)ms_notimpl,
    (void *)ms_notimpl, (void *)ms_notimpl, (void *)ms_notimpl, (void *)ms_notimpl, (void *)ms_notimpl, (void *)ms_notimpl, (void *)ms_notimpl, fr_ta };

static int obj_cmds, frame_cmds;
static LRESULT CALLBACK obj_proc(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_COMMAND) obj_cmds++; return DefWindowProcW(h, m, w, l); }
static LRESULT CALLBACK frame_proc(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_COMMAND) frame_cmds++; return DefWindowProcW(h, m, w, l); }

static void set_sz(HKEY root, const WCHAR *path, const WCHAR *val) { HKEY k; if (!RegCreateKeyExW(root, path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) { RegSetValueExW(k, NULL, 0, REG_SZ, (const BYTE *)val, (DWORD)(wcslen(val) + 1) * 2); RegCloseKey(k); } }
static void test_ole_document_helpers(void)
{
    static const CLSID clsid = { 0x7f3c1a10, 0x1234, 0x4abc, { 0x9a, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } };
    static const CLSID other = { 0x7f3c1a11, 0x1234, 0x4abc, { 0x9a, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } };
    static const CLSID missing = { 0x7f3c1a12, 0x1234, 0x4abc, { 0x9a, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } };
    const WCHAR *base = L"CLSID\\{7F3C1A10-1234-4ABC-9A01-020304050607}";
    WCHAR p[200];
    set_sz(HKEY_CLASSES_ROOT, base, L"Titania Test Object");
    swprintf(p, 200, L"%s\\AuxUserType\\2", base); set_sz(HKEY_CLASSES_ROOT, p, L"TTO");
    swprintf(p, 200, L"%s\\MiscStatus", base); set_sz(HKEY_CLASSES_ROOT, p, L"16");
    swprintf(p, 200, L"%s\\MiscStatus\\1", base); set_sz(HKEY_CLASSES_ROOT, p, L"32");
    swprintf(p, 200, L"%s\\Verb\\0", base); set_sz(HKEY_CLASSES_ROOT, p, L"&Edit,0,2");
    swprintf(p, 200, L"%s\\Verb\\1", base); set_sz(HKEY_CLASSES_ROOT, p, L"&Open,8,3");
    swprintf(p, 200, L"%s\\Verb\\-3", base); set_sz(HKEY_CLASSES_ROOT, p, L"Hide,0,0");
    set_sz(HKEY_CLASSES_ROOT, L"CLSID\\{7F3C1A11-1234-4ABC-9A01-020304050607}", L"Other");

    /* OleRegGetUserType */
    LPOLESTR s = NULL;
    CHECK_HR(OleRegGetUserType(&clsid, USERCLASSTYPE_FULL, &s), S_OK);
    CHECK(s && !wcscmp(s, L"Titania Test Object")); CoTaskMemFree(s);
    CHECK_HR(OleRegGetUserType(&clsid, USERCLASSTYPE_SHORT, &s), S_OK);
    CHECK(s && !wcscmp(s, L"TTO")); CoTaskMemFree(s);
    CHECK_HR(OleRegGetUserType(&clsid, USERCLASSTYPE_APPNAME, &s), S_OK);          /* falls back to the full name */
    CHECK(s && !wcscmp(s, L"Titania Test Object")); CoTaskMemFree(s);
    CHECK_HR(OleRegGetUserType(&missing, USERCLASSTYPE_FULL, &s), REGDB_E_CLASSNOTREG);
    CHECK(s == NULL);
    /* OleRegGetMiscStatus */
    DWORD st = 99;
    CHECK_HR(OleRegGetMiscStatus(&clsid, DVASPECT_CONTENT, &st), S_OK); CHECK(st == 32);
    CHECK_HR(OleRegGetMiscStatus(&clsid, DVASPECT_ICON, &st), S_OK); CHECK(st == 16);
    CHECK_HR(OleRegGetMiscStatus(&other, DVASPECT_CONTENT, &st), S_OK); CHECK(st == 0);
    CHECK_HR(OleRegGetMiscStatus(&missing, DVASPECT_CONTENT, &st), REGDB_E_CLASSNOTREG);
    /* OleRegEnumVerbs: by verb number */
    IEnumOLEVERB *ev = NULL;
    CHECK_HR(OleRegEnumVerbs(&clsid, &ev), S_OK);
    if (ev) {
        OLEVERB v[4]; ULONG got = 0;
        CHECK_HR(IEnumOLEVERB_Next(ev, 4, v, &got), S_FALSE);
        CHECK(got == 3 && v[0].lVerb == -3 && v[1].lVerb == 0 && v[2].lVerb == 1);
        CHECK(got == 3 && !wcscmp(v[1].lpszVerbName, L"&Edit") && v[1].grfAttribs == 2 && v[2].fuFlags == 8 && v[2].grfAttribs == 3);
        for (ULONG i = 0; i < got; i++) CoTaskMemFree(v[i].lpszVerbName);
        IEnumOLEVERB_Release(ev);
    }
    CHECK_HR(OleRegEnumVerbs(&other, &ev), OLEOBJ_E_NOVERBS);
    CHECK_HR(OleRegEnumVerbs(&missing, &ev), REGDB_E_CLASSNOTREG);
    /* CoTreatAsClass / CoGetTreatAsClass */
    CLSID got;
    CHECK_HR(CoGetTreatAsClass(&clsid, &got), S_FALSE); CHECK(IsEqualGUID(&got, &clsid));
    CHECK_HR(CoTreatAsClass(&clsid, &other), S_OK);
    CHECK_HR(CoGetTreatAsClass(&clsid, &got), S_OK); CHECK(IsEqualGUID(&got, &other));
    CHECK_HR(CoTreatAsClass(&clsid, &CLSID_NULL), S_OK);
    CHECK_HR(CoGetTreatAsClass(&clsid, &got), S_FALSE); CHECK(IsEqualGUID(&got, &clsid));
    CHECK_HR(CoTreatAsClass(&missing, &other), REGDB_E_CLASSNOTREG);
    /* OleSetAutoConvert / OleGetAutoConvert */
    CHECK_HR(OleGetAutoConvert(&clsid, &got), REGDB_E_KEYMISSING);
    CHECK_HR(OleSetAutoConvert(&clsid, &other), S_OK);
    CHECK_HR(OleGetAutoConvert(&clsid, &got), S_OK); CHECK(IsEqualGUID(&got, &other));
    /* IsEqualGUID / StringFromIID */
    CHECK(IsEqualGUID(&clsid, &clsid) && !IsEqualGUID(&clsid, &other));
    CHECK_HR(StringFromIID(&clsid, &s), S_OK);
    CHECK(s && !wcscmp(s, L"{7F3C1A10-1234-4ABC-9A01-020304050607}")); CoTaskMemFree(s);
    CHECK_HR(StringFromIID(&clsid, NULL), E_INVALIDARG);

    {   /* bug: IStream::Clone of a memory stream copied the data, so what a clone wrote (the
         * storages above hand out clones) never reached the original */
        IStream *a = NULL, *c = NULL; char buf[8] = ""; ULONG n = 0; LARGE_INTEGER z = { { 0, 0 } };
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &a) == S_OK && IStream_Clone(a, &c) == S_OK);
        if (a && c) {
            IStream_Write(c, "shared", 7, &n);
            IStream_Seek(a, z, STREAM_SEEK_SET, NULL);
            CHECK(IStream_Read(a, buf, 7, &n) == S_OK && n == 7 && !strcmp(buf, "shared"));
            HGLOBAL hg = NULL;
            CHECK(GetHGlobalFromStream(a, &hg) == S_OK && hg && !memcmp(GlobalLock(hg), "shared", 7));
            if (hg) GlobalUnlock(hg);
            IStream_Release(c); IStream_Release(a);
        }
    }
    /* storage helpers on the program's IStorage */
    mem_stg m = { { &ms_vtbl }, 1, { 0 }, { { 0 } }, { 0 } };
    IStorage *stg = &m.iface;
    CHECK_HR(WriteClassStg(stg, &clsid), S_OK);
    CHECK_HR(ReadClassStg(stg, &got), S_OK); CHECK(IsEqualGUID(&got, &clsid));
    CHECK_HR(ReadClassStg(NULL, &got), E_INVALIDARG);
    CLIPFORMAT cf = 0;
    CHECK_HR(ReadFmtUserTypeStg(stg, &cf, &s), STG_E_FILENOTFOUND);
    CHECK_HR(WriteFmtUserTypeStg(stg, CF_TEXT, L"My Type"), S_OK);
    CHECK_HR(ReadFmtUserTypeStg(stg, &cf, &s), S_OK);
    CHECK(cf == CF_TEXT && s && !wcscmp(s, L"My Type")); CoTaskMemFree(s);
    UINT reg = RegisterClipboardFormatW(L"Titania CompObj Format");
    CHECK_HR(WriteFmtUserTypeStg(stg, (CLIPFORMAT)reg, L"Other Type"), S_OK);
    CHECK_HR(ReadFmtUserTypeStg(stg, &cf, &s), S_OK);
    CHECK(cf == reg && s && !wcscmp(s, L"Other Type")); CoTaskMemFree(s);
    {   /* the MS-OLEDS layout: header, then the storage's CLSID */
        IStream *cs = NULL; BYTE b[32]; ULONG n = 0;
        CHECK(IStorage_OpenStream(stg, L"\1CompObj", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &cs) == S_OK);
        if (cs) { IStream_Read(cs, b, 32, &n); IStream_Release(cs); }
        CHECK(n == 32 && *(DWORD *)b == 0xFFFE0001 && !memcmp(b + 12, &clsid, 16));
    }
    CHECK_HR(GetConvertStg(stg), STG_E_FILENOTFOUND);
    CHECK_HR(SetConvertStg(stg, TRUE), S_OK);
    CHECK_HR(GetConvertStg(stg), S_OK);
    CHECK_HR(SetConvertStg(stg, FALSE), S_OK);
    CHECK_HR(GetConvertStg(stg), S_FALSE);
    CHECK_HR(SetConvertStg(NULL, TRUE), E_INVALIDARG);
    mem_stg_free(&m);

    /* advise holders */
    count_sink sink = { { &cs_vtbl }, 1, 0, 0, 0, 0 };
    IOleAdviseHolder *oah = NULL; DWORD c1 = 0, c2 = 0;
    CHECK_HR(CreateOleAdviseHolder(&oah), S_OK);
    if (oah) {
        CHECK_HR(IOleAdviseHolder_Advise(oah, &sink.iface, &c1), S_OK);
        CHECK_HR(IOleAdviseHolder_Advise(oah, &sink.iface, &c2), S_OK);
        CHECK(c1 && c2 && c1 != c2 && sink.ref == 3);
        CHECK_HR(IOleAdviseHolder_SendOnSave(oah), S_OK); CHECK(sink.save == 2);
        CHECK_HR(IOleAdviseHolder_Unadvise(oah, c1), S_OK);
        CHECK_HR(IOleAdviseHolder_Unadvise(oah, c1), OLE_E_NOCONNECTION);
        CHECK_HR(IOleAdviseHolder_SendOnClose(oah), S_OK); CHECK(sink.close == 1);
        IEnumSTATDATA *es = NULL; STATDATA sd; ULONG n = 0;
        CHECK_HR(IOleAdviseHolder_EnumAdvise(oah, &es), S_OK);
        if (es) { CHECK(IEnumSTATDATA_Next(es, 1, &sd, &n) == S_OK && n == 1 && sd.dwConnection == c2 && sd.pAdvSink == &sink.iface); if (n) IAdviseSink_Release(sd.pAdvSink); IEnumSTATDATA_Release(es); }
        CHECK_HR(IOleAdviseHolder_Advise(oah, NULL, &c1), E_INVALIDARG);
        /* objects without IRunnableObject count as running */
        CHECK_HR(OleRun((IUnknown *)oah), S_OK);
        CHECK(OleIsRunning((IOleObject *)oah));
        CHECK_HR(OleSetContainedObject((IUnknown *)oah, TRUE), S_OK);
        IOleAdviseHolder_Release(oah);
        CHECK(sink.ref == 1);
    }
    CHECK_HR(OleRun(NULL), E_INVALIDARG);
    CHECK(!OleIsRunning(NULL));
    IDataAdviseHolder *dah = NULL;
    CHECK_HR(CreateDataAdviseHolder(&dah), S_OK);
    if (dah) {
        FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        IDataObject *clip = NULL; OleGetClipboard(&clip);
        CHECK_HR(IDataAdviseHolder_Advise(dah, clip, &fe, ADVF_NODATA | ADVF_PRIMEFIRST, &sink.iface, &c1), S_OK);
        CHECK(sink.data == 1);                                          /* primed */
        CHECK_HR(IDataAdviseHolder_Advise(dah, NULL, &fe, ADVF_NODATA | ADVF_ONLYONCE, &sink.iface, &c2), S_OK);
        CHECK_HR(IDataAdviseHolder_SendOnDataChange(dah, clip, 0, 0), S_OK);
        CHECK(sink.data == 3);
        CHECK_HR(IDataAdviseHolder_Unadvise(dah, c2), OLE_E_NOCONNECTION);   /* ADVF_ONLYONCE: gone */
        CHECK_HR(IDataAdviseHolder_Unadvise(dah, c1), S_OK);
        CHECK_HR(IDataAdviseHolder_Advise(dah, NULL, NULL, 0, &sink.iface, &c1), E_INVALIDARG);
        if (clip) IDataObject_Release(clip);
        IDataAdviseHolder_Release(dah);
    }
    CHECK(sink.ref == 1);
    CHECK_HR(OleQueryCreateFromData(NULL), E_INVALIDARG);

    /* in-place menus: commands from the object's groups go to the object's window */
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = frame_proc; wc.lpszClassName = L"TTOleFrame"; RegisterClassW(&wc);
    wc.lpfnWndProc = obj_proc; wc.lpszClassName = L"TTOleObj"; RegisterClassW(&wc);
    HWND frame = CreateWindowW(L"TTOleFrame", L"f", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    HWND obj = CreateWindowW(L"TTOleObj", L"o", WS_CHILD, 0, 0, 10, 10, frame, NULL, NULL, NULL);
    HMENU bar = CreateMenu(), file = CreatePopupMenu(), edit = CreatePopupMenu();
    AppendMenuW(file, MF_STRING, 10, L"Exit"); AppendMenuW(edit, MF_STRING, 20, L"Cut");
    AppendMenuW(bar, MF_POPUP, (UINT_PTR)file, L"File"); AppendMenuW(bar, MF_POPUP, (UINT_PTR)edit, L"Edit");
    OLEMENUGROUPWIDTHS w = { { 1, 1, 0, 0, 0, 0 } };
    CHECK(OleCreateMenuDescriptor(NULL, &w) == NULL);
    HOLEMENU hm = OleCreateMenuDescriptor(bar, &w);
    CHECK(hm != NULL);
    CHECK_HR(OleSetMenuDescriptor(hm, frame, obj, NULL, NULL), S_OK);
    SendMessageW(frame, WM_INITMENUPOPUP, (WPARAM)edit, MAKELPARAM(1, FALSE));
    SendMessageW(frame, WM_COMMAND, MAKEWPARAM(20, 0), 0);
    CHECK(obj_cmds == 1 && frame_cmds == 0);
    SendMessageW(frame, WM_INITMENUPOPUP, (WPARAM)file, MAKELPARAM(0, FALSE));
    SendMessageW(frame, WM_COMMAND, MAKEWPARAM(10, 0), 0);
    CHECK(obj_cmds == 1 && frame_cmds == 1);
    CHECK_HR(OleSetMenuDescriptor(NULL, frame, NULL, NULL, NULL), S_OK);
    SendMessageW(frame, WM_INITMENUPOPUP, (WPARAM)edit, MAKELPARAM(1, FALSE));
    SendMessageW(frame, WM_COMMAND, MAKEWPARAM(20, 0), 0);
    CHECK(obj_cmds == 1 && frame_cmds == 2);                            /* removed: the frame gets it */
    CHECK_HR(OleSetMenuDescriptor(hm, (HWND)0x1234, obj, NULL, NULL), E_INVALIDARG);
    CHECK_HR(OleDestroyMenuDescriptor(hm), S_OK);
    /* destroying a descriptor that is still installed takes it off the frame first (it stayed hooked to freed memory) */
    HOLEMENU hm2 = OleCreateMenuDescriptor(bar, &w);
    CHECK_HR(OleSetMenuDescriptor(hm2, frame, obj, NULL, NULL), S_OK);
    CHECK_HR(OleDestroyMenuDescriptor(hm2), S_OK);
    SendMessageW(frame, WM_INITMENUPOPUP, (WPARAM)edit, MAKELPARAM(1, FALSE));
    SendMessageW(frame, WM_COMMAND, MAKEWPARAM(20, 0), 0);
    CHECK(obj_cmds == 1 && frame_cmds == 3);
    CHECK_HR(OleDestroyMenuDescriptor(NULL), S_OK);
    DestroyWindow(frame); DestroyMenu(bar);
    /* IsAccelerator / OleTranslateAccelerator */
    ACCEL acc[2] = { { FVIRTKEY, VK_F5, 102 }, { 0, 'x', 101 } };
    HACCEL ha = CreateAcceleratorTableW(acc, 2);
    MSG msg = { 0 }; WORD cmd = 0;
    msg.message = WM_KEYDOWN; msg.wParam = VK_F5;
    CHECK(IsAccelerator(ha, 2, &msg, &cmd) && cmd == 102);
    msg.message = WM_CHAR; msg.wParam = 'x';
    CHECK(IsAccelerator(ha, 2, &msg, &cmd) && cmd == 101);
    msg.message = WM_KEYDOWN; msg.wParam = VK_F6;
    CHECK(!IsAccelerator(ha, 2, &msg, &cmd));
    msg.message = WM_LBUTTONDOWN;
    CHECK(!IsAccelerator(ha, 2, &msg, &cmd) && !IsAccelerator(NULL, 2, &msg, &cmd));
    IOleInPlaceFrame fr = { &fr_vtbl };
    OLEINPLACEFRAMEINFO fi = { sizeof fi, FALSE, NULL, ha, 2 };
    msg.message = WM_KEYDOWN; msg.wParam = VK_F5;
    CHECK_HR(OleTranslateAccelerator(&fr, &fi, &msg), S_OK); CHECK(frame_cmd == 102);
    msg.wParam = VK_F6;
    CHECK_HR(OleTranslateAccelerator(&fr, &fi, &msg), S_FALSE);
    CHECK_HR(OleTranslateAccelerator(&fr, NULL, &msg), E_INVALIDARG);
    DestroyAcceleratorTable(ha);
    RegDeleteTreeW(HKEY_CLASSES_ROOT, base);
    RegDeleteTreeW(HKEY_CLASSES_ROOT, L"CLSID\\{7F3C1A11-1234-4ABC-9A01-020304050607}");
}
/* OleDuplicateData: global memory by handle, GDI objects by kind.
 * bug: the source handle was read as a pointer and the format ignored: a GMEM_MOVEABLE source gave
 * NULL, a GMEM_MOVEABLE | GMEM_DDESHARE one a block of handle-table bytes */
static void test_ole_duplicate_data(void)
{
    HGLOBAL src, dup; char *p, *q;
    src = GlobalAlloc(GMEM_MOVEABLE, 4000); p = GlobalLock(src);
    for (int i = 0; i < 4000; i++) p[i] = (char)(i * 7);
    GlobalUnlock(src);
    dup = OleDuplicateData(src, CF_TEXT, 0);   /* no flags: a moveable copy */
    CHECK(dup && dup != src && ((UINT_PTR)dup & (2 * sizeof(void *) - 1)) == sizeof(void *) && GlobalSize(dup) == 4000);
    q = GlobalLock(dup); p = GlobalLock(src);
    CHECK(q && p && q != p && !memcmp(p, q, 4000));
    GlobalUnlock(dup); GlobalUnlock(src);
    CHECK((GlobalFlags(src) & GMEM_LOCKCOUNT) == 0 && (GlobalFlags(dup) & GMEM_LOCKCOUNT) == 0);   /* nothing left locked */
    CHECK(!GlobalFree(dup));
    dup = OleDuplicateData(src, 0xC123, GMEM_FIXED | GMEM_ZEROINIT);   /* the caller's flags: here a fixed block */
    CHECK(dup && GlobalSize(dup) == 4000 && GlobalLock(dup) == (void *)dup && ((char *)dup)[3999] == (char)(3999 * 7));
    CHECK(!GlobalFree(dup) && !GlobalFree(src));
    src = GlobalAlloc(GMEM_MOVEABLE | GMEM_DDESHARE, 16); p = GlobalLock(src); memcpy(p, "dde share block!", 16); GlobalUnlock(src);
    dup = OleDuplicateData(src, CF_TEXT, GMEM_MOVEABLE | GMEM_DDESHARE);
    CHECK(dup && GlobalSize(dup) == 16 && (GlobalFlags(dup) & GMEM_DDESHARE) && (q = GlobalLock(dup)) != NULL && !memcmp(q, "dde share block!", 16));
    GlobalUnlock(dup); CHECK(!GlobalFree(dup) && !GlobalFree(src));
    src = (HGLOBAL)GlobalAlloc(GMEM_FIXED, 8); memcpy(src, "fixedsrc", 8);   /* a fixed source */
    dup = OleDuplicateData(src, CF_TEXT, 0);
    CHECK(dup && (q = GlobalLock(dup)) != NULL && GlobalSize(dup) == 8 && !memcmp(q, "fixedsrc", 8));
    GlobalUnlock(dup); CHECK(!GlobalFree(dup) && !GlobalFree(src));
    /* nothing to copy: NULL, a discarded (empty) block, a freed handle */
    CHECK(OleDuplicateData(NULL, CF_TEXT, 0) == NULL);
    src = GlobalAlloc(GMEM_MOVEABLE, 0); CHECK(OleDuplicateData(src, CF_TEXT, 0) == NULL);
    GlobalFree(src); CHECK(OleDuplicateData(src, CF_TEXT, 0) == NULL);
    /* CF_BITMAP: a new bitmap with the same bits */
    {
        static const BYTE bits[8] = { 0xA5, 0, 0x5A, 0, 0xFF, 0, 0x81, 0 }; BYTE got[8] = { 0 }; BITMAP bm = { 0 };
        HBITMAP b = CreateBitmap(8, 4, 1, 1, bits), c = (HBITMAP)OleDuplicateData(b, CF_BITMAP, 0);
        CHECK(c && c != b && GetObjectW(c, sizeof bm, &bm) == sizeof bm && bm.bmWidth == 8 && bm.bmHeight == 4);
        CHECK(GetBitmapBits(c, sizeof got, got) == 8 && got[0] == 0xA5 && got[2] == 0x5A && got[6] == 0x81);
        DeleteObject(c); DeleteObject(b);
    }
    /* CF_PALETTE: a new palette with the same entries */
    {
        struct { WORD ver, n; PALETTEENTRY e[3]; } lp = { 0x300, 3, { { 1, 2, 3, 0 }, { 40, 50, 60, 0 }, { 200, 100, 0, 0 } } };
        PALETTEENTRY e[3] = { { 0 } };
        HPALETTE pal = CreatePalette((LOGPALETTE *)&lp), c = (HPALETTE)OleDuplicateData(pal, CF_PALETTE, 0);
        CHECK(c && c != pal && GetPaletteEntries(c, 0, 3, e) == 3 && e[1].peRed == 40 && e[1].peBlue == 60 && e[2].peGreen == 100);
        DeleteObject(c); DeleteObject(pal);
    }
    /* CF_ENHMETAFILE: a copy of the metafile; CF_METAFILEPICT: the block and its own metafile */
    {
        HDC dc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL); Rectangle(dc, 1, 2, 30, 40);
        HENHMETAFILE emf = CloseEnhMetaFile(dc), c = (HENHMETAFILE)OleDuplicateData(emf, CF_ENHMETAFILE, 0);
        CHECK(c && c != emf && GetEnhMetaFileBits(c, 0, NULL) == GetEnhMetaFileBits(emf, 0, NULL) && GetEnhMetaFileBits(emf, 0, NULL) > 0);
        DeleteEnhMetaFile(c); DeleteEnhMetaFile(emf);
        dc = CreateMetaFileW(NULL); Rectangle(dc, 1, 2, 30, 40);
        HMETAFILE mf = CloseMetaFile(dc);
        src = GlobalAlloc(GMEM_MOVEABLE, sizeof(METAFILEPICT));
        METAFILEPICT *mp = GlobalLock(src); mp->mm = MM_ANISOTROPIC; mp->xExt = 300; mp->yExt = 400; mp->hMF = mf; GlobalUnlock(src);
        dup = OleDuplicateData(src, CF_METAFILEPICT, 0);
        mp = dup ? GlobalLock(dup) : NULL;
        CHECK(mp && mp->mm == MM_ANISOTROPIC && mp->xExt == 300 && mp->yExt == 400 && mp->hMF && mp->hMF != mf);
        CHECK(mp && GetMetaFileBitsEx(mp->hMF, 0, NULL) == GetMetaFileBitsEx(mf, 0, NULL) && GetMetaFileBitsEx(mf, 0, NULL) > 0);
        if (mp) { DeleteMetaFile(mp->hMF); GlobalUnlock(dup); GlobalFree(dup); }
        GlobalFree(src);
        src = GlobalAlloc(GMEM_MOVEABLE, 4);   /* too small for a METAFILEPICT */
        CHECK(OleDuplicateData(src, CF_METAFILEPICT, 0) == NULL);
        GlobalFree(src); DeleteMetaFile(mf);
    }
}
/* CreateILockBytesOnHGlobal / GetHGlobalFromILockBytes: bug: E_NOTIMPL with no object */
static HRESULT WINAPI flb_qi(ILockBytes *t, REFIID iid, void **out) { if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ILockBytes)) { *out = t; return S_OK; } *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI flb_ref(ILockBytes *t) { (void)t; return 2; }
static void test_lockbytes(void)
{
    ILockBytes *lb = NULL; HGLOBAL hg = NULL, got = (HGLOBAL)1;
    CHECK_HR(CreateILockBytesOnHGlobal(NULL, TRUE, NULL), E_INVALIDARG);
    CHECK_HR(CreateILockBytesOnHGlobal(NULL, TRUE, &lb), S_OK);
    CHECK(lb != NULL);
    if (!lb) return;
    STATSTG st;
    CHECK_HR(ILockBytes_Stat(lb, &st, STATFLAG_NONAME), S_OK);
    CHECK(st.type == STGTY_LOCKBYTES && st.cbSize.QuadPart == 0 && st.pwcsName == NULL);
    CHECK_HR(ILockBytes_Stat(lb, NULL, 0), E_INVALIDARG);                           /* Windows 11, comrt:862 */
    CHECK_HR(GetHGlobalFromILockBytes(lb, &hg), S_OK);
    CHECK(hg != NULL && GlobalSize(hg) == 0);
    CHECK_HR(GetHGlobalFromILockBytes(lb, NULL), E_INVALIDARG);
    /* writes grow the array; the handle stays (moveable) and holds the bytes */
    ULARGE_INTEGER off; ULONG n = 0; char buf[32];
    off.QuadPart = 0;
    CHECK_HR(ILockBytes_WriteAt(lb, off, "hello", 5, &n), S_OK);
    CHECK(n == 5);
    off.QuadPart = 8;
    CHECK_HR(ILockBytes_WriteAt(lb, off, "xy", 2, &n), S_OK);                      /* past the end: a zero gap */
    CHECK_HR(GetHGlobalFromILockBytes(lb, &got), S_OK);
    CHECK(got == hg && GlobalSize(hg) >= 10);
    char *p = GlobalLock(hg);
    CHECK(p && !memcmp(p, "hello\0\0\0xy", 10));
    GlobalUnlock(hg);
    CHECK_HR(ILockBytes_Stat(lb, &st, STATFLAG_NONAME), S_OK);
    CHECK(st.cbSize.QuadPart == 10);
    /* reads: up to the end, nothing at or past it */
    off.QuadPart = 3; memset(buf, 0, sizeof buf);
    CHECK_HR(ILockBytes_ReadAt(lb, off, buf, sizeof buf, &n), S_OK);
    CHECK(n == 7 && !memcmp(buf, "lo\0\0\0xy", 7));
    off.QuadPart = 10;
    CHECK_HR(ILockBytes_ReadAt(lb, off, buf, 4, &n), S_OK);
    CHECK(n == 0);
    off.QuadPart = 0;
    CHECK_HR(ILockBytes_ReadAt(lb, off, NULL, 4, &n), E_INVALIDARG);                /* Windows 11, comrt:888 */
    /* SetSize */
    ULARGE_INTEGER sz; sz.QuadPart = 4;
    CHECK_HR(ILockBytes_SetSize(lb, sz), S_OK);
    CHECK_HR(ILockBytes_Stat(lb, &st, STATFLAG_NONAME), S_OK);
    CHECK(st.cbSize.QuadPart == 4);
    off.QuadPart = 0;
    CHECK_HR(ILockBytes_ReadAt(lb, off, buf, sizeof buf, &n), S_OK);
    CHECK(n == 4 && !memcmp(buf, "hell", 4));
    CHECK_HR(ILockBytes_Flush(lb), S_OK);
    CHECK_HR(ILockBytes_LockRegion(lb, off, sz, LOCK_EXCLUSIVE), STG_E_INVALIDFUNCTION);
    IUnknown *unk = NULL;
    CHECK_HR(ILockBytes_QueryInterface(lb, &IID_IUnknown, (void **)&unk), S_OK);
    CHECK(unk == (IUnknown *)lb);
    IUnknown_Release(unk);
    IStream *bad = (IStream *)1;
    CHECK_HR(ILockBytes_QueryInterface(lb, &IID_IStream, (void **)&bad), E_NOINTERFACE);
    CHECK(bad == NULL);
    CHECK(ILockBytes_Release(lb) == 0);                                              /* fDeleteOnRelease: the block is freed */
    /* a caller's block: its size is the array's, it survives without fDeleteOnRelease */
    HGLOBAL mine = GlobalAlloc(GMEM_MOVEABLE, 6);
    p = GlobalLock(mine); memcpy(p, "abcdef", 6); GlobalUnlock(mine);
    CHECK_HR(CreateILockBytesOnHGlobal(mine, FALSE, &lb), S_OK);
    CHECK_HR(ILockBytes_Stat(lb, &st, 0), S_OK);
    CHECK(st.cbSize.QuadPart == 6);
    off.QuadPart = 2;
    CHECK_HR(ILockBytes_ReadAt(lb, off, buf, 3, &n), S_OK);
    CHECK(n == 3 && !memcmp(buf, "cde", 3));
    ILockBytes_Release(lb);
    CHECK(GlobalSize(mine) == 6);
    GlobalFree(mine);
    /* another ILockBytes implementation has no HGLOBAL */
    ILockBytesVtbl fv = { 0 }; fv.QueryInterface = flb_qi; fv.AddRef = flb_ref; fv.Release = flb_ref;
    ILockBytes foreign = { &fv };
    got = (HGLOBAL)1;
    CHECK_HR(GetHGlobalFromILockBytes(&foreign, &got), E_INVALIDARG);
    CHECK(got == NULL);
}

/* ---- WinRT: restricted error info, activation factory registration, apartment ids/shutdown,
 * WindowsStringHasEmbeddedNull (all unresolved before) ---- */
typedef struct HSTRING__ *HSTRX;
typedef struct IRestrictedErrorInfoC IRestrictedErrorInfoC;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRestrictedErrorInfoC *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IRestrictedErrorInfoC *);
    ULONG (WINAPI *Release)(IRestrictedErrorInfoC *);
    HRESULT (WINAPI *GetErrorDetails)(IRestrictedErrorInfoC *, BSTR *, HRESULT *, BSTR *, BSTR *);
    HRESULT (WINAPI *GetReference)(IRestrictedErrorInfoC *, BSTR *);
} IRestrictedErrorInfoCVtbl;
struct IRestrictedErrorInfoC { const IRestrictedErrorInfoCVtbl *lpVtbl; };
static const GUID IID_IRestrictedErrorInfoC = { 0x82BA7092, 0x4C88, 0x427D, { 0xA7, 0xBC, 0x16, 0xDD, 0x93, 0xFE, 0xB6, 0x7E } };
static const GUID IID_IActivationFactoryC = { 0x00000035, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
/* a program's own activation factory: QueryInterface, AddRef, Release, GetIids, GetRuntimeClassName, GetTrustLevel, ActivateInstance */
typedef struct { void **vtbl; LONG refs; int activations; } FakeFactory;
static HRESULT WINAPI ff_qi(FakeFactory *f, REFIID iid, void **out) { if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IActivationFactoryC)) { *out = f; f->refs++; return S_OK; } *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ff_addref(FakeFactory *f) { return ++f->refs; }
static ULONG WINAPI ff_release(FakeFactory *f) { return --f->refs; }
static HRESULT WINAPI ff_notimpl(void) { return E_NOTIMPL; }
static HRESULT WINAPI ff_activate(FakeFactory *f, IUnknown **out) { f->activations++; f->refs++; *out = (IUnknown *)f; return S_OK; }
static void *ff_vtbl[] = { (void *)ff_qi, (void *)ff_addref, (void *)ff_release, (void *)ff_notimpl, (void *)ff_notimpl, (void *)ff_notimpl, (void *)ff_activate };
static FakeFactory fake_factory = { ff_vtbl, 1, 0 };
static int factory_calls;
static HRESULT WINAPI get_fake_factory(HSTRX cls, void **out) { (void)cls; factory_calls++; fake_factory.refs++; *out = &fake_factory; return S_OK; }
/* IApartmentShutdown: QueryInterface, AddRef, Release, OnUninitialize */
typedef struct { void **vtbl; LONG refs; UINT64 got; int calls; } FakeShutdown;
static HRESULT WINAPI fs_qi(FakeShutdown *f, REFIID iid, void **out) { (void)iid; *out = f; f->refs++; return S_OK; }
static ULONG WINAPI fs_addref(FakeShutdown *f) { return ++f->refs; }
static ULONG WINAPI fs_release(FakeShutdown *f) { return --f->refs; }
static void WINAPI fs_onuninit(FakeShutdown *f, UINT64 id) { f->got = id; f->calls++; }
static void *fs_vtbl[] = { (void *)fs_qi, (void *)fs_addref, (void *)fs_release, (void *)fs_onuninit };
/* a program's own IRestrictedErrorInfo that is no IErrorInfo */
typedef struct { void **vtbl; LONG refs; } FakeRestricted;
static const GUID IID_IRestrictedErrorInfoC_ = { 0x82BA7092, 0x4C88, 0x427D, { 0xA7, 0xBC, 0x16, 0xDD, 0x93, 0xFE, 0xB6, 0x7E } };
static HRESULT WINAPI rei_qi(FakeRestricted *f, REFIID iid, void **out) { if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IRestrictedErrorInfoC_)) { *out = f; f->refs++; return S_OK; } *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI rei_addref(FakeRestricted *f) { return ++f->refs; }
static ULONG WINAPI rei_release(FakeRestricted *f) { return --f->refs; }
static HRESULT WINAPI rei_details(FakeRestricted *f, BSTR *d, HRESULT *e, BSTR *r, BSTR *sid) { (void)f; *d = SysAllocString(L"app desc"); *e = E_FAIL; *r = SysAllocString(L"app msg"); *sid = NULL; return S_OK; }
static HRESULT WINAPI rei_ref(FakeRestricted *f, BSTR *r) { (void)f; *r = NULL; return S_OK; }
static void *rei_vtbl[] = { (void *)rei_qi, (void *)rei_addref, (void *)rei_release, (void *)rei_details, (void *)rei_ref };
static void test_winrt_runtime(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL);
    if (!cb) return;
#define RT(ret, name, ...) ret (WINAPI *p##name)(__VA_ARGS__) = (void *)GetProcAddress(cb, #name); CHECK(p##name != NULL)
    RT(HRESULT, WindowsCreateString, const WCHAR *, UINT32, HSTRX *);
    RT(HRESULT, WindowsDeleteString, HSTRX);
    RT(HRESULT, WindowsStringHasEmbeddedNull, HSTRX, BOOL *);
    RT(BOOL, RoOriginateError, HRESULT, HSTRX);
    RT(BOOL, RoOriginateErrorW, HRESULT, UINT, const WCHAR *);
    RT(BOOL, RoTransformError, HRESULT, HRESULT, HSTRX);
    RT(HRESULT, GetRestrictedErrorInfo, IRestrictedErrorInfoC **);
    RT(HRESULT, SetRestrictedErrorInfo, IRestrictedErrorInfoC *);
    RT(BOOL, RoOriginateLanguageException, HRESULT, HSTRX, IUnknown *);
    RT(HRESULT, RoRegisterActivationFactories, HSTRX *, void **, UINT32, void **);
    RT(void, RoRevokeActivationFactories, void *);
    RT(HRESULT, RoGetActivationFactory, HSTRX, REFIID, void **);
    RT(HRESULT, RoActivateInstance, HSTRX, IUnknown **);
    RT(HRESULT, RoGetApartmentIdentifier, UINT64 *);
    RT(HRESULT, RoRegisterForApartmentShutdown, void *, UINT64 *, void **);
    RT(HRESULT, RoUnregisterForApartmentShutdown, void *);
    RT(const WCHAR *, WindowsGetStringRawBuffer, HSTRX, UINT32 *);
    RT(UINT32, WindowsGetStringLen, HSTRX);
    RT(HRESULT, WindowsCreateStringReference, const WCHAR *, UINT32, void *, HSTRX *);
    RT(HRESULT, WindowsDuplicateString, HSTRX, HSTRX *);
#undef RT
    if (fails) return;
    {   /* Windows' HSTRING layout is ABI: C++/WinRT builds { flags, length, pad, pad, buffer } (+ the reference
         * count and the characters for its process-heap strings) itself and reads ours inline. Bug: the buffer
         * was at offset 8; Edge's C++/WinRT class names read as a NULL buffer and RoGetActivationFactory aborted
         * the browser process (std::logic_error). */
        typedef struct { UINT32 flags, length, pad1, pad2; const WCHAR *ptr; } hdr;
        typedef struct { hdr h; LONG count; WCHAR buffer[16]; } shared;
        hdr ref = { 1, 3, 0, 0, L"abc" };
        UINT32 n = 0;
        CHECK(pWindowsGetStringRawBuffer((HSTRX)&ref, &n) == ref.ptr && n == 3);
        CHECK(pWindowsGetStringLen((HSTRX)&ref) == 3);
        void *f = (void *)1;
        /* no apartment: CO_E_NOTINITIALIZED (Wine combase roapi.c test_ActivationFactories); in one the name is read */
        CHECK_HR(pRoGetActivationFactory((HSTRX)&ref, &IID_IUnknown, &f), CO_E_NOTINITIALIZED);
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        f = (void *)1;
        CHECK_HR(pRoGetActivationFactory((HSTRX)&ref, &IID_IUnknown, &f), REGDB_E_CLASSNOTREG);   /* no such class, no abort */
        CHECK(f == NULL);
        CoUninitialize();
        HSTRX dup = NULL;
        CHECK_HR(pWindowsDuplicateString((HSTRX)&ref, &dup), S_OK);   /* a reference becomes a copy */
        CHECK(dup && dup != (HSTRX)&ref && pWindowsGetStringRawBuffer(dup, &n) != ref.ptr && n == 3);
        pWindowsDeleteString(dup);
        /* a C++/WinRT heap string: its count is where Windows keeps it, and it is freed to the process heap */
        shared *sh = HeapAlloc(GetProcessHeap(), 0, sizeof *sh);
        CHECK(sh != NULL);
        if (sh) {
            sh->h.flags = 0; sh->h.length = 2; sh->h.pad1 = sh->h.pad2 = 0; sh->h.ptr = sh->buffer; sh->count = 1;
            lstrcpyW(sh->buffer, L"xy");
            CHECK_HR(pWindowsDuplicateString((HSTRX)sh, &dup), S_OK);
            CHECK(dup == (HSTRX)sh && sh->count == 2);
            CHECK_HR(pWindowsDeleteString(dup), S_OK);
            CHECK(sh->count == 1);
            CHECK_HR(pWindowsDeleteString((HSTRX)sh), S_OK);   /* HeapFree (a CRT free of it would have corrupted the heap) */
        }
        /* ours read inline as C++/WinRT does, from the process heap */
        HSTRX o = NULL;
        CHECK_HR(pWindowsCreateString(L"hello", 5, &o), S_OK);
        if (o) {
            hdr *h = (hdr *)o;
            CHECK(h->flags == 0 && h->length == 5 && h->ptr && !wcscmp(h->ptr, L"hello"));
            CHECK(((shared *)o)->count == 1);
            CHECK(HeapSize(GetProcessHeap(), 0, o) != (SIZE_T)-1);
            pWindowsDeleteString(o);
        }
        /* a reference string fills HSTRING_HEADER (24 bytes, 20 on x86) and nothing after it (bug: the count
         * was written past the caller's header) */
        struct { BYTE header[sizeof(void *) == 8 ? 24 : 20]; DWORD canary; } rh;
        memset(&rh, 0xAB, sizeof rh);
        HSTRX r = NULL;
        CHECK_HR(pWindowsCreateStringReference(L"ref", 3, rh.header, &r), S_OK);
        CHECK(r == (HSTRX)rh.header && rh.canary == 0xABABABAB);
        CHECK(((hdr *)rh.header)->flags == 1 && ((hdr *)rh.header)->length == 3 && !wcscmp(((hdr *)rh.header)->ptr, L"ref"));
        /* the errors Windows gives (Wine's tests; they were the 16-bit E_INVALIDARG 0x80000003) */
        CHECK_HR(pWindowsCreateStringReference(L"ref", 3, NULL, &r), E_INVALIDARG);
        CHECK_HR(pWindowsCreateStringReference(L"ref", 3, rh.header, NULL), E_INVALIDARG);
        CHECK_HR(pWindowsCreateStringReference(NULL, 3, rh.header, &r), E_POINTER);
        CHECK_HR(pWindowsCreateStringReference(L"refx", 3, rh.header, &r), (HRESULT)0x80000017);   /* E_STRING_NOT_NULL_TERMINATED */
        CHECK_HR(pWindowsCreateStringReference(L"refx", 0, rh.header, &r), (HRESULT)0x80000017);   /* also for length 0 */
        CHECK_HR(pWindowsCreateStringReference(L"", 0, rh.header, &r), S_OK);
        CHECK(r == NULL);
        CHECK_HR(pWindowsCreateString(L"abc", 3, NULL), E_INVALIDARG);
        CHECK_HR(pWindowsCreateString(NULL, 3, &r), E_POINTER);
        CHECK_HR(pWindowsDuplicateString(r, NULL), E_INVALIDARG);
    }
    /* WindowsStringHasEmbeddedNull */
    HSTRX a = NULL, b = NULL; BOOL has = 7;
    CHECK_HR(pWindowsCreateString(L"a\0b", 3, &a), S_OK);
    CHECK_HR(pWindowsStringHasEmbeddedNull(a, &has), S_OK);
    CHECK(has == TRUE);
    CHECK_HR(pWindowsCreateString(L"abc", 3, &b), S_OK);
    CHECK_HR(pWindowsStringHasEmbeddedNull(b, &has), S_OK);
    CHECK(has == FALSE);
    CHECK_HR(pWindowsStringHasEmbeddedNull(NULL, &has), S_OK);
    CHECK(has == FALSE);
    CHECK_HR(pWindowsStringHasEmbeddedNull(b, NULL), E_INVALIDARG);
    pWindowsDeleteString(a);
    /* RoOriginateError: a failure becomes the thread's restricted error */
    IRestrictedErrorInfoC *re = (void *)1;
    CHECK(!pRoOriginateError(S_OK, b));
    CHECK_HR(pGetRestrictedErrorInfo(&re), S_FALSE);
    CHECK(re == NULL);
    CHECK(pRoOriginateError(E_FAIL, b));
    CHECK_HR(pGetRestrictedErrorInfo(&re), S_OK);
    if (re) {
        BSTR d = NULL, r = NULL, sid = (BSTR)1; HRESULT e = 0;
        CHECK_HR(re->lpVtbl->GetErrorDetails(re, &d, &e, &r, &sid), S_OK);
        CHECK(e == E_FAIL && r && !wcscmp(r, L"abc") && sid == NULL && d != NULL);
        SysFreeString(d); SysFreeString(r);
        /* SetRestrictedErrorInfo shares the slot with GetErrorInfo: the same object, read as IErrorInfo */
        CHECK_HR(pSetRestrictedErrorInfo(re), S_OK);
        IErrorInfo *ei = NULL;
        CHECK_HR(GetErrorInfo(0, &ei), S_OK);
        if (ei) {
            IRestrictedErrorInfoC *back = NULL;
            CHECK_HR(IErrorInfo_QueryInterface(ei, &IID_IRestrictedErrorInfoC, (void **)&back), S_OK);
            CHECK((void *)back == (void *)re);
            if (back) back->lpVtbl->Release(back);
            IErrorInfo_Release(ei);
        }
        re->lpVtbl->Release(re);
    }
    /* bug: the originated error was only an IRestrictedErrorInfo in the IErrorInfo slot: a classic reader
     * (GetErrorInfo + GetDescription: _com_error, ATL) called through the wrong vtable and crashed */
    CHECK(pRoOriginateError(E_ACCESSDENIED, b));
    IErrorInfo *ei = NULL;
    CHECK_HR(GetErrorInfo(0, &ei), S_OK);
    if (ei) {
        IErrorInfo *ei2 = NULL; IUnknown *u1 = NULL, *u2 = NULL;
        CHECK_HR(IErrorInfo_QueryInterface(ei, &IID_IErrorInfo, (void **)&ei2), S_OK);
        CHECK(ei2 == ei);
        BSTR d = NULL, src = (BSTR)1, help = (BSTR)1; GUID g; DWORD ctx = 7;
        memset(&g, 0xcc, sizeof g);
        CHECK_HR(IErrorInfo_GetDescription(ei, &d), S_OK);
        CHECK(d && !wcscmp(d, L"abc"));
        CHECK_HR(IErrorInfo_GetGUID(ei, &g), S_OK);
        CHECK(IsEqualGUID(&g, &GUID_NULL));
        CHECK_HR(IErrorInfo_GetSource(ei, &src), S_OK);
        CHECK(src == NULL);
        CHECK_HR(IErrorInfo_GetHelpFile(ei, &help), S_OK);
        CHECK(help == NULL);
        CHECK_HR(IErrorInfo_GetHelpContext(ei, &ctx), S_OK);
        CHECK(ctx == 0);
        SysFreeString(d);
        /* IRestrictedErrorInfo through QueryInterface, and back; one identity */
        IRestrictedErrorInfoC *rr = NULL;
        CHECK_HR(IErrorInfo_QueryInterface(ei, &IID_IRestrictedErrorInfoC, (void **)&rr), S_OK);
        if (rr) {
            IErrorInfo *back = NULL;
            CHECK_HR(rr->lpVtbl->QueryInterface(rr, &IID_IErrorInfo, (void **)&back), S_OK);
            CHECK(back == ei);
            if (back) IErrorInfo_Release(back);
            CHECK_HR(rr->lpVtbl->QueryInterface(rr, &IID_IUnknown, (void **)&u1), S_OK);
            CHECK_HR(IErrorInfo_QueryInterface(ei, &IID_IUnknown, (void **)&u2), S_OK);
            CHECK(u1 && u1 == u2);
            if (u1) IUnknown_Release(u1);
            if (u2) IUnknown_Release(u2);
            BSTR dd = NULL, r = NULL, sid = NULL; HRESULT e = 0;
            CHECK_HR(rr->lpVtbl->GetErrorDetails(rr, &dd, &e, &r, &sid), S_OK);
            CHECK(e == E_ACCESSDENIED && r && !wcscmp(r, L"abc"));
            SysFreeString(dd); SysFreeString(r);
            rr->lpVtbl->Release(rr);
        }
        if (ei2) IErrorInfo_Release(ei2);
        IErrorInfo_Release(ei);
    }
    CHECK_HR(pGetRestrictedErrorInfo(&re), S_FALSE);                     /* GetErrorInfo took it */
    /* the program's own restricted error object (no IErrorInfo): classic readers get an IErrorInfo for it */
    FakeRestricted app = { rei_vtbl, 1 };
    CHECK_HR(pSetRestrictedErrorInfo((IRestrictedErrorInfoC *)&app), S_OK);
    ei = NULL;
    CHECK_HR(GetErrorInfo(0, &ei), S_OK);
    if (ei) {
        BSTR d = NULL;
        CHECK_HR(IErrorInfo_GetDescription(ei, &d), S_OK);
        CHECK(d && !wcscmp(d, L"app msg"));
        SysFreeString(d);
        SetErrorInfo(0, ei);                                             /* back into the slot */
        IErrorInfo_Release(ei);
    }
    CHECK_HR(pGetRestrictedErrorInfo(&re), S_OK);
    CHECK((void *)re == (void *)&app);
    if (re) re->lpVtbl->Release(re);
    CHECK(app.refs == 1);
    CHECK_HR(pSetRestrictedErrorInfo(NULL), S_OK);
    /* RoOriginateLanguageException: originated like RoOriginateError, the exception object kept with it
     * (it returned FALSE and did nothing) */
    LONG lr = fake_factory.refs;
    CHECK(!pRoOriginateLanguageException(S_OK, b, (IUnknown *)&fake_factory));
    CHECK(pRoOriginateLanguageException(E_FAIL, b, (IUnknown *)&fake_factory));
    CHECK(fake_factory.refs == lr + 1);
    CHECK_HR(pGetRestrictedErrorInfo(&re), S_OK);
    if (re) {
        BSTR d = NULL, r = NULL, sid = NULL; HRESULT e = 0;
        CHECK_HR(re->lpVtbl->GetErrorDetails(re, &d, &e, &r, &sid), S_OK);
        CHECK(e == E_FAIL && r && !wcscmp(r, L"abc"));
        SysFreeString(d); SysFreeString(r);
        re->lpVtbl->Release(re);
    }
    CHECK(fake_factory.refs == lr);
    CHECK_HR(pGetRestrictedErrorInfo(&re), S_FALSE);                                 /* taken */
    CHECK_HR(pGetRestrictedErrorInfo(NULL), E_POINTER);
    /* a plain error object is no restricted one: S_FALSE, and it stays for GetErrorInfo (bug: it was taken
     * and dropped, so the classic error was lost) */
    ILockBytes *plain = NULL;
    CreateILockBytesOnHGlobal(NULL, TRUE, &plain);
    SetErrorInfo(0, (IErrorInfo *)plain);
    re = (void *)1;
    CHECK_HR(pGetRestrictedErrorInfo(&re), S_FALSE);
    CHECK(re == NULL);
    IErrorInfo *still = NULL;
    CHECK_HR(GetErrorInfo(0, &still), S_OK);
    CHECK((void *)still == (void *)plain);
    if (still) IErrorInfo_Release(still);
    CHECK(ILockBytes_Release(plain) == 0);
    /* RoOriginateErrorW: cch limits the message */
    CHECK(pRoOriginateErrorW(E_INVALIDARG, 3, L"abcdef"));
    CHECK_HR(pGetRestrictedErrorInfo(&re), S_OK);
    if (re) {
        BSTR d = NULL, r = NULL, sid = NULL; HRESULT e = 0;
        re->lpVtbl->GetErrorDetails(re, &d, &e, &r, &sid);
        CHECK(e == E_INVALIDARG && r && !wcscmp(r, L"abc"));
        SysFreeString(d); SysFreeString(r);
        re->lpVtbl->Release(re);
    }
    /* RoTransformError */
    CHECK(!pRoTransformError(E_FAIL, E_FAIL, b));
    CHECK(!pRoTransformError(S_OK, S_FALSE, b));
    CHECK(pRoTransformError(E_FAIL, E_ACCESSDENIED, b));
    CHECK_HR(pGetRestrictedErrorInfo(&re), S_OK);
    if (re) {
        BSTR d = NULL, r = NULL, sid = NULL; HRESULT e = 0;
        re->lpVtbl->GetErrorDetails(re, &d, &e, &r, &sid);
        CHECK(e == E_ACCESSDENIED);
        SysFreeString(d); SysFreeString(r);
        re->lpVtbl->Release(re);
    }
    /* activation factories of the program's own */
    HSTRX cls = NULL; void *cookie = (void *)1, *fn = (void *)get_fake_factory, *cookie2 = NULL;
    pWindowsCreateString(L"Titania.Test.OwnClass", 21, &cls);
    CHECK_HR(pRoRegisterActivationFactories(&cls, &fn, 1, &cookie), CO_E_NOTINITIALIZED);   /* outside COM */
    UINT64 id = 1;
    CHECK_HR(pRoGetApartmentIdentifier(&id), CO_E_NOTINITIALIZED);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK_HR(pRoRegisterActivationFactories(&cls, &fn, 1, &cookie), S_OK);
    CHECK(cookie && cookie != (void *)1);
    CHECK_HR(pRoRegisterActivationFactories(&cls, &fn, 1, &cookie2), CO_E_OBJISREG);   /* twice */
    CHECK_HR(pRoRegisterActivationFactories(&cls, &fn, 0, &cookie2), E_INVALIDARG);
    void *f = NULL;
    CHECK_HR(pRoGetActivationFactory(cls, &IID_IActivationFactoryC, &f), S_OK);
    CHECK(f == &fake_factory && factory_calls == 1);
    if (f) ff_release(f);
    IUnknown *inst = NULL;
    CHECK_HR(pRoActivateInstance(cls, &inst), S_OK);
    CHECK(inst == (IUnknown *)&fake_factory && fake_factory.activations == 1);
    if (inst) ff_release((FakeFactory *)inst);
    CHECK_HR(pRoGetActivationFactory(cls, &IID_IStream, &f), E_NOINTERFACE);
    CHECK(fake_factory.refs == 1);                                                     /* every reference given back */
    pRoRevokeActivationFactories(cookie);
    CHECK_HR(pRoGetActivationFactory(cls, &IID_IActivationFactoryC, &f), REGDB_E_CLASSNOTREG);
    /* apartment identifier and shutdown notification */
    CHECK_HR(pRoGetApartmentIdentifier(&id), S_OK);
    CHECK(id != 0);
    CHECK_HR(pRoGetApartmentIdentifier(NULL), E_POINTER);
    FakeShutdown sd = { fs_vtbl, 1, 0, 0 }, sd2 = { fs_vtbl, 1, 0, 0 };
    UINT64 sid = 0; void *sc = NULL, *sc2 = NULL;
    CHECK_HR(pRoRegisterForApartmentShutdown(&sd, &sid, &sc), S_OK);
    CHECK(sid == id && sc && sd.refs == 2);
    CHECK_HR(pRoRegisterForApartmentShutdown(&sd2, &sid, &sc2), S_OK);
    CHECK_HR(pRoUnregisterForApartmentShutdown(sc2), S_OK);                             /* unregistered: not called */
    CHECK(sd2.refs == 1);
    CHECK_HR(pRoUnregisterForApartmentShutdown(sc2), E_INVALIDARG);
    CHECK_HR(pRoRegisterForApartmentShutdown(NULL, &sid, &sc2), E_INVALIDARG);
    CoUninitialize();
    CHECK(sd.calls == 1 && sd.got == id && sd.refs == 1 && sd2.calls == 0);
    /* bug: cookies were freed addresses, so a stale one matched a later registration that got the same
     * address back and unregistered it */
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    FakeShutdown sd3 = { fs_vtbl, 1, 0, 0 };
    void *sc3 = NULL;
    CHECK_HR(pRoRegisterForApartmentShutdown(&sd3, &sid, &sc3), S_OK);
    CHECK(sc3 != sc && sc3 != sc2);
    CHECK_HR(pRoUnregisterForApartmentShutdown(sc), E_INVALIDARG);       /* ended with its apartment */
    CHECK_HR(pRoUnregisterForApartmentShutdown(sc2), E_INVALIDARG);
    CHECK(sd3.refs == 2);                                               /* still registered */
    void *cookie3 = NULL;
    CHECK_HR(pRoRegisterActivationFactories(&cls, &fn, 1, &cookie3), S_OK);
    CHECK(cookie3 && cookie3 != cookie);
    pRoRevokeActivationFactories(cookie);                               /* stale: revokes nothing */
    CHECK_HR(pRoGetActivationFactory(cls, &IID_IActivationFactoryC, &f), S_OK);
    if (f) ff_release(f);
    pRoRevokeActivationFactories(cookie3);
    CoUninitialize();
    CHECK(sd3.calls == 1 && sd3.refs == 1);
    pWindowsDeleteString(b);
    pWindowsDeleteString(cls);
}

/* TEB ReservedForOle: ole32's SOleTlsData with the apartment flags programs read directly (Chromium's
 * GetComApartmentTypeForThread). Bug: Titania left it NULL, so WebView2's environment creation failed with
 * CO_E_NOTINITIALIZED on an STA thread. Layout: two pointers, apartment id, flags (STA 0x80, MTA 0x100,
 * DISABLE_OLE1DDE 0x40), TLS map index, TLS slot pointer, CoInitialize count. */
typedef struct { void *thread_base, *sm_allocator; DWORD apartment_id, flags; LONG tls_map_index; void **tls_slot; DWORD com_inits, ole_inits; } OleTlsHead;
static OleTlsHead *ole_tls(void) { return *(OleTlsHead **)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x1758 : 0xF80)); }   /* TEB.ReservedForOle */
static DWORD WINAPI ole_tls_thread(void *arg)
{
    int *bad = (int *)arg;
    if (ole_tls()) { printf("FAIL: a new thread has an OLE TLS block\n"); (*bad)++; }   /* made at CoInitializeEx */
    if (CoInitializeEx(NULL, COINIT_MULTITHREADED | COINIT_DISABLE_OLE1DDE) != S_OK) (*bad)++;
    OleTlsHead *o = ole_tls();
    if (!o || (o->flags & 0x1C0) != 0x140 || o->com_inits != 1) { printf("FAIL: MTA block %p flags %#lx\n", (void *)o, o ? o->flags : 0); (*bad)++; }
    if (CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) != RPC_E_CHANGED_MODE) (*bad)++;   /* the other model: unchanged */
    if (o && ((o->flags & 0x180) != 0x100 || o->com_inits != 1)) (*bad)++;
    CoUninitialize();
    if (ole_tls() != o || (o && (o->flags & 0x1C0))) { printf("FAIL: MTA block after CoUninitialize\n"); (*bad)++; }
    return 0;
}
static void test_ole_tls(void)
{
    OleTlsHead *o = ole_tls();
    CHECK(o != NULL);   /* main() is in an STA */
    if (!o) return;
    CHECK((o->flags & 0x180) == 0x80 && o->com_inits == 1);
    CHECK(o->apartment_id == GetCurrentThreadId());
    CHECK_HR(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED), S_FALSE);
    CHECK(o->com_inits == 2 && (o->flags & 0x180) == 0x80 && ole_tls() == o);
    CHECK_HR(CoInitializeEx(NULL, COINIT_MULTITHREADED), RPC_E_CHANGED_MODE);
    CHECK(o->com_inits == 2);
    CoUninitialize();
    CHECK(o->com_inits == 1 && (o->flags & 0x80));
    int bad = 0;
    HANDLE t = CreateThread(NULL, 0, ole_tls_thread, &bad, 0, NULL);
    CHECK(t && WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
    if (t) CloseHandle(t);
    CHECK(bad == 0);
    CHECK((o->flags & 0x180) == 0x80);   /* another thread's apartment does not touch this one */
}

/* RoGetParameterizedTypeInstanceIID: the .NET Framework's clr.dll imports it (delay-loaded); while it was
 * missing every .NET program started with a "procedure could not be found" message box. The IIDs are the
 * ones Windows' headers list for these instances. */
typedef struct PBuilder PBuilder;
typedef struct {
    HRESULT (WINAPI *SetWinRtInterface)(PBuilder *, GUID);
    HRESULT (WINAPI *SetDelegate)(PBuilder *, GUID);
    HRESULT (WINAPI *SetInterfaceGroupSimpleDefault)(PBuilder *, const WCHAR *, const WCHAR *, const GUID *);
    HRESULT (WINAPI *SetInterfaceGroupParameterizedDefault)(PBuilder *, const WCHAR *, UINT32, const WCHAR **);
    HRESULT (WINAPI *SetRuntimeClassSimpleDefault)(PBuilder *, const WCHAR *, const WCHAR *, const GUID *);
    HRESULT (WINAPI *SetRuntimeClassParameterizedDefault)(PBuilder *, const WCHAR *, UINT32, const WCHAR **);
    HRESULT (WINAPI *SetStruct)(PBuilder *, const WCHAR *, UINT32, const WCHAR **);
    HRESULT (WINAPI *SetEnum)(PBuilder *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *SetParameterizedInterface)(PBuilder *, GUID, UINT32);
    HRESULT (WINAPI *SetParameterizedDelegate)(PBuilder *, GUID, UINT32);
} PBuilderVtbl;
struct PBuilder { const PBuilderVtbl *vt; };
typedef struct PLocator { const struct { HRESULT (WINAPI *Locate)(const struct PLocator *, const WCHAR *, PBuilder *); } *vt; } PLocator;
static const GUID piid_iterable = { 0xfaa585ea, 0x6214, 0x4217, { 0xaf, 0xda, 0x7f, 0x46, 0xde, 0x58, 0x69, 0xb3 } };
static const GUID piid_vector = { 0x913337e9, 0x11a1, 0x4345, { 0xa3, 0xa2, 0x4e, 0x7f, 0x95, 0x6e, 0x22, 0x2d } };
static const GUID iid_test = { 0x01234567, 0x89ab, 0xcdef, { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef } };
static HRESULT WINAPI p_locate(const PLocator *l, const WCHAR *name, PBuilder *b)
{
    (void)l;
    static const WCHAR *point[] = { L"Int32", L"Single" };
    if (!wcscmp(name, L"Windows.Foundation.Collections.IIterable`1")) return b->vt->SetParameterizedInterface(b, piid_iterable, 1);
    if (!wcscmp(name, L"Windows.Foundation.Collections.IVector`1")) return b->vt->SetParameterizedInterface(b, piid_vector, 1);
    if (!wcscmp(name, L"Test.Point")) return b->vt->SetStruct(b, L"Test.Point", 2, point);
    if (!wcscmp(name, L"Test.Color")) return b->vt->SetEnum(b, L"Test.Color", L"Int32");
    if (!wcscmp(name, L"Test.IThing")) return b->vt->SetWinRtInterface(b, iid_test);
    if (!wcscmp(name, L"Test.Thing")) return b->vt->SetRuntimeClassSimpleDefault(b, L"Test.Thing", L"Test.IThing", &iid_test);
    return 0x80070490;   /* E_ELEMENT_NOT_FOUND */
}
static const struct { HRESULT (WINAPI *Locate)(const PLocator *, const WCHAR *, PBuilder *); } p_locator_vtbl = { p_locate };
static void test_param_iid(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    HRESULT (WINAPI *get)(UINT32, const WCHAR **, const PLocator *, GUID *, HANDLE *) = (void *)GetProcAddress(cb, "RoGetParameterizedTypeInstanceIID");
    void (WINAPI *free_extra)(HANDLE) = (void *)GetProcAddress(cb, "RoFreeParameterizedTypeExtra");
    const char *(WINAPI *sig)(HANDLE) = (void *)GetProcAddress(cb, "RoParameterizedTypeExtraGetTypeSignature");
    CHECK(get && free_extra && sig);
    if (!get || !free_extra || !sig) return;
    PLocator loc = { (void *)&p_locator_vtbl };
    GUID g; HANDLE x = NULL; WCHAR s[64];
    const WCHAR *it_str[] = { L"Windows.Foundation.Collections.IIterable`1", L"String" };
    CHECK_HR(get(2, it_str, &loc, &g, &x), S_OK);
    StringFromGUID2(&g, s, 64);
    CHECK(!wcscmp(s, L"{E2FCC7C1-3BFC-5A0B-B2B0-72E769D1CB7E}"));
    CHECK(x && !strcmp(sig(x), "pinterface({faa585ea-6214-4217-afda-7f46de5869b3};string)"));
    free_extra(x);
    const WCHAR *vec_str[] = { L"Windows.Foundation.Collections.IVector`1", L"String" };
    CHECK_HR(get(2, vec_str, &loc, &g, NULL), S_OK);
    StringFromGUID2(&g, s, 64);
    CHECK(!wcscmp(s, L"{98B9ACC1-4B56-532E-AC73-03D5291CCA90}"));
    /* nested, with a struct, an enum, an interface, a runtime class and Object */
    const WCHAR *nest[] = { L"Windows.Foundation.Collections.IIterable`1", L"Windows.Foundation.Collections.IVector`1", L"Test.Point" };
    CHECK_HR(get(3, nest, &loc, &g, &x), S_OK);
    CHECK(x && !strcmp(sig(x), "pinterface({faa585ea-6214-4217-afda-7f46de5869b3};pinterface({913337e9-11a1-4345-a3a2-4e7f956e222d};struct(Test.Point;i4;f4)))"));
    free_extra(x);
    const WCHAR *more[][2] = { { L"Windows.Foundation.Collections.IVector`1", L"Test.Color" }, { L"Windows.Foundation.Collections.IVector`1", L"Test.Thing" },
                               { L"Windows.Foundation.Collections.IVector`1", L"Object" } };
    static const char *const more_sig[] = { "pinterface({913337e9-11a1-4345-a3a2-4e7f956e222d};enum(Test.Color;i4))",
        "pinterface({913337e9-11a1-4345-a3a2-4e7f956e222d};rc(Test.Thing;{01234567-89ab-cdef-0123-456789abcdef}))",
        "pinterface({913337e9-11a1-4345-a3a2-4e7f956e222d};cinterface(IInspectable))" };
    for (int i = 0; i < 3; i++) {
        x = NULL;
        CHECK_HR(get(2, more[i], &loc, &g, &x), S_OK);
        CHECK(x && !strcmp(sig(x), more_sig[i]));
        if (x) free_extra(x);
    }
    /* what has no such IID, too few or too many elements, the locator's failure */
    const WCHAR *plain[] = { L"Int32" }, *unknown[] = { L"Windows.Foundation.Collections.IVector`1", L"Test.Nothing" };
    CHECK_HR(get(1, plain, &loc, &g, NULL), E_INVALIDARG);
    CHECK_HR(get(1, it_str, &loc, &g, NULL), E_INVALIDARG);
    CHECK_HR(get(2, plain, &loc, &g, NULL), E_INVALIDARG);
    CHECK_HR(get(2, unknown, &loc, &g, NULL), 0x80070490);
    CHECK_HR(get(2, it_str, NULL, &g, NULL), E_INVALIDARG);
}

typedef struct { IUnknown iface; LONG refs; } test_spy;
static HRESULT WINAPI spy_qi(IUnknown *u, REFIID iid, void **out)
{
    if ((IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IInitializeSpy))) { *out = u; IUnknown_AddRef(u); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI spy_addref(IUnknown *u) { return InterlockedIncrement(&((test_spy *)u)->refs); }
static ULONG WINAPI spy_release(IUnknown *u) { return InterlockedDecrement(&((test_spy *)u)->refs); }
static const IUnknownVtbl spy_vt = { spy_qi, spy_addref, spy_release };

typedef struct { IUnknown *ctx1, *ctx2; ULONG_PTR tok1, tok2; } sta_ctx_out;
static DWORD WINAPI sta_ctx_worker(void *arg)
{
    sta_ctx_out *o = (sta_ctx_out *)arg;
    CHECK_HR(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED), S_OK);
    CHECK_HR(CoGetContextToken(&o->tok1), S_OK);
    CHECK_HR(CoGetObjectContext(&IID_IComThreadingInfo, (void **)&o->ctx1), S_OK);
    CoUninitialize();
    /* re-initializing STA must mint a fresh context token while ctx1 is still held */
    CHECK_HR(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED), S_OK);
    CHECK_HR(CoGetContextToken(&o->tok2), S_OK);
    CHECK_HR(CoGetObjectContext(&IID_IComThreadingInfo, (void **)&o->ctx2), S_OK);
    /* intentionally exit WITHOUT CoUninitialize to exercise thread-exit RAII cleanup */
    return 0;
}

static void test_malloc_and_spy(void)
{
    /* High #4: STA IComThreadingInfo released on another thread after STA thread exit must not UAF */
    {
        sta_ctx_out o = { NULL, NULL, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, sta_ctx_worker, &o, 0, NULL);
        CHECK(th != NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(o.ctx1 != NULL && o.ctx2 != NULL && o.tok1 != 0 && o.tok2 != 0 && o.tok1 != o.tok2);
        if (o.ctx1) IUnknown_Release(o.ctx1);
        if (o.ctx2) IUnknown_Release(o.ctx2);
    }

    /* IMalloc from CoGetMalloc and SHGetMalloc must actually allocate memory (bug: looked up CoTaskMemAlloc in kernel32) */
    IMalloc *cm = NULL, *sm = NULL;
    CHECK_HR(CoGetMalloc(1, &cm), S_OK);
    CHECK(cm != NULL);
    if (cm) {
        void *p = IMalloc_Alloc(cm, 64);
        CHECK(p != NULL);
        if (p) {
            memset(p, 0x5A, 64);
            void *q = IMalloc_Realloc(cm, p, 128);
            CHECK(q != NULL && ((unsigned char *)q)[0] == 0x5A && ((unsigned char *)q)[63] == 0x5A);
            IMalloc_Free(cm, q ? q : p);
        }
        IMalloc_Release(cm);
    }
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    HRESULT (WINAPI *pSHGetMalloc)(IMalloc **) = sh32 ? (void *)GetProcAddress(sh32, "SHGetMalloc") : NULL;
    CHECK(pSHGetMalloc != NULL);
    if (pSHGetMalloc) {
        CHECK_HR(pSHGetMalloc(&sm), S_OK);
        CHECK(sm != NULL);
        if (sm) {
            void *p = IMalloc_Alloc(sm, 64);
            CHECK(p != NULL);
            if (p) {
                memset(p, 0x3C, 64);
                void *q = IMalloc_Realloc(sm, p, 128);
                CHECK(q != NULL && ((unsigned char *)q)[0] == 0x3C && ((unsigned char *)q)[63] == 0x3C);
                IMalloc_Free(sm, q ? q : p);
            }
            IMalloc_Release(sm);
        }
    }

    /* CoRegisterInitializeSpy / CoRevokeInitializeSpy must use a real cookie table and reject forged cookies */
    HMODULE ole = GetModuleHandleA("ole32.dll");
    HRESULT (WINAPI *pRegSpy)(IUnknown *, ULARGE_INTEGER *) = ole ? (void *)GetProcAddress(ole, "CoRegisterInitializeSpy") : NULL;
    HRESULT (WINAPI *pRevSpy)(ULARGE_INTEGER) = ole ? (void *)GetProcAddress(ole, "CoRevokeInitializeSpy") : NULL;
    CHECK(pRegSpy && pRevSpy);
    if (pRegSpy && pRevSpy) {
        test_spy spy = { { (IUnknownVtbl *)&spy_vt }, 1 };
        ULARGE_INTEGER cookie = { 0 }, bad = { 0 };
        CHECK_HR(pRegSpy(&spy.iface, &cookie), S_OK);
        CHECK(cookie.QuadPart != 0 && spy.refs == 2);
        bad.QuadPart = 0;
        CHECK_HR(pRevSpy(bad), E_INVALIDARG);
        bad.QuadPart = 0x123456789ABCDEF0ULL;
        CHECK_HR(pRevSpy(bad), E_INVALIDARG);
        bad.QuadPart = 0xFFFF0000ULL;
        CHECK_HR(pRevSpy(bad), E_INVALIDARG);
        CHECK(spy.refs == 2);
        CHECK_HR(pRevSpy(cookie), S_OK);
        CHECK(spy.refs == 1);
        /* double revoke must fail cleanly without double-releasing */
        CHECK_HR(pRevSpy(cookie), E_INVALIDARG);
        CHECK(spy.refs == 1);
    }
}

/* ---- Topic 393: CoRegisterMessageFilter & CoAllowSetForegroundWindow ---- */
typedef struct {
    IUnknown iface;
    LONG refs;
} test_msg_filter;

static HRESULT WINAPI mf_qi(IUnknown *u, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMessageFilter)) {
        *out = u;
        IUnknown_AddRef(u);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mf_addref(IUnknown *u) { return InterlockedIncrement(&((test_msg_filter *)u)->refs); }
static ULONG WINAPI mf_release(IUnknown *u) { return InterlockedDecrement(&((test_msg_filter *)u)->refs); }
static const IUnknownVtbl mf_vt = { mf_qi, mf_addref, mf_release };

static const GUID IID_IForegroundTransfer_t = { 0x00000145, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *AllowForegroundTransfer)(void *, void *);
} ft_vtbl;
typedef struct {
    const ft_vtbl *vt;
    LONG refs;
    int calls;
    void *last_reserved;
    HRESULT ret_hr;
} test_fg_transfer;

static HRESULT WINAPI ft_qi(void *p, REFIID iid, void **out)
{
    test_fg_transfer *t = (test_fg_transfer *)p;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IForegroundTransfer_t)) {
        *out = t;
        InterlockedIncrement(&t->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ft_addref(void *p) { return InterlockedIncrement(&((test_fg_transfer *)p)->refs); }
static ULONG WINAPI ft_release(void *p) { return InterlockedDecrement(&((test_fg_transfer *)p)->refs); }
static HRESULT WINAPI ft_allow(void *p, void *res)
{
    test_fg_transfer *t = (test_fg_transfer *)p;
    t->calls++;
    t->last_reserved = res;
    return t->ret_hr;
}
static const ft_vtbl ft_vt = { ft_qi, ft_addref, ft_release, ft_allow };

static void test_msg_filter_and_foreground(void)
{
    test_msg_filter mf1 = { { (IUnknownVtbl *)&mf_vt }, 1 };
    test_msg_filter mf2 = { { (IUnknownVtbl *)&mf_vt }, 1 };
    IMessageFilter *sentinel = (IMessageFilter *)(ULONG_PTR)0xdeadbeef;
    IMessageFilter *prev = sentinel;

    /* Before COM init: Win11 returns CO_E_NOT_SUPPORTED (ole32:compobj:1092), prev untouched */
    CHECK_HR(CoRegisterMessageFilter((IMessageFilter *)&mf1, &prev), CO_E_NOT_SUPPORTED);
    CHECK(prev == sentinel && mf1.refs == 1);

    /* MTA: CO_E_NOT_SUPPORTED, prev untouched */
    CHECK_HR(CoInitializeEx(NULL, COINIT_MULTITHREADED), S_OK);
    prev = sentinel;
    CHECK_HR(CoRegisterMessageFilter((IMessageFilter *)&mf1, &prev), CO_E_NOT_SUPPORTED);
    CHECK(prev == sentinel && mf1.refs == 1);
    CoUninitialize();

    /* STA: register, swap, self-reregister, clear, nested CoInitialize, CoUninitialize release */
    CHECK_HR(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED), S_OK);
    prev = sentinel;
    CHECK_HR(CoRegisterMessageFilter(NULL, &prev), S_OK);
    CHECK(prev == NULL);

    prev = sentinel;
    CHECK_HR(CoRegisterMessageFilter((IMessageFilter *)&mf1, &prev), S_OK);
    CHECK(prev == NULL && mf1.refs == 2);

    /* Swap mf1 -> mf2, transferring mf1's ref to prev */
    prev = sentinel;
    CHECK_HR(CoRegisterMessageFilter((IMessageFilter *)&mf2, &prev), S_OK);
    CHECK(prev == (IMessageFilter *)&mf1 && mf1.refs == 2 && mf2.refs == 2);
    IUnknown_Release((IUnknown *)prev);
    CHECK(mf1.refs == 1);

    /* Self re-register with NULL prev: AddRef before Release keeps ref at 2 */
    CHECK_HR(CoRegisterMessageFilter((IMessageFilter *)&mf2, NULL), S_OK);
    CHECK(mf2.refs == 2);

    /* Clear with NULL prev: releases mf2 */
    CHECK_HR(CoRegisterMessageFilter(NULL, NULL), S_OK);
    CHECK(mf2.refs == 1);

    /* Nested CoInitializeEx(STA) + CoUninitialize must keep registered filter until final CoUninitialize */
    CHECK_HR(CoRegisterMessageFilter((IMessageFilter *)&mf1, NULL), S_OK);
    CHECK(mf1.refs == 2);
    CHECK_HR(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED), S_FALSE);
    CoUninitialize();
    CHECK(mf1.refs == 2);
    CoUninitialize();
    CHECK(mf1.refs == 1);

    /* CoAllowSetForegroundWindow: argument validation, plain IUnknown, and IForegroundTransfer */
    CHECK_HR(CoAllowSetForegroundWindow(NULL, NULL), E_INVALIDARG);
    CHECK_HR(CoAllowSetForegroundWindow(&mf1.iface, (void *)(ULONG_PTR)1), E_INVALIDARG);
    CHECK(mf1.refs == 1);
    CHECK_HR(CoAllowSetForegroundWindow(&mf1.iface, NULL), E_NOINTERFACE);   /* no IForegroundTransfer (Windows 11, comrt:1605) */
    CHECK(mf1.refs == 1);

    test_fg_transfer ft = { &ft_vt, 1, 0, (void *)(ULONG_PTR)0x1234, S_OK };
    CHECK_HR(CoAllowSetForegroundWindow((IUnknown *)&ft, NULL), S_OK);
    CHECK(ft.calls == 1 && ft.last_reserved == NULL && ft.refs == 1);
    ft.ret_hr = E_ACCESSDENIED;
    CHECK_HR(CoAllowSetForegroundWindow((IUnknown *)&ft, NULL), E_ACCESSDENIED);
    CHECK(ft.calls == 2 && ft.refs == 1);
}

int main(void)
{
    DWORD c;
    /* no apartment and no MTA yet */
    CHECK_HR(CoRegisterClassObject(&CLSID_Mine, (IUnknown *)&my_factory, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &c), CO_E_NOTINITIALIZED);
    CHECK_HR(CoRevokeClassObject(1), CO_E_NOTINITIALIZED);
    test_msg_filter_and_foreground();
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_ole_tls();
    test_inproc_servers();
    test_registered_class_objects();
    test_mta_usage();
    test_bind_ctx();
    test_rot();
    test_server_helpers();
    test_malloc_and_spy();
    CoUninitialize();
    test_ole_document_helpers();
    test_ole_duplicate_data();
    test_lockbytes();
    test_winrt_runtime();
    test_param_iid();
    if (!fails) printf("COMRT OK\n");
    return fails;
}
