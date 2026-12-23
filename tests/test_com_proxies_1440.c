/*
 * COM proxies of other apartments' objects, and aggregated AVI files.
 *   scale_mta, scale_sta (the apartment of the proxies)
 *            marshalling an object, unmarshalling it in another apartment, asking the proxy and releasing it cost as much
 *            with 5000 proxies alive as with 100 (instructions, counted by tests/step_count.py; SCALE-11)
 *   end      CoUninitialize releases every object marshalled in its apartment, and no object of another one
 *   discon   CoDisconnectObject by another apartment than the object's returns 0 and changes nothing (W19-79; Windows
 *            10.0.26100: sweep269 discon.*)
 *   class_object  a class object of an STA that the MTA fetched: CoDisconnectObject and CoRevokeClassObject in that STA do
 *            disconnect it (COMP-7)
 *   agg      an aggregated AVIFile or WAVFile counts its interfaces on the outer object (LOGIC-10)
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <string.h>

static LONG fails;
#define CHECK(c, ...) do { if (!(c)) { InterlockedIncrement(&fails); printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define OK(call) do { HRESULT hr_ = (call); CHECK(hr_ == S_OK, "%#lx", hr_); } while (0)

/* ------------------------------------------------------------------ the object: a class factory */

typedef struct { IClassFactory iface; LONG refs, calls; } Obj;

static HRESULT WINAPI o_qi(IClassFactory *p, REFIID riid, void **out)
{
    if (!IsEqualIID(riid, &IID_IUnknown) && !IsEqualIID(riid, &IID_IClassFactory)) { *out = NULL; return E_NOINTERFACE; }
    *out = p;
    IClassFactory_AddRef(p);
    return S_OK;
}
static ULONG WINAPI o_addref(IClassFactory *p) { return InterlockedIncrement(&((Obj *)p)->refs); }
static ULONG WINAPI o_release(IClassFactory *p) { return InterlockedDecrement(&((Obj *)p)->refs); }
static HRESULT WINAPI o_create(IClassFactory *p, IUnknown *outer, REFIID riid, void **out)
{
    (void)outer; (void)riid;
    InterlockedIncrement(&((Obj *)p)->calls);
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI o_lock(IClassFactory *p, BOOL lock) { (void)p; (void)lock; return S_OK; }
static IClassFactoryVtbl o_vtbl = { o_qi, o_addref, o_release, o_create, o_lock };

/* ------------------------------------------------------------------ a thread with an apartment of its own */

typedef struct { DWORD model; HANDLE thread, go, done; void (*fn)(void); } Apt;
static DWORD WINAPI apt_thread(void *p)
{
    Apt *a = p;
    OK(CoInitializeEx(NULL, a->model));
    SetEvent(a->done);
    for (;;) {
        DWORD w = 0;
        if (a->model == COINIT_MULTITHREADED) w = WaitForSingleObject(a->go, INFINITE);
        else while ((w = MsgWaitForMultipleObjects(1, &a->go, FALSE, INFINITE, QS_ALLINPUT)) == WAIT_OBJECT_0 + 1) {
            MSG m;
            while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
        }
        CHECK(w == WAIT_OBJECT_0, "%lu", w);
        if (!a->fn) break;
        a->fn();
        SetEvent(a->done);
    }
    CoUninitialize();
    return 0;
}
static void apt_wait(Apt *a) { CHECK(WaitForSingleObject(a->done, 30000) == WAIT_OBJECT_0, "the apartment does not answer"); }
static void apt_start(Apt *a, DWORD model)
{
    a->model = model;
    a->go = CreateEventA(NULL, FALSE, FALSE, NULL);
    a->done = CreateEventA(NULL, FALSE, FALSE, NULL);
    a->thread = CreateThread(NULL, 0, apt_thread, a, 0, NULL);
    apt_wait(a);
}
static void apt_do(Apt *a, void (*fn)(void)) { a->fn = fn; SetEvent(a->go); apt_wait(a); }
static void apt_end(Apt *a)
{
    a->fn = NULL;
    SetEvent(a->go);
    CHECK(WaitForSingleObject(a->thread, 30000) == WAIT_OBJECT_0, "the apartment does not end");
    CloseHandle(a->thread); CloseHandle(a->go); CloseHandle(a->done);
}

/* ------------------------------------------------------------------ scale */

#define STEPS(n, op) do { \
    __asm__ volatile("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory"); \
    op; \
    __asm__ volatile("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(n) :: "edx", "memory"); } while (0)

enum { MANY = 5000, FEW = 100 };
static Obj objs[MANY + 1];
static IStream *streams[MANY + 1];
static IUnknown *proxies[MANY + 1];
static int from, to;             /* the objects marshal_some and unmarshal_some work on */
static int n_marshal, n_unmarshal, n_query, n_again, n_release;

static void marshal_some(void)
{
    for (int i = from; i < to; i++) {
        objs[i].iface.lpVtbl = &o_vtbl;
        objs[i].refs = 1;
        OK(CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, (IUnknown *)&objs[i].iface, &streams[i]));
    }
}
static void unmarshal_some(void)
{
    for (int i = from; i < to; i++) OK(CoGetInterfaceAndReleaseStream(streams[i], &IID_IUnknown, (void **)&proxies[i]));
}
static void release_all(void) { for (int i = 0; i < to; i++) IUnknown_Release(proxies[i]); }
static void marshal_one(void)
{
    HRESULT hr;
    STEPS(n_marshal, hr = CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, (IUnknown *)&objs[MANY].iface, &streams[MANY]));
    OK(hr);
}
static void unmarshal_one(void)
{
    HRESULT hr;
    IClassFactory *cf = NULL;
    IStream *st = NULL;
    STEPS(n_unmarshal, hr = CoGetInterfaceAndReleaseStream(streams[MANY], &IID_IUnknown, (void **)&proxies[MANY]));
    OK(hr);
    STEPS(n_query, hr = IUnknown_QueryInterface(proxies[MANY], &IID_IClassFactory, (void **)&cf));
    OK(hr);
    STEPS(n_again, hr = CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, proxies[MANY], &st));
    OK(hr);
    OK(CoReleaseMarshalData(st));   /* (from where the stream stands: its start) */
    IStream_Release(st);
    IClassFactory_Release(cf);
    STEPS(n_release, IUnknown_Release(proxies[MANY]));
    CHECK(objs[MANY].refs == 1, "%ld references", objs[MANY].refs);
}
static void scale(DWORD owner, DWORD client)
{
    int r[2][5];
    Apt a, c;
    apt_start(&a, owner);
    apt_start(&c, client);
    objs[MANY].iface.lpVtbl = &o_vtbl;
    objs[MANY].refs = 1;
    from = 0;
    for (int i = 0; i < 2; i++) {
        to = i ? MANY : FEW;
        apt_do(&a, marshal_some);
        apt_do(&c, unmarshal_some);
        from = to;
        for (int k = 0; k < 2; k++) {   /* (what a first call builds is not counted) */
            apt_do(&a, marshal_one);
            apt_do(&c, unmarshal_one);
        }
        int now[5] = { n_marshal, n_unmarshal, n_query, n_again, n_release };
        memcpy(r[i], now, sizeof now);
    }
    static const char *const name[5] = { "marshal", "unmarshal", "query", "marshal the proxy", "release" };
    for (int k = 0; k < 5; k++) {
        printf("scale: %s: %d instructions with %d alive, %d with %d\n", name[k], r[0][k], FEW, r[1][k], MANY);
        CHECK(r[1][k] <= r[0][k] + r[0][k] / 4 + 200, "%s: %d more", name[k], r[1][k] - r[0][k]);
    }
    apt_do(&c, release_all);
    for (int i = 0; i < MANY; i++) if (objs[i].refs != 1) { CHECK(0, "object %d has %ld references", i, objs[i].refs); break; }
    apt_end(&c);
    apt_end(&a);
}

/* ------------------------------------------------------------------ end */

static void end_of_an_apartment(void)
{
    Apt a, b;
    apt_start(&a, COINIT_APARTMENTTHREADED);
    apt_start(&b, COINIT_APARTMENTTHREADED);
    for (from = 0; from < 16; from++) {
        to = from + 1;
        apt_do(from & 1 ? &a : &b, marshal_some);
    }
    for (int i = 0; i < 16; i++) CHECK(objs[i].refs > 1, "object %d has %ld references", i, objs[i].refs);
    apt_end(&a);
    for (int i = 0; i < 16; i++) CHECK(i & 1 ? objs[i].refs == 1 : objs[i].refs > 1, "object %d has %ld references", i, objs[i].refs);
    apt_end(&b);
    for (int i = 0; i < 16; i++) { CHECK(objs[i].refs == 1, "object %d has %ld references", i, objs[i].refs); IStream_Release(streams[i]); }
}

/* ------------------------------------------------------------------ discon */

static Obj obj;
static IStream *st_cf, *st_unk, *st_again;
static IClassFactory *cf;
static IUnknown *unk;
static void d_marshal(void)
{
    OK(CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)&obj.iface, &st_cf));
    OK(CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, (IUnknown *)&obj.iface, &st_unk));
}
static void d_unmarshal(void)
{
    OK(CoGetInterfaceAndReleaseStream(st_cf, &IID_IClassFactory, (void **)&cf));
    OK(CoGetInterfaceAndReleaseStream(st_unk, &IID_IUnknown, (void **)&unk));
    OK(CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)cf, &st_again));
}
static void d_disconnect(void) { OK(CoDisconnectObject((IUnknown *)&obj.iface, 0)); }
static void d_alive(void)
{
    IClassFactory *p = NULL;
    IUnknown *u = (IUnknown *)1;
    IStream *st = NULL;
    LONG calls = obj.calls;
    HRESULT hr = IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)&u);
    CHECK(hr == E_NOINTERFACE && !u && obj.calls == calls + 1, "%#lx, %ld calls", hr, obj.calls - calls);
    OK(IUnknown_QueryInterface(unk, &IID_IClassFactory, (void **)&p));
    if (p) { OK(IClassFactory_LockServer(p, FALSE)); IClassFactory_Release(p); }
    hr = IUnknown_QueryInterface(unk, &IID_IStream, (void **)&u);
    CHECK(hr == E_NOINTERFACE, "%#lx", hr);
    p = NULL;
    OK(CoGetInterfaceAndReleaseStream(st_again, &IID_IClassFactory, (void **)&p));
    CHECK(p && p != &obj.iface, "%p", (void *)p);
    if (p) { OK(IClassFactory_LockServer(p, TRUE)); OK(IClassFactory_LockServer(p, FALSE)); IClassFactory_Release(p); }
    OK(CoMarshalInterThreadInterfaceInStream(&IID_IClassFactory, (IUnknown *)cf, &st));
    p = NULL;
    if (st) OK(CoGetInterfaceAndReleaseStream(st, &IID_IClassFactory, (void **)&p));
    if (p) IClassFactory_Release(p);
}
static void d_release(void) { IClassFactory_Release(cf); IUnknown_Release(unk); }
static void discon(DWORD owner, DWORD client)
{
    Apt o, c, third;
    memset(&obj, 0, sizeof obj);
    obj.iface.lpVtbl = &o_vtbl;
    obj.refs = 1;
    apt_start(&o, owner);
    apt_start(&c, client);
    apt_start(&third, COINIT_APARTMENTTHREADED);
    for (int who = 0; who < 2; who++) {
        apt_do(&o, d_marshal);
        apt_do(&c, d_unmarshal);
        LONG refs = obj.refs;
        apt_do(who ? &third : &c, d_disconnect);
        CHECK(refs > 1 && obj.refs == refs, "%ld references, %ld before", obj.refs, refs);
        apt_do(&c, d_alive);
        CHECK(obj.refs == refs, "%ld references, %ld before", obj.refs, refs);
        apt_do(&c, d_release);
        CHECK(obj.refs == 1, "%ld references at the end", obj.refs);
    }
    apt_do(&o, d_marshal);   /* the object's own apartment: this one does disconnect */
    apt_do(&c, d_unmarshal);
    apt_do(&o, d_disconnect);
    CHECK(obj.refs == 1, "%ld references", obj.refs);
    IStream_Release(st_again);
    apt_do(&c, d_release);
    CHECK(obj.refs == 1, "%ld references", obj.refs);
    apt_end(&third);
    apt_end(&c);
    apt_end(&o);
}

/* ------------------------------------------------------------------ class_object */

static const CLSID clsid_of_obj = { 0x1440c0b7, 0x5a11, 0x4e02, { 0x9c, 0x31, 0x52, 0x6b, 0x0d, 0x77, 0x14, 0x40 } };
static DWORD cookie;
static void c_register(void) { OK(CoRegisterClassObject(&clsid_of_obj, (IUnknown *)&obj.iface, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &cookie)); }
static void c_revoke(void) { OK(CoRevokeClassObject(cookie)); }
static void c_get(void)
{
    cf = NULL;
    OK(CoGetClassObject(&clsid_of_obj, CLSCTX_LOCAL_SERVER, NULL, &IID_IClassFactory, (void **)&cf));
    CHECK(cf && cf != &obj.iface, "%p", (void *)cf);
}
static void c_gone(void)
{
    IUnknown *u = (IUnknown *)1;
    LONG calls = obj.calls;
    if (!cf) return;
    HRESULT hr = IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)&u);
    CHECK(FAILED(hr) && hr != E_NOINTERFACE && !u && obj.calls == calls, "%#lx, %ld calls", hr, obj.calls - calls);
    IClassFactory_Release(cf);
}
static void class_object(void)
{
    Apt o, c;
    memset(&obj, 0, sizeof obj);
    obj.iface.lpVtbl = &o_vtbl;
    obj.refs = 1;
    apt_start(&o, COINIT_APARTMENTTHREADED);
    apt_start(&c, COINIT_MULTITHREADED);
    for (int revoke = 0; revoke < 2; revoke++) {
        apt_do(&o, c_register);
        LONG refs = obj.refs;
        apt_do(&c, c_get);
        CHECK(obj.refs > refs, "%ld references, %ld before", obj.refs, refs);
        apt_do(&o, revoke ? c_revoke : d_disconnect);
        CHECK(obj.refs == (revoke ? 1 : refs), "%s: %ld references, %ld when registered", revoke ? "revoke" : "disconnect", obj.refs, refs);
        apt_do(&c, c_gone);
        if (!revoke) apt_do(&o, c_revoke);
        CHECK(obj.refs == 1, "%ld references at the end", obj.refs);
    }
    apt_end(&c);
    apt_end(&o);
}

/* ------------------------------------------------------------------ agg */

static const IID kIID_IAVIFile = { 0x00020020, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const IID kIID_IAVIStream = { 0x00020021, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static void agg(DWORD clsid1, const char *name, BOOL wav)
{
    const CLSID clsid = { clsid1, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
    const IID *iid[] = { &kIID_IAVIFile, &IID_IPersist, &IID_IPersistFile, &kIID_IAVIStream };
    typedef HRESULT (WINAPI *gco_t)(REFCLSID, REFIID, void **);
    gco_t gco = (gco_t)GetProcAddress(LoadLibraryA("avifil32.dll"), "DllGetClassObject");
    IClassFactory *f = NULL;
    IUnknown *inner = NULL;
    memset(&obj, 0, sizeof obj);
    obj.iface.lpVtbl = &o_vtbl;
    obj.refs = 1;
    OK(gco(&clsid, &IID_IClassFactory, (void **)&f));
    if (!f) return;
    OK(IClassFactory_CreateInstance(f, (IUnknown *)&obj.iface, &IID_IUnknown, (void **)&inner));
    IClassFactory_Release(f);
    if (!inner) return;
    CHECK(obj.refs == 1, "%s: %ld references of the outer object", name, obj.refs);
    for (int i = 0; i < 3 + wav; i++) {
        IUnknown *u = NULL, *id = NULL;
        OK(IUnknown_QueryInterface(inner, iid[i], (void **)&u));
        if (!u) continue;
        CHECK(obj.refs == 2, "%s, interface %d: %ld references of the outer object", name, i, obj.refs);
        OK(IUnknown_QueryInterface(u, &IID_IUnknown, (void **)&id));
        CHECK(id == (IUnknown *)&obj.iface, "%s, interface %d: another IUnknown", name, i);
        if (id) IUnknown_Release(id);
        IUnknown_Release(u);
        CHECK(obj.refs == 1, "%s, interface %d: %ld references of the outer object after Release", name, i, obj.refs);
        obj.refs = 1;
        ULONG n = IUnknown_AddRef(inner) - 1;   /* the inner object's own count did not move */
        CHECK(n == 1 && IUnknown_Release(inner) == 1, "%s, interface %d: %lu references of the inner object", name, i, n);
    }
    CHECK(IUnknown_Release(inner) == 0, "%s: the inner object is still there", name);
}

int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : "";
    if (!strcmp(part, "scale_mta")) scale(COINIT_APARTMENTTHREADED, COINIT_MULTITHREADED);
    else if (!strcmp(part, "scale_sta")) scale(COINIT_MULTITHREADED, COINIT_APARTMENTTHREADED);
    else {
        end_of_an_apartment();
        discon(COINIT_APARTMENTTHREADED, COINIT_APARTMENTTHREADED);
        discon(COINIT_APARTMENTTHREADED, COINIT_MULTITHREADED);
        discon(COINIT_MULTITHREADED, COINIT_APARTMENTTHREADED);
        class_object();
        agg(0x00020000, "AVIFile", FALSE);
        agg(0x00020003, "WAVFile", TRUE);
    }
    if (fails) { printf("TEST_COM_PROXIES_1440: %ld checks failed\n", fails); return 1; }
    printf("TEST_COM_PROXIES_1440 OK\n");
    return 0;
}
