/*
 * Regression test for Hunt-11 Wave 2C (p3/p4 COM & satellite fixes):
 *   H11O-2: SpMMAudioObj::timer_main TEB-less SetEvent SIGSEGV after guest closes EventHandle
 *   H11O-4: Unprobed guest COM vtables & missing tt::AppCall (p3_com_sat, p4_com_classes, p4_satellites)
 *   H11O-5: wiasParseEndorserString exponential blowup cap & MimeBodyImpl::SaveToFile 64 MiB cap
 *   H11O-6: FIFO hang in npptools!ReadBlobFromFile & ntprint!PSetupBuildDriversFromPath
 *   H11O-7: Fault-safe / off-lock guest reads/writes in p4_satellites VirtualStream/Mime*
 *   H11O-8: MimeBodyImpl::SetData non-throwing ComBox adoption (no leak / clean Release)
 *   H11O-11: rometadata MetaDataDispenser::OpenScope sanity
 */
#define COBJMACROS
#include <windows.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Minimal GUIDs ---- */
static const GUID kIID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IStream  = { 0x0000000C, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

static const GUID kCLSID_SpMMAudioOut = { 0xA8C680EB, 0x3D32, 0x11D2, { 0x9E,0xE7,0x00,0xC0,0x4F,0x79,0x73,0x96 } };
static const GUID kIID_ISpMMSysAudio  = { 0x15806F6E, 0x1D70, 0x4B48, { 0x98,0xE6,0x3B,0x1A,0x00,0x75,0x09,0xAB } };

static const GUID kIID_IMap_HSTRING_Object = { 0x1B0D3570, 0x0877, 0x5EC2, { 0x8A,0x2C,0x3B,0x95,0x39,0x50,0x6A,0xCA } };
static const GUID kIID_IDispenserManager   = { 0x5CB31E10, 0x2B5F, 0x11CF, { 0xBE,0x10,0x00,0xAA,0x00,0xA2,0xFA,0x25 } };

static const GUID kCLSID_ADOStream  = { 0x00000566, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID kIID_ADOStream    = { 0x00000565, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID kCLSID_ADORecordset = { 0x00000535, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID kIID_ADORecordsetConstruction = { 0x00000283, 0x0000, 0x0010, { 0x80,0x00,0x00,0xAA,0x00,0x6D,0x2E,0xA4 } };
static const GUID kIID_IAccessor    = { 0x0C733A8C, 0x2A1C, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
static const GUID kCLSID_OLEDB_ExtErr = { 0xC8B522CF, 0x5CF3, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
static const GUID kIID_IErrorRecords  = { 0x0C733A67, 0x2A1C, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
static const GUID kCLSID_RowPos       = { 0x2048EEE6, 0x7FA2, 0x11D0, { 0x9E,0x6A,0x00,0xA0,0xC9,0x13,0x8C,0x29 } };
static const GUID kIID_IRowPosition   = { 0x0C733A94, 0x2A1C, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
static const GUID kCLSID_MSDAInit     = { 0x2206CDB0, 0x19C1, 0x11D1, { 0x89,0xE0,0x00,0xC0,0x4F,0xD7,0xA8,0x29 } };
static const GUID kIID_IDataInitialize = { 0x2206CCB1, 0x19C1, 0x11D1, { 0x89,0xE0,0x00,0xC0,0x4F,0xD7,0xA8,0x29 } };
static const GUID kIID_IDBProperties  = { 0x0C733A8A, 0x2A1C, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };
static const GUID kIID_IRowsetInfo    = { 0x0C733A55, 0x2A1C, 0x11CE, { 0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D } };

static const GUID kCLSID_MimeBody     = { 0xFD853CDB, 0x7F86, 0x11D0, { 0x82,0x52,0x00,0xC0,0x4F,0xD8,0x5A,0xB4 } };
static const GUID kIID_IMimeBody      = { 0xC558834C, 0x7F86, 0x11D0, { 0x82,0x52,0x00,0xC0,0x4F,0xD8,0x5A,0xB4 } };
static const GUID kCLSID_MimeMessage  = { 0xFD853CE3, 0x7F86, 0x11D0, { 0x82,0x52,0x00,0xC0,0x4F,0xD8,0x5A,0xB4 } };
static const GUID kIID_IMimeMessage   = { 0xFD853CD5, 0x7F86, 0x11D0, { 0x82,0x52,0x00,0xC0,0x4F,0xD8,0x5A,0xB4 } };

static const GUID kCLSID_CorMetaDataDispenser = { 0xE5CB7A31, 0x7512, 0x11D2, { 0x89,0xCE,0x00,0x80,0xC7,0x92,0xE5,0xD8 } };
static const GUID kIID_IMetaDataDispenserEx   = { 0x31BCFCE2, 0xDAFB, 0x11D2, { 0x9F,0x81,0x00,0xC0,0x4F,0x79,0xA0,0xA3 } };
static const GUID kIID_IMetaDataImport        = { 0x7DAC8207, 0xD3AE, 0x4C75, { 0x9B,0x67,0x92,0x80,0x1A,0x49,0x7D,0x44 } };

/* ---- Fake / Mock COM helpers ---- */
static void *g_null_vtbl[36] = { 0 };
typedef struct { void **vtbl; } FakeObj;

typedef struct {
    void **vtbl;
    LONG refs;
} SimpleUnk;

static HRESULT WINAPI su_qi(void *self, const GUID *iid, void **out) {
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown)) {
        InterlockedIncrement(&((SimpleUnk *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI su_addref(void *self) { return (ULONG)InterlockedIncrement(&((SimpleUnk *)self)->refs); }
static ULONG WINAPI su_release(void *self) { return (ULONG)InterlockedDecrement(&((SimpleUnk *)self)->refs); }
static void *g_su_vtbl[6] = { (void *)su_qi, (void *)su_addref, (void *)su_release, NULL, NULL, NULL };

/* ---- Test 1: H11O-2 SpMMAudioObj TEB-less SetEvent SIGSEGV ---- */
typedef struct ISpMMSysAudioVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    /* ISequentialStream */
    HRESULT (WINAPI *Read)(void *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(void *, const void *, ULONG, ULONG *);
    /* IStream */
    HRESULT (WINAPI *Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (WINAPI *SetSize)(void *, ULARGE_INTEGER);
    HRESULT (WINAPI *CopyTo)(void *, void *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
    HRESULT (WINAPI *Commit)(void *, DWORD);
    HRESULT (WINAPI *Revert)(void *);
    HRESULT (WINAPI *LockRegion)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *UnlockRegion)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *Stat)(void *, STATSTG *, DWORD);
    HRESULT (WINAPI *Clone)(void *, void **);
    /* ISpStreamFormat */
    HRESULT (WINAPI *GetFormat)(void *, GUID *, void **);
    /* ISpAudio */
    HRESULT (WINAPI *SetState)(void *, DWORD, ULONGLONG);
    HRESULT (WINAPI *SetFormat)(void *, const GUID *, const void *);
    HRESULT (WINAPI *GetStatus)(void *, void *);
    HRESULT (WINAPI *SetBufferInfo)(void *, const void *);
    HRESULT (WINAPI *GetBufferInfo)(void *, void *);
    HRESULT (WINAPI *GetDefaultFormat)(void *, GUID *, void **);
    HANDLE  (WINAPI *EventHandle)(void *);
    HRESULT (WINAPI *GetVolumeLevel)(void *, ULONG *);
    HRESULT (WINAPI *SetVolumeLevel)(void *, ULONG);
    HRESULT (WINAPI *GetBufferNotifySize)(void *, ULONG *);
    HRESULT (WINAPI *SetBufferNotifySize)(void *, ULONG);
} ISpMMSysAudioVtbl;
typedef struct { ISpMMSysAudioVtbl *v; } ISpMMSysAudioObj;

static void test_h11o_2_sapi_timer(void)
{
    ISpMMSysAudioObj *a = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SpMMAudioOut, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpMMSysAudio, (void **)&a);
    CHECK(SUCCEEDED(hr) && a, "CoCreateInstance SpMMAudioOut failed hr=0x%08lx", (unsigned long)hr);
    if (!a) return;

    CHECK(SUCCEEDED(a->v->SetState(a, 3 /* SPAS_RUN */, 0)), "SetState(RUN) failed");
    HANDLE ev = a->v->EventHandle(a);
    CHECK(ev != NULL, "EventHandle returned NULL");
    /* Duplicate the underlying event, close the raw handle returned by EventHandle(), and
     * immediately allocate an unrelated unsignaled event (reusing the closed handle slot).
     * With tt::Ref<tt_object> + tt_event_set/reset: timer_main signals the true kernel event
     * (waking dup) without touching TEB, without signaling unrelated, and ~SpMMAudioObj must
     * not close unrelated. */
    HANDLE dup = NULL;
    CHECK(ev && DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS),
          "DuplicateHandle failed");
    if (dup) ResetEvent(dup);
    if (ev) CloseHandle(ev);
    HANDLE unrelated = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(unrelated != NULL, "CreateEventW unrelated failed");

    BYTE pcm[2048];
    memset(pcm, 0, sizeof(pcm));
    ULONG written = 0;
    hr = a->v->Write(a, pcm, sizeof(pcm), &written);
    CHECK(SUCCEEDED(hr) && written == sizeof(pcm), "Write after CloseHandle failed hr=0x%08lx", (unsigned long)hr);
    /* Wait on dup: timer_main must signal the underlying TT_OBJ_EVENT via tt_event_set */
    DWORD wd = dup ? WaitForSingleObject(dup, 2000) : WAIT_FAILED;
    CHECK(wd == WAIT_OBJECT_0, "dup event not signaled by timer_main: got %lu", (unsigned long)wd);
    /* Unrelated event must NOT have been signaled by handle-slot reuse */
    DWORD wu = unrelated ? WaitForSingleObject(unrelated, 0) : WAIT_FAILED;
    CHECK(wu == WAIT_TIMEOUT, "unrelated event was spuriously signaled via closed handle slot: got %lu", (unsigned long)wu);
    a->v->Release(a);
    /* Unrelated event handle must still be open after ~SpMMAudioObj */
    CHECK(unrelated && SetEvent(unrelated), "unrelated event handle was closed by ~SpMMAudioObj");
    if (unrelated) CloseHandle(unrelated);
    if (dup) CloseHandle(dup);

    /* Normal path: event resets on Write and becomes signaled when timer expires */
    a = NULL;
    hr = CoCreateInstance(&kCLSID_SpMMAudioOut, NULL, CLSCTX_INPROC_SERVER, &kIID_ISpMMSysAudio, (void **)&a);
    CHECK(SUCCEEDED(hr) && a, "CoCreateInstance SpMMAudioOut #2 failed");
    if (a) {
        CHECK(SUCCEEDED(a->v->SetState(a, 3, 0)), "SetState #2 failed");
        ev = a->v->EventHandle(a);
        CHECK(ev != NULL, "EventHandle #2 NULL");
        written = 0;
        CHECK(SUCCEEDED(a->v->Write(a, pcm, sizeof(pcm), &written)), "Write #2 failed");
        DWORD w = WaitForSingleObject(ev, 2000);
        CHECK(w == WAIT_OBJECT_0, "WaitForSingleObject expected WAIT_OBJECT_0 got %lu", (unsigned long)w);
        a->v->Release(a);
    }
}

/* ---- Test 2: H11O-4 COM Probes & AppCall ---- */
typedef struct {
    void **vtbl;
    LONG refs;
    int bad_slot; /* 0 = return fake IDBProperties with null slot 5; 1 = return fake IAccessor with null slot 4 */
} BadProviderUnk;

static void *g_bad_idbprops_vtbl[6] = { (void *)su_qi, (void *)su_addref, (void *)su_release, NULL, NULL, NULL };
static FakeObj g_bad_idbprops = { g_bad_idbprops_vtbl };

static void *g_bad_iacc_vtbl[7] = { (void *)su_qi, (void *)su_addref, (void *)su_release, NULL, NULL, NULL, NULL };
static FakeObj g_bad_iacc = { g_bad_iacc_vtbl };

static void *g_bad_ri_vtbl[6] = { (void *)su_qi, (void *)su_addref, (void *)su_release, NULL, NULL, NULL };
static FakeObj g_bad_ri = { g_bad_ri_vtbl };

static HRESULT WINAPI bp_qi(void *self, const GUID *iid, void **out) {
    BadProviderUnk *bp = (BadProviderUnk *)self;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown)) {
        InterlockedIncrement(&bp->refs);
        *out = self;
        return S_OK;
    }
    if (bp->bad_slot == 0 && IsEqualGUID(iid, &kIID_IDBProperties)) {
        *out = &g_bad_idbprops;
        return S_OK;
    }
    if (bp->bad_slot == 1 && IsEqualGUID(iid, &kIID_IAccessor)) {
        *out = &g_bad_iacc;
        return S_OK;
    }
    if (bp->bad_slot == 2 && IsEqualGUID(iid, &kIID_IRowsetInfo)) {
        *out = &g_bad_ri;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bp_addref(void *self) { return (ULONG)InterlockedIncrement(&((BadProviderUnk *)self)->refs); }
static ULONG WINAPI bp_release(void *self) { return (ULONG)InterlockedDecrement(&((BadProviderUnk *)self)->refs); }
static void *g_bp_vtbl[3] = { (void *)bp_qi, (void *)bp_addref, (void *)bp_release };

/* Fake stream with slot 12 (Stat) valid, but IUnknown slots 0..2 NULL (hits MimeBodyImpl::SetData) */
static HRESULT WINAPI dummy_stat(void *self, STATSTG *st, DWORD fl) { (void)self; (void)fl; if (st) memset(st, 0, sizeof(*st)); return S_OK; }
static void *g_bad_stm_vtbl[14] = {
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, (void *)dummy_stat, NULL
};

/* Fake ADO _Stream with 27 slots readable, but slot 31 (WriteText) NULL */
static void *g_bad_ado_stm_vtbl[33] = {
    (void *)su_qi, (void *)su_addref, (void *)su_release
};

static void test_h11o_4_com_probes(void)
{
    FakeObj bad_null = { g_null_vtbl };

    /* 4a: p3_com_sat (wintypes PropertySet + Serializer + mtxdm) */
    HMODULE hWt = LoadLibraryA("wintypes.dll");
    HMODULE hCb = LoadLibraryA("combase.dll");
    CHECK(hWt != NULL && hCb != NULL, "LoadLibrary wintypes/combase failed");
    if (hWt && hCb) {
        typedef HRESULT (WINAPI *pCreatePS)(void **);
        typedef HRESULT (WINAPI *pCreateSer)(void **);
        typedef HRESULT (WINAPI *pWinCreateStr)(const WCHAR *, UINT32, void **);
        typedef HRESULT (WINAPI *pWinDelStr)(void *);
        pCreatePS fnPS = (pCreatePS)GetProcAddress(hWt, "RoCreateNonAgilePropertySet");
        pCreateSer fnSer = (pCreateSer)GetProcAddress(hWt, "RoCreatePropertySetSerializer");
        pWinCreateStr fnStr = (pWinCreateStr)GetProcAddress(hCb, "WindowsCreateString");
        pWinDelStr fnDel = (pWinDelStr)GetProcAddress(hCb, "WindowsDeleteString");
        CHECK(fnPS && fnSer && fnStr && fnDel, "wintypes/combase exports missing");
        if (fnPS && fnSer && fnStr && fnDel) {
            void *ps_unk = NULL;
            CHECK(SUCCEEDED(fnPS(&ps_unk)) && ps_unk, "RoCreateNonAgilePropertySet failed");
            if (ps_unk) {
                typedef struct {
                    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
                    ULONG   (WINAPI *AddRef)(void *);
                    ULONG   (WINAPI *Release)(void *);
                    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
                    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
                    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
                    HRESULT (WINAPI *Lookup)(void *, void *, void **);
                    HRESULT (WINAPI *get_Size)(void *, UINT32 *);
                    HRESULT (WINAPI *HasKey)(void *, void *, BYTE *);
                    HRESULT (WINAPI *GetView)(void *, void **);
                    HRESULT (WINAPI *Insert)(void *, void *, void *, BYTE *);
                    HRESULT (WINAPI *Remove)(void *, void *);
                    HRESULT (WINAPI *Clear)(void *);
                } IMapV;
                typedef struct { IMapV *v; } IMapObj;
                IMapObj *map = NULL;
                ((IMapObj *)ps_unk)->v->QI(ps_unk, &kIID_IMap_HSTRING_Object, (void **)&map);
                ((IMapObj *)ps_unk)->v->Release(ps_unk);
                CHECK(map != NULL, "QI IMap failed");
                if (map) {
                    void *hs = NULL;
                    fnStr(L"k1", 2, &hs);
                    BYTE rep = 0;
                    HRESULT hr = map->v->Insert(map, hs, &bad_null, &rep);
                    CHECK(hr == E_INVALIDARG, "PropertySet::Insert(bad_null) expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);

                    /* Valid mock roundtrip + refcount balance */
                    SimpleUnk val = { g_su_vtbl, 1 };
                    hr = map->v->Insert(map, hs, &val, &rep);
                    CHECK(SUCCEEDED(hr) && val.refs == 2, "PropertySet::Insert(valid) hr=0x%08lx refs=%ld", (unsigned long)hr, (long)val.refs);
                    void *got = NULL;
                    hr = map->v->Lookup(map, hs, &got);
                    CHECK(SUCCEEDED(hr) && got == &val && val.refs == 3, "Lookup hr=0x%08lx refs=%ld", (unsigned long)hr, (long)val.refs);
                    if (got) su_release(got);
                    void *view = NULL;
                    hr = map->v->GetView(map, &view);
                    CHECK(SUCCEEDED(hr) && view && val.refs == 3, "GetView hr=0x%08lx refs=%ld", (unsigned long)hr, (long)val.refs);
                    if (view) ((IMapObj *)view)->v->Release(view);
                    CHECK(val.refs == 2, "after View Release expected refs=2 got %ld", (long)val.refs);
                    map->v->Clear(map);
                    CHECK(val.refs == 1, "after Clear expected refs=1 got %ld", (long)val.refs);
                    fnDel(hs);
                    map->v->Release(map);
                }
            }

            void *ser_p = NULL;
            CHECK(SUCCEEDED(fnSer(&ser_p)) && ser_p, "RoCreatePropertySetSerializer failed");
            if (ser_p) {
                typedef struct {
                    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
                    ULONG   (WINAPI *AddRef)(void *);
                    ULONG   (WINAPI *Release)(void *);
                    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
                    HRESULT (WINAPI *GetRuntimeClassName)(void *, void **);
                    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
                    HRESULT (WINAPI *Serialize)(void *, void *, void **);
                    HRESULT (WINAPI *Deserialize)(void *, void *, void *);
                } ISerV;
                typedef struct { ISerV *v; } ISerObj;
                ISerObj *ser = (ISerObj *)ser_p;
                void *out_buf = NULL;
                int dummy = 0;
                HRESULT hr = ser->v->Serialize(ser, &bad_null, &out_buf);
                CHECK(hr == E_POINTER, "Serializer::Serialize(bad_null) expected E_POINTER got 0x%08lx", (unsigned long)hr);
                hr = ser->v->Deserialize(ser, &bad_null, &dummy);
                CHECK(hr == E_POINTER, "Serializer::Deserialize(bad_null) expected E_POINTER got 0x%08lx", (unsigned long)hr);
                ser->v->Release(ser);
            }
        }
    }

    HMODULE hMtx = LoadLibraryA("mtxdm.dll");
    CHECK(hMtx != NULL, "LoadLibrary mtxdm failed");
    if (hMtx) {
        typedef HRESULT (__cdecl *pGetDM)(void **);
        pGetDM fnDM = (pGetDM)GetProcAddress(hMtx, "GetDispenserManager");
        CHECK(fnDM != NULL, "GetDispenserManager missing");
        if (fnDM) {
            typedef struct {
                HRESULT (WINAPI *QI)(void *, const GUID *, void **);
                ULONG   (WINAPI *AddRef)(void *);
                ULONG   (WINAPI *Release)(void *);
                HRESULT (WINAPI *RegisterDispenser)(void *, void *, const WCHAR *, void **);
            } IDMV;
            typedef struct { IDMV *v; } IDMObj;
            IDMObj *dm = NULL;
            CHECK(SUCCEEDED(fnDM((void **)&dm)) && dm, "GetDispenserManager failed");
            if (dm) {
                void *holder = NULL;
                HRESULT hr = dm->v->RegisterDispenser(dm, &bad_null, L"drv", &holder);
                CHECK(hr == E_INVALIDARG && holder == NULL, "RegisterDispenser(bad_null) expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);

                SimpleUnk drv = { g_su_vtbl, 1 };
                hr = dm->v->RegisterDispenser(dm, &drv, L"drv", &holder);
                CHECK(SUCCEEDED(hr) && holder && drv.refs == 2, "RegisterDispenser(valid) hr=0x%08lx refs=%ld", (unsigned long)hr, (long)drv.refs);
                if (holder) ((IDMObj *)holder)->v->Release(holder);
                CHECK(drv.refs == 1, "after holder Release expected refs=1 got %ld", (long)drv.refs);
                dm->v->Release(dm);
            }
        }
    }

    /* 4b: p4_com_classes */
    /* ADO Stream::CopyTo text mode -> slot 31 (WriteText) NULL */
    {
        typedef struct {
            HRESULT (WINAPI *QI)(void *, const GUID *, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *disp[4];
            void *props[4];
            HRESULT (WINAPI *get_Type)(void *, LONG *);
            HRESULT (WINAPI *put_Type)(void *, LONG);
            void *props2[7];
            void *Read;
            HRESULT (WINAPI *Open)(void *, VARIANT, LONG, LONG, BSTR, BSTR);
            HRESULT (WINAPI *Close)(void *);
            void *SkipLine;
            HRESULT (WINAPI *Write)(void *, VARIANT);
            void *SetEOS;
            HRESULT (WINAPI *CopyTo)(void *, void *, INT_PTR);
            void *Flush;
            void *SaveToFile;
            void *LoadFromFile;
            void *ReadText;
            HRESULT (WINAPI *WriteText)(void *, BSTR, LONG);
        } IAdoStmV;
        typedef struct { IAdoStmV *v; } IAdoStm;
        IAdoStm *s = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_ADOStream, NULL, CLSCTX_INPROC_SERVER, &kIID_ADOStream, (void **)&s);
        CHECK(SUCCEEDED(hr) && s, "CoCreateInstance ADOStream failed hr=0x%08lx", (unsigned long)hr);
        if (s) {
            VARIANT empty; VariantInit(&empty);
            empty.vt = VT_ERROR; empty.scode = DISP_E_PARAMNOTFOUND;
            CHECK(SUCCEEDED(s->v->put_Type(s, 2 /* adTypeText */)), "put_Type(text) failed");
            CHECK(SUCCEEDED(s->v->Open(s, empty, 0, -1, NULL, NULL)), "ADOStream Open failed");
            BSTR txt = SysAllocString(L"hello");
            CHECK(SUCCEEDED(s->v->WriteText(s, txt, 0)), "ADOStream WriteText failed");
            SysFreeString(txt);
            /* Seek back to 0 via put_Position (slot 10 = props[3]) */
            typedef HRESULT (WINAPI *pPutPos)(void *, INT_PTR);
            ((pPutPos)s->v->props[3])(s, 0);
            FakeObj bad_dest = { g_bad_ado_stm_vtbl };
            hr = s->v->CopyTo(s, &bad_dest, -1);
            CHECK(hr == E_INVALIDARG, "ADOStream::CopyTo(null WriteText) expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);
            s->v->Close(s);
            s->v->Release(s);
        }
    }

    /* OLEDB ErrorRecords::AddErrorRecord(bad_null) */
    {
        typedef struct {
            HRESULT (WINAPI *QI)(void *, const GUID *, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            HRESULT (WINAPI *AddErrorRecord)(void *, void *, DWORD, DISPPARAMS *, void *, DWORD);
        } IErrRecV;
        typedef struct { IErrRecV *v; } IErrRec;
        IErrRec *er = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_OLEDB_ExtErr, NULL, CLSCTX_INPROC_SERVER, &kIID_IErrorRecords, (void **)&er);
        CHECK(SUCCEEDED(hr) && er, "CoCreateInstance ErrorRecords failed");
        if (er) {
            BYTE eibuf[64] = { 0 };
            hr = er->v->AddErrorRecord(er, eibuf, 1, NULL, &bad_null, 0);
            CHECK(hr == E_INVALIDARG, "AddErrorRecord(bad_null) expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);
            er->v->Release(er);
        }
    }

    /* OLEDB RowPosition::Initialize(bad_null) */
    {
        typedef struct {
            HRESULT (WINAPI *QI)(void *, const GUID *, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *Clear;
            void *GetRowPos;
            void *GetRowset;
            HRESULT (WINAPI *Initialize)(void *, void *);
        } IRowPosV;
        typedef struct { IRowPosV *v; } IRowPos;
        IRowPos *rp = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_RowPos, NULL, CLSCTX_INPROC_SERVER, &kIID_IRowPosition, (void **)&rp);
        CHECK(SUCCEEDED(hr) && rp, "CoCreateInstance RowPosition failed");
        if (rp) {
            hr = rp->v->Initialize(rp, &bad_null);
            CHECK(hr == E_INVALIDARG, "RowPosition::Initialize(bad_null) expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);
            rp->v->Release(rp);
        }
    }

    /* IDataInitialize::GetDataSource with provider returning bad IDBProperties (null slot 5) */
    {
        typedef struct {
            HRESULT (WINAPI *QI)(void *, const GUID *, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            HRESULT (WINAPI *GetDataSource)(void *, void *, DWORD, const WCHAR *, const GUID *, void **);
        } IDataInitV;
        typedef struct { IDataInitV *v; } IDataInit;
        IDataInit *di = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_MSDAInit, NULL, CLSCTX_INPROC_SERVER, &kIID_IDataInitialize, (void **)&di);
        CHECK(SUCCEEDED(hr) && di, "CoCreateInstance MSDAINITIALIZE failed");
        if (di) {
            BadProviderUnk bp = { g_bp_vtbl, 1, 0 };
            void *ds = &bp;
            hr = di->v->GetDataSource(di, NULL, CLSCTX_INPROC_SERVER, L"Data Source=testdb", &kIID_IUnknown, &ds);
            CHECK(SUCCEEDED(hr), "GetDataSource(bad IDBProperties) should not crash, hr=0x%08lx", (unsigned long)hr);
            di->v->Release(di);
        }
    }

    /* ADORecordsetConstruction::put_Rowset + get_Rowset -> IAccessor::CreateAccessor with bad IAccessor */
    {
        typedef struct {
            HRESULT (WINAPI *QI)(void *, const GUID *, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *disp[4];
            HRESULT (WINAPI *get_Rowset)(void *, void **);
            HRESULT (WINAPI *put_Rowset)(void *, void *);
        } IRsConstV;
        typedef struct { IRsConstV *v; } IRsConst;
        IRsConst *rc = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_ADORecordset, NULL, CLSCTX_INPROC_SERVER, &kIID_ADORecordsetConstruction, (void **)&rc);
        CHECK(SUCCEEDED(hr) && rc, "CoCreateInstance ADORecordsetConstruction failed");
        if (rc) {
            BadProviderUnk bp = { g_bp_vtbl, 1, 1 };
            hr = rc->v->put_Rowset(rc, &bp);
            CHECK(SUCCEEDED(hr), "put_Rowset(bp) failed hr=0x%08lx", (unsigned long)hr);
            void *wrap_unk = NULL;
            hr = rc->v->get_Rowset(rc, &wrap_unk);
            CHECK(SUCCEEDED(hr) && wrap_unk, "get_Rowset failed");
            if (wrap_unk) {
                typedef struct {
                    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
                    ULONG   (WINAPI *AddRef)(void *);
                    ULONG   (WINAPI *Release)(void *);
                    HRESULT (WINAPI *AddRefAccessor)(void *, ULONG_PTR, DWORD *);
                    HRESULT (WINAPI *CreateAccessor)(void *, DWORD, ULONG_PTR, const void *, ULONG_PTR, ULONG_PTR *, DWORD *);
                } IAccV;
                typedef struct { IAccV *v; } IAcc;
                IAcc *acc = NULL;
                hr = ((IAcc *)wrap_unk)->v->QI(wrap_unk, &kIID_IAccessor, (void **)&acc);
                ((IAcc *)wrap_unk)->v->Release(wrap_unk);
                CHECK(SUCCEEDED(hr) && acc, "QI IAccessor on wrapper failed");
                if (acc) {
                    ULONG_PTR hacc = 0;
                    hr = acc->v->CreateAccessor(acc, 2, 0, NULL, 0, &hacc, NULL);
                    CHECK(hr == E_NOINTERFACE, "Wrapper CreateAccessor(bad inner IAccessor) expected E_NOINTERFACE got 0x%08lx", (unsigned long)hr);
                    acc->v->Release(acc);
                }
            }
            /* Review R1 regression: put_Rowset -> attach_rowset with provider returning bad IRowsetInfo (null slot 3) */
            BadProviderUnk bp_ri = { g_bp_vtbl, 1, 2 };
            hr = rc->v->put_Rowset(rc, &bp_ri);
            CHECK(SUCCEEDED(hr), "put_Rowset(bad IRowsetInfo) should not crash, hr=0x%08lx", (unsigned long)hr);
            rc->v->Release(rc);
        }
    }

    /* 4c: p4_satellites MimeBodyImpl::SetData with bad stream (slot 12 valid, slots 0..2 NULL) */
    {
        typedef struct {
            HRESULT (WINAPI *QI)(void *, const GUID *, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *ps[25]; /* IPersist(1) + IPersistStreamInit(5) + IMimePropertySet(19) = 25 */
            void *body_pre[9]; /* IsType..GetData */
            HRESULT (WINAPI *SetData)(void *, DWORD, LPCSTR, LPCSTR, const GUID *, void *);
            void *body_mid[3]; /* EmptyData, CopyTo, GetTransmitInfo */
            HRESULT (WINAPI *SaveToFile)(void *, DWORD, LPCSTR);
        } IMimeBodyV;
        typedef struct { IMimeBodyV *v; } IMimeBodyObj;
        IMimeBodyObj *body = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_MimeBody, NULL, CLSCTX_INPROC_SERVER, &kIID_IMimeBody, (void **)&body);
        CHECK(SUCCEEDED(hr) && body, "CoCreateInstance IMimeBody failed hr=0x%08lx", (unsigned long)hr);
        if (body) {
            FakeObj bad_stm = { g_bad_stm_vtbl };
            hr = body->v->SetData(body, 4, "text", "plain", &kIID_IStream, &bad_stm);
            CHECK(hr == E_INVALIDARG, "MimeBody::SetData(null IUnknown) expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);
            body->v->Release(body);
        }
    }
}

/* ---- Test 3: H11O-5 Endorser blowup cap & MimeBody::SaveToFile 64 MiB cap ---- */
typedef struct {
    void **vtbl;
    LONG refs;
    uint64_t pos;
    uint64_t size;
} HugeMockStream;

static HRESULT WINAPI hm_qi(void *self, const GUID *iid, void **out) {
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IStream)) {
        InterlockedIncrement(&((HugeMockStream *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI hm_addref(void *self) { return (ULONG)InterlockedIncrement(&((HugeMockStream *)self)->refs); }
static ULONG WINAPI hm_release(void *self) { return (ULONG)InterlockedDecrement(&((HugeMockStream *)self)->refs); }
static HRESULT WINAPI hm_read(void *self, void *pv, ULONG cb, ULONG *pcbRead) {
    HugeMockStream *s = (HugeMockStream *)self;
    uint64_t rem = s->pos < s->size ? (s->size - s->pos) : 0;
    ULONG n = (rem < cb) ? (ULONG)rem : cb;
    if (n) memset(pv, 'A', n);
    s->pos += n;
    if (pcbRead) *pcbRead = n;
    return n > 0 ? S_OK : S_FALSE;
}
static HRESULT WINAPI hm_write(void *self, const void *pv, ULONG cb, ULONG *pcbW) { (void)self; (void)pv; (void)cb; if (pcbW) *pcbW = 0; return E_NOTIMPL; }
static HRESULT WINAPI hm_seek(void *self, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newp) {
    HugeMockStream *s = (HugeMockStream *)self;
    int64_t base = (origin == 0) ? 0 : (origin == 1 ? (int64_t)s->pos : (int64_t)s->size);
    int64_t nxt = base + move.QuadPart;
    if (nxt < 0) return STG_E_SEEKERROR;
    s->pos = (uint64_t)nxt;
    if (newp) newp->QuadPart = s->pos;
    return S_OK;
}
static HRESULT WINAPI hm_stat(void *self, STATSTG *st, DWORD fl) {
    HugeMockStream *s = (HugeMockStream *)self;
    (void)fl;
    if (!st) return E_POINTER;
    memset(st, 0, sizeof(*st));
    st->type = 2;
    st->cbSize.QuadPart = s->size;
    return S_OK;
}
static void *g_hm_vtbl[14] = {
    (void *)hm_qi, (void *)hm_addref, (void *)hm_release,
    (void *)hm_read, (void *)hm_write, (void *)hm_seek,
    NULL, NULL, NULL, NULL, NULL, NULL,
    (void *)hm_stat, NULL
};

static void test_h11o_5_alloc_caps(void)
{
    /* 5a: wiasParseEndorserString exponential blowup cap (wiaservc.dll is x64-only on Win11) */
    HMODULE hWia = LoadLibraryA("wiaservc.dll");
#if defined(_WIN64)
    CHECK(hWia != NULL, "LoadLibrary wiaservc failed");
#else
    CHECK(hWia == NULL, "wiaservc.dll absent on i386 (Win11 x64-only)");
#endif
    if (hWia) {
        typedef HRESULT (WINAPI *pCreateChild)(BYTE *, LONG, BSTR, BSTR, BYTE **);
        typedef HRESULT (WINAPI *pWritePropStr)(BYTE *, ULONG, BSTR);
        typedef struct { LPWSTR wszTokenName; LPWSTR wszValue; } WIA_EV;
        typedef struct { ULONG ulPageCount; ULONG ulNumEndorserValues; WIA_EV *pEndorserValues; } WIA_EI;
        typedef HRESULT (WINAPI *pParseEndorser)(BYTE *, LONG, WIA_EI *, BSTR *);

        pCreateChild fnChild = (pCreateChild)GetProcAddress(hWia, "wiasCreateChildAppItem");
        pWritePropStr fnWStr = (pWritePropStr)GetProcAddress(hWia, "wiasWritePropStr");
        pParseEndorser fnParse = (pParseEndorser)GetProcAddress(hWia, "wiasParseEndorserString");
        CHECK(fnChild && fnWStr && fnParse, "wiaservc exports missing");
        if (fnChild && fnWStr && fnParse) {
            BSTR bName = SysAllocString(L"Item0");
            BYTE *ctx = NULL;
            HRESULT hr = fnChild(NULL, 0, bName, bName, &ctx);
            SysFreeString(bName);
            CHECK(SUCCEEDED(hr) && ctx, "wiasCreateChildAppItem failed");
            if (ctx) {
                BSTR bTmpl = SysAllocString(L"$A$");
                CHECK(SUCCEEDED(fnWStr(ctx, 3092 /* WIA_DPS_ENDORSER_STRING */, bTmpl)), "wiasWritePropStr failed");
                SysFreeString(bTmpl);

                /* Normal small replacement still works */
                WIA_EV ok_ev[1] = { { L"$A$", L"OK" } };
                WIA_EI ok_ei = { 1, 1, ok_ev };
                BSTR out = NULL;
                hr = fnParse(ctx, 0, &ok_ei, &out);
                CHECK(SUCCEEDED(hr) && out && wcscmp(out, L"OK") == 0, "small endorser failed hr=0x%08lx", (unsigned long)hr);
                if (out) SysFreeString(out);

                /* Chained expansion: $A$ -> 200*"$B$", $B$ -> 500*"C" => 100,000 WCHARs (H33-SC-08: linear O(N), no 64 KiB cap) */
                static WCHAR valA[601];
                static WCHAR valB[501];
                for (int i = 0; i < 200; i++) { valA[i * 3] = L'$'; valA[i * 3 + 1] = L'B'; valA[i * 3 + 2] = L'$'; }
                valA[600] = 0;
                for (int i = 0; i < 500; i++) valB[i] = L'C';
                valB[500] = 0;
                WIA_EV big_ev[2] = { { L"$A$", valA }, { L"$B$", valB } };
                WIA_EI big_ei = { 1, 2, big_ev };
                out = NULL;
                hr = fnParse(ctx, 0, &big_ei, &out);
                CHECK(hr == S_OK && out != NULL && SysStringLen(out) == 100000u && out[0] == L'C' && out[99999] == L'C',
                      "endorser >64KiB expected S_OK len=100000 got 0x%08lx len=%u",
                      (unsigned long)hr, out ? (unsigned)SysStringLen(out) : 0u);
                if (out) SysFreeString(out);
            }
        }
    }

    /* 5b: MimeBodyImpl::SaveToFile MAX_SAT_STREAM_BYTES (64 MiB) cap */
    {
        typedef struct {
            HRESULT (WINAPI *QI)(void *, const GUID *, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            void *ps[25];
            void *body_pre[9];
            HRESULT (WINAPI *SetData)(void *, DWORD, LPCSTR, LPCSTR, const GUID *, void *);
            void *body_mid[3];
            HRESULT (WINAPI *SaveToFile)(void *, DWORD, LPCSTR);
        } IMimeBodyV;
        typedef struct { IMimeBodyV *v; } IMimeBodyObj;
        IMimeBodyObj *body = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_MimeBody, NULL, CLSCTX_INPROC_SERVER, &kIID_IMimeBody, (void **)&body);
        CHECK(SUCCEEDED(hr) && body, "CoCreateInstance IMimeBody #2 failed");
        if (body) {
            HugeMockStream hms = { g_hm_vtbl, 1, 0, 70ULL * 1024ULL * 1024ULL };
            hr = body->v->SetData(body, 4, "application", "octet-stream", &kIID_IStream, &hms);
            CHECK(SUCCEEDED(hr) && hms.refs == 2, "SetData(huge) hr=0x%08lx refs=%ld", (unsigned long)hr, (long)hms.refs);
            char tmp_path[MAX_PATH];
            GetTempPathA(sizeof(tmp_path), tmp_path);
            lstrcatA(tmp_path, "h11o5_mime_cap.bin");
            DeleteFileA(tmp_path);
            hr = body->v->SaveToFile(body, 4, tmp_path);
            CHECK(hr == S_OK,
                  "MimeBody::SaveToFile(70MiB) expected S_OK (64 KiB streaming, no cap) got 0x%08lx", (unsigned long)hr);
            WIN32_FILE_ATTRIBUTE_DATA fad;
            CHECK(GetFileAttributesExA(tmp_path, GetFileExInfoStandard, &fad) &&
                  (((ULONGLONG)fad.nFileSizeHigh << 32) | fad.nFileSizeLow) == 70ULL * 1024ULL * 1024ULL,
                  "MimeBody::SaveToFile(70MiB) file size mismatch");
            DeleteFileA(tmp_path);
            body->v->Release(body);
            CHECK(hms.refs == 1, "HugeMockStream refs after body release expected 1 got %ld", (long)hms.refs);
        }
    }
}

/* ---- Test 4: H11O-6 FIFO non-blocking in npptools & ntprint ---- */
static void test_h11o_6_fifo_nohang(const char *fifo_dir)
{
    if (!fifo_dir || !fifo_dir[0]) return;

    char blob_fifo[512];
    snprintf(blob_fifo, sizeof(blob_fifo), "%s\\blob.fifo", fifo_dir);
    CHECK(GetFileAttributesA(blob_fifo) != INVALID_FILE_ATTRIBUTES, "blob.fifo missing at %s", blob_fifo);

    HMODULE hNpp = LoadLibraryA("npptools.dll");
    CHECK(hNpp != NULL, "LoadLibrary npptools failed");
    if (hNpp) {
        typedef DWORD (WINAPI *pReadBlob)(void **, const char *);
        pReadBlob fnRead = (pReadBlob)GetProcAddress(hNpp, "ReadBlobFromFile");
        CHECK(fnRead != NULL, "ReadBlobFromFile missing");
        if (fnRead) {
            void *hblob = (void *)(uintptr_t)0xdead;
            DWORD r = fnRead(&hblob, blob_fifo);
            CHECK(r != 0 && hblob == NULL, "ReadBlobFromFile(FIFO) expected error got %lu", (unsigned long)r);
        }
    }

    WCHAR inf_fifo[512];
    WCHAR dir_w[400];
    MultiByteToWideChar(CP_UTF8, 0, fifo_dir, -1, dir_w, 400);
    _snwprintf(inf_fifo, 512, L"%ls\\drv.inf", dir_w);

    HMODULE hNtp = LoadLibraryA("ntprint.dll");
    CHECK(hNtp != NULL, "LoadLibrary ntprint failed");
    if (hNtp) {
        typedef HANDLE (WINAPI *pCreateList)(HWND);
        typedef BOOL   (WINAPI *pBuild)(HANDLE, LPCWSTR, BOOL);
        typedef BOOL   (WINAPI *pDestroy)(HANDLE);
        pCreateList fnCre = (pCreateList)GetProcAddress(hNtp, "PSetupCreatePrinterDeviceInfoList");
        pBuild fnBuild = (pBuild)GetProcAddress(hNtp, "PSetupBuildDriversFromPath");
        pDestroy fnDes = (pDestroy)GetProcAddress(hNtp, "PSetupDestroyPrinterDeviceInfoList");
        CHECK(fnCre && fnBuild && fnDes, "ntprint exports missing");
        if (fnCre && fnBuild && fnDes) {
            HANDLE lst = fnCre(NULL);
            CHECK(lst != NULL, "PSetupCreatePrinterDeviceInfoList failed");
            if (lst) {
                /* Must not hang on FIFO */
                BOOL ok = fnBuild(lst, inf_fifo, TRUE);
                CHECK(ok, "PSetupBuildDriversFromPath(FIFO) returned FALSE");

                /* Also test a real .inf file still parses cleanly */
                WCHAR real_inf[512];
                _snwprintf(real_inf, 512, L"%ls\\real.inf", dir_w);
                HANDLE hf = CreateFileW(real_inf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    const char *inf_txt = "[Acme]\r\n\"Acme Laser 100\" = ACME_DRV\r\n";
                    DWORD bw = 0;
                    WriteFile(hf, inf_txt, (DWORD)strlen(inf_txt), &bw, NULL);
                    CloseHandle(hf);
                    CHECK(fnBuild(lst, real_inf, TRUE), "PSetupBuildDriversFromPath(real.inf) failed");
                }
                CHECK(fnDes(lst), "PSetupDestroyPrinterDeviceInfoList failed");
            }
        }
    }
}

/* ---- Test 5: H11O-7 Off-lock / fault-safe guest reads/writes in p4_satellites ---- */
typedef struct {
    void *page;
    volatile LONG stop;
} ProtRaceCtx;

static void *g_veh_race_page = NULL;
static LONG CALLBACK race_page_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        g_veh_race_page) {
        uintptr_t addr = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
        uintptr_t base = (uintptr_t)g_veh_race_page;
        if (addr >= base && addr < base + 4096) {
            DWORD oldp = 0;
            VirtualProtect(g_veh_race_page, 4096, PAGE_READWRITE, &oldp);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI prot_toggle_thread(LPVOID arg)
{
    ProtRaceCtx *c = (ProtRaceCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, PAGE_NOACCESS, &oldp);
        SwitchToThread();
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
        SwitchToThread();
    }
    return 0;
}

static void test_h11o_7_sat_offlock(void)
{
    HMODULE hInet = LoadLibraryA("inetcomm.dll");
    CHECK(hInet != NULL, "LoadLibrary inetcomm failed");
    if (!hInet) return;

    typedef HRESULT (WINAPI *pCreateVStm)(void **);
    pCreateVStm fnVStm = (pCreateVStm)GetProcAddress(hInet, "MimeOleCreateVirtualStream");
    CHECK(fnVStm != NULL, "MimeOleCreateVirtualStream missing");
    if (!fnVStm) return;

    IStream *vs = NULL;
    HRESULT hr = fnVStm((void **)&vs);
    CHECK(SUCCEEDED(hr) && vs, "MimeOleCreateVirtualStream failed");
    if (!vs) return;

    /* Normal Write / Seek / Read / Stat */
    const char payload[64] = "Titania H11O-7 VirtualStream roundtrip payload!";
    ULONG bw = 0, br = 0;
    CHECK(SUCCEEDED(IStream_Write(vs, payload, sizeof(payload), &bw)) && bw == sizeof(payload), "VirtualStream Write failed");
    LARGE_INTEGER z = { 0 };
    ULARGE_INTEGER np = { 0 };
    CHECK(SUCCEEDED(IStream_Seek(vs, z, STREAM_SEEK_SET, &np)) && np.QuadPart == 0, "VirtualStream Seek failed");
    char rbuf[64] = { 0 };
    CHECK(SUCCEEDED(IStream_Read(vs, rbuf, sizeof(rbuf), &br)) && br == sizeof(payload) && memcmp(rbuf, payload, sizeof(payload)) == 0,
          "VirtualStream Read mismatch");
    STATSTG st;
    memset(&st, 0, sizeof(st));
    CHECK(SUCCEEDED(IStream_Stat(vs, &st, 1)) && st.cbSize.QuadPart == sizeof(payload), "VirtualStream Stat mismatch");

    /* Concurrent VirtualProtect race on Read/Write must never trigger tt_host_fault_fatal */
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc failed");
    if (page) {
        ProtRaceCtx rc = { page, 0 };
        HANDLE th = CreateThread(NULL, 0, prot_toggle_thread, &rc, 0, NULL);
        for (int i = 0; i < 400; i++) {
            IStream_Seek(vs, z, STREAM_SEEK_SET, &np);
            IStream_Read(vs, page, 4096, &br);
            IStream_Seek(vs, z, STREAM_SEEK_SET, &np);
            IStream_Write(vs, page, 4096, &bw);
        }
        InterlockedExchange(&rc.stop, 1);
        if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
        VirtualFree(page, 0, MEM_RELEASE);
    }

    IStream_Release(vs);

    /* IMimeMessage::GetSizeMax / GetMessageSize / GetBody / CountBodies off-lock race */
    typedef struct {
        HRESULT (WINAPI *QI)(void *, const GUID *, void **);
        ULONG   (WINAPI *AddRef)(void *);
        ULONG   (WINAPI *Release)(void *);
        void *GetClassID;
        void *IsDirty;
        void *Load;
        void *Save;
        HRESULT (WINAPI *GetSizeMax)(void *, ULARGE_INTEGER *);
        HRESULT (WINAPI *InitNew)(void *);
        void *GetMessageSource;
        HRESULT (WINAPI *GetMessageSize)(void *, ULONG *, DWORD);
        void *tree_mid[8]; /* LoadOffsetTable..InsertBody */
        HRESULT (WINAPI *GetBody)(void *, DWORD, HANDLE, HANDLE *);
        void *tree_post[2]; /* DeleteBody, MoveBody */
        HRESULT (WINAPI *CountBodies)(void *, HANDLE, BYTE, ULONG *);
    } IMimeMsgV;
    typedef struct { IMimeMsgV *v; } IMimeMsgObj;
    IMimeMsgObj *msg = NULL;
    hr = CoCreateInstance(&kCLSID_MimeMessage, NULL, CLSCTX_INPROC_SERVER, &kIID_IMimeMessage, (void **)&msg);
    CHECK(SUCCEEDED(hr) && msg, "CoCreateInstance IMimeMessage failed");
    if (msg) {
        CHECK(SUCCEEDED(msg->v->InitNew(msg)), "IMimeMessage::InitNew failed");
        ULARGE_INTEGER szm = { 0 };
        ULONG msz = 99;
        HANDLE hroot = NULL;
        ULONG nb = 0;
        CHECK(SUCCEEDED(msg->v->GetSizeMax(msg, &szm)) && szm.QuadPart == 0, "GetSizeMax failed");
        CHECK(SUCCEEDED(msg->v->GetMessageSize(msg, &msz, 0)) && msz == 0, "GetMessageSize failed");
        CHECK(SUCCEEDED(msg->v->GetBody(msg, 0 /* IBL_ROOT */, NULL, &hroot)) && hroot != NULL, "GetBody(ROOT) failed");
        CHECK(SUCCEEDED(msg->v->CountBodies(msg, hroot, 1, &nb)) && nb == 1, "CountBodies expected 1 got %lu", (unsigned long)nb);

        /* Review R1 regression: race CountBodies out-param write against VirtualProtect(PAGE_NOACCESS) */
        void *cpage = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(cpage != NULL, "VirtualAlloc cpage failed");
        if (cpage) {
            g_veh_race_page = cpage;
            PVOID vh = AddVectoredExceptionHandler(1, race_page_veh);
            ProtRaceCtx crc = { cpage, 0 };
            HANDLE cth = CreateThread(NULL, 0, prot_toggle_thread, &crc, 0, NULL);
            for (int i = 0; i < 400; i++) {
                msg->v->CountBodies(msg, hroot, 1, (ULONG *)cpage);
            }
            InterlockedExchange(&crc.stop, 1);
            if (cth) { WaitForSingleObject(cth, 2000); CloseHandle(cth); }
            if (vh) RemoveVectoredExceptionHandler(vh);
            g_veh_race_page = NULL;
            VirtualFree(cpage, 0, MEM_RELEASE);
        }
        msg->v->Release(msg);
    }
}

/* ---- Test 6: H11O-11 rometadata OpenScope sanity ---- */
static void test_h11o_11_rometadata(void)
{
    HMODULE hRo = LoadLibraryA("rometadata.dll");
    CHECK(hRo != NULL, "LoadLibrary rometadata failed");
    if (!hRo) return;
    typedef HRESULT (WINAPI *pGetDisp)(const GUID *, const GUID *, void **);
    pGetDisp fnDisp = (pGetDisp)GetProcAddress(hRo, "MetaDataGetDispenser");
    CHECK(fnDisp != NULL, "MetaDataGetDispenser missing");
    if (!fnDisp) return;

    typedef struct {
        HRESULT (WINAPI *QI)(void *, const GUID *, void **);
        ULONG   (WINAPI *AddRef)(void *);
        ULONG   (WINAPI *Release)(void *);
        void *DefineScope;
        HRESULT (WINAPI *OpenScope)(void *, const WCHAR *, DWORD, const GUID *, void **);
    } IMddV;
    typedef struct { IMddV *v; } IMddObj;
    IMddObj *disp = NULL;
    HRESULT hr = fnDisp(&kCLSID_CorMetaDataDispenser, &kIID_IMetaDataDispenserEx, (void **)&disp);
    CHECK(SUCCEEDED(hr) && disp, "MetaDataGetDispenser failed");
    if (disp) {
        void *imp = NULL;
        hr = disp->v->OpenScope(disp, L"C:\\Windows\\System32\\WinMetadata\\Windows.Foundation.winmd", 0, &kIID_IMetaDataImport, &imp);
        CHECK(SUCCEEDED(hr) && imp, "OpenScope(Windows.Foundation.winmd) failed hr=0x%08lx", (unsigned long)hr);
        if (imp) ((IMddObj *)imp)->v->Release(imp);
        imp = NULL;
        hr = disp->v->OpenScope(disp, L"C:\\no_such_file_h11o11.winmd", 0, &kIID_IMetaDataImport, &imp);
        CHECK(hr == (HRESULT)0x80070002 && imp == NULL, "OpenScope(missing) expected 0x80070002 got 0x%08lx", (unsigned long)hr);
        disp->v->Release(disp);
    }
}

int main(int argc, char **argv)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    const char *only = (argc >= 2 && argv[1][0] == '-' && argv[1][1] == '-') ? argv[1] : NULL;
    const char *fifo_dir = (argc >= 2 && !only) ? argv[1] : (argc >= 3 ? argv[2] : NULL);

    if (!only || strcmp(only, "--h11o2") == 0) test_h11o_2_sapi_timer();
    if (!only || strcmp(only, "--h11o4") == 0) test_h11o_4_com_probes();
    if (!only || strcmp(only, "--h11o5") == 0) test_h11o_5_alloc_caps();
    if (!only || strcmp(only, "--h11o6") == 0) test_h11o_6_fifo_nohang(fifo_dir);
    if (!only || strcmp(only, "--h11o7") == 0) test_h11o_7_sat_offlock();
    if (!only || strcmp(only, "--h11o11") == 0) test_h11o_11_rometadata();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H11_W2C_P3P4_SAT_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H11_W2C_P3P4_SAT_1440 OK\n");
    return 0;
}
