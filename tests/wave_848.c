/* Wave 848: Domain C concurrency & race-condition regression tests:
 *  1. crypt32 collection add_target sibling removal + CertControlStore(RESYNC) vs store_add
 *  2. crypt_cmsg decode_update failed-walk reset vs concurrent CryptMsgDuplicate/CryptMsgClose
 *  3. ole32 DataAdviseHolder & OleAdviseHolder concurrent Advise/Unadvise/EnumAdvise/SendOn*
 *  4. dirwatch FindFirstChangeNotification/FindNextChangeNotification/FindCloseChangeNotification handle-slot churn
 *  5. oleclip concurrent OleSetClipboard/OleIsCurrentClipboard/OleFlushClipboard
 *  6. file_reparse rebind vs concurrent share delete_pending/disposition/path queries
 */
#define COBJMACROS
#include <windows.h>
#include <wincrypt.h>
#include <ole2.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypt32_fixtures.h"

static int g_fails = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); g_fails++; } } while (0)

/* ================================================================== 1. crypt32 collection + RESYNC */
typedef struct {
    HCERTSTORE coll;
    HCERTSTORE reg;
    PCCERT_CONTEXT cert1;
    PCCERT_CONTEXT cert2;
    volatile LONG stop;
} CryptArg;

static DWORD WINAPI crypt_adder_thread(void *p)
{
    CryptArg *a = (CryptArg *)p;
    for (int i = 0; i < 120 && !InterlockedCompareExchange(&a->stop, 0, 0); i++) {
        PCCERT_CONTEXT out = NULL;
        if (CertAddCertificateContextToStore(a->coll, (i & 1) ? a->cert1 : a->cert2, CERT_STORE_ADD_ALWAYS, (i & 2) ? &out : NULL)) {
            if (out) CertFreeCertificateContext(out);
        }
        CertAddCertificateContextToStore(a->reg, (i & 1) ? a->cert1 : a->cert2, CERT_STORE_ADD_REPLACE_EXISTING, NULL);
    }
    return 0;
}

static DWORD WINAPI crypt_churn_thread(void *p)
{
    CryptArg *a = (CryptArg *)p;
    for (int i = 0; i < 80; i++) {
        HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        if (mem) {
            CertAddStoreToCollection(a->coll, mem, CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG, 10);
            Sleep(0);
            CertRemoveStoreFromCollection(a->coll, mem);
            CertCloseStore(mem, 0);
        }
        CertControlStore(a->reg, 0, CERT_STORE_CTRL_RESYNC, NULL);
    }
    InterlockedExchange(&a->stop, 1);
    return 0;
}

static void test_crypt32_mt(void)
{
    PCCERT_CONTEXT c1 = CertCreateCertificateContext(X509_ASN_ENCODING, fx_root_der, sizeof(fx_root_der));
    PCCERT_CONTEXT c2 = CertCreateCertificateContext(X509_ASN_ENCODING, fx_leaf_der, sizeof(fx_leaf_der));
    CHECK(c1 && c2);
    HCERTSTORE coll = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
    HCERTSTORE base = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    HCERTSTORE reg = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"Wave848Test");
    CHECK(coll && base && reg);
    CertAddStoreToCollection(coll, base, CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG, 0);

    CryptArg arg = { coll, reg, c1, c2, 0 };
    HANDLE th[4];
    th[0] = CreateThread(NULL, 0, crypt_adder_thread, &arg, 0, NULL);
    th[1] = CreateThread(NULL, 0, crypt_adder_thread, &arg, 0, NULL);
    th[2] = CreateThread(NULL, 0, crypt_churn_thread, &arg, 0, NULL);
    th[3] = CreateThread(NULL, 0, crypt_adder_thread, &arg, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 30000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);

    CertRemoveStoreFromCollection(coll, base);
    CertCloseStore(base, 0);
    CertCloseStore(coll, 0);
    CertCloseStore(reg, 0);
    CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_DELETE_FLAG, L"Wave848Test");
    CertFreeCertificateContext(c1);
    CertFreeCertificateContext(c2);
}

/* ================================================================== 2. CryptMsgUpdate bad DER vs Dup/Close */
typedef struct {
    HCRYPTMSG msg;
    volatile LONG stop;
} CmsgArg;

static DWORD WINAPI cmsg_dup_thread(void *p)
{
    CmsgArg *a = (CmsgArg *)p;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        HCRYPTMSG d = CryptMsgDuplicate(a->msg);
        if (d) CryptMsgClose(d);
    }
    return 0;
}

static void test_cmsg_mt(void)
{
    HCRYPTMSG m = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, NULL);
    CHECK(m != NULL);
    CmsgArg arg = { m, 0 };
    HANDLE th[2];
    th[0] = CreateThread(NULL, 0, cmsg_dup_thread, &arg, 0, NULL);
    th[1] = CreateThread(NULL, 0, cmsg_dup_thread, &arg, 0, NULL);
    static const BYTE bad1[] = { 0x30, 0x05, 0x06, 0x09, 0x2a, 0x86, 0x48 };
    static const BYTE bad2[] = { 0x30, 0x80, 0x02, 0x01, 0xff };
    for (int i = 0; i < 500; i++) {
        BOOL ok = CryptMsgUpdate(m, (i & 1) ? bad1 : bad2, (i & 1) ? sizeof(bad1) : sizeof(bad2), TRUE);
        CHECK(!ok);
    }
    InterlockedExchange(&arg.stop, 1);
    WaitForMultipleObjects(2, th, TRUE, 15000);
    CloseHandle(th[0]);
    CloseHandle(th[1]);
    /* Verify the handle is still valid after concurrent duplicate/close + failed decode resets */
    HCRYPTMSG d = CryptMsgDuplicate(m);
    CHECK(d == m);
    CHECK(CryptMsgClose(d));
    CHECK(CryptMsgClose(m));
}

/* ================================================================== 3. DataAdviseHolder & OleAdviseHolder */
typedef struct {
    IAdviseSink iface;
    LONG refs;
    LONG data_calls;
    LONG save_calls;
    LONG close_calls;
} TestSink;

static volatile LONG g_live_sinks = 0;

static HRESULT WINAPI ts_qi(IAdviseSink *self, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IAdviseSink)) {
        *out = self;
        IAdviseSink_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ts_addref(IAdviseSink *self)
{
    TestSink *s = (TestSink *)self;
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI ts_release(IAdviseSink *self)
{
    TestSink *s = (TestSink *)self;
    LONG r = InterlockedDecrement(&s->refs);
    if (r == 0) {
        InterlockedDecrement(&g_live_sinks);
        free(s);
    }
    return (ULONG)r;
}
static void WINAPI ts_ondatachange(IAdviseSink *self, FORMATETC *f, STGMEDIUM *m)
{
    (void)f; (void)m;
    InterlockedIncrement(&((TestSink *)self)->data_calls);
}
static void WINAPI ts_onviewchange(IAdviseSink *self, DWORD a, LONG l) { (void)self; (void)a; (void)l; }
static void WINAPI ts_onrename(IAdviseSink *self, IMoniker *mk) { (void)self; (void)mk; }
static void WINAPI ts_onsave(IAdviseSink *self) { InterlockedIncrement(&((TestSink *)self)->save_calls); }
static void WINAPI ts_onclose(IAdviseSink *self) { InterlockedIncrement(&((TestSink *)self)->close_calls); }

static const IAdviseSinkVtbl g_sink_vtbl = {
    ts_qi, ts_addref, ts_release, ts_ondatachange, ts_onviewchange, ts_onrename, ts_onsave, ts_onclose
};

static IAdviseSink *make_sink(void)
{
    TestSink *s = (TestSink *)calloc(1, sizeof(*s));
    s->iface.lpVtbl = (IAdviseSinkVtbl *)&g_sink_vtbl;
    s->refs = 1;
    InterlockedIncrement(&g_live_sinks);
    return &s->iface;
}

typedef struct {
    IDataAdviseHolder *dah;
    IOleAdviseHolder *oah;
} AdviseArg;

static DWORD WINAPI advise_worker(void *p)
{
    AdviseArg *a = (AdviseArg *)p;
    FORMATETC fe = { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
    for (int i = 0; i < 150; i++) {
        IAdviseSink *s = make_sink();
        DWORD dc = 0, oc = 0;
        IDataAdviseHolder_Advise(a->dah, NULL, &fe, ADVF_NODATA | ((i & 3) == 0 ? ADVF_ONLYONCE : 0), s, &dc);
        IOleAdviseHolder_Advise(a->oah, s, &oc);
        if ((i & 7) == 0) {
            IDataAdviseHolder_SendOnDataChange(a->dah, NULL, 0, 0);
            IOleAdviseHolder_SendOnSave(a->oah);
            IOleAdviseHolder_SendOnClose(a->oah);
        }
        if ((i & 15) == 0) {
            IEnumSTATDATA *en = NULL;
            if (SUCCEEDED(IDataAdviseHolder_EnumAdvise(a->dah, &en)) && en) {
                STATDATA sd; ULONG got = 0;
                while (IEnumSTATDATA_Next(en, 1, &sd, &got) == S_OK && got == 1) {
                    if (sd.pAdvSink) IAdviseSink_Release(sd.pAdvSink);
                }
                IEnumSTATDATA_Release(en);
            }
            en = NULL;
            if (SUCCEEDED(IOleAdviseHolder_EnumAdvise(a->oah, &en)) && en) {
                STATDATA sd; ULONG got = 0;
                while (IEnumSTATDATA_Next(en, 1, &sd, &got) == S_OK && got == 1) {
                    if (sd.pAdvSink) IAdviseSink_Release(sd.pAdvSink);
                }
                IEnumSTATDATA_Release(en);
            }
        }
        if (dc) IDataAdviseHolder_Unadvise(a->dah, dc);
        if (oc) IOleAdviseHolder_Unadvise(a->oah, oc);
        IAdviseSink_Release(s);
    }
    return 0;
}

static void test_advise_holders_mt(void)
{
    IDataAdviseHolder *dah = NULL;
    IOleAdviseHolder *oah = NULL;
    CHECK(SUCCEEDED(CreateDataAdviseHolder(&dah)) && dah);
    CHECK(SUCCEEDED(CreateOleAdviseHolder(&oah)) && oah);
    AdviseArg arg = { dah, oah };
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, advise_worker, &arg, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 30000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    IDataAdviseHolder_Release(dah);
    IOleAdviseHolder_Release(oah);
    CHECK(InterlockedCompareExchange(&g_live_sinks, 0, 0) == 0);
}

/* ================================================================== 4. dirwatch handle-slot churn */
typedef struct {
    WCHAR dir[MAX_PATH];
    volatile LONG failures;
} DwArg;

static DWORD WINAPI dw_churn_worker(void *p)
{
    DwArg *a = (DwArg *)p;
    for (int i = 0; i < 120; i++) {
        HANDLE h = FindFirstChangeNotificationW(a->dir, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);
        if (h == INVALID_HANDLE_VALUE) {
            InterlockedIncrement(&a->failures);
            break;
        }
        if ((i & 3) == 0) FindNextChangeNotification(h);
        if (!FindCloseChangeNotification(h)) {
            InterlockedIncrement(&a->failures);
            break;
        }
    }
    return 0;
}

static void test_dirwatch_churn_mt(void)
{
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    DwArg arg = {};
    swprintf(arg.dir, MAX_PATH, L"%swave848_dw_%lu", tmp, GetCurrentProcessId());
    CreateDirectoryW(arg.dir, NULL);

    /* 4 threads x 120 = 480 open/close cycles; an inotify fd leak hits Linux's 128-instance default cap */
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, dw_churn_worker, &arg, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 30000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(arg.failures == 0);
    RemoveDirectoryW(arg.dir);
}

/* ================================================================== 5. oleclip concurrent owner_window */
typedef struct {
    IEnumFORMATETC iface;
    LONG refs;
    int pos;
} MiniEnum;

static HRESULT WINAPI me_qi(IEnumFORMATETC *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IEnumFORMATETC)) { *out = s; IEnumFORMATETC_AddRef(s); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI me_addref(IEnumFORMATETC *s) { return (ULONG)InterlockedIncrement(&((MiniEnum *)s)->refs); }
static ULONG WINAPI me_release(IEnumFORMATETC *s) { LONG r = InterlockedDecrement(&((MiniEnum *)s)->refs); if (!r) free(s); return (ULONG)r; }
static HRESULT WINAPI me_next(IEnumFORMATETC *s, ULONG n, FORMATETC *out, ULONG *fetched)
{
    MiniEnum *e = (MiniEnum *)s;
    ULONG got = 0;
    if (n > 0 && e->pos == 0) {
        out[0].cfFormat = CF_UNICODETEXT; out[0].ptd = NULL; out[0].dwAspect = DVASPECT_CONTENT;
        out[0].lindex = -1; out[0].tymed = TYMED_HGLOBAL;
        e->pos = 1; got = 1;
    }
    if (fetched) *fetched = got;
    return got == n ? S_OK : S_FALSE;
}
static HRESULT WINAPI me_skip(IEnumFORMATETC *s, ULONG n) { ((MiniEnum *)s)->pos += (int)n; return S_OK; }
static HRESULT WINAPI me_reset(IEnumFORMATETC *s) { ((MiniEnum *)s)->pos = 0; return S_OK; }
static HRESULT WINAPI me_clone(IEnumFORMATETC *s, IEnumFORMATETC **out) { (void)s; *out = NULL; return E_NOTIMPL; }
static const IEnumFORMATETCVtbl g_me_vtbl = { me_qi, me_addref, me_release, me_next, me_skip, me_reset, me_clone };

typedef struct {
    IDataObject iface;
    LONG refs;
} MiniDataObj;

static HRESULT WINAPI mdo_qi(IDataObject *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDataObject)) { *out = s; IDataObject_AddRef(s); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mdo_addref(IDataObject *s) { return (ULONG)InterlockedIncrement(&((MiniDataObj *)s)->refs); }
static ULONG WINAPI mdo_release(IDataObject *s) { LONG r = InterlockedDecrement(&((MiniDataObj *)s)->refs); if (!r) free(s); return (ULONG)r; }
static HRESULT WINAPI mdo_getdata(IDataObject *s, FORMATETC *f, STGMEDIUM *m)
{
    (void)s;
    if (!f || f->cfFormat != CF_UNICODETEXT || !(f->tymed & TYMED_HGLOBAL)) return DV_E_FORMATETC;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 8);
    if (!hg) return E_OUTOFMEMORY;
    WCHAR *w = (WCHAR *)GlobalLock(hg);
    wcscpy(w, L"ok");
    GlobalUnlock(hg);
    m->tymed = TYMED_HGLOBAL; m->hGlobal = hg; m->pUnkForRelease = NULL;
    return S_OK;
}
static HRESULT WINAPI mdo_getdatahere(IDataObject *s, FORMATETC *f, STGMEDIUM *m) { (void)s; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mdo_querygetdata(IDataObject *s, FORMATETC *f) { (void)s; return (f && f->cfFormat == CF_UNICODETEXT) ? S_OK : DV_E_FORMATETC; }
static HRESULT WINAPI mdo_getcanon(IDataObject *s, FORMATETC *i, FORMATETC *o) { (void)s; (void)i; (void)o; return DATA_S_SAMEFORMATETC; }
static HRESULT WINAPI mdo_setdata(IDataObject *s, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)s; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI mdo_enumfmt(IDataObject *s, DWORD dir, IEnumFORMATETC **out)
{
    (void)s;
    if (dir != DATADIR_GET) return E_NOTIMPL;
    MiniEnum *e = (MiniEnum *)calloc(1, sizeof(*e));
    e->iface.lpVtbl = (IEnumFORMATETCVtbl *)&g_me_vtbl;
    e->refs = 1;
    *out = &e->iface;
    return S_OK;
}
static HRESULT WINAPI mdo_dadvise(IDataObject *s, FORMATETC *f, DWORD a, IAdviseSink *k, DWORD *c) { (void)s; (void)f; (void)a; (void)k; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI mdo_dunadvise(IDataObject *s, DWORD c) { (void)s; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI mdo_enumdadvise(IDataObject *s, IEnumSTATDATA **o) { (void)s; (void)o; return OLE_E_ADVISENOTSUPPORTED; }
static const IDataObjectVtbl g_mdo_vtbl = {
    mdo_qi, mdo_addref, mdo_release, mdo_getdata, mdo_getdatahere, mdo_querygetdata,
    mdo_getcanon, mdo_setdata, mdo_enumfmt, mdo_dadvise, mdo_dunadvise, mdo_enumdadvise
};

static DWORD WINAPI oleclip_worker(void *p)
{
    (void)p;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    MiniDataObj *d = (MiniDataObj *)calloc(1, sizeof(*d));
    d->iface.lpVtbl = (IDataObjectVtbl *)&g_mdo_vtbl;
    d->refs = 1;
    for (int i = 0; i < 40; i++) {
        OleSetClipboard(&d->iface);
        OleIsCurrentClipboard(&d->iface);
        if ((i & 3) == 0) OleFlushClipboard();
        if ((i & 7) == 5) OleSetClipboard(NULL);
    }
    IDataObject_Release(&d->iface);
    CoUninitialize();
    return 0;
}

static void test_oleclip_mt(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, oleclip_worker, NULL, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 30000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    OleSetClipboard(NULL);
    CoUninitialize();
}

/* ================================================================== 6. file_reparse rebind vs share/path readers */
typedef struct {
    HANDLE h;
    WCHAR target_dir[MAX_PATH];
    volatile LONG stop;
} ReparseArg;

static DWORD WINAPI reparse_reader_thread(void *p)
{
    ReparseArg *a = (ReparseArg *)p;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        FILE_STANDARD_INFO fsi;
        GetFileInformationByHandleEx(a->h, FileStandardInfo, &fsi, sizeof(fsi));
        BY_HANDLE_FILE_INFORMATION bhfi;
        GetFileInformationByHandle(a->h, &bhfi);
        FILE_DISPOSITION_INFO fdi = { FALSE };
        SetFileInformationByHandle(a->h, FileDispositionInfo, &fdi, sizeof(fdi));
    }
    return 0;
}

static void test_reparse_share_mt(void)
{
    WCHAR tmp[MAX_PATH], base[MAX_PATH], target[MAX_PATH], linkdir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(base, MAX_PATH, L"%swave848_rp_%lu", tmp, GetCurrentProcessId());
    swprintf(target, MAX_PATH, L"%s\\tgt", base);
    swprintf(linkdir, MAX_PATH, L"%s\\lnk", base);
    CreateDirectoryW(base, NULL);
    CreateDirectoryW(target, NULL);
    CreateDirectoryW(linkdir, NULL);

    HANDLE h = CreateFileW(linkdir, GENERIC_READ | GENERIC_WRITE | DELETE | FILE_WRITE_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        /* Build a junction (IO_REPARSE_TAG_MOUNT_POINT) REPARSE_DATA_BUFFER pointing to target */
        WCHAR sub[MAX_PATH + 8];
        swprintf(sub, MAX_PATH + 8, L"\\??\\%s", target);
        USHORT sl = (USHORT)(wcslen(sub) * sizeof(WCHAR));
        USHORT pl = (USHORT)(wcslen(target) * sizeof(WCHAR));
        BYTE setbuf[1024] = {};
        DWORD tag = IO_REPARSE_TAG_MOUNT_POINT;
        USHORT dlen = (USHORT)(8 + sl + 2 + pl + 2);
        memcpy(setbuf, &tag, 4);
        memcpy(setbuf + 4, &dlen, 2);
        USHORT so = 0, po = (USHORT)(sl + 2);
        memcpy(setbuf + 8, &so, 2);
        memcpy(setbuf + 10, &sl, 2);
        memcpy(setbuf + 12, &po, 2);
        memcpy(setbuf + 14, &pl, 2);
        memcpy(setbuf + 16, sub, sl);
        memcpy(setbuf + 16 + po, target, pl);
        DWORD setlen = 8 + dlen;

        BYTE delbuf[8] = {};
        memcpy(delbuf, &tag, 4);

        ReparseArg arg = { h, {}, 0 };
        wcscpy(arg.target_dir, target);
        HANDLE rth[2];
        rth[0] = CreateThread(NULL, 0, reparse_reader_thread, &arg, 0, NULL);
        rth[1] = CreateThread(NULL, 0, reparse_reader_thread, &arg, 0, NULL);

        for (int i = 0; i < 60; i++) {
            DWORD ret = 0;
            BOOL ok1 = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, setbuf, setlen, NULL, 0, &ret, NULL);
            CHECK(ok1);
            BOOL ok2 = DeviceIoControl(h, FSCTL_DELETE_REPARSE_POINT, delbuf, sizeof(delbuf), NULL, 0, &ret, NULL);
            CHECK(ok2);
        }

        InterlockedExchange(&arg.stop, 1);
        WaitForMultipleObjects(2, rth, TRUE, 15000);
        CloseHandle(rth[0]);
        CloseHandle(rth[1]);
        CloseHandle(h);
    }
    RemoveDirectoryW(linkdir);
    RemoveDirectoryW(target);
    RemoveDirectoryW(base);
}

int main(void)
{
    test_crypt32_mt();
    test_cmsg_mt();
    test_advise_holders_mt();
    test_dirwatch_churn_mt();
    test_oleclip_mt();
    test_reparse_share_mt();
    if (g_fails) {
        printf("WAVE_848 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_848 OK\n");
    return 0;
}
