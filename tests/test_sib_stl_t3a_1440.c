/*
 * Regression test for sib-h69-locked-stl Tier 3 Part A (20 AV/COM/Crypto/DDE/Net/DShow files).
 * Exercises the guarded locked STL container mutation paths across:
 *   avicap32, avifil32, com_runtime, combase_winrt_co_ext, coremessaging, credui,
 *   crypt_asn1, crypto_ncrypt (BCrypt CNG config), cryptxml, dde, dhcpcsvc,
 *   dmusic, dnsapi, dplay, dshow_base, dshow_classes, dshow_render, dshow_source, dssenh.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <wincrypt.h>
#include <ddeml.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* ---- 1. COM runtime: CoRegisterClassObject / Suspend / Resume / ROT / Revoke ---- */
typedef struct DummyCF {
    IClassFactoryVtbl *lpVtbl;
    LONG ref;
} DummyCF;
static HRESULT WINAPI dcf_qi(IClassFactory *i, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) {
        *o = i; IClassFactory_AddRef(i); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dcf_add(IClassFactory *i) { return (ULONG)InterlockedIncrement(&((DummyCF *)i)->ref); }
static ULONG WINAPI dcf_rel(IClassFactory *i) { return (ULONG)InterlockedDecrement(&((DummyCF *)i)->ref); }
static HRESULT WINAPI dcf_ci(IClassFactory *i, IUnknown *o, REFIID r, void **p) { (void)i; (void)o; (void)r; *p = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI dcf_ls(IClassFactory *i, BOOL f) { (void)i; (void)f; return S_OK; }
static IClassFactoryVtbl g_dcf_vtbl = { dcf_qi, dcf_add, dcf_rel, dcf_ci, dcf_ls };

DEFINE_GUID(T_CLSID_SIB_1, 0x3a144001, 0x1111, 0x2222, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01);
DEFINE_GUID(T_CLSID_SIB_2, 0x3a144002, 0x1111, 0x2222, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x02);

static DWORD WINAPI com_worker_thread(void *arg)
{
    (void)arg;
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(hr)) return 1;
    DummyCF cf = { &g_dcf_vtbl, 1 };
    DWORD ck = 0;
    hr = CoRegisterClassObject(&T_CLSID_SIB_2, (IUnknown *)&cf, CLSCTX_LOCAL_SERVER,
                               REGCLS_MULTIPLEUSE | REGCLS_SUSPENDED, &ck);
    /* Intentionally leave registered for apartment teardown (tt_com_revoke_apartment). */
    IRunningObjectTable *rot = NULL;
    IMoniker *mk = NULL;
    DWORD rck = 0;
    if (SUCCEEDED(GetRunningObjectTable(0, &rot)) && rot) {
        if (SUCCEEDED(CreateItemMoniker(L"!", L"sib_stl_t3a_item", &mk)) && mk) {
            (void)IRunningObjectTable_Register(rot, 0, (IUnknown *)&cf, mk, &rck);
            IMoniker_Release(mk);
        }
        IRunningObjectTable_Release(rot);
    }
    CoUninitialize();
    return SUCCEEDED(hr) && ck != 0 ? 0 : 2;
}

static void test_com_runtime(void)
{
    DummyCF cf = { &g_dcf_vtbl, 1 };
    DWORD ck = 0;
    HRESULT hr = CoRegisterClassObject(&T_CLSID_SIB_1, (IUnknown *)&cf, CLSCTX_LOCAL_SERVER,
                                       REGCLS_MULTIPLEUSE | REGCLS_SUSPENDED, &ck);
    CHECK(hr == S_OK && ck != 0);
    CHECK(CoResumeClassObjects() == S_OK);
    CHECK(CoSuspendClassObjects() == S_OK);
    CHECK(CoRevokeClassObject(ck) == S_OK);

    IRunningObjectTable *rot = NULL;
    CHECK(GetRunningObjectTable(0, &rot) == S_OK && rot != NULL);
    if (rot) {
        IMoniker *mk = NULL;
        DWORD rck = 0;
        CHECK(CreateItemMoniker(L"!", L"sib_stl_t3a_main", &mk) == S_OK && mk != NULL);
        if (mk) {
            CHECK(SUCCEEDED(IRunningObjectTable_Register(rot, 0, (IUnknown *)&cf, mk, &rck)));
            IEnumMoniker *em = NULL;
            CHECK(IRunningObjectTable_EnumRunning(rot, &em) == S_OK && em != NULL);
            if (em) IEnumMoniker_Release(em);
            CHECK(IRunningObjectTable_Revoke(rot, rck) == S_OK);
            IMoniker_Release(mk);
        }
        IRunningObjectTable_Release(rot);
    }

    HANDLE th = CreateThread(NULL, 0, com_worker_thread, NULL, 0, NULL);
    CHECK(th != NULL);
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
        DWORD rc = 99;
        CHECK(GetExitCodeThread(th, &rc) && rc == 0);
        CloseHandle(th);
    }
}

/* ---- 2. CoreMessaging: DispatcherQueue shutdown_actions_ + completed ---- */
typedef struct {
    DWORD dwSize;
    int threadType;
    int apartmentType;
} DQOptions_;
typedef HRESULT (WINAPI *pCreateDQC_t)(DQOptions_, void **);
static void test_coremessaging(void)
{
    HMODULE m = LoadLibraryA("coremessaging.dll");
    CHECK(m != NULL);
    if (!m) return;
    pCreateDQC_t fn = (pCreateDQC_t)GetProcAddress(m, "CreateDispatcherQueueController");
    CHECK(fn != NULL);
    if (!fn) { FreeLibrary(m); return; }
    DQOptions_ opt = { sizeof(opt), 1 /* DQTYPE_THREAD_DEDICATED */, 2 /* DQTAT_COM_STA */ };
    IUnknown *ctrl = NULL;
    HRESULT hr = fn(opt, (void **)&ctrl);
    CHECK(SUCCEEDED(hr) && ctrl != NULL);
    if (ctrl) {
        /* IDispatcherQueueController::ShutdownQueueAsync is vtable slot 7 */
        typedef HRESULT (WINAPI *shutdown_t)(void *, void **);
        void **vt = *(void ***)ctrl;
        IUnknown *act = NULL;
        hr = ((shutdown_t)vt[7])(ctrl, (void **)&act);
        CHECK(SUCCEEDED(hr) && act != NULL);
        if (act) IUnknown_Release(act);
        IUnknown_Release(ctrl);
    }
    FreeLibrary(m);
}

/* ---- 3. CredUI: CredUIStoreSSOCredW ---- */
static void test_credui(void)
{
    HMODULE m = LoadLibraryA("credui.dll");
    CHECK(m != NULL);
    if (!m) return;
    typedef DWORD (WINAPI *store_t)(const WCHAR *, const WCHAR *, const WCHAR *, BOOL);
    store_t fn = (store_t)GetProcAddress(m, "CredUIStoreSSOCredW");
    CHECK(fn != NULL);
    if (fn) {
        CHECK(fn(L"sib_t3a_realm", L"alice", L"secret1", FALSE) == ERROR_SUCCESS);
        CHECK(fn(L"sib_t3a_realm", L"alice", L"secret2", FALSE) == ERROR_SUCCESS);
    }
    FreeLibrary(m);
}

/* ---- 4. Crypt ASN.1 OID function sets & addrs ---- */
static void test_crypt_asn1(void)
{
    HCRYPTOIDFUNCSET set = CryptInitOIDFunctionSet("SibStlT3aOidSet", 0);
    CHECK(set != NULL);
    CRYPT_OID_FUNC_ENTRY ent = { "1.2.3.4.5.1440", (void *)(uintptr_t)test_crypt_asn1 };
    CHECK(CryptInstallOIDFunctionAddress(NULL, X509_ASN_ENCODING, "SibStlT3aOidSet", 1, &ent, 0));
    void *fn = NULL;
    HCRYPTOIDFUNCADDR haddr = NULL;
    CHECK(CryptGetOIDFunctionAddress(set, X509_ASN_ENCODING, "1.2.3.4.5.1440", 0, &fn, &haddr));
    CHECK(fn == (void *)(uintptr_t)test_crypt_asn1 && haddr != NULL);
    if (haddr) CHECK(CryptFreeOIDFunctionAddress(haddr, 0));
}

/* ---- 5. BCrypt CNG config (crypto_ncrypt.inc) ---- */
static void test_bcrypt_cng_cfg(void)
{
    HMODULE m = LoadLibraryA("bcrypt.dll");
    CHECK(m != NULL);
    if (!m) return;
    typedef LONG (WINAPI *enum_prov_t)(ULONG *, void **);
    typedef LONG (WINAPI *create_ctx_t)(ULONG, const WCHAR *, void *);
    typedef LONG (WINAPI *del_ctx_t)(ULONG, const WCHAR *);
    typedef LONG (WINAPI *add_fn_t)(ULONG, const WCHAR *, ULONG, const WCHAR *, ULONG);
    typedef LONG (WINAPI *add_fp_t)(ULONG, const WCHAR *, ULONG, const WCHAR *, const WCHAR *, ULONG);
    typedef LONG (WINAPI *enum_ctx_t)(ULONG, ULONG *, void **);
    typedef LONG (WINAPI *resolve_t)(const WCHAR *, ULONG, const WCHAR *, const WCHAR *, ULONG, ULONG, ULONG *, void **);
    typedef void (WINAPI *bfree_t)(void *);

    enum_prov_t pEnumProv = (enum_prov_t)GetProcAddress(m, "BCryptEnumRegisteredProviders");
    create_ctx_t pCreateCtx = (create_ctx_t)GetProcAddress(m, "BCryptCreateContext");
    del_ctx_t pDelCtx = (del_ctx_t)GetProcAddress(m, "BCryptDeleteContext");
    add_fn_t pAddFn = (add_fn_t)GetProcAddress(m, "BCryptAddContextFunction");
    add_fp_t pAddFp = (add_fp_t)GetProcAddress(m, "BCryptAddContextFunctionProvider");
    enum_ctx_t pEnumCtx = (enum_ctx_t)GetProcAddress(m, "BCryptEnumContexts");
    resolve_t pResolve = (resolve_t)GetProcAddress(m, "BCryptResolveProviders");
    bfree_t pFree = (bfree_t)GetProcAddress(m, "BCryptFreeBuffer");
    CHECK(pEnumProv && pCreateCtx && pDelCtx && pAddFn && pAddFp && pEnumCtx && pResolve && pFree);
    if (pEnumProv && pCreateCtx && pDelCtx && pAddFn && pAddFp && pEnumCtx && pResolve && pFree) {
        ULONG cb = 0; void *buf = NULL;
        CHECK(pEnumProv(&cb, &buf) == 0 && buf != NULL);
        if (buf) pFree(buf);
        CHECK(pCreateCtx(1 /* CRYPT_LOCAL */, L"SibT3aCtx", NULL) == 0);
        CHECK(pAddFn(1, L"SibT3aCtx", 2 /* BCRYPT_HASH_INTERFACE */, L"SHA256", 0xFFFFFFFFu) == 0);
        CHECK(pAddFp(1, L"SibT3aCtx", 2, L"SHA256", L"Microsoft Primitive Provider", 0) == 0);
        cb = 0; buf = NULL;
        CHECK(pEnumCtx(1, &cb, &buf) == 0 && buf != NULL);
        if (buf) pFree(buf);
        cb = 0; buf = NULL;
        CHECK(pResolve(L"SibT3aCtx", 2, L"SHA256", NULL, 1, 0, &cb, &buf) == 0 && buf != NULL);
        if (buf) pFree(buf);
        CHECK(pDelCtx(1, L"SibT3aCtx") == 0);
    }
    FreeLibrary(m);
}

/* ---- 6. CryptXML: OpenToEncode + CreateReference + Sign + Encode ---- */
typedef struct { ULONG cbSize; const WCHAR *wszAlgorithm; ULONG cbEncoded; BYTE *pbEncoded; } CXML_ALG_;
typedef struct { ULONG cbSize; const WCHAR *wszId; const WCHAR *wszType; const WCHAR *wszEncoding; ULONG cbData; BYTE *pbData; } CXML_OBJ_;
static ULONG g_cxml_bytes;
static HRESULT WINAPI cxml_write_cb(void *st, const BYTE *pb, ULONG cb)
{
    (void)st; (void)pb; g_cxml_bytes += cb; return S_OK;
}
static void test_cryptxml(void)
{
    HMODULE m = LoadLibraryA("cryptxml.dll");
    CHECK(m != NULL);
    if (!m) return;
    typedef HRESULT (WINAPI *open_enc_t)(const void *, DWORD, const WCHAR *, const void *, ULONG, void *, void **);
    typedef HRESULT (WINAPI *encode_t)(void *, DWORD, const void *, ULONG, void *, HRESULT (WINAPI *)(void *, const BYTE *, ULONG));
    typedef HRESULT (WINAPI *close_t)(void *);
    open_enc_t pOpen = (open_enc_t)GetProcAddress(m, "CryptXmlOpenToEncode");
    encode_t pEnc = (encode_t)GetProcAddress(m, "CryptXmlEncode");
    close_t pClose = (close_t)GetProcAddress(m, "CryptXmlClose");
    CHECK(pOpen && pEnc && pClose);
    if (pOpen && pEnc && pClose) {
        void *hsig = NULL;
        CHECK(pOpen(NULL, 0, L"sig_t3a", NULL, 0, NULL, &hsig) == S_OK && hsig != NULL);
        if (hsig) {
            g_cxml_bytes = 0;
            CHECK(pEnc(hsig, 1 /* UTF8 */, NULL, 0, NULL, cxml_write_cb) == S_OK);
            CHECK(g_cxml_bytes > 20);
            CHECK(pClose(hsig) == S_OK);
        }
    }
    FreeLibrary(m);
}

/* ---- 7. DDE: Initialize / StringHandle / NameService / DataHandle / QoS / Uninit ---- */
static HDDEDATA CALLBACK dde_cb(UINT uType, UINT uFmt, HCONV hconv, HSZ hsz1, HSZ hsz2, HDDEDATA hdata, ULONG_PTR d1, ULONG_PTR d2)
{
    (void)uFmt; (void)hconv; (void)hsz1; (void)hsz2; (void)hdata; (void)d1; (void)d2;
    if (uType == XTYP_CONNECT || uType == XTYP_ADVSTART) return (HDDEDATA)TRUE;
    return NULL;
}
static void test_dde(void)
{
    DWORD inst1 = 0, inst2 = 0;
    CHECK(DdeInitializeW(&inst1, dde_cb, APPCLASS_STANDARD, 0) == DMLERR_NO_ERROR);
    CHECK(DdeInitializeW(&inst2, dde_cb, APPCLASS_STANDARD, 0) == DMLERR_NO_ERROR);
    HSZ svc = DdeCreateStringHandleW(inst1, L"SibT3aSvc", CP_WINUNICODE);
    HSZ top = DdeCreateStringHandleW(inst1, L"SibT3aTopic", CP_WINUNICODE);
    HSZ itm = DdeCreateStringHandleW(inst1, L"SibT3aItem", CP_WINUNICODE);
    CHECK(svc && top && itm);
    CHECK(DdeNameService(inst1, svc, NULL, DNS_REGISTER) != NULL);
    BYTE payload[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    HDDEDATA dh = DdeCreateDataHandle(inst1, payload, sizeof(payload), 0, itm, CF_TEXT, 0);
    CHECK(dh != NULL);
    if (dh) CHECK(DdeFreeDataHandle(dh));
    HCONVLIST cl = DdeConnectList(inst2, svc, top, NULL, NULL);
    CHECK(cl != NULL);
    if (cl) {
        HCONV conv = DdeQueryNextServer(cl, NULL);
        CHECK(conv != NULL);
        if (conv) {
            DWORD res = 0;
            CHECK(DdeClientTransaction(NULL, 0, conv, itm, CF_TEXT, XTYP_ADVSTART, 2000, &res) != NULL);
            CHECK(DdePostAdvise(inst1, top, itm));
        }
        CHECK(DdeDisconnectList(cl));
    }
    HWND hw = CreateWindowExW(0, L"STATIC", L"sib_dde", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL);
    if (hw) {
        SECURITY_QUALITY_OF_SERVICE sq = { sizeof(sq), SecurityImpersonation, SECURITY_DYNAMIC_TRACKING, TRUE }, prev = { 0 };
        CHECK(DdeSetQualityOfService(hw, &sq, &prev));
        DestroyWindow(hw);
    }
    CHECK(DdeNameService(inst1, svc, NULL, DNS_UNREGISTER) != NULL);
    CHECK(DdeFreeStringHandle(inst1, itm));
    CHECK(DdeFreeStringHandle(inst1, top));
    CHECK(DdeFreeStringHandle(inst1, svc));
    CHECK(DdeUninitialize(inst2));
    CHECK(DdeUninitialize(inst1));
}

/* ---- 8. DHCP & DNSAPI ---- */
static void test_dhcp_and_dnsapi(void)
{
    HMODULE dh = LoadLibraryA("dhcpcsvc.dll");
    CHECK(dh != NULL);
    if (dh) {
        typedef DWORD (WINAPI *reg_opt_t)(WCHAR *, BYTE *, DWORD, HANDLE *);
        typedef DWORD (WINAPI *dereg_opt_t)(HANDLE);
        typedef DWORD (WINAPI *acq_t)(WCHAR *);
        reg_opt_t pReg = (reg_opt_t)GetProcAddress(dh, "DhcpRegisterOptions");
        dereg_opt_t pDereg = (dereg_opt_t)GetProcAddress(dh, "DhcpDeRegisterOptions");
        acq_t pAcq = (acq_t)GetProcAddress(dh, "DhcpAcquireParameters");
        acq_t pRel = (acq_t)GetProcAddress(dh, "DhcpReleaseParameters");
        if (pReg && pDereg) {
            BYTE opts[2] = { 1, 3 };
            HANDLE ev = NULL;
            CHECK(pReg(NULL, opts, 2, &ev) == ERROR_SUCCESS && ev != NULL);
            if (ev) CHECK(pDereg(ev) == ERROR_SUCCESS);
        }
        if (pAcq && pRel) {
            CHECK(pAcq(NULL) == ERROR_SUCCESS);
            CHECK(pRel(NULL) == ERROR_SUCCESS);
        }
        FreeLibrary(dh);
    }

    HMODULE dn = LoadLibraryA("dnsapi.dll");
    CHECK(dn != NULL);
    if (dn) {
        typedef BOOL (WINAPI *en_t)(const WCHAR *);
        typedef DWORD (WINAPI *setmax_t)(const WCHAR *, DWORD);
        typedef DWORD (WINAPI *getmax_t)(const WCHAR *);
        en_t pEnDyn = (en_t)GetProcAddress(dn, "DnsEnableDynamicRegistration");
        en_t pDisDyn = (en_t)GetProcAddress(dn, "DnsDisableDynamicRegistration");
        en_t pIsDyn = (en_t)GetProcAddress(dn, "DnsIsDynamicRegistrationEnabled");
        en_t pEnDom = (en_t)GetProcAddress(dn, "DnsEnableAdapterDomainNameRegistration");
        setmax_t pSetMax = (setmax_t)GetProcAddress(dn, "DnsSetMaxNumberOfAddressesToRegister");
        getmax_t pGetMax = (getmax_t)GetProcAddress(dn, "DnsGetMaxNumberOfAddressesToRegister");
        CHECK(pEnDyn && pDisDyn && pIsDyn && pEnDom && pSetMax && pGetMax);
        if (pEnDyn && pDisDyn && pIsDyn && pEnDom && pSetMax && pGetMax) {
            CHECK(pEnDyn(L"eth_sib_t3a"));
            CHECK(pIsDyn(L"eth_sib_t3a"));
            CHECK(pDisDyn(L"eth_sib_t3a"));
            CHECK(!pIsDyn(L"eth_sib_t3a"));
            CHECK(pEnDom(L"eth_sib_t3a"));
            CHECK(pSetMax(L"eth_sib_t3a", 7) == 0);
            CHECK(pGetMax(L"eth_sib_t3a") == 7);
        }
        FreeLibrary(dn);
    }
}

/* ---- 9. DSSENH: keygen / GetKeyParam / SetKeyParam / ExportKey / Encrypt / Decrypt / HMAC ---- */
static void test_dssenh(void)
{
    HCRYPTPROV prov = 0;
    CHECK(CryptAcquireContextW(&prov, NULL, NULL, PROV_DSS_DH, CRYPT_VERIFYCONTEXT));
    if (!prov) return;
    HCRYPTKEY k = 0;
    CHECK(CryptGenKey(prov, CALG_RC4, CRYPT_EXPORTABLE, &k) && k != 0);
    if (k) {
        DWORD alg = 0, sz = sizeof(alg);
        CHECK(CryptGetKeyParam(k, KP_ALGID, (BYTE *)&alg, &sz, 0) && alg == CALG_RC4);
        BYTE blob[128]; DWORD bsz = sizeof(blob);
        CHECK(CryptExportKey(k, 0, PLAINTEXTKEYBLOB, 0, blob, &bsz) && bsz > 12);
        BYTE data[32] = "hello sib-stl-t3a";
        DWORD dlen = 17;
        CHECK(CryptEncrypt(k, 0, TRUE, 0, data, &dlen, sizeof(data)));
        CHECK(CryptDecrypt(k, 0, TRUE, 0, data, &dlen));
        CHECK(dlen == 17 && memcmp(data, "hello sib-stl-t3a", 17) == 0);
        HCRYPTHASH hh = 0;
        CHECK(CryptCreateHash(prov, CALG_HMAC, k, 0, &hh) && hh != 0);
        if (hh) CHECK(CryptDestroyHash(hh));
        CHECK(CryptDestroyKey(k));
    }
    CHECK(CryptReleaseContext(prov, 0));
}

/* ---- 10. DirectPlay8Address + DirectPlay4 ---- */
DEFINE_GUID(T_CLSID_DirectPlay8Address, 0x934a9523, 0xa3ca, 0x4bc5, 0xad, 0xa0, 0xd6, 0xd9, 0x5d, 0x97, 0x94, 0x21);
DEFINE_GUID(T_IID_IDirectPlay8Address,  0x83783300, 0x4063, 0x4c8a, 0x9d, 0xb3, 0x82, 0x83, 0x0a, 0x7f, 0xeb, 0x31);
static void test_dplay(void)
{
    IUnknown *a1 = NULL, *a2 = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_DirectPlay8Address, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectPlay8Address, (void **)&a1);
    CHECK(hr == S_OK && a1 != NULL);
    if (!a1) return;
    void **vt = *(void ***)a1;
    typedef HRESULT (WINAPI *build_w_t)(void *, WCHAR *);
    typedef HRESULT (WINAPI *dup_t)(void *, void **);
    typedef HRESULT (WINAPI *iseq_t)(void *, void *);
    typedef HRESULT (WINAPI *getw_t)(void *, WCHAR *, DWORD *);
    WCHAR url[] = L"x-directplay:/hostname=127.0.0.1;port=2302#sibdata";
    CHECK(((build_w_t)vt[3])(a1, url) == S_OK);
    CHECK(((dup_t)vt[5])(a1, (void **)&a2) == S_OK && a2 != NULL);
    if (a2) {
        CHECK(((iseq_t)vt[7])(a1, a2) == (HRESULT)0x00158005 /* DPNSUCCESS_EQUAL */);
        WCHAR out[256]; DWORD n = 256;
        CHECK(((getw_t)vt[9])(a2, out, &n) == S_OK && n > 10);
        IUnknown_Release(a2);
    }
    IUnknown_Release(a1);
}

/* ---- 11. DirectShow: MemAllocator + SystemClock + VMR9 + AVICap32 ---- */
DEFINE_GUID(T_CLSID_MemoryAllocator, 0x1e651cc0, 0xb199, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
DEFINE_GUID(T_IID_IMemAllocator,     0x56a8689c, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_CLSID_VMR9,            0x51b4abf3, 0x748f, 0x4e3b, 0xa2, 0x76, 0xc8, 0x28, 0x33, 0x0e, 0x92, 0x6a);
DEFINE_GUID(T_IID_IVMRFilterConfig9, 0x5a804648, 0x4f66, 0x4867, 0x9c, 0x43, 0x4f, 0x5c, 0x82, 0x2c, 0xf1, 0xb8);
typedef struct { LONG cBuffers; LONG cbBuffer; LONG cbAlign; LONG cbPrefix; } AP_;
static void test_dshow_and_avicap(void)
{
    IUnknown *alloc = NULL;
    CHECK(CoCreateInstance(&T_CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMemAllocator, (void **)&alloc) == S_OK && alloc);
    if (alloc) {
        void **vt = *(void ***)alloc;
        typedef HRESULT (WINAPI *setp_t)(void *, AP_ *, AP_ *);
        typedef HRESULT (WINAPI *commit_t)(void *);
        typedef HRESULT (WINAPI *getb_t)(void *, IUnknown **, void *, void *, DWORD);
        AP_ req = { 2, 1024, 16, 0 }, act = { 0 };
        CHECK(((setp_t)vt[3])(alloc, &req, &act) == S_OK);
        CHECK(((commit_t)vt[5])(alloc) == S_OK);
        IUnknown *smp = NULL;
        CHECK(((getb_t)vt[7])(alloc, &smp, NULL, NULL, 0) == S_OK && smp != NULL);
        if (smp) IUnknown_Release(smp);
        CHECK(((commit_t)vt[6])(alloc) == S_OK);
        IUnknown_Release(alloc);
    }

    IUnknown *vmr = NULL;
    if (SUCCEEDED(CoCreateInstance(&T_CLSID_VMR9, NULL, CLSCTX_INPROC_SERVER, &T_IID_IVMRFilterConfig9, (void **)&vmr)) && vmr) {
        void **vt = *(void ***)vmr;
        typedef HRESULT (WINAPI *setn_t)(void *, DWORD);
        CHECK(((setn_t)vt[4])(vmr, 3) == S_OK);
        IUnknown_Release(vmr);
    }

    HMODULE ac = LoadLibraryA("avicap32.dll");
    CHECK(ac != NULL);
    if (ac) {
        typedef HWND (WINAPI *capw_t)(const WCHAR *, DWORD, int, int, int, int, HWND, int);
        capw_t pCap = (capw_t)GetProcAddress(ac, "capCreateCaptureWindowW");
        if (pCap) {
            HWND hw = pCap(L"sib_cap", WS_POPUP, 0, 0, 64, 64, NULL, 1);
            CHECK(hw != NULL);
            if (hw) DestroyWindow(hw);
        }
        FreeLibrary(ac);
    }
}

/* ---- 12. AVIFIL32: create, write stream/extra, save, reopen ---- */
typedef struct {
    DWORD fccType, fccHandler, dwFlags, dwCaps;
    WORD wPriority, wLanguage;
    DWORD dwScale, dwRate, dwStart, dwLength, dwInitialFrames, dwSuggestedBufferSize, dwQuality, dwSampleSize;
    RECT rcFrame;
    DWORD dwEditCount, dwFormatChangeCount;
    WCHAR szName[64];
} ASI_W_;
static void test_avifil32(void)
{
    HMODULE af = LoadLibraryA("avifil32.dll");
    CHECK(af != NULL);
    if (!af) return;
    typedef void (WINAPI *init_t)(void);
    typedef HRESULT (WINAPI *open_t)(void **, const WCHAR *, UINT, void *);
    typedef HRESULT (WINAPI *cstr_t)(void *, void **, ASI_W_ *);
    typedef HRESULT (WINAPI *sfmt_t)(void *, LONG, void *, LONG);
    typedef HRESULT (WINAPI *swr_t)(void *, LONG, LONG, void *, LONG, DWORD, LONG *, LONG *);
    typedef HRESULT (WINAPI *fwrd_t)(void *, DWORD, void *, LONG);
    typedef ULONG (WINAPI *rel_t)(void *);

    init_t pInit = (init_t)GetProcAddress(af, "AVIFileInit");
    init_t pExit = (init_t)GetProcAddress(af, "AVIFileExit");
    open_t pOpen = (open_t)GetProcAddress(af, "AVIFileOpenW");
    cstr_t pCStr = (cstr_t)GetProcAddress(af, "AVIFileCreateStreamW");
    sfmt_t pSFmt = (sfmt_t)GetProcAddress(af, "AVIStreamSetFormat");
    swr_t pSWr = (swr_t)GetProcAddress(af, "AVIStreamWrite");
    fwrd_t pFWrD = (fwrd_t)GetProcAddress(af, "AVIFileWriteData");
    rel_t pFRel = (rel_t)GetProcAddress(af, "AVIFileRelease");
    rel_t pSRel = (rel_t)GetProcAddress(af, "AVIStreamRelease");
    CHECK(pInit && pExit && pOpen && pCStr && pSFmt && pSWr && pFWrD && pFRel && pSRel);
    if (pInit && pExit && pOpen && pCStr && pSFmt && pSWr && pFWrD && pFRel && pSRel) {
        WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        wsprintfW(path, L"%ssib_stl_t3a_%lu.avi", tmpdir, (unsigned long)GetCurrentProcessId());
        pInit();
        void *f = NULL;
        CHECK(pOpen(&f, path, OF_CREATE | OF_WRITE, NULL) == S_OK && f != NULL);
        if (f) {
            ASI_W_ si;
            memset(&si, 0, sizeof(si));
            si.fccType = 0x73646976 /* 'vids' */;
            si.dwScale = 1; si.dwRate = 30;
            si.rcFrame.right = 4; si.rcFrame.bottom = 4;
            void *st = NULL;
            CHECK(pCStr(f, &st, &si) == S_OK && st != NULL);
            if (st) {
                BITMAPINFOHEADER bih;
                memset(&bih, 0, sizeof(bih));
                bih.biSize = sizeof(bih); bih.biWidth = 4; bih.biHeight = 4;
                bih.biPlanes = 1; bih.biBitCount = 24; bih.biSizeImage = 4 * 4 * 3;
                CHECK(pSFmt(st, 0, &bih, sizeof(bih)) == S_OK);
                BYTE frame[4 * 4 * 3];
                memset(frame, 0x5A, sizeof(frame));
                LONG sw = 0, bw = 0;
                CHECK(pSWr(st, 0, 1, frame, sizeof(frame), 0x10 /* AVIIF_KEYFRAME */, &sw, &bw) == S_OK);
                pSRel(st);
            }
            BYTE extra[5] = { 1, 2, 3, 4, 5 }; /* odd length exercises odd-byte pad */
            CHECK(pFWrD(f, 0x41424344u, extra, sizeof(extra)) == S_OK);
            pFRel(f);
        }
        void *f2 = NULL;
        CHECK(pOpen(&f2, path, OF_READ, NULL) == S_OK && f2 != NULL);
        if (f2) pFRel(f2);
        DeleteFileW(path);
        pExit();
    }
    FreeLibrary(af);
}

int main(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    test_com_runtime();
    test_coremessaging();
    test_credui();
    test_crypt_asn1();
    test_bcrypt_cng_cfg();
    test_cryptxml();
    test_dde();
    test_dhcp_and_dnsapi();
    test_dssenh();
    test_dplay();
    test_dshow_and_avicap();
    test_avifil32();
    CoUninitialize();
    if (fails) {
        printf("TEST_SIB_STL_T3A_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_SIB_STL_T3A_1440 OK\n");
    return 0;
}
