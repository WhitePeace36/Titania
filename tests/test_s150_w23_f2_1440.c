/*
 * Regression & general-contract test for Sweep 150 W2+W3 (S150-OPEN-5..8, 10..14, 17)
 * and Pass-1 Fuzzer Wave F2 (PlgBlt, valid_emf) across all 11 touched src/ files:
 *   1. src/comsvcs.cpp         (S150-OPEN-13): IObjectContext::IsSecurityEnabled / IsCallerInRole
 *   2. src/dinput.cpp          (S150-OPEN-5) : EnumEffectsInFile missing dir (80070003) & truncated RIFF (8007001B)
 *   3. src/opcservices.cpp     (S150-OPEN-6) : SetSignatureOriginPartName(NULL) S_OK & Sign(NULL cert) E_POINTER
 *   4. src/p3_com_sat.cpp      (S150-OPEN-7) : rometadata OpenScopeOnITypeInfo / FindAssembly* E_NOTIMPL
 *   5. src/ole32_propset.cpp   (S150-OPEN-8) : simple SetTimes no-op; non-simple Commit updates mtime
 *   6. src/atl.cpp             (S150-OPEN-10): DestroyWindow SetClientSite(NULL), GetMoniker/RequestNewObjectLayout E_NOTIMPL, attach GetExtent
 *   7. src/p123_com_classes.cpp(S150-OPEN-11/12): StdOleLink BindToSource/Update/InitNew/GetSourceDisplayName; PackagerMoniker Load(empty)/GetSizeMax=57
 *   8. src/webauthn.cpp        (S150-OPEN-14): MakeCredential/GetAssertion invalid params -> NTE_INVALID_PARAMETER (0x80090027)
 *   9. src/shfileinfo.cpp      (S150-OPEN-17): SHGFI_USEFILEATTRIBUTES|SHGFI_ATTRIBUTES -> 0 (vs SHGFI_ATTR_SPECIFIED)
 *  10. src/gdi_blit.cpp        (Pass-1 F2)   : PlgBlt bad mask GLE=6; neg src dim + 1bpp mask GLE=87; neg w w/o mask OK
 *  11. src/metafile.cpp        (Pass-1 F2)   : valid_emf rejects sHandles==0 in SetEnhMetaFileBits & GdipCreateMetafileFromStream
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleidl.h>
#include <oleauto.h>
#include <propidl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <dinput.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

static void wr32_le(BYTE *p, uint32_t v)
{
    p[0] = (BYTE)(v & 0xFFu);
    p[1] = (BYTE)((v >> 8) & 0xFFu);
    p[2] = (BYTE)((v >> 16) & 0xFFu);
    p[3] = (BYTE)((v >> 24) & 0xFFu);
}

/* ================================================================== 1. comsvcs.cpp */
static const GUID kCLSID_CServiceConfig          = { 0xecabb0c8, 0x7f19, 0x11d2, { 0x97,0x8e,0x00,0x00,0xf8,0x75,0x7e,0x2a } };
static const GUID kIID_IServiceTransactionConfig = { 0x59f4c2a3, 0xd3d7, 0x4a31, { 0xb6,0xe4,0x6a,0xb3,0x17,0x7c,0x50,0xb9 } };

typedef struct IObjCtx_t IObjCtx_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IObjCtx_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IObjCtx_t *);
    ULONG   (WINAPI *Release)(IObjCtx_t *);
    HRESULT (WINAPI *CreateInstance)(IObjCtx_t *, REFCLSID, REFIID, void **);
    HRESULT (WINAPI *SetComplete)(IObjCtx_t *);
    HRESULT (WINAPI *SetAbort)(IObjCtx_t *);
    HRESULT (WINAPI *EnableCommit)(IObjCtx_t *);
    HRESULT (WINAPI *DisableCommit)(IObjCtx_t *);
    BOOL    (WINAPI *IsInTransaction)(IObjCtx_t *);
    BOOL    (WINAPI *IsSecurityEnabled)(IObjCtx_t *);
    HRESULT (WINAPI *IsCallerInRole)(IObjCtx_t *, WCHAR *, BOOL *);
} IObjCtx_Vtbl;
struct IObjCtx_t { IObjCtx_Vtbl *lpVtbl; };

typedef struct ISvcTx_t ISvcTx_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISvcTx_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISvcTx_t *);
    ULONG   (WINAPI *Release)(ISvcTx_t *);
    HRESULT (WINAPI *ConfigureTransaction)(ISvcTx_t *, int);
    HRESULT (WINAPI *IsolationLevel)(ISvcTx_t *, int);
    HRESULT (WINAPI *TransactionTimeout)(ISvcTx_t *, ULONG);
    HRESULT (WINAPI *BringYourOwnTransaction)(ISvcTx_t *, const WCHAR *);
    HRESULT (WINAPI *NewTransactionDescription)(ISvcTx_t *, const WCHAR *);
    HRESULT (WINAPI *ConfigureBYOT)(ISvcTx_t *, IUnknown *);
} ISvcTx_Vtbl;
struct ISvcTx_t { ISvcTx_Vtbl *lpVtbl; };

static void test_comsvcs(void)
{
    HMODULE h = LoadLibraryW(L"comsvcs.dll");
    CHECK(h != NULL, "LoadLibraryW(comsvcs.dll)");
    if (!h) return;
    typedef HRESULT (WINAPI *fn_enter)(IUnknown *);
    typedef void    (WINAPI *fn_leave)(IUnknown *);
    typedef HRESULT (WINAPI *fn_getctx)(void **);
    fn_enter  pEnter  = (fn_enter)GetProcAddress(h, "CoEnterServiceDomain");
    fn_leave  pLeave  = (fn_leave)GetProcAddress(h, "CoLeaveServiceDomain");
    fn_getctx pGetCtx = (fn_getctx)GetProcAddress(h, "GetObjectContext");
    CHECK(pEnter && pLeave && pGetCtx, "comsvcs exports");
    if (!pEnter || !pLeave || !pGetCtx) { FreeLibrary(h); return; }

    ISvcTx_t *cfg_def = NULL, *cfg_tx = NULL;
    CHECK(CoCreateInstance(&kCLSID_CServiceConfig, NULL, CLSCTX_INPROC_SERVER, &kIID_IServiceTransactionConfig, (void **)&cfg_def) == S_OK && cfg_def, "CServiceConfig def");
    CHECK(CoCreateInstance(&kCLSID_CServiceConfig, NULL, CLSCTX_INPROC_SERVER, &kIID_IServiceTransactionConfig, (void **)&cfg_tx) == S_OK && cfg_tx, "CServiceConfig tx");
    if (cfg_def && cfg_tx) {
        CHECK(cfg_tx->lpVtbl->ConfigureTransaction(cfg_tx, 99) == E_INVALIDARG, "bad tx config");
        CHECK(cfg_tx->lpVtbl->ConfigureTransaction(cfg_tx, 3) == S_OK, "new tx config");
        CHECK(pEnter((IUnknown *)cfg_def) == S_OK, "enter default domain");
        IObjCtx_t *oc = NULL;
        CHECK(pGetCtx((void **)&oc) == S_OK && oc, "GetObjectContext");
        if (oc) {
            CHECK(oc->lpVtbl->IsInTransaction(oc) == FALSE, "default not in tx");
            CHECK(oc->lpVtbl->IsSecurityEnabled(oc) == FALSE, "default IsSecurityEnabled == FALSE");
            BOOL in_role = FALSE;
            CHECK(oc->lpVtbl->IsCallerInRole(oc, L"Users", &in_role) == S_OK && in_role == TRUE, "default IsCallerInRole(Users) == TRUE");
            in_role = FALSE;
            CHECK(oc->lpVtbl->IsCallerInRole(oc, NULL, &in_role) == S_OK && in_role == TRUE, "default IsCallerInRole(NULL) == TRUE");

            CHECK(ImpersonateSelf(SecurityImpersonation), "ImpersonateSelf");
            CHECK(oc->lpVtbl->IsSecurityEnabled(oc) == FALSE, "ImpersonateSelf keeps IsSecurityEnabled == FALSE");
            in_role = FALSE;
            CHECK(oc->lpVtbl->IsCallerInRole(oc, L"NoSuchRole_S150", &in_role) == S_OK && in_role == TRUE, "impersonated IsCallerInRole == TRUE");
            CHECK(oc->lpVtbl->IsCallerInRole(oc, L"Everyone", NULL) == E_INVALIDARG, "IsCallerInRole(NULL out) == E_INVALIDARG");
            CHECK(oc->lpVtbl->IsCallerInRole(oc, L"Everyone", (BOOL *)(uintptr_t)0x1000) == E_POINTER, "IsCallerInRole(bad out) == E_POINTER");
            CHECK(RevertToSelf(), "RevertToSelf");

            CHECK(pEnter((IUnknown *)cfg_tx) == S_OK, "enter tx domain");
            /* Win11 26100 (Wave F13 #53): outer oc keeps its captured non-tx domain; fresh context inside cfg_tx is TRUE */
            CHECK(oc->lpVtbl->IsInTransaction(oc) == FALSE, "outer oc stays FALSE inside nested tx");
            IObjCtx_t *oc_tx = NULL;
            CHECK(pGetCtx((void **)&oc_tx) == S_OK && oc_tx, "GetObjectContext inside tx");
            if (oc_tx) {
                CHECK(oc_tx->lpVtbl->IsInTransaction(oc_tx) == TRUE, "inner tx IsInTransaction == TRUE");
                oc_tx->lpVtbl->Release(oc_tx);
            }
            pLeave(NULL);
            CHECK(oc->lpVtbl->IsInTransaction(oc) == FALSE, "restored IsInTransaction == FALSE");
            oc->lpVtbl->Release(oc);
        }
        pLeave(NULL);
    }
    if (cfg_def) cfg_def->lpVtbl->Release(cfg_def);
    if (cfg_tx) cfg_tx->lpVtbl->Release(cfg_tx);
    FreeLibrary(h);
}

/* ================================================================== 2. dinput.cpp */
struct FfeCtx { int count; int stop_at; char first_name[64]; };
static BOOL CALLBACK ffe_cb(LPCDIFILEEFFECT pfe, LPVOID pv)
{
    struct FfeCtx *c = (struct FfeCtx *)pv;
    if (c->count == 0 && pfe) {
        strncpy(c->first_name, pfe->szFriendlyName, sizeof(c->first_name) - 1);
        c->first_name[sizeof(c->first_name) - 1] = 0;
    }
    c->count++;
    return (c->stop_at > 0 && c->count >= c->stop_at) ? DIENUM_STOP : DIENUM_CONTINUE;
}

static void test_dinput(void)
{
    HMODULE hdi = LoadLibraryW(L"dinput8.dll");
    CHECK(hdi != NULL, "LoadLibraryW(dinput8.dll)");
    if (!hdi) return;
    typedef HRESULT (WINAPI *fn_di8c)(HINSTANCE, DWORD, REFIID, LPVOID *, LPUNKNOWN);
    fn_di8c pCreate = (fn_di8c)GetProcAddress(hdi, "DirectInput8Create");
    CHECK(pCreate != NULL, "DirectInput8Create");
    if (!pCreate) { FreeLibrary(hdi); return; }

    IDirectInput8W *di = NULL;
    CHECK(pCreate(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&di, NULL) == DI_OK && di, "DirectInput8Create");
    if (di) {
        IDirectInputDevice8W *kb = NULL;
        CHECK(IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, &kb, NULL) == DI_OK && kb, "CreateDevice keyboard");
        if (kb) {
            WCHAR tmp[MAX_PATH], path[MAX_PATH], bad_dir[MAX_PATH];
            GetTempPathW(MAX_PATH, tmp);
            swprintf(path, MAX_PATH, L"%ss150_ffe_%lu.ffe", tmp, (unsigned long)GetCurrentProcessId());
            swprintf(bad_dir, MAX_PATH, L"%sno_such_dir_s150_%lu\\a.ffe", tmp, (unsigned long)GetCurrentProcessId());

            DWORD ax[1] = { 0 }; LONG dir[1] = { 0 };
            DICONSTANTFORCE cf = { 5000 };
            DIEFFECT e0 = { sizeof e0, DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS, 100000, 0, 10000, DIEB_NOTRIGGER, 0, 1, ax, dir, NULL, sizeof cf, &cf, 0 };
            DIFILEEFFECT fes[2];
            memset(fes, 0, sizeof fes);
            fes[0].dwSize = sizeof(DIFILEEFFECT); fes[0].GuidEffect = GUID_ConstantForce; fes[0].lpDiEffect = &e0; strcpy(fes[0].szFriendlyName, "Kick");
            fes[1].dwSize = sizeof(DIFILEEFFECT); fes[1].GuidEffect = GUID_Sine; fes[1].lpDiEffect = &e0; strcpy(fes[1].szFriendlyName, "Hum");

            CHECK(IDirectInputDevice8_WriteEffectToFile(kb, path, 2, fes, 0) == DI_OK, "WriteEffectToFile");
            struct FfeCtx fc = { 0, 0, "" };
            CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, path, ffe_cb, &fc, 0) == DI_OK && fc.count == 2 && strcmp(fc.first_name, "Kick") == 0,
                  "EnumEffectsInFile roundtrip count=%d name=%s", fc.count, fc.first_name);
            struct FfeCtx fc_stop = { 0, 1, "" };
            CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, path, ffe_cb, &fc_stop, 0) == DI_OK && fc_stop.count == 1, "EnumEffectsInFile DIENUM_STOP");
            DeleteFileW(path);

            CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, NULL, ffe_cb, &fc, 0) == DIERR_INVALIDPARAM, "EnumEffectsInFile(NULL)");
            CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, L"Z:\\no_such_file_s150_999.ffe", ffe_cb, &fc, 0) == (HRESULT)0x80070002u,
                  "EnumEffectsInFile missing file -> 0x80070002");
            CHECK(IDirectInputDevice8_EnumEffectsInFile(kb, bad_dir, ffe_cb, &fc, 0) == (HRESULT)0x80070003u,
                  "EnumEffectsInFile missing dir -> 0x80070003");

            HANDLE fh = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (fh != INVALID_HANDLE_VALUE) {
                BYTE hdr12[12] = { 'R','I','F','F', 0xFF,0xFF,0xFF,0xFF, 'F','O','R','C' };
                DWORD wr = 0;
                WriteFile(fh, hdr12, sizeof hdr12, &wr, NULL);
                CloseHandle(fh);
                struct FfeCtx fc_tr = { 0, 0, "" };
                HRESULT hr_tr = IDirectInputDevice8_EnumEffectsInFile(kb, path, ffe_cb, &fc_tr, 0);
                CHECK(hr_tr == (HRESULT)0x8007001Bu && fc_tr.count == 0, "EnumEffectsInFile truncated RIFF hr=0x%08lx cnt=%d", (unsigned long)hr_tr, fc_tr.count);
                DeleteFileW(path);
            }
            IDirectInputDevice8_Release(kb);
        }
        IDirectInput8_Release(di);
    }
    FreeLibrary(hdi);
}

/* ================================================================== 3. opcservices.cpp */
static const GUID kCLSID_OpcFactory = { 0x6B2D6BA0, 0x9F3E, 0x4F27, { 0x92,0x0B,0x31,0x3C,0xC4,0x26,0xA3,0x9E } };
static const GUID kIID_IOpcFactory  = { 0x6D0B4446, 0xCD73, 0x4AB3, { 0x94,0xF4,0x8C,0xCD,0xF6,0x11,0x61,0x54 } };

typedef struct IOpcSig_s IOpcSig_s;
typedef struct IOpcSigOpts_s IOpcSigOpts_s;
typedef struct IOpcSigEnum_s IOpcSigEnum_s;
typedef struct IOpcDsm_s IOpcDsm_s;
typedef struct IOpcFac_s IOpcFac_s;

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IOpcSig_s *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IOpcSig_s *);
    ULONG   (STDMETHODCALLTYPE *Release)(IOpcSig_s *);
    void   *pad[2];
    HRESULT (STDMETHODCALLTYPE *GetSignaturePartName)(IOpcSig_s *, IUnknown **);
} IOpcSig_Vtbl;
struct IOpcSig_s { const IOpcSig_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IOpcSigOpts_s *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IOpcSigOpts_s *);
    ULONG   (STDMETHODCALLTYPE *Release)(IOpcSigOpts_s *);
    HRESULT (STDMETHODCALLTYPE *GetSignatureId)(IOpcSigOpts_s *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *SetSignatureId)(IOpcSigOpts_s *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *GetSignatureMethod)(IOpcSigOpts_s *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *SetSignatureMethod)(IOpcSigOpts_s *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *GetDefaultDigestMethod)(IOpcSigOpts_s *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *SetDefaultDigestMethod)(IOpcSigOpts_s *, LPCWSTR);
} IOpcSigOpts_Vtbl;
struct IOpcSigOpts_s { const IOpcSigOpts_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IOpcSigEnum_s *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IOpcSigEnum_s *);
    ULONG   (STDMETHODCALLTYPE *Release)(IOpcSigEnum_s *);
    HRESULT (STDMETHODCALLTYPE *MoveNext)(IOpcSigEnum_s *, BOOL *);
} IOpcSigEnum_Vtbl;
struct IOpcSigEnum_s { const IOpcSigEnum_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IOpcDsm_s *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IOpcDsm_s *);
    ULONG   (STDMETHODCALLTYPE *Release)(IOpcDsm_s *);
    HRESULT (STDMETHODCALLTYPE *GetSignatureOriginPartName)(IOpcDsm_s *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *SetSignatureOriginPartName)(IOpcDsm_s *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *GetSignatureEnumerator)(IOpcDsm_s *, IOpcSigEnum_s **);
    HRESULT (STDMETHODCALLTYPE *RemoveSignature)(IOpcDsm_s *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *CreateSigningOptions)(IOpcDsm_s *, IOpcSigOpts_s **);
    HRESULT (STDMETHODCALLTYPE *Validate)(IOpcDsm_s *, IOpcSig_s *, const void *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *Sign)(IOpcDsm_s *, const void *, IOpcSigOpts_s *, IOpcSig_s **);
} IOpcDsm_Vtbl;
struct IOpcDsm_s { const IOpcDsm_Vtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IOpcFac_s *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IOpcFac_s *);
    ULONG   (STDMETHODCALLTYPE *Release)(IOpcFac_s *);
    HRESULT (STDMETHODCALLTYPE *CreatePackageRootUri)(IOpcFac_s *, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *CreatePartUri)(IOpcFac_s *, LPCWSTR, IUnknown **);
    void   *pad0;
    HRESULT (STDMETHODCALLTYPE *CreatePackage)(IOpcFac_s *, IUnknown **);
    void   *pad1[2];
    HRESULT (STDMETHODCALLTYPE *CreateDigitalSignatureManager)(IOpcFac_s *, IUnknown *, IOpcDsm_s **);
} IOpcFac_Vtbl;
struct IOpcFac_s { const IOpcFac_Vtbl *lpVtbl; };

static void test_opcservices(void)
{
    IOpcFac_s *fac = NULL;
    CHECK(CoCreateInstance(&kCLSID_OpcFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IOpcFactory, (void **)&fac) == S_OK && fac, "CoCreateInstance(OpcFactory)");
    if (!fac) return;
    IUnknown *pkg = NULL;
    CHECK(fac->lpVtbl->CreatePackage(fac, &pkg) == S_OK && pkg, "CreatePackage");
    if (pkg) {
        IOpcDsm_s *dsm = NULL;
        CHECK(fac->lpVtbl->CreateDigitalSignatureManager(fac, pkg, &dsm) == S_OK && dsm, "CreateDSM");
        if (dsm) {
            IUnknown *custom_uri = NULL, *got_uri = (IUnknown *)(uintptr_t)1;
            CHECK(dsm->lpVtbl->GetSignatureOriginPartName(dsm, &got_uri) == S_OK && got_uri == NULL, "initial origin NULL");
            CHECK(fac->lpVtbl->CreatePartUri(fac, L"/custom/origin.psdsor", &custom_uri) == S_OK && custom_uri, "CreatePartUri");
            if (custom_uri) {
                CHECK(dsm->lpVtbl->SetSignatureOriginPartName(dsm, custom_uri) == S_OK, "SetSignatureOriginPartName(custom)");
                got_uri = NULL;
                CHECK(dsm->lpVtbl->GetSignatureOriginPartName(dsm, &got_uri) == S_OK && got_uri != NULL, "GetSignatureOriginPartName(custom)");
                if (got_uri) IUnknown_Release(got_uri);
                IUnknown_Release(custom_uri);
            }
            CHECK(dsm->lpVtbl->SetSignatureOriginPartName(dsm, NULL) == S_OK, "SetSignatureOriginPartName(NULL) -> S_OK");
            got_uri = (IUnknown *)(uintptr_t)1;
            CHECK(dsm->lpVtbl->GetSignatureOriginPartName(dsm, &got_uri) == S_OK && got_uri == NULL, "NULL cleared origin override");

            IOpcSigOpts_s *opts = NULL;
            CHECK(dsm->lpVtbl->CreateSigningOptions(dsm, &opts) == S_OK && opts, "CreateSigningOptions");
            if (opts) {
                CHECK(opts->lpVtbl->SetSignatureMethod(opts, L"http://www.w3.org/2000/09/xmldsig#rsa-sha256") == S_OK, "SetSignatureMethod");
                CHECK(opts->lpVtbl->SetDefaultDigestMethod(opts, L"http://www.w3.org/2001/04/xmlenc#sha256") == S_OK, "SetDefaultDigestMethod");
                IOpcSig_s *sig = (IOpcSig_s *)(uintptr_t)1;
                CHECK(dsm->lpVtbl->Sign(dsm, NULL, opts, &sig) == E_POINTER && sig == NULL, "Sign(NULL cert) -> E_POINTER");
                DWORD cert_stub[10] = { 1 };
                CHECK(dsm->lpVtbl->Sign(dsm, cert_stub, opts, &sig) == S_OK && sig != NULL, "Sign(valid cert) -> S_OK");
                if (sig) {
                    DWORD vres = 99;
                    CHECK(dsm->lpVtbl->Validate(dsm, NULL, NULL, &vres) == E_POINTER, "Validate(NULL) -> E_POINTER");
                    CHECK(dsm->lpVtbl->Validate(dsm, sig, NULL, &vres) == S_OK && vres == 0, "Validate(sig) -> VALID");
                    CHECK(dsm->lpVtbl->SetSignatureOriginPartName(dsm, NULL) == (HRESULT)0x80510054u, "SetOrigin after Sign -> EXISTS");
                    IUnknown *suri = NULL;
                    CHECK(sig->lpVtbl->GetSignaturePartName(sig, &suri) == S_OK && suri, "GetSignaturePartName");
                    if (suri) {
                        CHECK(dsm->lpVtbl->RemoveSignature(dsm, suri) == S_OK, "RemoveSignature");
                        IUnknown_Release(suri);
                    }
                    sig->lpVtbl->Release(sig);
                }
                IOpcSigEnum_s *en = NULL; BOOL has = TRUE;
                CHECK(dsm->lpVtbl->GetSignatureEnumerator(dsm, &en) == S_OK && en && en->lpVtbl->MoveNext(en, &has) == S_OK && !has, "empty enum after remove");
                if (en) en->lpVtbl->Release(en);
                opts->lpVtbl->Release(opts);
            }
            dsm->lpVtbl->Release(dsm);
        }
        IUnknown_Release(pkg);
    }
    fac->lpVtbl->Release(fac);
}

/* ================================================================== 4. p3_com_sat.cpp (rometadata) */
static const GUID kCLSID_CorMetaDataDispenser = { 0xE5CB7A31, 0x7512, 0x11D2, { 0x89,0xCE,0x00,0x80,0xC7,0x92,0xE5,0xD8 } };
static const GUID kIID_IMetaDataDispenserEx   = { 0x31BCFCE2, 0xDAFB, 0x11D2, { 0x9F,0x81,0x00,0xC0,0x4F,0x79,0xA0,0xA3 } };
static const GUID kIID_IMetaDataImport        = { 0x7DAC8207, 0xD3AE, 0x4C75, { 0x9B,0x67,0x92,0x80,0x1A,0x49,0x7D,0x44 } };
static const GUID kCLSID_MetaDataRuntime      = { 0xE5CB7A31, 0x7512, 0x11D2, { 0x89,0xCE,0x00,0x80,0xC7,0x92,0xE5,0xD8 } };

typedef struct IMDDisp_s IMDDisp_s;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMDDisp_s *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IMDDisp_s *);
    ULONG   (STDMETHODCALLTYPE *Release)(IMDDisp_s *);
    HRESULT (STDMETHODCALLTYPE *DefineScope)(IMDDisp_s *, REFIID, DWORD, REFIID, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *OpenScope)(IMDDisp_s *, LPCWSTR, DWORD, REFIID, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *OpenScopeOnMemory)(IMDDisp_s *, const void *, ULONG, DWORD, REFIID, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *SetOption)(IMDDisp_s *, REFIID, const VARIANT *);
    HRESULT (STDMETHODCALLTYPE *GetOption)(IMDDisp_s *, REFIID, VARIANT *);
    HRESULT (STDMETHODCALLTYPE *OpenScopeOnITypeInfo)(IMDDisp_s *, ITypeInfo *, DWORD, REFIID, IUnknown **);
    HRESULT (STDMETHODCALLTYPE *GetCORSystemDirectory)(IMDDisp_s *, LPWSTR, DWORD, DWORD *);
    HRESULT (STDMETHODCALLTYPE *FindAssembly)(IMDDisp_s *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, ULONG, ULONG *);
    HRESULT (STDMETHODCALLTYPE *FindAssemblyModule)(IMDDisp_s *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, ULONG, ULONG *);
} IMDDisp_Vtbl;
struct IMDDisp_s { const IMDDisp_Vtbl *lpVtbl; };

static void test_rometadata(void)
{
    HMODULE hm = LoadLibraryW(L"rometadata.dll");
    CHECK(hm != NULL, "LoadLibraryW(rometadata.dll)");
    if (!hm) return;
    typedef HRESULT (WINAPI *fn_mdgd)(REFCLSID, REFIID, void **);
    fn_mdgd pGet = (fn_mdgd)GetProcAddress(hm, "MetaDataGetDispenser");
    CHECK(pGet != NULL, "MetaDataGetDispenser");
    if (!pGet) { FreeLibrary(hm); return; }

    IMDDisp_s *disp = NULL;
    CHECK(pGet(&kCLSID_CorMetaDataDispenser, &kIID_IMetaDataDispenserEx, (void **)&disp) == S_OK && disp, "MetaDataGetDispenser");
    if (disp) {
        IUnknown *unk = (IUnknown *)(uintptr_t)1;
        CHECK(disp->lpVtbl->OpenScopeOnITypeInfo(disp, NULL, 0, &kIID_IMetaDataImport, &unk) == E_NOTIMPL, "OpenScopeOnITypeInfo(NULL) -> E_NOTIMPL");
        CHECK(disp->lpVtbl->OpenScopeOnITypeInfo(disp, (ITypeInfo *)(uintptr_t)0x1000, 0, &kIID_IMetaDataImport, &unk) == E_NOTIMPL, "OpenScopeOnITypeInfo(non-NULL) -> E_NOTIMPL");
        WCHAR buf[64] = { 0 }; DWORD dlen = 0; ULONG ulen = 77;
        CHECK(disp->lpVtbl->GetCORSystemDirectory(disp, buf, 64, &dlen) == E_NOTIMPL, "GetCORSystemDirectory -> E_NOTIMPL");
        CHECK(disp->lpVtbl->FindAssembly(disp, L"C:\\", NULL, NULL, L"mscorlib", buf, 64, &ulen) == E_NOTIMPL && ulen == 77, "FindAssembly -> E_NOTIMPL");
        CHECK(disp->lpVtbl->FindAssemblyModule(disp, L"C:\\", NULL, NULL, L"mscorlib", L"mscorlib.dll", buf, 64, &ulen) == E_NOTIMPL, "FindAssemblyModule -> E_NOTIMPL");
        /* Happy-path option roundtrip */
        VARIANT vin, vout;
        VariantInit(&vin); VariantInit(&vout);
        vin.vt = VT_UI4; vin.ulVal = 1;
        CHECK(disp->lpVtbl->SetOption(disp, &kCLSID_MetaDataRuntime, &vin) == S_OK, "SetOption");
        CHECK(disp->lpVtbl->GetOption(disp, &kCLSID_MetaDataRuntime, &vout) == S_OK && vout.vt == VT_UI4 && vout.ulVal == 1, "GetOption roundtrip");
        disp->lpVtbl->Release(disp);
    }
    FreeLibrary(hm);
}

/* ================================================================== 5. ole32_propset.cpp */
static const GUID kFMT_S150_1 = { 0x81234567, 0x89ab, 0xcdef, { 0x10,0x23,0x45,0x67,0x89,0xab,0xcd,0xef } };
static const GUID kFMT_S150_2 = { 0x91234567, 0x89ab, 0xcdef, { 0x10,0x23,0x45,0x67,0x89,0xab,0xcd,0xef } };

static void test_propset(void)
{
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf(path, MAX_PATH, L"%ss150_prop_%lu.stg", dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(path);

    IStorage *stg = NULL;
    CHECK(StgCreateDocfile(path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED, 0, &stg) == S_OK && stg, "StgCreateDocfile");
    if (!stg) return;
    IPropertySetStorage *pss = NULL;
    CHECK(IStorage_QueryInterface(stg, &IID_IPropertySetStorage, (void **)&pss) == S_OK && pss, "QI IPropertySetStorage");
    if (pss) {
        FILETIME ct = { 0x11111111u, 0x01D90001u }, at = { 0x22222222u, 0x01D90002u }, mt = { 0x33333333u, 0x01D90003u };

        /* Simple property set: write/read property works; SetTimes is S_OK no-op */
        IPropertyStorage *ps = NULL;
        CHECK(IPropertySetStorage_Create(pss, &kFMT_S150_1, NULL, PROPSETFLAG_DEFAULT, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps) == S_OK && ps, "Create simple");
        if (ps) {
            PROPSPEC spec = { PRSPEC_PROPID, { 2 } };
            PROPVARIANT pv_in, pv_out;
            PropVariantInit(&pv_in); PropVariantInit(&pv_out);
            pv_in.vt = VT_UI4; pv_in.ulVal = 0x12345678u;
            CHECK(IPropertyStorage_WriteMultiple(ps, 1, &spec, &pv_in, 2) == S_OK, "WriteMultiple");
            CHECK(IPropertyStorage_ReadMultiple(ps, 1, &spec, &pv_out) == S_OK && pv_out.vt == VT_UI4 && pv_out.ulVal == 0x12345678u, "ReadMultiple");
            CHECK(IPropertyStorage_SetTimes(ps, &ct, &at, &mt) == S_OK, "simple SetTimes -> S_OK");
            STATPROPSETSTG sp;
            memset(&sp, 0, sizeof sp);
            CHECK(IPropertyStorage_Stat(ps, &sp) == S_OK && sp.ctime.dwLowDateTime == 0 && sp.atime.dwLowDateTime == 0 && sp.mtime.dwLowDateTime == 0,
                  "simple Stat timestamps stay 0");
            CHECK(IPropertyStorage_SetTimes(ps, (const FILETIME *)(uintptr_t)0x1000, NULL, NULL) == E_POINTER, "simple SetTimes bad ptr");
            CHECK(IPropertyStorage_Commit(ps, STGC_DEFAULT) == S_OK, "simple Commit");
            IPropertyStorage_Release(ps);
        }

        /* Non-simple property set: SetTimes visible before Commit; Commit updates mtime while keeping ctime */
        IPropertyStorage *ps_ns = NULL;
        CHECK(IPropertySetStorage_Create(pss, &kFMT_S150_2, NULL, PROPSETFLAG_NONSIMPLE, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps_ns) == S_OK && ps_ns, "Create nonsimple");
        if (ps_ns) {
            CHECK(IPropertyStorage_SetTimes(ps_ns, &ct, &at, &mt) == S_OK, "nonsimple SetTimes");
            STATPROPSETSTG sp;
            memset(&sp, 0, sizeof sp);
            CHECK(IPropertyStorage_Stat(ps_ns, &sp) == S_OK && sp.ctime.dwLowDateTime == ct.dwLowDateTime && sp.mtime.dwLowDateTime == mt.dwLowDateTime,
                  "nonsimple Stat before Commit");
            CHECK(IPropertyStorage_Commit(ps_ns, STGC_DEFAULT) == S_OK, "nonsimple Commit");
            IPropertyStorage_Release(ps_ns);
        }
        CHECK(IStorage_Commit(stg, STGC_DEFAULT) == S_OK, "stg Commit");

        IPropertyStorage *ps_ro = NULL;
        CHECK(IPropertySetStorage_Open(pss, &kFMT_S150_2, STGM_READ | STGM_SHARE_EXCLUSIVE, &ps_ro) == S_OK && ps_ro, "Open nonsimple RO");
        if (ps_ro) {
            STATPROPSETSTG sp;
            memset(&sp, 0, sizeof sp);
            CHECK(IPropertyStorage_Stat(ps_ro, &sp) == S_OK && sp.ctime.dwLowDateTime == ct.dwLowDateTime &&
                  (sp.mtime.dwLowDateTime != mt.dwLowDateTime || sp.mtime.dwHighDateTime != mt.dwHighDateTime),
                  "RO nonsimple kept ctime and Commit updated mtime");
            CHECK(IPropertyStorage_SetTimes(ps_ro, &ct, &at, &mt) == STG_E_ACCESSDENIED, "RO SetTimes -> ACCESSDENIED");
            IPropertyStorage_Release(ps_ro);
        }
        IPropertyStorage *ps_rev = NULL;
        CHECK(IPropertySetStorage_Open(pss, &kFMT_S150_1, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps_rev) == S_OK && ps_rev, "Open simple for revert");
        if (ps_rev) {
            CHECK(IStorage_Revert(stg) == S_OK, "parent Revert");
            CHECK(IPropertyStorage_SetTimes(ps_rev, &ct, &at, &mt) == STG_E_REVERTED, "reverted SetTimes -> REVERTED");
            IPropertyStorage_Release(ps_rev);
        }
        IPropertySetStorage_Release(pss);
    }
    IStorage_Release(stg);
    DeleteFileW(path);
}

/* ================================================================== 6. atl.cpp */
typedef struct {
    IOleObjectVtbl *ole_vtbl;
    LONG refs;
    IOleClientSite *site;
    int get_extent_calls;
    int set_site_null_calls;
} MockAxCtrl;

static HRESULT WINAPI ax_qi(IOleObject *s, REFIID r, void **o)
{
    MockAxCtrl *c = (MockAxCtrl *)s;
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IOleObject)) { InterlockedIncrement(&c->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ax_ar(IOleObject *s) { return (ULONG)InterlockedIncrement(&((MockAxCtrl *)s)->refs); }
static ULONG WINAPI ax_rl(IOleObject *s) { return (ULONG)InterlockedDecrement(&((MockAxCtrl *)s)->refs); }
static HRESULT WINAPI ax_set_site(IOleObject *s, IOleClientSite *cs)
{
    MockAxCtrl *c = (MockAxCtrl *)s;
    if (c->site) IOleClientSite_Release(c->site);
    c->site = cs;
    if (cs) IOleClientSite_AddRef(cs);
    else c->set_site_null_calls++;
    return S_OK;
}
static HRESULT WINAPI ax_get_extent(IOleObject *s, DWORD asp, SIZEL *sz)
{
    (void)asp;
    MockAxCtrl *c = (MockAxCtrl *)s;
    c->get_extent_calls++;
    if (sz) { sz->cx = 2540; sz->cy = 1270; }
    return S_OK;
}
static HRESULT WINAPI ax_stub(IOleObject *s) { (void)s; return E_NOTIMPL; }
static IOleObjectVtbl g_ax_vtbl = {
    ax_qi, ax_ar, ax_rl, ax_set_site,
    (void *)ax_stub, (void *)ax_stub, (void *)ax_stub, (void *)ax_stub,
    (void *)ax_stub, (void *)ax_stub, (void *)ax_stub, (void *)ax_stub,
    (void *)ax_stub, (void *)ax_stub, (void *)ax_stub, (void *)ax_stub,
    (void *)ax_stub, (void *)ax_stub, ax_get_extent, (void *)ax_stub,
    (void *)ax_stub, (void *)ax_stub, (void *)ax_stub, (void *)ax_stub
};

static void test_atl(void)
{
    HMODULE hatl = LoadLibraryW(L"atl.dll");
    CHECK(hatl != NULL, "LoadLibraryW(atl.dll)");
    if (!hatl) return;
    typedef BOOL    (WINAPI *fn_init)(void);
    typedef HRESULT (WINAPI *fn_att)(IUnknown *, HWND, IUnknown **);
    fn_init pInit = (fn_init)GetProcAddress(hatl, "AtlAxWinInit");
    fn_att  pAtt  = (fn_att)GetProcAddress(hatl, "AtlAxAttachControl");
    CHECK(pInit && pAtt, "atl exports");
    if (pInit && pAtt) {
        BOOL a1 = pInit(), a2 = pInit();
        CHECK(a1 >= 0xC000 && a1 == a2, "AtlAxWinInit atom=%d", (int)a1);
        HWND hw = CreateWindowW(L"STATIC", L"s150ax", WS_OVERLAPPEDWINDOW, 0, 0, 200, 150, NULL, NULL, NULL, NULL);
        CHECK(hw != NULL, "CreateWindowW STATIC");
        if (hw) {
            MockAxCtrl c = { &g_ax_vtbl, 1, NULL, 0, 0 };
            IUnknown *host = NULL;
            CHECK(pAtt((IUnknown *)&c, hw, &host) == S_OK && c.site != NULL, "AtlAxAttachControl");
            CHECK(c.get_extent_calls == 1, "AtlAxAttachControl called GetExtent (%d)", c.get_extent_calls);
            if (c.site) {
                IMoniker *mk = (IMoniker *)(uintptr_t)0xdead;
                CHECK(IOleClientSite_GetMoniker(c.site, 1, 1, &mk) == E_NOTIMPL && mk == (IMoniker *)(uintptr_t)0xdead, "GetMoniker E_NOTIMPL untouched");
                CHECK(IOleClientSite_RequestNewObjectLayout(c.site) == E_NOTIMPL, "RequestNewObjectLayout E_NOTIMPL");
            }
            if (host) IUnknown_Release(host);
            DestroyWindow(hw);
            CHECK(c.site == NULL && c.set_site_null_calls >= 1, "DestroyWindow detached site (site=%p null_calls=%d)", (void *)c.site, c.set_site_null_calls);
            CHECK(c.refs == 1, "MockAxCtrl refs clean (%ld)", c.refs);
        }
    }
    FreeLibrary(hatl);
}

/* ================================================================== 7. p123_com_classes.cpp */
static const GUID kCLSID_Null            = { 0 };
static const GUID kCLSID_PackagerMoniker = { 0x00000308, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_StdOleLink      = { 0x00000300, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct { IUnknownVtbl *vtbl; LONG refs; } PlainUnk;
static HRESULT WINAPI pu_qi(IUnknown *s, REFIID r, void **o) {
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&((PlainUnk *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pu_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((PlainUnk *)s)->refs); }
static ULONG WINAPI pu_rl(IUnknown *s) { return (ULONG)InterlockedDecrement(&((PlainUnk *)s)->refs); }
static IUnknownVtbl g_pu_vtbl = { pu_qi, pu_ar, pu_rl };

typedef struct { IOleObjectVtbl *vtbl; LONG refs; int update_calls; } OleTarget;
static HRESULT WINAPI ot_qi(IOleObject *s, REFIID r, void **o) {
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IOleObject)) { InterlockedIncrement(&((OleTarget *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ot_ar(IOleObject *s) { return (ULONG)InterlockedIncrement(&((OleTarget *)s)->refs); }
static ULONG WINAPI ot_rl(IOleObject *s) { return (ULONG)InterlockedDecrement(&((OleTarget *)s)->refs); }
static HRESULT WINAPI ot_upd(IOleObject *s) { ((OleTarget *)s)->update_calls++; return S_OK; }
static HRESULT WINAPI ot_ni(IOleObject *s) { (void)s; return E_NOTIMPL; }
static IOleObjectVtbl g_ot_vtbl = {
    ot_qi, ot_ar, ot_rl, (void *)ot_ni, (void *)ot_ni, (void *)ot_ni, (void *)ot_ni, (void *)ot_ni,
    (void *)ot_ni, (void *)ot_ni, (void *)ot_ni, (void *)ot_ni, (void *)ot_ni, ot_upd, (void *)ot_ni,
    (void *)ot_ni, (void *)ot_ni, (void *)ot_ni, (void *)ot_ni, (void *)ot_ni, (void *)ot_ni, (void *)ot_ni,
    (void *)ot_ni, (void *)ot_ni
};

typedef struct { IMonikerVtbl *vtbl; LONG refs; IUnknown *target; } BindMk;
static HRESULT WINAPI bm_qi(IMoniker *s, REFIID r, void **o) {
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMoniker)) { InterlockedIncrement(&((BindMk *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bm_ar(IMoniker *s) { return (ULONG)InterlockedIncrement(&((BindMk *)s)->refs); }
static ULONG WINAPI bm_rl(IMoniker *s) { return (ULONG)InterlockedDecrement(&((BindMk *)s)->refs); }
static HRESULT WINAPI bm_bind(IMoniker *s, IBindCtx *bc, IMoniker *l, REFIID r, void **o) {
    (void)bc; (void)l; (void)r;
    BindMk *m = (BindMk *)s;
    IUnknown_AddRef(m->target);
    *o = m->target;
    return S_OK;
}
static HRESULT WINAPI bm_ni(IMoniker *s) { (void)s; return E_NOTIMPL; }
static IMonikerVtbl g_bm_vtbl = {
    bm_qi, bm_ar, bm_rl, (void *)bm_ni, (void *)bm_ni, (void *)bm_ni, (void *)bm_ni, (void *)bm_ni,
    bm_bind, (void *)bm_ni, (void *)bm_ni, (void *)bm_ni, (void *)bm_ni, (void *)bm_ni, (void *)bm_ni,
    (void *)bm_ni, (void *)bm_ni, (void *)bm_ni, (void *)bm_ni, (void *)bm_ni, (void *)bm_ni, (void *)bm_ni, (void *)bm_ni
};

static void test_p123_com(void)
{
    /* PackagerMoniker */
    IMoniker *pm = NULL;
    CHECK(CoCreateInstance(&kCLSID_PackagerMoniker, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&pm) == S_OK && pm, "PackagerMoniker");
    if (pm) {
        ULARGE_INTEGER sz = { 0 };
        CHECK(IMoniker_GetSizeMax(pm, &sz) == S_OK && sz.QuadPart == 57, "PackagerMoniker fresh GetSizeMax=%llu", (unsigned long long)sz.QuadPart);
        IStream *stm = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal");
        if (stm) {
            CHECK(IMoniker_Load(pm, stm) == STG_E_READFAULT, "PackagerMoniker Load(empty) -> STG_E_READFAULT");
            CHECK(IMoniker_Save(pm, stm, TRUE) == S_OK, "PackagerMoniker Save(empty)");
            LARGE_INTEGER z = { 0 };
            IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
            CHECK(IMoniker_Load(pm, stm) == S_OK, "PackagerMoniker Load(saved)");
            IStream_Release(stm);
        }
        IMoniker_Release(pm);
    }

    /* StdOleLink */
    IOleLink *ol = NULL;
    CHECK(CoCreateInstance(&kCLSID_StdOleLink, NULL, CLSCTX_INPROC_SERVER, &IID_IOleLink, (void **)&ol) == S_OK && ol, "StdOleLink");
    if (ol) {
        CHECK(IOleLink_BindToSource(ol, 0, NULL) == E_FAIL, "BindToSource(no mk) -> E_FAIL");
        CHECK(IOleLink_Update(ol, NULL) == OLE_E_NOTRUNNING, "Update(no mk) -> OLE_E_NOTRUNNING");

        PlainUnk pu = { &g_pu_vtbl, 1 };
        BindMk mk_pu = { &g_bm_vtbl, 1, (IUnknown *)&pu };
        CHECK(IOleLink_SetSourceMoniker(ol, (IMoniker *)&mk_pu, &kCLSID_Null) == S_OK, "SetSourceMoniker(PlainUnk)");
        CHECK(IOleLink_Update(ol, NULL) == OLE_E_NOTRUNNING, "Update(non-IOleObject) -> OLE_E_NOTRUNNING");

        OleTarget ot = { &g_ot_vtbl, 1, 0 };
        BindMk mk_ot = { &g_bm_vtbl, 1, (IUnknown *)&ot };
        CHECK(IOleLink_SetSourceMoniker(ol, (IMoniker *)&mk_ot, &kCLSID_Null) == S_OK, "SetSourceMoniker(OleTarget)");
        CHECK(IOleLink_Update(ol, NULL) == S_OK && ot.update_calls == 1, "Update(IOleObject) -> S_OK calls=%d", ot.update_calls);
        CHECK(IOleLink_SetSourceMoniker(ol, NULL, &kCLSID_Null) == S_OK, "clear moniker");
        CHECK(pu.refs == 1 && mk_pu.refs == 1 && ot.refs == 1 && mk_ot.refs == 1, "StdOleLink refs clean");

        /* Save/Load + GetSourceDisplayName from moniker + InitNew after Load -> CO_E_ALREADYINITIALIZED */
        IPersistStorage *ps1 = NULL;
        CHECK(IOleLink_QueryInterface(ol, &IID_IPersistStorage, (void **)&ps1) == S_OK && ps1, "QI IPersistStorage");
        if (ps1) {
            WCHAR dir[MAX_PATH], stg_path[MAX_PATH];
            GetTempPathW(MAX_PATH, dir);
            swprintf(stg_path, MAX_PATH, L"%ss150_lnk_%lu.stg", dir, (unsigned long)GetCurrentProcessId());
            DeleteFileW(stg_path);
            IStorage *stg = NULL;
            if (StgCreateDocfile(stg_path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg) == S_OK && stg) {
                IMoniker *item_mk = NULL;
                CHECK(CreateItemMoniker(L"!", L"Sheet1", &item_mk) == S_OK && item_mk, "CreateItemMoniker");
                CHECK(IOleLink_SetSourceMoniker(ol, item_mk, &kCLSID_PackagerMoniker) == S_OK, "SetSourceMoniker(item)");
                CHECK(IOleLink_SetSourceDisplayName(ol, L"IgnoredCustomName") == S_OK, "SetSourceDisplayName");
                CHECK(IPersistStorage_Save(ps1, stg, TRUE) == S_OK, "Save");

                IOleLink *ol2 = NULL; IPersistStorage *ps2 = NULL;
                if (CoCreateInstance(&kCLSID_StdOleLink, NULL, CLSCTX_INPROC_SERVER, &IID_IOleLink, (void **)&ol2) == S_OK && ol2 &&
                    IOleLink_QueryInterface(ol2, &IID_IPersistStorage, (void **)&ps2) == S_OK && ps2) {
                    CHECK(IPersistStorage_Load(ps2, stg) == S_OK, "Load");
                    LPOLESTR dn = NULL;
                    CHECK(IOleLink_GetSourceDisplayName(ol2, &dn) == S_OK && dn && wcscmp(dn, L"!Sheet1") == 0, "GetSourceDisplayName from moniker");
                    if (dn) CoTaskMemFree(dn);
                    CHECK(IPersistStorage_InitNew(ps2, stg) == CO_E_ALREADYINITIALIZED, "InitNew after Load -> CO_E_ALREADYINITIALIZED");
                    IMoniker *lmk = NULL;
                    CHECK(IOleLink_GetSourceMoniker(ol2, &lmk) == S_OK && lmk != NULL, "failed InitNew kept moniker");
                    if (lmk) IMoniker_Release(lmk);
                    IPersistStorage_Release(ps2);
                }
                if (ol2) IOleLink_Release(ol2);

                /* Fresh StdOleLink InitNew succeeds once, then second InitNew -> CO_E_ALREADYINITIALIZED */
                IPersistStorage *ps3 = NULL;
                if (CoCreateInstance(&kCLSID_StdOleLink, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStorage, (void **)&ps3) == S_OK && ps3) {
                    CHECK(IPersistStorage_InitNew(ps3, stg) == S_OK, "fresh InitNew -> S_OK");
                    CHECK(IPersistStorage_InitNew(ps3, stg) == CO_E_ALREADYINITIALIZED, "second InitNew -> CO_E_ALREADYINITIALIZED");
                    IPersistStorage_Release(ps3);
                }
                if (item_mk) IMoniker_Release(item_mk);
                IStorage_Release(stg);
                DeleteFileW(stg_path);
            }
            IPersistStorage_Release(ps1);
        }
        IOleLink_Release(ol);
    }
}

/* ================================================================== 8. webauthn.cpp */
typedef struct { DWORD dwVersion; const WCHAR *pwszId; const WCHAR *pwszName; const WCHAR *pwszIcon; } WA_RP;
typedef struct { DWORD dwVersion; DWORD cbId; BYTE *pbId; const WCHAR *pwszName; const WCHAR *pwszIcon; const WCHAR *pwszDisplayName; } WA_USER;
typedef struct { DWORD dwVersion; DWORD cbClientDataJSON; BYTE *pbClientDataJSON; const WCHAR *pwszHashAlgId; } WA_CD;
typedef struct { DWORD dwVersion; const WCHAR *pwszCredentialType; LONG lAlg; } WA_CP;
typedef struct { DWORD cCredentialParameters; WA_CP *pCredentialParameters; } WA_CPS;

static void test_webauthn(void)
{
    HMODULE h = LoadLibraryW(L"webauthn.dll");
    CHECK(h != NULL, "LoadLibraryW(webauthn.dll)");
    if (!h) return;
    typedef DWORD   (WINAPI *fn_ver)(void);
    typedef HRESULT (WINAPI *fn_uv)(BOOL *);
    typedef HRESULT (WINAPI *fn_mk)(HWND, const WA_RP *, const WA_USER *, const WA_CPS *, const WA_CD *, const void *, void **);
    typedef HRESULT (WINAPI *fn_ga)(HWND, const WCHAR *, const WA_CD *, const void *, void **);
    fn_ver pVer = (fn_ver)GetProcAddress(h, "WebAuthNGetApiVersionNumber");
    fn_uv  pUv  = (fn_uv)GetProcAddress(h, "WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable");
    fn_mk  pMk  = (fn_mk)GetProcAddress(h, "WebAuthNAuthenticatorMakeCredential");
    fn_ga  pGa  = (fn_ga)GetProcAddress(h, "WebAuthNAuthenticatorGetAssertion");
    CHECK(pVer && pUv && pMk && pGa, "webauthn exports");
    if (pVer && pUv && pMk && pGa) {
        CHECK(pVer() >= 1, "api version >= 1");
        BOOL av = TRUE;
        CHECK(pUv(NULL) == S_OK && pUv(&av) == S_OK, "UVPA");
        WA_RP rp = { 1, L"example.com", L"Ex", NULL };
        BYTE uid[4] = { 1, 2, 3, 4 };
        WA_USER u = { 1, 4, uid, L"u", NULL, L"U" };
        const char *js = "{\"type\":\"webauthn.create\"}";
        WA_CD cd = { 1, (DWORD)strlen(js), (BYTE *)js, L"SHA-256" };
        WA_CP cp_es = { 1, L"public-key", -7 };
        WA_CP cp_un = { 1, L"public-key", -999 };
        WA_CPS cps0 = { 0, NULL };
        WA_CPS cps_es = { 1, &cp_es };
        WA_CPS cps_un = { 1, &cp_un };
        void *att = (void *)(uintptr_t)0xdead;

        CHECK(pMk(NULL, &rp, &u, &cps0, &cd, NULL, &att) == (HRESULT)0x80090027u && att == NULL, "MakeCred cParams=0 -> NTE_INVALID_PARAMETER");
        WA_CD bad_cd = { 1, 0, NULL, L"SHA-256" };
        CHECK(pMk(NULL, &rp, &u, &cps_es, &bad_cd, NULL, &att) == (HRESULT)0x80090027u, "MakeCred empty cd -> NTE_INVALID_PARAMETER");
        DWORD bad_ver = 99;
        CHECK(pMk(NULL, &rp, &u, &cps_es, &cd, &bad_ver, &att) == (HRESULT)0x80090027u, "MakeCred bad opts ver -> NTE_INVALID_PARAMETER");
        CHECK(pMk(GetDesktopWindow(), &rp, &u, &cps_un, &cd, NULL, &att) == (HRESULT)0x80090029u, "MakeCred unsupported alg -> NTE_NOT_SUPPORTED");
        CHECK(pGa(NULL, NULL, &cd, NULL, &att) == (HRESULT)0x80090027u, "GetAssertion NULL rpId -> NTE_INVALID_PARAMETER");
        CHECK(pGa(NULL, L"example.com", &bad_cd, NULL, &att) == (HRESULT)0x80090027u, "GetAssertion empty cd -> NTE_INVALID_PARAMETER");
    }
    FreeLibrary(h);
}

/* ================================================================== 9. shfileinfo.cpp */
static void test_shfileinfo(void)
{
    SHFILEINFOW sfi;
    memset(&sfi, 0xA5, sizeof sfi);
    CHECK(SHGetFileInfoW(L"mydir", FILE_ATTRIBUTE_DIRECTORY, &sfi, sizeof sfi,
                         SHGFI_USEFILEATTRIBUTES | SHGFI_ATTRIBUTES) == 1 && sfi.dwAttributes == 0,
          "USEFILEATTRIBUTES|ATTRIBUTES dir -> 0 (got 0x%lx)", (unsigned long)sfi.dwAttributes);

    memset(&sfi, 0xA5, sizeof sfi);
    CHECK(SHGetFileInfoW(L"foo.txt", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof sfi,
                         SHGFI_USEFILEATTRIBUTES | SHGFI_ATTRIBUTES) == 1 && sfi.dwAttributes == 0,
          "USEFILEATTRIBUTES|ATTRIBUTES file -> 0");

    /* S132-WO-64 preserved: with SHGFI_ATTR_SPECIFIED, maps FILE_ATTRIBUTE_* */
    memset(&sfi, 0, sizeof sfi);
    sfi.dwAttributes = SFGAO_READONLY | SFGAO_FOLDER;
    CHECK(SHGetFileInfoW(L"foo.txt", FILE_ATTRIBUTE_READONLY, &sfi, sizeof sfi,
                         SHGFI_USEFILEATTRIBUTES | SHGFI_ATTRIBUTES | SHGFI_ATTR_SPECIFIED) == 1 &&
          sfi.dwAttributes == SFGAO_READONLY,
          "USEFILEATTRIBUTES|ATTRIBUTES|ATTR_SPECIFIED -> SFGAO_READONLY (got 0x%lx)", (unsigned long)sfi.dwAttributes);

    /* Happy path: real directory on disk returns SFGAO_FOLDER */
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    memset(&sfi, 0, sizeof sfi);
    CHECK(SHGetFileInfoW(tmp, 0, &sfi, sizeof sfi, SHGFI_ATTRIBUTES) == 1 && (sfi.dwAttributes & SFGAO_FOLDER) != 0,
          "real dir SHGFI_ATTRIBUTES has SFGAO_FOLDER");
}

/* ================================================================== 10. gdi_blit.cpp */
static HBITMAP make_dib32(int w, int h, uint32_t **out_px)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (out_px) *out_px = (uint32_t *)bits;
    return bm;
}

static void test_plgblt(void)
{
    HDC sdc = CreateCompatibleDC(NULL), ddc = CreateCompatibleDC(NULL);
    uint32_t *spx = NULL, *dpx = NULL;
    HBITMAP sbm = make_dib32(16, 16, &spx), dbm = make_dib32(48, 48, &dpx);
    CHECK(sdc && ddc && sbm && dbm && spx && dpx, "PlgBlt setup");
    if (!sdc || !ddc || !sbm || !dbm || !spx || !dpx) return;
    HGDIOBJ os = SelectObject(sdc, sbm), od = SelectObject(ddc, dbm);
    for (int y = 0; y < 16; y++)
        for (int x = 0; x < 16; x++)
            spx[y * 16 + x] = (x < 8) ? 0x00FF0000u : 0x0000FF00u;

    BYTE mbits[32];
    for (int y = 0; y < 16; y++) { mbits[y * 2] = 0xFF; mbits[y * 2 + 1] = 0x00; }
    HBITMAP mask = CreateBitmap(16, 16, 1, 1, mbits);
    POINT rot90[3] = { { 32, 8 }, { 32, 24 }, { 16, 8 } };

    /* Happy path: 1-bpp mask works */
    for (int i = 0; i < 48 * 48; i++) dpx[i] = 0x00445566u;
    CHECK(PlgBlt(ddc, rot90, sdc, 0, 0, 16, 16, mask, 0, 0), "PlgBlt 1bpp mask ok");
    CHECK((dpx[12 * 48 + 28] & 0xFFFFFFu) == 0xFF0000u && (dpx[20 * 48 + 28] & 0xFFFFFFu) == 0x445566u, "PlgBlt mask pixels");

    /* Happy path: neg width WITHOUT mask succeeds & mirrors */
    for (int i = 0; i < 48 * 48; i++) dpx[i] = 0x00112233u;
    CHECK(PlgBlt(ddc, rot90, sdc, 16, 0, -16, 16, NULL, 0, 0), "PlgBlt neg w w/o mask ok");
    CHECK((dpx[12 * 48 + 28] & 0xFFFFFFu) == 0x00FF00u && (dpx[20 * 48 + 28] & 0xFFFFFFu) == 0xFF0000u, "PlgBlt neg w mirrored");

    /* Wave F2 #4: bad/non-1bpp mask -> GLE = ERROR_INVALID_HANDLE (6), takes precedence over neg w */
    SetLastError(0);
    CHECK(!PlgBlt(ddc, rot90, sdc, 0, 0, 16, 16, sbm, 0, 0) && GetLastError() == ERROR_INVALID_HANDLE,
          "PlgBlt 32bpp mask -> GLE=6 (got %lu)", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!PlgBlt(ddc, rot90, sdc, 12, 0, -12, 12, sbm, 0, 0) && GetLastError() == ERROR_INVALID_HANDLE,
          "PlgBlt 32bpp mask + neg w -> GLE=6 (got %lu)", (unsigned long)GetLastError());

    /* Wave F2 #5: neg src width or height with valid 1-bpp mask -> GLE = ERROR_INVALID_PARAMETER (87) */
    SetLastError(0);
    CHECK(!PlgBlt(ddc, rot90, sdc, 12, 0, -12, 12, mask, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "PlgBlt neg w + 1bpp mask -> GLE=87 (got %lu)", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!PlgBlt(ddc, rot90, sdc, 0, 12, 12, -12, mask, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "PlgBlt neg h + 1bpp mask -> GLE=87 (got %lu)", (unsigned long)GetLastError());

    DeleteObject(mask);
    SelectObject(sdc, os); SelectObject(ddc, od);
    DeleteObject(sbm); DeleteObject(dbm);
    DeleteDC(sdc); DeleteDC(ddc);
}

/* ================================================================== 11. metafile.cpp */
static void build_test_emf(BYTE *buf, WORD sHandles)
{
    memset(buf, 0, 120);
    wr32_le(buf + 0, 1);           /* EMR_HEADER */
    wr32_le(buf + 4, 100);
    wr32_le(buf + 16, 80); wr32_le(buf + 20, 60);
    wr32_le(buf + 32, 2540); wr32_le(buf + 36, 1270);
    wr32_le(buf + 40, 0x464D4520u); /* " EMF" */
    wr32_le(buf + 44, 0x10000u);
    wr32_le(buf + 48, 120);
    wr32_le(buf + 52, 2);
    buf[56] = (BYTE)(sHandles & 0xFFu);
    buf[57] = (BYTE)(sHandles >> 8);
    wr32_le(buf + 72, 1920); wr32_le(buf + 76, 1080);
    wr32_le(buf + 80, 508);  wr32_le(buf + 84, 286);
    wr32_le(buf + 100, 14);        /* EMR_EOF */
    wr32_le(buf + 104, 20);
    wr32_le(buf + 112, 16);        /* offPalEntries */
    wr32_le(buf + 116, 20);
}

static void test_metafile_emf(void)
{
    BYTE bad_emf[120], ok_emf[120];
    build_test_emf(bad_emf, 0);
    build_test_emf(ok_emf, 1);

    /* Wave F2 #6: sHandles == 0 rejected; sHandles == 1 accepted */
    CHECK(SetEnhMetaFileBits(sizeof bad_emf, bad_emf) == NULL, "SetEnhMetaFileBits(sHandles=0) -> NULL");
    HENHMETAFILE hemf = SetEnhMetaFileBits(sizeof ok_emf, ok_emf);
    CHECK(hemf != NULL, "SetEnhMetaFileBits(sHandles=1) -> valid");
    if (hemf) {
        ENHMETAHEADER eh;
        memset(&eh, 0, sizeof eh);
        CHECK(GetEnhMetaFileHeader(hemf, sizeof eh, &eh) >= 88 && eh.nHandles == 1, "GetEnhMetaFileHeader nHandles=1");
        DeleteEnhMetaFile(hemf);
    }

    /* GdipCreateMetafileFromStream rejects sHandles == 0 and accepts sHandles == 1 */
    HMODULE hgp = LoadLibraryW(L"gdiplus.dll");
    if (hgp) {
        typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GpIn;
        typedef int (WINAPI *fn_su)(ULONG_PTR *, const GpIn *, void *);
        typedef void (WINAPI *fn_sd)(ULONG_PTR);
        typedef int (WINAPI *fn_mf)(IStream *, void **);
        typedef int (WINAPI *fn_disp)(void *);
        fn_su pSu = (fn_su)GetProcAddress(hgp, "GdiplusStartup");
        fn_sd pSd = (fn_sd)GetProcAddress(hgp, "GdiplusShutdown");
        fn_mf pMf = (fn_mf)GetProcAddress(hgp, "GdipCreateMetafileFromStream");
        fn_disp pDisp = (fn_disp)GetProcAddress(hgp, "GdipDisposeImage");
        if (pSu && pSd && pMf && pDisp) {
            ULONG_PTR tok = 0;
            GpIn in = { 1, NULL, FALSE, FALSE };
            if (pSu(&tok, &in, NULL) == 0) {
                IStream *s0 = NULL, *s1 = NULL;
                if (CreateStreamOnHGlobal(NULL, TRUE, &s0) == S_OK && s0) {
                    ULONG wr = 0; LARGE_INTEGER z = { 0 };
                    IStream_Write(s0, bad_emf, sizeof bad_emf, &wr);
                    IStream_Seek(s0, z, STREAM_SEEK_SET, NULL);
                    void *img = NULL;
                    int st = pMf(s0, &img);
                    CHECK(st != 0 && img == NULL, "GdipCreateMetafileFromStream(sHandles=0) rejected st=%d", st);
                    if (img) pDisp(img);
                    IStream_Release(s0);
                }
                if (CreateStreamOnHGlobal(NULL, TRUE, &s1) == S_OK && s1) {
                    ULONG wr = 0; LARGE_INTEGER z = { 0 };
                    IStream_Write(s1, ok_emf, sizeof ok_emf, &wr);
                    IStream_Seek(s1, z, STREAM_SEEK_SET, NULL);
                    void *img = NULL;
                    int st = pMf(s1, &img);
                    CHECK(st == 0 && img != NULL, "GdipCreateMetafileFromStream(sHandles=1) accepted st=%d", st);
                    if (img) pDisp(img);
                    IStream_Release(s1);
                }
                pSd(tok);
            }
        }
        FreeLibrary(hgp);
    }

    /* End-to-end record -> GetEnhMetaFileBits -> SetEnhMetaFileBits roundtrip */
    HDC rec = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHECK(rec != NULL, "CreateEnhMetaFileW");
    if (rec) {
        Rectangle(rec, 0, 0, 16, 16);
        HENHMETAFILE e1 = CloseEnhMetaFile(rec);
        CHECK(e1 != NULL, "CloseEnhMetaFile");
        if (e1) {
            UINT n = GetEnhMetaFileBits(e1, 0, NULL);
            BYTE *b = (BYTE *)malloc(n ? n : 1u);
            CHECK(b && GetEnhMetaFileBits(e1, n, b) == n, "GetEnhMetaFileBits");
            HENHMETAFILE e2 = SetEnhMetaFileBits(n, b);
            CHECK(e2 != NULL, "SetEnhMetaFileBits roundtrip");
            if (e2) DeleteEnhMetaFile(e2);
            free(b);
            DeleteEnhMetaFile(e1);
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr) || hr == S_FALSE, "CoInitializeEx");

    test_comsvcs();
    test_dinput();
    test_opcservices();
    test_rometadata();
    test_propset();
    test_atl();
    test_p123_com();
    test_webauthn();
    test_shfileinfo();
    test_plgblt();
    test_metafile_emf();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_S150_W23_F2_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_S150_W23_F2_1440 OK\n");
    return 0;
}
