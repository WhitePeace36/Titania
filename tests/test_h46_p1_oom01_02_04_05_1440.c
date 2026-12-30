#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. ole32_storage (H46-OOM-02): live_storages rehash past 1->13->29->59 ---- */
static void test_ole32_storage(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "LoadLibrary(ole32)");
    if (!ole) return;
    typedef HRESULT (WINAPI *pfn_CreateILB)(HGLOBAL, BOOL, void **);
    typedef HRESULT (WINAPI *pfn_StgCreateOnILB)(void *, DWORD, DWORD, void **);
    pfn_CreateILB pCreateILB = (pfn_CreateILB)GetProcAddress(ole, "CreateILockBytesOnHGlobal");
    pfn_StgCreateOnILB pStgCreate = (pfn_StgCreateOnILB)GetProcAddress(ole, "StgCreateDocfileOnILockBytes");
    CHECK(pCreateILB && pStgCreate, "ole32 storage procs");
    if (!pCreateILB || !pStgCreate) return;

    enum { N = 40 };
    void *ilbs[N] = { 0 };
    void *stgs[N] = { 0 };
    const DWORD mode = 0x00001012u; /* STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE */
    int created = 0;
    for (int i = 0; i < N; i++) {
        HRESULT hr = pCreateILB(NULL, TRUE, &ilbs[i]);
        if (hr != S_OK || !ilbs[i]) break;
        hr = pStgCreate(ilbs[i], mode, 0, &stgs[i]);
        if (hr != S_OK || !stgs[i]) break;
        created++;
    }
    CHECK(created == N, "ole32 live_storages created %d/%d", created, N);
    for (int i = 0; i < N; i++) {
        if (stgs[i]) {
            typedef ULONG (WINAPI *pfn_Rel)(void *);
            pfn_Rel rel = ((pfn_Rel **)(stgs[i]))[0][2];
            rel(stgs[i]);
        }
        if (ilbs[i]) {
            typedef ULONG (WINAPI *pfn_Rel)(void *);
            pfn_Rel rel = ((pfn_Rel **)(ilbs[i]))[0][2];
            rel(ilbs[i]);
        }
    }
}

/* ---- 2. webservices_channel (H46-OOM-01): WsAbandonCall empty bc==1 -> 13 -> 29 -> 59 ---- */
static void test_webservices_channel(void)
{
    HMODULE ws = LoadLibraryA("webservices.dll");
    CHECK(ws != NULL, "LoadLibrary(webservices)");
    if (!ws) return;
    typedef HRESULT (WINAPI *pfn_CreateProxy)(DWORD, DWORD, const void *, const void *, ULONG, const void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *pfn_Abandon)(void *, ULONG, void *);
    typedef void (WINAPI *pfn_FreeProxy)(void *);
    pfn_CreateProxy pCreate = (pfn_CreateProxy)GetProcAddress(ws, "WsCreateServiceProxy");
    pfn_Abandon pAbandon = (pfn_Abandon)GetProcAddress(ws, "WsAbandonCall");
    pfn_FreeProxy pFree = (pfn_FreeProxy)GetProcAddress(ws, "WsFreeServiceProxy");
    CHECK(pCreate && pAbandon && pFree, "webservices proxy procs");
    if (!pCreate || !pAbandon || !pFree) return;

    void *proxy = NULL;
    /* WS_CHANNEL_TYPE_REQUEST (0x08), WS_HTTP_CHANNEL_BINDING (0) */
    HRESULT hr = pCreate(0x08, 0, NULL, NULL, 0, NULL, 0, &proxy, NULL);
    CHECK(hr == S_OK && proxy != NULL, "WsCreateServiceProxy hr=0x%08lx", (unsigned long)hr);
    if (proxy) {
        int ok = 0;
        for (ULONG id = 1; id <= 40; id++) {
            if (pAbandon(proxy, id, NULL) == S_OK) ok++;
        }
        CHECK(ok == 40, "WsAbandonCall 40 distinct calls ok=%d", ok);
        CHECK(pAbandon(proxy, 1, NULL) == S_OK, "WsAbandonCall duplicate idempotent");
        pFree(proxy);
    }
}

/* ---- 3. netapi32 + netapi32_ext (H46-OOM-04): deque chunk + map growth ---- */
typedef struct {
    DWORD time;
    DWORD last_flags;
    DWORD offset;
    DWORD rec_offset;
} HLOG_T;

static void test_netapi32(void)
{
    HMODULE net = LoadLibraryA("netapi32.dll");
    CHECK(net != NULL, "LoadLibrary(netapi32)");
    if (!net) return;
    typedef DWORD (WINAPI *pfn_NetAuditWrite)(DWORD, LPBYTE, DWORD, LPCWSTR, LPBYTE);
    typedef DWORD (WINAPI *pfn_NetAuditRead)(LPCWSTR, LPCWSTR, HLOG_T *, DWORD, LPDWORD, DWORD, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD);
    typedef DWORD (WINAPI *pfn_NetErrorLogWrite)(LPBYTE, DWORD, LPCWSTR, LPBYTE, DWORD, LPBYTE, DWORD, LPBYTE);
    typedef DWORD (WINAPI *pfn_NetErrorLogRead)(LPCWSTR, LPWSTR, HLOG_T *, DWORD, LPDWORD, DWORD, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD);
    typedef DWORD (WINAPI *pfn_NetUserEnum)(LPCWSTR, DWORD, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, LPDWORD);
    typedef DWORD (WINAPI *pfn_NetApiBufferFree)(LPVOID);

    pfn_NetAuditWrite pAW = (pfn_NetAuditWrite)GetProcAddress(net, "NetAuditWrite");
    pfn_NetAuditRead pAR = (pfn_NetAuditRead)GetProcAddress(net, "NetAuditRead");
    pfn_NetErrorLogWrite pEW = (pfn_NetErrorLogWrite)GetProcAddress(net, "NetErrorLogWrite");
    pfn_NetErrorLogRead pER = (pfn_NetErrorLogRead)GetProcAddress(net, "NetErrorLogRead");
    pfn_NetUserEnum pUE = (pfn_NetUserEnum)GetProcAddress(net, "NetUserEnum");
    pfn_NetApiBufferFree pFree = (pfn_NetApiBufferFree)GetProcAddress(net, "NetApiBufferFree");
    CHECK(pAW && pAR && pEW && pER && pUE && pFree, "netapi32 procs");
    if (!pAW || !pAR || !pEW || !pER || !pUE || !pFree) return;

    BYTE payload[24] = { 1, 2, 3, 4 };
    int aw_ok = 0, ew_ok = 0;
    for (int i = 0; i < 80; i++) {
        payload[0] = (BYTE)i;
        if (pAW(1u, payload, sizeof(payload), L"H46AuditSvc", NULL) == 0) aw_ok++;
        if (pEW(NULL, 100u + (DWORD)i, L"H46ErrComp", payload, sizeof(payload), NULL, 0, NULL) == 0) ew_ok++;
    }
    CHECK(aw_ok == 80, "NetAuditWrite 80 entries ok=%d", aw_ok);
    CHECK(ew_ok == 80, "NetErrorLogWrite 80 entries ok=%d", ew_ok);

    HLOG_T hlog = { 0, 0, 0, 0 };
    LPBYTE buf = NULL;
    DWORD bread = 0, btot = 0;
    DWORD rc = pAR(NULL, L"H46AuditSvc", &hlog, 0, NULL, 0, 0, &buf, 0xFFFFFFFFu, &bread, &btot);
    CHECK(rc == 0 && bread > 0 && buf != NULL, "NetAuditRead rc=%lu bread=%lu", (unsigned long)rc, (unsigned long)bread);
    if (buf) { pFree(buf); buf = NULL; }

    memset(&hlog, 0, sizeof(hlog));
    bread = btot = 0;
    rc = pER(NULL, NULL, &hlog, 0, NULL, 0, 0, &buf, 0xFFFFFFFFu, &bread, &btot);
    CHECK(rc == 0 && bread > 0 && buf != NULL, "NetErrorLogRead rc=%lu bread=%lu", (unsigned long)rc, (unsigned long)bread);
    if (buf) { pFree(buf); buf = NULL; }

    /* Exercise g_net_resume deque in netapi32.cpp across >512B chunk growth */
    int more_ok = 0;
    for (int step = 0; step < 25; step++) {
        DWORD resume = 0, read = 0, total = 0;
        buf = NULL;
        rc = pUE(NULL, 0, 0, &buf, 64, &read, &total, &resume);
        if (buf) pFree(buf);
        if (rc == 0 || rc == 234 /* ERROR_MORE_DATA */) more_ok++;
    }
    CHECK(more_ok == 25, "NetUserEnum resume deque growth %d/25", more_ok);
}

/* ---- 4. imm (H46-OOM-04): imm32 context lifecycle ---- */
static void test_imm(void)
{
    HMODULE imm = LoadLibraryA("imm32.dll");
    CHECK(imm != NULL, "LoadLibrary(imm32)");
    if (!imm) return;
    typedef HANDLE (WINAPI *pfn_ImmCreateContext)(void);
    typedef BOOL (WINAPI *pfn_ImmDestroyContext)(HANDLE);
    pfn_ImmCreateContext pCreate = (pfn_ImmCreateContext)GetProcAddress(imm, "ImmCreateContext");
    pfn_ImmDestroyContext pDestroy = (pfn_ImmDestroyContext)GetProcAddress(imm, "ImmDestroyContext");
    CHECK(pCreate && pDestroy, "imm32 procs");
    if (!pCreate || !pDestroy) return;

    int ok = 0;
    for (int i = 0; i < 16; i++) {
        HANDLE c = pCreate();
        if (c && pDestroy(c)) ok++;
    }
    CHECK(ok == 16, "imm32 create/destroy %d/16", ok);
}

/* ---- 5. dxcore (H46-OOM-05): dual-map adapters & notifications combined probe ---- */
static const GUID kIID_DXCoreFactory = { 0x78ee5945, 0xc36e, 0x4b13, { 0xa6, 0x69, 0x00, 0x5d, 0xd1, 0x1c, 0x0f, 0x06 } };
static const GUID kIID_DXCoreList    = { 0x526c7776, 0x40e9, 0x459b, { 0xb7, 0x11, 0xf3, 0x2a, 0xd7, 0x6d, 0xfc, 0x28 } };
static const GUID kIID_DXCoreAdapter = { 0xf0db4c7f, 0xfe5a, 0x42a2, { 0xbd, 0x62, 0xf2, 0xa6, 0xcf, 0x6f, 0xc8, 0x3e } };
static const GUID kDXCoreAttrD3D12   = { 0x0c9ece4d, 0x2f6e, 0x4f01, { 0x8c, 0x96, 0xe8, 0x9e, 0x33, 0x1b, 0x47, 0xb1 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateAdapterList)(void *, uint32_t, const GUID *, const GUID *, void **);
    HRESULT (WINAPI *GetAdapterByLuid)(void *, const void *, const GUID *, void **);
    BOOL    (WINAPI *IsNotificationTypeSupported)(void *, uint32_t);
    HRESULT (WINAPI *RegisterEventNotification)(void *, void *, uint32_t, void *, void *, uint32_t *);
    HRESULT (WINAPI *UnregisterEventNotification)(void *, uint32_t);
} DXCoreFacVtbl;

typedef struct {
    HRESULT  (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG    (WINAPI *AddRef)(void *);
    ULONG    (WINAPI *Release)(void *);
    HRESULT  (WINAPI *GetAdapter)(void *, uint32_t, const GUID *, void **);
    uint32_t (WINAPI *GetAdapterCount)(void *);
} DXCoreListVtbl;

static void WINAPI dummy_dxcore_cb(uint32_t type, void *obj, void *ctx)
{
    (void)type; (void)obj; (void)ctx;
}

static void test_dxcore(void)
{
    HMODULE dx = LoadLibraryA("dxcore.dll");
    CHECK(dx != NULL, "LoadLibrary(dxcore)");
    if (!dx) return;
    typedef HRESULT (WINAPI *pfn_CreateFac)(const GUID *, void **);
    pfn_CreateFac pFac = (pfn_CreateFac)GetProcAddress(dx, "DXCoreCreateAdapterFactory");
    CHECK(pFac != NULL, "DXCoreCreateAdapterFactory proc");
    if (!pFac) return;

    void *fac = NULL;
    HRESULT hr = pFac(&kIID_DXCoreFactory, &fac);
    CHECK(hr == S_OK && fac != NULL, "DXCoreCreateAdapterFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;
    DXCoreFacVtbl *fv = *(DXCoreFacVtbl **)fac;

    void *list = NULL;
    hr = fv->CreateAdapterList(fac, 1, &kDXCoreAttrD3D12, &kIID_DXCoreList, &list);
    CHECK(hr == S_OK && list != NULL, "CreateAdapterList hr=0x%08lx", (unsigned long)hr);
    if (list) {
        DXCoreListVtbl *lv = *(DXCoreListVtbl **)list;
        uint32_t cnt = lv->GetAdapterCount(list);
        CHECK(cnt >= 1, "GetAdapterCount=%u", cnt);

        /* Register 32 AdapterListStale notifications on list to exercise combined probe + rehash */
        uint32_t cookies[32] = { 0 };
        int reg_ok = 0;
        for (int i = 0; i < 32; i++) {
            if (fv->RegisterEventNotification(fac, list, 0 /* AdapterListStale */, (void *)dummy_dxcore_cb, NULL, &cookies[i]) == S_OK && cookies[i] != 0)
                reg_ok++;
        }
        CHECK(reg_ok == 32, "DXCore RegisterEventNotification(list) %d/32", reg_ok);
        for (int i = 0; i < 32; i++) {
            if (cookies[i]) CHECK(fv->UnregisterEventNotification(fac, cookies[i]) == S_OK, "UnregisterEventNotification(%u)", cookies[i]);
        }

        if (cnt >= 1) {
            void *ad = NULL;
            hr = lv->GetAdapter(list, 0, &kIID_DXCoreAdapter, &ad);
            CHECK(hr == S_OK && ad != NULL, "GetAdapter(0) hr=0x%08lx", (unsigned long)hr);
            if (ad) {
                uint32_t ac = 0;
                hr = fv->RegisterEventNotification(fac, ad, 2 /* AdapterBudgetChange */, (void *)dummy_dxcore_cb, NULL, &ac);
                CHECK(hr == S_OK && ac != 0, "RegisterEventNotification(adapter) hr=0x%08lx", (unsigned long)hr);
                if (ac) CHECK(fv->UnregisterEventNotification(fac, ac) == S_OK, "UnregisterEventNotification(adapter)");
                (*(DXCoreListVtbl **)ad)->Release(ad);
            }
        }
        lv->Release(list);
    }
    fv->Release(fac);
}

/* ---- 6. mscms (H46-OOM-05): ColorCplSaveAssociationList + Overwrite dual-map probes ---- */
static void test_mscms(void)
{
    HMODULE cms = LoadLibraryA("mscms.dll");
    CHECK(cms != NULL, "LoadLibrary(mscms)");
    if (!cms) return;
    typedef HRESULT (WINAPI *pfn_Load)(DWORD, LPCWSTR, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *pfn_Save)(DWORD, LPCWSTR, DWORD, DWORD, void *);
    typedef HRESULT (WINAPI *pfn_Overwrite)(LPCWSTR, DWORD);
    pfn_Load pLoad = (pfn_Load)GetProcAddress(cms, "ColorCplLoadAssociationList");
    pfn_Save pSave = (pfn_Save)GetProcAddress(cms, "ColorCplSaveAssociationList");
    pfn_Overwrite pOver = (pfn_Overwrite)GetProcAddress(cms, "ColorCplOverwritePerUserAssociationList");
    CHECK(pLoad && pSave && pOver, "mscms ColorCpl procs");
    if (!pLoad || !pSave || !pOver) return;

    int save_ok = 0, over_ok = 0;
    for (int i = 0; i < 25; i++) {
        WCHAR dev[64];
        wsprintfW(dev, L"DISPLAY_H46_%02d", i);
        void *lst = NULL;
        HRESULT hr = pLoad(0, dev, 0, 0, &lst);
        if (hr == S_OK && lst) {
            if (pSave(0, dev, 0, 0, lst) == S_OK) save_ok++;
            if (pOver(dev, 0) == S_OK) over_ok++;
        }
    }
    CHECK(save_ok == 25, "ColorCplSaveAssociationList %d/25", save_ok);
    CHECK(over_ok == 25, "ColorCplOverwritePerUserAssociationList %d/25", over_ok);
}

/* ---- 7. wininet (H46-OOM-05): g_cache_containers combined init probe ---- */
static void test_wininet(void)
{
    HMODULE inet = LoadLibraryA("wininet.dll");
    CHECK(inet != NULL, "LoadLibrary(wininet)");
    if (!inet) return;
    typedef HANDLE (WINAPI *pfn_FindFirst)(DWORD *, void *, DWORD *, DWORD);
    typedef BOOL (WINAPI *pfn_FindClose)(HANDLE);
    pfn_FindFirst pFF = (pfn_FindFirst)GetProcAddress(inet, "FindFirstUrlCacheContainerA");
    pfn_FindClose pFC = (pfn_FindClose)GetProcAddress(inet, "FindCloseUrlCache");
    CHECK(pFF && pFC, "wininet cache container procs");
    if (!pFF || !pFC) return;

    DWORD mod = 0, cb = 4096;
    BYTE buf[4096];
    HANDLE h = pFF(&mod, buf, &cb, 0);
    CHECK(h != NULL, "FindFirstUrlCacheContainerA h=%p gle=%lu", h, (unsigned long)GetLastError());
    if (h) CHECK(pFC(h), "FindCloseUrlCache");
}

/* ---- 8. comctl32 (H46-OOM-05): TaskDialogIndirect combined b_vec + r_vec probe ---- */
static volatile int g_td_fired = 0;
static HRESULT CALLBACK td_h46_cb(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, LONG_PTR ref)
{
    (void)wp; (void)lp; (void)ref;
    if (msg == TDN_CREATED) {
        g_td_fired = 1;
        SendMessageW(hwnd, WM_USER + 102 /* TDM_CLICK_BUTTON */, 1001, 0);
    }
    return S_OK;
}

static void test_comctl32(void)
{
    static const char xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "<assemblyIdentity type=\"win32\" name=\"Titania.H46OOM.CC6\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
        "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
        "</dependentAssembly></dependency></assembly>\n";
    char td[MAX_PATH], mpath[MAX_PATH + 32];
    GetTempPathA(MAX_PATH, td);
    snprintf(mpath, sizeof(mpath), "%sh46_oom_cc6_%lu.manifest", td, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, xml, (DWORD)(sizeof(xml) - 1), &wr, NULL);
        CloseHandle(hf);
    }
    ACTCTXA act;
    memset(&act, 0, sizeof(act));
    act.cbSize = sizeof(act);
    act.lpSource = mpath;
    ULONG_PTR cookie = 0;
    HANDLE hctx = CreateActCtxA(&act);
    if (hctx != INVALID_HANDLE_VALUE) ActivateActCtx(hctx, &cookie);

    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "LoadLibrary(comctl32)");
    if (cc) {
        typedef HRESULT (WINAPI *pfn_TDI)(const TASKDIALOGCONFIG *, int *, int *, BOOL *);
        pfn_TDI pTdi = (pfn_TDI)GetProcAddress(cc, "TaskDialogIndirect");
        CHECK(pTdi != NULL, "TaskDialogIndirect proc");
        if (pTdi) {
            static const TASKDIALOG_BUTTON btns[4] = {
                { 1001, L"B1" }, { 1002, L"B2" }, { 1003, L"B3" }, { 1004, L"B4" },
            };
            static const TASKDIALOG_BUTTON radios[3] = {
                { 2001, L"R1" }, { 2002, L"R2" }, { 2003, L"R3" },
            };
            TASKDIALOGCONFIG cfg;
            memset(&cfg, 0, sizeof(cfg));
            cfg.cbSize = sizeof(cfg);
            cfg.pszWindowTitle = L"H46";
            cfg.pszContent = L"combined probe";
            cfg.cButtons = 4;
            cfg.pButtons = btns;
            cfg.cRadioButtons = 3;
            cfg.pRadioButtons = radios;
            cfg.nDefaultRadioButton = 2002;
            cfg.pfCallback = td_h46_cb;

            int btn = 0, radio = 0;
            g_td_fired = 0;
            HRESULT hr = pTdi(&cfg, &btn, &radio, NULL);
            CHECK(hr == S_OK && btn == 1001 && radio == 2002 && g_td_fired == 1,
                  "TaskDialogIndirect hr=0x%08lx btn=%d radio=%d fired=%d",
                  (unsigned long)hr, btn, radio, g_td_fired);

            /* Huge cButtons overflow must fail cleanly without aborting */
            TASKDIALOGCONFIG bad = cfg;
            bad.cButtons = 0xFFFFFFFFu;
            bad.pfCallback = NULL;
            hr = pTdi(&bad, &btn, NULL, NULL);
            CHECK(FAILED(hr), "TaskDialogIndirect overflow cButtons rejected hr=0x%08lx", (unsigned long)hr);
        }
    }
    if (hctx != INVALID_HANDLE_VALUE) {
        DeactivateActCtx(0, cookie);
        ReleaseActCtx(hctx);
    }
    DeleteFileA(mpath);
}

/* ---- 9. iphlpapi + ncrypt + process_thread (H46-OOM-01/02) ---- */
static void test_icmp_ncrypt_prio(void)
{
    /* process_thread.cpp: SetThreadPriorityBoost on empty thread_boost_map (bc==1) */
    BOOL boost = FALSE;
    CHECK(SetThreadPriorityBoost(GetCurrentThread(), TRUE), "SetThreadPriorityBoost(TRUE)");
    CHECK(GetThreadPriorityBoost(GetCurrentThread(), &boost) && boost == TRUE, "GetThreadPriorityBoost==TRUE");
    CHECK(SetThreadPriorityBoost(GetCurrentThread(), FALSE), "SetThreadPriorityBoost(FALSE)");

    /* iphlpapi.cpp: 35 IcmpCreateFile handles crossing 1->13->29->59 */
    HMODULE iph = LoadLibraryA("iphlpapi.dll");
    if (iph) {
        typedef HANDLE (WINAPI *pfn_IcmpCreate)(void);
        typedef BOOL (WINAPI *pfn_IcmpClose)(HANDLE);
        pfn_IcmpCreate pC = (pfn_IcmpCreate)GetProcAddress(iph, "IcmpCreateFile");
        pfn_IcmpClose pCl = (pfn_IcmpClose)GetProcAddress(iph, "IcmpCloseHandle");
        CHECK(pC && pCl, "iphlpapi Icmp procs");
        if (pC && pCl) {
            HANDLE hs[35];
            int ok = 0;
            for (int i = 0; i < 35; i++) {
                hs[i] = pC();
                if (hs[i] && hs[i] != INVALID_HANDLE_VALUE) ok++;
            }
            CHECK(ok == 35, "IcmpCreateFile 35 handles ok=%d", ok);
            for (int i = 0; i < 35; i++) {
                if (hs[i] && hs[i] != INVALID_HANDLE_VALUE) CHECK(pCl(hs[i]), "IcmpCloseHandle(%d)", i);
            }
        }
    }

    /* crypto_ncrypt.inc: 35 NCryptRegisterProtectionDescriptorName entries crossing 1->13->29->59 */
    HMODULE ncr = LoadLibraryA("ncrypt.dll");
    if (ncr) {
        typedef LONG (WINAPI *pfn_Reg)(LPCWSTR, LPCWSTR, DWORD);
        typedef LONG (WINAPI *pfn_Qry)(LPCWSTR, LPWSTR, SIZE_T *, DWORD);
        pfn_Reg pReg = (pfn_Reg)GetProcAddress(ncr, "NCryptRegisterProtectionDescriptorName");
        pfn_Qry pQry = (pfn_Qry)GetProcAddress(ncr, "NCryptQueryProtectionDescriptorName");
        CHECK(pReg && pQry, "ncrypt descriptor procs");
        if (pReg && pQry) {
            int ok = 0;
            for (int i = 0; i < 35; i++) {
                WCHAR nm[48], ds[64];
                wsprintfW(nm, L"H46_DESC_%02d", i);
                wsprintfW(ds, L"LOCAL=user_%02d", i);
                if (pReg(nm, ds, 0) == 0) ok++;
            }
            CHECK(ok == 35, "NCryptRegisterProtectionDescriptorName %d/35", ok);
            SIZE_T cch = 0;
            CHECK(pQry(L"H46_DESC_34", NULL, &cch, 0) == 0 && cch > 0, "NCryptQueryProtectionDescriptorName");
            for (int i = 0; i < 35; i++) {
                WCHAR nm[48];
                wsprintfW(nm, L"H46_DESC_%02d", i);
                pReg(nm, NULL, 0);
            }
        }
    }
}

int main(void)
{
    test_ole32_storage();
    test_webservices_channel();
    test_netapi32();
    test_imm();
    test_dxcore();
    test_mscms();
    test_wininet();
    test_comctl32();
    test_icmp_ncrypt_prio();

    if (g_fails == 0) {
        printf("TEST_H46_P1_OOM01_02_04_05_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    fprintf(stderr, "TEST_H46_P1_OOM01_02_04_05_1440 FAILED (%d)\n", g_fails);
    return 1;
}
