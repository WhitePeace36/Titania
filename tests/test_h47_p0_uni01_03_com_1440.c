/*
 * Dual-arch regression test for Bug Hunt 47 P0/P1 & Bug Hunt 46 P1:
 *   1. H47-UNI-01 (src/util/com_box.h, src/mfsession.cpp, src/mfplay.cpp):
 *      - IMFTopologyNode::SetObject re-entrant Release() and SEH unwind safety
 *        via tt::ComBox<T> (update/null before release; zero UAF, zero double-Release).
 *      - MFPCreateMediaPlayer callback & effect ComBox/ComBoxPin/SelfPin lifecycle
 *        (clean release across Shutdown + Release without leak or double-Release).
 *   2. H47-UNI-03 (src/util/regf.h, src/nsi.cpp):
 *      - >64 KiB self-relative SECURITY_DESCRIPTOR (~96 KiB: DACL + SACL + Owner + Group)
 *        roundtrip via RegSetKeySecurity -> RegSaveKeyExW -> RegLoadKeyW -> RegGetKeySecurity.
 *      - NsiSetObjectSecurity / NsiObjectSecurity >64 KiB SD roundtrip up to TT_SD_MAX (0x20100)
 *        and clean rejection of TT_SD_MAX + 1.
 *   3. H46-COM-04 (src/marshal.cpp):
 *      - DispExMarshalProxy::InvokeEx ArgsCopyState ac_undo 3-deep chained-SEH re-arming
 *        across rgvarg + pvarRes tt_VariantClear (zero leak, zero double-Release).
 *   4. H46-COM-06 (src/usrmarshal.cpp, src/wbemdisp.cpp):
 *      - VARIANT_UserMarshal/Unmarshal VT_RECORD RecFieldPair SEH unwind safety.
 *      - wbemdisp VariantEnum::Next & Clone normal/RO-fault error paths and refcount balance.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <mfapi.h>
#include <mfidl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#define SEH_CODE_1 0xE0470001u
#define SEH_CODE_2 0xE0470002u
#define SEH_CODE_3 0xE0470003u

static jmp_buf g_seh_jmp;
static volatile LONG g_seh_armed = 0;
static volatile LONG g_seh_count = 0;
static volatile DWORD g_last_seh_code = 0;

static LONG CALLBACK h47_veh(PEXCEPTION_POINTERS ep)
{
    if (!ep || !ep->ExceptionRecord || !g_seh_armed) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == SEH_CODE_1 || code == SEH_CODE_2 || code == SEH_CODE_3) {
        g_last_seh_code = code;
        LONG step = InterlockedIncrement(&g_seh_count);
        longjmp(g_seh_jmp, (int)step);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static const GUID kIID_IUnknown_t    = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDispatch_t   = { 0x00020400, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IDispatchEx_t = { 0xA6EF9860, 0xC720, 0x11D0, { 0x93,0x37,0x00,0xA0,0xC9,0x0D,0xCA,0xA9 } };
static const GUID kIID_IEnumVARIANT_t = { 0x00020404, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

/* ============================================================================
 * 1. H47-UNI-01: mfsession.cpp & mfplay.cpp tt::ComBox<T> safety
 * ============================================================================ */

typedef struct ReentUnk ReentUnk;
struct ReentUnk {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG releases;
    IMFTopologyNode *reenter_node;
    IUnknown *reenter_replacement;
    DWORD seh_code;
};

static HRESULT STDMETHODCALLTYPE runk_qi(IUnknown *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown_t)) {
        InterlockedIncrement(&((ReentUnk *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE runk_addref(IUnknown *self)
{
    return (ULONG)InterlockedIncrement(&((ReentUnk *)self)->refs);
}
static ULONG STDMETHODCALLTYPE runk_release(IUnknown *self)
{
    ReentUnk *o = (ReentUnk *)self;
    InterlockedIncrement(&o->releases);
    LONG r = InterlockedDecrement(&o->refs);
    if (o->reenter_node) {
        IMFTopologyNode *n = o->reenter_node;
        IUnknown *rep = o->reenter_replacement;
        o->reenter_node = NULL;
        o->reenter_replacement = NULL;
        /* Re-enter SetObject while the old ComBoxNode is being dropped. */
        IMFTopologyNode_SetObject(n, rep);
    }
    if (o->seh_code) {
        DWORD c = o->seh_code;
        o->seh_code = 0;
        RaiseException(c, 0, 0, NULL);
    }
    return (ULONG)r;
}
static const IUnknownVtbl g_runk_vtbl = { runk_qi, runk_addref, runk_release };

/* Minimal IMFPMediaPlayerCallback + IMFPMediaPlayer vtable */
static const GUID kIID_IMFPMediaPlayerCallback =
    { 0x766c8ffb, 0x5fdb, 0x4fea, { 0xa2, 0x8d, 0xb9, 0x12, 0x99, 0x6f, 0x51, 0xbd } };

typedef struct {
    void *const *vtbl;
    volatile LONG refs;
    volatile LONG events;
} MockMfpCb;

static HRESULT WINAPI mfpcb_qi(void *self, REFIID iid, void **out)
{
    MockMfpCb *o = (MockMfpCb *)self;
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown_t) || IsEqualGUID(iid, &kIID_IMFPMediaPlayerCallback)) {
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mfpcb_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockMfpCb *)self)->refs); }
static ULONG WINAPI mfpcb_release(void *self) { return (ULONG)InterlockedDecrement(&((MockMfpCb *)self)->refs); }
static void WINAPI mfpcb_onevent(void *self, void *hdr)
{
    (void)hdr;
    InterlockedIncrement(&((MockMfpCb *)self)->events);
}
static void *const g_mfpcb_vtbl[4] = {
    (void *)mfpcb_qi, (void *)mfpcb_addref, (void *)mfpcb_release, (void *)mfpcb_onevent
};

typedef struct { void *const *vtbl; } MiniMfpPlayer;
typedef HRESULT (WINAPI *mfp_create_t)(LPCWSTR, BOOL, DWORD, void *, HWND, MiniMfpPlayer **);
typedef HRESULT (WINAPI *mfp_insert_fx_t)(MiniMfpPlayer *, IUnknown *, BOOL);
typedef HRESULT (WINAPI *mfp_remove_all_fx_t)(MiniMfpPlayer *);
typedef HRESULT (WINAPI *mfp_shutdown_t)(MiniMfpPlayer *);
typedef ULONG   (WINAPI *unk_release_t)(void *);

static void test_h47_uni01_combox_mf(void)
{
    HMODULE hmfplat = LoadLibraryA("mfplat.dll");
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hmfplat != NULL && hmf != NULL, "LoadLibrary(mfplat/mf) failed");
    if (!hmfplat || !hmf) return;

    typedef HRESULT (WINAPI *mf_startup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *mf_shutdown_t)(void);
    typedef HRESULT (WINAPI *mf_create_node_t)(MF_TOPOLOGY_TYPE, IMFTopologyNode **);
    mf_startup_t pMFStartup = (mf_startup_t)GetProcAddress(hmfplat, "MFStartup");
    mf_shutdown_t pMFShutdown = (mf_shutdown_t)GetProcAddress(hmfplat, "MFShutdown");
    mf_create_node_t pCreateNode = (mf_create_node_t)GetProcAddress(hmf, "MFCreateTopologyNode");
    CHECK(pMFStartup && pMFShutdown && pCreateNode, "missing MF exports");
    if (!pMFStartup || !pMFShutdown || !pCreateNode) return;

    HRESULT hr = pMFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);
    CHECK(SUCCEEDED(hr), "MFStartup hr=0x%lx", (unsigned long)hr);

    /* 1A: mfsession IMFTopologyNode::SetObject re-entrant Release() + SEH unwind */
    IMFTopologyNode *node = NULL;
    hr = pCreateNode(MF_TOPOLOGY_TRANSFORM_NODE, &node);
    CHECK(SUCCEEDED(hr) && node != NULL, "MFCreateTopologyNode hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && node) {
        ReentUnk a = { &g_runk_vtbl, 1, 0, NULL, NULL, 0 };
        ReentUnk b = { &g_runk_vtbl, 1, 0, NULL, NULL, 0 };
        ReentUnk c = { &g_runk_vtbl, 1, 0, NULL, NULL, 0 };

        hr = IMFTopologyNode_SetObject(node, (IUnknown *)&a);
        CHECK(hr == S_OK && a.refs == 2, "SetObject(a) hr=0x%lx a.refs=%ld", (unsigned long)hr, (long)a.refs);

        /* Re-enter SetObject(&c) inside a.Release() triggered by SetObject(&b) */
        a.reenter_node = node;
        a.reenter_replacement = (IUnknown *)&c;
        hr = IMFTopologyNode_SetObject(node, (IUnknown *)&b);
        CHECK(hr == S_OK, "re-entrant SetObject(b) hr=0x%lx", (unsigned long)hr);
        CHECK(a.refs == 1 && a.releases == 1, "a after re-entrant drop: refs=%ld rel=%ld", (long)a.refs, (long)a.releases);
        CHECK(b.refs == 1 && b.releases == 1, "b replaced by re-entrant c: refs=%ld rel=%ld", (long)b.refs, (long)b.releases);
        CHECK(c.refs == 2, "c now held by node: refs=%ld", (long)c.refs);

        /* Throw SEH inside c.Release() when replacing with b */
        c.seh_code = SEH_CODE_1;
        g_seh_count = 0;
        g_last_seh_code = 0;
        g_seh_armed = 1;
        int jrc = setjmp(g_seh_jmp);
        if (jrc == 0) {
            (void)IMFTopologyNode_SetObject(node, (IUnknown *)&b);
        }
        g_seh_armed = 0;
        CHECK(jrc == 1 && g_last_seh_code == SEH_CODE_1, "SetObject SEH jrc=%d code=0x%lx", jrc, (unsigned long)g_last_seh_code);
        CHECK(c.refs == 1 && c.releases == 1, "c released once on SEH: refs=%ld rel=%ld", (long)c.refs, (long)c.releases);
        CHECK(b.refs == 2, "b held by node after SEH in c.Release: refs=%ld", (long)b.refs);

        /* Verify node->GetObject returns b and node->Release drops b cleanly */
        IUnknown *got = NULL;
        hr = IMFTopologyNode_GetObject(node, &got);
        CHECK(hr == S_OK && got == (IUnknown *)&b && b.refs == 3, "GetObject after SEH hr=0x%lx refs=%ld", (unsigned long)hr, (long)b.refs);
        if (got) IUnknown_Release(got);
        IMFTopologyNode_Release(node);
        CHECK(a.refs == 1 && b.refs == 1 && c.refs == 1, "final node refs a=%ld b=%ld c=%ld", (long)a.refs, (long)b.refs, (long)c.refs);
    }

    /* 1B: mfplay MFPCreateMediaPlayer ComBox / ComBoxPin / SelfPin lifecycle */
    HMODULE hmfplay = LoadLibraryA("mfplay.dll");
    CHECK(hmfplay != NULL, "LoadLibrary(mfplay) failed");
    if (hmfplay) {
        mfp_create_t pCreatePlayer = (mfp_create_t)GetProcAddress(hmfplay, "MFPCreateMediaPlayer");
        CHECK(pCreatePlayer != NULL, "GetProcAddress(MFPCreateMediaPlayer) failed");
        if (pCreatePlayer) {
            MockMfpCb cb = { g_mfpcb_vtbl, 1, 0 };
            MiniMfpPlayer *player = NULL;
            hr = pCreatePlayer(NULL, FALSE, 1 /* MFP_OPTION_FREE_THREADED_CALLBACK */, &cb, NULL, &player);
            CHECK(SUCCEEDED(hr) && player != NULL, "MFPCreateMediaPlayer hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && player) {
                CHECK(cb.refs >= 2, "cb.refs=%ld expected >= 2", (long)cb.refs);
                /* Exercise InsertEffect + RemoveAllEffects (ComBox vector) + Shutdown (slot 38) */
                ReentUnk fx = { &g_runk_vtbl, 1, 0, NULL, NULL, 0 };
                mfp_insert_fx_t fnInsert = (mfp_insert_fx_t)player->vtbl[35];
                mfp_remove_all_fx_t fnRemAll = (mfp_remove_all_fx_t)player->vtbl[37];
                mfp_shutdown_t fnShutdown = (mfp_shutdown_t)player->vtbl[38];
                unk_release_t fnRelease = (unk_release_t)player->vtbl[2];
                HRESULT fxhr = fnInsert(player, (IUnknown *)&fx, TRUE);
                if (SUCCEEDED(fxhr)) {
                    CHECK(fx.refs >= 2, "fx retained by player: refs=%ld", (long)fx.refs);
                    CHECK(SUCCEEDED(fnRemAll(player)), "RemoveAllEffects failed");
                    CHECK(fx.refs == 1, "fx released by RemoveAllEffects: refs=%ld", (long)fx.refs);
                }
                hr = fnShutdown(player);
                CHECK(SUCCEEDED(hr), "player->Shutdown hr=0x%lx", (unsigned long)hr);
                fnRelease(player);
                /* Wait briefly for background worker thread to release its ComBoxNode ref */
                for (int i = 0; i < 100 && cb.refs > 1; i++) Sleep(10);
                CHECK(cb.refs == 1, "mfplay cb.refs after Shutdown+Release=%ld", (long)cb.refs);
            }
        }
        FreeLibrary(hmfplay);
    }

    pMFShutdown();
}

/* ============================================================================
 * 2. H47-UNI-03: >64 KiB SD roundtrip in RegSaveKeyEx/RegLoadKey & NSI
 * ============================================================================ */

static void enable_priv(const WCHAR *name)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    TOKEN_PRIVILEGES tp;
    memset(&tp, 0, sizeof(tp));
    if (LookupPrivilegeValueW(NULL, name, &tp.Privileges[0].Luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL);
    }
    CloseHandle(tok);
}

static BYTE *build_large_self_relative_sd(DWORD *out_len)
{
    /* Build a valid Windows self-relative SD > 64 KiB (~96 KiB, <= TT_SD_MAX = 0x20100):
     *   Header (20 B) + Owner SID (12 B: S-1-1-0) + Group SID (12 B: S-1-1-0)
     *   + DACL (48008 B: 2400 ACCESS_ALLOWED_ACEs) + SACL (48008 B: 2400 SYSTEM_AUDIT_ACEs)
     *   Total = 96060 bytes (> 65536, <= 131328). */
    static const BYTE kEveryoneSid[12] = { 1, 1, 0,0,0,0,0,1, 0,0,0,0 }; /* S-1-1-0 */
    const DWORD ace_sz = 20; /* 8-byte header+mask + 12-byte SID */
    const WORD ace_cnt = 2400;
    const WORD acl_sz = (WORD)(8 + (DWORD)ace_cnt * ace_sz); /* 48008 */
    const DWORD off_owner = 20;
    const DWORD off_group = off_owner + 12;
    const DWORD off_dacl  = off_group + 12; /* 44 */
    const DWORD off_sacl  = off_dacl + acl_sz; /* 48052 */
    const DWORD total     = off_sacl + acl_sz; /* 96060 */

    BYTE *buf = (BYTE *)calloc(1, total);
    if (!buf) return NULL;

    SECURITY_DESCRIPTOR_RELATIVE *sd = (SECURITY_DESCRIPTOR_RELATIVE *)buf;
    sd->Revision = SECURITY_DESCRIPTOR_REVISION;
    sd->Control = SE_SELF_RELATIVE | SE_DACL_PRESENT | SE_SACL_PRESENT |
                  SE_DACL_PROTECTED | SE_SACL_PROTECTED;
    sd->Owner = off_owner;
    sd->Group = off_group;
    sd->Dacl  = off_dacl;
    sd->Sacl  = off_sacl;
    memcpy(buf + off_owner, kEveryoneSid, 12);
    memcpy(buf + off_group, kEveryoneSid, 12);

    /* Populate DACL */
    ACL *dacl = (ACL *)(buf + off_dacl);
    dacl->AclRevision = ACL_REVISION;
    dacl->AclSize = acl_sz;
    dacl->AceCount = ace_cnt;
    for (WORD i = 0; i < ace_cnt; i++) {
        BYTE *a = buf + off_dacl + 8 + (DWORD)i * ace_sz;
        a[0] = ACCESS_ALLOWED_ACE_TYPE;
        a[1] = 0;
        *(WORD *)(a + 2) = (WORD)ace_sz;
        *(DWORD *)(a + 4) = KEY_ALL_ACCESS;
        memcpy(a + 8, kEveryoneSid, 12);
    }

    /* Populate SACL */
    ACL *sacl = (ACL *)(buf + off_sacl);
    sacl->AclRevision = ACL_REVISION;
    sacl->AclSize = acl_sz;
    sacl->AceCount = ace_cnt;
    for (WORD i = 0; i < ace_cnt; i++) {
        BYTE *a = buf + off_sacl + 8 + (DWORD)i * ace_sz;
        a[0] = SYSTEM_AUDIT_ACE_TYPE;
        a[1] = SUCCESSFUL_ACCESS_ACE_FLAG;
        *(WORD *)(a + 2) = (WORD)ace_sz;
        *(DWORD *)(a + 4) = KEY_READ;
        memcpy(a + 8, kEveryoneSid, 12);
    }

    *out_len = total;
    return buf;
}

typedef struct {
    USHORT Length;
    ULONG Type;
    GUID Guid;
} MY_NPI_MODULEID;

typedef struct {
    void *unknown[2];
    const MY_NPI_MODULEID *module;
    ULONG_PTR table;
    DWORD sec_info;
    DWORD sec_desc_len;
    void *sec_desc;
} MY_NSI_OBJ_SEC_PARAMS;

static void test_h47_uni03_large_sd(void)
{
    enable_priv(L"SeSecurityPrivilege");
    enable_priv(L"SeBackupPrivilege");
    enable_priv(L"SeRestorePrivilege");

    DWORD sd_len = 0;
    BYTE *sd = build_large_self_relative_sd(&sd_len);
    CHECK(sd != NULL && sd_len > 65536u && sd_len <= 0x20100u, "build large SD len=%lu", (unsigned long)sd_len);
    if (!sd) return;
    CHECK(IsValidSecurityDescriptor(sd) && GetSecurityDescriptorLength(sd) == sd_len,
          "IsValidSecurityDescriptor=%d len=%lu", (int)IsValidSecurityDescriptor(sd),
          (unsigned long)GetSecurityDescriptorLength(sd));

    /* 2A: RegSetKeySecurity -> RegSaveKeyExW -> RegLoadKeyW -> RegGetKeySecurity (>64 KiB) */
    WCHAR key_name[128], hive_sub[128], tmp_dir[MAX_PATH], hive_path[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    swprintf(key_name, 128, L"Software\\TitaniaH47Uni03_%lu", (unsigned long)pid);
    swprintf(hive_sub, 128, L"TitaniaH47Uni03Hive_%lu", (unsigned long)pid);
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(hive_path, MAX_PATH, L"%s\\h47_uni03_%lu.hiv", tmp_dir, (unsigned long)pid);
    DeleteFileW(hive_path);

    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, key_name, 0, NULL, 0,
                              KEY_ALL_ACCESS | ACCESS_SYSTEM_SECURITY, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW rc=%ld", rc);
    if (rc == ERROR_SUCCESS && hk) {
        SECURITY_INFORMATION si = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                                  DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION;
        rc = RegSetKeySecurity(hk, si, sd);
        CHECK(rc == ERROR_SUCCESS, "RegSetKeySecurity(>64KiB) rc=%ld", rc);

        DWORD qlen = 0;
        rc = RegGetKeySecurity(hk, si, NULL, &qlen);
        CHECK(rc == ERROR_INSUFFICIENT_BUFFER && qlen == sd_len,
              "RegGetKeySecurity size rc=%ld qlen=%lu expected=%lu", rc, (unsigned long)qlen, (unsigned long)sd_len);
        BYTE *orig_sd = (BYTE *)calloc(1, qlen ? qlen : 16);
        if (orig_sd && qlen == sd_len) {
            DWORD qlen2 = qlen;
            rc = RegGetKeySecurity(hk, si, orig_sd, &qlen2);
            CHECK(rc == ERROR_SUCCESS && qlen2 == sd_len, "RegGetKeySecurity orig rc=%ld qlen2=%lu", rc, (unsigned long)qlen2);
        }

        rc = RegSaveKeyExW(hk, hive_path, NULL, 2 /* REG_LATEST_FORMAT */);
        CHECK(rc == ERROR_SUCCESS, "RegSaveKeyExW(>64KiB SD) rc=%ld", rc);

        if (rc == ERROR_SUCCESS) {
            rc = RegLoadKeyW(HKEY_USERS, hive_sub, hive_path);
            CHECK(rc == ERROR_SUCCESS, "RegLoadKeyW(>64KiB sk cell) rc=%ld", rc);
            if (rc == ERROR_SUCCESS) {
                HKEY hload = NULL;
                rc = RegOpenKeyExW(HKEY_USERS, hive_sub, 0, READ_CONTROL | ACCESS_SYSTEM_SECURITY, &hload);
                CHECK(rc == ERROR_SUCCESS && hload != NULL, "RegOpenKeyExW loaded hive rc=%ld", rc);
                if (rc == ERROR_SUCCESS && hload) {
                    DWORD lsz = 0;
                    rc = RegGetKeySecurity(hload, si, NULL, &lsz);
                    CHECK(rc == ERROR_INSUFFICIENT_BUFFER && lsz == sd_len,
                          "loaded hive SD len rc=%ld lsz=%lu expected=%lu", rc, (unsigned long)lsz, (unsigned long)sd_len);
                    BYTE *got = (BYTE *)calloc(1, lsz ? lsz : 16);
                    if (got && orig_sd && lsz == sd_len) {
                        DWORD lsz2 = lsz;
                        rc = RegGetKeySecurity(hload, si, got, &lsz2);
                        CHECK(rc == ERROR_SUCCESS && lsz2 == sd_len && memcmp(got, orig_sd, sd_len) == 0,
                              "loaded hive >64KiB SD roundtrip rc=%ld lsz2=%lu", rc, (unsigned long)lsz2);
                    }
                    free(got);
                    RegCloseKey(hload);
                }
                RegUnLoadKeyW(HKEY_USERS, hive_sub);
            }
        }
        free(orig_sd);
        RegCloseKey(hk);
        RegDeleteKeyW(HKEY_CURRENT_USER, key_name);
        DeleteFileW(hive_path);
    }

    /* 2B: NsiSetObjectSecurity / NsiObjectSecurity >64 KiB SD */
    HMODULE hnsi = LoadLibraryA("nsi.dll");
    CHECK(hnsi != NULL, "LoadLibrary(nsi) failed");
    if (hnsi) {
        typedef DWORD (WINAPI *nsi_obj_sec_t)(MY_NSI_OBJ_SEC_PARAMS *);
        nsi_obj_sec_t fnGet = (nsi_obj_sec_t)GetProcAddress(hnsi, "NsiObjectSecurity");
        nsi_obj_sec_t fnSet = (nsi_obj_sec_t)GetProcAddress(hnsi, "NsiSetObjectSecurity");
        CHECK(fnGet != NULL && fnSet != NULL, "missing NSI security exports");
        if (fnGet && fnSet) {
            static const MY_NPI_MODULEID kModNdis = {
                sizeof(MY_NPI_MODULEID), 1,
                { 0xeb004a11, 0x9b1a, 0x11d4, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } }
            };
            MY_NSI_OBJ_SEC_PARAMS ssp = { { NULL, NULL }, &kModNdis, 0, DACL_SECURITY_INFORMATION, sd_len, sd };
            DWORD nr = fnSet(&ssp);
            CHECK(nr == NO_ERROR, "NsiSetObjectSecurity(>64KiB) nr=%lu", (unsigned long)nr);

            BYTE *rb = (BYTE *)calloc(1, sd_len);
            MY_NSI_OBJ_SEC_PARAMS gsp = { { NULL, NULL }, &kModNdis, 0, DACL_SECURITY_INFORMATION, sd_len, rb };
            nr = fnGet(&gsp);
            CHECK(nr == NO_ERROR && gsp.sec_desc_len == sd_len && rb && memcmp(rb, sd, sd_len) == 0,
                  "NsiObjectSecurity(>64KiB) nr=%lu len=%lu", (unsigned long)nr, (unsigned long)gsp.sec_desc_len);
            free(rb);

            /* Reject > TT_SD_MAX (0x20101) cleanly */
            BYTE *oversize = (BYTE *)calloc(1, 0x20101u);
            if (oversize) {
                oversize[0] = 1;
                MY_NSI_OBJ_SEC_PARAMS osp = { { NULL, NULL }, &kModNdis, 0, DACL_SECURITY_INFORMATION, 0x20101u, oversize };
                CHECK(fnSet(&osp) == ERROR_INVALID_PARAMETER, "NsiSetObjectSecurity(>TT_SD_MAX) must fail");
                free(oversize);
            }

            /* Restore small default SD */
            BYTE small_sd[20] = { 1, 0, 0x04, 0x80 };
            MY_NSI_OBJ_SEC_PARAMS rst = { { NULL, NULL }, &kModNdis, 0, DACL_SECURITY_INFORMATION, sizeof(small_sd), small_sd };
            CHECK(fnSet(&rst) == NO_ERROR, "NsiSetObjectSecurity restore failed");
        }
        FreeLibrary(hnsi);
    }

    free(sd);
}

/* ============================================================================
 * 3. H46-COM-04: marshal.cpp DispExMarshalProxy::InvokeEx chained-SEH re-arming
 * ============================================================================ */

static volatile LONG g_rel_order[16];
static volatile LONG g_rel_order_n = 0;

typedef struct {
    void *const *vtbl;
    volatile LONG refs;
    int id;
    DWORD seh_code;
} MockUnk;

static HRESULT WINAPI munk_qi(void *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown_t)) {
        InterlockedIncrement(&((MockUnk *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI munk_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockUnk *)self)->refs); }
static ULONG WINAPI munk_release(void *self)
{
    MockUnk *o = (MockUnk *)self;
    LONG r = InterlockedDecrement(&o->refs);
    LONG pos = InterlockedIncrement(&g_rel_order_n) - 1;
    if (pos >= 0 && pos < 16) g_rel_order[pos] = o->id;
    DWORD c = o->seh_code;
    if (c) {
        o->seh_code = 0;
        RaiseException(c, 0, 0, NULL);
    }
    return (ULONG)r;
}
static void *const g_munk_vtbl[3] = { (void *)munk_qi, (void *)munk_addref, (void *)munk_release };

typedef struct IDispEx_t IDispEx_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDispEx_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDispEx_t *);
    ULONG   (WINAPI *Release)(IDispEx_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IDispEx_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IDispEx_t *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IDispEx_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IDispEx_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetDispID)(IDispEx_t *, BSTR, DWORD, DISPID *);
    HRESULT (WINAPI *InvokeEx)(IDispEx_t *, DISPID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, IUnknown *);
    HRESULT (WINAPI *DeleteMemberByName)(IDispEx_t *, BSTR, DWORD);
    HRESULT (WINAPI *DeleteMemberByDispID)(IDispEx_t *, DISPID);
    HRESULT (WINAPI *GetMemberProperties)(IDispEx_t *, DISPID, DWORD, DWORD *);
    HRESULT (WINAPI *GetMemberName)(IDispEx_t *, DISPID, BSTR *);
    HRESULT (WINAPI *GetNextDispID)(IDispEx_t *, DWORD, DISPID, DISPID *);
    HRESULT (WINAPI *GetNameSpaceParent)(IDispEx_t *, IUnknown **);
} IDispExV_t;
struct IDispEx_t { const IDispExV_t *vtbl; };

typedef struct {
    const IDispExV_t *vtbl;
    volatile LONG refs;
    MockUnk *res_unk;
} MockDispEx;

static HRESULT WINAPI mdex_qi(IDispEx_t *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown_t) || IsEqualGUID(iid, &kIID_IDispatch_t) || IsEqualGUID(iid, &kIID_IDispatchEx_t)) {
        InterlockedIncrement(&((MockDispEx *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mdex_addref(IDispEx_t *s) { return (ULONG)InterlockedIncrement(&((MockDispEx *)s)->refs); }
static ULONG WINAPI mdex_release(IDispEx_t *s) { return (ULONG)InterlockedDecrement(&((MockDispEx *)s)->refs); }
static HRESULT WINAPI mdex_gtic(IDispEx_t *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI mdex_gti(IDispEx_t *s, UINT i, LCID l, void **t) { (void)s;(void)i;(void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mdex_gids(IDispEx_t *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)s;(void)r;(void)n;(void)c;(void)l;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI mdex_inv(IDispEx_t *s, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *a) { (void)s;(void)id;(void)r;(void)l;(void)f;(void)p;(void)res;(void)e;(void)a; return S_OK; }
static HRESULT WINAPI mdex_gdi(IDispEx_t *s, BSTR n, DWORD f, DISPID *id) { (void)s;(void)n;(void)f; if (id) *id = 1; return S_OK; }
static HRESULT WINAPI mdex_invex(IDispEx_t *self, DISPID id, LCID lcid, WORD flags,
                                 DISPPARAMS *pdp, VARIANT *pvarRes, EXCEPINFO *pei, IUnknown *psp)
{
    MockDispEx *o = (MockDispEx *)self;
    (void)id; (void)lcid; (void)flags; (void)pdp; (void)pei; (void)psp;
    if (pvarRes && o->res_unk) {
        VariantInit(pvarRes);
        V_VT(pvarRes) = VT_UNKNOWN;
        V_UNKNOWN(pvarRes) = (IUnknown *)o->res_unk;
        munk_addref(o->res_unk);
    }
    return S_OK;
}
static HRESULT WINAPI mdex_dmbn(IDispEx_t *s, BSTR n, DWORD f) { (void)s;(void)n;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI mdex_dmbd(IDispEx_t *s, DISPID d) { (void)s;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI mdex_gmp(IDispEx_t *s, DISPID d, DWORD f, DWORD *o) { (void)s;(void)d;(void)f;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI mdex_gmn(IDispEx_t *s, DISPID d, BSTR *o) { (void)s;(void)d;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI mdex_gndi(IDispEx_t *s, DWORD f, DISPID d, DISPID *o) { (void)s;(void)f;(void)d;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI mdex_gnsp(IDispEx_t *s, IUnknown **o) { (void)s;(void)o; return E_NOTIMPL; }

static const IDispExV_t g_mdex_vtbl = {
    mdex_qi, mdex_addref, mdex_release, mdex_gtic, mdex_gti, mdex_gids, mdex_inv,
    mdex_gdi, mdex_invex, mdex_dmbn, mdex_dmbd, mdex_gmp, mdex_gmn, mdex_gndi, mdex_gnsp
};

typedef struct {
    MockDispEx *server;
    IStream *stm;
    HRESULT marshal_hr;
    HANDLE ev_ready;
    DWORD sta_tid;
} StaCtx;

static DWORD WINAPI sta_thread_proc(void *arg)
{
    StaCtx *c = (StaCtx *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    c->sta_tid = GetCurrentThreadId();
    c->marshal_hr = CoMarshalInterThreadInterfaceInStream(&kIID_IDispatchEx_t, (IUnknown *)c->server, &c->stm);
    SetEvent(c->ev_ready);
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    CoUninitialize();
    return 0;
}

static void test_h46_com04_marshal(void)
{
    MockUnk r0 = { g_munk_vtbl, 1, 99, 0 };
    MockDispEx server = { &g_mdex_vtbl, 1, &r0 };
    StaCtx sc;
    memset(&sc, 0, sizeof(sc));
    sc.server = &server;
    sc.ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE hth = CreateThread(NULL, 0, sta_thread_proc, &sc, 0, NULL);
    CHECK(hth != NULL && sc.ev_ready != NULL, "STA thread create failed");
    if (!hth || !sc.ev_ready) return;

    WaitForSingleObject(sc.ev_ready, 5000);
    IDispEx_t *proxy = NULL;
    if (SUCCEEDED(sc.marshal_hr) && sc.stm) {
        HRESULT hr = CoGetInterfaceAndReleaseStream(sc.stm, &kIID_IDispatchEx_t, (void **)&proxy);
        CHECK(SUCCEEDED(hr) && proxy != NULL, "CoGetInterfaceAndReleaseStream hr=0x%lx", (unsigned long)hr);
    }
    if (proxy) {
        MockUnk a0 = { g_munk_vtbl, 1, 0, 0 };
        MockUnk a1 = { g_munk_vtbl, 1, 1, SEH_CODE_2 };
        MockUnk a2 = { g_munk_vtbl, 1, 2, SEH_CODE_1 };
        r0.seh_code = SEH_CODE_3;
        VARIANT args[3];
        for (int i = 0; i < 3; i++) VariantInit(&args[i]);
        V_VT(&args[0]) = VT_UNKNOWN; V_UNKNOWN(&args[0]) = (IUnknown *)&a0;
        V_VT(&args[1]) = VT_UNKNOWN; V_UNKNOWN(&args[1]) = (IUnknown *)&a1;
        V_VT(&args[2]) = VT_UNKNOWN; V_UNKNOWN(&args[2]) = (IUnknown *)&a2;
        DISPPARAMS dp = { args, NULL, 3, 0 };
        VARIANT res;
        VariantInit(&res);

        g_rel_order_n = 0;
        g_seh_count = 0;
        g_seh_armed = 1;
        int jrc = setjmp(g_seh_jmp);
        if (jrc == 0) {
            (void)proxy->vtbl->InvokeEx(proxy, 1, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, &res, NULL, NULL);
        }
        g_seh_armed = 0;

        CHECK(jrc == 3 && g_seh_count == 3, "marshal 3-deep chained SEH jrc=%d seh=%ld", jrc, (long)g_seh_count);
        CHECK(a0.refs == 1 && a1.refs == 1 && a2.refs == 1 && r0.refs == 1,
              "marshal refs after chained SEH: a0=%ld a1=%ld a2=%ld r0=%ld",
              (long)a0.refs, (long)a1.refs, (long)a2.refs, (long)r0.refs);
        CHECK(g_rel_order_n == 4 && g_rel_order[0] == 2 && g_rel_order[1] == 1 &&
              g_rel_order[2] == 0 && g_rel_order[3] == 99,
              "marshal release order n=%ld [%ld,%ld,%ld,%ld]", (long)g_rel_order_n,
              (long)g_rel_order[0], (long)g_rel_order[1], (long)g_rel_order[2], (long)g_rel_order[3]);
        proxy->vtbl->Release(proxy);
    }

    PostThreadMessageW(sc.sta_tid, WM_QUIT, 0, 0);
    WaitForSingleObject(hth, 5000);
    CloseHandle(hth);
    CloseHandle(sc.ev_ready);
}

/* ============================================================================
 * 4. H46-COM-06: usrmarshal.cpp & wbemdisp.cpp unwind safety
 * ============================================================================ */

typedef struct {
    IRecordInfoVtbl *lpVtbl;
    volatile LONG refs;
    MockUnk *f1;
    MockUnk *f2;
    int arm_f1_seh_on_put;
} MockRecInfo;

static HRESULT STDMETHODCALLTYPE mri_qi(IRecordInfo *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown_t) || IsEqualGUID(iid, &IID_IRecordInfo)) {
        InterlockedIncrement(&((MockRecInfo *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mri_addref(IRecordInfo *s) { return (ULONG)InterlockedIncrement(&((MockRecInfo *)s)->refs); }
static ULONG STDMETHODCALLTYPE mri_release(IRecordInfo *s) { return (ULONG)InterlockedDecrement(&((MockRecInfo *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mri_init(IRecordInfo *s, PVOID r) { (void)s; if (r) memset(r, 0, 16); return S_OK; }
static HRESULT STDMETHODCALLTYPE mri_clear(IRecordInfo *s, PVOID r) { (void)s; (void)r; return S_OK; }
static HRESULT STDMETHODCALLTYPE mri_copy(IRecordInfo *s, PVOID a, PVOID b) { (void)s; if (a && b) memcpy(b, a, 16); return S_OK; }
static HRESULT STDMETHODCALLTYPE mri_guid(IRecordInfo *s, GUID *g) { (void)s; memset(g, 0, sizeof(*g)); return S_OK; }
static HRESULT STDMETHODCALLTYPE mri_name(IRecordInfo *s, BSTR *n) { (void)s; *n = SysAllocString(L"Rec47"); return S_OK; }
static HRESULT STDMETHODCALLTYPE mri_size(IRecordInfo *s, ULONG *sz) { (void)s; *sz = 16; return S_OK; }
static HRESULT STDMETHODCALLTYPE mri_ti(IRecordInfo *s, ITypeInfo **ti) { (void)s; *ti = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mri_getf(IRecordInfo *self, PVOID r, LPCOLESTR name, VARIANT *v)
{
    MockRecInfo *m = (MockRecInfo *)self;
    (void)r;
    VariantInit(v);
    MockUnk *u = (wcscmp(name, L"f1") == 0) ? m->f1 : m->f2;
    V_VT(v) = VT_UNKNOWN;
    V_UNKNOWN(v) = (IUnknown *)u;
    munk_addref(u);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mri_getfnc(IRecordInfo *s, PVOID r, LPCOLESTR n, VARIANT *v, PVOID *d) { (void)s;(void)r;(void)n;(void)v;(void)d; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mri_putf(IRecordInfo *self, ULONG w, PVOID r, LPCOLESTR name, VARIANT *v)
{
    MockRecInfo *m = (MockRecInfo *)self;
    (void)w; (void)r; (void)v;
    if (m->arm_f1_seh_on_put && wcscmp(name, L"f2") == 0) {
        m->arm_f1_seh_on_put = 0;
        m->f2->seh_code = SEH_CODE_1;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mri_putfnc(IRecordInfo *s, ULONG w, PVOID r, LPCOLESTR n, VARIANT *v) { (void)s;(void)w;(void)r;(void)n;(void)v; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mri_fnames(IRecordInfo *s, ULONG *pc, BSTR *rg)
{
    (void)s;
    if (!rg) { *pc = 2; return S_OK; }
    if (*pc < 2) return E_INVALIDARG;
    rg[0] = SysAllocString(L"f1");
    rg[1] = SysAllocString(L"f2");
    *pc = 2;
    return S_OK;
}
static BOOL STDMETHODCALLTYPE mri_match(IRecordInfo *s, IRecordInfo *o) { return s == o; }
static PVOID STDMETHODCALLTYPE mri_create(IRecordInfo *s) { (void)s; return calloc(1, 16); }
static HRESULT STDMETHODCALLTYPE mri_createcopy(IRecordInfo *s, PVOID src, PVOID *dst) { (void)s; (void)src; *dst = calloc(1, 16); return *dst ? S_OK : E_OUTOFMEMORY; }
static HRESULT STDMETHODCALLTYPE mri_destroy(IRecordInfo *s, PVOID r) { (void)s; free(r); return S_OK; }

static IRecordInfoVtbl g_mri_vtbl = {
    mri_qi, mri_addref, mri_release, mri_init, mri_clear, mri_copy,
    mri_guid, mri_name, mri_size, mri_ti, mri_getf, mri_getfnc,
    mri_putf, mri_putfnc, mri_fnames, mri_match, mri_create, mri_createcopy, mri_destroy
};

static void test_h46_com06_usrmarshal_wbemdisp(void *ro_page)
{
    /* 4A: usrmarshal VT_RECORD RecFieldPair SEH unwind safety */
    {
        MockUnk f1 = { g_munk_vtbl, 1, 11, 0 };
        MockUnk f2 = { g_munk_vtbl, 1, 12, 0 };
        MockRecInfo mri = { &g_mri_vtbl, 1, &f1, &f2, 0 };
        BYTE rec_buf[16] = { 0 };
        VARIANT src;
        VariantInit(&src);
        V_VT(&src) = VT_RECORD;
        src.pvRecord = rec_buf;
        src.pRecInfo = (IRecordInfo *)&mri;

        ULONG flags = 0x00000003u; /* MSHCTX_INPROC */
        ULONG sz = VARIANT_UserSize(&flags, 0, &src);
        CHECK(sz > 0, "VARIANT_UserSize(VT_RECORD) sz=%lu", (unsigned long)sz);
        BYTE *wire = (BYTE *)calloc(1, sz + 256);
        CHECK(wire != NULL, "wire alloc failed");
        if (wire) {
            BYTE *end = VARIANT_UserMarshal(&flags, wire, &src);
            CHECK(end > wire, "VARIANT_UserMarshal failed");
            mri.arm_f1_seh_on_put = 1;
            VARIANT dst;
            VariantInit(&dst);
            g_seh_count = 0;
            g_last_seh_code = 0;
            g_seh_armed = 1;
            int jrc = setjmp(g_seh_jmp);
            if (jrc == 0) {
                (void)VARIANT_UserUnmarshal(&flags, wire, &dst);
            }
            g_seh_armed = 0;
            CHECK(jrc == 1 && g_last_seh_code == SEH_CODE_1, "usrmarshal RecFieldPair SEH jrc=%d", jrc);
            CHECK(f1.refs == 1 && f2.refs == 1, "usrmarshal refs after SEH: f1=%ld f2=%ld", (long)f1.refs, (long)f2.refs);

            /* Post-SEH roundtrip still clean */
            memset(wire, 0, sz + 256);
            end = VARIANT_UserMarshal(&flags, wire, &src);
            VARIANT dst2;
            VariantInit(&dst2);
            BYTE *uend = VARIANT_UserUnmarshal(&flags, wire, &dst2);
            CHECK(uend == end && V_VT(&dst2) == VT_RECORD, "post-SEH usrmarshal roundtrip failed");
            VARIANT_UserFree(&flags, &dst2);
            CHECK(f1.refs == 1 && f2.refs == 1, "usrmarshal post-roundtrip refs: f1=%ld f2=%ld", (long)f1.refs, (long)f2.refs);
            free(wire);
        }
    }

    /* 4B: wbemdisp VariantEnum::Next & Clone normal + RO-fault error paths */
    {
        static const GUID kCLSID_SWbemNamedValueSet =
            { 0x9aed384e, 0xce8b, 0x11d1, { 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
        static const GUID kIID_ISWbemNamedValueSet =
            { 0xcf2376ea, 0xce8c, 0x11d1, { 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };

        typedef struct ISWbemNvs ISWbemNvs;
        typedef struct {
            HRESULT (WINAPI *QueryInterface)(ISWbemNvs *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(ISWbemNvs *);
            ULONG   (WINAPI *Release)(ISWbemNvs *);
            HRESULT (WINAPI *GetTypeInfoCount)(ISWbemNvs *, UINT *);
            HRESULT (WINAPI *GetTypeInfo)(ISWbemNvs *, UINT, LCID, ITypeInfo **);
            HRESULT (WINAPI *GetIDsOfNames)(ISWbemNvs *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
            HRESULT (WINAPI *Invoke)(ISWbemNvs *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
            HRESULT (WINAPI *get__NewEnum)(ISWbemNvs *, IUnknown **);
            HRESULT (WINAPI *Item)(ISWbemNvs *, BSTR, LONG, IDispatch **);
            HRESULT (WINAPI *get_Count)(ISWbemNvs *, LONG *);
            HRESULT (WINAPI *Add)(ISWbemNvs *, BSTR, VARIANT *, LONG, IDispatch **);
        } ISWbemNvsVtbl;
        struct ISWbemNvs { const ISWbemNvsVtbl *vtbl; };

        ISWbemNvs *nvs = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_SWbemNamedValueSet, NULL, CLSCTX_INPROC_SERVER,
                                      &kIID_ISWbemNamedValueSet, (void **)&nvs);
        CHECK(SUCCEEDED(hr) && nvs != NULL, "CoCreateInstance(SWbemNamedValueSet) hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && nvs) {
            const WCHAR *names[3] = { L"k1", L"k2", L"k3" };
            for (int i = 0; i < 3; i++) {
                BSTR nm = SysAllocString(names[i]);
                VARIANT v;
                VariantInit(&v);
                V_VT(&v) = VT_I4;
                V_I4(&v) = 100 + i;
                IDispatch *added = NULL;
                hr = nvs->vtbl->Add(nvs, nm, &v, 0, &added);
                CHECK(SUCCEEDED(hr), "SWbemNamedValueSet::Add(%d) hr=0x%lx", i, (unsigned long)hr);
                if (added) IDispatch_Release(added);
                SysFreeString(nm);
            }

            IUnknown *eu = NULL;
            hr = nvs->vtbl->get__NewEnum(nvs, &eu);
            CHECK(SUCCEEDED(hr) && eu != NULL, "get__NewEnum hr=0x%lx", (unsigned long)hr);
            IEnumVARIANT *ev = NULL;
            if (eu) {
                hr = IUnknown_QueryInterface(eu, &kIID_IEnumVARIANT_t, (void **)&ev);
                IUnknown_Release(eu);
            }
            CHECK(SUCCEEDED(hr) && ev != NULL, "QI(IEnumVARIANT) hr=0x%lx", (unsigned long)hr);
            if (ev) {
                /* Error paths on RO pages: must drain staged/copy without crashing or advancing pos_ */
                ULONG got = 99;
                VARIANT out_vars[3];
                for (int i = 0; i < 3; i++) VariantInit(&out_vars[i]);

                CHECK(IEnumVARIANT_Next(ev, 3, (VARIANT *)ro_page, &got) == E_POINTER, "VariantEnum::Next RO rgvar");
                CHECK(IEnumVARIANT_Next(ev, 3, out_vars, (ULONG *)ro_page) == E_POINTER, "VariantEnum::Next RO fetched");
                CHECK(IEnumVARIANT_Clone(ev, (IEnumVARIANT **)ro_page) == E_POINTER, "VariantEnum::Clone RO out");

                /* Clone & iterate both original and clone cleanly */
                IEnumVARIANT *cl = NULL;
                hr = IEnumVARIANT_Clone(ev, &cl);
                CHECK(hr == S_OK && cl != NULL, "VariantEnum::Clone hr=0x%lx", (unsigned long)hr);

                got = 0;
                hr = IEnumVARIANT_Next(ev, 3, out_vars, &got);
                CHECK(hr == S_OK && got == 3, "VariantEnum::Next hr=0x%lx got=%lu", (unsigned long)hr, (unsigned long)got);
                for (ULONG i = 0; i < got; i++) VariantClear(&out_vars[i]);

                if (cl) {
                    got = 0;
                    hr = IEnumVARIANT_Next(cl, 3, out_vars, &got);
                    CHECK(hr == S_OK && got == 3, "Clone::Next hr=0x%lx got=%lu", (unsigned long)hr, (unsigned long)got);
                    for (ULONG i = 0; i < got; i++) VariantClear(&out_vars[i]);
                    IEnumVARIANT_Release(cl);
                }
                IEnumVARIANT_Release(ev);
            }
            nvs->vtbl->Release(nvs);
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    PVOID veh = AddVectoredExceptionHandler(1, h47_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    if (ro_page) VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);
    CHECK(ro_page != NULL, "VirtualAlloc(ro_page) failed");

    test_h47_uni01_combox_mf();
    test_h47_uni03_large_sd();
    test_h46_com04_marshal();
    if (ro_page) test_h46_com06_usrmarshal_wbemdisp(ro_page);

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    if (g_fail != 0) {
        fprintf(stderr, "TEST_H47_P0_UNI01_03_COM_1440 FAILED (%d fails, %d checks)\n", g_fail, g_pass);
        return 1;
    }
    printf("TEST_H47_P0_UNI01_03_COM_1440 OK (%d checks)\n", g_pass);
    return 0;
}
