/*
 * Hunt-12 Wave 1B regression tests:
 *  - H12N-5:  cfgmgr32_ext DevQuery AppCall + UnwindUndo + DevCloseObjectQuery callback self-deadlock
 *  - H12N-6:  wldap32 ldap_tls_verify_cb AppCall + UnwindUndo (s->connecting / s->exclusive / OpenSSL / fd)
 *  - H12N-7:  netapi32 NetLocalGroup*Members off-lock parse + capped entry counts (SetGroups/SetUsers/LocalGroup*)
 *  - H12N-8:  winspool_ext SetJobW/A off-lock guest copy of JOB_INFO_1/2 and pDocument
 *  - H12N-9:  cfgmgr32_ext CM_Set_*_Property_ExW PropertyBufferSize cap
 *  - H12N-15: netapi32_ext DsMergeForestTrustInformationW snapshotted header/Entries + cumulative payload cap
 *  - H12N-18: netapi32 Netbios ncb_post AppCall
 *
 * Modes:
 *  - (no args): runs H12N-5, H12N-7, H12N-8, H12N-9, H12N-15, H12N-18 -> prints TEST_H12_W1B_CFG_NET_1440 OK
 *  - tls <port>: runs H12N-6 against local TLS/StartTLS LDAP server -> prints TEST_H12_W1B_CFG_NET_1440 TLS OK
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <winldap.h>
#include <wincrypt.h>
#include <lm.h>
#include <nb30.h>
#include <winspool.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- VEH trap for concurrent VirtualProtect race tests ---- */
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_tid = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK race_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_veh_armed = 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* =========================================================================
 * H12N-5 & H12N-9: cfgmgr32_ext DevQuery + CM_Set_*_PropertyW
 * ========================================================================= */
typedef struct {
    GUID fmtid;
    ULONG pid;
} T_DEVPROPKEY;

typedef struct {
    T_DEVPROPKEY Key;
    DWORD Store;
    const WCHAR *LocaleName;
} T_DEVPROPCOMPKEY;

typedef struct {
    T_DEVPROPCOMPKEY CompKey;
    DWORD Type;
    ULONG BufferSize;
    void *Buffer;
} T_DEVPROPERTY;

typedef struct {
    DWORD ObjectType;
    const WCHAR *pszObjectId;
    ULONG cPropertyCount;
    const T_DEVPROPERTY *pProperties;
} T_DEV_OBJECT;

typedef struct {
    DWORD Action;
    union {
        DWORD State;
        T_DEV_OBJECT DeviceObject;
    } Data;
} T_DEV_QUERY_RESULT_ACTION_DATA;

typedef void (WINAPI *T_DEV_QUERY_CB)(HANDLE, void *, const T_DEV_QUERY_RESULT_ACTION_DATA *);
typedef HRESULT (WINAPI *pDevCreateObjectQuery)(DWORD, ULONG, ULONG, const void *, ULONG, const void *, T_DEV_QUERY_CB, void *, HANDLE *);
typedef void (WINAPI *pDevCloseObjectQuery)(HANDLE);
typedef DWORD (WINAPI *pCM_Locate_DevNodeW)(DWORD *, const WCHAR *, ULONG);
typedef DWORD (WINAPI *pCM_Set_DevNode_PropertyW)(DWORD, const T_DEVPROPKEY *, DWORD, const BYTE *, ULONG, ULONG);
typedef DWORD (WINAPI *pCM_Get_DevNode_PropertyW)(DWORD, const T_DEVPROPKEY *, DWORD *, BYTE *, ULONG *, ULONG);
typedef DWORD (WINAPI *pCM_Set_Class_PropertyW)(const GUID *, const T_DEVPROPKEY *, DWORD, const BYTE *, ULONG, ULONG);
typedef DWORD (WINAPI *pCM_Set_Device_Interface_PropertyW)(const WCHAR *, const T_DEVPROPKEY *, DWORD, const BYTE *, ULONG, ULONG);

#define T_CR_SUCCESS         0x00u
#define T_CR_INVALID_POINTER 0x03u
#define T_CR_INVALID_DATA    0x1Fu
#define T_DQ_ACTION_STATE    0u
#define T_DQ_ACTION_ADD      1u
#define T_DQ_STATE_ENUM_DONE 1u
#define T_DQ_STATE_CLOSED    3u
#define T_DQ_FLAG_ASYNC_CLOSE 0x08u

static pDevCreateObjectQuery g_pDevCreateObjectQuery;
static pDevCloseObjectQuery g_pDevCloseObjectQuery;

typedef struct {
    HANDLE ev_done;
    HANDLE ev_entered;
    volatile LONG calls;
    volatile LONG enum_done;
    volatile LONG closed_seen;
} DqTestCtx;

static void WINAPI dq_cb_self_close(HANDLE hq, void *ctx, const T_DEV_QUERY_RESULT_ACTION_DATA *act)
{
    DqTestCtx *c = (DqTestCtx *)ctx;
    (void)act;
    if (InterlockedIncrement(&c->calls) == 1) {
        g_pDevCloseObjectQuery(hq);
        SetEvent(c->ev_done);
    }
}

static void WINAPI dq_cb_exit_thread(HANDLE hq, void *ctx, const T_DEV_QUERY_RESULT_ACTION_DATA *act)
{
    DqTestCtx *c = (DqTestCtx *)ctx;
    (void)hq; (void)act;
    if (InterlockedIncrement(&c->calls) == 1) {
        SetEvent(c->ev_entered);
        ExitThread(0);
    }
}

static void WINAPI dq_cb_async_normal(HANDLE hq, void *ctx, const T_DEV_QUERY_RESULT_ACTION_DATA *act)
{
    DqTestCtx *c = (DqTestCtx *)ctx;
    (void)hq;
    InterlockedIncrement(&c->calls);
    if (act && act->Action == T_DQ_ACTION_STATE) {
        if (act->Data.State == T_DQ_STATE_ENUM_DONE) {
            InterlockedExchange(&c->enum_done, 1);
            SetEvent(c->ev_entered);
        } else if (act->Data.State == T_DQ_STATE_CLOSED) {
            InterlockedExchange(&c->closed_seen, 1);
            SetEvent(c->ev_done);
        }
    }
}

static DWORD WINAPI dq_close_helper(void *param)
{
    g_pDevCloseObjectQuery((HANDLE)param);
    return 0;
}

static void test_h12n5_devquery(HMODULE hcm)
{
    g_pDevCreateObjectQuery = (pDevCreateObjectQuery)GetProcAddress(hcm, "DevCreateObjectQuery");
    g_pDevCloseObjectQuery = (pDevCloseObjectQuery)GetProcAddress(hcm, "DevCloseObjectQuery");
    CHECK(g_pDevCreateObjectQuery && g_pDevCloseObjectQuery, "DevQuery exports missing");
    if (!g_pDevCreateObjectQuery || !g_pDevCloseObjectQuery) return;

    /* 5a: DevCloseObjectQuery called synchronously from inside PDEV_QUERY_RESULT_CALLBACK must not self-deadlock */
    {
        DqTestCtx ctx = {0};
        ctx.ev_done = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE hq = NULL;
        HRESULT hr = g_pDevCreateObjectQuery(3 /* Device */, 0, 0, NULL, 0, NULL, dq_cb_self_close, &ctx, &hq);
        CHECK(hr == S_OK && hq != NULL, "5a DevCreateObjectQuery hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && hq) {
            DWORD w = WaitForSingleObject(ctx.ev_done, 1500);
            CHECK(w == WAIT_OBJECT_0, "5a self-close from callback deadlocked (wait=%lu)", (unsigned long)w);
        }
        CloseHandle(ctx.ev_done);
    }

    /* 5b: Callback thread exits via ExitThread(0) before returning -> UnwindUndo must wake DevCloseObjectQuery */
    {
        DqTestCtx ctx = {0};
        ctx.ev_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE hq = NULL;
        HRESULT hr = g_pDevCreateObjectQuery(3 /* Device */, 0, 0, NULL, 0, NULL, dq_cb_exit_thread, &ctx, &hq);
        CHECK(hr == S_OK && hq != NULL, "5b DevCreateObjectQuery hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && hq) {
            DWORD w1 = WaitForSingleObject(ctx.ev_entered, 1500);
            CHECK(w1 == WAIT_OBJECT_0, "5b callback never entered (wait=%lu)", (unsigned long)w1);
            HANDLE th = CreateThread(NULL, 0, dq_close_helper, hq, 0, NULL);
            DWORD w2 = WaitForSingleObject(th, 1500);
            CHECK(w2 == WAIT_OBJECT_0, "5b DevCloseObjectQuery wedged after callback ExitThread (wait=%lu)", (unsigned long)w2);
            if (w2 != WAIT_OBJECT_0) TerminateThread(th, 1);
            CloseHandle(th);
        }
        CloseHandle(ctx.ev_entered);
    }

    /* 5c: Normal async close delivers ENUM_COMPLETE and CLOSED cleanly */
    {
        DqTestCtx ctx = {0};
        ctx.ev_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
        ctx.ev_done = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE hq = NULL;
        HRESULT hr = g_pDevCreateObjectQuery(3, T_DQ_FLAG_ASYNC_CLOSE, 0, NULL, 0, NULL, dq_cb_async_normal, &ctx, &hq);
        CHECK(hr == S_OK && hq != NULL, "5c DevCreateObjectQuery hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && hq) {
            DWORD w1 = WaitForSingleObject(ctx.ev_entered, 1500);
            CHECK(w1 == WAIT_OBJECT_0 && ctx.enum_done == 1, "5c ENUM_COMPLETE not delivered (w=%lu)", (unsigned long)w1);
            g_pDevCloseObjectQuery(hq);
            DWORD w2 = WaitForSingleObject(ctx.ev_done, 1500);
            CHECK(w2 == WAIT_OBJECT_0 && ctx.closed_seen == 1, "5c CLOSED not delivered (w=%lu)", (unsigned long)w2);
        }
        CloseHandle(ctx.ev_entered);
        CloseHandle(ctx.ev_done);
    }
}

static void test_h12n9_cm_prop_cap(HMODULE hcm)
{
    pCM_Locate_DevNodeW pLoc = (pCM_Locate_DevNodeW)GetProcAddress(hcm, "CM_Locate_DevNodeW");
    pCM_Set_DevNode_PropertyW pSetDn = (pCM_Set_DevNode_PropertyW)GetProcAddress(hcm, "CM_Set_DevNode_PropertyW");
    pCM_Get_DevNode_PropertyW pGetDn = (pCM_Get_DevNode_PropertyW)GetProcAddress(hcm, "CM_Get_DevNode_PropertyW");
    pCM_Set_Class_PropertyW pSetCls = (pCM_Set_Class_PropertyW)GetProcAddress(hcm, "CM_Set_Class_PropertyW");
    pCM_Set_Device_Interface_PropertyW pSetIf = (pCM_Set_Device_Interface_PropertyW)GetProcAddress(hcm, "CM_Set_Device_Interface_PropertyW");
    CHECK(pLoc && pSetDn && pGetDn && pSetCls && pSetIf, "CM_*_PropertyW exports missing");
    if (!pLoc || !pSetDn || !pGetDn || !pSetCls || !pSetIf) return;

    DWORD dn = 0;
    DWORD cr = pLoc(&dn, NULL, 0);
    CHECK(cr == T_CR_SUCCESS && dn != 0, "CM_Locate_DevNodeW root cr=%lu dn=%lu", (unsigned long)cr, (unsigned long)dn);

    T_DEVPROPKEY key = { { 0x12345678, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } }, 42 };
    GUID cls = { 0x87654321, 0x3333, 0x4444, { 9, 8, 7, 6, 5, 4, 3, 2 } };
    const WCHAR *iface = L"\\\\?\\ROOT#H12N9#0000#{87654321-3333-4444-0908-070605040302}";

    const ULONG big_sz = 2u * 1024u * 1024u; /* 2 MiB (no artificial 1 MiB cap, H20-S5-34) */
    BYTE *big = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(big != NULL, "VirtualAlloc 2 MiB failed");
    if (big) {
        cr = pSetDn(dn, &key, 0x1003 /* DEVPROP_TYPE_BINARY */, big, big_sz, 0);
        CHECK(cr == T_CR_SUCCESS, "CM_Set_DevNode_PropertyW 2MiB cr=%lu (want CR_SUCCESS=0)", (unsigned long)cr);

        cr = pSetCls(&cls, &key, 0x1003, big, big_sz, 0);
        CHECK(cr == T_CR_SUCCESS, "CM_Set_Class_PropertyW 2MiB cr=%lu (want CR_SUCCESS=0)", (unsigned long)cr);

        cr = pSetIf(iface, &key, 0x1003, big, big_sz, 0);
        CHECK(cr == T_CR_SUCCESS, "CM_Set_Device_Interface_PropertyW 2MiB cr=%lu (want CR_SUCCESS=0)", (unsigned long)cr);

        VirtualFree(big, 0, MEM_RELEASE);
    }

    /* NULL pointer with oversized size must still return CR_INVALID_POINTER */
    cr = pSetDn(dn, &key, 0x1003, NULL, big_sz, 0);
    CHECK(cr == T_CR_INVALID_POINTER, "CM_Set_DevNode_PropertyW NULL 2MiB cr=%lu (want CR_INVALID_POINTER=3)", (unsigned long)cr);

    /* Valid small property succeeds (8B) */
    BYTE val[8] = { 0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4 };
    cr = pSetDn(dn, &key, 0x1003, val, sizeof(val), 0);
    CHECK(cr == T_CR_SUCCESS, "CM_Set_DevNode_PropertyW 8B cr=%lu", (unsigned long)cr);
    cr = pSetCls(&cls, &key, 0x1003, val, sizeof(val), 0);
    CHECK(cr == T_CR_SUCCESS, "CM_Set_Class_PropertyW 8B cr=%lu", (unsigned long)cr);
    cr = pSetIf(iface, &key, 0x1003, val, sizeof(val), 0);
    CHECK(cr == T_CR_SUCCESS, "CM_Set_Device_Interface_PropertyW 8B cr=%lu", (unsigned long)cr);
}

/* =========================================================================
 * H12N-7 & H12N-18: netapi32.cpp
 * ========================================================================= */
typedef struct {
    void *page;
    volatile LONG stop;
} ProtFlipCtx;

static DWORD WINAPI prot_flip_thread(void *param)
{
    ProtFlipCtx *c = (ProtFlipCtx *)param;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_h12n7_netapi_caps_and_offlock(void)
{
    const WCHAR *uname = L"h12n7_usr";
    const WCHAR *gname = L"h12n7_grp";
    const WCHAR *lgname = L"h12n7_lgrp";

    USER_INFO_1 ui = {0};
    ui.usri1_name = (LPWSTR)uname;
    ui.usri1_password = (LPWSTR)L"Pass1234!";
    ui.usri1_priv = USER_PRIV_USER;
    ui.usri1_flags = UF_SCRIPT;
    NetUserDel(NULL, uname);
    DWORD rc = NetUserAdd(NULL, 1, (LPBYTE)&ui, NULL);
    CHECK(rc == NERR_Success, "NetUserAdd rc=%lu", (unsigned long)rc);

    GROUP_INFO_0 gi = { (LPWSTR)gname };
    NetGroupDel(NULL, gname);
    rc = NetGroupAdd(NULL, 0, (LPBYTE)&gi, NULL);
    CHECK(rc == NERR_Success, "NetGroupAdd rc=%lu", (unsigned long)rc);

    LOCALGROUP_INFO_0 lgi = { (LPWSTR)lgname };
    NetLocalGroupDel(NULL, lgname);
    rc = NetLocalGroupAdd(NULL, 0, (LPBYTE)&lgi, NULL);
    CHECK(rc == NERR_Success, "NetLocalGroupAdd rc=%lu", (unsigned long)rc);

    /* Large-count test: 65537 valid entries accepted without artificial cap (H20-S5-37);
     * duplicate SIDs in AddMembers hit ERROR_MEMBER_IN_ALIAS (1378) and absent SIDs in DelMembers hit ERROR_MEMBER_NOT_IN_ALIAS (1377). */
    const DWORD over = 65537u;
    GROUP_USERS_INFO_0 *garr = (GROUP_USERS_INFO_0 *)VirtualAlloc(NULL, over * sizeof(*garr), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(garr != NULL, "VirtualAlloc garr failed");
    if (garr) {
        for (DWORD i = 0; i < over; i++) garr[i].grui0_name = (LPWSTR)gname;
        rc = NetUserSetGroups(NULL, uname, 0, (LPBYTE)garr, over);
        CHECK(rc == NERR_Success, "NetUserSetGroups(65537) rc=%lu (want NERR_Success=0)", (unsigned long)rc);

        for (DWORD i = 0; i < over; i++) garr[i].grui0_name = (LPWSTR)uname;
        rc = NetGroupSetUsers(NULL, gname, 0, (LPBYTE)garr, over);
        CHECK(rc == NERR_Success, "NetGroupSetUsers(65537) rc=%lu (want NERR_Success=0)", (unsigned long)rc);

        /* Overflow / unmapped count must still reject cleanly */
        rc = NetUserSetGroups(NULL, uname, 0, (LPBYTE)garr, 0x40000001u);
        CHECK(rc == ERROR_INVALID_PARAMETER || rc == ERROR_NOACCESS,
              "NetUserSetGroups(overflow) rc=%lu", (unsigned long)rc);

        VirtualFree(garr, 0, MEM_RELEASE);
    }

    /* Build a valid local SID S-1-5-21-1-2-3-1001 */
    BYTE sid_bytes[28] = {
        1, 5, 0, 0, 0, 0, 0, 5,
        21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xE9, 0x03, 0, 0
    };
    LOCALGROUP_MEMBERS_INFO_0 *marr = (LOCALGROUP_MEMBERS_INFO_0 *)VirtualAlloc(NULL, over * sizeof(*marr), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(marr != NULL, "VirtualAlloc marr failed");
    if (marr) {
        for (DWORD i = 0; i < over; i++) marr[i].lgrmi0_sid = (PSID)sid_bytes;
        rc = NetLocalGroupSetMembers(NULL, lgname, 0, (LPBYTE)marr, over);
        CHECK(rc == NERR_Success, "NetLocalGroupSetMembers(65537) rc=%lu (want NERR_Success=0)", (unsigned long)rc);
        rc = NetLocalGroupAddMembers(NULL, lgname, 0, (LPBYTE)marr, over);
        CHECK(rc == ERROR_MEMBER_IN_ALIAS, "NetLocalGroupAddMembers(65537 dup) rc=%lu (want ERROR_MEMBER_IN_ALIAS=1378)", (unsigned long)rc);
        rc = NetLocalGroupDelMembers(NULL, lgname, 0, (LPBYTE)marr, over);
        CHECK(rc == NERR_Success, "NetLocalGroupDelMembers(65537) rc=%lu (want NERR_Success=0)", (unsigned long)rc);
        VirtualFree(marr, 0, MEM_RELEASE);
    }

    /* Functional level 0 & 3 add/del/set */
    LOCALGROUP_MEMBERS_INFO_0 m0 = { (PSID)sid_bytes };
    rc = NetLocalGroupAddMembers(NULL, lgname, 0, (LPBYTE)&m0, 1);
    CHECK(rc == NERR_Success, "NetLocalGroupAddMembers(0) rc=%lu", (unsigned long)rc);
    rc = NetLocalGroupDelMembers(NULL, lgname, 0, (LPBYTE)&m0, 1);
    CHECK(rc == NERR_Success, "NetLocalGroupDelMembers(0) rc=%lu", (unsigned long)rc);
    LOCALGROUP_MEMBERS_INFO_3 m3 = { (LPWSTR)uname };
    rc = NetLocalGroupSetMembers(NULL, lgname, 3, (LPBYTE)&m3, 1);
    CHECK(rc == NERR_Success, "NetLocalGroupSetMembers(3) rc=%lu", (unsigned long)rc);

    /* Off-lock race test: flipping protection on guest member array/SID must not fatally abort under st.mu */
    BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc race page failed");
    if (page) {
        memcpy(page + 128, sid_bytes, sizeof(sid_bytes));
        LOCALGROUP_MEMBERS_INFO_0 *pm = (LOCALGROUP_MEMBERS_INFO_0 *)page;
        pm->lgrmi0_sid = (PSID)(page + 128);

        ProtFlipCtx fc = { page, 0 };
        HANDLE th = CreateThread(NULL, 0, prot_flip_thread, &fc, 0, NULL);
        g_veh_tid = GetCurrentThreadId();
        DWORD t0 = GetTickCount();
        int iters = 0;
        while (GetTickCount() - t0 < 150 && iters < 2000) {
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                (void)NetLocalGroupSetMembers(NULL, lgname, 0, (LPBYTE)pm, 1);
                g_veh_armed = 0;
            }
            iters++;
        }
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        VirtualFree(page, 0, MEM_RELEASE);
        CHECK(iters > 0, "NetLocalGroupSetMembers race ran 0 iters");
    }

    /* Verify st.mu is still healthy after race */
    rc = NetLocalGroupSetMembers(NULL, lgname, 0, (LPBYTE)&m0, 1);
    CHECK(rc == NERR_Success, "NetLocalGroupSetMembers post-race rc=%lu", (unsigned long)rc);

    NetLocalGroupDel(NULL, lgname);
    NetGroupDel(NULL, gname);
    NetUserDel(NULL, uname);
}

static HANDLE g_nb_in_cb_ev;
static HANDLE g_nb_resume_ev;
static volatile LONG g_nb_post_called = 0;
static volatile UCHAR g_nb_post_ret = 0xFF;

static void CALLBACK nb_post_cb(PNCB pncb)
{
    g_nb_post_ret = pncb ? pncb->ncb_retcode : 0xFE;
    InterlockedIncrement(&g_nb_post_called);
    SetEvent(g_nb_in_cb_ev);
    WaitForSingleObject(g_nb_resume_ev, 1000);
}

typedef struct {
    HANDLE target_thread;
    volatile LONG susp_ok;
} NbSuspCtx;

static DWORD WINAPI nb_susp_helper(void *param)
{
    NbSuspCtx *c = (NbSuspCtx *)param;
    if (WaitForSingleObject(g_nb_in_cb_ev, 1500) == WAIT_OBJECT_0) {
        DWORD sr = SuspendThread(c->target_thread);
        if (sr != (DWORD)-1) {
            ResumeThread(c->target_thread);
            InterlockedExchange(&c->susp_ok, 1);
        }
        SetEvent(g_nb_resume_ev);
    }
    return 0;
}

static void test_h12n18_netbios_post_appcall(void)
{
    g_nb_in_cb_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_nb_resume_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_nb_post_called = 0;
    g_nb_post_ret = 0xFF;

    HANDLE cur_dup = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &cur_dup,
                    THREAD_SUSPEND_RESUME, FALSE, 0);
    NbSuspCtx sc = { cur_dup, 0 };
    HANDLE helper = CreateThread(NULL, 0, nb_susp_helper, &sc, 0, NULL);

    NCB ncb;
    memset(&ncb, 0, sizeof(ncb));
    ncb.ncb_command = NCBRESET | ASYNCH;
    ncb.ncb_lana_num = 0;
    ncb.ncb_post = nb_post_cb;
    UCHAR rc = Netbios(&ncb);

    WaitForSingleObject(helper, 2000);
    CloseHandle(helper);
    CloseHandle(cur_dup);
    CloseHandle(g_nb_in_cb_ev);
    CloseHandle(g_nb_resume_ev);

    CHECK(rc == NRC_GOODRET && g_nb_post_called == 1 && g_nb_post_ret == NRC_GOODRET && sc.susp_ok == 1,
          "Netbios ncb_post rc=%u called=%ld post_ret=%u susp_ok=%ld",
          (unsigned)rc, (long)g_nb_post_called, (unsigned)g_nb_post_ret, (long)sc.susp_ok);
}

/* =========================================================================
 * H12N-8: winspool_ext SetJobW off-lock guest copy
 * ========================================================================= */
static void test_h12n8_setjob_offlock(void)
{
    DWORD needed = 0, returned = 0;
    EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, 1, NULL, 0, &needed, &returned);
    WCHAR pname[256] = L"Microsoft Print to PDF";
    if (needed > 0) {
        BYTE *buf = (BYTE *)malloc(needed);
        if (buf && EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, 1, buf, needed, &needed, &returned) && returned > 0) {
            PRINTER_INFO_1W *pi = (PRINTER_INFO_1W *)buf;
            if (pi[0].pName) lstrcpynW(pname, pi[0].pName, 256);
        }
        free(buf);
    }

    HANDLE hp = NULL;
    if (!OpenPrinterW(pname, &hp, NULL) || !hp) {
        CHECK(0, "OpenPrinterW(%ls) failed err=%lu", pname, (unsigned long)GetLastError());
        return;
    }

    WCHAR outpath[MAX_PATH];
    GetTempPathW(MAX_PATH, outpath);
    lstrcatW(outpath, L"h12n8_setjob_out.bin");
    DOC_INFO_1W di = { (LPWSTR)L"h12n8_initial", outpath, (LPWSTR)L"RAW" };
    DWORD jid = StartDocPrinterW(hp, 1, (LPBYTE)&di);
    CHECK(jid != 0, "StartDocPrinterW failed err=%lu", (unsigned long)GetLastError());
    if (jid) {
        /* Functional level 1 & 2 SetJobW */
        JOB_INFO_1W j1;
        memset(&j1, 0, sizeof(j1));
        j1.pDocument = (LPWSTR)L"h12n8_updated";
        j1.Priority = 7;
        j1.Position = 2;
        CHECK(SetJobW(hp, jid, 1, (LPBYTE)&j1, 0), "SetJobW(level 1) failed err=%lu", (unsigned long)GetLastError());

        BYTE jbuf[1024];
        DWORD jneed = 0;
        if (GetJobW(hp, jid, 1, jbuf, sizeof(jbuf), &jneed)) {
            JOB_INFO_1W *got = (JOB_INFO_1W *)jbuf;
            CHECK(got->Priority == 7 && got->Position == 2 && got->pDocument && wcscmp(got->pDocument, L"h12n8_updated") == 0,
                  "GetJobW mismatch prio=%lu pos=%lu", (unsigned long)got->Priority, (unsigned long)got->Position);
        } else {
            CHECK(0, "GetJobW failed err=%lu", (unsigned long)GetLastError());
        }

        /* Off-lock race test: flip protection on JOB_INFO_1W + pDocument while calling SetJobW */
        BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "VirtualAlloc SetJob page failed");
        if (page) {
            WCHAR *doc = (WCHAR *)(page + 512);
            wcscpy(doc, L"h12n8_race_doc");
            JOB_INFO_1W *pj = (JOB_INFO_1W *)page;
            memset(pj, 0, sizeof(*pj));
            pj->pDocument = doc;
            pj->Priority = 5;

            ProtFlipCtx fc = { page, 0 };
            HANDLE th = CreateThread(NULL, 0, prot_flip_thread, &fc, 0, NULL);
            g_veh_tid = GetCurrentThreadId();
            DWORD t0 = GetTickCount();
            int iters = 0;
            while (GetTickCount() - t0 < 150 && iters < 2000) {
                if (setjmp(g_veh_jmp) == 0) {
                    g_veh_armed = 1;
                    (void)SetJobW(hp, jid, 1, (LPBYTE)pj, 0);
                    g_veh_armed = 0;
                }
                iters++;
            }
            InterlockedExchange(&fc.stop, 1);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
            VirtualFree(page, 0, MEM_RELEASE);
            CHECK(iters > 0, "SetJobW race ran 0 iters");
        }

        /* Confirm spooler_state::mu is still healthy after race */
        j1.Priority = 9;
        CHECK(SetJobW(hp, jid, 1, (LPBYTE)&j1, 0), "SetJobW post-race failed err=%lu", (unsigned long)GetLastError());
        EndDocPrinter(hp);
    }

    /* Sibling H12N-8: SetFormW concurrent VirtualProtect race on form name and f.pName off s.mu */
    {
        FORM_INFO_1W fi;
        memset(&fi, 0, sizeof(fi));
        fi.Flags = FORM_USER;
        fi.pName = (LPWSTR)L"H12N8_Form";
        fi.Size.cx = 100000; fi.Size.cy = 100000;
        fi.ImageableArea.right = 100000; fi.ImageableArea.bottom = 100000;
        DeleteFormW(hp, (LPWSTR)L"H12N8_Form");
        CHECK(AddFormW(hp, 1, (LPBYTE)&fi), "AddFormW failed err=%lu", (unsigned long)GetLastError());

        BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "VirtualAlloc SetForm page failed");
        if (page) {
            WCHAR *fname = (WCHAR *)(page + 256);
            WCHAR *nname = (WCHAR *)(page + 512);
            wcscpy(fname, L"H12N8_Form");
            wcscpy(nname, L"H12N8_Form");
            FORM_INFO_1W *pf = (FORM_INFO_1W *)page;
            memset(pf, 0, sizeof(*pf));
            pf->Flags = FORM_USER;
            pf->pName = nname;
            pf->Size.cx = 120000; pf->Size.cy = 120000;
            pf->ImageableArea.right = 120000; pf->ImageableArea.bottom = 120000;

            ProtFlipCtx fc = { page, 0 };
            HANDLE th = CreateThread(NULL, 0, prot_flip_thread, &fc, 0, NULL);
            g_veh_tid = GetCurrentThreadId();
            DWORD t0 = GetTickCount();
            int iters = 0;
            while (GetTickCount() - t0 < 150 && iters < 2000) {
                if (setjmp(g_veh_jmp) == 0) {
                    g_veh_armed = 1;
                    (void)SetFormW(hp, fname, 1, (LPBYTE)pf);
                    g_veh_armed = 0;
                }
                iters++;
            }
            InterlockedExchange(&fc.stop, 1);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
            VirtualFree(page, 0, MEM_RELEASE);
            CHECK(iters > 0, "SetFormW race ran 0 iters");
        }
        CHECK(DeleteFormW(hp, (LPWSTR)L"H12N8_Form"), "DeleteFormW post-race failed err=%lu", (unsigned long)GetLastError());
    }

    ClosePrinter(hp);
    DeleteFileW(outpath);
}

/* =========================================================================
 * H12N-15: netapi32_ext DsMergeForestTrustInformationW
 * ========================================================================= */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} T_LSA_USTR;

typedef struct {
    void *Sid;
    T_LSA_USTR DnsName;
    T_LSA_USTR NetbiosName;
} T_LSA_FT_DOMINFO;

typedef struct {
    ULONG Length;
    BYTE *Buffer;
} T_LSA_FT_BINDATA;

typedef struct {
    ULONG Flags;
    ULONG ForestTrustType;
    int64_t Time;
    union {
        T_LSA_USTR TopLevelName;
        T_LSA_FT_DOMINFO DomainInfo;
        T_LSA_FT_BINDATA Data;
    } ForestTrustData;
} T_LSA_FT_RECORD;

typedef struct {
    ULONG RecordCount;
    T_LSA_FT_RECORD **Entries;
} T_LSA_FT_INFO;

typedef DWORD (WINAPI *pDsMergeForestTrustInformationW)(LPCWSTR, T_LSA_FT_INFO *, T_LSA_FT_INFO *, T_LSA_FT_INFO **);

typedef struct {
    volatile T_LSA_FT_INFO *fti;
    T_LSA_FT_RECORD **good_entries;
    volatile LONG stop;
} FtiToctouCtx;

static DWORD WINAPI fti_toctou_thread(void *param)
{
    FtiToctouCtx *c = (FtiToctouCtx *)param;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->fti->Entries = NULL;
        c->fti->RecordCount = 100000;
        c->fti->Entries = c->good_entries;
        c->fti->RecordCount = 1;
    }
    c->fti->Entries = c->good_entries;
    c->fti->RecordCount = 1;
    return 0;
}

static void test_h12n15_ds_merge_fti(void)
{
    HMODULE hnet = LoadLibraryA("netapi32.dll");
    pDsMergeForestTrustInformationW pMerge = hnet ? (pDsMergeForestTrustInformationW)GetProcAddress(hnet, "DsMergeForestTrustInformationW") : NULL;
    CHECK(pMerge != NULL, "DsMergeForestTrustInformationW export missing");
    if (!pMerge) return;

    /* 15a: 20 binary records x 1 MiB = 20 MiB succeeds without artificial 16 MiB cap (H20-S5-37) */
    const ULONG blob_sz = 1024u * 1024u;
    const ULONG nrecs = 20u;
    BYTE *blob = (BYTE *)VirtualAlloc(NULL, blob_sz + nrecs, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(blob != NULL, "VirtualAlloc FTI blob failed");
    if (blob) {
        for (ULONG i = 0; i < nrecs; i++) blob[i] = (BYTE)(i + 1);
        T_LSA_FT_RECORD recs[20];
        T_LSA_FT_RECORD *ptrs[20];
        memset(recs, 0, sizeof(recs));
        for (ULONG i = 0; i < nrecs; i++) {
            recs[i].ForestTrustType = 3; /* binary */
            recs[i].ForestTrustData.Data.Length = blob_sz;
            recs[i].ForestTrustData.Data.Buffer = blob + i;
            ptrs[i] = &recs[i];
        }
        T_LSA_FT_INFO fti = { nrecs, ptrs };
        T_LSA_FT_INFO *merged = NULL;
        DWORD rc = pMerge(L"corp.example", &fti, NULL, &merged);
        CHECK(rc == NERR_Success && merged != NULL && merged->RecordCount == nrecs,
              "15a DsMergeForestTrustInformationW(20MiB) rc=%lu merged=%p cnt=%lu",
              (unsigned long)rc, (void *)merged, merged ? (unsigned long)merged->RecordCount : 0ul);
        if (merged) NetApiBufferFree(merged);
        VirtualFree(blob, 0, MEM_RELEASE);
    }

    /* 15b: TOCTOU race mutating fti.RecordCount / fti.Entries concurrently must never crash */
    {
        WCHAR tln_buf[] = L"a.example";
        T_LSA_FT_RECORD rec;
        memset(&rec, 0, sizeof(rec));
        rec.ForestTrustType = 0;
        rec.ForestTrustData.TopLevelName.Buffer = tln_buf;
        rec.ForestTrustData.TopLevelName.Length = (USHORT)(wcslen(tln_buf) * sizeof(WCHAR));
        rec.ForestTrustData.TopLevelName.MaximumLength = (USHORT)((wcslen(tln_buf) + 1) * sizeof(WCHAR));
        T_LSA_FT_RECORD *ptrs[1] = { &rec };
        T_LSA_FT_INFO fti = { 1, ptrs };

        FtiToctouCtx tc = { &fti, ptrs, 0 };
        HANDLE th = CreateThread(NULL, 0, fti_toctou_thread, &tc, 0, NULL);
        DWORD t0 = GetTickCount();
        int iters = 0;
        while (GetTickCount() - t0 < 150 && iters < 3000) {
            T_LSA_FT_INFO *merged = NULL;
            DWORD rc = pMerge(L"corp.example", &fti, NULL, &merged);
            if (rc == NERR_Success && merged) NetApiBufferFree(merged);
            iters++;
        }
        InterlockedExchange(&tc.stop, 1);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        CHECK(iters > 0, "15b TOCTOU ran 0 iters");
    }

    /* 15c: Normal merge & dedup still works */
    {
        WCHAR t1[] = L"one.example", t2[] = L"two.example";
        T_LSA_FT_RECORD r1, r2;
        memset(&r1, 0, sizeof(r1)); memset(&r2, 0, sizeof(r2));
        r1.ForestTrustType = 0;
        r1.ForestTrustData.TopLevelName.Buffer = t1;
        r1.ForestTrustData.TopLevelName.Length = (USHORT)(wcslen(t1) * 2);
        r1.ForestTrustData.TopLevelName.MaximumLength = (USHORT)((wcslen(t1) + 1) * 2);
        r2.ForestTrustType = 0;
        r2.ForestTrustData.TopLevelName.Buffer = t2;
        r2.ForestTrustData.TopLevelName.Length = (USHORT)(wcslen(t2) * 2);
        r2.ForestTrustData.TopLevelName.MaximumLength = (USHORT)((wcslen(t2) + 1) * 2);
        T_LSA_FT_RECORD *pnew[2] = { &r1, &r2 };
        T_LSA_FT_RECORD *pold[1] = { &r1 };
        T_LSA_FT_INFO fnew = { 2, pnew }, fold = { 1, pold };
        T_LSA_FT_INFO *merged = NULL;
        DWORD rc = pMerge(L"corp.example", &fnew, &fold, &merged);
        CHECK(rc == NERR_Success && merged != NULL && merged->RecordCount == 2,
              "15c normal merge rc=%lu count=%lu", (unsigned long)rc, merged ? (unsigned long)merged->RecordCount : 0ul);
        if (merged) NetApiBufferFree(merged);
    }
}

/* =========================================================================
 * H12N-6: wldap32 ldap_tls_verify_cb AppCall + UnwindUndo (tls mode)
 * ========================================================================= */
static jmp_buf g_ldap_jmp;
static volatile LONG g_ldap_cb_hits = 0;

static BOOLEAN __cdecl ldap_cb_longjmp(PLDAP ld, PCCERT_CONTEXT *cert)
{
    (void)ld;
    if (cert && *cert) {
        CertFreeCertificateContext(*cert);
        *cert = NULL;
    }
    InterlockedIncrement(&g_ldap_cb_hits);
    longjmp(g_ldap_jmp, 1);
    return FALSE;
}

static BOOLEAN __cdecl ldap_cb_accept(PLDAP ld, PCCERT_CONTEXT *cert)
{
    (void)ld;
    if (cert && *cert) {
        CertFreeCertificateContext(*cert);
        *cert = NULL;
    }
    InterlockedIncrement(&g_ldap_cb_hits);
    return TRUE;
}

typedef struct {
    LDAP *ld;
    ULONG rc_connect;
    ULONG rc_bind;
    ULONG rc_stop;
} LdapPeerCtx;

static DWORD WINAPI ldap_peer_connect_thread(void *param)
{
    LdapPeerCtx *c = (LdapPeerCtx *)param;
    LDAP_TIMEVAL tv = { 0, 500000 }; /* 500 ms */
    c->rc_connect = ldap_connect(c->ld, &tv);
    if (c->rc_connect == LDAP_SUCCESS)
        c->rc_bind = ldap_simple_bind_sA(c->ld, "cn=h12n6", "pw");
    return 0;
}

static DWORD WINAPI ldap_peer_bind_thread(void *param)
{
    LdapPeerCtx *c = (LdapPeerCtx *)param;
    c->rc_bind = ldap_simple_bind_sA(c->ld, "cn=h12n6_after_starttls", "pw");
    return 0;
}

static void test_h12n6_wldap_tls_unwind(ULONG port)
{
    /* 6a: LDAPS ldap_connect unwinds via longjmp out of VERIFYSERVERCERT -> s->connecting must not wedge */
    {
        LDAP *ld = ldap_sslinitA("127.0.0.1", port, 1);
        CHECK(ld != NULL, "6a ldap_sslinitA failed");
        if (ld) {
            ULONG ver = LDAP_VERSION3;
            ldap_set_optionW(ld, LDAP_OPT_PROTOCOL_VERSION, &ver);
            ldap_set_optionW(ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)ldap_cb_longjmp);
            g_ldap_cb_hits = 0;
            int unwound = 0;
            if (setjmp(g_ldap_jmp) == 0) {
                (void)ldap_connect(ld, NULL);
            } else {
                unwound = 1;
            }
            CHECK(unwound == 1 && g_ldap_cb_hits == 1, "6a expected longjmp from VERIFYSERVERCERT (unwound=%d hits=%ld)",
                  unwound, (long)g_ldap_cb_hits);

            /* Switch callback to accept and connect from a second thread: wedged s->connecting would fail/timeout */
            ldap_set_optionW(ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)ldap_cb_accept);
            LdapPeerCtx pc = { ld, 0xFFFF, 0xFFFF, 0 };
            HANDLE th = CreateThread(NULL, 0, ldap_peer_connect_thread, &pc, 0, NULL);
            DWORD w = WaitForSingleObject(th, 2000);
            CHECK(w == WAIT_OBJECT_0 && pc.rc_connect == LDAP_SUCCESS && pc.rc_bind == LDAP_SUCCESS,
                  "6a peer ldap_connect after unwind failed/wedged (w=%lu conn=%lu bind=%lu)",
                  (unsigned long)w, (unsigned long)pc.rc_connect, (unsigned long)pc.rc_bind);
            if (w != WAIT_OBJECT_0) TerminateThread(th, 1);
            CloseHandle(th);
            ldap_unbind(ld);
        }
    }

    /* 6b: StartTLS unwinds via longjmp out of VERIFYSERVERCERT -> s->exclusive must not wedge */
    {
        LDAP *ld = ldap_initA("127.0.0.1", port);
        CHECK(ld != NULL, "6b ldap_initA failed");
        if (ld) {
            ULONG ver = LDAP_VERSION3;
            ldap_set_optionW(ld, LDAP_OPT_PROTOCOL_VERSION, &ver);
            ldap_set_optionW(ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)ldap_cb_longjmp);
            g_ldap_cb_hits = 0;
            int unwound = 0;
            if (setjmp(g_ldap_jmp) == 0) {
                (void)ldap_start_tls_sA(ld, NULL, NULL, NULL, NULL);
            } else {
                unwound = 1;
            }
            CHECK(unwound == 1 && g_ldap_cb_hits == 1, "6b expected longjmp from StartTLS VERIFYSERVERCERT (unwound=%d hits=%ld)",
                  unwound, (long)g_ldap_cb_hits);

            /* Second thread calling ldap_simple_bind_sA blocks in session_wait_others_locked if s->exclusive wedged */
            LdapPeerCtx pc = { ld, 0, 0xFFFF, 0 };
            HANDLE th = CreateThread(NULL, 0, ldap_peer_bind_thread, &pc, 0, NULL);
            DWORD w = WaitForSingleObject(th, 1500);
            CHECK(w == WAIT_OBJECT_0 && pc.rc_bind == LDAP_SERVER_DOWN,
                  "6b peer bind after StartTLS unwind wedged/wrong rc (w=%lu bind=%lu want=%d)",
                  (unsigned long)w, (unsigned long)pc.rc_bind, LDAP_SERVER_DOWN);
            if (w != WAIT_OBJECT_0) TerminateThread(th, 1);
            CloseHandle(th);
            ldap_unbind(ld);
        }
    }

    /* 6c: Auto-connecting ldap_simple_bind_sA (no prior ldap_connect) unwinds via longjmp out of VERIFYSERVERCERT */
    {
        LDAP *ld = ldap_sslinitA("127.0.0.1", port, 1);
        CHECK(ld != NULL, "6c ldap_sslinitA failed");
        if (ld) {
            ULONG ver = LDAP_VERSION3;
            ldap_set_optionW(ld, LDAP_OPT_PROTOCOL_VERSION, &ver);
            ldap_set_optionW(ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)ldap_cb_longjmp);
            g_ldap_cb_hits = 0;
            int unwound = 0;
            if (setjmp(g_ldap_jmp) == 0) {
                (void)ldap_simple_bind_sA(ld, "cn=h12n6_auto", "pw");
            } else {
                unwound = 1;
            }
            CHECK(unwound == 1 && g_ldap_cb_hits == 1, "6c expected longjmp from auto-connect bind (unwound=%d hits=%ld)",
                  unwound, (long)g_ldap_cb_hits);

            ldap_set_optionW(ld, LDAP_OPT_SERVER_CERTIFICATE, (void *)ldap_cb_accept);
            LdapPeerCtx pc = { ld, 0xFFFF, 0xFFFF, 0 };
            HANDLE th = CreateThread(NULL, 0, ldap_peer_connect_thread, &pc, 0, NULL);
            DWORD w = WaitForSingleObject(th, 2000);
            CHECK(w == WAIT_OBJECT_0 && pc.rc_connect == LDAP_SUCCESS && pc.rc_bind == LDAP_SUCCESS,
                  "6c peer connect+bind after auto-connect unwind failed (w=%lu conn=%lu bind=%lu)",
                  (unsigned long)w, (unsigned long)pc.rc_connect, (unsigned long)pc.rc_bind);
            if (w != WAIT_OBJECT_0) TerminateThread(th, 1);
            CloseHandle(th);
            CHECK(ldap_unbind(ld) == LDAP_SUCCESS, "6c ldap_unbind failed");
        }
    }
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "tls") == 0) {
        ULONG port = (ULONG)strtoul(argv[2], NULL, 10);
        CHECK(port > 0 && port <= 65535, "invalid port %s", argv[2]);
        if (port > 0 && port <= 65535) test_h12n6_wldap_tls_unwind(port);
        if (g_fails == 0) {
            printf("TEST_H12_W1B_CFG_NET_1440 TLS OK\n");
            return 0;
        }
        printf("TEST_H12_W1B_CFG_NET_1440 TLS FAILED (%d)\n", g_fails);
        return 1;
    }

    PVOID veh = AddVectoredExceptionHandler(1, race_veh);
    HMODULE hcm = LoadLibraryA("cfgmgr32.dll");
    CHECK(hcm != NULL, "LoadLibrary(cfgmgr32.dll) failed");
    if (hcm) {
        test_h12n5_devquery(hcm);
        test_h12n9_cm_prop_cap(hcm);
    }
    test_h12n7_netapi_caps_and_offlock();
    test_h12n8_setjob_offlock();
    test_h12n15_ds_merge_fti();
    test_h12n18_netbios_post_appcall();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails == 0) {
        printf("TEST_H12_W1B_CFG_NET_1440 OK\n");
        return 0;
    }
    printf("TEST_H12_W1B_CFG_NET_1440 FAILED (%d)\n", g_fails);
    return 1;
}
