/*
 * Hunt 44 P1/P2 Regression Test (advapi32_ext, p2_web_script_classes, propsys):
 *  - H44-SCW-06/08 (advapi32_ext): OpenEncryptedFileRawW RO *ctx_out + KeepErrno;
 *    ReadEncryptedFileRaw / WriteEncryptedFileRaw SEH unwind + TerminateThread FD leak
 *    checks + KeepErrno strictly off guest callbacks.
 *  - H44-SCW-04/07 (advapi32_ext): LsaCreateSecret/LsaOpenSecret/LsaQuerySecret RO
 *    output rollback (no collision leak, no clobber), SaferGetPolicyInformation RO buf
 *    no *req clobber, AuditSetSystemPolicy/LsaStorePrivateData roundtrip.
 *  - H44-CSI-09 (p2_web_script_classes): ScriptProcEnum::Next tt_probe_peek_copy on
 *    unreadable FUNCDESC, upfront RO rgVar no *pCeltFetched clobber, mid-callback
 *    RW->RO on pCeltFetched / rgVar with pos_ rollback.
 *  - H44-CSI-10 (propsys): LeafConditionImpl::{GetComparisonInfo, GetInputTerms,
 *    GetLeafConditionInfo} multi-output upfront RO no-clobber & normal success.
 */
#ifndef COBJMACROS
#define COBJMACROS
#endif
#ifndef INITGUID
#define INITGUID
#endif

#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oaidl.h>
#include <propsys.h>
#include <propvarutil.h>
#include <errno.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- SEH helper via VEH + setjmp ---- */
#define TEST_EXC_H44 0xE0440001u
static jmp_buf g_jmp;
static volatile LONG g_jmp_armed = 0;

static LONG CALLBACK h44_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == TEST_EXC_H44 &&
        InterlockedCompareExchange(&g_jmp_armed, 0, 1) == 1) {
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int count_open_fds(void)
{
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA("Z:\\proc\\self\\fd\\*", &fd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    int n = 0;
    do {
        if (fd.cFileName[0] >= '0' && fd.cFileName[0] <= '9') n++;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return n;
}

/* ================================================================== 1. EFS Raw (H44-SCW-06/08) */
typedef struct {
    BYTE data[64];
    ULONG len;
    int sent;
    int do_throw;
    int set_errno_val;
    HANDLE ready_ev;
    HANDLE block_ev;
} EfsCbState;

static DWORD WINAPI h44_efs_import_cb(PBYTE pbData, PVOID pvCtx, PULONG pulLen)
{
    EfsCbState *s = (EfsCbState *)pvCtx;
    if (s->set_errno_val) errno = s->set_errno_val;
    if (s->ready_ev) SetEvent(s->ready_ev);
    if (s->block_ev) WaitForSingleObject(s->block_ev, 5000);
    if (s->do_throw) RaiseException(TEST_EXC_H44, 0, 0, NULL);
    if (s->sent) { *pulLen = 0; return ERROR_SUCCESS; }
    ULONG n = s->len;
    if (n > *pulLen) n = *pulLen;
    memcpy(pbData, s->data, n);
    *pulLen = n;
    s->sent = 1;
    return ERROR_SUCCESS;
}

static DWORD WINAPI h44_efs_export_cb(PBYTE pbData, PVOID pvCtx, ULONG ulLen)
{
    EfsCbState *s = (EfsCbState *)pvCtx;
    if (s->set_errno_val) errno = s->set_errno_val;
    if (s->ready_ev) SetEvent(s->ready_ev);
    if (s->block_ev) WaitForSingleObject(s->block_ev, 5000);
    if (s->do_throw) RaiseException(TEST_EXC_H44, 0, 0, NULL);
    if (ulLen > 0 && s->len + ulLen <= sizeof(s->data)) {
        memcpy(s->data + s->len, pbData, ulLen);
        s->len += ulLen;
    }
    return ERROR_SUCCESS;
}

typedef struct {
    DWORD (WINAPI *pRead)(PFE_EXPORT_FUNC, PVOID, PVOID);
    void *ctx;
    EfsCbState *st;
} EfsTermArg;

static DWORD WINAPI efs_term_thread(LPVOID p)
{
    EfsTermArg *a = (EfsTermArg *)p;
    return a->pRead(h44_efs_export_cb, a->st, a->ctx);
}

static void test_efs_raw(HMODULE adv)
{
    DWORD (WINAPI *pOpen)(LPCWSTR, ULONG, PVOID *) = (void *)GetProcAddress(adv, "OpenEncryptedFileRawW");
    DWORD (WINAPI *pRead)(PFE_EXPORT_FUNC, PVOID, PVOID) = (void *)GetProcAddress(adv, "ReadEncryptedFileRaw");
    DWORD (WINAPI *pWrite)(PFE_IMPORT_FUNC, PVOID, PVOID) = (void *)GetProcAddress(adv, "WriteEncryptedFileRaw");
    void  (WINAPI *pClose)(PVOID) = (void *)GetProcAddress(adv, "CloseEncryptedFileRaw");
    BOOL  (WINAPI *pEncrypt)(LPCWSTR) = (void *)GetProcAddress(adv, "EncryptFileW");
    CHECK(pOpen && pRead && pWrite && pClose && pEncrypt, "EFS exports present");
    if (!pOpen || !pRead || !pWrite || !pClose || !pEncrypt) return;

    WCHAR tdir[MAX_PATH], fpath[MAX_PATH], missing[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tdir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    swprintf(fpath, MAX_PATH, L"%lsh44_efs_%lu.dat", tdir, (unsigned long)GetCurrentProcessId());
    swprintf(missing, MAX_PATH, L"%lsh44_efs_no_such_%lu.dat", tdir, (unsigned long)GetCurrentProcessId());

    /* RO *ctx_out must fail cleanly without crashing or leaking FDs */
    void **ro_ctx = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_ctx != NULL, "VirtualAlloc ro_ctx");
    if (ro_ctx) {
        *ro_ctx = (void *)(uintptr_t)0xCAFEu;
        DWORD oldp = 0;
        VirtualProtect(ro_ctx, 4096, PAGE_READONLY, &oldp);
        int fd0 = count_open_fds();
        for (int i = 0; i < 8; i++) {
            DWORD r = pOpen(fpath, CREATE_FOR_IMPORT, ro_ctx);
            CHECK(r != ERROR_SUCCESS, "OpenEncryptedFileRawW RO ctx_out fails r=%lu", (unsigned long)r);
            CHECK(*ro_ctx == (void *)(uintptr_t)0xCAFEu, "RO ctx_out untouched");
        }
        int fd1 = count_open_fds();
        CHECK(fd0 < 0 || fd1 - fd0 <= 1, "RO ctx_out FD leak: before=%d after=%d", fd0, fd1);
        VirtualFree(ro_ctx, 0, MEM_RELEASE);
    }

    /* KeepErrno across EncryptFileW and OpenEncryptedFileRawW(missing) */
    errno = 42;
    (void)pEncrypt(missing);
    CHECK(errno == 42, "EncryptFileW preserves errno (got %d)", errno);

    void *ctx = NULL;
    errno = 43;
    CHECK(pOpen(missing, 0, &ctx) != ERROR_SUCCESS, "OpenEncryptedFileRawW missing fails");
    CHECK(errno == 43, "OpenEncryptedFileRawW(missing) preserves errno (got %d)", errno);

    /* Write + Read roundtrip with KeepErrno off guest callbacks */
    errno = 44;
    CHECK(pOpen(fpath, CREATE_FOR_IMPORT, &ctx) == ERROR_SUCCESS && ctx, "OpenEncryptedFileRawW import");
    CHECK(errno == 44, "OpenEncryptedFileRawW(import) preserves errno (got %d)", errno);

    EfsCbState ws = { "H44-EFS-KEEPERRNO!", 18, 0, 0, 77, NULL, NULL };
    errno = 45;
    CHECK(pWrite(h44_efs_import_cb, &ws, ctx) == ERROR_SUCCESS, "WriteEncryptedFileRaw");
    CHECK(errno == 77, "WriteEncryptedFileRaw keeps callback errno=77 (got %d)", errno);
    errno = 46;
    pClose(ctx);
    CHECK(errno == 46, "CloseEncryptedFileRaw preserves errno (got %d)", errno);

    ctx = NULL;
    CHECK(pOpen(fpath, 0, &ctx) == ERROR_SUCCESS && ctx, "OpenEncryptedFileRawW export");
    EfsCbState rs = { {0}, 0, 0, 0, 88, NULL, NULL };
    errno = 47;
    CHECK(pRead(h44_efs_export_cb, &rs, ctx) == ERROR_SUCCESS && rs.len == 18 &&
          memcmp(rs.data, "H44-EFS-KEEPERRNO!", 18) == 0, "ReadEncryptedFileRaw roundtrip");
    CHECK(errno == 88, "ReadEncryptedFileRaw keeps callback errno=88 (got %d)", errno);

    /* Unwind + TerminateThread FD leak check */
    int fd_before = count_open_fds();
    int caught = 0;
    for (int i = 0; i < 12; i++) {
        EfsCbState us = { {0}, 0, 0, 1, 0, NULL, NULL };
        if (setjmp(g_jmp) == 0) {
            InterlockedExchange(&g_jmp_armed, 1);
            (void)pRead(h44_efs_export_cb, &us, ctx);
            InterlockedExchange(&g_jmp_armed, 0);
        } else {
            caught++;
        }
    }
    CHECK(caught == 12, "ReadEncryptedFileRaw unwind caught=%d", caught);

    HANDLE ev_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev_block = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 6; i++) {
        ResetEvent(ev_ready);
        ResetEvent(ev_block);
        EfsCbState ts = { {0}, 0, 0, 0, 0, ev_ready, ev_block };
        EfsTermArg ta = { pRead, ctx, &ts };
        HANDLE th = CreateThread(NULL, 0, efs_term_thread, &ta, 0, NULL);
        CHECK(th != NULL, "CreateThread efs_term %d", i);
        if (th) {
            WaitForSingleObject(ev_ready, 3000);
            TerminateThread(th, 99);
            WaitForSingleObject(th, 3000);
            CloseHandle(th);
        }
    }
    CloseHandle(ev_ready);
    CloseHandle(ev_block);
    pClose(ctx);

    int fd_after = count_open_fds();
    CHECK(fd_before < 0 || fd_after - fd_before <= 2,
          "EFS unwind+TerminateThread FD leak: before=%d after=%d", fd_before, fd_after);
    DeleteFileW(fpath);
}

/* ================================================================== 2. LSA Secret & Safer (H44-SCW-04/07) */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} LSA_US_H44;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    LSA_US_H44 *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} LSA_OA_H44;

typedef struct {
    GUID  AuditSubCategoryGuid;
    ULONG AuditingInformation;
    GUID  AuditCategoryGuid;
} AUDIT_POL_H44;

static void test_lsa_and_safer(HMODULE adv)
{
    typedef LONG (WINAPI *open_pol_t)(LSA_US_H44 *, LSA_OA_H44 *, DWORD, HANDLE *);
    typedef LONG (WINAPI *close_t)(HANDLE);
    typedef LONG (WINAPI *csec_t)(HANDLE, LSA_US_H44 *, DWORD, HANDLE *);
    typedef LONG (WINAPI *osec_t)(HANDLE, LSA_US_H44 *, DWORD, HANDLE *);
    typedef LONG (WINAPI *ssec_t)(HANDLE, LSA_US_H44 *, LSA_US_H44 *);
    typedef LONG (WINAPI *qsec_t)(HANDLE, LSA_US_H44 **, LARGE_INTEGER *, LSA_US_H44 **, LARGE_INTEGER *);
    typedef LONG (WINAPI *del_t)(HANDLE);
    typedef LONG (WINAPI *free_t)(PVOID);
    typedef LONG (WINAPI *store_pd_t)(HANDLE, LSA_US_H44 *, LSA_US_H44 *);
    typedef LONG (WINAPI *retr_pd_t)(HANDLE, LSA_US_H44 *, LSA_US_H44 **);
    typedef BOOL (WINAPI *safer_get_t)(DWORD, DWORD, DWORD, PVOID, DWORD *, PVOID);
    typedef BOOLEAN (WINAPI *audit_set_t)(const AUDIT_POL_H44 *, ULONG);
    typedef BOOLEAN (WINAPI *audit_qry_t)(const GUID *, ULONG, AUDIT_POL_H44 **);
    typedef void (WINAPI *audit_free_t)(PVOID);

    open_pol_t pOpenPol = (open_pol_t)(void *)GetProcAddress(adv, "LsaOpenPolicy");
    close_t    pClose   = (close_t)(void *)GetProcAddress(adv, "LsaClose");
    csec_t     pCSec    = (csec_t)(void *)GetProcAddress(adv, "LsaCreateSecret");
    osec_t     pOSec    = (osec_t)(void *)GetProcAddress(adv, "LsaOpenSecret");
    ssec_t     pSSec    = (ssec_t)(void *)GetProcAddress(adv, "LsaSetSecret");
    qsec_t     pQSec    = (qsec_t)(void *)GetProcAddress(adv, "LsaQuerySecret");
    del_t      pDel     = (del_t)(void *)GetProcAddress(adv, "LsaDelete");
    free_t     pFree    = (free_t)(void *)GetProcAddress(adv, "LsaFreeMemory");
    store_pd_t pStorePD = (store_pd_t)(void *)GetProcAddress(adv, "LsaStorePrivateData");
    retr_pd_t  pRetrPD  = (retr_pd_t)(void *)GetProcAddress(adv, "LsaRetrievePrivateData");
    safer_get_t pSafer  = (safer_get_t)(void *)GetProcAddress(adv, "SaferGetPolicyInformation");
    audit_set_t pAudSet = (audit_set_t)(void *)GetProcAddress(adv, "AuditSetSystemPolicy");
    audit_qry_t pAudQry = (audit_qry_t)(void *)GetProcAddress(adv, "AuditQuerySystemPolicy");
    audit_free_t pAudFree = (audit_free_t)(void *)GetProcAddress(adv, "AuditFree");
    CHECK(pOpenPol && pClose && pCSec && pOSec && pSSec && pQSec && pDel && pFree && pSafer,
          "LSA/Safer exports present");
    if (!pOpenPol || !pClose || !pCSec || !pOSec || !pSSec || !pQSec || !pDel || !pFree || !pSafer) return;

    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");
    if (!ro_page) return;
    memset(ro_page, 0xA5, 4096);
    DWORD oldp = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

    LSA_OA_H44 oa = {0};
    oa.Length = sizeof(oa);
    HANDLE pol = NULL;
    LONG st = pOpenPol(NULL, &oa, 0x000F0FFFu, &pol);
    CHECK(st == 0 && pol != NULL, "LsaOpenPolicy st=0x%08lx", (unsigned long)st);
    if (st == 0 && pol) {
        WCHAR sname_w[64];
        swprintf(sname_w, 64, L"H44Sec_%lu", (unsigned long)GetCurrentProcessId());
        LSA_US_H44 sname = { (USHORT)(wcslen(sname_w) * sizeof(WCHAR)), (USHORT)((wcslen(sname_w) + 1) * sizeof(WCHAR)), sname_w };

        /* RO secret_out must fail and NOT reserve/leak the secret name */
        st = pCSec(pol, &sname, 0x000F0003u, (HANDLE *)ro_page);
        CHECK(st != 0, "LsaCreateSecret(RO out) fails st=0x%08lx", (unsigned long)st);

        HANDLE hsec = NULL;
        st = pCSec(pol, &sname, 0x000F0003u, &hsec);
        CHECK(st == 0 && hsec != NULL, "LsaCreateSecret(RW out) after RO fail succeeds st=0x%08lx", (unsigned long)st);

        if (st == 0 && hsec) {
            CHECK(pOSec(pol, &sname, 0x000F0003u, (HANDLE *)ro_page) != 0, "LsaOpenSecret(RO out) fails");

            WCHAR cur_w[] = L"curval1440";
            WCHAR old_w[] = L"oldval1440";
            LSA_US_H44 cur_u = { (USHORT)(wcslen(cur_w) * 2), (USHORT)((wcslen(cur_w) + 1) * 2), cur_w };
            LSA_US_H44 old_u = { (USHORT)(wcslen(old_w) * 2), (USHORT)((wcslen(old_w) + 1) * 2), old_w };
            CHECK(pSSec(hsec, &cur_u, &old_u) == 0, "LsaSetSecret");

            /* LsaQuerySecret: RW curr_val sentinel + RO old_val must NOT clobber curr_val */
            LSA_US_H44 *cv = (LSA_US_H44 *)(uintptr_t)0x1234u;
            LARGE_INTEGER ct; ct.QuadPart = 0x55AA55AA;
            st = pQSec(hsec, &cv, &ct, (LSA_US_H44 **)ro_page, NULL);
            CHECK(st != 0 && cv == (LSA_US_H44 *)(uintptr_t)0x1234u && ct.QuadPart == 0x55AA55AA,
                  "LsaQuerySecret(RO old_val) no-clobber st=0x%08lx cv=%p", (unsigned long)st, (void *)cv);

            /* Normal LsaQuerySecret succeeds */
            cv = NULL;
            LSA_US_H44 *ov = NULL;
            LARGE_INTEGER ot; ot.QuadPart = 0;
            st = pQSec(hsec, &cv, &ct, &ov, &ot);
            CHECK(st == 0 && cv && ov && cv->Length == cur_u.Length && ov->Length == old_u.Length,
                  "LsaQuerySecret normal st=0x%08lx", (unsigned long)st);
            if (cv) pFree(cv);
            if (ov) pFree(ov);

            CHECK(pDel(hsec) == 0, "LsaDelete secret");
        }

        if (pStorePD && pRetrPD) {
            WCHAR pk_w[] = L"H44PrivKey";
            WCHAR pv_w[] = L"H44PrivData";
            LSA_US_H44 pku = { (USHORT)(wcslen(pk_w) * 2), (USHORT)((wcslen(pk_w) + 1) * 2), pk_w };
            LSA_US_H44 pvu = { (USHORT)(wcslen(pv_w) * 2), (USHORT)((wcslen(pv_w) + 1) * 2), pv_w };
            CHECK(pStorePD(pol, &pku, &pvu) == 0, "LsaStorePrivateData");
            CHECK(pRetrPD(pol, &pku, (LSA_US_H44 **)ro_page) != 0, "LsaRetrievePrivateData(RO out) fails");
            LSA_US_H44 *out_pd = NULL;
            CHECK(pRetrPD(pol, &pku, &out_pd) == 0 && out_pd && out_pd->Length == pvu.Length,
                  "LsaRetrievePrivateData normal");
            if (out_pd) pFree(out_pd);
            CHECK(pStorePD(pol, &pku, NULL) == 0, "LsaStorePrivateData delete");
        }

        pClose(pol);
    }

    /* SaferGetPolicyInformation: RO buf must NOT clobber *req */
    DWORD req = 0xBEEF1440u;
    CHECK(!pSafer(1, 1 /* LevelList */, 64, ro_page, &req, NULL) && req == 0xBEEF1440u,
          "SaferGetPolicyInformation(LevelList, RO buf) no *req clobber req=0x%lx", (unsigned long)req);
    req = 0xBEEF1441u;
    CHECK(!pSafer(1, 3 /* DefaultLevel */, 16, ro_page, &req, NULL) && req == 0xBEEF1441u,
          "SaferGetPolicyInformation(DefaultLevel, RO buf) no *req clobber req=0x%lx", (unsigned long)req);
    /* Size query still works */
    req = 0;
    CHECK(!pSafer(1, 1, 0, NULL, &req, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && req == 20,
          "SaferGetPolicyInformation(LevelList size query) req=%lu", (unsigned long)req);
    DWORD levels[5] = {0};
    CHECK(pSafer(1, 1, sizeof(levels), levels, &req, NULL) && req == 20 && levels[4] == 0x40000,
          "SaferGetPolicyInformation(LevelList normal)");

    if (pAudSet && pAudQry && pAudFree) {
        GUID sub = { 0x0CCE9215, 0x69AE, 0x11D9, { 0xBE,0xD3,0x50,0x50,0x54,0x50,0x30,0x30 } };
        AUDIT_POL_H44 ap = { sub, 3, {0} };
        CHECK(pAudSet(&ap, 1), "AuditSetSystemPolicy insert");
        ap.AuditingInformation = 1;
        CHECK(pAudSet(&ap, 1), "AuditSetSystemPolicy update");
        AUDIT_POL_H44 *q = NULL;
        CHECK(pAudQry(&sub, 1, &q) && q && q->AuditingInformation == 1, "AuditQuerySystemPolicy");
        if (q) pAudFree(q);
    }

    /* SaferCreateLevel + SaferGetLevelInformation RO no-clobber & rollback */
    typedef BOOL (WINAPI *safer_create_t)(DWORD, DWORD, DWORD, PVOID *, PVOID);
    typedef BOOL (WINAPI *safer_close_t)(PVOID);
    typedef BOOL (WINAPI *safer_get_lvl_t)(PVOID, DWORD, PVOID, DWORD, DWORD *);
    safer_create_t  pSaferCreate = (safer_create_t)(void *)GetProcAddress(adv, "SaferCreateLevel");
    safer_close_t   pSaferClose  = (safer_close_t)(void *)GetProcAddress(adv, "SaferCloseLevel");
    safer_get_lvl_t pSaferGetLvl = (safer_get_lvl_t)(void *)GetProcAddress(adv, "SaferGetLevelInformation");
    if (pSaferCreate && pSaferClose && pSaferGetLvl) {
        CHECK(!pSaferCreate(1, 0x40000, 1, (PVOID *)ro_page, NULL), "SaferCreateLevel(RO handle_out) fails");
        void *hlvl = NULL;
        CHECK(pSaferCreate(1, 0x40000, 1, &hlvl, NULL) && hlvl, "SaferCreateLevel normal");
        if (hlvl) {
            DWORD osz = 0xCAFE1440u;
            CHECK(!pSaferGetLvl(hlvl, 1, ro_page, 16, &osz) && osz == 0xCAFE1440u,
                  "SaferGetLevelInformation(RO buf) no *out_size clobber osz=0x%lx", (unsigned long)osz);
            DWORD lid = 0; osz = 0;
            CHECK(pSaferGetLvl(hlvl, 1, &lid, sizeof(lid), &osz) && lid == 0x40000 && osz == sizeof(DWORD),
                  "SaferGetLevelInformation normal");
            CHECK(pSaferClose(hlvl), "SaferCloseLevel");
        }
    }

    /* LsaCreateTrustedDomainEx / LsaOpenTrustedDomainByName / LsaEnumerateTrustedDomains{,Ex} RO checks */
    typedef struct {
        LSA_US_H44 Name;
        LSA_US_H44 FlatName;
        PVOID Sid;
        ULONG TrustDirection;
        ULONG TrustType;
        ULONG TrustAttributes;
    } TD_INFO_EX_H44;
    typedef LONG (WINAPI *ctd_ex_t)(HANDLE, TD_INFO_EX_H44 *, PVOID, DWORD, HANDLE *);
    typedef LONG (WINAPI *otd_nm_t)(HANDLE, LSA_US_H44 *, DWORD, HANDLE *);
    typedef LONG (WINAPI *etd_t)(HANDLE, ULONG *, PVOID *, ULONG, ULONG *);
    typedef LONG (WINAPI *dtd_t)(HANDLE, PVOID);
    ctd_ex_t pCtdEx = (ctd_ex_t)(void *)GetProcAddress(adv, "LsaCreateTrustedDomainEx");
    otd_nm_t pOtdNm = (otd_nm_t)(void *)GetProcAddress(adv, "LsaOpenTrustedDomainByName");
    etd_t    pEtd   = (etd_t)(void *)GetProcAddress(adv, "LsaEnumerateTrustedDomains");
    etd_t    pEtdEx = (etd_t)(void *)GetProcAddress(adv, "LsaEnumerateTrustedDomainsEx");
    dtd_t    pDtd   = (dtd_t)(void *)GetProcAddress(adv, "LsaDeleteTrustedDomain");
    if (pCtdEx && pOtdNm && pEtd && pEtdEx && pDtd) {
        HANDLE pol2 = NULL;
        if (pOpenPol(NULL, &oa, 0x000F0FFFu, &pol2) == 0 && pol2) {
            BYTE sid_b[16] = { 1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 0x44, 0x14, 0, 0 };
            WCHAR td_w[64];
            swprintf(td_w, 64, L"h44td%lu.example", (unsigned long)GetCurrentProcessId());
            TD_INFO_EX_H44 tdi = {0};
            tdi.Name.Buffer = td_w;
            tdi.Name.Length = (USHORT)(wcslen(td_w) * 2);
            tdi.Name.MaximumLength = (USHORT)((wcslen(td_w) + 1) * 2);
            tdi.Sid = sid_b;
            tdi.TrustDirection = 2;
            tdi.TrustType = 1;
            CHECK(pCtdEx(pol2, &tdi, NULL, 0x000F007Fu, (HANDLE *)ro_page) != 0,
                  "LsaCreateTrustedDomainEx(RO dom_out) fails");
            HANDLE htd = NULL;
            CHECK(pCtdEx(pol2, &tdi, NULL, 0x000F007Fu, &htd) == 0 && htd != NULL,
                  "LsaCreateTrustedDomainEx(RW dom_out, empty FlatName) succeeds");
            if (htd) {
                CHECK(pOtdNm(pol2, &tdi.Name, 0x000F007Fu, (HANDLE *)ro_page) != 0,
                      "LsaOpenTrustedDomainByName(RO dom_out) fails");
                HANDLE htd2 = NULL;
                CHECK(pOtdNm(pol2, &tdi.Name, 0x000F007Fu, &htd2) == 0 && htd2 != NULL,
                      "LsaOpenTrustedDomainByName normal");
                if (htd2) pClose(htd2);

                ULONG ectx = 0, ecnt = 0x5555u;
                void *ebuf = (void *)(uintptr_t)0x3333u;
                CHECK(pEtd(pol2, &ectx, (PVOID *)ro_page, 0xFFFFFFFFu, &ecnt) != 0 && ecnt == 0x5555u,
                      "LsaEnumerateTrustedDomains(RO buf_out) fails without clobbering count");
                CHECK(pEtdEx(pol2, &ectx, &ebuf, 0xFFFFFFFFu, (ULONG *)ro_page) != 0 && ebuf == (void *)(uintptr_t)0x3333u,
                      "LsaEnumerateTrustedDomainsEx(RO count_out) fails without clobbering buf");
                ectx = 0; ecnt = 0; ebuf = NULL;
                LONG est = pEtd(pol2, &ectx, &ebuf, 0xFFFFFFFFu, &ecnt);
                CHECK((est == 0 || est == 0x105) && ebuf && ecnt >= 1, "LsaEnumerateTrustedDomains normal");
                if (ebuf) pFree(ebuf);
                ectx = 0; ecnt = 0; ebuf = NULL;
                est = pEtdEx(pol2, &ectx, &ebuf, 0xFFFFFFFFu, &ecnt);
                CHECK((est == 0 || est == 0x105) && ebuf && ecnt >= 1, "LsaEnumerateTrustedDomainsEx normal");
                if (ebuf) pFree(ebuf);

                pClose(htd);
                CHECK(pDtd(pol2, sid_b) == 0, "LsaDeleteTrustedDomain");
            }
            pClose(pol2);
        }
    }

    VirtualFree(ro_page, 0, MEM_RELEASE);
}

/* ================================================================== 3. ScriptProcEnum (H44-CSI-09) */
static const GUID kCLSID_ScriptControl = { 0x0E59F1D5, 0x1FBE, 0x11D0, { 0x8F,0xF2,0x00,0xA0,0xD1,0x00,0x38,0xBC } };
static const GUID kIID_IScriptControl  = { 0x0E59F1D3, 0x1FBE, 0x11D0, { 0x8F,0xF2,0x00,0xA0,0xD1,0x00,0x38,0xBC } };
static const GUID kIID_IActiveScript   = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
static const GUID kIID_IActiveScriptParse32 = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
static const GUID kIID_IActiveScriptParse64 = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97,0xEA,0xD5,0x2C,0xB4,0xD7,0x6D,0x17 } };
static const GUID kCLSID_H44Lang       = { 0x7A441440, 0xBEEF, 0x4144, { 0x90,0x44,0x14,0x40,0x00,0x00,0x44,0x01 } };

typedef struct IScriptProcColl_h44 IScriptProcColl_h44;
typedef struct {
    HRESULT (WINAPI *QI)(IScriptProcColl_h44 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IScriptProcColl_h44 *);
    ULONG   (WINAPI *Release)(IScriptProcColl_h44 *);
    HRESULT (WINAPI *GetTypeInfoCount)(IScriptProcColl_h44 *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IScriptProcColl_h44 *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IScriptProcColl_h44 *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IScriptProcColl_h44 *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get__NewEnum)(IScriptProcColl_h44 *, IUnknown **);
    HRESULT (WINAPI *get_Item)(IScriptProcColl_h44 *, VARIANT, void **);
    HRESULT (WINAPI *get_Count)(IScriptProcColl_h44 *, LONG *);
} IScriptProcCollVtbl_h44;
struct IScriptProcColl_h44 { const IScriptProcCollVtbl_h44 *lpVtbl; };

typedef struct IScriptCtrl_h44 IScriptCtrl_h44;
typedef struct {
    HRESULT (WINAPI *QI)(IScriptCtrl_h44 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IScriptCtrl_h44 *);
    ULONG   (WINAPI *Release)(IScriptCtrl_h44 *);
    HRESULT (WINAPI *GetTypeInfoCount)(IScriptCtrl_h44 *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IScriptCtrl_h44 *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IScriptCtrl_h44 *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IScriptCtrl_h44 *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Language)(IScriptCtrl_h44 *, BSTR *);
    HRESULT (WINAPI *put_Language)(IScriptCtrl_h44 *, BSTR);
    HRESULT (WINAPI *get_State)(IScriptCtrl_h44 *, LONG *);
    HRESULT (WINAPI *put_State)(IScriptCtrl_h44 *, LONG);
    HRESULT (WINAPI *put_SitehWnd)(IScriptCtrl_h44 *, LONG);
    HRESULT (WINAPI *get_SitehWnd)(IScriptCtrl_h44 *, LONG *);
    HRESULT (WINAPI *get_Timeout)(IScriptCtrl_h44 *, LONG *);
    HRESULT (WINAPI *put_Timeout)(IScriptCtrl_h44 *, LONG);
    HRESULT (WINAPI *get_AllowUI)(IScriptCtrl_h44 *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_AllowUI)(IScriptCtrl_h44 *, VARIANT_BOOL);
    HRESULT (WINAPI *get_UseSafeSubset)(IScriptCtrl_h44 *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_UseSafeSubset)(IScriptCtrl_h44 *, VARIANT_BOOL);
    HRESULT (WINAPI *get_Modules)(IScriptCtrl_h44 *, void **);
    HRESULT (WINAPI *get_Error)(IScriptCtrl_h44 *, void **);
    HRESULT (WINAPI *get_CodeObject)(IScriptCtrl_h44 *, IDispatch **);
    HRESULT (WINAPI *get_Procedures)(IScriptCtrl_h44 *, IScriptProcColl_h44 **);
} IScriptCtrlVtbl_h44;
struct IScriptCtrl_h44 { const IScriptCtrlVtbl_h44 *lpVtbl; };

/* Mock ITypeInfo whose GetFuncDesc / GetNames drives RW->RO and bad-FD cases */
static int    g_ti_mode = 0; /* 0=normal, 1=flip fetched RO, 2=flip rgVar RO, 3=NOACCESS FUNCDESC */
static void  *g_ti_flip_page = NULL;
static void  *g_ti_noaccess_page = NULL;
static TYPEATTR g_mock_ta;
static FUNCDESC g_mock_fd[2];

typedef struct { const ITypeInfoVtbl *lpVtbl; LONG refs; } MockTI;
static HRESULT STDMETHODCALLTYPE mti_qi(ITypeInfo *self, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ITypeInfo)) {
        *ppv = self;
        InterlockedIncrement(&((MockTI *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mti_addref(ITypeInfo *self) { return (ULONG)InterlockedIncrement(&((MockTI *)self)->refs); }
static ULONG STDMETHODCALLTYPE mti_rel(ITypeInfo *self) { return (ULONG)InterlockedDecrement(&((MockTI *)self)->refs); }
static HRESULT STDMETHODCALLTYPE mti_get_ta(ITypeInfo *self, TYPEATTR **pp) { (void)self; *pp = &g_mock_ta; return S_OK; }
static HRESULT STDMETHODCALLTYPE mti_get_tc(ITypeInfo *self, ITypeComp **pp) { (void)self; *pp = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mti_get_fd(ITypeInfo *self, UINT idx, FUNCDESC **pp)
{
    (void)self;
    if (g_ti_mode == 3) { *pp = (FUNCDESC *)g_ti_noaccess_page; return S_OK; }
    if (idx >= 2) return TYPE_E_ELEMENTNOTFOUND;
    *pp = &g_mock_fd[idx];
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mti_get_vd(ITypeInfo *self, UINT i, VARDESC **pp) { (void)self; (void)i; *pp = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mti_get_names(ITypeInfo *self, MEMBERID memid, BSTR *rgb, UINT cMax, UINT *pc)
{
    (void)self;
    if ((g_ti_mode == 1 || g_ti_mode == 2) && g_ti_flip_page) {
        DWORD oldp = 0;
        VirtualProtect(g_ti_flip_page, 4096, PAGE_READONLY, &oldp);
    }
    if (cMax >= 1) {
        rgb[0] = SysAllocString(memid == 100 ? L"ProcZero" : L"ProcOne");
        *pc = 1;
        return S_OK;
    }
    *pc = 0;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mti_stub_hr(ITypeInfo *self, ...) { (void)self; return E_NOTIMPL; }
static void STDMETHODCALLTYPE mti_rel_ta(ITypeInfo *self, TYPEATTR *p) { (void)self; (void)p; }
static void STDMETHODCALLTYPE mti_rel_fd(ITypeInfo *self, FUNCDESC *p) { (void)self; (void)p; }
static void STDMETHODCALLTYPE mti_rel_vd(ITypeInfo *self, VARDESC *p) { (void)self; (void)p; }

static const ITypeInfoVtbl g_mti_vtbl = {
    mti_qi, mti_addref, mti_rel,
    mti_get_ta, mti_get_tc, mti_get_fd, mti_get_vd, mti_get_names,
    (void *)mti_stub_hr, (void *)mti_stub_hr, (void *)mti_stub_hr,
    (void *)mti_stub_hr, (void *)mti_stub_hr, (void *)mti_stub_hr,
    (void *)mti_stub_hr, (void *)mti_stub_hr, (void *)mti_stub_hr,
    (void *)mti_stub_hr, (void *)mti_stub_hr,
    mti_rel_ta, mti_rel_fd, mti_rel_vd
};
static MockTI g_mock_ti = { &g_mti_vtbl, 1 };

typedef struct { const IDispatchVtbl *lpVtbl; LONG refs; } MockDisp;
static HRESULT STDMETHODCALLTYPE mdisp_qi(IDispatch *self, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        *ppv = self; InterlockedIncrement(&((MockDisp *)self)->refs); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mdisp_addref(IDispatch *self) { return (ULONG)InterlockedIncrement(&((MockDisp *)self)->refs); }
static ULONG STDMETHODCALLTYPE mdisp_rel(IDispatch *self) { return (ULONG)InterlockedDecrement(&((MockDisp *)self)->refs); }
static HRESULT STDMETHODCALLTYPE mdisp_gtic(IDispatch *self, UINT *pc) { (void)self; *pc = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE mdisp_gti(IDispatch *self, UINT i, LCID l, ITypeInfo **pp)
{
    (void)self; (void)i; (void)l;
    mti_addref((ITypeInfo *)&g_mock_ti);
    *pp = (ITypeInfo *)&g_mock_ti;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mdisp_gids(IDispatch *self, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d)
{ (void)self; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mdisp_inv(IDispatch *self, DISPID d, REFIID r, LCID l, WORD w, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *u)
{ (void)self; (void)d; (void)r; (void)l; (void)w; (void)p; (void)v; (void)e; (void)u; return E_NOTIMPL; }
static const IDispatchVtbl g_mdisp_vtbl = { mdisp_qi, mdisp_addref, mdisp_rel, mdisp_gtic, mdisp_gti, mdisp_gids, mdisp_inv };
static MockDisp g_mock_disp = { &g_mdisp_vtbl, 1 };

typedef struct MockAS MockAS;
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetScriptSite)(void *, void *);
    HRESULT (WINAPI *GetScriptSite)(void *, REFIID, void **);
    HRESULT (WINAPI *SetScriptState)(void *, LONG);
    HRESULT (WINAPI *GetScriptState)(void *, LONG *);
    HRESULT (WINAPI *Close)(void *);
    HRESULT (WINAPI *AddNamedItem)(void *, LPCWSTR, DWORD);
    HRESULT (WINAPI *AddTypeLib)(void *, REFGUID, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *GetScriptDispatch)(void *, LPCWSTR, IDispatch **);
    HRESULT (WINAPI *GetCurrentScriptThreadID)(void *, DWORD *);
    HRESULT (WINAPI *GetScriptThreadID)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *GetScriptThreadState)(void *, DWORD, LONG *);
    HRESULT (WINAPI *InterruptScriptThread)(void *, DWORD, const EXCEPINFO *, DWORD);
    HRESULT (WINAPI *Clone)(void *, void **);
} MockASVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *InitNew)(void *);
    HRESULT (WINAPI *AddScriptlet)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD_PTR, ULONG, DWORD, BSTR *, EXCEPINFO *);
    HRESULT (WINAPI *ParseScriptText)(void *, LPCWSTR, LPCWSTR, IUnknown *, LPCWSTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
} MockASPVtbl;

struct MockAS {
    const MockASVtbl  *as_vtbl;
    const MockASPVtbl *asp_vtbl;
    LONG refs;
};
static MockAS g_mock_as;

static HRESULT WINAPI mas_qi(void *self, REFIID riid, void **ppv)
{
    (void)self;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IActiveScript)) {
        *ppv = &g_mock_as.as_vtbl; InterlockedIncrement(&g_mock_as.refs); return S_OK;
    }
    if (IsEqualIID(riid, &kIID_IActiveScriptParse32) || IsEqualIID(riid, &kIID_IActiveScriptParse64)) {
        *ppv = &g_mock_as.asp_vtbl; InterlockedIncrement(&g_mock_as.refs); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mas_addref(void *self) { (void)self; return (ULONG)InterlockedIncrement(&g_mock_as.refs); }
static ULONG WINAPI mas_rel(void *self) { (void)self; return (ULONG)InterlockedDecrement(&g_mock_as.refs); }
static HRESULT WINAPI mas_ok1(void *self, void *a) { (void)self; (void)a; return S_OK; }
static HRESULT WINAPI mas_ok_ss(void *self, LONG ss) { (void)self; (void)ss; return S_OK; }
static HRESULT WINAPI mas_get_ss(void *self, LONG *p) { (void)self; if (p) *p = 1; return S_OK; }
static HRESULT WINAPI mas_close(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI mas_add_item(void *self, LPCWSTR n, DWORD f) { (void)self; (void)n; (void)f; return S_OK; }
static HRESULT WINAPI mas_add_tl(void *self, REFGUID g, DWORD a, DWORD b, DWORD c) { (void)self; (void)g; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI mas_get_disp(void *self, LPCWSTR n, IDispatch **pp)
{
    (void)self; (void)n;
    mdisp_addref((IDispatch *)&g_mock_disp);
    *pp = (IDispatch *)&g_mock_disp;
    return S_OK;
}
static HRESULT WINAPI mas_notimpl(void *self, ...) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI masp_init(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI masp_parse(void *self, LPCWSTR a, LPCWSTR b, IUnknown *c, LPCWSTR d, DWORD_PTR e, ULONG f, DWORD g, VARIANT *h, EXCEPINFO *i)
{ (void)self; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; (void)i; return S_OK; }

static const MockASVtbl g_mas_vtbl = {
    mas_qi, mas_addref, mas_rel,
    mas_ok1, (void *)mas_notimpl, mas_ok_ss, mas_get_ss, mas_close,
    mas_add_item, mas_add_tl, mas_get_disp,
    (void *)mas_notimpl, (void *)mas_notimpl, (void *)mas_notimpl, (void *)mas_notimpl, (void *)mas_notimpl
};
static const MockASPVtbl g_masp_vtbl = {
    mas_qi, mas_addref, mas_rel, masp_init, (void *)mas_notimpl, masp_parse
};

typedef struct { const IClassFactoryVtbl *lpVtbl; LONG refs; } MockCF;
static HRESULT STDMETHODCALLTYPE mcf_qi(IClassFactory *self, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        *ppv = self; InterlockedIncrement(&((MockCF *)self)->refs); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mcf_addref(IClassFactory *self) { return (ULONG)InterlockedIncrement(&((MockCF *)self)->refs); }
static ULONG STDMETHODCALLTYPE mcf_rel(IClassFactory *self) { return (ULONG)InterlockedDecrement(&((MockCF *)self)->refs); }
static HRESULT STDMETHODCALLTYPE mcf_create(IClassFactory *self, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)self;
    if (outer) return CLASS_E_NOAGGREGATION;
    return mas_qi(&g_mock_as, riid, ppv);
}
static HRESULT STDMETHODCALLTYPE mcf_lock(IClassFactory *self, BOOL f) { (void)self; (void)f; return S_OK; }
static const IClassFactoryVtbl g_mcf_vtbl = { mcf_qi, mcf_addref, mcf_rel, mcf_create, mcf_lock };
static MockCF g_mock_cf = { &g_mcf_vtbl, 1 };

static void test_script_proc_enum(void)
{
#ifdef _WIN64
    /* msscript.ocx is 32-bit only on Windows 11; ScriptProcEnum::Next is exercised on i386. */
    IScriptCtrl_h44 *sc64 = NULL;
    HRESULT hr64 = CoCreateInstance(&kCLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER, &kIID_IScriptControl, (void **)&sc64);
    CHECK(hr64 == REGDB_E_CLASSNOTREG && sc64 == NULL, "x64 ScriptControl REGDB_E_CLASSNOTREG hr=0x%08lx", (unsigned long)hr64);
    return;
#else
    memset(&g_mock_ta, 0, sizeof(g_mock_ta));
    g_mock_ta.cFuncs = 2;
    memset(g_mock_fd, 0, sizeof(g_mock_fd));
    g_mock_fd[0].memid = 100; g_mock_fd[0].cParams = 1; g_mock_fd[0].elemdescFunc.tdesc.vt = VT_I4;
    g_mock_fd[1].memid = 101; g_mock_fd[1].cParams = 0; g_mock_fd[1].elemdescFunc.tdesc.vt = VT_VOID;
    g_mock_as.as_vtbl = &g_mas_vtbl;
    g_mock_as.asp_vtbl = &g_masp_vtbl;
    g_mock_as.refs = 1;

    /* Register HKCU\Software\Classes\H44TestLang\CLSID -> kCLSID_H44Lang */
    HKEY hk = NULL;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\H44TestLang\\CLSID", 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL);
    CHECK(r == ERROR_SUCCESS && hk, "RegCreateKeyEx H44TestLang r=%ld", r);
    if (hk) {
        const WCHAR *clsid_s = L"{7A441440-BEEF-4144-9044-144000004401}";
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)clsid_s, (DWORD)((wcslen(clsid_s) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }

    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&kCLSID_H44Lang, (IUnknown *)&g_mock_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject hr=0x%08lx", (unsigned long)hr);

    IScriptCtrl_h44 *sc = NULL;
    hr = CoCreateInstance(&kCLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER, &kIID_IScriptControl, (void **)&sc);
    CHECK(hr == S_OK && sc, "CoCreateInstance ScriptControl hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && sc) {
        BSTR lang = SysAllocString(L"H44TestLang");
        hr = sc->lpVtbl->put_Language(sc, lang);
        SysFreeString(lang);
        CHECK(hr == S_OK, "ScriptControl::put_Language(H44TestLang) hr=0x%08lx", (unsigned long)hr);

        IScriptProcColl_h44 *procs = NULL;
        hr = sc->lpVtbl->get_Procedures(sc, &procs);
        CHECK(hr == S_OK && procs, "get_Procedures hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && procs) {
            IUnknown *unk = NULL;
            hr = procs->lpVtbl->get__NewEnum(procs, &unk);
            CHECK(hr == S_OK && unk, "get__NewEnum hr=0x%08lx", (unsigned long)hr);
            IEnumVARIANT *ev = NULL;
            if (hr == S_OK && unk) {
                hr = IUnknown_QueryInterface(unk, &IID_IEnumVARIANT, (void **)&ev);
                IUnknown_Release(unk);
            }
            CHECK(hr == S_OK && ev, "QI IEnumVARIANT hr=0x%08lx", (unsigned long)hr);
            if (ev) {
                VARIANT *var_page = (VARIANT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                ULONG   *cnt_page = (ULONG *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                g_ti_noaccess_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
                CHECK(var_page && cnt_page && g_ti_noaccess_page, "VirtualAlloc enum pages");
                if (var_page && cnt_page && g_ti_noaccess_page) {
                    DWORD oldp = 0;

                    /* Case A: upfront RO rgVar must NOT clobber *pCeltFetched */
                    *cnt_page = 0x12345678u;
                    VirtualProtect(var_page, 4096, PAGE_READONLY, &oldp);
                    g_ti_mode = 0;
                    hr = IEnumVARIANT_Next(ev, 2, var_page, cnt_page);
                    CHECK(hr == E_POINTER && *cnt_page == 0x12345678u,
                          "ScriptProcEnum::Next upfront RO rgVar no-clobber hr=0x%08lx cnt=0x%lx",
                          (unsigned long)hr, (unsigned long)*cnt_page);
                    VirtualProtect(var_page, 4096, PAGE_READWRITE, &oldp);

                    /* Case B: NOACCESS FUNCDESC -> tt_probe_peek_copy returns E_POINTER + rolls back pos_ */
                    g_ti_mode = 3;
                    *cnt_page = 99;
                    hr = IEnumVARIANT_Next(ev, 1, var_page, cnt_page);
                    CHECK(hr == E_POINTER && *cnt_page == 0,
                          "ScriptProcEnum::Next NOACCESS FUNCDESC hr=0x%08lx", (unsigned long)hr);

                    /* Case C: mid-callback RW->RO on pCeltFetched -> E_POINTER, rgVar untouched, pos_ rolled back */
                    VariantInit(&var_page[0]); VariantInit(&var_page[1]);
                    var_page[0].vt = VT_I4; var_page[0].lVal = 0x7777;
                    *cnt_page = 99;
                    g_ti_mode = 1;
                    g_ti_flip_page = cnt_page;
                    hr = IEnumVARIANT_Next(ev, 2, var_page, cnt_page);
                    CHECK(hr == E_POINTER && var_page[0].vt == VT_I4 && var_page[0].lVal == 0x7777 && *cnt_page == 0,
                          "ScriptProcEnum::Next RW->RO pCeltFetched hr=0x%08lx vt=%u cnt=%lu",
                          (unsigned long)hr, var_page[0].vt, (unsigned long)*cnt_page);
                    VirtualProtect(cnt_page, 4096, PAGE_READWRITE, &oldp);

                    /* Case D: mid-callback RW->RO on rgVar -> E_POINTER, *pCeltFetched==0, pos_ rolled back */
                    *cnt_page = 99;
                    g_ti_mode = 2;
                    g_ti_flip_page = var_page;
                    hr = IEnumVARIANT_Next(ev, 2, var_page, cnt_page);
                    CHECK(hr == E_POINTER && *cnt_page == 0,
                          "ScriptProcEnum::Next RW->RO rgVar hr=0x%08lx cnt=%lu",
                          (unsigned long)hr, (unsigned long)*cnt_page);
                    VirtualProtect(var_page, 4096, PAGE_READWRITE, &oldp);

                    /* Verify pos_ was rolled back to 0: normal Next(2) returns BOTH items! */
                    VariantInit(&var_page[0]); VariantInit(&var_page[1]);
                    *cnt_page = 0;
                    g_ti_mode = 0;
                    g_ti_flip_page = NULL;
                    hr = IEnumVARIANT_Next(ev, 2, var_page, cnt_page);
                    CHECK(hr == S_OK && *cnt_page == 2 &&
                          var_page[0].vt == VT_DISPATCH && var_page[0].pdispVal != NULL &&
                          var_page[1].vt == VT_DISPATCH && var_page[1].pdispVal != NULL,
                          "ScriptProcEnum::Next post-rollback fetches 2 items hr=0x%08lx cnt=%lu",
                          (unsigned long)hr, (unsigned long)*cnt_page);
                    if (hr == S_OK) {
                        VariantClear(&var_page[0]);
                        VariantClear(&var_page[1]);
                    }
                }
                if (var_page) VirtualFree(var_page, 0, MEM_RELEASE);
                if (cnt_page) VirtualFree(cnt_page, 0, MEM_RELEASE);
                if (g_ti_noaccess_page) VirtualFree(g_ti_noaccess_page, 0, MEM_RELEASE);
                IEnumVARIANT_Release(ev);
            }
            procs->lpVtbl->Release(procs);
        }
        sc->lpVtbl->Release(sc);
    }

    if (cookie) CoRevokeClassObject(cookie);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\H44TestLang\\CLSID");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Classes\\H44TestLang");
#endif
}

/* ================================================================== 4. LeafConditionImpl (H44-CSI-10) */
static const GUID kIID_IPropDesc     = { 0x6F79D558, 0x3E96, 0x4549, { 0xA1,0xD1,0x7D,0x75,0xD2,0x28,0x88,0x14 } };
static const GUID kIID_IPropEnumList = { 0xA99400F4, 0x3D84, 0x4557, { 0x94,0xBA,0x12,0x42,0xFB,0x2C,0xC9,0xA6 } };
static const GUID kIID_ICondition2   = { 0x0DB8851D, 0x2E5B, 0x47EB, { 0x92,0x08,0xD2,0x8C,0x32,0x5A,0x01,0xD7 } };
static const GUID kFMTID_Rating      = { 0x64440492, 0x4C8B, 0x11D1, { 0x8B,0x70,0x08,0x00,0x36,0xB1,0x1A,0x03 } };

typedef struct EnumList_h44 EnumList_h44;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(EnumList_h44 *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(EnumList_h44 *);
    ULONG   (STDMETHODCALLTYPE *Release)(EnumList_h44 *);
    HRESULT (STDMETHODCALLTYPE *GetCount)(EnumList_h44 *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetAt)(EnumList_h44 *, UINT, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *GetConditionAt)(EnumList_h44 *, UINT, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *FindMatchingIndex)(EnumList_h44 *, const PROPVARIANT *, UINT *);
} EnumListVtbl_h44;
struct EnumList_h44 { const EnumListVtbl_h44 *lpVtbl; };

typedef struct Cond2_h44 Cond2_h44;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QI)(Cond2_h44 *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(Cond2_h44 *);
    ULONG   (STDMETHODCALLTYPE *Release)(Cond2_h44 *);
    HRESULT (STDMETHODCALLTYPE *GetClassID)(Cond2_h44 *, CLSID *);
    HRESULT (STDMETHODCALLTYPE *IsDirty)(Cond2_h44 *);
    HRESULT (STDMETHODCALLTYPE *Load)(Cond2_h44 *, IStream *);
    HRESULT (STDMETHODCALLTYPE *Save)(Cond2_h44 *, IStream *, BOOL);
    HRESULT (STDMETHODCALLTYPE *GetSizeMax)(Cond2_h44 *, ULARGE_INTEGER *);
    HRESULT (STDMETHODCALLTYPE *GetConditionType)(Cond2_h44 *, int *);
    HRESULT (STDMETHODCALLTYPE *GetSubConditions)(Cond2_h44 *, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *GetComparisonInfo)(Cond2_h44 *, LPWSTR *, int *, PROPVARIANT *);
    HRESULT (STDMETHODCALLTYPE *GetValueType)(Cond2_h44 *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *GetValueNormalization)(Cond2_h44 *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *GetInputTerms)(Cond2_h44 *, void **, void **, void **);
    HRESULT (STDMETHODCALLTYPE *Clone)(Cond2_h44 *, Cond2_h44 **);
    HRESULT (STDMETHODCALLTYPE *GetLocale)(Cond2_h44 *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *GetLeafConditionInfo)(Cond2_h44 *, PROPERTYKEY *, int *, PROPVARIANT *);
} Cond2Vtbl_h44;
struct Cond2_h44 { const Cond2Vtbl_h44 *lpVtbl; };

static void test_leaf_condition(void)
{
    HMODULE hps = LoadLibraryA("propsys.dll");
    CHECK(hps != NULL, "LoadLibrary(propsys.dll)");
    if (!hps) return;

    typedef HRESULT (WINAPI *pdesc_t)(LPCWSTR, REFIID, void **);
    pdesc_t pDesc = (pdesc_t)(void *)GetProcAddress(hps, "PSGetPropertyDescriptionByName");
    CHECK(pDesc != NULL, "PSGetPropertyDescriptionByName present");
    if (!pDesc) return;

    void *pd = NULL;
    HRESULT hr = pDesc(L"System.Rating", &kIID_IPropDesc, &pd);
    CHECK(hr == S_OK && pd, "PSGetPropertyDescriptionByName(System.Rating) hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !pd) return;

    typedef HRESULT (WINAPI *getl_t)(void *, REFIID, void **);
    EnumList_h44 *el = NULL;
    hr = ((getl_t)(*(void ***)pd)[20])(pd, &kIID_IPropEnumList, (void **)&el);
    CHECK(hr == S_OK && el, "GetEnumTypeList hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && el) {
        Cond2_h44 *c2 = NULL;
        hr = el->lpVtbl->GetConditionAt(el, 0, &kIID_ICondition2, (void **)&c2);
        CHECK(hr == S_OK && c2, "GetConditionAt(0, ICondition2) hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && c2) {
            BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(ro != NULL, "VirtualAlloc propsys ro");
            if (ro) {
                DWORD oldp = 0;
                VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);

                /* GetComparisonInfo: RO ppropvar must NOT clobber ppszPropertyName or pcop */
                LPWSTR nm = (LPWSTR)(uintptr_t)0x1234u;
                int op = 0x5678;
                hr = c2->lpVtbl->GetComparisonInfo(c2, &nm, &op, (PROPVARIANT *)ro);
                CHECK(hr == E_POINTER && nm == (LPWSTR)(uintptr_t)0x1234u && op == 0x5678,
                      "GetComparisonInfo(RO pv) no-clobber hr=0x%08lx nm=%p op=0x%x",
                      (unsigned long)hr, (void *)nm, op);

                /* GetComparisonInfo: RO pcop must NOT clobber ppszPropertyName or ppropvar */
                PROPVARIANT pv; PropVariantInit(&pv); pv.vt = VT_I4; pv.lVal = 0x4321;
                nm = (LPWSTR)(uintptr_t)0x1235u;
                hr = c2->lpVtbl->GetComparisonInfo(c2, &nm, (int *)ro, &pv);
                CHECK(hr == E_POINTER && nm == (LPWSTR)(uintptr_t)0x1235u && pv.vt == VT_I4 && pv.lVal == 0x4321,
                      "GetComparisonInfo(RO op) no-clobber hr=0x%08lx", (unsigned long)hr);

                /* GetComparisonInfo normal */
                nm = NULL; op = 0; PropVariantInit(&pv);
                hr = c2->lpVtbl->GetComparisonInfo(c2, &nm, &op, &pv);
                CHECK(hr == S_OK && nm && wcscmp(nm, L"System.Rating") == 0 && op == 1 && pv.vt == VT_UI4,
                      "GetComparisonInfo normal hr=0x%08lx op=%d vt=%u", (unsigned long)hr, op, pv.vt);
                if (nm) CoTaskMemFree(nm);
                PropVariantClear(&pv);

                /* GetInputTerms: RO ppOp or ppVal must NOT clobber earlier RW outputs */
                void *t1 = (void *)(uintptr_t)0x1111u;
                void *t2 = (void *)(uintptr_t)0x2222u;
                void *t3 = (void *)(uintptr_t)0x3333u;
                hr = c2->lpVtbl->GetInputTerms(c2, &t1, (void **)ro, &t3);
                CHECK(hr == E_POINTER && t1 == (void *)(uintptr_t)0x1111u && t3 == (void *)(uintptr_t)0x3333u,
                      "GetInputTerms(RO op) no-clobber hr=0x%08lx t1=%p t3=%p", (unsigned long)hr, t1, t3);
                hr = c2->lpVtbl->GetInputTerms(c2, &t1, &t2, (void **)ro);
                CHECK(hr == E_POINTER && t1 == (void *)(uintptr_t)0x1111u && t2 == (void *)(uintptr_t)0x2222u,
                      "GetInputTerms(RO val) no-clobber hr=0x%08lx t1=%p t2=%p", (unsigned long)hr, t1, t2);
                hr = c2->lpVtbl->GetInputTerms(c2, &t1, &t2, &t3);
                CHECK(hr == S_OK && t1 == NULL && t2 == NULL && t3 == NULL, "GetInputTerms normal");

                /* GetLeafConditionInfo: RO ppropvar must NOT clobber ppropkey or pcop */
                PROPERTYKEY pk; memset(&pk, 0x5A, sizeof(pk));
                op = 0x7777;
                hr = c2->lpVtbl->GetLeafConditionInfo(c2, &pk, &op, (PROPVARIANT *)ro);
                CHECK(hr == E_POINTER && pk.pid == 0x5A5A5A5Au && op == 0x7777,
                      "GetLeafConditionInfo(RO pv) no-clobber hr=0x%08lx op=0x%x", (unsigned long)hr, op);

                memset(&pk, 0, sizeof(pk)); op = 0; PropVariantInit(&pv);
                hr = c2->lpVtbl->GetLeafConditionInfo(c2, &pk, &op, &pv);
                CHECK(hr == S_OK && IsEqualGUID(&pk.fmtid, &kFMTID_Rating) && pk.pid == 9 && op == 1 && pv.vt == VT_UI4,
                      "GetLeafConditionInfo normal hr=0x%08lx", (unsigned long)hr);
                PropVariantClear(&pv);

                VirtualFree(ro, 0, MEM_RELEASE);
            }
            c2->lpVtbl->Release(c2);
        }
        el->lpVtbl->Release(el);
    }
    IUnknown_Release((IUnknown *)pd);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h44_veh);
    HRESULT cohr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(cohr), "CoInitializeEx hr=0x%08lx", (unsigned long)cohr);

    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibrary(advapi32.dll)");
    if (adv) {
        test_efs_raw(adv);
        test_lsa_and_safer(adv);
    }
    test_script_proc_enum();
    test_leaf_condition();

    if (SUCCEEDED(cohr)) CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail) {
        fprintf(stderr, "TEST_H44_P1_ADV_SCRIPT_PS_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H44_P1_ADV_SCRIPT_PS_1440 OK\n");
    return 0;
}
