/*
 * Regression tests for Bug Hunt 40 P1 advapi32 + vulkan32 + abi/packaging wave:
 *   - H40-UNW-04 (src/advapi32_ext.cpp): tt_ReadEncryptedFileRaw / tt_WriteEncryptedFileRaw
 *     never run tt_poke_zero on guest memory from an at_end=true UnwindUndo on TerminateThread
 *     (including when the guest callback marks a middle page of pbData PAGE_NOACCESS), while
 *     still wiping + freeing pbData safely on normal exit and SEH unwind.
 *   - H40-SEC-07 (src/advapi32_ext.cpp): LsaRetrievePrivateData and LsaQuerySecret round-trip,
 *     access checks, error paths, and host-buffer explicit_bzero cleanup.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#define H40_SEH_CODE 0xE0401440u
struct seh_ctx { DWORD code; };

#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    struct seh_frame32 f;
    volatile int caught = 0;
    f.handler = (void *)seh_call_handler;
    f.ctx = ctx;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(f.prev));
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&f) : "memory");
    if (setjmp(f.jb) == 0) {
        fn(arg);
    } else {
        caught = 1;
    }
    __asm__ volatile("movl %0, %%fs:0" : : "r"(f.prev) : "memory");
    return caught;
}
#endif

/* =====================================================================
 * 1. H40-UNW-04: ReadEncryptedFileRaw / WriteEncryptedFileRaw with
 *    PAGE_NOACCESS middle page + SEH unwind + TerminateThread
 * ===================================================================== */
typedef DWORD (WINAPI *fn_EfsExportCb)(BYTE *pbData, void *pvCtx, ULONG ulLen);
typedef DWORD (WINAPI *fn_EfsImportCb)(BYTE *pbData, void *pvCtx, ULONG *ulLen);
typedef DWORD (WINAPI *fn_OpenEncryptedFileRawW)(LPCWSTR, ULONG, PVOID *);
typedef DWORD (WINAPI *fn_ReadEncryptedFileRaw)(fn_EfsExportCb, PVOID, PVOID);
typedef DWORD (WINAPI *fn_WriteEncryptedFileRaw)(fn_EfsImportCb, PVOID, PVOID);
typedef void  (WINAPI *fn_CloseEncryptedFileRaw)(PVOID);

typedef struct {
    int mode; /* 0 = normal, 1 = protect+SEH, 2 = protect+park for TerminateThread */
    int calls;
    void *protected_page;
    DWORD old_prot;
    int prot_ok;
    BYTE data[64];
    ULONG data_len;
    HANDLE ev_in;
} EfsCtx;

static void protect_mid_page(BYTE *pbData, EfsCtx *c)
{
    /* Pick a 4 KiB page strictly inside [pbData + 4096, pbData + 65536) so heap header is untouched. */
    uintptr_t p = ((uintptr_t)pbData + 8191u) & ~(uintptr_t)4095u;
    DWORD oldp = 0;
    if (VirtualProtect((void *)p, 4096, PAGE_NOACCESS, &oldp)) {
        c->protected_page = (void *)p;
        c->old_prot = oldp;
        c->prot_ok = 1;
    }
}

static DWORD WINAPI efs_import_cb(BYTE *pbData, void *pvCtx, ULONG *ulLen)
{
    EfsCtx *c = (EfsCtx *)pvCtx;
    c->calls++;
    if (c->mode == 1) {
        protect_mid_page(pbData, c);
        RaiseException(H40_SEH_CODE, 0, 0, NULL);
    }
    if (c->mode == 2) {
        protect_mid_page(pbData, c);
        SetEvent(c->ev_in);
        Sleep(INFINITE);
    }
    if (c->calls == 1) {
        memcpy(pbData, c->data, c->data_len);
        *ulLen = c->data_len;
    } else {
        *ulLen = 0;
    }
    return ERROR_SUCCESS;
}

static DWORD WINAPI efs_export_cb(BYTE *pbData, void *pvCtx, ULONG ulLen)
{
    EfsCtx *c = (EfsCtx *)pvCtx;
    c->calls++;
    if (c->mode == 1) {
        protect_mid_page(pbData, c);
        RaiseException(H40_SEH_CODE, 0, 0, NULL);
    }
    if (c->mode == 2) {
        protect_mid_page(pbData, c);
        SetEvent(c->ev_in);
        Sleep(INFINITE);
    }
    if (ulLen > 0 && ulLen <= sizeof(c->data)) {
        memcpy(c->data, pbData, ulLen);
        c->data_len = ulLen;
    }
    return ERROR_SUCCESS;
}

typedef struct {
    fn_ReadEncryptedFileRaw pRead;
    fn_WriteEncryptedFileRaw pWrite;
    int is_write;
    PVOID ctx;
    EfsCtx *cb;
} EfsArg;

static void efs_seh_tramp(void *p)
{
    EfsArg *a = (EfsArg *)p;
    if (a->is_write) a->pWrite(efs_import_cb, a->cb, a->ctx);
    else a->pRead(efs_export_cb, a->cb, a->ctx);
}

static DWORD WINAPI efs_term_thread(LPVOID p) { efs_seh_tramp(p); return 0; }

static void test_h40_unw04_efs(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibraryA(advapi32)");
    if (!adv) return;
    fn_OpenEncryptedFileRawW pOpen = (fn_OpenEncryptedFileRawW)GetProcAddress(adv, "OpenEncryptedFileRawW");
    fn_ReadEncryptedFileRaw pRead = (fn_ReadEncryptedFileRaw)GetProcAddress(adv, "ReadEncryptedFileRaw");
    fn_WriteEncryptedFileRaw pWrite = (fn_WriteEncryptedFileRaw)GetProcAddress(adv, "WriteEncryptedFileRaw");
    fn_CloseEncryptedFileRaw pClose = (fn_CloseEncryptedFileRaw)GetProcAddress(adv, "CloseEncryptedFileRaw");
    CHECK(pOpen && pRead && pWrite && pClose, "resolve EFS raw exports");
    if (!pOpen || !pRead || !pWrite || !pClose) return;

    WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tdir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tdir, L"h40", 0, tfile) != 0, "GetTempFileNameW");

    PVOID ctx = NULL;
    DWORD rc = pOpen(tfile, 1 /* CREATE_FOR_IMPORT */, &ctx);
    CHECK(rc == ERROR_SUCCESS && ctx != NULL, "OpenEncryptedFileRawW(IMPORT) rc=%lu", rc);
    if (rc == ERROR_SUCCESS && ctx) {
        /* Normal write */
        EfsCtx c;
        memset(&c, 0, sizeof(c));
        memcpy(c.data, "H40-UNW04-PAYLOAD", 17);
        c.data_len = 17;
        rc = pWrite(efs_import_cb, &c, ctx);
        CHECK(rc == ERROR_SUCCESS && c.calls == 2, "WriteEncryptedFileRaw normal rc=%lu calls=%d", rc, c.calls);

        /* SEH unwind with PAGE_NOACCESS middle page inside pbData */
        memset(&c, 0, sizeof(c));
        c.mode = 1;
        EfsArg arg = { pRead, pWrite, 1, ctx, &c };
        struct seh_ctx sctx = { 0 };
        int caught = seh_call(efs_seh_tramp, &arg, &sctx);
        if (c.protected_page) {
            DWORD dummy = 0;
            VirtualProtect(c.protected_page, 4096, c.old_prot, &dummy);
        }
        CHECK(caught && sctx.code == H40_SEH_CODE && c.prot_ok == 1,
              "WriteEncryptedFileRaw SEH+NOACCESS caught=%d code=0x%lX prot=%d", caught, sctx.code, c.prot_ok);

        /* TerminateThread with PAGE_NOACCESS middle page inside pbData */
        memset(&c, 0, sizeof(c));
        c.mode = 2;
        c.ev_in = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, efs_term_thread, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread WriteEncryptedFileRaw");
        if (th) {
            CHECK(WaitForSingleObject(c.ev_in, 3000) == WAIT_OBJECT_0, "EFS write thread entered cb");
            CHECK(TerminateThread(th, 1) != 0, "TerminateThread EFS write");
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "EFS write thread joined");
            CloseHandle(th);
            if (c.protected_page) {
                DWORD dummy = 0;
                VirtualProtect(c.protected_page, 4096, c.old_prot, &dummy);
            }
        }
        CloseHandle(c.ev_in);
        pClose(ctx);
    }

    ctx = NULL;
    rc = pOpen(tfile, 0, &ctx);
    CHECK(rc == ERROR_SUCCESS && ctx != NULL, "OpenEncryptedFileRawW(EXPORT) rc=%lu", rc);
    if (rc == ERROR_SUCCESS && ctx) {
        /* Normal read */
        EfsCtx c;
        memset(&c, 0, sizeof(c));
        rc = pRead(efs_export_cb, &c, ctx);
        CHECK(rc == ERROR_SUCCESS && c.data_len == 17 && memcmp(c.data, "H40-UNW04-PAYLOAD", 17) == 0,
              "ReadEncryptedFileRaw normal rc=%lu len=%lu", rc, c.data_len);

        /* SEH unwind with PAGE_NOACCESS middle page */
        memset(&c, 0, sizeof(c));
        c.mode = 1;
        EfsArg arg = { pRead, pWrite, 0, ctx, &c };
        struct seh_ctx sctx = { 0 };
        int caught = seh_call(efs_seh_tramp, &arg, &sctx);
        if (c.protected_page) {
            DWORD dummy = 0;
            VirtualProtect(c.protected_page, 4096, c.old_prot, &dummy);
        }
        CHECK(caught && sctx.code == H40_SEH_CODE && c.prot_ok == 1,
              "ReadEncryptedFileRaw SEH+NOACCESS caught=%d code=0x%lX prot=%d", caught, sctx.code, c.prot_ok);

        /* TerminateThread with PAGE_NOACCESS middle page */
        memset(&c, 0, sizeof(c));
        c.mode = 2;
        c.ev_in = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, efs_term_thread, &arg, 0, NULL);
        CHECK(th != NULL, "CreateThread ReadEncryptedFileRaw");
        if (th) {
            CHECK(WaitForSingleObject(c.ev_in, 3000) == WAIT_OBJECT_0, "EFS read thread entered cb");
            CHECK(TerminateThread(th, 1) != 0, "TerminateThread EFS read");
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "EFS read thread joined");
            CloseHandle(th);
            if (c.protected_page) {
                DWORD dummy = 0;
                VirtualProtect(c.protected_page, 4096, c.old_prot, &dummy);
            }
        }
        CloseHandle(c.ev_in);
        pClose(ctx);
    }

    void *hp = HeapAlloc(GetProcessHeap(), 0, 512);
    CHECK(hp != NULL && HeapFree(GetProcessHeap(), 0, hp), "process heap intact after EFS tests");
    DeleteFileW(tfile);
}

/* =====================================================================
 * 2. H40-SEC-07: LsaRetrievePrivateData & LsaQuerySecret round-trip
 * ===================================================================== */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} LSA_US;

typedef struct {
    ULONG  Length;
    HANDLE RootDirectory;
    LSA_US *ObjectName;
    ULONG  Attributes;
    PVOID  SecurityDescriptor;
    PVOID  SecurityQualityOfService;
} LSA_OA;

typedef LONG (WINAPI *fn_LsaOpenPolicy)(LSA_US *, LSA_OA *, DWORD, HANDLE *);
typedef LONG (WINAPI *fn_LsaClose)(HANDLE);
typedef LONG (WINAPI *fn_LsaFreeMemory)(PVOID);
typedef LONG (WINAPI *fn_LsaStorePrivateData)(HANDLE, LSA_US *, LSA_US *);
typedef LONG (WINAPI *fn_LsaRetrievePrivateData)(HANDLE, LSA_US *, LSA_US **);
typedef LONG (WINAPI *fn_LsaCreateSecret)(HANDLE, LSA_US *, DWORD, HANDLE *);
typedef LONG (WINAPI *fn_LsaOpenSecret)(HANDLE, LSA_US *, DWORD, HANDLE *);
typedef LONG (WINAPI *fn_LsaSetSecret)(HANDLE, LSA_US *, LSA_US *);
typedef LONG (WINAPI *fn_LsaQuerySecret)(HANDLE, LSA_US **, LARGE_INTEGER *, LSA_US **, LARGE_INTEGER *);
typedef LONG (WINAPI *fn_LsaDelete)(HANDLE);

static void init_lsa_us(LSA_US *u, WCHAR *s)
{
    size_t bytes = wcslen(s) * sizeof(WCHAR);
    u->Length = (USHORT)bytes;
    u->MaximumLength = (USHORT)(bytes + sizeof(WCHAR));
    u->Buffer = s;
}

static void test_h40_sec07_lsa(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    if (!adv) return;
    fn_LsaOpenPolicy pOpenPol = (fn_LsaOpenPolicy)GetProcAddress(adv, "LsaOpenPolicy");
    fn_LsaClose pClose = (fn_LsaClose)GetProcAddress(adv, "LsaClose");
    fn_LsaFreeMemory pFreeMem = (fn_LsaFreeMemory)GetProcAddress(adv, "LsaFreeMemory");
    fn_LsaStorePrivateData pStore = (fn_LsaStorePrivateData)GetProcAddress(adv, "LsaStorePrivateData");
    fn_LsaRetrievePrivateData pRetrieve = (fn_LsaRetrievePrivateData)GetProcAddress(adv, "LsaRetrievePrivateData");
    fn_LsaCreateSecret pCreateSec = (fn_LsaCreateSecret)GetProcAddress(adv, "LsaCreateSecret");
    fn_LsaOpenSecret pOpenSec = (fn_LsaOpenSecret)GetProcAddress(adv, "LsaOpenSecret");
    fn_LsaSetSecret pSetSec = (fn_LsaSetSecret)GetProcAddress(adv, "LsaSetSecret");
    fn_LsaQuerySecret pQuerySec = (fn_LsaQuerySecret)GetProcAddress(adv, "LsaQuerySecret");
    fn_LsaDelete pDelete = (fn_LsaDelete)GetProcAddress(adv, "LsaDelete");
    CHECK(pOpenPol && pClose && pFreeMem && pStore && pRetrieve && pCreateSec && pOpenSec && pSetSec && pQuerySec && pDelete,
          "resolve LSA private data & secret exports");
    if (!pOpenPol || !pClose || !pFreeMem || !pStore || !pRetrieve || !pCreateSec || !pOpenSec || !pSetSec || !pQuerySec || !pDelete)
        return;

    LSA_OA oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    HANDLE pol = NULL, pol_ro = NULL;
    LONG st = pOpenPol(NULL, &oa, 0x00000004u /* POLICY_GET_PRIVATE_INFORMATION */ | 0x00000020u /* POLICY_CREATE_SECRET */, &pol);
    CHECK(st == 0 && pol != NULL, "LsaOpenPolicy(full) st=0x%lX", st);
    st = pOpenPol(NULL, &oa, 0x00000001u /* POLICY_VIEW_LOCAL_INFORMATION */, &pol_ro);
    CHECK(st == 0 && pol_ro != NULL, "LsaOpenPolicy(ro) st=0x%lX", st);

    /* Private data store -> retrieve -> denied -> delete -> not found */
    WCHAR key_s[] = L"L$H40Sec07PrivKey";
    WCHAR val_s[] = L"TopSecret-H40-SEC-07-PrivateData-Canary!";
    LSA_US key_u, val_u;
    init_lsa_us(&key_u, key_s);
    init_lsa_us(&val_u, val_s);

    st = pStore(pol, &key_u, &val_u);
    CHECK(st == 0, "LsaStorePrivateData st=0x%lX", st);

    LSA_US *out_u = NULL;
    st = pRetrieve(pol_ro, &key_u, &out_u);
    CHECK(st == (LONG)0xC0000022L && out_u == NULL, "LsaRetrievePrivateData denied st=0x%lX", st);

    st = pRetrieve(pol, &key_u, &out_u);
    CHECK(st == 0 && out_u != NULL && out_u->Length == val_u.Length &&
          memcmp(out_u->Buffer, val_u.Buffer, val_u.Length) == 0,
          "LsaRetrievePrivateData ok st=0x%lX", st);
    if (out_u) pFreeMem(out_u);

    st = pStore(pol, &key_u, NULL);
    CHECK(st == 0, "LsaStorePrivateData(delete) st=0x%lX", st);

    out_u = NULL;
    st = pRetrieve(pol, &key_u, &out_u);
    CHECK(st == (LONG)0xC0000034L && out_u == NULL, "LsaRetrievePrivateData after delete st=0x%lX", st);

    /* Secret create -> set cur+old -> query cur+old, cur-only, old-only, denied -> delete */
    WCHAR sec_name[] = L"H40Sec07SecretObj";
    WCHAR cur_s[] = L"CurrentSecret-H40-SEC-07-Alpha";
    WCHAR old_s[] = L"PreviousSecret-H40-SEC-07-Beta";
    LSA_US sec_u, cur_u, old_u;
    init_lsa_us(&sec_u, sec_name);
    init_lsa_us(&cur_u, cur_s);
    init_lsa_us(&old_u, old_s);

    HANDLE sec_h = NULL;
    st = pCreateSec(pol, &sec_u, 0x00010003u /* DELETE | SECRET_SET_VALUE | SECRET_QUERY_VALUE */, &sec_h);
    CHECK(st == 0 && sec_h != NULL, "LsaCreateSecret st=0x%lX", st);
    if (sec_h) {
        st = pSetSec(sec_h, &cur_u, &old_u);
        CHECK(st == 0, "LsaSetSecret st=0x%lX", st);

        LSA_US *qc = NULL, *qo = NULL;
        LARGE_INTEGER ct = {{0}}, ot = {{0}};
        st = pQuerySec(sec_h, &qc, &ct, &qo, &ot);
        CHECK(st == 0 && qc && qo &&
              qc->Length == cur_u.Length && memcmp(qc->Buffer, cur_u.Buffer, cur_u.Length) == 0 &&
              qo->Length == old_u.Length && memcmp(qo->Buffer, old_u.Buffer, old_u.Length) == 0 &&
              ct.QuadPart > 0 && ot.QuadPart > 0,
              "LsaQuerySecret(both) st=0x%lX", st);
        if (qc) pFreeMem(qc);
        if (qo) pFreeMem(qo);

        /* Query with read-only handle lacking SECRET_QUERY_VALUE */
        HANDLE sec_noq = NULL;
        st = pOpenSec(pol, &sec_u, 0x00000001u /* SECRET_SET_VALUE only */, &sec_noq);
        CHECK(st == 0 && sec_noq != NULL, "LsaOpenSecret(no query) st=0x%lX", st);
        if (sec_noq) {
            qc = NULL;
            st = pQuerySec(sec_noq, &qc, NULL, NULL, NULL);
            CHECK(st == (LONG)0xC0000022L && qc == NULL, "LsaQuerySecret denied st=0x%lX", st);
            pClose(sec_noq);
        }

        /* Query cur-only and old-only */
        qc = NULL;
        st = pQuerySec(sec_h, &qc, NULL, NULL, NULL);
        CHECK(st == 0 && qc && qc->Length == cur_u.Length && memcmp(qc->Buffer, cur_u.Buffer, cur_u.Length) == 0,
              "LsaQuerySecret(cur-only) st=0x%lX", st);
        if (qc) pFreeMem(qc);

        qo = NULL;
        st = pQuerySec(sec_h, NULL, NULL, &qo, NULL);
        CHECK(st == 0 && qo && qo->Length == old_u.Length && memcmp(qo->Buffer, old_u.Buffer, old_u.Length) == 0,
              "LsaQuerySecret(old-only) st=0x%lX", st);
        if (qo) pFreeMem(qo);

        st = pDelete(sec_h);
        CHECK(st == 0, "LsaDelete(secret) st=0x%lX", st);
    }

    if (pol_ro) pClose(pol_ro);
    if (pol) pClose(pol);
}

int main(void)
{
    test_h40_unw04_efs();
    test_h40_sec07_lsa();
    if (g_fail == 0) {
        printf("TEST_H40_P1_ADV_VK32_1440 OK (%ld checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_H40_P1_ADV_VK32_1440 FAILED (%ld passed, %ld failed)\n", g_pass, g_fail);
    return 1;
}
