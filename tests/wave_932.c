/*
 * Wave 932 regression test:
 *  1. NtQueryInformationToken Win11 10.0.26100 parity (invalid/set-only classes before
 *     handle validation, TokenAuditPolicy STATUS_PRIVILEGE_NOT_HELD, TokenElevation/
 *     TokenLinkedToken exact length mismatch, TokenHasRestrictions 1-byte BOOLEAN,
 *     TokenImpersonationLevel primary->STATUS_INVALID_INFO_CLASS, Win11 classes 13..48,
 *     and x86 WoW64 thunk quirks).
 *  2. rtworkq periodic_cb releases its IUnknown context before waking RtwqShutdown(),
 *     eliminating the ctx->ref == 1 race / UAF window.
 */
#define COBJMACROS
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *fn_QTok)(HANDLE, int, void *, ULONG, ULONG *);

#define ST_OK               ((NTSTATUS)0x00000000)
#define ST_BAD_CLASS        ((NTSTATUS)0xC0000003)
#define ST_LEN_MISMATCH     ((NTSTATUS)0xC0000004)
#define ST_BAD_HANDLE       ((NTSTATUS)0xC0000008)
#define ST_BUF_SMALL        ((NTSTATUS)0xC0000023)
#define ST_PRIV_NOT_HELD    ((NTSTATUS)0xC0000061)
#define SENTINEL            0xCAFEBABEu

static void test_nt_query_info_token(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_QTok qtok = (fn_QTok)(void *)GetProcAddress(nt, "NtQueryInformationToken");
    CHECK(qtok != NULL);
    if (!qtok) return;

    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &tok) && tok);
    if (!tok) return;

    HANDLE bad = (HANDLE)(uintptr_t)0xDEAD0u;
    BYTE buf[4096];
    ULONG rl = 0;

    /* Invalid / set-only classes must fail with STATUS_INVALID_INFO_CLASS before handle check */
    static const int bad_classes[] = { 0, 14, 35, 36, 38, 45, 46, 50, 51, 52, 60 };
    for (size_t i = 0; i < sizeof(bad_classes) / sizeof(bad_classes[0]); i++) {
        int c = bad_classes[i];
        rl = SENTINEL;
        CHECK(qtok(tok, c, NULL, 0, &rl) == ST_BAD_CLASS && rl == SENTINEL);
        rl = SENTINEL;
        CHECK(qtok(bad, c, buf, 256, &rl) == ST_BAD_CLASS && rl == SENTINEL);
    }
    /* Class 49: STATUS_INVALID_INFO_CLASS on both arches (x86 WoW64 writes >0 to retlen) */
    rl = SENTINEL;
    CHECK(qtok(tok, 49, NULL, 0, &rl) == ST_BAD_CLASS);
#ifdef _WIN64
    CHECK(rl == SENTINEL);
#else
    CHECK(rl != SENTINEL && rl > 0);
#endif
    rl = SENTINEL;
    CHECK(qtok(bad, 49, buf, 4, &rl) == ST_BAD_CLASS);

    /* Class 16 (TokenAuditPolicy): STATUS_PRIVILEGE_NOT_HELD before handle check */
    rl = SENTINEL;
    CHECK(qtok(tok, 16, buf, 256, &rl) == ST_PRIV_NOT_HELD && rl == SENTINEL);
    rl = SENTINEL;
    CHECK(qtok(bad, 16, buf, 256, &rl) == ST_PRIV_NOT_HELD && rl == SENTINEL);

    /* Class 9 (TokenImpersonationLevel): primary -> STATUS_INVALID_INFO_CLASS, imp -> OK, bad -> INVALID_HANDLE */
    rl = SENTINEL;
    CHECK(qtok(tok, 9, buf, 4, &rl) == ST_BAD_CLASS && rl == SENTINEL);
    rl = SENTINEL;
    CHECK(qtok(bad, 9, buf, 4, &rl) == ST_BAD_HANDLE && rl == SENTINEL);
    HANDLE imp = NULL;
    CHECK(DuplicateToken(tok, SecurityImpersonation, &imp) && imp);
    if (imp) {
        DWORD lv = 0xDEAD;
        rl = SENTINEL;
        CHECK(qtok(imp, 9, &lv, sizeof lv, &rl) == ST_OK && rl == 4 && lv == SecurityImpersonation);
        CloseHandle(imp);
    }

    /* Class 20 (TokenElevation): exact 4-byte check BEFORE handle validation, writes retlen=4 */
    rl = SENTINEL;
    CHECK(qtok(tok, 20, NULL, 0, &rl) == ST_LEN_MISMATCH && rl == 4);
    rl = SENTINEL;
    CHECK(qtok(tok, 20, buf, 256, &rl) == ST_LEN_MISMATCH && rl == 4);
    rl = SENTINEL;
    CHECK(qtok(bad, 20, NULL, 0, &rl) == ST_LEN_MISMATCH && rl == 4);
    rl = SENTINEL;
    CHECK(qtok(bad, 20, buf, 256, &rl) == ST_LEN_MISMATCH && rl == 4);
    rl = SENTINEL;
    CHECK(qtok(bad, 20, buf, 4, &rl) == ST_BAD_HANDLE && rl == 4);
    rl = SENTINEL;
    CHECK(qtok(tok, 20, buf, 4, &rl) == ST_OK && rl == 4);

    /* Class 19 (TokenLinkedToken): handle check first, then exact sizeof(HANDLE) length check */
    rl = SENTINEL;
    CHECK(qtok(bad, 19, buf, 256, &rl) == ST_BAD_HANDLE);
    rl = SENTINEL;
    CHECK(qtok(tok, 19, NULL, 0, &rl) == ST_LEN_MISMATCH && rl == sizeof(HANDLE));
    rl = SENTINEL;
    CHECK(qtok(tok, 19, buf, 256, &rl) == ST_LEN_MISMATCH && rl == sizeof(HANDLE));
#ifdef _WIN64
    rl = SENTINEL;
    CHECK(qtok(tok, 19, buf, 4, &rl) == ST_LEN_MISMATCH && rl == 8);
#endif

    /* Class 21 (TokenHasRestrictions): 1-byte BOOLEAN */
    rl = SENTINEL;
    CHECK(qtok(tok, 21, NULL, 0, &rl) == ST_BUF_SMALL && rl == 1);
    buf[0] = 0xAA;
    rl = SENTINEL;
    CHECK(qtok(tok, 21, buf, 4, &rl) == ST_OK && rl == 1 && buf[0] == 0);

    /* DWORD Win11 classes: 15, 42, 47, 48 (+ 40 on x64; 40 rejected on x86 WoW64) */
    static const int dword_classes[] = { 15, 42, 47, 48 };
    for (size_t i = 0; i < sizeof(dword_classes) / sizeof(dword_classes[0]); i++) {
        int c = dword_classes[i];
        rl = SENTINEL;
        CHECK(qtok(tok, c, NULL, 0, &rl) == ST_BUF_SMALL && rl == 4);
        DWORD v = 0xDEADBEEFu;
        rl = SENTINEL;
        CHECK(qtok(tok, c, &v, 4, &rl) == ST_OK && rl == 4 && v == 0);
        rl = SENTINEL;
        CHECK(qtok(bad, c, &v, 4, &rl) == ST_BAD_HANDLE && rl == SENTINEL);
    }
    rl = SENTINEL;
#ifdef _WIN64
    CHECK(qtok(tok, 40, buf, 4, &rl) == ST_OK && rl == 4);
    rl = SENTINEL;
    CHECK(qtok(bad, 40, buf, 4, &rl) == ST_BAD_HANDLE && rl == SENTINEL);
#else
    CHECK(qtok(tok, 40, buf, 4, &rl) == ST_BAD_CLASS && rl == SENTINEL);
    rl = SENTINEL;
    CHECK(qtok(bad, 40, buf, 4, &rl) == ST_BAD_CLASS && rl == SENTINEL);
#endif

    /* Pointer-sized classes: 30, 37, 41 */
    static const int ptr_classes[] = { 30, 37, 41 };
    for (size_t i = 0; i < sizeof(ptr_classes) / sizeof(ptr_classes[0]); i++) {
        int c = ptr_classes[i];
        rl = SENTINEL;
        CHECK(qtok(tok, c, NULL, 0, &rl) == ST_BUF_SMALL && rl == sizeof(void *));
        rl = SENTINEL;
        CHECK(qtok(tok, c, buf, 256, &rl) == ST_OK && rl == sizeof(void *));
    }

    /* Security/claim attribute classes: 33, 34, 39, 43 and BNO isolation: 44 */
    static const int attr_classes[] = { 33, 34, 39, 43, 44 };
    for (size_t i = 0; i < sizeof(attr_classes) / sizeof(attr_classes[0]); i++) {
        int c = attr_classes[i];
        rl = SENTINEL;
        CHECK(qtok(tok, c, buf, 4, &rl) == ST_BUF_SMALL && rl > 4 && rl <= 256);
        rl = SENTINEL;
        CHECK(qtok(tok, c, buf, 256, &rl) == ST_OK && rl > 4 && rl <= 256);
    }

    /* Variable-size >256 classes: 13 (TokenGroupsAndPrivileges) and 22 (TokenAccessInformation) */
    rl = SENTINEL;
    CHECK(qtok(tok, 13, buf, 256, &rl) == ST_BUF_SMALL && rl > 256 && rl <= sizeof(buf));
    ULONG need13 = rl;
    rl = SENTINEL;
    CHECK(qtok(tok, 13, buf, sizeof(buf), &rl) == ST_OK);
#ifdef _WIN64
    CHECK(rl == need13);
#else
    {
        /* Win11 26100 WoW64: size query asks for 64-bit layout (16B wider header + 8B per SID_AND_ATTRIBUTES) */
        const TOKEN_GROUPS_AND_PRIVILEGES *g13 = (const TOKEN_GROUPS_AND_PRIVILEGES *)buf;
        CHECK(need13 == rl + 16u + 8u * (g13->SidCount + g13->RestrictedSidCount));
    }
#endif

    rl = SENTINEL;
    CHECK(qtok(tok, 22, buf, 256, &rl) == ST_BUF_SMALL && rl > 256 && rl <= sizeof(buf));
    ULONG need22 = rl;
    rl = SENTINEL;
    CHECK(qtok(tok, 22, buf, sizeof(buf), &rl) == ST_OK && rl == need22);

#ifndef _WIN64
    /* x86 WoW64 bad-handle retlen adjustments */
    static const int wow_gt0[] = { 1, 4, 5, 6, 19, 25, 31, 41 };
    for (size_t i = 0; i < sizeof(wow_gt0) / sizeof(wow_gt0[0]); i++) {
        rl = SENTINEL;
        CHECK(qtok(bad, wow_gt0[i], buf, 4, &rl) == ST_BAD_HANDLE && rl != SENTINEL && rl > 0);
    }
    rl = SENTINEL;
    CHECK(qtok(bad, 10, buf, 4, &rl) == ST_BAD_HANDLE && rl == 0);
    rl = SENTINEL;
    CHECK(qtok(bad, 13, buf, 4, &rl) == ST_BAD_HANDLE && rl == 0);
#endif

    CloseHandle(tok);
}

/* ---- Part 2: rtworkq periodic_cb context release before RtwqShutdown() returns ---- */
typedef struct {
    IUnknown iface;
    volatile LONG ref;
    HANDLE entered;
    volatile LONG completed;
} PeriodicCtx;

static HRESULT WINAPI pc_qi(IUnknown *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = t; IUnknown_AddRef(t); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pc_addref(IUnknown *t) { return (ULONG)InterlockedIncrement(&((PeriodicCtx *)t)->ref); }
static ULONG WINAPI pc_release(IUnknown *t) { return (ULONG)InterlockedDecrement(&((PeriodicCtx *)t)->ref); }
static IUnknownVtbl pc_vtbl = { pc_qi, pc_addref, pc_release };

static void CALLBACK periodic_cb_fn(IUnknown *ctx)
{
    PeriodicCtx *c = (PeriodicCtx *)ctx;
    if (!c) return;
    SetEvent(c->entered);
    Sleep(5);
    InterlockedExchange(&c->completed, 1);
}

static void test_rtwq_periodic_shutdown_release(void)
{
    HMODULE h = LoadLibraryA("rtworkq.dll");
    CHECK(h != NULL);
    if (!h) return;
    HRESULT (WINAPI *pStartup)(void) = (void *)GetProcAddress(h, "RtwqStartup");
    HRESULT (WINAPI *pShutdown)(void) = (void *)GetProcAddress(h, "RtwqShutdown");
    HRESULT (WINAPI *pAdd)(void (CALLBACK *)(IUnknown *), IUnknown *, DWORD *) =
        (void *)GetProcAddress(h, "RtwqAddPeriodicCallback");
    HRESULT (WINAPI *pRem)(DWORD) = (void *)GetProcAddress(h, "RtwqRemovePeriodicCallback");
    CHECK(pStartup && pShutdown && pAdd && pRem);
    if (!pStartup || !pShutdown || !pAdd || !pRem) { FreeLibrary(h); return; }

    for (int iter = 0; iter < 10; iter++) {
        CHECK(pStartup() == S_OK);
        PeriodicCtx *ctx = (PeriodicCtx *)calloc(1, sizeof *ctx);
        ctx->iface.lpVtbl = &pc_vtbl;
        ctx->ref = 1;
        ctx->entered = CreateEventW(NULL, FALSE, FALSE, NULL);
        DWORD key = 0;
        CHECK(pAdd(periodic_cb_fn, &ctx->iface, &key) == S_OK && key != 0);
        CHECK(WaitForSingleObject(ctx->entered, 3000) == WAIT_OBJECT_0);
        CHECK(pRem(key) == S_OK);
        CHECK(pShutdown() == S_OK);
        /* Immediately after RtwqShutdown() returns, periodic_cb must already have released ctx. */
        CHECK(InterlockedCompareExchange(&ctx->completed, 0, 0) == 1);
        CHECK(InterlockedCompareExchange(&ctx->ref, 0, 0) == 1);
        CloseHandle(ctx->entered);
        free(ctx);
    }
    FreeLibrary(h);
}

int main(void)
{
    test_nt_query_info_token();
    test_rtwq_periodic_shutdown_release();
    if (fails) { printf("WAVE_932 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_932 OK\n");
    return 0;
}
