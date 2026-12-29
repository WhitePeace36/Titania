/*
 * Focused dual-arch regression tests for Bug Hunt 32 P0 Deadlock + P2 Rollback/Unify/EINTR wave:
 *   1. H32-DLK-01 [P0]: msasn1 ASN1_Decode vs concurrent ASN1_CloseDecoder / ASN1_CloseModule
 *      must never self-deadlock on non-recursive g_asn1_lock.
 *   2. H32-UNIFY-05 [P2]: advapi32 ElfReportEventA/W UserSid validation & concurrent mutation TOCTOU.
 *   3. H32-UNIFY-08 [P2]: advapi32 PerfRegEnumKey (no-class snapshot + >260-char class dynamic growth)
 *      & PerfRegEnumValue (snapshot + ERROR_MORE_DATA), plus shlwapi SHRegEnumUSKeyW/SHRegEnumUSValueW
 *      (SHREGENUM_BOTH via tt_reg_list_keys/tt_reg_list_values).
 *   4. H32-UNIFY-06 [P2]: inetcomm MimeOleCreateVirtualStream (SatFallibleBuf) rejects impossible
 *      SetSize (> RAM/PTRDIFF_MAX) cleanly with E_OUTOFMEMORY without OOM-kill or data corruption.
 *   5. H32-AV-08 [P2]: Post-commit writeback tt_poke + handle/entry rollback on RO/racing out-pointers
 *      in ntdll TpAllocAlpcCompletionEx / TpAllocJobNotification, kernelbase/kernel32
 *      Create/Duplicate/ActivatePackageVirtualizationContext, and advpack OpenINFEngineW.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <msasn1.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} TT_UNICODE_STRING;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    char *Buffer;
} TT_ANSI_STRING;

/* ============================================================================
 * 1. H32-DLK-01 [P0]: ASN1_Decode vs concurrent ASN1_CloseDecoder / CloseModule
 * ============================================================================ */
typedef ASN1module_t (WINAPI *pfn_ASN1_CreateModule)(
    ASN1uint32_t, ASN1encodingrule_e, ASN1uint32_t, ASN1uint32_t,
    const ASN1GenericFun_t[], const ASN1GenericFun_t[],
    const ASN1FreeFun_t[], const ASN1uint32_t[], ASN1magic_t);
typedef void (WINAPI *pfn_ASN1_CloseModule)(ASN1module_t);
typedef ASN1error_e (WINAPI *pfn_ASN1_CreateDecoder)(
    ASN1module_t, ASN1decoding_t *, ASN1octet_t *, ASN1uint32_t, ASN1decoding_t);
typedef void (WINAPI *pfn_ASN1_CloseDecoder)(ASN1decoding_t);
typedef ASN1error_e (WINAPI *pfn_ASN1_Decode)(
    ASN1decoding_t, void **, ASN1uint32_t, ASN1uint32_t, ASN1octet_t *, ASN1uint32_t);
typedef void (WINAPI *pfn_ASN1_FreeDecoded)(ASN1decoding_t, void *, ASN1uint32_t);

typedef struct {
    ASN1uint32_t dummy;
} SimplePdu;

static ASN1int32_t WINAPI simple_enc_pdu(ASN1encoding_t enc, ASN1uint32_t tag, void *data)
{
    (void)enc; (void)tag; (void)data;
    return 1;
}

static ASN1int32_t WINAPI simple_dec_pdu(ASN1decoding_t dec, ASN1uint32_t tag, void *data)
{
    (void)tag;
    SimplePdu *p = (SimplePdu *)data;
    if (p) p->dummy = 0x1440u;
    if (dec && dec->pos && dec->buf && dec->pos < dec->buf + dec->size)
        dec->pos = dec->buf + dec->size;
    return 1;
}

static void WINAPI simple_free_pdu(void *data)
{
    (void)data;
}

typedef struct {
    pfn_ASN1_Decode decode_fn;
    pfn_ASN1_FreeDecoded free_fn;
    pfn_ASN1_CloseDecoder close_dec_fn;
    pfn_ASN1_CloseModule close_mod_fn;
    volatile LONG gen;
    volatile LONG done;
    volatile LONG stop;
    ASN1decoding_t volatile dec;
    ASN1module_t volatile mod;
    int close_module_mode;
} Asn1RaceCtx;

static DWORD WINAPI asn1_decode_worker(LPVOID arg)
{
    Asn1RaceCtx *c = (Asn1RaceCtx *)arg;
    ASN1octet_t buf[4] = { 0x05, 0x00, 0x05, 0x00 };
    LONG seen = 0;
    for (;;) {
        LONG g = InterlockedCompareExchange(&c->gen, 0, 0);
        if (g == seen) {
            if (InterlockedCompareExchange(&c->stop, 0, 0)) break;
            SwitchToThread();
            continue;
        }
        seen = g;
        ASN1decoding_t d = c->dec;
        void *out = NULL;
        ASN1error_e err = c->decode_fn(d, &out, 0, ASN1DECODE_SETBUFFER, buf, sizeof(buf));
        if (err >= 0 && out) {
            c->free_fn(NULL, out, 0);
        }
        InterlockedIncrement(&c->done);
    }
    return 0;
}

static DWORD WINAPI asn1_close_worker(LPVOID arg)
{
    Asn1RaceCtx *c = (Asn1RaceCtx *)arg;
    LONG seen = 0;
    for (;;) {
        LONG g = InterlockedCompareExchange(&c->gen, 0, 0);
        if (g == seen) {
            if (InterlockedCompareExchange(&c->stop, 0, 0)) break;
            SwitchToThread();
            continue;
        }
        seen = g;
        if (c->close_module_mode) {
            ASN1module_t m = c->mod;
            if (m) c->close_mod_fn(m);
        } else {
            ASN1decoding_t d = c->dec;
            if (d) c->close_dec_fn(d);
        }
        InterlockedIncrement(&c->done);
    }
    return 0;
}

static void test_msasn1_dlk01(void)
{
    HMODULE h = LoadLibraryA("msasn1.dll");
    CHECK(h != NULL, "LoadLibraryA(msasn1.dll)");
    if (!h) return;

    pfn_ASN1_CreateModule create_mod = (pfn_ASN1_CreateModule)GetProcAddress(h, "ASN1_CreateModule");
    pfn_ASN1_CloseModule close_mod = (pfn_ASN1_CloseModule)GetProcAddress(h, "ASN1_CloseModule");
    pfn_ASN1_CreateDecoder create_dec = (pfn_ASN1_CreateDecoder)GetProcAddress(h, "ASN1_CreateDecoder");
    pfn_ASN1_CloseDecoder close_dec = (pfn_ASN1_CloseDecoder)GetProcAddress(h, "ASN1_CloseDecoder");
    pfn_ASN1_Decode decode = (pfn_ASN1_Decode)GetProcAddress(h, "ASN1_Decode");
    pfn_ASN1_FreeDecoded free_dec = (pfn_ASN1_FreeDecoded)GetProcAddress(h, "ASN1_FreeDecoded");
    CHECK(create_mod && close_mod && create_dec && close_dec && decode && free_dec,
          "msasn1 exports missing");
    if (!create_mod || !close_mod || !create_dec || !close_dec || !decode || !free_dec) return;

    const ASN1GenericFun_t enc_tab[1] = { (ASN1GenericFun_t)simple_enc_pdu };
    const ASN1GenericFun_t dec_tab[1] = { (ASN1GenericFun_t)simple_dec_pdu };
    const ASN1FreeFun_t free_tab[1] = { simple_free_pdu };
    const ASN1uint32_t sz_tab[1] = { sizeof(SimplePdu) };

    /* Part A: ASN1_Decode vs ASN1_CloseDecoder race (direct H32-DLK-01 trigger) */
    ASN1module_t mod = create_mod(0x1440u, ASN1_BER_RULE_BER, 0, 1, enc_tab, dec_tab, free_tab, sz_tab, 0x12345678u);
    CHECK(mod != NULL, "ASN1_CreateModule failed");
    if (!mod) return;

    Asn1RaceCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.decode_fn = decode;
    ctx.free_fn = free_dec;
    ctx.close_dec_fn = close_dec;
    ctx.close_mod_fn = close_mod;
    ctx.close_module_mode = 0;

    HANDLE t1 = CreateThread(NULL, 0, asn1_decode_worker, &ctx, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, asn1_close_worker, &ctx, 0, NULL);
    CHECK(t1 && t2, "CreateThread for ASN1_Decode vs CloseDecoder race");
    if (t1 && t2) {
        int timed_out = 0;
        for (int i = 0; i < 400; i++) {
            ASN1decoding_t d = NULL;
            ASN1error_e er = create_dec(mod, &d, NULL, 0, NULL);
            CHECK(er == ASN1_SUCCESS && d != NULL, "ASN1_CreateDecoder iter %d failed (%d)", i, (int)er);
            if (!d) break;
            ctx.dec = d;
            InterlockedExchange(&ctx.done, 0);
            InterlockedIncrement(&ctx.gen);
            DWORD t0 = GetTickCount();
            while (InterlockedCompareExchange(&ctx.done, 0, 0) < 2) {
                if (GetTickCount() - t0 > 5000) {
                    timed_out = 1;
                    break;
                }
                SwitchToThread();
            }
            if (timed_out) break;
        }
        CHECK(!timed_out, "H32-DLK-01: ASN1_Decode vs ASN1_CloseDecoder deadlocked!");
        InterlockedExchange(&ctx.stop, 1);
        if (!timed_out) {
            CHECK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0, "decode worker join timeout");
            CHECK(WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0, "close worker join timeout");
        }
        CloseHandle(t1);
        CloseHandle(t2);
    }

    /* Verify g_asn1_lock is completely healthy after the race */
    {
        ASN1decoding_t d = NULL;
        ASN1octet_t buf[2] = { 0x05, 0x00 };
        void *out = NULL;
        CHECK(create_dec(mod, &d, NULL, 0, NULL) == ASN1_SUCCESS && d != NULL, "post-race CreateDecoder");
        if (d) {
            CHECK(decode(d, &out, 0, ASN1DECODE_SETBUFFER, buf, sizeof(buf)) == ASN1_SUCCESS && out != NULL,
                  "post-race ASN1_Decode");
            if (out) {
                CHECK(((SimplePdu *)out)->dummy == 0x1440u, "post-race decoded payload mismatch");
                free_dec(d, out, 0);
            }
            close_dec(d);
        }
    }
    close_mod(mod);

    /* Part B: ASN1_Decode vs ASN1_CloseModule race */
    memset(&ctx, 0, sizeof(ctx));
    ctx.decode_fn = decode;
    ctx.free_fn = free_dec;
    ctx.close_dec_fn = close_dec;
    ctx.close_mod_fn = close_mod;
    ctx.close_module_mode = 1;

    t1 = CreateThread(NULL, 0, asn1_decode_worker, &ctx, 0, NULL);
    t2 = CreateThread(NULL, 0, asn1_close_worker, &ctx, 0, NULL);
    CHECK(t1 && t2, "CreateThread for ASN1_Decode vs CloseModule race");
    if (t1 && t2) {
        int timed_out = 0;
        for (int i = 0; i < 200; i++) {
            ASN1module_t m = create_mod(0x1441u, ASN1_BER_RULE_BER, 0, 1, enc_tab, dec_tab, free_tab, sz_tab, 0x12345679u);
            ASN1decoding_t d = NULL;
            if (!m || create_dec(m, &d, NULL, 0, NULL) != ASN1_SUCCESS || !d) {
                CHECK(0, "setup failed iter %d", i);
                if (m) close_mod(m);
                break;
            }
            ctx.mod = m;
            ctx.dec = d;
            InterlockedExchange(&ctx.done, 0);
            InterlockedIncrement(&ctx.gen);
            DWORD t0 = GetTickCount();
            while (InterlockedCompareExchange(&ctx.done, 0, 0) < 2) {
                if (GetTickCount() - t0 > 5000) {
                    timed_out = 1;
                    break;
                }
                SwitchToThread();
            }
            close_dec(d);
            if (timed_out) break;
        }
        CHECK(!timed_out, "ASN1_Decode vs ASN1_CloseModule deadlocked!");
        InterlockedExchange(&ctx.stop, 1);
        if (!timed_out) {
            CHECK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0, "mod decode worker join timeout");
            CHECK(WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0, "mod close worker join timeout");
        }
        CloseHandle(t1);
        CloseHandle(t2);
    }
}

/* ============================================================================
 * 2. H32-UNIFY-05 + H32-UNIFY-08: advapi32 ElfReportEvent & PerfRegEnum*
 * ============================================================================ */
typedef struct {
    volatile LONG stop;
    BYTE *sid_buf;
} SidFlipCtx;

static DWORD WINAPI sid_flip_worker(LPVOID arg)
{
    SidFlipCtx *c = (SidFlipCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->sid_buf[1] = 1;
        c->sid_buf[1] = 200;
        c->sid_buf[0] = 1;
        c->sid_buf[0] = 9;
        c->sid_buf[0] = 1;
        c->sid_buf[1] = 1;
    }
    return 0;
}

static void test_advapi32_elf_and_perfreg(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibraryA(advapi32.dll)");
    if (!adv) return;

    typedef HANDLE (WINAPI *pfn_RegEvtSrcW)(LPCWSTR, LPCWSTR);
    typedef BOOL (WINAPI *pfn_DeregEvtSrc)(HANDLE);
    typedef LONG (WINAPI *pfn_ElfReportEventA)(
        HANDLE, USHORT, USHORT, ULONG, void *, USHORT, ULONG, TT_ANSI_STRING **,
        void *, USHORT, ULONG *, ULONG *);
    typedef LONG (WINAPI *pfn_ElfReportEventW)(
        HANDLE, USHORT, USHORT, ULONG, void *, USHORT, ULONG, TT_UNICODE_STRING **,
        void *, USHORT, ULONG *, ULONG *);
    typedef LONG (WINAPI *pfn_PerfRegEnumKey)(
        HANDLE, DWORD, TT_UNICODE_STRING *, DWORD *, TT_UNICODE_STRING *, FILETIME *);
    typedef LONG (WINAPI *pfn_PerfRegEnumValue)(
        HANDLE, DWORD, TT_UNICODE_STRING *, DWORD *, DWORD *, BYTE *, DWORD *, DWORD *);

    pfn_RegEvtSrcW reg_src = (pfn_RegEvtSrcW)GetProcAddress(adv, "RegisterEventSourceW");
    pfn_DeregEvtSrc dereg_src = (pfn_DeregEvtSrc)GetProcAddress(adv, "DeregisterEventSource");
    pfn_ElfReportEventA elf_a = (pfn_ElfReportEventA)GetProcAddress(adv, "ElfReportEventA");
    pfn_ElfReportEventW elf_w = (pfn_ElfReportEventW)GetProcAddress(adv, "ElfReportEventW");
    pfn_PerfRegEnumKey perf_ek = (pfn_PerfRegEnumKey)GetProcAddress(adv, "PerfRegEnumKey");
    pfn_PerfRegEnumValue perf_ev = (pfn_PerfRegEnumValue)GetProcAddress(adv, "PerfRegEnumValue");

    CHECK(reg_src && dereg_src && elf_a && elf_w && perf_ek && perf_ev, "advapi32 exports missing");
    if (!reg_src || !dereg_src || !elf_a || !elf_w || !perf_ek || !perf_ev) return;

    /* 2A. ElfReportEventA/W UserSid validation & TOCTOU safety */
    HANDLE hlog = reg_src(NULL, L"TitaniaH32TestSrc");
    CHECK(hlog != NULL, "RegisterEventSourceW");
    if (hlog) {
        BYTE bad_rev[12] = { 2, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
        BYTE bad_cnt[12] = { 1, 20, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
        BYTE valid_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
        void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");

        LONG st = elf_w(hlog, 4, 0, 1001, bad_rev, 0, 0, NULL, NULL, 0, NULL, NULL);
        CHECK((DWORD)st == 0xC0000078u /* STATUS_INVALID_SID */, "ElfReportEventW bad rev -> 0x%08lx", (unsigned long)st);
        st = elf_a(hlog, 4, 0, 1002, bad_cnt, 0, 0, NULL, NULL, 0, NULL, NULL);
        CHECK((DWORD)st == 0xC0000078u /* STATUS_INVALID_SID */, "ElfReportEventA bad cnt -> 0x%08lx", (unsigned long)st);
        if (noaccess) {
            st = elf_w(hlog, 4, 0, 1003, noaccess, 0, 0, NULL, NULL, 0, NULL, NULL);
            CHECK((DWORD)st == 0xC0000005u /* STATUS_ACCESS_VIOLATION */, "ElfReportEventW noaccess -> 0x%08lx", (unsigned long)st);
            st = elf_a(hlog, 4, 0, 1004, noaccess, 0, 0, NULL, NULL, 0, NULL, NULL);
            CHECK((DWORD)st == 0xC0000005u /* STATUS_ACCESS_VIOLATION */, "ElfReportEventA noaccess -> 0x%08lx", (unsigned long)st);
            VirtualFree(noaccess, 0, MEM_RELEASE);
        }
        ULONG rec = 0, tw = 0;
        st = elf_w(hlog, 4, 0, 1005, valid_sid, 0, 0, NULL, NULL, 0, &rec, &tw);
        CHECK(st == 0, "ElfReportEventW valid SID -> 0x%08lx", (unsigned long)st);
        st = elf_a(hlog, 4, 0, 1006, valid_sid, 0, 0, NULL, NULL, 0, &rec, &tw);
        CHECK(st == 0, "ElfReportEventA valid SID -> 0x%08lx", (unsigned long)st);

        /* Concurrent SID header mutation TOCTOU stress */
        BYTE *race_sid = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(race_sid != NULL, "VirtualAlloc race_sid");
        if (race_sid) {
            memcpy(race_sid, valid_sid, sizeof(valid_sid));
            SidFlipCtx sctx = { 0, race_sid };
            HANDLE th = CreateThread(NULL, 0, sid_flip_worker, &sctx, 0, NULL);
            CHECK(th != NULL, "CreateThread sid_flip_worker");
            if (th) {
                for (int i = 0; i < 400; i++) {
                    LONG r = (i & 1)
                        ? elf_w(hlog, 4, 0, 1010, race_sid, 0, 0, NULL, NULL, 0, NULL, NULL)
                        : elf_a(hlog, 4, 0, 1011, race_sid, 0, 0, NULL, NULL, 0, NULL, NULL);
                    CHECK(r == 0 || (DWORD)r == 0xC0000078u || (DWORD)r == 0xC0000005u,
                          "ElfReportEvent race unexpected status 0x%08lx", (unsigned long)r);
                }
                InterlockedExchange(&sctx.stop, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
            VirtualFree(race_sid, 0, MEM_RELEASE);
        }
        dereg_src(hlog);
    }

    /* 2B. PerfRegEnumKey (long class > 260 + snapshot path) & PerfRegEnumValue (long value name + MORE_DATA) */
    const WCHAR *root_sub = L"Software\\TitaniaTest_H32_PerfReg_1440";
    HKEY hroot = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, root_sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hroot, NULL);
    CHECK(rc == ERROR_SUCCESS && hroot != NULL, "RegCreateKeyExW root (%ld)", rc);
    if (hroot) {
        /* Subkey with 240-char name and 340-char class (> old fixed 260-char cls_buf!) */
        WCHAR sub_name[241];
        for (int i = 0; i < 240; i++) sub_name[i] = (WCHAR)(L'A' + (i % 26));
        sub_name[240] = 0;

        WCHAR long_cls[341];
        for (int i = 0; i < 340; i++) long_cls[i] = (WCHAR)(L'a' + (i % 26));
        long_cls[340] = 0;

        HKEY hsub = NULL;
        rc = RegCreateKeyExW(hroot, sub_name, 0, long_cls, 0, KEY_ALL_ACCESS, NULL, &hsub, NULL);
        CHECK(rc == ERROR_SUCCESS && hsub != NULL, "RegCreateKeyExW long class (%ld)", rc);
        if (hsub) RegCloseKey(hsub);

        /* Snapshot path (!lpClass && !lpftLastWriteTime) */
        WCHAR out_name[512] = { 0 };
        TT_UNICODE_STRING us_name = { 0, sizeof(out_name), out_name };
        rc = perf_ek(hroot, 0, &us_name, NULL, NULL, NULL);
        CHECK(rc == ERROR_SUCCESS, "PerfRegEnumKey no-class (%ld)", rc);
        CHECK(wcscmp(out_name, sub_name) == 0, "PerfRegEnumKey no-class name mismatch");
        rc = perf_ek(hroot, 1, &us_name, NULL, NULL, NULL);
        CHECK(rc == ERROR_NO_MORE_ITEMS, "PerfRegEnumKey end (%ld)", rc);

        /* Dynamic-growth path (lpClass != NULL with > 260 WCHAR class!) */
        WCHAR out_cls[512] = { 0 };
        TT_UNICODE_STRING us_cls = { 0, sizeof(out_cls), out_cls };
        FILETIME ft = { 0, 0 };
        memset(out_name, 0, sizeof(out_name));
        us_name.Length = 0;
        rc = perf_ek(hroot, 0, &us_name, NULL, &us_cls, &ft);
        CHECK(rc == ERROR_SUCCESS, "PerfRegEnumKey with >260 class (%ld)", rc);
        CHECK(wcscmp(out_name, sub_name) == 0, "PerfRegEnumKey with class name mismatch");
        CHECK(wcscmp(out_cls, long_cls) == 0, "PerfRegEnumKey >260 class mismatch (len=%u)",
              (unsigned)(us_cls.Length / sizeof(WCHAR)));

        /* Long value name (4000 WCHARs) + PerfRegEnumValue MORE_DATA & full read */
        WCHAR *vname = (WCHAR *)malloc(4001 * sizeof(WCHAR));
        WCHAR *out_vname = (WCHAR *)calloc(4096, sizeof(WCHAR));
        CHECK(vname && out_vname, "malloc vname");
        if (vname && out_vname) {
            for (int i = 0; i < 4000; i++) vname[i] = (WCHAR)(L'0' + (i % 10));
            vname[4000] = 0;
            const BYTE payload[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
            rc = RegSetValueExW(hroot, vname, 0, REG_BINARY, payload, sizeof(payload));
            CHECK(rc == ERROR_SUCCESS, "RegSetValueExW 4000-char value (%ld)", rc);

            TT_UNICODE_STRING us_vn = { 0, (USHORT)(4096 * sizeof(WCHAR)), out_vname };
            DWORD ty = 0, cb = 4, out_len = 99;
            BYTE small_buf[4] = { 0 };
            rc = perf_ev(hroot, 0, &us_vn, NULL, &ty, small_buf, &cb, &out_len);
            CHECK(rc == ERROR_MORE_DATA && cb == sizeof(payload) && ty == REG_BINARY && out_len == 0,
                  "PerfRegEnumValue MORE_DATA rc=%ld cb=%lu ty=%lu len=%lu",
                  rc, (unsigned long)cb, (unsigned long)ty, (unsigned long)out_len);

            BYTE full_buf[32] = { 0 };
            cb = sizeof(full_buf);
            out_len = 0;
            us_vn.Length = 0;
            rc = perf_ev(hroot, 0, &us_vn, NULL, &ty, full_buf, &cb, &out_len);
            CHECK(rc == ERROR_SUCCESS && cb == sizeof(payload) && out_len == sizeof(payload) && ty == REG_BINARY,
                  "PerfRegEnumValue full rc=%ld cb=%lu len=%lu ty=%lu",
                  rc, (unsigned long)cb, (unsigned long)out_len, (unsigned long)ty);
            CHECK(memcmp(full_buf, payload, sizeof(payload)) == 0, "PerfRegEnumValue payload mismatch");
            CHECK(wcscmp(out_vname, vname) == 0, "PerfRegEnumValue 4000-char name mismatch");
            rc = perf_ev(hroot, 1, &us_vn, NULL, &ty, NULL, NULL, NULL);
            CHECK(rc == ERROR_NO_MORE_ITEMS, "PerfRegEnumValue end (%ld)", rc);
        }
        free(vname);
        free(out_vname);

        RegDeleteKeyW(hroot, sub_name);
        RegCloseKey(hroot);
        RegDeleteKeyW(HKEY_CURRENT_USER, root_sub);
    }
}

/* ============================================================================
 * 3. H32-UNIFY-08: shlwapi SHRegEnumUSKeyW / SHRegEnumUSValueW (SHREGENUM_BOTH)
 * ============================================================================ */
static void test_shreg_enum_both(void)
{
    HMODULE sh = LoadLibraryA("shlwapi.dll");
    CHECK(sh != NULL, "LoadLibraryA(shlwapi.dll)");
    if (!sh) return;

    typedef LONG (WINAPI *pfn_SHRegOpenUSKeyW)(LPCWSTR, DWORD, void *, void **, BOOL);
    typedef LONG (WINAPI *pfn_SHRegCloseUSKey)(void *);
    typedef LONG (WINAPI *pfn_SHRegEnumUSKeyW)(void *, DWORD, LPWSTR, DWORD *, int);
    typedef LONG (WINAPI *pfn_SHRegEnumUSValueW)(void *, DWORD, LPWSTR, DWORD *, DWORD *, void *, DWORD *, int);

    pfn_SHRegOpenUSKeyW open_us = (pfn_SHRegOpenUSKeyW)GetProcAddress(sh, "SHRegOpenUSKeyW");
    pfn_SHRegCloseUSKey close_us = (pfn_SHRegCloseUSKey)GetProcAddress(sh, "SHRegCloseUSKey");
    pfn_SHRegEnumUSKeyW enum_key = (pfn_SHRegEnumUSKeyW)GetProcAddress(sh, "SHRegEnumUSKeyW");
    pfn_SHRegEnumUSValueW enum_val = (pfn_SHRegEnumUSValueW)GetProcAddress(sh, "SHRegEnumUSValueW");
    CHECK(open_us && close_us && enum_key && enum_val, "shlwapi USKey exports missing");
    if (!open_us || !close_us || !enum_key || !enum_val) return;

    const WCHAR *sub = L"Software\\TitaniaTest_H32_SHReg_1440";
    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW shreg test (%ld)", rc);
    if (!hk) return;

    HKEY hs1 = NULL, hs2 = NULL;
    RegCreateKeyExW(hk, L"SubAlpha", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hs1, NULL);
    RegCreateKeyExW(hk, L"SubBeta", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hs2, NULL);
    if (hs1) RegCloseKey(hs1);
    if (hs2) RegCloseKey(hs2);

    DWORD v1 = 0x11223344u, v2 = 0x55667788u;
    RegSetValueExW(hk, L"ValOne", 0, REG_DWORD, (const BYTE *)&v1, sizeof(v1));
    RegSetValueExW(hk, L"ValTwo", 0, REG_DWORD, (const BYTE *)&v2, sizeof(v2));
    RegCloseKey(hk);

    void *hus = NULL;
    rc = open_us(sub, KEY_READ, NULL, &hus, FALSE);
    CHECK(rc == ERROR_SUCCESS && hus != NULL, "SHRegOpenUSKeyW (%ld)", rc);
    if (hus) {
        int found_a = 0, found_b = 0;
        for (DWORD i = 0; i < 10; i++) {
            WCHAR nb[128] = { 0 };
            DWORD nlen = 128;
            rc = enum_key(hus, i, nb, &nlen, 0x11 /* SHREGENUM_BOTH */);
            if (rc == ERROR_NO_MORE_ITEMS) break;
            CHECK(rc == ERROR_SUCCESS, "SHRegEnumUSKeyW(BOTH) idx %lu (%ld)", (unsigned long)i, rc);
            if (wcscmp(nb, L"SubAlpha") == 0) found_a++;
            if (wcscmp(nb, L"SubBeta") == 0) found_b++;
        }
        CHECK(found_a == 1 && found_b == 1, "SHRegEnumUSKeyW(BOTH) counts a=%d b=%d", found_a, found_b);

        int found_v1 = 0, found_v2 = 0;
        for (DWORD i = 0; i < 10; i++) {
            WCHAR nb[128] = { 0 };
            DWORD nlen = 128, ty = 0, dv = 0, dlen = sizeof(dv);
            rc = enum_val(hus, i, nb, &nlen, &ty, &dv, &dlen, 0x11 /* SHREGENUM_BOTH */);
            if (rc == ERROR_NO_MORE_ITEMS) break;
            CHECK(rc == ERROR_SUCCESS, "SHRegEnumUSValueW(BOTH) idx %lu (%ld)", (unsigned long)i, rc);
            if (wcscmp(nb, L"ValOne") == 0 && ty == REG_DWORD && dv == v1) found_v1++;
            if (wcscmp(nb, L"ValTwo") == 0 && ty == REG_DWORD && dv == v2) found_v2++;
        }
        CHECK(found_v1 == 1 && found_v2 == 1, "SHRegEnumUSValueW(BOTH) counts v1=%d v2=%d", found_v1, found_v2);
        close_us(hus);
    }

    if (RegOpenKeyExW(HKEY_CURRENT_USER, sub, 0, KEY_ALL_ACCESS, &hk) == ERROR_SUCCESS) {
        RegDeleteKeyW(hk, L"SubAlpha");
        RegDeleteKeyW(hk, L"SubBeta");
        RegCloseKey(hk);
    }
    RegDeleteKeyW(HKEY_CURRENT_USER, sub);
}

/* ============================================================================
 * 4. H32-UNIFY-06: inetcomm VirtualStreamImpl (SatFallibleBuf) OOM guard
 * ============================================================================ */
static void test_p4_satellites_fallible_buf(void)
{
    HMODULE ic = LoadLibraryA("inetcomm.dll");
    CHECK(ic != NULL, "LoadLibraryA(inetcomm.dll)");
    if (!ic) return;

    typedef HRESULT (WINAPI *pfn_MimeOleCreateVirtualStream)(IStream **);
    pfn_MimeOleCreateVirtualStream create_vs =
        (pfn_MimeOleCreateVirtualStream)GetProcAddress(ic, "MimeOleCreateVirtualStream");
    CHECK(create_vs != NULL, "MimeOleCreateVirtualStream export");
    if (!create_vs) return;

    IStream *stm = NULL;
    HRESULT hr = create_vs(&stm);
    CHECK(SUCCEEDED(hr) && stm != NULL, "MimeOleCreateVirtualStream (0x%08lx)", (unsigned long)hr);
    if (!stm) return;

    const char msg[] = "hello-h32";
    ULONG wr = 0;
    hr = stm->lpVtbl->Write(stm, msg, (ULONG)sizeof(msg) - 1, &wr);
    CHECK(hr == S_OK && wr == sizeof(msg) - 1, "VirtualStream Write (0x%08lx, wr=%lu)", (unsigned long)hr, (unsigned long)wr);

    /* Request impossible size (> PTRDIFF_MAX on both arches, plus 64 TiB on x64 > RAM+swap) */
    ULARGE_INTEGER huge;
    huge.QuadPart = (sizeof(void *) == 8) ? 0x0000400000000000ULL : 0x80000001ULL;
    hr = stm->lpVtbl->SetSize(stm, huge);
    CHECK(hr == E_OUTOFMEMORY, "VirtualStream SetSize(huge) expected E_OUTOFMEMORY, got 0x%08lx", (unsigned long)hr);

    /* Ensure original stream contents remain intact after failed SetSize */
    LARGE_INTEGER zero = { { 0, 0 } };
    ULARGE_INTEGER pos = { { 0, 0 } };
    CHECK(stm->lpVtbl->Seek(stm, zero, STREAM_SEEK_SET, &pos) == S_OK, "VirtualStream Seek(0)");
    char rd_buf[32] = { 0 };
    ULONG rd = 0;
    hr = stm->lpVtbl->Read(stm, rd_buf, sizeof(rd_buf), &rd);
    CHECK(hr == S_OK && rd == sizeof(msg) - 1 && memcmp(rd_buf, msg, sizeof(msg) - 1) == 0,
          "VirtualStream Read after OOM failed (hr=0x%08lx rd=%lu)", (unsigned long)hr, (unsigned long)rd);

    stm->lpVtbl->Release(stm);
}

/* ============================================================================
 * 5. H32-AV-08: RO-out & concurrent VirtualProtect rollback checks
 * ============================================================================ */
typedef struct {
    volatile LONG stop;
    void *page;
} ProtFlipCtx;

static DWORD WINAPI prot_flip_worker(LPVOID arg)
{
    ProtFlipCtx *c = (ProtFlipCtx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, PAGE_READONLY, &old);
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

typedef HRESULT (WINAPI *pfn_OpenInfW_t)(LPCWSTR, LPCWSTR, DWORD, void **, void *);
typedef HRESULT (WINAPI *pfn_CloseInf_t)(void *);

typedef struct {
    volatile LONG stop;
    volatile LONG fails;
    pfn_OpenInfW_t open_inf;
    pfn_CloseInf_t close_inf;
    const WCHAR *inf_path;
} AdvAbaCtx;

static DWORD WINAPI adv_aba_worker(LPVOID arg)
{
    AdvAbaCtx *c = (AdvAbaCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        void *h = NULL;
        HRESULT hr = c->open_inf(c->inf_path, NULL, 0, &h, NULL);
        if (hr != S_OK || !h) {
            InterlockedIncrement(&c->fails);
            break;
        }
        if (c->close_inf(h) != S_OK) {
            InterlockedIncrement(&c->fails);
            break;
        }
    }
    return 0;
}

static void CALLBACK dummy_tp_cb(void *a, void *b, void *c)
{
    (void)a; (void)b; (void)c;
}

static void test_av08_rollbacks(void)
{
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc flip page");
    if (!page) return;
    DWORD old_prot = 0;

    /* 5A. ntdll: TpAllocAlpcCompletionEx & TpAllocJobNotification */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (nt) {
        typedef LONG (WINAPI *pfn_TpAllocAlpcEx)(void **, HANDLE, void *, void *, void *);
        typedef void (WINAPI *pfn_TpReleaseAlpc)(void *);
        typedef LONG (WINAPI *pfn_TpAllocJob)(void **, HANDLE, void *, void *, void *);
        typedef void (WINAPI *pfn_TpReleaseJob)(void *);

        pfn_TpAllocAlpcEx alloc_alpc = (pfn_TpAllocAlpcEx)GetProcAddress(nt, "TpAllocAlpcCompletionEx");
        pfn_TpReleaseAlpc rel_alpc = (pfn_TpReleaseAlpc)GetProcAddress(nt, "TpReleaseAlpcCompletion");
        pfn_TpAllocJob alloc_job = (pfn_TpAllocJob)GetProcAddress(nt, "TpAllocJobNotification");
        pfn_TpReleaseJob rel_job = (pfn_TpReleaseJob)GetProcAddress(nt, "TpReleaseJobNotification");
        CHECK(alloc_alpc && rel_alpc && alloc_job && rel_job, "ntdll Tp* exports missing");

        if (alloc_alpc && rel_alpc && alloc_job && rel_job) {
            HANDLE fake_h = (HANDLE)(ULONG_PTR)0x1234u;
            /* Static RO check */
            VirtualProtect(page, 4096, PAGE_READONLY, &old_prot);
            LONG st1 = alloc_alpc((void **)page, fake_h, (void *)dummy_tp_cb, NULL, NULL);
            LONG st2 = alloc_job((void **)page, fake_h, (void *)dummy_tp_cb, NULL, NULL);
            CHECK((DWORD)st1 == 0xC0000005u, "TpAllocAlpcCompletionEx RO -> 0x%08lx", (unsigned long)st1);
            CHECK((DWORD)st2 == 0xC0000005u, "TpAllocJobNotification RO -> 0x%08lx", (unsigned long)st2);
            VirtualProtect(page, 4096, PAGE_READWRITE, &old_prot);

            /* Normal lifecycle */
            void *p1 = NULL, *p2 = NULL;
            CHECK(alloc_alpc(&p1, fake_h, (void *)dummy_tp_cb, NULL, NULL) == 0 && p1 != NULL, "TpAllocAlpcCompletionEx RW");
            CHECK(alloc_job(&p2, fake_h, (void *)dummy_tp_cb, NULL, NULL) == 0 && p2 != NULL, "TpAllocJobNotification RW");
            if (p1) rel_alpc(p1);
            if (p2) rel_job(p2);

            /* Concurrent VirtualProtect race */
            ProtFlipCtx fc = { 0, page };
            HANDLE th = CreateThread(NULL, 0, prot_flip_worker, &fc, 0, NULL);
            if (th) {
                for (int i = 0; i < 400; i++) {
                    LONG st = alloc_alpc((void **)page, fake_h, (void *)dummy_tp_cb, NULL, NULL);
                    CHECK(st == 0 || (DWORD)st == 0xC0000005u, "TpAllocAlpcEx race st=0x%08lx", (unsigned long)st);
                    if (st == 0) rel_alpc(*(void *volatile *)page);

                    st = alloc_job((void **)page, fake_h, (void *)dummy_tp_cb, NULL, NULL);
                    CHECK(st == 0 || (DWORD)st == 0xC0000005u, "TpAllocJob race st=0x%08lx", (unsigned long)st);
                    if (st == 0) rel_job(*(void *volatile *)page);
                }
                InterlockedExchange(&fc.stop, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
        }
    }

    /* 5B. kernelbase/kernel32: PackageVirtualizationContext Create/Duplicate/Activate */
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    if (!kb) kb = GetModuleHandleA("kernel32.dll");
    CHECK(kb != NULL, "LoadLibraryA(kernelbase.dll)");
    if (kb) {
        typedef HRESULT (WINAPI *pfn_CreatePvc)(LPCWSTR, HANDLE *);
        typedef HRESULT (WINAPI *pfn_DupPvc)(HANDLE, HANDLE *);
        typedef void (WINAPI *pfn_RelPvc)(HANDLE);
        typedef HRESULT (WINAPI *pfn_ActPvc)(HANDLE, ULONG_PTR *);
        typedef void (WINAPI *pfn_DeactPvc)(ULONG_PTR);

        pfn_CreatePvc create_pvc = (pfn_CreatePvc)GetProcAddress(kb, "CreatePackageVirtualizationContext");
        pfn_DupPvc dup_pvc = (pfn_DupPvc)GetProcAddress(kb, "DuplicatePackageVirtualizationContext");
        pfn_RelPvc rel_pvc = (pfn_RelPvc)GetProcAddress(kb, "ReleasePackageVirtualizationContext");
        pfn_ActPvc act_pvc = (pfn_ActPvc)GetProcAddress(kb, "ActivatePackageVirtualizationContext");
        pfn_DeactPvc deact_pvc = (pfn_DeactPvc)GetProcAddress(kb, "DeactivatePackageVirtualizationContext");
        CHECK(create_pvc && dup_pvc && rel_pvc && act_pvc && deact_pvc, "PVC exports missing");

        if (create_pvc && dup_pvc && rel_pvc && act_pvc && deact_pvc) {
            HANDLE src = NULL;
            HRESULT hr = create_pvc(L"Titania.H32Test_8wekyb3d8bbwe", &src);
            CHECK(hr == S_OK && src != NULL, "CreatePackageVirtualizationContext (0x%08lx)", (unsigned long)hr);

            VirtualProtect(page, 4096, PAGE_READONLY, &old_prot);
            CHECK(create_pvc(L"Titania.H32Test_8wekyb3d8bbwe", (HANDLE *)page) == E_INVALIDARG, "CreatePVC RO");
            if (src) {
                CHECK(dup_pvc(src, (HANDLE *)page) == E_INVALIDARG, "DupPVC RO");
                CHECK(act_pvc(src, (ULONG_PTR *)page) == E_INVALIDARG, "ActPVC RO");
            }
            VirtualProtect(page, 4096, PAGE_READWRITE, &old_prot);

            if (src) {
                ProtFlipCtx fc = { 0, page };
                HANDLE th = CreateThread(NULL, 0, prot_flip_worker, &fc, 0, NULL);
                if (th) {
                    for (int i = 0; i < 400; i++) {
                        hr = dup_pvc(src, (HANDLE *)page);
                        CHECK(hr == S_OK || hr == E_INVALIDARG, "DupPVC race hr=0x%08lx", (unsigned long)hr);
                        if (hr == S_OK) rel_pvc(*(HANDLE volatile *)page);

                        hr = act_pvc(src, (ULONG_PTR *)page);
                        CHECK(hr == S_OK || hr == E_INVALIDARG, "ActPVC race hr=0x%08lx", (unsigned long)hr);
                        if (hr == S_OK) deact_pvc(*(ULONG_PTR volatile *)page);
                    }
                    InterlockedExchange(&fc.stop, 1);
                    WaitForSingleObject(th, 5000);
                    CloseHandle(th);
                }
                rel_pvc(src);
            }
        }
    }

    /* 5C. advpack: OpenINFEngineW / CloseINFEngine */
    HMODULE ap = LoadLibraryA("advpack.dll");
    CHECK(ap != NULL, "LoadLibraryA(advpack.dll)");
    if (ap) {
        typedef HRESULT (WINAPI *pfn_OpenInfW)(LPCWSTR, LPCWSTR, DWORD, void **, void *);
        typedef HRESULT (WINAPI *pfn_CloseInf)(void *);
        pfn_OpenInfW open_inf = (pfn_OpenInfW)GetProcAddress(ap, "OpenINFEngineW");
        pfn_CloseInf close_inf = (pfn_CloseInf)GetProcAddress(ap, "CloseINFEngine");
        CHECK(open_inf && close_inf, "advpack OpenINFEngineW/CloseINFEngine missing");

        if (open_inf && close_inf) {
            WCHAR tmp_dir[MAX_PATH] = { 0 };
            WCHAR inf_path[MAX_PATH] = { 0 };
            GetTempPathW(MAX_PATH, tmp_dir);
            wsprintfW(inf_path, L"%sh32_av08_%lu.inf", tmp_dir, (unsigned long)GetCurrentProcessId());
            HANDLE hf = CreateFileW(inf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp inf");
            if (hf != INVALID_HANDLE_VALUE) {
                const char body[] = "[Version]\r\nSignature=\"$Chicago$\"\r\n[Strings]\r\nKey=\"Val\"\r\n";
                DWORD wr = 0;
                WriteFile(hf, body, sizeof(body) - 1, &wr, NULL);
                CloseHandle(hf);

                VirtualProtect(page, 4096, PAGE_READONLY, &old_prot);
                HRESULT hr = open_inf(inf_path, NULL, 0, (void **)page, NULL);
                CHECK(hr == E_INVALIDARG, "OpenINFEngineW RO -> 0x%08lx", (unsigned long)hr);
                VirtualProtect(page, 4096, PAGE_READWRITE, &old_prot);

                void *hinf = NULL;
                hr = open_inf(inf_path, NULL, 0, &hinf, NULL);
                CHECK(hr == S_OK && hinf != NULL, "OpenINFEngineW RW -> 0x%08lx", (unsigned long)hr);
                if (hinf) CHECK(close_inf(hinf) == S_OK, "CloseINFEngine RW");

                ProtFlipCtx fc = { 0, page };
                AdvAbaCtx aba = { 0, 0, open_inf, close_inf, inf_path };
                HANDLE th = CreateThread(NULL, 0, prot_flip_worker, &fc, 0, NULL);
                HANDLE th_aba = CreateThread(NULL, 0, adv_aba_worker, &aba, 0, NULL);
                if (th) {
                    for (int i = 0; i < 150; i++) {
                        hr = open_inf(inf_path, NULL, 0, (void **)page, NULL);
                        CHECK(hr == S_OK || hr == E_INVALIDARG, "OpenINFEngineW race hr=0x%08lx", (unsigned long)hr);
                        if (hr == S_OK) {
                            void *got = *(void *volatile *)page;
                            CHECK(close_inf(got) == S_OK, "CloseINFEngine after race");
                        }
                    }
                    InterlockedExchange(&fc.stop, 1);
                    WaitForSingleObject(th, 5000);
                    CloseHandle(th);
                }
                if (th_aba) {
                    InterlockedExchange(&aba.stop, 1);
                    WaitForSingleObject(th_aba, 5000);
                    CloseHandle(th_aba);
                    CHECK(aba.fails == 0, "OpenINFEngineW/CloseINFEngine concurrent ABA failures=%ld", (long)aba.fails);
                }
                CHECK(DeleteFileW(inf_path), "DeleteFileW temp inf");
            }
        }
    }

    VirtualFree(page, 0, MEM_RELEASE);
}

int main(void)
{
    test_msasn1_dlk01();
    test_advapi32_elf_and_perfreg();
    test_shreg_enum_both();
    test_p4_satellites_fallible_buf();
    test_av08_rollbacks();
    if (g_fails) {
        fprintf(stderr, "TEST_H32_P0_DLK_MISC_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H32_P0_DLK_MISC_1440 OK\n");
    return 0;
}
