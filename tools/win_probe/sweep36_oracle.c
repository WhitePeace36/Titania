/*
 * sweep36_oracle.c - Sweep Pack 36: Deterministic-Seed Multi-Step Sequence Fuzzer #2
 *
 * Covers 5 core Kernel32/Ntdll stateful subsystems (200 steps x 5 = 1,000 transitions):
 *   1. fuzz.heap      (200 steps): HeapCreate/Alloc/ReAlloc/Size/Validate/Free/Destroy,
 *                                  LocalAlloc/ReAlloc/Size/Flags/Lock/Unlock/Free
 *   2. fuzz.tls_fls   (200 steps): TlsAlloc/Set/Get/Free, FlsAlloc(cb)/Set/Get/Free,
 *                                  AddAtomW/FindAtomW/GetAtomNameW/DeleteAtom,
 *                                  GlobalAddAtomW/GlobalFindAtomW/GlobalGetAtomNameW/GlobalDeleteAtom
 *   3. fuzz.sync_adv  (200 steps): CriticalSection, SRWLock (Exclusive/Shared/Try),
 *                                  ConditionVariable (Sleep(0)/Wake/WakeAll),
 *                                  InitOnce (Begin/Complete/Sync/Async/Failed/CheckOnly)
 *   4. fuzz.fiber_ldr (200 steps): ConvertThreadToFiber/CreateFiber/SwitchToFiber/DeleteFiber,
 *                                  LoadLibraryExW/GetModuleHandleExW/GetProcAddress/FreeLibrary
 *   5. fuzz.proc_env  (200 steps): Set/Get/ExpandEnvironmentVariables, Set/GetCurrentDirectory,
 *                                  GetFullPathNameW, Create/Set/QueryJobObject
 *
 * Static imports: ONLY kernel32.dll + CRT.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_rng = 0x544954414E494136ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static uint32_t crc32_buf(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

/* =========================================================================
 * DOMAIN 1: Heap & LocalAlloc State Machine (200 steps)
 * ========================================================================= */
typedef struct {
    void  *ptr;
    SIZE_T sz;
    int    heap_idx; /* 0..1 */
} HeapBlk;

typedef struct {
    HLOCAL h;
    SIZE_T sz;
    UINT   flags;
    int    locks;
} LocalBlk;

static void fuzz_heap(void)
{
    g_rng = 0x3601111122223333ULL;
    HANDLE heaps[2];
    heaps[0] = HeapCreate(0, 4096, 0);               /* growable serialized */
    heaps[1] = HeapCreate(HEAP_NO_SERIALIZE, 4096, 0); /* growable non-serialized */

    HeapBlk hblks[8];
    LocalBlk lblks[6];
    memset(hblks, 0, sizeof(hblks));
    memset(lblks, 0, sizeof(lblks));

    static const SIZE_T sizes[] = { 0, 1, 7, 16, 64, 255, 1024, 4096, 16384 };

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.heap.%03d", step);
        uint32_t op = rng_u32(10);

        if (op == 0) {
            /* HeapAlloc */
            uint32_t si = rng_u32(8);
            uint32_t hi = rng_u32(2);
            SIZE_T sz = sizes[rng_u32(9)];
            DWORD fl = (rng_u32(2) ? HEAP_ZERO_MEMORY : 0);
            if (hblks[si].ptr) {
                HeapFree(heaps[hblks[si].heap_idx], 0, hblks[si].ptr);
                hblks[si].ptr = NULL;
            }
            SetLastError(0);
            void *p = HeapAlloc(heaps[hi], fl, sz);
            DWORD err = p ? 0 : GetLastError();
            int all_zero = 1;
            if (p) {
                BYTE *b = (BYTE *)p;
                if (fl & HEAP_ZERO_MEMORY) {
                    for (SIZE_T i = 0; i < sz; i++) if (b[i] != 0) { all_zero = 0; break; }
                }
                for (SIZE_T i = 0; i < sz; i++) b[i] = (BYTE)((step * 17 + i) & 0xFF);
                hblks[si].ptr = p;
                hblks[si].sz = sz;
                hblks[si].heap_idx = (int)hi;
            }
            snprintf(v, sizeof(v), "ha:%d", p != NULL);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "s=%u,h=%u,sz=%zu,z=%d", si, hi, sz, all_zero);
            emit(k, v, e, ex);
        } else if (op == 1) {
            /* HeapReAlloc */
            uint32_t si = rng_u32(8);
            SIZE_T nsz = sizes[rng_u32(9)];
            DWORD fl = (rng_u32(2) ? HEAP_ZERO_MEMORY : 0);
            if (!hblks[si].ptr) {
                emit(k, "hr:skip", "0", "empty");
                continue;
            }
            SIZE_T osz = hblks[si].sz;
            SIZE_T keep = osz < nsz ? osz : nsz;
            uint32_t pre_crc = crc32_buf(hblks[si].ptr, keep);
            SetLastError(0);
            void *np = HeapReAlloc(heaps[hblks[si].heap_idx], fl, hblks[si].ptr, nsz);
            DWORD err = np ? 0 : GetLastError();
            int preserved = 1, tail_zero = 1;
            if (np) {
                uint32_t post_crc = crc32_buf(np, keep);
                preserved = (pre_crc == post_crc);
                if ((fl & HEAP_ZERO_MEMORY) && nsz > osz) {
                    BYTE *b = (BYTE *)np;
                    for (SIZE_T i = osz; i < nsz; i++) if (b[i] != 0) { tail_zero = 0; break; }
                }
                hblks[si].ptr = np;
                hblks[si].sz = nsz;
            }
            snprintf(v, sizeof(v), "hr:%d", np != NULL);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "s=%u,osz=%zu,nsz=%zu,p=%d,tz=%d", si, osz, nsz, preserved, tail_zero);
            emit(k, v, e, ex);
        } else if (op == 2) {
            /* HeapSize + HeapValidate */
            uint32_t si = rng_u32(8);
            if (!hblks[si].ptr) {
                BOOL hv = HeapValidate(heaps[rng_u32(2)], 0, NULL);
                snprintf(v, sizeof(v), "hv:%d", hv != 0);
                emit(k, v, "0", "whole");
                continue;
            }
            SIZE_T rs = HeapSize(heaps[hblks[si].heap_idx], 0, hblks[si].ptr);
            BOOL hv = HeapValidate(heaps[hblks[si].heap_idx], 0, hblks[si].ptr);
            snprintf(v, sizeof(v), "hs:%zu", rs);
            snprintf(e, sizeof(e), "0");
            snprintf(ex, sizeof(ex), "s=%u,eq=%d,hv=%d", si, rs == hblks[si].sz, hv != 0);
            emit(k, v, e, ex);
        } else if (op == 3) {
            /* HeapFree */
            uint32_t si = rng_u32(8);
            if (!hblks[si].ptr) {
                BOOL r = HeapFree(heaps[0], 0, NULL);
                snprintf(v, sizeof(v), "hf_null:%d", r != 0);
                emit(k, v, "0", "null");
                continue;
            }
            SetLastError(0);
            BOOL r = HeapFree(heaps[hblks[si].heap_idx], 0, hblks[si].ptr);
            DWORD err = r ? 0 : GetLastError();
            hblks[si].ptr = NULL;
            hblks[si].sz = 0;
            snprintf(v, sizeof(v), "hf:%d", r != 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "s=%u", si);
            emit(k, v, e, ex);
        } else if (op == 4) {
            /* LocalAlloc */
            uint32_t si = rng_u32(6);
            SIZE_T sz = sizes[rng_u32(8)];
            UINT fl = (rng_u32(2) ? LMEM_MOVEABLE : LMEM_FIXED) | (rng_u32(2) ? LMEM_ZEROINIT : 0);
            if (lblks[si].h) {
                while (lblks[si].locks > 0) { LocalUnlock(lblks[si].h); lblks[si].locks--; }
                LocalFree(lblks[si].h);
                lblks[si].h = NULL;
            }
            SetLastError(0);
            HLOCAL h = LocalAlloc(fl, sz);
            DWORD err = h ? 0 : GetLastError();
            if (h) {
                void *p = (fl & LMEM_MOVEABLE) ? LocalLock(h) : (void *)h;
                if (p && sz > 0) {
                    BYTE *b = (BYTE *)p;
                    for (SIZE_T i = 0; i < sz; i++) b[i] = (BYTE)((step * 31 + i) & 0xFF);
                }
                if ((fl & LMEM_MOVEABLE) && p) LocalUnlock(h);
                lblks[si].h = h;
                lblks[si].sz = sz;
                lblks[si].flags = fl;
                lblks[si].locks = 0;
            }
            snprintf(v, sizeof(v), "la:%d", h != NULL);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "s=%u,fl=%#x,sz=%zu", si, fl, sz);
            emit(k, v, e, ex);
        } else if (op == 5) {
            /* LocalLock / LocalUnlock */
            uint32_t si = rng_u32(6);
            if (!lblks[si].h) { emit(k, "ll:skip", "0", "empty"); continue; }
            int do_lock = rng_u32(2);
            if (do_lock) {
                SetLastError(0);
                void *p = LocalLock(lblks[si].h);
                DWORD err = p ? 0 : GetLastError();
                if (p && (lblks[si].flags & LMEM_MOVEABLE)) lblks[si].locks++;
                UINT lf = LocalFlags(lblks[si].h);
                snprintf(v, sizeof(v), "ll:%d", p != NULL);
                snprintf(e, sizeof(e), "%lu", (unsigned long)err);
                snprintf(ex, sizeof(ex), "s=%u,lc=%u,fl=%#x", si, lf & LMEM_LOCKCOUNT, lf);
                emit(k, v, e, ex);
            } else {
                SetLastError(0);
                BOOL u = LocalUnlock(lblks[si].h);
                DWORD err = GetLastError();
                if (lblks[si].locks > 0) lblks[si].locks--;
                UINT lf = LocalFlags(lblks[si].h);
                snprintf(v, sizeof(v), "lu:%d", u != 0);
                snprintf(e, sizeof(e), "%lu", (unsigned long)err);
                snprintf(ex, sizeof(ex), "s=%u,lc=%u", si, lf & LMEM_LOCKCOUNT);
                emit(k, v, e, ex);
            }
        } else if (op == 6) {
            /* LocalSize + LocalFlags */
            uint32_t si = rng_u32(6);
            if (!lblks[si].h) { emit(k, "ls:skip", "0", "empty"); continue; }
            SIZE_T sz = LocalSize(lblks[si].h);
            UINT lf = LocalFlags(lblks[si].h);
            snprintf(v, sizeof(v), "ls:%d", sz >= lblks[si].sz);
            snprintf(e, sizeof(e), "0");
            snprintf(ex, sizeof(ex), "s=%u,req=%zu,zero=%d,lc=%u,disc=%d",
                     si, lblks[si].sz, sz == 0, lf & LMEM_LOCKCOUNT, (lf & LMEM_DISCARDED) != 0);
            emit(k, v, e, ex);
        } else if (op == 7) {
            /* LocalReAlloc */
            uint32_t si = rng_u32(6);
            if (!lblks[si].h) { emit(k, "lr:skip", "0", "empty"); continue; }
            SIZE_T nsz = sizes[rng_u32(8)];
            UINT fl = LMEM_MOVEABLE | (rng_u32(2) ? LMEM_ZEROINIT : 0);
            SetLastError(0);
            HLOCAL nh = LocalReAlloc(lblks[si].h, nsz, fl);
            DWORD err = nh ? 0 : GetLastError();
            if (nh) {
                lblks[si].h = nh;
                lblks[si].sz = nsz;
            }
            snprintf(v, sizeof(v), "lr:%d", nh != NULL);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "s=%u,nsz=%zu,locks=%d", si, nsz, lblks[si].locks);
            emit(k, v, e, ex);
        } else if (op == 8) {
            /* LocalFree */
            uint32_t si = rng_u32(6);
            if (!lblks[si].h) { emit(k, "lfr:skip", "0", "empty"); continue; }
            while (lblks[si].locks > 0) { LocalUnlock(lblks[si].h); lblks[si].locks--; }
            SetLastError(0);
            HLOCAL r = LocalFree(lblks[si].h);
            DWORD err = r ? GetLastError() : 0;
            if (!r) { lblks[si].h = NULL; lblks[si].sz = 0; }
            snprintf(v, sizeof(v), "lfr:%d", r == NULL);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "s=%u", si);
            emit(k, v, e, ex);
        } else {
            /* HeapCreate(fixed cap) + overflow fail + HeapDestroy */
            HANDLE fh = HeapCreate(0, 4096, 8192);
            void *p1 = fh ? HeapAlloc(fh, HEAP_ZERO_MEMORY, 512) : NULL;
            void *p2 = fh ? HeapAlloc(fh, 0, 65536) : NULL; /* must fail on 8KB cap */
            BOOL d = fh ? HeapDestroy(fh) : FALSE;
            snprintf(v, sizeof(v), "hc:%d,%d,%d", p1 != NULL, p2 != NULL, d != 0);
            emit(k, v, "0", "fixed8k");
        }
    }

    for (int i = 0; i < 8; i++) if (hblks[i].ptr) HeapFree(heaps[hblks[i].heap_idx], 0, hblks[i].ptr);
    for (int i = 0; i < 6; i++) if (lblks[i].h) {
        while (lblks[i].locks > 0) { LocalUnlock(lblks[i].h); lblks[i].locks--; }
        LocalFree(lblks[i].h);
    }
    HeapDestroy(heaps[0]);
    HeapDestroy(heaps[1]);
}

/* =========================================================================
 * DOMAIN 2: TLS, FLS (with callbacks), & Local/Global Atoms (200 steps)
 * ========================================================================= */
static LONG g_fls_cb_count = 0;
static uintptr_t g_fls_cb_xor = 0;

static VOID WINAPI fls_cb(PVOID lpFlsData)
{
    g_fls_cb_count++;
    g_fls_cb_xor ^= (uintptr_t)lpFlsData;
}

static void fuzz_tls_fls(void)
{
    g_rng = 0x3602222244446666ULL;
    DWORD tls_slots[6];
    DWORD fls_slots[6];
    for (int i = 0; i < 6; i++) { tls_slots[i] = TLS_OUT_OF_INDEXES; fls_slots[i] = FLS_OUT_OF_INDEXES; }

    static const LPCWSTR atom_names[5] = {
        L"TitFuzzAtom_Alpha", L"TITFUZZATOM_ALPHA", L"TitFuzzAtom_Beta",
        L"#42", L"TitFuzzAtom_Gamma"
    };
    ATOM latoms[5];
    ATOM gatoms[5];
    int lrefs[5] = {0}, grefs[5] = {0};
    memset(latoms, 0, sizeof(latoms));
    memset(gatoms, 0, sizeof(gatoms));

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.tls.%03d", step);
        uint32_t op = rng_u32(10);

        if (op == 0) {
            /* TlsAlloc */
            uint32_t si = rng_u32(6);
            if (tls_slots[si] != TLS_OUT_OF_INDEXES) { TlsFree(tls_slots[si]); tls_slots[si] = TLS_OUT_OF_INDEXES; }
            DWORD idx = TlsAlloc();
            if (idx != TLS_OUT_OF_INDEXES) tls_slots[si] = idx;
            void *init_v = (idx != TLS_OUT_OF_INDEXES) ? TlsGetValue(idx) : NULL;
            snprintf(v, sizeof(v), "ta:%d", idx != TLS_OUT_OF_INDEXES);
            snprintf(e, sizeof(e), "0");
            snprintf(ex, sizeof(ex), "s=%u,init0=%d", si, init_v == NULL);
            emit(k, v, e, ex);
        } else if (op == 1) {
            /* TlsSetValue / TlsGetValue */
            uint32_t si = rng_u32(6);
            DWORD idx = tls_slots[si];
            uintptr_t val = (rng_u32(4) == 0) ? 0 : (uintptr_t)(0x1000u + step * 7u);
            SetLastError(0x5555);
            BOOL sr = (idx != TLS_OUT_OF_INDEXES) ? TlsSetValue(idx, (LPVOID)val) : TlsSetValue(0x7FFFFFFEu, (LPVOID)val);
            DWORD se = sr ? 0 : GetLastError();
            SetLastError(0x7777);
            void *gv = (idx != TLS_OUT_OF_INDEXES) ? TlsGetValue(idx) : TlsGetValue(0x7FFFFFFEu);
            DWORD ge = GetLastError();
            snprintf(v, sizeof(v), "tsg:%d,%d", sr != 0, (uintptr_t)gv == (sr ? val : 0));
            snprintf(e, sizeof(e), "%lu,%lu", (unsigned long)se, (unsigned long)ge);
            snprintf(ex, sizeof(ex), "s=%u,has=%d", si, idx != TLS_OUT_OF_INDEXES);
            emit(k, v, e, ex);
        } else if (op == 2) {
            /* TlsFree */
            uint32_t si = rng_u32(6);
            if (tls_slots[si] == TLS_OUT_OF_INDEXES) {
                SetLastError(0);
                BOOL r = TlsFree(0x7FFFFFFEu);
                snprintf(v, sizeof(v), "tf_bad:%d", r != 0);
                snprintf(e, sizeof(e), "%lu", (unsigned long)(r ? 0 : GetLastError()));
                emit(k, v, e, "bad");
                continue;
            }
            BOOL r = TlsFree(tls_slots[si]);
            tls_slots[si] = TLS_OUT_OF_INDEXES;
            snprintf(v, sizeof(v), "tf:%d", r != 0);
            emit(k, v, "0", "ok");
        } else if (op == 3) {
            /* FlsAlloc (with callback) */
            uint32_t si = rng_u32(6);
            if (fls_slots[si] != FLS_OUT_OF_INDEXES) { FlsFree(fls_slots[si]); fls_slots[si] = FLS_OUT_OF_INDEXES; }
            DWORD idx = FlsAlloc((rng_u32(3) == 0) ? NULL : fls_cb);
            if (idx != FLS_OUT_OF_INDEXES) fls_slots[si] = idx;
            void *init_v = (idx != FLS_OUT_OF_INDEXES) ? FlsGetValue(idx) : NULL;
            snprintf(v, sizeof(v), "fa:%d", idx != FLS_OUT_OF_INDEXES);
            snprintf(e, sizeof(e), "0");
            snprintf(ex, sizeof(ex), "s=%u,init0=%d,cb=%ld", si, init_v == NULL, (long)g_fls_cb_count);
            emit(k, v, e, ex);
        } else if (op == 4) {
            /* FlsSetValue / FlsGetValue */
            uint32_t si = rng_u32(6);
            DWORD idx = fls_slots[si];
            uintptr_t val = (rng_u32(3) == 0) ? 0 : (uintptr_t)(0x2000u + step * 11u);
            SetLastError(0);
            BOOL sr = (idx != FLS_OUT_OF_INDEXES) ? FlsSetValue(idx, (PVOID)val) : FlsSetValue(0x7FFFFFFEu, (PVOID)val);
            DWORD se = sr ? 0 : GetLastError();
            SetLastError(0x7777);
            void *gv = (idx != FLS_OUT_OF_INDEXES) ? FlsGetValue(idx) : FlsGetValue(0x7FFFFFFEu);
            DWORD ge = GetLastError();
            snprintf(v, sizeof(v), "fsg:%d,%d", sr != 0, (uintptr_t)gv == (sr ? val : 0));
            snprintf(e, sizeof(e), "%lu,%lu", (unsigned long)se, (unsigned long)ge);
            snprintf(ex, sizeof(ex), "s=%u,has=%d,val0=%d", si, idx != FLS_OUT_OF_INDEXES, val == 0);
            emit(k, v, e, ex);
        } else if (op == 5) {
            /* FlsFree (checks callback fire + XOR digest) */
            uint32_t si = rng_u32(6);
            if (fls_slots[si] == FLS_OUT_OF_INDEXES) {
                SetLastError(0);
                BOOL r = FlsFree(0x7FFFFFFEu);
                snprintf(v, sizeof(v), "ff_bad:%d", r != 0);
                snprintf(e, sizeof(e), "%lu", (unsigned long)(r ? 0 : GetLastError()));
                emit(k, v, e, "bad");
                continue;
            }
            LONG c0 = g_fls_cb_count;
            BOOL r = FlsFree(fls_slots[si]);
            fls_slots[si] = FLS_OUT_OF_INDEXES;
            snprintf(v, sizeof(v), "ff:%d", r != 0);
            snprintf(e, sizeof(e), "0");
            snprintf(ex, sizeof(ex), "s=%u,dcb=%ld,xor=%#x", si, (long)(g_fls_cb_count - c0), (unsigned)(g_fls_cb_xor & 0xFFFFu));
            emit(k, v, e, ex);
        } else if (op == 6) {
            /* Local AddAtomW / FindAtomW / GetAtomNameW */
            uint32_t ni = rng_u32(5);
            SetLastError(0);
            ATOM a = AddAtomW(atom_names[ni]);
            DWORD err = a ? 0 : GetLastError();
            int is_int = (a < 0xC000 && a != 0);
            if (a && !is_int) { latoms[ni] = a; lrefs[ni]++; }
            ATOM f = FindAtomW(atom_names[ni]);
            WCHAR buf[64]; memset(buf, 0, sizeof(buf));
            UINT n = a ? GetAtomNameW(a, buf, 64) : 0;
            snprintf(v, sizeof(v), "la:%d,%d", a != 0, f == a);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "ni=%u,int=%d,len=%u,crc=%08x", ni, is_int, n, crc32_buf(buf, n * sizeof(WCHAR)));
            emit(k, v, e, ex);
        } else if (op == 7) {
            /* Local DeleteAtom */
            uint32_t ni = rng_u32(5);
            if (!latoms[ni] || lrefs[ni] == 0) {
                emit(k, "ld:skip", "0", "none");
                continue;
            }
            SetLastError(0);
            ATOM r = DeleteAtom(latoms[ni]);
            DWORD err = GetLastError();
            lrefs[ni]--;
            ATOM f = FindAtomW(atom_names[ni]);
            snprintf(v, sizeof(v), "ld:%d,%d", r == 0, f != 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "ni=%u,rem=%d", ni, lrefs[ni]);
            emit(k, v, e, ex);
        } else if (op == 8) {
            /* Global AddAtomW / FindAtomW / GetAtomNameW */
            uint32_t ni = rng_u32(5);
            SetLastError(0);
            ATOM a = GlobalAddAtomW(atom_names[ni]);
            DWORD err = a ? 0 : GetLastError();
            int is_int = (a < 0xC000 && a != 0);
            if (a && !is_int) { gatoms[ni] = a; grefs[ni]++; }
            ATOM f = GlobalFindAtomW(atom_names[ni]);
            WCHAR buf[64]; memset(buf, 0, sizeof(buf));
            UINT n = a ? GlobalGetAtomNameW(a, buf, 64) : 0;
            snprintf(v, sizeof(v), "ga:%d,%d", a != 0, f == a);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "ni=%u,int=%d,len=%u,crc=%08x", ni, is_int, n, crc32_buf(buf, n * sizeof(WCHAR)));
            emit(k, v, e, ex);
        } else {
            /* Global DeleteAtom */
            uint32_t ni = rng_u32(5);
            if (!gatoms[ni] || grefs[ni] == 0) {
                emit(k, "gd:skip", "0", "none");
                continue;
            }
            SetLastError(0);
            ATOM r = GlobalDeleteAtom(gatoms[ni]);
            DWORD err = GetLastError();
            grefs[ni]--;
            ATOM f = GlobalFindAtomW(atom_names[ni]);
            snprintf(v, sizeof(v), "gd:%d,%d", r == 0, f != 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "ni=%u,rem=%d", ni, grefs[ni]);
            emit(k, v, e, ex);
        }
    }

    for (int i = 0; i < 6; i++) {
        if (tls_slots[i] != TLS_OUT_OF_INDEXES) TlsFree(tls_slots[i]);
        if (fls_slots[i] != FLS_OUT_OF_INDEXES) FlsFree(fls_slots[i]);
    }
    for (int i = 0; i < 5; i++) {
        while (lrefs[i] > 0) { DeleteAtom(latoms[i]); lrefs[i]--; }
        while (grefs[i] > 0) { GlobalDeleteAtom(gatoms[i]); grefs[i]--; }
    }
}

/* =========================================================================
 * DOMAIN 3: Advanced Sync (CS / SRWLock / CondVar / InitOnce) (200 steps)
 * ========================================================================= */
static void fuzz_sync_adv(void)
{
    g_rng = 0x3603333366669999ULL;
    CRITICAL_SECTION cs[3];
    int cs_depth[3] = {0};
    for (int i = 0; i < 3; i++) InitializeCriticalSectionEx(&cs[i], (DWORD)(i * 100), 0);

    SRWLOCK srw[3];
    int srw_mode[3] = {0}; /* 0=unlocked, 1=excl, >1=shared count+1 */
    for (int i = 0; i < 3; i++) InitializeSRWLock(&srw[i]);

    CONDITION_VARIABLE cv;
    InitializeConditionVariable(&cv);

    INIT_ONCE io[4];
    for (int i = 0; i < 4; i++) InitOnceInitialize(&io[i]);

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.sync2.%03d", step);
        uint32_t op = rng_u32(10);

        if (op == 0) {
            /* EnterCriticalSection / TryEnterCriticalSection */
            uint32_t si = rng_u32(3);
            BOOL use_try = rng_u32(2);
            BOOL ok = TRUE;
            if (use_try) ok = TryEnterCriticalSection(&cs[si]);
            else EnterCriticalSection(&cs[si]);
            if (ok) cs_depth[si]++;
            snprintf(v, sizeof(v), "cse:%d", ok != 0);
            snprintf(ex, sizeof(ex), "s=%u,try=%d,d=%d", si, use_try, cs_depth[si]);
            emit(k, v, "0", ex);
        } else if (op == 1) {
            /* LeaveCriticalSection */
            uint32_t si = rng_u32(3);
            if (cs_depth[si] == 0) { emit(k, "csl:skip", "0", "unlocked"); continue; }
            LeaveCriticalSection(&cs[si]);
            cs_depth[si]--;
            snprintf(v, sizeof(v), "csl:1");
            snprintf(ex, sizeof(ex), "s=%u,d=%d", si, cs_depth[si]);
            emit(k, v, "0", ex);
        } else if (op == 2) {
            /* SleepConditionVariableCS(0) */
            uint32_t si = rng_u32(3);
            if (cs_depth[si] != 1) { emit(k, "cvcs:skip", "0", "depth"); continue; }
            SetLastError(0);
            BOOL r = SleepConditionVariableCS(&cv, &cs[si], 0);
            DWORD err = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "cvcs:%d", r != 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "s=%u", si);
            emit(k, v, e, ex);
        } else if (op == 3) {
            /* SRW TryAcquireExclusive */
            uint32_t si = rng_u32(3);
            BOOLEAN r = TryAcquireSRWLockExclusive(&srw[si]);
            if (r) srw_mode[si] = 1;
            snprintf(v, sizeof(v), "srw_te:%d", r != 0);
            snprintf(ex, sizeof(ex), "s=%u,m=%d", si, srw_mode[si]);
            emit(k, v, "0", ex);
        } else if (op == 4) {
            /* SRW TryAcquireShared */
            uint32_t si = rng_u32(3);
            BOOLEAN r = TryAcquireSRWLockShared(&srw[si]);
            if (r) srw_mode[si] = (srw_mode[si] == 0) ? 2 : srw_mode[si] + 1;
            snprintf(v, sizeof(v), "srw_ts:%d", r != 0);
            snprintf(ex, sizeof(ex), "s=%u,m=%d", si, srw_mode[si]);
            emit(k, v, "0", ex);
        } else if (op == 5) {
            /* SRW Release */
            uint32_t si = rng_u32(3);
            if (srw_mode[si] == 0) { emit(k, "srw_r:skip", "0", "unlocked"); continue; }
            if (srw_mode[si] == 1) {
                ReleaseSRWLockExclusive(&srw[si]);
                srw_mode[si] = 0;
                snprintf(v, sizeof(v), "srw_re:1");
            } else {
                ReleaseSRWLockShared(&srw[si]);
                srw_mode[si] = (srw_mode[si] == 2) ? 0 : srw_mode[si] - 1;
                snprintf(v, sizeof(v), "srw_rs:1");
            }
            snprintf(ex, sizeof(ex), "s=%u,m=%d", si, srw_mode[si]);
            emit(k, v, "0", ex);
        } else if (op == 6) {
            /* SleepConditionVariableSRW(0) */
            uint32_t si = rng_u32(3);
            if (srw_mode[si] == 0) { emit(k, "cvsrw:skip", "0", "unlocked"); continue; }
            ULONG flags = (srw_mode[si] == 1) ? 0 : CONDITION_VARIABLE_LOCKMODE_SHARED;
            SetLastError(0);
            BOOL r = SleepConditionVariableSRW(&cv, &srw[si], 0, flags);
            DWORD err = r ? 0 : GetLastError();
            snprintf(v, sizeof(v), "cvsrw:%d", r != 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "s=%u,fl=%lu", si, (unsigned long)flags);
            emit(k, v, e, ex);
        } else if (op == 7) {
            /* WakeConditionVariable / WakeAllConditionVariable */
            if (rng_u32(2)) WakeConditionVariable(&cv);
            else WakeAllConditionVariable(&cv);
            emit(k, "cvw:1", "0", "ok");
        } else if (op == 8) {
            /* InitOnceBeginInitialize + Complete (sync / fail / async) */
            uint32_t si = rng_u32(4);
            uint32_t mode = rng_u32(4);
            BOOL pending = FALSE;
            PVOID ctx = (PVOID)(uintptr_t)0xDEADBEEFu;
            SetLastError(0);
            if (mode == 0) {
                /* CHECK_ONLY */
                BOOL r = InitOnceBeginInitialize(&io[si], INIT_ONCE_CHECK_ONLY, &pending, &ctx);
                DWORD err = r ? 0 : GetLastError();
                snprintf(v, sizeof(v), "iock:%d,%d", r != 0, pending != 0);
                snprintf(e, sizeof(e), "%lu", (unsigned long)err);
                snprintf(ex, sizeof(ex), "s=%u,ctx=%u", si, (unsigned)((uintptr_t)ctx & 0xFFFFu));
                emit(k, v, e, ex);
            } else {
                DWORD bfl = (mode == 3) ? INIT_ONCE_ASYNC : 0;
                BOOL r = InitOnceBeginInitialize(&io[si], bfl, &pending, &ctx);
                DWORD err = r ? 0 : GetLastError();
                BOOL cr = FALSE; DWORD cerr = 0;
                if (r && pending) {
                    DWORD cfl = (mode == 1) ? INIT_ONCE_INIT_FAILED : (mode == 3 ? INIT_ONCE_ASYNC : 0);
                    PVOID nctx = (cfl & INIT_ONCE_INIT_FAILED) ? NULL : (PVOID)(uintptr_t)(0x4000u + si * 64u + ((step & 15u) << 2));
                    SetLastError(0);
                    cr = InitOnceComplete(&io[si], cfl, nctx);
                    cerr = cr ? 0 : GetLastError();
                }
                snprintf(v, sizeof(v), "io:%d,%d,%d", r != 0, pending != 0, cr != 0);
                snprintf(e, sizeof(e), "%lu,%lu", (unsigned long)err, (unsigned long)cerr);
                snprintf(ex, sizeof(ex), "s=%u,m=%u,ctx=%u", si, mode, (unsigned)((uintptr_t)ctx & 0xFFFFu));
                emit(k, v, e, ex);
            }
        } else {
            /* Reset one InitOnce slot to keep exercising state transitions */
            uint32_t si = rng_u32(4);
            InitOnceInitialize(&io[si]);
            snprintf(ex, sizeof(ex), "s=%u", si);
            emit(k, "ior:1", "0", ex);
        }
    }

    for (int i = 0; i < 3; i++) {
        while (cs_depth[i] > 0) { LeaveCriticalSection(&cs[i]); cs_depth[i]--; }
        DeleteCriticalSection(&cs[i]);
        if (srw_mode[i] == 1) ReleaseSRWLockExclusive(&srw[i]);
        else while (srw_mode[i] >= 2) { ReleaseSRWLockShared(&srw[i]); srw_mode[i] = (srw_mode[i] == 2) ? 0 : srw_mode[i] - 1; }
    }
}

/* =========================================================================
 * DOMAIN 4: Fibers & Module Loader Refcount State Machine (200 steps)
 * ========================================================================= */
typedef struct {
    LPVOID main_fiber;
    int    id;
    int    hops;
} FiberCtx;

static VOID WINAPI worker_fiber_proc(PVOID param)
{
    FiberCtx *fc = (FiberCtx *)param;
    for (;;) {
        fc->hops += fc->id + 1;
        SwitchToFiber(fc->main_fiber);
    }
}

static void fuzz_fiber_ldr(void)
{
    g_rng = 0x360444448888CCCCULL;
    LPVOID main_f = ConvertThreadToFiber((PVOID)(uintptr_t)0xA1A1u);
    LPVOID fibers[4] = {0};
    FiberCtx fctx[4];
    memset(fctx, 0, sizeof(fctx));

    static const LPCWSTR dlls[3] = { L"version.dll", L"shlwapi.dll", L"bcrypt.dll" };
    static const LPCSTR  syms[3] = { "GetFileVersionInfoSizeW", "PathFindExtensionW", "BCryptGenRandom" };
    HMODULE mods[6] = {0};
    int     mod_kind[6] = {0}; /* 1=normal, 2=datafile */

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.fl.%03d", step);
        uint32_t op = rng_u32(8);

        if (op == 0) {
            /* CreateFiber */
            uint32_t si = rng_u32(4);
            if (fibers[si]) { DeleteFiber(fibers[si]); fibers[si] = NULL; }
            fctx[si].main_fiber = main_f;
            fctx[si].id = (int)si + 1;
            fctx[si].hops = 0;
            fibers[si] = main_f ? CreateFiber(65536, worker_fiber_proc, &fctx[si]) : NULL;
            snprintf(v, sizeof(v), "fc:%d", fibers[si] != NULL);
            snprintf(ex, sizeof(ex), "s=%u,isf=%d", si, IsThreadAFiber() != 0);
            emit(k, v, "0", ex);
        } else if (op == 1) {
            /* SwitchToFiber ping-pong */
            uint32_t si = rng_u32(4);
            if (!fibers[si]) { emit(k, "fs:skip", "0", "none"); continue; }
            SwitchToFiber(fibers[si]);
            uintptr_t fd = (uintptr_t)GetFiberData();
            snprintf(v, sizeof(v), "fs:%d", fctx[si].hops);
            snprintf(ex, sizeof(ex), "s=%u,fd=%#x", si, (unsigned)(fd & 0xFFFFu));
            emit(k, v, "0", ex);
        } else if (op == 2) {
            /* DeleteFiber */
            uint32_t si = rng_u32(4);
            if (!fibers[si]) { emit(k, "fd:skip", "0", "none"); continue; }
            DeleteFiber(fibers[si]);
            fibers[si] = NULL;
            snprintf(ex, sizeof(ex), "s=%u,hops=%d", si, fctx[si].hops);
            emit(k, "fd:1", "0", ex);
        } else if (op == 3) {
            /* LoadLibraryExW */
            uint32_t si = rng_u32(6);
            uint32_t di = rng_u32(3);
            DWORD fl = (rng_u32(3) == 0) ? LOAD_LIBRARY_AS_DATAFILE : 0;
            if (mods[si]) { FreeLibrary(mods[si]); mods[si] = NULL; mod_kind[si] = 0; }
            SetLastError(0);
            HMODULE hm = LoadLibraryExW(dlls[di], NULL, fl);
            DWORD err = hm ? 0 : GetLastError();
            if (hm) { mods[si] = hm; mod_kind[si] = (fl ? 2 : 1); }
            snprintf(v, sizeof(v), "ll:%d", hm != NULL);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "s=%u,d=%u,df=%d", si, di, fl != 0);
            emit(k, v, e, ex);
        } else if (op == 4) {
            /* GetProcAddress on loaded slot */
            uint32_t si = rng_u32(6);
            uint32_t di = rng_u32(3);
            if (!mods[si]) { emit(k, "gpa:skip", "0", "none"); continue; }
            if (mod_kind[si] == 2) {
                /* DATAFILE handle: GetProcAddress behavior is deterministic NULL */
                SetLastError(0);
                FARPROC fp = GetProcAddress(mods[si], syms[di]);
                snprintf(v, sizeof(v), "gpa_df:%d", fp != NULL);
                snprintf(e, sizeof(e), "%lu", (unsigned long)(fp ? 0 : GetLastError()));
                emit(k, v, e, "df");
                continue;
            }
            SetLastError(0);
            FARPROC fp = GetProcAddress(mods[si], syms[di]);
            DWORD err = fp ? 0 : GetLastError();
            snprintf(v, sizeof(v), "gpa:%d", fp != NULL);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "s=%u,d=%u", si, di);
            emit(k, v, e, ex);
        } else if (op == 5) {
            /* GetModuleHandleExW (refcount increment then release or no-refcount) */
            uint32_t di = rng_u32(3);
            DWORD fl = rng_u32(2) ? GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT : 0;
            HMODULE hm = NULL;
            SetLastError(0);
            BOOL ok = GetModuleHandleExW(fl, dlls[di], &hm);
            DWORD err = ok ? 0 : GetLastError();
            if (ok && hm && !(fl & GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT))
                FreeLibrary(hm);
            snprintf(v, sizeof(v), "gmh:%d,%d", ok != 0, hm != NULL);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "d=%u,unc=%d", di, fl != 0);
            emit(k, v, e, ex);
        } else if (op == 6) {
            /* FreeLibrary */
            uint32_t si = rng_u32(6);
            if (!mods[si]) { emit(k, "fl:skip", "0", "none"); continue; }
            SetLastError(0);
            BOOL ok = FreeLibrary(mods[si]);
            DWORD err = ok ? 0 : GetLastError();
            mods[si] = NULL; mod_kind[si] = 0;
            snprintf(v, sizeof(v), "fl:%d", ok != 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "s=%u", si);
            emit(k, v, e, ex);
        } else {
            /* LoadLibraryExW nonexistent DLL error code check */
            SetLastError(0);
            HMODULE hm = LoadLibraryExW(L"titania_nonexistent_36_xyz.dll", NULL, 0);
            DWORD err = hm ? 0 : GetLastError();
            snprintf(v, sizeof(v), "ll_no:%d", hm != NULL);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            emit(k, v, e, "missing");
        }
    }

    for (int i = 0; i < 4; i++) if (fibers[i]) DeleteFiber(fibers[i]);
    for (int i = 0; i < 6; i++) if (mods[i]) FreeLibrary(mods[i]);
    if (main_f) ConvertFiberToThread();
}

/* =========================================================================
 * DOMAIN 5: Environment, Paths, & Job Objects (200 steps)
 * ========================================================================= */
static void fuzz_proc_env(void)
{
    g_rng = 0x36055555AAAAFFFFULL;
    static const LPCWSTR env_names[5] = {
        L"TIT36_A", L"tit36_a", L"TIT36_B", L"TIT36_C", L"TIT36_EMPTY"
    };
    HANDLE jobs[3] = {0};

    /* Create a temp sandbox dir for CWD transitions */
    WCHAR orig_cwd[MAX_PATH], tmp_base[MAX_PATH], dir_a[MAX_PATH], dir_b[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, orig_cwd);
    GetTempPathW(MAX_PATH, tmp_base);
    swprintf(dir_a, MAX_PATH, L"%sTitFuzz36_%lu_A", tmp_base, (unsigned long)GetCurrentProcessId());
    swprintf(dir_b, MAX_PATH, L"%sTitFuzz36_%lu_A\\SubB", tmp_base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir_a, NULL);
    CreateDirectoryW(dir_b, NULL);

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.env.%03d", step);
        uint32_t op = rng_u32(8);

        if (op == 0) {
            /* SetEnvironmentVariableW (set / empty / delete) */
            uint32_t ni = rng_u32(5);
            uint32_t mode = rng_u32(3);
            WCHAR val[32];
            LPCWSTR pv = NULL;
            if (mode == 0) { swprintf(val, 32, L"V%d_%u", step, ni); pv = val; }
            else if (mode == 1) { pv = L""; }
            else { pv = NULL; } /* delete */
            SetLastError(0);
            BOOL ok = SetEnvironmentVariableW(env_names[ni], pv);
            DWORD err = ok ? 0 : GetLastError();
            snprintf(v, sizeof(v), "sev:%d", ok != 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "n=%u,m=%u", ni, mode);
            emit(k, v, e, ex);
        } else if (op == 1) {
            /* GetEnvironmentVariableW with varied buffer sizes */
            uint32_t ni = rng_u32(5);
            DWORD cap = rng_u32(4) == 0 ? 0 : (rng_u32(2) ? 3 : 64);
            WCHAR buf[64];
            for (int i = 0; i < 64; i++) buf[i] = 0x5A5A;
            SetLastError(0);
            DWORD r = GetEnvironmentVariableW(env_names[ni], cap ? buf : NULL, cap);
            DWORD err = GetLastError();
            uint32_t crc = (r > 0 && r < cap) ? crc32_buf(buf, r * sizeof(WCHAR)) : 0;
            snprintf(v, sizeof(v), "gev:%lu", (unsigned long)r);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "n=%u,cap=%lu,crc=%08x", ni, (unsigned long)cap, crc);
            emit(k, v, e, ex);
        } else if (op == 2) {
            /* ExpandEnvironmentStringsW */
            static const LPCWSTR tmpls[4] = {
                L"[%TIT36_A%/%TIT36_B%]",
                L"%tit36_a%+%TIT36_C%",
                L"%%LITERAL%%%TIT36_EMPTY%",
                L"%TIT36_MISSING%"
            };
            uint32_t ti = rng_u32(4);
            DWORD cap = (rng_u32(3) == 0) ? 5 : 128;
            WCHAR buf[128]; memset(buf, 0, sizeof(buf));
            SetLastError(0);
            DWORD r = ExpandEnvironmentStringsW(tmpls[ti], buf, cap);
            DWORD err = GetLastError();
            uint32_t crc = (r > 0 && r <= cap) ? crc32_buf(buf, r * sizeof(WCHAR)) : 0;
            snprintf(v, sizeof(v), "ees:%lu", (unsigned long)r);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "t=%u,cap=%lu,crc=%08x", ti, (unsigned long)cap, crc);
            emit(k, v, e, ex);
        } else if (op == 3) {
            /* SetCurrentDirectoryW + GetFullPathNameW relative check */
            uint32_t which = rng_u32(3);
            LPCWSTR target = (which == 0) ? dir_a : (which == 1 ? dir_b : L"Z:\\no_such_dir_tit36");
            SetLastError(0);
            BOOL ok = SetCurrentDirectoryW(target);
            DWORD err = ok ? 0 : GetLastError();
            WCHAR full[MAX_PATH]; LPWSTR fp = NULL;
            DWORD flen = GetFullPathNameW(L"..\\SubB\\..\\file.txt", MAX_PATH, full, &fp);
            /* Hash only the filename portion (deterministic across machines/PIDs) */
            uint32_t fcrc = (fp && flen > 0) ? crc32_buf(fp, wcslen(fp) * sizeof(WCHAR)) : 0;
            int has_subb = (flen > 0 && wcsstr(full, L"SubB") != NULL);
            snprintf(v, sizeof(v), "cwd:%d,%d", ok != 0, flen > 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "w=%u,subb=%d,fcrc=%08x", which, has_subb, fcrc);
            emit(k, v, e, ex);
        } else if (op == 4) {
            /* CreateJobObjectW */
            uint32_t si = rng_u32(3);
            if (jobs[si]) { CloseHandle(jobs[si]); jobs[si] = NULL; }
            SetLastError(0);
            HANDLE j = CreateJobObjectW(NULL, NULL);
            DWORD err = j ? 0 : GetLastError();
            jobs[si] = j;
            snprintf(v, sizeof(v), "jc:%d", j != NULL);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "s=%u", si);
            emit(k, v, e, ex);
        } else if (op == 5) {
            /* SetInformationJobObject(JobObjectExtendedLimitInformation) */
            uint32_t si = rng_u32(3);
            if (!jobs[si]) { emit(k, "js:skip", "0", "none"); continue; }
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION info;
            memset(&info, 0, sizeof(info));
            DWORD flags = 0;
            if (rng_u32(2)) flags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if (rng_u32(2)) { flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS; info.BasicLimitInformation.ActiveProcessLimit = 1 + rng_u32(8); }
            if (rng_u32(2)) { flags |= JOB_OBJECT_LIMIT_PRIORITY_CLASS; info.BasicLimitInformation.PriorityClass = NORMAL_PRIORITY_CLASS; }
            info.BasicLimitInformation.LimitFlags = flags;
            SetLastError(0);
            BOOL ok = SetInformationJobObject(jobs[si], JobObjectExtendedLimitInformation, &info, sizeof(info));
            DWORD err = ok ? 0 : GetLastError();
            snprintf(v, sizeof(v), "js:%d", ok != 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "s=%u,fl=%#lx,ap=%lu", si, (unsigned long)flags, (unsigned long)info.BasicLimitInformation.ActiveProcessLimit);
            emit(k, v, e, ex);
        } else if (op == 6) {
            /* QueryInformationJobObject */
            uint32_t si = rng_u32(3);
            if (!jobs[si]) { emit(k, "jq:skip", "0", "none"); continue; }
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION info;
            memset(&info, 0, sizeof(info));
            DWORD retlen = 0;
            SetLastError(0);
            BOOL ok = QueryInformationJobObject(jobs[si], JobObjectExtendedLimitInformation, &info, sizeof(info), &retlen);
            DWORD err = ok ? 0 : GetLastError();
            snprintf(v, sizeof(v), "jq:%d", ok != 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)err);
            snprintf(ex, sizeof(ex), "s=%u,rl=%lu,fl=%#lx,ap=%lu", si, (unsigned long)retlen,
                     (unsigned long)info.BasicLimitInformation.LimitFlags,
                     (unsigned long)info.BasicLimitInformation.ActiveProcessLimit);
            emit(k, v, e, ex);
        } else {
            /* CloseHandle job */
            uint32_t si = rng_u32(3);
            if (!jobs[si]) { emit(k, "jcl:skip", "0", "none"); continue; }
            BOOL ok = CloseHandle(jobs[si]);
            jobs[si] = NULL;
            snprintf(v, sizeof(v), "jcl:%d", ok != 0);
            snprintf(ex, sizeof(ex), "s=%u", si);
            emit(k, v, "0", ex);
        }
    }

    for (int i = 0; i < 3; i++) if (jobs[i]) CloseHandle(jobs[i]);
    for (int i = 0; i < 5; i++) SetEnvironmentVariableW(env_names[i], NULL);
    SetCurrentDirectoryW(orig_cwd);
    RemoveDirectoryW(dir_b);
    RemoveDirectoryW(dir_a);
}

int main(void)
{
    fuzz_heap();
    fuzz_tls_fls();
    fuzz_sync_adv();
    fuzz_fiber_ldr();
    fuzz_proc_env();
    return 0;
}
