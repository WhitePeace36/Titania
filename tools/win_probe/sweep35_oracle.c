/*
 * sweep35_oracle.c - Sweep Pack 35: Deterministic-Seed Multi-Step Sequence Fuzzer #1
 *
 * Runs fixed-seed (xorshift64*) randomized multi-step state-machine sequences
 * across the 5 core Windows OS libraries (200 steps x 5 domains = 1,000 stateful
 * transitions), recording exact return values, canonical error codes, and
 * deterministic state digests (zero raw pointers/handles/PIDs/ports):
 *   1. fuzz.vm        (200 steps): VirtualAlloc/Protect/Free/Query, Read/WriteProcessMemory,
 *                                  CreateFileMapping/MapViewOfFile/UnmapViewOfFile
 *   2. fuzz.sync      (200 steps): Event/Mutex/Semaphore, DuplicateHandle (restricted masks),
 *                                  SetHandleInformation, WaitForSingle/MultipleObjects(0),
 *                                  SignalObjectAndWait(0), CloseHandle
 *   3. fuzz.file_iocp (200 steps): File Create/Share/Read/Write/Seek/Truncate/LockFileEx,
 *                                  NamedPipe Byte/Message Write/Read/Peek/Disconnect,
 *                                  IOCP Post/GetQueuedCompletionStatus(0)
 *   4. fuzz.reg       (200 steps): RegCreate/Open/Set/Query/Enum/QueryInfo/DeleteKey/Value/Tree
 *                                  with restricted SAM masks & 6 REG_* types
 *   5. fuzz.ws2       (200 steps): Non-blocking loopback TCP & UDP send/recv/MSG_PEEK/FIONREAD,
 *                                  WSAPoll(0), setsockopt/getsockopt, shutdown, closesocket
 *
 * Static imports: ONLY kernel32.dll + CRT (win-probe.yml compiles with cl /std:c11
 * and no extra .lib flags). advapi32.dll and ws2_32.dll are loaded dynamically.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- Deterministic PRNG & CRC32 ---- */
static uint64_t g_rng = 0x544954414E494135ULL; /* "TITANIA5" */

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
 * DOMAIN 1: Virtual Memory & Section Mapping State Machine (200 steps)
 * ========================================================================= */
typedef struct {
    BYTE  *base;
    SIZE_T size;
    int    is_view;
    HANDLE map_h;
} VmSlot;

static void fuzz_vm(void)
{
    g_rng = 0x1111222233334444ULL;
    VmSlot slots[8];
    memset(slots, 0, sizeof(slots));

    static const DWORD alloc_prots[] = {
        PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
        PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE
    };
    static const DWORD prot_vals[] = {
        PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
        PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
        PAGE_READWRITE | PAGE_GUARD
    };

    HANDLE self = GetCurrentProcess();

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.vm.%03d", step);
        uint32_t si = rng_u32(8);
        uint32_t op = rng_u32(10);
        VmSlot *s = &slots[si];

        if (op == 0) {
            /* VirtualAlloc reserve or reserve+commit */
            if (s->base) {
                if (s->is_view) { UnmapViewOfFile(s->base); CloseHandle(s->map_h); }
                else VirtualFree(s->base, 0, MEM_RELEASE);
                memset(s, 0, sizeof(*s));
            }
            SIZE_T sz = (SIZE_T)(1 + rng_u32(4)) * 0x10000u; /* 64K..256K */
            DWORD fl = rng_u32(2) ? (MEM_RESERVE | MEM_COMMIT) : MEM_RESERVE;
            DWORD pr = alloc_prots[rng_u32(5)];
            SetLastError(0);
            BYTE *p = (BYTE *)VirtualAlloc(NULL, sz, fl, pr);
            DWORD gle = p ? 0 : GetLastError();
            if (p) { s->base = p; s->size = sz; s->is_view = 0; }
            snprintf(v, sizeof(v), "va:%d", p ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,sz=%#x,fl=%#x,pr=%#x", si, (unsigned)sz, (unsigned)fl, (unsigned)pr);
            emit(k, v, e, ex);
        } else if (op == 1) {
            /* Commit subrange of existing allocation */
            SIZE_T off = s->base ? (SIZE_T)rng_u32((uint32_t)(s->size / 0x1000u)) * 0x1000u : 0;
            SIZE_T len = (SIZE_T)(1 + rng_u32(4)) * 0x1000u;
            DWORD pr = alloc_prots[rng_u32(5)];
            SetLastError(0);
            BYTE *p = s->base ? (BYTE *)VirtualAlloc(s->base + off, len, MEM_COMMIT, pr) : NULL;
            DWORD gle = (!s->base || p) ? 0 : GetLastError();
            snprintf(v, sizeof(v), "vc:%d", p ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,v=%d,off=%#x,len=%#x,pr=%#x", si, s->is_view, (unsigned)off, (unsigned)len, (unsigned)pr);
            emit(k, v, e, ex);
        } else if (op == 2) {
            /* VirtualProtect subrange */
            SIZE_T off = s->base ? (SIZE_T)rng_u32((uint32_t)(s->size / 0x1000u)) * 0x1000u : 0;
            SIZE_T len = (SIZE_T)(1 + rng_u32(3)) * 0x1000u;
            DWORD pr = prot_vals[rng_u32(6)];
            DWORD oldp = 0xDEADBEEFu;
            SetLastError(0);
            BOOL ok = s->base ? VirtualProtect(s->base + off, len, pr, &oldp) : FALSE;
            DWORD gle = (!s->base || ok) ? 0 : GetLastError();
            snprintf(v, sizeof(v), "vp:%d", ok ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,off=%#x,len=%#x,pr=%#x,old=%#x", si, (unsigned)off, (unsigned)len, (unsigned)pr, ok ? (unsigned)oldp : 0u);
            emit(k, v, e, ex);
        } else if (op == 3) {
            /* VirtualFree MEM_DECOMMIT subrange */
            SIZE_T off = s->base ? (SIZE_T)rng_u32((uint32_t)(s->size / 0x1000u)) * 0x1000u : 0;
            SIZE_T len = (SIZE_T)(1 + rng_u32(3)) * 0x1000u;
            SetLastError(0);
            BOOL ok = s->base ? VirtualFree(s->base + off, len, MEM_DECOMMIT) : FALSE;
            DWORD gle = (!s->base || ok) ? 0 : GetLastError();
            snprintf(v, sizeof(v), "vd:%d", ok ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,v=%d,off=%#x,len=%#x", si, s->is_view, (unsigned)off, (unsigned)len);
            emit(k, v, e, ex);
        } else if (op == 4) {
            /* VirtualQuery at page offset */
            SIZE_T off = s->base ? (SIZE_T)rng_u32((uint32_t)(s->size / 0x1000u)) * 0x1000u : 0;
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            SetLastError(0);
            SIZE_T r = s->base ? VirtualQuery(s->base + off, &mbi, sizeof(mbi)) : 0;
            DWORD gle = (!s->base || r) ? 0 : GetLastError();
            int base_ok = (r && s->base) ? (mbi.AllocationBase == s->base ? 1 : 0) : 0;
            SIZE_T reg_rel = (r && s->base) ? mbi.RegionSize : 0;
            if (reg_rel > s->size) reg_rel = s->size;
            snprintf(v, sizeof(v), "vq:%d", r ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,off=%#x,ab=%d,st=%#x,pr=%#x,ap=%#x,ty=%#x,rs=%#x",
                     si, (unsigned)off, base_ok, (unsigned)mbi.State, (unsigned)mbi.Protect,
                     (unsigned)mbi.AllocationProtect, (unsigned)mbi.Type, (unsigned)reg_rel);
            emit(k, v, e, ex);
        } else if (op == 5) {
            /* WriteProcessMemory self (tests protection + guard + copy-on-write safely) */
            SIZE_T off = s->base ? (SIZE_T)rng_u32((uint32_t)(s->size / 0x1000u)) * 0x1000u : 0;
            BYTE payload[64];
            for (int i = 0; i < 64; i++) payload[i] = (BYTE)((step * 31 + i * 7) & 0xFF);
            SIZE_T wr = 0;
            SetLastError(0);
            BOOL ok = s->base ? WriteProcessMemory(self, s->base + off, payload, sizeof(payload), &wr) : FALSE;
            DWORD gle = (!s->base || ok) ? 0 : GetLastError();
            snprintf(v, sizeof(v), "wpm:%d", ok ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,off=%#x,wr=%u", si, (unsigned)off, (unsigned)wr);
            emit(k, v, e, ex);
        } else if (op == 6) {
            /* ReadProcessMemory self + CRC32 */
            SIZE_T off = s->base ? (SIZE_T)rng_u32((uint32_t)(s->size / 0x1000u)) * 0x1000u : 0;
            BYTE buf[64];
            memset(buf, 0xAA, sizeof(buf));
            SIZE_T rd = 0;
            SetLastError(0);
            BOOL ok = s->base ? ReadProcessMemory(self, s->base + off, buf, sizeof(buf), &rd) : FALSE;
            DWORD gle = (!s->base || ok) ? 0 : GetLastError();
            uint32_t crc = (ok && rd) ? crc32_buf(buf, rd) : 0u;
            snprintf(v, sizeof(v), "rpm:%d", ok ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,off=%#x,rd=%u,crc=%08x", si, (unsigned)off, (unsigned)rd, crc);
            emit(k, v, e, ex);
        } else if (op == 7) {
            /* CreateFileMapping + MapViewOfFile (pagefile section) */
            if (s->base) {
                if (s->is_view) { UnmapViewOfFile(s->base); CloseHandle(s->map_h); }
                else VirtualFree(s->base, 0, MEM_RELEASE);
                memset(s, 0, sizeof(*s));
            }
            SIZE_T sz = (SIZE_T)(1 + rng_u32(2)) * 0x10000u;
            DWORD map_pr = rng_u32(2) ? PAGE_READWRITE : PAGE_EXECUTE_READWRITE;
            DWORD view_acc = rng_u32(3) == 0 ? FILE_MAP_COPY : (rng_u32(2) ? FILE_MAP_WRITE : FILE_MAP_READ);
            SetLastError(0);
            HANDLE hm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, map_pr, 0, (DWORD)sz, NULL);
            BYTE *p = hm ? (BYTE *)MapViewOfFile(hm, view_acc, 0, 0, sz) : NULL;
            DWORD gle = p ? 0 : GetLastError();
            if (p) { s->base = p; s->size = sz; s->is_view = 1; s->map_h = hm; }
            else if (hm) CloseHandle(hm);
            snprintf(v, sizeof(v), "mv:%d", p ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,sz=%#x,mp=%#x,va=%#x", si, (unsigned)sz, (unsigned)map_pr, (unsigned)view_acc);
            emit(k, v, e, ex);
        } else if (op == 8) {
            /* Release/Unmap slot */
            SetLastError(0);
            BOOL ok = FALSE;
            int was_v = s->is_view;
            if (s->base) {
                if (s->is_view) { ok = UnmapViewOfFile(s->base); CloseHandle(s->map_h); }
                else ok = VirtualFree(s->base, 0, MEM_RELEASE);
                memset(s, 0, sizeof(*s));
            }
            DWORD gle = (!ok && was_v) ? GetLastError() : 0;
            snprintf(v, sizeof(v), "rel:%d", ok ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,v=%d", si, was_v);
            emit(k, v, e, ex);
        } else {
            /* Bad-size VirtualFree(MEM_RELEASE, size!=0) on existing slot (must fail!) */
            SetLastError(0);
            BOOL ok = s->base ? VirtualFree(s->base, 0x1000, MEM_RELEASE) : FALSE;
            DWORD gle = s->base ? (ok ? 0 : GetLastError()) : 0;
            snprintf(v, sizeof(v), "badrel:%d", ok ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,has=%d,v=%d", si, s->base ? 1 : 0, s->is_view);
            emit(k, v, e, ex);
        }
    }

    for (int i = 0; i < 8; i++) {
        if (slots[i].base) {
            if (slots[i].is_view) { UnmapViewOfFile(slots[i].base); CloseHandle(slots[i].map_h); }
            else VirtualFree(slots[i].base, 0, MEM_RELEASE);
        }
    }
}

/* =========================================================================
 * DOMAIN 2: Kernel Handles & Synchronization State Machine (200 steps)
 * ========================================================================= */
typedef struct {
    HANDLE h;
    int    kind; /* 0=empty, 1=event, 2=mutex, 3=sem */
    int    protected_close;
} SyncSlot;

static void fuzz_sync(void)
{
    g_rng = 0x2222333344445555ULL;
    SyncSlot slots[12];
    memset(slots, 0, sizeof(slots));
    HANDLE self = GetCurrentProcess();

    static const DWORD dup_masks[] = {
        SYNCHRONIZE, EVENT_MODIFY_STATE, SEMAPHORE_MODIFY_STATE,
        MUTEX_MODIFY_STATE, 0, MAXIMUM_ALLOWED
    };

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.sync.%03d", step);
        uint32_t si = rng_u32(12);
        uint32_t op = rng_u32(11);
        SyncSlot *s = &slots[si];

        if (op == 0) {
            /* CreateEventW */
            if (s->h) {
                if (s->protected_close) SetHandleInformation(s->h, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
                CloseHandle(s->h);
                memset(s, 0, sizeof(*s));
            }
            BOOL man = rng_u32(2) ? TRUE : FALSE;
            BOOL init = rng_u32(2) ? TRUE : FALSE;
            SetLastError(0);
            HANDLE h = CreateEventW(NULL, man, init, NULL);
            DWORD gle = h ? 0 : GetLastError();
            if (h) { s->h = h; s->kind = 1; }
            snprintf(v, sizeof(v), "ev:%d", h ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,m=%d,i=%d", si, (int)man, (int)init);
            emit(k, v, e, ex);
        } else if (op == 1) {
            /* CreateMutexW */
            if (s->h) {
                if (s->protected_close) SetHandleInformation(s->h, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
                CloseHandle(s->h);
                memset(s, 0, sizeof(*s));
            }
            BOOL own = rng_u32(2) ? TRUE : FALSE;
            SetLastError(0);
            HANDLE h = CreateMutexW(NULL, own, NULL);
            DWORD gle = h ? 0 : GetLastError();
            if (h) { s->h = h; s->kind = 2; }
            snprintf(v, sizeof(v), "mu:%d", h ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,o=%d", si, (int)own);
            emit(k, v, e, ex);
        } else if (op == 2) {
            /* CreateSemaphoreW */
            if (s->h) {
                if (s->protected_close) SetHandleInformation(s->h, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
                CloseHandle(s->h);
                memset(s, 0, sizeof(*s));
            }
            LONG maxc = (LONG)(1 + rng_u32(5));
            LONG initc = (LONG)rng_u32((uint32_t)(maxc + 1));
            SetLastError(0);
            HANDLE h = CreateSemaphoreW(NULL, initc, maxc, NULL);
            DWORD gle = h ? 0 : GetLastError();
            if (h) { s->h = h; s->kind = 3; }
            snprintf(v, sizeof(v), "sm:%d", h ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,i=%ld,m=%ld", si, (long)initc, (long)maxc);
            emit(k, v, e, ex);
        } else if (op == 3) {
            /* SetEvent / ResetEvent / PulseEvent */
            uint32_t sub = rng_u32(3);
            SetLastError(0);
            BOOL ok = FALSE;
            if (s->h) {
                if (sub == 0) ok = SetEvent(s->h);
                else if (sub == 1) ok = ResetEvent(s->h);
                else ok = PulseEvent(s->h);
            }
            DWORD gle = (!s->h || ok) ? 0 : GetLastError();
            snprintf(v, sizeof(v), "evop%u:%d", sub, ok ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,k=%d", si, s->kind);
            emit(k, v, e, ex);
        } else if (op == 4) {
            /* ReleaseMutex */
            SetLastError(0);
            BOOL ok = s->h ? ReleaseMutex(s->h) : FALSE;
            DWORD gle = (!s->h || ok) ? 0 : GetLastError();
            snprintf(v, sizeof(v), "rmu:%d", ok ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,k=%d", si, s->kind);
            emit(k, v, e, ex);
        } else if (op == 5) {
            /* ReleaseSemaphore */
            LONG cnt = (LONG)(1 + rng_u32(3));
            LONG prev = -1;
            SetLastError(0);
            BOOL ok = s->h ? ReleaseSemaphore(s->h, cnt, &prev) : FALSE;
            DWORD gle = (!s->h || ok) ? 0 : GetLastError();
            snprintf(v, sizeof(v), "rsm:%d", ok ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,k=%d,c=%ld,p=%ld", si, s->kind, (long)cnt, ok ? (long)prev : -1L);
            emit(k, v, e, ex);
        } else if (op == 6) {
            /* WaitForSingleObject(0) */
            SetLastError(0);
            DWORD wr = s->h ? WaitForSingleObject(s->h, 0) : WAIT_FAILED;
            DWORD gle = (!s->h || wr != WAIT_FAILED) ? 0 : GetLastError();
            snprintf(v, sizeof(v), "w1:%#x", (unsigned)wr);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,k=%d", si, s->kind);
            emit(k, v, e, ex);
        } else if (op == 7) {
            /* WaitForMultipleObjects(0) across up to 3 active slots */
            HANDLE hs[3];
            DWORD cnt = 0;
            for (int j = 0; j < 3; j++) {
                uint32_t idx = (si + j * 3) % 12;
                if (slots[idx].h) hs[cnt++] = slots[idx].h;
            }
            BOOL wall = rng_u32(2) ? TRUE : FALSE;
            SetLastError(0);
            DWORD wr = cnt ? WaitForMultipleObjects(cnt, hs, wall, 0) : 0x77777777u;
            DWORD gle = (cnt && wr == WAIT_FAILED) ? GetLastError() : 0;
            snprintf(v, sizeof(v), "wm:%#x", (unsigned)wr);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "n=%u,all=%d", (unsigned)cnt, (int)wall);
            emit(k, v, e, ex);
        } else if (op == 8) {
            /* DuplicateHandle with restricted mask into target slot */
            uint32_t dst = rng_u32(12);
            if (dst == si) dst = (dst + 1) % 12;
            DWORD acc = dup_masks[rng_u32(6)];
            DWORD opt = (acc == MAXIMUM_ALLOWED) ? DUPLICATE_SAME_ACCESS : 0;
            if (opt) acc = 0;
            HANDLE nh = NULL;
            SetLastError(0);
            BOOL ok = s->h ? DuplicateHandle(self, s->h, self, &nh, acc, FALSE, opt) : FALSE;
            DWORD gle = (!s->h || ok) ? 0 : GetLastError();
            if (ok && nh) {
                if (slots[dst].h) {
                    if (slots[dst].protected_close) SetHandleInformation(slots[dst].h, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
                    CloseHandle(slots[dst].h);
                }
                slots[dst].h = nh;
                slots[dst].kind = s->kind;
                slots[dst].protected_close = 0;
            }
            snprintf(v, sizeof(v), "dup:%d", ok ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,d=%u,k=%d,acc=%#x,opt=%#x", si, dst, s->kind, (unsigned)acc, (unsigned)opt);
            emit(k, v, e, ex);
        } else if (op == 9) {
            /* SignalObjectAndWait(0) */
            uint32_t si2 = (si + 1 + rng_u32(11)) % 12;
            SetLastError(0);
            DWORD wr = (s->h && slots[si2].h) ? SignalObjectAndWait(s->h, slots[si2].h, 0, FALSE) : 0x77777777u;
            DWORD gle = (s->h && slots[si2].h && wr == WAIT_FAILED) ? GetLastError() : 0;
            snprintf(v, sizeof(v), "sow:%#x", (unsigned)wr);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s1=%u(%d),s2=%u(%d)", si, s->kind, si2, slots[si2].kind);
            emit(k, v, e, ex);
        } else {
            /* SetHandleInformation / GetHandleInformation / CloseHandle */
            DWORD fl = rng_u32(2) ? HANDLE_FLAG_INHERIT : 0;
            DWORD got = 0;
            SetLastError(0);
            BOOL ok1 = s->h ? SetHandleInformation(s->h, HANDLE_FLAG_INHERIT, fl) : FALSE;
            BOOL ok2 = s->h ? GetHandleInformation(s->h, &got) : FALSE;
            BOOL ok3 = FALSE;
            if (s->h && rng_u32(2)) {
                ok3 = CloseHandle(s->h);
                if (ok3) memset(s, 0, sizeof(*s));
            }
            DWORD gle = (!s->h || ok1) ? 0 : GetLastError();
            snprintf(v, sizeof(v), "hi:%d:%d:%d", ok1 ? 1 : 0, ok2 ? 1 : 0, ok3 ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,f=%#x,g=%#x", si, (unsigned)fl, (unsigned)got);
            emit(k, v, e, ex);
        }
    }

    for (int i = 0; i < 12; i++) {
        if (slots[i].h) {
            if (slots[i].protected_close) SetHandleInformation(slots[i].h, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
            CloseHandle(slots[i].h);
        }
    }
}

/* =========================================================================
 * DOMAIN 3: Files, Byte-Range Locks, Named Pipes & IOCP (200 steps)
 * ========================================================================= */
static void fuzz_file_iocp(void)
{
    g_rng = 0x3333444455556666ULL;
    WCHAR tmpdir[MAX_PATH], dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(dir, MAX_PATH, L"%lsTitaniaFuzz35_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);

    WCHAR fpaths[3][MAX_PATH];
    for (int i = 0; i < 3; i++)
        swprintf(fpaths[i], MAX_PATH, L"%ls\\f%d.bin", dir, i);

    HANDLE fh[6];
    for (int i = 0; i < 6; i++) fh[i] = INVALID_HANDLE_VALUE;

    /* One byte-mode pipe pair and one message-mode pipe pair */
    WCHAR pname[2][128];
    HANDLE psrv[2] = { INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE };
    HANDLE pcli[2] = { INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE };
    for (int i = 0; i < 2; i++) {
        swprintf(pname[i], 128, L"\\\\.\\pipe\\TitaniaFuzz35_%lu_%d", (unsigned long)GetCurrentProcessId(), i);
        DWORD mode = (i == 0) ? (PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT)
                              : (PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_NOWAIT);
        psrv[i] = CreateNamedPipeW(pname[i], PIPE_ACCESS_DUPLEX, mode, 1, 4096, 4096, 0, NULL);
        if (psrv[i] != INVALID_HANDLE_VALUE) {
            pcli[i] = CreateFileW(pname[i], GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (pcli[i] != INVALID_HANDLE_VALUE) {
                DWORD cmode = (i == 0) ? (PIPE_READMODE_BYTE | PIPE_NOWAIT) : (PIPE_READMODE_MESSAGE | PIPE_NOWAIT);
                SetNamedPipeHandleState(pcli[i], &cmode, NULL, NULL);
                ConnectNamedPipe(psrv[i], NULL);
            }
        }
    }

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);

    static const DWORD share_modes[] = {
        0, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
    };
    static const DWORD disps[] = {
        CREATE_NEW, CREATE_ALWAYS, OPEN_EXISTING, OPEN_ALWAYS, TRUNCATE_EXISTING
    };

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.io.%03d", step);
        uint32_t op = rng_u32(12);

        if (op == 0) {
            /* CreateFileW with random sharing & disposition */
            uint32_t si = rng_u32(6);
            uint32_t fi = rng_u32(3);
            if (fh[si] != INVALID_HANDLE_VALUE) { CloseHandle(fh[si]); fh[si] = INVALID_HANDLE_VALUE; }
            DWORD acc = rng_u32(3) == 0 ? GENERIC_READ : (GENERIC_READ | GENERIC_WRITE);
            DWORD sh = share_modes[rng_u32(5)];
            DWORD dp = disps[rng_u32(5)];
            SetLastError(0);
            HANDLE h = CreateFileW(fpaths[fi], acc, sh, NULL, dp, FILE_ATTRIBUTE_NORMAL, NULL);
            DWORD gle = (h == INVALID_HANDLE_VALUE) ? GetLastError() : (GetLastError() == ERROR_ALREADY_EXISTS ? ERROR_ALREADY_EXISTS : 0);
            if (h != INVALID_HANDLE_VALUE) fh[si] = h;
            snprintf(v, sizeof(v), "cf:%d", h != INVALID_HANDLE_VALUE ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,f=%u,acc=%#x,sh=%#x,dp=%u", si, fi, (unsigned)acc, (unsigned)sh, (unsigned)dp);
            emit(k, v, e, ex);
        } else if (op == 1) {
            /* WriteFile */
            uint32_t si = rng_u32(6);
            BYTE buf[48];
            DWORD len = 1 + rng_u32(48);
            for (DWORD i = 0; i < len; i++) buf[i] = (BYTE)((step * 17 + i * 5) & 0xFF);
            DWORD wr = 0;
            SetLastError(0);
            BOOL ok = (fh[si] != INVALID_HANDLE_VALUE) ? WriteFile(fh[si], buf, len, &wr, NULL) : FALSE;
            DWORD gle = (fh[si] == INVALID_HANDLE_VALUE || ok) ? 0 : GetLastError();
            snprintf(v, sizeof(v), "wf:%d", ok ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,req=%u,wr=%u", si, (unsigned)len, (unsigned)wr);
            emit(k, v, e, ex);
        } else if (op == 2) {
            /* ReadFile + CRC32 */
            uint32_t si = rng_u32(6);
            BYTE buf[64];
            DWORD len = 1 + rng_u32(64);
            DWORD rd = 0;
            SetLastError(0);
            BOOL ok = (fh[si] != INVALID_HANDLE_VALUE) ? ReadFile(fh[si], buf, len, &rd, NULL) : FALSE;
            DWORD gle = (fh[si] == INVALID_HANDLE_VALUE || ok) ? 0 : GetLastError();
            uint32_t crc = (ok && rd) ? crc32_buf(buf, rd) : 0u;
            snprintf(v, sizeof(v), "rf:%d", ok ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,req=%u,rd=%u,crc=%08x", si, (unsigned)len, (unsigned)rd, crc);
            emit(k, v, e, ex);
        } else if (op == 3) {
            /* SetFilePointerEx + GetFileSizeEx */
            uint32_t si = rng_u32(6);
            LARGE_INTEGER mv, np, sz;
            mv.QuadPart = (LONGLONG)((int)rng_u32(96) - 16);
            DWORD mm = rng_u32(3); /* FILE_BEGIN/CURRENT/END */
            np.QuadPart = -1; sz.QuadPart = -1;
            SetLastError(0);
            BOOL ok = (fh[si] != INVALID_HANDLE_VALUE) ? SetFilePointerEx(fh[si], mv, &np, mm) : FALSE;
            DWORD gle = (fh[si] == INVALID_HANDLE_VALUE || ok) ? 0 : GetLastError();
            if (fh[si] != INVALID_HANDLE_VALUE) GetFileSizeEx(fh[si], &sz);
            snprintf(v, sizeof(v), "sk:%d", ok ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,m=%u,d=%lld,p=%lld,sz=%lld", si, (unsigned)mm,
                     (long long)mv.QuadPart, (long long)np.QuadPart, (long long)sz.QuadPart);
            emit(k, v, e, ex);
        } else if (op == 4) {
            /* SetEndOfFile */
            uint32_t si = rng_u32(6);
            SetLastError(0);
            BOOL ok = (fh[si] != INVALID_HANDLE_VALUE) ? SetEndOfFile(fh[si]) : FALSE;
            DWORD gle = (fh[si] == INVALID_HANDLE_VALUE || ok) ? 0 : GetLastError();
            LARGE_INTEGER sz; sz.QuadPart = -1;
            if (fh[si] != INVALID_HANDLE_VALUE) GetFileSizeEx(fh[si], &sz);
            snprintf(v, sizeof(v), "eof:%d", ok ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,sz=%lld", si, (long long)sz.QuadPart);
            emit(k, v, e, ex);
        } else if (op == 5) {
            /* LockFileEx (LOCKFILE_FAIL_IMMEDIATELY, shared or exclusive) */
            uint32_t si = rng_u32(6);
            OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
            ov.Offset = rng_u32(4) * 16u;
            DWORD len = (1 + rng_u32(3)) * 16u;
            DWORD fl = LOCKFILE_FAIL_IMMEDIATELY | (rng_u32(2) ? LOCKFILE_EXCLUSIVE_LOCK : 0);
            SetLastError(0);
            BOOL ok = (fh[si] != INVALID_HANDLE_VALUE) ? LockFileEx(fh[si], fl, 0, len, 0, &ov) : FALSE;
            DWORD gle = (fh[si] == INVALID_HANDLE_VALUE || ok) ? 0 : GetLastError();
            snprintf(v, sizeof(v), "lk:%d", ok ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,off=%u,len=%u,fl=%#x", si, (unsigned)ov.Offset, (unsigned)len, (unsigned)fl);
            emit(k, v, e, ex);
        } else if (op == 6) {
            /* UnlockFileEx */
            uint32_t si = rng_u32(6);
            OVERLAPPED ov; memset(&ov, 0, sizeof(ov));
            ov.Offset = rng_u32(4) * 16u;
            DWORD len = (1 + rng_u32(3)) * 16u;
            SetLastError(0);
            BOOL ok = (fh[si] != INVALID_HANDLE_VALUE) ? UnlockFileEx(fh[si], 0, len, 0, &ov) : FALSE;
            DWORD gle = (fh[si] == INVALID_HANDLE_VALUE || ok) ? 0 : GetLastError();
            snprintf(v, sizeof(v), "ulk:%d", ok ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "s=%u,off=%u,len=%u", si, (unsigned)ov.Offset, (unsigned)len);
            emit(k, v, e, ex);
        } else if (op == 7) {
            /* Close file handle or DeleteFileW */
            uint32_t si = rng_u32(6);
            if (rng_u32(2)) {
                BOOL ok = FALSE;
                if (fh[si] != INVALID_HANDLE_VALUE) { ok = CloseHandle(fh[si]); fh[si] = INVALID_HANDLE_VALUE; }
                snprintf(v, sizeof(v), "cl:%d", ok ? 1 : 0);
                snprintf(e, sizeof(e), "0");
                snprintf(ex, sizeof(ex), "s=%u", si);
            } else {
                uint32_t fi = rng_u32(3);
                SetLastError(0);
                BOOL ok = DeleteFileW(fpaths[fi]);
                DWORD gle = ok ? 0 : GetLastError();
                snprintf(v, sizeof(v), "del:%d", ok ? 1 : 0);
                snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
                snprintf(ex, sizeof(ex), "f=%u", fi);
            }
            emit(k, v, e, ex);
        } else if (op == 8) {
            /* NamedPipe Write */
            uint32_t pi = rng_u32(2);
            int dir_c2s = (int)rng_u32(2);
            HANDLE h = dir_c2s ? pcli[pi] : psrv[pi];
            BYTE buf[32];
            DWORD len = 1 + rng_u32(32);
            for (DWORD i = 0; i < len; i++) buf[i] = (BYTE)((step * 13 + i) & 0xFF);
            DWORD wr = 0;
            SetLastError(0);
            BOOL ok = (h != INVALID_HANDLE_VALUE) ? WriteFile(h, buf, len, &wr, NULL) : FALSE;
            DWORD gle = ok ? 0 : GetLastError();
            snprintf(v, sizeof(v), "pw:%d", ok ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "p=%u,d=%d,req=%u,wr=%u", pi, dir_c2s, (unsigned)len, (unsigned)wr);
            emit(k, v, e, ex);
        } else if (op == 9) {
            /* NamedPipe PeekNamedPipe + ReadFile */
            uint32_t pi = rng_u32(2);
            int dir_c2s = (int)rng_u32(2);
            HANDLE h = dir_c2s ? psrv[pi] : pcli[pi];
            BYTE pbuf[16], rbuf[24];
            DWORD prd = 0, avail = 0, left = 0, rd = 0;
            SetLastError(0);
            BOOL pok = (h != INVALID_HANDLE_VALUE) ? PeekNamedPipe(h, pbuf, sizeof(pbuf), &prd, &avail, &left) : FALSE;
            DWORD pgle = pok ? 0 : GetLastError();
            DWORD rreq = 1 + rng_u32(24);
            SetLastError(0);
            BOOL rok = (h != INVALID_HANDLE_VALUE) ? ReadFile(h, rbuf, rreq, &rd, NULL) : FALSE;
            DWORD rgle = rok ? 0 : GetLastError();
            uint32_t crc = rd ? crc32_buf(rbuf, rd) : 0u;
            snprintf(v, sizeof(v), "pr:%d:%d", pok ? 1 : 0, rok ? 1 : 0);
            snprintf(e, sizeof(e), "%lu:%lu", (unsigned long)pgle, (unsigned long)rgle);
            snprintf(ex, sizeof(ex), "p=%u,d=%d,av=%u,lf=%u,rd=%u,crc=%08x",
                     pi, dir_c2s, (unsigned)avail, (unsigned)left, (unsigned)rd, crc);
            emit(k, v, e, ex);
        } else if (op == 10) {
            /* IOCP PostQueuedCompletionStatus */
            DWORD bytes = rng_u32(1000);
            ULONG_PTR key = (ULONG_PTR)(0x100u + rng_u32(16));
            OVERLAPPED *ov = (OVERLAPPED *)(uintptr_t)(0x2000u + rng_u32(16) * 16u);
            SetLastError(0);
            BOOL ok = iocp ? PostQueuedCompletionStatus(iocp, bytes, key, ov) : FALSE;
            DWORD gle = ok ? 0 : GetLastError();
            snprintf(v, sizeof(v), "ip:%d", ok ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "b=%u,k=%u", (unsigned)bytes, (unsigned)key);
            emit(k, v, e, ex);
        } else {
            /* IOCP GetQueuedCompletionStatus(0) */
            DWORD bytes = 0xDEADBEEFu;
            ULONG_PTR key = 0xDEADBEEFu;
            OVERLAPPED *ov = (OVERLAPPED *)(uintptr_t)0xDEADBEEFu;
            SetLastError(0);
            BOOL ok = iocp ? GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 0) : FALSE;
            DWORD gle = ok ? 0 : GetLastError();
            snprintf(v, sizeof(v), "ig:%d", ok ? 1 : 0);
            snprintf(e, sizeof(e), "%lu", (unsigned long)gle);
            snprintf(ex, sizeof(ex), "b=%u,k=%u,ov=%u",
                     ok ? (unsigned)bytes : 0u, ok ? (unsigned)key : 0u,
                     ok ? (unsigned)(uintptr_t)ov : (ov == NULL ? 0u : 1u));
            emit(k, v, e, ex);
        }
    }

    for (int i = 0; i < 6; i++) if (fh[i] != INVALID_HANDLE_VALUE) CloseHandle(fh[i]);
    for (int i = 0; i < 2; i++) {
        if (pcli[i] != INVALID_HANDLE_VALUE) CloseHandle(pcli[i]);
        if (psrv[i] != INVALID_HANDLE_VALUE) CloseHandle(psrv[i]);
    }
    if (iocp) CloseHandle(iocp);
    for (int i = 0; i < 3; i++) DeleteFileW(fpaths[i]);
    RemoveDirectoryW(dir);
}

/* =========================================================================
 * DOMAIN 4: Registry State Machine (200 steps, advapi32 dynamically loaded)
 * ========================================================================= */
typedef LSTATUS (WINAPI *pRegCreateKeyExW)(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, REGSAM, LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD);
typedef LSTATUS (WINAPI *pRegOpenKeyExW)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
typedef LSTATUS (WINAPI *pRegCloseKey)(HKEY);
typedef LSTATUS (WINAPI *pRegSetValueExW)(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
typedef LSTATUS (WINAPI *pRegQueryValueExW)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
typedef LSTATUS (WINAPI *pRegDeleteValueW)(HKEY, LPCWSTR);
typedef LSTATUS (WINAPI *pRegDeleteKeyW)(HKEY, LPCWSTR);
typedef LSTATUS (WINAPI *pRegDeleteTreeW)(HKEY, LPCWSTR);
typedef LSTATUS (WINAPI *pRegQueryInfoKeyW)(HKEY, LPWSTR, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, PFILETIME);
typedef LSTATUS (WINAPI *pRegEnumKeyExW)(HKEY, DWORD, LPWSTR, LPDWORD, LPDWORD, LPWSTR, LPDWORD, PFILETIME);
typedef LSTATUS (WINAPI *pRegEnumValueW)(HKEY, DWORD, LPWSTR, LPDWORD, LPDWORD, LPDWORD, LPBYTE, LPDWORD);

static void fuzz_reg(void)
{
    g_rng = 0x4444555566667777ULL;
    HMODULE adv = LoadLibraryW(L"advapi32.dll");
    if (!adv) { emit("fuzz.reg.load", "FAIL", "0", "no_advapi32"); return; }

    pRegCreateKeyExW fnCreate = (pRegCreateKeyExW)GetProcAddress(adv, "RegCreateKeyExW");
    pRegOpenKeyExW   fnOpen   = (pRegOpenKeyExW)GetProcAddress(adv, "RegOpenKeyExW");
    pRegCloseKey     fnClose  = (pRegCloseKey)GetProcAddress(adv, "RegCloseKey");
    pRegSetValueExW  fnSetV   = (pRegSetValueExW)GetProcAddress(adv, "RegSetValueExW");
    pRegQueryValueExW fnQryV  = (pRegQueryValueExW)GetProcAddress(adv, "RegQueryValueExW");
    pRegDeleteValueW fnDelV   = (pRegDeleteValueW)GetProcAddress(adv, "RegDeleteValueW");
    pRegDeleteKeyW   fnDelK   = (pRegDeleteKeyW)GetProcAddress(adv, "RegDeleteKeyW");
    pRegDeleteTreeW  fnDelT   = (pRegDeleteTreeW)GetProcAddress(adv, "RegDeleteTreeW");
    pRegQueryInfoKeyW fnInfo  = (pRegQueryInfoKeyW)GetProcAddress(adv, "RegQueryInfoKeyW");
    pRegEnumKeyExW   fnEnumK  = (pRegEnumKeyExW)GetProcAddress(adv, "RegEnumKeyExW");
    pRegEnumValueW   fnEnumV  = (pRegEnumValueW)GetProcAddress(adv, "RegEnumValueW");
    if (!fnCreate || !fnOpen || !fnClose || !fnSetV || !fnQryV || !fnDelV || !fnDelK || !fnDelT || !fnInfo || !fnEnumK || !fnEnumV) {
        emit("fuzz.reg.load", "FAIL", "0", "missing_fn");
        return;
    }

    WCHAR root_path[128];
    swprintf(root_path, 128, L"Software\\TitaniaFuzz35_%lu", (unsigned long)GetCurrentProcessId());
    HKEY hroot = NULL;
    DWORD disp = 0;
    LSTATUS st = fnCreate(HKEY_CURRENT_USER, root_path, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hroot, &disp);
    if (st != ERROR_SUCCESS || !hroot) {
        emit("fuzz.reg.root", "FAIL", "0", "create_failed");
        return;
    }

    static const LPCWSTR subnames[4] = { L"A", L"B", L"A\\Child", L"C" };
    static const LPCWSTR valnames[4] = { L"", L"v0", L"v1", L"LongValName" };
    static const REGSAM sams[4] = { KEY_ALL_ACCESS, KEY_READ, KEY_WRITE, KEY_QUERY_VALUE };

    HKEY slots[6];
    memset(slots, 0, sizeof(slots));
    slots[0] = hroot; /* slot 0 is always root (don't close until end) */

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.reg.%03d", step);
        uint32_t op = rng_u32(9);

        if (op == 0) {
            /* RegCreateKeyExW */
            uint32_t si = 1 + rng_u32(5);
            uint32_t ni = rng_u32(4);
            REGSAM sam = sams[rng_u32(4)];
            if (slots[si]) { fnClose(slots[si]); slots[si] = NULL; }
            HKEY hk = NULL; DWORD d = 0;
            LSTATUS r = fnCreate(hroot, subnames[ni], 0, NULL, REG_OPTION_VOLATILE, sam, NULL, &hk, &d);
            if (r == ERROR_SUCCESS && hk) slots[si] = hk;
            snprintf(v, sizeof(v), "ck:%ld", (long)r);
            snprintf(e, sizeof(e), "%lu", (unsigned long)d);
            snprintf(ex, sizeof(ex), "s=%u,n=%u,sam=%#x", si, ni, (unsigned)sam);
            emit(k, v, e, ex);
        } else if (op == 1) {
            /* RegOpenKeyExW */
            uint32_t si = 1 + rng_u32(5);
            uint32_t ni = rng_u32(4);
            REGSAM sam = sams[rng_u32(4)];
            if (slots[si]) { fnClose(slots[si]); slots[si] = NULL; }
            HKEY hk = NULL;
            LSTATUS r = fnOpen(hroot, subnames[ni], 0, sam, &hk);
            if (r == ERROR_SUCCESS && hk) slots[si] = hk;
            snprintf(v, sizeof(v), "ok:%ld", (long)r);
            snprintf(e, sizeof(e), "0");
            snprintf(ex, sizeof(ex), "s=%u,n=%u,sam=%#x", si, ni, (unsigned)sam);
            emit(k, v, e, ex);
        } else if (op == 2) {
            /* RegSetValueExW */
            uint32_t si = rng_u32(6);
            uint32_t vi = rng_u32(4);
            uint32_t tk = rng_u32(5);
            DWORD ty = REG_DWORD;
            BYTE data[32]; DWORD dlen = 4;
            if (tk == 0) {
                ty = REG_DWORD;
                DWORD dw = (DWORD)(step * 2654435761u);
                memcpy(data, &dw, 4); dlen = 4;
            } else if (tk == 1) {
                ty = REG_QWORD;
                uint64_t qw = ((uint64_t)step << 32) | 0xCAFEBABEu;
                memcpy(data, &qw, 8); dlen = 8;
            } else if (tk == 2) {
                ty = REG_SZ;
                WCHAR *ws = (WCHAR *)data;
                swprintf(ws, 16, L"S%d", step);
                dlen = (DWORD)((wcslen(ws) + 1) * sizeof(WCHAR));
            } else if (tk == 3) {
                ty = REG_BINARY;
                dlen = 1 + rng_u32(16);
                for (DWORD i = 0; i < dlen; i++) data[i] = (BYTE)((step + i * 3) & 0xFF);
            } else {
                ty = REG_MULTI_SZ;
                static const WCHAR msz[] = L"aa\0bb\0";
                memcpy(data, msz, sizeof(msz));
                dlen = sizeof(msz);
            }
            LSTATUS r = slots[si] ? fnSetV(slots[si], valnames[vi], 0, ty, data, dlen) : -1;
            snprintf(v, sizeof(v), "sv:%ld", (long)r);
            snprintf(e, sizeof(e), "0");
            snprintf(ex, sizeof(ex), "s=%u,v=%u,t=%u,l=%u", si, vi, (unsigned)ty, (unsigned)dlen);
            emit(k, v, e, ex);
        } else if (op == 3) {
            /* RegQueryValueExW (full, short, or size-only) */
            uint32_t si = rng_u32(6);
            uint32_t vi = rng_u32(4);
            uint32_t mode = rng_u32(3);
            BYTE buf[32]; memset(buf, 0xCC, sizeof(buf));
            DWORD ty = 0xDEADBEEFu, cb = (mode == 0) ? sizeof(buf) : (mode == 1 ? 3u : 0u);
            LSTATUS r = slots[si] ? fnQryV(slots[si], valnames[vi], NULL, &ty, mode == 2 ? NULL : buf, &cb) : -1;
            uint32_t crc = (r == ERROR_SUCCESS && mode != 2 && cb <= sizeof(buf)) ? crc32_buf(buf, cb) : 0u;
            snprintf(v, sizeof(v), "qv:%ld", (long)r);
            snprintf(e, sizeof(e), "0");
            snprintf(ex, sizeof(ex), "s=%u,v=%u,m=%u,t=%u,cb=%u,crc=%08x",
                     si, vi, mode, (r == ERROR_SUCCESS || r == ERROR_MORE_DATA) ? (unsigned)ty : 0u,
                     (r == ERROR_SUCCESS || r == ERROR_MORE_DATA) ? (unsigned)cb : 0u, crc);
            emit(k, v, e, ex);
        } else if (op == 4) {
            /* RegDeleteValueW */
            uint32_t si = rng_u32(6);
            uint32_t vi = rng_u32(4);
            LSTATUS r = slots[si] ? fnDelV(slots[si], valnames[vi]) : -1;
            snprintf(v, sizeof(v), "dv:%ld", (long)r);
            snprintf(e, sizeof(e), "0");
            snprintf(ex, sizeof(ex), "s=%u,v=%u", si, vi);
            emit(k, v, e, ex);
        } else if (op == 5) {
            /* RegDeleteKeyW */
            uint32_t ni = rng_u32(4);
            LSTATUS r = fnDelK(hroot, subnames[ni]);
            snprintf(v, sizeof(v), "dk:%ld", (long)r);
            snprintf(e, sizeof(e), "0");
            snprintf(ex, sizeof(ex), "n=%u", ni);
            emit(k, v, e, ex);
        } else if (op == 6) {
            /* RegQueryInfoKeyW */
            uint32_t si = rng_u32(6);
            DWORD nsub = 0, maxsub = 0, nval = 0, maxvn = 0, maxvd = 0;
            LSTATUS r = slots[si] ? fnInfo(slots[si], NULL, NULL, NULL, &nsub, &maxsub, NULL, &nval, &maxvn, &maxvd, NULL, NULL) : -1;
            snprintf(v, sizeof(v), "qi:%ld", (long)r);
            snprintf(e, sizeof(e), "0");
            snprintf(ex, sizeof(ex), "s=%u,ns=%u,ms=%u,nv=%u,mvn=%u,mvd=%u",
                     si, (unsigned)nsub, (unsigned)maxsub, (unsigned)nval, (unsigned)maxvn, (unsigned)maxvd);
            emit(k, v, e, ex);
        } else if (op == 7) {
            /* RegEnumKeyExW / RegEnumValueW */
            uint32_t si = rng_u32(6);
            DWORD idx = rng_u32(4);
            WCHAR nbuf[32]; DWORD nlen = rng_u32(2) ? 32u : 2u;
            if (rng_u32(2)) {
                LSTATUS r = slots[si] ? fnEnumK(slots[si], idx, nbuf, &nlen, NULL, NULL, NULL, NULL) : -1;
                snprintf(v, sizeof(v), "ek:%ld", (long)r);
                snprintf(e, sizeof(e), "0");
                snprintf(ex, sizeof(ex), "s=%u,i=%u,l=%u", si, (unsigned)idx, (unsigned)nlen);
            } else {
                DWORD ty = 0;
                LSTATUS r = slots[si] ? fnEnumV(slots[si], idx, nbuf, &nlen, NULL, &ty, NULL, NULL) : -1;
                snprintf(v, sizeof(v), "ev:%ld", (long)r);
                snprintf(e, sizeof(e), "0");
                snprintf(ex, sizeof(ex), "s=%u,i=%u,l=%u,t=%u", si, (unsigned)idx, (unsigned)nlen,
                         r == ERROR_SUCCESS ? (unsigned)ty : 0u);
            }
            emit(k, v, e, ex);
        } else {
            /* Close non-root handle */
            uint32_t si = 1 + rng_u32(5);
            LSTATUS r = -1;
            if (slots[si]) { r = fnClose(slots[si]); slots[si] = NULL; }
            snprintf(v, sizeof(v), "cl:%ld", (long)r);
            snprintf(e, sizeof(e), "0");
            snprintf(ex, sizeof(ex), "s=%u", si);
            emit(k, v, e, ex);
        }
    }

    for (int i = 1; i < 6; i++) if (slots[i]) fnClose(slots[i]);
    fnDelT(hroot, NULL);
    fnClose(hroot);
    fnDelK(HKEY_CURRENT_USER, root_path);
}

/* =========================================================================
 * DOMAIN 5: Winsock2 Loopback TCP & UDP State Machine (200 steps)
 * ========================================================================= */
typedef uintptr_t SW_SOCKET;
#define SW_INVALID_SOCKET ((SW_SOCKET)(~(uintptr_t)0))
#define SW_AF_INET      2
#define SW_SOCK_STREAM  1
#define SW_SOCK_DGRAM   2
#define SW_IPPROTO_TCP  6
#define SW_IPPROTO_UDP  17
#define SW_SOL_SOCKET   0xFFFF
#define SW_SO_REUSEADDR 0x0004
#define SW_SO_LINGER    0x0080
#define SW_SO_SNDBUF    0x1001
#define SW_SO_RCVBUF    0x1002
#define SW_SO_ERROR     0x1007
#define SW_TCP_NODELAY  0x0001
#define SW_FIONBIO      0x8004667Eu
#define SW_FIONREAD     0x4004667Fu
#define SW_MSG_PEEK     0x2
#define SW_POLLRDNORM   0x0100
#define SW_POLLWRNORM   0x0010

typedef struct {
    WORD wVersion, wHighVersion;
#ifdef _WIN64
    unsigned short iMaxSockets, iMaxUdpDg;
    char *lpVendorInfo;
    char szDescription[257];
    char szSystemStatus[129];
#else
    char szDescription[257];
    char szSystemStatus[129];
    unsigned short iMaxSockets, iMaxUdpDg;
    char *lpVendorInfo;
#endif
} SW_WSADATA;

typedef struct {
    short sin_family;
    unsigned short sin_port;
    uint32_t sin_addr;
    char sin_zero[8];
} SW_SOCKADDR_IN;

typedef struct {
    SW_SOCKET fd;
    short events;
    short revents;
} SW_WSAPOLLFD;

typedef int (WINAPI *pWSAStartup)(WORD, SW_WSADATA *);
typedef int (WINAPI *pWSACleanup)(void);
typedef int (WINAPI *pWSAGetLastError)(void);
typedef SW_SOCKET (WINAPI *psocket)(int, int, int);
typedef int (WINAPI *pbind)(SW_SOCKET, const void *, int);
typedef int (WINAPI *plisten)(SW_SOCKET, int);
typedef SW_SOCKET (WINAPI *paccept)(SW_SOCKET, void *, int *);
typedef int (WINAPI *pconnect)(SW_SOCKET, const void *, int);
typedef int (WINAPI *pgetsockname)(SW_SOCKET, void *, int *);
typedef int (WINAPI *pgetpeername)(SW_SOCKET, void *, int *);
typedef int (WINAPI *psend)(SW_SOCKET, const char *, int, int);
typedef int (WINAPI *precv)(SW_SOCKET, char *, int, int);
typedef int (WINAPI *psendto)(SW_SOCKET, const char *, int, int, const void *, int);
typedef int (WINAPI *precvfrom)(SW_SOCKET, char *, int, int, void *, int *);
typedef int (WINAPI *pioctlsocket)(SW_SOCKET, long, unsigned long *);
typedef int (WINAPI *psetsockopt)(SW_SOCKET, int, int, const char *, int);
typedef int (WINAPI *pgetsockopt)(SW_SOCKET, int, int, char *, int *);
typedef int (WINAPI *pshutdown)(SW_SOCKET, int);
typedef int (WINAPI *pclosesocket)(SW_SOCKET);
typedef int (WINAPI *pWSAPoll)(SW_WSAPOLLFD *, unsigned long, int);

typedef struct {
    SW_SOCKET c, s;
    int       is_udp;
    SW_SOCKADDR_IN caddr, saddr;
} SockPair;

static void fuzz_ws2(void)
{
    g_rng = 0x5555666677778888ULL;
    HMODULE ws = LoadLibraryW(L"ws2_32.dll");
    if (!ws) { emit("fuzz.ws2.load", "FAIL", "0", "no_ws2"); return; }

    pWSAStartup      fnStartup = (pWSAStartup)GetProcAddress(ws, "WSAStartup");
    pWSACleanup      fnCleanup = (pWSACleanup)GetProcAddress(ws, "WSACleanup");
    pWSAGetLastError fnErr     = (pWSAGetLastError)GetProcAddress(ws, "WSAGetLastError");
    psocket          fnSock    = (psocket)GetProcAddress(ws, "socket");
    pbind            fnBind    = (pbind)GetProcAddress(ws, "bind");
    plisten          fnListen  = (plisten)GetProcAddress(ws, "listen");
    paccept          fnAccept  = (paccept)GetProcAddress(ws, "accept");
    pconnect         fnConnect = (pconnect)GetProcAddress(ws, "connect");
    pgetsockname     fnGsn     = (pgetsockname)GetProcAddress(ws, "getsockname");
    pgetpeername     fnGpn     = (pgetpeername)GetProcAddress(ws, "getpeername");
    psend            fnSend    = (psend)GetProcAddress(ws, "send");
    precv            fnRecv    = (precv)GetProcAddress(ws, "recv");
    psendto          fnSendTo  = (psendto)GetProcAddress(ws, "sendto");
    precvfrom        fnRecvFrm = (precvfrom)GetProcAddress(ws, "recvfrom");
    pioctlsocket     fnIoctl   = (pioctlsocket)GetProcAddress(ws, "ioctlsocket");
    psetsockopt      fnSso     = (psetsockopt)GetProcAddress(ws, "setsockopt");
    pgetsockopt      fnGso     = (pgetsockopt)GetProcAddress(ws, "getsockopt");
    pshutdown        fnShut    = (pshutdown)GetProcAddress(ws, "shutdown");
    pclosesocket     fnClose   = (pclosesocket)GetProcAddress(ws, "closesocket");
    pWSAPoll         fnPoll    = (pWSAPoll)GetProcAddress(ws, "WSAPoll");
    if (!fnStartup || !fnCleanup || !fnErr || !fnSock || !fnBind || !fnListen || !fnAccept ||
        !fnConnect || !fnGsn || !fnGpn || !fnSend || !fnRecv || !fnSendTo || !fnRecvFrm ||
        !fnIoctl || !fnSso || !fnGso || !fnShut || !fnClose || !fnPoll) {
        emit("fuzz.ws2.load", "FAIL", "0", "missing_fn");
        return;
    }

    SW_WSADATA wd;
    memset(&wd, 0, sizeof(wd));
    if (fnStartup(0x0202, &wd) != 0) { emit("fuzz.ws2.init", "FAIL", "0", "startup"); return; }

    SockPair pairs[4];
    for (int i = 0; i < 4; i++) {
        memset(&pairs[i], 0, sizeof(pairs[i]));
        pairs[i].c = SW_INVALID_SOCKET;
        pairs[i].s = SW_INVALID_SOCKET;
    }

    for (int i = 0; i < 4; i++) {
        SW_SOCKADDR_IN sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = SW_AF_INET;
        sa.sin_addr = 0x0100007Fu; /* 127.0.0.1 in network byte order */
        if (i < 2) {
            /* TCP connected pair */
            SW_SOCKET ls = fnSock(SW_AF_INET, SW_SOCK_STREAM, SW_IPPROTO_TCP);
            fnBind(ls, &sa, sizeof(sa));
            int sl = sizeof(sa);
            fnGsn(ls, &sa, &sl);
            fnListen(ls, 4);
            SW_SOCKET c = fnSock(SW_AF_INET, SW_SOCK_STREAM, SW_IPPROTO_TCP);
            int one = 1;
            fnSso(c, SW_IPPROTO_TCP, SW_TCP_NODELAY, (const char *)&one, sizeof(one));
            fnConnect(c, &sa, sizeof(sa));
            SW_SOCKET s = fnAccept(ls, NULL, NULL);
            fnSso(s, SW_IPPROTO_TCP, SW_TCP_NODELAY, (const char *)&one, sizeof(one));
            fnClose(ls);
            unsigned long nb = 1;
            fnIoctl(c, (long)SW_FIONBIO, &nb);
            fnIoctl(s, (long)SW_FIONBIO, &nb);
            pairs[i].c = c; pairs[i].s = s; pairs[i].is_udp = 0;
        } else {
            /* UDP loopback pair */
            SW_SOCKET c = fnSock(SW_AF_INET, SW_SOCK_DGRAM, SW_IPPROTO_UDP);
            SW_SOCKET s = fnSock(SW_AF_INET, SW_SOCK_DGRAM, SW_IPPROTO_UDP);
            fnBind(c, &sa, sizeof(sa));
            fnBind(s, &sa, sizeof(sa));
            int cl = sizeof(pairs[i].caddr), sl = sizeof(pairs[i].saddr);
            fnGsn(c, &pairs[i].caddr, &cl);
            fnGsn(s, &pairs[i].saddr, &sl);
            unsigned long nb = 1;
            fnIoctl(c, (long)SW_FIONBIO, &nb);
            fnIoctl(s, (long)SW_FIONBIO, &nb);
            pairs[i].c = c; pairs[i].s = s; pairs[i].is_udp = 1;
        }
    }

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.ws2.%03d", step);
        uint32_t pi = rng_u32(4);
        int side = (int)rng_u32(2); /* 0=c, 1=s */
        uint32_t op = rng_u32(9);
        SockPair *p = &pairs[pi];
        SW_SOCKET sock = side ? p->s : p->c;

        if (op == 0 || op == 1) {
            /* send / sendto (and brief yield so loopback kernel delivers synchronously) */
            char buf[48];
            int len = 1 + (int)rng_u32(48);
            for (int i = 0; i < len; i++) buf[i] = (char)((step * 19 + i * 3) & 0xFF);
            int r = -1;
            if (sock != SW_INVALID_SOCKET) {
                if (p->is_udp) {
                    const SW_SOCKADDR_IN *dst = side ? &p->caddr : &p->saddr;
                    r = fnSendTo(sock, buf, len, 0, dst, sizeof(*dst));
                } else {
                    r = fnSend(sock, buf, len, 0);
                }
            }
            int err = (sock != SW_INVALID_SOCKET && r < 0) ? fnErr() : 0;
            if (r > 0) Sleep(1); /* ensure loopback packet arrives before subsequent non-blocking recv/peek */
            snprintf(v, sizeof(v), "snd:%d", r >= 0 ? r : -1);
            snprintf(e, sizeof(e), "%d", err);
            snprintf(ex, sizeof(ex), "p=%u,u=%d,s=%d,req=%d", pi, p->is_udp, side, len);
            emit(k, v, e, ex);
        } else if (op == 2 || op == 3) {
            /* recv / recvfrom (with or without MSG_PEEK) */
            char buf[64];
            int req = 1 + (int)rng_u32(64);
            int fl = (op == 3) ? SW_MSG_PEEK : 0;
            int r = -1;
            if (sock != SW_INVALID_SOCKET) {
                if (p->is_udp) {
                    SW_SOCKADDR_IN from; int flen = sizeof(from);
                    r = fnRecvFrm(sock, buf, req, fl, &from, &flen);
                } else {
                    r = fnRecv(sock, buf, req, fl);
                }
            }
            int err = (sock != SW_INVALID_SOCKET && r < 0) ? fnErr() : 0;
            uint32_t crc = (r > 0) ? crc32_buf(buf, (size_t)r) : 0u;
            snprintf(v, sizeof(v), "rcv:%d", r >= 0 ? r : -1);
            snprintf(e, sizeof(e), "%d", err);
            snprintf(ex, sizeof(ex), "p=%u,u=%d,s=%d,pk=%d,req=%d,crc=%08x", pi, p->is_udp, side, fl ? 1 : 0, req, crc);
            emit(k, v, e, ex);
        } else if (op == 4) {
            /* ioctlsocket(FIONREAD) */
            unsigned long avail = 0;
            int r = (sock != SW_INVALID_SOCKET) ? fnIoctl(sock, (long)SW_FIONREAD, &avail) : -1;
            int err = (sock != SW_INVALID_SOCKET && r != 0) ? fnErr() : 0;
            snprintf(v, sizeof(v), "fion:%d", r);
            snprintf(e, sizeof(e), "%d", err);
            snprintf(ex, sizeof(ex), "p=%u,u=%d,s=%d,av=%lu", pi, p->is_udp, side, (unsigned long)(r == 0 ? avail : 0));
            emit(k, v, e, ex);
        } else if (op == 5) {
            /* WSAPoll(0) */
            SW_WSAPOLLFD pfd;
            pfd.fd = sock;
            pfd.events = SW_POLLRDNORM | SW_POLLWRNORM;
            pfd.revents = 0;
            int r = (sock != SW_INVALID_SOCKET) ? fnPoll(&pfd, 1, 0) : -1;
            int err = (sock != SW_INVALID_SOCKET && r < 0) ? fnErr() : 0;
            snprintf(v, sizeof(v), "poll:%d", r);
            snprintf(e, sizeof(e), "%d", err);
            snprintf(ex, sizeof(ex), "p=%u,u=%d,s=%d,rev=%#x", pi, p->is_udp, side, (unsigned)(uint16_t)pfd.revents);
            emit(k, v, e, ex);
        } else if (op == 6) {
            /* setsockopt / getsockopt (TCP_NODELAY, SO_REUSEADDR, SO_ERROR) */
            uint32_t which = rng_u32(3);
            int val = (int)rng_u32(2), got = -1, gl = sizeof(got), r1 = -1, r2 = -1;
            if (sock != SW_INVALID_SOCKET) {
                if (which == 0) {
                    r1 = fnSso(sock, SW_IPPROTO_TCP, SW_TCP_NODELAY, (const char *)&val, sizeof(val));
                    r2 = fnGso(sock, SW_IPPROTO_TCP, SW_TCP_NODELAY, (char *)&got, &gl);
                } else if (which == 1) {
                    r1 = fnSso(sock, SW_SOL_SOCKET, SW_SO_REUSEADDR, (const char *)&val, sizeof(val));
                    r2 = fnGso(sock, SW_SOL_SOCKET, SW_SO_REUSEADDR, (char *)&got, &gl);
                } else {
                    r1 = 0;
                    r2 = fnGso(sock, SW_SOL_SOCKET, SW_SO_ERROR, (char *)&got, &gl);
                }
            }
            int err = (sock != SW_INVALID_SOCKET && (r1 != 0 || r2 != 0)) ? fnErr() : 0;
            snprintf(v, sizeof(v), "opt%u:%d:%d", which, r1, r2);
            snprintf(e, sizeof(e), "%d", err);
            snprintf(ex, sizeof(ex), "p=%u,u=%d,s=%d,g=%d", pi, p->is_udp, side, r2 == 0 ? (got ? 1 : 0) : -1);
            emit(k, v, e, ex);
        } else if (op == 7) {
            /* getpeername / getsockname */
            SW_SOCKADDR_IN a; int al = sizeof(a);
            int is_peer = (int)rng_u32(2);
            int r = (sock != SW_INVALID_SOCKET) ? (is_peer ? fnGpn(sock, &a, &al) : fnGsn(sock, &a, &al)) : -1;
            int err = (sock != SW_INVALID_SOCKET && r != 0) ? fnErr() : 0;
            snprintf(v, sizeof(v), "nm%d:%d", is_peer, r);
            snprintf(e, sizeof(e), "%d", err);
            snprintf(ex, sizeof(ex), "p=%u,u=%d,s=%d,fam=%d,nzp=%d", pi, p->is_udp, side,
                     r == 0 ? (int)a.sin_family : 0, (r == 0 && a.sin_port != 0) ? 1 : 0);
            emit(k, v, e, ex);
        } else {
            /* shutdown (only after step 120 so earlier steps exercise full live traffic) */
            if (step >= 120 && sock != SW_INVALID_SOCKET) {
                int how = (int)rng_u32(3); /* SD_RECEIVE=0, SD_SEND=1, SD_BOTH=2 */
                int r = fnShut(sock, how);
                int err = (r != 0) ? fnErr() : 0;
                if (r == 0) Sleep(1);
                snprintf(v, sizeof(v), "shut:%d", r);
                snprintf(e, sizeof(e), "%d", err);
                snprintf(ex, sizeof(ex), "p=%u,u=%d,s=%d,h=%d", pi, p->is_udp, side, how);
            } else {
                snprintf(v, sizeof(v), "noop:0");
                snprintf(e, sizeof(e), "0");
                snprintf(ex, sizeof(ex), "p=%u", pi);
            }
            emit(k, v, e, ex);
        }
    }

    for (int i = 0; i < 4; i++) {
        if (pairs[i].c != SW_INVALID_SOCKET) fnClose(pairs[i].c);
        if (pairs[i].s != SW_INVALID_SOCKET) fnClose(pairs[i].s);
    }
    fnCleanup();
}

int main(void)
{
    printf("PROBE\tVAL\tERR\tEXTRA\n");
    fuzz_vm();
    fuzz_sync();
    fuzz_file_iocp();
    fuzz_reg();
    fuzz_ws2();
    return 0;
}
