/* Focused regression tests for B09-WWM-VM-HUGEPAGES:
 *   fw4      FW-4: QueryWorkingSetEx reports only touched pages resident on huge pages (private + pagefile views)
 *   huge     VM-HP-1: dense 1-2 MB VirtualAlloc blocks get huge-page alignment without bloating sparse blocks
 *   section  LONG-15: >= 2 MB pagefile section views land on 2 MB boundaries for fast unmap
 *   cow      CW-2: FILE_MAP_COPY views open ahead without losing VirtualQuery/VirtualProtect/VirtualAlloc/UnmapViewOfFile parity
 *   cowcost  CW-2: instruction-count benchmark for consecutive first writes to FILE_MAP_COPY pages
 *   rrh1     RRH-1: non-LAA 32-bit VirtualAlloc(NULL) places bottom-up instead of at the 2 GiB ceiling */
#define _WIN32_WINNT 0x0A00
#define PSAPI_VERSION 2
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define PG 4096u
#define MB (1u << 20)
#define AT_2MB(p) (!((ULONG_PTR)(p) & (2u * MB - 1)))
#define AT_1MB(p) (!((ULONG_PTR)(p) & (MB - 1)))

static ULONG_PTR ws_flags(const void *p)
{
    PSAPI_WORKING_SET_EX_INFORMATION w = { (void *)p, { 0 } };
    return QueryWorkingSetEx(GetCurrentProcess(), &w, sizeof w) ? w.VirtualAttributes.Flags : ~(ULONG_PTR)0;
}

static unsigned count_valid(const char *base, SIZE_T len)
{
    static PSAPI_WORKING_SET_EX_INFORMATION w[1024];
    unsigned total = 0;
    for (SIZE_T off = 0; off < len; ) {
        SIZE_T n = (len - off) / PG;
        if (n > 1024) n = 1024;
        for (SIZE_T i = 0; i < n; i++) {
            w[i].VirtualAddress = (void *)(base + off + i * PG);
            w[i].VirtualAttributes.Flags = 0;
        }
        if (!QueryWorkingSetEx(GetCurrentProcess(), w, (DWORD)(n * sizeof w[0]))) return ~0u;
        for (SIZE_T i = 0; i < n; i++) total += (unsigned)(w[i].VirtualAttributes.Flags & 1u);
        off += n * PG;
    }
    return total;
}

static DWORD prot_of(const void *p, SIZE_T *sz_out)
{
    MEMORY_BASIC_INFORMATION m = { 0 };
    if (!VirtualQuery(p, &m, sizeof m)) return 0;
    if (sz_out) *sz_out = m.RegionSize;
    return m.Protect;
}

/* ---- fw4 (FW-4) */
static void test_fw4(void)
{
    /* Prime dense 4 MB mode first so subsequent 4 MB blocks genuinely get 2 MB huge pages, then touch only 1 page each. */
    char *warm[2] = { 0 };
    for (int i = 0; i < 2; i++) {
        warm[i] = (char *)VirtualAlloc(NULL, 4 * MB, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(warm[i] != NULL);
        if (warm[i]) for (SIZE_T k = 0; k < 4 * MB; k += PG) warm[i][k] = 1;
    }
    char *blks[8] = { 0 }, *sp[8] = { 0 };
    unsigned before = 0, after = 0, bad_blks = 0;
    for (int i = 0; i < 8; i++) {
        blks[i] = (char *)VirtualAlloc(NULL, 4 * MB, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        sp[i] = (char *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE);
        CHECK(blks[i] != NULL);
        if (!blks[i]) continue;
        before += count_valid(blks[i], 4 * MB);
        blks[i][2 * MB] = 1;
        unsigned v = count_valid(blks[i], 4 * MB);
        after += v;
        if (v != 1) bad_blks++;
    }
    printf("fw4 private 4 MB: before=%u after=%u bad_blks=%u\n", before, after, bad_blks);
    CHECK(before == 0);
    CHECK(after == 8);
    CHECK(bad_blks == 0);

    /* QueryWorkingSetEx must NOT lift a PAGE_GUARD page inside a huge-backed 4 MB block. */
    if (blks[0]) {
        DWORD old = 0;
        char *gp = blks[0] + 2 * MB + PG;
        CHECK(VirtualProtect(gp, PG, PAGE_READWRITE | PAGE_GUARD, &old));
        ULONG_PTR f = ws_flags(gp);
        CHECK((f & 1u) == 0);
        CHECK(prot_of(gp, NULL) == (PAGE_READWRITE | PAGE_GUARD));
    }
    for (int i = 0; i < 8; i++) {
        if (blks[i]) VirtualFree(blks[i], 0, MEM_RELEASE);
        if (sp[i]) VirtualFree(sp[i], 0, MEM_RELEASE);
    }
    for (int i = 0; i < 2; i++) if (warm[i]) VirtualFree(warm[i], 0, MEM_RELEASE);

    /* 4 MB pagefile section views: 1 touched page -> 1 valid page. */
    unsigned vbefore = 0, vafter = 0, vbad = 0;
    for (int i = 0; i < 4; i++) {
        HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4 * MB, NULL);
        char *v = m ? (char *)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
        CHECK(v != NULL);
        if (v) {
            vbefore += count_valid(v, 4 * MB);
            v[3 * MB] = 1;
            unsigned cnt = count_valid(v, 4 * MB);
            vafter += cnt;
            if (cnt != 1) vbad++;
            if (i == 0) {
                /* Querying an untouched page, then touching the very next page and querying it, must immediately see Valid=1. */
                CHECK((ws_flags(v + 2 * MB) & 1u) == 0u);
                v[2 * MB + PG] = 9;
                CHECK((ws_flags(v + 2 * MB + PG) & 1u) == 1u);
            }
            UnmapViewOfFile(v);
        }
        if (m) CloseHandle(m);
    }
    printf("fw4 pagefile 4 MB: before=%u after=%u bad=%u\n", vbefore, vafter, vbad);
    CHECK(vbefore == 0);
    CHECK(vafter == 4);
    CHECK(vbad == 0);

    /* Small 64 KB block: zero-written page is NOT inside a huge page and stays Valid=1. */
    char *sm = (char *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(sm != NULL);
    if (sm) {
        memset(sm, 0, PG);
        sm[PG] = 1;
        CHECK((ws_flags(sm) & 1u) == 1u);
        CHECK((ws_flags(sm + PG) & 1u) == 1u);
        CHECK((ws_flags(sm + 2 * PG) & 1u) == 0u);
        VirtualFree(sm, 0, MEM_RELEASE);
    }
}

/* ---- huge (VM-HP-1) */
static void test_huge(void)
{
    /* 1. Sparse 2 MB blocks: must NOT inflate WorkingSetSize (no huge pages on sparse use). */
    PROCESS_MEMORY_COUNTERS c0 = { sizeof c0 }, c1 = { sizeof c1 };
    char *sblks[32] = { 0 }, *ssp[32] = { 0 };
    CHECK(GetProcessMemoryInfo(GetCurrentProcess(), &c0, sizeof c0));
    for (int i = 0; i < 32; i++) {
        sblks[i] = (char *)VirtualAlloc(NULL, 2 * MB, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        ssp[i] = (char *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE);
        CHECK(sblks[i] != NULL);
        if (sblks[i]) {
            sblks[i][0] = 1;
            sblks[i][MB] = 2;
        }
    }
    CHECK(GetProcessMemoryInfo(GetCurrentProcess(), &c1, sizeof c1));
    SIZE_T ws_delta = c1.WorkingSetSize > c0.WorkingSetSize ? c1.WorkingSetSize - c0.WorkingSetSize : 0;
    printf("huge sparse 32x2MB: ws_delta=%lu KB\n", (unsigned long)(ws_delta >> 10));
    CHECK(ws_delta < 8u * MB);
    if (sblks[0]) CHECK(count_valid(sblks[0], 2 * MB) == 2);
    for (int i = 0; i < 32; i++) {
        if (sblks[i]) VirtualFree(sblks[i], 0, MEM_RELEASE);
        if (ssp[i]) VirtualFree(ssp[i], 0, MEM_RELEASE);
    }

    /* 2. Dense 2 MB blocks (with 64 KB spacers): must align to 2 MB once filled pattern is seen. */
    char *dblks[12] = { 0 }, *dsp[12] = { 0 };
    unsigned at2 = 0;
    for (int i = 0; i < 12; i++) {
        dblks[i] = (char *)VirtualAlloc(NULL, 2 * MB, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        dsp[i] = (char *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE);
        CHECK(dblks[i] != NULL);
        if (!dblks[i]) continue;
        at2 += AT_2MB(dblks[i]);
        for (SIZE_T k = 0; k < 2 * MB; k += PG) dblks[i][k] = (char)(i + 1);
    }
    printf("huge dense 2MB: %u of 12 on 2 MB boundary\n", at2);
#ifdef _WIN64
    CHECK(at2 >= 8);
#endif
    /* Fresh 2 MB block right after dense ones: even if 2 MB-aligned THP, 1 touched page -> Valid=1 only. */
    char *probe = (char *)VirtualAlloc(NULL, 2 * MB, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(probe != NULL);
    if (probe) {
        CHECK(count_valid(probe, 2 * MB) == 0);
        probe[MB] = 7;
        CHECK(count_valid(probe, 2 * MB) == 1);
        VirtualFree(probe, 0, MEM_RELEASE);
    }
    for (int i = 0; i < 12; i++) {
        if (dblks[i]) VirtualFree(dblks[i], 0, MEM_RELEASE);
        if (dsp[i]) VirtualFree(dsp[i], 0, MEM_RELEASE);
    }

    /* 3. Dense 2 MB via MEM_RESERVE then MEM_COMMIT. */
    char *rblks[12] = { 0 }, *rsp[12] = { 0 };
    unsigned at_rsv = 0;
    for (int i = 0; i < 12; i++) {
        rblks[i] = (char *)VirtualAlloc(NULL, 2 * MB, MEM_RESERVE, PAGE_READWRITE);
        rsp[i] = (char *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE);
        CHECK(rblks[i] != NULL);
        if (!rblks[i]) continue;
        at_rsv += AT_2MB(rblks[i]);
        CHECK(VirtualAlloc(rblks[i], 2 * MB, MEM_COMMIT, PAGE_READWRITE) == rblks[i]);
        for (SIZE_T k = 0; k < 2 * MB; k += PG) rblks[i][k] = 3;
    }
    printf("huge dense reserve+commit 2MB: %u of 12 on 2 MB boundary\n", at_rsv);
#ifdef _WIN64
    CHECK(at_rsv >= 8);
#endif
    for (int i = 0; i < 12; i++) {
        if (rblks[i]) VirtualFree(rblks[i], 0, MEM_RELEASE);
        if (rsp[i]) VirtualFree(rsp[i], 0, MEM_RELEASE);
    }

    /* 4. Dense 1 MB blocks: align to 1 MB so adjacent pairs form 2 MB huge pages. */
    char *mblks[16] = { 0 }, *msp[16] = { 0 };
    unsigned at1 = 0;
    for (int i = 0; i < 16; i++) {
        mblks[i] = (char *)VirtualAlloc(NULL, MB, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (i % 2 == 1) msp[i] = (char *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE);
        CHECK(mblks[i] != NULL);
        if (!mblks[i]) continue;
        at1 += AT_1MB(mblks[i]);
        for (SIZE_T k = 0; k < MB; k += PG) mblks[i][k] = (char)(i + 5);
    }
    printf("huge dense 1MB: %u of 16 on 1 MB boundary\n", at1);
#ifdef _WIN64
    CHECK(at1 >= 8);
#endif
    for (int i = 0; i < 16; i++) {
        if (mblks[i]) VirtualFree(mblks[i], 0, MEM_RELEASE);
        if (msp[i]) VirtualFree(msp[i], 0, MEM_RELEASE);
    }

    /* 5. Alternating dense 2 MB and 4 MB blocks: must hash to distinct slots and both align to 2 MB. */
    char *alt2[10] = { 0 }, *alt4[10] = { 0 }, *asp2[10] = { 0 }, *asp4[10] = { 0 };
    unsigned at_alt2 = 0, at_alt4 = 0;
    for (int i = 0; i < 10; i++) {
        alt2[i] = (char *)VirtualAlloc(NULL, 2 * MB, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        asp2[i] = (char *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE);
        CHECK(alt2[i] != NULL);
        if (alt2[i]) {
            at_alt2 += AT_2MB(alt2[i]);
            for (SIZE_T k = 0; k < 2 * MB; k += PG) alt2[i][k] = (char)(i + 11);
        }
        alt4[i] = (char *)VirtualAlloc(NULL, 4 * MB, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        asp4[i] = (char *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE);
        CHECK(alt4[i] != NULL);
        if (alt4[i]) {
            at_alt4 += AT_2MB(alt4[i]);
            for (SIZE_T k = 0; k < 4 * MB; k += PG) alt4[i][k] = (char)(i + 21);
        }
    }
    printf("huge alternating 2MB/4MB: 2MB=%u/10 4MB=%u/10 on 2 MB boundary\n", at_alt2, at_alt4);
#ifdef _WIN64
    CHECK(at_alt2 >= 7);
    CHECK(at_alt4 >= 7);
#endif
    for (int i = 0; i < 10; i++) {
        if (alt2[i]) VirtualFree(alt2[i], 0, MEM_RELEASE);
        if (alt4[i]) VirtualFree(alt4[i], 0, MEM_RELEASE);
        if (asp2[i]) VirtualFree(asp2[i], 0, MEM_RELEASE);
        if (asp4[i]) VirtualFree(asp4[i], 0, MEM_RELEASE);
    }
}

/* ---- section (LONG-15) */
static void test_section(void)
{
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 64 * MB, NULL);
    CHECK(m != NULL);
    if (!m) return;
    unsigned char *v[4] = { 0 };
    void *sp[4] = { 0 };
    unsigned at = 0;
    for (int i = 0; i < 4; i++) {
        v[i] = (unsigned char *)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
        CHECK(v[i] != NULL);
        if (!v[i]) break;
        at += AT_2MB(v[i]);
        sp[i] = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE);
    }
    if (v[0]) {
        for (SIZE_T k = 0; k < 64 * MB; k += PG) v[0][k] = (unsigned char)(k >> 12);
        LARGE_INTEGER f, t0, t1;
        QueryPerformanceFrequency(&f);
        QueryPerformanceCounter(&t0);
        CHECK(UnmapViewOfFile(v[0]));
        QueryPerformanceCounter(&t1);
        v[0] = NULL;
        printf("section 64 MB: %u of 4 on 2 MB boundary, unmapped in %u us\n",
               at, (unsigned)((t1.QuadPart - t0.QuadPart) * 1000000 / f.QuadPart));
    }
#ifdef _WIN64
    CHECK(at == 4);
#endif
    if (v[3]) {
        unsigned wrong = 0;
        for (SIZE_T k = 0; k < 64 * MB; k += PG) wrong += v[3][k] != (unsigned char)(k >> 12);
        CHECK(wrong == 0);
    }
    /* Non-2MB offset partial view must still map cleanly via fallback. */
    unsigned char *part = (unsigned char *)MapViewOfFile(m, FILE_MAP_READ, 0, 0x30000, 4 * MB);
    CHECK(part != NULL);
    if (part) {
        CHECK(part[0] == 0x30);
        CHECK(part[4 * MB - PG] == (unsigned char)((0x30000 + 4 * MB - PG) >> 12));
        MEMORY_BASIC_INFORMATION q = { 0 };
        CHECK(VirtualQuery(part, &q, sizeof q) == sizeof q &&
              q.AllocationBase == part && q.RegionSize == 4 * MB &&
              q.Protect == PAGE_READONLY && q.Type == MEM_MAPPED);
        UnmapViewOfFile(part);
    }
    for (int i = 0; i < 4; i++) {
        if (v[i]) UnmapViewOfFile(v[i]);
        if (sp[i]) VirtualFree(sp[i], 0, MEM_RELEASE);
    }
    CloseHandle(m);
}

/* ---- cow (CW-2) */
static void test_cow(void)
{
    const SIZE_T sz = 2 * MB;
    const unsigned npages = (unsigned)(sz / PG);
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, (DWORD)sz, NULL);
    CHECK(m != NULL);
    if (!m) return;
    unsigned char *ref = (unsigned char *)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    unsigned char *v = (unsigned char *)MapViewOfFile(m, FILE_MAP_COPY, 0, 0, 0);
    CHECK(ref != NULL && v != NULL);
    if (!ref || !v) { if (ref) UnmapViewOfFile(ref); if (v) UnmapViewOfFile(v); CloseHandle(m); return; }

    for (unsigned i = 0; i < npages; i++) ref[i * PG] = 0xA5;

    SIZE_T rsz = 0;
    CHECK(prot_of(v, &rsz) == PAGE_WRITECOPY && rsz == sz);

    /* 1. Consecutive run of 64 pages triggers cow_ahead_locked; VirtualQuery & QueryWorkingSetEx stay exact. */
    for (unsigned i = 0; i < 64; i++) v[i * PG] = (unsigned char)(i + 1);
    CHECK(prot_of(v, &rsz) == PAGE_READWRITE && rsz == 64 * PG);
    CHECK(prot_of(v + 64 * PG, NULL) == PAGE_WRITECOPY);
    ULONG_PTR w10 = ws_flags(v + 10 * PG);
    CHECK((w10 & 1u) == 1u && ((w10 >> 15) & 1u) == 0u);   /* Valid=1, Shared=0 */
    volatile unsigned char rd = v[70 * PG];
    CHECK(rd == 0xA5);
    ULONG_PTR w70 = ws_flags(v + 70 * PG);
    CHECK((w70 & 1u) == 1u && ((w70 >> 15) & 1u) == 1u);   /* Valid=1, Shared=1 */

    /* 2. Run with gaps. */
    for (unsigned i = 100; i < 180; i++) if (i < 120 || (i % 7) != 0) v[i * PG] = 0x33;
    unsigned bad_gap = 0;
    for (unsigned i = 100; i < 180; i++) {
        DWORD want = (i < 120 || (i % 7) != 0) ? PAGE_READWRITE : PAGE_WRITECOPY;
        if (prot_of(v + i * PG, NULL) != want) bad_gap++;
    }
    CHECK(bad_gap == 0);

    /* 3. VirtualProtect over an open COW run reports exact old protections. */
    for (unsigned i = 200; i < 260; i++) v[i * PG] = 0x44;
    DWORD old = 0;
    CHECK(VirtualProtect(v + 259 * PG, PG, PAGE_READONLY, &old) && old == PAGE_READWRITE);
    CHECK(VirtualProtect(v + 261 * PG, PG, PAGE_READONLY, &old) && old == PAGE_WRITECOPY);

    /* 4. VirtualAlloc(MEM_COMMIT) over an open COW run must close it first and keep written pages RW. */
    for (unsigned i = 300; i < 340; i++) v[i * PG] = 0x55;
    CHECK(VirtualAlloc(v + 300 * PG, 64 * PG, MEM_COMMIT, PAGE_WRITECOPY) == v + 300 * PG);
    CHECK(prot_of(v + 300 * PG, &rsz) == PAGE_READWRITE && rsz == 40 * PG);
    CHECK(prot_of(v + 340 * PG, NULL) == PAGE_WRITECOPY);

    /* 5. VirtualAlloc(MEM_RESET) over an open COW run must close it cleanly. */
    for (unsigned i = 380; i < 420; i++) v[i * PG] = 0x66;
    CHECK(VirtualAlloc(v + 380 * PG, 64 * PG, MEM_RESET, PAGE_READWRITE) == v + 380 * PG);
    CHECK(prot_of(v + 419 * PG, NULL) == PAGE_READWRITE);
    CHECK(prot_of(v + 420 * PG, NULL) == PAGE_WRITECOPY);

    /* 6. UnmapViewOfFile while COW pages are open, then remap and reuse cleanly. */
    for (unsigned i = 440; i < 480; i++) v[i * PG] = 0x77;
    CHECK(UnmapViewOfFile(v));
    unsigned bad_ref = 0;
    for (unsigned i = 0; i < npages; i++) if (ref[i * PG] != 0xA5) bad_ref++;
    CHECK(bad_ref == 0);

    /* 7. Negative: MAP_SHARED view VirtualProtect'd to PAGE_WRITECOPY must NOT corrupt shared section. */
    unsigned char *sh = (unsigned char *)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    CHECK(sh != NULL);
    if (sh) {
        CHECK(VirtualProtect(sh, 32 * PG, PAGE_WRITECOPY, &old) && old == PAGE_READWRITE);
        for (unsigned i = 0; i < 24; i++) sh[i * PG] = 0x99;
        unsigned leaked = 0;
        for (unsigned i = 0; i < 32; i++) if (ref[i * PG] != 0xA5) leaked++;
        CHECK(leaked == 0);
        UnmapViewOfFile(sh);
    }

    /* 8. ReadFile directly into an open FILE_MAP_COPY COW run (tt_vm_cow_materialize must disarm uffd cleanly). */
    unsigned char *v2 = (unsigned char *)MapViewOfFile(m, FILE_MAP_COPY, 0, 0, 0);
    CHECK(v2 != NULL);
    if (v2) {
        char tmpdir[MAX_PATH] = "", tmpfile[MAX_PATH] = "";
        CHECK(GetTempPathA(sizeof tmpdir, tmpdir) > 0 && GetTempFileNameA(tmpdir, "wwm", 0, tmpfile) != 0);
        HANDLE hf = CreateFileA(tmpfile, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE);
        if (hf != INVALID_HANDLE_VALUE) {
            unsigned char *src = (unsigned char *)VirtualAlloc(NULL, 8 * PG, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(src != NULL);
            if (src) {
                memset(src, 0x7E, 8 * PG);
                DWORD nw = 0, nr = 0;
                CHECK(WriteFile(hf, src, 8 * PG, &nw, NULL) && nw == 8 * PG);
                CHECK(SetFilePointer(hf, 0, NULL, FILE_BEGIN) == 0);
                /* Write 16 consecutive pages so pages 16..31 are opened ahead (REG_F_COW_OPEN). */
                for (unsigned i = 0; i < 16; i++) v2[i * PG] = (unsigned char)(i + 1);
                CHECK(ReadFile(hf, v2 + 16 * PG, 8 * PG, &nr, NULL) && nr == 8 * PG);
                unsigned bad_rd = 0;
                for (unsigned i = 0; i < 8 * PG; i++) if (v2[16 * PG + i] != 0x7E) bad_rd++;
                CHECK(bad_rd == 0);
                CHECK(prot_of(v2 + 16 * PG, &rsz) == PAGE_READWRITE && rsz == 8 * PG);
                CHECK(prot_of(v2 + 24 * PG, NULL) == PAGE_WRITECOPY);
                /* Tail of the open run still transitions cleanly on write and keeps ref untouched. */
                v2[25 * PG] = 0x5C;
                CHECK(prot_of(v2 + 25 * PG, NULL) == PAGE_READWRITE);
                CHECK(prot_of(v2 + 24 * PG, NULL) == PAGE_WRITECOPY);
                CHECK(ref[16 * PG] == 0xA5 && ref[25 * PG] == 0xA5);
                VirtualFree(src, 0, MEM_RELEASE);
            }
            CloseHandle(hf);
        }
        UnmapViewOfFile(v2);
    }

    UnmapViewOfFile(ref);
    CloseHandle(m);
}

/* ---- cowcost (CW-2 instruction counter target) */
static void test_cowcost(unsigned n)
{
    const SIZE_T sz = 32 * MB;
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, (DWORD)sz, NULL);
    CHECK(m != NULL);
    if (!m) return;
    unsigned char *v = (unsigned char *)MapViewOfFile(m, FILE_MAP_COPY, 0, 0, 0);
    CHECK(v != NULL);
    if (!v) { CloseHandle(m); return; }
    ULONG64 c0 = 0, c1 = 0;
    QueryThreadCycleTime(GetCurrentThread(), &c0);
    for (unsigned i = 0; i < n && (SIZE_T)i * PG < sz; i++) v[(SIZE_T)i * PG] = 1;
    QueryThreadCycleTime(GetCurrentThread(), &c1);
    if (n) printf("%u cycles for each FILE_MAP_COPY page\n", (unsigned)((c1 - c0) / n));
    UnmapViewOfFile(v);
    CloseHandle(m);
}

/* ---- rrh1 (RRH-1) */
static void test_rrh1(void)
{
    void *p = VirtualAlloc(NULL, PG, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p != NULL);
    if (!p) return;
#ifndef _WIN64
    printf("rrh1 i386 VirtualAlloc(NULL) -> %p\n", p);
    CHECK((ULONG_PTR)p < 0x70000000u);
    DWORD old = 0x12345678u;
    SetLastError(0);
    CHECK(!VirtualProtect(p, 0x100000, PAGE_READWRITE, &old));
    CHECK(GetLastError() == ERROR_INVALID_ADDRESS);
    CHECK(old == PAGE_NOACCESS);
#endif
    VirtualFree(p, 0, MEM_RELEASE);

    /* Ensure rapid reserve/free cycles stay fast and low. */
    void *arr[256] = { 0 };
    for (int r = 0; r < 4; r++) {
        for (int i = 0; i < 256; i++) {
            arr[i] = VirtualAlloc(NULL, 0x10000, MEM_RESERVE, PAGE_READWRITE);
            CHECK(arr[i] != NULL);
#ifndef _WIN64
            if (arr[i] && (ULONG_PTR)arr[i] >= 0x70000000u) { fails++; break; }
#endif
        }
        for (int i = 0; i < 256; i++) if (arr[i]) { VirtualFree(arr[i], 0, MEM_RELEASE); arr[i] = NULL; }
    }
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *g = argc > 1 ? argv[1] : "";
    if (!strcmp(g, "fw4")) test_fw4();
    else if (!strcmp(g, "huge")) test_huge();
    else if (!strcmp(g, "section")) test_section();
    else if (!strcmp(g, "cow")) test_cow();
    else if (!strcmp(g, "cowcost")) test_cowcost(argc > 2 ? (unsigned)strtoul(argv[2], NULL, 0) : 0);
    else if (!strcmp(g, "rrh1")) test_rrh1();
    else { printf("unknown group: %s\n", g); return 2; }
    printf(fails ? "WWM VM %s FAILED: %d\n" : "WWM VM %s OK\n", g, fails);
    return fails != 0;
}
