/*
 * Pass-2 Wave R10 Win11 26100 parity regression tests (#54-#57):
 *   #54: RtlDecompressBuffer (LZNT1 short stored chunk trailing bytes + leading 0x0000)
 *   #55: RtlValidSid low-nibble Revision check vs RtlConvertSidToUnicodeString exact Revision == 1
 *   #56: NtSetTimer2 (Reserved ignored, NoWakeTolerance >= 0 or -1), NtCreateIRTimer (non-NULL TimerId),
 *        NtCreateJobSet / CreateJobSet (STATUS_NOT_SUPPORTED / ERROR_NOT_SUPPORTED)
 *   #57: NtFlushVirtualMemory (MEM_PRIVATE -> STATUS_NOT_MAPPED_VIEW 0xC0000019),
 *        NtCompactKeys (SeBackupPrivilege gate before handle lookup)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG NTSTATUS;

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS                ((NTSTATUS)0x00000000)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION       ((NTSTATUS)0xC0000005)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE         ((NTSTATUS)0xC0000008)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER      ((NTSTATUS)0xC000000D)
#endif
#define STATUS_NOT_MAPPED_VIEW        ((NTSTATUS)0xC0000019)
#define STATUS_ACCESS_DENIED          ((NTSTATUS)0xC0000022)
#define STATUS_PRIVILEGE_NOT_HELD     ((NTSTATUS)0xC0000061)
#define STATUS_INVALID_SID            ((NTSTATUS)0xC0000078)
#define STATUS_NOT_SUPPORTED          ((NTSTATUS)0xC00000BB)
#define STATUS_INVALID_PARAMETER_3    ((NTSTATUS)0xC00000F1)
#define STATUS_BAD_COMPRESSION_BUFFER ((NTSTATUS)0xC0000242)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} USTR_;

typedef struct {
    union { NTSTATUS Status; PVOID Pointer; };
    ULONG_PTR Information;
} IOSB_;

typedef struct {
    ULONG    Version;
    ULONG    Reserved;
    LONGLONG NoWakeTolerance;
} T2_SET_PARAMS_;

typedef struct {
    ULONG Version;
    ULONG Reserved;
} T2_CANCEL_PARAMS_;

typedef struct {
    HANDLE JobHandle;
    ULONG  MemberLevel;
    ULONG  Flags;
} JOB_SET_ARR_;

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

static void test_lznt1(HMODULE nt)
{
    typedef NTSTATUS (WINAPI *ws_t)(USHORT, ULONG *, ULONG *);
    typedef NTSTATUS (WINAPI *cmp_t)(USHORT, const BYTE *, ULONG, BYTE *, ULONG, ULONG, ULONG *, void *);
    typedef NTSTATUS (WINAPI *dec_t)(USHORT, BYTE *, ULONG, const BYTE *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *frg_t)(USHORT, BYTE *, ULONG, const BYTE *, ULONG, ULONG, ULONG *, void *);
    ws_t  pWs  = (ws_t)(void *)GetProcAddress(nt, "RtlGetCompressionWorkSpaceSize");
    cmp_t pCmp = (cmp_t)(void *)GetProcAddress(nt, "RtlCompressBuffer");
    dec_t pDec = (dec_t)(void *)GetProcAddress(nt, "RtlDecompressBuffer");
    frg_t pFrg = (frg_t)(void *)GetProcAddress(nt, "RtlDecompressFragment");
    CHECK(pWs && pCmp && pDec && pFrg, "LZNT1 exports");
    if (!pWs || !pCmp || !pDec || !pFrg) return;

    BYTE out[128];
    ULONG dsz = 0;

    /* 1. Short stored chunk (csz=8 < 4096) + trailing garbage bytes -> STATUS_SUCCESS, dsz=8 */
    static const BYTE s_trail[] = {
        0x07, 0x30, 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 0xCE, 0x13, 0x0A
    };
    memset(out, 0, sizeof(out));
    dsz = 999;
    NTSTATUS st = pDec(2, out, sizeof(out), s_trail, sizeof(s_trail), &dsz);
    CHECK(st == STATUS_SUCCESS && dsz == 8 && memcmp(out, "ABCDEFGH", 8) == 0,
          "short stored + trailing: st=0x%08lx dsz=%lu", (unsigned long)st, (unsigned long)dsz);

    /* 2. 1-byte stored chunk + trailing garbage */
    static const BYTE s_one[] = { 0x00, 0x30, 0xC1, 0x42, 0x43, 0x44, 0x45 };
    memset(out, 0, sizeof(out));
    dsz = 999;
    st = pDec(2, out, sizeof(out), s_one, sizeof(s_one), &dsz);
    CHECK(st == STATUS_SUCCESS && dsz == 1 && out[0] == 0xC1,
          "1-byte stored + trailing: st=0x%08lx dsz=%lu b0=0x%02x", (unsigned long)st, (unsigned long)dsz, out[0]);

    /* 3. Exact mut_lznt1 s=11 st=8100: leading 0x0000 with payload bytes -> 1-byte stored chunk */
    static const BYTE s_zero_hdr[] = { 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 'E', 'F', 'G', 'H' };
    memset(out, 0, sizeof(out));
    dsz = 999;
    st = pDec(2, out, sizeof(out), s_zero_hdr, sizeof(s_zero_hdr), &dsz);
    CHECK(st == STATUS_SUCCESS && dsz == 1 && out[0] == 0x01,
          "leading 0x0000 with payload: st=0x%08lx dsz=%lu b0=0x%02x", (unsigned long)st, (unsigned long)dsz, out[0]);

    /* 4. Bare 2-byte {0, 0} and truncated stored chunk still fail */
    static const BYTE s_bare0[2] = { 0x00, 0x00 };
    static const BYTE s_trunc[6] = { 0x07, 0x30, 'A', 'B', 'C', 'D' };
    CHECK(pDec(2, out, sizeof(out), s_bare0, sizeof(s_bare0), &dsz) == STATUS_BAD_COMPRESSION_BUFFER,
          "bare {0,0} -> BAD_COMPRESSION_BUFFER");
    CHECK(pDec(2, out, sizeof(out), s_trunc, sizeof(s_trunc), &dsz) == STATUS_BAD_COMPRESSION_BUFFER,
          "truncated stored -> BAD_COMPRESSION_BUFFER");

    /* 5. Full 4096-byte stored chunk + 0x0000 terminator -> 4096; + second short chunk + trailing -> 4104 */
    BYTE *big_in = (BYTE *)malloc(2 + 4096 + 2 + 8 + 5);
    BYTE *big_out = (BYTE *)malloc(8192);
    CHECK(big_in && big_out, "alloc big LZNT1 buffers");
    if (big_in && big_out) {
        big_in[0] = 0xFF; big_in[1] = 0x3F; /* uncompressed 4096 */
        for (int i = 0; i < 4096; i++) big_in[2 + i] = (BYTE)(i & 0xFF);
        big_in[2 + 4096] = 0x00; big_in[2 + 4097] = 0x00;
        dsz = 0;
        st = pDec(2, big_out, 8192, big_in, 2 + 4096 + 2, &dsz);
        CHECK(st == STATUS_SUCCESS && dsz == 4096 && memcmp(big_out, big_in + 2, 4096) == 0,
              "4096 stored + 0x0000 end: st=0x%08lx dsz=%lu", (unsigned long)st, (unsigned long)dsz);

        big_in[2 + 4096] = 0x07; big_in[2 + 4097] = 0x30;
        memcpy(big_in + 2 + 4096 + 2, "TAIL1234", 8);
        memcpy(big_in + 2 + 4096 + 10, "\xDE\xAD\xBE\xEF\x01", 5);
        dsz = 0;
        st = pDec(2, big_out, 8192, big_in, 2 + 4096 + 15, &dsz);
        CHECK(st == STATUS_SUCCESS && dsz == 4104 && memcmp(big_out + 4096, "TAIL1234", 8) == 0,
              "4096 stored + short stored + trailing: st=0x%08lx dsz=%lu", (unsigned long)st, (unsigned long)dsz);
    }
    free(big_in);
    free(big_out);

    /* 6. End-to-end compress -> decompress -> fragment decompress round-trip */
    ULONG cws = 0, dws = 0;
    CHECK(pWs(2, &cws, &dws) == STATUS_SUCCESS && cws > 0, "LZNT1 workspace");
    void *ws = malloc(cws > dws ? cws : dws);
    BYTE *src = (BYTE *)malloc(6000);
    BYTE *cmp = (BYTE *)malloc(8192);
    BYTE *dec = (BYTE *)malloc(6000);
    if (ws && src && cmp && dec) {
        for (int i = 0; i < 6000; i++) src[i] = (BYTE)("WaveR10-LZNT1-Roundtrip-Data!"[i % 29]);
        ULONG clen = 0, dlen = 0, flen = 0;
        CHECK(pCmp(2, src, 6000, cmp, 8192, 4096, &clen, ws) == STATUS_SUCCESS && clen < 3000, "LZNT1 compress");
        CHECK(pDec(2, dec, 6000, cmp, clen, &dlen) == STATUS_SUCCESS && dlen == 6000 && memcmp(dec, src, 6000) == 0,
              "LZNT1 decompress roundtrip");
        BYTE frag[64] = { 0 };
        CHECK(pFrg(2, frag, sizeof(frag), cmp, clen, 4200, &flen, ws) == STATUS_SUCCESS &&
              flen == sizeof(frag) && memcmp(frag, src + 4200, sizeof(frag)) == 0, "LZNT1 fragment roundtrip");
    }
    free(ws); free(src); free(cmp); free(dec);
}

static void test_valid_sid(HMODULE nt)
{
    typedef BOOLEAN  (WINAPI *valid_t)(const void *);
    typedef NTSTATUS (WINAPI *conv_t)(USTR_ *, const void *, BOOLEAN);
    typedef void     (WINAPI *freeu_t)(USTR_ *);
    typedef NTSTATUS (WINAPI *alloc_t)(const BYTE *, BYTE, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, void **);
    typedef void    *(WINAPI *frees_t)(void *);

    valid_t pValid = (valid_t)(void *)GetProcAddress(nt, "RtlValidSid");
    conv_t  pConv  = (conv_t)(void *)GetProcAddress(nt, "RtlConvertSidToUnicodeString");
    freeu_t pFreeU = (freeu_t)(void *)GetProcAddress(nt, "RtlFreeUnicodeString");
    alloc_t pAlloc = (alloc_t)(void *)GetProcAddress(nt, "RtlAllocateAndInitializeSid");
    frees_t pFreeS = (frees_t)(void *)GetProcAddress(nt, "RtlFreeSid");
    CHECK(pValid && pConv && pFreeU && pAlloc && pFreeS, "SID exports");
    if (!pValid || !pConv || !pFreeU || !pAlloc || !pFreeS) return;

    /* 1. mut_sid s=12 st=8001: Revision 0x11 -> RtlValidSid TRUE, RtlConvertSidToUnicodeString STATUS_INVALID_SID */
    BYTE sid_hi[12] = { 0x11, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    CHECK(pValid(sid_hi) == TRUE, "RtlValidSid(rev=0x11) == TRUE");
    USTR_ us = { 0, 0, NULL };
    CHECK(pConv(&us, sid_hi, TRUE) == STATUS_INVALID_SID && us.Buffer == NULL,
          "RtlConvertSidToUnicodeString(rev=0x11) -> STATUS_INVALID_SID");

    BYTE sid_f1[8] = { 0xF1, 0, 0, 0, 0, 0, 0, 5 };
    CHECK(pValid(sid_f1) == TRUE, "RtlValidSid(rev=0xF1, cnt=0) == TRUE");
    CHECK(pConv(&us, sid_f1, TRUE) == STATUS_INVALID_SID, "Convert(rev=0xF1) -> STATUS_INVALID_SID");

    /* 2. Invalid low nibbles, subauth > 15, NULL */
    BYTE sid_bad0[12] = { 0x10, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    BYTE sid_bad2[12] = { 0x02, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    BYTE sid_cnt16[72] = { 1, 16 };
    CHECK(pValid(sid_bad0) == FALSE, "RtlValidSid(rev=0x10) == FALSE");
    CHECK(pValid(sid_bad2) == FALSE, "RtlValidSid(rev=0x02) == FALSE");
    CHECK(pValid(sid_cnt16) == FALSE, "RtlValidSid(cnt=16) == FALSE");
    CHECK(pValid(NULL) == FALSE, "RtlValidSid(NULL) == FALSE");

    /* 3. End-to-end valid SID round-trip */
    static const BYTE nt_auth[6] = { 0, 0, 0, 0, 0, 5 };
    void *psid = NULL;
    CHECK(pAlloc(nt_auth, 2, 32, 544, 0, 0, 0, 0, 0, 0, &psid) == STATUS_SUCCESS && psid, "AllocSid");
    if (psid) {
        CHECK(pValid(psid) == TRUE, "RtlValidSid(S-1-5-32-544)");
        USTR_ out_s = { 0, 0, NULL };
        CHECK(pConv(&out_s, psid, TRUE) == STATUS_SUCCESS && out_s.Buffer &&
              wcscmp(out_s.Buffer, L"S-1-5-32-544") == 0, "Convert S-1-5-32-544");
        if (out_s.Buffer) pFreeU(&out_s);
        pFreeS(psid);
    }
}

static void test_timers_and_jobset(HMODULE nt)
{
    typedef NTSTATUS (WINAPI *ct2_t)(HANDLE *, void *, void *, ULONG, ACCESS_MASK);
    typedef NTSTATUS (WINAPI *st2_t)(HANDLE, const LONGLONG *, const LONGLONG *, const T2_SET_PARAMS_ *);
    typedef NTSTATUS (WINAPI *cn2_t)(HANDLE, const T2_CANCEL_PARAMS_ *);
    typedef NTSTATUS (WINAPI *cir_t)(HANDLE *, void *, ACCESS_MASK);
    typedef NTSTATUS (WINAPI *sir_t)(HANDLE, const LONGLONG *);
    typedef NTSTATUS (WINAPI *cjs_t)(ULONG, const void *, ULONG);
    typedef NTSTATUS (WINAPI *cls_t)(HANDLE);
    typedef BOOL     (WINAPI *k32_cjs_t)(ULONG, const void *, ULONG);

    ct2_t pCT2 = (ct2_t)(void *)GetProcAddress(nt, "NtCreateTimer2");
    st2_t pST2 = (st2_t)(void *)GetProcAddress(nt, "NtSetTimer2");
    cn2_t pCN2 = (cn2_t)(void *)GetProcAddress(nt, "NtCancelTimer2");
    cir_t pCIR = (cir_t)(void *)GetProcAddress(nt, "NtCreateIRTimer");
    sir_t pSIR = (sir_t)(void *)GetProcAddress(nt, "NtSetIRTimer");
    cjs_t pCJS = (cjs_t)(void *)GetProcAddress(nt, "NtCreateJobSet");
    cjs_t zCJS = (cjs_t)(void *)GetProcAddress(nt, "ZwCreateJobSet");
    cls_t pCls = (cls_t)(void *)GetProcAddress(nt, "NtClose");
    k32_cjs_t pK32CJS = (k32_cjs_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "CreateJobSet");
    CHECK(pCT2 && pST2 && pCN2 && pCIR && pSIR && pCJS && zCJS && pCls && pK32CJS, "timer/jobset exports");
    if (!pCT2 || !pST2 || !pCN2 || !pCIR || !pSIR || !pCJS || !zCJS || !pCls || !pK32CJS) return;

    /* 1. NtSetTimer2 T2_SET_PARAMETERS validation + end-to-end fire & cancel */
    HANDLE ht2 = NULL;
    CHECK(pCT2(&ht2, NULL, NULL, 0x80000000u /* EX_TIMER_NOTIFICATION */, TIMER_ALL_ACCESS) == STATUS_SUCCESS && ht2,
          "NtCreateTimer2");
    if (ht2) {
        LONGLONG due = -150000LL; /* 15ms */
        T2_SET_PARAMS_ p_res1 = { 0, 0x00000001u, 0 };
        T2_SET_PARAMS_ p_res2 = { 0, 0x80000080u, 0x100 };
        T2_SET_PARAMS_ p_unlim = { 0, 0xFFFFFFFFu, -1LL };
        T2_SET_PARAMS_ p_bad_ver = { 1, 0, 0 };
        T2_SET_PARAMS_ p_bad_nw1 = { 0, 0x8000u, (LONGLONG)0xFF00000000000000ULL }; /* mut_t2 s=15 st=8201 */
        T2_SET_PARAMS_ p_bad_nw2 = { 0, 0, -2LL };

        CHECK(pST2(ht2, &due, NULL, &p_bad_ver) == STATUS_INVALID_PARAMETER_3, "bad Version -> 0xC00000F1");
        CHECK(pST2(ht2, &due, NULL, &p_bad_nw1) == STATUS_INVALID_PARAMETER_3, "bad NoWake s=15 -> 0xC00000F1");
        CHECK(pST2(ht2, &due, NULL, &p_bad_nw2) == STATUS_INVALID_PARAMETER_3, "bad NoWake -2 -> 0xC00000F1");

        CHECK(pST2(ht2, &due, NULL, &p_res2) == STATUS_SUCCESS, "non-zero Reserved + pos NoWake -> OK");
        CHECK(pST2(ht2, &due, NULL, &p_unlim) == STATUS_SUCCESS, "non-zero Reserved + NoWake -1 -> OK");
        CHECK(pST2(ht2, &due, NULL, &p_res1) == STATUS_SUCCESS, "non-zero Reserved + NoWake 0 -> OK");
        CHECK(WaitForSingleObject(ht2, 2000) == WAIT_OBJECT_0, "Timer2 fired");

        LONGLONG due_far = -600000000LL;
        CHECK(pST2(ht2, &due_far, NULL, &p_res1) == STATUS_SUCCESS, "re-arm Timer2");
        T2_CANCEL_PARAMS_ cp = { 0, 0 };
        CHECK(pCN2(ht2, &cp) == STATUS_SUCCESS, "NtCancelTimer2");
        CHECK(WaitForSingleObject(ht2, 0) == WAIT_TIMEOUT, "cancelled Timer2 not signaled");
        pCls(ht2);
    }

    /* 2. NtCreateIRTimer requires non-NULL readable TimerId + end-to-end fire & cancel */
    HANDLE hir = (HANDLE)(ULONG_PTR)0x1234;
    ULONG ir_id = 0;
    CHECK(pCIR(&hir, NULL, TIMER_ALL_ACCESS) == STATUS_INVALID_PARAMETER, "NtCreateIRTimer(NULL id) -> INVALID_PARAMETER");
    CHECK(pCIR(NULL, &ir_id, TIMER_ALL_ACCESS) == STATUS_ACCESS_VIOLATION, "NtCreateIRTimer(NULL out) -> AV");
    CHECK(pCIR(&hir, (void *)(ULONG_PTR)0x1000, TIMER_ALL_ACCESS) == STATUS_ACCESS_VIOLATION, "NtCreateIRTimer(bad id) -> AV");
    hir = NULL;
    CHECK(pCIR(&hir, &ir_id, TIMER_ALL_ACCESS) == STATUS_SUCCESS && hir != NULL, "NtCreateIRTimer(&id) -> OK");
    if (hir) {
        LONGLONG due = -150000LL;
        CHECK(pSIR(hir, &due) == STATUS_SUCCESS, "NtSetIRTimer arm");
        CHECK(WaitForSingleObject(hir, 2000) == WAIT_OBJECT_0, "IRTimer fired");
        CHECK(WaitForSingleObject(hir, 0) == WAIT_TIMEOUT, "IRTimer auto-reset");
        LONGLONG due_far = -600000000LL;
        CHECK(pSIR(hir, &due_far) == STATUS_SUCCESS && pSIR(hir, NULL) == STATUS_SUCCESS, "NtSetIRTimer cancel");
        CHECK(WaitForSingleObject(hir, 0) == WAIT_TIMEOUT, "cancelled IRTimer not signaled");
        pCls(hir);
    }

    /* 3. NtCreateJobSet / ZwCreateJobSet / CreateJobSet -> STATUS_NOT_SUPPORTED / ERROR_NOT_SUPPORTED */
    HANDLE hj = CreateJobObjectW(NULL, NULL);
    CHECK(hj != NULL, "CreateJobObjectW");
    JOB_SET_ARR_ jsa = { hj, 1, 0 };
    CHECK(pCJS(0, NULL, 0) == STATUS_NOT_SUPPORTED, "NtCreateJobSet(0,NULL,0) -> NOT_SUPPORTED");
    CHECK(pCJS(1, &jsa, 0) == STATUS_NOT_SUPPORTED, "NtCreateJobSet(1,jsa,0) -> NOT_SUPPORTED");
    CHECK(zCJS(0, NULL, 0) == STATUS_NOT_SUPPORTED, "ZwCreateJobSet(0,NULL,0) -> NOT_SUPPORTED");
    SetLastError(0);
    CHECK(!pK32CJS(0, NULL, 0) && GetLastError() == ERROR_NOT_SUPPORTED, "CreateJobSet(0) -> ERROR_NOT_SUPPORTED");
    SetLastError(0);
    CHECK(!pK32CJS(1, &jsa, 0) && GetLastError() == ERROR_NOT_SUPPORTED, "CreateJobSet(1) -> ERROR_NOT_SUPPORTED");
    if (hj) CloseHandle(hj);
}

static void test_flush_vm_and_compact_keys(HMODULE nt)
{
    typedef NTSTATUS (WINAPI *fl_t)(HANDLE, void **, SIZE_T *, IOSB_ *);
    typedef NTSTATUS (WINAPI *ck_t)(ULONG, const HANDLE *);
    fl_t pFlush = (fl_t)(void *)GetProcAddress(nt, "NtFlushVirtualMemory");
    ck_t pCK    = (ck_t)(void *)GetProcAddress(nt, "NtCompactKeys");
    CHECK(pFlush && pCK, "FlushVirtualMemory/CompactKeys exports");
    if (!pFlush || !pCK) return;

    /* 1. NtFlushVirtualMemory on MEM_PRIVATE & MEM_FREE -> STATUS_NOT_MAPPED_VIEW (0xC0000019) */
    void *pv = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pv != NULL, "VirtualAlloc private");
    if (pv) {
        void *b = pv;
        SIZE_T sz = 4096;
        IOSB_ io = { { 0 }, 0 };
        NTSTATUS st = pFlush(GetCurrentProcess(), &b, &sz, &io);
        CHECK(st == STATUS_NOT_MAPPED_VIEW && b == pv,
              "NtFlushVirtualMemory(MEM_PRIVATE) st=0x%08lx want=0xC0000019", (unsigned long)st);
        SetLastError(0);
        CHECK(!FlushViewOfFile(pv, 4096) && GetLastError() == ERROR_INVALID_ADDRESS,
              "FlushViewOfFile(MEM_PRIVATE) gle=%lu", (unsigned long)GetLastError());
        VirtualFree(pv, 0, MEM_RELEASE);
        b = pv; sz = 4096;
        st = pFlush(GetCurrentProcess(), &b, &sz, &io);
        CHECK(st == STATUS_NOT_MAPPED_VIEW, "NtFlushVirtualMemory(MEM_FREE) st=0x%08lx", (unsigned long)st);
    }

    /* 2. End-to-end file-backed view flush still succeeds & persists data */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tmp_dir) && GetTempFileNameW(tmp_dir, L"r10", 0, tmp_file)) {
        HANDLE hf = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp");
        if (hf != INVALID_HANDLE_VALUE) {
            BYTE init[4096];
            memset(init, 0x22, sizeof(init));
            DWORD nw = 0;
            CHECK(WriteFile(hf, init, sizeof(init), &nw, NULL) && nw == sizeof(init), "WriteFile 4K");
            HANDLE hm = CreateFileMappingW(hf, NULL, PAGE_READWRITE, 0, 4096, NULL);
            CHECK(hm != NULL, "CreateFileMappingW");
            if (hm) {
                BYTE *v = (BYTE *)MapViewOfFile(hm, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
                CHECK(v != NULL, "MapViewOfFile");
                if (v) {
                    memcpy(v, "R10FLUSH", 8);
                    void *fb = v + 16;
                    SIZE_T fs = 0;
                    IOSB_ io = { { 0 }, 0 };
                    CHECK(pFlush(GetCurrentProcess(), &fb, &fs, &io) == STATUS_SUCCESS && fb == v && fs == 4096,
                          "NtFlushVirtualMemory(MEM_MAPPED)");
                    CHECK(FlushViewOfFile(v, 4096), "FlushViewOfFile(MEM_MAPPED)");
                    UnmapViewOfFile(v);
                }
                CloseHandle(hm);
            }
            SetFilePointer(hf, 0, NULL, FILE_BEGIN);
            BYTE rd[8] = { 0 };
            DWORD nr = 0;
            CHECK(ReadFile(hf, rd, 8, &nr, NULL) && nr == 8 && memcmp(rd, "R10FLUSH", 8) == 0, "file persisted");
            CloseHandle(hf);
        }
        DeleteFileW(tmp_file);
    }

    /* 3. NtCompactKeys: pointer probe before SeBackupPrivilege, privilege before handle lookup */
    HANDLE bad = (HANDLE)(ULONG_PTR)0x7FF0;
    CHECK(pCK(1, NULL) == STATUS_ACCESS_VIOLATION, "NtCompactKeys(1, NULL) -> AV");
    CHECK(pCK(1, &bad) == STATUS_PRIVILEGE_NOT_HELD, "NtCompactKeys(1, &bad) without priv -> PRIVILEGE_NOT_HELD");
    CHECK(pCK(0, NULL) == STATUS_PRIVILEGE_NOT_HELD, "NtCompactKeys(0, NULL) without priv -> PRIVILEGE_NOT_HELD");

    HKEY hk_w = NULL, hk_r = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaFuzzR10Compact", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk_w, NULL) == ERROR_SUCCESS,
          "RegCreateKeyExW");
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaFuzzR10Compact", 0, KEY_READ, &hk_r) == ERROR_SUCCESS,
          "RegOpenKeyExW RO");

    HANDLE htok = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &htok)) {
        TOKEN_PRIVILEGES tp = { 0 };
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid.LowPart = 17; /* SeBackupPrivilege */
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        if (AdjustTokenPrivileges(htok, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS) {
            HANDLE hw = (HANDLE)hk_w, hr = (HANDLE)hk_r;
            CHECK(pCK(0, NULL) == STATUS_SUCCESS, "NtCompactKeys(0, NULL) with priv -> OK");
            CHECK(pCK(1, &hw) == STATUS_SUCCESS, "NtCompactKeys(1, writable) with priv -> OK");
            CHECK(pCK(1, &hr) == STATUS_ACCESS_DENIED, "NtCompactKeys(1, RO) with priv -> ACCESS_DENIED");
            CHECK(pCK(1, &bad) == STATUS_INVALID_HANDLE, "NtCompactKeys(1, bad) with priv -> INVALID_HANDLE");
            tp.Privileges[0].Attributes = 0;
            AdjustTokenPrivileges(htok, FALSE, &tp, 0, NULL, NULL);
            CHECK(pCK(1, &bad) == STATUS_PRIVILEGE_NOT_HELD, "NtCompactKeys after disabling priv -> PRIVILEGE_NOT_HELD");
        }
        CloseHandle(htok);
    }
    if (hk_r) RegCloseKey(hk_r);
    if (hk_w) RegCloseKey(hk_w);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaFuzzR10Compact");
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll.dll");
    if (nt) {
        test_lznt1(nt);
        test_valid_sid(nt);
        test_timers_and_jobset(nt);
        test_flush_vm_and_compact_keys(nt);
    }
    if (g_fail) {
        fprintf(stderr, "TEST_FUZZ_R10_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_FUZZ_R10_1440 OK\n");
    return 0;
}
