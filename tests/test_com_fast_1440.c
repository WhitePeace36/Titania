/*
 * Regression tests for tt_vm_code_executable / vm_vq_cache fast path,
 * tt_probe_com_slots IUnknown slot dedup, and Stream::membuf 128B inline small_buf.
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <shlwapi.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static LONG fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        InterlockedIncrement(&fails); \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

/* ------------------------------------------------------------------ 1. tt_code_callable / vm_vq_cache */

static const BYTE stub_write_e_abort[] = {
#ifdef __x86_64__
    0xB8, 0x04, 0x40, 0x00, 0x80, /* mov eax, 0x80004004 (E_ABORT) */
    0xC3                          /* ret */
#else
    0xB8, 0x04, 0x40, 0x00, 0x80, /* mov eax, 0x80004004 (E_ABORT) */
    0xC2, 0x10, 0x00              /* ret 16 (__stdcall: this, pv, cb, pcbWritten) */
#endif
};

typedef struct {
    const void *lpVtbl;
} FakeObj;

static HRESULT copy_one(IStream *src, void *dst_obj)
{
    LARGE_INTEGER z = { 0 };
    ULARGE_INTEGER cb = { .QuadPart = 1 }, rd = { 0 }, wr = { 0 };
    HRESULT hr = IStream_Seek(src, z, STREAM_SEEK_SET, NULL);
    CHECK(hr == S_OK, "Seek failed %#lx", (unsigned long)hr);
    return IStream_CopyTo(src, (IStream *)dst_obj, cb, &rd, &wr);
}

static void test_code_callable_and_vq_cache(void)
{
    BYTE one = 0x5A;
    IStream *src = SHCreateMemStream(&one, 1);
    CHECK(src != NULL, "SHCreateMemStream");
    if (!src) return;

    BYTE *code = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(code != NULL, "VirtualAlloc code");
    if (!code) { IStream_Release(src); return; }

    memcpy(code, stub_write_e_abort, sizeof(stub_write_e_abort));
    FlushInstructionCache(GetCurrentProcess(), code, sizeof(stub_write_e_abort));

    DWORD old = 0;
    CHECK(VirtualProtect(code, 4096, PAGE_EXECUTE_READ, &old), "VP RX");

    void *vtbl[5] = { NULL, NULL, NULL, NULL, code };
    FakeObj dst = { vtbl };

    /* 1st call populates vm_vq_cache, 2nd call hits vm_vq_cache */
    HRESULT hr = copy_one(src, &dst);
    CHECK(hr == E_ABORT, "RX 1st: got %#lx", (unsigned long)hr);
    hr = copy_one(src, &dst);
    CHECK(hr == E_ABORT, "RX 2nd (cache hit): got %#lx", (unsigned long)hr);

    /* VirtualProtect RX -> RW must invalidate vm_vq_cache immediately */
    CHECK(VirtualProtect(code, 4096, PAGE_READWRITE, &old), "VP RW");
    hr = copy_one(src, &dst);
    CHECK(hr == STG_E_INVALIDPOINTER, "RW after RX: got %#lx", (unsigned long)hr);
    /* Second RW call (cached non-exec) must still reject */
    hr = copy_one(src, &dst);
    CHECK(hr == STG_E_INVALIDPOINTER, "RW 2nd: got %#lx", (unsigned long)hr);

    /* VirtualProtect RW -> RX must invalidate negative cache */
    CHECK(VirtualProtect(code, 4096, PAGE_EXECUTE_READ, &old), "VP RW->RX");
    hr = copy_one(src, &dst);
    CHECK(hr == E_ABORT, "RX after RW: got %#lx", (unsigned long)hr);

    /* PAGE_EXECUTE_READ | PAGE_GUARD must be rejected without consuming the guard page */
    CHECK(VirtualProtect(code, 4096, PAGE_EXECUTE_READ | PAGE_GUARD, &old), "VP RX|GUARD");
    hr = copy_one(src, &dst);
    CHECK(hr == STG_E_INVALIDPOINTER, "RX|GUARD: got %#lx", (unsigned long)hr);
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    CHECK(VirtualQuery(code, &mbi, sizeof(mbi)) == sizeof(mbi), "VQ guard");
    CHECK(mbi.State == MEM_COMMIT && mbi.Protect == (PAGE_EXECUTE_READ | PAGE_GUARD),
          "guard consumed/wrong: state=%#lx prot=%#lx", (unsigned long)mbi.State, (unsigned long)mbi.Protect);

    /* PAGE_NOACCESS must be rejected */
    CHECK(VirtualProtect(code, 4096, PAGE_NOACCESS, &old), "VP NOACCESS");
    hr = copy_one(src, &dst);
    CHECK(hr == STG_E_INVALIDPOINTER, "NOACCESS: got %#lx", (unsigned long)hr);

    /* Restore RX, then test execute-only (PAGE_EXECUTE), RWX, and RO */
    CHECK(VirtualProtect(code, 4096, PAGE_EXECUTE_READ, &old), "VP RX again");
    CHECK(copy_one(src, &dst) == E_ABORT, "RX after NOACCESS");

    CHECK(VirtualProtect(code, 4096, PAGE_EXECUTE, &old), "VP X");
    CHECK(copy_one(src, &dst) == E_ABORT, "PAGE_EXECUTE");

    CHECK(VirtualProtect(code, 4096, PAGE_EXECUTE_READWRITE, &old), "VP RWX");
    CHECK(copy_one(src, &dst) == E_ABORT, "PAGE_EXECUTE_READWRITE");

    CHECK(VirtualProtect(code, 4096, PAGE_READONLY, &old), "VP RO");
    CHECK(copy_one(src, &dst) == STG_E_INVALIDPOINTER, "PAGE_READONLY");

    CHECK(VirtualProtect(code, 4096, PAGE_EXECUTE_READ, &old), "VP RX before free");
    CHECK(copy_one(src, &dst) == E_ABORT, "RX before free");

    /* VirtualFree must invalidate vm_vq_cache */
    CHECK(VirtualFree(code, 0, MEM_RELEASE), "VirtualFree");
    hr = copy_one(src, &dst);
    CHECK(hr == STG_E_INVALIDPOINTER, "MEM_FREE after RX: got %#lx", (unsigned long)hr);

    /* MEM_RESERVE (uncommitted) -> MEM_COMMIT -> MEM_DECOMMIT */
    BYTE *rsv = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(rsv != NULL, "VirtualAlloc MEM_RESERVE");
    if (rsv) {
        vtbl[4] = rsv;
        hr = copy_one(src, &dst);
        CHECK(hr == STG_E_INVALIDPOINTER, "MEM_RESERVE: got %#lx", (unsigned long)hr);

        CHECK(VirtualAlloc(rsv, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE) == rsv, "MEM_COMMIT");
        memcpy(rsv, stub_write_e_abort, sizeof(stub_write_e_abort));
        FlushInstructionCache(GetCurrentProcess(), rsv, sizeof(stub_write_e_abort));
        hr = copy_one(src, &dst);
        CHECK(hr == E_ABORT, "after MEM_COMMIT: got %#lx", (unsigned long)hr);

        CHECK(VirtualFree(rsv, 4096, MEM_DECOMMIT), "MEM_DECOMMIT");
        hr = copy_one(src, &dst);
        CHECK(hr == STG_E_INVALIDPOINTER, "after MEM_DECOMMIT: got %#lx", (unsigned long)hr);

        CHECK(VirtualFree(rsv, 0, MEM_RELEASE), "VirtualFree rsv");
    }

    /* NULL, low unmapped, and out-of-user-space pointers */
    vtbl[4] = NULL;
    CHECK(copy_one(src, &dst) == STG_E_INVALIDPOINTER, "NULL slot");
    vtbl[4] = (void *)(uintptr_t)0x1000;
    CHECK(copy_one(src, &dst) == STG_E_INVALIDPOINTER, "0x1000 slot");
    vtbl[4] = (void *)(~(uintptr_t)0xFFF);
    CHECK(copy_one(src, &dst) == STG_E_INVALIDPOINTER, "high kernel slot");

    IStream_Release(src);
}

/* ------------------------------------------------------------------ 2. com_slots check_iunk dedup */

static HRESULT WINAPI mock_qi_noiface(IUnknown *self, REFIID riid, void **out)
{
    (void)self; (void)riid;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_addref(IUnknown *self) { (void)self; return 2; }
static ULONG WINAPI mock_release(IUnknown *self) { (void)self; return 1; }

static void test_com_slots_iunk_dedup(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx %#lx", (unsigned long)hr);

    IStream *stm = NULL;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(hr == S_OK && stm != NULL, "CreateStreamOnHGlobal %#lx", (unsigned long)hr);
    if (!stm) { CoUninitialize(); return; }

    void *nx = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx != NULL, "VirtualAlloc nx");
    if (!nx) { IStream_Release(stm); CoUninitialize(); return; }

    void *vtbl[3] = { (void *)mock_qi_noiface, (void *)mock_addref, (void *)mock_release };
    FakeObj unk = { vtbl };

    /* All 3 IUnknown slots valid -> passes tt_probe_com_slots(unk, {0}, true), reaches mock_qi_noiface -> E_NOINTERFACE */
    hr = CoMarshalInterface(stm, &IID_IUnknown, (IUnknown *)&unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    CHECK(hr == E_NOINTERFACE, "all valid: got %#lx", (unsigned long)hr);

    /* Slot 0 non-executable -> rejected with E_INVALIDARG */
    vtbl[0] = nx;
    hr = CoMarshalInterface(stm, &IID_IUnknown, (IUnknown *)&unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    CHECK(hr == E_INVALIDARG, "bad slot 0: got %#lx", (unsigned long)hr);
    vtbl[0] = (void *)mock_qi_noiface;

    /* Slot 1 non-executable -> rejected with E_INVALIDARG */
    vtbl[1] = nx;
    hr = CoMarshalInterface(stm, &IID_IUnknown, (IUnknown *)&unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    CHECK(hr == E_INVALIDARG, "bad slot 1: got %#lx", (unsigned long)hr);
    vtbl[1] = (void *)mock_addref;

    /* Slot 2 non-executable -> rejected with E_INVALIDARG */
    vtbl[2] = nx;
    hr = CoMarshalInterface(stm, &IID_IUnknown, (IUnknown *)&unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    CHECK(hr == E_INVALIDARG, "bad slot 2: got %#lx", (unsigned long)hr);
    vtbl[2] = (void *)mock_release;

    /* Guard page on slot 0 -> rejected without consuming guard */
    DWORD old = 0;
    CHECK(VirtualProtect(nx, 4096, PAGE_EXECUTE_READ | PAGE_GUARD, &old), "VP guard on nx");
    vtbl[0] = nx;
    hr = CoMarshalInterface(stm, &IID_IUnknown, (IUnknown *)&unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    CHECK(hr == E_INVALIDARG, "guard slot 0: got %#lx", (unsigned long)hr);
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    CHECK(VirtualQuery(nx, &mbi, sizeof(mbi)) == sizeof(mbi) && mbi.Protect == (PAGE_EXECUTE_READ | PAGE_GUARD),
          "slot 0 guard consumed: prot=%#lx", (unsigned long)mbi.Protect);

    /* Restored -> passes again */
    vtbl[0] = (void *)mock_qi_noiface;
    hr = CoMarshalInterface(stm, &IID_IUnknown, (IUnknown *)&unk, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    CHECK(hr == E_NOINTERFACE, "restored: got %#lx", (unsigned long)hr);

    VirtualFree(nx, 0, MEM_RELEASE);
    IStream_Release(stm);
    CoUninitialize();
}

/* ------------------------------------------------------------------ 3. Stream::membuf 128B small_buf */

static void check_stat_size(IStream *s, uint64_t want, const char *label)
{
    STATSTG st;
    memset(&st, 0xCC, sizeof(st));
    HRESULT hr = IStream_Stat(s, &st, STATFLAG_NONAME);
    CHECK(hr == S_OK, "%s Stat hr=%#lx", label, (unsigned long)hr);
    CHECK(st.type == STGTY_STREAM, "%s Stat type=%lu", label, (unsigned long)st.type);
    CHECK(st.cbSize.QuadPart == want, "%s Stat size=%llu want=%llu",
          label, (unsigned long long)st.cbSize.QuadPart, (unsigned long long)want);
}

static void test_membuf_small_buf(void)
{
    BYTE pat[512];
    BYTE buf[512];
    for (int i = 0; i < 512; i++) pat[i] = (BYTE)((i * 37 + 13) & 0xFF);

    /* 3a. Empty SHCreateMemStream -> <= 128B write (68B OBJREF size), Seek, Read, Stat */
    IStream *s = SHCreateMemStream(NULL, 0);
    CHECK(s != NULL, "SHCreateMemStream(NULL, 0)");
    if (!s) return;
    check_stat_size(s, 0, "empty");
    ULONG got = 99, put = 0;
    CHECK(IStream_Read(s, buf, 16, &got) == S_FALSE && got == 0, "empty read got=%lu", (unsigned long)got);
    CHECK(IStream_Write(s, pat, 68, &put) == S_OK && put == 68, "write 68B");
    check_stat_size(s, 68, "68B");
    LARGE_INTEGER z = { 0 };
    ULARGE_INTEGER np = { .QuadPart = 999 };
    CHECK(IStream_Seek(s, z, STREAM_SEEK_SET, &np) == S_OK && np.QuadPart == 0, "seek 0");
    memset(buf, 0, sizeof(buf));
    CHECK(IStream_Read(s, buf, 68, &got) == S_OK && got == 68, "read 68B");
    CHECK(memcmp(buf, pat, 68) == 0, "68B bytes match");
    CHECK(IStream_Read(s, buf, 1, &got) == S_FALSE && got == 0, "eof after 68B");
    IStream_Release(s);

    /* 3b. Exact 128B boundary -> 129B heap promotion -> 512B realloc -> shrink -> regrow */
    s = SHCreateMemStream(pat, 128);
    CHECK(s != NULL, "SHCreateMemStream 128");
    if (!s) return;
    check_stat_size(s, 128, "init 128");
    memset(buf, 0, sizeof(buf));
    CHECK(IStream_Read(s, buf, 128, &got) == S_OK && got == 128, "read 128");
    CHECK(memcmp(buf, pat, 128) == 0, "128B match");

    /* 128 -> 129B transition (small_buf -> malloc + memcpy) */
    CHECK(IStream_Write(s, pat + 128, 1, &put) == S_OK && put == 1, "write 129th byte");
    check_stat_size(s, 129, "129B");
    CHECK(IStream_Seek(s, z, STREAM_SEEK_SET, &np) == S_OK && np.QuadPart == 0, "seek 0 after 129");
    memset(buf, 0, sizeof(buf));
    CHECK(IStream_Read(s, buf, 129, &got) == S_OK && got == 129, "read 129");
    CHECK(memcmp(buf, pat, 129) == 0, "129B match");

    /* 129 -> 512B (heap realloc path) */
    CHECK(IStream_Write(s, pat + 129, 383, &put) == S_OK && put == 383, "write to 512B");
    check_stat_size(s, 512, "512B");
    CHECK(IStream_Seek(s, z, STREAM_SEEK_SET, NULL) == S_OK, "seek 0 512");
    memset(buf, 0, sizeof(buf));
    CHECK(IStream_Read(s, buf, 512, &got) == S_OK && got == 512, "read 512");
    CHECK(memcmp(buf, pat, 512) == 0, "512B match");

    /* Shrink heap buffer 512 -> 50 -> regrow 100 (tail zeroed) -> 0 -> write 64 */
    ULARGE_INTEGER sz50 = { .QuadPart = 50 }, sz100 = { .QuadPart = 100 }, sz0 = { .QuadPart = 0 };
    CHECK(IStream_SetSize(s, sz50) == S_OK, "shrink 512->50");
    check_stat_size(s, 50, "shrunk 50");
    CHECK(IStream_Seek(s, z, STREAM_SEEK_SET, NULL) == S_OK, "seek 0 shrunk");
    CHECK(IStream_Read(s, buf, 100, &got) == S_OK && got == 50, "read shrunk 50 got=%lu", (unsigned long)got);
    CHECK(memcmp(buf, pat, 50) == 0, "shrunk 50 match");

    CHECK(IStream_SetSize(s, sz100) == S_OK, "regrow 50->100");
    check_stat_size(s, 100, "regrow 100");
    CHECK(IStream_Seek(s, z, STREAM_SEEK_SET, NULL) == S_OK, "seek 0 regrow");
    memset(buf, 0xEE, sizeof(buf));
    CHECK(IStream_Read(s, buf, 100, &got) == S_OK && got == 100, "read regrow 100");
    CHECK(memcmp(buf, pat, 50) == 0, "regrow head match");
    int tail_zero = 1;
    for (int i = 50; i < 100; i++) if (buf[i] != 0) { tail_zero = 0; break; }
    CHECK(tail_zero, "regrow heap tail zeroed");

    CHECK(IStream_SetSize(s, sz0) == S_OK, "shrink to 0");
    check_stat_size(s, 0, "shrunk 0");
    CHECK(IStream_Seek(s, z, STREAM_SEEK_SET, NULL) == S_OK, "seek 0 after sz0");
    CHECK(IStream_Write(s, pat, 64, &put) == S_OK && put == 64, "write 64 after sz0");
    check_stat_size(s, 64, "64 after sz0");
    IStream_Release(s);

    /* 3c. Shrink & regrow WITHIN small_buf (<= 128B): stale bytes must be zeroed */
    s = SHCreateMemStream(pat, 100);
    CHECK(s != NULL, "SHCreateMemStream 100");
    if (!s) return;
    ULARGE_INTEGER sz40 = { .QuadPart = 40 }, sz80 = { .QuadPart = 80 };
    CHECK(IStream_SetSize(s, sz40) == S_OK, "small shrink 100->40");
    check_stat_size(s, 40, "small 40");
    CHECK(IStream_SetSize(s, sz80) == S_OK, "small regrow 40->80");
    check_stat_size(s, 80, "small 80");
    memset(buf, 0xEE, sizeof(buf));
    CHECK(IStream_Read(s, buf, 80, &got) == S_OK && got == 80, "read small 80");
    CHECK(memcmp(buf, pat, 40) == 0, "small head 40 match");
    tail_zero = 1;
    for (int i = 40; i < 80; i++) if (buf[i] != 0) { tail_zero = 0; break; }
    CHECK(tail_zero, "small_buf regrow tail zeroed");
    CHECK(IStream_SetSize(s, sz0) == S_OK, "small shrink to 0");
    check_stat_size(s, 0, "small 0");
    CHECK(IStream_Seek(s, z, STREAM_SEEK_SET, NULL) == S_OK, "small seek 0");
    CHECK(IStream_Write(s, pat, 128, &put) == S_OK && put == 128, "small write 128");
    check_stat_size(s, 128, "small 128");
    IStream_Release(s);

    /* 3d. Clone across small_buf and 128 -> 160B heap promotion */
    IStream *s1 = SHCreateMemStream(pat, 64), *s2 = NULL;
    CHECK(s1 != NULL, "SHCreateMemStream clone src");
    if (!s1) return;
    CHECK(IStream_Clone(s1, &s2) == S_OK && s2 != NULL, "Clone");
    if (s2) {
        LARGE_INTEGER off64 = { .QuadPart = 64 }, off128 = { .QuadPart = 128 };
        CHECK(IStream_Seek(s1, off64, STREAM_SEEK_SET, &np) == S_OK && np.QuadPart == 64, "s1 seek 64");
        CHECK(IStream_Write(s1, pat + 64, 36, &put) == S_OK && put == 36, "s1 write 36 -> 100");

        /* s2 at independent pos 0 sees all 100B in small_buf */
        memset(buf, 0, sizeof(buf));
        CHECK(IStream_Read(s2, buf, 100, &got) == S_OK && got == 100, "s2 read 100");
        CHECK(memcmp(buf, pat, 100) == 0, "s2 sees s1 small_buf write");

        /* s2 grows past 128B with zero gap [100..128) -> promotes small_buf to heap */
        CHECK(IStream_Seek(s2, off128, STREAM_SEEK_SET, &np) == S_OK && np.QuadPart == 128, "s2 seek 128");
        CHECK(IStream_Write(s2, pat + 128, 32, &put) == S_OK && put == 32, "s2 write 32 -> 160");
        check_stat_size(s1, 160, "s1 sees 160");

        /* s1 reads all 160B from promoted heap buffer */
        CHECK(IStream_Seek(s1, z, STREAM_SEEK_SET, NULL) == S_OK, "s1 seek 0");
        memset(buf, 0xEE, sizeof(buf));
        CHECK(IStream_Read(s1, buf, 160, &got) == S_OK && got == 160, "s1 read 160");
        CHECK(memcmp(buf, pat, 100) == 0, "s1 [0..100) match");
        int gap_zero = 1;
        for (int i = 100; i < 128; i++) if (buf[i] != 0) { gap_zero = 0; break; }
        CHECK(gap_zero, "s1 [100..128) gap zeroed");
        CHECK(memcmp(buf + 128, pat + 128, 32) == 0, "s1 [128..160) match");

        /* Release original while clone lives; clone still reads cleanly */
        IStream_Release(s1);
        s1 = NULL;
        CHECK(IStream_Seek(s2, z, STREAM_SEEK_SET, NULL) == S_OK, "s2 seek 0 after s1 release");
        memset(buf, 0, sizeof(buf));
        CHECK(IStream_Read(s2, buf, 160, &got) == S_OK && got == 160, "s2 read 160 after s1 release");
        CHECK(memcmp(buf, pat, 100) == 0 && memcmp(buf + 128, pat + 128, 32) == 0, "s2 intact after s1 release");
        IStream_Release(s2);
    }
    if (s1) IStream_Release(s1);

    /* 3e. CreateStreamOnHGlobal(NULL, TRUE) small_buf -> Clone -> GetHGlobalFromStream & > 4096B */
    IStream *hs = NULL, *hc = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &hs) == S_OK && hs != NULL, "CreateStreamOnHGlobal 1");
    if (hs) {
        CHECK(IStream_Write(hs, pat, 68, &put) == S_OK && put == 68, "hs write 68");
        CHECK(IStream_Clone(hs, &hc) == S_OK && hc != NULL, "hs clone");
        if (hc) {
            CHECK(IStream_Write(hc, pat + 68, 32, &put) == S_OK && put == 32, "hc write 32 -> 100");
            HGLOBAL hg = NULL, hg2 = NULL;
            /* Materializes small_buf -> HGLOBAL without freeing small_buf */
            CHECK(GetHGlobalFromStream(hs, &hg) == S_OK && hg != NULL, "GetHGlobalFromStream 1");
            if (hg) {
                CHECK(GlobalSize(hg) >= 100, "hg size %lu", (unsigned long)GlobalSize(hg));
                BYTE *p = (BYTE *)GlobalLock(hg);
                CHECK(p != NULL && memcmp(p, pat, 100) == 0, "hg 100B match");
                if (p) GlobalUnlock(hg);
            }
            CHECK(IStream_Write(hc, pat + 100, 100, &put) == S_OK && put == 100, "hc write 100 -> 200");
            CHECK(GetHGlobalFromStream(hc, &hg2) == S_OK && hg2 == hg, "GetHGlobalFromStream clone same handle");
            if (hg2) {
                BYTE *p = (BYTE *)GlobalLock(hg2);
                CHECK(p != NULL && memcmp(p, pat, 200) == 0, "hg 200B match");
                if (p) GlobalUnlock(hg2);
            }
            IStream_Release(hc);
        }
        IStream_Release(hs);
    }

    /* small_buf -> heap (200B <= 4096) -> GetHGlobalFromStream (frees heap) */
    IStream *hs2 = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &hs2) == S_OK && hs2 != NULL, "CreateStreamOnHGlobal 2");
    if (hs2) {
        CHECK(IStream_Write(hs2, pat, 64, &put) == S_OK && put == 64, "hs2 write 64");
        CHECK(IStream_Write(hs2, pat + 64, 136, &put) == S_OK && put == 136, "hs2 write 136 -> 200");
        HGLOBAL hg3 = NULL;
        CHECK(GetHGlobalFromStream(hs2, &hg3) == S_OK && hg3 != NULL, "GetHGlobalFromStream 2");
        if (hg3) {
            BYTE *p = (BYTE *)GlobalLock(hg3);
            CHECK(p != NULL && memcmp(p, pat, 200) == 0, "hg3 200B match");
            if (p) GlobalUnlock(hg3);
        }
        IStream_Release(hs2);
    }

    /* small_buf (64B) -> SetSize(5000) (> 4096 materializes HGLOBAL + realloc) */
    IStream *hs3 = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &hs3) == S_OK && hs3 != NULL, "CreateStreamOnHGlobal 3");
    if (hs3) {
        CHECK(IStream_Write(hs3, pat, 64, &put) == S_OK && put == 64, "hs3 write 64");
        ULARGE_INTEGER sz5000 = { .QuadPart = 5000 };
        CHECK(IStream_SetSize(hs3, sz5000) == S_OK, "hs3 SetSize 5000");
        check_stat_size(hs3, 5000, "hs3 5000");
        CHECK(IStream_Seek(hs3, z, STREAM_SEEK_SET, NULL) == S_OK, "hs3 seek 0");
        BYTE big[5000];
        memset(big, 0xEE, sizeof(big));
        CHECK(IStream_Read(hs3, big, 5000, &got) == S_OK && got == 5000, "hs3 read 5000");
        CHECK(memcmp(big, pat, 64) == 0, "hs3 head 64 match");
        int big_zero = 1;
        for (int i = 64; i < 5000; i++) if (big[i] != 0) { big_zero = 0; break; }
        CHECK(big_zero, "hs3 tail zeroed");
        IStream_Release(hs3);
    }
}

int main(void)
{
    test_code_callable_and_vq_cache();
    test_com_slots_iunk_dedup();
    test_membuf_small_buf();
    if (fails) {
        printf("TEST_COM_FAST_1440 FAILED (%ld)\n", fails);
        return 1;
    }
    printf("TEST_COM_FAST_1440 OK\n");
    return 0;
}
