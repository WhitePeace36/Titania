/* Regression test for Bug Hunt 69:
 *   - H69-AV-03: src/util/vm_probe.h PAGE_GUARD stack-growth continuation, no premature
 *                tt_vm_ws_materialize / COW materialization on failing probes, lazy export dir
 *   - H69-AV-02: zero-probe raw guest derefs & post-AddRef/post-alloc raw writes across
 *                dwrite_tables, dwrite, wgi, mf_ext, wmi, xaudio2_hrtf, winsqlite3,
 *                fwpuclnt, and p4_com_classes
 *   - H69-AV-04: post-probe live guest derefs (TOCTOU) in winmm_wave, ws2_32_dns, mapi32,
 *                proton_ntdll, t2embed, p4_tail_w4, and user32_shell_legacy_ext
 *   - H69-LIM-01 (overlapping files): unbounded guest strings in winsqlite3, proton_ntdll, p4_tail_w4
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <msacm.h>
#include <objbase.h>
#include <psapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef HRESULT (WINAPI *pfn_QI)(void *, const GUID *, void **);
typedef ULONG   (WINAPI *pfn_AddRef)(void *);
typedef ULONG   (WINAPI *pfn_Release)(void *);
typedef BOOL    (WINAPI *pfn_QueryWorkingSetEx)(HANDLE, PVOID, DWORD);
typedef BOOL    (WINAPI *pfn_EmptyWorkingSet)(HANDLE);

static void **vtbl_of(void *obj) { return *(void ***)obj; }
static HRESULT call_qi(void *obj, const GUID *iid, void **out) { return ((pfn_QI)vtbl_of(obj)[0])(obj, iid, out); }
static ULONG call_release(void *obj) { return ((pfn_Release)vtbl_of(obj)[2])(obj); }

static void *g_noaccess = NULL;
static void *g_readonly = NULL;
static pfn_QueryWorkingSetEx pQueryWorkingSetEx = NULL;
static pfn_EmptyWorkingSet pEmptyWorkingSet = NULL;

static int page_is_valid(void *addr)
{
    if (!pQueryWorkingSetEx) return -1;
    PSAPI_WORKING_SET_EX_INFORMATION info;
    memset(&info, 0, sizeof(info));
    info.VirtualAddress = addr;
    if (!pQueryWorkingSetEx(GetCurrentProcess(), &info, sizeof(info))) return -1;
    return info.VirtualAttributes.Valid ? 1 : 0;
}

/* ---- H69-AV-03: vm_probe.h stack guard growth, no premature WS/COW materialization ---- */
struct StackGuardCtx {
    volatile int ran;
    volatile int found_guard;
    volatile MMRESULT mr_write;
    volatile MMRESULT mr_read;
};

static DWORD WINAPI stack_guard_worker(LPVOID arg)
{
    struct StackGuardCtx *ctx = (struct StackGuardCtx *)arg;
    ctx->ran = 1;

    /* Walk down from current stack frame to locate the thread's real stack PAGE_GUARD page */
    volatile BYTE anchor = 0;
    uintptr_t cur = ((uintptr_t)&anchor) & ~(uintptr_t)4095u;
    BYTE *guard_page = NULL;
    for (int step = 0; step < 64; step++) {
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof(mbi));
        if (!VirtualQuery((LPCVOID)cur, &mbi, sizeof(mbi))) break;
        if (mbi.State == MEM_COMMIT && (mbi.Protect & PAGE_GUARD)) {
            guard_page = (BYTE *)mbi.BaseAddress;
            break;
        }
        if (cur < 4096u) break;
        cur -= 4096u;
    }
    if (!guard_page) return 0;
    ctx->found_guard = 1;

    /* Exercise tt_vm_buf_writable via acmStreamConvert (PCM 16->8 bit, zero audio hardware needed) */
    WAVEFORMATEX f16 = { WAVE_FORMAT_PCM, 1, 8000, 16000, 2, 16, 0 };
    WAVEFORMATEX f8  = { WAVE_FORMAT_PCM, 1, 8000,  8000, 1,  8, 0 };
    HACMSTREAM hs = NULL;
    if (acmStreamOpen(&hs, NULL, &f16, &f8, NULL, 0, 0, 0) == 0 && hs) {
        static BYTE src_pcm[4096];
        ACMSTREAMHEADER ah;
        memset(&ah, 0, sizeof(ah));
        ah.cbStruct = sizeof(ah);
        ah.pbSrc = src_pcm;
        ah.cbSrcLength = sizeof(src_pcm);
        /* Destination buffer starting inside the stack guard page and crossing into committed stack */
        ah.pbDst = guard_page + 2048;
        ah.cbDstLength = 4096;
        if (acmStreamPrepareHeader(hs, &ah, 0) == 0) {
            ctx->mr_write = acmStreamConvert(hs, &ah, 0);
            acmStreamUnprepareHeader(hs, &ah, 0);
        }
        acmStreamClose(hs, 0);
    }

    /* Locate the next lower stack guard page for tt_vm_buf_readable via waveOutWrite */
    BYTE *guard_page2 = NULL;
    cur = ((uintptr_t)guard_page) - 4096u;
    for (int step = 0; step < 32; step++) {
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof(mbi));
        if (!VirtualQuery((LPCVOID)cur, &mbi, sizeof(mbi))) break;
        if (mbi.State == MEM_COMMIT && (mbi.Protect & PAGE_GUARD)) {
            guard_page2 = (BYTE *)mbi.BaseAddress;
            break;
        }
        if (cur < 4096u) break;
        cur -= 4096u;
    }
    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof(wfx));
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 1;
    wfx.nSamplesPerSec = 44100;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 2;
    wfx.nAvgBytesPerSec = 88200;
    HWAVEOUT hwo = NULL;
    MMRESULT mr = waveOutOpen(&hwo, WAVE_MAPPER, &wfx, 0, 0, CALLBACK_NULL);
    if (mr == MMSYSERR_NOERROR && hwo && guard_page2) {
        WAVEHDR hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.lpData = (LPSTR)(guard_page2 + 2048);
        hdr.dwBufferLength = 4096;
        if (waveOutPrepareHeader(hwo, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR) {
            ctx->mr_read = waveOutWrite(hwo, &hdr, sizeof(hdr));
            waveOutReset(hwo);
            waveOutUnprepareHeader(hwo, &hdr, sizeof(hdr));
        }
        waveOutClose(hwo);
    }
    return 0;
}

static void test_h69_av03_vm_probe(void)
{
    /* 1. Stack PAGE_GUARD buffer growth via acmStreamConvert (writable) & waveOutWrite (readable) */
    struct StackGuardCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.mr_write = (MMRESULT)0xDEAD;
    ctx.mr_read = (MMRESULT)0xDEAD;
    HANDLE th = CreateThread(NULL, 512u * 1024u, stack_guard_worker, &ctx, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(th != NULL, "CreateThread stack_guard_worker");
    if (th) {
        WaitForSingleObject(th, 10000);
        CloseHandle(th);
    }
    CHECK(ctx.ran == 1 && ctx.found_guard == 1, "found stack guard page (ran=%d found=%d)", ctx.ran, ctx.found_guard);
    CHECK(ctx.mr_write == MMSYSERR_NOERROR, "acmStreamConvert on stack guard page mr=%u (expected 0)", (unsigned)ctx.mr_write);
    CHECK(ctx.mr_read == MMSYSERR_NOERROR, "waveOutWrite on stack guard page mr=%u (expected 0)", (unsigned)ctx.mr_read);

    /* 2. User PAGE_GUARD must still fail; failing probe must NOT prematurely materialize WS or COW */
    WAVEFORMATEX f16 = { WAVE_FORMAT_PCM, 1, 8000, 16000, 2, 16, 0 };
    WAVEFORMATEX f8  = { WAVE_FORMAT_PCM, 1, 8000,  8000, 1,  8, 0 };
    HACMSTREAM hs = NULL;
    MMRESULT mr = acmStreamOpen(&hs, NULL, &f16, &f8, NULL, 0, 0, 0);
    CHECK(mr == 0 && hs != NULL, "acmStreamOpen for vm_probe parity mr=%u", (unsigned)mr);
    if (mr == 0 && hs) {
        static BYTE src_pcm[16384];
        /* 2a. User PAGE_GUARD must fail MMSYSERR_INVALPARAM */
        BYTE *gp = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(gp != NULL, "VirtualAlloc user guard");
        if (gp) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect PAGE_GUARD");
            ACMSTREAMHEADER ah;
            memset(&ah, 0, sizeof(ah));
            ah.cbStruct = sizeof(ah);
            ah.pbSrc = src_pcm;
            ah.cbSrcLength = 4096;
            ah.pbDst = gp;
            ah.cbDstLength = 4096;
            CHECK(acmStreamPrepareHeader(hs, &ah, 0) == 0, "acmStreamPrepareHeader gp");
            CHECK(acmStreamConvert(hs, &ah, 0) == MMSYSERR_INVALPARAM, "user PAGE_GUARD fails acmStreamConvert");
            acmStreamUnprepareHeader(hs, &ah, 0);
            VirtualFree(gp, 0, MEM_RELEASE);
        }

        /* 2b. WS-evicted page 0 + PAGE_READONLY page 1: failing probe must keep page 0 Valid=0 */
        BYTE *wsbuf = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(wsbuf != NULL, "VirtualAlloc wsbuf");
        if (wsbuf) {
            wsbuf[0] = 0x42;
            wsbuf[4096] = 0x43;
            ACMSTREAMHEADER ah;
            memset(&ah, 0, sizeof(ah));
            ah.cbStruct = sizeof(ah);
            ah.pbSrc = src_pcm;
            ah.cbSrcLength = sizeof(src_pcm);
            ah.pbDst = wsbuf;
            ah.cbDstLength = 8192;
            CHECK(acmStreamPrepareHeader(hs, &ah, 0) == 0, "acmStreamPrepareHeader wsbuf");
            DWORD oldp = 0;
            CHECK(VirtualProtect(wsbuf + 4096, 4096, PAGE_READONLY, &oldp), "VirtualProtect page 1 RO");
            if (pEmptyWorkingSet) pEmptyWorkingSet(GetCurrentProcess());
            int v_before = page_is_valid(wsbuf);
            CHECK(acmStreamConvert(hs, &ah, 0) == MMSYSERR_INVALPARAM, "RW+RO fails acmStreamConvert");
            int v_after = page_is_valid(wsbuf);
            if (v_before == 0) {
                CHECK(v_after == 0, "failing vm_probe did NOT prematurely materialize WS page 0 (after=%d)", v_after);
            }
            acmStreamUnprepareHeader(hs, &ah, 0);
            VirtualFree(wsbuf, 0, MEM_RELEASE);
        }
        acmStreamClose(hs, 0);
    }

    /* 2c. H69-AV-04 winmm_wave bad WAVEHDR probes */
    WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 1, 44100, 88200, 2, 16, 0 };
    HWAVEOUT hwo = NULL;
    mr = waveOutOpen(&hwo, WAVE_MAPPER, &wfx, 0, 0, CALLBACK_NULL);
    CHECK(mr == MMSYSERR_NOERROR && hwo != NULL, "waveOutOpen for winmm_wave parity mr=%u", (unsigned)mr);
    if (mr == MMSYSERR_NOERROR && hwo) {
        CHECK(waveOutWrite(hwo, (LPWAVEHDR)g_noaccess, sizeof(WAVEHDR)) == MMSYSERR_INVALPARAM, "waveOutWrite noaccess hdr");
        CHECK(waveOutWrite(hwo, (LPWAVEHDR)g_readonly, sizeof(WAVEHDR)) == MMSYSERR_INVALPARAM, "waveOutWrite readonly hdr");
        CHECK(waveOutUnprepareHeader(hwo, (LPWAVEHDR)g_noaccess, sizeof(WAVEHDR)) == MMSYSERR_INVALPARAM, "waveOutUnprepareHeader noaccess hdr");
        WAVEHDR unprep;
        memset(&unprep, 0, sizeof(unprep));
        CHECK(waveOutWrite(hwo, &unprep, sizeof(unprep)) == WAVERR_UNPREPARED, "waveOutWrite unprepared");
        waveOutClose(hwo);
    }
    CHECK(waveInAddBuffer((HWAVEIN)(uintptr_t)0x1234, (LPWAVEHDR)g_noaccess, sizeof(WAVEHDR)) == MMSYSERR_INVALPARAM, "waveInAddBuffer noaccess hdr");
    CHECK(waveInAddBuffer((HWAVEIN)(uintptr_t)0x1234, (LPWAVEHDR)g_readonly, sizeof(WAVEHDR)) == MMSYSERR_INVALPARAM, "waveInAddBuffer readonly hdr");
    CHECK(waveInUnprepareHeader((HWAVEIN)(uintptr_t)0x1234, (LPWAVEHDR)g_noaccess, sizeof(WAVEHDR)) == MMSYSERR_INVALPARAM, "waveInUnprepareHeader noaccess hdr");
}

/* ---- H69-AV-02: DirectWrite FontFace::QI & GetUnicodeRanges ---- */
typedef HRESULT (WINAPI *pfn_DWriteCreateFactory)(int, const GUID *, void **);
typedef struct { UINT32 first, last; } DWRITE_UNICODE_RANGE_;

static void test_h69_av02_dwrite(void)
{
    static const GUID IID_IDWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
    static const GUID IID_IDWriteFont1 = { 0xacd16696, 0x8c14, 0x4f5d, { 0x87, 0x7e, 0xfe, 0x3f, 0xc1, 0xd3, 0x27, 0x38 } };
    static const GUID IID_IDWriteFontFace1 = { 0xa71efdb4, 0x9fdb, 0x4838, { 0xad, 0x90, 0xcf, 0xc3, 0xbe, 0x8c, 0x3d, 0xaf } };
    static const GUID IID_IDWriteFontFaceReference = { 0x5e7fa7ca, 0xdde3, 0x424c, { 0x89, 0xf0, 0x9f, 0xcd, 0x6f, 0xed, 0x58, 0xcd } };

    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "LoadLibrary dwrite.dll");
    if (!hdw) return;
    pfn_DWriteCreateFactory pCreate = (pfn_DWriteCreateFactory)(void *)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "GetProcAddress DWriteCreateFactory");
    if (!pCreate) return;

    void *fac = NULL;
    HRESULT hr = pCreate(0 /* SHARED */, &IID_IDWriteFactory, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "DWriteCreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    typedef HRESULT (WINAPI *pfn_GetSysCol)(void *, void **, BOOL);
    typedef UINT32  (WINAPI *pfn_GetCount)(void *);
    typedef HRESULT (WINAPI *pfn_GetObj)(void *, UINT32, void **);
    typedef HRESULT (WINAPI *pfn_CreateFF)(void *, void **);
    typedef HRESULT (WINAPI *pfn_GetUniRanges)(void *, UINT32, DWRITE_UNICODE_RANGE_ *, UINT32 *);

    void *col = NULL;
    hr = ((pfn_GetSysCol)vtbl_of(fac)[3])(fac, &col, FALSE);
    CHECK(SUCCEEDED(hr) && col != NULL, "GetSystemFontCollection hr=0x%08lx", (unsigned long)hr);
    if (col) {
        UINT32 nfam = ((pfn_GetCount)vtbl_of(col)[3])(col);
        CHECK(nfam > 0, "system font family count > 0");
        if (nfam > 0) {
            void *fam = NULL;
            hr = ((pfn_GetObj)vtbl_of(col)[4])(col, 0, &fam);
            if (SUCCEEDED(hr) && fam) {
                void *font = NULL;
                hr = ((pfn_GetObj)vtbl_of(fam)[5])(fam, 0, &font);
                if (SUCCEEDED(hr) && font) {
                    void *font1 = NULL;
                    if (SUCCEEDED(call_qi(font, &IID_IDWriteFont1, &font1)) && font1) {
                        /* Font1::GetUnicodeRanges bad count / bad ranges */
                        pfn_GetUniRanges pF1Ranges = (pfn_GetUniRanges)vtbl_of(font1)[16];
                        CHECK(pF1Ranges(font1, 0, NULL, (UINT32 *)g_noaccess) == E_INVALIDARG, "Font1::GetUnicodeRanges noaccess count");
                        CHECK(pF1Ranges(font1, 0, NULL, (UINT32 *)g_readonly) == E_INVALIDARG, "Font1::GetUnicodeRanges readonly count");
                        UINT32 cnt = 0;
                        CHECK(pF1Ranges(font1, 4, (DWRITE_UNICODE_RANGE_ *)g_noaccess, &cnt) == E_INVALIDARG, "Font1::GetUnicodeRanges noaccess ranges");
                        CHECK(pF1Ranges(font1, 4, (DWRITE_UNICODE_RANGE_ *)g_readonly, &cnt) == E_INVALIDARG, "Font1::GetUnicodeRanges readonly ranges");
                        call_release(font1);
                    }
                    void *ff = NULL;
                    hr = ((pfn_CreateFF)vtbl_of(font)[13])(font, &ff);
                    CHECK(SUCCEEDED(hr) && ff != NULL, "CreateFontFace hr=0x%08lx", (unsigned long)hr);
                    if (ff) {
                        /* FontFace::QueryInterface hostile out/iid */
                        void *tmp = NULL;
                        CHECK(call_qi(ff, &IID_IDWriteFontFaceReference, (void **)g_noaccess) == E_POINTER, "FontFace::QI noaccess out");
                        CHECK(call_qi(ff, &IID_IDWriteFontFaceReference, (void **)g_readonly) == E_POINTER, "FontFace::QI readonly out");
                        CHECK(call_qi(ff, (const GUID *)g_noaccess, &tmp) == E_POINTER, "FontFace::QI noaccess iid");
                        CHECK(SUCCEEDED(call_qi(ff, &IID_IDWriteFontFaceReference, &tmp)) && tmp != NULL, "FontFace::QI valid ref");
                        if (tmp) call_release(tmp);

                        void *ff1 = NULL;
                        if (SUCCEEDED(call_qi(ff, &IID_IDWriteFontFace1, &ff1)) && ff1) {
                            pfn_GetUniRanges pFF1Ranges = (pfn_GetUniRanges)vtbl_of(ff1)[21];
                            CHECK(pFF1Ranges(ff1, 0, NULL, (UINT32 *)g_noaccess) == E_INVALIDARG, "FontFace1::GetUnicodeRanges noaccess count");
                            CHECK(pFF1Ranges(ff1, 0, NULL, (UINT32 *)g_readonly) == E_INVALIDARG, "FontFace1::GetUnicodeRanges readonly count");
                            UINT32 cnt = 0;
                            CHECK(pFF1Ranges(ff1, 4, (DWRITE_UNICODE_RANGE_ *)g_noaccess, &cnt) == E_INVALIDARG, "FontFace1::GetUnicodeRanges noaccess ranges");
                            CHECK(pFF1Ranges(ff1, 4, (DWRITE_UNICODE_RANGE_ *)g_readonly, &cnt) == E_INVALIDARG, "FontFace1::GetUnicodeRanges readonly ranges");
                            HRESULT rhr = pFF1Ranges(ff1, 0, NULL, &cnt);
                            CHECK((rhr == (HRESULT)0x8007007Au || rhr == S_OK) && cnt > 0, "FontFace1::GetUnicodeRanges size query hr=0x%08lx cnt=%u", (unsigned long)rhr, cnt);
                            DWRITE_UNICODE_RANGE_ *buf = (DWRITE_UNICODE_RANGE_ *)calloc(cnt, sizeof(*buf));
                            if (buf) {
                                UINT32 got = 0;
                                CHECK(pFF1Ranges(ff1, cnt, buf, &got) == S_OK && got == cnt, "FontFace1::GetUnicodeRanges full copy");
                                free(buf);
                            }
                            call_release(ff1);
                        }
                        call_release(ff);
                    }
                    call_release(font);
                }
                call_release(fam);
            }
        }
        call_release(col);
    }
    call_release(fac);
}

/* ---- H69-AV-02: WGI Factory, View, Iterator hostile QI & getters ---- */
typedef struct HSTRING__ *HSTRING_;
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(LPCWSTR, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING_);
typedef HRESULT (WINAPI *pfn_RoGetActivationFactory)(HSTRING_, const GUID *, void **);

static void test_h69_av02_wgi(void)
{
    static const GUID IID_IActivationFactory = { 0x00000035, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    static const GUID IID_IGamepadStatics = { 0x8BBCE529, 0xD49C, 0x39E9, { 0x95, 0x60, 0xE4, 0x7D, 0xDE, 0x96, 0xB7, 0xC8 } };
    static const GUID IID_VV_Gamepad = { 0xEB97BB69, 0x09C9, 0x5A99, { 0x86, 0xB2, 0x3E, 0x36, 0x08, 0x52, 0x84, 0xD4 } };
    static const GUID IID_IT_Gamepad = { 0x47132BA0, 0x6B17, 0x5CD2, { 0xA8, 0xBD, 0xB5, 0xD3, 0x44, 0x3C, 0xCB, 0x13 } };
    static const GUID IID_IR_Gamepad = { 0x246737E8, 0x12BC, 0x5C64, { 0xAF, 0x52, 0x06, 0xDB, 0x4B, 0x13, 0xFA, 0x2F } };

    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL, "LoadLibrary combase.dll");
    if (!hcb) return;
    pfn_WindowsCreateString pWcs = (pfn_WindowsCreateString)(void *)GetProcAddress(hcb, "WindowsCreateString");
    pfn_WindowsDeleteString pWds = (pfn_WindowsDeleteString)(void *)GetProcAddress(hcb, "WindowsDeleteString");
    pfn_RoGetActivationFactory pRo = (pfn_RoGetActivationFactory)(void *)GetProcAddress(hcb, "RoGetActivationFactory");
    CHECK(pWcs && pWds && pRo, "resolve WinRT entry points");
    if (!pWcs || !pWds || !pRo) return;

    typedef HRESULT (WINAPI *pfn_ActInst)(void *, void **);
    typedef HRESULT (WINAPI *pfn_GetList)(void *, void **);
    typedef HRESULT (WINAPI *pfn_GetSize)(void *, UINT32 *);
    typedef HRESULT (WINAPI *pfn_IndexOf)(void *, void *, UINT32 *, BYTE *);
    typedef HRESULT (WINAPI *pfn_First)(void *, void **);
    typedef HRESULT (WINAPI *pfn_BoolOut)(void *, BYTE *);

    const WCHAR *cls_gp = L"Windows.Gaming.Input.Gamepad";
    HSTRING_ hs = NULL;
    if (SUCCEEDED(pWcs(cls_gp, (UINT32)wcslen(cls_gp), &hs))) {
        void *af = NULL;
        if (SUCCEEDED(pRo(hs, &IID_IActivationFactory, &af)) && af) {
            pfn_ActInst pAct = (pfn_ActInst)vtbl_of(af)[6];
            CHECK(pAct(af, (void **)g_noaccess) == E_POINTER, "WGI Factory::ActivateInstance noaccess");
            CHECK(pAct(af, (void **)g_readonly) == E_POINTER, "WGI Factory::ActivateInstance readonly");
            CHECK(pAct(af, NULL) == E_NOTIMPL, "WGI Factory::ActivateInstance NULL");
            call_release(af);
        }
        void *stat = NULL;
        if (SUCCEEDED(pRo(hs, &IID_IGamepadStatics, &stat)) && stat) {
            void *view = NULL;
            HRESULT hr = ((pfn_GetList)vtbl_of(stat)[10])(stat, &view);
            CHECK(SUCCEEDED(hr) && view != NULL, "IGamepadStatics::get_Gamepads hr=0x%08lx", (unsigned long)hr);
            if (view) {
                void *tmp = NULL;
                CHECK(call_qi(view, &IID_VV_Gamepad, (void **)g_noaccess) == E_POINTER, "View::QI noaccess out");
                CHECK(call_qi(view, &IID_VV_Gamepad, (void **)g_readonly) == E_POINTER, "View::QI readonly out");
                CHECK(call_qi(view, (const GUID *)g_noaccess, &tmp) == E_POINTER, "View::QI noaccess iid");
                CHECK(((pfn_GetSize)vtbl_of(view)[7])(view, (UINT32 *)g_noaccess) == E_POINTER, "View::get_Size noaccess");
                CHECK(((pfn_GetSize)vtbl_of(view)[7])(view, (UINT32 *)g_readonly) == E_POINTER, "View::get_Size readonly");
                UINT32 idx = 0; BYTE fnd = 0;
                CHECK(((pfn_IndexOf)vtbl_of(view)[8])(view, NULL, (UINT32 *)g_noaccess, &fnd) == E_POINTER, "View::IndexOf noaccess i");
                CHECK(((pfn_IndexOf)vtbl_of(view)[8])(view, NULL, &idx, (BYTE *)g_readonly) == E_POINTER, "View::IndexOf readonly found");

                void *iterable = NULL;
                if (SUCCEEDED(call_qi(view, &IID_IT_Gamepad, &iterable)) && iterable) {
                    void *iter = NULL;
                    if (SUCCEEDED(((pfn_First)vtbl_of(iterable)[6])(iterable, &iter)) && iter) {
                        CHECK(call_qi(iter, &IID_IR_Gamepad, (void **)g_noaccess) == E_POINTER, "Iterator::QI noaccess out");
                        CHECK(call_qi(iter, &IID_IR_Gamepad, (void **)g_readonly) == E_POINTER, "Iterator::QI readonly out");
                        CHECK(call_qi(iter, (const GUID *)g_noaccess, &tmp) == E_POINTER, "Iterator::QI noaccess iid");
                        CHECK(((pfn_BoolOut)vtbl_of(iter)[7])(iter, (BYTE *)g_noaccess) == E_POINTER, "Iterator::get_HasCurrent noaccess");
                        CHECK(((pfn_BoolOut)vtbl_of(iter)[8])(iter, (BYTE *)g_readonly) == E_POINTER, "Iterator::MoveNext readonly");
                        call_release(iter);
                    }
                    call_release(iterable);
                }
                call_release(view);
            }
            call_release(stat);
        }
        pWds(hs);
    }

    const WCHAR *cls_fm = L"Windows.Gaming.Input.Custom.GameControllerFactoryManager";
    hs = NULL;
    if (SUCCEEDED(pWcs(cls_fm, (UINT32)wcslen(cls_fm), &hs))) {
        void *fm = NULL;
        if (SUCCEEDED(pRo(hs, &IID_IActivationFactory, &fm)) && fm) {
            pfn_ActInst pAct = (pfn_ActInst)vtbl_of(fm)[6];
            CHECK(pAct(fm, (void **)g_noaccess) == E_POINTER, "WGI FactoryMgr::ActivateInstance noaccess");
            CHECK(pAct(fm, (void **)g_readonly) == E_POINTER, "WGI FactoryMgr::ActivateInstance readonly");
            call_release(fm);
        }
        pWds(hs);
    }
}

/* ---- H69-AV-02: mf_ext, wmi, xaudio2_hrtf, p4_com_classes ---- */
static void test_h69_av02_com_classes(void)
{
    /* 1. mf_ext: TranscodeSinkActivate::QueryInterface */
    static const GUID IID_IMFTranscodeSinkInfoProvider = { 0x8cffcd2e, 0x5a03, 0x4a3a, { 0xaf, 0xf7, 0xed, 0xcd, 0x10, 0x7c, 0x62, 0x0e } };
    HMODULE hmf = LoadLibraryA("mf.dll");
    if (hmf) {
        typedef HRESULT (WINAPI *pfn_MFCreateTSA)(void **);
        pfn_MFCreateTSA pTsa = (pfn_MFCreateTSA)(void *)GetProcAddress(hmf, "MFCreateTranscodeSinkActivate");
        CHECK(pTsa != NULL, "GetProcAddress MFCreateTranscodeSinkActivate");
        if (pTsa) {
            void *tsa = NULL;
            HRESULT hr = pTsa(&tsa);
            CHECK(SUCCEEDED(hr) && tsa != NULL, "MFCreateTranscodeSinkActivate hr=0x%08lx", (unsigned long)hr);
            if (tsa) {
                void *tmp = NULL;
                CHECK(call_qi(tsa, &IID_IMFTranscodeSinkInfoProvider, (void **)g_noaccess) == E_POINTER, "TSA::QI noaccess out");
                CHECK(call_qi(tsa, &IID_IMFTranscodeSinkInfoProvider, (void **)g_readonly) == E_POINTER, "TSA::QI readonly out");
                CHECK(call_qi(tsa, (const GUID *)g_noaccess, &tmp) == E_POINTER, "TSA::QI noaccess iid");
                CHECK(SUCCEEDED(call_qi(tsa, &IID_IMFTranscodeSinkInfoProvider, &tmp)) && tmp != NULL, "TSA::QI valid info");
                if (tmp) call_release(tmp);
                call_release(tsa);
            }
        }
    }

    /* 2. wmi: Refresher::QueryInterface */
    static const GUID CLSID_WbemRefresher = { 0xc71566f2, 0x561e, 0x11d1, { 0xad, 0x87, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } };
    static const GUID IID_IWbemRefresher = { 0x49353c99, 0x516b, 0x11d1, { 0xae, 0xa6, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20 } };
    static const GUID IID_IWbemConfigureRefresher = { 0x49353c92, 0x516b, 0x11d1, { 0xae, 0xa6, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20 } };
    void *ref = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemRefresher, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemRefresher, &ref);
    CHECK(SUCCEEDED(hr) && ref != NULL, "CoCreateInstance WbemRefresher hr=0x%08lx", (unsigned long)hr);
    if (ref) {
        void *tmp = NULL;
        CHECK(call_qi(ref, &IID_IWbemConfigureRefresher, (void **)g_noaccess) == E_POINTER, "Refresher::QI noaccess out");
        CHECK(call_qi(ref, &IID_IWbemConfigureRefresher, (void **)g_readonly) == E_POINTER, "Refresher::QI readonly out");
        CHECK(call_qi(ref, (const GUID *)g_noaccess, &tmp) == E_POINTER, "Refresher::QI noaccess iid");
        CHECK(SUCCEEDED(call_qi(ref, &IID_IWbemConfigureRefresher, &tmp)) && tmp != NULL, "Refresher::QI valid cfg");
        if (tmp) call_release(tmp);
        call_release(ref);
    }

    /* 3. xaudio2_hrtf: HrtfApo & HrtfParams QueryInterface */
    static const GUID IID_IXAPOHrtfParameters = { 0x15b3cd66, 0xe9de, 0x4464, { 0xb6, 0xe6, 0x2b, 0xc3, 0xcf, 0x63, 0xd4, 0x55 } };
    HMODULE hhrtf = LoadLibraryA("hrtfapo.dll");
    if (hhrtf) {
        typedef HRESULT (WINAPI *pfn_CreateHrtfApo)(const void *, void **);
        pfn_CreateHrtfApo pHrtf = (pfn_CreateHrtfApo)(void *)GetProcAddress(hhrtf, "CreateHrtfApo");
        CHECK(pHrtf != NULL, "GetProcAddress CreateHrtfApo");
        if (pHrtf) {
            void *apo = NULL;
            hr = pHrtf(NULL, &apo);
            CHECK(SUCCEEDED(hr) && apo != NULL, "CreateHrtfApo hr=0x%08lx", (unsigned long)hr);
            if (apo) {
                void *tmp = NULL;
                CHECK(call_qi(apo, (const GUID *)g_noaccess, &tmp) == E_POINTER, "HrtfApo::QI noaccess iid");
                void *params = NULL;
                CHECK(SUCCEEDED(call_qi(apo, &IID_IXAPOHrtfParameters, &params)) && params != NULL, "HrtfApo::QI params");
                if (params) {
                    CHECK(call_qi(params, &IID_IXAPOHrtfParameters, (void **)g_noaccess) == E_POINTER, "HrtfParams::QI noaccess out");
                    CHECK(call_qi(params, &IID_IXAPOHrtfParameters, (void **)g_readonly) == E_POINTER, "HrtfParams::QI readonly out");
                    CHECK(call_qi(params, (const GUID *)g_noaccess, &tmp) == E_POINTER, "HrtfParams::QI noaccess iid");
                    call_release(params);
                }
                call_release(apo);
            }
        }
    }

    /* 4. p4_com_classes: SpDataKeyObj::CreateKey / OpenKey / GetStringValue / GetDWORD */
    static const GUID CLSID_SpDataKey = { 0xD9F6EE60, 0x58C9, 0x458B, { 0x88, 0xE1, 0x2F, 0x90, 0x8F, 0xD7, 0xF8, 0x7C } };
    static const GUID IID_ISpRegDataKey = { 0x92A66E2B, 0xC830, 0x4149, { 0x83, 0xDF, 0x6F, 0xC2, 0xBA, 0x1E, 0x7A, 0x5B } };
    void *dk = NULL;
    hr = CoCreateInstance(&CLSID_SpDataKey, NULL, CLSCTX_INPROC_SERVER, &IID_ISpRegDataKey, &dk);
    CHECK(SUCCEEDED(hr) && dk != NULL, "CoCreateInstance SpDataKey hr=0x%08lx", (unsigned long)hr);
    if (dk) {
        typedef HRESULT (WINAPI *pfn_SetStr)(void *, const WCHAR *, const WCHAR *);
        typedef HRESULT (WINAPI *pfn_GetStr)(void *, const WCHAR *, WCHAR **);
        typedef HRESULT (WINAPI *pfn_SetDw)(void *, const WCHAR *, DWORD);
        typedef HRESULT (WINAPI *pfn_GetDw)(void *, const WCHAR *, DWORD *);
        typedef HRESULT (WINAPI *pfn_SubKey)(void *, const WCHAR *, void **);
        typedef HRESULT (WINAPI *pfn_SetKey)(void *, HKEY, BOOL);
        HKEY hk = NULL;
        LONG rerr = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH69SpDataKey", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
        CHECK(rerr == 0 && hk != NULL, "RegCreateKeyExW SpDataKey");
        if (rerr == 0 && hk) {
            CHECK(SUCCEEDED(((pfn_SetKey)vtbl_of(dk)[15])(dk, hk, FALSE)), "ISpRegDataKey::SetKey");
            CHECK(((pfn_SubKey)vtbl_of(dk)[10])(dk, L"sub1", (void **)g_noaccess) == E_POINTER, "SpDataKey::CreateKey noaccess");
            CHECK(((pfn_SubKey)vtbl_of(dk)[10])(dk, L"sub1", (void **)g_readonly) == E_POINTER, "SpDataKey::CreateKey readonly");
            void *sub = NULL;
            CHECK(SUCCEEDED(((pfn_SubKey)vtbl_of(dk)[10])(dk, L"sub1", &sub)) && sub != NULL, "SpDataKey::CreateKey valid");
            if (sub) {
                CHECK(SUCCEEDED(((pfn_SetStr)vtbl_of(sub)[5])(sub, L"k", L"val")), "SpDataKey::SetStringValue");
                CHECK(((pfn_GetStr)vtbl_of(sub)[6])(sub, L"k", (WCHAR **)g_readonly) == E_POINTER, "SpDataKey::GetStringValue readonly");
                CHECK(SUCCEEDED(((pfn_SetDw)vtbl_of(sub)[7])(sub, L"d", 123u)), "SpDataKey::SetDWORD");
                CHECK(((pfn_GetDw)vtbl_of(sub)[8])(sub, L"d", (DWORD *)g_readonly) == E_POINTER, "SpDataKey::GetDWORD readonly");
                DWORD dv = 0;
                CHECK(SUCCEEDED(((pfn_GetDw)vtbl_of(sub)[8])(sub, L"d", &dv)) && dv == 123u, "SpDataKey::GetDWORD valid");
                call_release(sub);
            }
            RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH69SpDataKey");
        }
        call_release(dk);
    }
}

/* ---- H69-AV-02 & H69-LIM-01: winsqlite3 & fwpuclnt ---- */
static void WINAPI dummy_fwp_cb(void *ctx, const void *ch) { (void)ctx; (void)ch; }

static void test_h69_av02_sqlite_fwp(void)
{
    /* 1. winsqlite3: sqlite3_win32_set_directory8/16 bad ptr + >65536 path */
    HMODULE hsq = LoadLibraryA("winsqlite3.dll");
    CHECK(hsq != NULL, "LoadLibrary winsqlite3.dll");
    if (hsq) {
        typedef int (WINAPI *pfn_SetDir8)(DWORD, const char *);
        typedef int (WINAPI *pfn_SetDir16)(DWORD, const void *);
        pfn_SetDir8 pSet8 = (pfn_SetDir8)(void *)GetProcAddress(hsq, "sqlite3_win32_set_directory8");
        pfn_SetDir16 pSet16 = (pfn_SetDir16)(void *)GetProcAddress(hsq, "sqlite3_win32_set_directory16");
        CHECK(pSet8 != NULL && pSet16 != NULL, "resolve sqlite3_win32_set_directory8/16");
        if (pSet8) {
            CHECK(pSet8(2, (const char *)g_noaccess) == 1 /* SQLITE_ERROR */, "sqlite3_win32_set_directory8 noaccess");
            /* H69-LIM-01: >65536 byte string must succeed */
            size_t big_n = 70000;
            char *big = (char *)malloc(big_n + 4);
            if (big) {
                memcpy(big, "C:\\", 3);
                memset(big + 3, 'a', big_n - 3);
                big[big_n] = 0;
                CHECK(pSet8(2, big) == 0 /* SQLITE_OK */, "sqlite3_win32_set_directory8 70KB string");
                CHECK(pSet8(2, NULL) == 0, "sqlite3_win32_set_directory8 reset NULL");
                free(big);
            }
        }
        if (pSet16) {
            CHECK(pSet16(2, g_noaccess) == 1 /* SQLITE_ERROR */, "sqlite3_win32_set_directory16 noaccess");
        }
    }

    /* 2. fwpuclnt: FwpmProviderSubscribeChanges0 bad changeHandle */
    HMODULE hfwp = LoadLibraryA("fwpuclnt.dll");
    CHECK(hfwp != NULL, "LoadLibrary fwpuclnt.dll");
    if (hfwp) {
        typedef DWORD (WINAPI *pfn_Open)(const WCHAR *, UINT32, void *, const void *, HANDLE *);
        typedef DWORD (WINAPI *pfn_Close)(HANDLE);
        typedef DWORD (WINAPI *pfn_Sub)(HANDLE, const void *, void *, void *, HANDLE *);
        typedef DWORD (WINAPI *pfn_Unsub)(HANDLE, HANDLE);
        pfn_Open pOpen = (pfn_Open)(void *)GetProcAddress(hfwp, "FwpmEngineOpen0");
        pfn_Close pClose = (pfn_Close)(void *)GetProcAddress(hfwp, "FwpmEngineClose0");
        pfn_Sub pSub = (pfn_Sub)(void *)GetProcAddress(hfwp, "FwpmProviderSubscribeChanges0");
        pfn_Unsub pUnsub = (pfn_Unsub)(void *)GetProcAddress(hfwp, "FwpmProviderUnsubscribeChanges0");
        if (pOpen && pClose && pSub && pUnsub) {
            HANDLE eng = NULL;
            DWORD err = pOpen(NULL, 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL, &eng);
            CHECK(err == 0 && eng != NULL, "FwpmEngineOpen0 err=0x%08lx", (unsigned long)err);
            if (err == 0 && eng) {
                struct { void *enumTemplate; UINT32 flags; GUID sessionKey; } sub_req;
                memset(&sub_req, 0, sizeof(sub_req));
                sub_req.flags = 1; /* NOTIFY_ON_ADD */
                CHECK(pSub(eng, &sub_req, (void *)dummy_fwp_cb, NULL, (HANDLE *)g_noaccess) == 0x80320035u, "FwpmProviderSubscribeChanges0 noaccess");
                CHECK(pSub(eng, &sub_req, (void *)dummy_fwp_cb, NULL, (HANDLE *)g_readonly) == 0x80320035u, "FwpmProviderSubscribeChanges0 readonly");
                HANDLE ch = NULL;
                CHECK(pSub(eng, &sub_req, (void *)dummy_fwp_cb, NULL, &ch) == 0 && ch != NULL, "FwpmProviderSubscribeChanges0 valid");
                if (ch) CHECK(pUnsub(eng, ch) == 0, "FwpmProviderUnsubscribeChanges0");
                pClose(eng);
            }
        }
    }
}

/* ---- H69-AV-04 & H69-LIM-01: ws2_32_dns, mapi32, proton_ntdll, p4_tail_w4, user32_shell_legacy_ext ---- */
static void test_h69_av04_toctou_and_lim(void)
{
    /* 1. ws2_32_dns */
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    CHECK(inet_addr((const char *)g_noaccess) == INADDR_NONE && WSAGetLastError() == WSAEFAULT, "inet_addr noaccess");
    CHECK(inet_addr(" ") == 0, "inet_addr lone space == 0");
    CHECK(inet_addr("1.2.3.4") == htonl(0x01020304u), "inet_addr 1.2.3.4");
    HMODULE hws = GetModuleHandleA("ws2_32.dll");
    if (hws) {
        typedef INT (WINAPI *pfn_inet_pton)(INT, PCSTR, PVOID);
        pfn_inet_pton pPton = (pfn_inet_pton)(void *)GetProcAddress(hws, "inet_pton");
        if (pPton) {
            struct in_addr in;
            CHECK(pPton(AF_INET, (PCSTR)g_noaccess, &in) == -1 && WSAGetLastError() == WSAEFAULT, "inet_pton noaccess src");
            CHECK(pPton(AF_INET, "1.2.3.4", g_readonly) == -1 && WSAGetLastError() == WSAEFAULT, "inet_pton readonly dst");
            CHECK(pPton(AF_INET, "1.2.3.4", &in) == 1 && in.s_addr == htonl(0x01020304u), "inet_pton valid");
        }
        char buf[MAXGETHOSTSTRUCT];
        CHECK(WSAAsyncGetServByName(NULL, WM_USER, (const char *)g_noaccess, "tcp", buf, sizeof(buf)) == NULL && WSAGetLastError() == WSAEFAULT,
              "WSAAsyncGetServByName noaccess");
        CHECK(WSAAsyncGetServByPort(NULL, WM_USER, htons(80), (const char *)g_noaccess, buf, sizeof(buf)) == NULL && WSAGetLastError() == WSAEFAULT,
              "WSAAsyncGetServByPort noaccess");
        CHECK(WSAAsyncGetProtoByName(NULL, WM_USER, (const char *)g_noaccess, buf, sizeof(buf)) == NULL && WSAGetLastError() == WSAEFAULT,
              "WSAAsyncGetProtoByName noaccess");
    }
    WSACleanup();

    /* 2. mapi32: FBinFromHex */
    HMODULE hmapi = LoadLibraryA("mapi32.dll");
    if (hmapi) {
        typedef BOOL (WINAPI *pfn_FBinFromHex)(LPSTR, BYTE *);
        pfn_FBinFromHex pHex = (pfn_FBinFromHex)(void *)GetProcAddress(hmapi, "FBinFromHex");
        if (pHex) {
            BYTE out[8] = { 0 };
            CHECK(pHex((LPSTR)g_noaccess, out) == FALSE, "FBinFromHex noaccess src");
            CHECK(pHex("4142", (BYTE *)g_readonly) == FALSE, "FBinFromHex readonly dst");
            CHECK(pHex("4142", out) == TRUE && out[0] == 0x41 && out[1] == 0x42, "FBinFromHex valid");
        }
    }

    /* 3. proton_ntdll: __wine_set_unix_env bad ptr + >131072 value */
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    if (hnt) {
        typedef LONG (WINAPI *pfn_SetUnixEnv)(const char *, const char *);
        typedef LONG (WINAPI *pfn_GetUnixEnv)(const char *, char *, unsigned int);
        pfn_SetUnixEnv pSetEnv = (pfn_SetUnixEnv)(void *)GetProcAddress(hnt, "__wine_set_unix_env");
        pfn_GetUnixEnv pGetEnv = (pfn_GetUnixEnv)(void *)GetProcAddress(hnt, "__wine_get_unix_env");
        CHECK(pSetEnv != NULL && pGetEnv != NULL, "resolve __wine_set/get_unix_env");
        if (pSetEnv && pGetEnv) {
            CHECK(pSetEnv((const char *)g_noaccess, "x") == (LONG)0xC0000005u, "__wine_set_unix_env noaccess name");
            CHECK(pSetEnv("TT_H69_BADVAL", (const char *)g_noaccess) == (LONG)0xC0000005u, "__wine_set_unix_env noaccess val");
            CHECK(pGetEnv((const char *)g_noaccess, (char *)g_readonly, 16) == (LONG)0xC0000005u, "__wine_get_unix_env noaccess name");
            size_t big_n = 140000;
            char *big = (char *)malloc(big_n + 1);
            char *rbuf = (char *)malloc(big_n + 16);
            if (big && rbuf) {
                memset(big, 'Z', big_n);
                big[big_n] = 0;
                CHECK(pSetEnv("TT_H69_LONG_ENV", big) == 0, "__wine_set_unix_env 140KB val");
                LONG st = pGetEnv("TT_H69_LONG_ENV", rbuf, (unsigned int)(big_n + 16));
                CHECK(st == 0 && strlen(rbuf) == big_n && rbuf[0] == 'Z' && rbuf[big_n - 1] == 'Z',
                      "__wine_get_unix_env st=0x%08lx len=%u", (unsigned long)st, (unsigned)strlen(rbuf));
                CHECK(pSetEnv("TT_H69_LONG_ENV", NULL) == 0, "__wine_set_unix_env unset");
            }
            free(big);
            free(rbuf);
        }
        /* wine_nt_to_unix_file_name fault-safe size/name probes + valid round-trip */
        typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
        typedef struct { ULONG Length; HANDLE RootDirectory; UNICODE_STRING_ *ObjectName; ULONG Attributes; void *SD, *SQOS; } OBJECT_ATTRIBUTES_;
        typedef LONG (WINAPI *pfn_NtToUnix)(const OBJECT_ATTRIBUTES_ *, char *, ULONG *, UINT);
        pfn_NtToUnix pNtToUnix = (pfn_NtToUnix)(void *)GetProcAddress(hnt, "wine_nt_to_unix_file_name");
        if (pNtToUnix) {
            WCHAR wpath[] = L"\\??\\C:\\Windows";
            UNICODE_STRING_ us = { (USHORT)(wcslen(wpath) * sizeof(WCHAR)), (USHORT)((wcslen(wpath) + 1) * sizeof(WCHAR)), wpath };
            OBJECT_ATTRIBUTES_ oa;
            memset(&oa, 0, sizeof(oa));
            oa.Length = sizeof(oa);
            oa.ObjectName = &us;
            char ubuf[512];
            ULONG sz = sizeof(ubuf);
            CHECK(pNtToUnix(&oa, ubuf, (ULONG *)g_readonly, 1) == (LONG)0xC0000005u, "wine_nt_to_unix_file_name readonly size");
            CHECK(pNtToUnix(&oa, (char *)g_readonly, &sz, 1) == (LONG)0xC0000005u, "wine_nt_to_unix_file_name readonly name");
            sz = sizeof(ubuf);
            LONG ust = pNtToUnix(&oa, ubuf, &sz, 1);
            CHECK((ust == 0 || ust == (LONG)0xC000000Fu) && sz > 1, "wine_nt_to_unix_file_name valid st=0x%08lx sz=%lu", (unsigned long)ust, (unsigned long)sz);
        }
    }

    /* 4. p4_tail_w4 (inetcomm.dll): MimeOleUnEscapeStringInPlace bad ptr, RO, and >65536 string */
    HMODULE hic = LoadLibraryA("inetcomm.dll");
    if (hic) {
        typedef HRESULT (WINAPI *pfn_UnEsc)(LPSTR);
        pfn_UnEsc pUnEsc = (pfn_UnEsc)(void *)GetProcAddress(hic, "MimeOleUnEscapeStringInPlace");
        CHECK(pUnEsc != NULL, "GetProcAddress MimeOleUnEscapeStringInPlace");
        if (pUnEsc) {
            CHECK(pUnEsc((LPSTR)g_noaccess) == E_INVALIDARG, "MimeOleUnEscapeStringInPlace noaccess");
            CHECK(pUnEsc((LPSTR)g_readonly) == E_INVALIDARG, "MimeOleUnEscapeStringInPlace readonly");
            size_t big_n = 70000;
            char *big = (char *)malloc(big_n + 16);
            if (big) {
                big[0] = '\\'; big[1] = 'X';
                memset(big + 2, 'b', big_n);
                big[big_n + 2] = '\\'; big[big_n + 3] = 'Y';
                big[big_n + 4] = 0;
                CHECK(pUnEsc(big) == S_OK, "MimeOleUnEscapeStringInPlace 70KB string");
                CHECK(big[0] == 'X' && big[big_n + 1] == 'Y' && big[big_n + 2] == 0, "MimeOleUnEscapeStringInPlace unescaped content");
                free(big);
            }
        }
    }

    /* 5. user32_shell_legacy_ext: EnumDisplayDeviceModesA/W bad ptr */
    HMODULE hu32 = GetModuleHandleA("user32.dll");
    if (hu32) {
        typedef BOOL (WINAPI *pfn_EnumA)(LPCSTR, DWORD, DEVMODEA *);
        typedef BOOL (WINAPI *pfn_EnumW)(LPCWSTR, DWORD, DEVMODEW *);
        pfn_EnumA pEA = (pfn_EnumA)(void *)GetProcAddress(hu32, "EnumDisplayDeviceModesA");
        pfn_EnumW pEW = (pfn_EnumW)(void *)GetProcAddress(hu32, "EnumDisplayDeviceModesW");
        if (pEA) {
            DEVMODEA dm;
            memset(&dm, 0, sizeof(dm));
            CHECK(!pEA((LPCSTR)g_noaccess, 0, &dm) && GetLastError() == ERROR_NOACCESS, "EnumDisplayDeviceModesA noaccess name");
            CHECK(!pEA(NULL, 0, (DEVMODEA *)g_readonly) && GetLastError() == ERROR_NOACCESS, "EnumDisplayDeviceModesA readonly dm");
        }
        if (pEW) {
            DEVMODEW dm;
            memset(&dm, 0, sizeof(dm));
            CHECK(!pEW((LPCWSTR)g_noaccess, 0, &dm) && GetLastError() == ERROR_NOACCESS, "EnumDisplayDeviceModesW noaccess name");
            CHECK(!pEW(NULL, 0, (DEVMODEW *)g_readonly) && GetLastError() == ERROR_NOACCESS, "EnumDisplayDeviceModesW readonly dm");
        }
    }
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    g_readonly = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(g_noaccess != NULL && g_readonly != NULL, "VirtualAlloc hostile pages");
    if (g_readonly) {
        strcpy((char *)g_readonly, "readonly\\test");
        DWORD oldp = 0;
        CHECK(VirtualProtect(g_readonly, 4096, PAGE_READONLY, &oldp), "VirtualProtect g_readonly");
    }

    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    HMODULE hps = LoadLibraryA("psapi.dll");
    if (hk32) {
        pQueryWorkingSetEx = (pfn_QueryWorkingSetEx)(void *)GetProcAddress(hk32, "K32QueryWorkingSetEx");
        pEmptyWorkingSet = (pfn_EmptyWorkingSet)(void *)GetProcAddress(hk32, "K32EmptyWorkingSet");
    }
    if (!pQueryWorkingSetEx && hps) pQueryWorkingSetEx = (pfn_QueryWorkingSetEx)(void *)GetProcAddress(hps, "QueryWorkingSetEx");
    if (!pEmptyWorkingSet && hps) pEmptyWorkingSet = (pfn_EmptyWorkingSet)(void *)GetProcAddress(hps, "EmptyWorkingSet");

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_h69_av03_vm_probe();
    test_h69_av02_dwrite();
    test_h69_av02_wgi();
    test_h69_av02_com_classes();
    test_h69_av02_sqlite_fwp();
    test_h69_av04_toctou_and_lim();

    CoUninitialize();
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (g_readonly) VirtualFree(g_readonly, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H69_P0_AV_VMPROBE_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H69_P0_AV_VMPROBE_1440 OK\n");
    return 0;
}
