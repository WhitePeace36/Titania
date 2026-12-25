/* Wave 989 — Deep Audit #12 Part 1 regression test:
 * 1. XAudio2 VoiceImpl::DestroyVoice() UAF & SetEffectParameters/Filter/Volumes/Matrix bad-ptr & size-cap
 * 2. WASAPI AudioClient::tick_resampled() held_ underflow at ratio > 2.0 (up to 4.0)
 * 3. Loader resolve_imports() overlapping FirstThunk (headers, descriptor table, ILT) + OFT==0 / OFT==FT parity
 * 4. Loader apply_relocations() header-corrupting & self-modifying reloc blocks
 * 5. Loader tls_register() before protect_sections() (read-only AddressOfIndex) & header-overlapping AddressOfIndex
 * 6. LdrRegisterDllNotification(bad_cookie) & GetProcAddress(unterminated_page_edge) no tt_loader_lock deadlock
 * 7. MFCreate2DMediaBuffer(64, 0, D3DFMT_X8R8G8B8, TRUE) scanline0() underflow
 * 8. load_datafile() 32-bit PointerToRawData + SizeOfRawData wrap */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <xaudio2.h>
#include <xapo.h>
#include <mfapi.h>
#include <mfidl.h>
#include <d3d9types.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* ------------------------------------------------------------------ 1 & 7: XAudio2 */

typedef HRESULT (WINAPI *xa2_create_t)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);

typedef struct ParamXapo {
    IXAPO xapo;
    IXAPOParameters params;
    volatile LONG param_calls;
    UINT32 last_size;
    BYTE last_bytes[32];
} ParamXapo;

static ParamXapo *px_from_params(IXAPOParameters *p)
{
    return (ParamXapo *)((BYTE *)p - offsetof(ParamXapo, params));
}
static HRESULT WINAPI px_qi(IXAPO *This, REFIID iid, void **out)
{
    ParamXapo *px = (ParamXapo *)This;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IXAPO)) { *out = &px->xapo; return S_OK; }
    if (IsEqualIID(iid, &IID_IXAPOParameters)) { *out = &px->params; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI px_ref(IXAPO *This) { (void)This; return 1; }
static HRESULT WINAPI px_props(IXAPO *This, XAPO_REGISTRATION_PROPERTIES **p)
{
    (void)This;
    *p = CoTaskMemAlloc(sizeof **p);
    memset(*p, 0, sizeof **p);
    (*p)->Flags = XAPO_FLAG_INPLACE_REQUIRED | XAPO_FLAG_CHANNELS_MUST_MATCH;
    (*p)->MinInputBufferCount = (*p)->MaxInputBufferCount = 1;
    (*p)->MinOutputBufferCount = (*p)->MaxOutputBufferCount = 1;
    return S_OK;
}
static HRESULT WINAPI px_fmt(IXAPO *This, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **c)
{ (void)This; (void)a; (void)b; if (c) *c = NULL; return S_OK; }
static HRESULT WINAPI px_init(IXAPO *This, const void *d, UINT32 n) { (void)This; (void)d; (void)n; return S_OK; }
static void WINAPI px_reset(IXAPO *This) { (void)This; }
static HRESULT WINAPI px_lock(IXAPO *This, UINT32 ni, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *in,
                              UINT32 no, const XAPO_LOCKFORPROCESS_BUFFER_PARAMETERS *out)
{ (void)This; (void)ni; (void)in; (void)no; (void)out; return S_OK; }
static void WINAPI px_unlock(IXAPO *This) { (void)This; }
static void WINAPI px_process(IXAPO *This, UINT32 ni, const XAPO_PROCESS_BUFFER_PARAMETERS *in,
                              UINT32 no, XAPO_PROCESS_BUFFER_PARAMETERS *out, BOOL en)
{ (void)This; (void)ni; (void)no; (void)en; out->ValidFrameCount = in->ValidFrameCount; }
static UINT32 WINAPI px_calc(IXAPO *This, UINT32 n) { (void)This; return n; }

static HRESULT WINAPI pxp_qi(IXAPOParameters *This, REFIID iid, void **out) { return px_qi(&px_from_params(This)->xapo, iid, out); }
static ULONG WINAPI pxp_ref(IXAPOParameters *This) { (void)This; return 1; }
static void WINAPI pxp_set(IXAPOParameters *This, const void *p, UINT32 sz)
{
    ParamXapo *px = px_from_params(This);
    px->last_size = sz;
    if (p && sz <= sizeof px->last_bytes) memcpy(px->last_bytes, p, sz);
    InterlockedIncrement(&px->param_calls);
}
static void WINAPI pxp_get(IXAPOParameters *This, void *p, UINT32 sz)
{
    ParamXapo *px = px_from_params(This);
    if (p && sz <= sizeof px->last_bytes) memcpy(p, px->last_bytes, sz);
}

static IXAPOVtbl px_vtbl = {
    px_qi, px_ref, px_ref, px_props, px_fmt, px_fmt, px_init, px_reset, px_lock, px_unlock, px_process, px_calc, px_calc
};
static IXAPOParametersVtbl pxp_vtbl = { pxp_qi, pxp_ref, pxp_ref, pxp_set, pxp_get };

static void test_xaudio2(void)
{
    HMODULE mod = LoadLibraryA("xaudio2_9.dll");
    CHECK(mod != NULL);
    if (!mod) return;
    xa2_create_t create = (xa2_create_t)(void *)GetProcAddress(mod, "XAudio2Create");
    CHECK(create != NULL);
    if (!create) return;

    IXAudio2 *xa = NULL;
    CHECK(create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa);
    if (!xa) return;

    IXAudio2MasteringVoice *mv = NULL;
    CHECK(IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK && mv);
    if (!mv) { IXAudio2_Release(xa); return; }

    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };

    /* Bug 1: DestroyVoice() on voices with no FX must not UAF v->fx after free_voice() */
    for (int i = 0; i < 16; i++) {
        IXAudio2SourceVoice *sv = NULL;
        CHECK(IXAudio2_CreateSourceVoice(xa, &sv, &wf, XAUDIO2_VOICE_USEFILTER, 2.0f, NULL, NULL, NULL) == S_OK && sv);
        if (sv) IXAudio2SourceVoice_DestroyVoice(sv);
    }

    /* Bug 7: SetEffectParameters() bad pointers & excessive size must fail before Engine::lock */
    ParamXapo px;
    memset(&px, 0, sizeof px);
    px.xapo.lpVtbl = &px_vtbl;
    px.params.lpVtbl = &pxp_vtbl;
    XAUDIO2_EFFECT_DESCRIPTOR desc = { (IUnknown *)&px.xapo, TRUE, 2 };
    XAUDIO2_EFFECT_CHAIN chain = { 1, &desc };
    IXAudio2SourceVoice *sv = NULL;
    CHECK(IXAudio2_CreateSourceVoice(xa, &sv, &wf, XAUDIO2_VOICE_USEFILTER, 2.0f, NULL, NULL, &chain) == S_OK && sv);
    if (sv) {
        const void *bad = (const void *)(uintptr_t)0x1000;
        BYTE ok_params[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
        CHECK(IXAudio2SourceVoice_SetEffectParameters(sv, 0, bad, 16, XAUDIO2_COMMIT_NOW) == XAUDIO2_E_INVALID_CALL);
        CHECK(IXAudio2SourceVoice_SetEffectParameters(sv, 0, bad, 16, 1) == XAUDIO2_E_INVALID_CALL);
        CHECK(IXAudio2SourceVoice_SetEffectParameters(sv, 0, NULL, 16, 1) == XAUDIO2_E_INVALID_CALL);
        CHECK(IXAudio2SourceVoice_SetEffectParameters(sv, 0, ok_params, 32u * 1024u * 1024u, 1) == XAUDIO2_E_INVALID_CALL);
        /* Direct siblings under Engine::lock */
        CHECK(IXAudio2SourceVoice_SetFilterParameters(sv, (const XAUDIO2_FILTER_PARAMETERS *)bad, 1) == XAUDIO2_E_INVALID_CALL);
        CHECK(IXAudio2SourceVoice_SetChannelVolumes(sv, 2, (const float *)bad, 1) == XAUDIO2_E_INVALID_CALL);
        CHECK(IXAudio2SourceVoice_SetOutputMatrix(sv, (IXAudio2Voice *)mv, 2, 2, (const float *)bad, 1) == XAUDIO2_E_INVALID_CALL);

        /* Verify Engine::lock is NOT deadlocked and deferred SetEffectParameters still delivers bytes */
        CHECK(IXAudio2SourceVoice_SetEffectParameters(sv, 0, ok_params, sizeof ok_params, 1) == S_OK);
        CHECK(IXAudio2_CommitChanges(xa, 1) == S_OK);
        CHECK(px.param_calls == 1 && px.last_size == sizeof ok_params && !memcmp(px.last_bytes, ok_params, sizeof ok_params));
        IXAudio2SourceVoice_DestroyVoice(sv);
    }

    IXAudio2MasteringVoice_DestroyVoice(mv);
    IXAudio2_Release(xa);
}

/* ------------------------------------------------------------------ 2: WASAPI resampler */

static void test_wasapi_resampler(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE);

    IMMDeviceEnumerator *en = NULL;
    CHECK(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en) == S_OK && en);
    if (!en) return;
    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    CHECK(hr == S_OK && dev);
    if (!dev) { IMMDeviceEnumerator_Release(en); return; }

    IAudioClient *ac = NULL;
    CHECK(IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac) == S_OK && ac);
    if (!ac) { IMMDevice_Release(dev); IMMDeviceEnumerator_Release(en); return; }

    WAVEFORMATEX *mix = NULL;
    CHECK(IAudioClient_GetMixFormat(ac, &mix) == S_OK && mix);
    if (mix) {
        CHECK(IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_RATEADJUST, 2000000, 0, mix, NULL) == S_OK);
        IAudioClockAdjustment *adj = NULL;
        IAudioRenderClient *rc = NULL;
        CHECK(IAudioClient_GetService(ac, &IID_IAudioClockAdjustment, (void **)&adj) == S_OK && adj);
        CHECK(IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc) == S_OK && rc);
        if (adj && rc) {
            static const float ratios[] = { 4.0f, 3.5f, 2.5f };
            static const UINT32 counts[] = { 2, 3, 10, 483 };
            UINT32 bs = 0;
            IAudioClient_GetBufferSize(ac, &bs);
            for (size_t ri = 0; ri < sizeof ratios / sizeof ratios[0]; ri++) {
                CHECK(IAudioClockAdjustment_SetSampleRate(adj, (float)mix->nSamplesPerSec * ratios[ri]) == S_OK);
                for (size_t ci = 0; ci < sizeof counts / sizeof counts[0]; ci++) {
                    UINT32 n = counts[ci];
                    if (n > bs) n = bs;
                    BYTE *buf = NULL;
                    CHECK(IAudioRenderClient_GetBuffer(rc, n, &buf) == S_OK && buf);
                    if (buf) CHECK(IAudioRenderClient_ReleaseBuffer(rc, n, AUDCLNT_BUFFERFLAGS_SILENT) == S_OK);
                    CHECK(IAudioClient_Start(ac) == S_OK);
                    UINT32 pad = n;
                    for (DWORD t0 = GetTickCount(); GetTickCount() - t0 < 150; ) {
                        CHECK(IAudioClient_GetCurrentPadding(ac, &pad) == S_OK);
                        CHECK(pad <= n);   /* underflow would produce ~0xFFFFFFFE */
                        if (pad <= 4) break;
                        Sleep(5);
                    }
                    CHECK(pad <= n && pad <= 4);
                    CHECK(IAudioClient_Stop(ac) == S_OK);
                    CHECK(IAudioClient_Reset(ac) == S_OK);
                }
            }
        }
        if (rc) IAudioRenderClient_Release(rc);
        if (adj) IAudioClockAdjustment_Release(adj);
        CoTaskMemFree(mix);
    }
    IAudioClient_Release(ac);
    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
}

/* ------------------------------------------------------------------ 8a: MFCreate2DMediaBuffer height=0 */

static void test_mf_2d_zero_height(void)
{
    IMFMediaBuffer *mb = NULL;
    CHECK(MFCreate2DMediaBuffer(64, 0, D3DFMT_X8R8G8B8, TRUE, &mb) == S_OK && mb);
    if (!mb) return;

    IMF2DBuffer2 *b2 = NULL;
    CHECK(IMFMediaBuffer_QueryInterface(mb, &IID_IMF2DBuffer2, (void **)&b2) == S_OK && b2);
    if (b2) {
        BYTE *scan0 = NULL, *start = NULL, *scan0_b = NULL;
        LONG pitch = 0, pitch_b = 0;
        DWORD len = 999;
        CHECK(IMF2DBuffer2_Lock2DSize(b2, MF2DBuffer_LockFlags_ReadWrite, &scan0, &pitch, &start, &len) == S_OK);
        CHECK(scan0 != NULL && scan0 == start);
        CHECK(pitch == -256 && len == 0);
        CHECK(IMF2DBuffer2_GetScanline0AndPitch(b2, &scan0_b, &pitch_b) == S_OK);
        CHECK(scan0_b == start && pitch_b == -256);
        CHECK(IMF2DBuffer2_Unlock2D(b2) == S_OK);
        IMF2DBuffer2_Release(b2);
    }
    IMFMediaBuffer_Release(mb);
}

/* ------------------------------------------------------------------ 3, 4, 5, 6, 8b: Loader & Crafted PEs */

static void make_tmp_path(char *out, size_t n, const char *tag)
{
    char dir[MAX_PATH];
    GetTempPathA(sizeof dir, dir);
    snprintf(out, n, "%swave989_%lu_%s.dll", dir, (unsigned long)GetCurrentProcessId(), tag);
}

static BOOL write_file_bytes(const char *path, const void *buf, DWORD len)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, buf, len, &wr, NULL) && wr == len;
    CloseHandle(h);
    return ok;
}

/* Minimal valid PE32 / PE32+ DLL image:
 * Headers at 0x000..0x3FF (SizeOfHeaders = 0x400),
 * Section 0 ".rdata" at VA 0x1000 (file 0x400, size 0x1000, READ-ONLY),
 * Section 1 ".data"  at VA 0x2000 (file 0x1400, size 0x1000, RW),
 * SizeOfImage = 0x3000. Total file size = 0x2400. */
#define PE_FILE_SZ  0x2400u
#define PE_IMG_SZ   0x3000u
#define PE_RDATA_VA 0x1000u
#define PE_RDATA_FO 0x0400u
#define PE_DATA_VA  0x2000u
#define PE_DATA_FO  0x1400u

static void init_min_pe(BYTE *img, ULONG_PTR pref_base)
{
    memset(img, 0, PE_FILE_SZ);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;

    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
#endif
    nt->FileHeader.NumberOfSections = 2;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL;

    nt->OptionalHeader.ImageBase = pref_base;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.MajorOperatingSystemVersion = 6;
    nt->OptionalHeader.MajorSubsystemVersion = 6;
    nt->OptionalHeader.SizeOfImage = PE_IMG_SZ;
    nt->OptionalHeader.SizeOfHeaders = 0x400;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;

    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec[0].Name, ".rdata", 6);
    sec[0].Misc.VirtualSize = 0x1000;
    sec[0].VirtualAddress = PE_RDATA_VA;
    sec[0].SizeOfRawData = 0x1000;
    sec[0].PointerToRawData = PE_RDATA_FO;
    sec[0].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    memcpy(sec[1].Name, ".data", 5);
    sec[1].Misc.VirtualSize = 0x1000;
    sec[1].VirtualAddress = PE_DATA_VA;
    sec[1].SizeOfRawData = 0x1000;
    sec[1].PointerToRawData = PE_DATA_FO;
    sec[1].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
}

static void setup_one_import(BYTE *img, DWORD desc_va, DWORD oft_va, DWORD ft_va)
{
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x80);
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = desc_va;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = sizeof(IMAGE_IMPORT_DESCRIPTOR) * 2;

    /* Put DLL name and hint/name at .rdata+0x400 and .rdata+0x440 */
    DWORD dll_va = PE_RDATA_VA + 0x400;
    DWORD hn_va  = PE_RDATA_VA + 0x440;
    strcpy((char *)(img + PE_RDATA_FO + 0x400), "kernel32.dll");
    *(WORD *)(img + PE_RDATA_FO + 0x440) = 0;
    strcpy((char *)(img + PE_RDATA_FO + 0x442), "GetCurrentProcessId");

    /* Write descriptor at desc_va (must lie inside .data or .rdata) */
    DWORD desc_fo = (desc_va >= PE_DATA_VA) ? PE_DATA_FO + (desc_va - PE_DATA_VA) : PE_RDATA_FO + (desc_va - PE_RDATA_VA);
    IMAGE_IMPORT_DESCRIPTOR *d = (IMAGE_IMPORT_DESCRIPTOR *)(img + desc_fo);
    d[0].OriginalFirstThunk = oft_va;
    d[0].Name = dll_va;
    d[0].FirstThunk = ft_va;

    DWORD t_va = oft_va ? oft_va : ft_va;
    DWORD t_fo = (t_va >= PE_DATA_VA) ? PE_DATA_FO + (t_va - PE_DATA_VA) : PE_RDATA_FO + (t_va - PE_RDATA_VA);
    ULONG_PTR *ilt = (ULONG_PTR *)(img + t_fo);
    ilt[0] = hn_va;
    ilt[1] = 0;
}

static void WINAPI dummy_dll_notif(ULONG reason, const void *data, void *ctx)
{
    (void)reason; (void)data; (void)ctx;
}

static void test_loader_hardening(void)
{
    BYTE *img = (BYTE *)malloc(PE_FILE_SZ);
    CHECK(img != NULL);
    if (!img) return;
    char path[MAX_PATH];
    ULONG_PTR occupied = (ULONG_PTR)GetModuleHandleA(NULL);
    HMODULE loaded_native = NULL;

    /* Bug 3a: FirstThunk overlaps PE headers (0x3C) */
    init_min_pe(img, occupied);
    setup_one_import(img, PE_DATA_VA + 0x00, PE_DATA_VA + 0x80, 0x3C);
    make_tmp_path(path, sizeof path, "imp_hdr");
    CHECK(write_file_bytes(path, img, PE_FILE_SZ));
    SetLastError(0);
    CHECK(LoadLibraryA(path) == NULL && GetLastError() == ERROR_BAD_EXE_FORMAT);
    DeleteFileA(path);

    /* Bug 3b: FirstThunk overlaps import descriptor table */
    init_min_pe(img, occupied);
    setup_one_import(img, PE_DATA_VA + 0x00, PE_DATA_VA + 0x80, PE_DATA_VA + 0x00);
    make_tmp_path(path, sizeof path, "imp_desc");
    CHECK(write_file_bytes(path, img, PE_FILE_SZ));
    SetLastError(0);
    CHECK(LoadLibraryA(path) == NULL && GetLastError() == ERROR_BAD_EXE_FORMAT);
    DeleteFileA(path);

    /* Bug 3c: FirstThunk overlaps OriginalFirstThunk at non-zero offset */
    init_min_pe(img, occupied);
    setup_one_import(img, PE_DATA_VA + 0x00, PE_DATA_VA + 0x80, PE_DATA_VA + 0x80 + (DWORD)sizeof(ULONG_PTR));
    make_tmp_path(path, sizeof path, "imp_ilt");
    CHECK(write_file_bytes(path, img, PE_FILE_SZ));
    SetLastError(0);
    CHECK(LoadLibraryA(path) == NULL && GetLastError() == ERROR_BAD_EXE_FORMAT);
    DeleteFileA(path);

    /* Bug 3d: Valid PEs with OFT==0 and OFT==FT must still load cleanly */
    init_min_pe(img, occupied);
    setup_one_import(img, PE_DATA_VA + 0x00, 0, PE_DATA_VA + 0x100);
    make_tmp_path(path, sizeof path, "imp_oft0");
    CHECK(write_file_bytes(path, img, PE_FILE_SZ));
    loaded_native = LoadLibraryA(path);
    CHECK(loaded_native != NULL);
    if (loaded_native) {
        ULONG_PTR fn = *(ULONG_PTR *)((BYTE *)loaded_native + PE_DATA_VA + 0x100);
        CHECK(fn == (ULONG_PTR)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetCurrentProcessId"));
    }

    {
        char path2[MAX_PATH];
        init_min_pe(img, occupied);
        setup_one_import(img, PE_DATA_VA + 0x00, PE_DATA_VA + 0x100, PE_DATA_VA + 0x100);
        make_tmp_path(path2, sizeof path2, "imp_oft_eq");
        CHECK(write_file_bytes(path2, img, PE_FILE_SZ));
        HMODULE h2 = LoadLibraryA(path2);
        CHECK(h2 != NULL);
        if (h2) CHECK(FreeLibrary(h2));
        DeleteFileA(path2);
    }

    /* Bug 4a: Relocation targeting PE header (page=0, off=0x3C) rejected */
    init_min_pe(img, occupied);
    {
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x80);
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress = PE_DATA_VA;
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size = 12;
        IMAGE_BASE_RELOCATION *rb = (IMAGE_BASE_RELOCATION *)(img + PE_DATA_FO);
        rb->VirtualAddress = 0;
        rb->SizeOfBlock = 12;
        WORD *entries = (WORD *)(rb + 1);
#ifdef _WIN64
        entries[0] = (WORD)((IMAGE_REL_BASED_DIR64 << 12) | 0x3C);
#else
        entries[0] = (WORD)((IMAGE_REL_BASED_HIGHLOW << 12) | 0x3C);
#endif
        entries[1] = 0;
    }
    {
        char rpath[MAX_PATH];
        make_tmp_path(rpath, sizeof rpath, "reloc_hdr");
        CHECK(write_file_bytes(rpath, img, PE_FILE_SZ));
        SetLastError(0);
        CHECK(LoadLibraryA(rpath) == NULL && GetLastError() == ERROR_BAD_EXE_FORMAT);
        DeleteFileA(rpath);
    }

    /* Bug 4b: Self-modifying reloc block on last page (e[0] modifies e[1] in place, e[1] was ABSOLUTE) */
    init_min_pe(img, occupied);
    {
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x80);
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress = PE_DATA_VA;
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size = 12;
        IMAGE_BASE_RELOCATION *rb = (IMAGE_BASE_RELOCATION *)(img + PE_DATA_FO);
        rb->VirtualAddress = PE_DATA_VA;
        rb->SizeOfBlock = 12;
        WORD *entries = (WORD *)(rb + 1);
        /* e[0] targets offset 10 of PE_DATA_VA (which is &entries[1] itself!) using IMAGE_REL_BASED_LOW.
         * Without snapshotting, e[1] would be mutated mid-block into an unchecked OOB/unknown reloc. */
        entries[0] = (WORD)((IMAGE_REL_BASED_LOW << 12) | 10);
        entries[1] = 0;   /* IMAGE_REL_BASED_ABSOLUTE */
    }
    {
        char rpath[MAX_PATH];
        make_tmp_path(rpath, sizeof rpath, "reloc_self");
        CHECK(write_file_bytes(rpath, img, PE_FILE_SZ));
        HMODULE hr = LoadLibraryA(rpath);
        CHECK(hr != NULL);
        if (hr) CHECK(FreeLibrary(hr));
        DeleteFileA(rpath);
    }

    /* Bug 5a: TLS AddressOfIndex in READ-ONLY .rdata section must succeed without SIGSEGV/deadlock */
    init_min_pe(img, occupied);
    {
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x80);
        DWORD tls_va = PE_RDATA_VA + 0x100;
        DWORD idx_va = PE_RDATA_VA + 0x200;
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress = tls_va;
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size = sizeof(IMAGE_TLS_DIRECTORY);

        IMAGE_TLS_DIRECTORY *tls = (IMAGE_TLS_DIRECTORY *)(img + PE_RDATA_FO + 0x100);
        tls->AddressOfIndex = occupied + idx_va;
        *(DWORD *)(img + PE_RDATA_FO + 0x200) = 0xDEADBEEFu;

        /* Relocate tls->AddressOfIndex when image is rebased */
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress = PE_DATA_VA;
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size = 12;
        IMAGE_BASE_RELOCATION *rb = (IMAGE_BASE_RELOCATION *)(img + PE_DATA_FO);
        rb->VirtualAddress = PE_RDATA_VA;
        rb->SizeOfBlock = 12;
        WORD *entries = (WORD *)(rb + 1);
        WORD rel_off = (WORD)(0x100 + offsetof(IMAGE_TLS_DIRECTORY, AddressOfIndex));
#ifdef _WIN64
        entries[0] = (WORD)((IMAGE_REL_BASED_DIR64 << 12) | rel_off);
#else
        entries[0] = (WORD)((IMAGE_REL_BASED_HIGHLOW << 12) | rel_off);
#endif
        entries[1] = 0;
    }
    {
        char tpath[MAX_PATH];
        make_tmp_path(tpath, sizeof tpath, "tls_ro");
        CHECK(write_file_bytes(tpath, img, PE_FILE_SZ));
        HMODULE ht = LoadLibraryA(tpath);
        CHECK(ht != NULL);
        if (ht) {
            DWORD idx = *(const DWORD *)((const BYTE *)ht + PE_RDATA_VA + 0x200);
            CHECK(idx != 0xDEADBEEFu && idx < 64);
            CHECK(FreeLibrary(ht));
        }
        DeleteFileA(tpath);
    }

    /* Bug 5b: TLS AddressOfIndex overlapping PE headers rejected */
    init_min_pe(img, occupied);
    {
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x80);
        DWORD tls_va = PE_RDATA_VA + 0x100;
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress = tls_va;
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size = sizeof(IMAGE_TLS_DIRECTORY);
        IMAGE_TLS_DIRECTORY *tls = (IMAGE_TLS_DIRECTORY *)(img + PE_RDATA_FO + 0x100);
        tls->AddressOfIndex = occupied + 0x3C;

        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress = PE_DATA_VA;
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size = 12;
        IMAGE_BASE_RELOCATION *rb = (IMAGE_BASE_RELOCATION *)(img + PE_DATA_FO);
        rb->VirtualAddress = PE_RDATA_VA;
        rb->SizeOfBlock = 12;
        WORD *entries = (WORD *)(rb + 1);
        WORD rel_off = (WORD)(0x100 + offsetof(IMAGE_TLS_DIRECTORY, AddressOfIndex));
#ifdef _WIN64
        entries[0] = (WORD)((IMAGE_REL_BASED_DIR64 << 12) | rel_off);
#else
        entries[0] = (WORD)((IMAGE_REL_BASED_HIGHLOW << 12) | rel_off);
#endif
        entries[1] = 0;
    }
    {
        char tpath[MAX_PATH];
        make_tmp_path(tpath, sizeof tpath, "tls_hdr");
        CHECK(write_file_bytes(tpath, img, PE_FILE_SZ));
        SetLastError(0);
        CHECK(LoadLibraryA(tpath) == NULL && GetLastError() == ERROR_BAD_EXE_FORMAT);
        DeleteFileA(tpath);
    }

    /* Bug 8b: load_datafile() 32-bit PointerToRawData + SizeOfRawData wrap */
    init_min_pe(img, occupied);
    {
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x80);
        IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
        sec[0].PointerToRawData = 0xFFFFF000u;
        sec[0].SizeOfRawData = 0x2000u;
    }
    {
        char dpath[MAX_PATH];
        make_tmp_path(dpath, sizeof dpath, "datafile_wrap");
        CHECK(write_file_bytes(dpath, img, PE_FILE_SZ));
        HMODULE hd = LoadLibraryExA(dpath, NULL, LOAD_LIBRARY_AS_DATAFILE);
        CHECK(hd != NULL);
        if (hd) CHECK(FreeLibrary(hd));
        DeleteFileA(dpath);
    }

    /* Bug 6a: LdrRegisterDllNotification with bad/read-only cookie must not deadlock tt_loader_lock */
    {
        typedef LONG (WINAPI *reg_t)(ULONG, void (WINAPI *)(ULONG, const void *, void *), void *, void **);
        typedef LONG (WINAPI *unreg_t)(void *);
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        reg_t reg = (reg_t)(void *)GetProcAddress(nt, "LdrRegisterDllNotification");
        unreg_t unreg = (unreg_t)(void *)GetProcAddress(nt, "LdrUnregisterDllNotification");
        CHECK(reg != NULL && unreg != NULL);
        if (reg && unreg) {
            CHECK(reg(0, dummy_dll_notif, NULL, (void **)(uintptr_t)0x1000) == (LONG)0xC0000005);
            void *ro = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
            CHECK(ro != NULL);
            if (ro) {
                CHECK(reg(0, dummy_dll_notif, NULL, (void **)ro) == (LONG)0xC0000005);
                VirtualFree(ro, 0, MEM_RELEASE);
            }
            /* Prove tt_loader_lock is NOT stuck */
            void *cookie = NULL;
            CHECK(reg(0, dummy_dll_notif, NULL, &cookie) == 0 && cookie != NULL);
            if (cookie) CHECK(unreg(cookie) == 0);
        }
    }

    /* Bug 6b: GetProcAddress with unterminated page-edge & PAGE_NOACCESS pointers (warm fast-path + asm stub + slow-path) */
    {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(pages != NULL);
        if (pages) {
            HMODULE k32 = GetModuleHandleA("kernel32.dll");
            DWORD oldp = 0;
            CHECK(VirtualProtect(pages + 0x1000, 0x1000, PAGE_NOACCESS, &oldp));
            memset(pages + 0x1000 - 8, 'A', 8);
            const char *edge = (const char *)(pages + 0x1000 - 8);
            const char *noacc = (const char *)(pages + 0x1000);

            /* Warm gpa_last = kernel32 so tt_GetProcAddress takes the fast path */
            CHECK(GetProcAddress(k32, "GetCurrentProcessId") != NULL);
            SetLastError(0);
            CHECK(GetProcAddress(k32, edge) == NULL && GetLastError() == ERROR_NOACCESS);
            SetLastError(0);
            CHECK(GetProcAddress(k32, noacc) == NULL && GetLastError() == ERROR_NOACCESS);
            void *resv = VirtualAlloc(NULL, 0x1000, MEM_RESERVE, PAGE_NOACCESS);
            CHECK(resv != NULL && (uintptr_t)resv > 0xFFFF);
            if (resv) {
                SetLastError(0);
                CHECK(GetProcAddress(k32, (LPCSTR)resv) == NULL && GetLastError() == ERROR_NOACCESS);
                VirtualFree(resv, 0, MEM_RELEASE);
            }

            /* Page-edge "__wine" prefix: faults mid-prefix in tt_gpa_entry64/32 asm stub */
            memcpy(pages + 0x1000 - 6, "__wine", 6);
            SetLastError(0);
            CHECK(GetProcAddress(k32, (const char *)(pages + 0x1000 - 6)) == NULL && GetLastError() == ERROR_NOACCESS);

            /* Native PE DLL (gpa_slow tt_loader_lock path) */
            if (loaded_native) {
                memset(pages + 0x1000 - 8, 'A', 8);
                SetLastError(0);
                CHECK(GetProcAddress(loaded_native, edge) == NULL && GetLastError() == ERROR_NOACCESS);
                SetLastError(0);
                CHECK(GetProcAddress(loaded_native, noacc) == NULL && GetLastError() == ERROR_NOACCESS);
            }

            /* Prove loader lock & gpa lock are still usable */
            CHECK(GetProcAddress(k32, "GetCurrentProcessId") != NULL);
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }

    if (loaded_native) CHECK(FreeLibrary(loaded_native));
    DeleteFileA(path);
    free(img);
}

int main(void)
{
    test_xaudio2();
    test_wasapi_resampler();
    test_mf_2d_zero_height();
    test_loader_hardening();
    if (fails) {
        printf("WAVE_989 FAIL (%d)\n", fails);
        return 1;
    }
    printf("WAVE_989 OK\n");
    return 0;
}
