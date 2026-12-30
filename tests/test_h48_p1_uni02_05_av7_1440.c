/*
 * Regression tests for Wave 1440 (H48-UNI-02, H48-UNI-05, H48-UNI-07, H48-AV-07):
 *   1. H48-UNI-07 (src/shlwapi_ext.cpp, src/ansi_compat.cpp):
 *      - SHGetViewStatePropertyBag hashes >64 KiB / >256-segment PIDLs past 64 KiB
 *        (two PIDLs identical for the first 76 KiB and differing at segment 300 do NOT collide).
 *      - Fault-safe tt_peek_copy PIDL walking in SHGetViewStatePropertyBag and
 *        SHAddToRecentDocs(SHARD_PIDL) survives PAGE_NOACCESS tail faults cleanly.
 *   2. H48-UNI-05 (src/atlthunk.cpp, src/etw.cpp, src/wldap32.cpp):
 *      - AtlThunk_AllocateData across >128 thunks (multi-slab g_slabs growth via try_vec_grow)
 *        executes thunks with bound first_param and frees cleanly.
 *      - EnumerateTraceGuidsEx (TraceGuidQueryList & TraceGuidQueryInfo) with registered providers.
 *      - wldap32 ber_alloc_t / ber_free >16 entries (exercising tt::try_hash_insert_probe rehash).
 *   3. H48-UNI-02 + H48-AV-07 (src/mfplat.cpp, src/mfplay.cpp, src/mf_ext_asf.cpp,
 *      src/kernel32_p3_ext.cpp, src/kernelbase_internal_ext.cpp, src/httpapi.cpp):
 *      - MFCreateEventQueue pushing/draining 40 events across deque chunks.
 *      - MFPCreateMediaPlayer command queue (SetVolume/SetBalance/SetMute/SetRate/ClearMediaItem/Shutdown).
 *      - MFCreateASFContentInfo x20 (exercising live_content_infos rehash probe) + Multiplexer/Splitter.
 *      - Overlapped mailslot ReadFile -> WriteFile -> GetOverlappedResult (pending_reads deque).
 *      - PcwCreateNotifier + PcwSendNotification x20 (n->pending deque).
 *      - HttpCreateRequestQueue + overlapped HttpReceiveHttpRequest (q->recv_ops deque).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ------------------------------------------------------------------ 1. H48-UNI-07 PIDL >64 KiB + fault safety */

static void *build_large_pidl(int num_segs, uint16_t seg_cb, uint8_t last_byte)
{
    size_t total = (size_t)num_segs * seg_cb + 2u;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    if (!buf) return NULL;
    uint8_t *p = buf;
    for (int i = 0; i < num_segs; i++) {
        memcpy(p, &seg_cb, 2);
        memset(p + 2, (uint8_t)(0x20 + (i & 0x3F)), seg_cb - 2);
        if (i == num_segs - 1) p[seg_cb - 1] = last_byte;
        p += seg_cb;
    }
    /* trailing 2-byte zero terminator already zeroed by calloc */
    return buf;
}

static void test_pidl_over_64k_and_fault(void)
{
    typedef HRESULT (WINAPI *pSHGetVSPB)(LPCVOID, LPCWSTR, DWORD, REFIID, void **);
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    CHECK(shl != NULL, "LoadLibrary shlwapi");
    pSHGetVSPB fnVspb = shl ? (pSHGetVSPB)GetProcAddress(shl, "SHGetViewStatePropertyBag") : NULL;
    CHECK(fnVspb != NULL, "GetProcAddress SHGetViewStatePropertyBag");

    /* 300 segments * 256 bytes = 76,800 bytes (> 64 KiB & > 256 segments).
     * First 299 segments (76,544 bytes) are identical; only segment 300 differs. */
    void *pidl1 = build_large_pidl(300, 256, 0xAA);
    void *pidl2 = build_large_pidl(300, 256, 0x55);
    CHECK(pidl1 != NULL && pidl2 != NULL, "alloc large PIDLs");

    if (fnVspb && pidl1 && pidl2) {
        IPropertyBag *bag1 = NULL, *bag2 = NULL;
        HRESULT hr1 = fnVspb(pidl1, L"H48Bag1440", SHGVSPB_PERUSER | SHGVSPB_PERFOLDER, &IID_IPropertyBag, (void **)&bag1);
        HRESULT hr2 = fnVspb(pidl2, L"H48Bag1440", SHGVSPB_PERUSER | SHGVSPB_PERFOLDER, &IID_IPropertyBag, (void **)&bag2);
        CHECK(hr1 == S_OK && bag1 != NULL, "SHGetViewStatePropertyBag pidl1 hr=0x%lx", (unsigned long)hr1);
        CHECK(hr2 == S_OK && bag2 != NULL, "SHGetViewStatePropertyBag pidl2 hr=0x%lx", (unsigned long)hr2);
        if (bag1 && bag2) {
            VARIANT w1, w2, r1, r2;
            VariantInit(&w1); VariantInit(&w2); VariantInit(&r1); VariantInit(&r2);
            w1.vt = VT_I4; w1.lVal = 0x11223344;
            w2.vt = VT_I4; w2.lVal = 0x55667788;
            CHECK(IPropertyBag_Write(bag1, L"PidlTag", &w1) == S_OK, "bag1 write");

            /* Before H48-UNI-07, both PIDLs truncated at 64 KiB and collided onto the same registry key! */
            r2.vt = VT_I4;
            HRESULT hr_r2 = IPropertyBag_Read(bag2, L"PidlTag", &r2, NULL);
            CHECK(FAILED(hr_r2) || r2.lVal != 0x11223344,
                  "PIDL >64 KiB hash must not collide (hr=0x%lx val=0x%lx)", (unsigned long)hr_r2, (unsigned long)r2.lVal);

            CHECK(IPropertyBag_Write(bag2, L"PidlTag", &w2) == S_OK, "bag2 write");
            r1.vt = VT_I4;
            CHECK(IPropertyBag_Read(bag1, L"PidlTag", &r1, NULL) == S_OK && r1.lVal == 0x11223344,
                  "bag1 preserved value=0x%lx", (unsigned long)r1.lVal);
        }
        if (bag1) IPropertyBag_Release(bag1);
        if (bag2) IPropertyBag_Release(bag2);
    }

    /* Fault-safe PIDL walking: segment crossing into PAGE_NOACCESS must not crash. */
    uint8_t *pages = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc guard pages");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS");
        uint8_t *bad_pidl = pages + 4096 - 16;
        uint16_t cb = 64;
        memcpy(bad_pidl, &cb, 2);
        memset(bad_pidl + 2, 0x41, 14);

        if (fnVspb) {
            IPropertyBag *bag_bad = NULL;
            HRESULT hr = fnVspb(bad_pidl, L"H48BagBad", SHGVSPB_PERUSER | SHGVSPB_PERFOLDER, &IID_IPropertyBag, (void **)&bag_bad);
            CHECK(hr == S_OK && bag_bad != NULL, "SHGetViewStatePropertyBag fault-safe hr=0x%lx", (unsigned long)hr);
            if (bag_bad) IPropertyBag_Release(bag_bad);
        }

        typedef void (WINAPI *pSHAddToRecentDocs)(UINT, LPCVOID);
        HMODULE s32 = LoadLibraryA("shell32.dll");
        pSHAddToRecentDocs fnRecent = s32 ? (pSHAddToRecentDocs)GetProcAddress(s32, "SHAddToRecentDocs") : NULL;
        CHECK(fnRecent != NULL, "GetProcAddress SHAddToRecentDocs");
        if (fnRecent) {
            /* Both fault-tail PIDL and >64 KiB PIDL must return cleanly without crashing. */
            fnRecent(0x0001 /* SHARD_PIDL */, bad_pidl);
            if (pidl1) fnRecent(0x0001 /* SHARD_PIDL */, pidl1);
        }
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    free(pidl1);
    free(pidl2);
}

/* ------------------------------------------------------------------ 2. H48-UNI-05 atlthunk, etw, wldap32 */

static uintptr_t CALLBACK thunk_target(uintptr_t bound_param, UINT msg, WPARAM wp, LPARAM lp)
{
    return bound_param + (uintptr_t)msg + (uintptr_t)wp + (uintptr_t)lp;
}

static void test_atlthunk_multi_slab(void)
{
    typedef void *(WINAPI *pAlloc)(void);
    typedef void (WINAPI *pInit)(void *, void *, SIZE_T);
    typedef void *(WINAPI *pCode)(void *);
    typedef void (WINAPI *pFree)(void *);

    HMODULE atl = LoadLibraryA("atlthunk.dll");
    CHECK(atl != NULL, "LoadLibrary atlthunk");
    if (!atl) return;
    pAlloc fAlloc = (pAlloc)GetProcAddress(atl, "AtlThunk_AllocateData");
    pInit  fInit  = (pInit)GetProcAddress(atl, "AtlThunk_InitData");
    pCode  fCode  = (pCode)GetProcAddress(atl, "AtlThunk_DataToCode");
    pFree  fFree  = (pFree)GetProcAddress(atl, "AtlThunk_FreeData");
    CHECK(fAlloc && fInit && fCode && fFree, "atlthunk exports");
    if (!fAlloc || !fInit || !fCode || !fFree) return;

    enum { NTHUNKS = 140 }; /* > 128 slots per 4 KiB page -> forces multi-slab g_slabs growth */
    void *thunks[NTHUNKS];
    memset(thunks, 0, sizeof(thunks));
    int ok_alloc = 1;
    for (int i = 0; i < NTHUNKS; i++) {
        thunks[i] = fAlloc();
        if (!thunks[i]) { ok_alloc = 0; break; }
        fInit(thunks[i], (void *)thunk_target, (SIZE_T)(0x1000u + (unsigned)i));
    }
    CHECK(ok_alloc, "AtlThunk_AllocateData x%d", NTHUNKS);

    if (ok_alloc) {
        typedef uintptr_t (CALLBACK *thunk_fn)(uintptr_t, UINT, WPARAM, LPARAM);
        thunk_fn c0 = (thunk_fn)fCode(thunks[0]);
        thunk_fn c1 = (thunk_fn)fCode(thunks[NTHUNKS - 1]);
        CHECK(c0 != NULL && c1 != NULL, "AtlThunk_DataToCode");
        if (c0 && c1) {
            CHECK(c0(0xDEAD, 1, 2, 3) == 0x1000u + 6u, "thunk[0] result");
            CHECK(c1(0xBEEF, 4, 5, 6) == 0x1000u + (NTHUNKS - 1) + 15u, "thunk[%d] result", NTHUNKS - 1);
        }
    }
    for (int i = 0; i < NTHUNKS; i++)
        if (thunks[i]) fFree(thunks[i]);
}

static void test_etw_enumerate_guids(void)
{
    typedef ULONG (WINAPI *pEventRegister)(const GUID *, void *, void *, ULONGLONG *);
    typedef ULONG (WINAPI *pEventUnregister)(ULONGLONG);
    typedef ULONG (WINAPI *pEnumEx)(ULONG, void *, ULONG, void *, ULONG, ULONG *);

    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibrary advapi32");
    if (!adv) return;
    pEventRegister fReg = (pEventRegister)GetProcAddress(adv, "EventRegister");
    pEventUnregister fUnreg = (pEventUnregister)GetProcAddress(adv, "EventUnregister");
    pEnumEx fEnum = (pEnumEx)GetProcAddress(adv, "EnumerateTraceGuidsEx");
    CHECK(fReg && fUnreg && fEnum, "ETW exports");
    if (!fReg || !fUnreg || !fEnum) return;

    GUID gs[4];
    ULONGLONG hs[4] = {0, 0, 0, 0};
    for (int i = 0; i < 4; i++) {
        memset(&gs[i], 0, sizeof(GUID));
        gs[i].Data1 = 0x48481440u + (DWORD)i;
        gs[i].Data2 = 0x1440;
        gs[i].Data3 = 0x4805;
        gs[i].Data4[0] = (BYTE)(0xA0 + i);
        ULONG rc = fReg(&gs[i], NULL, NULL, &hs[i]);
        CHECK(rc == ERROR_SUCCESS && hs[i] != 0, "EventRegister[%d] rc=%lu", i, (unsigned long)rc);
    }

    ULONG need = 0;
    ULONG rc = fEnum(0 /* TraceGuidQueryList */, NULL, 0, NULL, 0, &need);
    CHECK((rc == ERROR_INSUFFICIENT_BUFFER || rc == ERROR_SUCCESS) && need >= 4u * sizeof(GUID),
          "EnumerateTraceGuidsEx(List) size rc=%lu need=%lu", (unsigned long)rc, (unsigned long)need);
    if (need >= 4u * sizeof(GUID)) {
        GUID *buf = (GUID *)calloc(1, need);
        ULONG ret = 0;
        rc = fEnum(0, NULL, 0, buf, need, &ret);
        CHECK(rc == ERROR_SUCCESS && ret <= need, "EnumerateTraceGuidsEx(List) fill rc=%lu ret=%lu",
              (unsigned long)rc, (unsigned long)ret);
        int found = 0;
        for (ULONG j = 0; j < ret / sizeof(GUID); j++) {
            for (int i = 0; i < 4; i++)
                if (memcmp(&buf[j], &gs[i], sizeof(GUID)) == 0) found++;
        }
        CHECK(found == 4, "EnumerateTraceGuidsEx found %d/4 providers", found);
        free(buf);
    }

    ULONG info_need = 0;
    rc = fEnum(1 /* TraceGuidQueryInfo */, &gs[0], sizeof(GUID), NULL, 0, &info_need);
    CHECK(rc == ERROR_INSUFFICIENT_BUFFER && info_need > 0, "EnumerateTraceGuidsEx(Info) size rc=%lu need=%lu",
          (unsigned long)rc, (unsigned long)info_need);
    if (info_need > 0) {
        void *ibuf = calloc(1, info_need);
        ULONG iret = 0;
        rc = fEnum(1, &gs[0], sizeof(GUID), ibuf, info_need, &iret);
        CHECK(rc == ERROR_SUCCESS && iret == info_need, "EnumerateTraceGuidsEx(Info) fill rc=%lu", (unsigned long)rc);
        free(ibuf);
    }

    for (int i = 0; i < 4; i++)
        if (hs[i]) fUnreg(hs[i]);
}

static void test_wldap32_hash_probe(void)
{
    typedef void *(WINAPI *pBerAlloc)(INT);
    typedef void (WINAPI *pBerFree)(void *, INT);

    HMODULE wl = LoadLibraryA("wldap32.dll");
    CHECK(wl != NULL, "LoadLibrary wldap32");
    if (!wl) return;
    pBerAlloc fAlloc = (pBerAlloc)GetProcAddress(wl, "ber_alloc_t");
    pBerFree  fFree  = (pBerFree)GetProcAddress(wl, "ber_free");
    CHECK(fAlloc && fFree, "wldap32 ber exports");
    if (!fAlloc || !fFree) return;

    void *bers[32];
    memset(bers, 0, sizeof(bers));
    int ok = 1;
    for (int i = 0; i < 32; i++) {
        bers[i] = fAlloc(1 /* LBER_USE_DER */);
        if (!bers[i]) { ok = 0; break; }
    }
    CHECK(ok, "ber_alloc_t x32");
    for (int i = 0; i < 32; i++)
        if (bers[i]) fFree(bers[i], 1);
}

/* ------------------------------------------------------------------ 3. H48-UNI-02 + H48-AV-07 MF / Mailslot / PCW / HTTP */

typedef struct MFEventQueueVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetEvent)(void *, DWORD, void **);
    HRESULT (WINAPI *BeginGetEvent)(void *, void *, void *);
    HRESULT (WINAPI *EndGetEvent)(void *, void *, void **);
    HRESULT (WINAPI *QueueEvent)(void *, void *);
    HRESULT (WINAPI *QueueEventParamVar)(void *, DWORD, REFGUID, HRESULT, const PROPVARIANT *);
    HRESULT (WINAPI *QueueEventParamUnk)(void *, DWORD, REFGUID, HRESULT, IUnknown *);
    HRESULT (WINAPI *Shutdown)(void *);
} MFEventQueueVtbl;

typedef struct MFPlayerVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Play)(void *);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Stop)(void *);
    HRESULT (WINAPI *FrameStep)(void *);
    HRESULT (WINAPI *SetPosition)(void *, const GUID *, const PROPVARIANT *);
    HRESULT (WINAPI *GetPosition)(void *, const GUID *, PROPVARIANT *);
    HRESULT (WINAPI *GetDuration)(void *, const GUID *, PROPVARIANT *);
    HRESULT (WINAPI *SetRate)(void *, float);
    HRESULT (WINAPI *GetRate)(void *, float *);
    HRESULT (WINAPI *GetSupportedRates)(void *, BOOL, float *, float *);
    HRESULT (WINAPI *GetState)(void *, DWORD *);
    HRESULT (WINAPI *CreateMediaItemFromURL)(void *, LPCWSTR, BOOL, DWORD_PTR, void **);
    HRESULT (WINAPI *CreateMediaItemFromObject)(void *, IUnknown *, BOOL, DWORD_PTR, void **);
    HRESULT (WINAPI *SetMediaItem)(void *, void *);
    HRESULT (WINAPI *ClearMediaItem)(void *);
    HRESULT (WINAPI *GetMediaItem)(void *, void **);
    HRESULT (WINAPI *GetVolume)(void *, float *);
    HRESULT (WINAPI *SetVolume)(void *, float);
    HRESULT (WINAPI *GetBalance)(void *, float *);
    HRESULT (WINAPI *SetBalance)(void *, float);
    HRESULT (WINAPI *GetMute)(void *, BOOL *);
    HRESULT (WINAPI *SetMute)(void *, BOOL);
    HRESULT (WINAPI *GetNativeVideoSize)(void *, SIZE *, SIZE *);
    HRESULT (WINAPI *GetIdealVideoSize)(void *, SIZE *, SIZE *);
    HRESULT (WINAPI *SetVideoSourceRect)(void *, const void *);
    HRESULT (WINAPI *GetVideoSourceRect)(void *, void *);
    HRESULT (WINAPI *SetAspectRatioMode)(void *, DWORD);
    HRESULT (WINAPI *GetAspectRatioMode)(void *, DWORD *);
    HRESULT (WINAPI *GetVideoWindow)(void *, HWND *);
    HRESULT (WINAPI *UpdateVideo)(void *);
    HRESULT (WINAPI *SetBorderColor)(void *, DWORD);
    HRESULT (WINAPI *GetBorderColor)(void *, DWORD *);
    HRESULT (WINAPI *InsertEffect)(void *, IUnknown *, BOOL);
    HRESULT (WINAPI *RemoveEffect)(void *, IUnknown *);
    HRESULT (WINAPI *RemoveAllEffects)(void *);
    HRESULT (WINAPI *Shutdown)(void *);
} MFPlayerVtbl;

static void test_mf_deques_and_asf(void)
{
    typedef HRESULT (WINAPI *pMFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pMFShutdown)(void);
    typedef HRESULT (WINAPI *pMFCreateEQ)(void **);

    HMODULE mfp = LoadLibraryA("mfplat.dll");
    CHECK(mfp != NULL, "LoadLibrary mfplat");
    if (mfp) {
        pMFStartup fStart = (pMFStartup)GetProcAddress(mfp, "MFStartup");
        pMFShutdown fStop = (pMFShutdown)GetProcAddress(mfp, "MFShutdown");
        pMFCreateEQ fEq = (pMFCreateEQ)GetProcAddress(mfp, "MFCreateEventQueue");
        CHECK(fStart && fStop && fEq, "mfplat exports");
        if (fStart && fStop && fEq && fStart(0x00020070u, 0) == S_OK) {
            void *eq = NULL;
            CHECK(fEq(&eq) == S_OK && eq != NULL, "MFCreateEventQueue");
            if (eq) {
                MFEventQueueVtbl *vt = *(MFEventQueueVtbl **)eq;
                int queued_ok = 1;
                for (int i = 0; i < 40; i++) {
                    if (vt->QueueEventParamVar(eq, 100u + (DWORD)i, &GUID_NULL, S_OK, NULL) != S_OK) {
                        queued_ok = 0; break;
                    }
                }
                CHECK(queued_ok, "MFEventQueue QueueEventParamVar x40");
                int got = 0;
                for (int i = 0; i < 40; i++) {
                    IUnknown *ev = NULL;
                    if (vt->GetEvent(eq, 1 /* MF_EVENT_FLAG_NO_WAIT */, (void **)&ev) == S_OK && ev) {
                        IUnknown_Release(ev);
                        got++;
                    }
                }
                CHECK(got == 40, "MFEventQueue drained %d/40", got);
                vt->Shutdown(eq);
                vt->Release(eq);
            }
            fStop();
        }
    }

    /* mfplay.dll guarded cmds_ pushes */
    typedef HRESULT (WINAPI *pMFPCreate)(LPCWSTR, BOOL, DWORD, void *, HWND, void **);
    HMODULE hplay = LoadLibraryA("mfplay.dll");
    CHECK(hplay != NULL, "LoadLibrary mfplay");
    if (hplay) {
        pMFPCreate fCreate = (pMFPCreate)GetProcAddress(hplay, "MFPCreateMediaPlayer");
        CHECK(fCreate != NULL, "GetProcAddress MFPCreateMediaPlayer");
        if (fCreate) {
            void *player = NULL;
            HRESULT hr = fCreate(NULL, FALSE, 0, NULL, NULL, &player);
            CHECK(hr == S_OK && player != NULL, "MFPCreateMediaPlayer hr=0x%lx", (unsigned long)hr);
            if (player) {
                MFPlayerVtbl *vt = *(MFPlayerVtbl **)player;
                CHECK(vt->SetVolume(player, 0.5f) == S_OK, "mfplay SetVolume");
                CHECK(vt->SetBalance(player, 0.0f) == S_OK, "mfplay SetBalance");
                CHECK(vt->SetMute(player, TRUE) == S_OK, "mfplay SetMute");
                CHECK(vt->SetRate(player, 1.0f) == S_OK, "mfplay SetRate");
                CHECK(vt->ClearMediaItem(player) == S_OK, "mfplay ClearMediaItem");
                CHECK(vt->Shutdown(player) == S_OK, "mfplay Shutdown");
                vt->Release(player);
            }
        }
    }

    /* mf.dll ASF ContentInfo x20 (live_content_infos hash probe + rehash) */
    typedef HRESULT (WINAPI *pCreateCI)(IUnknown **);
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hmf != NULL, "LoadLibrary mf");
    if (hmf) {
        pCreateCI fCI = (pCreateCI)GetProcAddress(hmf, "MFCreateASFContentInfo");
        CHECK(fCI != NULL, "GetProcAddress MFCreateASFContentInfo");
        if (fCI) {
            IUnknown *cis[20];
            memset(cis, 0, sizeof(cis));
            int ok = 1;
            for (int i = 0; i < 20; i++) {
                if (fCI(&cis[i]) != S_OK || !cis[i]) { ok = 0; break; }
            }
            CHECK(ok, "MFCreateASFContentInfo x20");
            for (int i = 0; i < 20; i++)
                if (cis[i]) IUnknown_Release(cis[i]);
        }
    }
}

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } US_LOCAL;
typedef struct { ULONG Length; HANDLE RootDirectory; US_LOCAL *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OA_LOCAL;
typedef struct { union { LONG Status; void *Pointer; } u; ULONG_PTR Information; } IOSB_LOCAL;

static void test_mailslot_pcw_httpapi_deques(void)
{
    /* 1. Async mailslot via NtCreateMailslotFile (CreateOptions=0) -> overlapped ReadFile -> pending_reads deque */
    typedef LONG (WINAPI *pNtCreateMailslotFile)(HANDLE *, ULONG, OA_LOCAL *, IOSB_LOCAL *, ULONG, ULONG, ULONG, LARGE_INTEGER *);
    HMODULE ntd = GetModuleHandleA("ntdll.dll");
    pNtCreateMailslotFile fNtCrMs = ntd ? (pNtCreateMailslotFile)GetProcAddress(ntd, "NtCreateMailslotFile") : NULL;
    CHECK(fNtCrMs != NULL, "GetProcAddress NtCreateMailslotFile");
    if (fNtCrMs) {
        WCHAR nt_name[80], win_name[80];
        wsprintfW(nt_name, L"\\??\\MAILSLOT\\h48_ms_%lu", (unsigned long)GetCurrentProcessId());
        wsprintfW(win_name, L"\\\\.\\mailslot\\h48_ms_%lu", (unsigned long)GetCurrentProcessId());
        US_LOCAL us = { (USHORT)(wcslen(nt_name) * sizeof(WCHAR)), (USHORT)((wcslen(nt_name) + 1) * sizeof(WCHAR)), nt_name };
        OA_LOCAL oa = { sizeof(oa), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
        IOSB_LOCAL iosb;
        memset(&iosb, 0, sizeof(iosb));
        LARGE_INTEGER forever; forever.QuadPart = -1;
        HANDLE hSrv = NULL;
        LONG st = fNtCrMs(&hSrv, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, 0 /* async */, 0, 256, &forever);
        CHECK(st == 0 && hSrv != NULL, "NtCreateMailslotFile st=0x%lx", (unsigned long)st);
        if (st == 0 && hSrv) {
            HANDLE hCli = CreateFileW(win_name, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hCli != INVALID_HANDLE_VALUE, "CreateFileW mailslot err=%lu", (unsigned long)GetLastError());
            if (hCli != INVALID_HANDLE_VALUE) {
                OVERLAPPED ov;
                memset(&ov, 0, sizeof(ov));
                ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                char rbuf[32] = {0};
                DWORD got = 0;
                BOOL ok = ReadFile(hSrv, rbuf, sizeof(rbuf), &got, &ov);
                DWORD err = GetLastError();
                CHECK(!ok && err == ERROR_IO_PENDING, "overlapped mailslot ReadFile ok=%d err=%lu", ok, (unsigned long)err);
                const char msg[] = "H48_MS_OK";
                DWORD wr = 0;
                CHECK(WriteFile(hCli, msg, (DWORD)sizeof(msg), &wr, NULL) && wr == sizeof(msg), "mailslot WriteFile");
                CHECK(GetOverlappedResult(hSrv, &ov, &got, TRUE) && got == sizeof(msg) && memcmp(rbuf, msg, sizeof(msg)) == 0,
                      "mailslot GetOverlappedResult got=%lu", (unsigned long)got);
                CloseHandle(ov.hEvent);
                CloseHandle(hCli);
            }
            CloseHandle(hSrv);
        }
    }

    /* 2. kernelbase PcwCreateNotifier + PcwSendNotification x20 (n->pending deque) */
    typedef LONG (WINAPI *pPcwCreate)(HANDLE *, const US_LOCAL *);
    typedef LONG (WINAPI *pPcwSend)(HANDLE, ULONG, const void *, ULONG, void *, ULONG, ULONG *, void *);
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    pPcwCreate fPcwCreate = kb ? (pPcwCreate)GetProcAddress(kb, "PcwCreateNotifier") : NULL;
    pPcwSend   fPcwSend   = kb ? (pPcwSend)GetProcAddress(kb, "PcwSendNotification") : NULL;
    CHECK(fPcwCreate && fPcwSend, "kernelbase PCW exports");
    if (fPcwCreate && fPcwSend) {
        WCHAR cs_buf[] = L"H48TestCounterSet1440";
        US_LOCAL cs = { (USHORT)(wcslen(cs_buf) * sizeof(WCHAR)), (USHORT)((wcslen(cs_buf) + 1) * sizeof(WCHAR)), cs_buf };
        HANDLE hn = NULL;
        LONG st = fPcwCreate(&hn, &cs);
        CHECK(st == 0 && hn != NULL, "PcwCreateNotifier st=0x%lx", (unsigned long)st);
        if (st == 0 && hn) {
            int ok = 1;
            for (int i = 0; i < 20; i++) {
                ULONG br = 99;
                DWORD payload = (DWORD)i;
                if (fPcwSend(hn, 1, &payload, sizeof(payload), NULL, 0, &br, NULL) != 0 || br != 0) {
                    ok = 0; break;
                }
            }
            CHECK(ok, "PcwSendNotification x20");
            CloseHandle(hn);
        }
    }

    /* 3. httpapi HttpCreateRequestQueue + overlapped HttpReceiveHttpRequest (q->recv_ops deque) */
    typedef struct { USHORT MajorVersion; USHORT MinorVersion; } HTTPAPI_VER_;
    typedef ULONG (WINAPI *pHttpInit)(HTTPAPI_VER_, ULONG, void *);
    typedef ULONG (WINAPI *pHttpTerm)(ULONG, void *);
    typedef ULONG (WINAPI *pHttpCreateQ)(HTTPAPI_VER_, PCWSTR, void *, ULONG, HANDLE *);
    typedef ULONG (WINAPI *pHttpRecv)(HANDLE, ULONGLONG, ULONG, void *, ULONG, ULONG *, LPOVERLAPPED);
    typedef ULONG (WINAPI *pHttpShutQ)(HANDLE);
    typedef ULONG (WINAPI *pHttpCloseQ)(HANDLE);

    HMODULE hhttp = LoadLibraryA("httpapi.dll");
    CHECK(hhttp != NULL, "LoadLibrary httpapi");
    if (hhttp) {
        pHttpInit    fInit  = (pHttpInit)GetProcAddress(hhttp, "HttpInitialize");
        pHttpTerm    fTerm  = (pHttpTerm)GetProcAddress(hhttp, "HttpTerminate");
        pHttpCreateQ fCrQ   = (pHttpCreateQ)GetProcAddress(hhttp, "HttpCreateRequestQueue");
        pHttpRecv    fRecv  = (pHttpRecv)GetProcAddress(hhttp, "HttpReceiveHttpRequest");
        pHttpShutQ   fShutQ = (pHttpShutQ)GetProcAddress(hhttp, "HttpShutdownRequestQueue");
        pHttpCloseQ  fClsQ  = (pHttpCloseQ)GetProcAddress(hhttp, "HttpCloseRequestQueue");
        CHECK(fInit && fTerm && fCrQ && fRecv && fShutQ && fClsQ, "httpapi exports");
        if (fInit && fTerm && fCrQ && fRecv && fShutQ && fClsQ) {
            HTTPAPI_VER_ v2 = { 2, 0 };
            ULONG rc = fInit(v2, 1 /* HTTP_INITIALIZE_SERVER */, NULL);
            CHECK(rc == NO_ERROR, "HttpInitialize rc=%lu", (unsigned long)rc);
            if (rc == NO_ERROR) {
                HANDLE hq = NULL;
                rc = fCrQ(v2, NULL, NULL, 0, &hq);
                CHECK(rc == NO_ERROR && hq != NULL, "HttpCreateRequestQueue rc=%lu", (unsigned long)rc);
                if (rc == NO_ERROR && hq) {
                    OVERLAPPED ov;
                    memset(&ov, 0, sizeof(ov));
                    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                    uint8_t req_buf[4096];
                    rc = fRecv(hq, 0, 0, req_buf, sizeof(req_buf), NULL, &ov);
                    CHECK(rc == ERROR_IO_PENDING, "overlapped HttpReceiveHttpRequest rc=%lu", (unsigned long)rc);
                    fShutQ(hq);
                    WaitForSingleObject(ov.hEvent, 2000);
                    CloseHandle(ov.hEvent);
                    fClsQ(hq);
                }
                fTerm(1, NULL);
            }
        }
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_pidl_over_64k_and_fault();
    test_atlthunk_multi_slab();
    test_etw_enumerate_guids();
    test_wldap32_hash_probe();
    test_mf_deques_and_asf();
    test_mailslot_pcw_httpapi_deques();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H48_P1_UNI02_05_AV7_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H48_P1_UNI02_05_AV7_1440 OK\n");
    return 0;
}
