/* DirectSound: cursors, position notifications and what is mixed (Wave 1440, DSOUND-POS). One argument runs one part, none all but the last two:
 * "smooth"  WAS-8: the play cursor goes on between two quanta of the server (golden: steps of 21 ms), never backwards
 * "freq"    SDR-5: SetFrequency does not move the play cursor
 * "release" DSR-3: no position notification is set after the last Release, also after SetCurrentPosition
 * "refill"  DSR-1, DSR-2: programs that refill a ring at its notifications, or up to a lead before the play cursor, are never too
 *           late. An entry of its own: on the mock's virtual clock, so a slow PC changes nothing
 * "inf"     SDR-4: a 3D sound goes on after SetVelocity with infinity
 * "primary" SDR-10: a primary format that cannot be mixed: the mixer stays inside the buffer; DSP-1: the cursor of a primary
 *           buffer the program writes never goes back
 * "silent"  SDR-11: the cursor and the end of a buffer nobody can hear are those of a loud one
 * "copy"    SDR-18: CommitDeferredSettings reaches the settings a duplicate took over
 * "persist" SDR-19: Save and Load of an effect keep its parameters
 * "reflect" SDR-20: the last early reflection of the I3DL2 reverb comes at 1.89 times the longest delay
 * "cost"    for `perf stat`, with "silent" or "loud": 32 loops; with "listener": 32 3D buffers and a moving listener */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <dsound.h>
#include <mmreg.h>
#include <mediaobj.h>
#include <mmdeviceapi.h>
#include <endpointvolume.h>
#include <math.h>
#include <stdio.h>

DEFINE_GUID(TYPE_Audio, 0x73647561, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(SUBTYPE_Float, 0x00000003, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(FORMAT_Wfx, 0x05589f81, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
/* only forward-declared in mingw-w64's endpointvolume.h */
DEFINE_GUID(IID_IAudioMeterInformation_, 0xc02216f6, 0x8c67, 0x4b5b, 0x9d, 0x00, 0xd0, 0x08, 0xe7, 0x3e, 0x00, 0x64);
typedef struct Meter { const struct { void *qi, *addref; ULONG (WINAPI *Release)(struct Meter *); HRESULT (WINAPI *GetPeakValue)(struct Meter *, float *); } *v; } Meter;

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { g_fail++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)

static IDirectSound8 *ds;

static IDirectSoundBuffer *make(DWORD flags, DWORD rate, WORD ch, DWORD bytes)
{
    WAVEFORMATEX w = { WAVE_FORMAT_PCM, ch, rate, rate * ch * 2, ch * 2, 16, 0 };
    DSBUFFERDESC d = { sizeof d, flags | DSBCAPS_GLOBALFOCUS | DSBCAPS_GETCURRENTPOSITION2, bytes, 0, &w };
    IDirectSoundBuffer *b = NULL;
    HRESULT hr = IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL);
    if (hr != DS_OK) { printf("CreateSoundBuffer %#lx\n", hr); exit(1); }
    void *p; DWORD n;
    IDirectSoundBuffer_Lock(b, 0, 0, &p, &n, NULL, NULL, DSBLOCK_ENTIREBUFFER);
    for (DWORD i = 0; i < n / 2; i++) ((short *)p)[i] = (short)(i % 100 * 100);
    IDirectSoundBuffer_Unlock(b, p, n, NULL, 0);
    return b;
}
static DWORD play_at(IDirectSoundBuffer *b) { DWORD p = 0; IDirectSoundBuffer_GetCurrentPosition(b, &p, NULL); return p; }
static DWORD write_at(IDirectSoundBuffer *b) { DWORD w = 0; IDirectSoundBuffer_GetCurrentPosition(b, NULL, &w); return w; }
static LONGLONG us(void) { LARGE_INTEGER q, f; QueryPerformanceCounter(&q); QueryPerformanceFrequency(&f); return q.QuadPart * 1000000 / f.QuadPart; }

static void part_smooth(void)
{
    enum { LEN = 48000 * 4 };
    IDirectSoundBuffer *b = make(0, 48000, 2, LEN);
    CHECK(IDirectSoundBuffer_Play(b, 0, 0, DSBPLAY_LOOPING) == DS_OK, "Play");
    while (play_at(b) == 0) Sleep(1);
    DWORD last = play_at(b), first = last, moves = 0, back = 0, ahead = 0, lead_max = 0, n = 0;
    LONGLONG t0 = us();
    for (; us() - t0 < 300000; n++) {
        DWORD p, w;
        IDirectSoundBuffer_GetCurrentPosition(b, &p, &w);
        moves += p != last;
        back += (p + LEN - last) % LEN > LEN / 2;
        const DWORD lead = (w + LEN - p) % LEN;
        ahead += lead > LEN / 2;   /* it has passed the write cursor */
        if (lead > lead_max && lead <= LEN / 2) lead_max = lead;
        last = p;
        Sleep(1);
    }
    const DWORD ms = (DWORD)((us() - t0) / 1000), way = (last + LEN - first) % LEN / 192;
    printf("smooth: %lu reads in %lu ms, %lu moves, %lu ms played, write cursor at most %lu ms ahead\n", n, ms, moves, way, lead_max / 192);
    CHECK(moves > n * 3 / 4, "the play cursor moved in %lu of %lu reads", moves, n);
    CHECK(!back && !ahead, "%lu steps back, %lu times beyond the write cursor", back, ahead);
    CHECK(lead_max <= 30 * 192, "the write cursor is %lu bytes ahead", lead_max);   /* the device's buffer, as before */
    CHECK(way + 25 >= ms && way <= ms + 45, "%lu ms played in %lu ms", way, ms);
    IDirectSoundBuffer_Release(b);
}

static void part_freq(void)
{
    enum { LEN = 88200 * 2 };
    IDirectSoundBuffer *b = make(DSBCAPS_CTRLFREQUENCY, 22050, 1, LEN);
    LONG worst = 0;
    CHECK(IDirectSoundBuffer_Play(b, 0, 0, DSBPLAY_LOOPING) == DS_OK, "Play");
    Sleep(60);
    for (int i = 0; i < 12; i++) {
        Sleep(12);
        DWORD a = play_at(b);
        LONGLONG t = us();
        IDirectSoundBuffer_SetFrequency(b, i & 1 ? 22050 : 88200);
        DWORD c = play_at(b);
        t = us() - t;
        LONG step = (LONG)((c + LEN - a) % LEN);
        if (step > LEN / 2) step -= LEN;
        const LONG most = (LONG)(t * 88200 * 2 / 1000000) + 400;   /* what is played between the two reads */
        if (labs(step) > labs(worst)) worst = step;
        CHECK(step >= 0 && step <= most + 1024 * 2 * 88200 / 48000, "SetFrequency %d: the play cursor moved by %ld bytes in %lld us", i, step, t);
    }
    printf("freq: the longest step over SetFrequency is %ld bytes\n", worst);
    IDirectSoundBuffer_Release(b);
}

static void part_release(void)
{
    enum { N = 100 };
    int set = 0;
    for (int k = 0; k < 10; k++) {
        IDirectSoundBuffer *b = make(DSBCAPS_CTRLPOSITIONNOTIFY, 48000, 2, 48000 * 4);
        IDirectSoundNotify *n = NULL;
        DSBPOSITIONNOTIFY pn[N];
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundNotify, (void **)&n);
        for (int i = 0; i < N; i++) { pn[i].dwOffset = i * 1920; pn[i].hEventNotify = ev; }   /* one each 10 ms */
        CHECK(IDirectSoundNotify_SetNotificationPositions(n, N, pn) == DS_OK, "SetNotificationPositions");
        IDirectSoundNotify_Release(n);
        IDirectSoundBuffer_Play(b, 0, 0, DSBPLAY_LOOPING);
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "no notification");
        Sleep(30 + k);
        CHECK(IDirectSoundBuffer_SetCurrentPosition(b, 0) == DS_OK, "SetCurrentPosition");
        CHECK(IDirectSoundBuffer_Release(b) == 0, "a reference is left");
        ResetEvent(ev);
        set += WaitForSingleObject(ev, 25) == WAIT_OBJECT_0;
        CloseHandle(ev);
    }
    CHECK(!set, "notifications after the last Release in %d of 10", set);
}

static LONGLONG (WINAPI *hook)(int);
static void step(IDirectSoundBuffer *b)   /* 1 ms on the mock's clock; the mixer gets up to 2 ms to answer each event of the stream */
{
    static int n;
    const DWORD w = write_at(b);
    CHECK(hook(0x40000 | 1000) == 0, "the stream's thread does not go back to sleep");
    if (++n % 10) return;
    for (LONGLONG end = us() + 2000; write_at(b) == w && us() < end; ) Sleep(0);
}
/* a ring of `parts` parts of ms: at the notification at the start of part i, `after` ms later, part i + ahead is written */
static void refill(DWORD parts, DWORD ms, DWORD ahead, DWORD after)
{
    const DWORD part = ms * 192;
    IDirectSoundBuffer *b = make(DSBCAPS_CTRLPOSITIONNOTIFY, 48000, 2, parts * part);
    IDirectSoundNotify *n = NULL;
    DSBPOSITIONNOTIFY pn[20];
    LONGLONG due[20] = { 0 };
    int writes = 0, late = 0;
    IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundNotify, (void **)&n);
    for (DWORD i = 0; i < parts; i++) { pn[i].dwOffset = i * part; pn[i].hEventNotify = CreateEventW(NULL, FALSE, FALSE, NULL); }
    CHECK(IDirectSoundNotify_SetNotificationPositions(n, parts, pn) == DS_OK, "SetNotificationPositions");
    IDirectSoundNotify_Release(n);
    IDirectSoundBuffer_Play(b, 0, 0, DSBPLAY_LOOPING);
    const LONGLONG end = hook(17) / 1000000 + 1200;
    for (LONGLONG now; (now = hook(17) / 1000000) < end; step(b))
        for (DWORD i = 0; i < parts; i++) {
            if (WaitForSingleObject(pn[i].hEventNotify, 0) == WAIT_OBJECT_0) due[i] = now + after;
            if (!due[i] || due[i] > now) continue;
            due[i] = 0;
            writes++;
            late += (write_at(b) / part + parts - i) % parts >= ahead;   /* the mixer reads it already */
        }
    printf("refill: %lu parts of %lu ms, %lu ahead, %lu ms after the event: %d of %d too late\n", parts, ms, ahead, after, late, writes);
    CHECK(!late && writes > 5, "%d of %d too late", late, writes);
    IDirectSoundBuffer_Release(b);
    for (DWORD i = 0; i < parts; i++) CloseHandle(pn[i].hEventNotify);
}
/* every `poll` ms the program has written up to `lead` ms behind the play cursor */
static void refill_poll(DWORD poll, DWORD lead)
{
    enum { LEN = 48000 * 4 };
    IDirectSoundBuffer *b = make(0, 48000, 2, LEN);
    LONGLONG read = 0, written = lead * 192;   /* by the mixer, by the program */
    DWORD w = 0, writes = 0, late = 0;
    IDirectSoundBuffer_Play(b, 0, 0, DSBPLAY_LOOPING);
    const LONGLONG end = hook(17) / 1000000 + 1800;
    for (LONGLONG now, next = 0; (now = hook(17) / 1000000) < end; step(b)) {
        if (now < next) continue;
        next = now + poll;
        DWORD p, at;
        IDirectSoundBuffer_GetCurrentPosition(b, &p, &at);
        read += (at + LEN - w) % LEN;
        w = at;
        writes++;
        late += read > written;
        const LONGLONG to = read - (at + LEN - p) % LEN + lead * 192;
        if (to > written) written = to;
    }
    printf("refill: every %lu ms up to %lu ms: %lu of %lu too late\n", poll, lead, late, writes);
    CHECK(!late && read > 192 * 1000, "%lu of %lu too late, %lld bytes mixed", late, writes, read);
    IDirectSoundBuffer_Release(b);
}
static void part_refill(void)
{
    static const struct { DWORD parts, ms, ahead, after; } t[] = { { 8, 50, 1, 0 }, { 10, 40, 1, 0 }, { 20, 20, 2, 0 }, { 16, 25, 2, 0 }, { 20, 10, 5, 0 }, { 2, 100, 1, 60 } };
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) refill(t[i].parts, t[i].ms, t[i].ahead, t[i].after);
    refill_poll(16, 60);
    refill_poll(33, 80);
}

static void part_inf(void)
{
    static const float v[][3] = { { INFINITY, 0, 0 }, { 0, -INFINITY, 0 }, { 0, 0, INFINITY } };
    for (int i = 0; i < 3; i++) {
        IDirectSoundBuffer *b = make(DSBCAPS_CTRL3D, 22050, 1, 44100);
        IDirectSound3DBuffer *b3 = NULL;
        DWORD st = 0;
        IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSound3DBuffer, (void **)&b3);
        IDirectSound3DBuffer_SetPosition(b3, 0, 0, 2, DS3D_IMMEDIATE);
        CHECK(IDirectSound3DBuffer_SetVelocity(b3, v[i][0], v[i][1], v[i][2], DS3D_IMMEDIATE) == DS_OK, "SetVelocity");
        IDirectSoundBuffer_Play(b, 0, 0, 0);
        LONGLONG t = us();
        Sleep(100);
        const DWORD w = write_at(b);
        t = us() - t;
        IDirectSoundBuffer_GetStatus(b, &st);
        CHECK(st == DSBSTATUS_PLAYING && w > 1000 && w <= (t + 80000) * 88200 / 1000000, "%d: status %lu, write cursor %lu after %lld us", i, st, w, t);
        IDirectSound3DBuffer_Release(b3);
        IDirectSoundBuffer_Release(b);
    }
}

static void part_primary(void)
{
    DSBUFFERDESC d = { sizeof d, DSBCAPS_PRIMARYBUFFER };
    IDirectSoundBuffer *p = NULL;
    IMMDeviceEnumerator *en = NULL; IMMDevice *dev = NULL; Meter *m = NULL;
    CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    IMMDevice_Activate(dev, &IID_IAudioMeterInformation_, CLSCTX_ALL, NULL, (void **)&m);
    CHECK(IDirectSound8_CreateSoundBuffer(ds, &d, &p, NULL) == DS_OK && m, "primary buffer, meter");
    float peak = 0, v = 1;
    if (!m) return;
    for (int i = 0, quiet = 0; quiet < 30 && i < 300; i++) { m->v->GetPeakValue(m, &v); quiet = v == 0 ? quiet + 1 : 0; Sleep(5); }   /* what played before is over */
    /* 8-bit stereo at first; ALAW, 8-bit mono, is taken and kept for GetFormat at this level */
    WAVEFORMATEX w = { WAVE_FORMAT_ALAW, 1, 44100, 44100, 1, 8, 0 }, got;
    CHECK(IDirectSoundBuffer_SetFormat(p, &w) == DS_OK, "SetFormat");
    CHECK(IDirectSoundBuffer_GetFormat(p, &got, sizeof got, NULL) == DS_OK && got.wFormatTag == WAVE_FORMAT_ALAW, "GetFormat");
    CHECK(IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_WRITEPRIMARY) == DS_OK, "SetCooperativeLevel");   /* silence */
    CHECK(IDirectSoundBuffer_Play(p, 0, 0, DSBPLAY_LOOPING) == DS_OK, "Play");
    DSBCAPS c = { sizeof c };
    IDirectSoundBuffer_GetCaps(p, &c);
    DWORD last = play_at(p), back = 0, reads = 0;
    for (LONGLONG end = us() + 250000, next = 0; us() < end; reads++) {
        const DWORD at = play_at(p);
        const DWORD step = (at + c.dwBufferBytes - last) % c.dwBufferBytes;
        back += step > c.dwBufferBytes * 3 / 4;
        last = at;
        if (us() < next) continue;
        next = us() + 5000;
        m->v->GetPeakValue(m, &v);
        if (v > peak) peak = v;
    }
    CHECK(peak == 0, "a silent primary buffer is heard at %f: read beyond its end", peak);
    CHECK(!back, "the play cursor went back %lu times in %lu reads", back, reads);
    IDirectSoundBuffer_Stop(p);
    IDirectSoundBuffer_Release(p);
    CHECK(IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY) == DS_OK, "SetCooperativeLevel");
    m->v->Release(m); IMMDevice_Release(dev); IMMDeviceEnumerator_Release(en);
}

/* the write cursors of two buffers at the same moment: no pass between the reads */
static void both(IDirectSoundBuffer *a, IDirectSoundBuffer *b, DWORD *x, DWORD *y)
{
    do { *x = write_at(a); *y = write_at(b); } while (write_at(a) != *x);
}
static void play_both(IDirectSoundBuffer *a, IDirectSoundBuffer *b, DWORD flags)   /* from the same pass on */
{
    for (int i = 0; i < 50; i++) {
        IDirectSoundBuffer_Play(a, 0, 0, flags);
        IDirectSoundBuffer_Play(b, 0, 0, flags);
        DWORD x, y;
        both(a, b, &x, &y);
        if (!x && !y) return;
        IDirectSoundBuffer_Stop(a); IDirectSoundBuffer_Stop(b);
        IDirectSoundBuffer_SetCurrentPosition(a, 0); IDirectSoundBuffer_SetCurrentPosition(b, 0);
    }
    CHECK(0, "the two buffers never started in one pass");
}

static void part_silent(void)
{
    enum { LEN = 5003 * 2 };
    static const DWORD rates[] = { 48000, 44100, 11025, 96001, 200000 };
    for (int r = 0; r < 5; r++) {
        IDirectSoundBuffer *a = make(DSBCAPS_CTRLVOLUME, rates[r], 1, LEN), *b = make(DSBCAPS_CTRLVOLUME, rates[r], 1, LEN);
        DWORD x, y, sa, sb;
        IDirectSoundBuffer_SetVolume(b, DSBVOLUME_MIN);
        play_both(a, b, DSBPLAY_LOOPING);
        for (int i = 0; i < 8; i++) {
            Sleep(8);
            both(a, b, &x, &y);
            CHECK(x == y, "%lu Hz: loud %lu, silent %lu", rates[r], x, y);
        }
        IDirectSoundBuffer_Play(a, 0, 0, 0); IDirectSoundBuffer_Play(b, 0, 0, 0);   /* to the end now */
        int n = 0;
        do { Sleep(2); IDirectSoundBuffer_GetStatus(a, &sa); IDirectSoundBuffer_GetStatus(b, &sb); } while ((sa || sb) && ++n < 1000);
        both(a, b, &x, &y);
        CHECK(!sa && !sb && !x && !y, "%lu Hz: status %lu, %lu, cursors %lu, %lu", rates[r], sa, sb, x, y);
        IDirectSoundBuffer_Release(a); IDirectSoundBuffer_Release(b);
    }
}

static void part_copy(void)
{
    IDirectSoundBuffer *b = make(DSBCAPS_CTRL3D, 48000, 1, 96000), *c = NULL, *ref = make(0, 48000, 1, 96000), *prim = NULL;
    DSBUFFERDESC d = { sizeof d, DSBCAPS_PRIMARYBUFFER | DSBCAPS_CTRL3D };
    IDirectSound3DListener *l = NULL;
    IDirectSound3DBuffer *b3 = NULL;
    IDirectSound8_CreateSoundBuffer(ds, &d, &prim, NULL);
    IDirectSoundBuffer_QueryInterface(prim, &IID_IDirectSound3DListener, (void **)&l);
    IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSound3DBuffer, (void **)&b3);
    IDirectSound3DBuffer_SetPosition(b3, 0, 0, 1, DS3D_IMMEDIATE);
    IDirectSound3DBuffer_SetVelocity(b3, 0, 0, 1000, DS3D_DEFERRED);   /* away from the listener: 2/3 of the frequency */
    CHECK(IDirectSound8_DuplicateSoundBuffer(ds, b, &c) == DS_OK, "DuplicateSoundBuffer");
    CHECK(IDirectSound3DListener_CommitDeferredSettings(l) == DS_OK, "CommitDeferredSettings");
    play_both(ref, c, DSBPLAY_LOOPING);
    DWORD x, y;
    do { Sleep(5); both(ref, c, &x, &y); } while (x < 9600);
    CHECK(y * 100 > x * 60 && y * 100 < x * 72, "the duplicate played %lu bytes, a buffer without 3D %lu", y, x);
    IDirectSound3DListener_SetVelocity(l, 0, 0, 1000, DS3D_IMMEDIATE);   /* SDR-12: the listener follows it, counted at the next pass */
    IDirectSoundBuffer_Stop(ref); IDirectSoundBuffer_Stop(c);
    IDirectSoundBuffer_SetCurrentPosition(ref, 0); IDirectSoundBuffer_SetCurrentPosition(c, 0);
    play_both(ref, c, DSBPLAY_LOOPING);
    do { Sleep(5); both(ref, c, &x, &y); } while (x < 9600);
    CHECK(labs((LONG)(x - y)) <= 4, "the duplicate with the listener's velocity played %lu bytes, a buffer without 3D %lu", y, x);
    IDirectSound3DListener_SetVelocity(l, 0, 0, 0, DS3D_IMMEDIATE);
    IDirectSound3DBuffer_Release(b3); IDirectSound3DListener_Release(l);
    IDirectSoundBuffer_Release(b); IDirectSoundBuffer_Release(c); IDirectSoundBuffer_Release(ref); IDirectSoundBuffer_Release(prim);
}

static void part_persist(void)
{
    IDirectSoundFXI3DL2Reverb *a = NULL, *b = NULL;
    IPersistStream *pa = NULL, *pb = NULL;
    IStream *s = NULL;
    ULARGE_INTEGER size = { 0 }, end = { 0 };
    DSFXI3DL2Reverb v, w;
    CoCreateInstance(&GUID_DSFX_STANDARD_I3DL2REVERB, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectSoundFXI3DL2Reverb, (void **)&a);
    CoCreateInstance(&GUID_DSFX_STANDARD_I3DL2REVERB, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectSoundFXI3DL2Reverb, (void **)&b);
    if (!a || !b) { CHECK(0, "no effect"); return; }
    IDirectSoundFXI3DL2Reverb_QueryInterface(a, &IID_IPersistStream, (void **)&pa);
    IDirectSoundFXI3DL2Reverb_QueryInterface(b, &IID_IPersistStream, (void **)&pb);
    IDirectSoundFXI3DL2Reverb_GetAllParameters(a, &v);
    v.lRoom = -123; v.flDecayTime = 7.5f; v.flHFReference = 1234;
    CHECK(IDirectSoundFXI3DL2Reverb_SetAllParameters(a, &v) == DS_OK, "SetAllParameters");
    CreateStreamOnHGlobal(NULL, TRUE, &s);
    CHECK(IPersistStream_GetSizeMax(pa, &size) == S_OK && IPersistStream_Save(pa, s, TRUE) == S_OK, "Save");
    IStream_Seek(s, (LARGE_INTEGER){ 0 }, STREAM_SEEK_CUR, &end);
    CHECK(end.QuadPart == size.QuadPart && end.QuadPart, "Save wrote %llu bytes, GetSizeMax says %llu", end.QuadPart, size.QuadPart);
    IStream_Seek(s, (LARGE_INTEGER){ 0 }, STREAM_SEEK_SET, NULL);
    CHECK(IPersistStream_Load(pb, s) == S_OK, "Load");
    IDirectSoundFXI3DL2Reverb_GetAllParameters(b, &w);
    CHECK(!memcmp(&v, &w, sizeof v), "Load: room %ld, decay %f", w.lRoom, w.flDecayTime);
    CHECK(FAILED(IPersistStream_Load(pb, s)), "Load at the end of the stream");
    IDirectSoundFXI3DL2Reverb_GetAllParameters(b, &w);
    CHECK(!memcmp(&v, &w, sizeof v), "a failed Load changed the parameters");
    IStream_Release(s); IPersistStream_Release(pa); IPersistStream_Release(pb);
    IDirectSoundFXI3DL2Reverb_Release(a); IDirectSoundFXI3DL2Reverb_Release(b);
}

static void part_reflect(void)
{
    enum { N = 48000 };
    IDirectSoundFXI3DL2Reverb *a = NULL;
    IMediaObject *mo = NULL; IMediaObjectInPlace *ip = NULL;
    WAVEFORMATEX w = { WAVE_FORMAT_IEEE_FLOAT, 1, 48000, 48000 * 4, 4, 32, 0 };
    DMO_MEDIA_TYPE mt = { TYPE_Audio, SUBTYPE_Float, TRUE, FALSE, 4, FORMAT_Wfx, NULL, sizeof w, (BYTE *)&w };
    DSFXI3DL2Reverb v = { 0, 0, 0, 0.1f, 0.1f, 1000, 0.3f, -10000, 0.1f, 0, 0, 5000 };
    float *x = calloc(N, sizeof *x);
    int last = 0;
    CoCreateInstance(&GUID_DSFX_STANDARD_I3DL2REVERB, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectSoundFXI3DL2Reverb, (void **)&a);
    if (!a || !x) { CHECK(0, "no effect"); return; }
    IDirectSoundFXI3DL2Reverb_QueryInterface(a, &IID_IMediaObject, (void **)&mo);
    IDirectSoundFXI3DL2Reverb_QueryInterface(a, &IID_IMediaObjectInPlace, (void **)&ip);
    CHECK(IDirectSoundFXI3DL2Reverb_SetAllParameters(a, &v) == DS_OK, "SetAllParameters");
    CHECK(IMediaObject_SetInputType(mo, 0, &mt, 0) == S_OK && IMediaObject_SetOutputType(mo, 0, &mt, 0) == S_OK, "types");
    x[0] = 0.5f;
    CHECK(SUCCEEDED(IMediaObjectInPlace_Process(ip, N * 4, (BYTE *)x, 0, 0)), "Process");
    for (int i = 0; i < N; i++) if (fabsf(x[i]) > 0.01f) last = i;
    printf("reflect: the last reflection comes after %d frames\n", last);
    CHECK(abs(last - (int)(0.3 * 1.89 * 48000)) <= 4, "the last reflection comes after %d frames", last);
    IMediaObject_Release(mo); IMediaObjectInPlace_Release(ip); IDirectSoundFXI3DL2Reverb_Release(a);
    free(x);
}

static const char *cost = "";
static void part_cost(void)
{
    IDirectSoundBuffer *b[64], *prim = NULL;
    DSBUFFERDESC d = { sizeof d, DSBCAPS_PRIMARYBUFFER | DSBCAPS_CTRL3D };
    IDirectSound3DListener *l = NULL;
    IDirectSound8_CreateSoundBuffer(ds, &d, &prim, NULL);
    IDirectSoundBuffer_QueryInterface(prim, &IID_IDirectSound3DListener, (void **)&l);
    const BOOL silent = !strcmp(cost, "silent"), loud = !strcmp(cost, "loud"), listener = !strcmp(cost, "listener");
    for (int i = 0; i < 64; i++) {
        b[i] = i < 32 ? make(DSBCAPS_CTRLVOLUME, 22050, 1, 44100) : make(DSBCAPS_CTRL3D, 22050, 1, 44100);
        if (i < 32 && (silent || loud)) { IDirectSoundBuffer_SetVolume(b[i], loud ? -2000 : DSBVOLUME_MIN); IDirectSoundBuffer_Play(b[i], 0, 0, DSBPLAY_LOOPING); }
    }
    for (int i = 0; i < 60; i++) {
        for (int k = 0; listener && k < 50; k++) IDirectSound3DListener_SetPosition(l, i, k, 0, DS3D_IMMEDIATE);
        Sleep(16);
    }
    for (int i = 0; i < 64; i++) IDirectSoundBuffer_Release(b[i]);
    IDirectSound3DListener_Release(l); IDirectSoundBuffer_Release(prim);
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); } parts[] = {
        { "smooth", part_smooth }, { "freq", part_freq }, { "release", part_release }, { "inf", part_inf }, { "primary", part_primary },
        { "silent", part_silent }, { "copy", part_copy }, { "persist", part_persist }, { "reflect", part_reflect }, { "cost", part_cost }, { "refill", part_refill },
    };
    if (argc > 2) cost = argv[2];
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (argc > 1 && !strcmp(argv[1], "refill")) {
        hook = (LONGLONG (WINAPI *)(int))(void *)GetProcAddress(LoadLibraryA("mmdevapi.dll"), "TitaniaAudioTest");
        if (!hook) { printf("no test hooks\n"); return 1; }
        hook(0x30001);   /* the virtual clock */
    }
    if (DirectSoundCreate8(NULL, &ds, NULL) != DS_OK) { printf("no DirectSound\n"); return 1; }
    IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY);
    for (size_t i = 0; i < sizeof parts / sizeof *parts; i++)
        if (argc < 2 ? parts[i].f != part_cost && parts[i].f != part_refill : !strcmp(argv[1], parts[i].name)) { parts[i].f(); fflush(stdout); }
    CHECK(IDirectSound8_Release(ds) == 0, "a reference is left");
    CoUninitialize();
    if (!g_fail) printf("TEST_DSOUND_POS_1440 OK\n");
    return g_fail != 0;
}
