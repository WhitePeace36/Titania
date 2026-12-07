/* Topic 465: Deadlock Sustained-FPS & Smoothness Suite regression tests:
 *  1. WSAEventSelect + recvfrom 100-packet UDP burst, partial-read parity, direct enum, and re-arm
 *  2. NtQuerySystemInformation(SystemTimeOfDayInformation, len=16/32/48/64) + QPC/timeGetTime domain parity
 *  3. WaitOnAddress/WakeByAddressSingle + CRITICAL_SECTION(SpinCount=0 & default) + SwitchToThread stress
 *  4. O(1) WM_MOUSEMOVE coalescing with 1000 queued WM_INPUT reports + button barrier order preservation
 *  5. WASAPI IAudioClock::GetPosition() lock-free monotonic progress
 *  6. GetLogicalProcessorInformationEx(RelationProcessorCore) EfficiencyClass sanity
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <mmsystem.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <endpointvolume.h>
#include <functiondiscoverykeys_devpkey.h>
#include <propidl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err=%lu wsa=%d)\n", __LINE__, #c, GetLastError(), WSAGetLastError()); fails++; } } while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS 0
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS_)0xC0000004L)

/* ---- 1. UDP burst WSAEventSelect + recvfrom + partial-read + re-arm ---- */
struct c2_wait_ctx { WSAEVENT ev; volatile LONG ready; DWORD wr; };
static DWORD WINAPI c2_waiter_thread(void *p)
{
    struct c2_wait_ctx *c = (struct c2_wait_ctx *)p;
    InterlockedExchange(&c->ready, 1);
    c->wr = WaitForSingleObject(c->ev, 2000);
    return 0;
}

static void test_udp_burst(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0);

    SOCKET rx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET tx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(rx != INVALID_SOCKET && tx != INVALID_SOCKET);

    int rbuf = 1 << 20;
    setsockopt(rx, SOL_SOCKET, SO_RCVBUF, (const char *)&rbuf, sizeof rbuf);

    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(rx, (struct sockaddr *)&a, sizeof a) == 0);
    int al = sizeof a;
    CHECK(getsockname(rx, (struct sockaddr *)&a, &al) == 0);

    WSAEVENT ev = WSACreateEvent();
    CHECK(ev != WSA_INVALID_EVENT);
    CHECK(WSAEventSelect(rx, ev, FD_READ) == 0);

    /* Burst 1: 100 packets */
    for (int i = 0; i < 100; i++) {
        uint32_t seq = (uint32_t)i;
        CHECK(sendto(tx, (const char *)&seq, sizeof seq, 0, (struct sockaddr *)&a, sizeof a) == (int)sizeof seq);
    }

    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0);
    WSANETWORKEVENTS ne;
    CHECK(WSAEnumNetworkEvents(rx, ev, &ne) == 0 && (ne.lNetworkEvents & FD_READ) && ne.iErrorCode[FD_READ_BIT] == 0);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT);

    /* Partial drain: read only 40 packets (60 remain in kernel buffer -> deferred re-arm active) */
    int got_cnt = 0;
    uint32_t expected = 0;
    for (int i = 0; i < 40; i++) {
        uint32_t seq = 0xFFFFFFFFu;
        struct sockaddr_in from; int fl = sizeof from;
        int n = recvfrom(rx, (char *)&seq, sizeof seq, 0, (struct sockaddr *)&from, &fl);
        CHECK(n == (int)sizeof seq && seq == expected);
        expected++;
        got_cnt++;
    }

    /* Partial-read parity via WaitForSingleObject: MUST signal immediately even without hitting EAGAIN */
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0);
    CHECK(WSAEnumNetworkEvents(rx, ev, &ne) == 0 && (ne.lNetworkEvents & FD_READ));

    /* Read 20 more, then test direct WSAEnumNetworkEvents polling without WaitForSingleObject */
    for (int i = 0; i < 20; i++) {
        uint32_t seq = 0xFFFFFFFFu;
        int n = recvfrom(rx, (char *)&seq, sizeof seq, 0, NULL, NULL);
        CHECK(n == (int)sizeof seq && seq == expected);
        expected++;
        got_cnt++;
    }
    CHECK(WSAEnumNetworkEvents(rx, ev, &ne) == 0 && (ne.lNetworkEvents & FD_READ));

    /* Drain remaining 40 packets to WSAEWOULDBLOCK (triggers single deferred re-arm) */
    for (;;) {
        uint32_t seq = 0xFFFFFFFFu;
        int n = recvfrom(rx, (char *)&seq, sizeof seq, 0, NULL, NULL);
        if (n < 0) {
            CHECK(WSAGetLastError() == WSAEWOULDBLOCK);
            break;
        }
        CHECK(n == (int)sizeof seq && seq == expected);
        expected++;
        got_cnt++;
    }
    CHECK(got_cnt == 100);
    /* No spurious wakeup after full drain */
    CHECK(WaitForSingleObject(ev, 50) == WAIT_TIMEOUT);

    /* Burst 2: verify re-arm after EAGAIN delivers next 50-packet burst cleanly */
    for (int i = 100; i < 150; i++) {
        uint32_t seq = (uint32_t)i;
        CHECK(sendto(tx, (const char *)&seq, sizeof seq, 0, (struct sockaddr *)&a, sizeof a) == (int)sizeof seq);
    }
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0);
    CHECK(WSAEnumNetworkEvents(rx, ev, &ne) == 0 && (ne.lNetworkEvents & FD_READ));
    for (;;) {
        uint32_t seq = 0xFFFFFFFFu;
        int n = recvfrom(rx, (char *)&seq, sizeof seq, 0, NULL, NULL);
        if (n < 0) {
            CHECK(WSAGetLastError() == WSAEWOULDBLOCK);
            break;
        }
        CHECK(n == (int)sizeof seq && seq == expected);
        expected++;
        got_cnt++;
    }
    CHECK(got_cnt == 150);

    closesocket(rx);
    closesocket(tx);
    WSACloseEvent(ev);

    /* C1 + C2 regression: waiter thread ALREADY asleep in WaitForSingleObject(ev) while another
     * thread performs a partial recvfrom() on a multi-packet UDP burst must wake immediately. */
    {
        struct wait_arg { WSAEVENT ev; volatile LONG started; DWORD res; };
        SOCKET rx2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        SOCKET tx2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in a2 = { 0 };
        a2.sin_family = AF_INET;
        a2.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(rx2, (struct sockaddr *)&a2, sizeof a2) == 0);
        int al2 = sizeof a2;
        CHECK(getsockname(rx2, (struct sockaddr *)&a2, &al2) == 0);
        WSAEVENT ev2 = WSACreateEvent();
        CHECK(WSAEventSelect(rx2, ev2, FD_READ) == 0);

        for (int i = 0; i < 20; i++) {
            uint32_t v = (uint32_t)i;
            CHECK(sendto(tx2, (const char *)&v, sizeof v, 0, (struct sockaddr *)&a2, sizeof a2) == (int)sizeof v);
        }
        CHECK(WaitForSingleObject(ev2, 2000) == WAIT_OBJECT_0);
        CHECK(WSAEnumNetworkEvents(rx2, ev2, &ne) == 0 && (ne.lNetworkEvents & FD_READ));

        /* Spawn waiter thread that blocks in WaitForSingleObject(ev2, 2000) BEFORE main thread calls recvfrom */
        struct c2_wait_ctx wctx = { ev2, 0, WAIT_FAILED };
        HANDLE wt = CreateThread(NULL, 0, c2_waiter_thread, &wctx, 0, NULL);
        CHECK(wt != NULL);
        while (!InterlockedCompareExchange(&wctx.ready, 0, 0)) SwitchToThread();
        Sleep(20); /* waiter is now asleep on ev2->wait_head */
        uint32_t first = 0xFFFFFFFFu;
        CHECK(recvfrom(rx2, (char *)&first, sizeof first, 0, NULL, NULL) == (int)sizeof first && first == 0);
        CHECK(WaitForSingleObject(wt, 2000) == WAIT_OBJECT_0);
        CloseHandle(wt);
        CHECK(wctx.wr == WAIT_OBJECT_0);
        CHECK(WSAEnumNetworkEvents(rx2, ev2, &ne) == 0 && (ne.lNetworkEvents & FD_READ));
        closesocket(rx2);
        closesocket(tx2);
        WSACloseEvent(ev2);
    }

    /* H1 regression: TCP WSAEventSelect(FD_READ | FD_CLOSE) partial read + peer shutdown/close ->
     * immediate WaitForSingleObject(ce, 0) + WSAEnumNetworkEvents must see FD_CLOSE synchronously. */
    {
        SOCKET lst = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in la = { 0 };
        la.sin_family = AF_INET;
        la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(lst, (struct sockaddr *)&la, sizeof la) == 0);
        int lal = sizeof la;
        CHECK(getsockname(lst, (struct sockaddr *)&la, &lal) == 0);
        CHECK(listen(lst, 4) == 0);

        SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(connect(c, (struct sockaddr *)&la, sizeof la) == 0);
        SOCKET s = accept(lst, NULL, NULL);
        CHECK(s != INVALID_SOCKET);

        WSAEVENT ce = WSACreateEvent();
        CHECK(WSAEventSelect(c, ce, FD_READ | FD_CLOSE) == 0);
        CHECK(send(s, "hello world", 11, 0) == 11);
        CHECK(WaitForSingleObject(ce, 2000) == WAIT_OBJECT_0);
        CHECK(WSAEnumNetworkEvents(c, ce, &ne) == 0 && (ne.lNetworkEvents & FD_READ));

        /* Partial read (leaves 6 bytes -> deferred re-arm active), then peer sends FIN */
        char buf[32];
        CHECK(recv(c, buf, 5, 0) == 5 && !memcmp(buf, "hello", 5));
        CHECK(shutdown(s, SD_SEND) == 0);
        closesocket(s);
        Sleep(20);

        /* Zero-timeout wait + enum must observe FD_READ and FD_CLOSE synchronously */
        CHECK(WaitForSingleObject(ce, 0) == WAIT_OBJECT_0);
        CHECK(WSAEnumNetworkEvents(c, ce, &ne) == 0 &&
              (ne.lNetworkEvents & FD_READ) &&
              (ne.lNetworkEvents & FD_CLOSE) &&
              ne.iErrorCode[FD_CLOSE_BIT] == 0);
        CHECK(recv(c, buf, sizeof buf, 0) == 6 && !memcmp(buf, " world", 6));
        CHECK(recv(c, buf, sizeof buf, 0) == 0);

        closesocket(c);
        closesocket(lst);
        WSACloseEvent(ce);
    }

    WSACleanup();
}

/* ---- 2. Clocks & Timers Parity ---- */
static void test_clocks_and_tod(void)
{
    typedef NTSTATUS_ (WINAPI *nqsi_t)(int, void *, ULONG, ULONG *);
    nqsi_t pQsi = (nqsi_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    CHECK(pQsi != NULL);
    if (pQsi) {
        int64_t buf[8];
        ULONG ret = 0xDEAD;
        memset(buf, 0, sizeof buf);
        /* tier0.dll+0x65106 passes len = 32 */
        CHECK(pQsi(3, buf, 32, &ret) == ST_SUCCESS && ret == 32);
        CHECK(buf[0] > 0 && buf[1] > buf[0]);

        ret = 0xDEAD;
        memset(buf, 0, sizeof buf);
        CHECK(pQsi(3, buf, 48, &ret) == ST_SUCCESS && ret == 48);
        CHECK(buf[0] > 0 && buf[1] > buf[0]);

        ret = 0xDEAD;
        memset(buf, 0, sizeof buf);
        CHECK(pQsi(3, buf, 16, &ret) == ST_SUCCESS && ret == 16);
        CHECK(buf[0] > 0 && buf[1] > buf[0]);

        ret = 0xDEAD;
        CHECK(pQsi(3, buf, 64, &ret) == ST_INFO_LENGTH_MISMATCH);
    }

    /* QPC & winmm!timeGetTime monotonicity and shared-domain agreement */
    LARGE_INTEGER freq, q0, qprev, qcur;
    CHECK(QueryPerformanceFrequency(&freq) && freq.QuadPart > 0);
    CHECK(QueryPerformanceCounter(&q0));
    qprev = q0;
    DWORD t0 = timeGetTime();
    DWORD tprev = t0;
    int qpc_back = 0, tgt_back = 0;
    for (int i = 0; i < 2000; i++) {
        QueryPerformanceCounter(&qcur);
        if (qcur.QuadPart < qprev.QuadPart) qpc_back++;
        qprev = qcur;
        DWORD tcur = timeGetTime();
        if ((int32_t)(tcur - tprev) < 0) tgt_back++;
        tprev = tcur;
        if ((i & 255) == 255) Sleep(3);
    }
    CHECK(qpc_back == 0 && tgt_back == 0);
    double qpc_ms = (double)(qprev.QuadPart - q0.QuadPart) * 1000.0 / (double)freq.QuadPart;
    double tgt_ms = (double)(tprev - t0);
    CHECK(qpc_ms >= 15.0);
    CHECK(tgt_ms >= qpc_ms - 15.0 && tgt_ms <= qpc_ms + 15.0);
}

/* ---- 3. WaitOnAddress / CRITICAL_SECTION(SpinCount=0) / SwitchToThread stress ---- */
struct woa_ring {
    volatile LONG turn;
    volatile LONG done_cnt;
    int nthreads;
    int iters;
};
static DWORD WINAPI woa_worker(void *arg)
{
    struct woa_ring *r = (struct woa_ring *)arg;
    LONG id = InterlockedIncrement(&r->done_cnt) - 1;
    for (int k = 0; k < r->iters; k++) {
        LONG want = k * r->nthreads + id;
        for (;;) {
            LONG cur = InterlockedCompareExchange(&r->turn, 0, 0);
            if (cur == want) break;
            WaitOnAddress(&r->turn, &cur, sizeof cur, 5000);
        }
        InterlockedExchange(&r->turn, want + 1);
        WakeByAddressAll((void *)&r->turn);
    }
    return 0;
}

struct cs_stress {
    CRITICAL_SECTION cs_zero;
    CRITICAL_SECTION cs_def;
    LONG sum_zero;
    LONG sum_def;
    int iters;
};
static DWORD WINAPI cs_worker(void *arg)
{
    struct cs_stress *s = (struct cs_stress *)arg;
    for (int i = 0; i < s->iters; i++) {
        EnterCriticalSection(&s->cs_zero);
        s->sum_zero++;
        LeaveCriticalSection(&s->cs_zero);

        EnterCriticalSection(&s->cs_def);
        s->sum_def++;
        LeaveCriticalSection(&s->cs_def);

        if ((i & 63) == 0) SwitchToThread();
    }
    return 0;
}

static void test_sync_smoothness(void)
{
    /* WaitOnAddress concurrent relay */
    struct woa_ring r = { 0, 0, 4, 250 };
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, woa_worker, &r, 0, NULL);
    CHECK(WaitForMultipleObjects(4, th, TRUE, 10000) == WAIT_OBJECT_0);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(r.turn == 1000);

    /* Single-wake WaitOnAddress stress */
    volatile LONG flag = 0;
    WakeByAddressSingle((void *)&flag); /* uncontended fast path */
    WakeByAddressAll((void *)&flag);

    /* CRITICAL_SECTION SpinCount == 0 + default stress */
    struct cs_stress cs;
    memset(&cs, 0, sizeof cs);
    cs.iters = 5000;
    InitializeCriticalSection(&cs.cs_zero);
    SetCriticalSectionSpinCount(&cs.cs_zero, 0);
    CHECK((cs.cs_zero.SpinCount & 0x00FFFFFF) == 0);
    InitializeCriticalSection(&cs.cs_def);
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, cs_worker, &cs, 0, NULL);
    CHECK(WaitForMultipleObjects(4, th, TRUE, 10000) == WAIT_OBJECT_0);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(cs.sum_zero == 20000 && cs.sum_def == 20000);
    DeleteCriticalSection(&cs.cs_zero);
    DeleteCriticalSection(&cs.cs_def);
}

/* ---- 4. WM_MOUSEMOVE + 1000 queued WM_INPUT coalescing correctness & barrier ordering ---- */
static int g_raw_in, g_mm_cnt, g_log_n;
static LPARAM g_last_mm_lp;
static UINT g_log[16];
static LRESULT CALLBACK mm_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_INPUT:
        g_raw_in++;
        return 0;
    case WM_MOUSEMOVE:
        g_mm_cnt++;
        g_last_mm_lp = l;
        if (g_log_n < 16) g_log[g_log_n++] = m;
        return 0;
    case WM_LBUTTONDOWN:
    case WM_LBUTTONUP:
        if (g_log_n < 16) g_log[g_log_n++] = m;
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
static void pump_msgs(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}
static void test_input_coalesce_1000(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = mm_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TT465MM";
    RegisterClassW(&wc);
    HWND win = CreateWindowExW(0, L"TT465MM", L"TT465", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                               40, 40, 1400, 400, NULL, NULL, wc.hInstance, NULL);
    CHECK(win != NULL);
    if (!win) return;
    ShowWindow(win, SW_SHOW);
    SetForegroundWindow(win);
    pump_msgs();

    RAWINPUTDEVICE rid = { 1, 2 /* mouse */, 0 /* no RIDEV_NOLEGACY */, win };
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid));

    POINT origin = { 0, 0 };
    ClientToScreen(win, &origin);
    SetCursorPos(origin.x + 10, origin.y + 50);
    pump_msgs();

    /* Flood 1000 interleaved [WM_INPUT, WM_MOUSEMOVE] pairs before pumping */
    g_raw_in = g_mm_cnt = g_log_n = 0;
    g_last_mm_lp = 0;
    for (int i = 0; i < 1000; i++) {
        mouse_event(MOUSEEVENTF_MOVE, 1, 0, 0, 0);
    }
    pump_msgs();
    CHECK(g_raw_in == 1000);
    CHECK(g_mm_cnt == 1);
    CHECK((short)LOWORD(g_last_mm_lp) == 1010 && (short)HIWORD(g_last_mm_lp) == 50);

    /* Button barrier must split WM_MOUSEMOVE coalescing and preserve order */
    SetCursorPos(origin.x + 20, origin.y + 50);
    pump_msgs();
    g_raw_in = g_mm_cnt = g_log_n = 0;
    for (int i = 0; i < 50; i++) mouse_event(MOUSEEVENTF_MOVE, 1, 0, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);
    for (int i = 0; i < 50; i++) mouse_event(MOUSEEVENTF_MOVE, 1, 0, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    for (int i = 0; i < 50; i++) mouse_event(MOUSEEVENTF_MOVE, 1, 0, 0, 0);
    pump_msgs();
    CHECK(g_raw_in == 152 && g_mm_cnt == 3);
    CHECK(g_log_n == 5 &&
          g_log[0] == WM_MOUSEMOVE && g_log[1] == WM_LBUTTONDOWN &&
          g_log[2] == WM_MOUSEMOVE && g_log[3] == WM_LBUTTONUP && g_log[4] == WM_MOUSEMOVE);

    rid.dwFlags = RIDEV_REMOVE;
    rid.hwndTarget = NULL;
    RegisterRawInputDevices(&rid, 1, sizeof rid);
    DestroyWindow(win);
}

/* ---- 5. WASAPI IAudioClock::GetPosition() monotonic progress ---- */
static void test_audio_clock_monotonic(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr));
    IMMDeviceEnumerator *en = NULL;
    hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(SUCCEEDED(hr) && en);
    if (!en) { CoUninitialize(); return; }

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    if (FAILED(hr) || !dev) {
        IMMDeviceEnumerator_Release(en);
        CoUninitialize();
        return;
    }

    /* Battle.net / Vivox MMDevAPI parity checks: PropertyStore standard keys, Endpoint QI(NULL), IAudioEndpointVolume unity channels */
    {
        IPropertyStore *ps = NULL;
        CHECK(SUCCEEDED(IMMDevice_OpenPropertyStore(dev, STGM_READ, &ps)) && ps);
        if (ps) {
            DWORD cnt = 0;
            CHECK(SUCCEEDED(IPropertyStore_GetCount(ps, &cnt)) && cnt >= 15);
            PROPVARIANT pv;
            PropVariantInit(&pv);
            CHECK(SUCCEEDED(IPropertyStore_GetValue(ps, &PKEY_Device_ContainerId, &pv)) && pv.vt == VT_CLSID && pv.puuid != NULL);
            PropVariantClear(&pv);
            CHECK(SUCCEEDED(IPropertyStore_GetValue(ps, &PKEY_AudioEngine_OEMFormat, &pv)) && pv.vt == VT_BLOB && pv.blob.cbSize >= sizeof(WAVEFORMATEX) && pv.blob.pBlobData != NULL);
            PropVariantClear(&pv);
            CHECK(SUCCEEDED(IPropertyStore_GetValue(ps, &PKEY_Device_InstanceId, &pv)) && pv.vt == VT_LPWSTR && pv.pwszVal != NULL && !wcsncmp(pv.pwszVal, L"SWD\\MMDEVAPI\\", 13));
            PropVariantClear(&pv);
            CHECK(SUCCEEDED(IPropertyStore_GetValue(ps, &PKEY_Device_EnumeratorName, &pv)) && pv.vt == VT_LPWSTR && pv.pwszVal != NULL && !wcscmp(pv.pwszVal, L"SWD"));
            PropVariantClear(&pv);
            CHECK(SUCCEEDED(IPropertyStore_GetValue(ps, &PKEY_AudioEndpoint_Supports_EventDriven_Mode, &pv)) && pv.vt == VT_UI4 && pv.ulVal == 1);
            PropVariantClear(&pv);
            CHECK(SUCCEEDED(IPropertyStore_GetValue(ps, &PKEY_AudioEndpoint_FullRangeSpeakers, &pv)) && pv.vt == VT_UI4 && pv.ulVal != 0);
            PropVariantClear(&pv);
            CHECK(SUCCEEDED(IPropertyStore_GetValue(ps, &PKEY_AudioEndpoint_JackSubType, &pv)) && pv.vt == VT_LPWSTR && pv.pwszVal != NULL);
            PropVariantClear(&pv);
            CHECK(SUCCEEDED(IPropertyStore_GetValue(ps, &PKEY_AudioEndpoint_Association, &pv)) && pv.vt == VT_LPWSTR && pv.pwszVal != NULL);
            PropVariantClear(&pv);
            /* PS-1: NULL REFPROPERTYKEY / NULL out guards */
            CHECK(IPropertyStore_GetCount(ps, NULL) == E_POINTER);
            CHECK(IPropertyStore_GetAt(ps, 0, NULL) == E_POINTER);
            CHECK(IPropertyStore_GetValue(ps, NULL, &pv) == E_POINTER);
            CHECK(IPropertyStore_GetValue(ps, &PKEY_Device_FriendlyName, NULL) == E_POINTER);
            CHECK(IPropertyStore_SetValue(ps, NULL, &pv) == E_POINTER);
            IPropertyStore_Release(ps);
        }

        /* PS-1: capture endpoints must not advertise render-only PhysicalSpeakers/FullRangeSpeakers */
        IMMDeviceCollection *cap_col = NULL;
        if (SUCCEEDED(IMMDeviceEnumerator_EnumAudioEndpoints(en, eCapture, DEVICE_STATE_ACTIVE, &cap_col)) && cap_col) {
            UINT cap_n = 0;
            if (SUCCEEDED(IMMDeviceCollection_GetCount(cap_col, &cap_n)) && cap_n > 0) {
                IMMDevice *cdev = NULL;
                if (SUCCEEDED(IMMDeviceCollection_Item(cap_col, 0, &cdev)) && cdev) {
                    IPropertyStore *cps = NULL;
                    if (SUCCEEDED(IMMDevice_OpenPropertyStore(cdev, STGM_READ, &cps)) && cps) {
                        DWORD ccnt = 0;
                        CHECK(SUCCEEDED(IPropertyStore_GetCount(cps, &ccnt)) && ccnt >= 13);
                        int saw_render_only = 0;
                        for (DWORD i = 0; i < ccnt; i++) {
                            PROPERTYKEY pk;
                            CHECK(SUCCEEDED(IPropertyStore_GetAt(cps, i, &pk)));
                            if (IsEqualPropertyKey(pk, PKEY_AudioEndpoint_PhysicalSpeakers) ||
                                IsEqualPropertyKey(pk, PKEY_AudioEndpoint_FullRangeSpeakers))
                                saw_render_only = 1;
                        }
                        CHECK(!saw_render_only);
                        IPropertyStore_Release(cps);
                    }
                    IMMDevice_Release(cdev);
                }
            }
            IMMDeviceCollection_Release(cap_col);
        }

        IMMEndpoint *ep = NULL;
        CHECK(SUCCEEDED(IMMDevice_QueryInterface(dev, &IID_IMMEndpoint, (void **)&ep)) && ep);
        if (ep) {
            CHECK(IMMEndpoint_QueryInterface(ep, &IID_IMMEndpoint, NULL) == E_POINTER);
            IMMEndpoint_Release(ep);
        }

        IAudioEndpointVolume *ev = NULL;
        CHECK(SUCCEEDED(IMMDevice_Activate(dev, &IID_IAudioEndpointVolume, CLSCTX_ALL, NULL, (void **)&ev)) && ev);
        if (ev) {
            UINT ch = 0;
            float sc = -1.0f;
            BOOL orig_mute = FALSE, cur_mute = FALSE;
            CHECK(SUCCEEDED(IAudioEndpointVolume_GetChannelCount(ev, &ch)) && ch >= 1);
            CHECK(SUCCEEDED(IAudioEndpointVolume_GetChannelVolumeLevelScalar(ev, 0, &sc)) && sc >= 0.0f && sc <= 1.0f);
            CHECK(SUCCEEDED(IAudioEndpointVolume_GetMute(ev, &orig_mute)));
            CHECK(SUCCEEDED(IAudioEndpointVolume_SetMute(ev, !orig_mute, NULL)));
            CHECK(SUCCEEDED(IAudioEndpointVolume_GetMute(ev, &cur_mute)) && cur_mute == !orig_mute);
            CHECK(SUCCEEDED(IAudioEndpointVolume_SetMute(ev, orig_mute, NULL)));
            IAudioEndpointVolume_Release(ev);
        }
    }

    IAudioClient *ac = NULL;
    hr = IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
    CHECK(SUCCEEDED(hr) && ac);
    if (ac) {
        WAVEFORMATEX *mix = NULL;
        hr = IAudioClient_GetMixFormat(ac, &mix);
        CHECK(SUCCEEDED(hr) && mix);
        if (mix) {
            hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 1000000 /* 100ms */, 0, mix, NULL);
            CHECK(SUCCEEDED(hr));
            if (SUCCEEDED(hr)) {
                UINT32 buf_frames = 0;
                IAudioRenderClient *rc = NULL;
                IAudioClock *clk = NULL;
                CHECK(SUCCEEDED(IAudioClient_GetBufferSize(ac, &buf_frames)) && buf_frames > 0);
                CHECK(SUCCEEDED(IAudioClient_GetService(ac, &IID_IAudioRenderClient, (void **)&rc)) && rc);
                CHECK(SUCCEEDED(IAudioClient_GetService(ac, &IID_IAudioClock, (void **)&clk)) && clk);
                if (rc && clk) {
                    UINT64 freq = 0;
                    CHECK(SUCCEEDED(IAudioClock_GetFrequency(clk, &freq)) && freq > 0);
                    BYTE *data = NULL;
                    if (SUCCEEDED(IAudioRenderClient_GetBuffer(rc, buf_frames, &data)))
                        IAudioRenderClient_ReleaseBuffer(rc, buf_frames, AUDCLNT_BUFFERFLAGS_SILENT);
                    CHECK(SUCCEEDED(IAudioClient_Start(ac)));

                    UINT64 prev_pos = 0, first_pos = 0, last_pos = 0;
                    int back = 0;
                    for (int i = 0; i < 20; i++) {
                        UINT64 pos = 0, qpc = 0;
                        CHECK(SUCCEEDED(IAudioClock_GetPosition(clk, &pos, &qpc)));
                        if (i == 0) first_pos = pos;
                        if (pos < prev_pos) back++;
                        prev_pos = pos;
                        last_pos = pos;
                        /* Refill buffer so stream doesn't stall on underrun */
                        UINT32 pad = 0;
                        if (SUCCEEDED(IAudioClient_GetCurrentPadding(ac, &pad)) && buf_frames > pad) {
                            UINT32 avail = buf_frames - pad;
                            if (avail > 0 && SUCCEEDED(IAudioRenderClient_GetBuffer(rc, avail, &data)))
                                IAudioRenderClient_ReleaseBuffer(rc, avail, AUDCLNT_BUFFERFLAGS_SILENT);
                        }
                        Sleep(5);
                    }
                    CHECK(back == 0);
                    CHECK(last_pos > first_pos);

                    /* H2 regression: Stop() -> Sleep(50) -> Start() -> immediate GetPosition() must stay
                     * monotonic and NOT leap forward by an entire stale-snapshot quantum immediately on Start(). */
                    CHECK(SUCCEEDED(IAudioClient_Stop(ac)));
                    UINT64 pos_stopped = 0, qpc_stopped = 0;
                    CHECK(SUCCEEDED(IAudioClock_GetPosition(clk, &pos_stopped, &qpc_stopped)));
                    Sleep(50);
                    CHECK(SUCCEEDED(IAudioClient_Start(ac)));
                    UINT64 pos_resumed = 0, qpc_resumed = 0;
                    CHECK(SUCCEEDED(IAudioClock_GetPosition(clk, &pos_resumed, &qpc_resumed)));
                    CHECK(pos_resumed >= pos_stopped);
                    /* Immediate read right after Start() should not jump by >= 50ms of stale pause time */
                    CHECK(pos_resumed - pos_stopped < freq / 25);

                    /* H2 regression: Stop() -> Reset() (flush()) -> Start() stays monotonic/sane */
                    CHECK(SUCCEEDED(IAudioClient_Stop(ac)));
                    CHECK(SUCCEEDED(IAudioClient_Reset(ac)));
                    if (SUCCEEDED(IAudioRenderClient_GetBuffer(rc, buf_frames, &data)))
                        IAudioRenderClient_ReleaseBuffer(rc, buf_frames, AUDCLNT_BUFFERFLAGS_SILENT);
                    CHECK(SUCCEEDED(IAudioClient_Start(ac)));
                    UINT64 pos_r0 = 0, pos_r1 = 0, qpc_r = 0;
                    CHECK(SUCCEEDED(IAudioClock_GetPosition(clk, &pos_r0, &qpc_r)));
                    Sleep(25);
                    CHECK(SUCCEEDED(IAudioClock_GetPosition(clk, &pos_r1, &qpc_r)));
                    CHECK(pos_r1 >= pos_r0);
                    IAudioClient_Stop(ac);
                }
                if (clk) IAudioClock_Release(clk);
                if (rc) IAudioRenderClient_Release(rc);
            }
            CoTaskMemFree(mix);
        }
        IAudioClient_Release(ac);
    }
    IMMDevice_Release(dev);
    IMMDeviceEnumerator_Release(en);
    CoUninitialize();
}

/* ---- 6. Read-only EfficiencyClass topology sanity ---- */
static void test_topology_efficiency(void)
{
    DWORD len = 0;
    CHECK(!GetLogicalProcessorInformationEx(RelationProcessorCore, NULL, &len) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && len > 0);
    BYTE *buf = (BYTE *)malloc(len);
    CHECK(buf != NULL);
    if (!buf) return;
    CHECK(GetLogicalProcessorInformationEx(RelationProcessorCore, (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)buf, &len));
    int cores = 0;
    DWORD off = 0;
    while (off < len) {
        PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX e = (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)(buf + off);
        CHECK(e->Size > 0 && off + e->Size <= len);
        if (e->Relationship == RelationProcessorCore) {
            cores++;
            CHECK(e->Processor.EfficiencyClass <= 4);
        }
        off += e->Size;
    }
    CHECK(cores >= 1);
    free(buf);
}

int main(void)
{
    test_udp_burst();
    test_clocks_and_tod();
    test_sync_smoothness();
    test_input_coalesce_1000();
    test_audio_clock_monotonic();
    test_topology_efficiency();
    if (fails) {
        printf("DEADLOCK_SMOOTHNESS_465 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("DEADLOCK_SMOOTHNESS_465 OK\n");
    return 0;
}
