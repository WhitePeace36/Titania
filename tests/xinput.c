/* XInput over evdev, driven by tests/fake_pad.py through TITANIA_INPUT_DIR. */
#include <windows.h>
#include <xinput.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int ok = 1;
#define CHECK(c, ...) do { if (!(c)) { ok = 0; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)
typedef DWORD (WINAPI *get_state_fn)(DWORD, XINPUT_STATE *);
static get_state_fn get_state_ex;

/* wait until pad i satisfies cond (up to 5 s) */
#define WAIT(i, st, cond, what) do { DWORD t0_ = GetTickCount(), r_; int hit_ = 0; \
    while (GetTickCount() - t0_ < 5000) { r_ = get_state_ex(i, &st); if (r_ == 0 && (cond)) { hit_ = 1; break; } Sleep(1); } \
    CHECK(hit_, "timeout waiting for %s (buttons %04x LX %d LY %d LT %d)", what, st.Gamepad.wButtons, st.Gamepad.sThumbLX, st.Gamepad.sThumbLY, st.Gamepad.bLeftTrigger); \
    if (hit_) printf("ok: %s\n", what); } while (0)

/* RIDEV_DEVNOTIFY: WM_INPUT_DEVICE_CHANGE for controllers that come and go after the registration */
static HANDLE arrived[8], removed[8];
static int n_arrived, n_removed;
static LRESULT CALLBACK devproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_INPUT_DEVICE_CHANGE) {
        if (wp == GIDC_ARRIVAL && n_arrived < 8) arrived[n_arrived++] = (HANDLE)lp;
        if (wp == GIDC_REMOVAL && n_removed < 8) removed[n_removed++] = (HANDLE)lp;
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static void pump_dev(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }

/* pad 0's motor writes (fake_pad.py's event7.ff in TITANIA_INPUT_DIR): wait up to 2 s for the last one to be want */
static char ff_path[MAX_PATH];
static int last_rumble_is(const char *want)
{
    char buf[65536], *last = NULL;
    for (DWORD t0 = GetTickCount(); GetTickCount() - t0 < 2000; Sleep(10)) {
        FILE *fp = fopen(ff_path, "r"); size_t k = 0;
        if (fp) { k = fread(buf, 1, sizeof buf - 1, fp); fclose(fp); }
        buf[k] = 0; last = NULL;
        for (char *p = buf; (p = strstr(p, "rumble ")); p++) last = p;
        if (last && !strncmp(last, want, strlen(want)) && last[strlen(want)] == '\n') return 1;
    }
    printf("  last motor write: %.24s, not %s\n", last ? last : "none", want);
    return 0;
}

/* XInputGetCapabilitiesEx (#108): XINPUT_CAPABILITIES followed by vendor/product/revision */
typedef struct { XINPUT_CAPABILITIES Capabilities; WORD VendorId, ProductId, VersionNumber, unk1; DWORD unk2; } caps_ex;
typedef DWORD (WINAPI *get_caps_ex_fn)(DWORD, DWORD, DWORD, caps_ex *);

/* "xinput.exe live [seconds]": manual check against real pads in /dev/input. Lists pads,
 * prints every state change, and pulses the strong then the weak rumble motor once. */
static int live(int seconds) {
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    get_caps_ex_fn caps_ex_fn = (get_caps_ex_fn)GetProcAddress(xi, (LPCSTR)108);
    Sleep(300);  /* initial scan */
    int pads = 0; DWORD last[4] = { 0 }; int rumbled[4] = { 0 };
    for (DWORD i = 0; i < 4; i++) {
        caps_ex c = { 0 };
        if (caps_ex_fn && caps_ex_fn(1, i, 0, &c) == 0) { pads++; printf("pad %lu: vid %04x pid %04x, subtype %u, ffb %s\n", i, c.VendorId, c.ProductId, c.Capabilities.SubType, (c.Capabilities.Flags & XINPUT_CAPS_FFB_SUPPORTED) ? "yes" : "no"); }
    }
    printf("%d pad(s) connected; reading for %d s (press buttons, move sticks)\n", pads, seconds);
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < (DWORD)seconds * 1000) {
        for (DWORD i = 0; i < 4; i++) {
            XINPUT_STATE st;
            if (get_state_ex(i, &st) != 0) continue;
            if (!rumbled[i]) {
                rumbled[i] = 1; printf("pad %lu: strong motor 0.5 s, then weak motor 0.5 s\n", i);
                XINPUT_VIBRATION v = { 65535, 0 }; XInputSetState(i, &v); Sleep(500);
                v.wLeftMotorSpeed = 0; v.wRightMotorSpeed = 65535; XInputSetState(i, &v); Sleep(500);
                v.wRightMotorSpeed = 0; XInputSetState(i, &v);
            }
            if (st.dwPacketNumber != last[i]) {
                last[i] = st.dwPacketNumber;
                printf("pad %lu: buttons %04x LT %3u RT %3u L (%6d,%6d) R (%6d,%6d)\n", i, st.Gamepad.wButtons, st.Gamepad.bLeftTrigger,
                       st.Gamepad.bRightTrigger, st.Gamepad.sThumbLX, st.Gamepad.sThumbLY, st.Gamepad.sThumbRX, st.Gamepad.sThumbRY);
            }
        }
        Sleep(8);
    }
    printf("XINPUT LIVE: %d pad(s)\n", pads);
    return 0;
}

/* "xinput.exe uinput": a real kernel pad from tests/uinput_pad.py (045e:028e, xpad layout) */
static int uinput_check(void) {
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    get_caps_ex_fn caps_ex_fn = (get_caps_ex_fn)GetProcAddress(xi, (LPCSTR)108);
    XINPUT_STATE st = { 0 };
    DWORD i = 0, t0 = GetTickCount(); int found = 0;
    while (!found && GetTickCount() - t0 < 10000) {
        for (i = 0; i < 4; i++) { caps_ex c = { 0 }; if (caps_ex_fn(1, i, 0, &c) == 0 && c.VendorId == 0x045e && c.ProductId == 0x028e) { found = 1; break; } }
        if (!found) Sleep(5);
    }
    CHECK(found, "uinput pad hotplugged");
    if (!found) { printf("XINPUT UINPUT FAIL\n"); return 1; }
    printf("ok: uinput pad is user index %lu\n", i);
    XINPUT_CAPABILITIES caps;
    CHECK(XInputGetCapabilities(i, XINPUT_FLAG_GAMEPAD, &caps) == 0 && (caps.Flags & XINPUT_CAPS_FFB_SUPPORTED), "FF_RUMBLE capability");
    WAIT(i, st, st.Gamepad.wButtons & XINPUT_GAMEPAD_A, "A (BTN_SOUTH) pressed");
    WAIT(i, st, st.Gamepad.sThumbLX == 32767, "left stick right");
    WAIT(i, st, !st.Gamepad.wButtons && st.Gamepad.sThumbLX == 0, "released, centered");
    XINPUT_VIBRATION v = { 40000, 20000 };
    CHECK(XInputSetState(i, &v) == 0, "rumble on");
    Sleep(400);
    v.wLeftMotorSpeed = v.wRightMotorSpeed = 0;
    CHECK(XInputSetState(i, &v) == 0, "rumble off");
    DWORD r = 0; t0 = GetTickCount();
    while (GetTickCount() - t0 < 10000 && (r = XInputGetState(i, &st)) == 0) Sleep(5);
    CHECK(r == ERROR_DEVICE_NOT_CONNECTED, "uinput pad unplugged");
    printf("%s\n", ok ? "XINPUT UINPUT OK" : "XINPUT UINPUT FAIL");
    return !ok;
}

static volatile LONG rumble_stress_stop;
static DWORD WINAPI rumble_stress_thread(LPVOID unused)
{
    (void)unused;
    for (int i = 0; !InterlockedCompareExchange(&rumble_stress_stop, 0, 0) && i < 80; i++) {
        /* avoid 40000/20000 which triggers fake_pad.py's unplug response */
        XINPUT_VIBRATION v = { (WORD)(i & 1 ? 12000 : 24000), (WORD)(i & 1 ? 6000 : 12000) };
        if (XInputSetState(0, &v) != 0) break;
        Sleep(1);
    }
    return 0;
}

int main(int argc, char **argv) {
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    get_state_ex = (get_state_fn)GetProcAddress(xi, (LPCSTR)100);
    if (argc > 1 && !strcmp(argv[1], "live")) return live(argc > 2 ? atoi(argv[2]) : 15);
    if (argc > 1 && !strcmp(argv[1], "uinput")) return uinput_check();
    CHECK(get_state_ex != NULL, "XInputGetStateEx (ordinal 100)");
    if (!get_state_ex) { printf("XINPUT FAIL\n"); return 1; }
    const char *idir = getenv("TITANIA_INPUT_DIR");
    snprintf(ff_path, sizeof ff_path, "Z:%s/event7.ff", idir ? idir : "");
    for (char *c = ff_path; *c; c++) if (*c == '/') *c = '\\';
    XINPUT_STATE st = { 0 };
    CHECK(XInputGetState(4, &st) == ERROR_BAD_ARGUMENTS, "index 4");
    CHECK(XInputGetState(0, &st) == ERROR_DEVICE_NOT_CONNECTED, "no pad yet");
    /* XInputPowerOffController (ordinal 103). Audit 5.5: ERROR_SUCCESS for any index */
    typedef DWORD (WINAPI *poweroff_fn)(DWORD);
    poweroff_fn poweroff = (poweroff_fn)GetProcAddress(xi, (LPCSTR)103);
    CHECK(poweroff != NULL, "XInputPowerOffController (ordinal 103)");
    if (poweroff) {
        CHECK(poweroff(4) == ERROR_BAD_ARGUMENTS && poweroff(0xFFFFFFFF) == ERROR_BAD_ARGUMENTS, "power off: index 4, -1");
        CHECK(poweroff(0) == ERROR_DEVICE_NOT_CONNECTED && poweroff(3) == ERROR_DEVICE_NOT_CONNECTED, "power off: no pad");
    }
    /* ordinals as Windows numbers them: xinput1_3 #2-#8 (programs import XINPUT1_3.dll by ordinal),
     * xinput1_4 the same without #6 (no XInputGetDSoundAudioDeviceGuids) and with #10 */
    {
        static const char *const names[] = { NULL, NULL, "XInputGetState", "XInputSetState", "XInputGetCapabilities", "XInputEnable",
                                             "XInputGetDSoundAudioDeviceGuids", "XInputGetBatteryInformation", "XInputGetKeystroke" };
        HMODULE x13 = LoadLibraryA("xinput1_3.dll");
        CHECK(x13 != NULL, "LoadLibrary xinput1_3");
        for (int o = 2; x13 && o <= 8; o++) {
            FARPROC byord = GetProcAddress(x13, MAKEINTRESOURCEA(o)), byname = GetProcAddress(x13, names[o]);
            CHECK(byord && byord == byname, "xinput1_3 #%d is %s (%p, %p)", o, names[o], (void *)byord, (void *)byname);
        }
        if (x13) {
            typedef DWORD (WINAPI *st_fn)(DWORD, void *);
            typedef DWORD (WINAPI *caps_fn)(DWORD, DWORD, void *);
            typedef DWORD (WINAPI *guids_fn)(DWORD, GUID *, GUID *);
            typedef DWORD (WINAPI *ks_fn)(DWORD, DWORD, void *);
            XINPUT_STATE os; XINPUT_VIBRATION ov = { 0, 0 }; XINPUT_CAPABILITIES oc; GUID g1, g2; XINPUT_BATTERY_INFORMATION ob; XINPUT_KEYSTROKE ok_;
            /* index 4: ERROR_BAD_ARGUMENTS (pad 0 may hotplug any moment now) */
            st_fn s2 = (st_fn)GetProcAddress(x13, MAKEINTRESOURCEA(2)), s3 = (st_fn)GetProcAddress(x13, MAKEINTRESOURCEA(3));
            caps_fn c4 = (caps_fn)GetProcAddress(x13, MAKEINTRESOURCEA(4)), b7 = (caps_fn)GetProcAddress(x13, MAKEINTRESOURCEA(7));
            guids_fn g6 = (guids_fn)GetProcAddress(x13, MAKEINTRESOURCEA(6));
            ks_fn k8 = (ks_fn)GetProcAddress(x13, MAKEINTRESOURCEA(8));
            CHECK(s2 && s2(4, &os) == ERROR_BAD_ARGUMENTS, "xinput1_3 #2 XInputGetState");
            CHECK(s3 && s3(4, &ov) == ERROR_BAD_ARGUMENTS, "xinput1_3 #3 XInputSetState");
            CHECK(c4 && c4(4, 0, &oc) == ERROR_BAD_ARGUMENTS, "xinput1_3 #4 XInputGetCapabilities");
            CHECK(g6 && g6(4, &g1, &g2) == ERROR_BAD_ARGUMENTS, "xinput1_3 #6 XInputGetDSoundAudioDeviceGuids");
            CHECK(b7 && b7(4, BATTERY_DEVTYPE_GAMEPAD, &ob) == ERROR_BAD_ARGUMENTS,
                  "xinput1_3 #7 XInputGetBatteryInformation");
            CHECK(k8 && k8(4, 0, &ok_) == ERROR_BAD_ARGUMENTS, "xinput1_3 #8 XInputGetKeystroke");
            {
                FARPROC x13_100 = GetProcAddress(x13, MAKEINTRESOURCEA(100));
                FARPROC x13_ex = GetProcAddress(x13, "XInputGetStateEx");
                IMAGE_DOS_HEADER *dos13 = (IMAGE_DOS_HEADER *)x13;
                IMAGE_NT_HEADERS *nt13 = (IMAGE_NT_HEADERS *)((BYTE *)x13 + dos13->e_lfanew);
                IMAGE_EXPORT_DIRECTORY *ed13 = (IMAGE_EXPORT_DIRECTORY *)((BYTE *)x13 +
                    nt13->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
                DWORD *funcs13 = (DWORD *)((BYTE *)x13 + ed13->AddressOfFunctions);
                FARPROC eat13_100 = (100 >= ed13->Base && 100 - ed13->Base < ed13->NumberOfFunctions && funcs13[100 - ed13->Base])
                    ? (FARPROC)((BYTE *)x13 + funcs13[100 - ed13->Base]) : NULL;
                CHECK(x13_100 && x13_100 == x13_ex && x13_100 == eat13_100 &&
                      ((st_fn)x13_100)(4, &os) == ERROR_BAD_ARGUMENTS,
                      "xinput1_3 #100 XInputGetStateEx in-image EAT (%p, %p, %p)", (void *)x13_100, (void *)x13_ex, (void *)eat13_100);
            }
            SetLastError(0xdeadbeef);
            CHECK(!GetProcAddress(x13, MAKEINTRESOURCEA(9)) && GetLastError() == ERROR_INVALID_ORDINAL, "xinput1_3 has no #9 (%lu)", GetLastError());
            CHECK(!GetProcAddress(x13, MAKEINTRESOURCEA(10)), "xinput1_3 has no #10");
        }
        static const int ords14[] = { 2, 3, 4, 5, 7, 8 };
        for (int k = 0; k < 6; k++) {
            FARPROC byord = GetProcAddress(xi, MAKEINTRESOURCEA(ords14[k])), byname = GetProcAddress(xi, names[ords14[k]]);
            CHECK(byord && byord == byname, "xinput1_4 #%d is %s", ords14[k], names[ords14[k]]);
        }
        SetLastError(0xdeadbeef);
        CHECK(!GetProcAddress(xi, MAKEINTRESOURCEA(6)) && GetLastError() == ERROR_INVALID_ORDINAL, "xinput1_4 has no #6 (%lu)", GetLastError());
        CHECK(!GetProcAddress(xi, "XInputGetDSoundAudioDeviceGuids"), "xinput1_4 has no XInputGetDSoundAudioDeviceGuids");
        CHECK(GetProcAddress(xi, MAKEINTRESOURCEA(10)) == GetProcAddress(xi, "XInputGetAudioDeviceIds") && GetProcAddress(xi, MAKEINTRESOURCEA(10)),
              "xinput1_4 #10 XInputGetAudioDeviceIds");
        /* Version-specific export boundaries across xinput1_1, xinput1_2, xinput9_1_0 */
        {
            static const char *const old_dlls[2] = { "xinput1_1.dll", "xinput1_2.dll" };
            for (int k = 0; k < 2; k++) {
                HMODULE h = LoadLibraryA(old_dlls[k]);
                CHECK(h != NULL, "LoadLibrary %s", old_dlls[k]);
                if (h) {
                    CHECK(GetProcAddress(h, "XInputGetState") && GetProcAddress(h, "XInputSetState") &&
                          GetProcAddress(h, "XInputGetCapabilities") && GetProcAddress(h, "XInputEnable") &&
                          GetProcAddress(h, "XInputGetDSoundAudioDeviceGuids"), "%s core exports", old_dlls[k]);
                    CHECK(!GetProcAddress(h, "XInputGetKeystroke") && !GetProcAddress(h, "XInputGetBatteryInformation") &&
                          !GetProcAddress(h, "XInputGetStateEx") && !GetProcAddress(h, MAKEINTRESOURCEA(100)) &&
                          !GetProcAddress(h, "XInputGetAudioDeviceIds"), "%s lacks 1_3/1_4 exports", old_dlls[k]);
                    FreeLibrary(h);
                }
            }
            HMODULE x9 = LoadLibraryA("xinput9_1_0.dll");
            CHECK(x9 != NULL, "LoadLibrary xinput9_1_0");
            if (x9) {
                CHECK(GetProcAddress(x9, "XInputGetState") && GetProcAddress(x9, "XInputSetState") &&
                      GetProcAddress(x9, "XInputGetCapabilities") && GetProcAddress(x9, "XInputGetDSoundAudioDeviceGuids"),
                      "xinput9_1_0 core exports");
                CHECK(!GetProcAddress(x9, "XInputEnable") && !GetProcAddress(x9, "XInputGetKeystroke") &&
                      !GetProcAddress(x9, "XInputGetBatteryInformation") && !GetProcAddress(x9, "XInputGetStateEx") &&
                      !GetProcAddress(x9, MAKEINTRESOURCEA(100)), "xinput9_1_0 lacks Enable/1_3/1_4 exports");
                FreeLibrary(x9);
            }
        }
        /* Topic 368: manual PE EAT ordinal walk on xinput1_4 (including #6 hole and #103 ordinal-only) */
        {
            IMAGE_DOS_HEADER *dos14 = (IMAGE_DOS_HEADER *)xi;
            IMAGE_NT_HEADERS *nt14 = (IMAGE_NT_HEADERS *)((BYTE *)xi + dos14->e_lfanew);
            IMAGE_EXPORT_DIRECTORY *ed14 = (IMAGE_EXPORT_DIRECTORY *)((BYTE *)xi +
                nt14->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
            DWORD *funcs14 = (DWORD *)((BYTE *)xi + ed14->AddressOfFunctions);
            CHECK(ed14->Base == 1 && ed14->NumberOfFunctions >= 108, "xinput1_4 EAT range (%lu..+%lu)", ed14->Base, ed14->NumberOfFunctions);
            CHECK(funcs14[6 - ed14->Base] == 0, "xinput1_4 EAT #6 is 0-RVA hole");
            CHECK((FARPROC)((BYTE *)xi + funcs14[10 - ed14->Base]) == GetProcAddress(xi, "XInputGetAudioDeviceIds"), "xinput1_4 EAT #10");
            CHECK((FARPROC)((BYTE *)xi + funcs14[100 - ed14->Base]) == (FARPROC)get_state_ex, "xinput1_4 EAT #100");
            CHECK((FARPROC)((BYTE *)xi + funcs14[103 - ed14->Base]) == (FARPROC)poweroff, "xinput1_4 EAT #103 ordinal-only");
            CHECK((FARPROC)((BYTE *)xi + funcs14[108 - ed14->Base]) == GetProcAddress(xi, MAKEINTRESOURCEA(108)), "xinput1_4 EAT #108");
        }
        /* Topic 364 M3: xinput1_1, xinput1_2 (#2-#6), and xinput9_1_0 (#2-#5 where #5 is XInputGetDSoundAudioDeviceGuids!) */
        static const char *const dlls12[2] = { "xinput1_1.dll", "xinput1_2.dll" };
        for (int d = 0; d < 2; d++) {
            HMODULE xm = LoadLibraryA(dlls12[d]);
            CHECK(xm != NULL, "LoadLibrary %s", dlls12[d]);
            for (int o = 2; xm && o <= 6; o++) {
                FARPROC byord = GetProcAddress(xm, MAKEINTRESOURCEA(o)), byname = GetProcAddress(xm, names[o]);
                CHECK(byord && byord == byname, "%s #%d is %s", dlls12[d], o, names[o]);
            }
            if (xm) {
                CHECK(!GetProcAddress(xm, MAKEINTRESOURCEA(7)), "%s has no #7", dlls12[d]);
                CHECK(!GetProcAddress(xm, MAKEINTRESOURCEA(8)), "%s has no #8", dlls12[d]);
                FreeLibrary(xm);
            }
        }
        {
            HMODULE x9 = LoadLibraryA("xinput9_1_0.dll");
            CHECK(x9 != NULL, "LoadLibrary xinput9_1_0");
            if (x9) {
                static const char *const names9[6] = { NULL, NULL, "XInputGetCapabilities",
                                                       "XInputGetDSoundAudioDeviceGuids",
                                                       "XInputGetState", "XInputSetState" };
                for (int o = 2; o <= 5; o++) {
                    FARPROC byord = GetProcAddress(x9, MAKEINTRESOURCEA(o)), byname = GetProcAddress(x9, names9[o]);
                    CHECK(byord && byord == byname, "xinput9_1_0 #%d is %s", o, names9[o]);
                }
                CHECK(GetProcAddress(x9, MAKEINTRESOURCEA(5)) != GetProcAddress(x9, "XInputEnable"),
                      "xinput9_1_0 #5 is NOT XInputEnable");
                CHECK(!GetProcAddress(x9, MAKEINTRESOURCEA(6)), "xinput9_1_0 has no #6");
                CHECK(!GetProcAddress(x9, MAKEINTRESOURCEA(7)), "xinput9_1_0 has no #7");
                FreeLibrary(x9);
            }
        }
        printf("ok: xinput1_1 / xinput1_2 / xinput1_3 / xinput1_4 / xinput9_1_0 ordinals\n");
    }
    WNDCLASSW wc = { 0, devproc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"xidev" };
    RegisterClassW(&wc);
    HWND devwin = CreateWindowExW(0, L"xidev", L"dev", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, NULL, NULL);
    RAWINPUTDEVICE rid[2] = { { 1, 4, RIDEV_DEVNOTIFY, devwin }, { 1, 5, RIDEV_DEVNOTIFY, devwin } };
    CHECK(devwin && RegisterRawInputDevices(rid, 2, sizeof rid[0]), "RIDEV_DEVNOTIFY registration");

    WAIT(0, st, 1, "pad 0 hotplugged");
    if (poweroff) CHECK(poweroff(0) == ERROR_SUCCESS && poweroff(3) == ERROR_DEVICE_NOT_CONNECTED, "power off: pad 0 connected, 3 not");
    /* the hotplugged pad: GIDC_ARRIVAL with its raw input handle, a HID gamepad (bug: only devices
     * present at registration were reported) */
    {
        DWORD t0 = GetTickCount();
        while (!n_arrived && GetTickCount() - t0 < 3000) { pump_dev(); Sleep(5); }
        RID_DEVICE_INFO info = { sizeof info }; UINT sz = sizeof info;
        CHECK(n_arrived >= 1 && GetRawInputDeviceInfoW(arrived[0], RIDI_DEVICEINFO, &info, &sz) == sizeof info && info.dwType == RIM_TYPEHID &&
              info.hid.usUsagePage == 1 && info.hid.usUsage == 5, "WM_INPUT_DEVICE_CHANGE arrival of pad 0 (%d)", n_arrived);
        CHECK(n_removed == 0, "no removal yet");
    }
    XINPUT_CAPABILITIES caps;
    CHECK(XInputGetCapabilities(0, XINPUT_FLAG_GAMEPAD, &caps) == 0 && caps.Type == XINPUT_DEVTYPE_GAMEPAD && (caps.Flags & XINPUT_CAPS_FFB_SUPPORTED), "capabilities");
    /* XInputGetBatteryInformation: no power supply (no TITANIA_SYSFS here): wired and full; a headset
     * is never there; bad index / NULL: ERROR_BAD_ARGUMENTS; an empty slot: not connected */
    {   /* cost of a poll: a connected pad and an empty slot (games poll all four every frame) */
        LARGE_INTEGER f, a, b, c; QueryPerformanceFrequency(&f);
        XINPUT_STATE bs; const int N = 1000000;
        QueryPerformanceCounter(&a);
        for (int k = 0; k < N; k++) XInputGetState(0, &bs);
        QueryPerformanceCounter(&b);
        for (int k = 0; k < N; k++) XInputGetState(3, &bs);
        QueryPerformanceCounter(&c);
        printf("BENCH XInputGetState: %.1f ns/call connected, %.1f ns/call empty slot\n",
               (double)(b.QuadPart - a.QuadPart) * 1e9 / f.QuadPart / N, (double)(c.QuadPart - b.QuadPart) * 1e9 / f.QuadPart / N);
    }
    XINPUT_BATTERY_INFORMATION bat = { 0xcc, 0xcc };
    CHECK(XInputGetBatteryInformation(0, BATTERY_DEVTYPE_GAMEPAD, &bat) == 0 && bat.BatteryType == BATTERY_TYPE_WIRED && bat.BatteryLevel == BATTERY_LEVEL_FULL, "battery: wired");
    CHECK(XInputGetBatteryInformation(0, BATTERY_DEVTYPE_GAMEPAD, &bat) == 0 && bat.BatteryType == BATTERY_TYPE_WIRED, "battery: wired (cached)");
    bat.BatteryType = 0xcc;
    CHECK(XInputGetBatteryInformation(0, BATTERY_DEVTYPE_HEADSET, &bat) == 0 && bat.BatteryType == BATTERY_TYPE_DISCONNECTED && bat.BatteryLevel == BATTERY_LEVEL_EMPTY, "battery: no headset");
    CHECK(XInputGetBatteryInformation(4, BATTERY_DEVTYPE_GAMEPAD, &bat) == ERROR_BAD_ARGUMENTS, "battery: index 4");
    CHECK(XInputGetBatteryInformation(0, BATTERY_DEVTYPE_GAMEPAD, NULL) == ERROR_BAD_ARGUMENTS, "battery: NULL");
    CHECK(XInputGetBatteryInformation(3, BATTERY_DEVTYPE_GAMEPAD, &bat) == ERROR_DEVICE_NOT_CONNECTED, "battery: empty slot");
    DWORD pkt = st.dwPacketNumber;
    WAIT(0, st, st.Gamepad.wButtons == XINPUT_GAMEPAD_A, "A pressed");
    CHECK(st.dwPacketNumber > pkt, "packet number advances");
    XINPUT_KEYSTROKE ks;
    CHECK(XInputGetKeystroke(0, 0, &ks) == 0 && ks.VirtualKey == VK_PAD_A && (ks.Flags & XINPUT_KEYSTROKE_KEYDOWN), "keystroke VK_PAD_A down");
    WAIT(0, st, st.Gamepad.wButtons == XINPUT_GAMEPAD_X && st.Gamepad.sThumbLX == 32767 && st.Gamepad.sThumbLY == 32767 && st.Gamepad.bLeftTrigger == 255,
         "X (xpad 0x133), left stick up-right, left trigger");
    WAIT(0, st, (st.Gamepad.wButtons & (XINPUT_GAMEPAD_DPAD_LEFT | XINPUT_GAMEPAD_DPAD_DOWN)) == (XINPUT_GAMEPAD_DPAD_LEFT | XINPUT_GAMEPAD_DPAD_DOWN), "d-pad left+down (hat)");
    CHECK(st.Gamepad.wButtons & 0x0400, "guide button in XInputGetStateEx");
    XINPUT_STATE plain; XInputGetState(0, &plain);
    CHECK(!(plain.Gamepad.wButtons & 0x0400), "guide button hidden from XInputGetState");
    /* XInputEnable(FALSE): neutral state, also no guide button in XInputGetStateEx (the state is now
     * published for lock-free polls: an XInputEnable must republish it) */
    XInputEnable(FALSE);
    XINPUT_STATE off = { 0 }; memset(&off.Gamepad, 0xcc, sizeof off.Gamepad);
    CHECK(get_state_ex(0, &off) == 0 && off.Gamepad.wButtons == 0 && off.Gamepad.sThumbLX == 0 && off.Gamepad.bLeftTrigger == 0, "XInputEnable(FALSE): neutral");
    DWORD off_pkt = off.dwPacketNumber;
    XInputEnable(TRUE);
    XINPUT_STATE on = { 0 };   /* the held d-pad and guide again, unless the fake pad already let go (a newer packet) */
    CHECK(get_state_ex(0, &on) == 0 && (((on.Gamepad.wButtons & 0x0400) && (on.Gamepad.wButtons & XINPUT_GAMEPAD_DPAD_LEFT)) || on.dwPacketNumber != off_pkt), "XInputEnable(TRUE): the state again");
    WAIT(0, st, st.Gamepad.wButtons == 0 && st.Gamepad.sThumbLX == 0, "neutral");

    WAIT(1, st, 1, "pad 1 (DualSense) hotplugged");
    WAIT(1, st, st.Gamepad.wButtons == XINPUT_GAMEPAD_Y, "triangle -> Y (gamepad-spec layout)");
    CHECK(st.Gamepad.sThumbLX >= -128 && st.Gamepad.sThumbLX <= 128 && st.Gamepad.sThumbLY >= -128 && st.Gamepad.sThumbLY <= 128, "0..255 stick centred (%d,%d)", st.Gamepad.sThumbLX, st.Gamepad.sThumbLY);
    /* Steam overlay input gate (__wine_steamclient_GameOverlayActivated): while signaled, XInputGetState(Ex)
     * returns a zeroed gamepad (the packet number kept) on connected controllers, XInputSetState keeps the motors
     * off, and XInputGetKeystroke gets no new presses; resetting or closing the event restores live input. */
    {
        HANDLE ov = CreateEventA(NULL, TRUE, FALSE, "__wine_steamclient_GameOverlayActivated");
        CHECK(ov != NULL, "create overlay event");
        XINPUT_STATE os = { 0 };
        CHECK(XInputGetState(1, &os) == 0 && os.Gamepad.wButtons == XINPUT_GAMEPAD_Y, "overlay unsignaled: Y still seen");
        while (XInputGetKeystroke(XUSER_INDEX_ANY, 0, &ks) == 0) {}
        /* vibration that runs when the overlay opens stops, and comes back when it closes; the packet number changes
         * at both (review 274 Lows 2, 3) */
        XINPUT_VIBRATION pre = { 30000, 10000 };
        CHECK(XInputSetState(0, &pre) == 0 && last_rumble_is("rumble 30000 10000"), "rumble before the overlay");
        DWORD pk_before = os.dwPacketNumber;
        CHECK(SetEvent(ov), "signal overlay");
        CHECK(last_rumble_is("rumble 0 0"), "overlay opened: running motors stopped");
        memset(&os, 0xcc, sizeof os);
        CHECK(XInputGetState(1, &os) == 0 && os.dwPacketNumber != pk_before, "overlay opened: new packet number (%lu, was %lu)", os.dwPacketNumber, pk_before);
        DWORD pk_open = os.dwPacketNumber;
        memset(&os, 0xcc, sizeof os);
        CHECK(XInputGetState(1, &os) == 0 && os.dwPacketNumber != 0xcccccccc && os.Gamepad.wButtons == 0 && os.Gamepad.sThumbLX == 0 && os.Gamepad.bLeftTrigger == 0,
              "overlay active: XInputGetState pad 1 zeroed");
        memset(&os, 0xcc, sizeof os);
        CHECK(get_state_ex(1, &os) == 0 && os.dwPacketNumber != 0xcccccccc && os.Gamepad.wButtons == 0, "overlay active: XInputGetStateEx pad 1 zeroed");
        memset(&os, 0xcc, sizeof os);
        CHECK(XInputGetState(0, &os) == 0 && os.dwPacketNumber != 0xcccccccc && os.Gamepad.wButtons == 0, "overlay active: pad 0 zeroed too");
        CHECK(XInputGetState(3, &os) == ERROR_DEVICE_NOT_CONNECTED, "overlay active: empty slot still disconnected");
        CHECK(XInputGetState(4, &os) == ERROR_BAD_ARGUMENTS, "overlay active: invalid slot still rejected");
        CHECK(XInputGetKeystroke(1, 0, &ks) == ERROR_EMPTY, "overlay active: keystroke empty");
        XINPUT_VIBRATION ov_vib = { 35000, 15000 };   /* not the 40000/20000 fake_pad.py answers */
        CHECK(XInputSetState(0, &ov_vib) == 0, "overlay active: XInputSetState succeeds");
        CHECK(XInputSetState(3, &ov_vib) == ERROR_DEVICE_NOT_CONNECTED, "overlay active: XInputSetState empty slot");
        CHECK(XInputSetState(4, &ov_vib) == ERROR_BAD_ARGUMENTS, "overlay active: XInputSetState invalid slot");
        Sleep(120);   /* time for a leaked motor write to show in event7.ff */
        CHECK(last_rumble_is("rumble 0 0"), "overlay active: XInputSetState leaves the motors off");
        CHECK(ResetEvent(ov), "reset overlay");
        CHECK(XInputGetState(1, &os) == 0 && os.Gamepad.wButtons == XINPUT_GAMEPAD_Y && os.dwPacketNumber > pk_open,
              "overlay reset: Y restored, packet number moved on (%lu, was %lu)", os.dwPacketNumber, pk_open);
        CHECK(last_rumble_is("rumble 35000 15000"), "overlay closed: the game's last vibration again");
        XINPUT_VIBRATION stop = { 0, 0 };
        XInputSetState(0, &stop);
        CloseHandle(ov);
        /* initial-signaled event gates immediately, and closing the last handle clears the gate */
        ov = CreateEventA(NULL, TRUE, TRUE, "__wine_steamclient_GameOverlayActivated");
        CHECK(ov != NULL, "create overlay event initially signaled");
        memset(&os, 0xcc, sizeof os);
        CHECK(XInputGetState(1, &os) == 0 && os.dwPacketNumber != 0xcccccccc && os.Gamepad.wButtons == 0, "overlay initial-signaled: neutral");
        CloseHandle(ov);
        CHECK(XInputGetState(1, &os) == 0 && os.Gamepad.wButtons == XINPUT_GAMEPAD_Y, "overlay handle closed: Y restored");
    }
    /* Concurrent XInputSetState / XInputGetState (Medium #21: unlocked rumble ioctl/write path):
     * hammering vibration must not stall or break concurrent state polls on either controller. */
    {
        InterlockedExchange(&rumble_stress_stop, 0);
        HANDLE th = CreateThread(NULL, 0, rumble_stress_thread, NULL, 0, NULL);
        CHECK(th != NULL, "start rumble stress thread");
        int polls = 0, bad = 0;
        DWORD st0 = GetTickCount();
        while (GetTickCount() - st0 < 150) {
            XINPUT_STATE s0 = { 0 }, s1 = { 0 };
            if (XInputGetState(0, &s0) != 0 || XInputGetState(1, &s1) != 0) bad++;
            polls++;
            Sleep(1);
        }
        InterlockedExchange(&rumble_stress_stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(polls >= 10 && bad == 0, "concurrent XInputGetState under rumble stress (%d polls, %d failures)", polls, bad);
        XINPUT_VIBRATION z = { 0, 0 };
        CHECK(XInputSetState(0, &z) == 0 && last_rumble_is("rumble 0 0"), "rumble stress cleanly stopped");
    }
    XINPUT_VIBRATION vib = { 40000, 20000 };
    CHECK(XInputSetState(0, &vib) == 0, "XInputSetState");
    WAIT(1, st, st.Gamepad.wButtons == XINPUT_GAMEPAD_START, "rumble delivered (fake pad answered with START)");
    DWORD t0 = GetTickCount(), r = 0;
    while (GetTickCount() - t0 < 5000 && (r = XInputGetState(0, &st)) == 0) Sleep(5);
    CHECK(r == ERROR_DEVICE_NOT_CONNECTED, "pad 0 unplugged");
    CHECK(XInputGetState(1, &st) == 0, "pad 1 keeps its user index");
    /* GIDC_REMOVAL with the handle the arrival had; pad 1 arrived too */
    pump_dev();
    CHECK(n_removed == 1 && n_arrived >= 2 && removed[0] == arrived[0], "WM_INPUT_DEVICE_CHANGE removal of pad 0 (%d removals, %d arrivals)", n_removed, n_arrived);
    rid[0].dwFlags = rid[1].dwFlags = RIDEV_REMOVE; rid[0].hwndTarget = rid[1].hwndTarget = NULL;
    CHECK(RegisterRawInputDevices(rid, 2, sizeof rid[0]), "unregister");
    printf("%s\n", ok ? "XINPUT OK" : "XINPUT FAIL");
    return !ok;
}
