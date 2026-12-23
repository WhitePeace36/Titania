/*
 * sweep167_oracle.c - suite "q1440misc": two-digit years in InternetSetCookieA/W (cookies: sweep163_oracle.c), gamma ramps.
 * Frame and output: see q1440.h.
 */
#define Q_NO_MAIN
#include "sweep163_oracle.c"
#include <math.h>
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "user32.lib")

static void grp_setcookie(int w)
{
    static const char *const f[] = { "Fri, 01 Jan %02d 00:00:00 GMT", "Fri, 01-Jan-%02d 00:00:01 GMT" }; int y, k;
    for (k = 0; k < 2; k++) for (y = 0; y < 100; y++) {
        char d[60], host[60], url[80], v[120], c[200] = ""; WCHAR uw[80], vw[120]; DWORD n = sizeof c, e; LONGLONG r;
        snprintf(d, sizeof d, f[k], y); if (!CASE("InternetSetCookie%c.year_%02d_[%s]", w ? 'W' : 'A', y, d)) continue;
        snprintf(host, sizeof host, "y%lu-%d-%d%d.dates.test", GetTickCount(), y, k, w); snprintf(url, sizeof url, "http://%s/", host); snprintf(v, sizeof v, "old=2; expires=%s", d); InternetSetCookieA(url, NULL, "old=1");
        MultiByteToWideChar(CP_ACP, 0, url, -1, uw, 80); MultiByteToWideChar(CP_ACP, 0, v, -1, vw, 120);
        if (w) CALL(InternetSetCookieW(uw, NULL, vw)); else CALL(InternetSetCookieA(url, NULL, v));
        r = g_ret; e = g_err; if (!InternetGetCookieA(url, NULL, c, &n)) sprintf(c, "(error %lu)", GetLastError());
        g_ret = r; g_err = e; ROW("cookie_afterwards=[%s] date=%s", c, strstr(c, "old=2") ? exported(host, "old") : "-");
    }
}

/* ---- gamma ramps ---- */
static WORD ramp[3][256], back[3][256], first_[3][256];
static void make_ramp(int k)
{
    int c, i; for (c = 0; c < 3; c++) for (i = 0; i < 256; i++) {
        double x = i / 255.0; int v = i * 257;
        switch (k) { case 1: v = i << 8; break; case 2: v = (int)(pow(x, 1 / 1.2) * 65535 + .5); break; case 3: v = (int)(pow(x, 1 / 2.2) * 65535 + .5); break; case 4: v = (int)(pow(x, 1 / 4.4) * 65535 + .5); break; case 5: v = (int)(pow(x, 2.2) * 65535 + .5); break; case 6: v = 0; break; case 7: v = 0xFFFF; break; case 8: v = (255 - i) * 257; break; case 9: v = i == 100 ? 90 * 257 : i * 257; break; case 10: v = i < 128 ? 0 : 0xFFFF; break; case 11: v = c == 0 ? i * 257 : i * 200; break; case 12: v = 0x8000; break; case 13: v = i * 257 / 2 + 0x4000; break; case 14: v = i * 128; break; case 15: v = i * 257 + (i < 255 ? 100 : 0); break; }
        ramp[c][i] = (WORD)(v > 65535 ? 65535 : v);
    }
}
static void grp_gamma(int arg)
{
    static const char *const dn[] = { "screen", "CreateDC_DISPLAY", "window", "memory", "released", "deleted", "NULL", "information_context" }, *const rn[] = { "identity_257", "identity_shift_8", "gamma_1.2", "gamma_2.2", "gamma_4.4", "gamma_0.45", "all_0", "all_FFFF", "falling", "one_step_back", "step_at_128", "colours_differ", "all_8000", "half_plus_4000", "half", "identity_plus_100" };
    HDC s = GetDC(NULL), d; int k, i, bad; HWND w; BYTE *na; DISPLAY_DEVICEA dd; (void)arg; guarded(4096, 4096, &na);
    memset(&dd, 0, sizeof dd); dd.cb = sizeof dd; EnumDisplayDevicesA(NULL, 0, &dd, 0); CALL(GetDeviceGammaRamp(s, first_)); INFO("screen", "adapter=[%s] flags=%lx bits=%d COLORMGMTCAPS=%d GetDeviceGammaRamp=%lld/%ld first: 1=%x 128=%x 255=%x", dd.DeviceString, dd.StateFlags, GetDeviceCaps(s, BITSPIXEL), GetDeviceCaps(s, COLORMGMTCAPS), g_ret, g_err == SEED ? -1L : (long)g_err, first_[0][1], first_[0][128], first_[0][255]);
    w = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    for (k = 0; k < 8; k++) {
        d = k == 0 ? s : k == 1 ? CreateDCW(L"DISPLAY", NULL, NULL, NULL) : k == 2 ? GetDC(w) : k == 3 || k == 5 ? CreateCompatibleDC(s) : k == 4 ? GetDC(w) : k == 6 ? NULL : CreateICW(L"DISPLAY", NULL, NULL, NULL); if (k == 4) ReleaseDC(w, d); if (k == 5) DeleteDC(d);
        for (i = 0; i < 16; i++) {
            LONGLONG r; DWORD e, x; BOOL g; if (!CASE("Set_then_Get.%s.%s", dn[k], rn[i])) continue;
            make_ramp(i); CALL(SetDeviceGammaRamp(d, ramp)); r = g_ret; e = g_err; x = g_exc; memset(back, 0x55, sizeof back); CALL(GetDeviceGammaRamp(k == 4 || k == 5 || k == 6 ? s : d, back)); g = (BOOL)g_ret;
            for (bad = 0; bad < 768 && ((WORD *)back)[bad] == ((WORD *)ramp)[bad]; bad++)
                ;
            { DWORD e2 = g_err; g_ret = r; g_err = e; g_exc = x; ROW("Get=%d/%ld %s first_difference=%d: set=%x got=%x", g, e2 == SEED ? -1L : (long)e2, bad == 768 ? "gives back what was set" : !memcmp(back, first_, sizeof back) ? "is the ramp from the start" : "is something else", bad, bad < 768 ? ((WORD *)ramp)[bad] : 0, bad < 768 ? ((WORD *)back)[bad] : 0); }
            QUIET(SetDeviceGammaRamp(s, first_));
        }
        if (CASE("Get.%s", dn[k])) { memset(back, 0x55, sizeof back); CALL(GetDeviceGammaRamp(d, back)); ROW("touched=%d", back[0][0] != 0x5555); }
        if (CASE("Get.%s.NULL_ramp", dn[k])) { CALL(GetDeviceGammaRamp(d, NULL)); ROW("-"); }
        if (CASE("Set.%s.NULL_ramp", dn[k])) { CALL(SetDeviceGammaRamp(d, NULL)); ROW("-"); }
        if (CASE("Get.%s.unreadable_ramp", dn[k])) { CALL(GetDeviceGammaRamp(d, na)); ROW("-"); }
        if (CASE("Set.%s.unreadable_ramp", dn[k])) { CALL(SetDeviceGammaRamp(d, na)); ROW("-"); }
        if (CASE("Set.%s.half_unreadable_ramp", dn[k])) { make_ramp(0); memcpy(na - 512, ramp, 512); CALL(SetDeviceGammaRamp(d, na - 512)); ROW("-"); }
    }
    if (CASE("stays_after_ReleaseDC")) { HDC a = GetDC(NULL), b; make_ramp(2); CALL(SetDeviceGammaRamp(a, ramp)); ReleaseDC(NULL, a); b = GetDC(NULL); memset(back, 0, sizeof back); QUIET(GetDeviceGammaRamp(b, back)); ROW("same=%d", !memcmp(back, ramp, sizeof ramp)); ReleaseDC(NULL, b); }
    SetDeviceGammaRamp(s, first_);
}
static const Group groups[] = { { "setcookie", grp_setcookie, 0, 0, 25000 }, { "setcookie_W", grp_setcookie, 1, 0, 25000 }, { "gamma", grp_gamma, 0, 0, 15000 } };
int main(int argc, char **argv) { (void)main149; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440misc"); }
