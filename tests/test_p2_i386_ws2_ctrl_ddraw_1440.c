/* Phase 2 Wave 1E (1440): i386/x64 Win11 26100 parity for ws2_32 SIO_ADDRESS_LIST_QUERY,
 * comctl32 v6 vs user32 v5 LBS_NODATA LB_GETTEXTLEN/LB_GETTEXT, and ddraw shell/QI probing. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <commctrl.h>
#include <ddraw.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, fmt, ...) do { \
    if (!(c)) { fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); fails++; } \
} while (0)

static void test_sio_address_list_query(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    const DWORD hdr = (DWORD)offsetof(SOCKET_ADDRESS_LIST, Address);
    CHECK(hdr == (DWORD)sizeof(void *), "hdr=%lu sizeof(void*)=%u", (unsigned long)hdr, (unsigned)sizeof(void *));

    const int fams[2] = { AF_INET, AF_INET6 };
    const size_t alens[2] = { sizeof(struct sockaddr_in), sizeof(struct sockaddr_in6) };

    for (int f = 0; f < 2; f++) {
        SOCKET s = socket(fams[f], SOCK_DGRAM, 0);
        CHECK(s != INVALID_SOCKET, "socket fam=%d err=%d", fams[f], WSAGetLastError());
        if (s == INVALID_SOCKET) continue;

        char buf[4096];
        DWORD need = 0, n = 0xdeadbeef;

        /* NULL/0 queries required byte count with WSAEFAULT */
        CHECK(WSAIoctl(s, SIO_ADDRESS_LIST_QUERY, NULL, 0, NULL, 0, &need, NULL, NULL) == SOCKET_ERROR
              && WSAGetLastError() == WSAEFAULT && need >= hdr,
              "fam=%d null0 need=%lu err=%d", fams[f], (unsigned long)need, WSAGetLastError());

        /* Full query succeeds and matches exact SOCKET_ADDRESS_LIST layout */
        memset(buf, 0xcc, sizeof buf);
        n = 0xdeadbeef;
        CHECK(WSAIoctl(s, SIO_ADDRESS_LIST_QUERY, NULL, 0, buf, sizeof buf, &n, NULL, NULL) == 0 && n == need,
              "fam=%d full n=%lu need=%lu err=%d", fams[f], (unsigned long)n, (unsigned long)need, WSAGetLastError());
        SOCKET_ADDRESS_LIST *al = (SOCKET_ADDRESS_LIST *)buf;
        DWORD expect = hdr + (DWORD)al->iAddressCount * (DWORD)(sizeof(SOCKET_ADDRESS) + alens[f]);
        CHECK(need == expect, "fam=%d need=%lu expect=%lu count=%d", fams[f], (unsigned long)need, (unsigned long)expect, al->iAddressCount);

        /* Non-zero input buffer (IOC_OUT-only ioctl) -> WSAEINVAL with *ret = 0 on both i386 and x64 */
        char inbuf[8] = {0};
        n = 0xdeadbeef;
        CHECK(WSAIoctl(s, SIO_ADDRESS_LIST_QUERY, inbuf, 4, buf, 4, &n, NULL, NULL) == SOCKET_ERROR
              && WSAGetLastError() == WSAEINVAL && n == 0,
              "fam=%d in4/out4 err=%d n=%lu", fams[f], WSAGetLastError(), (unsigned long)n);
        n = 0xdeadbeef;
        CHECK(WSAIoctl(s, SIO_ADDRESS_LIST_QUERY, inbuf, 4, buf, sizeof buf, &n, NULL, NULL) == SOCKET_ERROR
              && WSAGetLastError() == WSAEINVAL && n == 0,
              "fam=%d in4/full err=%d n=%lu", fams[f], WSAGetLastError(), (unsigned long)n);

        /* 0 < outl < sizeof(void*) -> WSAEINVAL with *ret = 0 */
        n = 0xdeadbeef;
        CHECK(WSAIoctl(s, SIO_ADDRESS_LIST_QUERY, NULL, 0, buf, 1, &n, NULL, NULL) == SOCKET_ERROR
              && WSAGetLastError() == WSAEINVAL && n == 0,
              "fam=%d out1 err=%d n=%lu", fams[f], WSAGetLastError(), (unsigned long)n);
        n = 0xdeadbeef;
        CHECK(WSAIoctl(s, SIO_ADDRESS_LIST_QUERY, NULL, 0, buf, hdr - 1, &n, NULL, NULL) == SOCKET_ERROR
              && WSAGetLastError() == WSAEINVAL && n == 0,
              "fam=%d out(hdr-1) err=%d n=%lu", fams[f], WSAGetLastError(), (unsigned long)n);

        /* outl == hdr: succeeds without clobbering past hdr when 0 addresses, else WSAEFAULT with need */
        memset(buf, 0xcc, 32);
        n = 0xdeadbeef;
        int rc = WSAIoctl(s, SIO_ADDRESS_LIST_QUERY, NULL, 0, buf, hdr, &n, NULL, NULL);
        if (need == hdr) {
            CHECK(rc == 0 && n == hdr && *(INT *)buf == 0,
                  "fam=%d out==hdr(empty) rc=%d n=%lu count=%d", fams[f], rc, (unsigned long)n, *(INT *)buf);
            /* Must not overwrite bytes past hdr (old bug zeroed 8 bytes on 4-byte i386 buffer) */
            CHECK((unsigned char)buf[hdr] == 0xcc && (unsigned char)buf[hdr + 3] == 0xcc,
                  "fam=%d buffer overrun past hdr: %02x %02x", fams[f], (unsigned char)buf[hdr], (unsigned char)buf[hdr + 3]);
        } else {
            CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && n == need && *(DWORD *)buf == 0xccccccccu,
                  "fam=%d out==hdr(nonempty) rc=%d err=%d n=%lu need=%lu", fams[f], rc, WSAGetLastError(), (unsigned long)n, (unsigned long)need);
        }

        /* Overlapped query checks */
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.Internal = 0xdeadbeef;
        n = 0xdeadbeef;
        CHECK(WSAIoctl(s, SIO_ADDRESS_LIST_QUERY, NULL, 0, buf, 0, &n, &ov, NULL) == SOCKET_ERROR
              && WSAGetLastError() == WSAEFAULT && n == need,
              "fam=%d ov out0 err=%d n=%lu", fams[f], WSAGetLastError(), (unsigned long)n);
        n = 0xdeadbeef;
        CHECK(WSAIoctl(s, SIO_ADDRESS_LIST_QUERY, NULL, 0, buf, sizeof buf, &n, &ov, NULL) == 0 && n == need,
              "fam=%d ov full err=%d n=%lu", fams[f], WSAGetLastError(), (unsigned long)n);

        closesocket(s);
    }
    WSACleanup();
}

static HANDLE activate_cc6_ctx(char *mpath, size_t msz, ULONG_PTR *cookie)
{
    static const char xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "<assemblyIdentity type=\"win32\" name=\"Titania.P2.1440\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
        "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
        "</dependentAssembly></dependency></assembly>\n";
    char td[MAX_PATH];
    GetTempPathA(MAX_PATH, td);
    snprintf(mpath, msz, "%sp2_1440_cc6_%lu.manifest", td, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, xml, (DWORD)(sizeof(xml) - 1), &wr, NULL);
        CloseHandle(hf);
    }
    ACTCTXA act = { sizeof(act) };
    act.lpSource = mpath;
    HANDLE h = CreateActCtxA(&act);
    if (h != INVALID_HANDLE_VALUE && !ActivateActCtx(h, cookie)) {
        ReleaseActCtx(h);
        h = INVALID_HANDLE_VALUE;
    }
    return h;
}

static void check_nodata_listbox(const char *tag, LRESULT expect_textlen)
{
    HWND lb = CreateWindowA("ListBox", "nodata", LBS_NODATA | LBS_OWNERDRAWFIXED | WS_POPUP,
                            0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(lb != NULL, "%s CreateWindowA", tag);
    if (!lb) return;

    CHECK(SendMessageA(lb, LB_SETCOUNT, 3, 0) == 0, "%s LB_SETCOUNT(3)", tag);
    CHECK(SendMessageA(lb, LB_GETCOUNT, 0, 0) == 3, "%s LB_GETCOUNT", tag);

    /* Invalid indices */
    CHECK(SendMessageA(lb, LB_GETTEXTLEN, (WPARAM)-2, 0) == LB_ERR, "%s invalid -2 len", tag);
    CHECK(SendMessageA(lb, LB_GETTEXTLEN, 3, 0) == LB_ERR, "%s invalid 3 len", tag);

    /* Valid indices: LB_GETTEXTLEN matches v5/v6 Win11 rule; LB_GETTEXT always writes sizeof(ULONG_PTR) zero bytes */
    for (int i = 0; i < 3; i++) {
        CHECK(SendMessageA(lb, LB_SETITEMDATA, (WPARAM)i, 0x1234) == TRUE, "%s setdata %d", tag, i);
        CHECK(SendMessageA(lb, LB_GETITEMDATA, (WPARAM)i, 0) == 0, "%s getdata %d", tag, i);
        LRESULT tl = SendMessageA(lb, LB_GETTEXTLEN, (WPARAM)i, 0);
        CHECK(tl == expect_textlen, "%s LB_GETTEXTLEN(%d)=%ld expected %ld", tag, i, (long)tl, (long)expect_textlen);

        struct { ULONG_PTR val; DWORD canary; } out;
        out.val = (ULONG_PTR)0xeeeeeeeeUL;
        out.canary = 0xa5a5a5a5u;
        LRESULT gl = SendMessageA(lb, LB_GETTEXT, (WPARAM)i, (LPARAM)&out.val);
        CHECK(gl == (LRESULT)sizeof(ULONG_PTR) && out.val == 0 && out.canary == 0xa5a5a5a5u,
              "%s LB_GETTEXT(%d) gl=%ld val=%lu canary=0x%lx",
              tag, i, (long)gl, (unsigned long)out.val, (unsigned long)out.canary);
    }

    DestroyWindow(lb);
}

static void test_listbox_nodata(void)
{
    /* user32 v5 ListBox: LB_GETTEXTLEN == sizeof(ULONG_PTR) (4 on i386, 8 on x64) */
    check_nodata_listbox("v5", (LRESULT)sizeof(ULONG_PTR));

    /* comctl32 v6 ListBox: Win11 26100 returns 8 on both x64 and WOW64 i386 */
    BOOL is_wow64 = FALSE;
    IsWow64Process(GetCurrentProcess(), &is_wow64);
#ifdef _WIN64
    LRESULT v6_expect = 8;
#else
    LRESULT v6_expect = is_wow64 ? 8 : 4;
#endif
    char mpath[MAX_PATH + 32];
    ULONG_PTR cookie = 0;
    HANDLE hctx = activate_cc6_ctx(mpath, sizeof mpath, &cookie);
    CHECK(hctx != INVALID_HANDLE_VALUE, "activate cc6 ctx");
    if (hctx != INVALID_HANDLE_VALUE) {
        HMODULE cc = LoadLibraryW(L"comctl32.dll");
        CHECK(cc != NULL, "LoadLibraryW(comctl32.dll)");
        check_nodata_listbox("v6", v6_expect);
        if (cc) FreeLibrary(cc);
        DeactivateActCtx(0, cookie);
        ReleaseActCtx(hctx);
    }
    DeleteFileA(mpath);
}

typedef HRESULT (WINAPI *pfn_DirectDrawCreate)(GUID *, LPDIRECTDRAW *, IUnknown *);
typedef HRESULT (WINAPI *pfn_DirectDrawCreateEx)(GUID *, LPVOID *, REFIID, IUnknown *);

static void test_ddraw_probes_and_qi(void)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    CHECK(hdd != NULL, "LoadLibraryA(ddraw.dll)");
    if (!hdd) return;

    pfn_DirectDrawCreate pDDC = (pfn_DirectDrawCreate)(void *)GetProcAddress(hdd, "DirectDrawCreate");
    pfn_DirectDrawCreateEx pDDCEx = (pfn_DirectDrawCreateEx)(void *)GetProcAddress(hdd, "DirectDrawCreateEx");
    CHECK(pDDC != NULL && pDDCEx != NULL, "ddraw exports");
    if (!pDDC || !pDDCEx) { FreeLibrary(hdd); return; }

    void *bad = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(bad != NULL, "VirtualAlloc NOACCESS");

    IDirectDraw *dd1 = NULL;
    HRESULT hr = pDDC(NULL, &dd1, NULL);
    CHECK(hr == DD_OK && dd1 != NULL, "DirectDrawCreate hr=0x%lx", (unsigned long)hr);
    if (dd1) {
        void *out = NULL;
        CHECK(IDirectDraw_QueryInterface(dd1, (const GUID *)bad, &out) == E_POINTER, "DD1 QI bad iid");
        CHECK(IDirectDraw_QueryInterface(dd1, &IID_IDirectDraw2, (void **)bad) == E_POINTER, "DD1 QI bad out");

        /* Direct3D1/2 QI bad-pointer probes */
        static const GUID iid_d3d1 = { 0x3BBA0080, 0x2421, 0x11CF, { 0xA3, 0x1A, 0x00, 0xAA, 0x00, 0xB9, 0x33, 0x56 } };
        static const GUID iid_d3d2 = { 0x6AAE1EC1, 0x662A, 0x11D0, { 0x88, 0x9D, 0x00, 0xAA, 0x00, 0xBB, 0xB7, 0x6A } };
        IUnknown *d3d1 = NULL, *d3d2 = NULL;
        if (IDirectDraw_QueryInterface(dd1, &iid_d3d1, (void **)&d3d1) == S_OK && d3d1) {
            CHECK(IUnknown_QueryInterface(d3d1, (const GUID *)bad, &out) == E_POINTER, "D3D1 QI bad iid");
            CHECK(IUnknown_QueryInterface(d3d1, &IID_IUnknown, (void **)bad) == E_POINTER, "D3D1 QI bad out");
            IUnknown_Release(d3d1);
        }
        if (IDirectDraw_QueryInterface(dd1, &iid_d3d2, (void **)&d3d2) == S_OK && d3d2) {
            CHECK(IUnknown_QueryInterface(d3d2, (const GUID *)bad, &out) == E_POINTER, "D3D2 QI bad iid");
            CHECK(IUnknown_QueryInterface(d3d2, &IID_IUnknown, (void **)bad) == E_POINTER, "D3D2 QI bad out");
            IUnknown_Release(d3d2);
        }

        /* Surface QI bad-pointer probes */
        HWND w = CreateWindowExA(0, "STATIC", "dd", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
        CHECK(IDirectDraw_SetCooperativeLevel(dd1, w, DDSCL_NORMAL) == DD_OK, "SetCooperativeLevel");
        DDSURFACEDESC sd;
        memset(&sd, 0, sizeof sd);
        sd.dwSize = sizeof sd;
        sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
        sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
        sd.dwWidth = 16;
        sd.dwHeight = 16;
        IDirectDrawSurface *surf = NULL;
        hr = IDirectDraw_CreateSurface(dd1, &sd, &surf, NULL);
        CHECK(hr == DD_OK && surf != NULL, "CreateSurface hr=0x%lx", (unsigned long)hr);
        if (surf) {
            CHECK(IDirectDrawSurface_QueryInterface(surf, (const GUID *)bad, &out) == E_POINTER, "Surf QI bad iid");
            CHECK(IDirectDrawSurface_QueryInterface(surf, &IID_IDirectDrawSurface2, (void **)bad) == E_POINTER, "Surf QI bad out");
            IDirectDrawSurface_Release(surf);
        }
        if (w) DestroyWindow(w);
        IDirectDraw_Release(dd1);
    }

    IDirectDraw7 *dd7 = NULL;
    hr = pDDCEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL);
    CHECK(hr == DD_OK && dd7 != NULL, "DirectDrawCreateEx hr=0x%lx", (unsigned long)hr);
    if (dd7) {
        DDDEVICEIDENTIFIER2 id;
        memset(&id, 0, sizeof id);
        CHECK(IDirectDraw7_GetDeviceIdentifier(dd7, &id, 0) == DD_OK && id.szDriver[0] != 0, "DD7 GetDeviceIdentifier");
        IDirectDraw7_Release(dd7);
    }

    /* DDCREATE_HARDWAREONLY HEL caps: Win11 26100 zeroes v1/v2/v4/v7 on i386; x64 keeps v1/v2 and zeroes v4/v7 */
    IDirectDraw *hw1 = NULL;
    hr = pDDC((GUID *)(ULONG_PTR)1 /* DDCREATE_HARDWAREONLY */, &hw1, NULL);
    CHECK(hr == DD_OK && hw1 != NULL, "DirectDrawCreate(HARDWAREONLY) hr=0x%lx", (unsigned long)hr);
    if (hw1) {
        const DWORD caps_hel = DDSCAPS_FLIP | DDSCAPS_OFFSCREENPLAIN | DDSCAPS_PALETTE | DDSCAPS_PRIMARYSURFACE
                             | DDSCAPS_TEXTURE | DDSCAPS_ZBUFFER | DDSCAPS_MIPMAP;
#ifdef _WIN64
        const DWORD expect_v12 = caps_hel;
#else
        const DWORD expect_v12 = 0;
#endif
        DDCAPS hal, hel;
        memset(&hal, 0, sizeof hal); hal.dwSize = sizeof hal;
        memset(&hel, 0, sizeof hel); hel.dwSize = sizeof hel;
        CHECK(IDirectDraw_GetCaps(hw1, &hal, &hel) == DD_OK
              && hel.ddsCaps.dwCaps == expect_v12 && hel.ddsOldCaps.dwCaps == expect_v12,
              "HARDWAREONLY v1 hel=0x%lx expected 0x%lx", (unsigned long)hel.ddsCaps.dwCaps, (unsigned long)expect_v12);

        IDirectDraw2 *hw2 = NULL;
        if (IDirectDraw_QueryInterface(hw1, &IID_IDirectDraw2, (void **)&hw2) == DD_OK && hw2) {
            memset(&hal, 0, sizeof hal); hal.dwSize = sizeof hal;
            memset(&hel, 0, sizeof hel); hel.dwSize = sizeof hel;
            CHECK(IDirectDraw2_GetCaps(hw2, &hal, &hel) == DD_OK
                  && hel.ddsCaps.dwCaps == expect_v12 && hel.ddsOldCaps.dwCaps == expect_v12,
                  "HARDWAREONLY v2 hel=0x%lx expected 0x%lx", (unsigned long)hel.ddsCaps.dwCaps, (unsigned long)expect_v12);
            IDirectDraw2_Release(hw2);
        }

        IDirectDraw4 *hw4 = NULL;
        if (IDirectDraw_QueryInterface(hw1, &IID_IDirectDraw4, (void **)&hw4) == DD_OK && hw4) {
            memset(&hal, 0, sizeof hal); hal.dwSize = sizeof hal;
            memset(&hel, 0, sizeof hel); hel.dwSize = sizeof hel;
            CHECK(IDirectDraw4_GetCaps(hw4, &hal, &hel) == DD_OK
                  && hel.ddsCaps.dwCaps == 0 && hel.ddsOldCaps.dwCaps == 0,
                  "HARDWAREONLY v4 hel=0x%lx expected 0", (unsigned long)hel.ddsCaps.dwCaps);
            IDirectDraw4_Release(hw4);
        }
        IDirectDraw_Release(hw1);
    }

    if (bad) VirtualFree(bad, 0, MEM_RELEASE);
    FreeLibrary(hdd);
}

int main(void)
{
    test_sio_address_list_query();
    test_listbox_nodata();
    test_ddraw_probes_and_qi();
    if (fails) {
        fprintf(stderr, "TEST_P2_I386_WS2_CTRL_DDRAW_1440 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_P2_I386_WS2_CTRL_DDRAW_1440 OK\n");
    return 0;
}
