/*
 * DirectPlay / DirectPlay8 / DirectPlay NAT Helper / DirectPlay Voice / Winsock SP:
 *   - dplay.dll    : DirectPlayCreate, DirectPlayEnumerate
 *   - dplayx.dll   : DirectPlayCreate (#1), DirectPlayEnumerateA (#2), DirectPlayEnumerateW (#3),
 *                    DirectPlayLobbyCreateA (#4), DirectPlayLobbyCreateW (#5),
 *                    DirectPlayEnumerate (#9), DllGetClassObject, DllCanUnloadNow,
 *                    DllRegisterServer, DllUnregisterServer
 *   - dpnet.dll    : DirectPlay8Create, DllGetClassObject, DllCanUnloadNow,
 *                    DllRegisterServer, DllUnregisterServer
 *   - dpnaddr.dll  : DirectPlay8AddressCreate
 *   - dpnlobby.dll : DirectPlay8LobbyCreate
 *   - dpnhpast.dll : DirectPlayNATHelpCreate (#1), DllGetClassObject, DllCanUnloadNow,
 *                    DllRegisterServer, DllUnregisterServer
 *   - dpnhupnp.dll : DirectPlayNATHelpCreate (#1), DllGetClassObject, DllCanUnloadNow,
 *                    DllRegisterServer, DllUnregisterServer
 *   - dpvoice.dll  : DirectPlayVoiceCreate (#1), DllGetClassObject, DllCanUnloadNow,
 *                    DllRegisterServer, DllUnregisterServer
 *   - dpwsockx.dll : SPInit (#1)
 */
#include "titania.h"
#include "com.h"
#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <map>
#include <mutex>
#include <netinet/in.h>
#include <new>
#include <poll.h>
#include <pthread.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

extern "C" volatile int tt_process_exiting;

extern HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
extern HRESULT tt_p123_create_dp8_threadpool(const GUID &iid, void **out);

namespace tt_dplay {

/* ================================================================== GUIDs */

static inline bool guid_eq(const GUID &a, const GUID &b) { return memcmp(&a, &b, sizeof(GUID)) == 0; }

static const GUID IID_IUnknown_      = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IClassFactory_ = { 0x00000001, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

/* DirectPlay 1-4 */
static const GUID CLSID_DirectPlay_      = { 0xd1eb6d20, 0x8923, 0x11d0, { 0x9d,0x97,0x00,0xa0,0xc9,0x0a,0x43,0xcb } };
static const GUID IID_IDirectPlay_       = { 0x5454e9a0, 0xdb65, 0x11ce, { 0x92,0x1c,0x00,0xaa,0x00,0x6c,0x49,0x72 } };
static const GUID IID_IDirectPlay2_      = { 0x2b74f7c0, 0x9154, 0x11cf, { 0xa9,0xcd,0x00,0xaa,0x00,0x68,0x86,0xe3 } };
static const GUID IID_IDirectPlay2A_     = { 0x9d460580, 0xa822, 0x11cf, { 0x96,0x0c,0x00,0x80,0xc7,0x53,0x4e,0x82 } };
static const GUID IID_IDirectPlay3_      = { 0x133efe40, 0x32dc, 0x11d0, { 0x9c,0xfb,0x00,0xa0,0xc9,0x0a,0x43,0xcb } };
static const GUID IID_IDirectPlay3A_     = { 0x133efe41, 0x32dc, 0x11d0, { 0x9c,0xfb,0x00,0xa0,0xc9,0x0a,0x43,0xcb } };
static const GUID IID_IDirectPlay4_      = { 0x0ab1c530, 0x4745, 0x11d1, { 0xa7,0xa1,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID IID_IDirectPlay4A_     = { 0x0ab1c531, 0x4745, 0x11d1, { 0xa7,0xa1,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID DPSPGUID_TCPIP_        = { 0x36e95ee0, 0x8577, 0x11cf, { 0x96,0x0c,0x00,0x80,0xc7,0x53,0x4e,0x82 } };
static const GUID DPSPGUID_IPX_          = { 0x685bc400, 0x9d2c, 0x11cf, { 0xa9,0xcd,0x00,0xaa,0x00,0x68,0x86,0xe3 } };
static const GUID DPSPGUID_MODEM_        = { 0x44eaa760, 0xcb68, 0x11cf, { 0x9c,0x4e,0x00,0xa0,0xc9,0x05,0x42,0x5e } };
static const GUID DPSPGUID_SERIAL_       = { 0x0f1d6860, 0x88d9, 0x11cf, { 0x9c,0x4e,0x00,0xa0,0xc9,0x05,0x42,0x5e } };
static const GUID DPAID_TotalSize_       = { 0x1318f560, 0x912c, 0x11d0, { 0x9d,0xaa,0x00,0xa0,0xc9,0x0a,0x43,0xcb } };
static const GUID DPAID_ServiceProvider_ = { 0x07d916c0, 0xe0af, 0x11cf, { 0x9c,0x4e,0x00,0xa0,0xc9,0x05,0x42,0x5e } };
static const GUID GUID_NULL_             = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };

static const GUID CLSID_DirectPlayLobby_ = { 0x2fe8f810, 0xb2a5, 0x11d0, { 0xa7,0x87,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID IID_IDirectPlayLobby_  = { 0xaf465c71, 0x9588, 0x11cf, { 0xa0,0x20,0x00,0xaa,0x00,0x61,0x57,0xac } };
static const GUID IID_IDirectPlayLobbyA_ = { 0x26c66a70, 0xb367, 0x11cf, { 0xa0,0x24,0x00,0xaa,0x00,0x61,0x57,0xac } };
static const GUID IID_IDirectPlayLobby2_ = { 0x0194c220, 0xa303, 0x11d0, { 0x9c,0x4f,0x00,0xa0,0xc9,0x05,0x42,0x5e } };
static const GUID IID_IDirectPlayLobby2A_= { 0x1bb4af80, 0xa303, 0x11d0, { 0x9c,0x4f,0x00,0xa0,0xc9,0x05,0x42,0x5e } };
static const GUID IID_IDirectPlayLobby3_ = { 0x2db72490, 0x652c, 0x11d1, { 0xa7,0xa8,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID IID_IDirectPlayLobby3A_= { 0x2db72491, 0x652c, 0x11d1, { 0xa7,0xa8,0x00,0x00,0xf8,0x03,0xab,0xfc } };

/* DirectPlay8 */
static const GUID CLSID_DirectPlay8Peer_               = { 0x286f484d, 0x375e, 0x4458, { 0xa2,0x72,0xb1,0x38,0xe2,0xf8,0x0a,0x6a } };
static const GUID CLSID_DirectPlay8Client_             = { 0x743f1dc6, 0x5aba, 0x429f, { 0x8b,0xdf,0xc5,0x4d,0x03,0x25,0x3d,0xc2 } };
static const GUID CLSID_DirectPlay8Server_             = { 0xda825e1b, 0x6830, 0x43d7, { 0x83,0x5d,0x0b,0x5a,0xd8,0x29,0x56,0xa2 } };
static const GUID CLSID_DirectPlay8Address_            = { 0x934a9523, 0xa3ca, 0x4bc5, { 0xad,0xa0,0xd6,0xd9,0x5d,0x97,0x94,0x21 } };
static const GUID CLSID_DirectPlay8LobbiedApplication_ = { 0x667955ad, 0x6b3b, 0x43ca, { 0xb9,0x49,0xbc,0x69,0xb5,0xba,0xff,0x7f } };
static const GUID CLSID_DirectPlay8LobbyClient_        = { 0x3b2b6775, 0x70b6, 0x45af, { 0x8d,0xea,0xa2,0x09,0xc6,0x95,0x59,0xf3 } };
static const GUID CLSID_DirectPlay8ThreadPool_         = { 0xfc47060e, 0x6153, 0x4b34, { 0xb9,0x75,0x8e,0x41,0x21,0xeb,0x7f,0x3c } };
static const GUID IID_IDirectPlay8ThreadPool_          = { 0x0d22ee73, 0x4a46, 0x4a0d, { 0x89,0xb2,0x04,0x5b,0x4d,0x66,0x64,0x25 } };
static const GUID IID_IDirectPlay8Peer_                = { 0x5102dacf, 0x241b, 0x11d3, { 0xae,0xa7,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID IID_IDirectPlay8Client_              = { 0x5102dacd, 0x241b, 0x11d3, { 0xae,0xa7,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID IID_IDirectPlay8Server_              = { 0x5102dace, 0x241b, 0x11d3, { 0xae,0xa7,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID IID_IDirectPlay8Address_             = { 0x83783300, 0x4063, 0x4c8a, { 0x9d,0xb3,0x82,0x83,0x0a,0x7f,0xeb,0x31 } };
static const GUID IID_IDirectPlay8AddressIP_           = { 0xe5a0e990, 0x2bad, 0x430b, { 0x87,0xda,0xa1,0x42,0xcf,0x75,0xde,0x58 } };
static const GUID IID_IDirectPlay8LobbiedApplication_  = { 0x819074a3, 0x016c, 0x11d3, { 0xae,0x14,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID IID_IDirectPlay8LobbyClient_         = { 0x819074a2, 0x016c, 0x11d3, { 0xae,0x14,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID CLSID_DP8SP_TCPIP_                   = { 0xebfe7ba0, 0x628d, 0x11d2, { 0xae,0x0f,0x00,0x60,0x97,0xb0,0x14,0x11 } };

/* DirectPlay NAT Helper */
static const GUID CLSID_DirectPlayNATHelpUPnP_ = { 0xb9c2e9c4, 0x68c1, 0x4d42, { 0xa7,0xa1,0xe7,0x6a,0x26,0x98,0x2a,0xd6 } };
static const GUID CLSID_DirectPlayNATHelpPAST_ = { 0x963ab779, 0x16a1, 0x477c, { 0xa3,0x6d,0xcb,0x5e,0x71,0x19,0x38,0xf7 } };
static const GUID IID_IDirectPlayNATHelp_      = { 0x154940b6, 0x2278, 0x4a2f, { 0x91,0x01,0x9b,0xa9,0xf4,0x31,0xf6,0x03 } };

/* DirectPlay Voice */
static const GUID CLSID_DirectPlayVoiceClient_ = { 0xb9f3eb85, 0xb781, 0x4ac1, { 0x8d,0x90,0x93,0xa0,0x5e,0xe3,0x7d,0x7d } };
static const GUID CLSID_DirectPlayVoiceServer_ = { 0xd3f5b8e6, 0x9b78, 0x4a4c, { 0x94,0xea,0xca,0x23,0x97,0xb6,0x63,0xd3 } };
static const GUID CLSID_DirectPlayVoiceTest_   = { 0x0f0f094b, 0xb01c, 0x4091, { 0xa1,0x4d,0xdd,0x0c,0xd8,0x07,0x71,0x1a } };
static const GUID IID_IDirectPlayVoiceClient_  = { 0x1dfdc8ea, 0xbcf7, 0x41d6, { 0xb2,0x95,0xab,0x64,0xb3,0xb2,0x33,0x06 } };
static const GUID IID_IDirectPlayVoiceServer_  = { 0xfaa1c173, 0x0468, 0x43b6, { 0x8a,0x2a,0xea,0x8a,0x4f,0x20,0x76,0xc9 } };
static const GUID IID_IDirectPlayVoiceTest_    = { 0xd26af734, 0x208b, 0x41da, { 0x82,0x24,0xe0,0xce,0x79,0x81,0x0b,0xe1 } };
static const GUID DPVCTGUID_NONE_              = { 0x8de12fd4, 0x7cb3, 0x48ce, { 0xa7,0xe8,0x9c,0x47,0xa2,0x2e,0x8a,0xc5 } };
static const GUID DPVCTGUID_ADPCM_             = { 0x699b52c1, 0xa885, 0x46a8, { 0xa3,0x08,0x97,0x17,0x24,0x19,0xad,0xc7 } };
static const GUID DPVCTGUID_GSM_               = { 0x24768c60, 0x5a0d, 0x11d3, { 0x9b,0xe4,0x52,0x54,0x00,0xd9,0x85,0xe7 } };

/* ================================================================== HRESULTs */

constexpr HRESULT make_hr(int sev, int fac, int code) { return (HRESULT)(((uint32_t)sev << 31) | ((uint32_t)fac << 16) | (uint32_t)code); }

constexpr HRESULT DP_OK_                   = S_OK;
constexpr HRESULT DPERR_ALREADYINITIALIZED_= make_hr(1, 0x877, 5);
constexpr HRESULT DPERR_BUFFERTOOSMALL_    = make_hr(1, 0x877, 30);
constexpr HRESULT DPERR_INVALIDFLAGS_      = make_hr(1, 0x877, 120);
constexpr HRESULT DPERR_INVALIDOBJECT_     = make_hr(1, 0x877, 130);
constexpr HRESULT DPERR_INVALIDPLAYER_     = make_hr(1, 0x877, 150);
constexpr HRESULT DPERR_INVALIDGROUP_      = make_hr(1, 0x877, 155);
constexpr HRESULT DPERR_NOMESSAGES_        = make_hr(1, 0x877, 190);
constexpr HRESULT DPERR_NOSESSIONS_        = make_hr(1, 0x877, 220);
constexpr HRESULT DPERR_UNAVAILABLE_       = make_hr(1, 0x877, 250);
constexpr HRESULT DPERR_UNINITIALIZED_     = make_hr(1, 0x877, 320);
constexpr HRESULT DPERR_INVALIDPARAMS_     = E_INVALIDARG;
constexpr HRESULT DPERR_NOTLOBBIED_        = make_hr(1, 0x877, 1070);

constexpr HRESULT DPN_OK_                  = S_OK;
constexpr HRESULT DPNSUCCESS_EQUAL_        = make_hr(0, 0x015, 0x8005);
constexpr HRESULT DPNSUCCESS_NOTEQUAL_     = make_hr(0, 0x015, 0x800A);
constexpr HRESULT DPNERR_ALREADYINITIALIZED_= make_hr(1, 0x015, 0x8080);
constexpr HRESULT DPNERR_BUFFERTOOSMALL_   = make_hr(1, 0x015, 0x8100);
constexpr HRESULT DPNERR_DOESNOTEXIST_     = make_hr(1, 0x015, 0x8180);
constexpr HRESULT DPNERR_INVALIDFLAGS_     = make_hr(1, 0x015, 0x8340);
constexpr HRESULT DPNERR_INVALIDURL_       = make_hr(1, 0x015, 0x8450);
constexpr HRESULT DPNERR_UNINITIALIZED_    = make_hr(1, 0x015, 0x8640);

constexpr HRESULT DPNH_OK_                 = S_OK;
constexpr HRESULT DPNHERR_ALREADYINITIALIZED_ = make_hr(1, 0x015, 0xF010);
constexpr HRESULT DPNHERR_BUFFERTOOSMALL_  = make_hr(1, 0x015, 0xF020);
constexpr HRESULT DPNHERR_INVALIDOBJECT_   = make_hr(1, 0x015, 0xF040);
constexpr HRESULT DPNHERR_NOTINITIALIZED_  = make_hr(1, 0x015, 0xF070);
constexpr HRESULT DPNHERR_PORTALREADYREGISTERED_ = make_hr(1, 0x015, 0xF080);

constexpr HRESULT DV_OK_                   = S_OK;
constexpr HRESULT DV_FULLDUPLEX_           = make_hr(0, 0x015, 0x0005);
constexpr HRESULT DVERR_BUFFERTOOSMALL_    = make_hr(1, 0x015, 0x001E);
constexpr HRESULT DVERR_NOTINITIALIZED_    = make_hr(1, 0x015, 0x0169);

constexpr DWORD DPNA_DATATYPE_STRING_      = 1;
constexpr DWORD DPNA_DATATYPE_DWORD_       = 2;
constexpr DWORD DPNA_DATATYPE_GUID_        = 3;
constexpr DWORD DPNA_DATATYPE_BINARY_      = 4;
constexpr DWORD DPNA_DATATYPE_STRING_ANSI_ = 5;

/* ================================================================== string & GUID helpers */

static std::string to_lower_ascii(const std::string &s)
{
    std::string r = s;
    for (char &c : r) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    return r;
}

static bool read_safe_wstr(const WCHAR *ws, size_t max_chars, std::string &out)
{
    if (!ws) return false;
    size_t len = 0;
    if (!tt_safe_wcsnlen(ws, max_chars, &len)) return false;
    out.clear();
    out.reserve(len);
    for (size_t i = 0; i < len; i++) {
        uint16_t ch = ws[i];
        if (ch < 0x80) out.push_back((char)ch);
        else if (ch < 0x800) {
            out.push_back((char)(0xC0 | (ch >> 6)));
            out.push_back((char)(0x80 | (ch & 0x3F)));
        } else {
            out.push_back((char)(0xE0 | (ch >> 12)));
            out.push_back((char)(0x80 | ((ch >> 6) & 0x3F)));
            out.push_back((char)(0x80 | (ch & 0x3F)));
        }
    }
    return true;
}

static bool read_safe_astr(const char *s, size_t max_chars, std::string &out)
{
    if (!s) return false;
    size_t len = 0;
    if (!tt_safe_strnlen(s, 1, max_chars, &len)) return false;
    out.assign(s, len);
    return true;
}

static std::vector<WCHAR> utf8_to_wvec(const std::string &s)
{
    std::vector<WCHAR> out;
    out.reserve(s.size() + 1);
    for (size_t i = 0; i < s.size();) {
        uint8_t c = (uint8_t)s[i];
        if (c < 0x80) { out.push_back(c); i++; }
        else if ((c & 0xE0) == 0xC0 && i + 1 < s.size()) {
            out.push_back((WCHAR)(((c & 0x1F) << 6) | ((uint8_t)s[i + 1] & 0x3F)));
            i += 2;
        } else if ((c & 0xF0) == 0xE0 && i + 2 < s.size()) {
            out.push_back((WCHAR)(((c & 0x0F) << 12) | (((uint8_t)s[i + 1] & 0x3F) << 6) | ((uint8_t)s[i + 2] & 0x3F)));
            i += 3;
        } else {
            out.push_back('?');
            i++;
        }
    }
    out.push_back(0);
    return out;
}

static std::string format_guid(const GUID &g)
{
    char buf[64];
    snprintf(buf, sizeof buf, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
             (unsigned)g.d1, (unsigned)g.d2, (unsigned)g.d3,
             g.d4[0], g.d4[1], g.d4[2], g.d4[3],
             g.d4[4], g.d4[5], g.d4[6], g.d4[7]);
    return buf;
}

static bool parse_guid(const std::string &s, GUID &g)
{
    unsigned d1 = 0, d2 = 0, d3 = 0, b[8] = {};
    int n = sscanf(s.c_str(), "{%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x}",
                   &d1, &d2, &d3, &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6], &b[7]);
    if (n != 11) {
        n = sscanf(s.c_str(), "%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x",
                   &d1, &d2, &d3, &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6], &b[7]);
    }
    if (n != 11) return false;
    g.d1 = d1; g.d2 = (WORD)d2; g.d3 = (WORD)d3;
    for (int i = 0; i < 8; i++) g.d4[i] = (BYTE)b[i];
    return true;
}

static std::string url_escape(const std::string &s)
{
    std::string out;
    for (unsigned char c : s) {
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == ':')
            out.push_back((char)c);
        else {
            char h[4];
            snprintf(h, sizeof h, "%%%02X", (unsigned)c);
            out += h;
        }
    }
    return out;
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static std::string url_unescape(const std::string &s)
{
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '%' && i + 2 < s.size()) {
            int hi = hex_val(s[i + 1]), lo = hex_val(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back((char)((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(s[i]);
    }
    return out;
}

/* ================================================================== IDirectPlay8Address / IDirectPlay8AddressIP */

struct DP8AddrComp {
    std::string name;
    DWORD type = 0;
    std::vector<BYTE> data;
};

struct DP8AddressObj;
struct DP8AddrIpSub {
    const void *const *vtbl;
    DP8AddressObj *parent;
};

struct DP8AddressObj {
    const void *const *vtbl;
    DP8AddrIpSub       iface_ip;
    std::atomic<LONG>  ref{ 1 };
    std::mutex         mtx;
    std::vector<DP8AddrComp> comps;
    std::vector<BYTE>  user_data;
};

static DP8AddressObj *dp8addr_create_obj();
static const void *const *dp8addr_canonical_vtbl();

static bool is_our_dp8addr(const void *p)
{
    if (!p || !tt_mem_readable(p, sizeof(void *))) return false;
    const void *const *v = nullptr;
    memcpy(&v, p, sizeof(v));
    return v == dp8addr_canonical_vtbl();
}

static DP8AddressObj *dp8addr_from_ip(void *ip_iface)
{
    return ((DP8AddrIpSub *)ip_iface)->parent;
}

static int dp8addr_find_locked(const DP8AddressObj *o, const std::string &name)
{
    std::string low = to_lower_ascii(name);
    for (size_t i = 0; i < o->comps.size(); i++)
        if (to_lower_ascii(o->comps[i].name) == low) return (int)i;
    return -1;
}

static HRESULT dp8addr_add_comp_locked(DP8AddressObj *o, const std::string &name, const void *data, DWORD sz, DWORD type)
{
    if (name.empty() || !data || sz == 0) return E_INVALIDARG;
    std::vector<BYTE> buf;
    if (type == DPNA_DATATYPE_STRING_) {
        /* exactly one NUL-terminated string (Windows: DPNERR_INVALIDPARAM otherwise, nothing changes) */
        if ((sz & 1u) != 0 || sz < 2) return E_INVALIDARG;
        const WCHAR *w = (const WCHAR *)data;
        size_t n = 0;
        while (n < sz / 2 && w[n]) n++;
        if ((n + 1) * 2 != sz) return E_INVALIDARG;
        buf.assign((const BYTE *)data, (const BYTE *)data + sz);
    } else if (type == DPNA_DATATYPE_STRING_ANSI_) {
        size_t n = strnlen((const char *)data, sz);
        if (n + 1 != sz) return E_INVALIDARG;
        std::string a((const char *)data, n);
        auto wv = utf8_to_wvec(a);
        buf.resize(wv.size() * sizeof(WCHAR));
        memcpy(buf.data(), wv.data(), buf.size());
        type = DPNA_DATATYPE_STRING_;
    } else if (type == DPNA_DATATYPE_DWORD_) {
        if (sz != sizeof(DWORD)) return E_INVALIDARG;
        buf.assign((const BYTE *)data, (const BYTE *)data + 4);
    } else if (type == DPNA_DATATYPE_GUID_) {
        if (sz != sizeof(GUID)) return E_INVALIDARG;
        buf.assign((const BYTE *)data, (const BYTE *)data + sizeof(GUID));
    } else if (type == DPNA_DATATYPE_BINARY_) {
        buf.assign((const BYTE *)data, (const BYTE *)data + sz);
    } else {
        return E_INVALIDARG;
    }

    int idx = dp8addr_find_locked(o, name);
    if (idx >= 0) {
        o->comps[(size_t)idx].type = type;
        o->comps[(size_t)idx].data = std::move(buf);
    } else {
        o->comps.push_back({ name, type, std::move(buf) });
    }
    return DPN_OK_;
}

static std::string dp8addr_build_url_locked(const DP8AddressObj *o)
{
    std::string url = "x-directplay:/";
    bool first = true;
    auto emit_comp = [&](const DP8AddrComp &c) {
        if (!first) url.push_back(';');
        first = false;
        url += c.name;
        url.push_back('=');
        if (c.type == DPNA_DATATYPE_DWORD_ && c.data.size() == 4) {
            DWORD v = 0;
            memcpy(&v, c.data.data(), 4);
            char num[16];
            snprintf(num, sizeof num, "%u", (unsigned)v);
            url += num;
        } else if (c.type == DPNA_DATATYPE_GUID_ && c.data.size() == sizeof(GUID)) {
            GUID g = {};
            memcpy(&g, c.data.data(), sizeof(GUID));
            url += url_escape(format_guid(g));
        } else if (c.type == DPNA_DATATYPE_STRING_ && c.data.size() >= 2) {
            std::string s;
            size_t wc = c.data.size() / 2;
            const WCHAR *wp = (const WCHAR *)c.data.data();
            for (size_t i = 0; i < wc && wp[i]; i++) {
                if (wp[i] < 0x80) s.push_back((char)wp[i]);
                else s.push_back('?');
            }
            url += url_escape(s);
        } else {
            std::string raw((const char *)c.data.data(), c.data.size());
            url += url_escape(raw);
        }
    };
    /* Provider first, per Windows DirectPlay8 URL ordering */
    int sp = dp8addr_find_locked(o, "provider");
    if (sp >= 0) emit_comp(o->comps[(size_t)sp]);
    for (size_t i = 0; i < o->comps.size(); i++) {
        if ((int)i == sp) continue;
        emit_comp(o->comps[i]);
    }
    if (!o->user_data.empty()) {
        url.push_back('#');
        std::string raw((const char *)o->user_data.data(), o->user_data.size());
        url += url_escape(raw);
    }
    return url;
}

static HRESULT dp8addr_parse_url_locked(DP8AddressObj *o, const std::string &url)
{
    constexpr const char *HDR = "x-directplay:/";
    if (url.size() < 14 || strncasecmp(url.c_str(), HDR, 14) != 0)
        return DPNERR_INVALIDURL_;
    o->comps.clear();
    o->user_data.clear();
    std::string body = url.substr(14);
    size_t hash = body.find('#');
    if (hash != std::string::npos) {
        std::string ud = url_unescape(body.substr(hash + 1));
        o->user_data.assign(ud.begin(), ud.end());
        body.resize(hash);
    }
    size_t pos = 0;
    while (pos < body.size()) {
        size_t semi = body.find(';', pos);
        std::string part = (semi == std::string::npos) ? body.substr(pos) : body.substr(pos, semi - pos);
        pos = (semi == std::string::npos) ? body.size() : semi + 1;
        if (part.empty()) continue;
        size_t eq = part.find('=');
        if (eq == std::string::npos || eq == 0) return DPNERR_INVALIDURL_;
        std::string key = to_lower_ascii(part.substr(0, eq));
        std::string val = url_unescape(part.substr(eq + 1));
        if (key == "provider" || key == "device" || key == "applicationinstance" || key == "scope") {
            GUID g = {};
            if (parse_guid(val, g)) {
                dp8addr_add_comp_locked(o, key, &g, sizeof(GUID), DPNA_DATATYPE_GUID_);
                continue;
            }
        }
        if (key == "port" || key == "baud" || key == "traversalmode") {
            char *endp = nullptr;
            unsigned long v = strtoul(val.c_str(), &endp, 10);
            if (endp && *endp == 0 && !val.empty()) {
                DWORD dw = (DWORD)v;
                dp8addr_add_comp_locked(o, key, &dw, sizeof(DWORD), DPNA_DATATYPE_DWORD_);
                continue;
            }
        }
        auto wv = utf8_to_wvec(val);
        dp8addr_add_comp_locked(o, key, wv.data(), (DWORD)(wv.size() * sizeof(WCHAR)), DPNA_DATATYPE_STRING_);
    }
    return DPN_OK_;
}

static HRESULT WINAPI dp8addr_QI(DP8AddressObj *self, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    if (guid_eq(*riid, IID_IUnknown_) || guid_eq(*riid, IID_IDirectPlay8Address_)) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        *ppv = self;
        return S_OK;
    }
    if (guid_eq(*riid, IID_IDirectPlay8AddressIP_)) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        *ppv = &self->iface_ip;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dp8addr_AddRef(DP8AddressObj *self) { return (ULONG)self->ref.fetch_add(1, std::memory_order_relaxed) + 1; }
static ULONG WINAPI dp8addr_Release(DP8AddressObj *self)
{
    LONG r = self->ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (r == 0) delete self;
    return (ULONG)r;
}
static HRESULT WINAPI dp8addr_BuildFromURLW(DP8AddressObj *self, WCHAR *url)
{
    std::string u;
    if (!read_safe_wstr(url, 8192, u)) return E_POINTER;
    std::lock_guard<std::mutex> l(self->mtx);
    return dp8addr_parse_url_locked(self, u);
}
static HRESULT WINAPI dp8addr_BuildFromURLA(DP8AddressObj *self, char *url)
{
    std::string u;
    if (!read_safe_astr(url, 8192, u)) return E_POINTER;
    std::lock_guard<std::mutex> l(self->mtx);
    return dp8addr_parse_url_locked(self, u);
}
static HRESULT WINAPI dp8addr_Duplicate(DP8AddressObj *self, void **ppNew)
{
    if (!ppNew || !tt_mem_writable(ppNew, sizeof(void *))) return E_POINTER;
    *ppNew = nullptr;
    DP8AddressObj *dup = dp8addr_create_obj();
    if (!dup) return E_OUTOFMEMORY;
    std::lock_guard<std::mutex> l(self->mtx);
    dup->comps = self->comps;
    dup->user_data = self->user_data;
    *ppNew = dup;
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_SetEqual(DP8AddressObj *self, DP8AddressObj *other)
{
    if (!other) return E_POINTER;
    if (!is_our_dp8addr(other)) return E_INVALIDARG;
    if (other == self) return DPN_OK_;
    std::vector<DP8AddrComp> c;
    std::vector<BYTE> ud;
    {
        std::lock_guard<std::mutex> l(other->mtx);
        c = other->comps;
        ud = other->user_data;
    }
    std::lock_guard<std::mutex> l(self->mtx);
    self->comps = std::move(c);
    self->user_data = std::move(ud);
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_IsEqual(DP8AddressObj *self, DP8AddressObj *other)
{
    if (!other) return E_POINTER;
    if (!is_our_dp8addr(other)) return E_INVALIDARG;
    if (other == self) return DPNSUCCESS_EQUAL_;
    std::string u1, u2;
    { std::lock_guard<std::mutex> l(self->mtx); u1 = dp8addr_build_url_locked(self); }
    { std::lock_guard<std::mutex> l(other->mtx); u2 = dp8addr_build_url_locked(other); }
    return (u1 == u2) ? DPNSUCCESS_EQUAL_ : DPNSUCCESS_NOTEQUAL_;
}
static HRESULT WINAPI dp8addr_Clear(DP8AddressObj *self)
{
    std::lock_guard<std::mutex> l(self->mtx);
    self->comps.clear();
    self->user_data.clear();
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_GetURLW(DP8AddressObj *self, WCHAR *buf, DWORD *pNumChars)
{
    if (!pNumChars || !tt_mem_writable(pNumChars, sizeof(DWORD))) return E_POINTER;
    if (!buf && *pNumChars) return E_POINTER;
    std::string url;
    { std::lock_guard<std::mutex> l(self->mtx); url = dp8addr_build_url_locked(self); }
    auto wv = utf8_to_wvec(url);
    DWORD need = (DWORD)wv.size();
    DWORD have = *pNumChars;
    *pNumChars = need;
    if (!buf || have < need) return DPNERR_BUFFERTOOSMALL_;
    if (!tt_mem_writable(buf, (size_t)need * sizeof(WCHAR))) return E_POINTER;
    memcpy(buf, wv.data(), (size_t)need * sizeof(WCHAR));
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_GetURLA(DP8AddressObj *self, char *buf, DWORD *pNumChars)
{
    if (!pNumChars || !tt_mem_writable(pNumChars, sizeof(DWORD))) return E_POINTER;
    if (!buf && *pNumChars) return E_POINTER;
    std::string url;
    { std::lock_guard<std::mutex> l(self->mtx); url = dp8addr_build_url_locked(self); }
    DWORD need = (DWORD)url.size() + 1u;
    DWORD have = *pNumChars;
    *pNumChars = need;
    if (!buf || have < need) return DPNERR_BUFFERTOOSMALL_;
    if (!tt_mem_writable(buf, need)) return E_POINTER;
    memcpy(buf, url.c_str(), need);
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_GetSP(DP8AddressObj *self, GUID *pguid)
{
    if (!pguid || !tt_mem_writable(pguid, sizeof(GUID))) return E_POINTER;
    std::lock_guard<std::mutex> l(self->mtx);
    int idx = dp8addr_find_locked(self, "provider");
    if (idx < 0 || self->comps[(size_t)idx].data.size() != sizeof(GUID)) return DPNERR_DOESNOTEXIST_;
    memcpy(pguid, self->comps[(size_t)idx].data.data(), sizeof(GUID));
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_GetUserData(DP8AddressObj *self, void *buf, DWORD *pSize)
{
    if (!pSize || !tt_mem_writable(pSize, sizeof(DWORD))) return E_POINTER;
    std::lock_guard<std::mutex> l(self->mtx);
    if (self->user_data.empty()) { *pSize = 0; return DPNERR_DOESNOTEXIST_; }
    DWORD need = (DWORD)self->user_data.size();
    DWORD have = *pSize;
    *pSize = need;
    if (!buf || have < need) return DPNERR_BUFFERTOOSMALL_;
    if (!tt_mem_writable(buf, need)) return E_POINTER;
    memcpy(buf, self->user_data.data(), need);
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_SetSP(DP8AddressObj *self, const GUID *pguid)
{
    if (!pguid || !tt_mem_readable(pguid, sizeof(GUID))) return E_POINTER;
    std::lock_guard<std::mutex> l(self->mtx);
    return dp8addr_add_comp_locked(self, "provider", pguid, sizeof(GUID), DPNA_DATATYPE_GUID_);
}
static HRESULT WINAPI dp8addr_SetUserData(DP8AddressObj *self, const void *data, DWORD sz)
{
    if (sz > 0x100000u) return E_INVALIDARG;
    if (sz > 0 && (!data || !tt_mem_readable(data, sz))) return E_POINTER;
    std::lock_guard<std::mutex> l(self->mtx);
    if (sz == 0) self->user_data.clear();
    else self->user_data.assign((const BYTE *)data, (const BYTE *)data + sz);
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_GetNumComponents(DP8AddressObj *self, DWORD *pn)
{
    if (!pn || !tt_mem_writable(pn, sizeof(DWORD))) return E_POINTER;
    std::lock_guard<std::mutex> l(self->mtx);
    *pn = (DWORD)self->comps.size();
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_GetComponentByName(DP8AddressObj *self, const WCHAR *wname, void *buf, DWORD *pSize, DWORD *pType)
{
    if (!pSize || !pType || !tt_mem_writable(pSize, sizeof(DWORD)) || !tt_mem_writable(pType, sizeof(DWORD)))
        return E_POINTER;
    if (!buf && *pSize) return E_POINTER;
    std::string name;
    if (!read_safe_wstr(wname, 256, name)) return E_POINTER;
    std::lock_guard<std::mutex> l(self->mtx);
    int idx = dp8addr_find_locked(self, name);
    if (idx < 0) return DPNERR_DOESNOTEXIST_;
    const auto &c = self->comps[(size_t)idx];
    *pType = c.type;
    DWORD need = (DWORD)c.data.size();
    DWORD have = *pSize;
    *pSize = need;
    if (!buf || have < need) return DPNERR_BUFFERTOOSMALL_;
    if (!tt_mem_writable(buf, need)) return E_POINTER;
    memcpy(buf, c.data.data(), need);
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_GetComponentByIndex(DP8AddressObj *self, DWORD idx, WCHAR *wname, DWORD *pNameLen,
                                                  void *buf, DWORD *pBufSz, DWORD *pType)
{
    if (!pNameLen || !pBufSz || !pType ||
        !tt_mem_writable(pNameLen, sizeof(DWORD)) || !tt_mem_writable(pBufSz, sizeof(DWORD)) ||
        !tt_mem_writable(pType, sizeof(DWORD)))
        return E_POINTER;
    if ((!wname && *pNameLen) || (!buf && *pBufSz)) return E_POINTER;
    std::lock_guard<std::mutex> l(self->mtx);
    if (idx >= self->comps.size()) return DPNERR_DOESNOTEXIST_;
    const auto &c = self->comps[idx];
    auto wv = utf8_to_wvec(c.name);
    DWORD need_name = (DWORD)wv.size();
    DWORD need_buf  = (DWORD)c.data.size();
    DWORD have_name = *pNameLen;
    DWORD have_buf  = *pBufSz;
    *pNameLen = need_name;
    *pBufSz   = need_buf;
    *pType    = c.type;
    if (!wname || !buf || have_name < need_name || have_buf < need_buf) return DPNERR_BUFFERTOOSMALL_;
    if (!tt_mem_writable(wname, (size_t)need_name * sizeof(WCHAR)) || !tt_mem_writable(buf, need_buf))
        return E_POINTER;
    memcpy(wname, wv.data(), (size_t)need_name * sizeof(WCHAR));
    memcpy(buf, c.data.data(), need_buf);
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_AddComponent(DP8AddressObj *self, const WCHAR *wname, const void *data, DWORD sz, DWORD type)
{
    std::string name;
    if (!read_safe_wstr(wname, 256, name)) return E_POINTER;
    if (!data || sz == 0 || sz > 0x100000u || !tt_mem_readable(data, sz)) return E_INVALIDARG;
    std::lock_guard<std::mutex> l(self->mtx);
    return dp8addr_add_comp_locked(self, name, data, sz, type);
}
static HRESULT WINAPI dp8addr_GetDevice(DP8AddressObj *self, GUID *pguid)
{
    if (!pguid || !tt_mem_writable(pguid, sizeof(GUID))) return E_POINTER;
    std::lock_guard<std::mutex> l(self->mtx);
    int idx = dp8addr_find_locked(self, "device");
    if (idx < 0 || self->comps[(size_t)idx].data.size() != sizeof(GUID)) return DPNERR_DOESNOTEXIST_;
    memcpy(pguid, self->comps[(size_t)idx].data.data(), sizeof(GUID));
    return DPN_OK_;
}
static HRESULT WINAPI dp8addr_SetDevice(DP8AddressObj *self, const GUID *pguid)
{
    if (!pguid || !tt_mem_readable(pguid, sizeof(GUID))) return E_POINTER;
    std::lock_guard<std::mutex> l(self->mtx);
    return dp8addr_add_comp_locked(self, "device", pguid, sizeof(GUID), DPNA_DATATYPE_GUID_);
}
static HRESULT WINAPI dp8addr_BuildFromDP4(DP8AddressObj *self, void *pvAddr, DWORD sz)
{
    if (!pvAddr || sz == 0 || !tt_mem_readable(pvAddr, sz)) return E_INVALIDARG;
    std::lock_guard<std::mutex> l(self->mtx);
    self->comps.clear();
    dp8addr_add_comp_locked(self, "provider", &CLSID_DP8SP_TCPIP_, sizeof(GUID), DPNA_DATATYPE_GUID_);
    return DPN_OK_;
}

/* IDirectPlay8AddressIP methods */
static HRESULT WINAPI dp8addrip_QI(void *iface, const GUID *riid, void **ppv) { return dp8addr_QI(dp8addr_from_ip(iface), riid, ppv); }
static ULONG WINAPI dp8addrip_AddRef(void *iface) { return dp8addr_AddRef(dp8addr_from_ip(iface)); }
static ULONG WINAPI dp8addrip_Release(void *iface) { return dp8addr_Release(dp8addr_from_ip(iface)); }
static HRESULT WINAPI dp8addrip_BuildFromSockAddr(void *iface, const void *sa)
{
    if (!sa || !tt_mem_readable(sa, 16)) return E_POINTER;
    auto *o = dp8addr_from_ip(iface);
    const uint8_t *b = (const uint8_t *)sa;
    uint16_t family = (uint16_t)(b[0] | (b[1] << 8));
    if (family != 2 /* AF_INET */) return E_INVALIDARG;
    DWORD port = ((DWORD)b[2] << 8) | (DWORD)b[3];
    char ip[32];
    snprintf(ip, sizeof ip, "%u.%u.%u.%u", b[4], b[5], b[6], b[7]);
    auto wv = utf8_to_wvec(ip);
    std::lock_guard<std::mutex> l(o->mtx);
    o->comps.clear();
    dp8addr_add_comp_locked(o, "provider", &CLSID_DP8SP_TCPIP_, sizeof(GUID), DPNA_DATATYPE_GUID_);
    dp8addr_add_comp_locked(o, "hostname", wv.data(), (DWORD)(wv.size() * sizeof(WCHAR)), DPNA_DATATYPE_STRING_);
    if (port) dp8addr_add_comp_locked(o, "port", &port, sizeof(DWORD), DPNA_DATATYPE_DWORD_);
    return DPN_OK_;
}
static HRESULT WINAPI dp8addrip_BuildAddress(void *iface, const WCHAR *wszAddr, WORD usPort)
{
    std::string host;
    if (!read_safe_wstr(wszAddr, 512, host)) return E_POINTER;
    auto *o = dp8addr_from_ip(iface);
    auto wv = utf8_to_wvec(host);
    DWORD port = usPort;
    std::lock_guard<std::mutex> l(o->mtx);
    o->comps.clear();
    dp8addr_add_comp_locked(o, "provider", &CLSID_DP8SP_TCPIP_, sizeof(GUID), DPNA_DATATYPE_GUID_);
    dp8addr_add_comp_locked(o, "hostname", wv.data(), (DWORD)(wv.size() * sizeof(WCHAR)), DPNA_DATATYPE_STRING_);
    if (port) dp8addr_add_comp_locked(o, "port", &port, sizeof(DWORD), DPNA_DATATYPE_DWORD_);
    return DPN_OK_;
}
static HRESULT WINAPI dp8addrip_BuildLocalAddress(void *iface, const GUID *pAdapter, WORD usPort)
{
    auto *o = dp8addr_from_ip(iface);
    DWORD port = usPort;
    std::lock_guard<std::mutex> l(o->mtx);
    o->comps.clear();
    dp8addr_add_comp_locked(o, "provider", &CLSID_DP8SP_TCPIP_, sizeof(GUID), DPNA_DATATYPE_GUID_);
    if (pAdapter && tt_mem_readable(pAdapter, sizeof(GUID)))
        dp8addr_add_comp_locked(o, "device", pAdapter, sizeof(GUID), DPNA_DATATYPE_GUID_);
    if (port) dp8addr_add_comp_locked(o, "port", &port, sizeof(DWORD), DPNA_DATATYPE_DWORD_);
    return DPN_OK_;
}
static HRESULT WINAPI dp8addrip_GetSockAddress(void *iface, void *sa, DWORD *pSize)
{
    if (!pSize || !tt_mem_writable(pSize, sizeof(DWORD))) return E_POINTER;
    DWORD have = *pSize;
    *pSize = 16;
    if (!sa || have < 16) return DPNERR_BUFFERTOOSMALL_;
    if (!tt_mem_writable(sa, 16)) return E_POINTER;
    auto *o = dp8addr_from_ip(iface);
    uint8_t out[16] = {};
    out[0] = 2; out[1] = 0; /* AF_INET */
    out[4] = 127; out[5] = 0; out[6] = 0; out[7] = 1;
    std::lock_guard<std::mutex> l(o->mtx);
    int pi = dp8addr_find_locked(o, "port");
    if (pi >= 0 && o->comps[(size_t)pi].data.size() == 4) {
        DWORD p = 0; memcpy(&p, o->comps[(size_t)pi].data.data(), 4);
        out[2] = (uint8_t)((p >> 8) & 0xFF); out[3] = (uint8_t)(p & 0xFF);
    }
    int hi = dp8addr_find_locked(o, "hostname");
    if (hi >= 0 && o->comps[(size_t)hi].data.size() >= 2) {
        std::string h;
        const WCHAR *wp = (const WCHAR *)o->comps[(size_t)hi].data.data();
        for (size_t i = 0; i < o->comps[(size_t)hi].data.size() / 2 && wp[i]; i++) h.push_back((char)wp[i]);
        unsigned a = 0, b = 0, c = 0, d = 0;
        if (sscanf(h.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d) == 4 && a < 256 && b < 256 && c < 256 && d < 256) {
            out[4] = (uint8_t)a; out[5] = (uint8_t)b; out[6] = (uint8_t)c; out[7] = (uint8_t)d;
        }
    }
    memcpy(sa, out, 16);
    return DPN_OK_;
}
static HRESULT WINAPI dp8addrip_GetLocalAddress(void *iface, GUID *pAdapter, WORD *pPort)
{
    auto *o = dp8addr_from_ip(iface);
    std::lock_guard<std::mutex> l(o->mtx);
    if (pAdapter && tt_mem_writable(pAdapter, sizeof(GUID))) {
        int di = dp8addr_find_locked(o, "device");
        if (di >= 0 && o->comps[(size_t)di].data.size() == sizeof(GUID))
            memcpy(pAdapter, o->comps[(size_t)di].data.data(), sizeof(GUID));
        else
            memset(pAdapter, 0, sizeof(GUID));
    }
    if (pPort && tt_mem_writable(pPort, sizeof(WORD))) {
        int pi = dp8addr_find_locked(o, "port");
        DWORD p = 0;
        if (pi >= 0 && o->comps[(size_t)pi].data.size() == 4) memcpy(&p, o->comps[(size_t)pi].data.data(), 4);
        *pPort = (WORD)p;
    }
    return DPN_OK_;
}
static HRESULT WINAPI dp8addrip_GetAddress(void *iface, WCHAR *wszAddr, DWORD *pLen, WORD *pPort)
{
    if (!pLen || !tt_mem_writable(pLen, sizeof(DWORD))) return E_POINTER;
    auto *o = dp8addr_from_ip(iface);
    std::lock_guard<std::mutex> l(o->mtx);
    int hi = dp8addr_find_locked(o, "hostname");
    if (hi < 0) return DPNERR_DOESNOTEXIST_;
    DWORD need = (DWORD)(o->comps[(size_t)hi].data.size() / sizeof(WCHAR));
    DWORD have = *pLen;
    *pLen = need;
    if (pPort && tt_mem_writable(pPort, sizeof(WORD))) {
        int pi = dp8addr_find_locked(o, "port");
        DWORD p = 0;
        if (pi >= 0 && o->comps[(size_t)pi].data.size() == 4) memcpy(&p, o->comps[(size_t)pi].data.data(), 4);
        *pPort = (WORD)p;
    }
    if (!wszAddr || have < need) return DPNERR_BUFFERTOOSMALL_;
    if (!tt_mem_writable(wszAddr, (size_t)need * sizeof(WCHAR))) return E_POINTER;
    memcpy(wszAddr, o->comps[(size_t)hi].data.data(), (size_t)need * sizeof(WCHAR));
    return DPN_OK_;
}

static const void *const k_dp8addr_vtbl[] = {
    (const void *)dp8addr_QI, (const void *)dp8addr_AddRef, (const void *)dp8addr_Release,
    (const void *)dp8addr_BuildFromURLW, (const void *)dp8addr_BuildFromURLA,
    (const void *)dp8addr_Duplicate, (const void *)dp8addr_SetEqual, (const void *)dp8addr_IsEqual,
    (const void *)dp8addr_Clear, (const void *)dp8addr_GetURLW, (const void *)dp8addr_GetURLA,
    (const void *)dp8addr_GetSP, (const void *)dp8addr_GetUserData, (const void *)dp8addr_SetSP,
    (const void *)dp8addr_SetUserData, (const void *)dp8addr_GetNumComponents,
    (const void *)dp8addr_GetComponentByName, (const void *)dp8addr_GetComponentByIndex,
    (const void *)dp8addr_AddComponent, (const void *)dp8addr_GetDevice, (const void *)dp8addr_SetDevice,
    (const void *)dp8addr_BuildFromDP4,
};
static const void *const k_dp8addrip_vtbl[] = {
    (const void *)dp8addrip_QI, (const void *)dp8addrip_AddRef, (const void *)dp8addrip_Release,
    (const void *)dp8addrip_BuildFromSockAddr, (const void *)dp8addrip_BuildAddress,
    (const void *)dp8addrip_BuildLocalAddress, (const void *)dp8addrip_GetSockAddress,
    (const void *)dp8addrip_GetLocalAddress, (const void *)dp8addrip_GetAddress,
};

static const void *const *dp8addr_canonical_vtbl() { return k_dp8addr_vtbl; }

static DP8AddressObj *dp8addr_create_obj()
{
    auto *o = new (std::nothrow) DP8AddressObj();
    if (!o) return nullptr;
    o->vtbl = k_dp8addr_vtbl;
    o->iface_ip = { k_dp8addrip_vtbl, o };
    return o;
}

/* ================================================================== IDirectPlay8Peer / Client / Server */

struct DPN_SERVICE_PROVIDER_INFO_ {
    DWORD  dwFlags;
    GUID   guid;
    WCHAR *pwszName;
    void  *pvReserved;
    DWORD  dwReserved;
};

struct DPN_CAPS_ {
    DWORD dwSize;
    DWORD dwFlags;
    DWORD dwConnectTimeout;
    DWORD dwConnectRetries;
    DWORD dwTimeoutUntilKeepAlive;
};

struct DPN_SP_CAPS_ {
    DWORD dwSize;
    DWORD dwFlags;
    DWORD dwNumThreads;
    DWORD dwDefaultEnumCount;
    DWORD dwDefaultEnumRetryInterval;
    DWORD dwDefaultEnumTimeout;
    DWORD dwMaxEnumPayloadSize;
    DWORD dwBuffersPerThread;
    DWORD dwSystemBufferSize;
};

enum class DP8Role { Peer, Client, Server };

typedef HRESULT (WINAPI *PFNDPNMESSAGEHANDLER_)(void *, DWORD, void *);

struct DPN_PLAYER_INFO_ {
    DWORD  dwSize;
    DWORD  dwInfoFlags;
    WCHAR *pwszName;
    void  *pvData;
    DWORD  dwDataSize;
    DWORD  dwPlayerFlags;
};
static_assert(sizeof(DPN_PLAYER_INFO_) == (TT_64 ? 32 : 24), "DPN_PLAYER_INFO ABI");

struct DPNMSG_CREATE_PLAYER_ {
    DWORD dwSize;
    DWORD dpnidPlayer;
    void *pvPlayerContext;
};
struct DPNMSG_DESTROY_PLAYER_ {
    DWORD dwSize;
    DWORD dpnidPlayer;
    void *pvPlayerContext;
    DWORD dwReason;
};
struct DPNMSG_ASYNC_OP_COMPLETE_ {
    DWORD   dwSize;
    DWORD   hAsyncOp;
    void   *pvUserContext;
    HRESULT hResultCode;
};
struct DPNMSG_ENUM_HOSTS_RESPONSE_ {
    DWORD       dwSize;
    void       *pAddressSender;
    void       *pAddressDevice;
    const void *pApplicationDescription;
    void       *pvResponseData;
    DWORD       dwResponseDataSize;
    void       *pvUserContext;
    DWORD       dwRoundTripLatencyMS;
};
static_assert(offsetof(DPNMSG_ASYNC_OP_COMPLETE_, hResultCode) == (TT_64 ? 16 : 12), "DPNMSG_ASYNC_OP_COMPLETE ABI");

struct DPN_APPLICATION_DESC_ {
    DWORD  dwSize;
    DWORD  dwFlags;
    GUID   guidInstance;
    GUID   guidApplication;
    DWORD  dwMaxPlayers;
    DWORD  dwCurrentPlayers;
    WCHAR *pwszSessionName;
    WCHAR *pwszPassword;
    void  *pvReservedData;
    DWORD  dwReservedDataSize;
    void  *pvApplicationReservedData;
    DWORD  dwApplicationReservedDataSize;
};
static_assert(sizeof(DPN_APPLICATION_DESC_) == (TT_64 ? 96 : 72), "DPN_APPLICATION_DESC ABI");
static_assert(offsetof(DPN_APPLICATION_DESC_, guidApplication) == 24, "DPN_APPLICATION_DESC guidApplication offset");

struct DP8AppDescCopy {
    bool valid = false;
    DPN_APPLICATION_DESC_ desc = {};
    std::vector<WCHAR> session_name;
    std::vector<WCHAR> password;
    std::vector<BYTE> reserved_data;
    std::vector<BYTE> app_reserved_data;

    static DP8AppDescCopy from_guest(const void *app)
    {
        DP8AppDescCopy out;
        if (!app || !tt_mem_readable(app, sizeof(DWORD))) return out;
        DWORD sz = 0;
        memcpy(&sz, app, sizeof(DWORD));
        if (sz < sizeof(DPN_APPLICATION_DESC_) || sz > 4096 || !tt_mem_readable(app, sizeof(DPN_APPLICATION_DESC_)))
            return out;
        memcpy(&out.desc, app, sizeof(DPN_APPLICATION_DESC_));
        out.desc.dwSize = sizeof(DPN_APPLICATION_DESC_);
        auto copy_wstr = [](const WCHAR *ws, std::vector<WCHAR> &dst) {
            if (!ws) return;
            size_t len = 0;
            if (!tt_safe_cwcsnlen(ws, 4096, &len)) return;
            dst.assign(ws, ws + len);
            dst.push_back(0);
        };
        auto copy_blob = [](const void *src, DWORD n, std::vector<BYTE> &dst, DWORD &out_n) {
            out_n = 0;
            if (!src || n == 0 || n > 65536u || !tt_mem_readable(src, n)) return;
            dst.assign((const BYTE *)src, (const BYTE *)src + n);
            out_n = n;
        };
        copy_wstr(out.desc.pwszSessionName, out.session_name);
        copy_wstr(out.desc.pwszPassword, out.password);
        copy_blob(out.desc.pvReservedData, out.desc.dwReservedDataSize, out.reserved_data, out.desc.dwReservedDataSize);
        copy_blob(out.desc.pvApplicationReservedData, out.desc.dwApplicationReservedDataSize, out.app_reserved_data, out.desc.dwApplicationReservedDataSize);
        out.fixup();
        out.valid = true;
        return out;
    }

    void fixup()
    {
        desc.pwszSessionName = session_name.empty() ? nullptr : session_name.data();
        desc.pwszPassword = password.empty() ? nullptr : password.data();
        desc.pvReservedData = reserved_data.empty() ? nullptr : reserved_data.data();
        desc.pvApplicationReservedData = app_reserved_data.empty() ? nullptr : app_reserved_data.data();
    }
};

struct DP8NetObj;
struct DP8HostEntry {
    DP8NetObj *owner = nullptr;
    GUID app_guid = {};
    DWORD port = 0;
    DP8AppDescCopy app_desc;
};
static std::mutex g_dp8_hosts_mtx;
static std::vector<DP8HostEntry> g_dp8_hosts;

static void dp8_host_unregister(DP8NetObj *owner)
{
    std::lock_guard<std::mutex> hl(g_dp8_hosts_mtx);
    for (size_t i = 0; i < g_dp8_hosts.size(); ) {
        if (g_dp8_hosts[i].owner == owner) g_dp8_hosts.erase(g_dp8_hosts.begin() + (ptrdiff_t)i);
        else i++;
    }
}

static DWORD dp8addr_extract_port(const void *addr_iface)
{
    if (!is_our_dp8addr(addr_iface)) return 0;
    auto *o = (DP8AddressObj *)addr_iface;
    std::lock_guard<std::mutex> l(o->mtx);
    int idx = dp8addr_find_locked(o, "port");
    if (idx >= 0 && o->comps[(size_t)idx].data.size() >= sizeof(DWORD)) {
        DWORD port = 0;
        memcpy(&port, o->comps[(size_t)idx].data.data(), sizeof(DWORD));
        return port;
    }
    return 0;
}

struct DP8NetObj {
    const void *const *vtbl;
    std::atomic<LONG>  ref{ 1 };
    DP8Role            role = DP8Role::Peer;
    std::mutex         mtx;
    bool               initialized = false;
    bool               hosting = false;
    void              *user_ctx = nullptr;
    void              *msg_handler = nullptr;
    DPN_CAPS_          caps = { sizeof(DPN_CAPS_), 0, 200, 14, 15000 };
    DPN_SP_CAPS_       sp_caps = { sizeof(DPN_SP_CAPS_), 0x0F, 3, 5, 1500, 1500, 983, 1, 0x10000 };
    std::vector<BYTE>  app_desc;
    std::map<DWORD, std::vector<BYTE>> groups;
    std::map<DWORD, void *> async_ops;
    DWORD              next_id = 2;
    ~DP8NetObj() { dp8_host_unregister(this); }
};

static HRESULT dp8_enum_sp_common(const GUID *pguidSP, DPN_SERVICE_PROVIDER_INFO_ *buf, DWORD *pcb, DWORD *pcRet)
{
    if (!pcb || !pcRet || !tt_mem_writable(pcb, sizeof(DWORD)) || !tt_mem_writable(pcRet, sizeof(DWORD)))
        return E_POINTER;
    if (pguidSP && tt_mem_readable(pguidSP, sizeof(GUID)) && !guid_eq(*pguidSP, CLSID_DP8SP_TCPIP_)) {
        return DPNERR_DOESNOTEXIST_;
    }
    static const char16_t k_name[] = u"DirectPlay8 TCP/IP Service Provider";
    DWORD name_bytes = (DWORD)sizeof(k_name);
    DWORD need = (DWORD)sizeof(DPN_SERVICE_PROVIDER_INFO_) + name_bytes;
    DWORD have = *pcb;
    *pcb = need;
    if (!buf || have < need) { *pcRet = 0; return DPNERR_BUFFERTOOSMALL_; }
    if (!tt_mem_writable(buf, need)) return E_POINTER;
    WCHAR *str_dst = (WCHAR *)((BYTE *)buf + sizeof(DPN_SERVICE_PROVIDER_INFO_));
    memcpy(str_dst, k_name, name_bytes);
    DPN_SERVICE_PROVIDER_INFO_ info = {};
    info.dwFlags = 0;
    info.guid = CLSID_DP8SP_TCPIP_;
    info.pwszName = str_dst;
    memcpy(buf, &info, sizeof(info));
    *pcRet = 1;
    return DPN_OK_;
}

static HRESULT WINAPI dp8net_QI(DP8NetObj *self, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    const GUID &want = (self->role == DP8Role::Peer) ? IID_IDirectPlay8Peer_
                     : (self->role == DP8Role::Client) ? IID_IDirectPlay8Client_ : IID_IDirectPlay8Server_;
    if (guid_eq(*riid, IID_IUnknown_) || guid_eq(*riid, want)) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dp8net_AddRef(DP8NetObj *self) { return (ULONG)self->ref.fetch_add(1, std::memory_order_relaxed) + 1; }
static ULONG WINAPI dp8net_Release(DP8NetObj *self)
{
    LONG r = self->ref.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (r == 0) delete self;
    return (ULONG)r;
}
static HRESULT WINAPI dp8net_Initialize(DP8NetObj *self, void *ctx, void *pfn, DWORD flags)
{
    (void)flags;
    if (!pfn) return E_INVALIDARG;
    std::lock_guard<std::mutex> l(self->mtx);
    if (self->initialized) return DPNERR_ALREADYINITIALIZED_;
    self->initialized = true;
    self->user_ctx = ctx;
    self->msg_handler = pfn;
    return DPN_OK_;
}
static HRESULT WINAPI dp8net_EnumSP(DP8NetObj *self, const GUID *sp, const GUID *app,
                                    DPN_SERVICE_PROVIDER_INFO_ *buf, DWORD *pcb, DWORD *pcRet, DWORD flags)
{
    (void)app; (void)flags;
    std::lock_guard<std::mutex> l(self->mtx);
    if (!self->initialized) return DPNERR_UNINITIALIZED_;
    return dp8_enum_sp_common(sp, buf, pcb, pcRet);
}
static HRESULT WINAPI dp8net_Close(DP8NetObj *self, DWORD)
{
    bool was_hosting = false;
    PFNDPNMESSAGEHANDLER_ handler = nullptr;
    void *uctx = nullptr;
    {
        std::lock_guard<std::mutex> l(self->mtx);
        if (!self->initialized) return DPNERR_UNINITIALIZED_;
        was_hosting = self->hosting;
        handler = (PFNDPNMESSAGEHANDLER_)self->msg_handler;
        uctx = self->user_ctx;
        self->initialized = false;
        self->hosting = false;
        self->groups.clear();
        self->async_ops.clear();
        dp8_host_unregister(self);
    }
    if (was_hosting && handler) {
        DPNMSG_DESTROY_PLAYER_ dp = { sizeof(dp), 1, nullptr, 1 /* DPNDESTROYPLAYERREASON_NORMAL */ };
        handler(uctx, 0xFFFF0009u /* DPN_MSGID_DESTROY_PLAYER */, &dp);
    }
    return DPN_OK_;
}
static HRESULT WINAPI dp8net_GetCaps(DP8NetObj *self, DPN_CAPS_ *pcaps, DWORD)
{
    if (!pcaps || !tt_mem_writable(pcaps, sizeof(DPN_CAPS_))) return E_POINTER;
    DPN_CAPS_ in = {};
    memcpy(&in, pcaps, sizeof(in));
    std::lock_guard<std::mutex> l(self->mtx);
    if (!self->initialized) return DPNERR_UNINITIALIZED_;
    if (in.dwSize < sizeof(DPN_CAPS_)) return E_INVALIDARG;
    DPN_CAPS_ out = self->caps;
    out.dwSize = in.dwSize;
    memcpy(pcaps, &out, sizeof(out));
    return DPN_OK_;
}
static HRESULT WINAPI dp8net_SetCaps(DP8NetObj *self, const DPN_CAPS_ *pcaps, DWORD)
{
    if (!pcaps || !tt_mem_readable(pcaps, sizeof(DPN_CAPS_))) return E_POINTER;
    DPN_CAPS_ in = {};
    memcpy(&in, pcaps, sizeof(in));
    std::lock_guard<std::mutex> l(self->mtx);
    if (!self->initialized) return DPNERR_UNINITIALIZED_;
    if (in.dwSize < sizeof(DPN_CAPS_)) return E_INVALIDARG;
    self->caps = in;
    return DPN_OK_;
}
static HRESULT WINAPI dp8net_GetSPCaps(DP8NetObj *self, const GUID *sp, DPN_SP_CAPS_ *pcaps, DWORD)
{
    if (!sp || !pcaps || !tt_mem_readable(sp, sizeof(GUID)) || !tt_mem_writable(pcaps, sizeof(DPN_SP_CAPS_)))
        return E_POINTER;
    DPN_SP_CAPS_ caps = {};
    memcpy(&caps, pcaps, sizeof(caps));
    std::lock_guard<std::mutex> l(self->mtx);
    if (!self->initialized) return DPNERR_UNINITIALIZED_;
    if (caps.dwSize < sizeof(DPN_SP_CAPS_)) return E_INVALIDARG;
    DPN_SP_CAPS_ out = self->sp_caps;
    out.dwSize = caps.dwSize;
    memcpy(pcaps, &out, sizeof(out));
    return DPN_OK_;
}
static HRESULT WINAPI dp8net_SetSPCaps(DP8NetObj *self, const GUID *sp, const DPN_SP_CAPS_ *caps, DWORD)
{
    if (!sp || !caps || !tt_mem_readable(sp, sizeof(GUID)) || !tt_mem_readable(caps, sizeof(DPN_SP_CAPS_)))
        return E_POINTER;
    DPN_SP_CAPS_ in = {};
    memcpy(&in, caps, sizeof(in));
    if (in.dwSize < sizeof(DPN_SP_CAPS_) || in.dwNumThreads == 0) return E_INVALIDARG;
    std::lock_guard<std::mutex> l(self->mtx);
    if (!self->initialized) return DPNERR_UNINITIALIZED_;
    self->sp_caps = in;
    self->sp_caps.dwSize = sizeof(DPN_SP_CAPS_);
    return DPN_OK_;
}
static HRESULT WINAPI dp8net_GetLocalHostAddrs(DP8NetObj *self, void **prgpAddr, DWORD *pcAddr, DWORD)
{
    if (!pcAddr || !tt_mem_writable(pcAddr, sizeof(DWORD))) return E_POINTER;
    {
        std::lock_guard<std::mutex> l(self->mtx);
        if (!self->initialized) return DPNERR_UNINITIALIZED_;
    }
    DWORD have = *pcAddr;
    *pcAddr = 1;
    if (!prgpAddr || have < 1) return DPNERR_BUFFERTOOSMALL_;
    if (!tt_mem_writable(prgpAddr, sizeof(void *))) return E_POINTER;
    DP8AddressObj *addr = dp8addr_create_obj();
    if (!addr) return E_OUTOFMEMORY;
    static const char16_t k_lo[] = u"127.0.0.1";
    dp8addr_add_comp_locked(addr, "provider", &CLSID_DP8SP_TCPIP_, sizeof(GUID), DPNA_DATATYPE_GUID_);
    dp8addr_add_comp_locked(addr, "hostname", k_lo, sizeof(k_lo), DPNA_DATATYPE_STRING_);
    prgpAddr[0] = addr;
    return DPN_OK_;
}
static HRESULT WINAPI dp8net_CancelAsync(DP8NetObj *s, DWORD hAsyncHandle, DWORD)
{
    std::vector<std::pair<DWORD, void *>> cancelled;
    PFNDPNMESSAGEHANDLER_ handler = nullptr;
    void *uctx = nullptr;
    {
        std::lock_guard<std::mutex> l(s->mtx);
        if (!s->initialized) return DPNERR_UNINITIALIZED_;
        handler = (PFNDPNMESSAGEHANDLER_)s->msg_handler;
        uctx = s->user_ctx;
        if (hAsyncHandle != 0) {
            auto it = s->async_ops.find(hAsyncHandle);
            if (it == s->async_ops.end()) return (HRESULT)0x80158360; /* DPNERR_INVALIDHANDLE */
            cancelled.push_back(*it);
            s->async_ops.erase(it);
        } else {
            for (const auto &kv : s->async_ops) cancelled.push_back(kv);
            s->async_ops.clear();
        }
    }
    if (handler) {
        for (const auto &kv : cancelled) {
            DPNMSG_ASYNC_OP_COMPLETE_ msg = {
                sizeof(msg), kv.first, kv.second, (HRESULT)0x80158650 /* DPNERR_USERCANCEL */
            };
            handler(uctx, 0xFFFF0003u /* DPN_MSGID_ASYNC_OP_COMPLETE */, &msg);
        }
    }
    return DPN_OK_;
}
static HRESULT WINAPI dp8net_ReturnBuffer(DP8NetObj *s, DWORD, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_EnumHosts(DP8NetObj *s, void *pAppDesc, void *pHostAddr, void *, void *, DWORD dwUserDataSize, DWORD dwEnumCount, DWORD, DWORD, void *pvUserContext, DWORD *pAsyncHandle, DWORD dwFlags)
{
    if (!pAppDesc || !tt_mem_readable(pAppDesc, sizeof(DWORD))) return E_POINTER;
    const bool sync = (dwFlags & 0x80000000u) != 0; /* DPNENUMHOSTS_SYNC */
    if (sync && pAsyncHandle) return E_INVALIDARG;
    if (dwUserDataSize > 983) return (HRESULT)0x80158210; /* DPNERR_ENUMQUERYTOOLARGE */
    DWORD desc_sz = 0;
    memcpy(&desc_sz, pAppDesc, sizeof(DWORD));
    GUID want_app = {};
    bool have_app = false;
    if (desc_sz >= 40 && tt_mem_readable(pAppDesc, 40)) {
        memcpy(&want_app, (const BYTE *)pAppDesc + 24, sizeof(GUID));
        static const GUID kZeroGuid = {};
        have_app = !guid_eq(want_app, kZeroGuid);
    }
    DWORD want_port = dp8addr_extract_port(pHostAddr);
    PFNDPNMESSAGEHANDLER_ handler = nullptr;
    void *uctx = nullptr;
    {
        std::lock_guard<std::mutex> l(s->mtx);
        if (!s->initialized) return DPNERR_UNINITIALIZED_;
        handler = (PFNDPNMESSAGEHANDLER_)s->msg_handler;
        uctx = s->user_ctx;
        if (!sync) {
            if (pAsyncHandle && !tt_mem_writable(pAsyncHandle, sizeof(DWORD))) return E_POINTER;
            DWORD h = s->next_id++;
            s->async_ops[h] = pvUserContext;
            if (pAsyncHandle) *pAsyncHandle = h;
        }
    }
    DP8AppDescCopy match_desc;
    {
        std::lock_guard<std::mutex> hl(g_dp8_hosts_mtx);
        for (const auto &e : g_dp8_hosts) {
            if (want_port != 0 && e.port != want_port) continue;
            if (have_app && !guid_eq(e.app_guid, want_app)) continue;
            match_desc = e.app_desc;
            break;
        }
    }
    if (match_desc.valid && handler) {
        match_desc.fixup();
        DP8AddressObj *sender = dp8addr_create_obj();
        DP8AddressObj *dev = dp8addr_create_obj();
        if (sender && dev) {
            static const char16_t k_lo[] = u"127.0.0.1";
            dp8addr_add_comp_locked(sender, "provider", &CLSID_DP8SP_TCPIP_, sizeof(GUID), DPNA_DATATYPE_GUID_);
            dp8addr_add_comp_locked(sender, "hostname", k_lo, sizeof(k_lo), DPNA_DATATYPE_STRING_);
            dp8addr_add_comp_locked(dev, "provider", &CLSID_DP8SP_TCPIP_, sizeof(GUID), DPNA_DATATYPE_GUID_);
            DPNMSG_ENUM_HOSTS_RESPONSE_ resp = {};
            resp.dwSize = sizeof(resp);
            resp.pAddressSender = sender;
            resp.pAddressDevice = dev;
            resp.pApplicationDescription = &match_desc.desc;
            resp.pvUserContext = pvUserContext;
            int reps = sync ? (dwEnumCount >= 2 ? 2 : 1) : 1;
            for (int i = 0; i < reps; i++)
                handler(uctx, 0xFFFF000Bu /* DPN_MSGID_ENUM_HOSTS_RESPONSE */, &resp);
        }
        if (sender) dp8addr_Release(sender);
        if (dev) dp8addr_Release(dev);
    }
    return sync ? DPN_OK_ : (HRESULT)0x0015800E; /* DPNSUCCESS_PENDING */
}
static HRESULT WINAPI dp8net_ConnectClient(DP8NetObj *s, const void *, void *, void *, const void *, const void *, const void *, DWORD, void *, DWORD *, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? E_NOTIMPL : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_ConnectPeer(DP8NetObj *s, const void *, void *, void *, const void *, const void *, const void *, DWORD, void *, void *, DWORD *, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? E_NOTIMPL : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_SendClient(DP8NetObj *s, const void *, DWORD, DWORD, void *, DWORD *, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? E_NOTIMPL : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_SendTo(DP8NetObj *s, DWORD, const void *, DWORD, DWORD, void *, DWORD *, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? E_NOTIMPL : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_GetSendQClient(DP8NetObj *s, DWORD *m, DWORD *b, DWORD) { std::lock_guard<std::mutex> l(s->mtx); if (!s->initialized) return DPNERR_UNINITIALIZED_; if (m && tt_mem_writable(m, 4)) *m = 0; if (b && tt_mem_writable(b, 4)) *b = 0; return DPN_OK_; }
static HRESULT WINAPI dp8net_GetSendQPeer(DP8NetObj *s, DWORD, DWORD *m, DWORD *b, DWORD) { return dp8net_GetSendQClient(s, m, b, 0); }
static HRESULT WINAPI dp8net_Host(DP8NetObj *s, const void *app, void **rgpDeviceInfo, DWORD cDeviceInfo, const void *, const void *, void *, DWORD)
{
    if (!app || !tt_mem_readable(app, sizeof(DWORD))) return E_POINTER;
    DWORD sz = 0; memcpy(&sz, app, 4);
    std::vector<BYTE> raw_copy;
    if (sz >= 4 && sz <= 4096 && tt_mem_readable(app, sz))
        raw_copy.assign((const BYTE *)app, (const BYTE *)app + sz);
    DP8AppDescCopy deep = DP8AppDescCopy::from_guest(app);
    DWORD host_port = 0;
    if (cDeviceInfo > 0 && rgpDeviceInfo && tt_mem_readable(rgpDeviceInfo, sizeof(void *)))
        host_port = dp8addr_extract_port(rgpDeviceInfo[0]);
    PFNDPNMESSAGEHANDLER_ handler = nullptr;
    void *uctx = nullptr;
    {
        std::lock_guard<std::mutex> l(s->mtx);
        if (!s->initialized) return DPNERR_UNINITIALIZED_;
        if (!raw_copy.empty()) s->app_desc = std::move(raw_copy);
        s->hosting = true;
        handler = (PFNDPNMESSAGEHANDLER_)s->msg_handler;
        uctx = s->user_ctx;
        if (deep.valid) {
            std::lock_guard<std::mutex> hl(g_dp8_hosts_mtx);
            for (size_t i = 0; i < g_dp8_hosts.size(); ) {
                if (g_dp8_hosts[i].owner == s) g_dp8_hosts.erase(g_dp8_hosts.begin() + (ptrdiff_t)i);
                else i++;
            }
            GUID ag = deep.desc.guidApplication;
            g_dp8_hosts.push_back({ s, ag, host_port, std::move(deep) });
        }
    }
    if (handler) {
        DPNMSG_CREATE_PLAYER_ cp = { sizeof(cp), 1, nullptr };
        handler(uctx, 0xFFFF0007u /* DPN_MSGID_CREATE_PLAYER */, &cp);
    }
    return DPN_OK_;
}
static HRESULT WINAPI dp8net_GetAppDesc(DP8NetObj *s, void *buf, DWORD *pcb, DWORD)
{
    if (!pcb || !tt_mem_writable(pcb, 4)) return E_POINTER;
    std::lock_guard<std::mutex> l(s->mtx);
    if (!s->initialized) return DPNERR_UNINITIALIZED_;
    if (s->app_desc.empty()) { *pcb = 0; return DPNERR_DOESNOTEXIST_; }
    DWORD need = (DWORD)s->app_desc.size(), have = *pcb;
    *pcb = need;
    if (!buf || have < need) return DPNERR_BUFFERTOOSMALL_;
    if (!tt_mem_writable(buf, need)) return E_POINTER;
    memcpy(buf, s->app_desc.data(), need);
    return DPN_OK_;
}
static HRESULT WINAPI dp8net_SetAppDesc(DP8NetObj *s, const void *app, DWORD)
{
    if (!app || !tt_mem_readable(app, 4)) return E_POINTER;
    std::lock_guard<std::mutex> l(s->mtx);
    if (!s->initialized) return DPNERR_UNINITIALIZED_;
    DWORD sz = 0; memcpy(&sz, app, 4);
    if (sz >= 4 && sz <= 4096 && tt_mem_readable(app, sz))
        s->app_desc.assign((const BYTE *)app, (const BYTE *)app + sz);
    return DPN_OK_;
}
static HRESULT WINAPI dp8net_CreateGroup(DP8NetObj *s, const void *, void *, void *, DWORD *, DWORD) { std::lock_guard<std::mutex> l(s->mtx); if (!s->initialized) return DPNERR_UNINITIALIZED_; s->groups[s->next_id++] = {}; return DPN_OK_; }
static HRESULT WINAPI dp8net_DestroyGroup(DP8NetObj *s, DWORD id, void *, DWORD *, DWORD) { std::lock_guard<std::mutex> l(s->mtx); if (!s->initialized) return DPNERR_UNINITIALIZED_; s->groups.erase(id); return DPN_OK_; }
static HRESULT WINAPI dp8net_GroupOp(DP8NetObj *s, DWORD, DWORD, void *, DWORD *, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_SetGroupInfo(DP8NetObj *s, DWORD, void *, void *, DWORD *, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_GetGroupInfo(DP8NetObj *s, DWORD, void *, DWORD *p, DWORD) { if (p && tt_mem_writable(p, 4)) *p = 0; std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPNERR_DOESNOTEXIST_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_EnumPlayersGroups(DP8NetObj *s, DWORD *, DWORD *pc, DWORD) { if (!pc || !tt_mem_writable(pc, 4)) return E_POINTER; std::lock_guard<std::mutex> l(s->mtx); if (!s->initialized) return DPNERR_UNINITIALIZED_; *pc = 0; return DPN_OK_; }
static HRESULT WINAPI dp8net_EnumGroupMembers(DP8NetObj *s, DWORD, DWORD *, DWORD *pc, DWORD) { return dp8net_EnumPlayersGroups(s, nullptr, pc, 0); }
static HRESULT WINAPI dp8net_SetPeerInfo(DP8NetObj *s, const void *pInfo, void *, DWORD *, DWORD)
{
    if (!pInfo || !tt_mem_readable(pInfo, sizeof(DPN_PLAYER_INFO_))) return E_POINTER;
    DPN_PLAYER_INFO_ pi = {};
    memcpy(&pi, pInfo, sizeof(pi));
    if (pi.dwSize != sizeof(DPN_PLAYER_INFO_)) return E_INVALIDARG;
    if ((pi.dwInfoFlags & 2u /* DPNINFO_DATA */) && pi.dwDataSize > 0 &&
        (!pi.pvData || !tt_mem_readable(pi.pvData, pi.dwDataSize)))
        return E_POINTER;
    std::lock_guard<std::mutex> l(s->mtx);
    return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_;
}
static HRESULT WINAPI dp8net_GetPeerInfo(DP8NetObj *s, DWORD, void *, DWORD *p, DWORD) { if (p && tt_mem_writable(p, 4)) *p = 0; std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPNERR_DOESNOTEXIST_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_GetServerInfo(DP8NetObj *s, void *, DWORD *p, DWORD) { return dp8net_GetPeerInfo(s, 0, nullptr, p, 0); }
static HRESULT WINAPI dp8net_GetPeerAddr(DP8NetObj *s, DWORD, void **pp, DWORD) { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPNERR_DOESNOTEXIST_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_GetServerAddr(DP8NetObj *s, void **pp, DWORD) { return dp8net_GetPeerAddr(s, 0, pp, 0); }
static HRESULT WINAPI dp8net_DestroyPeer(DP8NetObj *s, DWORD, const void *, DWORD, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_GetCtx(DP8NetObj *s, DWORD, void **pp, DWORD) { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPNERR_DOESNOTEXIST_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_GetConnInfoPeer(DP8NetObj *s, DWORD, void *, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPNERR_DOESNOTEXIST_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_GetConnInfoClient(DP8NetObj *s, void *, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPNERR_DOESNOTEXIST_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_RegisterLobby(DP8NetObj *s, DWORD, void *, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8net_TerminateSession(DP8NetObj *s, void *, DWORD, DWORD)
{
    std::lock_guard<std::mutex> l(s->mtx);
    if (!s->initialized) return DPNERR_UNINITIALIZED_;
    s->hosting = false;
    dp8_host_unregister(s);
    return DPN_OK_;
}

/* Exact vtable order matching dplay8.h */
static const void *const k_dp8client_vtbl[] = {
    (const void *)dp8net_QI, (const void *)dp8net_AddRef, (const void *)dp8net_Release,
    (const void *)dp8net_Initialize, (const void *)dp8net_EnumSP, (const void *)dp8net_EnumHosts,
    (const void *)dp8net_CancelAsync, (const void *)dp8net_ConnectClient, (const void *)dp8net_SendClient,
    (const void *)dp8net_GetSendQClient, (const void *)dp8net_GetAppDesc, (const void *)dp8net_SetPeerInfo,
    (const void *)dp8net_GetServerInfo, (const void *)dp8net_GetServerAddr, (const void *)dp8net_Close,
    (const void *)dp8net_ReturnBuffer, (const void *)dp8net_GetCaps, (const void *)dp8net_SetCaps,
    (const void *)dp8net_SetSPCaps, (const void *)dp8net_GetSPCaps, (const void *)dp8net_GetConnInfoClient,
    (const void *)dp8net_RegisterLobby,
};

static const void *const k_dp8server_vtbl[] = {
    (const void *)dp8net_QI, (const void *)dp8net_AddRef, (const void *)dp8net_Release,
    (const void *)dp8net_Initialize, (const void *)dp8net_EnumSP, (const void *)dp8net_CancelAsync,
    (const void *)dp8net_GetSendQPeer, (const void *)dp8net_GetAppDesc, (const void *)dp8net_SetPeerInfo,
    (const void *)dp8net_GetPeerInfo, (const void *)dp8net_GetPeerAddr, (const void *)dp8net_GetLocalHostAddrs,
    (const void *)dp8net_SetAppDesc, (const void *)dp8net_Host, (const void *)dp8net_SendTo,
    (const void *)dp8net_CreateGroup, (const void *)dp8net_DestroyGroup, (const void *)dp8net_GroupOp,
    (const void *)dp8net_GroupOp, (const void *)dp8net_SetGroupInfo, (const void *)dp8net_GetGroupInfo,
    (const void *)dp8net_EnumPlayersGroups, (const void *)dp8net_EnumGroupMembers, (const void *)dp8net_Close,
    (const void *)dp8net_DestroyPeer, (const void *)dp8net_ReturnBuffer, (const void *)dp8net_GetCtx,
    (const void *)dp8net_GetCtx, (const void *)dp8net_GetCaps, (const void *)dp8net_SetCaps,
    (const void *)dp8net_SetSPCaps, (const void *)dp8net_GetSPCaps, (const void *)dp8net_GetConnInfoPeer,
    (const void *)dp8net_RegisterLobby,
};

static const void *const k_dp8peer_vtbl[] = {
    (const void *)dp8net_QI, (const void *)dp8net_AddRef, (const void *)dp8net_Release,
    (const void *)dp8net_Initialize, (const void *)dp8net_EnumSP, (const void *)dp8net_CancelAsync,
    (const void *)dp8net_ConnectPeer, (const void *)dp8net_SendTo, (const void *)dp8net_GetSendQPeer,
    (const void *)dp8net_Host, (const void *)dp8net_GetAppDesc, (const void *)dp8net_SetAppDesc,
    (const void *)dp8net_CreateGroup, (const void *)dp8net_DestroyGroup, (const void *)dp8net_GroupOp,
    (const void *)dp8net_GroupOp, (const void *)dp8net_SetGroupInfo, (const void *)dp8net_GetGroupInfo,
    (const void *)dp8net_EnumPlayersGroups, (const void *)dp8net_EnumGroupMembers, (const void *)dp8net_SetPeerInfo,
    (const void *)dp8net_GetPeerInfo, (const void *)dp8net_GetPeerAddr, (const void *)dp8net_GetLocalHostAddrs,
    (const void *)dp8net_Close, (const void *)dp8net_EnumHosts, (const void *)dp8net_DestroyPeer,
    (const void *)dp8net_ReturnBuffer, (const void *)dp8net_GetCtx, (const void *)dp8net_GetCtx,
    (const void *)dp8net_GetCaps, (const void *)dp8net_SetCaps, (const void *)dp8net_SetSPCaps,
    (const void *)dp8net_GetSPCaps, (const void *)dp8net_GetConnInfoPeer, (const void *)dp8net_RegisterLobby,
    (const void *)dp8net_TerminateSession,
};

/* ================================================================== IDirectPlay8LobbiedApplication / LobbyClient */

struct DP8LobbyObj {
    const void *const *vtbl;
    std::atomic<LONG>  ref{ 1 };
    bool               is_client = false;
    std::mutex         mtx;
    bool               initialized = false;
};

static HRESULT WINAPI dp8lob_QI(DP8LobbyObj *self, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    const GUID &want = self->is_client ? IID_IDirectPlay8LobbyClient_ : IID_IDirectPlay8LobbiedApplication_;
    if (guid_eq(*riid, IID_IUnknown_) || guid_eq(*riid, want)) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dp8lob_AddRef(DP8LobbyObj *self) { return (ULONG)self->ref.fetch_add(1, std::memory_order_relaxed) + 1; }
static ULONG WINAPI dp8lob_Release(DP8LobbyObj *self) { LONG r = self->ref.fetch_sub(1, std::memory_order_acq_rel) - 1; if (r == 0) delete self; return (ULONG)r; }
static HRESULT WINAPI dp8lobapp_Init(DP8LobbyObj *s, void *, void *pfn, DWORD *pConn, DWORD)
{
    if (!pfn) return E_POINTER;
    std::lock_guard<std::mutex> l(s->mtx);
    if (s->initialized) return DPNERR_ALREADYINITIALIZED_;
    s->initialized = true;
    if (pConn && tt_mem_writable(pConn, 4)) *pConn = 0;
    return DPN_OK_;
}
static HRESULT WINAPI dp8lobcli_Init(DP8LobbyObj *s, void *, void *pfn, DWORD)
{
    if (!pfn) return E_POINTER;
    std::lock_guard<std::mutex> l(s->mtx);
    if (s->initialized) return DPNERR_ALREADYINITIALIZED_;
    s->initialized = true;
    return DPN_OK_;
}
static HRESULT WINAPI dp8lob_Close(DP8LobbyObj *s, DWORD) { std::lock_guard<std::mutex> l(s->mtx); if (!s->initialized) return DPNERR_UNINITIALIZED_; s->initialized = false; return DPN_OK_; }
static HRESULT WINAPI dp8lob_RegProg(DP8LobbyObj *s, void *, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8lob_UnregProg(DP8LobbyObj *s, GUID *, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8lob_Send(DP8LobbyObj *s, DWORD, BYTE *, DWORD, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPNERR_DOESNOTEXIST_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8lob_SetAvail(DP8LobbyObj *s, BOOL, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8lob_UpdateStatus(DP8LobbyObj *s, DWORD, DWORD, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8lob_GetConnSettings(DP8LobbyObj *s, DWORD, void *, DWORD *p, DWORD) { if (p && tt_mem_writable(p, 4)) *p = 0; std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPNERR_DOESNOTEXIST_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8lob_SetConnSettings(DP8LobbyObj *s, DWORD, const void *, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8lobcli_EnumLocal(DP8LobbyObj *s, GUID *, BYTE *, DWORD *pcb, DWORD *pcItems, DWORD)
{
    if (!pcb || !pcItems || !tt_mem_writable(pcb, 4) || !tt_mem_writable(pcItems, 4)) return E_POINTER;
    std::lock_guard<std::mutex> l(s->mtx);
    if (!s->initialized) return DPNERR_UNINITIALIZED_;
    *pcb = 0; *pcItems = 0;
    return DPN_OK_;
}
static HRESULT WINAPI dp8lobcli_ConnectApp(DP8LobbyObj *s, void *, void *, DWORD *, DWORD, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? E_NOTIMPL : DPNERR_UNINITIALIZED_; }
static HRESULT WINAPI dp8lobcli_RelApp(DP8LobbyObj *s, DWORD, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPN_OK_ : DPNERR_UNINITIALIZED_; }

static const void *const k_dp8lobapp_vtbl[] = {
    (const void *)dp8lob_QI, (const void *)dp8lob_AddRef, (const void *)dp8lob_Release,
    (const void *)dp8lobapp_Init, (const void *)dp8lob_RegProg, (const void *)dp8lob_UnregProg,
    (const void *)dp8lob_Send, (const void *)dp8lob_SetAvail, (const void *)dp8lob_UpdateStatus,
    (const void *)dp8lob_Close, (const void *)dp8lob_GetConnSettings, (const void *)dp8lob_SetConnSettings,
};
static const void *const k_dp8lobcli_vtbl[] = {
    (const void *)dp8lob_QI, (const void *)dp8lob_AddRef, (const void *)dp8lob_Release,
    (const void *)dp8lobcli_Init, (const void *)dp8lobcli_EnumLocal, (const void *)dp8lobcli_ConnectApp,
    (const void *)dp8lob_Send, (const void *)dp8lobcli_RelApp, (const void *)dp8lob_Close,
    (const void *)dp8lob_GetConnSettings, (const void *)dp8lob_SetConnSettings,
};

/* ================================================================== DirectPlay 1-4 & Lobby 1-3 */

struct DPCAPS_ {
    DWORD dwSize, dwFlags, dwMaxBufferSize, dwMaxQueueSize, dwMaxPlayers;
    DWORD dwHundredBaud, dwLatency, dwMaxLocalPlayers, dwHeaderLength, dwTimeout;
};

struct DPNAME_ {
    DWORD dwSize;
    DWORD dwFlags;
    union { WCHAR *lpszShortName; char *lpszShortNameA; };
    union { WCHAR *lpszLongName;  char *lpszLongNameA; };
};
static_assert(sizeof(DPNAME_) == (TT_64 ? 24 : 16), "DPNAME ABI");

struct DPPlayer {
    DWORD id = 0;
    DWORD flags = 0;
    std::string short_name, long_name;
    std::vector<WCHAR> short_name_w, long_name_w;
    std::vector<BYTE> data;
};

struct DPSESSIONDESC2_ {
    DWORD dwSize;
    DWORD dwFlags;
    GUID  guidInstance;
    GUID  guidApplication;
    DWORD dwMaxPlayers;
    DWORD dwCurrentPlayers;
    union { WCHAR *lpszSessionName; char *lpszSessionNameA; };
    union { WCHAR *lpszPassword;    char *lpszPasswordA; };
    DWORD dwReserved1;
    DWORD dwReserved2;
    DWORD dwUser1;
    DWORD dwUser2;
    DWORD dwUser3;
    DWORD dwUser4;
};
static_assert(sizeof(DPSESSIONDESC2_) == (TT_64 ? 88 : 80), "DPSESSIONDESC2 ABI");

struct DP4Obj;
struct DP4SubIface {
    const void *const *vtbl;
    DP4Obj *parent;
};

struct DP4Obj {
    const void *const *vtbl;      /* IDirectPlay2/3/4 (Unicode) + canonical IUnknown */
    DP4SubIface        iface_a;   /* IDirectPlay2A/3A/4A (ANSI) */
    DP4SubIface        iface_dp1; /* IDirectPlay (DP1, 25 methods) */
    std::atomic<LONG>  ref{ 1 };
    std::mutex         mtx;
    bool               initialized = false;
    bool               wsa_started = false;
    bool               session_open = false;
    GUID               sp_guid = {};
    std::vector<BYTE>  session_desc;
    std::map<DWORD, DPPlayer> players;
    std::map<DWORD, DPPlayer> groups;
    DWORD              next_id = 1;
    struct Msg { DWORD from, to; std::vector<BYTE> body; };
    std::deque<Msg>    inbox;
    struct CachedSession {
        DPSESSIONDESC2_    sd;
        std::vector<WCHAR> name_w;
        std::string        name_a;
        uint32_t           host_addr = 0;
        uint16_t           host_port = 0;
    };
    std::vector<CachedSession> enum_cache;
    std::mutex         enum_mtx;
    std::atomic<bool>  enum_stop{ false };
    std::atomic<bool>  enum_running{ false };
    pthread_t          enum_thread = {};
    bool               enum_thread_valid = false;
    void stop_async_enum() {
        std::lock_guard<std::mutex> el(enum_mtx);
        enum_stop.store(true, std::memory_order_release);
        if (enum_thread_valid) {
            pthread_join(enum_thread, nullptr);
            enum_thread_valid = false;
        }
        enum_running.store(false, std::memory_order_release);
    }
    ~DP4Obj() {
        stop_async_enum();
        if (wsa_started) {
            auto wsa_cleanup = (int (WINAPI *)(void))tt_builtin_lookup("ws2_32", "WSACleanup");
            if (wsa_cleanup) wsa_cleanup();
        }
    }
};

static DP4Obj *dp4_from_a(void *p)   { return ((DP4SubIface *)p)->parent; }
static DP4Obj *dp4_from_dp1(void *p) { return ((DP4SubIface *)p)->parent; }

static HRESULT WINAPI dp4_QI(DP4Obj *self, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    if (guid_eq(*riid, IID_IDirectPlay_)) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        *ppv = &self->iface_dp1;
        return S_OK;
    }
    if (guid_eq(*riid, IID_IDirectPlay2A_) || guid_eq(*riid, IID_IDirectPlay3A_) || guid_eq(*riid, IID_IDirectPlay4A_)) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        *ppv = &self->iface_a;
        return S_OK;
    }
    if (guid_eq(*riid, IID_IUnknown_) ||
        guid_eq(*riid, IID_IDirectPlay2_) || guid_eq(*riid, IID_IDirectPlay3_) || guid_eq(*riid, IID_IDirectPlay4_)) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dp4_AddRef(DP4Obj *self) { return (ULONG)self->ref.fetch_add(1, std::memory_order_relaxed) + 1; }
static ULONG WINAPI dp4_Release(DP4Obj *self) { LONG r = self->ref.fetch_sub(1, std::memory_order_acq_rel) - 1; if (r == 0) delete self; return (ULONG)r; }
static HRESULT WINAPI dp4_AddPlayerToGroup(DP4Obj *s, DWORD, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->session_open ? DP_OK_ : DPERR_UNINITIALIZED_; }
static HRESULT WINAPI dp4_Close(DP4Obj *s) { std::lock_guard<std::mutex> l(s->mtx); s->session_open = false; s->players.clear(); s->groups.clear(); s->inbox.clear(); return DP_OK_; }
static void dp_read_name(const void *name_ptr, bool ansi, DPPlayer &dst)
{
    if (!name_ptr || !tt_mem_readable(name_ptr, sizeof(DPNAME_))) return;
    DPNAME_ dn{};
    memcpy(&dn, name_ptr, sizeof(dn));
    if (ansi) {
        if (dn.lpszShortNameA) {
            for (size_t i = 0; i < 256 && tt_mem_readable(dn.lpszShortNameA + i, 1); i++) {
                char c = dn.lpszShortNameA[i];
                if (!c) break;
                dst.short_name.push_back(c);
                dst.short_name_w.push_back((WCHAR)(unsigned char)c);
            }
            if (!dst.short_name_w.empty()) dst.short_name_w.push_back(0);
        }
        if (dn.lpszLongNameA) {
            for (size_t i = 0; i < 256 && tt_mem_readable(dn.lpszLongNameA + i, 1); i++) {
                char c = dn.lpszLongNameA[i];
                if (!c) break;
                dst.long_name.push_back(c);
                dst.long_name_w.push_back((WCHAR)(unsigned char)c);
            }
            if (!dst.long_name_w.empty()) dst.long_name_w.push_back(0);
        }
    } else {
        if (dn.lpszShortName) {
            for (size_t i = 0; i < 256 && tt_mem_readable(dn.lpszShortName + i, 2); i++) {
                WCHAR c = dn.lpszShortName[i];
                if (!c) break;
                dst.short_name_w.push_back(c);
                dst.short_name.push_back(c < 0x80 ? (char)c : '?');
            }
            if (!dst.short_name_w.empty()) dst.short_name_w.push_back(0);
        }
        if (dn.lpszLongName) {
            for (size_t i = 0; i < 256 && tt_mem_readable(dn.lpszLongName + i, 2); i++) {
                WCHAR c = dn.lpszLongName[i];
                if (!c) break;
                dst.long_name_w.push_back(c);
                dst.long_name.push_back(c < 0x80 ? (char)c : '?');
            }
            if (!dst.long_name_w.empty()) dst.long_name_w.push_back(0);
        }
    }
}

static HRESULT dp4_create_group_impl(DP4Obj *s, DWORD *pid, void *name_ptr, void *data, DWORD sz, DWORD flags, bool ansi)
{
    {
        std::lock_guard<std::mutex> l(s->mtx);
        if (!s->initialized) return DPERR_UNINITIALIZED_;
        if (!s->session_open) return DPERR_INVALIDPARAMS_;
    }
    if (!pid || !tt_mem_writable(pid, 4)) return DPERR_INVALIDPARAMS_;
    if (sz > 0x100000u) return E_INVALIDARG;
    if (sz > 0 && (!data || !tt_mem_readable(data, sz))) return E_POINTER;
    DPPlayer g;
    g.flags = flags | 0x8u /* DPPLAYER_LOCAL */;
    dp_read_name(name_ptr, ansi, g);
    if (sz > 0) g.data.assign((const BYTE *)data, (const BYTE *)data + sz);
    std::lock_guard<std::mutex> l(s->mtx);
    if (!s->initialized) return DPERR_UNINITIALIZED_;
    if (!s->session_open) return DPERR_INVALIDPARAMS_;
    DWORD id = s->next_id++;
    g.id = id;
    s->groups[id] = std::move(g);
    *pid = id;
    return DP_OK_;
}
static HRESULT WINAPI dp4_CreateGroup(DP4Obj *s, DWORD *pid, void *n, void *data, DWORD sz, DWORD f)
{ return dp4_create_group_impl(s, pid, n, data, sz, f, false); }

static HRESULT dp4_create_player_impl(DP4Obj *s, DWORD *pid, void *name_ptr, HANDLE, void *data, DWORD sz, DWORD flags, bool ansi)
{
    {
        std::lock_guard<std::mutex> l(s->mtx);
        if (!s->initialized) return DPERR_UNINITIALIZED_;
        if (!s->session_open) return DPERR_INVALIDPARAMS_;
    }
    if (!pid || !tt_mem_writable(pid, 4)) return DPERR_INVALIDPARAMS_;
    if (sz > 0x100000u) return E_INVALIDARG;
    if (sz > 0 && (!data || !tt_mem_readable(data, sz))) return E_POINTER;
    DPPlayer p;
    p.flags = flags | 0x8u /* DPPLAYER_LOCAL */;
    dp_read_name(name_ptr, ansi, p);
    if (sz > 0) p.data.assign((const BYTE *)data, (const BYTE *)data + sz);
    std::lock_guard<std::mutex> l(s->mtx);
    if (!s->initialized) return DPERR_UNINITIALIZED_;
    if (!s->session_open) return DPERR_INVALIDPARAMS_;
    DWORD id = s->next_id++;
    p.id = id;
    s->players[id] = std::move(p);
    *pid = id;
    return DP_OK_;
}
static HRESULT WINAPI dp4_CreatePlayer(DP4Obj *s, DWORD *pid, void *n, HANDLE e, void *data, DWORD sz, DWORD f)
{ return dp4_create_player_impl(s, pid, n, e, data, sz, f, false); }
static HRESULT WINAPI dp4_DelPlayerFromGroup(DP4Obj *, DWORD, DWORD) { return DP_OK_; }
static HRESULT WINAPI dp4_DestroyGroup(DP4Obj *s, DWORD id) { std::lock_guard<std::mutex> l(s->mtx); return s->groups.erase(id) ? DP_OK_ : DPERR_INVALIDGROUP_; }
static HRESULT WINAPI dp4_DestroyPlayer(DP4Obj *s, DWORD id) { std::lock_guard<std::mutex> l(s->mtx); return s->players.erase(id) ? DP_OK_ : DPERR_INVALIDPLAYER_; }
static HRESULT WINAPI dp4_EnumGroupPlayers(DP4Obj *, DWORD, GUID *, void *, void *, DWORD) { return DP_OK_; }

static HRESULT dp4_enum_players_or_groups_impl(DP4Obj *s, GUID *, void *cb_ptr, void *ctx, DWORD flags, bool is_group, bool ansi)
{
    if (!cb_ptr) return DPERR_INVALIDPARAMS_;
    std::vector<DPPlayer> snap;
    {
        std::lock_guard<std::mutex> l(s->mtx);
        if (!s->initialized) return DPERR_UNINITIALIZED_;
        if (!s->session_open) return DPERR_NOSESSIONS_;
        if ((flags & 0x10u /* DPENUMPLAYERS_REMOTE */) && !(flags & 0x8u /* DPENUMPLAYERS_LOCAL */))
            return DP_OK_;
        const auto &src = is_group ? s->groups : s->players;
        snap.reserve(src.size());
        for (const auto &kv : src) snap.push_back(kv.second);
    }
    using EnumPlayersCb = BOOL (WINAPI *)(DWORD, DWORD, const DPNAME_ *, DWORD, void *);
    auto cb = (EnumPlayersCb)cb_ptr;
    for (auto &p : snap) {
        DPNAME_ dn{};
        dn.dwSize = sizeof(dn);
        if (ansi) {
            dn.lpszShortNameA = p.short_name.empty() ? nullptr : const_cast<char *>(p.short_name.c_str());
            dn.lpszLongNameA = p.long_name.empty() ? nullptr : const_cast<char *>(p.long_name.c_str());
        } else {
            dn.lpszShortName = p.short_name_w.empty() ? nullptr : p.short_name_w.data();
            dn.lpszLongName = p.long_name_w.empty() ? nullptr : p.long_name_w.data();
        }
        if (!cb(p.id, is_group ? 0u /* DPPLAYERTYPE_GROUP */ : 1u /* DPPLAYERTYPE_PLAYER */, &dn, p.flags, ctx))
            break;
    }
    return DP_OK_;
}
static HRESULT WINAPI dp4_EnumGroups(DP4Obj *s, GUID *g, void *cb, void *ctx, DWORD f)
{ return dp4_enum_players_or_groups_impl(s, g, cb, ctx, f, true, false); }
static HRESULT WINAPI dp4_EnumPlayers(DP4Obj *s, GUID *g, void *cb, void *ctx, DWORD f)
{ return dp4_enum_players_or_groups_impl(s, g, cb, ctx, f, false, false); }

#pragma pack(push, 1)
struct DP_SockAddrIn_ {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t  sin_zero[8];
};
struct DP_SpHeader_ {
    uint32_t mixed;
    DP_SockAddrIn_ addr;
};
struct DP_MsgHeader_ {
    uint32_t magic;
    uint16_t command;
    uint16_t version;
};
struct DP_EnumReq_ {
    DP_MsgHeader_ header;
    GUID appGuid;
    uint32_t passwordOffset;
    uint32_t flags;
};
struct DP_EnumReply_ {
    DP_MsgHeader_ header;
    DPSESSIONDESC2_ dpsd;
    uint32_t nameOffset;
};
struct DP_SpData_ {
    DP_SockAddrIn_ tcpAddr;
    DP_SockAddrIn_ udpAddr;
};
struct DP_PackedPlayer_ {
    uint32_t size;
    uint32_t flags;
    uint32_t id;
    uint32_t shortNameLength;
    uint32_t longNameLength;
    uint32_t spDataSize;
    uint32_t playerDataSize;
    uint32_t playerCount;
    uint32_t systemPlayerId;
    uint32_t fixedSize;
    uint32_t playerVersion;
    uint32_t parentId;
};
struct DP_ReqPlayerId_ {
    DP_MsgHeader_ header;
    uint32_t flags;
};
struct DP_AddForwardReq_ {
    DP_MsgHeader_ header;
    uint32_t toId;
    uint32_t playerId;
    uint32_t groupId;
    uint32_t createOffset;
    uint32_t passwordOffset;
    DP_PackedPlayer_ playerInfo;
    DP_SpData_ spData;
};
struct DP_AddForwardReply_ {
    DP_MsgHeader_ header;
    HRESULT result;
};
#pragma pack(pop)
struct DP_SecurityDesc_ {
    DWORD dwSize;
    DWORD dwFlags;
    void *lpszSSPIProvider;
    void *lpszCAPIProvider;
    DWORD dwCAPIProviderType;
    DWORD dwEncryptionAlgorithm;
};
#pragma pack(push, 1)
struct DP_ReqPlayerReply_ {
    DP_MsgHeader_ header;
    uint32_t id;
    DP_SecurityDesc_ secDesc;
    uint32_t sspiProviderOffset;
    uint32_t capiProviderOffset;
    HRESULT result;
};
#pragma pack(pop)
static_assert(sizeof(DP_EnumReq_) == 32, "DP_EnumReq ABI");
static_assert(sizeof(DP_SpData_) == 32 && sizeof(DP_PackedPlayer_) == 48, "DP_PackedPlayer ABI");
static_assert(sizeof(DP_AddForwardReq_) == 108, "DP_AddForwardReq ABI");

static int64_t dp_now_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int dp4_open_enum_listener(struct sockaddr_in *laddr_out)
{
    int lsock = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (lsock < 0) return -1;
    int one = 1;
    setsockopt(lsock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in laddr{};
    laddr.sin_family = AF_INET;
    laddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bool bound = false;
    for (uint16_t p = 2300; p <= 2349; p++) {
        laddr.sin_port = htons(p);
        if (bind(lsock, (struct sockaddr *)&laddr, sizeof(laddr)) == 0) {
            bound = true;
            break;
        }
    }
    if (!bound) {
        laddr.sin_port = 0;
        bound = (bind(lsock, (struct sockaddr *)&laddr, sizeof(laddr)) == 0);
    }
    if (!bound || listen(lsock, 8) != 0) {
        close(lsock);
        return -1;
    }
    socklen_t alen = sizeof(laddr);
    if (getsockname(lsock, (struct sockaddr *)&laddr, &alen) != 0) {
        close(lsock);
        return -1;
    }
    *laddr_out = laddr;
    return lsock;
}

static std::vector<uint8_t> dp4_build_enum_req_pkt(uint16_t port_be, const GUID &app_guid,
                                                   const std::vector<uint16_t> &pw_u16, DWORD flags)
{
    size_t pw_bytes = pw_u16.size() * 2;
    size_t total = sizeof(DP_SpHeader_) + sizeof(DP_EnumReq_) + pw_bytes;
    std::vector<uint8_t> pkt(total, 0);
    DP_SpHeader_ sp{};
    sp.mixed = 0xfab00000u | (uint32_t)total;
    sp.addr.sin_family = 2 /* AF_INET */;
    sp.addr.sin_port = port_be;
    sp.addr.sin_addr = 0;
    DP_EnumReq_ er{};
    er.header.magic = 0x79616c70u;
    er.header.command = 2;
    er.header.version = 14;
    er.appGuid = app_guid;
    er.passwordOffset = pw_bytes ? (uint32_t)sizeof(DP_EnumReq_) : 0;
    er.flags = flags;
    memcpy(pkt.data(), &sp, sizeof(sp));
    memcpy(pkt.data() + sizeof(sp), &er, sizeof(er));
    if (pw_bytes) memcpy(pkt.data() + sizeof(sp) + sizeof(er), pw_u16.data(), pw_bytes);
    return pkt;
}

static void dp4_send_enum_udp(const std::vector<uint8_t> &pkt)
{
    int usock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (usock < 0) return;
    struct sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons(47624);
    for (;;) {
        ssize_t r = sendto(usock, pkt.data(), pkt.size(), 0, (struct sockaddr *)&dst, sizeof(dst));
        if (r < 0 && errno == EINTR) continue;
        break;
    }
    close(usock);
}

static void dp4_collect_tcp_replies(int lsock, int64_t wait_ms, std::atomic<bool> *stop_flag,
                                    std::vector<DP4Obj::CachedSession> &out)
{
    int64_t deadline = dp_now_ms() + wait_ms;
    for (;;) {
        if ((stop_flag && stop_flag->load(std::memory_order_acquire)) ||
            __atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE)) break;
        int64_t rem = deadline - dp_now_ms();
        if (rem <= 0) break;
        int slice = (stop_flag && rem > 25) ? 25 : (int)rem;
        struct pollfd pfd{};
        pfd.fd = lsock;
        pfd.events = POLLIN;
        int pr = poll(&pfd, 1, slice);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;
        if (!(pfd.revents & POLLIN)) break;

        int csock = -1;
        for (;;) {
            csock = accept4(lsock, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
            if (csock < 0 && errno == EINTR) continue;
            break;
        }
        if (csock < 0) { if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) usleep(10000); continue; }   /* out of fds: the socket stays readable, no spin */

        uint8_t buf[8192];
        size_t got = 0;
        int64_t rdead = dp_now_ms() + 80;
        while (got < sizeof(buf)) {
            if ((stop_flag && stop_flag->load(std::memory_order_acquire)) ||
                __atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE)) break;
            int64_t rrem = rdead - dp_now_ms();
            if (rrem <= 0) break;
            struct pollfd rpfd{};
            rpfd.fd = csock;
            rpfd.events = POLLIN;
            int rpr = poll(&rpfd, 1, (int)rrem);
            if (rpr < 0) { if (errno == EINTR) continue; break; }
            if (rpr == 0) break;
            ssize_t n = recv(csock, buf + got, sizeof(buf) - got, 0);
            if (n < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
                break;
            }
            if (n == 0) break;
            got += (size_t)n;
        }
        close(csock);

        size_t off = 0;
        while (off + sizeof(DP_SpHeader_) + sizeof(DP_EnumReply_) <= got) {
            DP_SpHeader_ sp_hdr{};
            memcpy(&sp_hdr, buf + off, sizeof(sp_hdr));
            size_t msg_len = (size_t)(sp_hdr.mixed & 0xFFFFFu);
            if (msg_len < sizeof(DP_SpHeader_) + sizeof(DP_EnumReply_) || off + msg_len > got)
                msg_len = got - off;

            DP_EnumReply_ rep{};
            memcpy(&rep, buf + off + sizeof(DP_SpHeader_), sizeof(rep));
            if (rep.header.magic != 0x79616c70u || rep.header.command != 1) {
                off += msg_len;
                continue;
            }

            DP4Obj::CachedSession cs{};
            cs.sd = rep.dpsd;
            cs.sd.dwSize = sizeof(DPSESSIONDESC2_);
            cs.sd.lpszSessionName = nullptr;
            cs.sd.lpszPassword = nullptr;
            cs.host_port = sp_hdr.addr.sin_port;
            cs.host_addr = sp_hdr.addr.sin_addr ? sp_hdr.addr.sin_addr : htonl(INADDR_LOOPBACK);

            size_t payload_len = msg_len - sizeof(DP_SpHeader_);
            if (rep.nameOffset >= sizeof(DP_EnumReply_) &&
                rep.nameOffset <= payload_len &&
                (payload_len - rep.nameOffset) >= 2) {
                size_t name_off = off + sizeof(DP_SpHeader_) + (size_t)rep.nameOffset;
                size_t avail = (payload_len - (size_t)rep.nameOffset) / 2;
                for (size_t i = 0; i < avail && i < 255; i++) {
                    WCHAR c = 0;
                    memcpy(&c, buf + name_off + i * 2, 2);
                    if (!c) break;
                    cs.name_w.push_back(c);
                    cs.name_a.push_back(c < 0x80 ? (char)c : '?');
                }
            }
            cs.name_w.push_back(0);

            bool dup = false;
            for (auto &ex : out) {
                if (guid_eq(ex.sd.guidInstance, cs.sd.guidInstance)) {
                    ex = std::move(cs);
                    dup = true;
                    break;
                }
            }
            if (!dup) out.push_back(std::move(cs));
            off += msg_len;
        }
    }
}

static HRESULT dp4_enum_sessions_impl(DP4Obj *s, void *dpsd_ptr, DWORD timeout, void *cb_ptr, void *ctx, DWORD flags, bool ansi)
{
    {
        std::lock_guard<std::mutex> l(s->mtx);
        if (!s->initialized) return DPERR_UNINITIALIZED_;
    }
    if (!dpsd_ptr || (!cb_ptr && !(flags & 0x20u)) || !tt_mem_readable(dpsd_ptr, sizeof(DWORD))) return E_INVALIDARG;
    DWORD sz = 0;
    memcpy(&sz, dpsd_ptr, sizeof(DWORD));
    if (sz != sizeof(DPSESSIONDESC2_) || !tt_mem_readable(dpsd_ptr, sizeof(DPSESSIONDESC2_))) return E_INVALIDARG;
    if (flags & ~0xF3u) return E_INVALIDARG;
    if (flags & 0x20u /* DPENUMSESSIONS_STOPASYNC */) {
        s->stop_async_enum();
        return DP_OK_;
    }

    DPSESSIONDESC2_ req_sd{};
    memcpy(&req_sd, dpsd_ptr, sizeof(req_sd));

    std::vector<uint16_t> pw_u16;
    if (ansi && req_sd.lpszPasswordA) {
        std::string a;
        for (size_t i = 0; i < 255; i++) {
            char c = 0;
            if (!tt_mem_readable(req_sd.lpszPasswordA + i, 1)) break;
            memcpy(&c, req_sd.lpszPasswordA + i, 1);
            if (!c) break;
            a.push_back(c);
        }
        if (!a.empty()) {
            for (unsigned char c : a) pw_u16.push_back((uint16_t)c);
            pw_u16.push_back(0);
        }
    } else if (!ansi && req_sd.lpszPassword) {
        for (size_t i = 0; i < 255; i++) {
            uint16_t c = 0;
            if (!tt_mem_readable(req_sd.lpszPassword + i, 2)) break;
            memcpy(&c, req_sd.lpszPassword + i, 2);
            if (!c) break;
            pw_u16.push_back(c);
        }
        if (!pw_u16.empty()) pw_u16.push_back(0);
    }

    using EnumCb = BOOL (WINAPI *)(const DPSESSIONDESC2_ *, DWORD *, DWORD, void *);
    auto cb = (EnumCb)cb_ptr;
    DWORD cb_timeout = timeout ? timeout : 100;

    struct AsyncEnumArgs {
        DP4Obj *s;
        GUID app_guid;
        std::vector<uint16_t> pw;
        DWORD flags;
        DWORD period_ms;
    };
    auto async_enum_worker = [](void *vp) -> void * {
        AsyncEnumArgs *a = static_cast<AsyncEnumArgs *>(vp);
        DP4Obj *s = a->s;
        GUID app_guid = a->app_guid;
        std::vector<uint16_t> pw_copy = std::move(a->pw);
        DWORD flags = a->flags;
        DWORD period_ms = a->period_ms;
        delete a;
        struct sockaddr_in laddr{};
        int lsock = dp4_open_enum_listener(&laddr);
        if (lsock < 0) { s->enum_running.store(false, std::memory_order_release); return nullptr; }
        std::vector<uint8_t> pkt = dp4_build_enum_req_pkt(laddr.sin_port, app_guid, pw_copy, flags);
        int64_t end_ms = dp_now_ms() + 30000;
        while (!s->enum_stop.load(std::memory_order_acquire) &&
               !__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) &&
               dp_now_ms() < end_ms) {
            dp4_send_enum_udp(pkt);
            std::vector<DP4Obj::CachedSession> batch;
            dp4_collect_tcp_replies(lsock, (int64_t)period_ms, &s->enum_stop, batch);
            if (!batch.empty()) {
                std::lock_guard<std::mutex> l(s->mtx);
                for (auto &cs : batch) {
                    bool dup = false;
                    for (auto &ex : s->enum_cache) {
                        if (guid_eq(ex.sd.guidInstance, cs.sd.guidInstance)) {
                            ex = std::move(cs);
                            dup = true;
                            break;
                        }
                    }
                    if (!dup) s->enum_cache.push_back(std::move(cs));
                }
            }
        }
        close(lsock);
        s->enum_running.store(false, std::memory_order_release);
        return nullptr;
    };

    if (flags & 0x10u /* DPENUMSESSIONS_ASYNC */) {
        {
            std::lock_guard<std::mutex> el(s->enum_mtx);
            if (!s->enum_running.load(std::memory_order_acquire)) {
                if (s->enum_thread_valid) {
                    pthread_join(s->enum_thread, nullptr);
                    s->enum_thread_valid = false;
                }
                s->enum_stop.store(false, std::memory_order_release);
                DWORD period_ms = (timeout && timeout >= 50 && timeout <= 200) ? timeout : 80;
                auto *args = new (std::nothrow) AsyncEnumArgs{ s, req_sd.guidApplication, pw_u16, flags, period_ms };
                if (args) {
                    s->enum_running.store(true, std::memory_order_release);
                    if (pthread_create(&s->enum_thread, nullptr, async_enum_worker, args) == 0) {
                        s->enum_thread_valid = true;
                    } else {
                        s->enum_running.store(false, std::memory_order_release);
                        delete args;
                    }
                }
            }
        }
        std::vector<DP4Obj::CachedSession> snap;
        {
            std::lock_guard<std::mutex> l(s->mtx);
            snap = s->enum_cache;
        }
        bool stopped = false;
        for (auto &cs : snap) {
            DPSESSIONDESC2_ sd = cs.sd;
            if (ansi) sd.lpszSessionNameA = (char *)cs.name_a.c_str();
            else sd.lpszSessionName = cs.name_w.data();
            if (!cb(&sd, &cb_timeout, 0, ctx)) { stopped = true; break; }
        }
        if (!stopped) cb(nullptr, &cb_timeout, 1 /* DPESC_TIMEDOUT */, ctx);
        return DP_OK_;
    }

    s->stop_async_enum();
    struct sockaddr_in laddr{};
    int lsock = dp4_open_enum_listener(&laddr);
    if (lsock < 0) return DP_OK_;

    std::vector<uint8_t> pkt = dp4_build_enum_req_pkt(laddr.sin_port, req_sd.guidApplication, pw_u16, flags);
    dp4_send_enum_udp(pkt);

    int64_t wait_ms = timeout ? (int64_t)std::min<DWORD>(timeout, 150) : 100;
    std::vector<DP4Obj::CachedSession> found;
    dp4_collect_tcp_replies(lsock, wait_ms, nullptr, found);
    close(lsock);

    {
        std::lock_guard<std::mutex> l(s->mtx);
        s->enum_cache = found;
    }

    bool stopped = false;
    for (auto &cs : found) {
        DPSESSIONDESC2_ sd = cs.sd;
        if (ansi) sd.lpszSessionNameA = (char *)cs.name_a.c_str();
        else sd.lpszSessionName = cs.name_w.data();
        if (!cb(&sd, &cb_timeout, 0, ctx)) { stopped = true; break; }
    }
    if (!stopped) cb(nullptr, &cb_timeout, 1 /* DPESC_TIMEDOUT */, ctx);
    return DP_OK_;
}

static HRESULT WINAPI dp4_EnumSessions(DP4Obj *s, void *dpsd, DWORD timeout, void *cb, void *ctx, DWORD flags)
{
    return dp4_enum_sessions_impl(s, dpsd, timeout, cb, ctx, flags, false);
}
static HRESULT WINAPI dp4_GetCaps(DP4Obj *s, DPCAPS_ *pcaps, DWORD flags)
{
    if (flags & ~1u /* DPGETCAPS_GUARANTEED */) return DPERR_INVALIDFLAGS_;
    if (s) {   /* (no session: the service provider's GetCaps, dpws_GetCaps) */
        std::lock_guard<std::mutex> l(s->mtx);
        if (!s->initialized) return DPERR_UNINITIALIZED_;
    }
    if (!pcaps || !tt_mem_writable(pcaps, sizeof(DPCAPS_))) return E_POINTER;
    DWORD sz = 0;
    memcpy(&sz, pcaps, sizeof(DWORD));
    if (sz < sizeof(DPCAPS_)) return E_INVALIDARG;
    DPCAPS_ caps = {};
    caps.dwSize = sz;
    caps.dwMaxBufferSize = 65536;
    caps.dwMaxQueueSize = 64;
    caps.dwMaxPlayers = 65536;
    caps.dwHundredBaud = 1000000;
    caps.dwLatency = 10;
    caps.dwMaxLocalPlayers = 65536;
    caps.dwHeaderLength = 20;
    caps.dwTimeout = 5000;
    memcpy(pcaps, &caps, sizeof(caps));
    return DP_OK_;
}
static HRESULT WINAPI dp4_GetGroupData(DP4Obj *s, DWORD id, void *buf, DWORD *psz, DWORD)
{
    if (!psz || !tt_mem_writable(psz, 4)) return E_POINTER;
    std::lock_guard<std::mutex> l(s->mtx);
    auto it = s->groups.find(id);
    if (it == s->groups.end()) return DPERR_INVALIDGROUP_;
    DWORD need = (DWORD)it->second.data.size(), have = *psz;
    *psz = need;
    if (!buf || have < need) return DPERR_BUFFERTOOSMALL_;
    if (need > 0 && !tt_mem_writable(buf, need)) return E_POINTER;
    if (need > 0) memcpy(buf, it->second.data.data(), need);
    return DP_OK_;
}
static HRESULT WINAPI dp4_GetGroupName(DP4Obj *s, DWORD id, void *, DWORD *psz) { if (psz && tt_mem_writable(psz, 4)) *psz = 0; std::lock_guard<std::mutex> l(s->mtx); return s->groups.count(id) ? DP_OK_ : DPERR_INVALIDGROUP_; }
static HRESULT WINAPI dp4_GetMsgCount(DP4Obj *s, DWORD, DWORD *pc) { if (!pc || !tt_mem_writable(pc, 4)) return E_POINTER; std::lock_guard<std::mutex> l(s->mtx); *pc = (DWORD)s->inbox.size(); return DP_OK_; }
static HRESULT WINAPI dp4_GetPlayerAddr(DP4Obj *, DWORD, void *, DWORD *psz) { if (psz && tt_mem_writable(psz, 4)) *psz = 0; return DP_OK_; }
static HRESULT WINAPI dp4_GetPlayerCaps(DP4Obj *s, DWORD, DPCAPS_ *c, DWORD f) { return dp4_GetCaps(s, c, f); }
static HRESULT WINAPI dp4_GetPlayerData(DP4Obj *s, DWORD id, void *buf, DWORD *psz, DWORD)
{
    if (!psz || !tt_mem_writable(psz, 4)) return E_POINTER;
    std::lock_guard<std::mutex> l(s->mtx);
    auto it = s->players.find(id);
    if (it == s->players.end()) return DPERR_INVALIDPLAYER_;
    DWORD need = (DWORD)it->second.data.size(), have = *psz;
    *psz = need;
    if (!buf || have < need) return DPERR_BUFFERTOOSMALL_;
    if (need > 0 && !tt_mem_writable(buf, need)) return E_POINTER;
    if (need > 0) memcpy(buf, it->second.data.data(), need);
    return DP_OK_;
}
static HRESULT WINAPI dp4_GetPlayerName(DP4Obj *s, DWORD id, void *, DWORD *psz) { if (psz && tt_mem_writable(psz, 4)) *psz = 0; std::lock_guard<std::mutex> l(s->mtx); return s->players.count(id) ? DP_OK_ : DPERR_INVALIDPLAYER_; }
static HRESULT WINAPI dp4_GetSessionDesc(DP4Obj *s, void *buf, DWORD *psz)
{
    if (!psz || !tt_mem_writable(psz, 4)) return E_POINTER;
    std::lock_guard<std::mutex> l(s->mtx);
    if (s->session_desc.empty()) { *psz = 0; return DPERR_UNINITIALIZED_; }
    DWORD need = (DWORD)s->session_desc.size(), have = *psz;
    *psz = need;
    if (!buf || have < need) return DPERR_BUFFERTOOSMALL_;
    if (!tt_mem_writable(buf, need)) return E_POINTER;
    memcpy(buf, s->session_desc.data(), need);
    return DP_OK_;
}
static HRESULT WINAPI dp4_Initialize(DP4Obj *s, const GUID *guid)
{
    GUID sp = DPSPGUID_TCPIP_;
    if (guid && tt_mem_readable(guid, sizeof(GUID))) sp = *guid;
    {
        std::lock_guard<std::mutex> l(s->mtx);
        if (s->initialized) return DPERR_ALREADYINITIALIZED_;
        s->sp_guid = sp;
        s->initialized = true;
    }
    if (guid_eq(sp, DPSPGUID_TCPIP_)) {
        auto wsa_startup = (int (WINAPI *)(WORD, void *))tt_builtin_lookup("ws2_32", "WSAStartup");
        if (wsa_startup) {
            alignas(8) BYTE wsadata[512] = {};
            if (wsa_startup(0x0002, wsadata) == 0) {
                std::lock_guard<std::mutex> l(s->mtx);
                s->wsa_started = true;
            }
        }
    }
    return DP_OK_;
}
static bool dp4_send_all(int fd, const void *buf, size_t len, int timeout_ms)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    int64_t end_ms = dp_now_ms() + timeout_ms;
    while (sent < len) {
        int64_t rem = end_ms - dp_now_ms();
        if (rem <= 0) return false;
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        int pr = poll(&pfd, 1, (int)rem);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR) continue;
            return false;
        }
        ssize_t n = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return false;
        }
        if (n == 0) return false;
        sent += (size_t)n;
    }
    return true;
}

static bool dp4_recv_framed(int fd, std::vector<uint8_t> &out, int timeout_ms)
{
    out.clear();
    uint8_t hdr_buf[sizeof(DP_SpHeader_)];
    size_t got = 0;
    int64_t end_ms = dp_now_ms() + timeout_ms;
    auto read_into = [&](uint8_t *dst, size_t need) -> bool {
        size_t cur = 0;
        while (cur < need) {
            int64_t rem = end_ms - dp_now_ms();
            if (rem <= 0) return false;
            struct pollfd pfd{};
            pfd.fd = fd;
            pfd.events = POLLIN;
            int pr = poll(&pfd, 1, (int)rem);
            if (pr <= 0) {
                if (pr < 0 && errno == EINTR) continue;
                return false;
            }
            ssize_t n = recv(fd, dst + cur, need - cur, 0);
            if (n < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
                return false;
            }
            if (n == 0) return false;
            cur += (size_t)n;
        }
        return true;
    };
    if (!read_into(hdr_buf, sizeof(hdr_buf))) return false;
    got = sizeof(hdr_buf);
    DP_SpHeader_ sp{};
    memcpy(&sp, hdr_buf, sizeof(sp));
    size_t total = (size_t)(sp.mixed & 0xFFFFFu);
    if (total < sizeof(DP_SpHeader_) || total > 65536) return false;
    out.resize(total);
    memcpy(out.data(), hdr_buf, got);
    if (total > got && !read_into(out.data() + got, total - got)) return false;
    return true;
}

static int dp4_poll_wait(int fd, short events, int timeout_ms)
{
    int64_t end_ms = dp_now_ms() + timeout_ms;
    for (;;) {
        int64_t rem = end_ms - dp_now_ms();
        if (rem <= 0) return 0;
        struct pollfd pfd{};
        pfd.fd = fd;
        pfd.events = events;
        int pr = poll(&pfd, 1, (int)rem);
        if (pr < 0 && errno == EINTR) continue;
        return pr;
    }
}

static HRESULT dp4_open_join_wire(const DP4Obj::CachedSession &cs, const std::vector<uint16_t> &pw_u16)
{
    struct FdGuard {
        int fd = -1;
        ~FdGuard() { if (fd >= 0) close(fd); }
    };
    struct sockaddr_in laddr{};
    FdGuard lsock{ dp4_open_enum_listener(&laddr) };
    if (lsock.fd < 0) return E_FAIL;

    FdGuard usock{ socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0) };
    struct sockaddr_in uaddr{};
    uaddr.sin_family = AF_INET;
    uaddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (usock.fd >= 0) {
        bool bound = false;
        for (uint16_t p = 2350; p <= 2399; p++) {
            uaddr.sin_port = htons(p);
            if (bind(usock.fd, (struct sockaddr *)&uaddr, sizeof(uaddr)) == 0) { bound = true; break; }
        }
        if (!bound) {
            uaddr.sin_port = 0;
            bind(usock.fd, (struct sockaddr *)&uaddr, sizeof(uaddr));
        }
        socklen_t ulen = sizeof(uaddr);
        getsockname(usock.fd, (struct sockaddr *)&uaddr, &ulen);
    }

    FdGuard csock{ socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0) };
    if (csock.fd < 0) return E_FAIL;
    struct sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = cs.host_port;
    dst.sin_addr.s_addr = cs.host_addr ? cs.host_addr : htonl(INADDR_LOOPBACK);
    int cr = connect(csock.fd, (struct sockaddr *)&dst, sizeof(dst));
    if (cr < 0 && errno != EINPROGRESS) return DPERR_NOSESSIONS_;
    if (cr < 0) {
        if (dp4_poll_wait(csock.fd, POLLOUT, 1000) <= 0) return DPERR_NOSESSIONS_;
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(csock.fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0)
            return DPERR_NOSESSIONS_;
    }

    /* Step 1: REQUESTPLAYERID (cmd 5) */
    #pragma pack(push, 1)
    struct {
        DP_SpHeader_ sp;
        DP_ReqPlayerId_ req;
    } id_pkt{};
    #pragma pack(pop)
    id_pkt.sp.mixed = 0xfab00000u + (uint32_t)sizeof(id_pkt);
    id_pkt.sp.addr.sin_family = AF_INET;
    id_pkt.sp.addr.sin_port = laddr.sin_port;
    id_pkt.req.header.magic = 0x79616c70u;
    id_pkt.req.header.command = 5;
    id_pkt.req.header.version = 14;
    id_pkt.req.flags = 0x9u;
    if (!dp4_send_all(csock.fd, &id_pkt, sizeof(id_pkt), 1000)) return E_FAIL;

    /* Step 2: accept host's reply connection and read REQUESTPLAYERREPLY (cmd 7) */
    FdGuard rsock;
    {
        if (dp4_poll_wait(lsock.fd, POLLIN, 1500) <= 0) return E_FAIL;
        for (;;) {
            rsock.fd = accept4(lsock.fd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
            if (rsock.fd < 0 && errno == EINTR) continue;
            break;
        }
        if (rsock.fd < 0) return E_FAIL;
    }
    std::vector<uint8_t> reply;
    if (!dp4_recv_framed(rsock.fd, reply, 1500)) return E_FAIL;
    if (reply.size() < sizeof(DP_SpHeader_) + sizeof(DP_ReqPlayerReply_)) return E_FAIL;
    DP_ReqPlayerReply_ id_rep{};
    memcpy(&id_rep, reply.data() + sizeof(DP_SpHeader_), sizeof(id_rep));
    if (id_rep.header.magic != 0x79616c70u || id_rep.header.command != 7) return E_FAIL;
    if (id_rep.result != DP_OK_) return id_rep.result;

    /* Step 3: ADDFORWARDREQUEST (cmd 19) */
    size_t pw_bytes = pw_u16.size() * sizeof(uint16_t);
    size_t af_total = sizeof(DP_SpHeader_) + sizeof(DP_AddForwardReq_) + pw_bytes + sizeof(uint32_t);
    std::vector<uint8_t> af_pkt(af_total, 0);
    DP_SpHeader_ af_sp{};
    af_sp.mixed = 0xfab00000u + (uint32_t)af_total;
    af_sp.addr.sin_family = AF_INET;
    af_sp.addr.sin_port = laddr.sin_port;
    DP_AddForwardReq_ af{};
    af.header.magic = 0x79616c70u;
    af.header.command = 19;
    af.header.version = 14;
    af.playerId = id_rep.id;
    af.createOffset = 28;
    af.passwordOffset = 108;
    af.playerInfo.size = sizeof(DP_PackedPlayer_) + sizeof(DP_SpData_);
    af.playerInfo.flags = 0x9u;
    af.playerInfo.id = id_rep.id;
    af.playerInfo.spDataSize = sizeof(DP_SpData_);
    af.playerInfo.systemPlayerId = id_rep.id;
    af.playerInfo.fixedSize = sizeof(DP_PackedPlayer_);
    af.playerInfo.playerVersion = 14;
    af.spData.tcpAddr.sin_family = AF_INET;
    af.spData.tcpAddr.sin_port = laddr.sin_port;
    af.spData.udpAddr.sin_family = AF_INET;
    af.spData.udpAddr.sin_port = uaddr.sin_port;
    memcpy(af_pkt.data(), &af_sp, sizeof(af_sp));
    memcpy(af_pkt.data() + sizeof(af_sp), &af, sizeof(af));
    if (pw_bytes > 0) memcpy(af_pkt.data() + sizeof(af_sp) + sizeof(af), pw_u16.data(), pw_bytes);
    uint32_t tick = cs.sd.dwReserved1;
    memcpy(af_pkt.data() + sizeof(af_sp) + sizeof(af) + pw_bytes, &tick, sizeof(tick));
    if (!dp4_send_all(csock.fd, af_pkt.data(), af_pkt.size(), 1000)) return E_FAIL;

    /* Step 4: read ADDFORWARDREPLY (cmd 36) or SUPERENUMPLAYERSREPLY (cmd 41) */
    if (!dp4_recv_framed(rsock.fd, reply, 1500)) return E_FAIL;
    if (reply.size() < sizeof(DP_SpHeader_) + sizeof(DP_MsgHeader_)) return E_FAIL;
    DP_MsgHeader_ mh{};
    memcpy(&mh, reply.data() + sizeof(DP_SpHeader_), sizeof(mh));
    if (mh.magic != 0x79616c70u) return E_FAIL;
    if (mh.command == 36 && reply.size() >= sizeof(DP_SpHeader_) + sizeof(DP_AddForwardReply_)) {
        DP_AddForwardReply_ afr{};
        memcpy(&afr, reply.data() + sizeof(DP_SpHeader_), sizeof(afr));
        return afr.result;
    }
    if (mh.command == 41) return DP_OK_;
    return E_FAIL;
}

static HRESULT dp4_open_impl(DP4Obj *s, const void *desc, DWORD flags, bool ansi)
{
    if (!desc || !tt_mem_readable(desc, 4)) return E_INVALIDARG;
    DWORD sz = 0; memcpy(&sz, desc, 4);
    if (sz != sizeof(DPSESSIONDESC2_) || !tt_mem_readable(desc, sz)) return E_INVALIDARG;
    if ((flags & 3u) == 3u) return E_INVALIDARG; /* DPOPEN_JOIN | DPOPEN_CREATE invalid together */
    DPSESSIONDESC2_ req{};
    memcpy(&req, desc, sizeof(req));
    bool has_match = false;
    DP4Obj::CachedSession match{};
    {
        std::lock_guard<std::mutex> l(s->mtx);
        if (!s->initialized) return DPERR_UNINITIALIZED_;
        if ((flags & 1u /* DPOPEN_JOIN */) && !(flags & 2u /* DPOPEN_CREATE */)) {
            static const GUID kNull = {};
            bool want_inst = !guid_eq(req.guidInstance, kNull);
            bool want_app = !guid_eq(req.guidApplication, kNull);
            for (const auto &cs : s->enum_cache) {
                if ((want_inst && guid_eq(cs.sd.guidInstance, req.guidInstance)) ||
                    (!want_inst && want_app && guid_eq(cs.sd.guidApplication, req.guidApplication))) {
                    match = cs;
                    has_match = true;
                    break;
                }
            }
            if (!has_match && !s->session_open) return DPERR_NOSESSIONS_;
        }
    }
    if (has_match && match.host_port != 0) {
        std::vector<uint16_t> pw_u16;
        if (ansi && req.lpszPasswordA) {
            for (size_t i = 0; i < 255; i++) {
                char c = 0;
                if (!tt_mem_readable(req.lpszPasswordA + i, 1)) break;
                memcpy(&c, req.lpszPasswordA + i, 1);
                if (!c) break;
                pw_u16.push_back((uint8_t)c);
            }
        } else if (!ansi && req.lpszPassword) {
            for (size_t i = 0; i < 255; i++) {
                uint16_t c = 0;
                if (!tt_mem_readable(req.lpszPassword + i, 2)) break;
                memcpy(&c, req.lpszPassword + i, 2);
                if (!c) break;
                pw_u16.push_back(c);
            }
        }
        pw_u16.push_back(0);
        HRESULT hr = dp4_open_join_wire(match, pw_u16);
        if (hr != DP_OK_) return hr;
        std::lock_guard<std::mutex> l(s->mtx);
        s->session_desc.assign((const BYTE *)&match.sd, (const BYTE *)&match.sd + sizeof(match.sd));
        s->session_open = true;
        return DP_OK_;
    }
    std::lock_guard<std::mutex> l(s->mtx);
    s->session_desc.assign((const BYTE *)desc, (const BYTE *)desc + sz);
    s->session_open = true;
    return DP_OK_;
}
static HRESULT WINAPI dp4_Open(DP4Obj *s, const void *desc, DWORD flags)
{
    return dp4_open_impl(s, desc, flags, false);
}
static HRESULT WINAPI dp4_Receive(DP4Obj *s, DWORD *pFrom, DWORD *pTo, DWORD, void *buf, DWORD *psz)
{
    if (!psz || !tt_mem_writable(psz, 4)) return E_POINTER;
    std::lock_guard<std::mutex> l(s->mtx);
    if (s->inbox.empty()) return DPERR_NOMESSAGES_;
    const auto &m = s->inbox.front();
    DWORD need = (DWORD)m.body.size(), have = *psz;
    *psz = need;
    if (!buf || have < need) return DPERR_BUFFERTOOSMALL_;
    if (need > 0 && !tt_mem_writable(buf, need)) return E_POINTER;
    if (pFrom && tt_mem_writable(pFrom, 4)) *pFrom = m.from;
    if (pTo && tt_mem_writable(pTo, 4)) *pTo = m.to;
    if (need > 0) memcpy(buf, m.body.data(), need);
    s->inbox.pop_front();
    return DP_OK_;
}
static HRESULT WINAPI dp4_Send(DP4Obj *s, DWORD from, DWORD to, DWORD, void *buf, DWORD sz)
{
    if (sz > 0x100000u) return E_INVALIDARG;
    if (sz > 0 && (!buf || !tt_mem_readable(buf, sz))) return E_POINTER;
    std::lock_guard<std::mutex> l(s->mtx);
    DP4Obj::Msg m = { from, to, {} };
    if (sz > 0) m.body.assign((const BYTE *)buf, (const BYTE *)buf + sz);
    s->inbox.push_back(std::move(m));
    return DP_OK_;
}
static HRESULT WINAPI dp4_SetGroupData(DP4Obj *s, DWORD id, void *buf, DWORD sz, DWORD)
{
    if (sz > 0x100000u) return E_INVALIDARG;
    if (sz > 0 && (!buf || !tt_mem_readable(buf, sz))) return E_POINTER;
    std::lock_guard<std::mutex> l(s->mtx);
    auto it = s->groups.find(id);
    if (it == s->groups.end()) return DPERR_INVALIDGROUP_;
    if (sz == 0) it->second.data.clear();
    else it->second.data.assign((const BYTE *)buf, (const BYTE *)buf + sz);
    return DP_OK_;
}
static HRESULT WINAPI dp4_SetGroupName(DP4Obj *s, DWORD id, void *, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->groups.count(id) ? DP_OK_ : DPERR_INVALIDGROUP_; }
static HRESULT WINAPI dp4_SetPlayerData(DP4Obj *s, DWORD id, void *buf, DWORD sz, DWORD)
{
    if (sz > 0x100000u) return E_INVALIDARG;
    if (sz > 0 && (!buf || !tt_mem_readable(buf, sz))) return E_POINTER;
    std::lock_guard<std::mutex> l(s->mtx);
    auto it = s->players.find(id);
    if (it == s->players.end()) return DPERR_INVALIDPLAYER_;
    if (sz == 0) it->second.data.clear();
    else it->second.data.assign((const BYTE *)buf, (const BYTE *)buf + sz);
    return DP_OK_;
}
static HRESULT WINAPI dp4_SetPlayerName(DP4Obj *s, DWORD id, void *, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->players.count(id) ? DP_OK_ : DPERR_INVALIDPLAYER_; }
static HRESULT WINAPI dp4_SetSessionDesc(DP4Obj *s, const void *desc, DWORD) { return dp4_Open(s, desc, 0); }
static HRESULT WINAPI dp4_AddGroupToGroup(DP4Obj *, DWORD, DWORD) { return DP_OK_; }
static HRESULT WINAPI dp4_CreateGroupInGroup(DP4Obj *s, DWORD, DWORD *pid, void *n, void *d, DWORD sz, DWORD f) { return dp4_CreateGroup(s, pid, n, d, sz, f); }
static HRESULT WINAPI dp4_DelGroupFromGroup(DP4Obj *, DWORD, DWORD) { return DP_OK_; }
static HRESULT dp4_enum_conn_impl(bool unicode, void *cb, void *ctx, DWORD dwFlags)
{
    constexpr DWORD DPCONNECTION_DIRECTPLAY_      = 0x00000001u;
    constexpr DWORD DPCONNECTION_DIRECTPLAYLOBBY_ = 0x00000002u;
    if (!cb) return E_INVALIDARG;
    if (dwFlags & ~(DPCONNECTION_DIRECTPLAY_ | DPCONNECTION_DIRECTPLAYLOBBY_))
        return DPERR_INVALIDFLAGS_;
    if (dwFlags != 0 && !(dwFlags & DPCONNECTION_DIRECTPLAY_))
        return DP_OK_;
    /* Invoke guest callback with zero locks held */
    struct DPNAME_ { DWORD dwSize, dwFlags; const void *shortName, *longName; };
    struct SpEntry { const GUID *guid; const char *nameA; const char16_t *nameW; };
    static const SpEntry k_sps[] = {
        { &DPSPGUID_TCPIP_,  "Internet TCP/IP Connection For DirectPlay", u"Internet TCP/IP Connection For DirectPlay" },
        { &DPSPGUID_IPX_,    "IPX Connection For DirectPlay",             u"IPX Connection For DirectPlay" },
        { &DPSPGUID_MODEM_,  "Modem Connection For DirectPlay",           u"Modem Connection For DirectPlay" },
        { &DPSPGUID_SERIAL_, "Serial Connection For DirectPlay",          u"Serial Connection For DirectPlay" },
    };
    typedef BOOL (WINAPI *EnumConnCb)(const GUID *, void *, DWORD, const DPNAME_ *, DWORD, void *);
    for (const SpEntry &sp : k_sps) {
        DPNAME_ nm = { sizeof(DPNAME_), 0,
                       unicode ? (const void *)sp.nameW : (const void *)sp.nameA,
                       unicode ? (const void *)sp.nameW : (const void *)sp.nameA };
        /* Standard 80-byte compound address: DPAID_TotalSize(4) + DPAID_ServiceProvider(16) + GUID_NULL(0) */
        BYTE conn[80] = {};
        DWORD total_sz = 80, sz4 = 4, sz16 = 16, sz0 = 0;
        BYTE *p = conn;
        memcpy(p, &DPAID_TotalSize_, 16);       p += 16;
        memcpy(p, &sz4, 4);                     p += 4;
        memcpy(p, &total_sz, 4);                p += 4;
        memcpy(p, &DPAID_ServiceProvider_, 16); p += 16;
        memcpy(p, &sz16, 4);                    p += 4;
        memcpy(p, sp.guid, 16);                 p += 16;
        memcpy(p, &GUID_NULL_, 16);             p += 16;
        memcpy(p, &sz0, 4);                     p += 4;
        if (!((EnumConnCb)cb)(sp.guid, conn, sizeof(conn), &nm, DPCONNECTION_DIRECTPLAY_, ctx))
            break;
    }
    return DP_OK_;
}
static HRESULT WINAPI dp4_EnumConnectionsW(DP4Obj *, const GUID *, void *cb, void *ctx, DWORD dwFlags) { return dp4_enum_conn_impl(true, cb, ctx, dwFlags); }
static HRESULT WINAPI dp4a_EnumConnectionsA(void *, const GUID *, void *cb, void *ctx, DWORD dwFlags) { return dp4_enum_conn_impl(false, cb, ctx, dwFlags); }
static HRESULT WINAPI dp4_EnumGroupsInGroup(DP4Obj *, DWORD, GUID *, void *, void *, DWORD) { return DP_OK_; }
static HRESULT WINAPI dp4_GetGroupConnSettings(DP4Obj *, DWORD, DWORD, void *, DWORD *p) { if (p && tt_mem_writable(p, 4)) *p = 0; return DP_OK_; }
static HRESULT WINAPI dp4_InitConnection(DP4Obj *s, void *conn, DWORD flags)
{
    if (!conn || !tt_mem_readable(conn, 20)) return E_INVALIDARG;
    if (flags != 0) return DPERR_INVALIDFLAGS_;
    GUID sp_guid = DPSPGUID_TCPIP_;
    GUID hdr_type{};
    DWORD hdr_sz = 0;
    memcpy(&hdr_type, conn, 16);
    memcpy(&hdr_sz, (const BYTE *)conn + 16, 4);
    if (guid_eq(hdr_type, DPAID_TotalSize_) && hdr_sz == 4 && tt_mem_readable(conn, 24)) {
        DWORD total_sz = 0;
        memcpy(&total_sz, (const BYTE *)conn + 20, 4);
        if (total_sz >= 24 && total_sz <= 0x100000u && tt_mem_readable(conn, total_sz)) {
            std::vector<BYTE> snap(total_sz);
            memcpy(snap.data(), conn, total_sz);
            size_t off = 24;
            while (off + 20 <= snap.size()) {
                GUID ctype{};
                DWORD csz = 0;
                memcpy(&ctype, snap.data() + off, 16);
                memcpy(&csz, snap.data() + off + 16, 4);
                off += 20;
                if (csz > snap.size() - off) break;
                if (guid_eq(ctype, DPAID_ServiceProvider_) && csz == sizeof(GUID)) {
                    memcpy(&sp_guid, snap.data() + off, sizeof(GUID));
                    break;
                }
                off += csz;
            }
        }
    }
    return dp4_Initialize(s, &sp_guid);
}
static HRESULT WINAPI dp4_SecureOpen(DP4Obj *s, const void *d, DWORD f, const void *, const void *) { return dp4_Open(s, d, f); }
static HRESULT WINAPI dp4_SendChat(DP4Obj *, DWORD, DWORD, DWORD, void *) { return DP_OK_; }
static HRESULT WINAPI dp4_SetGroupConnSettings(DP4Obj *, DWORD, DWORD, void *) { return DP_OK_; }
static HRESULT WINAPI dp4_StartSession(DP4Obj *, DWORD, DWORD) { return DP_OK_; }
static HRESULT WINAPI dp4_GetGroupFlags(DP4Obj *, DWORD, DWORD *p) { if (p && tt_mem_writable(p, 4)) *p = 0; return DP_OK_; }
static HRESULT WINAPI dp4_GetGroupParent(DP4Obj *, DWORD, DWORD *p) { if (p && tt_mem_writable(p, 4)) *p = 0; return DP_OK_; }
static HRESULT WINAPI dp4_GetPlayerAccount(DP4Obj *, DWORD, DWORD, void *, DWORD *p) { if (p && tt_mem_writable(p, 4)) *p = 0; return DP_OK_; }
static HRESULT WINAPI dp4_GetPlayerFlags(DP4Obj *, DWORD, DWORD *p) { if (p && tt_mem_writable(p, 4)) *p = 0; return DP_OK_; }
static HRESULT WINAPI dp4_GetGroupOwner(DP4Obj *, DWORD, DWORD *p) { if (p && tt_mem_writable(p, 4)) *p = 0; return DP_OK_; }
static HRESULT WINAPI dp4_SetGroupOwner(DP4Obj *, DWORD, DWORD) { return DP_OK_; }
static HRESULT WINAPI dp4_SendEx(DP4Obj *s, DWORD f, DWORD t, DWORD fl, void *b, DWORD sz, DWORD, DWORD, void *, DWORD *) { return dp4_Send(s, f, t, fl, b, sz); }
static HRESULT WINAPI dp4_GetMsgQueue(DP4Obj *, DWORD, DWORD, DWORD, DWORD *m, DWORD *b) { if (m && tt_mem_writable(m, 4)) *m = 0; if (b && tt_mem_writable(b, 4)) *b = 0; return DP_OK_; }
static HRESULT WINAPI dp4_CancelMsg(DP4Obj *, DWORD, DWORD) { return DP_OK_; }
static HRESULT WINAPI dp4_CancelPriority(DP4Obj *, DWORD, DWORD, DWORD) { return DP_OK_; }

static const void *const k_dp4_vtbl[] = {
    (const void *)dp4_QI, (const void *)dp4_AddRef, (const void *)dp4_Release,
    (const void *)dp4_AddPlayerToGroup, (const void *)dp4_Close, (const void *)dp4_CreateGroup,
    (const void *)dp4_CreatePlayer, (const void *)dp4_DelPlayerFromGroup, (const void *)dp4_DestroyGroup,
    (const void *)dp4_DestroyPlayer, (const void *)dp4_EnumGroupPlayers, (const void *)dp4_EnumGroups,
    (const void *)dp4_EnumPlayers, (const void *)dp4_EnumSessions, (const void *)dp4_GetCaps,
    (const void *)dp4_GetGroupData, (const void *)dp4_GetGroupName, (const void *)dp4_GetMsgCount,
    (const void *)dp4_GetPlayerAddr, (const void *)dp4_GetPlayerCaps, (const void *)dp4_GetPlayerData,
    (const void *)dp4_GetPlayerName, (const void *)dp4_GetSessionDesc, (const void *)dp4_Initialize,
    (const void *)dp4_Open, (const void *)dp4_Receive, (const void *)dp4_Send,
    (const void *)dp4_SetGroupData, (const void *)dp4_SetGroupName, (const void *)dp4_SetPlayerData,
    (const void *)dp4_SetPlayerName, (const void *)dp4_SetSessionDesc,
    /* IDirectPlay3 */
    (const void *)dp4_AddGroupToGroup, (const void *)dp4_CreateGroupInGroup, (const void *)dp4_DelGroupFromGroup,
    (const void *)dp4_EnumConnectionsW, (const void *)dp4_EnumGroupsInGroup, (const void *)dp4_GetGroupConnSettings,
    (const void *)dp4_InitConnection, (const void *)dp4_SecureOpen, (const void *)dp4_SendChat,
    (const void *)dp4_SetGroupConnSettings, (const void *)dp4_StartSession, (const void *)dp4_GetGroupFlags,
    (const void *)dp4_GetGroupParent, (const void *)dp4_GetPlayerAccount, (const void *)dp4_GetPlayerFlags,
    /* IDirectPlay4 */
    (const void *)dp4_GetGroupOwner, (const void *)dp4_SetGroupOwner, (const void *)dp4_SendEx,
    (const void *)dp4_GetMsgQueue, (const void *)dp4_CancelMsg, (const void *)dp4_CancelPriority,
};

/* IDirectPlay2A / 3A / 4A thunks adjusting this -> DP4Obj* */
static HRESULT WINAPI dp4a_QI(void *p, const GUID *r, void **o) { return dp4_QI(dp4_from_a(p), r, o); }
static ULONG   WINAPI dp4a_AddRef(void *p) { return dp4_AddRef(dp4_from_a(p)); }
static ULONG   WINAPI dp4a_Release(void *p) { return dp4_Release(dp4_from_a(p)); }
static HRESULT WINAPI dp4a_AddPlayerToGroup(void *p, DWORD g, DWORD pl) { return dp4_AddPlayerToGroup(dp4_from_a(p), g, pl); }
static HRESULT WINAPI dp4a_Close(void *p) { return dp4_Close(dp4_from_a(p)); }
static HRESULT WINAPI dp4a_CreateGroup(void *p, DWORD *id, void *n, void *d, DWORD s, DWORD f) { return dp4_create_group_impl(dp4_from_a(p), id, n, d, s, f, true); }
static HRESULT WINAPI dp4a_CreatePlayer(void *p, DWORD *id, void *n, HANDLE e, void *d, DWORD s, DWORD f) { return dp4_create_player_impl(dp4_from_a(p), id, n, e, d, s, f, true); }
static HRESULT WINAPI dp4a_DelPlayerFromGroup(void *p, DWORD g, DWORD pl) { return dp4_DelPlayerFromGroup(dp4_from_a(p), g, pl); }
static HRESULT WINAPI dp4a_DestroyGroup(void *p, DWORD id) { return dp4_DestroyGroup(dp4_from_a(p), id); }
static HRESULT WINAPI dp4a_DestroyPlayer(void *p, DWORD id) { return dp4_DestroyPlayer(dp4_from_a(p), id); }
static HRESULT WINAPI dp4a_EnumGroupPlayers(void *p, DWORD g, GUID *i, void *cb, void *ctx, DWORD f) { return dp4_EnumGroupPlayers(dp4_from_a(p), g, i, cb, ctx, f); }
static HRESULT WINAPI dp4a_EnumGroups(void *p, GUID *i, void *cb, void *ctx, DWORD f) { return dp4_enum_players_or_groups_impl(dp4_from_a(p), i, cb, ctx, f, true, true); }
static HRESULT WINAPI dp4a_EnumPlayers(void *p, GUID *i, void *cb, void *ctx, DWORD f) { return dp4_enum_players_or_groups_impl(dp4_from_a(p), i, cb, ctx, f, false, true); }
static HRESULT WINAPI dp4a_EnumSessions(void *p, void *d, DWORD t, void *cb, void *ctx, DWORD f) { return dp4_enum_sessions_impl(dp4_from_a(p), d, t, cb, ctx, f, true); }
static HRESULT WINAPI dp4a_GetCaps(void *p, DPCAPS_ *c, DWORD f) { return dp4_GetCaps(dp4_from_a(p), c, f); }
static HRESULT WINAPI dp4a_GetGroupData(void *p, DWORD id, void *b, DWORD *s, DWORD f) { return dp4_GetGroupData(dp4_from_a(p), id, b, s, f); }
static HRESULT WINAPI dp4a_GetGroupName(void *p, DWORD id, void *b, DWORD *s) { return dp4_GetGroupName(dp4_from_a(p), id, b, s); }
static HRESULT WINAPI dp4a_GetMsgCount(void *p, DWORD id, DWORD *c) { return dp4_GetMsgCount(dp4_from_a(p), id, c); }
static HRESULT WINAPI dp4a_GetPlayerAddr(void *p, DWORD id, void *b, DWORD *s) { return dp4_GetPlayerAddr(dp4_from_a(p), id, b, s); }
static HRESULT WINAPI dp4a_GetPlayerCaps(void *p, DWORD id, DPCAPS_ *c, DWORD f) { return dp4_GetPlayerCaps(dp4_from_a(p), id, c, f); }
static HRESULT WINAPI dp4a_GetPlayerData(void *p, DWORD id, void *b, DWORD *s, DWORD f) { return dp4_GetPlayerData(dp4_from_a(p), id, b, s, f); }
static HRESULT WINAPI dp4a_GetPlayerName(void *p, DWORD id, void *b, DWORD *s) { return dp4_GetPlayerName(dp4_from_a(p), id, b, s); }
static HRESULT WINAPI dp4a_GetSessionDesc(void *p, void *b, DWORD *s) { return dp4_GetSessionDesc(dp4_from_a(p), b, s); }
static HRESULT WINAPI dp4a_Initialize(void *p, const GUID *g) { return dp4_Initialize(dp4_from_a(p), g); }
static HRESULT WINAPI dp4a_Open(void *p, const void *d, DWORD f) { return dp4_open_impl(dp4_from_a(p), d, f, true); }
static HRESULT WINAPI dp4a_Receive(void *p, DWORD *fr, DWORD *to, DWORD f, void *b, DWORD *s) { return dp4_Receive(dp4_from_a(p), fr, to, f, b, s); }
static HRESULT WINAPI dp4a_Send(void *p, DWORD fr, DWORD to, DWORD f, void *b, DWORD s) { return dp4_Send(dp4_from_a(p), fr, to, f, b, s); }
static HRESULT WINAPI dp4a_SetGroupData(void *p, DWORD id, void *b, DWORD s, DWORD f) { return dp4_SetGroupData(dp4_from_a(p), id, b, s, f); }
static HRESULT WINAPI dp4a_SetGroupName(void *p, DWORD id, void *n, DWORD f) { return dp4_SetGroupName(dp4_from_a(p), id, n, f); }
static HRESULT WINAPI dp4a_SetPlayerData(void *p, DWORD id, void *b, DWORD s, DWORD f) { return dp4_SetPlayerData(dp4_from_a(p), id, b, s, f); }
static HRESULT WINAPI dp4a_SetPlayerName(void *p, DWORD id, void *n, DWORD f) { return dp4_SetPlayerName(dp4_from_a(p), id, n, f); }
static HRESULT WINAPI dp4a_SetSessionDesc(void *p, const void *d, DWORD f) { return dp4_SetSessionDesc(dp4_from_a(p), d, f); }
static HRESULT WINAPI dp4a_CreateGroupInGroup(void *p, DWORD par, DWORD *id, void *n, void *d, DWORD s, DWORD f) { return dp4_CreateGroupInGroup(dp4_from_a(p), par, id, n, d, s, f); }
static HRESULT WINAPI dp4a_InitConnection(void *p, void *c, DWORD f) { return dp4_InitConnection(dp4_from_a(p), c, f); }
static HRESULT WINAPI dp4a_SecureOpen(void *p, const void *d, DWORD f, const void *s, const void *cr) { return dp4_SecureOpen(dp4_from_a(p), d, f, s, cr); }
static HRESULT WINAPI dp4a_SendEx(void *p, DWORD fr, DWORD to, DWORD f, void *b, DWORD s, DWORD pr, DWORD tm, void *ctx, DWORD *id) { return dp4_SendEx(dp4_from_a(p), fr, to, f, b, s, pr, tm, ctx, id); }

static const void *const k_dp4a_vtbl[] = {
    (const void *)dp4a_QI, (const void *)dp4a_AddRef, (const void *)dp4a_Release,
    (const void *)dp4a_AddPlayerToGroup, (const void *)dp4a_Close, (const void *)dp4a_CreateGroup,
    (const void *)dp4a_CreatePlayer, (const void *)dp4a_DelPlayerFromGroup, (const void *)dp4a_DestroyGroup,
    (const void *)dp4a_DestroyPlayer, (const void *)dp4a_EnumGroupPlayers, (const void *)dp4a_EnumGroups,
    (const void *)dp4a_EnumPlayers, (const void *)dp4a_EnumSessions, (const void *)dp4a_GetCaps,
    (const void *)dp4a_GetGroupData, (const void *)dp4a_GetGroupName, (const void *)dp4a_GetMsgCount,
    (const void *)dp4a_GetPlayerAddr, (const void *)dp4a_GetPlayerCaps, (const void *)dp4a_GetPlayerData,
    (const void *)dp4a_GetPlayerName, (const void *)dp4a_GetSessionDesc, (const void *)dp4a_Initialize,
    (const void *)dp4a_Open, (const void *)dp4a_Receive, (const void *)dp4a_Send,
    (const void *)dp4a_SetGroupData, (const void *)dp4a_SetGroupName, (const void *)dp4a_SetPlayerData,
    (const void *)dp4a_SetPlayerName, (const void *)dp4a_SetSessionDesc,
    /* IDirectPlay3A */
    (const void *)dp4_AddGroupToGroup, (const void *)dp4a_CreateGroupInGroup, (const void *)dp4_DelGroupFromGroup,
    (const void *)dp4a_EnumConnectionsA, (const void *)dp4_EnumGroupsInGroup, (const void *)dp4_GetGroupConnSettings,
    (const void *)dp4a_InitConnection, (const void *)dp4a_SecureOpen, (const void *)dp4_SendChat,
    (const void *)dp4_SetGroupConnSettings, (const void *)dp4_StartSession, (const void *)dp4_GetGroupFlags,
    (const void *)dp4_GetGroupParent, (const void *)dp4_GetPlayerAccount, (const void *)dp4_GetPlayerFlags,
    /* IDirectPlay4A */
    (const void *)dp4_GetGroupOwner, (const void *)dp4_SetGroupOwner, (const void *)dp4a_SendEx,
    (const void *)dp4_GetMsgQueue, (const void *)dp4_CancelMsg, (const void *)dp4_CancelPriority,
};

/* IDirectPlay (DP1) exact 25-method vtable per dplay.h */
static HRESULT WINAPI dp1_QI(void *p, const GUID *r, void **o) { return dp4_QI(dp4_from_dp1(p), r, o); }
static ULONG   WINAPI dp1_AddRef(void *p) { return dp4_AddRef(dp4_from_dp1(p)); }
static ULONG   WINAPI dp1_Release(void *p) { return dp4_Release(dp4_from_dp1(p)); }
static HRESULT WINAPI dp1_AddPlayerToGroup(void *p, DWORD g, DWORD pl) { return dp4_AddPlayerToGroup(dp4_from_dp1(p), g, pl); }
static HRESULT WINAPI dp1_Close(void *p) { return dp4_Close(dp4_from_dp1(p)); }
static HRESULT WINAPI dp1_CreatePlayer(void *p, DWORD *pid, char *, char *, HANDLE *phEv)
{
    if (phEv && tt_mem_writable(phEv, sizeof(HANDLE))) *phEv = nullptr;
    return dp4_CreatePlayer(dp4_from_dp1(p), pid, nullptr, nullptr, nullptr, 0, 0);
}
static HRESULT WINAPI dp1_CreateGroup(void *p, DWORD *pid, char *, char *)
{
    return dp4_CreateGroup(dp4_from_dp1(p), pid, nullptr, nullptr, 0, 0);
}
static HRESULT WINAPI dp1_DelPlayerFromGroup(void *p, DWORD g, DWORD pl) { return dp4_DelPlayerFromGroup(dp4_from_dp1(p), g, pl); }
static HRESULT WINAPI dp1_DestroyPlayer(void *p, DWORD id) { return dp4_DestroyPlayer(dp4_from_dp1(p), id); }
static HRESULT WINAPI dp1_DestroyGroup(void *p, DWORD id) { return dp4_DestroyGroup(dp4_from_dp1(p), id); }
static HRESULT WINAPI dp1_EnableNewPlayers(void *, BOOL) { return DP_OK_; }
static HRESULT WINAPI dp1_EnumGroupPlayers(void *, DWORD, void *, void *, DWORD) { return DP_OK_; }
static HRESULT WINAPI dp1_EnumGroups(void *, DWORD, void *, void *, DWORD) { return DP_OK_; }
static HRESULT WINAPI dp1_EnumPlayers(void *, DWORD, void *, void *, DWORD) { return DP_OK_; }
static HRESULT WINAPI dp1_EnumSessions(void *, void *, DWORD, void *, void *, DWORD) { return DP_OK_; }
static HRESULT WINAPI dp1_GetCaps(void *p, DPCAPS_ *c) { return dp4_GetCaps(dp4_from_dp1(p), c, 0); }
static HRESULT WINAPI dp1_GetMessageCount(void *p, DWORD id, DWORD *c) { return dp4_GetMsgCount(dp4_from_dp1(p), id, c); }
static HRESULT WINAPI dp1_GetPlayerCaps(void *p, DWORD id, DPCAPS_ *c) { return dp4_GetPlayerCaps(dp4_from_dp1(p), id, c, 0); }
static HRESULT WINAPI dp1_GetPlayerName(void *p, DWORD id, char *, DWORD *pf, char *, DWORD *pl)
{
    if (pf && tt_mem_writable(pf, 4)) *pf = 0;
    if (pl && tt_mem_writable(pl, 4)) *pl = 0;
    return dp4_GetPlayerName(dp4_from_dp1(p), id, nullptr, nullptr);
}
static HRESULT WINAPI dp1_Initialize(void *p, const GUID *g) { return dp4_Initialize(dp4_from_dp1(p), g); }
static HRESULT WINAPI dp1_Open(void *p, const void *d)
{
    DP4Obj *s = dp4_from_dp1(p);
    if (!d || !tt_mem_readable(d, 4)) return E_INVALIDARG;
    DWORD sz = 0; memcpy(&sz, d, 4);
    if (sz < 4 || sz > 4096 || !tt_mem_readable(d, sz)) return E_INVALIDARG;
    std::lock_guard<std::mutex> l(s->mtx);
    if (!s->initialized) return DPERR_UNINITIALIZED_;
    s->session_desc.assign((const BYTE *)d, (const BYTE *)d + sz);
    s->session_open = true;
    return DP_OK_;
}
static HRESULT WINAPI dp1_Receive(void *p, DWORD *fr, DWORD *to, DWORD f, void *b, DWORD *s) { return dp4_Receive(dp4_from_dp1(p), fr, to, f, b, s); }
static HRESULT WINAPI dp1_SaveSession(void *, char *) { return E_NOTIMPL; }
static HRESULT WINAPI dp1_Send(void *p, DWORD fr, DWORD to, DWORD f, void *b, DWORD s) { return dp4_Send(dp4_from_dp1(p), fr, to, f, b, s); }
static HRESULT WINAPI dp1_SetPlayerName(void *p, DWORD id, char *, char *) { return dp4_SetPlayerName(dp4_from_dp1(p), id, nullptr, 0); }

static const void *const k_dp1_vtbl[] = {
    (const void *)dp1_QI, (const void *)dp1_AddRef, (const void *)dp1_Release,
    (const void *)dp1_AddPlayerToGroup, (const void *)dp1_Close, (const void *)dp1_CreatePlayer,
    (const void *)dp1_CreateGroup, (const void *)dp1_DelPlayerFromGroup, (const void *)dp1_DestroyPlayer,
    (const void *)dp1_DestroyGroup, (const void *)dp1_EnableNewPlayers, (const void *)dp1_EnumGroupPlayers,
    (const void *)dp1_EnumGroups, (const void *)dp1_EnumPlayers, (const void *)dp1_EnumSessions,
    (const void *)dp1_GetCaps, (const void *)dp1_GetMessageCount, (const void *)dp1_GetPlayerCaps,
    (const void *)dp1_GetPlayerName, (const void *)dp1_Initialize, (const void *)dp1_Open,
    (const void *)dp1_Receive, (const void *)dp1_SaveSession, (const void *)dp1_Send,
    (const void *)dp1_SetPlayerName,
};

static DP4Obj *dp4_create_obj()
{
    auto *o = new (std::nothrow) DP4Obj();
    if (!o) return nullptr;
    o->vtbl = k_dp4_vtbl;
    o->iface_a = { k_dp4a_vtbl, o };
    o->iface_dp1 = { k_dp1_vtbl, o };
    return o;
}

struct DPLobbyObj {
    const void *const *vtbl;
    std::atomic<LONG>  ref{ 1 };
    bool               unicode = true;
};

static HRESULT WINAPI dpl_QI(DPLobbyObj *self, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    if (guid_eq(*riid, IID_IUnknown_) ||
        guid_eq(*riid, IID_IDirectPlayLobby_) || guid_eq(*riid, IID_IDirectPlayLobbyA_) ||
        guid_eq(*riid, IID_IDirectPlayLobby2_) || guid_eq(*riid, IID_IDirectPlayLobby2A_) ||
        guid_eq(*riid, IID_IDirectPlayLobby3_) || guid_eq(*riid, IID_IDirectPlayLobby3A_)) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dpl_AddRef(DPLobbyObj *self) { return (ULONG)self->ref.fetch_add(1, std::memory_order_relaxed) + 1; }
static ULONG WINAPI dpl_Release(DPLobbyObj *self) { LONG r = self->ref.fetch_sub(1, std::memory_order_acq_rel) - 1; if (r == 0) delete self; return (ULONG)r; }
static HRESULT WINAPI dpl_Connect(DPLobbyObj *, DWORD, void **pp, void *) { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return DPERR_NOTLOBBIED_; }
static HRESULT WINAPI dpl_CreateAddress(DPLobbyObj *, const GUID *sp, const GUID *dt, const void *data, DWORD dsz, void *addr, DWORD *psz)
{
    if (!sp || !dt || !psz || !tt_mem_readable(sp, sizeof(GUID)) || !tt_mem_readable(dt, sizeof(GUID)) || !tt_mem_writable(psz, 4))
        return E_POINTER;
    if (dsz > 0x100000u) return E_INVALIDARG;
    if (dsz > 0 && (!data || !tt_mem_readable(data, dsz))) return E_POINTER;
    /* Two DPADDRESS chunks: SP GUID (20 + 16) + data (20 + dsz) */
    uint64_t need = 20ull + 16ull + 20ull + (uint64_t)dsz;
    if (need > 0x100000ull) return E_INVALIDARG;
    DWORD have = *psz;
    *psz = (DWORD)need;
    if (!addr || have < need) return DPERR_BUFFERTOOSMALL_;
    if (!tt_mem_writable(addr, (size_t)need)) return E_POINTER;
    BYTE *p = (BYTE *)addr;
    static const GUID DPAID_ServiceProvider = { 0x07d916c0, 0xe0af, 0x11cf, { 0x9c,0x4e,0x00,0xa0,0xc9,0x05,0x42,0x5e } };
    DWORD s1 = 16;
    memcpy(p, &DPAID_ServiceProvider, 16); p += 16;
    memcpy(p, &s1, 4); p += 4;
    memcpy(p, sp, 16); p += 16;
    memcpy(p, dt, 16); p += 16;
    memcpy(p, &dsz, 4); p += 4;
    if (dsz > 0) memcpy(p, data, dsz);
    return DP_OK_;
}
static HRESULT WINAPI dpl_EnumAddress(DPLobbyObj *, void *cb, const void *addr, DWORD sz, void *ctx)
{
    if (!cb || !addr || (sz > 0 && !tt_mem_readable(addr, sz))) return E_INVALIDARG;
    typedef BOOL (WINAPI *EnumAddrCb)(const GUID *, DWORD, const void *, void *);
    const BYTE *p = (const BYTE *)addr;
    size_t off = 0;
    while ((size_t)sz - off >= 20u) {
        GUID g = {}; DWORD dsz = 0;
        memcpy(&g, p + off, 16);
        memcpy(&dsz, p + off + 16, 4);
        off += 20;
        if (dsz > (size_t)sz - off) break;
        if (!((EnumAddrCb)cb)(&g, dsz, p + off, ctx)) break;
        off += dsz;
    }
    return DP_OK_;
}
static HRESULT WINAPI dpl_EnumAddrTypes(DPLobbyObj *, void *, const GUID *, void *, DWORD) { return DP_OK_; }
static HRESULT WINAPI dpl_EnumLocalApps(DPLobbyObj *, void *, void *, DWORD) { return DP_OK_; }
static HRESULT WINAPI dpl_GetConnSettings(DPLobbyObj *, DWORD, void *, DWORD *p) { if (p && tt_mem_writable(p, 4)) *p = 0; return DPERR_NOTLOBBIED_; }
static HRESULT WINAPI dpl_ReceiveLobbyMsg(DPLobbyObj *, DWORD, DWORD, DWORD *, void *, DWORD *p) { if (p && tt_mem_writable(p, 4)) *p = 0; return DPERR_NOMESSAGES_; }
static HRESULT WINAPI dpl_RunApplication(DPLobbyObj *, DWORD, DWORD *, void *, HANDLE) { return E_NOTIMPL; }
static HRESULT WINAPI dpl_SendLobbyMsg(DPLobbyObj *, DWORD, DWORD, void *, DWORD) { return DPERR_NOTLOBBIED_; }
static HRESULT WINAPI dpl_SetConnSettings(DPLobbyObj *, DWORD, DWORD, void *) { return DPERR_NOTLOBBIED_; }
static HRESULT WINAPI dpl_SetLobbyMsgEvent(DPLobbyObj *, DWORD, DWORD, HANDLE) { return DPERR_NOTLOBBIED_; }
static HRESULT WINAPI dpl_CreateCompoundAddr(DPLobbyObj *, const void *elems_raw, DWORD count, void *addr, DWORD *psz)
{
    if (!psz || !tt_mem_writable(psz, sizeof(DWORD))) return E_INVALIDARG;
    if (!elems_raw || count == 0 || count > 256u) return E_INVALIDARG;
    struct DPCOMPOUNDADDRESSELEMENT_ { GUID guidDataType; DWORD dwDataSize; void *lpData; };
    size_t elem_bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(DPCOMPOUNDADDRESSELEMENT_), &elem_bytes))
        return E_INVALIDARG;
    if (!tt_mem_readable(elems_raw, elem_bytes)) return E_INVALIDARG;
    std::vector<DPCOMPOUNDADDRESSELEMENT_> elems(count);
    memcpy(elems.data(), elems_raw, elem_bytes);
    uint64_t need = 24ull; /* DPAID_TotalSize chunk (16 + 4 + 4) */
    for (DWORD i = 0; i < count; ++i) {
        if (elems[i].dwDataSize > 0x100000u) return E_INVALIDARG;
        if (elems[i].dwDataSize > 0 && (!elems[i].lpData || !tt_mem_readable(elems[i].lpData, elems[i].dwDataSize)))
            return E_INVALIDARG;
        need += 20ull + (uint64_t)elems[i].dwDataSize;
        if (need > 0x100000ull) return E_INVALIDARG;
    }
    DWORD have = *psz;
    *psz = (DWORD)need;
    if (!addr || have < (DWORD)need) return DPERR_BUFFERTOOSMALL_;
    if (!tt_mem_writable(addr, (size_t)need)) return E_INVALIDARG;
    BYTE *p = (BYTE *)addr;
    DWORD sz4 = 4, total = (DWORD)need;
    memcpy(p, &DPAID_TotalSize_, 16); p += 16;
    memcpy(p, &sz4, 4);               p += 4;
    memcpy(p, &total, 4);             p += 4;
    for (DWORD i = 0; i < count; ++i) {
        memcpy(p, &elems[i].guidDataType, 16); p += 16;
        memcpy(p, &elems[i].dwDataSize, 4);    p += 4;
        if (elems[i].dwDataSize > 0) {
            memcpy(p, elems[i].lpData, elems[i].dwDataSize);
            p += elems[i].dwDataSize;
        }
    }
    return DP_OK_;
}
static HRESULT WINAPI dpl_ConnectEx(DPLobbyObj *, DWORD, const GUID *, void **pp, void *) { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return DPERR_NOTLOBBIED_; }
static HRESULT WINAPI dpl_RegApp(DPLobbyObj *, DWORD, void *) { return DP_OK_; }
static HRESULT WINAPI dpl_UnregApp(DPLobbyObj *, DWORD, const GUID *) { return DP_OK_; }
static HRESULT WINAPI dpl_WaitConnSettings(DPLobbyObj *, DWORD) { return DPERR_NOTLOBBIED_; }

static const void *const k_dpl_vtbl[] = {
    (const void *)dpl_QI, (const void *)dpl_AddRef, (const void *)dpl_Release,
    (const void *)dpl_Connect, (const void *)dpl_CreateAddress, (const void *)dpl_EnumAddress,
    (const void *)dpl_EnumAddrTypes, (const void *)dpl_EnumLocalApps, (const void *)dpl_GetConnSettings,
    (const void *)dpl_ReceiveLobbyMsg, (const void *)dpl_RunApplication, (const void *)dpl_SendLobbyMsg,
    (const void *)dpl_SetConnSettings, (const void *)dpl_SetLobbyMsgEvent,
    (const void *)dpl_CreateCompoundAddr,
    (const void *)dpl_ConnectEx, (const void *)dpl_RegApp, (const void *)dpl_UnregApp, (const void *)dpl_WaitConnSettings,
};

/* ================================================================== IDirectPlayNATHelp (dpnhpast / dpnhupnp) */

struct DPNHCAPS_ {
    DWORD dwSize, dwFlags, dwNumRegisteredPorts, dwMinLeaseTimeRemaining, dwRecommendedGetCapsInterval;
};

struct DPNHPortReg {
    DWORD_PTR handle = 0;
    std::vector<BYTE> addrs; /* raw SOCKADDR array (16 bytes each) */
    DWORD count = 0;
    DWORD lease_ms = 0;
    DWORD flags = 0;
};

struct NATHelpObj {
    const void *const *vtbl;
    std::atomic<LONG>  ref{ 1 };
    std::mutex         mtx;
    bool               initialized = false;
    std::map<DWORD_PTR, DPNHPortReg> regs;
    DWORD_PTR          next_reg = 1;
};

static HRESULT WINAPI dpnh_QI(NATHelpObj *self, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    if (guid_eq(*riid, IID_IUnknown_) || guid_eq(*riid, IID_IDirectPlayNATHelp_)) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dpnh_AddRef(NATHelpObj *s) { return (ULONG)s->ref.fetch_add(1, std::memory_order_relaxed) + 1; }
static ULONG WINAPI dpnh_Release(NATHelpObj *s) { LONG r = s->ref.fetch_sub(1, std::memory_order_acq_rel) - 1; if (r == 0) delete s; return (ULONG)r; }
static HRESULT WINAPI dpnh_Initialize(NATHelpObj *s, DWORD)
{
    std::lock_guard<std::mutex> l(s->mtx);
    if (s->initialized) return DPNHERR_ALREADYINITIALIZED_;
    s->initialized = true;
    return DPNH_OK_;
}
static HRESULT WINAPI dpnh_Close(NATHelpObj *s, DWORD)
{
    std::lock_guard<std::mutex> l(s->mtx);
    if (!s->initialized) return DPNHERR_NOTINITIALIZED_;
    s->initialized = false;
    s->regs.clear();
    return DPNH_OK_;
}
static HRESULT WINAPI dpnh_GetCaps(NATHelpObj *s, DPNHCAPS_ *pcaps, DWORD)
{
    if (!pcaps || !tt_mem_writable(pcaps, sizeof(DPNHCAPS_))) return E_POINTER;
    DPNHCAPS_ caps = {};
    memcpy(&caps, pcaps, sizeof(caps));
    std::lock_guard<std::mutex> l(s->mtx);
    if (!s->initialized) return DPNHERR_NOTINITIALIZED_;
    if (caps.dwSize < sizeof(DPNHCAPS_)) return E_INVALIDARG;
    caps.dwFlags = 0;
    caps.dwNumRegisteredPorts = (DWORD)s->regs.size();
    caps.dwMinLeaseTimeRemaining = s->regs.empty() ? 0u : 60000u;
    caps.dwRecommendedGetCapsInterval = 60000u;
    memcpy(pcaps, &caps, sizeof(caps));
    return DPNH_OK_;
}
static HRESULT WINAPI dpnh_RegisterPorts(NATHelpObj *s, const void *sa, DWORD sa_sz, DWORD num_addr,
                                         DWORD lease_ms, DWORD_PTR *pHandle, DWORD flags)
{
    if (!sa || !pHandle || sa_sz == 0 || num_addr == 0 || !tt_mem_writable(pHandle, sizeof(DWORD_PTR)))
        return E_INVALIDARG;
    uint64_t total = 0;
    if (!tt::checked_mul((uint64_t)sa_sz, (uint64_t)num_addr, &total) || total > 65536ull || !tt_mem_readable(sa, (size_t)total))
        return E_INVALIDARG;
    std::lock_guard<std::mutex> l(s->mtx);
    if (!s->initialized) return DPNHERR_NOTINITIALIZED_;
    DWORD_PTR h = s->next_reg++;
    DPNHPortReg r = {};
    r.handle = h;
    r.addrs.assign((const BYTE *)sa, (const BYTE *)sa + (size_t)total);
    r.count = num_addr;
    r.lease_ms = lease_ms ? lease_ms : 60000u;
    r.flags = flags;
    s->regs[h] = std::move(r);
    *pHandle = h;
    return DPNH_OK_;
}
static HRESULT WINAPI dpnh_GetRegisteredAddresses(NATHelpObj *s, DWORD_PTR h, void *out, DWORD *pOutSz,
                                                  DWORD *pAddrType, DWORD *pLease, DWORD)
{
    if (!pOutSz || !tt_mem_writable(pOutSz, 4)) return E_POINTER;
    std::lock_guard<std::mutex> l(s->mtx);
    if (!s->initialized) return DPNHERR_NOTINITIALIZED_;
    auto it = s->regs.find(h);
    if (it == s->regs.end()) return E_INVALIDARG;
    DWORD need = (DWORD)it->second.addrs.size(), have = *pOutSz;
    *pOutSz = need;
    if (!out || have < need) return DPNHERR_BUFFERTOOSMALL_;
    if (!tt_mem_writable(out, need)) return E_POINTER;
    memcpy(out, it->second.addrs.data(), need);
    if (pAddrType && tt_mem_writable(pAddrType, 4)) *pAddrType = 0;
    if (pLease && tt_mem_writable(pLease, 4)) *pLease = it->second.lease_ms;
    return DPNH_OK_;
}
static HRESULT WINAPI dpnh_DeregisterPorts(NATHelpObj *s, DWORD_PTR h, DWORD)
{
    std::lock_guard<std::mutex> l(s->mtx);
    if (!s->initialized) return DPNHERR_NOTINITIALIZED_;
    return s->regs.erase(h) ? DPNH_OK_ : E_INVALIDARG;
}
static HRESULT WINAPI dpnh_QueryAddress(NATHelpObj *s, const void *src, const void *q, void *resp, DWORD resp_sz, DWORD)
{
    if (!src || !q || !resp || resp_sz < 16 || !tt_mem_readable(src, 16) || !tt_mem_readable(q, 16) || !tt_mem_writable(resp, resp_sz))
        return E_INVALIDARG;
    std::lock_guard<std::mutex> l(s->mtx);
    if (!s->initialized) return DPNHERR_NOTINITIALIZED_;
    memcpy(resp, q, std::min<DWORD>(resp_sz, 16));
    return DPNH_OK_;
}
static HRESULT WINAPI dpnh_SetAlertEvent(NATHelpObj *s, HANDLE, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPNH_OK_ : DPNHERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpnh_SetAlertIOCP(NATHelpObj *s, HANDLE, DWORD_PTR, DWORD, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DPNH_OK_ : DPNHERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpnh_ExtendLease(NATHelpObj *s, DWORD_PTR h, DWORD lease_ms, DWORD)
{
    std::lock_guard<std::mutex> l(s->mtx);
    if (!s->initialized) return DPNHERR_NOTINITIALIZED_;
    auto it = s->regs.find(h);
    if (it == s->regs.end()) return E_INVALIDARG;
    it->second.lease_ms = lease_ms;
    return DPNH_OK_;
}

static const void *const k_dpnh_vtbl[] = {
    (const void *)dpnh_QI, (const void *)dpnh_AddRef, (const void *)dpnh_Release,
    (const void *)dpnh_Initialize, (const void *)dpnh_Close, (const void *)dpnh_GetCaps,
    (const void *)dpnh_RegisterPorts, (const void *)dpnh_GetRegisteredAddresses, (const void *)dpnh_DeregisterPorts,
    (const void *)dpnh_QueryAddress, (const void *)dpnh_SetAlertEvent, (const void *)dpnh_SetAlertIOCP,
    (const void *)dpnh_ExtendLease,
};

/* ================================================================== DirectPlay Voice (dpvoice.dll) */

struct DVCAPS_ { DWORD dwSize; DWORD dwFlags; };
struct DVCOMPRESSIONINFO_ {
    DWORD  dwSize;
    GUID   guidType;
    WCHAR *lpszName;
    WCHAR *lpszDescription;
    DWORD  dwFlags;
    DWORD  dwMaxBitsPerSecond;
};

enum class DPVKind { Client, Server, Test };

struct DPVObj {
    const void *const *vtbl;
    std::atomic<LONG>  ref{ 1 };
    DPVKind            kind = DPVKind::Client;
    std::mutex         mtx;
    bool               initialized = false;
};

static HRESULT WINAPI dpv_QI(DPVObj *self, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    const GUID &want = (self->kind == DPVKind::Client) ? IID_IDirectPlayVoiceClient_
                     : (self->kind == DPVKind::Server) ? IID_IDirectPlayVoiceServer_ : IID_IDirectPlayVoiceTest_;
    if (guid_eq(*riid, IID_IUnknown_) || guid_eq(*riid, want)) {
        self->ref.fetch_add(1, std::memory_order_relaxed);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dpv_AddRef(DPVObj *s) { return (ULONG)s->ref.fetch_add(1, std::memory_order_relaxed) + 1; }
static ULONG WINAPI dpv_Release(DPVObj *s) { LONG r = s->ref.fetch_sub(1, std::memory_order_acq_rel) - 1; if (r == 0) delete s; return (ULONG)r; }
static HRESULT WINAPI dpv_Initialize(DPVObj *s, void *, void *, void *, DWORD *, DWORD) { std::lock_guard<std::mutex> l(s->mtx); s->initialized = true; return DV_OK_; }
static HRESULT WINAPI dpv_Connect(DPVObj *s, void *, void *, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DV_OK_ : DVERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpv_Disconnect(DPVObj *s, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DV_OK_ : DVERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpv_StartSession(DPVObj *s, void *, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DV_OK_ : DVERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpv_StopSession(DPVObj *s, DWORD) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DV_OK_ : DVERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpv_GetSessionDesc(DPVObj *s, void *) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DV_OK_ : DVERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpv_SetSessionDesc(DPVObj *s, void *) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DV_OK_ : DVERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpv_GetClientCfg(DPVObj *s, void *) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DV_OK_ : DVERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpv_SetClientCfg(DPVObj *s, void *) { std::lock_guard<std::mutex> l(s->mtx); return s->initialized ? DV_OK_ : DVERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpv_GetCaps(DPVObj *, DVCAPS_ *pcaps)
{
    if (!pcaps || !tt_mem_writable(pcaps, sizeof(DVCAPS_))) return E_POINTER;
    DVCAPS_ caps = {};
    memcpy(&caps, pcaps, sizeof(caps));
    if (caps.dwSize < sizeof(DVCAPS_)) return E_INVALIDARG;
    caps.dwFlags = 0;
    memcpy(pcaps, &caps, sizeof(caps));
    return DV_OK_;
}
static HRESULT WINAPI dpv_GetCompTypes(DPVObj *, void *buf, DWORD *pcb, DWORD *pcElems, DWORD)
{
    if (!pcb || !pcElems || !tt_mem_writable(pcb, 4) || !tt_mem_writable(pcElems, 4)) return E_POINTER;
    static const char16_t n0[] = u"PCM Uncompressed", n1[] = u"MS-ADPCM", n2[] = u"GSM 6.10";
    DWORD strs = (DWORD)(sizeof(n0) + sizeof(n1) + sizeof(n2));
    DWORD need = 3u * (DWORD)sizeof(DVCOMPRESSIONINFO_) + strs;
    DWORD have = *pcb;
    *pcb = need;
    *pcElems = 3;
    if (!buf || have < need) return DVERR_BUFFERTOOSMALL_;
    if (!tt_mem_writable(buf, need)) return E_POINTER;
    BYTE *sp = (BYTE *)buf + 3u * sizeof(DVCOMPRESSIONINFO_);
    const GUID *gs[3] = { &DPVCTGUID_NONE_, &DPVCTGUID_ADPCM_, &DPVCTGUID_GSM_ };
    const char16_t *ns[3] = { n0, n1, n2 };
    const size_t nsz[3] = { sizeof(n0), sizeof(n1), sizeof(n2) };
    const DWORD bps[3] = { 64000, 32800, 13000 };
    for (int i = 0; i < 3; i++) {
        memcpy(sp, ns[i], nsz[i]);
        DVCOMPRESSIONINFO_ info = {};
        info.dwSize = sizeof(DVCOMPRESSIONINFO_);
        info.guidType = *gs[i];
        info.lpszName = (WCHAR *)sp;
        info.lpszDescription = (WCHAR *)sp;
        info.dwFlags = 0;
        info.dwMaxBitsPerSecond = bps[i];
        memcpy((BYTE *)buf + (size_t)i * sizeof(DVCOMPRESSIONINFO_), &info, sizeof(info));
        sp += nsz[i];
    }
    return DV_OK_;
}
static HRESULT WINAPI dpv_SetTargetsCli(DPVObj *, DWORD *, DWORD, DWORD) { return DV_OK_; }
static HRESULT WINAPI dpv_GetTargetsCli(DPVObj *, DWORD *, DWORD *p, DWORD) { if (p && tt_mem_writable(p, 4)) *p = 0; return DV_OK_; }
static HRESULT WINAPI dpv_SetTargetsSrv(DPVObj *, DWORD, DWORD *, DWORD, DWORD) { return DV_OK_; }
static HRESULT WINAPI dpv_GetTargetsSrv(DPVObj *, DWORD, DWORD *, DWORD *p, DWORD) { if (p && tt_mem_writable(p, 4)) *p = 0; return DV_OK_; }
static HRESULT WINAPI dpv_Create3DBuf(DPVObj *, DWORD, void *, DWORD, DWORD, void **pp) { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
static HRESULT WINAPI dpv_Delete3DBuf(DPVObj *, DWORD, void **) { return E_NOTIMPL; }
static HRESULT WINAPI dpv_SetNotifyMask(DPVObj *, DWORD *, DWORD) { return DV_OK_; }
static HRESULT WINAPI dpv_GetSoundDevCfg(DPVObj *, void *, DWORD *p) { if (p && tt_mem_writable(p, 4)) *p = 0; return DVERR_NOTINITIALIZED_; }
static HRESULT WINAPI dpv_CheckAudioSetup(DPVObj *, const GUID *, const GUID *, HANDLE, DWORD) { return DV_FULLDUPLEX_; }

static const void *const k_dpvcli_vtbl[] = {
    (const void *)dpv_QI, (const void *)dpv_AddRef, (const void *)dpv_Release,
    (const void *)dpv_Initialize, (const void *)dpv_Connect, (const void *)dpv_Disconnect,
    (const void *)dpv_GetSessionDesc, (const void *)dpv_GetClientCfg, (const void *)dpv_SetClientCfg,
    (const void *)dpv_GetCaps, (const void *)dpv_GetCompTypes, (const void *)dpv_SetTargetsCli,
    (const void *)dpv_GetTargetsCli, (const void *)dpv_Create3DBuf, (const void *)dpv_Delete3DBuf,
    (const void *)dpv_SetNotifyMask, (const void *)dpv_GetSoundDevCfg,
};
static const void *const k_dpvsrv_vtbl[] = {
    (const void *)dpv_QI, (const void *)dpv_AddRef, (const void *)dpv_Release,
    (const void *)dpv_Initialize, (const void *)dpv_StartSession, (const void *)dpv_StopSession,
    (const void *)dpv_GetSessionDesc, (const void *)dpv_SetSessionDesc, (const void *)dpv_GetCaps,
    (const void *)dpv_GetCompTypes, (const void *)dpv_SetTargetsSrv, (const void *)dpv_GetTargetsSrv,
    (const void *)dpv_SetNotifyMask,
};
static const void *const k_dpvtest_vtbl[] = {
    (const void *)dpv_QI, (const void *)dpv_AddRef, (const void *)dpv_Release,
    (const void *)dpv_CheckAudioSetup,
};

/* ================================================================== Generic COM Class Factory */

struct DPClassFactory {
    const void *const *vtbl;
    std::atomic<LONG>  ref{ 1 };
    GUID               clsid;
};

static HRESULT dp_create_by_guid(const GUID &id, const GUID &riid, void **ppv);

static HRESULT WINAPI dpcf_QI(DPClassFactory *s, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    if (guid_eq(*riid, IID_IUnknown_) || guid_eq(*riid, IID_IClassFactory_)) {
        s->ref.fetch_add(1, std::memory_order_relaxed);
        *ppv = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dpcf_AddRef(DPClassFactory *s) { return (ULONG)s->ref.fetch_add(1, std::memory_order_relaxed) + 1; }
static ULONG WINAPI dpcf_Release(DPClassFactory *s) { LONG r = s->ref.fetch_sub(1, std::memory_order_acq_rel) - 1; if (r == 0) delete s; return (ULONG)r; }
static HRESULT WINAPI dpcf_CreateInstance(DPClassFactory *s, void *pOuter, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (pOuter) return CLASS_E_NOAGGREGATION;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    return dp_create_by_guid(s->clsid, *riid, ppv);
}
static HRESULT WINAPI dpcf_LockServer(DPClassFactory *, BOOL) { return S_OK; }

static const void *const k_dpcf_vtbl[] = {
    (const void *)dpcf_QI, (const void *)dpcf_AddRef, (const void *)dpcf_Release,
    (const void *)dpcf_CreateInstance, (const void *)dpcf_LockServer,
};

static HRESULT dp_create_by_guid(const GUID &id, const GUID &riid, void **ppv)
{
    *ppv = nullptr;
    if (guid_eq(id, CLSID_DirectPlay_) || guid_eq(id, IID_IDirectPlay_) ||
        guid_eq(id, IID_IDirectPlay2_) || guid_eq(id, IID_IDirectPlay2A_) ||
        guid_eq(id, IID_IDirectPlay3_) || guid_eq(id, IID_IDirectPlay3A_) ||
        guid_eq(id, IID_IDirectPlay4_) || guid_eq(id, IID_IDirectPlay4A_)) {
        DP4Obj *o = dp4_create_obj();
        if (!o) return E_OUTOFMEMORY;
        HRESULT hr = dp4_QI(o, &riid, ppv);
        dp4_Release(o);
        return hr;
    }
    if (guid_eq(id, CLSID_DirectPlayLobby_) || guid_eq(id, IID_IDirectPlayLobby_) ||
        guid_eq(id, IID_IDirectPlayLobbyA_) || guid_eq(id, IID_IDirectPlayLobby2_) ||
        guid_eq(id, IID_IDirectPlayLobby2A_) || guid_eq(id, IID_IDirectPlayLobby3_) ||
        guid_eq(id, IID_IDirectPlayLobby3A_)) {
        auto *o = new (std::nothrow) DPLobbyObj();
        if (!o) return E_OUTOFMEMORY;
        o->vtbl = k_dpl_vtbl;
        HRESULT hr = dpl_QI(o, &riid, ppv);
        dpl_Release(o);
        return hr;
    }
    if (guid_eq(id, CLSID_DirectPlay8Address_) || guid_eq(id, IID_IDirectPlay8Address_) || guid_eq(id, IID_IDirectPlay8AddressIP_)) {
        DP8AddressObj *o = dp8addr_create_obj();
        if (!o) return E_OUTOFMEMORY;
        HRESULT hr = dp8addr_QI(o, &riid, ppv);
        dp8addr_Release(o);
        return hr;
    }
    if (guid_eq(id, CLSID_DirectPlay8Peer_) || guid_eq(id, IID_IDirectPlay8Peer_) ||
        guid_eq(id, CLSID_DirectPlay8Client_) || guid_eq(id, IID_IDirectPlay8Client_) ||
        guid_eq(id, CLSID_DirectPlay8Server_) || guid_eq(id, IID_IDirectPlay8Server_)) {
        auto *o = new (std::nothrow) DP8NetObj();
        if (!o) return E_OUTOFMEMORY;
        if (guid_eq(id, CLSID_DirectPlay8Client_) || guid_eq(id, IID_IDirectPlay8Client_)) {
            o->role = DP8Role::Client; o->vtbl = k_dp8client_vtbl;
        } else if (guid_eq(id, CLSID_DirectPlay8Server_) || guid_eq(id, IID_IDirectPlay8Server_)) {
            o->role = DP8Role::Server; o->vtbl = k_dp8server_vtbl;
        } else {
            o->role = DP8Role::Peer; o->vtbl = k_dp8peer_vtbl;
        }
        HRESULT hr = dp8net_QI(o, &riid, ppv);
        dp8net_Release(o);
        return hr;
    }
    if (guid_eq(id, CLSID_DirectPlay8LobbiedApplication_) || guid_eq(id, IID_IDirectPlay8LobbiedApplication_) ||
        guid_eq(id, CLSID_DirectPlay8LobbyClient_) || guid_eq(id, IID_IDirectPlay8LobbyClient_)) {
        auto *o = new (std::nothrow) DP8LobbyObj();
        if (!o) return E_OUTOFMEMORY;
        o->is_client = (guid_eq(id, CLSID_DirectPlay8LobbyClient_) || guid_eq(id, IID_IDirectPlay8LobbyClient_));
        o->vtbl = o->is_client ? k_dp8lobcli_vtbl : k_dp8lobapp_vtbl;
        HRESULT hr = dp8lob_QI(o, &riid, ppv);
        dp8lob_Release(o);
        return hr;
    }
    if (guid_eq(id, CLSID_DirectPlayNATHelpPAST_) || guid_eq(id, CLSID_DirectPlayNATHelpUPnP_) || guid_eq(id, IID_IDirectPlayNATHelp_)) {
        auto *o = new (std::nothrow) NATHelpObj();
        if (!o) return E_OUTOFMEMORY;
        o->vtbl = k_dpnh_vtbl;
        HRESULT hr = dpnh_QI(o, &riid, ppv);
        dpnh_Release(o);
        return hr;
    }
    if (guid_eq(id, CLSID_DirectPlayVoiceClient_) || guid_eq(id, IID_IDirectPlayVoiceClient_) ||
        guid_eq(id, CLSID_DirectPlayVoiceServer_) || guid_eq(id, IID_IDirectPlayVoiceServer_) ||
        guid_eq(id, CLSID_DirectPlayVoiceTest_)   || guid_eq(id, IID_IDirectPlayVoiceTest_)) {
        auto *o = new (std::nothrow) DPVObj();
        if (!o) return E_OUTOFMEMORY;
        if (guid_eq(id, CLSID_DirectPlayVoiceServer_) || guid_eq(id, IID_IDirectPlayVoiceServer_)) {
            o->kind = DPVKind::Server; o->vtbl = k_dpvsrv_vtbl;
        } else if (guid_eq(id, CLSID_DirectPlayVoiceTest_) || guid_eq(id, IID_IDirectPlayVoiceTest_)) {
            o->kind = DPVKind::Test; o->vtbl = k_dpvtest_vtbl;
        } else {
            o->kind = DPVKind::Client; o->vtbl = k_dpvcli_vtbl;
        }
        HRESULT hr = dpv_QI(o, &riid, ppv);
        dpv_Release(o);
        return hr;
    }
    return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
}

enum class DPDllKind { DPlayX, DPNet, DPNhPast, DPNhUpnp, DPVoice };

static bool dp_clsid_in_dll(DPDllKind dll, const GUID &clsid)
{
    switch (dll) {
    case DPDllKind::DPlayX:
        return guid_eq(clsid, CLSID_DirectPlay_) || guid_eq(clsid, CLSID_DirectPlayLobby_);
    case DPDllKind::DPNet:
        return guid_eq(clsid, CLSID_DirectPlay8Peer_) || guid_eq(clsid, CLSID_DirectPlay8Client_) ||
               guid_eq(clsid, CLSID_DirectPlay8Server_) || guid_eq(clsid, CLSID_DirectPlay8Address_) ||
               guid_eq(clsid, CLSID_DirectPlay8LobbiedApplication_) || guid_eq(clsid, CLSID_DirectPlay8LobbyClient_) ||
               guid_eq(clsid, CLSID_DirectPlay8ThreadPool_);
    case DPDllKind::DPNhPast:
        return guid_eq(clsid, CLSID_DirectPlayNATHelpPAST_);
    case DPDllKind::DPNhUpnp:
        return guid_eq(clsid, CLSID_DirectPlayNATHelpUPnP_);
    case DPDllKind::DPVoice:
        return guid_eq(clsid, CLSID_DirectPlayVoiceClient_) || guid_eq(clsid, CLSID_DirectPlayVoiceServer_) ||
               guid_eq(clsid, CLSID_DirectPlayVoiceTest_);
    }
    return false;
}

static HRESULT dp_get_class_object(DPDllKind dll, const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    if (!dp_clsid_in_dll(dll, *rclsid)) return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
    if (dll == DPDllKind::DPNet && guid_eq(*rclsid, CLSID_DirectPlay8ThreadPool_)) {
        return ::tt_com_builtin_class_object(*rclsid, *riid, ppv);
    }
    auto *cf = new (std::nothrow) DPClassFactory();
    if (!cf) return E_OUTOFMEMORY;
    cf->vtbl = k_dpcf_vtbl;
    cf->clsid = *rclsid;
    HRESULT hr = dpcf_QI(cf, riid, ppv);
    dpcf_Release(cf);
    return hr;
}

/* ================================================================== dpwsockx.dll (SPInit) */

struct IDirectPlaySPVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddMRUEntry)(void *, const WCHAR *, const WCHAR *, const void *, DWORD, DWORD);
    HRESULT (WINAPI *CreateAddress)(void *, const GUID *, const GUID *, const void *, DWORD, void *, DWORD *);
    HRESULT (WINAPI *EnumAddress)(void *, void *, const void *, DWORD, void *);
    HRESULT (WINAPI *EnumMRUEntries)(void *, const WCHAR *, const WCHAR *, void *, void *);
    HRESULT (WINAPI *GetPlayerFlags)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *GetSPPlayerData)(void *, DWORD, void **, DWORD *, DWORD);
    HRESULT (WINAPI *HandleMessage)(void *, void *, DWORD, void *);
    HRESULT (WINAPI *SetSPPlayerData)(void *, DWORD, void *, DWORD, DWORD);
    HRESULT (WINAPI *CreateCompoundAddress)(void *, const void *, DWORD, void *, DWORD *);
    HRESULT (WINAPI *GetSPData)(void *, void **, DWORD *, DWORD);
    HRESULT (WINAPI *SetSPData)(void *, void *, DWORD, DWORD);
};
struct IDirectPlaySP_ { IDirectPlaySPVtbl_ *lpVtbl; };

struct DPSP_SPCALLBACKS_ {
    DWORD dwSize, dwVersion;
    void *EnumSessions, *Reply, *Send, *AddPlayerToGroup, *Close, *CreateGroup, *CreatePlayer;
    void *DeleteGroup, *DeletePlayer, *GetAddress, *GetCaps, *Open, *RemovePlayerFromGroup;
    void *SendToGroup, *Shutdown, *CloseEx, *ShutdownEx, *GetAddressChoices, *SendEx;
    void *SendToGroupEx, *Cancel, *GetMessageQueue;
};

struct SPINITDATA_ {
    DPSP_SPCALLBACKS_ *lpCB;
    IDirectPlaySP_    *lpISP;
    WCHAR             *lpszName;
    GUID              *lpGuid;
    DWORD              dwReserved1;
    DWORD              dwReserved2;
    DWORD              dwSPHeaderSize;
    void              *lpAddress;
    DWORD              dwAddressSize;
    DWORD              dwSPVersion;
};

static HRESULT WINAPI dpws_EnumSessions(void *)   { return DP_OK_; }
static HRESULT WINAPI dpws_Reply(void *)          { return DP_OK_; }
static HRESULT WINAPI dpws_Send(void *)           { return DP_OK_; }
static HRESULT WINAPI dpws_Open(void *)           { return DP_OK_; }
static HRESULT WINAPI dpws_Close(void)            { return DP_OK_; }
static HRESULT WINAPI dpws_CloseEx(void *)        { return DP_OK_; }
static HRESULT WINAPI dpws_Shutdown(void)         { return DP_OK_; }
static HRESULT WINAPI dpws_ShutdownEx(void *)     { return DP_OK_; }
static HRESULT WINAPI dpws_CreatePlayer(void *)   { return DP_OK_; }
static HRESULT WINAPI dpws_DeletePlayer(void *)   { return DP_OK_; }
static HRESULT WINAPI dpws_GetCaps(void *p)
{
    /* DPSP_GETCAPSDATA per dplaysp.h: { DPID idPlayer; LPDPCAPS lpCaps; DWORD dwFlags; IDirectPlaySP *lpISP; } */
    struct GetCapsData { DWORD idPlayer; DPCAPS_ *lpCaps; DWORD dwFlags; void *lpISP; };
    if (!p || !tt_mem_readable(p, sizeof(GetCapsData))) return E_INVALIDARG;
    GetCapsData d = {};
    memcpy(&d, p, sizeof(d));
    if (!d.lpCaps) return E_INVALIDARG;
    return dp4_GetCaps(nullptr, d.lpCaps, d.dwFlags);
}
static HRESULT WINAPI dpws_GetAddress(void *)     { return DP_OK_; }
static HRESULT WINAPI dpws_SendEx(void *)         { return DP_OK_; }

static HRESULT WINAPI tt_SPInit(SPINITDATA_ *lpspData)
{
    if (!lpspData || !tt_mem_writable(lpspData, sizeof(SPINITDATA_))) return E_INVALIDARG;
    if (!lpspData->lpGuid || !tt_mem_readable(lpspData->lpGuid, sizeof(GUID))) return E_INVALIDARG;
    if (!guid_eq(*lpspData->lpGuid, DPSPGUID_TCPIP_)) return DPERR_UNAVAILABLE_;
    if (!lpspData->lpCB || !tt_mem_writable(lpspData->lpCB, sizeof(DWORD) * 2 + sizeof(void *) * 3))
        return E_INVALIDARG;

    /* Initialize Winsock 2.0 (MAKEWORD(2, 0) = 0x0002) via ws2_32 */
    auto wsa_startup = (int (WINAPI *)(WORD, void *))tt_builtin_lookup("ws2_32", "WSAStartup");
    if (wsa_startup) {
        alignas(8) BYTE wsadata[512] = {};
        if (wsa_startup(0x0002, wsadata) != 0) return DPERR_UNAVAILABLE_;
    }

    DPSP_SPCALLBACKS_ *cb = lpspData->lpCB;
    DWORD cb_sz = cb->dwSize;
    auto set_cb = [&](size_t off, void *fn) {
        if (cb_sz == 0 || off + sizeof(void *) <= cb_sz) {
            if (tt_mem_writable((BYTE *)cb + off, sizeof(void *)))
                memcpy((BYTE *)cb + off, &fn, sizeof(void *));
        }
    };
    set_cb(offsetof(DPSP_SPCALLBACKS_, EnumSessions), (void *)dpws_EnumSessions);
    set_cb(offsetof(DPSP_SPCALLBACKS_, Reply),        (void *)dpws_Reply);
    set_cb(offsetof(DPSP_SPCALLBACKS_, Send),         (void *)dpws_Send);
    set_cb(offsetof(DPSP_SPCALLBACKS_, Close),        (void *)dpws_Close);
    set_cb(offsetof(DPSP_SPCALLBACKS_, CreatePlayer), (void *)dpws_CreatePlayer);
    set_cb(offsetof(DPSP_SPCALLBACKS_, DeletePlayer), (void *)dpws_DeletePlayer);
    set_cb(offsetof(DPSP_SPCALLBACKS_, GetAddress),   (void *)dpws_GetAddress);
    set_cb(offsetof(DPSP_SPCALLBACKS_, GetCaps),      (void *)dpws_GetCaps);
    set_cb(offsetof(DPSP_SPCALLBACKS_, Open),         (void *)dpws_Open);
    set_cb(offsetof(DPSP_SPCALLBACKS_, Shutdown),     (void *)dpws_Shutdown);
    set_cb(offsetof(DPSP_SPCALLBACKS_, CloseEx),      (void *)dpws_CloseEx);
    set_cb(offsetof(DPSP_SPCALLBACKS_, ShutdownEx),   (void *)dpws_ShutdownEx);
    set_cb(offsetof(DPSP_SPCALLBACKS_, SendEx),       (void *)dpws_SendEx);

    if (lpspData->lpISP && tt_mem_readable(lpspData->lpISP, sizeof(void *)) &&
        lpspData->lpISP->lpVtbl && tt_mem_readable(lpspData->lpISP->lpVtbl, sizeof(IDirectPlaySPVtbl_)) &&
        lpspData->lpISP->lpVtbl->SetSPData) {
        struct { void *lpISP; DWORD flags; } spdata = { lpspData->lpISP, 0 };
        lpspData->lpISP->lpVtbl->SetSPData(lpspData->lpISP, &spdata, sizeof(spdata), 2 /* DPSET_LOCAL */);
    }

    lpspData->dwSPHeaderSize = 20; /* sizeof(DPSP_MSG_HEADER) */
    lpspData->dwSPVersion    = 0x00060000u;
    return DP_OK_;
}

/* ================================================================== Public API exports */

static HRESULT WINAPI tt_DirectPlayCreate(const GUID *lpGUID, void **lplpDP, void *pUnk)
{
    if (!lplpDP || !tt_mem_writable(lplpDP, sizeof(void *))) return E_POINTER;
    *lplpDP = nullptr;
    if (pUnk) return CLASS_E_NOAGGREGATION;
    DP4Obj *o = dp4_create_obj();
    if (!o) return E_OUTOFMEMORY;
    if (lpGUID) {
        if (!tt_mem_readable(lpGUID, sizeof(GUID))) { dp4_Release(o); return E_INVALIDARG; }
        dp4_Initialize(o, lpGUID);
    }
    *lplpDP = &o->iface_dp1; /* DirectPlayCreate returns IDirectPlay* (DP1) */
    return DP_OK_;
}

static HRESULT WINAPI tt_DirectPlayEnumerateA(void *lpEnumCallback, void *lpContext)
{
    if (!lpEnumCallback) return E_INVALIDARG;
    typedef BOOL (WINAPI *DpEnumCbA)(const GUID *, char *, DWORD, DWORD, void *);
    char name[] = "Internet TCP/IP Connection For DirectPlay";
    ((DpEnumCbA)lpEnumCallback)(&DPSPGUID_TCPIP_, name, 6, 0, lpContext);
    return DP_OK_;
}

static HRESULT WINAPI tt_DirectPlayEnumerateW(void *lpEnumCallback, void *lpContext)
{
    if (!lpEnumCallback) return E_INVALIDARG;
    typedef BOOL (WINAPI *DpEnumCbW)(const GUID *, WCHAR *, DWORD, DWORD, void *);
    char16_t name[] = u"Internet TCP/IP Connection For DirectPlay";
    ((DpEnumCbW)lpEnumCallback)(&DPSPGUID_TCPIP_, (WCHAR *)name, 6, 0, lpContext);
    return DP_OK_;
}

static HRESULT WINAPI tt_DirectPlayLobbyCreateA(const GUID *lpGUIDDSP, void **lplpDPL, void *pUnk, void *lpData, DWORD dwDataSize)
{
    (void)lpGUIDDSP; (void)lpData; (void)dwDataSize;
    if (!lplpDPL || !tt_mem_writable(lplpDPL, sizeof(void *))) return E_POINTER;
    *lplpDPL = nullptr;
    if (pUnk) return CLASS_E_NOAGGREGATION;
    auto *o = new (std::nothrow) DPLobbyObj();
    if (!o) return E_OUTOFMEMORY;
    o->vtbl = k_dpl_vtbl;
    o->unicode = false;
    *lplpDPL = o;
    return DP_OK_;
}

static HRESULT WINAPI tt_DirectPlayLobbyCreateW(const GUID *lpGUIDDSP, void **lplpDPL, void *pUnk, void *lpData, DWORD dwDataSize)
{
    (void)lpGUIDDSP; (void)lpData; (void)dwDataSize;
    if (!lplpDPL || !tt_mem_writable(lplpDPL, sizeof(void *))) return E_POINTER;
    *lplpDPL = nullptr;
    if (pUnk) return CLASS_E_NOAGGREGATION;
    auto *o = new (std::nothrow) DPLobbyObj();
    if (!o) return E_OUTOFMEMORY;
    o->vtbl = k_dpl_vtbl;
    o->unicode = true;
    *lplpDPL = o;
    return DP_OK_;
}

static HRESULT WINAPI tt_DirectPlay8Create(const GUID *pcIID, void **ppvInterface, void *pUnknown)
{
    if (!ppvInterface || !tt_mem_writable(ppvInterface, sizeof(void *))) return E_POINTER;
    *ppvInterface = nullptr;
    if (pUnknown) return CLASS_E_NOAGGREGATION;
    if (!pcIID || !tt_mem_readable(pcIID, sizeof(GUID))) return E_INVALIDARG;
    GUID iid = {};
    memcpy(&iid, pcIID, sizeof(GUID));
    if (guid_eq(iid, IID_IDirectPlay8ThreadPool_)) {
        return ::tt_p123_create_dp8_threadpool(iid, ppvInterface);
    }
    if (!guid_eq(iid, IID_IDirectPlay8Peer_) && !guid_eq(iid, IID_IDirectPlay8Client_) &&
        !guid_eq(iid, IID_IDirectPlay8Server_) && !guid_eq(iid, IID_IDirectPlay8Address_) &&
        !guid_eq(iid, IID_IDirectPlay8AddressIP_) && !guid_eq(iid, IID_IDirectPlay8LobbiedApplication_) &&
        !guid_eq(iid, IID_IDirectPlay8LobbyClient_))
        return E_INVALIDARG;
    return dp_create_by_guid(iid, iid, ppvInterface);
}

static HRESULT WINAPI tt_DirectPlayNATHelpCreate(const GUID *pIID, void **ppvInterface)
{
    if (!ppvInterface || !tt_mem_writable(ppvInterface, sizeof(void *))) return E_POINTER;
    *ppvInterface = nullptr;
    if (!pIID || !tt_mem_readable(pIID, sizeof(GUID))) return E_INVALIDARG;
    GUID iid = {};
    memcpy(&iid, pIID, sizeof(GUID));
    if (!guid_eq(iid, IID_IDirectPlayNATHelp_) && !guid_eq(iid, IID_IUnknown_))
        return E_NOINTERFACE;
    return dp_create_by_guid(IID_IDirectPlayNATHelp_, iid, ppvInterface);
}

static HRESULT WINAPI tt_DirectPlayVoiceCreate(const GUID *pIID, void **ppvInterface)
{
    if (!ppvInterface || !tt_mem_writable(ppvInterface, sizeof(void *))) return E_POINTER;
    *ppvInterface = nullptr;
    if (!pIID || !tt_mem_readable(pIID, sizeof(GUID))) return E_INVALIDARG;
    GUID iid = {};
    memcpy(&iid, pIID, sizeof(GUID));
    if (!guid_eq(iid, IID_IDirectPlayVoiceClient_) && !guid_eq(iid, IID_IDirectPlayVoiceServer_) &&
        !guid_eq(iid, IID_IDirectPlayVoiceTest_))
        return E_NOINTERFACE;
    return dp_create_by_guid(iid, iid, ppvInterface);
}

static HRESULT WINAPI tt_dplayx_DllGetClassObject(const GUID *r, const GUID *i, void **p)   { return dp_get_class_object(DPDllKind::DPlayX, r, i, p); }
static HRESULT WINAPI tt_dpnet_DllGetClassObject(const GUID *r, const GUID *i, void **p)    { return dp_get_class_object(DPDllKind::DPNet, r, i, p); }
static HRESULT WINAPI tt_dpnhpast_DllGetClassObject(const GUID *r, const GUID *i, void **p) { return dp_get_class_object(DPDllKind::DPNhPast, r, i, p); }
static HRESULT WINAPI tt_dpnhupnp_DllGetClassObject(const GUID *r, const GUID *i, void **p) { return dp_get_class_object(DPDllKind::DPNhUpnp, r, i, p); }
static HRESULT WINAPI tt_dpvoice_DllGetClassObject(const GUID *r, const GUID *i, void **p)  { return dp_get_class_object(DPDllKind::DPVoice, r, i, p); }
static HRESULT WINAPI tt_dp_DllCanUnloadNow(void)     { return S_FALSE; }
static HRESULT WINAPI tt_dp_DllRegisterServer(void)   { return S_OK; }
static HRESULT WINAPI tt_dp_DllUnregisterServer(void) { return S_OK; }

}   // namespace tt_dplay

/* ================================================================== Exports */

using namespace tt_dplay;

TT_EXPORTS("dplay", dplay,
    { "DirectPlayCreate",    (void *)tt_DirectPlayCreate },
    { "DirectPlayEnumerate", (void *)tt_DirectPlayEnumerateA }
)

TT_EXPORTS("dplayx", dplayx,
    { "DirectPlayCreate",       (void *)tt_DirectPlayCreate },
    { "DirectPlayEnumerateA",   (void *)tt_DirectPlayEnumerateA },
    { "DirectPlayEnumerateW",   (void *)tt_DirectPlayEnumerateW },
    { "DirectPlayLobbyCreateA", (void *)tt_DirectPlayLobbyCreateA },
    { "DirectPlayLobbyCreateW", (void *)tt_DirectPlayLobbyCreateW },
    { "DirectPlayEnumerate",    (void *)tt_DirectPlayEnumerateA },
    { "#1",                     (void *)tt_DirectPlayCreate },
    { "#2",                     (void *)tt_DirectPlayEnumerateA },
    { "#3",                     (void *)tt_DirectPlayEnumerateW },
    { "#4",                     (void *)tt_DirectPlayLobbyCreateA },
    { "#5",                     (void *)tt_DirectPlayLobbyCreateW },
    { "#9",                     (void *)tt_DirectPlayEnumerateA },
    { "DllCanUnloadNow",        (void *)tt_dp_DllCanUnloadNow },
    { "DllGetClassObject",      (void *)tt_dplayx_DllGetClassObject },
    { "DllRegisterServer",      (void *)tt_dp_DllRegisterServer },
    { "DllUnregisterServer",    (void *)tt_dp_DllUnregisterServer }
)

TT_EXPORTS("dpnet", dpnet,
    { "DirectPlay8Create",   (void *)tt_DirectPlay8Create },
    { "DllCanUnloadNow",     (void *)tt_dp_DllCanUnloadNow },
    { "DllGetClassObject",   (void *)tt_dpnet_DllGetClassObject },
    { "DllRegisterServer",   (void *)tt_dp_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_dp_DllUnregisterServer }
)

TT_EXPORTS("dpnaddr", dpnaddr,
    { "DirectPlay8AddressCreate", (void *)tt_DirectPlay8Create }
)

TT_EXPORTS("dpnlobby", dpnlobby,
    { "DirectPlay8LobbyCreate", (void *)tt_DirectPlay8Create }
)

TT_EXPORTS("dpnhpast", dpnhpast,
    { "DirectPlayNATHelpCreate", (void *)tt_DirectPlayNATHelpCreate },
    { "#1",                      (void *)tt_DirectPlayNATHelpCreate },
    { "DllCanUnloadNow",         (void *)tt_dp_DllCanUnloadNow },
    { "DllGetClassObject",       (void *)tt_dpnhpast_DllGetClassObject },
    { "DllRegisterServer",       (void *)tt_dp_DllRegisterServer },
    { "DllUnregisterServer",     (void *)tt_dp_DllUnregisterServer }
)

TT_EXPORTS("dpnhupnp", dpnhupnp,
    { "DirectPlayNATHelpCreate", (void *)tt_DirectPlayNATHelpCreate },
    { "#1",                      (void *)tt_DirectPlayNATHelpCreate },
    { "DllCanUnloadNow",         (void *)tt_dp_DllCanUnloadNow },
    { "DllGetClassObject",       (void *)tt_dpnhupnp_DllGetClassObject },
    { "DllRegisterServer",       (void *)tt_dp_DllRegisterServer },
    { "DllUnregisterServer",     (void *)tt_dp_DllUnregisterServer }
)

TT_EXPORTS("dpvoice", dpvoice,
    { "DirectPlayVoiceCreate", (void *)tt_DirectPlayVoiceCreate },
    { "#1",                    (void *)tt_DirectPlayVoiceCreate },
    { "DllCanUnloadNow",       (void *)tt_dp_DllCanUnloadNow },
    { "DllGetClassObject",     (void *)tt_dpvoice_DllGetClassObject },
    { "DllRegisterServer",     (void *)tt_dp_DllRegisterServer },
    { "DllUnregisterServer",   (void *)tt_dp_DllUnregisterServer }
)

TT_EXPORTS("dpwsockx", dpwsockx,
    { "SPInit", (void *)tt_SPInit },
    { "#1",     (void *)tt_SPInit }
)

static HRESULT create_dp4(const GUID &i, void **o)          { return dp_create_by_guid(CLSID_DirectPlay_, i, o); }
static HRESULT create_dplobby(const GUID &i, void **o)      { return dp_create_by_guid(CLSID_DirectPlayLobby_, i, o); }
static HRESULT create_dp8peer(const GUID &i, void **o)      { return dp_create_by_guid(CLSID_DirectPlay8Peer_, i, o); }
static HRESULT create_dp8client(const GUID &i, void **o)    { return dp_create_by_guid(CLSID_DirectPlay8Client_, i, o); }
static HRESULT create_dp8server(const GUID &i, void **o)    { return dp_create_by_guid(CLSID_DirectPlay8Server_, i, o); }
static HRESULT create_dp8addr(const GUID &i, void **o)      { return dp_create_by_guid(CLSID_DirectPlay8Address_, i, o); }
static HRESULT create_dp8lobapp(const GUID &i, void **o)    { return dp_create_by_guid(CLSID_DirectPlay8LobbiedApplication_, i, o); }
static HRESULT create_dp8lobcli(const GUID &i, void **o)    { return dp_create_by_guid(CLSID_DirectPlay8LobbyClient_, i, o); }
static HRESULT create_dpnhpast(const GUID &i, void **o)     { return dp_create_by_guid(CLSID_DirectPlayNATHelpPAST_, i, o); }
static HRESULT create_dpnhupnp(const GUID &i, void **o)     { return dp_create_by_guid(CLSID_DirectPlayNATHelpUPnP_, i, o); }
static HRESULT create_dpvcli(const GUID &i, void **o)       { return dp_create_by_guid(CLSID_DirectPlayVoiceClient_, i, o); }
static HRESULT create_dpvsrv(const GUID &i, void **o)       { return dp_create_by_guid(CLSID_DirectPlayVoiceServer_, i, o); }
static HRESULT create_dpvtest(const GUID &i, void **o)      { return dp_create_by_guid(CLSID_DirectPlayVoiceTest_, i, o); }

TT_COM_CLASS(dp_DirectPlay,                 CLSID_DirectPlay_,                     create_dp4)
TT_COM_CLASS(dp_DirectPlayLobby,            CLSID_DirectPlayLobby_,                create_dplobby)
TT_COM_CLASS(dp_DirectPlay8Peer,            CLSID_DirectPlay8Peer_,                create_dp8peer)
TT_COM_CLASS(dp_DirectPlay8Client,          CLSID_DirectPlay8Client_,              create_dp8client)
TT_COM_CLASS(dp_DirectPlay8Server,          CLSID_DirectPlay8Server_,              create_dp8server)
TT_COM_CLASS(dp_DirectPlay8Address,         CLSID_DirectPlay8Address_,             create_dp8addr)
TT_COM_CLASS(dp_DirectPlay8LobbiedApp,      CLSID_DirectPlay8LobbiedApplication_,  create_dp8lobapp)
TT_COM_CLASS(dp_DirectPlay8LobbyClient,     CLSID_DirectPlay8LobbyClient_,         create_dp8lobcli)
TT_COM_CLASS(dp_DirectPlayNATHelpPAST,      CLSID_DirectPlayNATHelpPAST_,          create_dpnhpast)
TT_COM_CLASS(dp_DirectPlayNATHelpUPnP,      CLSID_DirectPlayNATHelpUPnP_,          create_dpnhupnp)
TT_COM_CLASS(dp_DirectPlayVoiceClient,      CLSID_DirectPlayVoiceClient_,          create_dpvcli)
TT_COM_CLASS(dp_DirectPlayVoiceServer,      CLSID_DirectPlayVoiceServer_,          create_dpvsrv)
TT_COM_CLASS(dp_DirectPlayVoiceTest,        CLSID_DirectPlayVoiceTest_,            create_dpvtest)
